package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	t133Device   = "d0000000-0000-4000-8000-000000000133"
	t133Target   = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	t133Target2  = "1a2b3c4d-6e5f-4a3b-9c8d-7e6f5a4b3c2d"
	t133OtherSub = "c0000000-0000-4000-8000-0000000000ff"
)

func t133CreateBody(now time.Time, subject string) contract.BreakGlassEntitlementCreateRequest {
	return contract.BreakGlassEntitlementCreateRequest{
		SubjectUUID: contract.UUID(subject),
		TargetUUIDs: []contract.UUID{contract.UUID(t133Target)},
		TTLSeconds:  86400,
		NotBefore:   now,
		NotAfter:    now.Add(24 * time.Hour),
		ApprovedBy:  "alice.admin@corp.example.com",
		Reason:      "Regional CA outage contingency",
	}
}

func t133Do(client *http.Client, method, url, token string, body []byte, idempotencyKey string) (int, []byte, http.Header) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		panic(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header
}

func t133EnrollDevice(t *testing.T, h *tlsHarness) (*contract.DeviceEnrollmentResponse, *http.Client) {
	t.Helper()
	csr, key := makeCSR(t)
	enrolled, status := h.enroll(t133Device, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(t133Device, string(domain.ClientTypeWindowsGUI)), csr, "t133-enroll-000001")
	if status != http.StatusCreated || enrolled == nil {
		t.Fatalf("enroll device status = %d", status)
	}
	return enrolled, h.clientWithCert(enrolled.MTLSCertificatePEM, key)
}

func TestT133BreakGlassCreateAuthValidationAndIdempotency(t *testing.T) {
	h := newTLSHarnessWithOptions(t, false)
	enrolled, client := t133EnrollDevice(t, h)
	baseNow := h.testClock.Now()
	body := t133CreateBody(baseNow, tlsSubject)
	rawBody, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	const createKey = "t133-create-00000001"

	t.Run("auth and idempotency key are required", func(t *testing.T) {
		code, raw, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", "", rawBody, createKey)
		if code != http.StatusUnauthorized {
			t.Fatalf("missing token status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "UNAUTHENTICATED")

		code, raw, _ = t133Do(h.server.Client(), http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, rawBody, createKey)
		if code != http.StatusUnauthorized {
			t.Fatalf("no mTLS status = %d: %s", code, raw)
		}

		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", "not-a-token", rawBody, createKey)
		if code != http.StatusUnauthorized {
			t.Fatalf("invalid token status = %d: %s", code, raw)
		}

		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", enrolled.DeviceToken, rawBody, createKey)
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("device token admin operation status = %d: %s", code, raw)
		}

		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, rawBody, "")
		if code != http.StatusBadRequest {
			t.Fatalf("missing idempotency key status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "VALIDATION_FAILED")

		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, rawBody, "short")
		if code != http.StatusBadRequest {
			t.Fatalf("short idempotency key status = %d: %s", code, raw)
		}
	})

	t.Run("create validation boundaries", func(t *testing.T) {
		exact15d := t133CreateBody(baseNow, tlsSubject)
		exact15d.NotAfter = baseNow.Add(15 * 24 * time.Hour)
		exact15d.TTLSeconds = 604800
		raw, _ := json.Marshal(exact15d)
		code, payload, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, raw, "t133-create-15d-0001")
		if code != http.StatusCreated {
			t.Fatalf("exact 15-day window status = %d: %s", code, payload)
		}
		var created contract.BreakGlassEntitlement
		if err := json.Unmarshal(payload, &created); err != nil {
			t.Fatal(err)
		}
		if created.TTLSeconds != 604800 || created.RevokedAt != nil || created.RevocationReason != nil {
			t.Fatalf("exact 15-day response = %+v", created)
		}

		tooLong := t133CreateBody(baseNow, tlsSubject)
		tooLong.NotAfter = baseNow.Add(15*24*time.Hour + time.Second)
		reversed := t133CreateBody(baseNow, tlsSubject)
		reversed.NotBefore, reversed.NotAfter = reversed.NotAfter, reversed.NotBefore
		tooMany := t133CreateBody(baseNow, tlsSubject)
		tooMany.TargetUUIDs = []contract.UUID{
			"11111111-1111-4111-8111-111111111111",
			"22222222-2222-4222-8222-222222222222",
			"33333333-3333-4333-8333-333333333333",
			"44444444-4444-4444-8444-444444444444",
			"55555555-5555-4555-8555-555555555555",
			"66666666-6666-4666-8666-666666666666",
		}
		duplicate := t133CreateBody(baseNow, tlsSubject)
		duplicate.TargetUUIDs = []contract.UUID{contract.UUID(t133Target), contract.UUID(strings.ToUpper(t133Target))}
		badSubject := t133CreateBody(baseNow, "not-a-uuid")
		ttlLow := t133CreateBody(baseNow, tlsSubject)
		ttlLow.TTLSeconds = 299
		ttlHigh := t133CreateBody(baseNow, tlsSubject)
		ttlHigh.TTLSeconds = 604801
		nulApprover := t133CreateBody(baseNow, tlsSubject)
		nulApprover.ApprovedBy = "alice\x00admin"
		newlineReason := t133CreateBody(baseNow, tlsSubject)
		newlineReason.Reason = "line1\nline2"

		type invalidCase struct {
			name string
			body []byte
		}
		mustMarshal := func(v any) []byte {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		cases := []invalidCase{
			{"window over 15 days", mustMarshal(tooLong)},
			{"window reversed", mustMarshal(reversed)},
			{"too many targets", mustMarshal(tooMany)},
			{"duplicate targets", mustMarshal(duplicate)},
			{"invalid subject", mustMarshal(badSubject)},
			{"ttl below 300", mustMarshal(ttlLow)},
			{"ttl above 604800", mustMarshal(ttlHigh)},
			{"approved_by NUL", mustMarshal(nulApprover)},
			{"reason newline", mustMarshal(newlineReason)},
			{"malformed JSON", []byte("{")},
			{"unknown field", []byte(`{"subject_uuid":"c0000000-0000-4000-8000-000000000011","extra":true}`)},
		}
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code, raw, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements",
					h.adminTok, tc.body, "t133-invalid-key-"+string(rune('a'+i))+"-0001")
				if code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400: %s", code, raw)
				}
				requireProblemCode(t, raw, "VALIDATION_FAILED")
			})
		}
	})

	t.Run("create and far-future replay recomputes status", func(t *testing.T) {
		code, raw, header := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, rawBody, createKey)
		if code != http.StatusCreated {
			t.Fatalf("create status = %d: %s", code, raw)
		}
		var created contract.BreakGlassEntitlement
		if err := json.Unmarshal(raw, &created); err != nil {
			t.Fatal(err)
		}
		if created.Status != contract.BreakGlassEntitlementStatusActive {
			t.Fatalf("created status = %s, want ACTIVE", created.Status)
		}
		if created.RevokedAt != nil || created.RevocationReason != nil || string(created.SubjectUUID) != tlsSubject {
			t.Fatalf("created body = %+v", created)
		}
		if created.EntitlementID == "" || header.Get("Location") != "/v1/break-glass/entitlements/"+string(created.EntitlementID) {
			t.Fatalf("Location = %q, id = %q", header.Get("Location"), created.EntitlementID)
		}
		if len(h.store.Events()) != 0 {
			t.Fatalf("create wrote AuditEvent rows: %d", len(h.store.Events()))
		}

		// Advance beyond not_after and beyond any 24h idempotency TTL.
		h.testClock.Set(baseNow.Add(48 * time.Hour))
		code, replayRaw, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, rawBody, createKey)
		if code != http.StatusCreated {
			t.Fatalf("replay status = %d: %s", code, replayRaw)
		}
		var replay contract.BreakGlassEntitlement
		if err := json.Unmarshal(replayRaw, &replay); err != nil {
			t.Fatal(err)
		}
		if string(replay.EntitlementID) != string(created.EntitlementID) || replay.Status != contract.BreakGlassEntitlementStatusExpired {
			t.Fatalf("replay = id:%s status:%s, want same id EXPIRED", replay.EntitlementID, replay.Status)
		}

		changed := body
		changed.Reason = "different reason"
		changedRaw, _ := json.Marshal(changed)
		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, changedRaw, createKey)
		if code != http.StatusConflict {
			t.Fatalf("same key different body status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "IDEMPOTENCY_CONFLICT")

		// Same key with a different body that is itself invalid (16-day window
		// or empty reason) still conflicts before field validation.
		overWindow := t133CreateBody(baseNow, tlsSubject)
		overWindow.NotAfter = baseNow.Add(16 * 24 * time.Hour)
		overWindowRaw, _ := json.Marshal(overWindow)
		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, overWindowRaw, createKey)
		if code != http.StatusConflict {
			t.Fatalf("same key invalid different window status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "IDEMPOTENCY_CONFLICT")

		emptyReason := body
		emptyReason.Reason = ""
		emptyReasonRaw, _ := json.Marshal(emptyReason)
		code, raw, _ = t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, emptyReasonRaw, createKey)
		if code != http.StatusConflict {
			t.Fatalf("same key invalid different reason status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "IDEMPOTENCY_CONFLICT")
	})
}

func TestT133BreakGlassGetAuthAndNoLeak(t *testing.T) {
	h := newTLSHarnessWithOptions(t, false)
	enrolled, client := t133EnrollDevice(t, h)
	baseNow := h.testClock.Now()

	createEntitlement := func(subject string, notBefore, notAfter time.Time, key string) contract.BreakGlassEntitlement {
		body := t133CreateBody(baseNow, subject)
		body.NotBefore = notBefore
		body.NotAfter = notAfter
		raw, _ := json.Marshal(body)
		code, payload, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, raw, key)
		if code != http.StatusCreated {
			t.Fatalf("create entitlement status = %d: %s", code, payload)
		}
		var ent contract.BreakGlassEntitlement
		if err := json.Unmarshal(payload, &ent); err != nil {
			t.Fatal(err)
		}
		return ent
	}

	// Scheduled initially; target does not include the device UUID (Subject
	// match alone grants device read).
	scheduled := createEntitlement(tlsSubject, baseNow.Add(time.Hour), baseNow.Add(48*time.Hour), "t133-get-create-0001")
	mismatch := createEntitlement(t133OtherSub, baseNow.Add(-time.Hour), baseNow.Add(24*time.Hour), "t133-get-create-0002")

	t.Run("device subject match grants read and status is time-derived", func(t *testing.T) {
		// Advance into the window: GET recomputes ACTIVE.
		h.testClock.Set(baseNow.Add(2 * time.Hour))
		code, raw, _ := t133Do(client, http.MethodGet, h.server.URL+"/v1/break-glass/entitlements/"+string(scheduled.EntitlementID), enrolled.DeviceToken, nil, "")
		if code != http.StatusOK {
			t.Fatalf("device get status = %d: %s", code, raw)
		}
		var got contract.BreakGlassEntitlement
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != contract.BreakGlassEntitlementStatusActive {
			t.Fatalf("status = %s, want ACTIVE", got.Status)
		}
		// Re-evaluate scheduled status right after creation time.
		h.testClock.Set(baseNow.Add(30 * time.Minute))
		code, raw, _ = t133Do(client, http.MethodGet, h.server.URL+"/v1/break-glass/entitlements/"+string(scheduled.EntitlementID), enrolled.DeviceToken, nil, "")
		if code != http.StatusOK {
			t.Fatalf("device get scheduled status = %d: %s", code, raw)
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != contract.BreakGlassEntitlementStatusScheduled {
			t.Fatalf("status = %s, want SCHEDULED", got.Status)
		}
		h.testClock.Set(baseNow.Add(72 * time.Hour))
		code, raw, _ = t133Do(client, http.MethodGet, h.server.URL+"/v1/break-glass/entitlements/"+string(scheduled.EntitlementID), enrolled.DeviceToken, nil, "")
		if code != http.StatusOK {
			t.Fatalf("device get expired status = %d: %s", code, raw)
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != contract.BreakGlassEntitlementStatusExpired {
			t.Fatalf("status = %s, want EXPIRED", got.Status)
		}
	})

	t.Run("admin reads any entitlement", func(t *testing.T) {
		h.testClock.Set(baseNow.Add(2 * time.Hour))
		code, raw, _ := t133Do(client, http.MethodGet, h.server.URL+"/v1/break-glass/entitlements/"+string(mismatch.EntitlementID), h.adminTok, nil, "")
		if code != http.StatusOK {
			t.Fatalf("admin get status = %d: %s", code, raw)
		}
	})

	t.Run("unknown invalid and subject mismatch are indistinguishable 404s", func(t *testing.T) {
		paths := []string{
			"/v1/break-glass/entitlements/" + string(mismatch.EntitlementID),
			"/v1/break-glass/entitlements/does-not-exist",
			"/v1/break-glass/entitlements/bad$id",
		}
		for _, path := range paths {
			code, raw, _ := t133Do(client, http.MethodGet, h.server.URL+path, enrolled.DeviceToken, nil, "")
			if code != http.StatusNotFound {
				t.Fatalf("device GET %s status = %d: %s", path, code, raw)
			}
			requireProblemCode(t, raw, "BREAK_GLASS_ENTITLEMENT_NOT_FOUND")
		}
		for _, id := range []string{"does-not-exist", "bad$id"} {
			code, raw, _ := t133Do(client, http.MethodGet, h.server.URL+"/v1/break-glass/entitlements/"+id, h.adminTok, nil, "")
			if code != http.StatusNotFound {
				t.Fatalf("admin GET %s status = %d: %s", id, code, raw)
			}
			requireProblemCode(t, raw, "BREAK_GLASS_ENTITLEMENT_NOT_FOUND")
		}
	})

	t.Run("auth errors", func(t *testing.T) {
		path := h.server.URL + "/v1/break-glass/entitlements/" + string(scheduled.EntitlementID)
		code, raw, _ := t133Do(client, http.MethodGet, path, "", nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("missing token status = %d: %s", code, raw)
		}
		code, raw, _ = t133Do(client, http.MethodGet, path, "not-a-token", nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("invalid token status = %d: %s", code, raw)
		}
		code, raw, _ = t133Do(h.server.Client(), http.MethodGet, path, h.adminTok, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("no mTLS admin status = %d: %s", code, raw)
		}
		code, raw, _ = t133Do(h.server.Client(), http.MethodGet, path, enrolled.DeviceToken, nil, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("no mTLS device status = %d: %s", code, raw)
		}
	})
}

func TestT133BreakGlassRevokeFlowIdempotencyAndCache(t *testing.T) {
	h := newTLSHarnessWithOptions(t, false)
	enrolled, client := t133EnrollDevice(t, h)
	baseNow := h.testClock.Now()

	body := t133CreateBody(baseNow, tlsSubject)
	raw, _ := json.Marshal(body)
	code, createPayload, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, raw, "t133-revoke-create-0001")
	if code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", code, createPayload)
	}
	var ent contract.BreakGlassEntitlement
	if err := json.Unmarshal(createPayload, &ent); err != nil {
		t.Fatal(err)
	}
	entID := string(ent.EntitlementID)

	// Seed a referenced request and cache rows under this entitlement.
	reqID := "e0000000-0000-4000-8000-000000000133"
	ctx := context.Background()
	if err := h.store.CreateRequest(ctx, &domain.Request{
		ID: reqID, Status: domain.StatusIssued, CreatedAt: baseNow, UpdatedAt: baseNow,
		ExpiresAt: baseNow.Add(time.Hour), RequestedTTLSeconds: 86400, EffectiveTTLSeconds: 86400,
		CertificatePurpose: domain.PurposeBreakGlassCache, BreakGlassEntitlementID: entID,
		Principals: []string{"alice"}, PublicKey: "ssh-ed25519 AAAA",
		Audit: domain.AuditContext{
			ConnectionMode: domain.ConnectionModeDirect, SubjectUUID: tlsSubject,
			SubjectAccount: "alice@corp.example.com", SubjectType: domain.SubjectTypeHuman,
			InitiatorUUID: t133Device, InitiatorHostname: "win-gui-01", InitiatorIP: "10.0.0.1",
			TargetUUID: t133Target, TargetHostname: "prod-db-01", TargetIP: "10.0.0.2",
			AppContext: "ssh", AppContextSource: domain.AppContextSourceDeclared,
		},
	}); err != nil {
		t.Fatal(err)
	}
	entries := []*domain.BreakGlassCacheEntry{
		{ID: "api-cache-1", EntitlementID: entID, DeviceUUID: t133Device, RequestID: reqID, Serial: "901", CAKeyID: "ca-2026-01", ExpiresAt: baseNow.Add(time.Hour), CreatedAt: baseNow},
		{ID: "api-cache-2", EntitlementID: entID, DeviceUUID: t133Device, RequestID: "", Serial: "902", CAKeyID: "ca-2026-01", ExpiresAt: baseNow.Add(2 * time.Hour), CreatedAt: baseNow},
		{ID: "api-cache-expired", EntitlementID: entID, DeviceUUID: t133Device, RequestID: reqID, Serial: "903", CAKeyID: "ca-2026-01", ExpiresAt: baseNow.Add(-time.Second), CreatedAt: baseNow.Add(-time.Hour)},
	}
	for _, entry := range entries {
		if err := h.store.CreateBreakGlassCacheEntry(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}

	const revokeKey = "t133-revoke-00000001"
	const revokeReason = "Primary CA restored; emergency entitlement no longer needed"
	revokeBody := func(reason string) []byte {
		raw, _ := json.Marshal(contract.BreakGlassEntitlementRevokeRequest{Reason: reason})
		return raw
	}
	revokeRaw := revokeBody(revokeReason)
	revokeURL := h.server.URL + "/v1/break-glass/entitlements/" + entID + "/revoke"

	t.Run("auth validation and unknown id", func(t *testing.T) {
		code, raw, _ := t133Do(client, http.MethodPost, revokeURL, "", revokeRaw, revokeKey)
		if code != http.StatusUnauthorized {
			t.Fatalf("missing token status = %d: %s", code, raw)
		}
		code, raw, _ = t133Do(client, http.MethodPost, revokeURL, enrolled.DeviceToken, revokeRaw, revokeKey)
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("device token revoke status = %d: %s", code, raw)
		}
		code, raw, _ = t133Do(h.server.Client(), http.MethodPost, revokeURL, h.adminTok, revokeRaw, revokeKey)
		if code != http.StatusUnauthorized {
			t.Fatalf("no mTLS revoke status = %d: %s", code, raw)
		}
		code, raw, _ = t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeRaw, "")
		if code != http.StatusBadRequest {
			t.Fatalf("missing idempotency key revoke status = %d: %s", code, raw)
		}
		for _, invalid := range []string{"", "bad\nreason", strings.Repeat("x", 1025)} {
			code, raw, _ = t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeBody(invalid), "t133-revoke-invalid-0001")
			if code != http.StatusBadRequest {
				t.Fatalf("invalid reason len=%d status = %d: %s", len(invalid), code, raw)
			}
			requireProblemCode(t, raw, "VALIDATION_FAILED")
		}
		unknownURL := h.server.URL + "/v1/break-glass/entitlements/does-not-exist/revoke"
		code, raw, _ = t133Do(client, http.MethodPost, unknownURL, h.adminTok, revokeRaw, "t133-revoke-unknown-0001")
		if code != http.StatusNotFound {
			t.Fatalf("unknown revoke status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "BREAK_GLASS_ENTITLEMENT_NOT_FOUND")
	})

	t.Run("first revoke queues cache certificates and replays without expiry", func(t *testing.T) {
		code, raw, _ := t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeRaw, revokeKey)
		if code != http.StatusOK {
			t.Fatalf("revoke status = %d: %s", code, raw)
		}
		var resp contract.BreakGlassEntitlementRevocationResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.RevokedCacheCertificates != 2 {
			t.Fatalf("revoked_cache_certificates = %d, want 2: %s", resp.RevokedCacheCertificates, raw)
		}
		if resp.Entitlement.Status != contract.BreakGlassEntitlementStatusRevoked ||
			resp.Entitlement.RevokedAt == nil || resp.Entitlement.RevocationReason == nil ||
			*resp.Entitlement.RevocationReason != revokeReason {
			t.Fatalf("revoked entitlement body = %+v", resp.Entitlement)
		}
		if !resp.Entitlement.RevokedAt.Equal(baseNow) {
			t.Fatalf("revoked_at = %s, want %s", resp.Entitlement.RevokedAt, baseNow)
		}
		pending := h.store.PendingRevocations()
		if len(pending) != 2 {
			t.Fatalf("pending revocations = %d, want 2: %+v", len(pending), pending)
		}
		certEvents := 0
		for _, event := range h.store.Events() {
			if event.EventType == audit.EventTypeCertificateRevoked {
				certEvents++
			} else {
				t.Fatalf("management endpoint wrote unexpected AuditEvent type %s", event.EventType)
			}
		}
		if certEvents != 1 {
			t.Fatalf("CERTIFICATE_REVOKED events = %d, want 1", certEvents)
		}
		for _, entry := range h.store.BreakGlassCacheEntries() {
			if entry.ClearedAt == nil || entry.ClearReason != revokeReason {
				t.Fatalf("cache row %s not soft-cleared with revoke reason: %+v", entry.ID, entry)
			}
		}

		// Same key/body well beyond 24h replays the stored 200 result.
		h.testClock.Set(baseNow.Add(200 * 24 * time.Hour))
		code, replayRaw, _ := t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeRaw, revokeKey)
		if code != http.StatusOK {
			t.Fatalf("replay revoke status = %d: %s", code, replayRaw)
		}
		var replay contract.BreakGlassEntitlementRevocationResponse
		if err := json.Unmarshal(replayRaw, &replay); err != nil {
			t.Fatal(err)
		}
		if replay.RevokedCacheCertificates != 2 ||
			replay.Entitlement.Status != contract.BreakGlassEntitlementStatusRevoked ||
			replay.Entitlement.RevokedAt == nil || !replay.Entitlement.RevokedAt.Equal(*resp.Entitlement.RevokedAt) {
			t.Fatalf("replay body = %+v, want original %+v", replay, resp)
		}
		if len(h.store.PendingRevocations()) != 2 || len(h.store.Events()) != 1 {
			t.Fatalf("replay caused new side effects: pending=%d events=%d",
				len(h.store.PendingRevocations()), len(h.store.Events()))
		}

		// Same key different body conflicts; new key on revoked entitlement is 409.
		code, raw, _ = t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeBody("different reason"), revokeKey)
		if code != http.StatusConflict {
			t.Fatalf("same key different body status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "IDEMPOTENCY_CONFLICT")

		// An invalid different body (empty reason) still conflicts before field
		// validation when the key+path already has a stored result.
		code, raw, _ = t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeBody(""), revokeKey)
		if code != http.StatusConflict {
			t.Fatalf("same key invalid different reason status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "IDEMPOTENCY_CONFLICT")

		code, raw, _ = t133Do(client, http.MethodPost, revokeURL, h.adminTok, revokeRaw, "t133-revoke-newkey-0001")
		if code != http.StatusConflict {
			t.Fatalf("new key already revoked status = %d: %s", code, raw)
		}
		requireProblemCode(t, raw, "BREAK_GLASS_ENTITLEMENT_ALREADY_REVOKED")
	})

	t.Run("revoking an expired entitlement still yields REVOKED", func(t *testing.T) {
		h.testClock.Set(baseNow)
		expiredBody := t133CreateBody(baseNow, tlsSubject)
		expiredBody.NotBefore = baseNow.Add(-2 * time.Hour)
		expiredBody.NotAfter = baseNow.Add(-time.Hour)
		raw, _ := json.Marshal(expiredBody)
		code, payload, _ := t133Do(client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, raw, "t133-revoke-expired-create")
		if code != http.StatusCreated {
			t.Fatalf("create expired entitlement status = %d: %s", code, payload)
		}
		var expired contract.BreakGlassEntitlement
		if err := json.Unmarshal(payload, &expired); err != nil {
			t.Fatal(err)
		}
		if expired.Status != contract.BreakGlassEntitlementStatusExpired {
			t.Fatalf("created expired status = %s", expired.Status)
		}
		code, payload, _ = t133Do(client, http.MethodPost,
			h.server.URL+"/v1/break-glass/entitlements/"+string(expired.EntitlementID)+"/revoke",
			h.adminTok, revokeRaw, "t133-revoke-expired-0001")
		if code != http.StatusOK {
			t.Fatalf("revoke expired entitlement status = %d: %s", code, payload)
		}
		var revoked contract.BreakGlassEntitlementRevocationResponse
		if err := json.Unmarshal(payload, &revoked); err != nil {
			t.Fatal(err)
		}
		if revoked.Entitlement.Status != contract.BreakGlassEntitlementStatusRevoked ||
			revoked.Entitlement.RevokedAt == nil || revoked.RevokedCacheCertificates != 0 {
			t.Fatalf("revoked expired entitlement body = %+v", revoked)
		}
	})
}
