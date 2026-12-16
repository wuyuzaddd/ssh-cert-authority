package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

type t134EntitlementLookup struct {
	ent *domain.BreakGlassEntitlement
}

func (l t134EntitlementLookup) GetEntitlement(_ context.Context, id string) (*domain.BreakGlassEntitlement, error) {
	if l.ent == nil || domain.NormalizeBreakGlassEntitlementID(id) != domain.NormalizeBreakGlassEntitlementID(l.ent.EntitlementID) {
		return nil, domain.ErrBreakGlassEntitlementNotFound
	}
	clone := *l.ent
	return &clone, nil
}

func newT134InternalHarness(t *testing.T) (*s5Harness, *domain.BreakGlassEntitlement, string) {
	t.Helper()
	entID := "bge-2026-12-15-001"
	ent := &domain.BreakGlassEntitlement{
		EntitlementID: entID,
		SubjectUUID:   s5Subject1,
		TargetUUIDs:   []string{s5Target},
		TTLSeconds:    86400,
		NotBefore:     time.Date(2026, 12, 9, 7, 0, 0, 0, time.UTC),
		NotAfter:      time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC),
		ApprovedBy:    "alice.admin@corp.example.com",
		Reason:        "Regional CA outage contingency",
	}
	h := newS5HarnessWithOptions(t, 2, func(opts *CertificateOptions) {
		opts.BreakGlass = t134EntitlementLookup{ent: ent}
	})
	// MarkIssued revalidates the persistence authority (entitlement + device)
	// under lock, so the in-memory store mirrors what the HTTP fake lookup uses.
	if err := h.store.CreateBreakGlassEntitlement(context.Background(), ent); err != nil {
		t.Fatalf("seed entitlement: %v", err)
	}
	if err := h.store.CreateDevice(context.Background(), &domain.Device{
		UUID:            s5Initiator,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     s5Subject1,
		Revision:        1,
		CreatedAt:       time.Date(2026, 12, 9, 7, 0, 0, 0, time.UTC),
		UpdatedAt:       time.Date(2026, 12, 9, 7, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	h.policy.decision = policy.Decision{
		Effect:            policy.EffectAllow,
		PolicyID:          "test-policy",
		Reasons:           []string{"TARGET_GROUP_MATCHED:test", "BREAK_GLASS_ALLOWED"},
		TTLCap:            5 * time.Minute,
		RequiredApprovals: 2,
		BreakGlassAllowed: true,
		ApproverFallback:  15 * time.Second,
	}
	return h, ent, entID
}

func t134InternalBody(entID string) contract.CertificateRequest {
	body := createBody("")
	body.CertificatePurpose = contract.CertificatePurposeBreakGlassCache
	body.BreakGlassEntitlementID = contract.EntitlementID(entID)
	return body
}

func TestT134BreakGlassCacheResponseAndAuditContract(t *testing.T) {
	h, ent, entID := newT134InternalHarness(t)
	docs := loadContractDocs(t)

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		t134InternalBody(entID), map[string]string{"Idempotency-Key": "t134-contract-create-0001"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}

	resp, payload = h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusOK)
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != contract.RequestStatusIssued || status.Certificate == nil ||
		status.Certificate.BreakGlassEntitlementID != contract.EntitlementID(ent.EntitlementID) {
		t.Fatalf("unexpected break-glass status: %+v", status)
	}

	events := h.store.Events()
	if len(events) != 2 {
		t.Fatalf("events = %d, want REQUEST_RECEIVED + CERTIFICATE_ISSUED", len(events))
	}
	if events[0].EventType != audit.EventTypeRequestReceived || events[1].EventType != audit.EventTypeCertificateIssued {
		t.Fatalf("event types = %s, %s", events[0].EventType, events[1].EventType)
	}
	for _, event := range events {
		assertProjectsToContract(t, event)
		body := t46Payload(t, event)
		for _, forbidden := range []string{"Grant_ID", "Grant_Type", "Local_Grant_Status", "Auto_Sign", "Remembered_Authorization"} {
			if value, ok := body[forbidden]; ok {
				t.Fatalf("%s carries forged %s=%v", event.EventType, forbidden, value)
			}
		}
	}
	entries := h.store.BreakGlassCacheEntries()
	if len(entries) != 1 || entries[0].EntitlementID != ent.EntitlementID ||
		entries[0].RequestID != string(receipt.RequestID) || entries[0].DeviceUUID != s5Initiator {
		t.Fatalf("cache entry mismatch: %+v", entries)
	}
}

func TestT134LegacyBreakGlassCertificateBackfillAndFailClosed(t *testing.T) {
	h := newS5Harness(t, 1)
	docs := loadContractDocs(t)
	now := h.now.UTC()
	reqID := "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0134"
	legacyCert := func(withEntitlementID bool) []byte {
		fields := map[string]any{
			"certificate":         "ssh-ed25519-cert-v01@openssh.com " + strings.Repeat("A", 64),
			"ca_key_id":           "ca-2026-01",
			"serial":              "7334",
			"key_id":              "sshca:" + reqID,
			"principals":          []string{"alice"},
			"valid_after":         now.Add(-30 * time.Second).Format(time.RFC3339),
			"valid_before":        now.Add(time.Hour).Format(time.RFC3339),
			"fingerprint_sha256":  "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			"certificate_type":    "user",
			"certificate_purpose": "BREAK_GLASS_CACHE",
			"issued_at":           now.Format(time.RFC3339),
		}
		if withEntitlementID {
			fields["break_glass_entitlement_id"] = "bge-2026-12-15-001"
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	seed := func(requestID string, entitlementID string, cert []byte) {
		t.Helper()
		if err := h.store.CreateRequest(context.Background(), &domain.Request{
			ID: requestID, Status: domain.StatusIssued, Revision: 2,
			CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(2 * time.Minute),
			RequestedTTLSeconds: 3600, EffectiveTTLSeconds: 3600,
			CertificatePurpose: domain.PurposeBreakGlassCache, BreakGlassEntitlementID: entitlementID,
			Principals: []string{"alice"}, PublicKey: s5PublicKey,
			Audit:       revokedRequestFixture(s5Initiator, s5Subject1).Audit,
			Certificate: cert,
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("missing stored field backfills from request table", func(t *testing.T) {
		legacyID := reqID
		seed(legacyID, "bge-2026-12-15-001", legacyCert(false))
		resp, payload := h.request(http.MethodGet, "/v1/certificates/"+legacyID, "dev:"+s5Initiator, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
		}
		assertContractResponse(t, docs, http.MethodGet, "/v1/certificates/{request_id}", resp, payload, http.StatusOK)
		var status contract.CertificateStatusResponse
		if err := json.Unmarshal(payload, &status); err != nil {
			t.Fatal(err)
		}
		if status.Certificate == nil || status.Certificate.BreakGlassEntitlementID != "bge-2026-12-15-001" ||
			status.Certificate.CertificatePurpose != contract.CertificatePurposeBreakGlassCache {
			t.Fatalf("legacy backfill failed: %+v", status.Certificate)
		}
	})

	t.Run("no stored or request entitlement id fails closed", func(t *testing.T) {
		brokenID := "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0135"
		seed(brokenID, "", legacyCert(false))
		resp, payload := h.request(http.MethodGet, "/v1/certificates/"+brokenID, "dev:"+s5Initiator, nil, nil)
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status=%d body=%s, want 500", resp.StatusCode, payload)
		}
		problem := decodeProblem(t, payload)
		if problem.Code != "INTERNAL_ERROR" {
			t.Fatalf("problem code = %q, want INTERNAL_ERROR", problem.Code)
		}
	})

	t.Run("standard certificate with forbidden entitlement id fails closed", func(t *testing.T) {
		stdID := "6f9619ff-8b86-4c8f-a3f5-2b7c1e9d0136"
		fields := map[string]any{
			"certificate":                "ssh-ed25519-cert-v01@openssh.com " + strings.Repeat("A", 64),
			"ca_key_id":                  "ca-2026-01",
			"serial":                     "7336",
			"key_id":                     "sshca:" + stdID,
			"principals":                 []string{"alice"},
			"valid_after":                now.Add(-30 * time.Second).Format(time.RFC3339),
			"valid_before":               now.Add(time.Hour).Format(time.RFC3339),
			"fingerprint_sha256":         "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			"certificate_type":           "user",
			"certificate_purpose":        "STANDARD",
			"break_glass_entitlement_id": "bge-2026-12-15-001",
			"issued_at":                  now.Format(time.RFC3339),
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.store.CreateRequest(context.Background(), &domain.Request{
			ID: stdID, Status: domain.StatusIssued, Revision: 2,
			CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(2 * time.Minute),
			RequestedTTLSeconds: 300, EffectiveTTLSeconds: 300,
			CertificatePurpose: domain.PurposeStandard,
			Principals:         []string{"alice"}, PublicKey: s5PublicKey,
			Audit:       revokedRequestFixture(s5Initiator, s5Subject1).Audit,
			Certificate: raw,
		}); err != nil {
			t.Fatal(err)
		}
		resp, payload := h.request(http.MethodGet, "/v1/certificates/"+stdID, "dev:"+s5Initiator, nil, nil)
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status=%d body=%s, want 500", resp.StatusCode, payload)
		}
		problem := decodeProblem(t, payload)
		if problem.Code != "INTERNAL_ERROR" {
			t.Fatalf("problem code = %q, want INTERNAL_ERROR", problem.Code)
		}
	})
}

func TestT134BreakGlassCacheInsertFailureRollsBackIssuance(t *testing.T) {
	h, ent, entID := newT134InternalHarness(t)
	// Pre-seed a cache row with the same (ca_key_id, serial) as the fake
	// issuer's deterministic certificate so the in-transaction insert fails.
	seed := &domain.BreakGlassCacheEntry{
		ID:            "10000000-0000-4000-8000-000000001341",
		EntitlementID: ent.EntitlementID,
		DeviceUUID:    s5Initiator,
		RequestID:     "10000000-0000-4000-8000-000000001342",
		Serial:        "1844674407370955161",
		CAKeyID:       "ca-2026-01",
		ExpiresAt:     h.now.Add(time.Hour),
		CreatedAt:     h.now,
	}
	if err := h.store.CreateBreakGlassCacheEntry(context.Background(), seed); err != nil {
		t.Fatal(err)
	}

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		t134InternalBody(entID), map[string]string{"Idempotency-Key": "t134-rollback-create-0001"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}
	resp, payload = h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if string(status.Status) != string(domain.StatusApproved) || status.Revision != 1 || status.Certificate != nil {
		t.Fatalf("cache insert failure did not roll back: %+v", status)
	}
	entries := h.store.BreakGlassCacheEntries()
	if len(entries) != 1 || entries[0].ID != seed.ID {
		t.Fatalf("cache rows = %+v, want only pre-seeded row", entries)
	}
	events := h.store.Events()
	if len(events) != 1 || events[0].EventType != audit.EventTypeRequestReceived {
		t.Fatalf("events = %+v, want only REQUEST_RECEIVED", events)
	}
}
