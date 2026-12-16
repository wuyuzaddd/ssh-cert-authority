package api_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

const (
	t134PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host"
	t134GrantID   = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
)

var t134Seq atomic.Uint64

func t134Key(prefix string) string {
	return fmt.Sprintf("t134-%s-%08d", prefix, t134Seq.Add(1))
}

type t134Policy struct {
	mu       sync.Mutex
	decision policy.Decision
	err      error
	input    policy.Input
}

func (p *t134Policy) Evaluate(_ context.Context, in policy.Input) (policy.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.input = in
	return p.decision, p.err
}

func (p *t134Policy) set(decision policy.Decision, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decision = decision
	p.err = err
}

func (p *t134Policy) lastInput() policy.Input {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.input
}

func t134AllowedDecision(requiredApprovals int) policy.Decision {
	return policy.Decision{
		Effect:            policy.EffectAllow,
		PolicyID:          "t134-policy",
		Reasons:           []string{"TARGET_GROUP_MATCHED:prod", "BREAK_GLASS_ALLOWED"},
		TTLCap:            86400 * time.Second,
		RequiredApprovals: requiredApprovals,
		AutoSignAllowed:   false,
		BreakGlassAllowed: true,
		ApproverFallback:  15 * time.Second,
		SingleDeviceMode:  false,
	}
}

type t134CASigner struct {
	sshSigner ssh.Signer
}

func (s t134CASigner) KeyID() string     { return "ca-2026-01" }
func (s t134CASigner) Algorithm() string { return s.sshSigner.PublicKey().Type() }
func (s t134CASigner) PublicKey(context.Context) (crypto.PublicKey, error) {
	return s.sshSigner.PublicKey(), nil
}
func (s t134CASigner) Sign(_ context.Context, data []byte) ([]byte, error) {
	sig, err := s.sshSigner.Sign(rand.Reader, data)
	if err != nil {
		return nil, err
	}
	return sig.Blob, nil
}

type t134CountingIssuer struct {
	inner api.CertificateIssuer
	mu    sync.Mutex
	calls int
}

func (i *t134CountingIssuer) Issue(ctx context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error) {
	i.mu.Lock()
	i.calls++
	i.mu.Unlock()
	return i.inner.Issue(ctx, req)
}

func (i *t134CountingIssuer) callCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.calls
}

func newT134Issuer(t *testing.T, clock func() time.Time) *t134CountingIssuer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := signer.NewIssuer(t134CASigner{sshSigner: sshSigner}, signer.IssuerConfig{
		MaxStandardTTL:   60 * time.Minute,
		MaxBreakGlassTTL: 7 * 24 * time.Hour,
		ClockSkew:        30 * time.Second,
		Now:              clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &t134CountingIssuer{inner: issuer}
}

type t134Harness struct {
	*tlsHarness
	policy    *t134Policy
	issuer    *t134CountingIssuer
	base      time.Time
	enrolled  *contract.DeviceEnrollmentResponse
	client    *http.Client
	deviceKey ed25519.PrivateKey
}

func newT134Harness(t *testing.T, decision policy.Decision, issuerClocks ...func() time.Time) *t134Harness {
	t.Helper()
	pol := &t134Policy{decision: decision}
	var counting *t134CountingIssuer
	h := newTLSHarnessWithDeps(t, false, tlsCertificateDeps{
		Policy: pol,
		Issuer: func(clock func() time.Time) api.CertificateIssuer {
			issuerClock := clock
			if len(issuerClocks) > 0 && issuerClocks[0] != nil {
				issuerClock = issuerClocks[0]
			}
			counting = newT134Issuer(t, issuerClock)
			return counting
		},
	})
	csr, key := makeCSR(t)
	enrolled, status := h.enroll(t133Device, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(t133Device, string(domain.ClientTypeWindowsGUI)), csr, t134Key("enroll"))
	if status != http.StatusCreated || enrolled == nil {
		t.Fatalf("enroll device status = %d", status)
	}
	base := h.testClock.Now().UTC().Truncate(time.Second)
	h.testClock.Set(base)
	return &t134Harness{
		tlsHarness: h,
		policy:     pol,
		issuer:     counting,
		base:       base,
		enrolled:   enrolled,
		client:     h.clientWithCert(enrolled.MTLSCertificatePEM, key),
		deviceKey:  key,
	}
}

func (h *t134Harness) createEntitlement(t *testing.T, subject string, target string, ttl int, notBefore, notAfter time.Time) string {
	t.Helper()
	body := t133CreateBody(h.testClock.Now(), subject)
	body.TargetUUIDs = []contract.UUID{contract.UUID(target)}
	body.TTLSeconds = ttl
	body.NotBefore = notBefore
	body.NotAfter = notAfter
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	code, payload, _ := t133Do(h.client, http.MethodPost, h.server.URL+"/v1/break-glass/entitlements", h.adminTok, raw, t134Key("ent-create"))
	if code != http.StatusCreated {
		t.Fatalf("create entitlement status = %d: %s", code, payload)
	}
	var ent contract.BreakGlassEntitlement
	if err := json.Unmarshal(payload, &ent); err != nil {
		t.Fatal(err)
	}
	return string(ent.EntitlementID)
}

func (h *t134Harness) revokeEntitlement(t *testing.T, entitlementID, reason string) contract.BreakGlassEntitlementRevocationResponse {
	t.Helper()
	raw, _ := json.Marshal(contract.BreakGlassEntitlementRevokeRequest{Reason: reason})
	code, payload, _ := t133Do(h.client, http.MethodPost,
		h.server.URL+"/v1/break-glass/entitlements/"+entitlementID+"/revoke",
		h.adminTok, raw, t134Key("ent-revoke"))
	if code != http.StatusOK {
		t.Fatalf("revoke entitlement status = %d: %s", code, payload)
	}
	var resp contract.BreakGlassEntitlementRevocationResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func (h *t134Harness) certBody(entitlementID string, ttl int, target string) contract.CertificateRequest {
	return contract.CertificateRequest{
		PublicKey:               t134PublicKey,
		CertificatePurpose:      contract.CertificatePurposeBreakGlassCache,
		BreakGlassEntitlementID: contract.EntitlementID(entitlementID),
		TTLSeconds:              ttl,
		Principals:              []string{"alice"},
		Audit: contract.AuditContext{
			ConnectionMode:    contract.ConnectionModeDirect,
			SubjectUUID:       contract.UUID(tlsSubject),
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       contract.SubjectTypeHuman,
			InitiatorUUID:     contract.UUID(t133Device),
			InitiatorHostname: "win-gui-01",
			InitiatorIP:       "10.0.0.1",
			InitiatorPlatform: contract.PlatformWindows,
			TargetUUID:        contract.UUID(target),
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.0.2",
			AppContext:        "ssh",
			AppContextSource:  contract.AppContextSourceDeclared,
		},
	}
}

func (h *t134Harness) postCertificate(body contract.CertificateRequest, key string) (int, []byte, http.Header) {
	raw, err := json.Marshal(body)
	if err != nil {
		h.t.Fatal(err)
	}
	return t133Do(h.client, http.MethodPost, h.server.URL+"/v1/certificates", h.enrolled.DeviceToken, raw, key)
}

func (h *t134Harness) getStatus(t *testing.T, requestID string) (int, []byte) {
	t.Helper()
	code, payload, _ := t133Do(h.client, http.MethodGet, h.server.URL+"/v1/certificates/"+requestID, h.enrolled.DeviceToken, nil, "")
	return code, payload
}

func (h *t134Harness) issue(t *testing.T, entitlementID string, ttl int, key string) (contract.RequestReceipt, contract.CertificateStatusResponse) {
	t.Helper()
	code, payload, _ := h.postCertificate(h.certBody(entitlementID, ttl, t133Target), key)
	if code != http.StatusAccepted {
		t.Fatalf("create certificate status = %d: %s", code, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}
	code, payload = h.getStatus(t, string(receipt.RequestID))
	if code != http.StatusOK {
		t.Fatalf("get certificate status = %d: %s", code, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	return receipt, status
}

func (h *t134Harness) validGrant() *contract.LocalGrant {
	h.t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t134PublicKey))
	if err != nil {
		h.t.Fatal(err)
	}
	grant := contract.LocalGrant{
		GrantID:                    contract.UUID(t134GrantID),
		DeviceUUID:                 contract.UUID(t133Device),
		ProcessIdentity:            `C:\Program Files\bwssh\bwssh.exe|4242|2026-12-09T07:55:00Z`,
		TargetUUID:                 contract.UUID(t133Target),
		Principal:                  "alice",
		PublicKeyFingerprintSHA256: ssh.FingerprintSHA256(key),
		IssuedAt:                   h.base.Add(-5 * time.Minute),
		ExpiresAt:                  h.base.Add(10 * time.Minute),
	}
	payload := localgrant.CanonicalPayload(localgrant.Grant{
		GrantID:                    string(grant.GrantID),
		DeviceUUID:                 string(grant.DeviceUUID),
		ProcessIdentity:            grant.ProcessIdentity,
		TargetUUID:                 string(grant.TargetUUID),
		Principal:                  grant.Principal,
		PublicKeyFingerprintSHA256: grant.PublicKeyFingerprintSHA256,
		IssuedAt:                   grant.IssuedAt,
		ExpiresAt:                  grant.ExpiresAt,
		Signature:                  grant.Signature,
		SignatureKeyID:             grant.SignatureKeyID,
	})
	grant.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(h.deviceKey, payload))
	return &grant
}

func assertT134NoGrantOrApprovalAudit(t *testing.T, events []audit.Event, wantTTL int, policyID string) {
	t.Helper()
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want exactly REQUEST_RECEIVED + CERTIFICATE_ISSUED", len(events))
	}
	if events[0].EventType != audit.EventTypeRequestReceived || events[1].EventType != audit.EventTypeCertificateIssued {
		t.Fatalf("audit event types = %s, %s", events[0].EventType, events[1].EventType)
	}
	for _, event := range events {
		var body map[string]any
		if err := json.Unmarshal(event.Payload, &body); err != nil {
			t.Fatal(err)
		}
		if body["Certificate_Purpose"] != string(domain.PurposeBreakGlassCache) {
			t.Fatalf("%s Certificate_Purpose = %v, want BREAK_GLASS_CACHE", event.EventType, body["Certificate_Purpose"])
		}
		if body["Policy_ID"] != policyID || body["Policy_Decision"] != "ALLOW" {
			t.Fatalf("%s policy fields = %v/%v", event.EventType, body["Policy_ID"], body["Policy_Decision"])
		}
		if body["TTL_Seconds"] != float64(wantTTL) {
			t.Fatalf("%s TTL_Seconds = %v, want %d", event.EventType, body["TTL_Seconds"], wantTTL)
		}
		for _, forbidden := range []string{"Grant_ID", "Grant_Type", "Local_Grant_Status", "Auto_Sign", "Remembered_Authorization", "Approval_Method", "ApprovedAt"} {
			if value, ok := body[forbidden]; ok {
				t.Fatalf("%s must not carry forged %s=%v", event.EventType, forbidden, value)
			}
		}
	}
}

func TestT134BreakGlassIssuesDirectlyWithTwoPersonPolicyAndReplays(t *testing.T) {
	decision := t134AllowedDecision(2)
	decision.ApproverDeviceUUID = ""
	h := newT134Harness(t, decision)
	base := h.base
	entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))

	body := h.certBody(entID, 21600, t133Target)
	const key = "t134-happy-replay-0001"
	code, payload, _ := h.postCertificate(body, key)
	if code != http.StatusAccepted {
		t.Fatalf("create certificate status = %d: %s", code, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}
	code, payload = h.getStatus(t, string(receipt.RequestID))
	if code != http.StatusOK {
		t.Fatalf("get status = %d: %s", code, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != contract.RequestStatusIssued || status.Revision != 2 {
		t.Fatalf("status/revision = %s/%d, want ISSUED/2", status.Status, status.Revision)
	}
	if status.Certificate == nil {
		t.Fatal("issued response has no certificate")
	}
	cert := status.Certificate
	if cert.CertificatePurpose != contract.CertificatePurposeBreakGlassCache ||
		string(cert.BreakGlassEntitlementID) != entID {
		t.Fatalf("certificate purpose/entitlement = %s/%s, want BREAK_GLASS_CACHE/%s",
			cert.CertificatePurpose, cert.BreakGlassEntitlementID, entID)
	}
	if !cert.ValidAfter.Equal(base.Add(-30 * time.Second)) {
		t.Fatalf("valid_after = %s, want %s", cert.ValidAfter, base.Add(-30*time.Second))
	}
	if !cert.ValidBefore.Equal(base.Add(21600 * time.Second)) {
		t.Fatalf("valid_before = %s, want %s", cert.ValidBefore, base.Add(21600*time.Second))
	}

	if decisions, err := h.store.ListApprovals(context.Background(), string(receipt.RequestID)); err != nil || len(decisions) != 0 {
		t.Fatalf("approval rows = %d, err=%v; want none", len(decisions), err)
	}
	stored, err := h.store.GetRequest(context.Background(), string(receipt.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if !stored.EntitlementApproved || stored.RequiredApprovals != 0 || stored.AutoSignAuthorized ||
		stored.LocalGrantID != "" || stored.LocalGrantFailure != "" || stored.LocalGrantVerified {
		t.Fatalf("stored request defaults wrong: %+v", stored)
	}
	if stored.PolicyID != "t134-policy" || stored.PolicyDecision != "ALLOW" || stored.EffectiveTTLSeconds != 21600 ||
		len(stored.PolicyReasons) == 0 {
		t.Fatalf("stored policy/ttl wrong: id=%q decision=%q ttl=%d reasons=%v",
			stored.PolicyID, stored.PolicyDecision, stored.EffectiveTTLSeconds, stored.PolicyReasons)
	}
	assertT134NoGrantOrApprovalAudit(t, h.store.Events(), 21600, "t134-policy")

	entries := h.store.BreakGlassCacheEntries()
	if len(entries) != 1 {
		t.Fatalf("cache entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if !domain.IsUUID(entry.ID) || entry.EntitlementID != entID || entry.DeviceUUID != t133Device ||
		entry.RequestID != string(receipt.RequestID) || entry.Serial != cert.Serial ||
		entry.CAKeyID != cert.CAKeyID || !entry.ExpiresAt.Equal(cert.ValidBefore) || entry.ClearedAt != nil {
		t.Fatalf("unexpected cache entry: %+v", entry)
	}
	if h.issuer.callCount() != 1 {
		t.Fatalf("issuer calls = %d, want 1", h.issuer.callCount())
	}

	// Idempotent replay must not reissue, add cache rows or emit new events.
	code, payload, _ = h.postCertificate(body, key)
	if code != http.StatusAccepted {
		t.Fatalf("replay status = %d: %s", code, payload)
	}
	code, payload = h.getStatus(t, string(receipt.RequestID))
	if code != http.StatusOK {
		t.Fatalf("status after replay = %d: %s", code, payload)
	}
	var replayedStatus contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &replayedStatus); err != nil {
		t.Fatal(err)
	}
	if replayedStatus.Status != contract.RequestStatusIssued || replayedStatus.Revision != 2 ||
		replayedStatus.Certificate == nil || replayedStatus.Certificate.Serial != cert.Serial {
		t.Fatalf("replayed status changed: %+v", replayedStatus)
	}
	if h.issuer.callCount() != 1 || len(h.store.Events()) != 2 || len(h.store.BreakGlassCacheEntries()) != 1 {
		t.Fatalf("replay side effects: calls=%d events=%d cache=%d",
			h.issuer.callCount(), len(h.store.Events()), len(h.store.BreakGlassCacheEntries()))
	}
}

func TestT134BreakGlassApprovalBypassAndLocalGrantIgnored(t *testing.T) {
	for _, required := range []int{0, 1, 2} {
		for _, grantCase := range []string{"none", "invalid", "valid"} {
			t.Run(fmt.Sprintf("required-%d-grant-%s", required, grantCase), func(t *testing.T) {
				decision := t134AllowedDecision(required)
				// Even contradictory single-device settings must not block cache certs.
				if required != 1 {
					decision.SingleDeviceMode = true
				}
				decision.ApproverDeviceUUID = ""
				h := newT134Harness(t, decision)
				base := h.base
				entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))

				body := h.certBody(entID, 3600, t133Target)
				switch grantCase {
				case "invalid":
					grant := h.validGrant()
					grant.TargetUUID = contract.UUID(t133Target2)
					body.LocalGrant = grant
				case "valid":
					body.LocalGrant = h.validGrant()
				}
				code, payload, _ := h.postCertificate(body, t134Key("bypass"))
				if code != http.StatusAccepted {
					t.Fatalf("create status = %d: %s", code, payload)
				}
				var receipt contract.RequestReceipt
				if err := json.Unmarshal(payload, &receipt); err != nil {
					t.Fatal(err)
				}
				code, payload = h.getStatus(t, string(receipt.RequestID))
				if code != http.StatusOK {
					t.Fatalf("status = %d: %s", code, payload)
				}
				var status contract.CertificateStatusResponse
				if err := json.Unmarshal(payload, &status); err != nil {
					t.Fatal(err)
				}
				if status.Status != contract.RequestStatusIssued || status.Certificate == nil ||
					string(status.Certificate.BreakGlassEntitlementID) != entID {
					t.Fatalf("unexpected issued status: %+v", status)
				}
				if decisions, _ := h.store.ListApprovals(context.Background(), string(receipt.RequestID)); len(decisions) != 0 {
					t.Fatalf("approval rows = %d, want none", len(decisions))
				}
				stored, err := h.store.GetRequest(context.Background(), string(receipt.RequestID))
				if err != nil {
					t.Fatal(err)
				}
				if stored.AutoSignAuthorized || stored.LocalGrantID != "" || stored.LocalGrantFailure != "" ||
					stored.LocalGrantVerified || stored.RequiredApprovals != 0 {
					t.Fatalf("grant/auto-sign leaked into request: %+v", stored)
				}
				input := h.policy.lastInput()
				if input.LocalGrantPresented || input.LocalGrantValid {
					t.Fatalf("LocalGrant was passed to policy for BreakGlass: presented=%v valid=%v",
						input.LocalGrantPresented, input.LocalGrantValid)
				}
				assertT134NoGrantOrApprovalAudit(t, h.store.Events(), 3600, "t134-policy")
				if len(h.store.BreakGlassCacheEntries()) != 1 {
					t.Fatalf("cache entries = %d, want 1", len(h.store.BreakGlassCacheEntries()))
				}
			})
		}
	}
}

func TestT134BreakGlassValidationErrorsAndPrecedence(t *testing.T) {
	h := newT134Harness(t, t134AllowedDecision(2))
	base := h.base
	activeTarget := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))
	scheduled := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(time.Hour), base.Add(2*time.Hour))
	expired := h.createEntitlement(t, tlsSubject, t133Target, 300, base.Add(-2*time.Hour), base.Add(-time.Hour))
	revoked := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))
	h.revokeEntitlement(t, revoked, "no longer needed")
	revokedExpired := h.createEntitlement(t, tlsSubject, t133Target, 300, base.Add(-3*time.Hour), base.Add(-time.Hour))
	h.revokeEntitlement(t, revokedExpired, "revoked after expiry")
	wrongSubject := h.createEntitlement(t, t133OtherSub, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))
	wrongTarget := h.createEntitlement(t, tlsSubject, t133Target2, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))
	wrongSubjectAndTarget := h.createEntitlement(t, t133OtherSub, t133Target2, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))

	expectProblem := func(name string, body contract.CertificateRequest, wantStatus int, wantCode string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			code, payload, _ := h.postCertificate(body, t134Key("err"))
			if code != wantStatus {
				t.Fatalf("status = %d, want %d: %s", code, wantStatus, payload)
			}
			requireProblemCode(t, payload, wantCode)
		})
	}

	t.Run("missing break_glass_entitlement_id is 400", func(t *testing.T) {
		body := h.certBody(activeTarget, 300, t133Target)
		body.BreakGlassEntitlementID = ""
		code, payload, _ := h.postCertificate(body, t134Key("missing"))
		if code != http.StatusBadRequest {
			t.Fatalf("missing status = %d: %s", code, payload)
		}
		requireProblemCode(t, payload, "VALIDATION_FAILED")

		rawMap := map[string]any{}
		encoded, _ := json.Marshal(body)
		_ = json.Unmarshal(encoded, &rawMap)
		rawMap["break_glass_entitlement_id"] = ""
		raw, _ := json.Marshal(rawMap)
		code, payload, _ = t133Do(h.client, http.MethodPost, h.server.URL+"/v1/certificates",
			h.enrolled.DeviceToken, raw, t134Key("empty"))
		if code != http.StatusBadRequest {
			t.Fatalf("empty status = %d: %s", code, payload)
		}
		requireProblemCode(t, payload, "VALIDATION_FAILED")
	})

	expectProblem("malformed entitlement id", func() contract.CertificateRequest {
		body := h.certBody(activeTarget, 300, t133Target)
		body.BreakGlassEntitlementID = "bad id!"
		return body
	}(), http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID")

	expectProblem("unknown entitlement id", func() contract.CertificateRequest {
		body := h.certBody("00000000-0000-4000-8000-000000000999", 300, t133Target)
		return body
	}(), http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID")

	expectProblem("scheduled entitlement", h.certBody(scheduled, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID")
	expectProblem("expired entitlement", h.certBody(expired, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_EXPIRED")
	expectProblem("revoked entitlement", h.certBody(revoked, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_REVOKED")
	expectProblem("revoked wins over expired", h.certBody(revokedExpired, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_REVOKED")
	expectProblem("subject mismatch", h.certBody(wrongSubject, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID")
	expectProblem("subject mismatch precedes target mismatch", h.certBody(wrongSubjectAndTarget, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID")
	expectProblem("target not allowed", h.certBody(wrongTarget, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_TARGET_NOT_ALLOWED")
	expectProblem("expired precedes subject/target", h.certBody(expired, 300, t133Target),
		http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_EXPIRED")
	expectProblem("requested ttl below schema minimum", h.certBody(activeTarget, 299, t133Target),
		http.StatusUnprocessableEntity, "TTL_OUT_OF_POLICY")

	if h.issuer.callCount() != 0 {
		t.Fatalf("rejected requests called issuer %d times", h.issuer.callCount())
	}
	if len(h.store.BreakGlassCacheEntries()) != 0 {
		t.Fatalf("rejected requests wrote cache entries: %+v", h.store.BreakGlassCacheEntries())
	}

	t.Run("uppercase canonical UUID entitlement and target match", func(t *testing.T) {
		body := h.certBody(strings.ToUpper(activeTarget), 300, strings.ToUpper(t133Target))
		code, payload, _ := h.postCertificate(body, t134Key("upper"))
		if code != http.StatusAccepted {
			t.Fatalf("uppercase create status = %d: %s", code, payload)
		}
		var receipt contract.RequestReceipt
		if err := json.Unmarshal(payload, &receipt); err != nil {
			t.Fatal(err)
		}
		code, payload = h.getStatus(t, string(receipt.RequestID))
		if code != http.StatusOK {
			t.Fatalf("uppercase status = %d: %s", code, payload)
		}
		var status contract.CertificateStatusResponse
		if err := json.Unmarshal(payload, &status); err != nil {
			t.Fatal(err)
		}
		if status.Status != contract.RequestStatusIssued || status.Certificate == nil ||
			string(status.Certificate.BreakGlassEntitlementID) != activeTarget {
			t.Fatalf("uppercase entitlement did not canonicalize: %+v", status)
		}
	})
}

func TestT134BreakGlassPolicyFailClosed(t *testing.T) {
	h := newT134Harness(t, t134AllowedDecision(2))
	base := h.base
	entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))

	cases := []struct {
		name       string
		decision   policy.Decision
		err        error
		wantStatus int
		wantCode   string
		wantDetail string
	}{
		{
			name:       "policy denied allow=false",
			decision:   policy.Denied("t134-policy", policy.ReasonBreakGlassNotAllowed),
			wantStatus: http.StatusForbidden,
			wantCode:   "FORBIDDEN",
			wantDetail: policy.ReasonBreakGlassNotAllowed,
		},
		{
			name: "allow without break_glass_allowed fails closed",
			decision: policy.Decision{
				Effect:            policy.EffectAllow,
				PolicyID:          "t134-policy",
				Reasons:           []string{"TARGET_GROUP_MATCHED:prod"},
				TTLCap:            86400 * time.Second,
				RequiredApprovals: 2,
				BreakGlassAllowed: false,
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "FORBIDDEN",
			wantDetail: policy.ReasonBreakGlassNotAllowed,
		},
		{
			name:       "provider error fails closed",
			decision:   policy.Denied("t134-policy", policy.ReasonProviderUnavailable),
			err:        fmt.Errorf("%w: unavailable", policy.ErrProviderError),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "SERVICE_UNAVAILABLE",
			wantDetail: "policy provider unavailable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.policy.set(tc.decision, tc.err)
			code, payload, _ := h.postCertificate(h.certBody(entID, 300, t133Target), t134Key("policy-deny"))
			if code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", code, tc.wantStatus, payload)
			}
			requireProblemCode(t, payload, tc.wantCode)
			if !strings.Contains(string(payload), tc.wantDetail) {
				t.Fatalf("problem detail = %s, want %q", payload, tc.wantDetail)
			}
		})
	}
	if h.issuer.callCount() != 0 || len(h.store.BreakGlassCacheEntries()) != 0 {
		t.Fatalf("fail-closed denial issued/cached: calls=%d cache=%d",
			h.issuer.callCount(), len(h.store.BreakGlassCacheEntries()))
	}
}

func TestT134BreakGlassTTLAndWindowClipping(t *testing.T) {
	type tc struct {
		name         string
		policyCap    time.Duration
		entTTL       int
		notAfter     time.Time
		requested    int
		wantStatus   int
		wantCode     string
		wantTTL      int
		wantValidEnd time.Time
	}
	base := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	cases := []tc{
		{
			name: "policy cap tightens", policyCap: 3600 * time.Second, entTTL: 86400,
			notAfter: base.Add(24 * time.Hour), requested: 21600,
			wantStatus: http.StatusAccepted, wantTTL: 3600, wantValidEnd: base.Add(3600 * time.Second),
		},
		{
			name: "entitlement ttl tightens", policyCap: 86400 * time.Second, entTTL: 3600,
			notAfter: base.Add(24 * time.Hour), requested: 21600,
			wantStatus: http.StatusAccepted, wantTTL: 3600, wantValidEnd: base.Add(3600 * time.Second),
		},
		{
			name: "remaining window tightens", policyCap: 86400 * time.Second, entTTL: 86400,
			notAfter: base.Add(7200 * time.Second), requested: 21600,
			wantStatus: http.StatusAccepted, wantTTL: 7200, wantValidEnd: base.Add(7200 * time.Second),
		},
		{
			name: "remaining exactly 300 allowed", policyCap: 86400 * time.Second, entTTL: 300,
			notAfter: base.Add(300 * time.Second), requested: 300,
			wantStatus: http.StatusAccepted, wantTTL: 300, wantValidEnd: base.Add(300 * time.Second),
		},
		{
			name: "remaining 299 rejected", policyCap: 86400 * time.Second, entTTL: 300,
			notAfter: base.Add(299 * time.Second), requested: 300,
			wantStatus: http.StatusUnprocessableEntity, wantCode: "BREAK_GLASS_ENTITLEMENT_INVALID",
		},
		{
			name: "now equals not_after is expired", policyCap: 86400 * time.Second, entTTL: 300,
			notAfter: base, requested: 300,
			wantStatus: http.StatusUnprocessableEntity, wantCode: "BREAK_GLASS_ENTITLEMENT_EXPIRED",
		},
		{
			name: "policy cap below 300 rejected", policyCap: 299 * time.Second, entTTL: 86400,
			notAfter: base.Add(24 * time.Hour), requested: 300,
			wantStatus: http.StatusUnprocessableEntity, wantCode: "BREAK_GLASS_ENTITLEMENT_INVALID",
		},
	}
	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			decision := t134AllowedDecision(2)
			decision.TTLCap = candidate.policyCap
			h := newT134Harness(t, decision)
			h.testClock.Set(base)
			h.base = base
			notBefore := base.Add(-time.Hour)
			if !candidate.notAfter.After(notBefore) {
				notBefore = candidate.notAfter.Add(-time.Hour)
			}
			entID := h.createEntitlement(t, tlsSubject, t133Target, candidate.entTTL, notBefore, candidate.notAfter)
			code, payload, _ := h.postCertificate(h.certBody(entID, candidate.requested, t133Target), t134Key("ttl"))
			if code != candidate.wantStatus {
				t.Fatalf("status = %d, want %d: %s", code, candidate.wantStatus, payload)
			}
			if code != http.StatusAccepted {
				requireProblemCode(t, payload, candidate.wantCode)
				if h.issuer.callCount() != 0 || len(h.store.BreakGlassCacheEntries()) != 0 {
					t.Fatalf("rejected request issued/cached: calls=%d cache=%d",
						h.issuer.callCount(), len(h.store.BreakGlassCacheEntries()))
				}
				return
			}
			var receipt contract.RequestReceipt
			if err := json.Unmarshal(payload, &receipt); err != nil {
				t.Fatal(err)
			}
			code, payload = h.getStatus(t, string(receipt.RequestID))
			if code != http.StatusOK {
				t.Fatalf("status poll = %d: %s", code, payload)
			}
			var status contract.CertificateStatusResponse
			if err := json.Unmarshal(payload, &status); err != nil {
				t.Fatal(err)
			}
			if status.Status != contract.RequestStatusIssued || status.Certificate == nil {
				t.Fatalf("expected ISSUED certificate: %+v", status)
			}
			cert := status.Certificate
			if !cert.ValidBefore.Equal(candidate.wantValidEnd) {
				t.Fatalf("valid_before = %s, want %s", cert.ValidBefore, candidate.wantValidEnd)
			}
			if cert.ValidBefore.After(candidate.notAfter) {
				t.Fatalf("valid_before %s exceeds entitlement not_after %s", cert.ValidBefore, candidate.notAfter)
			}
			if !cert.ValidAfter.Equal(base.Add(-30 * time.Second)) {
				t.Fatalf("valid_after = %s, want %s", cert.ValidAfter, base.Add(-30*time.Second))
			}
			entries := h.store.BreakGlassCacheEntries()
			if len(entries) != 1 || !entries[0].ExpiresAt.Equal(cert.ValidBefore) {
				t.Fatalf("cache expiry does not equal valid_before: %+v vs %s", entries, cert.ValidBefore)
			}
		})
	}
}

func TestT134BreakGlassCreateReplayPrecedesEntitlementRevocationAndExpiry(t *testing.T) {
	t.Run("replay after entitlement revoke returns stored result", func(t *testing.T) {
		h := newT134Harness(t, t134AllowedDecision(2))
		base := h.base
		entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))
		body := h.certBody(entID, 3600, t133Target)
		const key = "t134-replay-revoked-0001"
		code, payload, _ := h.postCertificate(body, key)
		if code != http.StatusAccepted {
			t.Fatalf("first create status = %d: %s", code, payload)
		}
		var first contract.RequestReceipt
		if err := json.Unmarshal(payload, &first); err != nil {
			t.Fatal(err)
		}
		code, payload = h.getStatus(t, string(first.RequestID))
		if code != http.StatusOK {
			t.Fatalf("status = %d: %s", code, payload)
		}
		var status contract.CertificateStatusResponse
		if err := json.Unmarshal(payload, &status); err != nil {
			t.Fatal(err)
		}
		if status.Status != contract.RequestStatusIssued || status.Certificate == nil {
			t.Fatalf("first issuance failed: %+v", status)
		}
		if h.issuer.callCount() != 1 {
			t.Fatalf("issuer calls = %d, want 1", h.issuer.callCount())
		}
		h.revokeEntitlement(t, entID, "Primary CA restored")
		eventsBefore := len(h.store.Events())
		cacheBefore := len(h.store.BreakGlassCacheEntries())
		code, payload, _ = h.postCertificate(body, key)
		if code != http.StatusAccepted {
			t.Fatalf("replay after entitlement revoke status = %d, want 202: %s", code, payload)
		}
		var replayed contract.RequestReceipt
		if err := json.Unmarshal(payload, &replayed); err != nil {
			t.Fatal(err)
		}
		if replayed.RequestID != first.RequestID || replayed.Status != "PENDING" {
			t.Fatalf("replay receipt = %+v, want stored request %s", replayed, first.RequestID)
		}
		if h.issuer.callCount() != 1 || len(h.store.Events()) != eventsBefore ||
			len(h.store.BreakGlassCacheEntries()) != cacheBefore {
			t.Fatalf("replay after revoke caused side effects: calls=%d events=%d cache=%d",
				h.issuer.callCount(), len(h.store.Events()), len(h.store.BreakGlassCacheEntries()))
		}
		diff := body
		diff.TTLSeconds = 300
		code, payload, _ = h.postCertificate(diff, key)
		if code != http.StatusConflict {
			t.Fatalf("same key different body after revoke status = %d: %s", code, payload)
		}
		requireProblemCode(t, payload, "IDEMPOTENCY_CONFLICT")
		invalidDiff := body
		invalidDiff.BreakGlassEntitlementID = ""
		code, payload, _ = h.postCertificate(invalidDiff, key)
		if code != http.StatusConflict {
			t.Fatalf("same key invalid different body after revoke status = %d: %s", code, payload)
		}
		requireProblemCode(t, payload, "IDEMPOTENCY_CONFLICT")
	})

	t.Run("replay after entitlement expiry returns stored result", func(t *testing.T) {
		h := newT134Harness(t, t134AllowedDecision(2))
		base := h.base
		entID := h.createEntitlement(t, tlsSubject, t133Target, 3600, base.Add(-time.Hour), base.Add(3600*time.Second))
		body := h.certBody(entID, 300, t133Target)
		const key = "t134-replay-expired-0001"
		code, payload, _ := h.postCertificate(body, key)
		if code != http.StatusAccepted {
			t.Fatalf("first create status = %d: %s", code, payload)
		}
		var first contract.RequestReceipt
		if err := json.Unmarshal(payload, &first); err != nil {
			t.Fatal(err)
		}
		if h.issuer.callCount() != 1 {
			t.Fatalf("issuer calls = %d, want 1", h.issuer.callCount())
		}
		h.testClock.Set(base.Add(3600 * time.Second))
		code, payload, _ = h.postCertificate(body, key)
		if code != http.StatusAccepted {
			t.Fatalf("replay after entitlement expiry status = %d, want 202: %s", code, payload)
		}
		var replayed contract.RequestReceipt
		if err := json.Unmarshal(payload, &replayed); err != nil {
			t.Fatal(err)
		}
		if replayed.RequestID != first.RequestID {
			t.Fatalf("replay request id = %s, want %s", replayed.RequestID, first.RequestID)
		}
		if h.issuer.callCount() != 1 || len(h.store.BreakGlassCacheEntries()) != 1 {
			t.Fatalf("replay after expiry reissued: calls=%d cache=%d",
				h.issuer.callCount(), len(h.store.BreakGlassCacheEntries()))
		}
		diff := body
		diff.Audit.TargetUUID = contract.UUID(t133Target2)
		code, payload, _ = h.postCertificate(diff, key)
		if code != http.StatusConflict {
			t.Fatalf("same key different body after expiry status = %d: %s", code, payload)
		}
		requireProblemCode(t, payload, "IDEMPOTENCY_CONFLICT")
	})
}

func TestT134BreakGlassSignerClockCrossingWindowBoundaryFailsClosed(t *testing.T) {
	base := time.Date(2026, 12, 16, 6, 0, 0, 900_000_000, time.UTC)
	t.Run("signer clock crosses second and exceeds entitlement window", func(t *testing.T) {
		issuerNow := base.Add(200 * time.Millisecond)
		h := newT134Harness(t, t134AllowedDecision(2), func() time.Time { return issuerNow })
		h.testClock.Set(base)
		h.base = base
		entID := h.createEntitlement(t, tlsSubject, t133Target, 300, base.Add(-time.Hour), base.Add(300*time.Second))
		code, payload, _ := h.postCertificate(h.certBody(entID, 300, t133Target), t134Key("clock-cross"))
		if code != http.StatusAccepted {
			t.Fatalf("create status = %d: %s", code, payload)
		}
		var receipt contract.RequestReceipt
		if err := json.Unmarshal(payload, &receipt); err != nil {
			t.Fatal(err)
		}
		code, payload = h.getStatus(t, string(receipt.RequestID))
		if code != http.StatusOK {
			t.Fatalf("status = %d: %s", code, payload)
		}
		var status contract.CertificateStatusResponse
		if err := json.Unmarshal(payload, &status); err != nil {
			t.Fatal(err)
		}
		if status.Status != contract.RequestStatusFailed || status.Revision != 2 || status.Certificate != nil {
			t.Fatalf("crossing clock status = %+v, want FAILED/2 with no certificate", status)
		}
		if status.Failure == nil || status.Failure.Code != "INTERNAL_ERROR" || status.Failure.Retryable ||
			status.Failure.Message != domain.ErrBreakGlassAuthorizationChanged.Error() {
			t.Fatalf("failure = %+v, want sanitized non-retryable INTERNAL_ERROR", status.Failure)
		}
		stored, err := h.store.GetRequest(context.Background(), string(receipt.RequestID))
		if err != nil {
			t.Fatal(err)
		}
		if stored.Status != domain.StatusFailed || len(stored.Certificate) != 0 {
			t.Fatalf("stored request leaked certificate or status: %s/%d cert=%s", stored.Status, stored.Revision, stored.Certificate)
		}
		if entries := h.store.BreakGlassCacheEntries(); len(entries) != 0 {
			t.Fatalf("failed issuance wrote cache entries: %+v", entries)
		}
		var issuedEvents, failedEvents int
		for _, event := range h.store.Events() {
			switch event.EventType {
			case audit.EventTypeCertificateIssued:
				issuedEvents++
			case audit.EventTypeIssuanceFailed:
				failedEvents++
			}
		}
		if issuedEvents != 0 || failedEvents != 1 {
			t.Fatalf("audit certificate_issued=%d issuance_failed=%d, want 0/1", issuedEvents, failedEvents)
		}
		if h.issuer.callCount() != 1 {
			t.Fatalf("issuer calls = %d, want 1", h.issuer.callCount())
		}
	})

	t.Run("remaining exactly 300 succeeds when final valid_before fits", func(t *testing.T) {
		issuerNow := base
		h := newT134Harness(t, t134AllowedDecision(2), func() time.Time { return issuerNow })
		h.testClock.Set(base)
		h.base = base
		notAfter := base.Add(300 * time.Second)
		entID := h.createEntitlement(t, tlsSubject, t133Target, 300, base.Add(-time.Hour), notAfter)
		_, status := h.issue(t, entID, 300, t134Key("clock-fit"))
		if status.Status != contract.RequestStatusIssued || status.Certificate == nil {
			t.Fatalf("boundary issuance failed: %+v", status)
		}
		wantValidBefore := base.UTC().Truncate(time.Second).Add(300 * time.Second)
		if !status.Certificate.ValidBefore.Equal(wantValidBefore) || status.Certificate.ValidBefore.After(notAfter) {
			t.Fatalf("valid_before = %s, want %s <= not_after %s",
				status.Certificate.ValidBefore, wantValidBefore, notAfter)
		}
		entries := h.store.BreakGlassCacheEntries()
		if len(entries) != 1 || !entries[0].ExpiresAt.Equal(status.Certificate.ValidBefore) {
			t.Fatalf("cache entry mismatch: %+v", entries)
		}
	})
}

func TestT134EntitlementRevokeQueuesUnexpiredCertificatesAndStopsRenewal(t *testing.T) {
	h := newT134Harness(t, t134AllowedDecision(2))
	base := h.base
	entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))

	_, first := h.issue(t, entID, 600, t134Key("revoke-first"))
	if first.Status != contract.RequestStatusIssued || first.Certificate == nil {
		t.Fatalf("first issuance failed: %+v", first)
	}
	firstSerial := first.Certificate.Serial

	h.testClock.Set(base.Add(700 * time.Second))
	_, second := h.issue(t, entID, 3600, t134Key("revoke-second"))
	if second.Status != contract.RequestStatusIssued || second.Certificate == nil {
		t.Fatalf("second issuance failed: %+v", second)
	}
	secondSerial := second.Certificate.Serial
	if !second.Certificate.ValidBefore.Equal(base.Add(700*time.Second + 3600*time.Second)) {
		t.Fatalf("second valid_before = %s", second.Certificate.ValidBefore)
	}

	revoked := h.revokeEntitlement(t, entID, "Primary CA restored")
	if revoked.RevokedCacheCertificates != 1 {
		t.Fatalf("revoked_cache_certificates = %d, want 1 (only unexpired second cert)", revoked.RevokedCacheCertificates)
	}
	pending := h.store.PendingRevocations()
	if len(pending) != 1 || pending[0].Serial != secondSerial {
		t.Fatalf("pending revocations = %+v, want only serial %s (not expired %s)", pending, secondSerial, firstSerial)
	}
	for _, entry := range h.store.BreakGlassCacheEntries() {
		if entry.ClearedAt == nil || entry.ClearReason != "Primary CA restored" {
			t.Fatalf("cache row not cleared: %+v", entry)
		}
	}
	var revokedEvents []audit.Event
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeCertificateRevoked {
			revokedEvents = append(revokedEvents, event)
		}
	}
	if len(revokedEvents) != 1 {
		t.Fatalf("CERTIFICATE_REVOKED events = %d, want 1", len(revokedEvents))
	}
	var revokedPayload map[string]any
	if err := json.Unmarshal(revokedEvents[0].Payload, &revokedPayload); err != nil {
		t.Fatal(err)
	}
	if revokedPayload["Certificate_Serial"] != secondSerial {
		t.Fatalf("revoked serial = %v, want %s", revokedPayload["Certificate_Serial"], secondSerial)
	}

	calls := h.issuer.callCount()
	cacheCount := len(h.store.BreakGlassCacheEntries())
	code, payload, _ := h.postCertificate(h.certBody(entID, 3600, t133Target), t134Key("renew-after-revoke"))
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("renewal after revoke status = %d: %s", code, payload)
	}
	requireProblemCode(t, payload, "BREAK_GLASS_ENTITLEMENT_REVOKED")
	if h.issuer.callCount() != calls || len(h.store.BreakGlassCacheEntries()) != cacheCount {
		t.Fatal("rejected renewal after revoke issued/cached a certificate")
	}
}

func TestT134EntitlementExpiryStopsRenewalWithoutEvictingCache(t *testing.T) {
	h := newT134Harness(t, t134AllowedDecision(2))
	base := h.base
	entID := h.createEntitlement(t, tlsSubject, t133Target, 3600, base.Add(-time.Hour), base.Add(3600*time.Second))

	_, initial := h.issue(t, entID, 3600, t134Key("expiry-initial"))
	if initial.Status != contract.RequestStatusIssued || initial.Certificate == nil {
		t.Fatalf("initial issuance failed: %+v", initial)
	}
	if !initial.Certificate.ValidBefore.Equal(base.Add(3600 * time.Second)) {
		t.Fatalf("initial valid_before = %s, want entitlement not_after", initial.Certificate.ValidBefore)
	}
	if len(h.store.BreakGlassCacheEntries()) != 1 {
		t.Fatalf("cache entries = %d, want 1", len(h.store.BreakGlassCacheEntries()))
	}

	h.testClock.Set(base.Add(3600 * time.Second))
	code, payload, _ := h.postCertificate(h.certBody(entID, 300, t133Target), t134Key("expiry-renew"))
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("renewal after expiry status = %d: %s", code, payload)
	}
	requireProblemCode(t, payload, "BREAK_GLASS_ENTITLEMENT_EXPIRED")
	if h.issuer.callCount() != 1 || len(h.store.BreakGlassCacheEntries()) != 1 {
		t.Fatalf("expired renewal issued: calls=%d cache=%d", h.issuer.callCount(), len(h.store.BreakGlassCacheEntries()))
	}
	entry := h.store.BreakGlassCacheEntries()[0]
	if entry.ClearedAt != nil {
		t.Fatalf("entitlement expiry evicted existing cache entry: %+v", entry)
	}
}

func TestT134DeviceRevokeClearsIssuedBreakGlassCache(t *testing.T) {
	h := newT134Harness(t, t134AllowedDecision(2))
	base := h.base
	entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))

	_, first := h.issue(t, entID, 300, t134Key("devrevoke-first"))
	if first.Status != contract.RequestStatusIssued || first.Certificate == nil {
		t.Fatalf("first issuance failed: %+v", first)
	}
	h.testClock.Set(base.Add(400 * time.Second))
	_, second := h.issue(t, entID, 3600, t134Key("devrevoke-second"))
	if second.Status != contract.RequestStatusIssued || second.Certificate == nil {
		t.Fatalf("second issuance failed: %+v", second)
	}
	if len(h.store.BreakGlassCacheEntries()) != 2 {
		t.Fatalf("cache entries = %d, want 2", len(h.store.BreakGlassCacheEntries()))
	}

	raw, _ := json.Marshal(contract.DeviceRevocationRequest{Reason: "device stolen"})
	code, payload, _ := t133Do(h.client, http.MethodPost,
		h.server.URL+"/v1/devices/"+t133Device+"/revoke",
		h.adminTok, raw, t134Key("dev-revoke"))
	if code != http.StatusAccepted {
		t.Fatalf("device revoke status = %d: %s", code, payload)
	}
	var result contract.DeviceRevocationResponse
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	if result.CertificatesRevoked != 1 || !result.KRLVersionPending {
		t.Fatalf("device revoke result = %+v, want 1 newly queued unexpired cert", result)
	}
	pending := h.store.PendingRevocations()
	if len(pending) != 1 || pending[0].Serial != second.Certificate.Serial {
		t.Fatalf("pending revocations = %+v, want only unexpired %s", pending, second.Certificate.Serial)
	}
	for _, entry := range h.store.BreakGlassCacheEntries() {
		if entry.ClearedAt == nil || entry.ClearReason != "device stolen" {
			t.Fatalf("cache row not cleared by device revoke: %+v", entry)
		}
		if entry.Serial == first.Certificate.Serial && entry.ClearedAt != nil {
			// Expired row is cleared but not queued; verified via pending above.
		}
	}
}

func TestT134BreakGlassAuthRequiresTokenAndMTLS(t *testing.T) {
	h := newT134Harness(t, t134AllowedDecision(2))
	base := h.base
	entID := h.createEntitlement(t, tlsSubject, t133Target, 86400, base.Add(-time.Hour), base.Add(24*time.Hour))
	body := h.certBody(entID, 300, t133Target)
	raw, _ := json.Marshal(body)

	code, payload, _ := t133Do(h.client, http.MethodPost, h.server.URL+"/v1/certificates", "", raw, t134Key("auth-notoken"))
	if code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d: %s", code, payload)
	}
	requireProblemCode(t, payload, "UNAUTHENTICATED")

	code, payload, _ = t133Do(h.server.Client(), http.MethodPost, h.server.URL+"/v1/certificates", h.enrolled.DeviceToken, raw, t134Key("auth-nomtls"))
	if code != http.StatusUnauthorized {
		t.Fatalf("missing mTLS status = %d: %s", code, payload)
	}
	requireProblemCode(t, payload, "UNAUTHENTICATED")

	code, payload, _ = t133Do(h.client, http.MethodPost, h.server.URL+"/v1/certificates", "bad-token", raw, t134Key("auth-badtoken"))
	if code != http.StatusUnauthorized {
		t.Fatalf("invalid token status = %d: %s", code, payload)
	}
	requireProblemCode(t, payload, "UNAUTHENTICATED")
}
