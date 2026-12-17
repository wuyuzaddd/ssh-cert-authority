package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T51: audit fallbacks for rows persisted before T46. A legacy PENDING row may
// have no stored fingerprint, so issuance derives it from the stored public
// key; approval events must project the contract Decision_Reason while routing
// denials stay without it. All assertions run through the real outbox and
// audit.ProjectEvent so the frozen schema stays the source of truth.

const t51LegacyPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host"

// The SHA-256 of t51LegacyPublicKey. Independent literal so the test cannot
// pass by recomputing the same expression as the implementation.
const t51LegacyFingerprint = "SHA256:gGWe+ugBUyRmSYStluJJjh4U8b18sl3I5VaYtGVi4vQ"

func t51LegacyRequest(publicKey string) *domain.Request {
	return &domain.Request{
		RequestedTTLSeconds: 300,
		CertificatePurpose:  domain.PurposeStandard,
		Principals:          []string{"alice"},
		PublicKey:           publicKey,
		Audit:               revokedRequestFixture(initiatorUUIDT46, subjectUUIDT46).Audit,
		RequiredApprovals:   0,
		AutoSignAuthorized:  true,
	}
}

func t51LegacyCertificate(requestID string, now time.Time) []byte {
	return []byte(`{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAA",` +
		`"ca_key_id":"ca-t51","serial":"5100","key_id":"sshca:` + requestID + `",` +
		`"valid_after":"` + now.Format(time.RFC3339Nano) + `",` +
		`"valid_before":"` + now.Add(5*time.Minute).Format(time.RFC3339Nano) + `"}`)
}

// TestCertificateIssuedAuditDerivesLegacyFingerprint pins the fallback: an old
// PENDING row with an empty fingerprint still projects a schema-valid
// CERTIFICATE_ISSUED event because the fingerprint is derived from PublicKey.
func TestCertificateIssuedAuditDerivesLegacyFingerprint(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	store := memory.New()
	if err := store.CreateDevice(ctx, &domain.Device{
		UUID:            initiatorUUIDT46,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     subjectUUIDT46,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewService(store, domain.DefaultConfig()).WithClock(func() time.Time { return now })

	req := t51LegacyRequest(t51LegacyPublicKey)
	created, _, err := svc.CreateRequest(ctx, req, "t51-legacy-create", "t51-legacy-hash")
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	if created.PublicKeyFingerprintSHA256 != "" {
		t.Fatalf("fixture must model a legacy row without a fingerprint, got %q", created.PublicKeyFingerprintSHA256)
	}

	before := len(store.Events())
	if err := svc.MarkIssued(ctx, created.ID, created.Revision, t51LegacyCertificate(created.ID, now)); err != nil {
		t.Fatalf("mark issued: %v", err)
	}

	// The new field is projection-only: issuance still writes exactly one event.
	if got := len(store.Events()); got != before+1 {
		t.Fatalf("event count = %d, want %d", got, before+1)
	}
	events := t46EventsOfType(store.Events(), audit.EventTypeCertificateIssued)
	if len(events) != 1 {
		t.Fatalf("CERTIFICATE_ISSUED events = %d, want 1", len(events))
	}
	body := t46Payload(t, events[0])
	if body["PublicKey_Fingerprint_SHA256"] != t51LegacyFingerprint {
		t.Fatalf("PublicKey_Fingerprint_SHA256 = %v, want derived %s", body["PublicKey_Fingerprint_SHA256"], t51LegacyFingerprint)
	}
	assertProjectsToContract(t, events[0])

	issued, err := svc.GetRequest(ctx, created.ID)
	if err != nil {
		t.Fatalf("load issued request: %v", err)
	}
	if issued.Status != domain.StatusIssued || issued.Revision != created.Revision+1 {
		t.Fatalf("state = %s revision %d, want ISSUED revision %d", issued.Status, issued.Revision, created.Revision+1)
	}
}

// TestCertificateIssuedAuditFailsClosedOnUnparseableLegacyKey pins the other
// half of the fallback: when neither a fingerprint nor a parseable public key
// exists, issuance fails closed instead of emitting a schema-invalid audit
// event. The transaction rolls back, so state and event count stay unchanged.
func TestCertificateIssuedAuditFailsClosedOnUnparseableLegacyKey(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 12, 30, 0, 0, time.UTC)
	store := memory.New()
	if err := store.CreateDevice(ctx, &domain.Device{
		UUID:            initiatorUUIDT46,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     subjectUUIDT46,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatal(err)
	}
	svc := domain.NewService(store, domain.DefaultConfig()).WithClock(func() time.Time { return now })

	created, _, err := svc.CreateRequest(ctx, t51LegacyRequest("not-a-public-key"), "t51-bad-create", "t51-bad-hash")
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	before := len(store.Events())

	err = svc.MarkIssued(ctx, created.ID, created.Revision, t51LegacyCertificate(created.ID, now))
	if err == nil {
		t.Fatal("mark issued succeeded, want fail-closed error for unparseable public key")
	}
	if !strings.Contains(err.Error(), "public key") {
		t.Fatalf("error = %v, want a public key parse failure", err)
	}
	if got := len(store.Events()); got != before {
		t.Fatalf("event count = %d, want rollback to %d", got, before)
	}
	stored, err := svc.GetRequest(ctx, created.ID)
	if err != nil {
		t.Fatalf("load request: %v", err)
	}
	if stored.Status != domain.StatusApproved || stored.Revision != created.Revision {
		t.Fatalf("state = %s revision %d, want rollback to APPROVED revision %d", stored.Status, stored.Revision, created.Revision)
	}
}

// TestProjectedHumanApprovalDecisionReason covers a human APPROVE reason and a
// human DENY reason: both must reach the contract field Decision_Reason.
func TestProjectedHumanApprovalDecisionReason(t *testing.T) {
	t.Run("approve", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		requestID := string(receipt.RequestID)

		body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
		body.Reason = "change approved"
		resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "t51-approve-reason")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
		}

		events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalGranted)
		if len(events) != 1 {
			t.Fatalf("APPROVAL_GRANTED events = %d, want 1", len(events))
		}
		event := events[0]
		eventBody := t46Payload(t, event)
		if eventBody["Decision_Reason"] != "change approved" {
			t.Fatalf("Decision_Reason = %v, want the decision reason", eventBody["Decision_Reason"])
		}
		assertProjectsToContract(t, event)

		// Adding the projected field must not add events: REQUEST_RECEIVED,
		// APPROVAL_GRANTED and CERTIFICATE_ISSUED remain the only rows.
		if got := len(h.store.Events()); got != 3 {
			t.Fatalf("event count = %d, want 3", got)
		}
	})

	t.Run("deny", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		requestID := string(receipt.RequestID)

		body := h.signedDecision(s5Approver1, requestID, "DENY", receipt.Revision)
		resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "t51-deny-reason-1")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
		}

		events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalDenied)
		if len(events) != 1 {
			t.Fatalf("APPROVAL_DENIED events = %d, want 1", len(events))
		}
		event := events[0]
		eventBody := t46Payload(t, event)
		if eventBody["Decision_Reason"] != "not approved" {
			t.Fatalf("Decision_Reason = %v, want the deny reason", eventBody["Decision_Reason"])
		}
		assertProjectsToContract(t, event)

		if got := len(h.store.Events()); got != 2 {
			t.Fatalf("event count = %d, want 2", got)
		}
	})

	t.Run("empty reason omitted", func(t *testing.T) {
		h := newS5Harness(t, 1)
		receipt := h.create(s5Approver1)
		requestID := string(receipt.RequestID)

		body := h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision)
		if body.Reason != "" {
			t.Fatalf("fixture reason = %q, want empty", body.Reason)
		}
		resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "t51-empty-reason")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
		}

		events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalGranted)
		if len(events) != 1 {
			t.Fatalf("APPROVAL_GRANTED events = %d, want 1", len(events))
		}
		if _, present := t46Payload(t, events[0])["Decision_Reason"]; present {
			t.Fatal("Decision_Reason must be omitted when the decision reason is empty")
		}
		assertProjectsToContract(t, events[0])
	})
}

// TestProjectedAutoSignDecisionReason keeps the CA's own auto-sign reason on
// the projected APPROVAL_GRANTED event.
func TestProjectedAutoSignDecisionReason(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = true
	grant := h.signedLocalGrant(h.now, h.localGrant(h.now))

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBodyWithGrant(grant), map[string]string{"Idempotency-Key": "t51-auto-sign-0001"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}

	events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalGranted)
	if len(events) != 1 {
		t.Fatalf("APPROVAL_GRANTED events = %d, want 1", len(events))
	}
	event := events[0]
	eventBody := t46Payload(t, event)
	if eventBody["Decision_Reason"] != "AUTO_SIGN_AUTHORIZED" {
		t.Fatalf("Decision_Reason = %v, want AUTO_SIGN_AUTHORIZED", eventBody["Decision_Reason"])
	}
	assertProjectsToContract(t, event)
}

// TestProjectedRoutingDenialOmitsDecisionReason keeps the routing rejection
// distinct from an accepted decision: the schema forbids Decision_Reason on
// APPROVAL_ROUTING_DENIED even though T51 adds it to GRANTED/DENIED.
func TestProjectedRoutingDenialOmitsDecisionReason(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", receipt.Revision), "t51-routing-denial")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	events := routingDenialEvents(h.store.Events())
	if len(events) != 1 {
		t.Fatalf("APPROVAL_ROUTING_DENIED events = %d, want 1", len(events))
	}
	event := events[0]
	eventBody := t46Payload(t, event)
	if _, present := eventBody["Decision_Reason"]; present {
		t.Fatalf("Decision_Reason must not be set on APPROVAL_ROUTING_DENIED: %v", eventBody["Decision_Reason"])
	}
	assertProjectsToContract(t, event)

	// Routing denial leaves the request PENDING with no extra events.
	stored, err := h.store.GetRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("load request: %v", err)
	}
	if stored.Status != domain.StatusPending || stored.Revision != 0 {
		t.Fatalf("state = %s revision %d, want PENDING revision 0", stored.Status, stored.Revision)
	}
	if got := len(h.store.Events()); got != 2 {
		t.Fatalf("event count = %d, want 2 (request received + routing denial)", got)
	}
}
