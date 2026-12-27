package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T46: S4 issuance audit and S5 approval audit must carry every field the frozen
// audit-event schema requires. These cases drive the real HTTP/domain/store path
// and project the emitted outbox rows through audit.ProjectEvent, so the schema
// remains the only source of truth.

// TestProjectedCertificateIssuedMatchesContract covers real signing: a human
// approval issues a certificate and the CERTIFICATE_ISSUED outbox row must be
// forwardable as-is after projection.
func TestProjectedCertificateIssuedMatchesContract(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t46-issue-decision")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}

	events := t46EventsOfType(h.store.Events(), audit.EventTypeCertificateIssued)
	if len(events) != 1 {
		t.Fatalf("CERTIFICATE_ISSUED events = %d, want 1", len(events))
	}
	event := events[0]
	body := t46Payload(t, event)

	if body["Certificate_Serial"] != "1844674407370955161" {
		t.Fatalf("Certificate_Serial = %v, want the signer serial", body["Certificate_Serial"])
	}
	if body["Certificate_Key_ID"] != "sshca:"+requestID {
		t.Fatalf("Certificate_Key_ID = %v, want sshca:%s", body["Certificate_Key_ID"], requestID)
	}
	if body["CA_Key_ID"] != "ca-2026-01" {
		t.Fatalf("CA_Key_ID = %v, want ca-2026-01", body["CA_Key_ID"])
	}
	if got := t46Timestamp(t, body, "Certificate_Valid_After"); !got.Equal(time.Date(2026, 12, 9, 7, 59, 44, 0, time.UTC)) {
		t.Fatalf("Certificate_Valid_After = %s, want 2026-12-09T07:59:44Z", got)
	}
	if got := t46Timestamp(t, body, "Certificate_Valid_Before"); !got.Equal(time.Date(2026, 12, 9, 8, 5, 14, 0, time.UTC)) {
		t.Fatalf("Certificate_Valid_Before = %s, want 2026-12-09T08:05:14Z", got)
	}
	if body["Certificate_Purpose"] != string(domain.PurposeStandard) {
		t.Fatalf("Certificate_Purpose = %v, want STANDARD", body["Certificate_Purpose"])
	}
	if body["PublicKey_Algorithm"] != "ssh-ed25519" {
		t.Fatalf("PublicKey_Algorithm = %v, want ssh-ed25519", body["PublicKey_Algorithm"])
	}
	// The audit fingerprint is the requested user key, not the certificate
	// fingerprint. This literal is the SHA-256 of s5PublicKey, while the fake
	// certificate fingerprint below is the empty-string digest.
	const userKeyFingerprint = "SHA256:gGWe+ugBUyRmSYStluJJjh4U8b18sl3I5VaYtGVi4vQ"
	if body["PublicKey_Fingerprint_SHA256"] != userKeyFingerprint {
		t.Fatalf("PublicKey_Fingerprint_SHA256 = %v, want user key %s", body["PublicKey_Fingerprint_SHA256"], userKeyFingerprint)
	}
	if body["PublicKey_Fingerprint_SHA256"] == "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU" {
		t.Fatal("PublicKey_Fingerprint_SHA256 must not be the certificate fingerprint")
	}

	assertProjectsToContract(t, event)
}

// TestCertificateIssuedAuditFallsBackToRequestPurpose pins the fallback: when
// the stored certificate document omits certificate_purpose, the audit keeps the
// request purpose instead of emitting an empty enum value.
func TestCertificateIssuedAuditFallsBackToRequestPurpose(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)
	store := memory.New()
	if err := store.CreateDevice(context.Background(), &domain.Device{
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

	req := &domain.Request{
		RequestedTTLSeconds: 300,
		CertificatePurpose:  domain.PurposeStandard,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit:               revokedRequestFixture(initiatorUUIDT46, subjectUUIDT46).Audit,
		RequiredApprovals:   0,
		AutoSignAuthorized:  true,
	}
	created, _, err := svc.CreateRequest(ctx, req, "t46-purpose-create", "t46-purpose-hash")
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	certJSON, err := json.Marshal(map[string]any{
		"certificate":  "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":    "ca-t46",
		"serial":       "4600",
		"key_id":       "sshca:" + created.ID,
		"valid_after":  now.Format(time.RFC3339Nano),
		"valid_before": now.Add(5 * time.Minute).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkIssued(ctx, created.ID, created.Revision, certJSON); err != nil {
		t.Fatalf("mark issued: %v", err)
	}

	events := t46EventsOfType(store.Events(), audit.EventTypeCertificateIssued)
	if len(events) != 1 {
		t.Fatalf("CERTIFICATE_ISSUED events = %d, want 1", len(events))
	}
	body := t46Payload(t, events[0])
	if body["Certificate_Purpose"] != string(domain.PurposeStandard) {
		t.Fatalf("Certificate_Purpose = %v, want fallback STANDARD", body["Certificate_Purpose"])
	}
}

// TestProjectedHumanApprovalGrantedMatchesContract covers a real human APPROVE.
func TestProjectedHumanApprovalGrantedMatchesContract(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t46-grant-decision")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}

	events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalGranted)
	if len(events) != 1 {
		t.Fatalf("APPROVAL_GRANTED events = %d, want 1", len(events))
	}
	event := events[0]
	body := t46Payload(t, event)

	if body["Approver_UUID"] != s5Subject1 {
		t.Fatalf("Approver_UUID = %v, want %s", body["Approver_UUID"], s5Subject1)
	}
	if body["Approver_Account"] != `CORP\aaaa` {
		t.Fatalf("Approver_Account = %v, want CORP\\aaaa", body["Approver_Account"])
	}
	if body["Approval_Method"] != "WINDOWS_HELLO" {
		t.Fatalf("Approval_Method = %v, want WINDOWS_HELLO", body["Approval_Method"])
	}
	approvedAt := t46Timestamp(t, body, "ApprovedAt")
	if !approvedAt.Equal(event.EventTime) || !approvedAt.Equal(h.now) {
		t.Fatalf("ApprovedAt = %s, want event/decision time %s", approvedAt, h.now)
	}

	assertProjectsToContract(t, event)
}

// TestProjectedHumanApprovalDeniedMatchesContract covers a real human DENY.
func TestProjectedHumanApprovalDeniedMatchesContract(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "DENY", receipt.Revision), "t46-deny-decision")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}

	events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalDenied)
	if len(events) != 1 {
		t.Fatalf("APPROVAL_DENIED events = %d, want 1", len(events))
	}
	event := events[0]
	body := t46Payload(t, event)

	if body["Approver_UUID"] != s5Subject1 {
		t.Fatalf("Approver_UUID = %v, want %s", body["Approver_UUID"], s5Subject1)
	}
	if body["Approval_Method"] != "WINDOWS_HELLO" {
		t.Fatalf("Approval_Method = %v, want WINDOWS_HELLO", body["Approval_Method"])
	}
	approvedAt := t46Timestamp(t, body, "ApprovedAt")
	if !approvedAt.Equal(event.EventTime) || !approvedAt.Equal(h.now) {
		t.Fatalf("ApprovedAt = %s, want event/decision time %s", approvedAt, h.now)
	}

	assertProjectsToContract(t, event)
}

// TestProjectedAutoSignApprovalGrantedMatchesContract covers the zero-approval
// LocalGrant path: the CA itself is the approver, so the audit must name the
// request Subject/device and the LOCAL_GRANT method, with an event-time
// ApprovedAt.
func TestProjectedAutoSignApprovalGrantedMatchesContract(t *testing.T) {
	h := newS5Harness(t, 0)
	h.policy.decision.AutoSignAllowed = true
	grant := h.signedLocalGrant(h.now, h.localGrant(h.now))

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBodyWithGrant(grant), map[string]string{"Idempotency-Key": "t46-auto-sign-0001"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}

	events := t46EventsOfType(h.store.Events(), audit.EventTypeApprovalGranted)
	if len(events) != 1 {
		t.Fatalf("APPROVAL_GRANTED events = %d, want 1", len(events))
	}
	event := events[0]
	body := t46Payload(t, event)

	if body["Approver_UUID"] != s5Subject1 {
		t.Fatalf("Approver_UUID = %v, want Subject_UUID %s", body["Approver_UUID"], s5Subject1)
	}
	if body["Approver_Account"] != s5Subject1Account {
		t.Fatalf("Approver_Account = %v, want Subject_Account %s", body["Approver_Account"], s5Subject1Account)
	}
	if body["Approver_Device_UUID"] != s5Initiator {
		t.Fatalf("Approver_Device_UUID = %v, want Initiator_UUID %s", body["Approver_Device_UUID"], s5Initiator)
	}
	if body["Approval_Method"] != "LOCAL_GRANT" {
		t.Fatalf("Approval_Method = %v, want LOCAL_GRANT", body["Approval_Method"])
	}
	approvedAt := t46Timestamp(t, body, "ApprovedAt")
	if !approvedAt.Equal(event.EventTime) || !approvedAt.Equal(h.now) {
		t.Fatalf("ApprovedAt = %s, want event time %s", approvedAt, h.now)
	}

	assertProjectsToContract(t, event)

	issued := t46EventsOfType(h.store.Events(), audit.EventTypeCertificateIssued)
	if len(issued) != 1 {
		t.Fatalf("CERTIFICATE_ISSUED events = %d, want 1", len(issued))
	}
	assertProjectsToContract(t, issued[0])
}

// TestProjectedRoutingDenialHasNoApprovedAt keeps the routing-denied event
// distinct from an accepted decision: the schema forbids ApprovedAt there, and
// adding it for APPROVAL_GRANTED/DENIED must not leak into this path.
func TestProjectedRoutingDenialHasNoApprovedAt(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", receipt.Revision), "t46-routing-denial")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	events := routingDenialEvents(h.store.Events())
	if len(events) != 1 {
		t.Fatalf("APPROVAL_ROUTING_DENIED events = %d, want 1", len(events))
	}
	event := events[0]
	body := t46Payload(t, event)
	if _, present := body["ApprovedAt"]; present {
		t.Fatalf("ApprovedAt must not be set on APPROVAL_ROUTING_DENIED: %v", body["ApprovedAt"])
	}

	assertProjectsToContract(t, event)
}

const (
	subjectUUIDT46   = "11111111-1111-4111-8111-111111111111"
	initiatorUUIDT46 = "22222222-2222-4222-8222-222222222222"
)

func t46EventsOfType(events []audit.Event, eventType audit.EventType) []audit.Event {
	var out []audit.Event
	for _, event := range events {
		if event.EventType == eventType {
			out = append(out, event)
		}
	}
	return out
}

func t46Payload(t *testing.T, event audit.Event) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(event.Payload, &body); err != nil {
		t.Fatalf("decode %s payload: %v", event.EventType, err)
	}
	return body
}

func t46Timestamp(t *testing.T, body map[string]any, key string) time.Time {
	t.Helper()
	raw, ok := body[key].(string)
	if !ok || raw == "" {
		t.Fatalf("%s = %v, want RFC3339 timestamp", key, body[key])
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("parse %s %q: %v", key, raw, err)
	}
	return parsed
}
