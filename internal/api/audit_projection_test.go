package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// T42: the S7 forwarder boundary must be able to take a real T29 decide-time
// routing-denial outbox row, drop the internal fields and validate against the
// frozen audit-event schema.
func TestProjectedRoutingDenialEventMatchesContract(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", 0), "t42-routing-projection")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	events := routingDenialEvents(h.store.Events())
	if len(events) != 1 {
		t.Fatalf("APPROVAL_ROUTING_DENIED events = %d, want 1", len(events))
	}
	assertProjectsToContract(t, events[0])
}

// T42: a real CERTIFICATE_REVOKED outbox row carries the request audit context
// required by the contract, so its projection validates end to end.
func TestProjectedCertificateRevokedEventMatchesContract(t *testing.T) {
	event := emitCertificateRevokedEvent(t)
	assertProjectsToContract(t, event)
}

// T42: the projection allowlist must not drift from the frozen schema. The
// schema remains the source of truth; ContractPayloadKeys only mirrors it so the
// forwarder can filter internal outbox fields without reading the contract at
// runtime.
func TestAuditContractPayloadKeysMatchSchema(t *testing.T) {
	docs := loadContractDocs(t)
	schemaPath := filepath.Join(docs.root, "schemas", "audit-event.schema.json")
	schema := docs.schemaFile(t, schemaPath)
	properties, ok := schema["properties"].(map[string]any)
	if !ok || len(properties) == 0 {
		t.Fatalf("audit-event.schema.json has no properties")
	}
	want := make([]string, 0, len(properties))
	for key := range properties {
		want = append(want, key)
	}
	sort.Strings(want)

	if got := audit.ContractPayloadKeys(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ContractPayloadKeys drifted from schema:\n got: %v\nwant: %v", got, want)
	}
}

// T53: a decision reason at the inclusive 1024-rune contract boundary must
// survive the decision path and still project to a schema-valid approval event.
// The overlong (1025-rune) side is pinned in reason_length_test.go, including
// the guarantee that no audit event is emitted.
func TestProjectedApprovalReasonAtRuneLimitMatchesContract(t *testing.T) {
	reason := strings.Repeat("界", 1024)
	cases := []struct {
		name      string
		decision  string
		eventType audit.EventType
	}{
		{name: "granted", decision: "APPROVE", eventType: audit.EventTypeApprovalGranted},
		{name: "denied", decision: "DENY", eventType: audit.EventTypeApprovalDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5Harness(t, 1)
			receipt := h.create(s5Approver1)
			requestID := string(receipt.RequestID)

			body := h.signedDecision(s5Approver1, requestID, tc.decision, receipt.Revision)
			body.Reason = reason
			resp, payload := h.postDecision(requestID, "appr:"+s5Approver1, body, "t53-reason-at-limit")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
			}

			events := t46EventsOfType(h.store.Events(), tc.eventType)
			if len(events) != 1 {
				t.Fatalf("%s events = %d, want 1", tc.eventType, len(events))
			}
			event := events[0]
			bodyPayload := t46Payload(t, event)
			if got, _ := bodyPayload["Decision_Reason"].(string); got != reason {
				t.Fatalf("Decision_Reason was not preserved at the rune limit: got %d runes", len([]rune(got)))
			}
			assertProjectsToContract(t, event)
		})
	}
}

func assertProjectsToContract(t *testing.T, event audit.Event) {
	t.Helper()

	raw, err := audit.ProjectEvent(event)
	if err != nil {
		t.Fatalf("ProjectEvent(%s): %v", event.EventType, err)
	}
	docs := loadContractDocs(t)
	schemaPath := filepath.Join(docs.root, "schemas", "audit-event.schema.json")
	if failures := docs.validateRef(t, schemaPath, schemaPath, decodeJSONValue(t, raw)); len(failures) > 0 {
		t.Fatalf("projected %s event is invalid:\n%s\npayload: %s", event.EventType, failures, raw)
	}
}

// revokedEventFixture describes one real request/device pair driven through the
// S2 revocation cascade. Conformance cases vary only the request shape; the
// setup, certificate fixture and revocation path stay identical so the emitted
// CERTIFICATE_REVOKED outbox row is the source of truth.
type revokedEventFixture struct {
	request     *domain.Request
	deviceUUID  string
	hostname    string
	subjectUUID string
	serial      string
}

// emitCertificateRevokedEvent drives the real S2 revocation cascade over the
// in-memory repository so the assertion uses an emitted outbox row rather than
// a handcrafted payload.
func emitCertificateRevokedEvent(t *testing.T) audit.Event {
	t.Helper()

	const (
		deviceUUID  = "22222222-2222-4222-8222-222222222222"
		subjectUUID = "11111111-1111-4111-8111-111111111111"
	)
	return emitCertificateRevokedEventFor(t, revokedEventFixture{
		request:     revokedRequestFixture(deviceUUID, subjectUUID),
		deviceUUID:  deviceUUID,
		hostname:    "win-alice-01",
		subjectUUID: subjectUUID,
		serial:      "4242",
	})
}

// revokedRequestFixture is the shared DIRECT/HUMAN request shape. T43 cases
// mutate the audit context or purpose instead of writing event payloads by hand.
func revokedRequestFixture(deviceUUID, subjectUUID string) *domain.Request {
	return &domain.Request{
		RequestedTTLSeconds: 300,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       subjectUUID,
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     deviceUUID,
			InitiatorHostname: "win-alice-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        "33333333-3333-4333-8333-333333333333",
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
		RequiredApprovals:  0,
		AutoSignAuthorized: true, // fixture: issue without a human approval row
	}
}

func emitCertificateRevokedEventFor(t *testing.T, fixture revokedEventFixture) audit.Event {
	t.Helper()

	ctx := context.Background()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	store := memory.New()
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(func() time.Time { return now })
	devices := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), nil, nil).WithClock(func() time.Time { return now })

	created, _, err := requests.CreateRequest(ctx, fixture.request, "t42-cert-create", "t42-cert-hash")
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	certFields := map[string]any{
		"certificate":        "ssh-ed25519-cert-v01@openssh.com AAAA",
		"ca_key_id":          "ca-t42-test",
		"serial":             fixture.serial,
		"key_id":             "sshca:" + created.ID,
		"principals":         []string{"alice"},
		"valid_after":        now.Format(time.RFC3339),
		"valid_before":       now.Add(5 * time.Minute).Format(time.RFC3339),
		"fingerprint_sha256": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"certificate_type":   "user",
		"issued_at":          now.Format(time.RFC3339),
	}
	if fixture.request.CertificatePurpose == domain.PurposeBreakGlassCache {
		certFields["certificate_purpose"] = "BREAK_GLASS_CACHE"
		certFields["break_glass_entitlement_id"] = fixture.request.BreakGlassEntitlementID
	}
	certJSON, err := json.Marshal(certFields)
	if err != nil {
		t.Fatal(err)
	}
	device := &domain.Device{
		UUID:            fixture.deviceUUID,
		Hostname:        fixture.hostname,
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     fixture.subjectUUID,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if fixture.request.CertificatePurpose == domain.PurposeBreakGlassCache {
		if err := store.CreateBreakGlassEntitlement(ctx, &domain.BreakGlassEntitlement{
			EntitlementID: fixture.request.BreakGlassEntitlementID,
			SubjectUUID:   fixture.request.Audit.SubjectUUID,
			TargetUUIDs:   []string{fixture.request.Audit.TargetUUID},
			TTLSeconds:    86400,
			NotBefore:     now.Add(-time.Hour),
			NotAfter:      now.Add(24 * time.Hour),
			ApprovedBy:    "alice.admin@corp.example.com",
			Reason:        "Regional CA outage contingency",
			CreatedAt:     now.Add(-time.Hour),
		}); err != nil {
			t.Fatalf("seed entitlement: %v", err)
		}
		if err := store.CreateDevice(ctx, device); err != nil {
			t.Fatalf("create device: %v", err)
		}
	}
	if err := requests.MarkIssued(ctx, created.ID, created.Revision, certJSON); err != nil {
		t.Fatalf("mark issued: %v", err)
	}
	if fixture.request.CertificatePurpose != domain.PurposeBreakGlassCache {
		if err := store.CreateDevice(ctx, device); err != nil {
			t.Fatalf("create device: %v", err)
		}
	}
	if _, _, err := devices.Revoke(ctx, fixture.deviceUUID, domain.RevokeInput{
		Reason: "device stolen",
		Actor:  "admin@corp.example.com",
	}, "t42-revoke-0001", "t42-revoke-hash"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	for _, event := range store.Events() {
		if event.EventType == audit.EventTypeCertificateRevoked {
			return event
		}
	}
	t.Fatal("no CERTIFICATE_REVOKED audit event emitted")
	return audit.Event{}
}
