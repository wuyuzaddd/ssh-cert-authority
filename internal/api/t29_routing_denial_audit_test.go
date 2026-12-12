package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// routingDenialEvents returns only the APPROVAL_ROUTING_DENIED outbox records
// so a test can assert exactly-once emission without counting unrelated events.
func routingDenialEvents(events []audit.Event) []audit.Event {
	out := make([]audit.Event, 0, 1)
	for _, event := range events {
		if event.EventType == audit.EventTypeApprovalRoutingDenied {
			out = append(out, event)
		}
	}
	return out
}

func decodeRoutingDenialPayload(t *testing.T, event audit.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatalf("decode %s payload: %v", event.EventType, err)
	}
	return payload
}

// T29: a decide-time routing rejection is an audit event, not an approval
// decision. The event carries the authenticated approver identity, the server
// attempt time and the stable machine reason; the request stays PENDING and no
// APPROVAL_DENIED row or approval row is written.
func TestDecideTimeRoutingDenialEmitsOneAuditEvent(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	// The body auth method is display-only and must not win over the
	// authenticated approver token. This makes the two values independent.
	decision := h.signedDecision(s5Approver2, requestID, "APPROVE", 0)
	decision.Approver.AuthMethod = "PASSWORD"

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver2, decision, "t29-decide-denial")
	problem := requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")
	if problem.Detail == "" {
		t.Fatal("problem detail is empty, want the routing denial detail")
	}

	events := routingDenialEvents(h.store.Events())
	if len(events) != 1 {
		t.Fatalf("APPROVAL_ROUTING_DENIED events = %d, want 1 (all events: %+v)", len(events), h.store.Events())
	}
	event := events[0]
	if event.RequestID != requestID {
		t.Fatalf("event request id = %q, want %q", event.RequestID, requestID)
	}
	if !event.EventTime.Equal(h.now) {
		t.Fatalf("event time = %s, want server time %s", event.EventTime, h.now)
	}

	body := decodeRoutingDenialPayload(t, event)
	if body["Status"] != string(domain.StatusPending) {
		t.Fatalf("payload Status = %v, want PENDING", body["Status"])
	}
	if body["Approver_UUID"] != s5Subject2 {
		t.Fatalf("Approver_UUID = %v, want authenticated Subject %s", body["Approver_UUID"], s5Subject2)
	}
	if body["Approver_Account"] != `CORP\bbbb` {
		t.Fatalf("Approver_Account = %v, want authenticated account CORP\\bbbb", body["Approver_Account"])
	}
	if body["Approver_Device_UUID"] != s5Approver2 {
		t.Fatalf("Approver_Device_UUID = %v, want authenticated device %s", body["Approver_Device_UUID"], s5Approver2)
	}
	if body["Approval_Method"] != "WINDOWS_HELLO" {
		t.Fatalf("Approval_Method = %v, want authenticated WINDOWS_HELLO (body said PASSWORD)", body["Approval_Method"])
	}
	if body["Routing_Denial_Reason"] != policy.ReasonApproverRoutingDenied {
		t.Fatalf("Routing_Denial_Reason = %v, want stable code %s", body["Routing_Denial_Reason"], policy.ReasonApproverRoutingDenied)
	}
	if body["Request_Origin"] != "WINDOWS_APPROVAL" {
		t.Fatalf("Request_Origin = %v, want WINDOWS_APPROVAL", body["Request_Origin"])
	}
	attemptedAt, ok := body["AttemptedAt"].(string)
	if !ok {
		t.Fatalf("AttemptedAt = %v, want timestamp string", body["AttemptedAt"])
	}
	parsed, err := time.Parse(time.RFC3339Nano, attemptedAt)
	if err != nil {
		t.Fatalf("parse AttemptedAt %q: %v", attemptedAt, err)
	}
	if !parsed.Equal(h.now) {
		t.Fatalf("AttemptedAt = %s, want server time %s", parsed, h.now)
	}
	for _, forbidden := range []string{"ApprovedAt", "Decision_Reason"} {
		if _, present := body[forbidden]; present {
			t.Fatalf("%s must not be set on APPROVAL_ROUTING_DENIED: %v", forbidden, body[forbidden])
		}
	}

	req, err := h.store.GetRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("load request: %v", err)
	}
	if req.Status != domain.StatusPending || req.Revision != 0 {
		t.Fatalf("request = %s revision %d, want PENDING revision 0", req.Status, req.Revision)
	}
	approvals, err := h.store.ListApprovals(context.Background(), requestID)
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	if len(approvals) != 0 {
		t.Fatalf("approvals = %+v, want none", approvals)
	}
	for _, event := range h.store.Events() {
		switch event.EventType {
		case audit.EventTypeApprovalDenied, audit.EventTypeApprovalGranted:
			t.Fatalf("routing denial emitted %s", event.EventType)
		}
	}
}

// T29: GET single-request detail keeps the log-only denial. Only decide-time
// attempts write the contract event.
func TestSingleApprovalDetailRoutingDenialDoesNotEmitAuditEvent(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)

	resp, payload := h.request(http.MethodGet, "/v1/approvals/"+string(receipt.RequestID), "appr:"+s5Approver2, nil, nil)
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	if events := routingDenialEvents(h.store.Events()); len(events) != 0 {
		t.Fatalf("single detail emitted %d APPROVAL_ROUTING_DENIED events, want 0", len(events))
	}
}

// T29: the bulk pending inbox silently filters ineligible requests; it must not
// write one routing-denial event per candidate.
func TestPendingListRoutingDenialDoesNotEmitAuditEvent(t *testing.T) {
	var lister *recordingRoutedPendingLister
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		routed, ok := opts.Requests.(RoutedPendingApprovalLister)
		if !ok {
			t.Fatalf("request service does not implement RoutedPendingApprovalLister")
		}
		lister = &recordingRoutedPendingLister{RequestService: opts.Requests, routed: routed}
		opts.Requests = lister
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	// The initiator is a GUI device of the request Subject, so the request is a
	// raw candidate for this approver but still inside the routed approver's
	// exclusive window: eligibility denies it during the scan.
	if canApproveRequestForTest(t, h, requestID, s5Initiator) {
		t.Fatal("test fixture expected the fallback window to deny the initiator device")
	}

	resp, payload := h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending status = %d, want 200: %s", resp.StatusCode, payload)
	}
	var list struct {
		Items []any `json:"items"`
	}
	if err := json.Unmarshal(payload, &list); err != nil {
		t.Fatalf("decode pending list: %v", err)
	}
	if len(list.Items) != 0 {
		t.Fatalf("pending items = %d, want 0 (denied candidate filtered)", len(list.Items))
	}
	// Prove the store really returned this request as a raw candidate. Without
	// this, a store-level filter would make the "no event" assertion pass for
	// the wrong reason.
	if !lister.saw(requestID) {
		t.Fatalf("pending lister never returned request %s as a raw candidate", requestID)
	}
	if events := routingDenialEvents(h.store.Events()); len(events) != 0 {
		t.Fatalf("pending list emitted %d APPROVAL_ROUTING_DENIED events, want 0", len(events))
	}
}

// recordingRoutedPendingLister wraps the real routed lister and records every
// raw candidate it returned, so the pending-list test can prove the eligibility
// pipeline (not the store) filtered the request.
type recordingRoutedPendingLister struct {
	RequestService
	routed RoutedPendingApprovalLister

	mu   sync.Mutex
	seen map[string]bool
}

func (r *recordingRoutedPendingLister) ListPendingRequestsForApprover(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error) {
	candidates, err := r.routed.ListPendingRequestsForApprover(ctx, subjectUUID, deviceUUID, after, limit)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = make(map[string]bool)
	}
	for _, candidate := range candidates {
		r.seen[candidate.ID] = true
	}
	return candidates, err
}

func (r *recordingRoutedPendingLister) saw(requestID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[requestID]
}

// canApproveRequestForTest proves the pending-list fixture performs a real
// eligibility denial rather than simply never seeing the candidate.
func canApproveRequestForTest(t *testing.T, h *s5Harness, requestID, deviceUUID string) bool {
	t.Helper()
	req, err := h.store.GetRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("load request: %v", err)
	}
	approvals, err := h.store.ListApprovals(context.Background(), requestID)
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	device, ok := h.devs.byUUID[deviceUUID]
	if !ok {
		t.Fatalf("unknown device %s", deviceUUID)
	}
	return canApproveRequest(req, device, approvals, h.now, 15*time.Second, req.ApproverFallbackEnabled)
}

// failingRoutingDenialRecorder models an audit outbox outage. The decision
// endpoint must still answer 403 and leave the request PENDING; the recorder
// failure is logged, not turned into a 500 or a partial decision.
type failingRoutingDenialRecorder struct {
	RequestService
	err error
}

func (f failingRoutingDenialRecorder) RecordRoutingDenial(context.Context, string, domain.Actor, string) error {
	return f.err
}

func TestRoutingDenialRecorderFailureKeepsForbidden(t *testing.T) {
	var logs bytes.Buffer
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
		opts.Requests = failingRoutingDenialRecorder{RequestService: opts.Requests, err: errors.New("audit outbox unavailable")}
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)

	resp, payload := h.postDecision(requestID, "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, requestID, "APPROVE", 0), "t29-recorder-failure")
	requireProblemCode(t, resp, payload, http.StatusForbidden, "FORBIDDEN")

	if events := routingDenialEvents(h.store.Events()); len(events) != 0 {
		t.Fatalf("recorder failure still wrote %d events", len(events))
	}
	req, err := h.store.GetRequest(context.Background(), requestID)
	if err != nil {
		t.Fatalf("load request: %v", err)
	}
	if req.Status != domain.StatusPending {
		t.Fatalf("request status = %s, want PENDING", req.Status)
	}
	if !strings.Contains(logs.String(), "record routing denial audit event") {
		t.Fatalf("missing recorder-failure log: %s", logs.String())
	}
}
