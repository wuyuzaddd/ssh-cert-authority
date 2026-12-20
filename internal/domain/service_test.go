package domain_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	subjectUUID   = "11111111-1111-4111-8111-111111111111"
	initiatorUUID = "22222222-2222-4222-8222-222222222222"
	targetUUID    = "33333333-3333-4333-8333-333333333333"
	hopUUID       = "44444444-4444-4444-8444-444444444444"
	approver1UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	approver2UUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	deviceUUID    = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

type harness struct {
	t     *testing.T
	store *memory.Store
	svc   *domain.Service
	now   time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		t:     t,
		store: memory.New(),
		now:   time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
	}
	var counter atomic.Int64
	h.svc = domain.NewService(h.store, domain.DefaultConfig()).
		WithClock(func() time.Time { return h.now }).
		WithIDGenerator(func() (string, error) {
			return fmt.Sprintf("00000000-0000-4000-8000-%012d", counter.Add(1)), nil
		})
	return h
}

// seedStandardInitiatorDevice registers the active initiating device needed by
// standard MarkIssued's revocation-race revalidation.
func seedStandardInitiatorDevice(t *testing.T, h *harness) {
	t.Helper()
	if err := h.store.CreateDevice(context.Background(), &domain.Device{
		UUID:            initiatorUUID,
		Hostname:        "win-alice-01",
		Platform:        domain.PlatformWindows,
		ClientType:      domain.ClientTypeWindowsGUI,
		ApprovalCapable: true,
		SubjectUUID:     subjectUUID,
		Revision:        1,
		CreatedAt:       h.now,
		UpdatedAt:       h.now,
	}); err != nil {
		t.Fatalf("seed initiator device: %v", err)
	}
}

func (h *harness) advance(d time.Duration) { h.now = h.now.Add(d) }

func baseRequest() *domain.Request {
	return &domain.Request{
		RequestedTTLSeconds: 300,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       subjectUUID,
			SubjectAccount:    "alice@corp.example.com",
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     initiatorUUID,
			InitiatorHostname: "win-alice-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        targetUUID,
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
		RequiredApprovals: 1,
	}
}

func (h *harness) create(req *domain.Request) *domain.Request {
	h.t.Helper()
	if req == nil {
		req = baseRequest()
	}
	created, replayed, err := h.svc.CreateRequest(context.Background(), req, fmt.Sprintf("key-%d", len(h.store.Events())+1), "hash")
	if err != nil {
		h.t.Fatalf("create request: %v", err)
	}
	if replayed {
		h.t.Fatalf("fresh create unexpectedly replayed")
	}
	return created
}

func actor(subject, account string) domain.Actor {
	return domain.Actor{SubjectUUID: subject, Account: account, DeviceUUID: deviceUUID, AuthMethod: "WINDOWS_HELLO"}
}

func TestCreateRequestPendingThenApproveThenIssue(t *testing.T) {
	h := newHarness(t)
	seedStandardInitiatorDevice(t, h)
	req := h.create(nil)
	if req.Status != domain.StatusPending || req.Revision != 0 {
		t.Fatalf("got status=%s revision=%d, want PENDING/0", req.Status, req.Revision)
	}
	if req.EffectiveTTLSeconds != 300 {
		t.Fatalf("effective ttl = %d, want 300", req.EffectiveTTLSeconds)
	}

	approved, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "decision-1", "hash-1")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.Status != domain.StatusApproved || approved.Revision != 1 {
		t.Fatalf("got status=%s revision=%d, want APPROVED/1", approved.Status, approved.Revision)
	}
	if approved.Decision == nil || approved.Decision.Decision != domain.DecisionApprove {
		t.Fatalf("missing approve decision summary: %+v", approved.Decision)
	}

	if err := h.svc.MarkIssued(context.Background(), req.ID, approved.Revision, []byte(`{"certificate":"x"}`)); err != nil {
		t.Fatalf("mark issued: %v", err)
	}
	issued, err := h.svc.GetRequest(context.Background(), req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Status != domain.StatusIssued || issued.Revision != 2 {
		t.Fatalf("got status=%s revision=%d, want ISSUED/2", issued.Status, issued.Revision)
	}
}

func TestDenyRequiresReasonAndIsTerminal(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)

	_, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionDeny, "", "d1", "h1")
	if !errors.Is(err, domain.ErrDenyReasonRequired) {
		t.Fatalf("got %v, want ErrDenyReasonRequired", err)
	}

	denied, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionDeny, "not approved", "d2", "h2")
	if err != nil {
		t.Fatalf("deny: %v", err)
	}
	if denied.Status != domain.StatusDenied || denied.Revision != 1 {
		t.Fatalf("got status=%s revision=%d, want DENIED/1", denied.Status, denied.Revision)
	}
	if denied.Decision == nil || denied.Decision.Reason != "not approved" {
		t.Fatalf("missing deny reason: %+v", denied.Decision)
	}

	_, _, err = h.svc.Decide(context.Background(), req.ID, denied.Revision, actor(approver2UUID, "bob"), domain.DecisionApprove, "", "d3", "h3")
	if !errors.Is(err, domain.ErrRequestNotPending) {
		t.Fatalf("got %v, want ErrRequestNotPending", err)
	}
}

func TestCancelAndExpire(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)
	if err := h.svc.Cancel(context.Background(), req.ID, 0); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	cancelled, _ := h.svc.GetRequest(context.Background(), req.ID)
	if cancelled.Status != domain.StatusCancelled || cancelled.Revision != 1 {
		t.Fatalf("got %s/%d", cancelled.Status, cancelled.Revision)
	}

	h2 := newHarness(t)
	req2 := h2.create(nil)
	h2.advance(2*time.Minute + time.Second)
	count, err := h2.svc.ExpireDue(context.Background(), 10)
	if err != nil {
		t.Fatalf("expire due: %v", err)
	}
	if count != 1 {
		t.Fatalf("expired %d, want 1", count)
	}
	expired, _ := h2.svc.GetRequest(context.Background(), req2.ID)
	if expired.Status != domain.StatusExpired || expired.Revision != 1 {
		t.Fatalf("got %s/%d, want EXPIRED/1", expired.Status, expired.Revision)
	}
}

func TestRequiredApprovalsTwo(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 2
	req = h.create(req)

	first, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "d1", "h1")
	if err != nil {
		t.Fatalf("first approval: %v", err)
	}
	if first.Status != domain.StatusPending || first.Revision != 1 {
		t.Fatalf("got %s/%d, want PENDING/1", first.Status, first.Revision)
	}

	// Same subject cannot approve twice.
	_, _, err = h.svc.Decide(context.Background(), req.ID, 1, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "d2", "h2")
	if !errors.Is(err, domain.ErrDuplicateApproval) {
		t.Fatalf("got %v, want ErrDuplicateApproval", err)
	}

	second, _, err := h.svc.Decide(context.Background(), req.ID, 1, actor(approver2UUID, "bob"), domain.DecisionApprove, "", "d3", "h3")
	if err != nil {
		t.Fatalf("second approval: %v", err)
	}
	if second.Status != domain.StatusApproved || second.Revision != 2 {
		t.Fatalf("got %s/%d, want APPROVED/2", second.Status, second.Revision)
	}
}

func TestRequiredApprovalsZeroRequiresAutoSignAuthorization(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 0
	_, _, err := h.svc.CreateRequest(context.Background(), req, "k", "h")
	if !errors.Is(err, domain.ErrAutoSignNotAuthorized) {
		t.Fatalf("got %v, want ErrAutoSignNotAuthorized", err)
	}
	if events := h.store.Events(); len(events) != 0 {
		t.Fatalf("unauthorized zero-approval request must not be persisted: %+v", events)
	}
}

func TestRequiredApprovalsZeroAutoApprovesOnlyWhenAuthorized(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 0
	req.AutoSignAuthorized = true
	req = h.create(req)
	if req.Status != domain.StatusApproved || req.Revision != 1 {
		t.Fatalf("got %s/%d, want APPROVED/1", req.Status, req.Revision)
	}
	events := h.store.Events()
	if len(events) != 2 || events[0].EventType != audit.EventTypeRequestReceived || events[1].EventType != audit.EventTypeApprovalGranted {
		t.Fatalf("unexpected audit events: %+v", events)
	}
}

func TestSingleDeviceModeCannotRequireTwo(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 2
	req.SingleDeviceMode = true
	_, _, err := h.svc.CreateRequest(context.Background(), req, "k", "h")
	if !errors.Is(err, domain.ErrSingleDeviceMode) {
		t.Fatalf("got %v, want ErrSingleDeviceMode", err)
	}
}

func TestSingleDeviceModeCannotRequireZero(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 0
	req.SingleDeviceMode = true
	req.AutoSignAuthorized = true
	_, _, err := h.svc.CreateRequest(context.Background(), req, "k", "h")
	if !errors.Is(err, domain.ErrSingleDeviceMode) {
		t.Fatalf("got %v, want ErrSingleDeviceMode", err)
	}
}

func TestSingleDeviceApprovalIsMarkedInAudit(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.SingleDeviceMode = true
	req = h.create(req)

	if _, _, err := h.svc.Decide(context.Background(), req.ID, req.Revision, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "single-device-approve", "hash-sd"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	var approvalEvent *audit.Event
	for i := range h.store.Events() {
		event := h.store.Events()[i]
		if event.EventType == audit.EventTypeApprovalGranted {
			approvalEvent = &event
			break
		}
	}
	if approvalEvent == nil {
		t.Fatal("missing APPROVAL_GRANTED audit event")
	}
	var payload map[string]any
	if err := json.Unmarshal(approvalEvent.Payload, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	reasons, _ := payload["Policy_Reasons"].([]any)
	found := false
	for _, reason := range reasons {
		if reason == domain.PolicyReasonSingleDeviceException {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Policy_Reasons = %#v, want %s", payload["Policy_Reasons"], domain.PolicyReasonSingleDeviceException)
	}
}

func TestStandardTTLHardMaxCapsConfigAboveContract(t *testing.T) {
	store := memory.New()
	svc := domain.NewService(store, domain.Config{
		DefaultTTL:       5 * time.Minute,
		MaxTTL:           2 * time.Hour,
		BreakGlassMaxTTL: 7 * 24 * time.Hour,
		ApprovalWindow:   2 * time.Minute,
		IdempotencyTTL:   time.Hour,
	})
	req := baseRequest()
	req.RequestedTTLSeconds = 7200
	created, _, err := svc.CreateRequest(context.Background(), req, "k", "h")
	if err != nil {
		t.Fatal(err)
	}
	if created.EffectiveTTLSeconds != 3600 {
		t.Fatalf("effective ttl = %d, want hard max 3600", created.EffectiveTTLSeconds)
	}
}

func TestNegativeClockSkewNormalizesToDefault(t *testing.T) {
	svc := domain.NewService(memory.New(), domain.Config{ClockSkew: -5 * time.Second})
	if got := svc.Config().ClockSkew; got != 30*time.Second {
		t.Fatalf("service clock skew = %s, want 30s", got)
	}
	dev := domain.NewDeviceService(memory.New(), domain.DeviceConfig{ClockSkew: -5 * time.Second}, nil, nil)
	if got := dev.Config().ClockSkew; got != 30*time.Second {
		t.Fatalf("device clock skew = %s, want 30s", got)
	}
}

func TestPrincipalCannotBeDeviceUUID(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.Principals = []string{subjectUUID}
	_, _, err := h.svc.CreateRequest(context.Background(), req, "k", "h")
	if !errors.Is(err, domain.ErrInvalidPrincipal) {
		t.Fatalf("got %v, want ErrInvalidPrincipal", err)
	}
}

func TestTTLClamping(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequestedTTLSeconds = 7200
	created := h.create(req)
	if created.EffectiveTTLSeconds != 3600 {
		t.Fatalf("effective ttl = %d, want hard max 3600", created.EffectiveTTLSeconds)
	}

	defaulted := baseRequest()
	defaulted.RequestedTTLSeconds = 0
	if got := h.create(defaulted); got.EffectiveTTLSeconds != 300 {
		t.Fatalf("default effective ttl = %d, want 300", got.EffectiveTTLSeconds)
	}

	tooShort := baseRequest()
	tooShort.RequestedTTLSeconds = 30
	if _, _, err := h.svc.CreateRequest(context.Background(), tooShort, "k2", "h2"); !errors.Is(err, domain.ErrTTLOutOfPolicy) {
		t.Fatalf("got %v, want ErrTTLOutOfPolicy", err)
	}
}

func TestCreateIdempotency(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	first, replayed, err := h.svc.CreateRequest(context.Background(), req, "same-key", "same-hash")
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	if replayed {
		t.Fatal("first create marked replayed")
	}
	second, replayed, err := h.svc.CreateRequest(context.Background(), baseRequest(), "same-key", "same-hash")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replayed || second.ID != first.ID {
		t.Fatalf("replay got id=%s replayed=%v, want id=%s replayed=true", second.ID, replayed, first.ID)
	}

	_, _, err = h.svc.CreateRequest(context.Background(), baseRequest(), "same-key", "different-hash")
	if !errors.Is(err, domain.ErrIdempotencyConflict) {
		t.Fatalf("got %v, want ErrIdempotencyConflict", err)
	}
}

func TestDecisionIdempotencyReplayDoesNotDoubleApprove(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 2
	req = h.create(req)

	first, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "idem", "hash")
	if err != nil {
		t.Fatal(err)
	}
	replay, replayed, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "idem", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if !replayed || replay.Revision != first.Revision {
		t.Fatalf("replay revision=%d replayed=%v, want %d true", replay.Revision, replayed, first.Revision)
	}
	approvals, err := h.store.ListApprovals(context.Background(), req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 1 {
		t.Fatalf("approvals = %d, want 1", len(approvals))
	}
}

func TestDecisionIdempotencyConflict(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 2
	req = h.create(req)

	if _, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "idem", "hash"); err != nil {
		t.Fatal(err)
	}
	_, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "idem", "different-hash")
	if !errors.Is(err, domain.ErrIdempotencyConflict) {
		t.Fatalf("got %v, want ErrIdempotencyConflict", err)
	}
}

func TestConcurrentApprovalsOnlyOneWins(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequiredApprovals = 2
	req = h.create(req)

	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i, subject := range []string{approver1UUID, approver2UUID} {
		wg.Add(1)
		go func(i int, subject string) {
			defer wg.Done()
			_, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(subject, subject), domain.DecisionApprove, "", fmt.Sprintf("k%d", i), fmt.Sprintf("h%d", i))
			results <- err
		}(i, subject)
	}
	wg.Wait()
	close(results)

	var success, conflicts int
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, domain.ErrRevisionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("success=%d conflicts=%d, want 1/1", success, conflicts)
	}
	got, _ := h.svc.GetRequest(context.Background(), req.ID)
	if got.Revision != 1 || got.Status != domain.StatusPending {
		t.Fatalf("got %s/%d, want PENDING/1", got.Status, got.Revision)
	}
}

func TestConcurrentCreateWithSameIdempotencyKey(t *testing.T) {
	h := newHarness(t)
	var wg sync.WaitGroup
	ids := make(chan string, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _, err := h.svc.CreateRequest(context.Background(), baseRequest(), "shared-key", "shared-hash")
			if err != nil {
				errs <- err
				return
			}
			ids <- req.ID
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent create error: %v", err)
	}
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != 1 {
		t.Fatalf("got %d distinct request ids, want 1: %v", len(seen), seen)
	}
}

func TestMarkFailedFromApproved(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)
	approved, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "d", "h")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.MarkFailed(context.Background(), req.ID, approved.Revision, domain.Failure{Code: "KMS_UNAVAILABLE", Retryable: true}); err != nil {
		t.Fatal(err)
	}
	failed, _ := h.svc.GetRequest(context.Background(), req.ID)
	if failed.Status != domain.StatusFailed || failed.Failure == nil || failed.Failure.Code != "KMS_UNAVAILABLE" {
		t.Fatalf("got %s/%+v", failed.Status, failed.Failure)
	}
}

func TestAuditOutboxEvents(t *testing.T) {
	h := newHarness(t)
	req := h.create(nil)
	if _, _, err := h.svc.Decide(context.Background(), req.ID, 0, actor(approver1UUID, "alice"), domain.DecisionApprove, "", "d", "h"); err != nil {
		t.Fatal(err)
	}
	events := h.store.Events()
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	if events[0].EventType != audit.EventTypeRequestReceived || events[1].EventType != audit.EventTypeApprovalGranted {
		t.Fatalf("unexpected event types: %s, %s", events[0].EventType, events[1].EventType)
	}
	for _, e := range events {
		if e.SchemaVersion != audit.SchemaVersion || e.RequestID != req.ID || len(e.Payload) == 0 {
			t.Fatalf("malformed audit event: %+v", e)
		}
	}
}

func TestPolicyTTLCapClampsEffectiveTTL(t *testing.T) {
	h := newHarness(t)
	req := baseRequest()
	req.RequestedTTLSeconds = 900
	req.PolicyTTLCapSeconds = 300
	created := h.create(req)
	if created.RequestedTTLSeconds != 900 || created.EffectiveTTLSeconds != 300 {
		t.Fatalf("requested/effective = %d/%d, want 900/300", created.RequestedTTLSeconds, created.EffectiveTTLSeconds)
	}
}

func TestListPendingRequestsBySubjectAndCursor(t *testing.T) {
	h := newHarness(t)
	first := h.create(nil)
	second := h.create(baseRequest())

	page, err := h.svc.ListPendingRequests(context.Background(), subjectUUID, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || page[0].ID != first.ID {
		t.Fatalf("unexpected first page: %+v", page)
	}
	next, err := h.svc.ListPendingRequests(context.Background(), subjectUUID, &domain.RequestCursor{CreatedAt: page[0].CreatedAt, RequestID: page[0].ID}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 1 || next[0].ID != second.ID {
		t.Fatalf("unexpected second page: %+v", next)
	}
}
