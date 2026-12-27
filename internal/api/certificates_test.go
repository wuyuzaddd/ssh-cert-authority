package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	s5Subject1  = "11111111-1111-4111-8111-111111111111"
	s5Subject2  = "22222222-2222-4222-8222-222222222222"
	s5Initiator = "33333333-3333-4333-8333-333333333333"
	s5Target    = "44444444-4444-4444-8444-444444444444"
	s5Approver1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	s5Approver2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	s5Headless  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	s5PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host"
)

type fakeDevices struct {
	byUUID       map[string]*domain.Device
	subjects     map[string]*domain.Subject
	getDeviceErr error
}

func (f *fakeDevices) Enroll(context.Context, domain.EnrollInput, string, string, string) (*domain.EnrollResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (f *fakeDevices) Revoke(context.Context, string, domain.RevokeInput, string, string) (*domain.RevokeResult, bool, error) {
	return nil, false, errors.New("not implemented")
}

func (f *fakeDevices) AuthenticateDevice(_ context.Context, token, _ string) (*domain.Device, error) {
	deviceUUID, ok := tokenSubject(token, "dev:")
	if !ok {
		return nil, domain.ErrDeviceTokenInvalid
	}
	device, ok := f.byUUID[deviceUUID]
	if !ok {
		return nil, domain.ErrDeviceNotFound
	}
	return device, nil
}

func (f *fakeDevices) GetSubject(_ context.Context, subjectUUID string) (*domain.Subject, error) {
	subject, ok := f.subjects[subjectUUID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return subject, nil
}

// GetDevice mirrors the domain boundary used by TransportHop binding: it reads
// any enrolled device, not only approval-capable GUI devices.
func (f *fakeDevices) GetDevice(_ context.Context, deviceUUID string) (*domain.Device, error) {
	if f.getDeviceErr != nil {
		return nil, f.getDeviceErr
	}
	device, ok := f.byUUID[deviceUUID]
	if !ok {
		return nil, domain.ErrDeviceNotFound
	}
	return device, nil
}

func (f *fakeDevices) AuthorizeApprover(_ context.Context, deviceUUID string) (*domain.Device, error) {
	device, ok := f.byUUID[deviceUUID]
	if !ok {
		return nil, domain.ErrDeviceNotFound
	}
	if !device.ClientType.IsGUI() || !device.ApprovalCapable {
		return nil, domain.ErrDeviceNotApprovalCapable
	}
	return device, nil
}

func (f *fakeDevices) RecordApprovalActivity(context.Context, string) error { return nil }

func tokenSubject(token, prefix string) (string, bool) {
	if len(token) <= len(prefix) || token[:len(prefix)] != prefix {
		return "", false
	}
	return token[len(prefix):], true
}

type fakePolicy struct {
	decision policy.Decision
	err      error

	mu    sync.Mutex
	input policy.Input
}

func (f *fakePolicy) Evaluate(_ context.Context, in policy.Input) (policy.Decision, error) {
	f.mu.Lock()
	f.input = in
	f.mu.Unlock()
	return f.decision, f.err
}

func (f *fakePolicy) lastInput() policy.Input {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.input
}

type fakeIssuer struct {
	mu      sync.Mutex
	calls   int
	err     error
	lastTTL int
}

func (f *fakeIssuer) Issue(_ context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastTTL = req.TTLSeconds
	if f.err != nil {
		return nil, f.err
	}
	now := time.Date(2026, 12, 9, 8, 0, 14, 0, time.UTC)
	return &signer.IssuedCertificate{
		Certificate:        "ssh-ed25519-cert-v01@openssh.com AAAAIExampleCertificateBodyAAAA",
		CAKeyID:            "ca-2026-01",
		Serial:             "1844674407370955161",
		KeyID:              "sshca:" + req.RequestID,
		Principals:         append([]string(nil), req.Principals...),
		ValidAfter:         now.Add(-30 * time.Second),
		ValidBefore:        now.Add(time.Duration(req.TTLSeconds) * time.Second),
		FingerprintSHA256:  "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		CertificateType:    "user",
		CertificatePurpose: req.Purpose,
		IssuedAt:           now,
		TTLSeconds:         req.TTLSeconds,
		Extensions: signer.EffectiveExtensions{
			PermitPTY: true,
		},
	}, nil
}

// testClock adapts test time functions to CertificateOptions.Clock. An absent
// after function keeps the real timer, so a test that only freezes Now still
// gets a usable wait clock.
type testClock struct {
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
}

func (c testClock) Now() time.Time { return c.now() }

func (c testClock) After(d time.Duration) <-chan time.Time {
	if c.after != nil {
		return c.after(d)
	}
	return time.After(d)
}

type s5Harness struct {
	t      *testing.T
	store  *memory.Store
	svc    *domain.Service
	devs   *fakeDevices
	issuer *fakeIssuer
	policy *fakePolicy
	auth   ApproverAuthenticator
	keys   map[string]ed25519.PrivateKey
	server *httptest.Server
	now    time.Time
}

func newS5Harness(t *testing.T, requiredApprovals int) *s5Harness {
	t.Helper()
	return newS5HarnessWithOptions(t, requiredApprovals, nil)
}

// newS5HarnessWithOptions allows a test to add transport-facing options (IP
// resolver, cleanup hooks) without duplicating the S5 fixture.
func newS5HarnessWithOptions(t *testing.T, requiredApprovals int, mutate func(*CertificateOptions)) *s5Harness {
	t.Helper()
	store := memory.New()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	h := &s5Harness{t: t, store: store, now: now}
	svc := domain.NewService(store, domain.DefaultConfig()).WithClock(func() time.Time { return h.now })

	devs := &fakeDevices{
		byUUID: map[string]*domain.Device{
			s5Initiator: {UUID: s5Initiator, Hostname: "win-alice-01", Platform: domain.PlatformWindows, ClientType: domain.ClientTypeWindowsGUI, ApprovalCapable: true, SubjectUUID: s5Subject1},
			s5Approver1: {UUID: s5Approver1, Hostname: "win-alice-02", Platform: domain.PlatformWindows, ClientType: domain.ClientTypeWindowsGUI, ApprovalCapable: true, SubjectUUID: s5Subject1},
			s5Approver2: {UUID: s5Approver2, Hostname: "win-bob-01", Platform: domain.PlatformWindows, ClientType: domain.ClientTypeWindowsGUI, ApprovalCapable: true, SubjectUUID: s5Subject2},
			s5Headless:  {UUID: s5Headless, Hostname: "linux-01", Platform: domain.PlatformLinux, ClientType: domain.ClientTypeLinuxHeadless, ApprovalCapable: false, SubjectUUID: s5Subject1},
		},
		subjects: map[string]*domain.Subject{
			s5Subject1: {UUID: s5Subject1, Account: s5Subject1Account, Type: domain.SubjectTypeHuman},
			s5Subject2: {UUID: s5Subject2, Account: s5Subject2Account, Type: domain.SubjectTypeHuman},
		},
	}
	keys := make(map[string]ed25519.PrivateKey, len(devs.byUUID))
	for uuid, device := range devs.byUUID {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		device.SigningPublicKeyPEM = publicKeyPEM(t, pub)
		keys[uuid] = priv
		// MarkIssued revalidates the initiating device against the repository
		// (so revocation races fail closed); seed the same fixture devices.
		if device.Revision == 0 {
			device.Revision = 1
			device.CreatedAt = now
			device.UpdatedAt = now
		}
		if err := store.CreateDevice(context.Background(), device); err != nil {
			t.Fatalf("seed device %s: %v", uuid, err)
		}
	}
	issuer := &fakeIssuer{}
	pol := &fakePolicy{decision: policy.Decision{
		Effect:                  policy.EffectAllow,
		PolicyID:                "test-policy",
		Reasons:                 []string{"TARGET_GROUP_MATCHED:test"},
		TTLCap:                  5 * time.Minute,
		RequiredApprovals:       requiredApprovals,
		ApproverDeviceUUID:      s5Approver1,
		ApproverFallback:        15 * time.Second,
		ApproverFallbackEnabled: true,
	}}
	auth := func(token, _ string) (ApproverPrincipal, error) {
		deviceUUID, ok := tokenSubject(token, "appr:")
		if !ok {
			return ApproverPrincipal{}, errors.New("bad approver token")
		}
		return ApproverPrincipal{Account: "CORP\\" + deviceUUID[len(deviceUUID)-4:], DeviceUUID: deviceUUID, AuthMethod: "WINDOWS_HELLO"}, nil
	}

	h.svc = svc
	h.devs = devs
	h.issuer = issuer
	h.policy = pol
	h.auth = auth
	h.keys = keys
	opts := CertificateOptions{
		Requests:         svc,
		Devices:          devs,
		Policy:           pol,
		Issuer:           issuer,
		ApproverAuth:     auth,
		RequirePeerCert:  false,
		PollAfterSeconds: 1,
		ApproverFallback: 15 * time.Second,
		Clock:            testClock{now: func() time.Time { return h.now }},
	}
	if mutate != nil {
		mutate(&opts)
	}
	handler := NewHandlerWithServices(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), DeviceOptions{}, opts)
	h.server = httptest.NewServer(handler)
	t.Cleanup(h.server.Close)
	return h
}

func (h *s5Harness) advance(d time.Duration) { h.now = h.now.Add(d) }

func (h *s5Harness) request(method, path, token string, body any, headers map[string]string) (*http.Response, []byte) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			h.t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, h.server.URL+path, reader)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	payload, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, payload
}

func createBody(approver string) contract.CertificateRequest {
	var approverPtr *contract.UUID
	if approver != "" {
		value := contract.UUID(approver)
		approverPtr = &value
	}
	return contract.CertificateRequest{
		PublicKey:  s5PublicKey,
		TTLSeconds: 300,
		Principals: []string{"alice"},
		Audit: contract.AuditContext{
			ConnectionMode:     "DIRECT",
			SubjectUUID:        contract.UUID(s5Subject1),
			SubjectAccount:     "alice@corp.example.com",
			SubjectType:        "HUMAN",
			ApproverDeviceUUID: approverPtr,
			InitiatorUUID:      contract.UUID(s5Initiator),
			InitiatorHostname:  "win-alice-01",
			InitiatorIP:        "10.10.20.15",
			InitiatorPlatform:  "WINDOWS",
			TargetUUID:         contract.UUID(s5Target),
			TargetHostname:     "prod-db-01",
			TargetIP:           "10.0.30.8",
			AppContext:         "ssh",
			AppContextSource:   "DECLARED",
		},
	}
}

func decisionBody(deviceUUID, decision string, revision int) contract.ApprovalDecisionRequest {
	body := contract.ApprovalDecisionRequest{
		Decision:         contract.ApprovalDecision(decision),
		ExpectedRevision: revision,
		Approver: contract.ApproverIdentity{
			Account:         "CORP\\alice",
			DeviceUUID:      contract.UUID(deviceUUID),
			Hostname:        "win-alice-02",
			IP:              "10.10.20.16",
			AuthMethod:      "WINDOWS_HELLO",
			AuthenticatedAt: time.Date(2026, 12, 9, 8, 0, 9, 0, time.UTC),
		},
	}
	if decision == string(contract.ApprovalDecisionDeny) {
		body.Reason = "not approved"
	}
	return body
}

func (h *s5Harness) create(approver string) contract.RequestReceipt {
	h.t.Helper()
	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, createBody(approver), map[string]string{"Idempotency-Key": "create-" + approver})
	if resp.StatusCode != http.StatusAccepted {
		h.t.Fatalf("create status=%d body=%s", resp.StatusCode, payload)
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		h.t.Fatal(err)
	}
	return receipt
}

func TestCreatePollApproveIssues(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	if receipt.Status != "PENDING" {
		t.Fatalf("status = %s", receipt.Status)
	}

	resp, payload := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll status=%d body=%s", resp.StatusCode, payload)
	}
	var status contract.CertificateStatusResponse
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "PENDING" || status.Certificate != nil || status.PollAfterSeconds == 0 {
		t.Fatalf("unexpected pending status: %+v", status)
	}

	resp, payload = h.postDecision(string(receipt.RequestID), "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, string(receipt.RequestID), "APPROVE", status.Revision), "decision-key-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}
	var decision contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &decision); err != nil {
		t.Fatal(err)
	}
	if decision.Status != "ISSUED" || !decision.CertificateReady {
		t.Fatalf("unexpected decision: %+v", decision)
	}

	resp, payload = h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll issued status=%d body=%s", resp.StatusCode, payload)
	}
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "ISSUED" || status.Certificate == nil {
		t.Fatalf("expected issued certificate: %+v", status)
	}
	if status.Certificate.KeyID != "sshca:"+string(receipt.RequestID) {
		t.Fatalf("key_id = %s", status.Certificate.KeyID)
	}
	for _, principal := range status.Certificate.Principals {
		if domain.IsUUID(principal) {
			t.Fatalf("device UUID leaked into principals: %v", status.Certificate.Principals)
		}
	}
}

func TestStatusETagReturns304(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	resp, _ := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, nil)
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag")
	}
	resp, payload := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID), "dev:"+s5Initiator, nil, map[string]string{"If-None-Match": etag})
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
}

func TestConcurrentDecisionOnlyOneWins(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)

	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for i, device := range []string{s5Approver1, s5Approver1} {
		wg.Add(1)
		go func(i int, device string) {
			defer wg.Done()
			resp, _ := h.postDecision(string(receipt.RequestID), "appr:"+device,
				h.signedDecision(device, string(receipt.RequestID), "APPROVE", 0), "race-decision-000"+string(rune('a'+i)))
			codes <- resp.StatusCode
		}(i, device)
	}
	wg.Wait()
	close(codes)
	var ok, conflict int
	for code := range codes {
		switch code {
		case http.StatusOK:
			ok++
		case http.StatusConflict:
			conflict++
		default:
			t.Fatalf("unexpected status %d", code)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("ok=%d conflict=%d, want 1/1", ok, conflict)
	}
}

func TestHeadlessApproverForbidden(t *testing.T) {
	h := newS5Harness(t, 1)
	resp, payload := h.request(http.MethodGet, "/v1/approvals/pending", "appr:"+s5Headless, nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "FORBIDDEN" {
		t.Fatalf("code = %s", problem.Code)
	}
}

func TestRevisionConflictReturns409(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)
	resp, payload := h.postDecision(string(receipt.RequestID), "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, string(receipt.RequestID), "APPROVE", 7), "stale-revision-0001")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "REVISION_CONFLICT" {
		t.Fatalf("code = %s", problem.Code)
	}
}

func TestLongPollSeesApproval(t *testing.T) {
	h := newS5Harness(t, 1)
	receipt := h.create(s5Approver1)

	result := make(chan contract.CertificateStatusResponse, 1)
	go func() {
		resp, payload := h.request(http.MethodGet, "/v1/certificates/"+string(receipt.RequestID)+"?wait_seconds=5", "dev:"+s5Initiator, nil, nil)
		if resp.StatusCode != http.StatusOK {
			result <- contract.CertificateStatusResponse{Status: "ERROR"}
			return
		}
		var status contract.CertificateStatusResponse
		_ = json.Unmarshal(payload, &status)
		result <- status
	}()

	time.Sleep(150 * time.Millisecond)
	resp, payload := h.postDecision(string(receipt.RequestID), "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, string(receipt.RequestID), "APPROVE", 0), "long-poll-key-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status=%d body=%s", resp.StatusCode, payload)
	}
	select {
	case status := <-result:
		if status.Status != "ISSUED" {
			t.Fatalf("long poll status = %s", status.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("long poll did not return")
	}
}

func TestTwoPersonApprovalRequiresDistinctSubjects(t *testing.T) {
	h := newS5Harness(t, 2)
	h.policy.decision.ApproverDeviceUUIDs = []string{s5Approver1, s5Approver2}
	receipt := h.create(s5Approver1)
	resp, payload := h.postDecision(string(receipt.RequestID), "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, string(receipt.RequestID), "APPROVE", 0), "first-approval-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d body=%s", resp.StatusCode, payload)
	}
	var first contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &first); err != nil {
		t.Fatal(err)
	}
	if first.Status != "APPROVED" || first.CertificateReady {
		t.Fatalf("unexpected first decision: %+v", first)
	}

	resp, payload = h.postDecision(string(receipt.RequestID), "appr:"+s5Approver2,
		h.signedDecision(s5Approver2, string(receipt.RequestID), "APPROVE", first.Revision), "second-approval-01")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second status=%d body=%s", resp.StatusCode, payload)
	}
	var second contract.ApprovalDecisionResponse
	if err := json.Unmarshal(payload, &second); err != nil {
		t.Fatal(err)
	}
	if second.Status != "ISSUED" || !second.CertificateReady {
		t.Fatalf("unexpected second decision: %+v", second)
	}
}

func TestPolicyDenyReturns403AndRecordsAudit(t *testing.T) {
	h := newS5Harness(t, 1)
	h.policy.decision = policy.Denied("test-policy", policy.ReasonTargetNotAllowed)
	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator, createBody(s5Approver1), map[string]string{"Idempotency-Key": "denied-create-0001"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, payload)
	}
	var problem Problem
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "FORBIDDEN" {
		t.Fatalf("code = %s", problem.Code)
	}
	events := h.store.Events()
	if len(events) < 2 {
		t.Fatalf("expected denial audit events, got %d", len(events))
	}
}
