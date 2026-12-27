package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

const (
	tlsDevice  = "d0000000-0000-4000-8000-000000000011"
	tlsSubject = "c0000000-0000-4000-8000-000000000011"
)

type tlsHarness struct {
	t          *testing.T
	server     *httptest.Server
	store      *memory.Store
	service    *domain.DeviceService
	tokens     *devicetoken.Manager
	adminTok   string
	serverCA   *x509.CertPool
	breakGlass *domain.BreakGlassService
	testClock  *testClock
}

// testClock is a mutable UTC clock shared with the BreakGlass service in the
// TLS harness so idempotent replays can be exercised past the 24h window.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.UTC()
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *testClock) After(d time.Duration) <-chan time.Time {
	return time.After(d)
}

func newTLSHarness(t *testing.T) *tlsHarness {
	t.Helper()
	return newTLSHarnessWithOptions(t, true)
}

type tlsCertificateDeps struct {
	Policy policy.Provider
	Issuer func(clock func() time.Time) api.CertificateIssuer
}

// newTLSHarnessWithOptions builds the real S2+S5 handler stack over TLS.
// rejectRevokedAtHandshake mirrors cmd/ca-service's TLS-level revocation; tests
// that exercise the API-level defense-in-depth guards disable it so a revoked
// client certificate can still reach the handler.
func newTLSHarnessWithOptions(t *testing.T, rejectRevokedAtHandshake bool) *tlsHarness {
	t.Helper()
	return newTLSHarnessWithDeps(t, rejectRevokedAtHandshake, tlsCertificateDeps{})
}

func newTLSHarnessWithDeps(t *testing.T, rejectRevokedAtHandshake bool, deps tlsCertificateDeps) *tlsHarness {
	t.Helper()
	return newTLSHarnessWithDepsAndLogger(t, rejectRevokedAtHandshake, deps,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func newTLSHarnessWithDepsAndLogger(t *testing.T, rejectRevokedAtHandshake bool, deps tlsCertificateDeps, logger *slog.Logger) *tlsHarness {
	t.Helper()
	ca, err := deviceca.NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	tokens, err := devicetoken.NewManager([]byte("0123456789abcdef0123456789abcdef"), devicetoken.TTLs{Device: time.Minute, Admin: time.Minute, Approver: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	clock := &testClock{now: time.Now().UTC()}
	service := domain.NewDeviceService(store, domain.DefaultDeviceConfig(), ca, tokens).WithClock(clock.Now)
	requests := domain.NewService(store, domain.DefaultConfig()).WithClock(clock.Now)
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	breakGlass := domain.NewBreakGlassService(store, logger).WithClock(clock.Now)
	adminAuth := func(token string) (string, error) {
		claims, err := tokens.VerifyAdminToken(token)
		if err != nil {
			return "", err
		}
		return claims.Subject, nil
	}
	policyProvider := deps.Policy
	if policyProvider == nil {
		policyProvider = tlsAllowPolicy{}
	}
	var issuer api.CertificateIssuer = tlsUnusedIssuer{}
	if deps.Issuer != nil {
		issuer = deps.Issuer(clock.Now)
	}
	handler := api.NewHandlerWithAll(nil, logger, api.DeviceOptions{
		Service:         service,
		Admin:           adminAuth,
		RequirePeerCert: true,
	}, api.CertificateOptions{
		Requests:   requests,
		Devices:    service,
		Policy:     policyProvider,
		Issuer:     issuer,
		BreakGlass: breakGlass,
		ApproverAuth: func(token, fingerprint string) (api.ApproverPrincipal, error) {
			claims, err := tokens.VerifyApproverToken(token, fingerprint)
			if err != nil {
				return api.ApproverPrincipal{}, err
			}
			return api.ApproverPrincipal{
				Account:    claims.Subject,
				DeviceUUID: claims.DeviceUUID,
				AuthMethod: claims.AMR,
			}, nil
		},
		RequirePeerCert: true,
		Clock:           clock,
	}, api.TrustOptions{}, api.AuditOptions{}, api.BreakGlassOptions{
		Service:         breakGlass,
		Devices:         service,
		Admin:           adminAuth,
		RequirePeerCert: true,
		Clock:           clock,
	})

	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientCAs:  ca.ClientCAPool(),
		ClientAuth: tls.VerifyClientCertIfGiven,
		VerifyConnection: func(state tls.ConnectionState) error {
			if !rejectRevokedAtHandshake {
				return nil
			}
			if len(state.PeerCertificates) == 0 {
				return nil
			}
			// Mirrors cmd/ca-service: a revoked device is rejected during the
			// TLS handshake.
			device, err := store.GetDevice(context.Background(), state.PeerCertificates[0].Subject.CommonName)
			if err != nil {
				return err
			}
			if device.RevokedAt != nil {
				return domain.ErrDeviceRevoked
			}
			return nil
		},
	}
	server.StartTLS()

	serverCA := x509.NewCertPool()
	serverCA.AddCert(server.Certificate())

	h := &tlsHarness{
		t:          t,
		server:     server,
		store:      store,
		service:    service,
		tokens:     tokens,
		serverCA:   serverCA,
		breakGlass: breakGlass,
		testClock:  clock,
	}
	h.adminTok, _, err = tokens.IssueAdminToken("admin@corp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return h
}

func (h *tlsHarness) enrollmentToken(deviceUUID, clientType string) string {
	h.t.Helper()
	token, err := h.service.IssueEnrollmentToken(context.Background(), domain.EnrollmentTokenSpec{
		DeviceUUID:     deviceUUID,
		ClientType:     domain.ClientType(clientType),
		SubjectUUID:    tlsSubject,
		SubjectAccount: "alice@corp.example.com",
		SubjectType:    domain.SubjectTypeHuman,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

func makeCSR(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "client"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), key
}

func (h *tlsHarness) postEnroll(deviceUUID, clientType, subjectUUID, token string, csrPEM []byte, idemKey string) (int, []byte) {
	h.t.Helper()
	body, err := json.Marshal(contract.DeviceEnrollmentRequest{
		DeviceUUID:     contract.UUID(deviceUUID),
		Hostname:       "win-gui-01",
		Platform:       contract.PlatformWindows,
		ClientType:     contract.ClientType(clientType),
		SubjectUUID:    contract.UUID(subjectUUID),
		SubjectAccount: "alice@corp.example.com",
		CSRPEM:         string(csrPEM),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/devices/enroll", bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", idemKey)

	resp, err := h.server.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func (h *tlsHarness) enroll(deviceUUID, clientType, token string, csrPEM []byte, idemKey string) (*contract.DeviceEnrollmentResponse, int) {
	h.t.Helper()
	status, raw := h.postEnroll(deviceUUID, clientType, tlsSubject, token, csrPEM, idemKey)
	if status != http.StatusCreated {
		return nil, status
	}
	var out contract.DeviceEnrollmentResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		h.t.Fatalf("decode response: %v (%s)", err, raw)
	}
	return &out, status
}

func (h *tlsHarness) clientWithCert(certPEM string, key ed25519.PrivateKey) *http.Client {
	h.t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		h.t.Fatal("bad client certificate PEM")
	}
	cert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      h.serverCA,
				Certificates: []tls.Certificate{cert},
			},
		},
	}
}

func (h *tlsHarness) revoke(client *http.Client, deviceUUID string) int {
	h.t.Helper()
	body, _ := json.Marshal(contract.DeviceRevocationRequest{Reason: "device stolen"})
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/devices/"+deviceUUID+"/revoke", bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+h.adminTok)
	req.Header.Set("Idempotency-Key", "idem-revoke-0000000001")
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("revoke request: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

type tlsAllowPolicy struct{}

func (tlsAllowPolicy) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision{
		Effect:            policy.EffectAllow,
		PolicyID:          "tls-test-policy",
		TTLCap:            5 * time.Minute,
		RequiredApprovals: 1,
	}, nil
}

type tlsUnusedIssuer struct{}

func (tlsUnusedIssuer) Issue(context.Context, signer.IssueRequest) (*signer.IssuedCertificate, error) {
	return nil, errors.New("issuer is not used by the revocation cascade test")
}

func (h *tlsHarness) do(client *http.Client, method, path, token string, body []byte, idempotencyKey string) (int, []byte) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, h.server.URL+path, reader)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func requireProblemCode(t *testing.T, raw []byte, want string) {
	t.Helper()
	var problem api.Problem
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatalf("decode problem response: %v (%s)", err, raw)
	}
	if problem.Code != want {
		t.Fatalf("problem code = %q, want %q (%s)", problem.Code, want, raw)
	}
}

// TestRevocationBlocksApprovalAndDeviceAPIs proves the API-level guards that
// complement the TLS handshake rejection: a revoked GUI device can no longer
// list approvals, even if its certificate still completes a handshake, and its
// device token no longer authenticates certificate requests.
func TestRevocationBlocksApprovalAndDeviceAPIs(t *testing.T) {
	h := newTLSHarnessWithOptions(t, false)
	csr, key := makeCSR(t)

	enrolled, status := h.enroll(tlsDevice, string(domain.ClientTypeWindowsGUI), h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI)), csr, "idem-enroll-0000000012")
	if status != http.StatusCreated {
		t.Fatalf("enrol status = %d", status)
	}
	device, err := h.store.GetDevice(context.Background(), tlsDevice)
	if err != nil {
		t.Fatal(err)
	}
	if !device.ApprovalCapable || device.MTLSFingerprintSHA256 == "" {
		t.Fatalf("unexpected enrolled device: %+v", device)
	}
	approverToken, _, err := h.tokens.IssueApproverToken("CORP\\alice", tlsDevice, "WINDOWS_HELLO", device.MTLSFingerprintSHA256)
	if err != nil {
		t.Fatal(err)
	}

	client := h.clientWithCert(enrolled.MTLSCertificatePEM, key)
	statusCode, raw := h.do(client, http.MethodGet, "/v1/approvals/pending", approverToken, nil, "")
	if statusCode != http.StatusOK {
		t.Fatalf("approval inbox before revocation = %d (%s)", statusCode, raw)
	}

	if code := h.revoke(client, tlsDevice); code != http.StatusAccepted {
		t.Fatalf("revoke status = %d", code)
	}

	// Fresh handshake: the API guard, not the TLS verifier, must reject it.
	afterClient := h.clientWithCert(enrolled.MTLSCertificatePEM, key)
	statusCode, raw = h.do(afterClient, http.MethodGet, "/v1/approvals/pending", approverToken, nil, "")
	if statusCode != http.StatusForbidden {
		t.Fatalf("approval inbox after revocation = %d, want 403 (%s)", statusCode, raw)
	}
	requireProblemCode(t, raw, "FORBIDDEN")

	statusCode, raw = h.do(afterClient, http.MethodPost, "/v1/certificates", enrolled.DeviceToken, []byte("{}"), "idem-after-revoke-0001")
	if statusCode != http.StatusForbidden {
		t.Fatalf("device token after revocation = %d, want 403 (%s)", statusCode, raw)
	}
	requireProblemCode(t, raw, "FORBIDDEN")
}

func TestEnrollmentAndRevocationOverRealTLS(t *testing.T) {
	h := newTLSHarness(t)
	csr, key := makeCSR(t)

	enrolled, status := h.enroll(tlsDevice, string(domain.ClientTypeWindowsGUI), h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI)), csr, "idem-enroll-0000000001")
	if status != http.StatusCreated {
		t.Fatalf("enrol status = %d", status)
	}
	if !enrolled.ApprovalCapable || enrolled.ClientType != contract.ClientTypeWindowsGUI {
		t.Fatalf("unexpected enrolment response: %+v", enrolled)
	}
	if enrolled.DeviceToken == "" || enrolled.MTLSCertificatePEM == "" {
		t.Fatal("missing device token or mTLS certificate")
	}

	client := h.clientWithCert(enrolled.MTLSCertificatePEM, key)
	if code := h.revoke(client, tlsDevice); code != http.StatusAccepted {
		t.Fatalf("revoke status = %d", code)
	}

	device, err := h.store.GetDevice(context.Background(), tlsDevice)
	if err != nil {
		t.Fatal(err)
	}
	if device.RevokedAt == nil || device.ApprovalCapable {
		t.Fatalf("device not revoked: %+v", device)
	}

	// A fresh TLS handshake with the now-revoked device certificate must fail.
	revokedClient := h.clientWithCert(enrolled.MTLSCertificatePEM, key)
	resp, err := revokedClient.Get(h.server.URL + "/healthz")
	if err == nil {
		resp.Body.Close()
		t.Fatal("revoked device certificate still completed a TLS handshake")
	}
}

func TestEnrollmentRejectsInvalidCSR(t *testing.T) {
	h := newTLSHarness(t)
	_, status := h.enroll(tlsDevice, string(domain.ClientTypeWindowsGUI), h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI)), []byte("not a csr"), "idem-enroll-0000000003")
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", status)
	}
}

func TestEnrollmentTokenReplayReturns401(t *testing.T) {
	h := newTLSHarness(t)
	csr, _ := makeCSR(t)
	token := h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI))
	if _, status := h.enroll(tlsDevice, string(domain.ClientTypeWindowsGUI), token, csr, "idem-enroll-0000000004"); status != http.StatusCreated {
		t.Fatalf("first enrol status = %d", status)
	}
	// Same token, different Idempotency-Key. The helper hard-codes the key, so
	// this exercises the one-time token guard rather than idempotent replay.
	if _, status := h.enroll(tlsDevice, string(domain.ClientTypeWindowsGUI), token, csr, "idem-enroll-0000000005"); status != http.StatusUnauthorized {
		t.Fatalf("replay status = %d, want 401", status)
	}
}

func TestClientCannotForgeApprovalCapable(t *testing.T) {
	h := newTLSHarness(t)
	csr, _ := makeCSR(t)
	body := map[string]any{
		"device_uuid":     tlsDevice,
		"hostname":        "win-gui-01",
		"platform":        "WINDOWS",
		"client_type":     "LINUX_HEADLESS",
		"subject_uuid":    tlsSubject,
		"subject_account": "alice@corp.example.com",
		"csr_pem":         string(csr),
		// Not part of the frozen request schema: must be rejected.
		"approval_capable": true,
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/devices/enroll", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+h.enrollmentToken(tlsDevice, string(domain.ClientTypeLinuxHeadless)))
	req.Header.Set("Idempotency-Key", "idem-enroll-0000000002")
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for unknown field", resp.StatusCode)
	}
}

func TestHeadlessEnrollmentIsNotApprovalCapable(t *testing.T) {
	h := newTLSHarness(t)
	csr, _ := makeCSR(t)
	result, status := h.enroll(tlsDevice, string(domain.ClientTypeLinuxHeadless), h.enrollmentToken(tlsDevice, string(domain.ClientTypeLinuxHeadless)), csr, "idem-enroll-0000000006")
	if status != http.StatusCreated {
		t.Fatalf("status = %d", status)
	}
	if result.ApprovalCapable {
		t.Fatal("LINUX_HEADLESS must not be approval capable")
	}
}

func TestHeadlessTokenCannotEnrollAsGUI(t *testing.T) {
	h := newTLSHarness(t)
	csr, _ := makeCSR(t)
	token := h.enrollmentToken(tlsDevice, string(domain.ClientTypeLinuxHeadless))

	status, raw := h.postEnroll(tlsDevice, string(domain.ClientTypeWindowsGUI), tlsSubject, token, csr, "idem-enroll-0000000007")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", status, raw)
	}
	var problem api.Problem
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "DEVICE_MISMATCH" {
		t.Fatalf("code = %s, want DEVICE_MISMATCH", problem.Code)
	}
}

func TestGUTokenCannotEnrollAsHeadless(t *testing.T) {
	h := newTLSHarness(t)
	csr, _ := makeCSR(t)
	token := h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI))

	status, raw := h.postEnroll(tlsDevice, string(domain.ClientTypeLinuxHeadless), tlsSubject, token, csr, "idem-enroll-0000000008")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", status, raw)
	}
	var problem api.Problem
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "DEVICE_MISMATCH" {
		t.Fatalf("code = %s, want DEVICE_MISMATCH", problem.Code)
	}
}

func TestEnrollmentSubjectMismatchReturnsDeviceMismatch(t *testing.T) {
	h := newTLSHarness(t)
	csr, _ := makeCSR(t)
	token := h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI))
	otherSubject := "c0000000-0000-4000-8000-0000000000ff"

	status, raw := h.postEnroll(tlsDevice, string(domain.ClientTypeWindowsGUI), otherSubject, token, csr, "idem-enroll-0000000009")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", status, raw)
	}
	var problem api.Problem
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Code != "DEVICE_MISMATCH" {
		t.Fatalf("code = %s, want DEVICE_MISMATCH", problem.Code)
	}
}

type denyApprovalPolicy struct{}

func (denyApprovalPolicy) EvaluateApprovalCapability(context.Context, domain.ApprovalCapabilityInput) (domain.ApprovalCapabilityDecision, error) {
	return domain.ApprovalCapabilityDecision{
		Allowed:  false,
		PolicyID: "deny-approval-policy",
		Reasons:  []string{"APPROVAL_CAPABILITY_DENIED_BY_POLICY"},
	}, nil
}

type allowApprovalPolicy struct{}

func (allowApprovalPolicy) EvaluateApprovalCapability(context.Context, domain.ApprovalCapabilityInput) (domain.ApprovalCapabilityDecision, error) {
	return domain.ApprovalCapabilityDecision{Allowed: true, PolicyID: "allow-approval-policy"}, nil
}

func TestPolicyDeniedGUIRegistersWithoutApprovalCapability(t *testing.T) {
	h := newTLSHarness(t)
	h.service.WithApprovalPolicy(denyApprovalPolicy{})
	csr, _ := makeCSR(t)

	result, status := h.enroll(tlsDevice, string(domain.ClientTypeWindowsGUI),
		h.enrollmentToken(tlsDevice, string(domain.ClientTypeWindowsGUI)), csr, "idem-enroll-0000000010")
	if status != http.StatusCreated {
		t.Fatalf("status = %d, want 201", status)
	}
	if result.ApprovalCapable {
		t.Fatal("policy-denied GUI must not be approval capable")
	}
	if result.ClientType != contract.ClientTypeWindowsGUI {
		t.Fatalf("client_type = %s, want WINDOWS_GUI", result.ClientType)
	}

	events := h.store.DeviceEvents()
	if len(events) != 1 {
		t.Fatalf("device events = %d, want 1", len(events))
	}
	details := events[0].Details
	if details["approval_capability_policy_id"] != "deny-approval-policy" {
		t.Fatalf("missing policy id in audit: %+v", details)
	}
	reasons, ok := details["approval_capability_reasons"].([]any)
	if !ok || len(reasons) != 1 || reasons[0] != "APPROVAL_CAPABILITY_DENIED_BY_POLICY" {
		t.Fatalf("missing policy reason in audit: %+v", details)
	}
}

func TestPolicyCannotGrantHeadlessApprovalOverTLS(t *testing.T) {
	h := newTLSHarness(t)
	h.service.WithApprovalPolicy(allowApprovalPolicy{})
	csr, _ := makeCSR(t)

	result, status := h.enroll(tlsDevice, string(domain.ClientTypeLinuxHeadless),
		h.enrollmentToken(tlsDevice, string(domain.ClientTypeLinuxHeadless)), csr, "idem-enroll-0000000011")
	if status != http.StatusCreated {
		t.Fatalf("status = %d, want 201", status)
	}
	if result.ApprovalCapable {
		t.Fatal("policy must not grant approval capability to a headless device")
	}
}
