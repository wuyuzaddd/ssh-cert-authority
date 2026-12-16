package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/store/memory"
)

// t152FailAuditRepo models an audit/outbox storage outage while delegating all
// other repository operations to a memory store. It injects the failure into
// both direct calls and repository transactions so rollback is exercised.
type t152FailAuditRepo struct {
	domain.Repository
	err error
}

func (r t152FailAuditRepo) AppendAudit(ctx context.Context, e audit.Event) error {
	if r.err != nil {
		return r.err
	}
	return r.Repository.AppendAudit(ctx, e)
}

func (r t152FailAuditRepo) WithTx(ctx context.Context, fn func(domain.Repository) error) error {
	return r.Repository.WithTx(ctx, func(tx domain.Repository) error {
		return fn(t152FailAuditRepo{Repository: tx, err: r.err})
	})
}

func t152SeedRequest() *domain.Request {
	return &domain.Request{
		RequestedTTLSeconds: 300,
		CertificatePurpose:  domain.PurposeStandard,
		Principals:          []string{"alice"},
		PublicKey:           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFUEKYtKIbnZAfHzv1NPWoJwq9grjDpDKUGC1A0370Zg alice@host",
		Audit: domain.AuditContext{
			ConnectionMode:    domain.ConnectionModeDirect,
			SubjectUUID:       s5Subject1,
			SubjectAccount:    s5Subject1Account,
			SubjectType:       domain.SubjectTypeHuman,
			InitiatorUUID:     s5Initiator,
			InitiatorHostname: "win-alice-01",
			InitiatorIP:       "10.10.20.15",
			InitiatorPlatform: domain.PlatformWindows,
			TargetUUID:        s5Target,
			TargetHostname:    "prod-db-01",
			TargetIP:          "10.0.30.8",
			AppContext:        "ssh",
			AppContextSource:  domain.AppContextSourceDeclared,
		},
		RequiredApprovals: 1,
	}
}

func TestT152PolicyProviderErrorFailsClosedAndRedacts(t *testing.T) {
	h := newS5Harness(t, 1)
	h.policy.decision = policy.Denied("t152-policy", policy.ReasonProviderUnavailable)
	h.policy.err = fmt.Errorf("%w: opa http://user:super-secret-password@opa:8181 Authorization: Bearer provider-token", policy.ErrProviderError)

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBody(s5Approver1), map[string]string{"Idempotency-Key": "t152-policy-error-0001"})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", resp.StatusCode, payload)
	}
	problem := requireProblemCode(t, resp, payload, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
	if problem.Detail != "policy provider unavailable" {
		t.Fatalf("detail = %q, want sanitized policy provider unavailable", problem.Detail)
	}
	for _, secret := range []string{"super-secret-password", "provider-token", "Bearer", "opa:8181"} {
		if strings.Contains(string(payload), secret) {
			t.Fatalf("policy error response leaked %q: %s", secret, payload)
		}
	}
	if h.issuer.calls != 0 {
		t.Fatalf("issuer called %d times after policy provider failure", h.issuer.calls)
	}
	var denied, issued int
	for _, event := range h.store.Events() {
		switch event.EventType {
		case audit.EventTypeIssuanceFailed:
			denied++
		case audit.EventTypeCertificateIssued:
			issued++
		}
		if strings.Contains(string(event.Payload), "super-secret-password") ||
			strings.Contains(string(event.Payload), "provider-token") {
			t.Fatalf("audit outbox leaked provider error detail: %s", event.Payload)
		}
	}
	if denied != 1 || issued != 0 {
		t.Fatalf("audit events denied=%d issued=%d, want 1/0", denied, issued)
	}
}

func TestT152SignerFailuresFailClosedAndRedact(t *testing.T) {
	cases := []struct {
		name       string
		code       signer.ErrorCode
		contract   string
		retryable  bool
		storeRetry bool
	}{
		{"kms unavailable", signer.CodeKMSUnavailable, "KMS_UNAVAILABLE", true, true},
		{"kms policy denied", signer.CodeKMSPolicyDenied, "KMS_POLICY_DENIED", false, false},
		{"signing timeout", signer.CodeSigningTimeout, "SIGNING_TIMEOUT", true, true},
		{"internal error", signer.CodeInternal, "INTERNAL_ERROR", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newS5Harness(t, 0)
			h.policy.decision.AutoSignAllowed = true
			secret := "Bearer sk-live-SUPER-SECRET-TOKEN PRIVATE KEY----- internal stack detail"
			h.issuer.err = &signer.Error{Code: tc.code, Retryable: tc.retryable, Err: errors.New(secret)}
			grant := h.signedLocalGrant(h.now, h.localGrant(h.now))
			resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
				createBodyWithGrant(grant), map[string]string{"Idempotency-Key": "t152-signer-fail-0001"})
			if resp.StatusCode != http.StatusAccepted {
				t.Fatalf("create status = %d, want 202: %s", resp.StatusCode, payload)
			}
			var receipt struct {
				RequestID string `json:"request_id"`
			}
			if err := json.Unmarshal(payload, &receipt); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(payload), "SUPER-SECRET") || strings.Contains(string(payload), "PRIVATE KEY") {
				t.Fatalf("create response leaked signer error: %s", payload)
			}

			resp, payload = h.request(http.MethodGet, "/v1/certificates/"+receipt.RequestID, "dev:"+s5Initiator, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("poll status = %d: %s", resp.StatusCode, payload)
			}
			var status struct {
				Status      string `json:"status"`
				Certificate any    `json:"certificate"`
				Failure     *struct {
					Code      string `json:"code"`
					Message   string `json:"message"`
					Retryable bool   `json:"retryable"`
				} `json:"failure"`
			}
			if err := json.Unmarshal(payload, &status); err != nil {
				t.Fatal(err)
			}
			if status.Status != "FAILED" || status.Certificate != nil || status.Failure == nil {
				t.Fatalf("unexpected failure status: %+v (%s)", status, payload)
			}
			if status.Failure.Code != tc.contract || status.Failure.Retryable != tc.storeRetry {
				t.Fatalf("failure = %+v, want code=%s retryable=%v", status.Failure, tc.contract, tc.storeRetry)
			}
			for _, forbidden := range []string{"SUPER-SECRET", "Bearer", "PRIVATE KEY", "internal stack"} {
				if strings.Contains(status.Failure.Message, forbidden) || strings.Contains(string(payload), forbidden) {
					t.Fatalf("failure response leaked %q: %s", forbidden, payload)
				}
			}
			issued := false
			for _, event := range h.store.Events() {
				if event.EventType == audit.EventTypeCertificateIssued {
					issued = true
				}
			}
			if issued {
				t.Fatal("signer failure emitted CERTIFICATE_ISSUED")
			}
			req, err := h.store.GetRequest(context.Background(), receipt.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			if req.Status != domain.StatusFailed || len(req.Certificate) != 0 {
				t.Fatalf("request state = %s cert=%d, want FAILED/no certificate", req.Status, len(req.Certificate))
			}
		})
	}
}

func TestT152AuditStorageFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	store := memory.New()
	failErr := errors.New("audit storage unavailable: postgres password=secret")
	svc := domain.NewService(t152FailAuditRepo{Repository: store, err: failErr}, domain.DefaultConfig()).
		WithClock(func() time.Time { return now })

	req := t152SeedRequest()
	req.ID = "e1520000-0000-4000-8000-000000000001"
	if _, _, err := svc.CreateRequest(ctx, req, "t152-audit-fail-0001", "t152-audit-hash"); err == nil {
		t.Fatal("CreateRequest succeeded while audit outbox was unavailable")
	}
	if _, err := store.GetRequest(ctx, req.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("failed request was persisted: %v", err)
	}
	if len(store.Events()) != 0 {
		t.Fatalf("audit failure left %d audit events", len(store.Events()))
	}
	if _, err := store.GetIdempotency(ctx, "createCertificateRequest", "t152-audit-fail-0001"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("failed transaction left idempotency state: %v", err)
	}

	// Audit ingestion must also roll back the batch row and chain when the
	// outbox append fails inside the transaction.
	auditDeviceSigner := newT58Signer(t, t58Device1)
	device := auditDeviceSigner.device(t)
	batchBytes := auditDeviceSigner.batch(t, t58Batch1, []map[string]any{t58Event(0, 300)})
	parsed, err := audit.ParseBatch(batchBytes)
	if err != nil {
		t.Fatal(err)
	}
	auditStore := memory.New()
	auditSvc := domain.NewAuditService(t152FailAuditRepo{Repository: auditStore, err: failErr})
	if _, err := auditSvc.IngestBatch(ctx, device, parsed); err == nil {
		t.Fatal("audit ingestion succeeded while outbox storage was unavailable")
	}
	if len(auditStore.Events()) != 0 {
		t.Fatalf("failed audit ingestion left %d events", len(auditStore.Events()))
	}
	if _, err := auditStore.GetAuditBatch(ctx, t58Batch1); !errors.Is(err, domain.ErrAuditBatchNotFound) && !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("failed audit ingestion left a batch row: %v", err)
	}
}

func TestT152StorageUnavailableMapsToStable503(t *testing.T) {
	wrapped := fmt.Errorf("%w: dial tcp db:5432 password=supersecret", domain.ErrStorageUnavailable)
	cases := []struct {
		name   string
		status int
		body   string
		write  func(*testing.T, http.ResponseWriter, http.Request)
	}{
		{
			name: "domain",
			write: func(t *testing.T, w http.ResponseWriter, r http.Request) {
				writeDomainProblem(w, &r, wrapped, problemCertificate)
			},
		},
		{
			name: "trust",
			write: func(t *testing.T, w http.ResponseWriter, r http.Request) {
				writeTrustProblem(w, &r, wrapped)
			},
		},
		{
			name: "audit",
			write: func(t *testing.T, w http.ResponseWriter, r http.Request) {
				writeAuditProblem(w, &r, wrapped)
			},
		},
		{
			name: "break glass",
			write: func(t *testing.T, w http.ResponseWriter, r http.Request) {
				writeBreakGlassProblem(w, &r, wrapped)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/test", nil)
			rec := httptest.NewRecorder()
			tc.write(t, rec, *req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", rec.Code)
			}
			problem := decodeProblem(t, rec.Body.Bytes())
			if problem.Code != "SERVICE_UNAVAILABLE" {
				t.Fatalf("code = %s, want SERVICE_UNAVAILABLE", problem.Code)
			}
			if strings.Contains(rec.Body.String(), "supersecret") || strings.Contains(rec.Body.String(), "dial tcp") {
				t.Fatalf("503 response leaked storage error: %s", rec.Body.String())
			}
		})
	}
}

func TestT152OperationalSurfaceIsNotInClientContractAndMetrics404(t *testing.T) {
	docs := loadContractDocs(t)
	paths, _ := docs.openAPI["paths"].(map[string]any)
	for path := range paths {
		lower := strings.ToLower(path)
		for _, forbidden := range []string{"healthz", "readyz", "metrics"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("client OpenAPI must not expose internal operational path %q", path)
			}
		}
		if strings.Contains(lower, "enrollment") && strings.Contains(lower, "token") {
			t.Fatalf("client OpenAPI must not expose an enrollment-token management endpoint %q", path)
		}
	}

	okProbe := func(context.Context) error { return nil }
	handler := NewHandlerWithProbes(Probes{Database: okProbe, Signer: okProbe}, nil,
		DeviceOptions{}, CertificateOptions{}, TrustOptions{}, AuditOptions{}, BreakGlassOptions{})
	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusOK},
		{http.MethodGet, "/metrics", http.StatusNotFound},
		{http.MethodPost, "/v1/enrollment-tokens", http.StatusNotFound},
		{http.MethodGet, "/v1/not-a-route", http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.status {
			t.Fatalf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.status)
		}
		if tc.path == "/metrics" && strings.Contains(rec.Body.String(), "device_uuid") {
			t.Fatalf("/metrics leaked business data: %s", rec.Body.String())
		}
	}
}

func TestT152AuditAndLogsRedactionScan(t *testing.T) {
	var logs strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Logger = logger
	})
	receipt := h.create(s5Approver1)
	requestID := string(receipt.RequestID)
	resp, payload := h.postDecision(requestID, "appr:"+s5Approver1,
		h.signedDecision(s5Approver1, requestID, "APPROVE", receipt.Revision), "t152-redaction-0001")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decision status = %d: %s", resp.StatusCode, payload)
	}
	// Trigger auth failure paths with distinctive bearer tokens.
	for _, bad := range []string{"Bearer t152-secret-bad-token", "Bearer " + strings.Repeat("x", 64)} {
		req, _ := http.NewRequest(http.MethodGet, h.server.URL+"/v1/approvals/pending", nil)
		req.Header.Set("Authorization", bad)
		failed, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(failed.Body)
		failed.Body.Close()
		if failed.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad token status = %d, want 401", failed.StatusCode)
		}
		if strings.Contains(string(raw), "t152-secret-bad-token") || strings.Contains(string(raw), strings.Repeat("x", 64)) {
			t.Fatalf("auth error response echoed token: %s", raw)
		}
	}
	logText := logs.String()
	for _, forbidden := range []string{"t152-secret-bad-token", "Authorization", "Bearer", "PRIVATE KEY", "certificate_token"} {
		if strings.Contains(logText, forbidden) {
			t.Fatalf("logs leaked %q: %s", forbidden, logText)
		}
	}
	for _, event := range h.store.Events() {
		body := string(event.Payload)
		for _, forbidden := range []string{"PRIVATE KEY", "Authorization", "Bearer ", "device_token", "approver_token"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("audit event %s leaked %q: %s", event.EventType, forbidden, body)
			}
		}
	}
}

// t152RoundTripFunc lets a test exercise the real OPAProvider transport error
// path with an emulated provider error that embeds a secret URL and token.
type t152RoundTripFunc func(*http.Request) (*http.Response, error)

func (f t152RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestT152RealOPAProviderErrorRedactsHTTPAndAuditPolicyReasons(t *testing.T) {
	secretURL := "http://user:super-secret-password@opa.internal:8181/v1/data/sshca/decision"
	provider, err := policy.NewOPAProvider(policy.OPAConfig{
		URL: secretURL,
		Client: &http.Client{Transport: t152RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("Post %q: dial tcp opa.internal:8181: Authorization: Bearer provider-token", secretURL)
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := newS5HarnessWithOptions(t, 1, func(opts *CertificateOptions) {
		opts.Policy = provider
	})

	resp, payload := h.request(http.MethodPost, "/v1/certificates", "dev:"+s5Initiator,
		createBody(s5Approver1), map[string]string{"Idempotency-Key": "t152-real-opa-error-0001"})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", resp.StatusCode, payload)
	}
	problem := requireProblemCode(t, resp, payload, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
	if problem.Detail != "policy provider unavailable" {
		t.Fatalf("detail = %q, want sanitized policy provider unavailable", problem.Detail)
	}
	for _, secret := range []string{"super-secret-password", "provider-token", "Bearer", "opa.internal:8181"} {
		if strings.Contains(string(payload), secret) {
			t.Fatalf("policy error response leaked %q: %s", secret, payload)
		}
	}

	var requestID string
	sawPolicyReasons := 0
	for _, event := range h.store.Events() {
		if event.EventType == audit.EventTypeRequestReceived {
			requestID = event.RequestID
		}
		body := string(event.Payload)
		for _, secret := range []string{"super-secret-password", "provider-token", "opa.internal:8181"} {
			if strings.Contains(body, secret) {
				t.Fatalf("audit event %s leaked %q: %s", event.EventType, secret, body)
			}
		}
		var eventPayload map[string]any
		if err := json.Unmarshal(event.Payload, &eventPayload); err != nil {
			t.Fatal(err)
		}
		if reasons, ok := eventPayload["Policy_Reasons"]; ok {
			sawPolicyReasons++
			list, ok := reasons.([]any)
			if !ok || len(list) != 1 || list[0] != policy.ReasonProviderUnavailable {
				t.Fatalf("audit event %s Policy_Reasons = %#v, want [%s]", event.EventType, reasons, policy.ReasonProviderUnavailable)
			}
		}
	}
	if requestID == "" || sawPolicyReasons == 0 {
		t.Fatalf("audit events did not persist Policy_Reasons (requestID=%q saw=%d)", requestID, sawPolicyReasons)
	}
	req, err := h.store.GetRequest(context.Background(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.PolicyReasons) != 1 || req.PolicyReasons[0] != policy.ReasonProviderUnavailable {
		t.Fatalf("persisted PolicyReasons = %v, want [%s]", req.PolicyReasons, policy.ReasonProviderUnavailable)
	}
	if req.Status != domain.StatusDenied {
		t.Fatalf("request status = %s, want DENIED", req.Status)
	}
}
