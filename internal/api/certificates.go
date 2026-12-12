package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
)

// RequestService is the S1/S5 domain subset used by the certificate and
// approval HTTP handlers.
type RequestService interface {
	CreateRequest(ctx context.Context, req *domain.Request, idempotencyKey, requestHash string) (*domain.Request, bool, error)
	GetRequest(ctx context.Context, requestID string) (*domain.Request, error)
	Decide(ctx context.Context, requestID string, expectedRevision int64, actor domain.Actor, decision domain.Decision, reason, idempotencyKey, requestHash string) (*domain.Request, bool, error)
	MarkIssued(ctx context.Context, requestID string, expectedRevision int64, certificateJSON []byte) error
	MarkFailed(ctx context.Context, requestID string, expectedRevision int64, failure domain.Failure) error
	ListPendingRequests(ctx context.Context, subjectUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error)
	ListApprovals(ctx context.Context, requestID string) ([]domain.Approval, error)
}

// RoutedPendingApprovalLister is implemented by the domain service to include
// the device's primary route and two-person secondary routes, not just the
// request Subject. The optional interface keeps older test doubles working.
type RoutedPendingApprovalLister interface {
	ListPendingRequestsForApprover(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error)
}

// CertificateIssuer is the S4 signing boundary. It is an interface so S5 tests
// can use a fake signer without a KMS.
type CertificateIssuer interface {
	Issue(ctx context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error)
}

// ApproverPrincipal is the authenticated human/device from an approver token.
type ApproverPrincipal struct {
	Account    string
	DeviceUUID string
	AuthMethod string
}

// ApproverAuthenticator verifies an approverToken and its mTLS binding.
type ApproverAuthenticator func(token, mtlsFingerprint string) (ApproverPrincipal, error)

// CertificateOptions wires the S5 certificate/approval endpoints.
type CertificateOptions struct {
	Requests RequestService
	Devices  DeviceService
	Policy   policy.Provider
	Issuer   CertificateIssuer
	// ApproverAuth verifies approverToken. It is required for approval routes.
	ApproverAuth ApproverAuthenticator
	// RequirePeerCert rejects certificate/approval calls without an mTLS peer
	// certificate. It mirrors DeviceOptions.RequirePeerCert.
	RequirePeerCert  bool
	PollAfterSeconds int
	// RequireApprovalAssertion gates the device-signed approval assertion.
	// Nil means "require it": the secure default keeps older call sites and
	// test doubles from silently accepting token-only decisions. When false,
	// an absent assertion is accepted, but a presented assertion is still
	// verified and authenticated_at freshness is still enforced.
	RequireApprovalAssertion *bool
	// ApproverFallback is the service default exclusive window for the routed
	// GUI. A request-level policy value (Request.ApproverFallbackSeconds)
	// overrides it.
	ApproverFallback time.Duration
	// SourceIP resolves the observed transport address and reconciles it with
	// the declared endpoint IP. Nil means "transport peer only, no trusted
	// proxy headers and no VPN CIDRs".
	SourceIP *SourceIPResolver
	// Now and After are the injectable wait clock. Nil means the real clock.
	// Tests that advance time must inject both: mixing an injected Now with
	// time.After leaves the deadline and the poll tick on different clocks.
	Now    func() time.Time
	After  func(time.Duration) <-chan time.Time
	Logger *slog.Logger
}

func (o CertificateOptions) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// after returns the wait-loop tick channel. The default delegates to
// time.After so production keeps the real timer.
func (o CertificateOptions) after(d time.Duration) <-chan time.Time {
	if o.After != nil {
		return o.After(d)
	}
	return time.After(d)
}

func (o CertificateOptions) pollAfter() int {
	if o.PollAfterSeconds > 0 {
		return o.PollAfterSeconds
	}
	return 2
}

func (o CertificateOptions) fallback() time.Duration {
	if o.ApproverFallback > 0 {
		return o.ApproverFallback
	}
	return 15 * time.Second
}

// requireApprovalAssertion reports the effective assertion gate. A nil option
// is the secure default: require the assertion.
func (o CertificateOptions) requireApprovalAssertion() bool {
	if o.RequireApprovalAssertion == nil {
		return true
	}
	return *o.RequireApprovalAssertion
}

const (
	// approvalAssertionMaxAge bounds how old the approver token's
	// authenticated_at may be when a decision is submitted. The approver token
	// itself is much shorter-lived; this only rejects a stale, replayed body.
	approvalAssertionMaxAge = 5 * time.Minute
	// approvalAssertionClockSkew allows for device/CA clock drift in the same
	// way the request state machine does.
	approvalAssertionClockSkew = 30 * time.Second
)

// registerCertificateRoutes mounts the S5 endpoints. The route owner decides
// between real handlers and contract stubs; the central server does not filter
// certificate paths.
func registerCertificateRoutes(mux *http.ServeMux, opts CertificateOptions) {
	if opts.Requests == nil || opts.Policy == nil || opts.Issuer == nil {
		registerStub(mux, http.MethodPost, "/v1/certificates")
		registerStub(mux, http.MethodGet, "/v1/certificates/{request_id}")
		registerCertificateApprovalStubs(mux)
		return
	}
	mux.HandleFunc("POST /v1/certificates", func(w http.ResponseWriter, r *http.Request) {
		handleCreateCertificate(w, r, opts)
	})
	mux.HandleFunc("GET /v1/certificates/{request_id}", func(w http.ResponseWriter, r *http.Request) {
		handleGetCertificate(w, r, opts)
	})
	if opts.Devices == nil || opts.ApproverAuth == nil {
		registerCertificateApprovalStubs(mux)
		return
	}
	mux.HandleFunc("GET /v1/approvals/pending", func(w http.ResponseWriter, r *http.Request) {
		handleListPendingApprovals(w, r, opts)
	})
	mux.HandleFunc("GET /v1/approvals/{request_id}", func(w http.ResponseWriter, r *http.Request) {
		handleGetPendingApproval(w, r, opts)
	})
	mux.HandleFunc("POST /v1/approvals/{request_id}/decision", func(w http.ResponseWriter, r *http.Request) {
		handleDecideApproval(w, r, opts)
	})
}

func registerCertificateApprovalStubs(mux *http.ServeMux) {
	registerStub(mux, http.MethodGet, "/v1/approvals/pending")
	registerStub(mux, http.MethodGet, "/v1/approvals/{request_id}")
	registerStub(mux, http.MethodPost, "/v1/approvals/{request_id}/decision")
}
