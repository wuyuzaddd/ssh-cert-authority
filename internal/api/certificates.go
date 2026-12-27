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

// IssuedRequestMarker is implemented by the domain service to return the
// post-issuance request state without a follow-up GetRequest query. Older
// RequestService doubles keep using MarkIssued plus GetRequest.
type IssuedRequestMarker interface {
	MarkIssuedRequest(ctx context.Context, requestID string, expectedRevision int64, certificateJSON []byte) (*domain.Request, error)
}

// DeviceSubjectAuthenticator is an optional device-service capability that
// returns the authenticated device and its Subject together.
type DeviceSubjectAuthenticator interface {
	AuthenticateDeviceWithSubject(ctx context.Context, token, mtlsFingerprint string) (*domain.Device, *domain.Subject, error)
}

// DeviceRequestAuthenticator is an optional device-service capability that
// returns the authenticated device and a request row in one lookup.
type DeviceRequestAuthenticator interface {
	AuthenticateDeviceWithRequest(ctx context.Context, token, mtlsFingerprint, requestID string) (*domain.Device, *domain.Request, error)
}

// IdempotentRequestLookup is implemented by the domain service so the
// certificate-create handler can return a stored idempotent result before
// re-validating time-sensitive inputs (for example an entitlement later
// revoked or expired). It stays optional for existing RequestService doubles.
type IdempotentRequestLookup interface {
	LookupCreateRequestIdempotency(ctx context.Context, idempotencyKey, requestHash string) (*domain.Request, bool, error)
}

// PreloadedDecisionService is implemented by the domain service to reuse the
// request/approval rows already loaded for the routing check. Older service
// doubles keep using Decide.
type PreloadedDecisionService interface {
	DecideWithPreloaded(ctx context.Context, requestID string, expectedRevision int64, actor domain.Actor, decision domain.Decision, reason, idempotencyKey, requestHash string, req *domain.Request, approvals []domain.Approval) (*domain.Request, bool, error)
}

// RoutedPendingApprovalLister is implemented by the domain service to include
// the device's primary route and two-person secondary routes, not just the
// request Subject. The optional interface keeps older test doubles working.
type RoutedPendingApprovalLister interface {
	ListPendingRequestsForApprover(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, error)
}

// PendingApprovalPageLoader combines pending candidates and their approvals in
// one lookup. It is optional so older RequestService doubles keep working.
type PendingApprovalPageLoader interface {
	ListPendingRequestsForApproverWithApprovals(ctx context.Context, subjectUUID, deviceUUID string, after *domain.RequestCursor, limit int) ([]*domain.Request, map[string][]domain.Approval, error)
}

// PendingApprovalBatchLoader is implemented by request services that can load
// the approval rows for a whole raw candidate page in one call. It is optional
// like RoutedPendingApprovalLister: a service that only exposes ListApprovals
// keeps working through the per-candidate fallback.
type PendingApprovalBatchLoader interface {
	ListApprovalsForRequests(ctx context.Context, requestIDs []string) (map[string][]domain.Approval, error)
}

// RoutingDenialRecorder is implemented by the domain service to persist the
// decide-time APPROVAL_ROUTING_DENIED audit event. It is optional so existing
// RequestService test doubles keep compiling; without it the denial stays
// log-only. Recording is best-effort: the caller still returns 403 when the
// outbox write fails.
type RoutingDenialRecorder interface {
	RecordRoutingDenial(ctx context.Context, requestID string, actor domain.Actor, reason string) error
}

// CertificateIssuer is the S4 signing boundary. It is an interface so S5 tests
// can use a fake signer without a KMS.
type CertificateIssuer interface {
	Issue(ctx context.Context, req signer.IssueRequest) (*signer.IssuedCertificate, error)
}

// BreakGlassEntitlementLookup is the S12 entitlement read boundary used to
// authorize BREAK_GLASS_CACHE certificate issuance/renewal.
type BreakGlassEntitlementLookup interface {
	GetEntitlement(ctx context.Context, entitlementID string) (*domain.BreakGlassEntitlement, error)
}

// ApproverPrincipal is the authenticated human/device from an approver token.
type ApproverPrincipal struct {
	Account    string
	DeviceUUID string
	AuthMethod string
}

// ApproverAuthenticator verifies an approverToken and its mTLS binding.
type ApproverAuthenticator func(token, mtlsFingerprint string) (ApproverPrincipal, error)

// Clock is the injectable time source for certificate handlers. Production
// uses systemClock; tests substitute a fake to advance time without sleeping.
type Clock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

// systemClock is the production Clock. Delegating both halves to the standard
// library keeps the status deadline and its poll tick on one clock.
type systemClock struct{}

// Now returns the real current time.
func (systemClock) Now() time.Time { return time.Now().UTC() }

// After returns the real timer channel.
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// CertificateOptions wires the S5 certificate/approval endpoints.
type CertificateOptions struct {
	Requests   RequestService
	Devices    DeviceService
	Policy     policy.Provider
	Issuer     CertificateIssuer
	BreakGlass BreakGlassEntitlementLookup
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
	// Clock is the injectable time source. Nil means systemClock, the real
	// clock.
	Clock  Clock
	Logger *slog.Logger
}

// clock returns the configured Clock, defaulting to the real one.
func (o CertificateOptions) clock() Clock {
	if o.Clock != nil {
		return o.Clock
	}
	return systemClock{}
}

func (o CertificateOptions) now() time.Time {
	return o.clock().Now().UTC()
}

// after returns the wait-loop tick channel.
func (o CertificateOptions) after(d time.Duration) <-chan time.Time {
	return o.clock().After(d)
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
