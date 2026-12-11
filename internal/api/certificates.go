package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	contract "sshca.local/contract"

	"golang.org/x/crypto/ssh"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/localgrant"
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
	// ApproverFallback is the service default exclusive window for the routed
	// GUI. A request-level policy value (Request.ApproverFallbackSeconds)
	// overrides it.
	ApproverFallback time.Duration
	// SourceIP resolves the observed transport address and reconciles it with
	// the declared endpoint IP. Nil means "transport peer only, no trusted
	// proxy headers and no VPN CIDRs".
	SourceIP *SourceIPResolver
	Now      func() time.Time
	Logger   *slog.Logger
}

func (o CertificateOptions) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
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

// ------------------------------------------------------------------ create ---

func handleCreateCertificate(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, ok := requireDevice(w, r, opts)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}

	var body contract.CertificateRequest
	raw, ok := decodeBody(w, r, &body)
	if !ok {
		return
	}
	// The authenticated device and its stored Subject are authoritative. A
	// TransportHop is only a declared hop; it can never stand in for the
	// Initiator or authenticate the caller.
	subject, err := opts.Devices.GetSubject(r.Context(), device.SubjectUUID)
	if err != nil {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "authenticated device has no stored Subject")
		return
	}
	if !requestSubjectMatches(body.Audit, subject) {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "Subject_UUID and Subject_Account must match the authenticated device's stored Subject")
		return
	}
	if string(body.Audit.InitiatorUUID) != device.UUID {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "Initiator_UUID must match the authenticated device")
		return
	}
	bindAuthenticatedIdentity(&body.Audit, device, subject)
	requestKey, err := signer.ValidatePublicKey(body.PublicKey, body.PublicKeyFingerprintSHA256)
	if err != nil {
		writeProblem(w, r, http.StatusUnprocessableEntity, "PUBLIC_KEY_INVALID", err.Error())
		return
	}
	publicKeyFingerprint := ssh.FingerprintSHA256(requestKey)
	if err := validateCertificateRequestOptions(body.CertificatePurpose, body.Principals, body.CertificateOptions); err != nil {
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}

	// A presented LocalGrant is verified before policy runs: the provider only
	// decides whether a *valid* grant may take the auto-sign path. Any mismatch
	// is rejected below and persisted for audit.
	grantPresented := body.LocalGrant != nil
	grantValid := false
	grantFailure := ""
	grantID := ""
	if grantPresented {
		grant := localGrantFromContract(*body.LocalGrant)
		grantID = grant.GrantID
		scope := localgrant.Scope{
			DeviceUUID:                 device.UUID,
			TargetUUID:                 string(body.Audit.TargetUUID),
			Principals:                 append([]string(nil), body.Principals...),
			PublicKeyFingerprintSHA256: publicKeyFingerprint,
		}
		if err := localgrant.Verify(grant, device.SigningPublicKeyPEM, scope, opts.now(), approvalAssertionClockSkew); err != nil {
			grantFailure = localgrant.Code(err)
		} else {
			grantValid = true
		}
	}

	req := requestFromContract(body)
	if grantPresented && !grantValid {
		// Keep the rejected grant id on the request so the denial audit can
		// correlate it. Valid grants are only attached when they actually
		// authorize auto-sign, so a human approval never inherits a grant id.
		req.LocalGrantID = grantID
		req.LocalGrantFailure = grantFailure
	}
	applyObservedIP(&req.Audit, opts.SourceIP.ObservedSourceIP(r), opts.SourceIP)
	decision, policyErr := opts.Policy.Evaluate(r.Context(), policy.Input{
		SubjectUUID:              req.Audit.SubjectUUID,
		SubjectType:              string(req.Audit.SubjectType),
		InitiatorUUID:            req.Audit.InitiatorUUID,
		InitiatorPlatform:        string(req.Audit.InitiatorPlatform),
		InitiatorClientType:      string(device.ClientType),
		InitiatorApprovalCapable: device.ApprovalCapable,
		TargetUUID:               req.Audit.TargetUUID,
		ConnectionMode:           string(req.Audit.ConnectionMode),
		AppContext:               req.Audit.AppContext,
		Principals:               req.Principals,
		CertificatePurpose:       string(req.CertificatePurpose),
		RequestedTTL:             time.Duration(req.RequestedTTLSeconds) * time.Second,
		ApproverDeviceUUID:       req.Audit.ApproverDeviceUUID,
		LocalGrantPresented:      grantPresented,
		LocalGrantValid:          grantValid,
	})
	// An invalid or mismatched LocalGrant is a denial, not something policy can
	// ignore. Provider errors already fail closed and keep their 503 mapping.
	if grantPresented && !grantValid && policyErr == nil && decision.Allowed() {
		reasons := append([]string{policy.ReasonLocalGrantInvalid, grantFailure}, decision.Reasons...)
		decision = policy.Denied(decision.PolicyID, reasons...)
		policyErr = errors.New("local grant rejected")
	}
	// Policy fields are security inputs, not suggestions. Reject contradictory
	// approval semantics before any request state is derived from them. Only an
	// ALLOW can be contradictory; an existing DENY already fails closed.
	if decision.Allowed() {
		if reason, denied := approvalSemanticsDenial(decision, grantPresented, grantValid); denied {
			decision = policy.Denied(decision.PolicyID, append([]string{reason}, decision.Reasons...)...)
			policyErr = errors.New(reason)
		}
	}
	req.PolicyID = decision.PolicyID
	req.PolicyReasons = append([]string(nil), decision.Reasons...)
	if policyErr != nil || !decision.Allowed() {
		req.PolicyDecision = string(policy.EffectDeny)
		req.PolicyDenied = true
		if policyErr == nil {
			policyErr = errors.New("policy denied issuance")
		}
		// Persist the denial so Policy_ID / Policy_Reasons reach the audit
		// outbox even though the HTTP caller receives an error.
		_, _, createErr := opts.Requests.CreateRequest(r.Context(), req, idempotencyKey, hashRequest(raw, []byte(device.UUID)))
		if createErr != nil {
			writeDomainProblem(w, r, createErr, problemCertificate)
			return
		}
		writePolicyProblem(w, r, decision, policyErr)
		return
	}

	ttl := decision.EffectiveTTL(time.Duration(req.RequestedTTLSeconds) * time.Second)
	if ttl <= 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "TTL_OUT_OF_POLICY", "policy returned an invalid TTL cap")
		return
	}
	req.PolicyTTLCapSeconds = int(decision.TTLCap / time.Second)
	req.RequiredApprovals = decision.RequiredApprovals
	req.SingleDeviceMode = decision.SingleDeviceMode
	req.ApproverFallbackSeconds = int(decision.ApproverFallback / time.Second)
	req.ApproverFallbackEnabled = decision.ApproverFallbackEnabled
	req.PolicyDecision = string(decision.Effect)
	if req.RequiredApprovals == 0 {
		// approvalSemanticsDenial guarantees this zero-approval path has both
		// an explicit policy allowance and a verified LocalGrant. Without it the
		// domain refuses to issue (fail closed).
		req.AutoSignAuthorized = true
		req.LocalGrantID = grantID
		req.LocalGrantVerified = true
	}
	if req.RequiredApprovals > 0 {
		approverUUID := decision.ApproverDeviceUUID
		if approverUUID == "" {
			writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "policy did not resolve an approval-capable GUI device")
			return
		}
		approver, err := opts.Devices.AuthorizeApprover(r.Context(), approverUUID)
		if err != nil {
			writeDomainProblem(w, r, err, problemDevice)
			return
		}
		if approver.SubjectUUID != req.Audit.SubjectUUID {
			writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "approver device does not belong to the request Subject")
			return
		}
		req.Audit.ApproverDeviceUUID = approverUUID
		req.ApproverDeviceUUIDs = normalizeApproverDeviceUUIDs(decision.ApproverDeviceUUIDs, approverUUID)
	}

	created, replayed, err := opts.Requests.CreateRequest(r.Context(), req, idempotencyKey, hashRequest(raw, []byte(device.UUID)))
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if created.Status == domain.StatusDenied {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", reasonDetail(created.PolicyReasons))
		return
	}
	// An idempotent replay returns the stored PENDING/APPROVED receipt and must
	// never invoke the issuer again; the original call owns the signing step.
	if created.Status == domain.StatusApproved && !replayed {
		created = issueApproved(r.Context(), opts, created)
	}
	if opts.Logger != nil {
		opts.Logger.Debug("certificate request accepted", "request_id", created.ID, "status", created.Status, "replayed", replayed)
	}

	w.Header().Set("Location", "/v1/certificates/"+created.ID)
	w.Header().Set("ETag", etag(created.Revision))
	writeJSON(w, http.StatusAccepted, contract.RequestReceipt{
		RequestID:        contract.UUID(created.ID),
		Status:           "PENDING",
		Revision:         int(created.Revision),
		CreatedAt:        created.CreatedAt,
		ExpiresAt:        created.ExpiresAt,
		PollAfterSeconds: opts.pollAfter(),
		PollURL:          "/v1/certificates/" + created.ID,
	})
}

// ------------------------------------------------------------------- status ---

func handleGetCertificate(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, ok := requireDevice(w, r, opts)
	if !ok {
		return
	}
	requestID := r.PathValue("request_id")
	if !domain.IsUUID(requestID) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request_id must be a canonical UUID")
		return
	}
	waitSeconds, ok := parseWaitSeconds(w, r)
	if !ok {
		return
	}

	req, err := opts.Requests.GetRequest(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if !requestVisibleToDevice(req, device.UUID) {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "request does not belong to the authenticated device")
		return
	}

	deadline := time.Now().Add(time.Duration(waitSeconds) * time.Second)
	for {
		if req.Status != domain.StatusPending && req.Status != domain.StatusApproved {
			break
		}
		if waitSeconds == 0 || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
		next, err := opts.Requests.GetRequest(r.Context(), requestID)
		if err != nil {
			writeDomainProblem(w, r, err, problemCertificate)
			return
		}
		req = next
	}

	if ifNoneMatch(r, etag(req.Revision)) {
		w.Header().Set("ETag", etag(req.Revision))
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag(req.Revision))
	writeJSON(w, http.StatusOK, statusFromDomain(req, opts.pollAfter()))
}

// ---------------------------------------------------------------- approvals ---

func handleListPendingApprovals(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, _, ok := requireApprover(w, r, opts)
	if !ok {
		return
	}

	limit, ok := parseLimit(w, r)
	if !ok {
		return
	}
	after, err := decodeCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "cursor is invalid")
		return
	}
	targetFilter := strings.TrimSpace(r.URL.Query().Get("target_uuid"))
	appFilter := strings.TrimSpace(r.URL.Query().Get("app_context"))
	modeFilter := strings.TrimSpace(r.URL.Query().Get("connection_mode"))
	riskFilter := strings.TrimSpace(r.URL.Query().Get("risk_level"))
	if targetFilter != "" && !domain.IsUUID(targetFilter) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "target_uuid must be a canonical UUID")
		return
	}
	if modeFilter != "" && modeFilter != string(domain.ConnectionModeDirect) && modeFilter != string(domain.ConnectionModeViaTransportHop) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "connection_mode is invalid")
		return
	}

	var candidates []*domain.Request
	if routed, ok := opts.Requests.(RoutedPendingApprovalLister); ok {
		candidates, err = routed.ListPendingRequestsForApprover(r.Context(), device.SubjectUUID, device.UUID, after, limit+1)
	} else {
		candidates, err = opts.Requests.ListPendingRequests(r.Context(), device.SubjectUUID, after, limit+1)
	}
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	now := opts.now()
	items := make([]contract.PendingApproval, 0, len(candidates))
	for _, req := range candidates {
		approvals, err := opts.Requests.ListApprovals(r.Context(), req.ID)
		if err != nil {
			writeDomainProblem(w, r, err, problemCertificate)
			return
		}
		if !canApproveRequest(req, device, approvals, now, opts.fallback(), req.ApproverFallbackEnabled) {
			continue
		}
		if targetFilter != "" && req.Audit.TargetUUID != targetFilter {
			continue
		}
		if appFilter != "" && req.Audit.AppContext != appFilter {
			continue
		}
		if modeFilter != "" && string(req.Audit.ConnectionMode) != modeFilter {
			continue
		}
		if alreadyApprovedBy(approvals, device.SubjectUUID) {
			continue
		}
		item := pendingFromDomain(req, opts.fallback())
		if riskFilter != "" && string(item.Risk.Level) != riskFilter {
			continue
		}
		items = append(items, item)
	}

	var next *string
	if len(items) > limit {
		last := items[limit-1]
		items = items[:limit]
		cursor := encodeCursor(domain.RequestCursor{CreatedAt: last.CreatedAt, RequestID: string(last.RequestID)})
		next = &cursor
	}
	writeJSON(w, http.StatusOK, contract.PendingApprovalList{
		Items:            items,
		NextCursor:       next,
		ServerTime:       now,
		PollAfterSeconds: opts.pollAfter(),
	})
}

func handleGetPendingApproval(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, _, ok := requireApprover(w, r, opts)
	if !ok {
		return
	}
	req, ok := loadApprovableRequest(w, r, opts, device)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, pendingFromDomain(req, opts.fallback()))
}

func handleDecideApproval(w http.ResponseWriter, r *http.Request, opts CertificateOptions) {
	device, principal, ok := requireApprover(w, r, opts)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var body contract.ApprovalDecisionRequest
	raw, ok := decodeBody(w, r, &body)
	if !ok {
		return
	}
	if string(body.Approver.DeviceUUID) != device.UUID {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "approver.device_uuid must match the authenticated device")
		return
	}
	requestID := r.PathValue("request_id")
	if !domain.IsUUID(requestID) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request_id must be a canonical UUID")
		return
	}
	req, err := opts.Requests.GetRequest(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if req.Status != domain.StatusPending {
		writeProblem(w, r, http.StatusConflict, "APPROVAL_ALREADY_DECIDED", "request is no longer pending")
		return
	}
	approvals, err := opts.Requests.ListApprovals(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if reason, ok := approvalRoutingDenial(req, device, approvals, opts.now(), opts.fallback(), req.ApproverFallbackEnabled); !ok {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", reason)
		return
	}
	if !verifyApprovalAssertion(w, r, opts, device, body, requestID) {
		return
	}

	actor := domain.Actor{
		SubjectUUID:       device.SubjectUUID,
		Account:           principal.Account,
		DeviceUUID:        device.UUID,
		AuthMethod:        principal.AuthMethod,
		AssertionVerified: true,
		AuthenticatedAt:   body.Approver.AuthenticatedAt,
	}
	decision := domain.Decision(body.Decision)
	result, _, err := opts.Requests.Decide(r.Context(), requestID, int64(body.ExpectedRevision), actor, decision,
		body.Reason, idempotencyKey, hashRequest(raw, []byte(requestID), []byte(device.UUID)))
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return
	}
	if err := opts.Devices.RecordApprovalActivity(r.Context(), device.UUID); err != nil && opts.Logger != nil {
		opts.Logger.Warn("record approval activity", "device_uuid", device.UUID, "error", err)
	}
	if result.Status == domain.StatusApproved {
		result = issueApproved(r.Context(), opts, result)
	}

	responseStatus := "APPROVED"
	switch {
	case result.Status == domain.StatusDenied:
		responseStatus = "DENIED"
	case result.Status == domain.StatusIssued:
		responseStatus = "ISSUED"
	}
	decidedAt := result.UpdatedAt
	if result.Decision != nil && !result.Decision.DecidedAt.IsZero() {
		decidedAt = result.Decision.DecidedAt
	}
	w.Header().Set("ETag", etag(result.Revision))
	writeJSON(w, http.StatusOK, contract.ApprovalDecisionResponse{
		RequestID:        contract.UUID(result.ID),
		Status:           responseStatus,
		Revision:         int(result.Revision),
		DecidedAt:        decidedAt,
		DecidedBy:        principal.Account,
		CertificateReady: result.Status == domain.StatusIssued,
		PollAfterSeconds: opts.pollAfter(),
	})
}

// ------------------------------------------------------------------ helpers ---

func requireDevice(w http.ResponseWriter, r *http.Request, opts CertificateOptions) (*domain.Device, bool) {
	if opts.Devices == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return nil, false
	}
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "a device token is required")
		return nil, false
	}
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "mTLS client certificate is required")
		return nil, false
	}
	device, err := opts.Devices.AuthenticateDevice(r.Context(), token, fingerprint)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return nil, false
	}
	return device, true
}

func requireApprover(w http.ResponseWriter, r *http.Request, opts CertificateOptions) (*domain.Device, ApproverPrincipal, bool) {
	if opts.Devices == nil || opts.ApproverAuth == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "approver authentication is not configured")
		return nil, ApproverPrincipal{}, false
	}
	token, ok := bearerToken(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "an approver token is required")
		return nil, ApproverPrincipal{}, false
	}
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "mTLS client certificate is required")
		return nil, ApproverPrincipal{}, false
	}
	principal, err := opts.ApproverAuth(token, fingerprint)
	if err != nil {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "approver token is invalid")
		return nil, ApproverPrincipal{}, false
	}
	if principal.Account == "" || principal.DeviceUUID == "" || principal.AuthMethod == "" {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "approver token did not identify an account, device and authentication method")
		return nil, ApproverPrincipal{}, false
	}
	device, err := opts.Devices.AuthorizeApprover(r.Context(), principal.DeviceUUID)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return nil, ApproverPrincipal{}, false
	}
	return device, principal, true
}

func loadApprovableRequest(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device) (*domain.Request, bool) {
	requestID := r.PathValue("request_id")
	if !domain.IsUUID(requestID) {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "request_id must be a canonical UUID")
		return nil, false
	}
	req, err := opts.Requests.GetRequest(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return nil, false
	}
	if req.Status != domain.StatusPending {
		writeProblem(w, r, http.StatusConflict, "APPROVAL_ALREADY_DECIDED", "request is no longer pending")
		return nil, false
	}
	approvals, err := opts.Requests.ListApprovals(r.Context(), requestID)
	if err != nil {
		writeDomainProblem(w, r, err, problemCertificate)
		return nil, false
	}
	if reason, ok := approvalRoutingDenial(req, device, approvals, opts.now(), opts.fallback(), req.ApproverFallbackEnabled); !ok {
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", reason)
		return nil, false
	}
	return req, true
}

func issueApproved(ctx context.Context, opts CertificateOptions, req *domain.Request) *domain.Request {
	signed, err := opts.Issuer.Issue(ctx, issueRequestFromDomain(req))
	if err != nil {
		failure := failureFromSigner(err)
		if markErr := opts.Requests.MarkFailed(ctx, req.ID, req.Revision, failure); markErr != nil && opts.Logger != nil {
			opts.Logger.Error("mark request failed", "request_id", req.ID, "error", markErr)
		}
		latest, getErr := opts.Requests.GetRequest(ctx, req.ID)
		if getErr == nil {
			return latest
		}
		return req
	}
	dto := issuedFromSigner(signed)
	encoded, err := json.Marshal(dto)
	if err != nil {
		failure := domain.Failure{Code: "INTERNAL_ERROR", Message: "encode certificate", Retryable: false}
		_ = opts.Requests.MarkFailed(ctx, req.ID, req.Revision, failure)
		return req
	}
	if err := opts.Requests.MarkIssued(ctx, req.ID, req.Revision, encoded); err != nil && opts.Logger != nil {
		opts.Logger.Error("mark request issued", "request_id", req.ID, "error", err)
	}
	latest, err := opts.Requests.GetRequest(ctx, req.ID)
	if err != nil {
		return req
	}
	return latest
}

func requestFromContract(in contract.CertificateRequest) *domain.Request {
	purpose := domain.CertificatePurpose(in.CertificatePurpose)
	if purpose == "" {
		purpose = domain.PurposeStandard
	}
	return &domain.Request{
		RequestedTTLSeconds:        in.TTLSeconds,
		CertificatePurpose:         purpose,
		BreakGlassEntitlementID:    in.BreakGlassEntitlementID,
		Principals:                 append([]string(nil), in.Principals...),
		PublicKey:                  in.PublicKey,
		PublicKeyFingerprintSHA256: in.PublicKeyFingerprintSHA256,
		Audit:                      auditFromContract(in.Audit),
		CertificateOptions:         certificateOptionsFromContract(in.CertificateOptions),
	}
}

func auditFromContract(in contract.AuditContext) domain.AuditContext {
	out := domain.AuditContext{
		ConnectionMode:        domain.ConnectionMode(in.ConnectionMode),
		SubjectUUID:           string(in.SubjectUUID),
		SubjectAccount:        in.SubjectAccount,
		SubjectType:           domain.SubjectType(in.SubjectType),
		InitiatorUUID:         string(in.InitiatorUUID),
		InitiatorHostname:     in.InitiatorHostname,
		InitiatorIP:           in.InitiatorIP,
		InitiatorPlatform:     domain.Platform(in.InitiatorPlatform),
		InitiatorAccount:      in.InitiatorAccount,
		TargetUUID:            string(in.TargetUUID),
		TargetHostname:        in.TargetHostname,
		TargetIP:              in.TargetIP,
		AppContext:            in.AppContext,
		AppContextSource:      domain.AppContextSource(in.AppContextSource),
		TransportHopHostname:  in.TransportHopHostname,
		TransportHopIP:        in.TransportHopIP,
		TransportHopSessionID: in.TransportHopSessionID,
	}
	if in.SubjectOwnerUUID != nil {
		out.SubjectOwnerUUID = string(*in.SubjectOwnerUUID)
	}
	if in.ApproverDeviceUUID != nil {
		out.ApproverDeviceUUID = string(*in.ApproverDeviceUUID)
	}
	if in.TransportHopUUID != nil {
		out.TransportHopUUID = string(*in.TransportHopUUID)
	}
	return out
}

func certificateOptionsFromContract(in *contract.CertificateOptions) *domain.CertificateOptions {
	if in == nil {
		return nil
	}
	return &domain.CertificateOptions{
		ForceCommand:          in.ForceCommand,
		SourceAddress:         append([]string(nil), in.SourceAddress...),
		PermitPTY:             in.PermitPTY,
		PermitPortForwarding:  in.PermitPortForwarding,
		PermitAgentForwarding: in.PermitAgentForwarding,
		PermitX11Forwarding:   in.PermitX11Forwarding,
	}
}

func issueRequestFromDomain(req *domain.Request) signer.IssueRequest {
	return signer.IssueRequest{
		RequestID:  req.ID,
		PublicKey:  req.PublicKey,
		TTLSeconds: req.EffectiveTTLSeconds,
		Principals: append([]string(nil), req.Principals...),
		Purpose:    req.CertificatePurpose,
		Options:    certificateOptionsValue(req.CertificateOptions),
	}
}

// certificateOptionsValue dereferences the optional domain options. The signer
// uses domain.CertificateOptions directly, so there is no second option type to
// keep in sync.
func certificateOptionsValue(in *domain.CertificateOptions) domain.CertificateOptions {
	if in == nil {
		return domain.CertificateOptions{}
	}
	out := *in
	out.SourceAddress = append([]string(nil), in.SourceAddress...)
	return out
}

func issuedFromSigner(in *signer.IssuedCertificate) contract.IssuedCertificate {
	out := contract.IssuedCertificate{
		Certificate:        in.Certificate,
		CAKeyID:            in.CAKeyID,
		Serial:             in.Serial,
		KeyID:              in.KeyID,
		Principals:         append([]string(nil), in.Principals...),
		ValidAfter:         in.ValidAfter,
		ValidBefore:        in.ValidBefore,
		FingerprintSHA256:  in.FingerprintSHA256,
		CertificateType:    in.CertificateType,
		CertificatePurpose: contract.CertificatePurpose(in.CertificatePurpose),
		IssuedAt:           in.IssuedAt,
		Extensions: &contract.CertificateExtensions{
			PermitPTY:             boolPtr(in.Extensions.PermitPTY),
			PermitPortForwarding:  boolPtr(in.Extensions.PermitPortForwarding),
			PermitAgentForwarding: boolPtr(in.Extensions.PermitAgentForwarding),
			PermitX11Forwarding:   boolPtr(in.Extensions.PermitX11Forwarding),
			ForceCommand:          in.Extensions.ForceCommand,
			SourceAddress:         append([]string(nil), in.Extensions.SourceAddress...),
		},
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

func statusFromDomain(req *domain.Request, pollAfter int) contract.CertificateStatusResponse {
	out := contract.CertificateStatusResponse{
		RequestID: contract.UUID(req.ID),
		Status:    contract.RequestStatus(req.Status),
		Revision:  int(req.Revision),
		CreatedAt: req.CreatedAt,
		UpdatedAt: req.UpdatedAt,
		ExpiresAt: req.ExpiresAt,
	}
	if req.Status == domain.StatusPending || req.Status == domain.StatusApproved {
		out.PollAfterSeconds = pollAfter
	}
	if req.Decision != nil {
		out.Decision = &contract.DecisionSummary{
			Decision:        contract.ApprovalDecision(req.Decision.Decision),
			DecidedAt:       req.Decision.DecidedAt,
			ApproverAccount: req.Decision.ApproverAccount,
			Reason:          req.Decision.Reason,
		}
	}
	if req.Failure != nil {
		out.Failure = &contract.IssuanceFailure{
			Code:      req.Failure.Code,
			Message:   req.Failure.Message,
			Retryable: req.Failure.Retryable,
		}
	}
	if len(req.Certificate) > 0 {
		var cert contract.IssuedCertificate
		if err := json.Unmarshal(req.Certificate, &cert); err == nil {
			out.Certificate = &cert
		}
	}
	return out
}

func pendingFromDomain(req *domain.Request, fallback time.Duration) contract.PendingApproval {
	fallback = requestFallback(req, fallback)
	flags := []contract.RiskFlag{}
	level := contract.RiskLevel("LOW")
	if req.Audit.AppContextSource == domain.AppContextSourceUnavailable {
		flags = append(flags, contract.RiskFlag("APP_CONTEXT_UNAVAILABLE"))
		level = contract.RiskLevel("MEDIUM")
	}
	if req.Audit.AppContext == "unknown" {
		flags = append(flags, contract.RiskFlag("UNKNOWN_APP_CONTEXT"))
		level = contract.RiskLevel("MEDIUM")
	}
	// S1/S5 do not persist the attestation payload yet, so pending approvals
	// conservatively surface ATTESTATION_MISSING until S7 wires verification.
	flags = append(flags, contract.RiskFlag("ATTESTATION_MISSING"))

	out := contract.PendingApproval{
		RequestID:           contract.UUID(req.ID),
		Revision:            int(req.Revision),
		Status:              "PENDING",
		CreatedAt:           req.CreatedAt,
		ExpiresAt:           req.ExpiresAt,
		RequestedTTLSeconds: req.RequestedTTLSeconds,
		CertificatePurpose:  contract.CertificatePurpose(req.CertificatePurpose),
		EffectiveTTLSeconds: req.EffectiveTTLSeconds,
		ConnectionMode:      contract.ConnectionMode(req.Audit.ConnectionMode),
		Subject: contract.SubjectRef{
			SubjectUUID:    contract.UUID(req.Audit.SubjectUUID),
			SubjectAccount: req.Audit.SubjectAccount,
			SubjectType:    contract.SubjectType(req.Audit.SubjectType),
		},
		Initiator: contract.DeviceRef{
			DeviceUUID: contract.UUID(req.Audit.InitiatorUUID),
			Hostname:   req.Audit.InitiatorHostname,
			IP:         req.Audit.InitiatorIP,
			Platform:   contract.Platform(req.Audit.InitiatorPlatform),
		},
		Target: contract.DeviceRef{
			DeviceUUID: contract.UUID(req.Audit.TargetUUID),
			Hostname:   req.Audit.TargetHostname,
			IP:         req.Audit.TargetIP,
		},
		InitiatorAccount:    req.Audit.InitiatorAccount,
		AppContext:          req.Audit.AppContext,
		AppContextSource:    contract.AppContextSource(req.Audit.AppContextSource),
		Principals:          append([]string(nil), req.Principals...),
		PublicKey:           contract.PublicKeySummary{Algorithm: contract.PublicKeyAlgorithm(publicKeyAlgorithm(req.PublicKey)), FingerprintSHA256: req.PublicKeyFingerprintSHA256},
		Risk:                contract.RiskAssessment{Level: level, Flags: flags},
		AttestationVerified: false,
		PolicyID:            req.PolicyID,
		PolicyReasons:       append([]string(nil), req.PolicyReasons...),
	}
	if req.Audit.SubjectOwnerUUID != "" {
		owner := contract.UUID(req.Audit.SubjectOwnerUUID)
		out.Subject.OwnerSubjectUUID = &owner
	}
	if req.Audit.ApproverDeviceUUID != "" {
		approver := contract.UUID(req.Audit.ApproverDeviceUUID)
		out.ApproverDeviceUUID = &approver
		fallbackAt := req.CreatedAt.Add(fallback)
		out.ApprovalFallbackAt = &fallbackAt
	}
	if req.Audit.TransportHopUUID != "" {
		out.TransportHop = &contract.DeviceRef{
			DeviceUUID: contract.UUID(req.Audit.TransportHopUUID),
			Hostname:   req.Audit.TransportHopHostname,
			IP:         req.Audit.TransportHopIP,
		}
	}
	if req.PublicKeyFingerprintSHA256 == "" {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey)); err == nil {
			out.PublicKey.FingerprintSHA256 = ssh.FingerprintSHA256(key)
		}
	}
	return out
}

func requestSubjectMatches(audit contract.AuditContext, subject *domain.Subject) bool {
	return subject != nil && string(audit.SubjectUUID) == subject.UUID && audit.SubjectAccount == subject.Account
}

// bindAuthenticatedIdentity overwrites caller-declared identity fields with the
// authenticated Subject and device so the stored request and audit outbox
// cannot record a forged subject or initiator. TransportHop_* remains a
// declaration; domain.ValidateAudit still enforces the mode-specific fields.
func bindAuthenticatedIdentity(audit *contract.AuditContext, device *domain.Device, subject *domain.Subject) {
	audit.SubjectUUID = contract.UUID(subject.UUID)
	audit.SubjectAccount = subject.Account
	audit.SubjectType = contract.SubjectType(subject.Type)
	if subject.OwnerSubjectUUID != "" {
		owner := contract.UUID(subject.OwnerSubjectUUID)
		audit.SubjectOwnerUUID = &owner
	} else {
		audit.SubjectOwnerUUID = nil
	}

	audit.InitiatorUUID = contract.UUID(device.UUID)
	if device.Hostname != "" {
		audit.InitiatorHostname = device.Hostname
	}
	if device.Platform != "" {
		audit.InitiatorPlatform = contract.Platform(device.Platform)
	}
}

func requestVisibleToDevice(req *domain.Request, deviceUUID string) bool {
	// TransportHop_UUID is a declaration, not an authenticated identity, so it
	// does not grant status visibility.
	return req.Audit.InitiatorUUID == deviceUUID || req.Audit.ApproverDeviceUUID == deviceUUID
}

func requestFallback(req *domain.Request, fallback time.Duration) time.Duration {
	if req != nil && req.ApproverFallbackSeconds > 0 {
		return time.Duration(req.ApproverFallbackSeconds) * time.Second
	}
	return fallback
}

func normalizeApproverDeviceUUIDs(routed []string, primary string) []string {
	out := make([]string, 0, len(routed)+1)
	if primary != "" {
		out = append(out, primary)
	}
	for _, uuid := range routed {
		if uuid == "" || containsString(out, uuid) {
			continue
		}
		out = append(out, uuid)
	}
	return out
}

func containsString(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

func canApproveRequest(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) bool {
	_, ok := approvalRoutingDenial(req, device, approvals, now, fallback, fallbackEnabled)
	return ok
}

// approvalRoutingDenial is the single eligibility decision for listing and
// deciding approvals. It enforces:
//
//   - ONE approval: only the routed GUI device, or another GUI of the same
//     Subject after the policy-enabled fallback window.
//   - TWO approvals: the first decision must come from the routed device (or a
//     same-Subject fallback). The second must be an explicitly routed approver
//     device from the policy's approver set; an arbitrary GUI is not enough.
//
// Subject distinctness and the non-initiator rule remain domain invariants so
// they cannot drift between the HTTP and state-machine layers.
func approvalRoutingDenial(req *domain.Request, device *domain.Device, approvals []domain.Approval, now time.Time, fallback time.Duration, fallbackEnabled bool) (string, bool) {
	if req == nil || device == nil {
		return "request or device is missing", false
	}
	if req.Status != domain.StatusPending {
		return "request is no longer pending", false
	}
	fallback = requestFallback(req, fallback)
	fallbackOpen := fallbackEnabled && !now.Before(req.CreatedAt.Add(fallback))
	routed := req.Audit.ApproverDeviceUUID
	eligible := containsString(req.ApproverDeviceUUIDs, device.UUID) || (routed != "" && routed == device.UUID)

	approverSubjects := make(map[string]struct{}, len(approvals))
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionApprove {
			approverSubjects[approval.ApproverSubjectUUID] = struct{}{}
		}
	}

	if req.RequiredApprovals < 2 {
		if routed != "" && routed == device.UUID {
			return "", true
		}
		if device.SubjectUUID != req.Audit.SubjectUUID {
			return "approval is routed to another device", false
		}
		if !fallbackEnabled {
			return "approval fallback is disabled by policy", false
		}
		if !fallbackOpen {
			return "the routed approver still has an exclusive approval window", false
		}
		return "", true
	}

	// Two-person: the primary route owns the first decision. This prevents a
	// cross-Subject GUI from satisfying the first signature just because it is
	// approval-capable.
	if len(approverSubjects) == 0 {
		if routed != "" && routed == device.UUID {
			return "", true
		}
		if device.SubjectUUID == req.Audit.SubjectUUID {
			if !fallbackEnabled {
				return "approval fallback is disabled by policy", false
			}
			if !fallbackOpen {
				return "the routed approver still has an exclusive approval window", false
			}
			return "", true
		}
		return "the first approval must come from the routed approver", false
	}

	if !eligible {
		return "second approver device is not routed for this request", false
	}
	return "", true
}

// verifyApprovalAssertion enforces the approval trust chain: the assertion
// must be a device signature over this exact request_id, expected_revision and
// decision, and authenticated_at must be fresh. The body account/auth_method
// are display-only and never used as evidence.
func verifyApprovalAssertion(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device, body contract.ApprovalDecisionRequest, requestID string) bool {
	payload := approvalassert.CanonicalPayload(requestID, int64(body.ExpectedRevision), string(body.Decision))
	err := approvalassert.Verify(device.SigningPublicKeyPEM, payload, body.Approver.Assertion)
	switch {
	case errors.Is(err, approvalassert.ErrMissing):
		writeProblem(w, r, http.StatusForbidden, "ASSERTION_REQUIRED", "a device-signed approval assertion is required")
		return false
	case err != nil:
		writeProblem(w, r, http.StatusForbidden, "ASSERTION_INVALID", "approval assertion does not verify for this request_id, revision and decision")
		return false
	}

	now := opts.now()
	authAt := body.Approver.AuthenticatedAt
	if authAt.IsZero() ||
		authAt.After(now.Add(approvalAssertionClockSkew)) ||
		authAt.Before(now.Add(-approvalAssertionMaxAge)) {
		writeProblem(w, r, http.StatusForbidden, "ASSERTION_EXPIRED", "approver.authenticated_at is missing, stale or in the future")
		return false
	}
	return true
}

func alreadyApprovedBy(approvals []domain.Approval, subjectUUID string) bool {
	for _, approval := range approvals {
		if approval.Decision == domain.DecisionApprove && approval.ApproverSubjectUUID == subjectUUID {
			return true
		}
	}
	return false
}

// validateCertificateRequestOptions adapts the frozen contract DTO to the
// signer's single validation source. It must not re-implement option rules.
func validateCertificateRequestOptions(purpose contract.CertificatePurpose, principals []string, in *contract.CertificateOptions) error {
	return signer.ValidateCertificateOptions(
		domain.CertificatePurpose(purpose),
		principals,
		certificateOptionsValue(certificateOptionsFromContract(in)),
	)
}

func publicKeyAlgorithm(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func failureFromSigner(err error) domain.Failure {
	code := signer.CodeOf(err)
	contractCode := "INTERNAL_ERROR"
	switch code {
	case signer.CodeKMSUnavailable:
		contractCode = "KMS_UNAVAILABLE"
	case signer.CodeKMSPolicyDenied:
		contractCode = "KMS_POLICY_DENIED"
	case signer.CodeSigningTimeout:
		contractCode = "SIGNING_TIMEOUT"
	case signer.CodeInvalidKey, signer.CodePublicKeyInvalid:
		contractCode = "INVALID_PUBLIC_KEY"
	}
	return domain.Failure{Code: contractCode, Message: truncate(err.Error(), 512), Retryable: signer.IsRetryable(err)}
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

func peerFingerprint(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), true
}

func parseWaitSeconds(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("wait_seconds")
	if raw == "" {
		return 0, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 || value > 25 {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "wait_seconds must be between 0 and 25")
		return 0, false
	}
	return value, true
}

func parseLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return 50, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 100 {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "limit must be between 1 and 100")
		return 0, false
	}
	return value, true
}

type cursorPayload struct {
	CreatedAt string `json:"created_at"`
	RequestID string `json:"request_id"`
}

func encodeCursor(c domain.RequestCursor) string {
	raw, _ := json.Marshal(cursorPayload{CreatedAt: c.CreatedAt.UTC().Format(time.RFC3339Nano), RequestID: c.RequestID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursor(raw string) (*domain.RequestCursor, error) {
	if raw == "" {
		return nil, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	var payload cursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil, err
	}
	createdAt, err := time.Parse(time.RFC3339Nano, payload.CreatedAt)
	if err != nil || !domain.IsUUID(payload.RequestID) {
		return nil, errors.New("invalid cursor")
	}
	return &domain.RequestCursor{CreatedAt: createdAt, RequestID: payload.RequestID}, nil
}

func etag(revision int64) string { return `"` + strconv.FormatInt(revision, 10) + `"` }

func ifNoneMatch(r *http.Request, current string) bool {
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == current || strings.TrimPrefix(candidate, "W/") == current || candidate == "*" {
			return true
		}
	}
	return false
}

func reasonDetail(reasons []string) string {
	if len(reasons) == 0 {
		return "policy denied issuance"
	}
	return "policy denied issuance: " + strings.Join(reasons, "; ")
}

// approvalSemanticsDenial rejects policy output that would bypass the
// single-device or zero-approval rules:
//
//   - single-device mode requires exactly one approver (0/2 are contradictions);
//   - zero approvals require an explicit auto-sign allowance AND a verified
//     LocalGrant assertion. Missing or invalid grants fail closed; T11 never
//     turns an unverified zero-approval request into an issuance.
func approvalSemanticsDenial(decision policy.Decision, grantPresented, grantValid bool) (string, bool) {
	switch {
	case decision.SingleDeviceMode && decision.RequiredApprovals != 1:
		return policy.ReasonSingleDeviceRequiresOne, true
	case decision.RequiredApprovals == 0 && !decision.AutoSignAllowed:
		return policy.ReasonZeroApprovalsRequiresAutoSign, true
	case decision.RequiredApprovals == 0 && !grantPresented:
		return policy.ReasonLocalGrantRequired, true
	case decision.RequiredApprovals == 0 && !grantValid:
		return policy.ReasonLocalGrantInvalid, true
	}
	return "", false
}

// localGrantFromContract maps the frozen wire object to the verifier's input.
// The signature stays opaque; only the LocalGrant verifier interprets it.
func localGrantFromContract(in contract.LocalGrant) localgrant.Grant {
	return localgrant.Grant{
		GrantID:                    string(in.GrantID),
		DeviceUUID:                 string(in.DeviceUUID),
		ProcessIdentity:            in.ProcessIdentity,
		TargetUUID:                 string(in.TargetUUID),
		Principal:                  in.Principal,
		PublicKeyFingerprintSHA256: in.PublicKeyFingerprintSHA256,
		IssuedAt:                   in.IssuedAt,
		ExpiresAt:                  in.ExpiresAt,
		Signature:                  in.Signature,
		SignatureKeyID:             in.SignatureKeyID,
	}
}

func writePolicyProblem(w http.ResponseWriter, r *http.Request, decision policy.Decision, err error) {
	status := http.StatusForbidden
	code := "FORBIDDEN"
	if errors.Is(err, policy.ErrProviderError) {
		status = http.StatusServiceUnavailable
		code = "SERVICE_UNAVAILABLE"
	}
	detail := reasonDetail(decision.Reasons)
	if errors.Is(err, policy.ErrProviderError) && err != nil {
		detail = "policy provider unavailable: " + err.Error()
	}
	writeProblem(w, r, status, code, detail)
}
