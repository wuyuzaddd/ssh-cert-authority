package api

import (
	"errors"
	"net/http"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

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
	if !domain.ValidDecisionReason(body.Reason) {
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "reason must be at most 1024 characters")
		return
	}
	if string(body.Approver.DeviceUUID) != device.UUID {
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", "approver.device_uuid must match the authenticated device")
		return
	}
	// The authenticated identity is known before the routing check, so a
	// decide-time routing rejection can be audited with the same actor the
	// decision would have used. Assertion fields are filled in only after the
	// trust chain verifies.
	actor := domain.Actor{
		SubjectUUID: device.SubjectUUID,
		Account:     principal.Account,
		DeviceUUID:  device.UUID,
		AuthMethod:  principal.AuthMethod,
	}
	req, approvals, ok := loadApprovableRequestWithApprovals(w, r, opts, device, &actor)
	if !ok {
		return
	}
	requestID := req.ID
	assertion := verifyApprovalAssertion(w, r, opts, device, body, requestID)
	if assertion.Stop {
		return
	}
	actor.AssertionVerified = assertion.Verified
	actor.AuthenticatedAt = body.Approver.AuthenticatedAt
	decision := domain.Decision(body.Decision)
	requestHash := hashRequest(raw, []byte(requestID), []byte(device.UUID))
	var (
		result *domain.Request
		err    error
	)
	if preloaded, ok := opts.Requests.(PreloadedDecisionService); ok {
		result, _, err = preloaded.DecideWithPreloaded(r.Context(), requestID, int64(body.ExpectedRevision), actor, decision,
			body.Reason, idempotencyKey, requestHash, req, approvals)
	} else {
		result, _, err = opts.Requests.Decide(r.Context(), requestID, int64(body.ExpectedRevision), actor, decision,
			body.Reason, idempotencyKey, requestHash)
	}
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

// approvalAssertionResult is the trust-chain outcome for one decision. Stop is
// true when verifyApprovalAssertion already wrote the problem response and the
// handler must return without deciding. Verified records whether a presented
// device assertion actually verified; it is false only on the policy-gated
// token-only path.
type approvalAssertionResult struct {
	Stop     bool
	Verified bool
}

// verifyApprovalAssertion enforces the approval trust chain. The policy gate
// only decides whether an absent assertion is acceptable: any presented
// assertion is verified for this exact request_id, expected_revision and
// decision, and authenticated_at freshness is always checked. The body account
// and auth_method are display-only and never used as evidence.
func verifyApprovalAssertion(w http.ResponseWriter, r *http.Request, opts CertificateOptions, device *domain.Device, body contract.ApprovalDecisionRequest, requestID string) approvalAssertionResult {
	payload := approvalassert.CanonicalPayload(requestID, int64(body.ExpectedRevision), string(body.Decision))
	err := approvalassert.Verify(device.SigningPublicKeyPEM, payload, body.Approver.Assertion)
	verified := false
	switch {
	case errors.Is(err, approvalassert.ErrMissing):
		if opts.requireApprovalAssertion() {
			// problem.schema.json has no ASSERTION_* top-level code; keep the
			// contract code FORBIDDEN and carry the precise code in errors[].
			writeProblemWithErrors(w, r, http.StatusForbidden, "FORBIDDEN",
				"a device-signed approval assertion is required",
				ProblemField{Field: "approver.assertion", Code: "ASSERTION_REQUIRED", Message: "approval assertion is missing"})
			return approvalAssertionResult{Stop: true}
		}
		// Policy explicitly allows a token-only decision: the audit records
		// Approval_Assertion_Verified=false instead of claiming verification.
	case err != nil:
		writeProblemWithErrors(w, r, http.StatusForbidden, "FORBIDDEN",
			"approval assertion does not verify for this request_id, revision and decision",
			ProblemField{Field: "approver.assertion", Code: "ASSERTION_INVALID", Message: "device signature does not match the canonical payload"})
		return approvalAssertionResult{Stop: true}
	default:
		verified = true
	}

	now := opts.now()
	authAt := body.Approver.AuthenticatedAt
	if authAt.IsZero() ||
		authAt.After(now.Add(approvalAssertionClockSkew)) ||
		authAt.Before(now.Add(-approvalAssertionMaxAge)) {
		writeProblemWithErrors(w, r, http.StatusForbidden, "FORBIDDEN",
			"approver.authenticated_at is missing, stale or in the future",
			ProblemField{Field: "approver.authenticated_at", Code: "ASSERTION_EXPIRED", Message: "authenticated_at is missing, older than 5 minutes or ahead of server time"})
		return approvalAssertionResult{Stop: true}
	}
	return approvalAssertionResult{Verified: verified}
}
