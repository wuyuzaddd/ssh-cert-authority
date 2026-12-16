package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
)

// problemContext selects the few status/code differences between the device
// and certificate flows while sharing one error mapping implementation.
type problemContext int

const (
	problemDevice problemContext = iota
	problemCertificate
)

// writeCancellationProblem explicitly maps caller cancellation/request
// deadlines distinct from a storage outage. Storage errors keep their 503
// mapping; these lifecycle outcomes are reported as 408/504 with stable text
// and never echo the underlying error.
func writeCancellationProblem(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, context.Canceled):
		writeProblem(w, r, http.StatusRequestTimeout, "SERVICE_UNAVAILABLE", "request canceled")
		return true
	case errors.Is(err, context.DeadlineExceeded):
		writeProblem(w, r, http.StatusGatewayTimeout, "SERVICE_UNAVAILABLE", "request timed out")
		return true
	default:
		return false
	}
}

// writeDomainProblem is the single domain-error to RFC 9457 mapper used by both
// device and certificate handlers. Status codes and problem codes are kept
// compatible with the existing per-flow behaviour.
func writeDomainProblem(w http.ResponseWriter, r *http.Request, err error, ctx problemContext) {
	if writeCancellationProblem(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, domain.ErrStorageUnavailable):
		// Storage/database unavailability fails closed with a stable 503 and no
		// internal driver/database detail.
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "storage service unavailable")

	case errors.Is(err, domain.ErrIdempotencyConflict):
		writeProblem(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was reused with a different request")

	case errors.Is(err, domain.ErrRevisionConflict):
		detail := "revision changed concurrently; re-read and retry"
		if ctx == problemDevice {
			detail = "device state changed concurrently; retry the request"
		}
		writeProblem(w, r, http.StatusConflict, "REVISION_CONFLICT", detail)

	case errors.Is(err, domain.ErrDeviceTokenInvalid):
		detail := "device token is invalid or revoked"
		if ctx == problemDevice {
			detail = "enrollment or device token is invalid, expired or already used"
		}
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", detail)

	case errors.Is(err, domain.ErrDeviceMismatch):
		detail := "device identity does not match the request"
		if ctx == problemDevice {
			detail = "device identity or capability does not match the provisioned token"
		}
		writeProblem(w, r, http.StatusForbidden, "DEVICE_MISMATCH", detail)

	case errors.Is(err, domain.ErrDeviceNotApprovalCapable), errors.Is(err, domain.ErrForbidden):
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "device is not allowed to perform this action")

	case errors.Is(err, domain.ErrBreakGlassEntitlementInvalid):
		writeProblem(w, r, http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_INVALID", err.Error())
	case errors.Is(err, domain.ErrBreakGlassEntitlementExpired):
		writeProblem(w, r, http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_EXPIRED", err.Error())
	case errors.Is(err, domain.ErrBreakGlassEntitlementRevoked):
		writeProblem(w, r, http.StatusUnprocessableEntity, "BREAK_GLASS_ENTITLEMENT_REVOKED", err.Error())
	case errors.Is(err, domain.ErrBreakGlassTargetNotAllowed):
		writeProblem(w, r, http.StatusUnprocessableEntity, "BREAK_GLASS_TARGET_NOT_ALLOWED", err.Error())

	case errors.Is(err, domain.ErrInvalidRequest):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())

	case ctx == problemDevice:
		writeDeviceOnlyProblem(w, r, err)
	case ctx == problemCertificate:
		writeCertificateOnlyProblem(w, r, err)
	default:
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
	}
}

func writeDeviceOnlyProblem(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrEnrollmentTokenInvalid):
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "enrollment or device token is invalid, expired or already used")
	case errors.Is(err, domain.ErrDeviceNotFound):
		writeProblem(w, r, http.StatusNotFound, "REQUEST_NOT_FOUND", "device not found")
	case errors.Is(err, domain.ErrDeviceRevoked):
		writeProblem(w, r, http.StatusForbidden, "FORBIDDEN", "device is not allowed to perform this action")
	case errors.Is(err, domain.ErrCSRInvalid):
		writeProblem(w, r, http.StatusUnprocessableEntity, "PUBLIC_KEY_INVALID", "the CSR is invalid or uses an unsupported key")
	case errors.Is(err, domain.ErrDeviceAlreadyExists):
		writeProblem(w, r, http.StatusConflict, "VALIDATION_FAILED", "device is already registered")
	case errors.Is(err, domain.ErrSubjectInvalid), errors.Is(err, domain.ErrSubjectMismatch):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
	default:
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
	}
}

func writeCertificateOnlyProblem(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "REQUEST_NOT_FOUND", "request not found")
	case errors.Is(err, domain.ErrRequestExpired):
		writeProblem(w, r, http.StatusGone, "REQUEST_EXPIRED", "request has expired")
	case errors.Is(err, domain.ErrRequestNotPending), errors.Is(err, domain.ErrAlreadyDecided):
		writeProblem(w, r, http.StatusConflict, "APPROVAL_ALREADY_DECIDED", "request is no longer pending")
	case errors.Is(err, domain.ErrDuplicateApproval):
		writeProblem(w, r, http.StatusConflict, "APPROVAL_ALREADY_DECIDED", "this approver already decided")
	case errors.Is(err, domain.ErrSecondApproverRequired), errors.Is(err, domain.ErrNonInitiatorRequired), errors.Is(err, domain.ErrSingleDeviceMode):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
	case errors.Is(err, domain.ErrDenyReasonRequired):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "DENY requires a non-empty reason")
	case errors.Is(err, domain.ErrInvalidPrincipal):
		writeProblem(w, r, http.StatusUnprocessableEntity, "PRINCIPAL_INVALID", "principals must be SSH account names, never device UUIDs")
	case errors.Is(err, domain.ErrTTLOutOfPolicy):
		writeProblem(w, r, http.StatusUnprocessableEntity, "TTL_OUT_OF_POLICY", "ttl_seconds is outside the allowed range")
	case errors.Is(err, domain.ErrDeviceRevoked):
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device token is invalid or revoked")
	case errors.Is(err, domain.ErrInvalidApprovalCount):
		writeProblem(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
	default:
		writeProblem(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "internal error")
	}
}

func reasonDetail(reasons []string) string {
	if len(reasons) == 0 {
		return "policy denied issuance"
	}
	return "policy denied issuance: " + strings.Join(reasons, "; ")
}

func writePolicyProblem(w http.ResponseWriter, r *http.Request, decision policy.Decision, err error) {
	status := http.StatusForbidden
	code := "FORBIDDEN"
	if errors.Is(err, policy.ErrProviderError) {
		status = http.StatusServiceUnavailable
		code = "SERVICE_UNAVAILABLE"
	}
	detail := reasonDetail(decision.Reasons)
	if errors.Is(err, policy.ErrProviderError) {
		// Provider errors may contain URLs/response bodies or credentials. Return
		// only the stable availability text; the decision reasons remain the
		// sanitized audit trail.
		detail = "policy provider unavailable"
	}
	writeProblem(w, r, status, code, detail)
}
