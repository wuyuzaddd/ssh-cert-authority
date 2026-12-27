package domain

import "errors"

// Stable domain errors. The HTTP layer (S5) maps these to RFC 9457 Problem
// codes from the frozen contract; S1 only exposes them to callers/tests.
var (
	ErrNotFound           = errors.New("not found")
	ErrStorageUnavailable = errors.New("storage unavailable")
	ErrRevisionConflict   = errors.New("revision conflict")
	ErrRequestNotPending  = errors.New("request is not pending")
	ErrAlreadyDecided     = errors.New("approval already decided")
	ErrRequestExpired     = errors.New("request expired")

	ErrDuplicateApproval      = errors.New("duplicate approval by subject")
	ErrSecondApproverRequired = errors.New("second approver must be a different subject")
	ErrNonInitiatorRequired   = errors.New("two-person approval requires at least one non-initiator")
	ErrDenyReasonRequired     = errors.New("deny requires a non-empty reason")

	ErrSingleDeviceMode     = errors.New("single-device mode requires exactly one approver")
	ErrInvalidApprovalCount = errors.New("required_approvals must be 0, 1 or 2")
	// ErrAutoSignNotAuthorized fails closed when a zero-approval request has no
	// verified auto-sign authorization (policy allows auto-sign AND a LocalGrant
	// assertion was verified by S5).
	ErrAutoSignNotAuthorized = errors.New("zero approvals require authorized auto-sign")

	ErrInvalidPrincipal = errors.New("invalid principal")
	ErrTTLOutOfPolicy   = errors.New("ttl out of policy")
	ErrInvalidRequest   = errors.New("invalid request")

	ErrIdempotencyConflict = errors.New("idempotency key reused with a different request")

	// Device identity / enrolment (S2).
	ErrDeviceNotFound           = errors.New("device not found")
	ErrDeviceAlreadyExists      = errors.New("device already registered")
	ErrDeviceRevoked            = errors.New("device is revoked")
	ErrDeviceNotApprovalCapable = errors.New("device is not approval capable")
	ErrDeviceMismatch           = errors.New("device identity does not match token")
	ErrSubjectInvalid           = errors.New("invalid subject binding")
	ErrSubjectMismatch          = errors.New("subject binding conflicts with existing subject")
	ErrEnrollmentTokenInvalid   = errors.New("enrollment token is invalid, expired or already used")
	ErrCSRInvalid               = errors.New("certificate signing request is invalid")
	ErrDeviceTokenInvalid       = errors.New("device token is invalid")
	ErrForbidden                = errors.New("forbidden")

	// S6 trust bundle / CA key lifecycle / KRL.
	ErrCAKeyNotFound          = errors.New("CA key not found")
	ErrCAKeyExists            = errors.New("CA key already exists")
	ErrCAKeyFingerprintExists = errors.New("CA key fingerprint already exists")
	ErrCAKeyInvalid           = errors.New("invalid CA key")
	ErrCAKeyLastActive        = errors.New("last ACTIVE CA key cannot be removed")
	ErrCAKeyStateTransition   = errors.New("invalid CA key state transition")
	ErrCAKeyGraceTooShort     = errors.New("CA key grace period is too short")
	// ErrCAKeyGraceActive fails closed when an operator tries to contract a
	// DEPRECATED CA key before its grace_period_ends_at unless an explicit
	// emergency revocation is requested.
	ErrCAKeyGraceActive        = errors.New("DEPRECATED CA key cannot be revoked before grace_period_ends_at")
	ErrCAKeyReplacementInvalid = errors.New("invalid CA key replacement")
	ErrNoActiveCAKey           = errors.New("bundle requires at least one ACTIVE CA key")
	ErrTooManyCAKeys           = errors.New("bundle supports at most 16 CA keys")
	ErrKRLInvalidRevocation    = errors.New("KRL revocation references an unknown CA key or invalid serial")

	// S12 BreakGlass entitlement management.
	ErrBreakGlassValidation                = errors.New("invalid break glass entitlement request")
	ErrBreakGlassEntitlementNotFound       = errors.New("break glass entitlement not found")
	ErrBreakGlassEntitlementAlreadyRevoked = errors.New("break glass entitlement is already revoked")
	// S12 BreakGlass cache issuance authorization errors (HTTP 422 mapping).
	ErrBreakGlassEntitlementInvalid = errors.New("break glass entitlement is invalid")
	ErrBreakGlassEntitlementExpired = errors.New("break glass entitlement is expired")
	ErrBreakGlassEntitlementRevoked = errors.New("break glass entitlement is revoked")
	ErrBreakGlassTargetNotAllowed   = errors.New("target is not allowed by break glass entitlement")
	// ErrBreakGlassAuthorizationChanged is returned after MarkIssued commits
	// the terminal FAILED state when break-glass authorization/validity no
	// longer holds at commit time (revocation, device revocation, expired
	// window or a certificate crossing entitlement.NotAfter).
	ErrBreakGlassAuthorizationChanged = errors.New("break-glass authorization changed before commit")
	// ErrIssuanceDeviceRevoked is returned after MarkIssued commits the
	// terminal FAILED state because the initiating device was revoked before
	// the certificate could be committed. It is serialized with device
	// revocation on the same device authority lock as the revocation-to-KRL
	// queueing path.
	ErrIssuanceDeviceRevoked = errors.New("device revoked before certificate issuance commit")

	// S7 audit ingestion and WORM export.
	ErrAuditBatchTooLarge         = errors.New("audit batch exceeds 500 events")
	ErrAuditBatchInvalid          = errors.New("audit batch is invalid")
	ErrAuditBatchHashMismatch     = errors.New("audit batch_hash does not match canonical bytes")
	ErrAuditBatchSignatureInvalid = errors.New("audit batch signature is invalid")
	ErrAuditBatchKeyMismatch      = errors.New("audit batch key_id does not match the authenticated device")
	ErrAuditBatchDeviceMismatch   = errors.New("audit batch device_uuid does not match the authenticated device")
	ErrAuditBatchConflict         = errors.New("audit batch_id was reused with different canonical bytes")
	ErrAuditBatchNotFound         = errors.New("audit batch not found")
	ErrAuditEventConflict         = errors.New("audit event_id was repeated in one batch or already stored")
	ErrAuditExportFailed          = errors.New("audit WORM export failed")
)
