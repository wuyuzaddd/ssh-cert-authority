package domain

import "errors"

// Stable domain errors. The HTTP layer (S5) maps these to RFC 9457 Problem
// codes from the frozen contract; S1 only exposes them to callers/tests.
var (
	ErrNotFound          = errors.New("not found")
	ErrRevisionConflict  = errors.New("revision conflict")
	ErrRequestNotPending = errors.New("request is not pending")
	ErrAlreadyDecided    = errors.New("approval already decided")
	ErrRequestExpired    = errors.New("request expired")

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
)
