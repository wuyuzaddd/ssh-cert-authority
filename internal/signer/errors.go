package signer

import (
	"context"
	"errors"
	"fmt"
)

// ErrorCode is a stable, non-localized machine code. The KMS failure codes are
// the exact values used by CertificateStatusResponse.failure.code in the frozen
// contract; the validation codes mirror problem.schema.json so S5 can map them
// without inventing a second error vocabulary.
type ErrorCode string

const (
	CodeKMSUnavailable  ErrorCode = "KMS_UNAVAILABLE"
	CodeKMSPolicyDenied ErrorCode = "KMS_POLICY_DENIED"
	CodeSigningTimeout  ErrorCode = "SIGNING_TIMEOUT"
	CodeInvalidKey      ErrorCode = "INVALID_PUBLIC_KEY"
	CodeInternal        ErrorCode = "INTERNAL_ERROR"

	CodeValidationFailed ErrorCode = "VALIDATION_FAILED"
	CodePrincipalInvalid ErrorCode = "PRINCIPAL_INVALID"
	CodePublicKeyInvalid ErrorCode = "PUBLIC_KEY_INVALID"
	CodeTTLOutOfPolicy   ErrorCode = "TTL_OUT_OF_POLICY"
	CodeSigningFailed    ErrorCode = "SIGNING_FAILED"
)

// Error carries a stable failure code and whether the caller may retry. Errors
// are wrapped, so errors.Is/errors.As continue to work for the cause.
type Error struct {
	Code      ErrorCode
	Retryable bool
	Err       error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Err == nil {
		return string(e.Code)
	}
	return fmt.Sprintf("%s: %v", e.Code, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// FailureCode returns the contract-shaped machine code.
func (e *Error) FailureCode() string {
	if e == nil {
		return string(CodeInternal)
	}
	return string(e.Code)
}

// CodeOf returns the stable code for err, defaulting to INTERNAL_ERROR for
// unclassified errors.
func CodeOf(err error) ErrorCode {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeInternal
}

// IsRetryable reports whether err is classified as retryable. Unclassified
// errors are treated as non-retryable.
func IsRetryable(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Retryable
}

func wrap(code ErrorCode, retryable bool, err error) error {
	if err == nil {
		return nil
	}
	var existing *Error
	if errors.As(err, &existing) {
		return err
	}
	return &Error{Code: code, Retryable: retryable, Err: err}
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	switch err := ctx.Err(); {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		return &Error{Code: CodeSigningTimeout, Retryable: true, Err: err}
	default:
		return &Error{Code: CodeKMSUnavailable, Retryable: true, Err: err}
	}
}

// classifiedTransport returns err unchanged when a backend already classified
// it, or maps a context deadline to SIGNING_TIMEOUT. The bool reports whether
// classification is complete; the caller only handles backend-specific codes
// when it is false.
func classifiedTransport(err error) (error, bool) {
	var existing *Error
	if errors.As(err, &existing) {
		return err, true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: CodeSigningTimeout, Retryable: true, Err: err}, true
	}
	return nil, false
}

// mapTransportError classifies HTTP/network failures for remote signers. A
// timeout is SIGNING_TIMEOUT; other transport failures are retryable
// KMS_UNAVAILABLE. Policy/auth failures are mapped by the caller from the HTTP
// status. Errors that a backend already classified keep their code.
func mapTransportError(err error) error {
	if err == nil {
		return nil
	}
	if classified, done := classifiedTransport(err); done {
		return classified
	}
	return &Error{Code: CodeKMSUnavailable, Retryable: true, Err: err}
}
