// Package localgrant verifies the client-local authorization carried in
// CertificateRequest.local_grant.
//
// A LocalGrant is remembered by the GUI client for one
// (device, process, target, principal, public-key fingerprint) scope. It never
// changes the certificate TTL, never bypasses CA availability and never turns a
// policy DENY into an ALLOW. The CA only checks that a grant presented for a
// zero-approval request is authentic, in scope and unexpired.
//
// The signed payload is UTF-8:
//
//	grant_id|device_uuid|process_identity|target_uuid|principal|public_key_fingerprint_sha256|issued_at|expires_at
//
// Timestamps are canonicalized to UTC and rendered with time.RFC3339Nano, so
// "2026-12-09T08:00:00Z" stays byte-identical across clients. The signature is
// standard base64 of a detached signature verified with the PKIX public key the
// device enrolled through its CSR (devices.signing_public_key_pem); it is the
// same device key used for approval assertions.
package localgrant

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// Stable rejection reasons. They are appended to Policy_Reasons and the audit
// payload so a rejected grant can be diagnosed without storing the payload.
const (
	ReasonMalformed           = "MALFORMED"
	ReasonDeviceMismatch      = "DEVICE_MISMATCH"
	ReasonTargetMismatch      = "TARGET_MISMATCH"
	ReasonPrincipalMismatch   = "PRINCIPAL_MISMATCH"
	ReasonFingerprintMismatch = "FINGERPRINT_MISMATCH"
	ReasonLifetimeInvalid     = "LIFETIME_INVALID"
	ReasonExpired             = "EXPIRED"
	ReasonNotYetValid         = "NOT_YET_VALID"
	ReasonSignatureMissing    = "SIGNATURE_MISSING"
	ReasonSignatureInvalid    = "SIGNATURE_INVALID"
)

var (
	// ErrMalformed means a required field is missing or contract-invalid.
	ErrMalformed = errors.New("local grant is malformed")
	// ErrScopeMismatch covers a grant bound to a different device, target or
	// principal than the certificate request.
	ErrScopeMismatch = errors.New("local grant scope does not match the request")
	// ErrLifetimeInvalid means expires_at is outside the server-enforced
	// 1–1440 minute lifetime (inclusive), or the grant is presented outside its
	// validity window.
	ErrLifetimeInvalid = errors.New("local grant is outside its validity window")
	// ErrSignatureMissing means the grant carried no signature.
	ErrSignatureMissing = errors.New("local grant signature is required")
	// ErrSignatureInvalid means the device key is unusable or the signature
	// does not cover the canonical payload.
	ErrSignatureInvalid = errors.New("local grant signature is invalid")
)

// Error couples a stable reason with the sentinel that callers can match.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %v", e.Reason, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// Code returns the stable rejection reason for a verification error, or "" if
// err is nil or not produced by this package.
func Code(err error) string {
	var target *Error
	if errors.As(err, &target) {
		return target.Reason
	}
	return ""
}

// Grant is the internal form of the contract local_grant object. Signature and
// SignatureKeyID are optional-key metadata; all other fields are required.
type Grant struct {
	GrantID                    string
	DeviceUUID                 string
	ProcessIdentity            string
	TargetUUID                 string
	Principal                  string
	PublicKeyFingerprintSHA256 string
	IssuedAt                   time.Time
	ExpiresAt                  time.Time
	Signature                  string
	SignatureKeyID             string
}

// Scope is the request identity a grant must be bound to. Principals is the
// full requested principal list; a grant is scoped to exactly one principal, so
// a multi-principal request can never be satisfied by one grant.
type Scope struct {
	DeviceUUID                 string
	TargetUUID                 string
	Principals                 []string
	PublicKeyFingerprintSHA256 string
}

// CanonicalPayload returns the exact bytes the client device signs. The
// contract pins the field order and the "|" delimiter.
func CanonicalPayload(g Grant) []byte {
	fields := []string{
		g.GrantID,
		g.DeviceUUID,
		g.ProcessIdentity,
		g.TargetUUID,
		g.Principal,
		g.PublicKeyFingerprintSHA256,
		g.IssuedAt.UTC().Format(time.RFC3339Nano),
		g.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	return []byte(strings.Join(fields, "|"))
}

// Verify checks the grant scope, lifetime and device signature. now and
// clockSkew bound client clock drift for issued_at; expires_at has no grace
// because a remembered authorization must stop exactly when it says it does.
// The signed lifetime must stay within [MinLifetime, MaxLifetime].
func Verify(g Grant, devicePublicKeyPEM string, scope Scope, now time.Time, clockSkew time.Duration) error {
	if err := validateShape(g); err != nil {
		return err
	}
	if err := validateScope(g, scope); err != nil {
		return err
	}
	if err := validateLifetime(g, now, clockSkew); err != nil {
		return err
	}
	switch err := approvalassert.Verify(devicePublicKeyPEM, CanonicalPayload(g), g.Signature); {
	case errors.Is(err, approvalassert.ErrMissing):
		return &Error{Reason: ReasonSignatureMissing, Err: ErrSignatureMissing}
	case err != nil:
		return &Error{Reason: ReasonSignatureInvalid, Err: ErrSignatureInvalid}
	}
	return nil
}

func validateShape(g Grant) error {
	if !domain.IsUUID(g.GrantID) ||
		!domain.IsUUID(g.DeviceUUID) ||
		!domain.IsUUID(g.TargetUUID) ||
		strings.TrimSpace(g.Principal) == "" ||
		strings.TrimSpace(g.PublicKeyFingerprintSHA256) == "" {
		return &Error{Reason: ReasonMalformed, Err: ErrMalformed}
	}
	process := strings.TrimSpace(g.ProcessIdentity)
	if process == "" || utf8.RuneCountInString(process) > 256 || strings.ContainsAny(process, "\x00\r\n") {
		return &Error{Reason: ReasonMalformed, Err: ErrMalformed}
	}
	if g.IssuedAt.IsZero() || g.ExpiresAt.IsZero() {
		return &Error{Reason: ReasonMalformed, Err: ErrMalformed}
	}
	if g.Signature == "" {
		return &Error{Reason: ReasonSignatureMissing, Err: ErrSignatureMissing}
	}
	return nil
}

func validateScope(g Grant, scope Scope) error {
	switch {
	case g.DeviceUUID != scope.DeviceUUID:
		return &Error{Reason: ReasonDeviceMismatch, Err: ErrScopeMismatch}
	case g.TargetUUID != scope.TargetUUID:
		return &Error{Reason: ReasonTargetMismatch, Err: ErrScopeMismatch}
	case len(scope.Principals) != 1 || scope.Principals[0] != g.Principal:
		return &Error{Reason: ReasonPrincipalMismatch, Err: ErrScopeMismatch}
	case !fingerprintsEqual(g.PublicKeyFingerprintSHA256, scope.PublicKeyFingerprintSHA256):
		return &Error{Reason: ReasonFingerprintMismatch, Err: ErrScopeMismatch}
	}
	return nil
}

const (
	// MinLifetime and MaxLifetime bound a LocalGrant's validity window. A
	// remembered authorization is only useful for a short, server-bounded
	// period: one minute is enough for a single request, 24 hours is the hard
	// ceiling so a grant can never become a long-lived offline credential.
	MinLifetime = time.Minute
	MaxLifetime = 24 * time.Hour
)

func validateLifetime(g Grant, now time.Time, clockSkew time.Duration) error {
	lifetime := g.ExpiresAt.Sub(g.IssuedAt)
	if lifetime < MinLifetime || lifetime > MaxLifetime {
		return &Error{Reason: ReasonLifetimeInvalid, Err: ErrLifetimeInvalid}
	}
	if clockSkew < 0 {
		clockSkew = 0
	}
	if g.IssuedAt.After(now.Add(clockSkew)) {
		return &Error{Reason: ReasonNotYetValid, Err: ErrLifetimeInvalid}
	}
	if !now.Before(g.ExpiresAt) {
		return &Error{Reason: ReasonExpired, Err: ErrLifetimeInvalid}
	}
	return nil
}

// fingerprintsEqual compares SHA256 fingerprints exactly. The OpenSSH
// SHA256:<base64> body is case-sensitive, so only surrounding whitespace is
// ignored.
func fingerprintsEqual(a, b string) bool {
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}
