package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

// ClientType is the registered client capability from the frozen contract.
// Only GUI client types may ever be approval-capable.
type ClientType string

const (
	ClientTypeWindowsGUI    ClientType = "WINDOWS_GUI"
	ClientTypeLinuxGUI      ClientType = "LINUX_GUI"
	ClientTypeLinuxHeadless ClientType = "LINUX_HEADLESS"
	ClientTypeAndroidGUI    ClientType = "ANDROID_GUI"
)

// IsGUI reports whether the client type has an interactive approval UI. This
// is the single source of truth for the contract rule "only GUI clients may
// approve"; the server never trusts a client-supplied approval_capable flag.
func (c ClientType) IsGUI() bool {
	switch c {
	case ClientTypeWindowsGUI, ClientTypeLinuxGUI, ClientTypeAndroidGUI:
		return true
	default:
		return false
	}
}

// Valid reports whether the value is one of the contract client types.
func (c ClientType) Valid() bool {
	switch c {
	case ClientTypeWindowsGUI, ClientTypeLinuxGUI, ClientTypeLinuxHeadless, ClientTypeAndroidGUI:
		return true
	default:
		return false
	}
}

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// Subject is a human or workload identity. Subject UUID is stable and is never
// a device UUID.
type Subject struct {
	UUID             string
	Account          string
	Type             SubjectType
	OwnerSubjectUUID string
	DisplayName      string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Device is the registered endpoint identity. Device UUID is audit/transport
// metadata only; it is never written into certificate Principals, KeyID or
// Comment.
type Device struct {
	UUID              string
	Hostname          string
	Platform          Platform
	ClientType        ClientType
	ApprovalCapable   bool
	SubjectUUID       string
	LastSeenAt        *time.Time
	LastApprovalAt    *time.Time
	ApprovalRevokedAt *time.Time
	RevokedAt         *time.Time
	RevocationReason  string
	RevokedBy         string

	// MTLSFingerprintSHA256 is the lowercase hex SHA-256 of the DER-encoded
	// device client certificate currently bound to this device. The device
	// token carries the same value so a stolen token cannot be replayed from a
	// different key.
	MTLSFingerprintSHA256 string
	MTLSNotAfter          *time.Time

	// SigningPublicKeyPEM is the PKIX PEM public key registered at enrolment
	// from the CSR. Approval assertions must verify against this key; it is
	// the same key as the mTLS client certificate, so a device cannot approve
	// with a key it did not enrol.
	SigningPublicKeyPEM string

	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Revoked reports whether the device has been revoked. A nil device is treated
// as revoked so a missing lookup can never fail open. Every guard that treats a
// revoked device as unusable goes through this method instead of testing the
// timestamp field directly.
func (d *Device) Revoked() bool {
	return d == nil || d.RevokedAt != nil
}

// EnrollmentToken is a one-time, pre-provisioned token issued out-of-band by
// MDM/CMDB. Only its SHA-256 hash is stored. The Subject binding and client
// capability are carried by the token, not by the client request, so a client
// can neither enrol as an arbitrary Subject nor upgrade a headless device to a
// GUI device.
type EnrollmentToken struct {
	TokenHash  string
	DeviceUUID string
	// ClientType is the MDM/CMDB-authoritative capability of this device. The
	// enrolment body may only confirm it; it can never choose it.
	ClientType       ClientType
	SubjectUUID      string
	SubjectAccount   string
	SubjectType      SubjectType
	OwnerSubjectUUID string
	// CreatedBy records the operator/automation that provisioned the token.
	// The plaintext token is never stored or logged.
	CreatedBy string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// PendingRevocation is a certificate serial queued for the next KRL generated
// by S6. S2 only records the intent; it does not build the OpenSSH KRL.
type PendingRevocation struct {
	ID         string
	Serial     string
	CAKeyID    string
	RequestID  string
	DeviceUUID string
	Reason     string
	CreatedAt  time.Time
	KRLVersion *int64
}

// BreakGlassCacheEntry is a pre-issued offline cache certificate tracked for
// revocation. S12 populates the cache; S2 clears it when a device is revoked.
type BreakGlassCacheEntry struct {
	ID            string
	EntitlementID string
	DeviceUUID    string
	RequestID     string
	Serial        string
	CAKeyID       string
	ExpiresAt     time.Time
	CreatedAt     time.Time
	ClearedAt     *time.Time
	ClearReason   string
}

// DeviceEventType is an internal device-management audit category. It is not
// part of the frozen AuditEvent EventType enum; see TODO.md. Device events are
// stored separately until the contract defines device lifecycle audit events.
type DeviceEventType string

const (
	DeviceEventEnrolled                  DeviceEventType = "DEVICE_ENROLLED"
	DeviceEventRevoked                   DeviceEventType = "DEVICE_REVOKED"
	DeviceEventApprovalCapabilityRevoked DeviceEventType = "APPROVAL_CAPABILITY_REVOKED"
)

// DeviceEvent records a device lifecycle/management action.
type DeviceEvent struct {
	ID         string
	DeviceUUID string
	EventType  DeviceEventType
	Actor      string
	Reason     string
	Details    map[string]any
	CreatedAt  time.Time
}

// IssuedCertificateRef is the minimal projection of an issued certificate used
// by revocation. It is parsed from the certificate JSON stored by S4/S5.
type IssuedCertificateRef struct {
	RequestID   string
	Serial      string
	CAKeyID     string
	ValidBefore time.Time
	Purpose     CertificatePurpose
}

// ValidateHostname enforces the Hostname type from the contract.
func ValidateHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	return hostnamePattern.MatchString(s)
}

// ValidateSubjectBinding enforces rule 17: SERVICE subjects must have an owner
// subject UUID; HUMAN subjects must not. Exactly one rule applies per type,
// after the shared identity/type guard, so there is no catch-all branch with
// unreachable outcomes.
func ValidateSubjectBinding(s Subject) error {
	if !IsUUID(s.UUID) {
		return fmt.Errorf("%w: subject_uuid must be a canonical UUID", ErrSubjectInvalid)
	}
	if err := ValidateSubjectAccount(s.Account); err != nil {
		return err
	}
	if !s.Type.Valid() {
		return fmt.Errorf("%w: subject_type must be HUMAN or SERVICE", ErrSubjectInvalid)
	}
	switch s.Type {
	case SubjectTypeHuman:
		// Humans must not carry an owner binding.
		if s.OwnerSubjectUUID != "" {
			return fmt.Errorf("%w: owner_subject_uuid must not be set for HUMAN subjects", ErrSubjectInvalid)
		}
	case SubjectTypeService:
		// A workload must have an accountable human owner, and that owner can
		// never be the workload itself.
		if !IsUUID(s.OwnerSubjectUUID) || s.OwnerSubjectUUID == s.UUID {
			return fmt.Errorf("%w: owner_subject_uuid must be a canonical UUID for SERVICE subjects and differ from subject_uuid", ErrSubjectInvalid)
		}
	}
	return nil
}

// ParseIssuedCertificateRef extracts the fields needed to enqueue a revocation.
// The stored document is the contract IssuedCertificate object. It deliberately
// does not accept a Device UUID as a Principal.
func ParseIssuedCertificateRef(requestID string, purpose CertificatePurpose, raw []byte) (IssuedCertificateRef, error) {
	var doc struct {
		CAKeyID     string `json:"ca_key_id"`
		Serial      string `json:"serial"`
		ValidBefore string `json:"valid_before"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return IssuedCertificateRef{}, err
	}
	if doc.Serial == "" || doc.CAKeyID == "" || doc.ValidBefore == "" {
		return IssuedCertificateRef{}, ErrInvalidRequest
	}
	validBefore, err := time.Parse(time.RFC3339, doc.ValidBefore)
	if err != nil {
		return IssuedCertificateRef{}, err
	}
	return IssuedCertificateRef{
		RequestID:   requestID,
		Serial:      doc.Serial,
		CAKeyID:     doc.CAKeyID,
		ValidBefore: validBefore,
		Purpose:     purpose,
	}, nil
}
