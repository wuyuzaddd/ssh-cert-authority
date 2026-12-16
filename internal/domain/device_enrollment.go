package domain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// EnrollInput is the validated internal form of POST /v1/devices/enroll. The
// Subject binding comes from the one-time enrolment token, not from the client.
type EnrollInput struct {
	DeviceUUID     string
	Hostname       string
	Platform       Platform
	ClientType     ClientType
	SubjectUUID    string
	SubjectAccount string
	CSRPEM         []byte
	OSVersion      string
}

// EnrollResult is the internal enrolment response. The API maps it to the
// frozen contract DeviceEnrollmentResponse; it is stored verbatim for
// idempotent replay.
type EnrollResult struct {
	DeviceUUID         string     `json:"device_uuid"`
	ClientType         ClientType `json:"client_type"`
	ApprovalCapable    bool       `json:"approval_capable"`
	MTLSCertificatePEM string     `json:"mtls_certificate_pem"`
	MTLSCAChainPEM     []string   `json:"mtls_ca_chain_pem"`
	DeviceToken        string     `json:"device_token"`
	TokenExpiresAt     time.Time  `json:"token_expires_at"`
	RegisteredAt       time.Time  `json:"registered_at"`
}

// EnrollmentTokenSpec describes an out-of-band token provisioned by MDM/CMDB.
type EnrollmentTokenSpec struct {
	DeviceUUID string
	// ClientType is provisioned by MDM/CMDB and is authoritative for the
	// device's approval capability. The enrolment body may only confirm it.
	ClientType       ClientType
	SubjectUUID      string
	SubjectAccount   string
	SubjectType      SubjectType
	OwnerSubjectUUID string
	TTL              time.Duration
	// CreatedBy identifies the operator or provisioning tool. It is stored
	// with the token metadata; the plaintext token never is.
	CreatedBy string
}

// EnrollmentTokenIssue is the one-time issuance result. Token is the only
// place the plaintext exists; callers must emit it once and never log it.
type EnrollmentTokenIssue struct {
	Token            string
	DeviceUUID       string
	ClientType       ClientType
	SubjectUUID      string
	SubjectAccount   string
	SubjectType      SubjectType
	OwnerSubjectUUID string
	CreatedBy        string
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

// ValidateEnrollmentTokenSpec applies the binding rules shared by issuance and
// CLI dry-runs. The token's Subject binding and client capability are
// authoritative for enrolment, so they are validated before any write.
func ValidateEnrollmentTokenSpec(spec EnrollmentTokenSpec) error {
	if !IsUUID(spec.DeviceUUID) {
		return fmt.Errorf("%w: device_uuid must be a canonical UUID", ErrDeviceMismatch)
	}
	if !spec.ClientType.Valid() {
		return fmt.Errorf("%w: client_type must be one of WINDOWS_GUI, LINUX_GUI, LINUX_HEADLESS, ANDROID_GUI", ErrInvalidRequest)
	}
	subject := Subject{
		UUID:             spec.SubjectUUID,
		Account:          spec.SubjectAccount,
		Type:             spec.SubjectType,
		OwnerSubjectUUID: spec.OwnerSubjectUUID,
	}
	if err := ValidateSubjectBinding(subject); err != nil {
		return err
	}
	return ValidateEnrollmentTokenActor(spec.CreatedBy)
}

// ValidateEnrollmentTokenActor validates the operator/automation identifier
// stored as created_by. Direct domain callers may leave it empty for legacy
// compatibility; when present it must be non-blank, within the length bound
// and free of control characters before storage or stdout output.
func ValidateEnrollmentTokenActor(actor string) error {
	if actor == "" {
		return nil
	}
	if strings.TrimSpace(actor) == "" || !validSingleLineText(actor, MaxEnrollmentActorRunes) {
		return fmt.Errorf("%w: created_by must be 1-%d characters without control characters", ErrInvalidRequest, MaxEnrollmentActorRunes)
	}
	return nil
}

// IssueEnrollmentToken creates a one-time opaque token and stores only its
// SHA-256 hash. This is an administrative/bootstrap entry point; the frozen
// contract does not expose an HTTP endpoint for token issuance.
func (s *DeviceService) IssueEnrollmentToken(ctx context.Context, spec EnrollmentTokenSpec) (string, error) {
	issued, err := s.IssueEnrollmentTokenResult(ctx, spec)
	if err != nil {
		return "", err
	}
	return issued.Token, nil
}

// IssueEnrollmentTokenResult is IssueEnrollmentToken plus the non-secret
// metadata callers need to display expiry and binding information exactly once.
func (s *DeviceService) IssueEnrollmentTokenResult(ctx context.Context, spec EnrollmentTokenSpec) (*EnrollmentTokenIssue, error) {
	if err := ValidateEnrollmentTokenSpec(spec); err != nil {
		return nil, err
	}
	ttl := spec.TTL
	if ttl <= 0 {
		ttl = s.cfg.EnrollmentTokenTTL
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate enrollment token: %w", err)
	}
	plaintext := base64.RawURLEncoding.EncodeToString(raw)
	now := s.clock().UTC()
	createdBy := strings.TrimSpace(spec.CreatedBy)
	token := &EnrollmentToken{
		TokenHash:        sha256Hex([]byte(plaintext)),
		DeviceUUID:       spec.DeviceUUID,
		ClientType:       spec.ClientType,
		SubjectUUID:      spec.SubjectUUID,
		SubjectAccount:   spec.SubjectAccount,
		SubjectType:      spec.SubjectType,
		OwnerSubjectUUID: spec.OwnerSubjectUUID,
		CreatedBy:        createdBy,
		ExpiresAt:        now.Add(ttl),
		CreatedAt:        now,
	}
	if err := s.repo.CreateEnrollmentToken(ctx, token); err != nil {
		return nil, err
	}
	return &EnrollmentTokenIssue{
		Token:            plaintext,
		DeviceUUID:       token.DeviceUUID,
		ClientType:       token.ClientType,
		SubjectUUID:      token.SubjectUUID,
		SubjectAccount:   token.SubjectAccount,
		SubjectType:      token.SubjectType,
		OwnerSubjectUUID: token.OwnerSubjectUUID,
		CreatedBy:        token.CreatedBy,
		CreatedAt:        token.CreatedAt,
		ExpiresAt:        token.ExpiresAt,
	}, nil
}

// Enroll validates a one-time token and CSR, registers the device, issues the
// device mTLS certificate and a short-lived device token. It is idempotent per
// Idempotency-Key; a replayed key returns the original result without
// re-consuming the token.
func (s *DeviceService) Enroll(ctx context.Context, in EnrollInput, enrollmentToken, idempotencyKey, requestHash string) (*EnrollResult, bool, error) {
	if enrollmentToken == "" {
		return nil, false, ErrEnrollmentTokenInvalid
	}
	if err := validateEnrollInput(in); err != nil {
		return nil, false, err
	}
	now := s.clock().UTC()
	tokenHash := sha256Hex([]byte(enrollmentToken))

	status, body, replayed, err := runIdempotent(ctx, s.repo, s.clock, s.cfg.IdempotencyTTL, "enrollDevice", idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			token, err := repo.ConsumeEnrollmentToken(ctx, tokenHash, in.DeviceUUID, now)
			if err != nil {
				return 0, nil, err
			}
			// The one-time token is the authoritative capability and Subject
			// record. The body may only confirm these values; it can never
			// choose them.
			if !token.ClientType.Valid() {
				return 0, nil, ErrEnrollmentTokenInvalid
			}
			if token.SubjectUUID != in.SubjectUUID || token.SubjectAccount != in.SubjectAccount {
				return 0, nil, ErrDeviceMismatch
			}
			if token.ClientType != in.ClientType {
				return 0, nil, ErrDeviceMismatch
			}

			subject := &Subject{
				UUID:             token.SubjectUUID,
				Account:          token.SubjectAccount,
				Type:             token.SubjectType,
				OwnerSubjectUUID: token.OwnerSubjectUUID,
				CreatedAt:        now,
				UpdatedAt:        now,
			}
			if err := ValidateSubjectBinding(*subject); err != nil {
				return 0, nil, err
			}
			if err := repo.UpsertSubject(ctx, subject); err != nil {
				return 0, nil, err
			}

			issued, err := s.certs.IssueClientCertificate(in.CSRPEM, in.DeviceUUID, in.Hostname, s.cfg.DeviceCertTTL)
			if err != nil {
				return 0, nil, err
			}
			signingKeyPEM, err := s.certs.SigningPublicKeyPEM(in.CSRPEM)
			if err != nil {
				return 0, nil, err
			}
			approvalCapable, approvalPolicyID, approvalReasons := s.evaluateApprovalCapability(ctx, token)
			device := &Device{
				UUID:                  in.DeviceUUID,
				Hostname:              in.Hostname,
				Platform:              in.Platform,
				ClientType:            token.ClientType,
				ApprovalCapable:       approvalCapable,
				SubjectUUID:           token.SubjectUUID,
				MTLSFingerprintSHA256: issued.Fingerprint,
				MTLSNotAfter:          &issued.NotAfter,
				SigningPublicKeyPEM:   signingKeyPEM,
				Revision:              0,
				CreatedAt:             now,
				UpdatedAt:             now,
			}
			if err := repo.CreateDevice(ctx, device); err != nil {
				return 0, nil, err
			}

			deviceToken, tokenExpiresAt, err := s.tokens.IssueDeviceToken(device.UUID, issued.Fingerprint)
			if err != nil {
				return 0, nil, err
			}
			eventID, err := s.newID()
			if err != nil {
				return 0, nil, err
			}
			if err := repo.CreateDeviceEvent(ctx, &DeviceEvent{
				ID:         eventID,
				DeviceUUID: device.UUID,
				EventType:  DeviceEventEnrolled,
				Actor:      token.SubjectUUID,
				Details: map[string]any{
					// Subject identity comes from the authoritative token, never
					// from free-text request fields.
					"subject_uuid":       token.SubjectUUID,
					"subject_account":    token.SubjectAccount,
					"subject_type":       token.SubjectType,
					"owner_subject_uuid": token.OwnerSubjectUUID,
					"client_type":        device.ClientType,
					// Registration metadata from the body; never an approval-capability input.
					"platform":                      device.Platform,
					"hostname":                      device.Hostname,
					"approval_capable":              device.ApprovalCapable,
					"approver_token_ttl_seconds":    int(s.cfg.ApproverTokenTTL / time.Second),
					"approval_capability_policy_id": approvalPolicyID,
					"approval_capability_reasons":   approvalReasons,
				},
				CreatedAt: now,
			}); err != nil {
				return 0, nil, err
			}

			result := &EnrollResult{
				DeviceUUID:         device.UUID,
				ClientType:         device.ClientType,
				ApprovalCapable:    device.ApprovalCapable,
				MTLSCertificatePEM: issued.CertPEM,
				MTLSCAChainPEM:     issued.ChainPEM,
				DeviceToken:        deviceToken,
				TokenExpiresAt:     tokenExpiresAt,
				RegisteredAt:       now,
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return 0, nil, err
			}
			return 201, encoded, nil
		})
	if err != nil {
		return nil, false, err
	}
	var result EnrollResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, false, err
	}
	if status != 201 {
		return nil, false, fmt.Errorf("unexpected enrol status %d", status)
	}
	return &result, replayed, nil
}

func validateEnrollInput(in EnrollInput) error {
	if !IsUUID(in.DeviceUUID) {
		return ErrDeviceMismatch
	}
	if !ValidateHostname(in.Hostname) {
		return ErrInvalidRequest
	}
	switch in.Platform {
	case PlatformLinux, PlatformWindows, PlatformMacOS, PlatformOther:
	default:
		return ErrInvalidRequest
	}
	if !in.ClientType.Valid() {
		return ErrInvalidRequest
	}
	if !IsUUID(in.SubjectUUID) {
		return ErrSubjectInvalid
	}
	if err := ValidateSubjectAccount(in.SubjectAccount); err != nil {
		return ErrSubjectInvalid
	}
	if len(in.CSRPEM) == 0 {
		return ErrCSRInvalid
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
