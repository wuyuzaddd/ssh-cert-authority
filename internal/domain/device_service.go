package domain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/boolutil"
	"github.com/cloudtools/ssh-cert-authority/internal/securecompare"
)

// DeviceCertificateIssuer is the internal device mTLS CA. It is implemented by
// internal/deviceca in production and by a fake in tests.
type DeviceCertificateIssuer interface {
	IssueClientCertificate(csrPEM []byte, deviceUUID, hostname string, ttl time.Duration) (certPEM string, chainPEM []string, fingerprint string, notAfter time.Time, err error)
	// SigningPublicKeyPEM returns the PKIX PEM public key carried by a valid
	// CSR. It is registered as the device signing key for approval assertions.
	SigningPublicKeyPEM(csrPEM []byte) (string, error)
}

// DeviceTokenIssuer issues and verifies short-lived bearer tokens bound to a
// device UUID and the SHA-256 fingerprint of its mTLS certificate.
type DeviceTokenIssuer interface {
	IssueDeviceToken(deviceUUID, mtlsFingerprint string) (token string, expiresAt time.Time, err error)
	VerifyDeviceToken(token, mtlsFingerprint string) (deviceUUID string, err error)
}

// DeviceConfig holds S2 device lifecycle knobs.
type DeviceConfig struct {
	DeviceTokenTTL     time.Duration
	DeviceCertTTL      time.Duration
	EnrollmentTokenTTL time.Duration
	// ApproverTokenTTL mirrors the token manager's effective approver lifetime
	// so device lifecycle audit can record it alongside approval-capability
	// changes. The manager remains the authority; derive this value from
	// Manager.TTLs() rather than duplicating the configuration.
	ApproverTokenTTL time.Duration
	// ApprovalIdleRevoke is the maximum time a GUI device may go without an
	// approval action before losing approval capability (contract: 60 days).
	ApprovalIdleRevoke time.Duration
	// HeartbeatIdleRevoke is the maximum time without a heartbeat before losing
	// approval capability (contract: 30 days).
	HeartbeatIdleRevoke time.Duration
	ClockSkew           time.Duration
	IdempotencyTTL      time.Duration
}

// DefaultDeviceConfig returns the architecture defaults for S2.
func DefaultDeviceConfig() DeviceConfig {
	return DeviceConfig{
		DeviceTokenTTL:      15 * time.Minute,
		DeviceCertTTL:       90 * 24 * time.Hour,
		EnrollmentTokenTTL:  24 * time.Hour,
		ApproverTokenTTL:    5 * time.Minute,
		ApprovalIdleRevoke:  60 * 24 * time.Hour,
		HeartbeatIdleRevoke: 30 * 24 * time.Hour,
		ClockSkew:           30 * time.Second,
		IdempotencyTTL:      24 * time.Hour,
	}
}

func (c DeviceConfig) normalize() DeviceConfig {
	d := DefaultDeviceConfig()
	c.DeviceTokenTTL = positiveDuration(c.DeviceTokenTTL, d.DeviceTokenTTL)
	c.DeviceCertTTL = positiveDuration(c.DeviceCertTTL, d.DeviceCertTTL)
	c.EnrollmentTokenTTL = positiveDuration(c.EnrollmentTokenTTL, d.EnrollmentTokenTTL)
	c.ApproverTokenTTL = positiveDuration(c.ApproverTokenTTL, d.ApproverTokenTTL)
	c.ApprovalIdleRevoke = positiveDuration(c.ApprovalIdleRevoke, d.ApprovalIdleRevoke)
	c.HeartbeatIdleRevoke = positiveDuration(c.HeartbeatIdleRevoke, d.HeartbeatIdleRevoke)
	c.ClockSkew = nonNegativeDuration(c.ClockSkew, d.ClockSkew)
	c.IdempotencyTTL = positiveDuration(c.IdempotencyTTL, d.IdempotencyTTL)
	return c
}

// DeviceService implements S2 device enrolment, authentication, revocation and
// approval-capability lifecycle. It does not expose HTTP and does not implement
// certificate request/approval flows (S5).
type DeviceService struct {
	repo           Repository
	cfg            DeviceConfig
	certs          DeviceCertificateIssuer
	tokens         DeviceTokenIssuer
	approvalPolicy ApprovalCapabilityPolicy
	clock          func() time.Time
	newID          func() (string, error)
}

// NewDeviceService wires a DeviceService.
func NewDeviceService(repo Repository, cfg DeviceConfig, certs DeviceCertificateIssuer, tokens DeviceTokenIssuer) *DeviceService {
	return &DeviceService{
		repo:   repo,
		cfg:    cfg.normalize(),
		certs:  certs,
		tokens: tokens,
		clock:  time.Now,
		newID:  NewUUIDv4,
	}
}

// WithApprovalPolicy wires the optional policy provider used to gate GUI
// approval capability at enrolment. A nil policy keeps the previous default
// (GUI client types are eligible), but policy can only ever restrict.
func (s *DeviceService) WithApprovalPolicy(policy ApprovalCapabilityPolicy) *DeviceService {
	s.approvalPolicy = policy
	return s
}

// WithClock overrides the clock (tests).
func (s *DeviceService) WithClock(clock func() time.Time) *DeviceService {
	s.clock = clock
	return s
}

// WithIDGenerator overrides UUID generation (tests).
func (s *DeviceService) WithIDGenerator(fn func() (string, error)) *DeviceService {
	s.newID = fn
	return s
}

// Config returns the normalized device configuration.
func (s *DeviceService) Config() DeviceConfig { return s.cfg }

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

// RevokeInput is the internal form of POST /v1/devices/{device_uuid}/revoke.
type RevokeInput struct {
	Reason                   string
	RevokeCertificates       *bool
	RevokeApprovalCapability *bool
	ClearBreakGlassCache     *bool
	Actor                    string
}

// RevokeResult is the internal revocation response.
type RevokeResult struct {
	DeviceUUID          string    `json:"device_uuid"`
	RevokedAt           time.Time `json:"revoked_at"`
	ApprovalCapable     bool      `json:"approval_capable"`
	CertificatesRevoked int       `json:"certificates_revoked"`
	KRLVersionPending   bool      `json:"krl_version_pending"`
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
}

// IssueEnrollmentToken creates a one-time opaque token and stores only its
// SHA-256 hash. This is an administrative/bootstrap entry point; the frozen
// contract does not expose an HTTP endpoint for token issuance.
func (s *DeviceService) IssueEnrollmentToken(ctx context.Context, spec EnrollmentTokenSpec) (string, error) {
	if !IsUUID(spec.DeviceUUID) {
		return "", ErrDeviceMismatch
	}
	if !spec.ClientType.Valid() {
		return "", ErrInvalidRequest
	}
	subject := Subject{
		UUID:             spec.SubjectUUID,
		Account:          spec.SubjectAccount,
		Type:             spec.SubjectType,
		OwnerSubjectUUID: spec.OwnerSubjectUUID,
	}
	if err := ValidateSubjectBinding(subject); err != nil {
		return "", err
	}
	ttl := spec.TTL
	if ttl <= 0 {
		ttl = s.cfg.EnrollmentTokenTTL
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate enrollment token: %w", err)
	}
	plaintext := base64.RawURLEncoding.EncodeToString(raw)
	now := s.clock().UTC()
	token := &EnrollmentToken{
		TokenHash:        sha256Hex([]byte(plaintext)),
		DeviceUUID:       spec.DeviceUUID,
		ClientType:       spec.ClientType,
		SubjectUUID:      spec.SubjectUUID,
		SubjectAccount:   spec.SubjectAccount,
		SubjectType:      spec.SubjectType,
		OwnerSubjectUUID: spec.OwnerSubjectUUID,
		ExpiresAt:        now.Add(ttl),
		CreatedAt:        now,
	}
	if err := s.repo.CreateEnrollmentToken(ctx, token); err != nil {
		return "", err
	}
	return plaintext, nil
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

			certPEM, chainPEM, fingerprint, notAfter, err := s.certs.IssueClientCertificate(in.CSRPEM, in.DeviceUUID, in.Hostname, s.cfg.DeviceCertTTL)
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
				MTLSFingerprintSHA256: fingerprint,
				MTLSNotAfter:          &notAfter,
				SigningPublicKeyPEM:   signingKeyPEM,
				Revision:              0,
				CreatedAt:             now,
				UpdatedAt:             now,
			}
			if err := repo.CreateDevice(ctx, device); err != nil {
				return 0, nil, err
			}

			deviceToken, tokenExpiresAt, err := s.tokens.IssueDeviceToken(device.UUID, fingerprint)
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
				MTLSCertificatePEM: certPEM,
				MTLSCAChainPEM:     chainPEM,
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

// Revoke marks a device revoked, drops approval capability, queues every
// unexpired certificate serial for the next KRL, clears the BreakGlass cache and
// records both certificate-revocation audit events and a device management
// event. It is idempotent per (device, Idempotency-Key).
func (s *DeviceService) Revoke(ctx context.Context, deviceUUID string, in RevokeInput, idempotencyKey, requestHash string) (*RevokeResult, bool, error) {
	if !IsUUID(deviceUUID) {
		return nil, false, ErrDeviceNotFound
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, false, ErrInvalidRequest
	}
	now := s.clock().UTC()

	status, body, replayed, err := runIdempotent(ctx, s.repo, s.clock, s.cfg.IdempotencyTTL, "revokeDevice:"+deviceUUID, idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			device, err := repo.GetDevice(ctx, deviceUUID)
			if err != nil {
				return 0, nil, err
			}

			wasRevoked := device.Revoked()
			deviceChanged := false
			if !wasRevoked {
				device.RevokedAt = &now
				device.RevocationReason = in.Reason
				device.RevokedBy = in.Actor
				deviceChanged = true
			}
			// A revoked device must never remain approval-capable, regardless of
			// the optional flag.
			if device.ApprovalCapable {
				device.ApprovalCapable = false
				deviceChanged = true
			}
			if device.ApprovalRevokedAt == nil {
				device.ApprovalRevokedAt = &now
				deviceChanged = true
			}

			// Count each distinct certificate once even if it appears in both the
			// issued-certificate query and the BreakGlass cache. Only newly queued
			// serials count: retries must not report the same revocation as new
			// work.
			seen := make(map[string]struct{})
			affectedSerials := make([]string, 0, 2)
			certificatesRevoked := 0
			krlPending := false
			enqueue := func(ref IssuedCertificateRef) error {
				if !ref.ValidBefore.After(now) {
					return nil
				}
				key := ref.CAKeyID + "\x00" + ref.Serial
				if _, ok := seen[key]; ok {
					return nil
				}
				seen[key] = struct{}{}
				affectedSerials = append(affectedSerials, ref.Serial)
				inserted, err := s.enqueueRevocation(ctx, repo, ref, deviceUUID, in.Reason, now)
				if err != nil {
					return err
				}
				if inserted {
					certificatesRevoked++
					krlPending = true
				}
				return nil
			}

			if boolutil.Value(in.RevokeCertificates, true) {
				refs, err := repo.ListIssuedCertificatesForDevice(ctx, deviceUUID, now)
				if err != nil {
					return 0, nil, err
				}
				for _, ref := range refs {
					if err := enqueue(ref); err != nil {
						return 0, nil, err
					}
				}
			}

			if boolutil.Value(in.ClearBreakGlassCache, true) {
				cacheEntries, err := repo.ListBreakGlassCacheForDevice(ctx, deviceUUID, now)
				if err != nil {
					return 0, nil, err
				}
				for _, entry := range cacheEntries {
					if err := enqueue(IssuedCertificateRef{
						RequestID:   entry.RequestID,
						Serial:      entry.Serial,
						CAKeyID:     entry.CAKeyID,
						ValidBefore: entry.ExpiresAt,
						Purpose:     PurposeBreakGlassCache,
					}); err != nil {
						return 0, nil, err
					}
				}
				if _, err := repo.ClearBreakGlassCacheForDevice(ctx, deviceUUID, now, in.Reason); err != nil {
					return 0, nil, err
				}
			}

			if deviceChanged {
				device.UpdatedAt = now
				expected := device.Revision
				if err := repo.UpdateDevice(ctx, device, expected); err != nil {
					return 0, nil, err
				}
			}

			revokedAt := now
			if device.Revoked() {
				revokedAt = *device.RevokedAt
			}

			// Only the first revocation emits DEVICE_REVOKED. Retries with a new
			// Idempotency-Key may queue previously-missed serials, but they must
			// not duplicate the device-management audit event.
			if !wasRevoked {
				eventID, err := s.newID()
				if err != nil {
					return 0, nil, err
				}
				details := map[string]any{
					"subject_uuid":               device.SubjectUUID,
					"approval_capable":           false,
					"approver_token_ttl_seconds": int(s.cfg.ApproverTokenTTL / time.Second),
					"certificates_revoked":       certificatesRevoked,
					"certificate_serials":        affectedSerials,
					"krl_version_pending":        krlPending,
				}
				if subject, subjErr := repo.GetSubject(ctx, device.SubjectUUID); subjErr == nil {
					details["subject_account"] = subject.Account
					details["subject_type"] = subject.Type
					details["owner_subject_uuid"] = subject.OwnerSubjectUUID
				}
				if err := repo.CreateDeviceEvent(ctx, &DeviceEvent{
					ID:         eventID,
					DeviceUUID: device.UUID,
					EventType:  DeviceEventRevoked,
					Actor:      in.Actor,
					Reason:     in.Reason,
					Details:    details,
					CreatedAt:  now,
				}); err != nil {
					return 0, nil, err
				}
			}

			result := &RevokeResult{
				DeviceUUID:          device.UUID,
				RevokedAt:           revokedAt,
				ApprovalCapable:     false,
				CertificatesRevoked: certificatesRevoked,
				KRLVersionPending:   krlPending,
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return 0, nil, err
			}
			return 202, encoded, nil
		})
	if err != nil {
		return nil, false, err
	}
	var result RevokeResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, false, err
	}
	if status != 202 {
		return nil, false, fmt.Errorf("unexpected revoke status %d", status)
	}
	return &result, replayed, nil
}

// GetSubject loads the stored Subject bound to a device. Certificate creation
// uses it to compare the caller's Subject_UUID/Subject_Account against the
// authoritative identity established at enrolment instead of trusting the
// request body.
func (s *DeviceService) GetSubject(ctx context.Context, subjectUUID string) (*Subject, error) {
	if !IsUUID(subjectUUID) {
		return nil, ErrSubjectInvalid
	}
	return s.repo.GetSubject(ctx, subjectUUID)
}

// GetDevice loads an enrolled device by UUID. This is the plain identity
// boundary used for declared peers such as a TransportHop: unlike
// AuthorizeApprover it does not require GUI or approval_capable, because a hop
// is a forwarding device, not an approver. A malformed or unknown UUID is
// reported as ErrDeviceNotFound so callers can map it to a single mismatch
// response.
func (s *DeviceService) GetDevice(ctx context.Context, deviceUUID string) (*Device, error) {
	if !IsUUID(deviceUUID) {
		return nil, ErrDeviceNotFound
	}
	return s.repo.GetDevice(ctx, deviceUUID)
}

// AuthenticateDevice verifies a device token and its mTLS fingerprint, then
// checks that the device is not revoked. It also records a best-effort
// heartbeat. S5/S8 use this for every authenticated request.
func (s *DeviceService) AuthenticateDevice(ctx context.Context, token, mtlsFingerprint string) (*Device, error) {
	deviceUUID, err := s.tokens.VerifyDeviceToken(token, mtlsFingerprint)
	if err != nil {
		return nil, ErrDeviceTokenInvalid
	}
	device, err := s.repo.GetDevice(ctx, deviceUUID)
	if err != nil {
		return nil, err
	}
	if device.Revoked() {
		return nil, ErrDeviceRevoked
	}
	if device.MTLSFingerprintSHA256 != "" && !securecompare.FingerprintEqual(device.MTLSFingerprintSHA256, mtlsFingerprint) {
		return nil, ErrDeviceMismatch
	}
	_ = s.repo.TouchDevice(ctx, deviceUUID, s.clock().UTC())
	return device, nil
}

// AuthorizeApprover is the S5 guard for approval endpoints. Only live GUI
// devices with approval_capable=true may list pending approvals or decide.
func (s *DeviceService) AuthorizeApprover(ctx context.Context, deviceUUID string) (*Device, error) {
	device, err := s.repo.GetDevice(ctx, deviceUUID)
	if err != nil {
		return nil, err
	}
	if device.Revoked() {
		return nil, ErrDeviceRevoked
	}
	if !device.ClientType.IsGUI() || !device.ApprovalCapable {
		return nil, ErrDeviceNotApprovalCapable
	}
	return device, nil
}

// RecordApprovalActivity updates last_approval_at for the 60-day lifecycle rule.
func (s *DeviceService) RecordApprovalActivity(ctx context.Context, deviceUUID string) error {
	if _, err := s.AuthorizeApprover(ctx, deviceUUID); err != nil {
		return err
	}
	return s.repo.RecordApprovalActivity(ctx, deviceUUID, s.clock().UTC())
}

// RevokeStaleApprovalCapability drops approval capability from GUI devices that
// have gone 60 days without an approval or 30 days without a heartbeat.
func (s *DeviceService) RevokeStaleApprovalCapability(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	now := s.clock().UTC()
	approvalCutoff := now.Add(-s.cfg.ApprovalIdleRevoke)
	heartbeatCutoff := now.Add(-s.cfg.HeartbeatIdleRevoke)
	candidates, err := s.repo.ListStaleApprovalDevices(ctx, approvalCutoff, heartbeatCutoff, limit)
	if err != nil {
		return 0, err
	}
	revoked := 0
	for _, candidate := range candidates {
		didRevoke := false
		err := s.repo.WithTx(ctx, func(repo Repository) error {
			device, err := repo.GetDevice(ctx, candidate.UUID)
			if err != nil {
				return err
			}
			if !device.ApprovalCapable || device.Revoked() {
				return nil
			}
			device.ApprovalCapable = false
			device.ApprovalRevokedAt = &now
			device.UpdatedAt = now
			expected := device.Revision
			if err := repo.UpdateDevice(ctx, device, expected); err != nil {
				if errors.Is(err, ErrRevisionConflict) {
					return nil
				}
				return err
			}
			eventID, err := s.newID()
			if err != nil {
				return err
			}
			if err := repo.CreateDeviceEvent(ctx, &DeviceEvent{
				ID:         eventID,
				DeviceUUID: device.UUID,
				EventType:  DeviceEventApprovalCapabilityRevoked,
				Actor:      "SYSTEM",
				Reason:     "60d without approval or 30d without heartbeat",
				Details: map[string]any{
					"subject_uuid":               device.SubjectUUID,
					"approval_capable":           false,
					"approver_token_ttl_seconds": int(s.cfg.ApproverTokenTTL / time.Second),
					"last_approval_at":           device.LastApprovalAt,
					"last_seen_at":               device.LastSeenAt,
				},
				CreatedAt: now,
			}); err != nil {
				return err
			}
			didRevoke = true
			return nil
		})
		if err != nil {
			return revoked, err
		}
		if didRevoke {
			revoked++
		}
	}
	return revoked, nil
}

func (s *DeviceService) enqueueRevocation(ctx context.Context, repo Repository, ref IssuedCertificateRef, deviceUUID, reason string, now time.Time) (bool, error) {
	id, err := s.newID()
	if err != nil {
		return false, err
	}
	inserted, err := repo.CreatePendingRevocation(ctx, &PendingRevocation{
		ID:         id,
		Serial:     ref.Serial,
		CAKeyID:    ref.CAKeyID,
		RequestID:  ref.RequestID,
		DeviceUUID: deviceUUID,
		Reason:     reason,
		CreatedAt:  now,
	})
	if err != nil {
		return false, err
	}
	if inserted && ref.RequestID != "" {
		if err := s.emitCertificateRevoked(ctx, repo, ref, deviceUUID, reason, now); err != nil {
			return false, err
		}
	}
	return inserted, nil
}

func (s *DeviceService) emitCertificateRevoked(ctx context.Context, repo Repository, ref IssuedCertificateRef, deviceUUID, reason string, now time.Time) error {
	// The contract AuditEvent requires the request's subject, initiator, target
	// and connection context for every event type. Load the aggregate so the
	// revoked event is forwardable by S7 without inventing fields.
	req, err := repo.GetRequest(ctx, ref.RequestID)
	if err != nil {
		return fmt.Errorf("load request %s for certificate revocation audit: %w", ref.RequestID, err)
	}
	eventID, err := s.newID()
	if err != nil {
		return err
	}
	payload := map[string]any{
		"RequestID":           ref.RequestID,
		"EventType":           audit.EventTypeCertificateRevoked,
		"Subject_UUID":        req.Audit.SubjectUUID,
		"Subject_Account":     req.Audit.SubjectAccount,
		"Subject_Type":        req.Audit.SubjectType,
		"Initiator_UUID":      req.Audit.InitiatorUUID,
		"Initiator_Hostname":  req.Audit.InitiatorHostname,
		"Initiator_IP":        req.Audit.InitiatorIP,
		"Target_UUID":         req.Audit.TargetUUID,
		"Target_Hostname":     req.Audit.TargetHostname,
		"Target_IP":           req.Audit.TargetIP,
		"ConnectionMode":      req.Audit.ConnectionMode,
		"App_Context":         req.Audit.AppContext,
		"App_Context_Source":  req.Audit.AppContextSource,
		"Principals":          req.Principals,
		"TTL_Seconds":         req.EffectiveTTLSeconds,
		"Certificate_Purpose": ref.Purpose,
		"Certificate_Serial":  ref.Serial,
		"Certificate_Key_ID":  "sshca:" + ref.RequestID,
		"CA_Key_ID":           ref.CAKeyID,
		"Request_Origin":      "SYSTEM",
		"EventTime":           now,
		// Internal outbox fields. audit.ProjectEvent drops them at the S7
		// boundary; they remain useful for local diagnosis.
		"Device_UUID": deviceUUID,
		"Reason":      reason,
	}
	if req.Audit.SubjectOwnerUUID != "" {
		payload["Subject_Owner_UUID"] = req.Audit.SubjectOwnerUUID
	}
	if req.Audit.InitiatorPlatform != "" {
		payload["Initiator_Platform"] = req.Audit.InitiatorPlatform
	}
	if req.Audit.InitiatorAccount != "" {
		payload["Initiator_Account"] = req.Audit.InitiatorAccount
	}
	if req.Audit.InitiatorIP != "" {
		payload["Declared_Initiator_IP"] = req.Audit.InitiatorIP
	}
	if req.Audit.TransportHopUUID != "" {
		payload["TransportHop_UUID"] = req.Audit.TransportHopUUID
	}
	if req.Audit.TransportHopHostname != "" {
		payload["TransportHop_Hostname"] = req.Audit.TransportHopHostname
	}
	if req.Audit.TransportHopIP != "" {
		payload["TransportHop_IP"] = req.Audit.TransportHopIP
		payload["Declared_TransportHop_IP"] = req.Audit.TransportHopIP
	}
	if req.Audit.TransportHopSessionID != "" {
		payload["TransportHop_Session_ID"] = req.Audit.TransportHopSessionID
	}
	if req.Audit.ObservedSourceIP != "" {
		payload["Observed_Source_IP"] = req.Audit.ObservedSourceIP
	}
	if req.Audit.EffectivePublicIP != "" {
		payload["Effective_Public_IP"] = req.Audit.EffectivePublicIP
	}
	if req.Audit.IPResolution != "" {
		payload["IP_Resolution"] = req.Audit.IPResolution
	}
	if req.Audit.DeclaredIPClass != "" {
		payload["Declared_IP_Class"] = req.Audit.DeclaredIPClass
	}
	if req.Audit.ObservedIPClass != "" {
		payload["Observed_IP_Class"] = req.Audit.ObservedIPClass
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return repo.AppendAudit(ctx, audit.Event{
		EventID:       eventID,
		SchemaVersion: audit.SchemaVersion,
		RequestID:     ref.RequestID,
		EventType:     audit.EventTypeCertificateRevoked,
		EventTime:     now,
		RecordedAt:    s.clock().UTC(),
		Payload:       encoded,
	})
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
	if strings.TrimSpace(in.SubjectAccount) == "" || len(in.SubjectAccount) > 256 {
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

// evaluateApprovalCapability applies the security invariant and then asks
// policy for an optional restriction. A non-GUI client type is always false,
// even if policy returns allow. A policy error fails closed.
func (s *DeviceService) evaluateApprovalCapability(ctx context.Context, token *EnrollmentToken) (bool, string, []string) {
	if token == nil || !token.ClientType.IsGUI() {
		return false, "", []string{ReasonApprovalCapabilityClientTypeNotGUI}
	}
	if s.approvalPolicy == nil {
		return true, "", nil
	}
	decision, err := s.approvalPolicy.EvaluateApprovalCapability(ctx, ApprovalCapabilityInput{
		DeviceUUID:  token.DeviceUUID,
		SubjectUUID: token.SubjectUUID,
		SubjectType: token.SubjectType,
		ClientType:  token.ClientType,
	})
	if err != nil {
		return false, "", []string{ReasonApprovalCapabilityPolicyUnavailable}
	}
	if !decision.Allowed {
		reasons := append([]string(nil), decision.Reasons...)
		if len(reasons) == 0 {
			reasons = []string{"APPROVAL_CAPABILITY_DENIED_BY_POLICY"}
		}
		return false, decision.PolicyID, reasons
	}
	return true, decision.PolicyID, append([]string(nil), decision.Reasons...)
}
