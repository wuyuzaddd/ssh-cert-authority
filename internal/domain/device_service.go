package domain

import (
	"sync"
	"time"
)

// DeviceCertificateIssuer is the internal device mTLS CA. It is implemented by
// internal/deviceca in production and by a fake in tests.
type DeviceCertificateIssuer interface {
	IssueClientCertificate(csrPEM []byte, deviceUUID, hostname string, ttl time.Duration) (IssuedDeviceCertificate, error)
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

	approvalMu      sync.Mutex
	approvalUpdated map[string]time.Time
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
