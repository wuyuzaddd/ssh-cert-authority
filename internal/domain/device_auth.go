package domain

import (
	"context"

	"github.com/cloudtools/ssh-cert-authority/internal/securecompare"
)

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
	if err := ValidateDeviceMTLSFingerprint(device, mtlsFingerprint); err != nil {
		return nil, err
	}
	_ = s.repo.TouchDevice(ctx, deviceUUID, s.clock().UTC())
	return device, nil
}

// ValidateDeviceMTLSFingerprint enforces the stored device-to-mTLS binding.
// A missing or corrupt stored fingerprint fails closed: the token and the
// presented certificate must both bind to a non-empty registered fingerprint.
func ValidateDeviceMTLSFingerprint(device *Device, presented string) error {
	if device == nil || !securecompare.FingerprintEqual(device.MTLSFingerprintSHA256, presented) {
		return ErrDeviceMismatch
	}
	return nil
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
