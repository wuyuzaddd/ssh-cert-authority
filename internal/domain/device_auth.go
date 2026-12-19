package domain

import (
	"context"
	"errors"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/securecompare"
)

// Heartbeat and approval-activity updates are best-effort bookkeeping for the
// day-scale device lifecycle rules. Throttling them avoids turning every
// authenticated request or approval into a synchronous database write while
// still refreshing stale or missing timestamps promptly within worst-case one
// minute / one hour accuracy.
const (
	deviceHeartbeatInterval  = time.Minute
	approvalActivityInterval = time.Hour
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
	now := s.clock().UTC()
	if device.LastSeenAt == nil || now.Sub(*device.LastSeenAt) >= deviceHeartbeatInterval {
		_ = s.repo.TouchDevice(ctx, deviceUUID, now)
	}
	return device, nil
}

// AuthenticateDeviceWithSubject verifies a device token and returns the
// authenticated device plus its authoritative Subject, using one joined lookup
// when the store supports it. A missing Subject is returned as a nil subject
// with a nil device error so the HTTP caller can keep its validation ordering.
func (s *DeviceService) AuthenticateDeviceWithSubject(ctx context.Context, token, mtlsFingerprint string) (*Device, *Subject, error) {
	deviceUUID, err := s.tokens.VerifyDeviceToken(token, mtlsFingerprint)
	if err != nil {
		return nil, nil, ErrDeviceTokenInvalid
	}
	if repo, ok := s.repo.(interface {
		GetDeviceWithSubject(context.Context, string) (*Device, *Subject, error)
	}); ok {
		device, subject, err := repo.GetDeviceWithSubject(ctx, deviceUUID)
		if err == nil {
			if device.Revoked() {
				return nil, nil, ErrDeviceRevoked
			}
			if err := ValidateDeviceMTLSFingerprint(device, mtlsFingerprint); err != nil {
				return nil, nil, err
			}
			now := s.clock().UTC()
			if device.LastSeenAt == nil || now.Sub(*device.LastSeenAt) >= deviceHeartbeatInterval {
				_ = s.repo.TouchDevice(ctx, deviceUUID, now)
			}
			if subject == nil {
				return device, nil, ErrNotFound
			}
			return device, subject, nil
		}
		if !errors.Is(err, ErrDeviceNotFound) && !errors.Is(err, ErrNotFound) {
			return nil, nil, err
		}
	}
	device, err := s.AuthenticateDevice(ctx, token, mtlsFingerprint)
	if err != nil {
		return nil, nil, err
	}
	subject, err := s.GetSubject(ctx, device.SubjectUUID)
	if err != nil {
		return device, nil, err
	}
	return device, subject, nil
}

// AuthenticateDeviceWithRequest validates a device token and returns both the
// authenticated device and one request row. A store that can join the two
// indexed lookups returns them in one round trip; otherwise this falls back to
// AuthenticateDevice followed by GetRequest with identical checks/order.
func (s *DeviceService) AuthenticateDeviceWithRequest(ctx context.Context, token, mtlsFingerprint, requestID string) (*Device, *Request, error) {
	deviceUUID, err := s.tokens.VerifyDeviceToken(token, mtlsFingerprint)
	if err != nil {
		return nil, nil, ErrDeviceTokenInvalid
	}
	if !IsUUID(requestID) {
		return nil, nil, ErrInvalidRequest
	}
	if repo, ok := s.repo.(interface {
		GetDeviceAndRequestForAuth(context.Context, string, string) (*Device, *Request, error)
	}); ok {
		device, req, err := repo.GetDeviceAndRequestForAuth(ctx, deviceUUID, requestID)
		if err == nil {
			if device.Revoked() {
				return nil, nil, ErrDeviceRevoked
			}
			if err := ValidateDeviceMTLSFingerprint(device, mtlsFingerprint); err != nil {
				return nil, nil, err
			}
			now := s.clock().UTC()
			if device.LastSeenAt == nil || now.Sub(*device.LastSeenAt) >= deviceHeartbeatInterval {
				_ = s.repo.TouchDevice(ctx, deviceUUID, now)
			}
			if req.PurgedAt != nil {
				return device, nil, ErrRequestExpired
			}
			return device, req, nil
		}
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDeviceNotFound) {
			return nil, nil, err
		}
		// Fall through to the separate lookups so device-vs-request errors map
		// exactly as the independent paths do.
	}
	device, err := s.AuthenticateDevice(ctx, token, mtlsFingerprint)
	if err != nil {
		return nil, nil, err
	}
	req, err := s.repo.GetRequest(ctx, requestID)
	if err != nil {
		return device, nil, err
	}
	if req.PurgedAt != nil {
		return device, nil, ErrRequestExpired
	}
	return device, req, nil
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
// The per-device last recorded time is cached in memory so repeated decisions
// within the one-hour freshness window do not add a per-request device lookup
// and UPDATE. A fresh DeviceService process (or an hour elapse) re-reads the
// stored row and re-checks the live/approval-capable guards before writing.
func (s *DeviceService) RecordApprovalActivity(ctx context.Context, deviceUUID string) error {
	now := s.clock().UTC()
	s.approvalMu.Lock()
	if last, ok := s.approvalUpdated[deviceUUID]; ok && now.Sub(last) >= 0 && now.Sub(last) < approvalActivityInterval {
		s.approvalMu.Unlock()
		return nil
	}
	s.approvalMu.Unlock()
	device, err := s.AuthorizeApprover(ctx, deviceUUID)
	if err != nil {
		return err
	}
	if device.LastApprovalAt != nil && now.Sub(*device.LastApprovalAt) < approvalActivityInterval {
		s.approvalMu.Lock()
		if s.approvalUpdated == nil {
			s.approvalUpdated = make(map[string]time.Time)
		}
		s.approvalUpdated[deviceUUID] = *device.LastApprovalAt
		s.approvalMu.Unlock()
		return nil
	}
	if err := s.repo.RecordApprovalActivity(ctx, deviceUUID, now); err != nil {
		return err
	}
	s.approvalMu.Lock()
	if s.approvalUpdated == nil {
		s.approvalUpdated = make(map[string]time.Time)
	}
	s.approvalUpdated[deviceUUID] = now
	s.approvalMu.Unlock()
	return nil
}
