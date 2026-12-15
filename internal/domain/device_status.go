package domain

import (
	"context"
	"errors"
	"time"
)

// DeviceEventCursor is the stable ordering key for the device lifecycle event
// stream. Events are ordered newest first by (created_at, event_id).
type DeviceEventCursor struct {
	CreatedAt time.Time
	EventID   string
}

// DeviceStatus is the internal projection of GET /v1/devices/{device_uuid}.
// The HTTP layer maps it to the frozen contract DeviceStatus.
type DeviceStatus struct {
	DeviceUUID                      string
	SubjectUUID                     string
	SubjectAccount                  *string
	ClientType                      ClientType
	Platform                        Platform
	Hostname                        string
	ApprovalCapable                 bool
	ApprovalRevokedAt               *time.Time
	LastSeenAt                      *time.Time
	LastApprovalAt                  *time.Time
	RevokedAt                       *time.Time
	RevocationReason                *string
	Revision                        int64
	CreatedAt                       time.Time
	UpdatedAt                       time.Time
	ApprovalIdleRevokeAfterSeconds  int64
	HeartbeatIdleRevokeAfterSeconds int64
}

// GetDeviceStatus loads the current device state for the status endpoint.
// Subject accounts are optional in the response, so a missing subject does not
// prevent reporting the device itself.
func (s *DeviceService) GetDeviceStatus(ctx context.Context, deviceUUID string) (*DeviceStatus, error) {
	if !IsUUID(deviceUUID) {
		return nil, ErrDeviceNotFound
	}
	device, err := s.repo.GetDevice(ctx, deviceUUID)
	if err != nil {
		return nil, err
	}
	var subjectAccount *string
	if subject, err := s.repo.GetSubject(ctx, device.SubjectUUID); err == nil {
		account := subject.Account
		subjectAccount = &account
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	var revocationReason *string
	if device.RevocationReason != "" {
		reason := device.RevocationReason
		revocationReason = &reason
	}
	return &DeviceStatus{
		DeviceUUID:                      device.UUID,
		SubjectUUID:                     device.SubjectUUID,
		SubjectAccount:                  subjectAccount,
		ClientType:                      device.ClientType,
		Platform:                        device.Platform,
		Hostname:                        device.Hostname,
		ApprovalCapable:                 device.ApprovalCapable,
		ApprovalRevokedAt:               device.ApprovalRevokedAt,
		LastSeenAt:                      device.LastSeenAt,
		LastApprovalAt:                  device.LastApprovalAt,
		RevokedAt:                       device.RevokedAt,
		RevocationReason:                revocationReason,
		Revision:                        device.Revision,
		CreatedAt:                       device.CreatedAt,
		UpdatedAt:                       device.UpdatedAt,
		ApprovalIdleRevokeAfterSeconds:  int64(s.cfg.ApprovalIdleRevoke / time.Second),
		HeartbeatIdleRevokeAfterSeconds: int64(s.cfg.HeartbeatIdleRevoke / time.Second),
	}, nil
}

// ListDeviceEvents returns one page of the stored device lifecycle stream in
// newest-first order. The caller supplies limit+1 to detect whether another
// page exists.
func (s *DeviceService) ListDeviceEvents(ctx context.Context, deviceUUID string, after *DeviceEventCursor, limit int) ([]DeviceEvent, error) {
	if !IsUUID(deviceUUID) {
		return nil, ErrDeviceNotFound
	}
	return s.repo.ListDeviceEvents(ctx, deviceUUID, after, limit)
}
