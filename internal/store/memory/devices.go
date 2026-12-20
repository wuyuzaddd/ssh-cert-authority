package memory

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func (s *Store) UpsertSubject(_ context.Context, subject *domain.Subject) error {
	defer s.lock()()
	if existing, ok := s.state.subjects[subject.UUID]; ok {
		if existing.Type != subject.Type || existing.OwnerSubjectUUID != subject.OwnerSubjectUUID {
			return domain.ErrSubjectMismatch
		}
		existing.Account = subject.Account
		if subject.DisplayName != "" {
			existing.DisplayName = subject.DisplayName
		}
		existing.UpdatedAt = subject.UpdatedAt
		return nil
	}
	s.state.subjects[subject.UUID] = clone(subject)
	return nil
}

func (s *Store) GetSubject(_ context.Context, subjectUUID string) (*domain.Subject, error) {
	defer s.lock()()
	subject, ok := s.state.subjects[subjectUUID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return clone(subject), nil
}

func (s *Store) CreateDevice(_ context.Context, device *domain.Device) error {
	defer s.lock()()
	if _, ok := s.state.devices[device.UUID]; ok {
		return domain.ErrDeviceAlreadyExists
	}
	s.state.devices[device.UUID] = clone(device)
	return nil
}

func (s *Store) GetDevice(_ context.Context, deviceUUID string) (*domain.Device, error) {
	defer s.lock()()
	device, ok := s.state.devices[deviceUUID]
	if !ok {
		return nil, domain.ErrDeviceNotFound
	}
	return clone(device), nil
}

func (s *Store) UpdateDevice(_ context.Context, device *domain.Device, expectedRevision int64) error {
	defer s.lock()()
	stored, ok := s.state.devices[device.UUID]
	if !ok {
		return domain.ErrDeviceNotFound
	}
	if stored.Revision != expectedRevision {
		return domain.ErrRevisionConflict
	}
	device.Revision = expectedRevision + 1
	s.state.devices[device.UUID] = clone(device)
	return nil
}

func (s *Store) TouchDevice(_ context.Context, deviceUUID string, at time.Time) error {
	defer s.lock()()
	device, ok := s.state.devices[deviceUUID]
	if !ok {
		return domain.ErrDeviceNotFound
	}
	device.LastSeenAt = &at
	return nil
}

func (s *Store) RecordApprovalActivity(_ context.Context, deviceUUID string, at time.Time) error {
	defer s.lock()()
	device, ok := s.state.devices[deviceUUID]
	if !ok {
		return domain.ErrDeviceNotFound
	}
	device.LastApprovalAt = &at
	return nil
}

func (s *Store) ListStaleApprovalDevices(_ context.Context, approvalCutoff, heartbeatCutoff time.Time, limit int) ([]*domain.Device, error) {
	defer s.lock()()
	var out []*domain.Device
	for _, device := range s.state.devices {
		if len(out) >= limit {
			break
		}
		if !device.ApprovalCapable || device.Revoked() {
			continue
		}
		approvalBaseline := device.CreatedAt
		if device.LastApprovalAt != nil {
			approvalBaseline = *device.LastApprovalAt
		}
		heartbeatBaseline := device.CreatedAt
		if device.LastSeenAt != nil {
			heartbeatBaseline = *device.LastSeenAt
		}
		if !approvalBaseline.After(approvalCutoff) || !heartbeatBaseline.After(heartbeatCutoff) {
			out = append(out, clone(device))
		}
	}
	return out, nil
}

func (s *Store) CreateEnrollmentToken(_ context.Context, token *domain.EnrollmentToken) error {
	defer s.lock()()
	if _, ok := s.state.enrollmentTokens[token.TokenHash]; ok {
		return domain.ErrEnrollmentTokenInvalid
	}
	s.state.enrollmentTokens[token.TokenHash] = clone(token)
	return nil
}

func (s *Store) ConsumeEnrollmentToken(_ context.Context, tokenHash, deviceUUID string, now time.Time) (*domain.EnrollmentToken, error) {
	defer s.lock()()
	token, ok := s.state.enrollmentTokens[tokenHash]
	if !ok || token.UsedAt != nil || !now.Before(token.ExpiresAt) || token.DeviceUUID != deviceUUID {
		return nil, domain.ErrEnrollmentTokenInvalid
	}
	token.UsedAt = &now
	return clone(token), nil
}

func (s *Store) CreateDeviceEvent(_ context.Context, event *domain.DeviceEvent) error {
	defer s.lock()()
	s.state.deviceEvents = append(s.state.deviceEvents, *clone(event))
	return nil
}

func (s *Store) ListDeviceEvents(_ context.Context, deviceUUID string, after *domain.DeviceEventCursor, limit int) ([]domain.DeviceEvent, error) {
	if !domain.IsUUID(deviceUUID) || limit <= 0 {
		return nil, domain.ErrInvalidRequest
	}
	defer s.lock()()
	out := make([]domain.DeviceEvent, 0)
	for i := range s.state.deviceEvents {
		event := s.state.deviceEvents[i]
		if event.DeviceUUID != deviceUUID {
			continue
		}
		if after != nil && !deviceEventBeforeCursor(event, after) {
			continue
		}
		out = append(out, *clone(&event))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return strings.ToLower(out[i].ID) > strings.ToLower(out[j].ID)
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// deviceEventBeforeCursor reports whether event sorts strictly after cursor in
// the newest-first (created_at DESC, event_id DESC) order.
func deviceEventBeforeCursor(event domain.DeviceEvent, after *domain.DeviceEventCursor) bool {
	if !event.CreatedAt.Equal(after.CreatedAt) {
		return event.CreatedAt.Before(after.CreatedAt)
	}
	return strings.ToLower(event.ID) < strings.ToLower(after.EventID)
}

func (s *Store) CreatePendingRevocation(_ context.Context, revocation *domain.PendingRevocation) (bool, error) {
	defer s.lock()()
	key := revocation.CAKeyID + "\x00" + revocation.Serial
	if _, ok := s.state.pendingRevocations[key]; ok {
		return false, nil
	}
	s.state.pendingRevocations[key] = clone(revocation)
	return true, nil
}

func (s *Store) ListPendingRevocations(_ context.Context, limit int) ([]domain.PendingRevocation, error) {
	defer s.lock()()
	var out []domain.PendingRevocation
	for _, revocation := range s.state.pendingRevocations {
		if revocation.KRLVersion != nil {
			continue
		}
		if len(out) >= limit {
			break
		}
		out = append(out, *clone(revocation))
	}
	return out, nil
}

func (s *Store) ListIssuedCertificatesForDevice(_ context.Context, deviceUUID string, now time.Time) ([]domain.IssuedCertificateRef, error) {
	defer s.lock()()
	var out []domain.IssuedCertificateRef
	for _, request := range s.state.requests {
		if request.Status != domain.StatusIssued || len(request.Certificate) == 0 {
			continue
		}
		if request.Audit.InitiatorUUID != deviceUUID && request.Audit.TransportHopUUID != deviceUUID {
			continue
		}
		ref, err := domain.ParseIssuedCertificateRef(request.ID, request.CertificatePurpose, request.Certificate)
		if err != nil {
			return nil, err
		}
		if ref.ValidBefore.After(now) {
			out = append(out, ref)
		}
	}
	return out, nil
}

func (s *Store) CreateBreakGlassCacheEntry(_ context.Context, entry *domain.BreakGlassCacheEntry) error {
	defer s.lock()()
	if _, ok := s.state.breakGlassCache[entry.ID]; ok {
		return domain.ErrInvalidRequest
	}
	// Mirror Postgres UNIQUE (ca_key_id, serial) so rollback/replay tests see
	// the same constraint in memory.
	for _, existing := range s.state.breakGlassCache {
		if existing.CAKeyID == entry.CAKeyID && existing.Serial == entry.Serial {
			return domain.ErrInvalidRequest
		}
	}
	s.state.breakGlassCache[entry.ID] = clone(entry)
	return nil
}

func (s *Store) ListBreakGlassCacheForEntitlement(_ context.Context, entitlementID string, now time.Time) ([]domain.BreakGlassCacheEntry, error) {
	defer s.lock()()
	var out []domain.BreakGlassCacheEntry
	for _, entry := range s.state.breakGlassCache {
		if entry.EntitlementID != entitlementID || entry.ClearedAt != nil || !entry.ExpiresAt.After(now) {
			continue
		}
		out = append(out, *clone(entry))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].ExpiresAt.Before(out[j].ExpiresAt)
	})
	return out, nil
}

func (s *Store) ClearBreakGlassCacheForEntitlement(_ context.Context, entitlementID string, at time.Time, reason string) (int, error) {
	defer s.lock()()
	count := 0
	for _, entry := range s.state.breakGlassCache {
		if entry.EntitlementID != entitlementID || entry.ClearedAt != nil {
			continue
		}
		clearedAt := at
		entry.ClearedAt = &clearedAt
		entry.ClearReason = reason
		count++
	}
	return count, nil
}

func (s *Store) ListBreakGlassCacheForDevice(_ context.Context, deviceUUID string, now time.Time) ([]domain.BreakGlassCacheEntry, error) {
	defer s.lock()()
	var out []domain.BreakGlassCacheEntry
	for _, entry := range s.state.breakGlassCache {
		if entry.DeviceUUID != deviceUUID || entry.ClearedAt != nil || !entry.ExpiresAt.After(now) {
			continue
		}
		out = append(out, *clone(entry))
	}
	return out, nil
}

func (s *Store) ClearBreakGlassCacheForDevice(_ context.Context, deviceUUID string, at time.Time, reason string) (int, error) {
	defer s.lock()()
	count := 0
	for _, entry := range s.state.breakGlassCache {
		if entry.DeviceUUID != deviceUUID || entry.ClearedAt != nil {
			continue
		}
		entry.ClearedAt = &at
		entry.ClearReason = reason
		count++
	}
	return count, nil
}

// DeviceEvents returns a copy of the device-management events for assertions.
func (s *Store) DeviceEvents() []domain.DeviceEvent {
	defer s.lock()()
	out := make([]domain.DeviceEvent, len(s.state.deviceEvents))
	copy(out, s.state.deviceEvents)
	return out
}

// EnrollmentTokens returns a copy of the stored enrollment tokens for
// assertions (including unused tokens and their hash-only metadata).
func (s *Store) EnrollmentTokens() []*domain.EnrollmentToken {
	defer s.lock()()
	out := make([]*domain.EnrollmentToken, 0, len(s.state.enrollmentTokens))
	for _, token := range s.state.enrollmentTokens {
		out = append(out, clone(token))
	}
	return out
}

// Devices returns a copy of the stored devices for assertions.
func (s *Store) Devices() []*domain.Device {
	defer s.lock()()
	out := make([]*domain.Device, 0, len(s.state.devices))
	for _, device := range s.state.devices {
		out = append(out, clone(device))
	}
	return out
}

// BreakGlassCacheEntries returns a copy of every BreakGlass cache row
// (including cleared and expired rows) for assertions.
func (s *Store) BreakGlassCacheEntries() []domain.BreakGlassCacheEntry {
	defer s.lock()()
	out := make([]domain.BreakGlassCacheEntry, 0, len(s.state.breakGlassCache))
	for _, entry := range s.state.breakGlassCache {
		out = append(out, *clone(entry))
	}
	return out
}

// PendingRevocations returns a copy of the next-KRL queue for assertions.
func (s *Store) PendingRevocations() []domain.PendingRevocation {
	defer s.lock()()
	out := make([]domain.PendingRevocation, 0, len(s.state.pendingRevocations))
	for _, revocation := range s.state.pendingRevocations {
		out = append(out, *clone(revocation))
	}
	return out
}

func clone[T any](v *T) *T {
	if v == nil {
		return nil
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out T
	if err := json.Unmarshal(encoded, &out); err != nil {
		panic(err)
	}
	return &out
}
