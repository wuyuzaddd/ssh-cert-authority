package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const (
	deviceEventsDefaultLimit = 50
	deviceEventsMaxLimit     = 200
)

// handleGetDeviceStatus serves GET /v1/devices/{device_uuid}. A device token
// may read only its own device; an admin token may read any device. Non-self
// device queries return 404 without revealing whether the target exists.
func handleGetDeviceStatus(w http.ResponseWriter, r *http.Request, opts DeviceOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	if opts.Service == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return
	}
	target, ok := authorizeDeviceRead(w, r, opts)
	if !ok {
		return
	}
	lifecycle, ok := lifecycleService(w, r, opts)
	if !ok {
		return
	}
	status, err := lifecycle.GetDeviceStatus(r.Context(), target)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return
	}
	if logger != nil {
		logger.Debug("device status read", "device_uuid", status.DeviceUUID)
	}
	writeJSON(w, http.StatusOK, deviceStatusFromDomain(status))
}

// handleListDeviceEvents serves GET /v1/devices/{device_uuid}/events.
func handleListDeviceEvents(w http.ResponseWriter, r *http.Request, opts DeviceOptions, logger interface {
	Debug(msg string, args ...any)
}) {
	if opts.Service == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return
	}
	target, ok := authorizeDeviceRead(w, r, opts)
	if !ok {
		return
	}
	device, err := opts.Service.GetDevice(r.Context(), target)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return
	}
	lifecycle, ok := lifecycleService(w, r, opts)
	if !ok {
		return
	}

	limit, ok := parseDeviceEventsLimit(w, r)
	if !ok {
		return
	}
	after, err := decodeDeviceEventCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "cursor is invalid")
		return
	}

	events, err := lifecycle.ListDeviceEvents(r.Context(), device.UUID, after, limit+1)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return
	}
	hasMore := len(events) > limit
	if hasMore {
		events = events[:limit]
	}
	items := make([]contract.DeviceLifecycleEvent, 0, len(events))
	for _, event := range events {
		mapped, ok := deviceLifecycleEventFromDomain(device.SubjectUUID, event)
		if !ok {
			continue
		}
		items = append(items, mapped)
	}
	var next *string
	if hasMore && len(events) > 0 {
		last := events[len(events)-1]
		encoded := encodeDeviceEventCursor(domain.DeviceEventCursor{CreatedAt: last.CreatedAt, EventID: last.ID})
		next = &encoded
	}
	if logger != nil {
		logger.Debug("device events read", "device_uuid", device.UUID, "count", len(items))
	}
	writeJSON(w, http.StatusOK, contract.DeviceLifecycleEventList{
		Items:      items,
		NextCursor: next,
		ServerTime: opts.now(),
	})
}

func lifecycleService(w http.ResponseWriter, r *http.Request, opts DeviceOptions) (DeviceLifecycleService, bool) {
	if opts.Service == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device authentication is not configured")
		return nil, false
	}
	lifecycle, ok := opts.Service.(DeviceLifecycleService)
	if !ok {
		writeProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "device lifecycle APIs are not configured")
		return nil, false
	}
	return lifecycle, true
}

// authorizeDeviceRead enforces the dual security requirement: mTLS plus either
// an admin token (any device) or a device token (self only). Self mismatches
// fail as 404 so a device cannot probe other UUIDs.
func authorizeDeviceRead(w http.ResponseWriter, r *http.Request, opts DeviceOptions) (string, bool) {
	token, hasToken := bearerToken(r)
	fingerprint, hasCert := peerFingerprint(r)
	if opts.RequirePeerCert && !hasCert {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "device status requires mTLS")
		return "", false
	}
	if !hasToken {
		writeProblem(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "a device or admin token is required")
		return "", false
	}
	target := r.PathValue("device_uuid")
	if opts.Admin != nil {
		if _, err := opts.Admin(token); err == nil {
			return target, true
		}
	}
	device, err := opts.Service.AuthenticateDevice(r.Context(), token, fingerprint)
	if err != nil {
		writeDomainProblem(w, r, err, problemDevice)
		return "", false
	}
	if !sameDeviceUUID(device.UUID, target) {
		writeProblem(w, r, http.StatusNotFound, "REQUEST_NOT_FOUND", "device not found")
		return "", false
	}
	return device.UUID, true
}

func sameDeviceUUID(a, b string) bool {
	if !domain.IsUUID(a) || !domain.IsUUID(b) {
		return false
	}
	return strings.EqualFold(a, b)
}

func parseDeviceEventsLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return deviceEventsDefaultLimit, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > deviceEventsMaxLimit {
		writeProblem(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "limit must be between 1 and 200")
		return 0, false
	}
	return value, true
}

type deviceEventCursorPayload struct {
	CreatedAt string `json:"created_at"`
	EventID   string `json:"event_id"`
}

func encodeDeviceEventCursor(cursor domain.DeviceEventCursor) string {
	raw, _ := json.Marshal(deviceEventCursorPayload{
		CreatedAt: cursor.CreatedAt.UTC().Format(time.RFC3339Nano),
		EventID:   cursor.EventID,
	})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeDeviceEventCursor(raw string) (*domain.DeviceEventCursor, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 512 {
		return nil, errors.New("cursor is too long")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	var payload deviceEventCursorPayload
	decoder := json.NewDecoder(strings.NewReader(string(decoded)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("cursor has trailing data")
	}
	createdAt, err := time.Parse(time.RFC3339Nano, payload.CreatedAt)
	if err != nil || !domain.IsUUID(payload.EventID) {
		return nil, errors.New("invalid cursor")
	}
	return &domain.DeviceEventCursor{CreatedAt: createdAt, EventID: payload.EventID}, nil
}

func deviceStatusFromDomain(status *domain.DeviceStatus) contract.DeviceStatus {
	return contract.DeviceStatus{
		DeviceUUID:                      contract.UUID(status.DeviceUUID),
		SubjectUUID:                     contract.UUID(status.SubjectUUID),
		SubjectAccount:                  status.SubjectAccount,
		ClientType:                      contract.ClientType(status.ClientType),
		Platform:                        contract.Platform(status.Platform),
		Hostname:                        status.Hostname,
		ApprovalCapable:                 status.ApprovalCapable,
		ApprovalRevokedAt:               status.ApprovalRevokedAt,
		LastSeenAt:                      status.LastSeenAt,
		LastApprovalAt:                  status.LastApprovalAt,
		RevokedAt:                       status.RevokedAt,
		RevocationReason:                status.RevocationReason,
		Revision:                        int(status.Revision),
		CreatedAt:                       status.CreatedAt,
		UpdatedAt:                       status.UpdatedAt,
		ApprovalIdleRevokeAfterSeconds:  int(status.ApprovalIdleRevokeAfterSeconds),
		HeartbeatIdleRevokeAfterSeconds: int(status.HeartbeatIdleRevokeAfterSeconds),
	}
}

func deviceLifecycleEventFromDomain(subjectUUID string, event domain.DeviceEvent) (contract.DeviceLifecycleEvent, bool) {
	eventType := contract.DeviceLifecycleEventType(event.EventType)
	switch eventType {
	case contract.DeviceLifecycleEventDeviceEnrolled,
		contract.DeviceLifecycleEventDeviceRevoked,
		contract.DeviceLifecycleEventApprovalCapabilityRevoked:
	default:
		return contract.DeviceLifecycleEvent{}, false
	}
	at := event.CreatedAt.UTC()
	return contract.DeviceLifecycleEvent{
		SchemaVersion: "1.0",
		EventID:       contract.UUID(event.ID),
		DeviceUUID:    contract.UUID(event.DeviceUUID),
		SubjectUUID:   contract.UUID(subjectUUID),
		EventType:     eventType,
		Actor:         sanitizeLifecycleText(event.Actor, 256, "SYSTEM"),
		Reason:        sanitizeLifecycleText(event.Reason, 1024, defaultLifecycleReason(event.EventType)),
		EventTime:     at,
		RecordedAt:    at,
		Details:       deviceLifecycleDetails(event.Details),
	}, true
}

func defaultLifecycleReason(eventType domain.DeviceEventType) string {
	switch eventType {
	case domain.DeviceEventEnrolled:
		return "device enrolled"
	case domain.DeviceEventRevoked:
		return "device revoked"
	case domain.DeviceEventApprovalCapabilityRevoked:
		return "approval capability revoked"
	default:
		return "device lifecycle event"
	}
}

func sanitizeLifecycleText(raw string, maxRunes int, fallback string) string {
	sanitized := strings.Map(func(r rune) rune {
		if r == '\x00' || r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, raw)
	sanitized = strings.TrimSpace(sanitized)
	if sanitized == "" {
		sanitized = fallback
	}
	if utf8.RuneCountInString(sanitized) > maxRunes {
		runes := []rune(sanitized)
		sanitized = string(runes[:maxRunes])
	}
	return sanitized
}

func deviceLifecycleDetails(raw map[string]any) *contract.DeviceLifecycleEventDetails {
	if len(raw) == 0 {
		return nil
	}
	details := &contract.DeviceLifecycleEventDetails{}
	used := false

	if value, ok := lifecycleString(raw, "client_type"); ok && domain.ClientType(value).Valid() {
		details.ClientType = contract.ClientType(value)
		used = true
	}
	if value, ok := lifecycleString(raw, "platform"); ok && validLifecyclePlatform(value) {
		details.Platform = contract.Platform(value)
		used = true
	}
	if value, ok := lifecycleString(raw, "hostname"); ok && domain.ValidateHostname(value) {
		details.Hostname = value
		used = true
	}
	if value, ok := lifecycleBool(raw, "approval_capable"); ok {
		details.ApprovalCapable = &value
		used = true
	}
	if value, ok := lifecycleInt(raw, "approver_token_ttl_seconds"); ok && value >= 0 && value <= 604800 {
		details.ApproverTokenTTLSeconds = &value
		used = true
	}
	if value, ok := lifecycleTime(raw, "last_seen_at"); ok {
		details.LastSeenAt = value
		used = true
	}
	if value, ok := lifecycleTime(raw, "last_approval_at"); ok {
		details.LastApprovalAt = value
		used = true
	}
	if value, ok := lifecycleTime(raw, "approval_revoked_at"); ok {
		details.ApprovalRevokedAt = value
		used = true
	}
	if value, ok := lifecycleString(raw, "revocation_reason"); ok && value != "" {
		details.RevocationReason = truncateRunes(value, 1024)
		used = true
	}
	if value, ok := lifecycleString(raw, "revoked_by"); ok && value != "" {
		details.RevokedBy = truncateRunes(value, 256)
		used = true
	}
	if !used {
		return nil
	}
	return details
}

func validLifecyclePlatform(value string) bool {
	switch domain.Platform(value) {
	case domain.PlatformLinux, domain.PlatformWindows, domain.PlatformMacOS, domain.PlatformOther:
		return true
	default:
		return false
	}
}

func truncateRunes(value string, max int) string {
	if utf8.RuneCountInString(value) <= max {
		return value
	}
	return string([]rune(value)[:max])
}

func lifecycleString(raw map[string]any, key string) (string, bool) {
	value, ok := raw[key]
	if !ok {
		return "", false
	}
	s, ok := value.(string)
	return s, ok
}

func lifecycleBool(raw map[string]any, key string) (bool, bool) {
	value, ok := raw[key]
	if !ok {
		return false, false
	}
	b, ok := value.(bool)
	return b, ok
}

func lifecycleInt(raw map[string]any, key string) (int, bool) {
	value, ok := raw[key]
	if !ok {
		return 0, false
	}
	switch v := value.(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		return int(v), true
	case float64:
		if v != float64(int(v)) {
			return 0, false
		}
		return int(v), true
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	default:
		return 0, false
	}
}

func lifecycleTime(raw map[string]any, key string) (*time.Time, bool) {
	value, ok := raw[key]
	if !ok || value == nil {
		return nil, false
	}
	switch v := value.(type) {
	case time.Time:
		if v.IsZero() {
			return nil, false
		}
		at := v.UTC()
		return &at, true
	case *time.Time:
		if v == nil || v.IsZero() {
			return nil, false
		}
		at := v.UTC()
		return &at, true
	case string:
		at, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			if at2, err2 := time.Parse(time.RFC3339, v); err2 == nil {
				at = at2
			} else {
				return nil, false
			}
		}
		at = at.UTC()
		return &at, true
	default:
		return nil, false
	}
}
