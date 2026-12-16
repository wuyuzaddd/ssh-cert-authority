package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// BreakGlassEntitlementMinTTL is the minimum per-certificate TTL accepted
	// by the frozen BreakGlass entitlement schema.
	BreakGlassEntitlementMinTTL = 300
	// BreakGlassEntitlementMaxTTL is the maximum per-certificate TTL (7 days).
	BreakGlassEntitlementMaxTTL = 604800
	// BreakGlassEntitlementMaxWindow is the maximum entitlement window (15 days).
	BreakGlassEntitlementMaxWindow = 15 * 24 * 60 * 60
	// BreakGlassEntitlementMaxTargets is the maximum number of target UUIDs.
	BreakGlassEntitlementMaxTargets = 5
)

// BreakGlassEntitlementStatus is derived from revoked_at and the current time
// on every read/create response/replay. REVOKED always wins over EXPIRED.
type BreakGlassEntitlementStatus string

const (
	BreakGlassStatusScheduled BreakGlassEntitlementStatus = "SCHEDULED"
	BreakGlassStatusActive    BreakGlassEntitlementStatus = "ACTIVE"
	BreakGlassStatusExpired   BreakGlassEntitlementStatus = "EXPIRED"
	BreakGlassStatusRevoked   BreakGlassEntitlementStatus = "REVOKED"
)

// BreakGlassEntitlementInput is the validated internal form of
// POST /v1/break-glass/entitlements.
type BreakGlassEntitlementInput struct {
	SubjectUUID string
	TargetUUIDs []string
	TTLSeconds  int
	NotBefore   time.Time
	NotAfter    time.Time
	ApprovedBy  string
	Reason      string
}

// BreakGlassEntitlement is the persisted BreakGlass emergency entitlement.
// RevokedAt and RevocationReason are always serialized (null until revoked).
type BreakGlassEntitlement struct {
	EntitlementID    string                      `json:"entitlement_id"`
	SubjectUUID      string                      `json:"subject_uuid"`
	TargetUUIDs      []string                    `json:"target_uuids"`
	TTLSeconds       int                         `json:"ttl_seconds"`
	NotBefore        time.Time                   `json:"not_before"`
	NotAfter         time.Time                   `json:"not_after"`
	ApprovedBy       string                      `json:"approved_by"`
	Reason           string                      `json:"reason"`
	Status           BreakGlassEntitlementStatus `json:"status"`
	CreatedAt        time.Time                   `json:"created_at"`
	RevokedAt        *time.Time                  `json:"revoked_at"`
	RevocationReason *string                     `json:"revocation_reason"`
}

// BreakGlassEntitlementRevocationResponse is the response returned by the
// revoke endpoint and stored verbatim for idempotent replay.
type BreakGlassEntitlementRevocationResponse struct {
	Entitlement              BreakGlassEntitlement `json:"entitlement"`
	RevokedCacheCertificates int                   `json:"revoked_cache_certificates"`
}

// BreakGlassManagementAudit is the internal structured management audit record
// emitted after a successful entitlement create/revoke transaction commits. It
// is deliberately not a contract AuditEvent.
type BreakGlassManagementAudit struct {
	Actor                    string
	EntitlementID            string
	Action                   string
	ApprovedBy               string
	Reason                   string
	RevocationReason         string
	RevokedAt                *time.Time
	RevokedCacheCertificates int
	Result                   string
	At                       time.Time
}

// DeriveBreakGlassEntitlementStatus applies the frozen status precedence:
// revoked_at != nil => REVOKED; now < not_before => SCHEDULED;
// not_before <= now < not_after => ACTIVE; now >= not_after => EXPIRED.
func DeriveBreakGlassEntitlementStatus(e BreakGlassEntitlement, now time.Time) BreakGlassEntitlementStatus {
	if e.RevokedAt != nil {
		return BreakGlassStatusRevoked
	}
	now = now.UTC()
	if now.Before(e.NotBefore) {
		return BreakGlassStatusScheduled
	}
	if now.Before(e.NotAfter) {
		return BreakGlassStatusActive
	}
	return BreakGlassStatusExpired
}

// RefreshBreakGlassEntitlementStatus recomputes the derived status in place.
func RefreshBreakGlassEntitlementStatus(e *BreakGlassEntitlement, now time.Time) {
	if e == nil {
		return
	}
	e.Status = DeriveBreakGlassEntitlementStatus(*e, now)
}

// ValidBreakGlassEntitlementID enforces the contract EntitlementId pattern.
func ValidBreakGlassEntitlementID(id string) bool {
	return id != "" && len(id) <= 128 && entitlementPattern.MatchString(id)
}

// NormalizeBreakGlassEntitlementID canonicalizes UUID-shaped entitlement IDs to
// lowercase so comparisons and storage lookup are case-insensitive. Opaque
// non-UUID IDs keep their exact spelling.
func NormalizeBreakGlassEntitlementID(id string) string {
	if IsUUID(id) {
		return strings.ToLower(id)
	}
	return id
}

// ValidateBreakGlassCacheAuthorization applies the frozen request-reference
// precedence: status first (REVOKED wins over EXPIRED, SCHEDULED is invalid),
// then canonical Subject binding, then Target membership. Comparisons are
// case-insensitive for canonical UUIDs.
func ValidateBreakGlassCacheAuthorization(e *BreakGlassEntitlement, subjectUUID, targetUUID string, now time.Time) error {
	if e == nil {
		return ErrBreakGlassEntitlementInvalid
	}
	switch DeriveBreakGlassEntitlementStatus(*e, now) {
	case BreakGlassStatusRevoked:
		return ErrBreakGlassEntitlementRevoked
	case BreakGlassStatusExpired:
		return ErrBreakGlassEntitlementExpired
	case BreakGlassStatusScheduled:
		return ErrBreakGlassEntitlementInvalid
	case BreakGlassStatusActive:
	default:
		return ErrBreakGlassEntitlementInvalid
	}
	if !IsUUID(e.SubjectUUID) || !IsUUID(subjectUUID) || !strings.EqualFold(e.SubjectUUID, subjectUUID) {
		return ErrBreakGlassEntitlementInvalid
	}
	if !IsUUID(targetUUID) {
		return ErrBreakGlassTargetNotAllowed
	}
	for _, target := range e.TargetUUIDs {
		if IsUUID(target) && strings.EqualFold(target, targetUUID) {
			return nil
		}
	}
	return ErrBreakGlassTargetNotAllowed
}

// EffectiveBreakGlassCacheTTL computes
// min(requested, policyCap, entitlementTTL, remainingWindow) clamped to the
// contract hard maximum. A zero/negative cap is treated as invalid (0).
func EffectiveBreakGlassCacheTTL(requested, policyCap, entitlementTTL int, remaining time.Duration) int {
	if requested <= 0 {
		return 0
	}
	effective := requested
	if effective > BreakGlassEntitlementMaxTTL {
		effective = BreakGlassEntitlementMaxTTL
	}
	for _, cap := range []int{policyCap, entitlementTTL} {
		if cap <= 0 {
			return 0
		}
		if cap < effective {
			effective = cap
		}
	}
	if remaining <= 0 {
		return 0
	}
	remainingSeconds := int(remaining / time.Second)
	if remainingSeconds < effective {
		effective = remainingSeconds
	}
	return effective
}

// ValidateBreakGlassEntitlementInput validates and normalizes a create input.
// Field/character/UTF-8 rules mirror break-glass-entitlement.schema.json.
func ValidateBreakGlassEntitlementInput(in BreakGlassEntitlementInput) (BreakGlassEntitlementInput, error) {
	var out BreakGlassEntitlementInput
	if !IsUUID(in.SubjectUUID) {
		return out, fmt.Errorf("%w: subject_uuid must be a canonical UUID", ErrBreakGlassValidation)
	}
	out.SubjectUUID = strings.ToLower(in.SubjectUUID)

	if len(in.TargetUUIDs) < 1 || len(in.TargetUUIDs) > BreakGlassEntitlementMaxTargets {
		return out, fmt.Errorf("%w: target_uuids must contain 1-5 targets", ErrBreakGlassValidation)
	}
	seen := make(map[string]struct{}, len(in.TargetUUIDs))
	out.TargetUUIDs = make([]string, 0, len(in.TargetUUIDs))
	for _, target := range in.TargetUUIDs {
		if !IsUUID(target) {
			return out, fmt.Errorf("%w: target_uuids must contain canonical UUIDs", ErrBreakGlassValidation)
		}
		normalized := strings.ToLower(target)
		if _, dup := seen[normalized]; dup {
			return out, fmt.Errorf("%w: target_uuids must be unique", ErrBreakGlassValidation)
		}
		seen[normalized] = struct{}{}
		out.TargetUUIDs = append(out.TargetUUIDs, normalized)
	}

	if in.TTLSeconds < BreakGlassEntitlementMinTTL || in.TTLSeconds > BreakGlassEntitlementMaxTTL {
		return out, fmt.Errorf("%w: ttl_seconds must be between 300 and 604800", ErrBreakGlassValidation)
	}
	out.TTLSeconds = in.TTLSeconds

	if in.NotBefore.IsZero() || in.NotAfter.IsZero() {
		return out, fmt.Errorf("%w: not_before and not_after are required", ErrBreakGlassValidation)
	}
	out.NotBefore = in.NotBefore.UTC()
	out.NotAfter = in.NotAfter.UTC()
	if !out.NotBefore.Before(out.NotAfter) {
		return out, fmt.Errorf("%w: not_before must be before not_after", ErrBreakGlassValidation)
	}
	if out.NotAfter.Sub(out.NotBefore) > time.Duration(BreakGlassEntitlementMaxWindow)*time.Second {
		return out, fmt.Errorf("%w: entitlement window must not exceed 15 days", ErrBreakGlassValidation)
	}

	if err := validateBreakGlassText("approved_by", in.ApprovedBy, 256); err != nil {
		return out, err
	}
	out.ApprovedBy = in.ApprovedBy
	if err := validateBreakGlassText("reason", in.Reason, 1024); err != nil {
		return out, err
	}
	out.Reason = in.Reason
	return out, nil
}

// ValidateBreakGlassRevocationReason validates a revoke request reason.
func ValidateBreakGlassRevocationReason(reason string) error {
	return validateBreakGlassText("reason", reason, 1024)
}

func validateBreakGlassText(field, value string, maxRunes int) error {
	if strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("%w: %s must not contain NUL, CR or LF", ErrBreakGlassValidation, field)
	}
	n := utf8.RuneCountInString(value)
	if n < 1 || n > maxRunes {
		return fmt.Errorf("%w: %s must be 1-%d characters", ErrBreakGlassValidation, field, maxRunes)
	}
	return nil
}

// BreakGlassService owns entitlement creation, lookup and revocation.
type BreakGlassService struct {
	repo      Repository
	clock     func() time.Time
	newID     func() (string, error)
	logger    *slog.Logger
	auditHook func(BreakGlassManagementAudit)
}

// NewBreakGlassService wires a BreakGlassService. logger may be nil.
func NewBreakGlassService(repo Repository, logger *slog.Logger) *BreakGlassService {
	if logger == nil {
		logger = slog.Default()
	}
	return &BreakGlassService{
		repo:   repo,
		clock:  time.Now,
		newID:  NewUUIDv4,
		logger: logger,
	}
}

// WithClock overrides the clock (tests).
func (s *BreakGlassService) WithClock(clock func() time.Time) *BreakGlassService {
	s.clock = clock
	return s
}

// WithIDGenerator overrides UUID generation (tests).
func (s *BreakGlassService) WithIDGenerator(fn func() (string, error)) *BreakGlassService {
	s.newID = fn
	return s
}

// WithLogger overrides the structured logger (tests).
func (s *BreakGlassService) WithLogger(logger *slog.Logger) *BreakGlassService {
	if logger != nil {
		s.logger = logger
	}
	return s
}

// WithManagementAuditHook installs an optional internal audit sink. The hook is
// called only after a transaction commits, never for idempotent replays.
func (s *BreakGlassService) WithManagementAuditHook(hook func(BreakGlassManagementAudit)) *BreakGlassService {
	s.auditHook = hook
	return s
}

// Create validates and persists a new entitlement. The created response is
// idempotent per Idempotency-Key without expiry; a replay recomputes status.
func (s *BreakGlassService) Create(ctx context.Context, in BreakGlassEntitlementInput, actor, idempotencyKey, requestHash string) (*BreakGlassEntitlement, bool, error) {
	now := s.clock().UTC()
	status, body, replayed, err := runPersistentIdempotent(ctx, s.repo, s.clock, "createBreakGlassEntitlement", idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			normalized, err := ValidateBreakGlassEntitlementInput(in)
			if err != nil {
				return 0, nil, err
			}
			id, err := s.newID()
			if err != nil {
				return 0, nil, err
			}
			ent := &BreakGlassEntitlement{
				EntitlementID: id,
				SubjectUUID:   normalized.SubjectUUID,
				TargetUUIDs:   append([]string(nil), normalized.TargetUUIDs...),
				TTLSeconds:    normalized.TTLSeconds,
				NotBefore:     normalized.NotBefore,
				NotAfter:      normalized.NotAfter,
				ApprovedBy:    normalized.ApprovedBy,
				Reason:        normalized.Reason,
				CreatedAt:     now,
			}
			RefreshBreakGlassEntitlementStatus(ent, now)
			if err := repo.CreateBreakGlassEntitlement(ctx, ent); err != nil {
				return 0, nil, err
			}
			encoded, err := json.Marshal(ent)
			if err != nil {
				return 0, nil, err
			}
			return 201, encoded, nil
		})
	if err != nil {
		return nil, false, err
	}
	var ent BreakGlassEntitlement
	if err := json.Unmarshal(body, &ent); err != nil {
		return nil, false, err
	}
	if status != 201 {
		return nil, false, fmt.Errorf("unexpected create entitlement status %d", status)
	}
	// Status is time-derived; recompute it for both the first response and
	// every idempotent replay.
	RefreshBreakGlassEntitlementStatus(&ent, s.clock().UTC())
	if !replayed {
		s.recordManagementAudit(BreakGlassManagementAudit{
			Actor:         actor,
			EntitlementID: ent.EntitlementID,
			Action:        "CREATE",
			ApprovedBy:    ent.ApprovedBy,
			Reason:        ent.Reason,
			Result:        "CREATED",
			At:            now,
		})
	}
	return &ent, replayed, nil
}

// GetEntitlement loads an entitlement and recomputes its status. Invalid or
// unknown IDs map to ErrBreakGlassEntitlementNotFound.
func (s *BreakGlassService) GetEntitlement(ctx context.Context, entitlementID string) (*BreakGlassEntitlement, error) {
	entitlementID = NormalizeBreakGlassEntitlementID(entitlementID)
	if !ValidBreakGlassEntitlementID(entitlementID) {
		return nil, ErrBreakGlassEntitlementNotFound
	}
	ent, err := s.repo.GetBreakGlassEntitlement(ctx, entitlementID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrBreakGlassEntitlementNotFound
		}
		return nil, err
	}
	RefreshBreakGlassEntitlementStatus(ent, s.clock().UTC())
	return ent, nil
}

// Revoke marks an entitlement revoked and, in the same transaction, queues
// every unexpired cache certificate associated with it for the next KRL and
// soft-clears every uncleared cache row for the entitlement. It is idempotent
// per (entitlement, Idempotency-Key) without expiry; a new key on an already
// revoked entitlement returns ErrBreakGlassEntitlementAlreadyRevoked.
func (s *BreakGlassService) Revoke(ctx context.Context, entitlementID, reason, actor, idempotencyKey, requestHash string) (*BreakGlassEntitlementRevocationResponse, bool, error) {
	entitlementID = NormalizeBreakGlassEntitlementID(entitlementID)
	if !ValidBreakGlassEntitlementID(entitlementID) {
		return nil, false, ErrBreakGlassEntitlementNotFound
	}
	now := s.clock().UTC()
	scope := "revokeBreakGlassEntitlement:" + entitlementID
	statusCode, body, replayed, err := runPersistentIdempotent(ctx, s.repo, s.clock, scope, idempotencyKey, requestHash,
		func(repo Repository) (int, []byte, error) {
			if err := ValidateBreakGlassRevocationReason(reason); err != nil {
				return 0, nil, err
			}
			if err := repo.LockBreakGlassEntitlement(ctx, entitlementID); err != nil {
				return 0, nil, err
			}
			ent, err := repo.GetBreakGlassEntitlement(ctx, entitlementID)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return 0, nil, ErrBreakGlassEntitlementNotFound
				}
				return 0, nil, err
			}
			if ent.RevokedAt != nil {
				return 0, nil, ErrBreakGlassEntitlementAlreadyRevoked
			}

			// Claim the revocation atomically before any side effects. This
			// serializes concurrent revocations with different Idempotency-Keys.
			marked, err := repo.MarkBreakGlassEntitlementRevoked(ctx, entitlementID, now, reason)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return 0, nil, ErrBreakGlassEntitlementNotFound
				}
				return 0, nil, err
			}
			if !marked {
				return 0, nil, ErrBreakGlassEntitlementAlreadyRevoked
			}
			revokedAt := now
			revocationReason := reason
			ent.RevokedAt = &revokedAt
			ent.RevocationReason = &revocationReason
			ent.Status = BreakGlassStatusRevoked

			cacheEntries, err := repo.ListBreakGlassCacheForEntitlement(ctx, entitlementID, now)
			if err != nil {
				return 0, nil, err
			}
			revokedCount := 0
			for _, entry := range cacheEntries {
				ref := IssuedCertificateRef{
					RequestID:   entry.RequestID,
					Serial:      entry.Serial,
					CAKeyID:     entry.CAKeyID,
					ValidBefore: entry.ExpiresAt,
					Purpose:     PurposeBreakGlassCache,
				}
				inserted, err := enqueueCertificateRevocation(ctx, repo, s.newID, s.clock, ref, entry.DeviceUUID, reason, now)
				if err != nil {
					return 0, nil, err
				}
				if inserted {
					revokedCount++
				}
			}

			// Soft-clear every uncleared cache row for the entitlement,
			// including expired rows (expired rows are not enqueued).
			if _, err := repo.ClearBreakGlassCacheForEntitlement(ctx, entitlementID, now, reason); err != nil {
				return 0, nil, err
			}

			response := &BreakGlassEntitlementRevocationResponse{
				Entitlement:              *ent,
				RevokedCacheCertificates: revokedCount,
			}
			encoded, err := json.Marshal(response)
			if err != nil {
				return 0, nil, err
			}
			return 200, encoded, nil
		})
	if err != nil {
		return nil, false, err
	}
	var response BreakGlassEntitlementRevocationResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, false, err
	}
	if statusCode != 200 {
		return nil, false, fmt.Errorf("unexpected revoke entitlement status %d", statusCode)
	}
	RefreshBreakGlassEntitlementStatus(&response.Entitlement, s.clock().UTC())
	if !replayed {
		revocationReason := ""
		if response.Entitlement.RevocationReason != nil {
			revocationReason = *response.Entitlement.RevocationReason
		}
		s.recordManagementAudit(BreakGlassManagementAudit{
			Actor:                    actor,
			EntitlementID:            response.Entitlement.EntitlementID,
			Action:                   "REVOKE",
			ApprovedBy:               response.Entitlement.ApprovedBy,
			Reason:                   response.Entitlement.Reason,
			RevocationReason:         revocationReason,
			RevokedAt:                response.Entitlement.RevokedAt,
			RevokedCacheCertificates: response.RevokedCacheCertificates,
			Result:                   "REVOKED",
			At:                       now,
		})
	}
	return &response, replayed, nil
}

func (s *BreakGlassService) recordManagementAudit(event BreakGlassManagementAudit) {
	if s.logger != nil {
		attrs := []any{
			"actor", event.Actor,
			"entitlement_id", event.EntitlementID,
			"action", event.Action,
			"approved_by", event.ApprovedBy,
			"reason", event.Reason,
			"revocation_reason", event.RevocationReason,
			"revoked_at", event.RevokedAt,
			"revoked_cache_certificates", event.RevokedCacheCertificates,
			"result", event.Result,
		}
		s.logger.Info("break_glass_entitlement_management_audit", attrs...)
	}
	if s.auditHook != nil {
		s.auditHook(event)
	}
}
