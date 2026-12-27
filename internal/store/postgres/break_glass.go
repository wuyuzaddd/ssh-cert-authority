package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// LockDeviceAuthority serializes device revocation with standard/BreakGlass
// issuance and other device-authority mutations for the same device UUID.
// The "break_glass_device" scope prefix is retained for compatibility with
// existing advisory lock keys (same lock domain as pre-T134/T151 callers);
// renaming it would split the lock namespace, so the legacy name is
// intentional even though it now guards general device authority.
func (b *baseRepo) LockDeviceAuthority(ctx context.Context, deviceUUID string) error {
	return b.lockAdvisory(ctx, "break_glass_device", strings.ToLower(deviceUUID))
}

func (b *baseRepo) LockBreakGlassEntitlement(ctx context.Context, entitlementID string) error {
	return b.lockAdvisory(ctx, "break_glass_entitlement", domain.NormalizeBreakGlassEntitlementID(entitlementID))
}

const breakGlassEntitlementColumns = `
	entitlement_id, subject_uuid, target_uuids, ttl_seconds, not_before, not_after,
	approved_by, reason, revoked_at, revocation_reason, created_at`

func (b *baseRepo) CreateBreakGlassEntitlement(ctx context.Context, e *domain.BreakGlassEntitlement) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO break_glass_entitlements
			(entitlement_id, subject_uuid, target_uuids, max_targets, ttl_seconds,
			 not_before, not_after, approved_by, reason, revoked_at, revocation_reason, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.EntitlementID, e.SubjectUUID, e.TargetUUIDs, len(e.TargetUUIDs), e.TTLSeconds,
		e.NotBefore, e.NotAfter, e.ApprovedBy, e.Reason, e.RevokedAt, e.RevocationReason, e.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrInvalidRequest
		}
		return fmt.Errorf("insert break glass entitlement: %w", err)
	}
	return nil
}

func (b *baseRepo) GetBreakGlassEntitlement(ctx context.Context, entitlementID string) (*domain.BreakGlassEntitlement, error) {
	row := b.q.QueryRow(ctx, `SELECT `+breakGlassEntitlementColumns+`
		FROM break_glass_entitlements WHERE entitlement_id = $1`, entitlementID)
	return scanBreakGlassEntitlement(row)
}

func (b *baseRepo) MarkBreakGlassEntitlementRevoked(ctx context.Context, entitlementID string, revokedAt time.Time, reason string) (bool, error) {
	tag, err := b.q.Exec(ctx, `
		UPDATE break_glass_entitlements
		SET revoked_at = $2, revocation_reason = $3
		WHERE entitlement_id = $1 AND revoked_at IS NULL`,
		entitlementID, revokedAt, reason)
	if err != nil {
		return false, fmt.Errorf("revoke break glass entitlement: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	var exists bool
	if err := b.q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM break_glass_entitlements WHERE entitlement_id = $1)`, entitlementID).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, domain.ErrNotFound
	}
	return false, nil
}

func scanBreakGlassEntitlement(row pgx.Row) (*domain.BreakGlassEntitlement, error) {
	var (
		e                domain.BreakGlassEntitlement
		revokedAt        *time.Time
		revocationReason *string
	)
	err := row.Scan(&e.EntitlementID, &e.SubjectUUID, &e.TargetUUIDs, &e.TTLSeconds,
		&e.NotBefore, &e.NotAfter, &e.ApprovedBy, &e.Reason, &revokedAt, &revocationReason, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan break glass entitlement: %w", err)
	}
	e.RevokedAt = revokedAt
	e.RevocationReason = revocationReason
	e.Status = domain.DeriveBreakGlassEntitlementStatus(e, time.Now().UTC())
	return &e, nil
}
