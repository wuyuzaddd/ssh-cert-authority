package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// trustAdvisoryLockKey is a fixed application-wide lock namespace shared by
// CA key/bundle/KRL/trust mutations and the ca-service signing-key guard. CA
// key/bundle/KRL mutation transactions take the exclusive
// pg_advisory_xact_lock in LockTrust; ordinary issuance takes the shared
// pg_advisory_xact_lock_shared on the same key inside
// sshca_lock_trust_and_get_ca_key (migration 0024). Shared issuance
// transactions can therefore overlap, while an exclusive deprecate/revoke/
// rotation waits for all in-flight signers to commit or roll back and blocks
// new issuance until it commits; the next issuance then reads the new key
// state. The numeric value is arbitrary but must never be reused by another
// advisory-lock user.
const trustAdvisoryLockKey = int64(0x53534843) // "SSHC"

func (b *baseRepo) LockTrust(ctx context.Context) error {
	if _, err := b.q.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, trustAdvisoryLockKey); err != nil {
		return fmt.Errorf("lock trust mutations: %w", err)
	}
	return nil
}

func (b *baseRepo) NextBundleVersion(ctx context.Context) (int64, error) {
	var version int64
	if err := b.q.QueryRow(ctx, `SELECT nextval('bundle_version_seq')`).Scan(&version); err != nil {
		return 0, fmt.Errorf("next bundle version: %w", err)
	}
	return version, nil
}

func (b *baseRepo) NextKRLVersion(ctx context.Context) (int64, error) {
	var version int64
	if err := b.q.QueryRow(ctx, `SELECT nextval('krl_version_seq')`).Scan(&version); err != nil {
		return 0, fmt.Errorf("next KRL version: %w", err)
	}
	return version, nil
}

const caKeyColumns = `
	key_id, algorithm, public_key, fingerprint_sha256, status,
	not_before, not_after, grace_period_ends_at, deprecated_at, revoked_at,
	revocation_reason, replaced_by_key_id, created_at`

func (b *baseRepo) CreateCAKey(ctx context.Context, key *domain.CAKey) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO ca_keys (`+caKeyColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		key.KeyID, key.Algorithm, key.PublicKey, key.FingerprintSHA256, string(key.Status),
		key.NotBefore, key.NotAfter, key.GracePeriodEndsAt, key.DeprecatedAt, key.RevokedAt,
		nullableText(key.RevocationReason), nullableText(key.ReplacedByKeyID), key.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch pgErr.ConstraintName {
			case "ca_keys_pkey":
				return domain.ErrCAKeyExists
			case "ca_keys_fingerprint_sha256_key":
				return domain.ErrCAKeyFingerprintExists
			}
		}
		return fmt.Errorf("insert CA key: %w", err)
	}
	return nil
}

// LockTrustAndGetCAKey acquires the shared trust advisory transaction lock
// and reads one CA key in a single PL/pgSQL call with a fresh snapshot after
// the lock wait. The shared lock is held until the transaction commits or
// rolls back, blocking exclusive LockTrust mutations for the duration of key
// validation and the signer call while allowing concurrent issuance.
func (b *baseRepo) LockTrustAndGetCAKey(ctx context.Context, keyID string) (*domain.CAKey, error) {
	key, err := scanCAKey(b.q.QueryRow(ctx, `
		SELECT key_id, algorithm, public_key, fingerprint_sha256, status,
		       not_before, not_after, grace_period_ends_at, deprecated_at, revoked_at,
		       revocation_reason, replaced_by_key_id, created_at
		FROM sshca_lock_trust_and_get_ca_key($1)`, keyID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrCAKeyNotFound
	}
	return key, err
}

func (b *baseRepo) GetCAKey(ctx context.Context, keyID string) (*domain.CAKey, error) {
	key, err := scanCAKey(b.q.QueryRow(ctx,
		`SELECT `+caKeyColumns+` FROM ca_keys WHERE key_id = $1`, keyID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrCAKeyNotFound
	}
	return key, err
}

func (b *baseRepo) ListCAKeys(ctx context.Context) ([]*domain.CAKey, error) {
	rows, err := b.q.Query(ctx, `SELECT `+caKeyColumns+` FROM ca_keys ORDER BY key_id`)
	if err != nil {
		return nil, fmt.Errorf("list CA keys: %w", err)
	}
	defer rows.Close()

	var out []*domain.CAKey
	for rows.Next() {
		key, err := scanCAKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

func (b *baseRepo) UpdateCAKey(ctx context.Context, key *domain.CAKey) error {
	tag, err := b.q.Exec(ctx, `
		UPDATE ca_keys
		SET algorithm = $2, public_key = $3, fingerprint_sha256 = $4, status = $5,
		    not_before = $6, not_after = $7, grace_period_ends_at = $8,
		    deprecated_at = $9, revoked_at = $10, revocation_reason = $11,
		    replaced_by_key_id = $12
		WHERE key_id = $1`,
		key.KeyID, key.Algorithm, key.PublicKey, key.FingerprintSHA256, string(key.Status),
		key.NotBefore, key.NotAfter, key.GracePeriodEndsAt, key.DeprecatedAt, key.RevokedAt,
		nullableText(key.RevocationReason), nullableText(key.ReplacedByKeyID))
	if err != nil {
		return fmt.Errorf("update CA key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrCAKeyNotFound
	}
	return nil
}

func scanCAKey(row pgx.Row) (*domain.CAKey, error) {
	var (
		key              domain.CAKey
		status           string
		reason, replaced *string
	)
	err := row.Scan(
		&key.KeyID, &key.Algorithm, &key.PublicKey, &key.FingerprintSHA256, &status,
		&key.NotBefore, &key.NotAfter, &key.GracePeriodEndsAt, &key.DeprecatedAt, &key.RevokedAt,
		&reason, &replaced, &key.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	key.Status = domain.CAKeyStatus(status)
	if reason != nil {
		key.RevocationReason = *reason
	}
	if replaced != nil {
		key.ReplacedByKeyID = *replaced
	}
	return &key, nil
}

func (b *baseRepo) CreateTrustEvent(ctx context.Context, event *domain.TrustEvent) error {
	details, err := json.Marshal(event.Details)
	if err != nil {
		return fmt.Errorf("encode trust event details: %w", err)
	}
	if string(details) == "null" {
		details = []byte("{}")
	}
	_, err = b.q.Exec(ctx, `
		INSERT INTO trust_events (event_id, kind, version, key_id, actor, reason, details, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		event.EventID, string(event.Kind), event.Version, event.KeyID, event.Actor, event.Reason, details, event.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert trust event: %w", err)
	}
	return nil
}

func (b *baseRepo) ListTrustEvents(ctx context.Context, limit int) ([]domain.TrustEvent, error) {
	rows, err := b.q.Query(ctx, `
		SELECT event_id, kind, version, key_id, actor, reason, details, created_at
		FROM trust_events
		ORDER BY created_at DESC, event_id DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list trust events: %w", err)
	}
	defer rows.Close()

	var out []domain.TrustEvent
	for rows.Next() {
		var (
			event   domain.TrustEvent
			kind    string
			details []byte
		)
		if err := rows.Scan(&event.EventID, &kind, &event.Version, &event.KeyID,
			&event.Actor, &event.Reason, &details, &event.CreatedAt); err != nil {
			return nil, err
		}
		event.Kind = domain.TrustEventKind(kind)
		if len(details) > 0 {
			if err := json.Unmarshal(details, &event.Details); err != nil {
				return nil, fmt.Errorf("decode trust event details: %w", err)
			}
		}
		if event.Details == nil {
			event.Details = map[string]any{}
		}
		out = append(out, event)
	}
	return out, rows.Err()
}

func (b *baseRepo) CreateBundle(ctx context.Context, bundle *domain.Bundle) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO bundles (bundle_version, schema_version, generated_at, etag, payload)
		VALUES ($1,'1.0',$2,$3,$4)`,
		bundle.Version, bundle.GeneratedAt, bundle.ETag, bundle.Payload)
	if err != nil {
		return fmt.Errorf("insert bundle: %w", err)
	}
	return nil
}

func (b *baseRepo) GetLatestBundle(ctx context.Context) (*domain.Bundle, error) {
	var (
		bundle domain.Bundle
	)
	err := b.q.QueryRow(ctx, `
		SELECT bundle_version, generated_at, etag, payload
		FROM bundles
		ORDER BY bundle_version DESC
		LIMIT 1`).Scan(&bundle.Version, &bundle.GeneratedAt, &bundle.ETag, &bundle.Payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get latest bundle: %w", err)
	}
	return &bundle, nil
}

func (b *baseRepo) CreateKRLVersion(ctx context.Context, krl *domain.KRLVersion) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO krl_versions (krl_version, generated_at, etag, krl)
		VALUES ($1,$2,$3,$4)`,
		krl.Version, krl.GeneratedAt, krl.ETag, krl.KRL)
	if err != nil {
		return fmt.Errorf("insert KRL version: %w", err)
	}
	return nil
}

func (b *baseRepo) GetLatestKRLVersion(ctx context.Context) (*domain.KRLVersion, error) {
	var krl domain.KRLVersion
	err := b.q.QueryRow(ctx, `
		SELECT krl_version, generated_at, etag, krl
		FROM krl_versions
		ORDER BY krl_version DESC
		LIMIT 1`).Scan(&krl.Version, &krl.GeneratedAt, &krl.ETag, &krl.KRL)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get latest KRL version: %w", err)
	}
	return &krl, nil
}

func (b *baseRepo) AssignPendingRevocations(ctx context.Context, version int64) (int64, error) {
	tag, err := b.q.Exec(ctx, `
		UPDATE pending_revocations
		SET krl_version = $1
		WHERE krl_version IS NULL`, version)
	if err != nil {
		return 0, fmt.Errorf("assign pending revocations: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (b *baseRepo) ListRevocationsUpTo(ctx context.Context, version int64) ([]domain.PendingRevocation, error) {
	rows, err := b.q.Query(ctx, `
		SELECT revocation_id, serial, ca_key_id, request_id, device_uuid, reason, created_at, krl_version
		FROM pending_revocations
		WHERE krl_version IS NOT NULL AND krl_version <= $1
		ORDER BY ca_key_id, created_at, serial`, version)
	if err != nil {
		return nil, fmt.Errorf("list revocations up to KRL %d: %w", version, err)
	}
	defer rows.Close()

	var out []domain.PendingRevocation
	for rows.Next() {
		var (
			revocation            domain.PendingRevocation
			requestID, deviceUUID *string
		)
		if err := rows.Scan(&revocation.ID, &revocation.Serial, &revocation.CAKeyID,
			&requestID, &deviceUUID, &revocation.Reason, &revocation.CreatedAt,
			&revocation.KRLVersion); err != nil {
			return nil, err
		}
		if requestID != nil {
			revocation.RequestID = *requestID
		}
		if deviceUUID != nil {
			revocation.DeviceUUID = *deviceUUID
		}
		out = append(out, revocation)
	}
	return out, rows.Err()
}
