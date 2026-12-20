package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const deviceColumns = `
	device_uuid, hostname, platform, client_type, approval_capable, subject_uuid,
	last_seen_at, last_approval_at, approval_revoked_at, revoked_at, revocation_reason, revoked_by,
	mtls_fingerprint_sha256, mtls_not_after, signing_public_key_pem, revision, created_at, updated_at`

const subjectColumns = `
	subject_uuid, subject_account, subject_type, owner_subject_uuid, display_name, created_at, updated_at`

func (b *baseRepo) UpsertSubject(ctx context.Context, subject *domain.Subject) error {
	var returned string
	err := b.q.QueryRow(ctx, `
		INSERT INTO subjects (subject_uuid, subject_account, subject_type, owner_subject_uuid, display_name, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (subject_uuid) DO UPDATE
		SET subject_account = EXCLUDED.subject_account,
		    display_name = CASE WHEN EXCLUDED.display_name <> '' THEN EXCLUDED.display_name ELSE subjects.display_name END,
		    updated_at = EXCLUDED.updated_at
		WHERE subjects.subject_type = EXCLUDED.subject_type
		  AND subjects.owner_subject_uuid IS NOT DISTINCT FROM EXCLUDED.owner_subject_uuid
		RETURNING subject_uuid`,
		subject.UUID, subject.Account, string(subject.Type), nullableText(subject.OwnerSubjectUUID),
		subject.DisplayName, subject.CreatedAt, subject.UpdatedAt).Scan(&returned)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrSubjectMismatch
	}
	if err != nil {
		return fmt.Errorf("upsert subject: %w", err)
	}
	return nil
}

func (b *baseRepo) GetSubject(ctx context.Context, subjectUUID string) (*domain.Subject, error) {
	var (
		subject domain.Subject
		typ     string
		owner   *string
	)
	err := b.q.QueryRow(ctx, `SELECT `+subjectColumns+` FROM subjects WHERE subject_uuid = $1`, subjectUUID).
		Scan(&subject.UUID, &subject.Account, &typ, &owner, &subject.DisplayName, &subject.CreatedAt, &subject.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	subject.Type = domain.SubjectType(typ)
	if owner != nil {
		subject.OwnerSubjectUUID = *owner
	}
	return &subject, nil
}

// GetDeviceWithSubject loads a device and its bound Subject in one statement.
func (b *baseRepo) GetDeviceWithSubject(ctx context.Context, deviceUUID string) (*domain.Device, *domain.Subject, error) {
	var (
		subjectUUID    *string
		subjectAccount *string
		subjectType    *string
		owner          *string
		displayName    *string
		subjectCreated *time.Time
		subjectUpdated *time.Time
	)
	row := rowWithExtra{
		row: b.q.QueryRow(ctx, `
			SELECT d.device_uuid, d.hostname, d.platform, d.client_type, d.approval_capable, d.subject_uuid,
			       d.last_seen_at, d.last_approval_at, d.approval_revoked_at, d.revoked_at, d.revocation_reason, d.revoked_by,
			       d.mtls_fingerprint_sha256, d.mtls_not_after, d.signing_public_key_pem, d.revision, d.created_at, d.updated_at,
			       s.subject_uuid::text, s.subject_account, s.subject_type, s.owner_subject_uuid::text,
			       s.display_name, s.created_at, s.updated_at
			FROM devices d
			LEFT JOIN subjects s ON s.subject_uuid = d.subject_uuid
			WHERE d.device_uuid = $1`, deviceUUID),
		extra: []any{&subjectUUID, &subjectAccount, &subjectType, &owner, &displayName, &subjectCreated, &subjectUpdated},
	}
	device, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrDeviceNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if subjectUUID == nil || subjectAccount == nil || subjectType == nil {
		return device, nil, nil
	}
	subject := &domain.Subject{
		UUID:    *subjectUUID,
		Account: *subjectAccount,
		Type:    domain.SubjectType(*subjectType),
	}
	if owner != nil {
		subject.OwnerSubjectUUID = *owner
	}
	if displayName != nil {
		subject.DisplayName = *displayName
	}
	if subjectCreated != nil {
		subject.CreatedAt = *subjectCreated
	}
	if subjectUpdated != nil {
		subject.UpdatedAt = *subjectUpdated
	}
	return device, subject, nil
}

func (b *baseRepo) CreateDevice(ctx context.Context, d *domain.Device) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO devices (`+deviceColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		d.UUID, d.Hostname, string(d.Platform), string(d.ClientType), d.ApprovalCapable, d.SubjectUUID,
		d.LastSeenAt, d.LastApprovalAt, d.ApprovalRevokedAt, d.RevokedAt, d.RevocationReason, d.RevokedBy,
		d.MTLSFingerprintSHA256, d.MTLSNotAfter, d.SigningPublicKeyPEM, d.Revision, d.CreatedAt, d.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrDeviceAlreadyExists
		}
		return fmt.Errorf("insert device: %w", err)
	}
	return nil
}

func (b *baseRepo) GetDevice(ctx context.Context, deviceUUID string) (*domain.Device, error) {
	row := b.q.QueryRow(ctx, `SELECT `+deviceColumns+` FROM devices WHERE device_uuid = $1`, deviceUUID)
	d, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrDeviceNotFound
	}
	return d, err
}

func (b *baseRepo) UpdateDevice(ctx context.Context, d *domain.Device, expectedRevision int64) error {
	tag, err := b.q.Exec(ctx, `
		UPDATE devices
		SET hostname = $2, platform = $3, client_type = $4, approval_capable = $5,
		    subject_uuid = $6, last_seen_at = $7, last_approval_at = $8,
		    approval_revoked_at = $9, revoked_at = $10, revocation_reason = $11,
		    revoked_by = $12, mtls_fingerprint_sha256 = $13, mtls_not_after = $14,
		    signing_public_key_pem = $15, revision = revision + 1, updated_at = $16
		WHERE device_uuid = $1 AND revision = $17`,
		d.UUID, d.Hostname, string(d.Platform), string(d.ClientType), d.ApprovalCapable,
		d.SubjectUUID, d.LastSeenAt, d.LastApprovalAt, d.ApprovalRevokedAt, d.RevokedAt,
		d.RevocationReason, d.RevokedBy, d.MTLSFingerprintSHA256, d.MTLSNotAfter,
		d.SigningPublicKeyPEM, d.UpdatedAt, expectedRevision)
	if err != nil {
		return fmt.Errorf("update device: %w", err)
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if err := b.q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE device_uuid = $1)`, d.UUID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return domain.ErrDeviceNotFound
		}
		return domain.ErrRevisionConflict
	}
	d.Revision = expectedRevision + 1
	return nil
}

func (b *baseRepo) TouchDevice(ctx context.Context, deviceUUID string, at time.Time) error {
	_, err := b.q.Exec(ctx, `UPDATE devices SET last_seen_at = $2 WHERE device_uuid = $1`, deviceUUID, at)
	return err
}

func (b *baseRepo) RecordApprovalActivity(ctx context.Context, deviceUUID string, at time.Time) error {
	_, err := b.q.Exec(ctx, `UPDATE devices SET last_approval_at = $2 WHERE device_uuid = $1`, deviceUUID, at)
	return err
}

func (b *baseRepo) ListStaleApprovalDevices(ctx context.Context, approvalCutoff, heartbeatCutoff time.Time, limit int) ([]*domain.Device, error) {
	rows, err := b.q.Query(ctx, `
		SELECT `+deviceColumns+`
		FROM devices
		WHERE approval_capable = true AND revoked_at IS NULL
		  AND (COALESCE(last_approval_at, created_at) <= $1
		       OR COALESCE(last_seen_at, created_at) <= $2)
		ORDER BY created_at
		LIMIT $3`, approvalCutoff, heartbeatCutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (b *baseRepo) CreateEnrollmentToken(ctx context.Context, t *domain.EnrollmentToken) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO enrollment_tokens (token_hash, device_uuid, client_type, subject_uuid, subject_account,
		                               subject_type, owner_subject_uuid, created_by, expires_at, used_at, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		t.TokenHash, t.DeviceUUID, string(t.ClientType), t.SubjectUUID, t.SubjectAccount,
		string(t.SubjectType), nullableText(t.OwnerSubjectUUID), t.CreatedBy, t.ExpiresAt, t.UsedAt, t.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrEnrollmentTokenInvalid
		}
		return fmt.Errorf("insert enrollment token: %w", err)
	}
	return nil
}

func (b *baseRepo) ConsumeEnrollmentToken(ctx context.Context, tokenHash, deviceUUID string, now time.Time) (*domain.EnrollmentToken, error) {
	var (
		token      domain.EnrollmentToken
		clientType string
		typ        string
		owner      *string
		usedAt     *time.Time
	)
	err := b.q.QueryRow(ctx, `
		UPDATE enrollment_tokens
		SET used_at = $3
		WHERE token_hash = $1 AND device_uuid = $2 AND used_at IS NULL AND expires_at > $3
		RETURNING token_hash, device_uuid, client_type, subject_uuid, subject_account, subject_type,
		          owner_subject_uuid, created_by, expires_at, used_at, created_at`,
		tokenHash, deviceUUID, now).
		Scan(&token.TokenHash, &token.DeviceUUID, &clientType, &token.SubjectUUID, &token.SubjectAccount,
			&typ, &owner, &token.CreatedBy, &token.ExpiresAt, &usedAt, &token.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrEnrollmentTokenInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("consume enrollment token: %w", err)
	}
	token.ClientType = domain.ClientType(clientType)
	token.SubjectType = domain.SubjectType(typ)
	token.UsedAt = usedAt
	if owner != nil {
		token.OwnerSubjectUUID = *owner
	}
	return &token, nil
}

func (b *baseRepo) CreateDeviceEvent(ctx context.Context, e *domain.DeviceEvent) error {
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	if len(details) == 0 || string(details) == "null" {
		details = []byte("{}")
	}
	_, err = b.q.Exec(ctx, `
		INSERT INTO device_events (event_id, device_uuid, event_type, actor, reason, details, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		e.ID, e.DeviceUUID, string(e.EventType), e.Actor, e.Reason, details, e.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert device event: %w", err)
	}
	return nil
}

func (b *baseRepo) ListDeviceEvents(ctx context.Context, deviceUUID string, after *domain.DeviceEventCursor, limit int) ([]domain.DeviceEvent, error) {
	if !domain.IsUUID(deviceUUID) || limit <= 0 {
		return nil, domain.ErrInvalidRequest
	}
	rows, err := b.q.Query(ctx, `
		SELECT event_id, device_uuid, event_type, actor, reason, details, created_at
		FROM device_events
		WHERE device_uuid = $1
		  AND ($2::timestamptz IS NULL
		       OR (created_at, event_id) < ($2::timestamptz, $3::uuid))
		ORDER BY created_at DESC, event_id DESC
		LIMIT $4`,
		deviceUUID, deviceEventCursorCreatedAt(after), deviceEventCursorID(after), limit)
	if err != nil {
		return nil, fmt.Errorf("list device events: %w", err)
	}
	defer rows.Close()

	var out []domain.DeviceEvent
	for rows.Next() {
		var (
			event   domain.DeviceEvent
			typ     string
			details []byte
		)
		if err := rows.Scan(&event.ID, &event.DeviceUUID, &typ, &event.Actor,
			&event.Reason, &details, &event.CreatedAt); err != nil {
			return nil, err
		}
		event.EventType = domain.DeviceEventType(typ)
		if len(details) > 0 {
			if err := json.Unmarshal(details, &event.Details); err != nil {
				return nil, fmt.Errorf("decode device event details: %w", err)
			}
		}
		if event.Details == nil {
			event.Details = map[string]any{}
		}
		out = append(out, event)
	}
	return out, rows.Err()
}

func deviceEventCursorCreatedAt(after *domain.DeviceEventCursor) *time.Time {
	if after == nil {
		return nil
	}
	return &after.CreatedAt
}

func deviceEventCursorID(after *domain.DeviceEventCursor) *string {
	if after == nil {
		return nil
	}
	return &after.EventID
}

func (b *baseRepo) CreatePendingRevocation(ctx context.Context, r *domain.PendingRevocation) (bool, error) {
	tag, err := b.q.Exec(ctx, `
		INSERT INTO pending_revocations (revocation_id, serial, ca_key_id, request_id, device_uuid,
		                                 reason, created_at, krl_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (ca_key_id, serial) DO NOTHING`,
		r.ID, r.Serial, r.CAKeyID, nullableText(r.RequestID), nullableText(r.DeviceUUID),
		r.Reason, r.CreatedAt, r.KRLVersion)
	if err != nil {
		return false, fmt.Errorf("insert pending revocation: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (b *baseRepo) ListPendingRevocations(ctx context.Context, limit int) ([]domain.PendingRevocation, error) {
	rows, err := b.q.Query(ctx, `
		SELECT revocation_id, serial, ca_key_id, request_id, device_uuid, reason, created_at, krl_version
		FROM pending_revocations
		WHERE krl_version IS NULL
		ORDER BY created_at
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.PendingRevocation
	for rows.Next() {
		var (
			r                     domain.PendingRevocation
			requestID, deviceUUID *string
		)
		if err := rows.Scan(&r.ID, &r.Serial, &r.CAKeyID, &requestID, &deviceUUID,
			&r.Reason, &r.CreatedAt, &r.KRLVersion); err != nil {
			return nil, err
		}
		if requestID != nil {
			r.RequestID = *requestID
		}
		if deviceUUID != nil {
			r.DeviceUUID = *deviceUUID
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (b *baseRepo) ListIssuedCertificatesForDevice(ctx context.Context, deviceUUID string, now time.Time) ([]domain.IssuedCertificateRef, error) {
	rows, err := b.q.Query(ctx, `
		SELECT request_id, certificate_purpose, certificate
		FROM certificate_requests
		WHERE status = 'ISSUED' AND certificate IS NOT NULL
		  AND (initiator_uuid = $1 OR transport_hop_uuid = $1)`, deviceUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.IssuedCertificateRef
	for rows.Next() {
		var (
			requestID string
			purpose   string
			certJSON  []byte
		)
		if err := rows.Scan(&requestID, &purpose, &certJSON); err != nil {
			return nil, err
		}
		ref, err := domain.ParseIssuedCertificateRef(requestID, domain.CertificatePurpose(purpose), certJSON)
		if err != nil {
			return nil, err
		}
		if ref.ValidBefore.After(now) {
			out = append(out, ref)
		}
	}
	return out, rows.Err()
}

func (b *baseRepo) CreateBreakGlassCacheEntry(ctx context.Context, e *domain.BreakGlassCacheEntry) error {
	_, err := b.q.Exec(ctx, `
		INSERT INTO break_glass_cache (cache_id, entitlement_id, device_uuid, request_id, serial, ca_key_id,
		                               expires_at, created_at, cleared_at, clear_reason)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		e.ID, e.EntitlementID, e.DeviceUUID, nullableText(e.RequestID), e.Serial, e.CAKeyID,
		e.ExpiresAt, e.CreatedAt, e.ClearedAt, e.ClearReason)
	if err != nil {
		return fmt.Errorf("insert break glass cache entry: %w", err)
	}
	return nil
}

func (b *baseRepo) ListBreakGlassCacheForDevice(ctx context.Context, deviceUUID string, now time.Time) ([]domain.BreakGlassCacheEntry, error) {
	rows, err := b.q.Query(ctx, `
		SELECT cache_id, entitlement_id, device_uuid, request_id, serial, ca_key_id, expires_at, created_at, cleared_at, clear_reason
		FROM break_glass_cache
		WHERE device_uuid = $1 AND cleared_at IS NULL AND expires_at > $2
		ORDER BY expires_at`, deviceUUID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBreakGlassCacheEntries(rows)
}

func (b *baseRepo) ListBreakGlassCacheForEntitlement(ctx context.Context, entitlementID string, now time.Time) ([]domain.BreakGlassCacheEntry, error) {
	rows, err := b.q.Query(ctx, `
		SELECT cache_id, entitlement_id, device_uuid, request_id, serial, ca_key_id, expires_at, created_at, cleared_at, clear_reason
		FROM break_glass_cache
		WHERE entitlement_id = $1 AND cleared_at IS NULL AND expires_at > $2
		ORDER BY expires_at, cache_id`, entitlementID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBreakGlassCacheEntries(rows)
}

func scanBreakGlassCacheEntries(rows pgx.Rows) ([]domain.BreakGlassCacheEntry, error) {
	var out []domain.BreakGlassCacheEntry
	for rows.Next() {
		var (
			e         domain.BreakGlassCacheEntry
			requestID *string
		)
		if err := rows.Scan(&e.ID, &e.EntitlementID, &e.DeviceUUID, &requestID, &e.Serial, &e.CAKeyID,
			&e.ExpiresAt, &e.CreatedAt, &e.ClearedAt, &e.ClearReason); err != nil {
			return nil, err
		}
		if requestID != nil {
			e.RequestID = *requestID
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (b *baseRepo) ClearBreakGlassCacheForDevice(ctx context.Context, deviceUUID string, at time.Time, reason string) (int, error) {
	tag, err := b.q.Exec(ctx, `
		UPDATE break_glass_cache
		SET cleared_at = $2, clear_reason = $3
		WHERE device_uuid = $1 AND cleared_at IS NULL`, deviceUUID, at, reason)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (b *baseRepo) ClearBreakGlassCacheForEntitlement(ctx context.Context, entitlementID string, at time.Time, reason string) (int, error) {
	tag, err := b.q.Exec(ctx, `
		UPDATE break_glass_cache
		SET cleared_at = $2, clear_reason = $3
		WHERE entitlement_id = $1 AND cleared_at IS NULL`, entitlementID, at, reason)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func scanDevice(row pgx.Row) (*domain.Device, error) {
	var (
		d                          domain.Device
		platform, clientType       string
		lastSeen, lastApproval     *time.Time
		approvalRevoked, revokedAt *time.Time
		notAfter                   *time.Time
	)
	err := row.Scan(
		&d.UUID, &d.Hostname, &platform, &clientType, &d.ApprovalCapable, &d.SubjectUUID,
		&lastSeen, &lastApproval, &approvalRevoked, &revokedAt, &d.RevocationReason, &d.RevokedBy,
		&d.MTLSFingerprintSHA256, &notAfter, &d.SigningPublicKeyPEM, &d.Revision, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	d.Platform = domain.Platform(platform)
	d.ClientType = domain.ClientType(clientType)
	d.LastSeenAt = lastSeen
	d.LastApprovalAt = lastApproval
	d.ApprovalRevokedAt = approvalRevoked
	d.RevokedAt = revokedAt
	d.MTLSNotAfter = notAfter
	return &d, nil
}
