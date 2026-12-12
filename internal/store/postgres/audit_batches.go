package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const auditBatchColumns = `
	batch_id, device_uuid, batch_hash, canonical_bytes, signature, receipt, received_at`

func auditSource(source string) string {
	if source == "" {
		return "CA"
	}
	return source
}

func (b *baseRepo) CreateAuditBatch(ctx context.Context, batch *domain.AuditBatch) error {
	signature := batch.Signature
	if len(signature) == 0 {
		signature = []byte(`{}`)
	}
	receipt := batch.Receipt
	if len(receipt) == 0 {
		receipt = []byte(`{}`)
	}
	tag, err := b.q.Exec(ctx, `
		INSERT INTO audit_batches (`+auditBatchColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (batch_id) DO NOTHING`,
		batch.BatchID, batch.DeviceUUID, batch.BatchHash, batch.CanonicalBytes,
		signature, receipt, batch.ReceivedAt)
	if err != nil {
		return fmt.Errorf("insert audit batch: %w", err)
	}
	if tag.RowsAffected() == 0 {
		existing, err := b.GetAuditBatch(ctx, batch.BatchID)
		if err != nil {
			return err
		}
		_ = existing
		return domain.ErrAuditBatchConflict
	}
	return nil
}

func (b *baseRepo) GetAuditBatch(ctx context.Context, batchID string) (*domain.AuditBatch, error) {
	var (
		batch     domain.AuditBatch
		signature []byte
		receipt   []byte
	)
	err := b.q.QueryRow(ctx,
		`SELECT `+auditBatchColumns+` FROM audit_batches WHERE batch_id = $1`, batchID).
		Scan(&batch.BatchID, &batch.DeviceUUID, &batch.BatchHash, &batch.CanonicalBytes,
			&signature, &receipt, &batch.ReceivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrAuditBatchNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get audit batch: %w", err)
	}
	batch.Signature = signature
	batch.Receipt = receipt
	return &batch, nil
}

func (b *baseRepo) UpdateAuditBatchReceipt(ctx context.Context, batchID string, receipt []byte) error {
	tag, err := b.q.Exec(ctx,
		`UPDATE audit_batches SET receipt = $2 WHERE batch_id = $1`, batchID, receipt)
	if err != nil {
		return fmt.Errorf("update audit batch receipt: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrAuditBatchNotFound
	}
	return nil
}

func (b *baseRepo) GetAuditEvent(ctx context.Context, eventID string) (*audit.Event, *domain.AuditBatch, error) {
	var (
		event     audit.Event
		batchID   *string
		published *time.Time
		batch     *domain.AuditBatch
	)
	err := b.q.QueryRow(ctx, `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, chain_seq, prev_record_hash, record_hash, batch_id, source,
		       outbox_state, published_at, worm_attempts, next_attempt_at, last_error
		FROM audit_events WHERE event_id = $1`, eventID).
		Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
			&event.EventTime, &event.RecordedAt, &event.Payload, &event.ChainSeq,
			&event.PrevRecordHash, &event.RecordHash, &batchID, &event.Source,
			&event.OutboxState, &published, &event.WORMAttempts, &event.NextAttemptAt,
			&event.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get audit event: %w", err)
	}
	event.PublishedAt = published
	if batchID != nil {
		event.BatchID = *batchID
		batch, err = b.GetAuditBatch(ctx, *batchID)
		if err != nil {
			return nil, nil, err
		}
	}
	return &event, batch, nil
}

func (b *baseRepo) ListPendingAuditExports(ctx context.Context, now time.Time, limit int) ([]domain.AuditExportRecord, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := b.q.Query(ctx, `
		SELECT e.event_id, e.schema_version, e.request_id, e.event_type, e.event_time,
		       e.recorded_at, e.payload, e.chain_seq, e.prev_record_hash, e.record_hash,
		       e.batch_id, e.source, e.outbox_state, e.published_at, e.worm_attempts,
		       e.next_attempt_at, e.last_error,
		       b.batch_id, b.device_uuid, b.batch_hash, b.canonical_bytes, b.signature,
		       b.receipt, b.received_at
		FROM audit_events e
		LEFT JOIN audit_batches b ON b.batch_id = e.batch_id
		WHERE e.outbox_state IN ('PENDING', 'FAILED')
		  AND (e.next_attempt_at IS NULL OR e.next_attempt_at <= $1)
		ORDER BY e.chain_seq
		LIMIT $2
		FOR UPDATE OF e SKIP LOCKED`, now, limit)
	if err != nil {
		return nil, fmt.Errorf("claim audit exports: %w", err)
	}
	defer rows.Close()

	var out []domain.AuditExportRecord
	for rows.Next() {
		var (
			record    domain.AuditExportRecord
			batchID   *string
			published *time.Time
			bBatchID  *string
			bDevice   *string
			bHash     *string
			canonical []byte
			signature []byte
			receipt   []byte
			received  *time.Time
		)
		if err := rows.Scan(
			&record.Event.EventID, &record.Event.SchemaVersion, &record.Event.RequestID,
			&record.Event.EventType, &record.Event.EventTime, &record.Event.RecordedAt,
			&record.Event.Payload, &record.Event.ChainSeq, &record.Event.PrevRecordHash,
			&record.Event.RecordHash, &batchID, &record.Event.Source, &record.Event.OutboxState,
			&published, &record.Event.WORMAttempts, &record.Event.NextAttemptAt,
			&record.Event.LastError,
			&bBatchID, &bDevice, &bHash, &canonical,
			&signature, &receipt, &received,
		); err != nil {
			return nil, fmt.Errorf("scan audit export: %w", err)
		}
		record.Event.PublishedAt = published
		if bBatchID != nil {
			record.Event.BatchID = *bBatchID
			batch := &domain.AuditBatch{
				BatchID:        *bBatchID,
				CanonicalBytes: canonical,
				Signature:      signature,
				Receipt:        receipt,
			}
			if bDevice != nil {
				batch.DeviceUUID = *bDevice
			}
			if bHash != nil {
				batch.BatchHash = *bHash
			}
			if received != nil {
				batch.ReceivedAt = *received
			}
			record.Batch = batch
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

func (b *baseRepo) MarkAuditExportPublished(ctx context.Context, eventIDs []string, at time.Time) error {
	if len(eventIDs) == 0 {
		return nil
	}
	_, err := b.q.Exec(ctx, `
		UPDATE audit_events
		SET outbox_state = 'PUBLISHED', published_at = $2,
		    next_attempt_at = NULL, last_error = ''
		WHERE event_id = ANY($1) AND outbox_state IN ('PENDING', 'FAILED')`, eventIDs, at)
	if err != nil {
		return fmt.Errorf("mark audit export published: %w", err)
	}
	return nil
}

func (b *baseRepo) MarkAuditExportFailed(ctx context.Context, eventIDs []string, at, nextAttempt time.Time, reason string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	_, err := b.q.Exec(ctx, `
		UPDATE audit_events
		SET outbox_state = 'FAILED', worm_attempts = worm_attempts + 1,
		    next_attempt_at = $3, last_error = $4, published_at = NULL
		WHERE event_id = ANY($1) AND outbox_state IN ('PENDING', 'FAILED')`,
		eventIDs, at, nextAttempt, reason)
	if err != nil {
		return fmt.Errorf("mark audit export failed: %w", err)
	}
	return nil
}

func (b *baseRepo) PurgePublishedAuditEvents(ctx context.Context, publishedBefore time.Time, limit int) (int, error) {
	if limit <= 0 {
		limit = 1000
	}
	tag, err := b.q.Exec(ctx, `
		DELETE FROM audit_events
		WHERE event_id IN (
			SELECT event_id FROM audit_events
			WHERE outbox_state = 'PUBLISHED' AND published_at IS NOT NULL
			  AND published_at < $1
			ORDER BY chain_seq
			LIMIT $2
		)`, publishedBefore, limit)
	if err != nil {
		return 0, fmt.Errorf("purge published audit events: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
