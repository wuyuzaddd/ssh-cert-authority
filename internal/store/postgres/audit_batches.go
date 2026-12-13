package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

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

// PurgePublishedAuditEvents deletes the contiguous PUBLISHED prefix of the hot
// audit table and advances audit_chain.start_seq/start_hash to the first
// surviving record. It locks the single audit_chain row FOR UPDATE first, so
// purging is serialized with AppendAudit and cannot race a concurrent append.
//
// Only a contiguous prefix is removed. A PENDING/FAILED row, a row still inside
// the retention window, or a gap in chain_seq stops the purge at that row; rows
// after the hole are never deleted. That keeps the surviving chain contiguous
// from its new anchor. The tail anchor (last_seq/last_hash) is never reset, so a
// deleted tail remains detectable.
func (b *baseRepo) PurgePublishedAuditEvents(ctx context.Context, publishedBefore time.Time, limit int) (int, error) {
	if limit <= 0 {
		limit = 1000
	}
	if b.inTx {
		return b.purgeAuditPrefix(ctx, publishedBefore, limit)
	}
	pool, ok := b.q.(*pgxpool.Pool)
	if !ok {
		return 0, errors.New("purge published audit events requires a pool or transaction")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin audit purge: %w", err)
	}
	removed, err := (&baseRepo{q: tx, inTx: true}).purgeAuditPrefix(ctx, publishedBefore, limit)
	if err != nil {
		_ = tx.Rollback(ctx)
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit audit purge: %w", err)
	}
	return removed, nil
}

func (b *baseRepo) purgeAuditPrefix(ctx context.Context, publishedBefore time.Time, limit int) (int, error) {
	var (
		head   audit.ChainHead
		anchor audit.ChainAnchor
	)
	if err := b.q.QueryRow(ctx, `
		SELECT last_seq, last_hash, start_seq, start_hash
		FROM audit_chain WHERE id = 1 FOR UPDATE`).
		Scan(&head.LastSeq, &head.LastHash, &anchor.StartSeq, &anchor.StartHash); err != nil {
		return 0, fmt.Errorf("lock audit chain anchor: %w", err)
	}
	anchor = anchor.Normalize()

	// The boundary is the first row at or after the anchor that may not be
	// deleted: a non-PUBLISHED row (PENDING/FAILED), a row inside retention, or
	// a chain_seq gap. min(chain_seq) over those rows is the first hole. Only
	// limit+1 rows are inspected because a purge never removes more than limit.
	var boundary *int64
	if err := b.q.QueryRow(ctx, `
		WITH window_rows AS (
			SELECT chain_seq, outbox_state, published_at
			FROM audit_events
			WHERE chain_seq >= $1
			ORDER BY chain_seq
			LIMIT $3
		),
		ordered AS (
			SELECT chain_seq, outbox_state, published_at,
			       lag(chain_seq) OVER (ORDER BY chain_seq) AS prev_seq,
			       row_number() OVER (ORDER BY chain_seq) AS pos
			FROM window_rows
		)
		SELECT min(chain_seq)
		FROM ordered
		WHERE (pos > 1 AND prev_seq <> chain_seq - 1)
		   OR outbox_state <> 'PUBLISHED'
		   OR published_at IS NULL
		   OR published_at >= $2`,
		anchor.StartSeq, publishedBefore, limit+1).Scan(&boundary); err != nil {
		return 0, fmt.Errorf("find audit purge boundary: %w", err)
	}

	var upper int64
	if boundary != nil {
		upper = *boundary
	} else {
		upper = math.MaxInt64
	}
	tag, err := b.q.Exec(ctx, `
		DELETE FROM audit_events
		WHERE event_id IN (
			SELECT event_id FROM audit_events
			WHERE chain_seq >= $1 AND chain_seq < $2
			ORDER BY chain_seq
			LIMIT $3
		)`, anchor.StartSeq, upper, limit)
	if err != nil {
		return 0, fmt.Errorf("purge published audit events: %w", err)
	}
	removed := int(tag.RowsAffected())
	if removed == 0 {
		return 0, nil
	}

	var minSeq *int64
	if err := b.q.QueryRow(ctx, `SELECT min(chain_seq) FROM audit_events`).Scan(&minSeq); err != nil {
		return 0, fmt.Errorf("read surviving audit chain anchor: %w", err)
	}
	if minSeq == nil {
		// The whole hot table was purged. Keep the head exactly where it was so
		// a deleted tail stays detectable; the anchor is the head plus one.
		if _, err := b.q.Exec(ctx, `
			UPDATE audit_chain SET start_seq = $1, start_hash = $2, updated_at = now() WHERE id = 1`,
			head.LastSeq+1, head.LastHash); err != nil {
			return 0, fmt.Errorf("advance audit chain anchor past empty chain: %w", err)
		}
		return removed, nil
	}
	wantSeq := anchor.StartSeq + int64(removed)
	if *minSeq < wantSeq {
		return 0, fmt.Errorf("audit chain is not contiguous after purge: min(chain_seq)=%d, want at least %d",
			*minSeq, wantSeq)
	}
	var prev string
	if err := b.q.QueryRow(ctx, `
		SELECT prev_record_hash FROM audit_events WHERE chain_seq = $1`, *minSeq).Scan(&prev); err != nil {
		return 0, fmt.Errorf("read audit chain anchor predecessor: %w", err)
	}
	if prev == "" {
		return 0, fmt.Errorf("audit chain anchor at chain_seq %d has an empty prev_record_hash", *minSeq)
	}
	if _, err := b.q.Exec(ctx, `
		UPDATE audit_chain SET start_seq = $1, start_hash = $2, updated_at = now() WHERE id = 1`,
		*minSeq, prev); err != nil {
		return 0, fmt.Errorf("advance audit chain anchor: %w", err)
	}
	return removed, nil
}
