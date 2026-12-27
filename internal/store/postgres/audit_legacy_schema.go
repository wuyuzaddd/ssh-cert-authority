package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

// isLegacyAuditSchemaError reports whether a query failed because the database
// is still on a pre-0026 schema (missing compact columns/range table). The
// repository keeps the old per-event behavior for such databases so a new
// binary can still read/export/rollback against the previous schema shape.
func isLegacyAuditSchemaError(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42703", "42P01", "42883", "42804":
			return true
		}
	}
	return false
}

// ErrAuditStorageMigrationRequired is returned by write paths when the
// database still has the pre-0026 audit/idempotency schema. Reads/export keep
// working through the legacy fallback, but mutating writes require Migrate.
var ErrAuditStorageMigrationRequired = errors.New("postgres schema is pre-0026: run Migrate before writing audit/idempotency storage")

func (b *baseRepo) auditSchemaHas0026(ctx context.Context) (bool, error) {
	if b.linker != nil && b.linker.store != nil {
		return b.linker.store.auditSchemaHas0026Cached(ctx, b.q)
	}
	var exists bool
	if err := b.q.QueryRow(ctx, `SELECT to_regclass('audit_export_ranges') IS NOT NULL`).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect audit storage schema: %w", err)
	}
	return exists, nil
}

func (b *baseRepo) requireAuditSchema0026(ctx context.Context, op string) error {
	has, err := b.auditSchemaHas0026(ctx)
	if err != nil {
		return err
	}
	if !has {
		return fmt.Errorf("%w (%s)", ErrAuditStorageMigrationRequired, op)
	}
	return nil
}

func legacyWriteError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrAuditStorageMigrationRequired) {
		return err
	}
	if isLegacyAuditSchemaError(err) {
		return fmt.Errorf("%w: %v", ErrAuditStorageMigrationRequired, err)
	}
	return err
}

// withSelfTx executes a multi-statement mutation atomically. Nested calls
// inside an existing transaction reuse it; direct Store calls own a transaction
// so advisory/row locks and range splits cannot leak across autocommit
// statements.
func (b *baseRepo) withSelfTx(ctx context.Context, fn func(*baseRepo) error) error {
	if b.inTx {
		return fn(b)
	}
	pool, ok := unwrapPool(b.q)
	if !ok {
		return errors.New("postgres: mutation requires a pool or transaction")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return wrapStorageError(err)
	}
	txRepo := &baseRepo{q: unavailableQuerier{q: tx}, inTx: true, linker: b.linker}
	if err := fn(txRepo); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return wrapStorageError(err)
	}
	return nil
}

func (b *baseRepo) getAuditBatchLegacy(ctx context.Context, batchID string) (*domain.AuditBatch, error) {
	var (
		batch     domain.AuditBatch
		signature []byte
		receipt   []byte
	)
	err := b.q.QueryRow(ctx, `
		SELECT batch_id, device_uuid, batch_hash, canonical_bytes, signature, receipt, received_at
		FROM audit_batches WHERE batch_id = $1`, batchID).
		Scan(&batch.BatchID, &batch.DeviceUUID, &batch.BatchHash, &batch.CanonicalBytes,
			&signature, &receipt, &batch.ReceivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrAuditBatchNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get legacy audit batch: %w", err)
	}
	batch.Signature = signature
	batch.Receipt = receipt
	return &batch, nil
}

func (b *baseRepo) lockAndGetAuditBatchLegacy(ctx context.Context, batchID string) (*domain.AuditBatch, error) {
	var batch *domain.AuditBatch
	err := b.withSelfTx(ctx, func(tx *baseRepo) error {
		if err := tx.lockAdvisory(ctx, "audit_batch", audit.UUIDValueKey(batchID)); err != nil {
			return err
		}
		found, err := tx.getAuditBatchLegacy(ctx, batchID)
		if err != nil {
			return err
		}
		batch = found
		return nil
	})
	if err != nil {
		return nil, err
	}
	return batch, nil
}

func (b *baseRepo) getLegacyIdempotency(ctx context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	var rec domain.IdempotencyRecord
	err := b.q.QueryRow(ctx, `
		SELECT scope, idempotency_key, request_hash, status_code, response, created_at, expires_at
		FROM idempotency_keys WHERE scope = $1 AND idempotency_key = $2`, scope, key).
		Scan(&rec.Scope, &rec.Key, &rec.RequestHash, &rec.StatusCode, &rec.Response,
			&rec.CreatedAt, &rec.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get legacy idempotency key: %w", err)
	}
	return &rec, nil
}

func (b *baseRepo) lockAndGetIdempotencyLegacy(ctx context.Context, scope, key string) (*domain.IdempotencyRecord, error) {
	var rec *domain.IdempotencyRecord
	err := b.withSelfTx(ctx, func(tx *baseRepo) error {
		if err := tx.lockAdvisory(ctx, scope, key); err != nil {
			return err
		}
		found, err := tx.getLegacyIdempotency(ctx, scope, key)
		if err != nil {
			return err
		}
		rec = found
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

const auditEventColumns = `
	e.event_id, e.schema_version, e.request_id, e.event_type, e.event_time,
	e.recorded_at, e.payload, e.chain_seq, e.prev_record_hash, e.record_hash,
	e.batch_id, e.source, e.outbox_state, e.published_at, e.worm_attempts,
	e.next_attempt_at, e.last_error, e.projection_version`

func scanAuditEvent(row rowScanner) (audit.Event, error) {
	var (
		event     audit.Event
		batchID   *string
		published *time.Time
	)
	if err := row.Scan(
		&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
		&event.EventTime, &event.RecordedAt, &event.Payload, &event.ChainSeq,
		&event.PrevRecordHash, &event.RecordHash, &batchID, &event.Source,
		&event.OutboxState, &published, &event.WORMAttempts, &event.NextAttemptAt,
		&event.LastError, &event.ProjectionVersion,
	); err != nil {
		return audit.Event{}, err
	}
	event.PublishedAt = published
	if batchID != nil {
		event.BatchID = *batchID
	}
	return event, nil
}

func auditExportDue(event audit.Event, now time.Time) bool {
	switch event.OutboxState {
	case "PENDING", "FAILED":
	default:
		return false
	}
	return event.NextAttemptAt == nil || !event.NextAttemptAt.After(now)
}

func (b *baseRepo) getAuditEventLegacy(ctx context.Context, eventID string) (*audit.Event, *domain.AuditBatch, error) {
	var (
		event     audit.Event
		batchID   *string
		published *time.Time
		batch     *domain.AuditBatch
	)
	err := b.q.QueryRow(ctx, `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, chain_seq, prev_record_hash, record_hash, batch_id, source,
		       outbox_state, published_at, worm_attempts, next_attempt_at, last_error,
		       projection_version
		FROM audit_events WHERE event_id = $1`, eventID).
		Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
			&event.EventTime, &event.RecordedAt, &event.Payload, &event.ChainSeq,
			&event.PrevRecordHash, &event.RecordHash, &batchID, &event.Source,
			&event.OutboxState, &published, &event.WORMAttempts, &event.NextAttemptAt,
			&event.LastError, &event.ProjectionVersion)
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

func (b *baseRepo) claimPendingAuditExportAfterLegacy(ctx context.Context, now time.Time, limit int, afterSeq int64) (*domain.AuditExportClaim, error) {
	if limit <= 0 {
		limit = 1000
	}
	// Direct (non-transaction) claim calls wait on the pool before reading so
	// unlinked outbox rows cannot be skipped. Callers inside WithTx (including
	// worm.Exporter) wait outside the transaction first; waiting while holding
	// a transaction/connection could deadlock a maxConns=1 pool.
	if !b.inTx {
		if err := b.waitAuditChainLinked(ctx); err != nil {
			return nil, err
		}
	}
	if err := b.LockIdempotency(ctx, "audit_export", "claim"); err != nil {
		return nil, err
	}

	var (
		headSeq     int64
		headBatchID *string
	)
	err := b.q.QueryRow(ctx, `
		SELECT chain_seq, batch_id
		FROM audit_events
		WHERE outbox_state IN ('PENDING', 'FAILED')
		  AND chain_seq > 0
		  AND chain_seq > $2
		  AND (next_attempt_at IS NULL OR next_attempt_at <= $1)
		ORDER BY chain_seq
		LIMIT 1
		FOR UPDATE`, now, afterSeq).Scan(&headSeq, &headBatchID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim audit export head: %w", err)
	}

	if headBatchID != nil {
		return b.claimAuditExportBatchLegacy(ctx, *headBatchID, now)
	}
	return b.claimAuditExportCALegacy(ctx, headSeq, now, limit)
}

// claimAuditExportBatch claims the due rows of one batch. A batch is appended in
// a single transaction, so its rows are contiguous in chain_seq. A batch is
// exported as exactly one immutable file, so a claim is only usable when every
// stored row of the batch is due and the whole batch is contiguous. Any
// published/waiting row (including the first or the last) or a chain_seq gap
// marks the claim with a Problem instead of exporting the remaining tail: a
// partial file could never verify against the signed canonical event count.
func (b *baseRepo) claimAuditExportBatchLegacy(ctx context.Context, batchID string, now time.Time) (*domain.AuditExportClaim, error) {
	rows, err := b.q.Query(ctx, `
		SELECT `+auditEventColumns+`
		FROM audit_events e
		WHERE e.batch_id = $1
		  AND e.chain_seq > 0
		ORDER BY e.chain_seq
		FOR UPDATE OF e`, batchID)
	if err != nil {
		return nil, fmt.Errorf("claim audit batch %s: %w", batchID, err)
	}
	defer rows.Close()

	var (
		events      []audit.Event
		notDue      bool
		nonContig   bool
		expectedSeq int64
	)
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("scan audit batch %s: %w", batchID, err)
		}
		if expectedSeq != 0 && event.ChainSeq != expectedSeq+1 {
			nonContig = true
		}
		expectedSeq = event.ChainSeq
		if !auditExportDue(event, now) {
			// The row is already PUBLISHED or still in backoff. Keep scanning:
			// a due row after it must not be exported on its own.
			notDue = true
			continue
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("claim audit batch %s: %w", batchID, err)
	}
	if len(events) == 0 {
		return nil, nil
	}
	batch, err := b.GetAuditBatch(ctx, batchID)
	if err != nil {
		return nil, fmt.Errorf("read audit batch %s provenance: %w", batchID, err)
	}
	claim := &domain.AuditExportClaim{Batch: batch, Events: events}
	switch {
	case nonContig:
		claim.Problem = fmt.Sprintf(
			"audit batch %s is not contiguous in the chain; refusing to export a partial batch",
			batchID)
	case notDue:
		claim.Problem = fmt.Sprintf(
			"audit batch %s cannot be exported as one file: a row is already published or waiting, "+
				"so exporting the due rows would write a partial batch",
			batchID)
	}
	return claim, nil
}

// claimAuditExportCA claims the contiguous run of due CA-originated events
// starting at startSeq. A device batch in the middle ends the run: the batch is
// exported to its own file, and the CA file stays a contiguous anchored segment.
func (b *baseRepo) claimAuditExportCALegacy(ctx context.Context, startSeq int64, now time.Time, limit int) (*domain.AuditExportClaim, error) {
	rows, err := b.q.Query(ctx, `
		SELECT `+auditEventColumns+`
		FROM audit_events e
		WHERE e.batch_id IS NULL
		  AND e.chain_seq >= $1
		  AND e.chain_seq > 0
		  AND e.outbox_state IN ('PENDING', 'FAILED')
		  AND (e.next_attempt_at IS NULL OR e.next_attempt_at <= $2)
		ORDER BY e.chain_seq
		LIMIT $3
		FOR UPDATE`, startSeq, now, limit)
	if err != nil {
		return nil, fmt.Errorf("claim CA audit exports: %w", err)
	}
	defer rows.Close()

	var events []audit.Event
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("scan CA audit export: %w", err)
		}
		if len(events) > 0 && event.ChainSeq != events[len(events)-1].ChainSeq+1 {
			// A device batch or a row that is not due sits between the claimed
			// CA rows; stop before the hole instead of exporting a gap.
			break
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("claim CA audit exports: %w", err)
	}
	if len(events) == 0 {
		return nil, nil
	}
	return &domain.AuditExportClaim{Events: events}, nil
}

func (b *baseRepo) markAuditExportPublishedLegacy(ctx context.Context, eventIDs []string, at time.Time) error {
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

func (b *baseRepo) markAuditExportFailedLegacy(ctx context.Context, eventIDs []string, at, nextAttempt time.Time, reason string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	// at names the attempt boundary for callers and logs; the only durable
	// bookkeeping is the attempt count and the next retry time.
	_ = at
	_, err := b.q.Exec(ctx, `
		UPDATE audit_events
		SET outbox_state = 'FAILED', worm_attempts = worm_attempts + 1,
		    next_attempt_at = $2, last_error = $3, published_at = NULL
		WHERE event_id = ANY($1) AND outbox_state IN ('PENDING', 'FAILED')`,
		eventIDs, nextAttempt, reason)
	if err != nil {
		return fmt.Errorf("mark audit export failed: %w", err)
	}
	return nil
}

func (b *baseRepo) purgeAuditPrefixLegacy(ctx context.Context, publishedBefore time.Time, limit int) (int, error) {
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

	// Read the rows that are about to disappear, in chain order, so their dedup
	// identity can be written as a tombstone in the same transaction.
	rows, err := b.q.Query(ctx, `
		SELECT e.event_id, e.batch_id, e.payload, b.device_uuid
		FROM audit_events e
		LEFT JOIN audit_batches b ON b.batch_id = e.batch_id
		WHERE e.chain_seq >= $1 AND e.chain_seq < $2
		ORDER BY e.chain_seq
		LIMIT $3`, anchor.StartSeq, upper, limit)
	if err != nil {
		return 0, fmt.Errorf("read audit events to purge: %w", err)
	}
	type purgeCandidate struct {
		eventID    string
		batchID    *string
		deviceUUID *string
		payload    []byte
	}
	candidates := make([]purgeCandidate, 0, limit)
	for rows.Next() {
		var candidate purgeCandidate
		if err := rows.Scan(&candidate.eventID, &candidate.batchID, &candidate.payload,
			&candidate.deviceUUID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan audit event to purge: %w", err)
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("read audit events to purge: %w", err)
	}
	rows.Close()

	if len(candidates) == 0 {
		return 0, nil
	}
	ids := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		contentHash, err := audit.PayloadContentHash(candidate.payload)
		if err != nil {
			return 0, fmt.Errorf("hash purged audit event %s: %w", candidate.eventID, err)
		}
		if _, err := b.q.Exec(ctx, `
			INSERT INTO audit_event_tombstones
				(event_id, batch_id, content_hash, device_uuid, purged_at)
			VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (event_id) DO NOTHING`,
			candidate.eventID, candidate.batchID, contentHash, candidate.deviceUUID); err != nil {
			return 0, fmt.Errorf("write audit event tombstone %s: %w", candidate.eventID, err)
		}
		ids = append(ids, candidate.eventID)
	}

	// Delete exactly the rows whose tombstones were written. Computing the hash
	// in Go (rather than pgcrypto over jsonb) keeps the dedup identity equal to
	// the one AppendAudit/EventPayloadEqual use.
	tag, err := b.q.Exec(ctx, `
		DELETE FROM audit_events
		WHERE event_id = ANY($1)
		  AND chain_seq >= $2 AND chain_seq < $3`,
		ids, anchor.StartSeq, upper)
	if err != nil {
		return 0, fmt.Errorf("purge published audit events: %w", err)
	}
	removed := int(tag.RowsAffected())

	// A batch provenance row is only dropped when nothing hot references it and
	// its events' tombstones are written; otherwise a device retry could no
	// longer be attributed and the canonical bytes would be lost from the hot
	// path.
	if _, err := b.q.Exec(ctx, `
		DELETE FROM audit_batches b
		WHERE NOT EXISTS (
			SELECT 1 FROM audit_events e WHERE e.batch_id = b.batch_id
		)
		AND EXISTS (
			SELECT 1 FROM audit_event_tombstones t WHERE t.batch_id = b.batch_id
		)`); err != nil {
		return 0, fmt.Errorf("delete purged audit batches: %w", err)
	}
	if removed == 0 {
		return 0, nil
	}

	var minSeq *int64
	if err := b.q.QueryRow(ctx, `SELECT min(chain_seq) FROM audit_events WHERE chain_seq > 0`).Scan(&minSeq); err != nil {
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
