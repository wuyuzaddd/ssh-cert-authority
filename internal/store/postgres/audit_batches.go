package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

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

// LockAndGetAuditBatch takes the "audit_batch" advisory lock and reads the
// stored batch in one round trip. The PL/pgSQL helper acquires the lock before
// RETURN QUERY, so a waiting concurrent uploader sees the committed batch with a
// fresh READ COMMITTED snapshot instead of its pre-wait empty snapshot.
func (b *baseRepo) LockAndGetAuditBatch(ctx context.Context, batchID string) (*domain.AuditBatch, error) {
	sum := sha256.Sum256([]byte("audit_batch" + "\x00" + audit.UUIDValueKey(batchID)))
	var (
		outBatchID string
		outDevice  string
		outHash    string
		outCanon   []byte
		outSig     []byte
		outReceipt []byte
		outRecv    time.Time
	)
	err := b.q.QueryRow(ctx, `
		SELECT batch_id::text, device_uuid::text, batch_hash, canonical_bytes,
		       signature, receipt, received_at
		FROM sshca_lock_and_get_audit_batch($1, $2::uuid)`,
		hex.EncodeToString(sum[:]), batchID).
		Scan(&outBatchID, &outDevice, &outHash, &outCanon, &outSig, &outReceipt, &outRecv)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrAuditBatchNotFound
	}
	if err != nil {
		return nil, err
	}
	return &domain.AuditBatch{
		BatchID:        outBatchID,
		DeviceUUID:     outDevice,
		BatchHash:      outHash,
		CanonicalBytes: outCanon,
		Signature:      outSig,
		Receipt:        outReceipt,
		ReceivedAt:     outRecv,
	}, nil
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

// FindExistingAuditEvents resolves event_id existence for a whole audit batch
// in one round trip, separating hot audit rows from purge tombstones. It is the
// bulk form used by AuditService.IngestBatch; per-event lookups remain for
// repository implementations without this capability.
func (b *baseRepo) FindExistingAuditEvents(ctx context.Context, eventIDs []string) (map[string]struct{}, map[string]struct{}, error) {
	hot := make(map[string]struct{})
	tombstoned := make(map[string]struct{})
	if len(eventIDs) == 0 {
		return hot, tombstoned, nil
	}
	rows, err := b.q.Query(ctx, `
		SELECT event_id::text, 'HOT'
		FROM audit_events
		WHERE event_id = ANY($1::uuid[])
		UNION ALL
		SELECT event_id::text, 'TOMBSTONE'
		FROM audit_event_tombstones
		WHERE event_id = ANY($1::uuid[])`, eventIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("find existing audit events: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			eventID string
			source  string
		)
		if err := rows.Scan(&eventID, &source); err != nil {
			return nil, nil, fmt.Errorf("scan existing audit event: %w", err)
		}
		key := audit.UUIDValueKey(eventID)
		switch source {
		case "HOT":
			hot[key] = struct{}{}
		case "TOMBSTONE":
			tombstoned[key] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("find existing audit events: %w", err)
	}
	return hot, tombstoned, nil
}

// AppendAuditBatch appends a contiguous batch of durable outbox rows in one
// transaction. Direct calls on Store outside a transaction are wrapped in one
// so an error never leaves a partial batch; calls inside WithTx reuse it. The
// batch rows are inserted with chain_seq=0 and one shared append_seq (ordered
// by append_pos) so the background single-writer linker assigns contiguous
// chain fields in wire order after commit instead of holding the audit_chain
// head lock across JSONB/COPY/index work.
func (s *Store) AppendAuditBatch(ctx context.Context, events []audit.Event) error {
	if s.baseRepo.inTx {
		return s.baseRepo.appendAuditBatch(ctx, events)
	}
	return s.WithTx(ctx, func(repo domain.Repository) error {
		bulk, ok := repo.(interface {
			AppendAuditBatch(context.Context, []audit.Event) error
		})
		if !ok {
			return errors.New("postgres: transaction repository does not support bulk audit append")
		}
		return bulk.AppendAuditBatch(ctx, events)
	})
}

func (b *baseRepo) AppendAuditBatch(ctx context.Context, events []audit.Event) error {
	return b.appendAuditBatch(ctx, events)
}

func (b *baseRepo) appendAuditBatch(ctx context.Context, events []audit.Event) error {
	if len(events) == 0 {
		return nil
	}
	normalized := make([]audit.Event, len(events))
	for i, event := range events {
		version, err := audit.NormalizeProjectionVersion(event.ProjectionVersion)
		if err != nil {
			return err
		}
		event.ProjectionVersion = audit.ProjectionVersionCurrent
		if event.PreparedProjection == nil || version != audit.ProjectionVersionCurrent {
			if _, err = audit.PrepareEvent(event); err != nil {
				return err
			}
		}
		event.PreparedProjection = nil
		normalized[i] = event
	}

	// A device batch is one contiguous chain unit. Allocate one append_seq for
	// the whole batch in this transaction and order its rows by append_pos so a
	// concurrent single CA event cannot interleave between batch members before
	// the background linker assigns chain_seq in append order. The outbox rows
	// stay durable in the same transaction; chain fields are assigned after
	// commit, leaving the audit_chain head lock out of batch ingestion.
	var appendSeq int64
	if err := b.q.QueryRow(ctx,
		`SELECT nextval(pg_get_serial_sequence('audit_events', 'append_seq'))`).
		Scan(&appendSeq); err != nil {
		return fmt.Errorf("allocate audit batch append_seq: %w", err)
	}

	columns := []string{
		"event_id", "schema_version", "request_id", "event_type", "event_time", "recorded_at",
		"payload", "chain_seq", "prev_record_hash", "record_hash", "outbox_state", "batch_id",
		"source", "projection_version", "append_seq", "append_pos",
	}
	const copyChunk = 500
	for start := 0; start < len(normalized); start += copyChunk {
		end := start + copyChunk
		if end > len(normalized) {
			end = len(normalized)
		}
		rows := make([][]any, 0, end-start)
		for i := start; i < end; i++ {
			event := normalized[i]
			rows = append(rows, []any{
				event.EventID, event.SchemaVersion, event.RequestID, string(event.EventType),
				event.EventTime, event.RecordedAt, event.Payload, 0, "", "",
				"PENDING", nullableText(event.BatchID), auditSource(event.Source),
				event.ProjectionVersion, appendSeq, int32(i),
			})
		}
		n, err := b.q.CopyFrom(ctx, pgx.Identifier{"audit_events"}, columns, pgx.CopyFromRows(rows))
		if err != nil {
			return appendAuditBatchError(err)
		}
		if n != int64(len(rows)) {
			return fmt.Errorf("append audit outbox: copied %d rows, want %d", n, len(rows))
		}
	}
	b.noteAuditWritten()
	return nil
}

func appendAuditBatchError(err error) error {
	// Two devices can pass the S7 pre-flight event_id check concurrently.
	// The loser hits the primary key, which is an event_id conflict (422),
	// not an internal error. The caller's transaction rolls back, so no
	// batch receipt or partial event survives.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "audit_events_pkey" {
		return domain.ErrAuditEventConflict
	}
	return fmt.Errorf("append audit outbox: %w", err)
}

// auditEventColumns selects the persisted audit_events columns the exporter and
// verifier need, qualified with the "e" alias.
const auditEventColumns = `
	e.event_id, e.schema_version, e.request_id, e.event_type, e.event_time,
	e.recorded_at, e.payload, e.chain_seq, e.prev_record_hash, e.record_hash,
	e.batch_id, e.source, e.outbox_state, e.published_at, e.worm_attempts,
	e.next_attempt_at, e.last_error, e.projection_version`

type rowScanner interface {
	Scan(dest ...any) error
}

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

// auditExportDue reports whether one claimed row may be exported right now.
func auditExportDue(event audit.Event, now time.Time) bool {
	switch event.OutboxState {
	case "PENDING", "FAILED":
	default:
		return false
	}
	return event.NextAttemptAt == nil || !event.NextAttemptAt.After(now)
}

// ClaimPendingAuditExport claims exactly one export unit: one complete device
// batch, or a contiguous run of CA-originated events. The unit is a contiguous
// chain range, which is what makes the resulting file a self-contained,
// verifiable chain segment; a batch is therefore never split by limit.
//
// Claims are serialized with the shared "audit_export" advisory lock so two
// workers cannot interleave inside one chain range and split a batch between
// them.
func (b *baseRepo) ClaimPendingAuditExport(ctx context.Context, now time.Time, limit int) (*domain.AuditExportClaim, error) {
	return b.claimPendingAuditExportAfter(ctx, now, limit, 0)
}

// ClaimPendingAuditExportAfter claims the next due unit after afterSeq. A
// monotonically advancing cursor avoids re-scanning the dead index entries of
// already-PUBLISHED rows on every claim during a large export.
func (b *baseRepo) ClaimPendingAuditExportAfter(ctx context.Context, now time.Time, limit int, afterSeq int64) (*domain.AuditExportClaim, error) {
	return b.claimPendingAuditExportAfter(ctx, now, limit, afterSeq)
}

func (b *baseRepo) claimPendingAuditExportAfter(ctx context.Context, now time.Time, limit int, afterSeq int64) (*domain.AuditExportClaim, error) {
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
		return b.claimAuditExportBatch(ctx, *headBatchID, now)
	}
	return b.claimAuditExportCA(ctx, headSeq, now, limit)
}

// claimAuditExportBatch claims the due rows of one batch. A batch is appended in
// a single transaction, so its rows are contiguous in chain_seq. A batch is
// exported as exactly one immutable file, so a claim is only usable when every
// stored row of the batch is due and the whole batch is contiguous. Any
// published/waiting row (including the first or the last) or a chain_seq gap
// marks the claim with a Problem instead of exporting the remaining tail: a
// partial file could never verify against the signed canonical event count.
func (b *baseRepo) claimAuditExportBatch(ctx context.Context, batchID string, now time.Time) (*domain.AuditExportClaim, error) {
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
func (b *baseRepo) claimAuditExportCA(ctx context.Context, startSeq int64, now time.Time, limit int) (*domain.AuditExportClaim, error) {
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

func (b *baseRepo) GetAuditEventTombstone(ctx context.Context, eventID string) (*domain.AuditEventTombstone, error) {
	var (
		tombstone domain.AuditEventTombstone
		batchID   *string
		device    *string
	)
	err := b.q.QueryRow(ctx, `
		SELECT event_id, batch_id, content_hash, device_uuid, purged_at
		FROM audit_event_tombstones
		WHERE event_id = $1`, eventID).
		Scan(&tombstone.EventID, &batchID, &tombstone.ContentHash, &device, &tombstone.PurgedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get audit event tombstone: %w", err)
	}
	if batchID != nil {
		tombstone.BatchID = *batchID
	}
	if device != nil {
		tombstone.DeviceUUID = *device
	}
	return &tombstone, nil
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

// PurgePublishedAuditEvents deletes the contiguous PUBLISHED prefix of the hot
// audit table and advances audit_chain.start_seq/start_hash to the first
// surviving record. It waits for unlinked outbox rows before opening its
// transaction, then locks the single audit_chain row FOR UPDATE so purging is
// serialized with the background linker and cannot race a chain/head update.
//
// Before a row is deleted, an audit_event_tombstones row records its dedup
// identity (event_id, batch_id, content hash and uploading device). The tombstone
// and the delete are in the same transaction: a retried device upload after the
// hot window resolves to a conflict instead of creating a second chain record.
// A batch row is removed only once no hot event references it and its
// tombstone is written; the WORM file is the long-lived copy of its canonical
// bytes.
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
		// Waiting for the linker while holding a caller-owned transaction can
		// deadlock a maxConns=1 pool. The caller must wait outside the
		// transaction; fail closed if unlinked rows are still present.
		hasAppendSeq, err := auditAppendSeqColumnExists(ctx, b)
		if err != nil {
			return 0, err
		}
		if hasAppendSeq {
			pending, err := b.hasPendingUnlinkedAuditRows(ctx)
			if err != nil {
				return 0, err
			}
			if pending {
				return 0, wrapStorageError(fmt.Errorf("audit chain has unlinked outbox rows"))
			}
		}
		return b.purgeAuditPrefix(ctx, publishedBefore, limit)
	}
	// Wait before pool.Begin so the wait uses short pool queries that release
	// their connection between polls instead of holding the only pool
	// connection while the background linker needs one.
	if err := b.waitAuditChainLinked(ctx); err != nil {
		return 0, err
	}
	pool, ok := unwrapPool(b.q)
	if !ok {
		return 0, errors.New("purge published audit events requires a pool or transaction")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, wrapStorageError(err)
	}
	removed, err := (&baseRepo{q: unavailableQuerier{q: tx}, inTx: true, linker: b.linker}).purgeAuditPrefix(ctx, publishedBefore, limit)
	if err != nil {
		_ = tx.Rollback(ctx)
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, wrapStorageError(err)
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
