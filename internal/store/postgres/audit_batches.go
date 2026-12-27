package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

const auditBatchColumns = `
	batch_id, device_uuid, batch_hash, canonical_bytes, canonical_compact,
	canonical_encoding, signature, receipt, received_at`

func auditSource(source string) string {
	if source == "" {
		return "CA"
	}
	return source
}

func scanAuditBatch(row rowScanner) (*domain.AuditBatch, error) {
	var (
		batch        domain.AuditBatch
		legacyCanon  []byte
		canonicalEnc int16
		compactCanon []byte
	)
	if err := row.Scan(&batch.BatchID, &batch.DeviceUUID, &batch.BatchHash,
		&legacyCanon, &compactCanon, &canonicalEnc, &batch.Signature, &batch.Receipt,
		&batch.ReceivedAt); err != nil {
		return nil, err
	}
	canonical, err := decodeCompactCanonical(canonicalEnc, compactCanon, legacyCanon)
	if err != nil {
		return nil, err
	}
	batch.CanonicalBytes = canonical
	return &batch, nil
}

func (b *baseRepo) CreateAuditBatch(ctx context.Context, batch *domain.AuditBatch) error {
	if err := b.requireAuditSchema0026(ctx, "CreateAuditBatch"); err != nil {
		return err
	}
	signature := batch.Signature
	if len(signature) == 0 {
		signature = []byte(`{}`)
	}
	receipt := batch.Receipt
	if len(receipt) == 0 {
		receipt = []byte(`{}`)
	}
	canonicalCompact, canonicalEncoding, err := encodeCompactCanonical(batch.CanonicalBytes)
	if err != nil {
		return err
	}
	tag, err := b.q.Exec(ctx, `
		INSERT INTO audit_batches
			(batch_id, device_uuid, batch_hash, canonical_compact, canonical_encoding,
			 signature, receipt, received_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (batch_id) DO NOTHING`,
		batch.BatchID, batch.DeviceUUID, batch.BatchHash, canonicalCompact, canonicalEncoding,
		signature, receipt, batch.ReceivedAt)
	if err != nil {
		return fmt.Errorf("insert audit batch: %w", legacyWriteError(err))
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
	hasSchema, err := b.auditSchemaHas0026(ctx)
	if err != nil {
		return nil, err
	}
	if !hasSchema {
		return b.lockAndGetAuditBatchLegacy(ctx, batchID)
	}
	sum := sha256.Sum256([]byte("audit_batch" + "\x00" + audit.UUIDValueKey(batchID)))
	var (
		outBatchID string
		outDevice  string
		outHash    string
		outCanon   []byte
		outSig     []byte
		outReceipt []byte
		outRecv    time.Time
		outCompact []byte
		outEnc     int16
	)
	err = b.q.QueryRow(ctx, `
		SELECT batch_id::text, device_uuid::text, batch_hash, canonical_bytes,
		       signature, receipt, received_at, canonical_compact, canonical_encoding
		FROM sshca_lock_and_get_audit_batch($1, $2::uuid)`,
		hex.EncodeToString(sum[:]), batchID).
		Scan(&outBatchID, &outDevice, &outHash, &outCanon, &outSig, &outReceipt, &outRecv,
			&outCompact, &outEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrAuditBatchNotFound
	}
	if err != nil {
		return nil, err
	}
	canonical, err := decodeCompactCanonical(outEnc, outCompact, outCanon)
	if err != nil {
		return nil, err
	}
	return &domain.AuditBatch{
		BatchID:        outBatchID,
		DeviceUUID:     outDevice,
		BatchHash:      outHash,
		CanonicalBytes: canonical,
		Signature:      outSig,
		Receipt:        outReceipt,
		ReceivedAt:     outRecv,
	}, nil
}

func (b *baseRepo) GetAuditBatch(ctx context.Context, batchID string) (*domain.AuditBatch, error) {
	hasSchema, err := b.auditSchemaHas0026(ctx)
	if err != nil {
		return nil, err
	}
	if !hasSchema {
		return b.getAuditBatchLegacy(ctx, batchID)
	}
	batch, err := scanAuditBatch(b.q.QueryRow(ctx,
		`SELECT `+auditBatchColumns+` FROM audit_batches WHERE batch_id = $1`, batchID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrAuditBatchNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get audit batch: %w", err)
	}
	return batch, nil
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
	hasSchema, schemaErr := b.auditSchemaHas0026(ctx)
	if schemaErr != nil {
		return nil, nil, schemaErr
	}
	if !hasSchema {
		return b.getAuditEventLegacy(ctx, eventID)
	}
	var (
		event         audit.Event
		batchID       *string
		published     *time.Time
		nextAttempt   *time.Time
		legacyPayload []byte
		compact       []byte
		encoding      int16
		outboxState   string
		attempts      int
		lastError     string
		batch         *domain.AuditBatch
	)
	err := b.q.QueryRow(ctx, `
		SELECT `+auditEventCoreColumns+`,
		       CASE WHEN r.start_seq IS NOT NULL THEN r.state ELSE e.outbox_state END,
		       CASE WHEN r.start_seq IS NOT NULL THEN r.published_at ELSE e.published_at END,
		       CASE WHEN r.start_seq IS NOT NULL THEN r.attempts ELSE e.worm_attempts END,
		       CASE WHEN r.start_seq IS NOT NULL THEN r.next_attempt_at ELSE e.next_attempt_at END,
		       CASE WHEN r.start_seq IS NOT NULL THEN r.last_error ELSE e.last_error END
		FROM audit_events e
		LEFT JOIN LATERAL (
			SELECT start_seq, state, published_at, attempts, next_attempt_at, last_error
			FROM audit_export_ranges r
			WHERE e.chain_seq > 0
			  AND r.start_seq <= e.chain_seq
			  AND r.end_seq >= e.chain_seq
			LIMIT 1
		) r ON true
		WHERE e.event_id = $1`, eventID).
		Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
			&event.EventTime, &event.RecordedAt, &legacyPayload, &compact, &encoding,
			&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash,
			&batchID, &event.Source, &event.ProjectionVersion,
			&outboxState, &published, &attempts, &nextAttempt, &lastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get audit event: %w", err)
	}
	payload, err := decodeCompactPayload(encoding, compact, legacyPayload)
	if err != nil {
		return nil, nil, err
	}
	event.Payload = payload
	event.OutboxState = outboxState
	event.PublishedAt = published
	event.WORMAttempts = attempts
	event.NextAttemptAt = nextAttempt
	event.LastError = lastError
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
// with a bulk lookup, separating hot audit rows from purge tombstones. It is the
// bulk form used by AuditService.IngestBatch; per-event lookups remain for
// repository implementations without this capability.
func (b *baseRepo) FindExistingAuditEvents(ctx context.Context, eventIDs []string) (map[string]struct{}, map[string]struct{}, error) {
	hot := make(map[string]struct{})
	tombstoned := make(map[string]struct{})
	if len(eventIDs) == 0 {
		return hot, tombstoned, nil
	}
	// Execute with a fresh per-call custom plan using the actual batch IDs.
	// pgx's default named prepared statement is planned after empty/small-table
	// calls and PostgreSQL's auto plan cache can keep a generic Seq Scan on
	// audit_events as the table grows to millions of rows, making one pooled
	// connection scan the whole table per batch. DescribeExec uses the unnamed
	// statement with no named statement left in pg_prepared_statements and
	// re-plans this lookup against the current table state so the plan can use
	// the primary-key index at production table scale.
	rows, err := b.q.Query(ctx, `
		SELECT event_id::text, 'HOT'
		FROM audit_events
		WHERE event_id = ANY($1::uuid[])
		UNION ALL
		SELECT event_id::text, 'TOMBSTONE'
		FROM audit_event_tombstones
		WHERE event_id = ANY($1::uuid[])`, pgx.QueryExecModeDescribeExec, eventIDs)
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
	if err := b.requireAuditSchema0026(ctx, "AppendAuditBatch"); err != nil {
		return err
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
	payloadCompacts := make([][]byte, len(normalized))
	payloadEncodings := make([]int16, len(normalized))
	compressPayloads := func(start, end int) error {
		for i := start; i < end; i++ {
			compact, encoding, err := encodeCompactPayload(normalized[i].Payload)
			if err != nil {
				return err
			}
			payloadCompacts[i] = compact
			payloadEncodings[i] = encoding
		}
		return nil
	}
	// Audit batches are large and highly parallel payload compression stays
	// deterministic (results indexed by wire order); use the CA's CPU budget
	// instead of serializing all 500 DEFLATE streams on one request goroutine.
	workers := 1
	if len(normalized) >= 64 {
		workers = runtime.GOMAXPROCS(0)
		if workers > 4 {
			workers = 4
		}
		if workers > len(normalized) {
			workers = len(normalized)
		}
	}
	if workers <= 1 {
		if err := compressPayloads(0, len(normalized)); err != nil {
			return err
		}
	} else {
		var (
			wg       sync.WaitGroup
			errMu    sync.Mutex
			firstErr error
		)
		chunk := (len(normalized) + workers - 1) / workers
		for w := 0; w < workers; w++ {
			start := w * chunk
			end := start + chunk
			if end > len(normalized) {
				end = len(normalized)
			}
			if start >= end {
				break
			}
			wg.Add(1)
			go func(start, end int) {
				defer wg.Done()
				if err := compressPayloads(start, end); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
				}
			}(start, end)
		}
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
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
		"payload_compact", "payload_encoding", "chain_seq", "prev_record_hash", "record_hash",
		"outbox_state", "batch_id", "source", "projection_version", "append_seq", "append_pos",
		"export_tracked",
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
				event.EventTime, event.RecordedAt, payloadCompacts[i], payloadEncodings[i],
				0, "", "", "PENDING", nullableText(event.BatchID), auditSource(event.Source),
				event.ProjectionVersion, appendSeq, int32(i), true,
			})
		}
		n, err := b.q.CopyFrom(ctx, pgx.Identifier{"audit_events"}, columns, pgx.CopyFromRows(rows))
		if err != nil {
			return legacyWriteError(appendAuditBatchError(err))
		}
		if n != int64(len(rows)) {
			return fmt.Errorf("append audit outbox: copied %d rows, want %d", n, len(rows))
		}
	}
	eventIDs := make([]string, len(normalized))
	for i := range normalized {
		eventIDs[i] = normalized[i].EventID
	}
	b.noteAuditWritten(eventIDs...)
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

// auditEventCoreColumns selects the persisted audit_events columns the
// exporter, linker and verifier need, qualified with the "e" alias. Hash
// columns are binary internally and encoded to hex strings at the repository
// boundary; payload columns decode either legacy JSONB or compact bytea.
const auditEventCoreColumns = `
	e.event_id, e.schema_version, e.request_id, e.event_type, e.event_time,
	e.recorded_at, e.payload, e.payload_compact, e.payload_encoding, e.chain_seq,
	e.prev_record_hash, e.record_hash,
	e.batch_id, e.source, e.projection_version`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAuditEventCore(row rowScanner) (audit.Event, error) {
	var (
		event         audit.Event
		batchID       *string
		legacyPayload []byte
		compact       []byte
		encoding      int16
	)
	if err := row.Scan(
		&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
		&event.EventTime, &event.RecordedAt, &legacyPayload, &compact, &encoding,
		&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash,
		&batchID, &event.Source, &event.ProjectionVersion,
	); err != nil {
		return audit.Event{}, err
	}
	payload, err := decodeCompactPayload(encoding, compact, legacyPayload)
	if err != nil {
		return audit.Event{}, err
	}
	event.Payload = payload
	if batchID != nil {
		event.BatchID = *batchID
	}
	return event, nil
}

func auditExportRangeDue(r *auditExportRange, now time.Time) bool {
	switch r.State {
	case "PENDING":
		return true
	case "FAILED":
		return r.NextAttemptAt == nil || !r.NextAttemptAt.After(now)
	default:
		return false
	}
}

// ClaimPendingAuditExport claims exactly one export unit: one complete device
// batch, or a contiguous run of CA-originated events. The unit is a contiguous
// chain range, which is what makes the resulting file a self-contained,
// verifiable chain segment; a batch is therefore never split by limit.
//
// Claims read audit_export_ranges and are serialized with the shared
// "audit_export" advisory lock so two workers cannot interleave inside one
// chain range and split a batch between them.
func (b *baseRepo) ClaimPendingAuditExport(ctx context.Context, now time.Time, limit int) (*domain.AuditExportClaim, error) {
	return b.claimPendingAuditExportAfter(ctx, now, limit, 0)
}

// ClaimPendingAuditExportAfter claims the next due unit after afterSeq. A
// monotonically advancing cursor avoids re-scanning already-published ranges on
// every claim during a large export.
func (b *baseRepo) ClaimPendingAuditExportAfter(ctx context.Context, now time.Time, limit int, afterSeq int64) (*domain.AuditExportClaim, error) {
	return b.claimPendingAuditExportAfter(ctx, now, limit, afterSeq)
}

func (b *baseRepo) claimPendingAuditExportAfter(ctx context.Context, now time.Time, limit int, afterSeq int64) (*domain.AuditExportClaim, error) {
	if limit <= 0 {
		limit = 1000
	}
	// Direct (non-transaction) claim calls wait on the pool before opening
	// their transaction so unlinked outbox rows cannot be skipped; waiting
	// while holding a transaction/connection could deadlock a maxConns=1 pool.
	if !b.inTx {
		if err := b.waitAuditChainLinked(ctx); err != nil {
			return nil, err
		}
		var claim *domain.AuditExportClaim
		err := b.withSelfTx(ctx, func(tx *baseRepo) error {
			found, err := tx.claimPendingAuditExportAfter(ctx, now, limit, afterSeq)
			if err != nil {
				return err
			}
			claim = found
			return nil
		})
		if err != nil {
			return nil, err
		}
		return claim, nil
	}
	if err := b.LockIdempotency(ctx, "audit_export", "claim"); err != nil {
		return nil, err
	}
	hasRanges, err := b.auditExportRangesTableExists(ctx)
	if err != nil {
		return nil, err
	}
	if !hasRanges {
		return b.claimPendingAuditExportAfterLegacy(ctx, now, limit, afterSeq)
	}
	if err := b.materializeLegacyAuditExportRanges(ctx); err != nil {
		return nil, err
	}
	r, err := b.firstDueAuditExportRange(ctx, now, afterSeq)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, nil
	}
	if r.StartSeq <= afterSeq && r.BatchID == nil {
		r, err = b.splitAuditExportRangeAt(ctx, r, afterSeq)
		if err != nil {
			return nil, err
		}
	}
	if r.BatchID != nil {
		return b.claimAuditExportBatch(ctx, *r.BatchID, now)
	}
	return b.claimAuditExportCA(ctx, r, now, limit)
}

// claimAuditExportBatch claims the due rows of one batch. A device batch is
// expected to be one contiguous chain range; it may have multiple range rows
// when a legacy/partial transition split it. The claim is only usable when
// every stored row of the batch is due and contiguous. Any published/waiting
// row or chain gap marks the claim with a Problem instead of exporting a
// partial batch.
func (b *baseRepo) claimAuditExportBatch(ctx context.Context, batchID string, now time.Time) (*domain.AuditExportClaim, error) {
	rangeRows, err := b.q.Query(ctx, `
		SELECT `+selectAuditExportRangeColumns+`
		FROM audit_export_ranges
		WHERE batch_id = $1::uuid
		ORDER BY start_seq
		FOR UPDATE`, batchID)
	if err != nil {
		return nil, fmt.Errorf("claim audit batch %s ranges: %w", batchID, err)
	}
	var ranges []*auditExportRange
	for rangeRows.Next() {
		r, err := scanAuditExportRange(rangeRows)
		if err != nil {
			rangeRows.Close()
			return nil, fmt.Errorf("scan audit batch %s range: %w", batchID, err)
		}
		ranges = append(ranges, r)
	}
	if err := rangeRows.Err(); err != nil {
		rangeRows.Close()
		return nil, fmt.Errorf("claim audit batch %s ranges: %w", batchID, err)
	}
	rangeRows.Close()
	if len(ranges) == 0 {
		return nil, fmt.Errorf("audit batch %s has no export range", batchID)
	}
	minSeq := ranges[0].StartSeq
	maxSeq := ranges[len(ranges)-1].EndSeq

	rows, err := b.q.Query(ctx, `
		SELECT `+auditEventCoreColumns+`
		FROM audit_events e
		WHERE e.chain_seq >= $1 AND e.chain_seq <= $2
		ORDER BY e.chain_seq
		FOR UPDATE OF e`, minSeq, maxSeq)
	if err != nil {
		return nil, fmt.Errorf("claim audit batch %s: %w", batchID, err)
	}
	defer rows.Close()

	var (
		events      []audit.Event
		notDue      bool
		nonContig   bool
		expectedSeq int64
		rangeIndex  int
	)
	for rows.Next() {
		event, err := scanAuditEventCore(rows)
		if err != nil {
			return nil, fmt.Errorf("scan audit batch %s: %w", batchID, err)
		}
		if event.BatchID == "" || !audit.SameUUIDValue(event.BatchID, batchID) {
			// Another batch/event sits inside the batch range: the batch is not
			// a contiguous chain segment.
			nonContig = true
			continue
		}
		if expectedSeq != 0 && event.ChainSeq != expectedSeq+1 {
			nonContig = true
		}
		expectedSeq = event.ChainSeq
		for rangeIndex < len(ranges) && ranges[rangeIndex].EndSeq < event.ChainSeq {
			rangeIndex++
		}
		if rangeIndex >= len(ranges) ||
			event.ChainSeq < ranges[rangeIndex].StartSeq ||
			event.ChainSeq > ranges[rangeIndex].EndSeq {
			nonContig = true
			notDue = true
			continue
		}
		if !auditExportRangeDue(ranges[rangeIndex], now) {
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

// claimAuditExportCA claims the contiguous range of a due CA-originated unit,
// splitting it at limit so one claim stays bounded. A range never mixes device
// batch and CA rows.
func (b *baseRepo) claimAuditExportCA(ctx context.Context, r *auditExportRange, now time.Time, limit int) (*domain.AuditExportClaim, error) {
	claimed, _, err := b.trimAuditExportRangeToLimit(ctx, r, limit)
	if err != nil {
		return nil, err
	}
	rows, err := b.q.Query(ctx, `
		SELECT `+auditEventCoreColumns+`
		FROM audit_events e
		WHERE e.chain_seq >= $1 AND e.chain_seq <= $2
		ORDER BY e.chain_seq
		FOR UPDATE OF e`, claimed.StartSeq, claimed.EndSeq)
	if err != nil {
		return nil, fmt.Errorf("claim CA audit exports: %w", err)
	}
	defer rows.Close()

	events := make([]audit.Event, 0, claimed.EndSeq-claimed.StartSeq+1)
	expected := claimed.StartSeq
	for rows.Next() {
		event, err := scanAuditEventCore(rows)
		if err != nil {
			return nil, fmt.Errorf("scan CA audit export: %w", err)
		}
		if event.ChainSeq != expected || event.BatchID != "" {
			return nil, fmt.Errorf("CA audit export range %d..%d is not contiguous CA events at chain_seq %d",
				claimed.StartSeq, claimed.EndSeq, event.ChainSeq)
		}
		expected++
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("claim CA audit exports: %w", err)
	}
	if expected != claimed.EndSeq+1 {
		return nil, fmt.Errorf("CA audit export range %d..%d has %d events",
			claimed.StartSeq, claimed.EndSeq, len(events))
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
	err := b.withSelfTx(ctx, func(tx *baseRepo) error {
		hasRanges, err := tx.auditExportRangesTableExists(ctx)
		if err != nil {
			return err
		}
		if !hasRanges {
			return tx.markAuditExportPublishedLegacy(ctx, eventIDs, at)
		}
		if err := tx.LockIdempotency(ctx, "audit_export", "claim"); err != nil {
			return err
		}
		return tx.transitionAuditExportEvents(ctx, eventIDs, true, at, time.Time{}, "")
	})
	if err != nil {
		return fmt.Errorf("mark audit export published: %w", err)
	}
	return nil
}

func (b *baseRepo) MarkAuditExportFailed(ctx context.Context, eventIDs []string, at, nextAttempt time.Time, reason string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	reason = truncateLastError(reason)
	// at names the attempt boundary for callers and logs; the only durable
	// bookkeeping is the attempt count and the next retry time.
	_ = at
	err := b.withSelfTx(ctx, func(tx *baseRepo) error {
		hasRanges, err := tx.auditExportRangesTableExists(ctx)
		if err != nil {
			return err
		}
		if !hasRanges {
			return tx.markAuditExportFailedLegacy(ctx, eventIDs, at, nextAttempt, reason)
		}
		if err := tx.LockIdempotency(ctx, "audit_export", "claim"); err != nil {
			return err
		}
		return tx.transitionAuditExportEvents(ctx, eventIDs, false, at, nextAttempt, reason)
	})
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
// Only a contiguous prefix of PUBLISHED export ranges older than the cutoff is
// removed. A PENDING/FAILED range, a range inside the retention window, or a
// gap in chain_seq stops the purge at that row; rows after the hole are never
// deleted. That keeps the surviving chain contiguous from its new anchor. The
// tail anchor (last_seq/last_hash) is never reset, so a deleted tail remains
// detectable.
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
	hasRanges, err := b.auditExportRangesTableExists(ctx)
	if err != nil {
		return 0, err
	}
	if !hasRanges {
		return b.purgeAuditPrefixLegacy(ctx, publishedBefore, limit)
	}
	if err := b.materializeLegacyAuditExportRanges(ctx); err != nil {
		return 0, err
	}

	// Walk contiguous PUBLISHED ranges from the anchor and stop at the first
	// non-PUBLISHED range, a row still inside retention, a gap, or limit.
	remaining := limit
	expected := anchor.StartSeq
	deletedUpTo := int64(0)
	removed := 0
	for remaining > 0 {
		r, err := scanAuditExportRange(b.q.QueryRow(ctx, `
			SELECT `+selectAuditExportRangeColumns+`
			FROM audit_export_ranges
			WHERE start_seq = $1
			FOR UPDATE`, expected))
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("read audit purge range at chain_seq %d: %w", expected, err)
		}
		if r.State != "PUBLISHED" || r.PublishedAt == nil || !r.PublishedAt.Before(publishedBefore) {
			break
		}
		take := r.EndSeq - r.StartSeq + 1
		if take > int64(remaining) {
			take = int64(remaining)
		}
		deletedUpTo = expected + take - 1
		removed += int(take)
		remaining -= int(take)
		expected = deletedUpTo + 1
	}
	if removed == 0 {
		return 0, nil
	}

	// Read the rows that are about to disappear, in chain order, so their dedup
	// identity can be written as a tombstone in the same transaction.
	rows, err := b.q.Query(ctx, `
		SELECT e.event_id, e.batch_id::text, e.payload, e.payload_compact, e.payload_encoding,
		       b.device_uuid::text
		FROM audit_events e
		LEFT JOIN audit_batches b ON b.batch_id = e.batch_id
		WHERE e.chain_seq >= $1 AND e.chain_seq <= $2
		ORDER BY e.chain_seq
		LIMIT $3`, anchor.StartSeq, deletedUpTo, limit)
	if err != nil {
		return 0, fmt.Errorf("read audit events to purge: %w", err)
	}
	type purgeCandidate struct {
		eventID      string
		batchID      *string
		deviceUUID   *string
		legacy       []byte
		compact      []byte
		encoding     int16
		payloadCache []byte
	}
	candidates := make([]purgeCandidate, 0, limit)
	for rows.Next() {
		var candidate purgeCandidate
		if err := rows.Scan(&candidate.eventID, &candidate.batchID, &candidate.legacy,
			&candidate.compact, &candidate.encoding, &candidate.deviceUUID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan audit event to purge: %w", err)
		}
		candidate.payloadCache, err = decodeCompactPayload(candidate.encoding, candidate.compact, candidate.legacy)
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("decode audit event %s to purge: %w", candidate.eventID, err)
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("read audit events to purge: %w", err)
	}
	rows.Close()

	if len(candidates) != removed {
		return 0, fmt.Errorf("audit purge range %d..%d expected %d events, found %d",
			anchor.StartSeq, deletedUpTo, removed, len(candidates))
	}
	ids := make([]string, 0, len(candidates))
	batchSet := make(map[string]struct{})
	for _, candidate := range candidates {
		contentHash, err := audit.PayloadContentHash(candidate.payloadCache)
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
		if candidate.batchID != nil {
			batchSet[*candidate.batchID] = struct{}{}
		}
	}

	// Delete exactly the rows whose tombstones were written. Computing the hash
	// in Go (rather than pgcrypto over jsonb) keeps the dedup identity equal to
	// the one AppendAudit/EventPayloadEqual use.
	tag, err := b.q.Exec(ctx, `
		DELETE FROM audit_events
		WHERE event_id = ANY($1::uuid[])
		  AND chain_seq >= $2 AND chain_seq <= $3`,
		ids, anchor.StartSeq, deletedUpTo)
	if err != nil {
		return 0, fmt.Errorf("purge published audit events: %w", err)
	}
	if int(tag.RowsAffected()) != len(ids) {
		return 0, fmt.Errorf("purge published audit events deleted %d rows, want %d",
			tag.RowsAffected(), len(ids))
	}

	// Remove the deleted prefix from the range ledger. The straddling range is
	// trimmed to start just after deletedUpTo so ranges stay a partition of the
	// surviving chain.
	var straddle *auditExportRange
	straddle, err = scanAuditExportRange(b.q.QueryRow(ctx, `
		SELECT `+selectAuditExportRangeColumns+`
		FROM audit_export_ranges
		WHERE start_seq <= $1 AND end_seq > $1
		ORDER BY start_seq
		LIMIT 1
		FOR UPDATE`, deletedUpTo))
	if errors.Is(err, pgx.ErrNoRows) {
		straddle = nil
	} else if err != nil {
		return 0, fmt.Errorf("read straddling audit export range: %w", err)
	}
	if _, err := b.q.Exec(ctx, `
		DELETE FROM audit_export_ranges WHERE end_seq <= $1`, deletedUpTo); err != nil {
		return 0, fmt.Errorf("delete purged audit export ranges: %w", err)
	}
	if straddle != nil {
		if _, err := b.q.Exec(ctx, `
			DELETE FROM audit_export_ranges WHERE start_seq = $1`, straddle.StartSeq); err != nil {
			return 0, fmt.Errorf("trim purged audit export range: %w", err)
		}
		if _, err := b.q.Exec(ctx, `
			INSERT INTO audit_export_ranges
				(start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			deletedUpTo+1, straddle.EndSeq, straddle.BatchID, straddle.State,
			straddle.PublishedAt, straddle.Attempts, straddle.NextAttemptAt, straddle.LastError); err != nil {
			return 0, fmt.Errorf("trim purged audit export range remainder: %w", err)
		}
	}

	// A batch provenance row is only dropped when no remaining range references
	// it and its events' tombstones are written; otherwise a device retry could
	// no longer be attributed and the canonical bytes would be lost from the hot
	// path. Checking audit_export_ranges avoids a full audit_events scan now
	// that audit_events_batch_idx is gone.
	if len(batchSet) > 0 {
		batchIDs := make([]string, 0, len(batchSet))
		for id := range batchSet {
			batchIDs = append(batchIDs, id)
		}
		if _, err := b.q.Exec(ctx, `
			DELETE FROM audit_batches b
			WHERE b.batch_id = ANY($1::uuid[])
			  AND NOT EXISTS (SELECT 1 FROM audit_export_ranges r WHERE r.batch_id = b.batch_id)
			  AND EXISTS (SELECT 1 FROM audit_event_tombstones t WHERE t.batch_id = b.batch_id)`,
			batchIDs); err != nil {
			return 0, fmt.Errorf("delete purged audit batches: %w", err)
		}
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
