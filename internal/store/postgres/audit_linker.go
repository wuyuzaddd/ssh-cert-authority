package postgres

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

const (
	defaultAuditLinkWindow = 5 * time.Millisecond
	auditLinkTargetBatch   = 300
	auditLinkMaxRows       = 1000
)

// auditChainLinker batches outbox rows committed by concurrent transactions
// into one serialized audit_chain extension. Each caller waits until its rows
// are linked, so after WithTx returns the row is indistinguishable from the old
// synchronous append path, while the chain-head row lock is held only for the
// batched UPDATE + head advance + commit instead of once per request commit.
type auditChainLinker struct {
	store  *Store
	window time.Duration

	mu      sync.Mutex
	cond    *sync.Cond
	waiters []linkWaiter
	running bool
}

type linkWaiter struct {
	ids  []string
	done chan error
}

func newAuditChainLinker(store *Store, window time.Duration) *auditChainLinker {
	linker := &auditChainLinker{store: store, window: window}
	linker.cond = sync.NewCond(&linker.mu)
	return linker
}

func (l *auditChainLinker) close() {
	l.mu.Lock()
	for l.running {
		l.cond.Wait()
	}
	l.mu.Unlock()
}

// Link queues the event IDs for chain assignment and waits until the linker has
// committed them (or the caller context is canceled).
func (l *auditChainLinker) Link(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	done := make(chan error, 1)
	l.mu.Lock()
	l.waiters = append(l.waiters, linkWaiter{ids: ids, done: done})
	if !l.running {
		l.running = true
		go l.run()
	}
	l.mu.Unlock()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *auditChainLinker) run() {
	for {
		l.mu.Lock()
		if len(l.waiters) == 0 {
			l.running = false
			l.cond.Broadcast()
			l.mu.Unlock()
			return
		}
		total := 0
		for _, waiter := range l.waiters {
			total += len(waiter.ids)
		}
		l.mu.Unlock()

		// A large batch (for example a 500-event device upload) links at once;
		// small CA events coalesce briefly so concurrent requests share one
		// serialized chain transaction.
		if total < auditLinkTargetBatch {
			time.Sleep(l.window)
		}

		l.mu.Lock()
		batch := l.waiters
		l.waiters = nil
		l.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		linked, err := l.store.linkUnlinkedAuditBatch(ctx)
		cancel()

		l.mu.Lock()
		all := append(batch, l.waiters...)
		l.waiters = nil
		remaining := make([]linkWaiter, 0, len(all))
		for _, waiter := range all {
			if err != nil {
				waiter.done <- err
				continue
			}
			if err == nil && (len(linked) == 0 || containsAll(linked, waiter.ids)) {
				waiter.done <- nil
				continue
			}
			remaining = append(remaining, waiter)
		}
		l.waiters = remaining
		l.mu.Unlock()

		if err != nil && len(remaining) > 0 {
			select {
			case <-time.After(l.window):
			}
		}
	}
}

func containsAll(linked map[string]struct{}, ids []string) bool {
	for _, id := range ids {
		if _, ok := linked[id]; !ok {
			return false
		}
	}
	return true
}

func (s *Store) linkUnlinkedAuditBatch(ctx context.Context) (map[string]struct{}, error) {
	hasAppendSeq, err := s.auditAppendSeqColumn(ctx)
	if err != nil {
		return nil, err
	}
	if !hasAppendSeq {
		return map[string]struct{}{}, nil
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return nil, wrapStorageError(err)
		}
		// The linked chain fields are derived from audit_events outbox rows
		// that the caller already committed with synchronous_commit=on. If a
		// crash loses this asynchronous commit, the rows remain chain_seq=0
		// and migration/startup BackfillAuditChain deterministically re-links
		// them in append_seq order before verification.
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = off`); err != nil {
			_ = tx.Rollback(ctx)
			return nil, wrapStorageError(err)
		}
		b := &baseRepo{q: unavailableQuerier{q: tx}, inTx: true}
		// Fetch and project the pending rows before taking the chain-head row
		// lock. The lock is then held only for the final hash splice and UPDATE.
		pending, err := fetchUnlinkedAuditRows(ctx, b, auditLinkMaxRows, false)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, err
		}
		if len(pending) == 0 {
			_ = tx.Rollback(ctx)
			return map[string]struct{}{}, nil
		}
		lastSeq, lastHash, err := b.lockAuditChainHead(ctx)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, err
		}
		ids := make([]string, len(pending))
		seqs := make([]int64, len(pending))
		prevs := make([]string, len(pending))
		hashes := make([]string, len(pending))
		linked := make(map[string]struct{}, len(pending))
		for i := range pending {
			recordHash, err := pending[i].prepared.RecordHash(lastHash)
			if err != nil {
				_ = tx.Rollback(ctx)
				return nil, err
			}
			lastSeq++
			ids[i] = pending[i].eventID
			seqs[i] = lastSeq
			prevs[i] = lastHash
			hashes[i] = recordHash
			linked[pending[i].eventID] = struct{}{}
			lastHash = recordHash
		}
		var updatedCount, headCount int64
		if err := b.q.QueryRow(ctx, `
			WITH updated AS (
				UPDATE audit_events AS e
				SET chain_seq = v.seq, prev_record_hash = v.prev, record_hash = v.hash
				FROM unnest($1::text[], $2::bigint[], $3::text[], $4::text[])
				     AS v(event_id, seq, prev, hash)
				WHERE e.event_id = v.event_id::uuid AND e.chain_seq = 0
				RETURNING 1
			), head AS (
				UPDATE audit_chain SET last_seq = $5, last_hash = $6, updated_at = now()
				WHERE id = 1
				RETURNING 1
			)
			SELECT (SELECT count(*) FROM updated), (SELECT count(*) FROM head)`,
			ids, seqs, prevs, hashes, lastSeq, lastHash).Scan(&updatedCount, &headCount); err != nil {
			_ = tx.Rollback(ctx)
			return nil, fmt.Errorf("link audit events: %w", err)
		}
		if updatedCount != int64(len(pending)) || headCount != 1 {
			// Another process linked some of the rows between our snapshot and
			// the head lock; retry from a fresh snapshot.
			_ = tx.Rollback(ctx)
			lastErr = fmt.Errorf("link audit events: updated %d rows and %d chain heads, want %d/1",
				updatedCount, headCount, len(pending))
			continue
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, wrapStorageError(err)
		}
		return linked, nil
	}
	return nil, lastErr
}

type pendingAuditLink struct {
	eventID  string
	prepared *audit.PreparedEvent
}

// fetchUnlinkedAuditRows reads and prepares unlinked outbox rows in chain
// insertion order. Callers use lockRows=false for the linker (the UPDATE is
// guarded by chain_seq=0) and a fresh synchronous path for backfill.
func fetchUnlinkedAuditRows(ctx context.Context, b *baseRepo, limit int, lockRows bool) ([]pendingAuditLink, error) {
	if limit <= 0 {
		limit = auditLinkMaxRows
	}
	lockClause := ""
	if lockRows {
		lockClause = " FOR UPDATE"
	}
	rows, err := b.q.Query(ctx, `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, batch_id, source, projection_version
		FROM audit_events
		WHERE chain_seq = 0
		ORDER BY append_seq, append_pos, event_id
		LIMIT $1`+lockClause, limit)
	if err != nil {
		return nil, fmt.Errorf("read unlinked audit events: %w", err)
	}
	defer rows.Close()
	pending := make([]pendingAuditLink, 0, limit)
	for rows.Next() {
		var (
			event   audit.Event
			payload []byte
			batchID *string
		)
		if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
			&event.EventTime, &event.RecordedAt, &payload, &batchID, &event.Source,
			&event.ProjectionVersion); err != nil {
			return nil, fmt.Errorf("scan unlinked audit event: %w", err)
		}
		event.Payload = payload
		if batchID != nil {
			event.BatchID = *batchID
		}
		prepared, err := audit.PrepareEvent(event)
		if err != nil {
			return nil, err
		}
		pending = append(pending, pendingAuditLink{eventID: event.EventID, prepared: prepared})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read unlinked audit events: %w", err)
	}
	return pending, nil
}

// linkUnlinkedRowsTx links up to limit pending outbox rows in insertion order
// while the caller holds the audit_chain head lock. When advanceHead is true it
// also advances the audit_chain row in the same statement.
func linkUnlinkedRowsTx(ctx context.Context, b *baseRepo, lastSeq int64, lastHash string, limit int, hasAppendSeq, advanceHead bool) (map[string]struct{}, int64, string, error) {
	if !hasAppendSeq {
		// Pre-0019 schemas have no deferred-link representation and every
		// legacy row already carries a positive chain_seq.
		return map[string]struct{}{}, lastSeq, lastHash, nil
	}
	if limit <= 0 {
		limit = auditLinkMaxRows
	}
	rows, err := b.q.Query(ctx, `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, batch_id, source, projection_version
		FROM audit_events
		WHERE chain_seq = 0
		ORDER BY append_seq, append_pos, event_id
		LIMIT $1
		FOR UPDATE`, limit)
	if err != nil {
		return nil, lastSeq, lastHash, fmt.Errorf("read unlinked audit events: %w", err)
	}
	type pendingRow struct {
		event audit.Event
		seq   int64
		prev  string
		hash  string
	}
	pending := make([]pendingRow, 0, limit)
	for rows.Next() {
		var (
			event   audit.Event
			payload []byte
			batchID *string
		)
		if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
			&event.EventTime, &event.RecordedAt, &payload, &batchID, &event.Source,
			&event.ProjectionVersion); err != nil {
			rows.Close()
			return nil, lastSeq, lastHash, fmt.Errorf("scan unlinked audit event: %w", err)
		}
		event.Payload = payload
		if batchID != nil {
			event.BatchID = *batchID
		}
		prepared, err := audit.PrepareEvent(event)
		if err != nil {
			rows.Close()
			return nil, lastSeq, lastHash, err
		}
		recordHash, err := prepared.RecordHash(lastHash)
		if err != nil {
			rows.Close()
			return nil, lastSeq, lastHash, err
		}
		lastSeq++
		pending = append(pending, pendingRow{event: event, seq: lastSeq, prev: lastHash, hash: recordHash})
		lastHash = recordHash
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, lastSeq, lastHash, fmt.Errorf("read unlinked audit events: %w", err)
	}
	rows.Close()
	if len(pending) == 0 {
		return map[string]struct{}{}, lastSeq, lastHash, nil
	}

	ids := make([]string, len(pending))
	seqs := make([]int64, len(pending))
	prevs := make([]string, len(pending))
	hashes := make([]string, len(pending))
	linked := make(map[string]struct{}, len(pending))
	for i, row := range pending {
		ids[i] = row.event.EventID
		seqs[i] = row.seq
		prevs[i] = row.prev
		hashes[i] = row.hash
		linked[row.event.EventID] = struct{}{}
	}
	if advanceHead {
		var updatedCount, headCount int64
		if err := b.q.QueryRow(ctx, `
			WITH updated AS (
				UPDATE audit_events AS e
				SET chain_seq = v.seq, prev_record_hash = v.prev, record_hash = v.hash
				FROM unnest($1::text[], $2::bigint[], $3::text[], $4::text[])
				     AS v(event_id, seq, prev, hash)
				WHERE e.event_id = v.event_id::uuid AND e.chain_seq = 0
				RETURNING 1
			), head AS (
				UPDATE audit_chain SET last_seq = $5, last_hash = $6, updated_at = now()
				WHERE id = 1
				RETURNING 1
			)
			SELECT (SELECT count(*) FROM updated), (SELECT count(*) FROM head)`,
			ids, seqs, prevs, hashes, lastSeq, lastHash).Scan(&updatedCount, &headCount); err != nil {
			return nil, lastSeq, lastHash, fmt.Errorf("link audit events: %w", err)
		}
		if updatedCount != int64(len(pending)) || headCount != 1 {
			return nil, lastSeq, lastHash, fmt.Errorf("link audit events: updated %d rows and %d chain heads, want %d/1",
				updatedCount, headCount, len(pending))
		}
		return linked, lastSeq, lastHash, nil
	}
	tag, err := b.q.Exec(ctx, `
		UPDATE audit_events AS e
		SET chain_seq = v.seq, prev_record_hash = v.prev, record_hash = v.hash
		FROM unnest($1::text[], $2::bigint[], $3::text[], $4::text[])
		     AS v(event_id, seq, prev, hash)
		WHERE e.event_id = v.event_id::uuid AND e.chain_seq = 0`,
		ids, seqs, prevs, hashes)
	if err != nil {
		return nil, lastSeq, lastHash, fmt.Errorf("link audit events: %w", err)
	}
	if int(tag.RowsAffected()) != len(pending) {
		return nil, lastSeq, lastHash, fmt.Errorf("link audit events: updated %d rows, want %d", tag.RowsAffected(), len(pending))
	}
	return linked, lastSeq, lastHash, nil
}
