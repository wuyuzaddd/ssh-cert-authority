package postgres

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

const (
	defaultAuditLinkWindow        = 250 * time.Millisecond
	defaultAuditLinkSweepInterval = time.Second
	auditLinkMaxRows              = 1000
	auditLinkRetryMin             = 5 * time.Millisecond
	auditLinkRetryMax             = 500 * time.Millisecond
)

// auditChainLinker is the single background writer that assigns derived chain
// fields (chain_seq, prev_record_hash, record_hash) and advances the
// audit_chain head. Business transactions commit their durable outbox rows
// without holding the audit_chain row lock or waiting for link completion; they
// only notify this worker after commit. The worker batches committed rows in
// deterministic (append_seq, append_pos, event_id) order, computes hashes
// before taking the chain-head row lock, and verifies the head was unchanged
// before extending it. Transient failures retry with bounded backoff; the
// durable unlinked rows remain available to export/purge waiters and startup
// BackfillAuditChain recovery.
type auditChainLinker struct {
	store         *Store
	window        time.Duration
	sweepInterval time.Duration
	linkBatch     func(context.Context) (map[string]struct{}, error)
	ctx           context.Context
	cancel        context.CancelFunc

	notifyCh  chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	// boundedBatches is true for the Store-backed linker: linkBatch records
	// whether the last bounded fetch left more pending rows so drain stops
	// without issuing an empty scan over already-linked history.
	boundedBatches bool
	morePending    atomic.Bool
	// forceFull makes drain passes use the full ordered pending-row fetch. It
	// is set for startup/periodic sweeps, after any link failure, and on a hint
	// prefix conflict so hints can never reorder around or starve older visible
	// rows. It is cleared only after a drain completes without error.
	forceFull atomic.Bool
	// hintMu/hintGroups queue exact committed event IDs from normal writes so
	// the linker fetches them by primary key instead of rescanning the partial
	// unlinked index across already-linked history. Groups stay whole for
	// requeue-on-failure; every hinted fetch still verifies against the database
	// that these rows form the complete oldest visible append_seq prefix. The
	// periodic sweep remains the recovery path for direct/unnotified/legacy rows.
	hintMu     sync.Mutex
	hintGroups [][]string
	// hintsEnabled is false for OpenWithoutBackgroundLinker handles: they never
	// start a writer and must not accumulate unprocessed hints. Notifications on
	// such handles are inert; waits only poll the database for linkage performed
	// by the CA service linker/periodic sweep.
	hintsEnabled bool
}

func newAuditChainLinker(store *Store, window time.Duration) *auditChainLinker {
	ctx, cancel := context.WithCancel(context.Background())
	linker := &auditChainLinker{
		store:         store,
		window:        window,
		sweepInterval: defaultAuditLinkSweepInterval,
		ctx:           ctx,
		cancel:        cancel,
		notifyCh:      make(chan struct{}, 1),
		hintsEnabled:  true,
	}
	linker.linkBatch = func(ctx context.Context) (map[string]struct{}, error) {
		if store == nil {
			return map[string]struct{}{}, nil
		}
		if linker.forceFull.Load() {
			linked, more, _, err := store.linkUnlinkedAuditBatchStatus(ctx)
			if err != nil {
				return nil, err
			}
			linker.dropLinkedHintGroups(linked)
			linker.morePending.Store(more)
			return linked, nil
		}
		groups, ids, hintsMore := linker.takeHintGroups(auditLinkMaxRows)
		if len(ids) > 0 {
			linked, _, conflict, err := store.linkUnlinkedAuditBatchForIDs(ctx, ids)
			if err != nil {
				// Keep the groups for a later attempt, but do not let hints
				// bypass whatever older rows may now be visible: force the full
				// ordered drain on the next pass.
				linker.requeueHintGroups(groups)
				linker.forceFull.Store(true)
				return nil, err
			}
			if conflict {
				// Older or interleaved visible pending rows exist. Requeue the
				// hints and route through the full ordered fetch immediately;
				// forceFull keeps subsequent drain iterations on that path.
				linker.requeueHintGroups(groups)
				linker.forceFull.Store(true)
				linked, more, _, err := store.linkUnlinkedAuditBatchStatus(ctx)
				if err != nil {
					return nil, err
				}
				linker.dropLinkedHintGroups(linked)
				linker.morePending.Store(more)
				return linked, nil
			}
			linker.dropLinkedHintGroups(linked)
			linker.morePending.Store(hintsMore)
			return linked, nil
		}
		linked, more, _, err := store.linkUnlinkedAuditBatchStatus(ctx)
		if err != nil {
			return nil, err
		}
		linker.dropLinkedHintGroups(linked)
		linker.morePending.Store(more)
		return linked, nil
	}
	linker.boundedBatches = store != nil
	return linker
}

func (l *auditChainLinker) start() {
	l.wg.Add(1)
	go l.run()
}

func (l *auditChainLinker) close() {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		l.cancel()
		l.wg.Wait()
	})
}

// Notify wakes the background linker after a durable commit. It never blocks
// the caller and never depends on the caller's request context.
func (l *auditChainLinker) Notify() {
	if l == nil || !l.hintsEnabled {
		return
	}
	// A plain notify has no exact IDs (for example a waiter observing direct
	// or unnotified pending rows); force the next pass through the full ordered
	// fetch so those rows cannot be starved by a continuous hint queue.
	l.forceFull.Store(true)
	l.wake()
}

func (l *auditChainLinker) wake() {
	select {
	case l.notifyCh <- struct{}{}:
	default:
	}
}

// NotifyIDs queues the event IDs of one committed audit-writing transaction
// and wakes the linker. Groups stay whole so a device batch is never split and
// can be requeued intact if the link attempt fails.
func (l *auditChainLinker) NotifyIDs(ids []string) {
	if l == nil || !l.hintsEnabled || len(ids) == 0 {
		return
	}
	l.hintMu.Lock()
	l.hintGroups = append(l.hintGroups, append([]string(nil), ids...))
	l.hintMu.Unlock()
	l.wake()
}

// takeHintGroups removes whole queued transaction groups up to limit rows and
// reports the removed groups, their flattened event IDs, and whether more
// hinted groups remain. The groups are returned so failures/prefix conflicts
// can requeue them without losing boundaries.
func (l *auditChainLinker) takeHintGroups(limit int) ([][]string, []string, bool) {
	if limit <= 0 {
		limit = auditLinkMaxRows
	}
	l.hintMu.Lock()
	defer l.hintMu.Unlock()
	if len(l.hintGroups) == 0 {
		return nil, nil, false
	}
	n := 0
	total := 0
	for n < len(l.hintGroups) {
		add := len(l.hintGroups[n])
		if n > 0 && total+add > limit {
			break
		}
		total += add
		n++
	}
	groups := make([][]string, n)
	ids := make([]string, 0, total)
	for i, group := range l.hintGroups[:n] {
		groups[i] = append([]string(nil), group...)
		ids = append(ids, group...)
	}
	l.hintGroups = append([][]string(nil), l.hintGroups[n:]...)
	return groups, ids, len(l.hintGroups) > 0
}

// requeueHintGroups restores failed/conflicting groups at the front of the
// queue so their commit order relative to newly arrived hints is preserved.
func (l *auditChainLinker) requeueHintGroups(groups [][]string) {
	if l == nil || len(groups) == 0 {
		return
	}
	l.hintMu.Lock()
	defer l.hintMu.Unlock()
	merged := make([][]string, 0, len(groups)+len(l.hintGroups))
	for _, group := range groups {
		merged = append(merged, append([]string(nil), group...))
	}
	for _, group := range l.hintGroups {
		merged = append(merged, append([]string(nil), group...))
	}
	l.hintGroups = merged
}

// dropLinkedHintGroups discards queued groups whose every event has already
// been linked (for example by a forced full sweep). Partially linked groups
// stay whole; the next hinted fetch simply reads the still-unlinked subset.
func (l *auditChainLinker) dropLinkedHintGroups(linked map[string]struct{}) {
	if l == nil || len(linked) == 0 {
		return
	}
	l.hintMu.Lock()
	defer l.hintMu.Unlock()
	kept := make([][]string, 0, len(l.hintGroups))
	for _, group := range l.hintGroups {
		allLinked := len(group) > 0
		for _, id := range group {
			if _, ok := linked[id]; !ok {
				allLinked = false
				break
			}
		}
		if !allLinked {
			kept = append(kept, group)
		}
	}
	l.hintGroups = kept
}

func (l *auditChainLinker) run() {
	defer l.wg.Done()
	sweepInterval := l.sweepInterval
	if sweepInterval <= 0 {
		sweepInterval = defaultAuditLinkSweepInterval
	}
	sweep := time.NewTicker(sweepInterval)
	defer sweep.Stop()
	// Startup recovers any rows left unlinked by a crash in deterministic
	// append_seq order rather than through hints.
	l.forceFull.Store(true)
	startup := true
	retry := time.Duration(0)
	for {
		if !startup {
			if retry > 0 {
				// Backoff is never shortened by notifications or periodic
				// sweeps. The timer itself re-runs drain, so notifications
				// arriving during backoff are not lost: the channel stays
				// buffered and is consumed after a successful cycle.
				timer := time.NewTimer(retry)
				select {
				case <-l.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			} else {
				select {
				case <-l.ctx.Done():
					return
				case <-l.notifyCh:
				case <-sweep.C:
					// Safety sweep recovers committed rows whose post-commit
					// notification was missed (for example an ambiguous commit
					// error after the server applied the transaction) and
					// prioritizes older pending rows even under continuous
					// notifications.
					l.forceFull.Store(true)
				}
			}
		}
		startup = false
		if l.ctx.Err() != nil {
			return
		}
		// Coalesce a short burst of concurrent commits into one chain extension
		// transaction. No caller waits for this window.
		if l.window > 0 && retry == 0 {
			timer := time.NewTimer(l.window)
			select {
			case <-l.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if err := l.drain(); err != nil {
			if l.ctx.Err() != nil {
				return
			}
			if retry == 0 {
				retry = auditLinkRetryMin
			} else {
				retry *= 2
				if retry > auditLinkRetryMax {
					retry = auditLinkRetryMax
				}
			}
			continue
		}
		retry = 0
	}
}

// drain links committed pending rows in bounded batches until none remain or
// an error occurs. A notification arriving while draining remains buffered and
// triggers another pass.
func (l *auditChainLinker) drain() error {
	for {
		if l.ctx.Err() != nil {
			return l.ctx.Err()
		}
		ctx, cancel := context.WithTimeout(l.ctx, 30*time.Second)
		linked, err := l.linkBatch(ctx)
		cancel()
		if err != nil {
			l.forceFull.Store(true)
			return err
		}
		if len(linked) == 0 {
			if l.boundedBatches && l.morePending.Load() {
				continue
			}
			l.forceFull.Store(false)
			return nil
		}
		if l.boundedBatches && !l.morePending.Load() {
			l.forceFull.Store(false)
			return nil
		}
	}
}

// readAuditChainHead reads the current head without taking the row lock so
// hashing can happen before the critical section. Migration 0011 seeds the row;
// the fallback only exists for legacy or test databases that removed it.
func readAuditChainHead(ctx context.Context, b *baseRepo) (int64, string, error) {
	var (
		lastSeq  int64
		lastHash string
	)
	err := b.q.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).
		Scan(&lastSeq, &lastHash)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, initErr := b.q.Exec(ctx, `
			INSERT INTO audit_chain (id, last_seq, last_hash)
			VALUES (1, 0, $1)
			ON CONFLICT (id) DO NOTHING`, audit.GenesisHash); initErr != nil {
			return 0, "", fmt.Errorf("initialize audit chain: %w", initErr)
		}
		err = b.q.QueryRow(ctx, `SELECT last_seq, last_hash FROM audit_chain WHERE id = 1`).
			Scan(&lastSeq, &lastHash)
	}
	if err != nil {
		return 0, "", fmt.Errorf("read audit chain head: %w", err)
	}
	return lastSeq, lastHash, nil
}

// linkUnlinkedAuditBatch links one bounded batch (up to auditLinkMaxRows) of
// committed outbox rows. Projection/JSON decoding and hash computation happen
// before taking the audit_chain head lock; the lock is taken only to verify the
// head seen during hashing is still current and apply the row/head update in
// one statement. Any concurrent linker/backfill head advance makes the
// optimistic attempt retry from a fresh snapshot.
func (s *Store) linkUnlinkedAuditBatch(ctx context.Context) (map[string]struct{}, error) {
	linked, _, _, err := s.linkUnlinkedAuditBatchStatus(ctx)
	return linked, err
}

// auditLinkFetchResult is the result of one pending-row fetch inside the link
// transaction. hintConflict means hinted rows are not the complete oldest
// visible append_seq prefix and the caller must use the full ordered fetch.
type auditLinkFetchResult struct {
	pending      []pendingAuditLink
	more         bool
	hintConflict bool
}

type auditLinkFetcher func(context.Context, *baseRepo, bool) (auditLinkFetchResult, error)

// linkUnlinkedAuditBatchStatus links one bounded batch from the periodic
// sweep/full fetch and reports whether more pending rows remain.
func (s *Store) linkUnlinkedAuditBatchStatus(ctx context.Context) (map[string]struct{}, bool, bool, error) {
	return s.linkUnlinkedAuditBatchWithFetcher(ctx,
		func(ctx context.Context, b *baseRepo, hasSchema0026 bool) (auditLinkFetchResult, error) {
			return fetchUnlinkedAuditRows(ctx, b, auditLinkMaxRows, hasSchema0026)
		})
}

// linkUnlinkedAuditBatchForIDs links the exact committed outbox rows notified
// by normal writes, avoiding a partial-index scan over linked history. The
// fetch verifies that the hinted rows are the complete oldest visible
// append_seq prefix; otherwise it reports hintConflict without writing.
func (s *Store) linkUnlinkedAuditBatchForIDs(ctx context.Context, eventIDs []string) (map[string]struct{}, bool, bool, error) {
	if len(eventIDs) == 0 {
		return map[string]struct{}{}, false, false, nil
	}
	return s.linkUnlinkedAuditBatchWithFetcher(ctx,
		func(ctx context.Context, b *baseRepo, hasSchema0026 bool) (auditLinkFetchResult, error) {
			return fetchUnlinkedAuditRowsByIDs(ctx, b, eventIDs, hasSchema0026)
		})
}

func (s *Store) linkUnlinkedAuditBatchWithFetcher(ctx context.Context,
	fetch auditLinkFetcher,
) (map[string]struct{}, bool, bool, error) {
	hasAppendSeq, err := s.auditAppendSeqColumn(ctx)
	if err != nil {
		return nil, false, false, err
	}
	if !hasAppendSeq {
		return map[string]struct{}{}, false, false, nil
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return nil, false, false, wrapStorageError(err)
		}
		// The link commit stays fully synchronous: never weaken
		// synchronous_commit/fsync/full_page_writes here. If a crash happens
		// before a row is linked, it remains chain_seq=0 and startup
		// BackfillAuditChain deterministically re-links it in append_seq order
		// before verification.
		b := &baseRepo{q: unavailableQuerier{q: tx}, inTx: true}
		hasSchema0026, err := b.auditSchemaHas0026(ctx)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, false, false, err
		}
		// Fetch and project pending rows, read the expected head and compute
		// hashes before taking the chain-head row lock. The lock is then held
		// only for the head verification, row/head UPDATE and commit.
		fetched, err := fetch(ctx, b, hasSchema0026)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, false, false, err
		}
		if fetched.hintConflict {
			_ = tx.Rollback(ctx)
			return map[string]struct{}{}, false, true, nil
		}
		pending, more := fetched.pending, fetched.more
		if len(pending) == 0 {
			_ = tx.Rollback(ctx)
			return map[string]struct{}{}, false, false, nil
		}
		headSeq, headHash, err := readAuditChainHead(ctx, b)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, false, false, err
		}
		lastSeq, lastHash := headSeq, headHash
		ids := make([]string, len(pending))
		seqs := make([]int64, len(pending))
		prevs := make([]string, len(pending))
		hashes := make([]string, len(pending))
		linked := make(map[string]struct{}, len(pending))
		for i := range pending {
			recordHash, err := pending[i].prepared.RecordHash(lastHash)
			if err != nil {
				_ = tx.Rollback(ctx)
				return nil, false, false, err
			}
			lastSeq++
			ids[i] = pending[i].eventID
			seqs[i] = lastSeq
			prevs[i] = lastHash
			hashes[i] = recordHash
			linked[pending[i].eventID] = struct{}{}
			lastHash = recordHash
		}

		lockedSeq, lockedHash, err := b.lockAuditChainHead(ctx)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, false, false, err
		}
		if lockedSeq != headSeq || lockedHash != headHash {
			// Another linker/backfill process advanced the head between our
			// optimistic read and the lock; retry with fresh rows/head.
			_ = tx.Rollback(ctx)
			lastErr = fmt.Errorf("link audit events: audit chain head moved from (%d,%s) to (%d,%s)",
				headSeq, headHash, lockedSeq, lockedHash)
			continue
		}

		exportTrackedSet := ""
		if hasSchema0026 {
			exportTrackedSet = ", export_tracked = true"
		}
		type linkedStateRow struct {
			outboxState   string
			publishedAt   *time.Time
			attempts      int32
			nextAttemptAt *time.Time
			lastError     string
		}
		var (
			linkedStates = make(map[string]linkedStateRow, len(pending))
			headCount    int64
		)
		// RETURNING the post-update legacy export columns preserves concurrent
		// direct-mark visibility while removing the second full SELECT of the
		// linked rows from every link transaction.
		resultRows, err := b.q.Query(ctx, `
			WITH updated AS (
				UPDATE audit_events AS e
				SET chain_seq = v.seq, prev_record_hash = v.prev,
				    record_hash = v.hash`+exportTrackedSet+`
				FROM unnest($1::text[], $2::bigint[], $3::text[], $4::text[])
				     AS v(event_id, seq, prev, hash)
				WHERE e.event_id = v.event_id::uuid AND e.chain_seq = 0
				RETURNING e.event_id::text, e.outbox_state, e.published_at,
				          e.worm_attempts, e.next_attempt_at, e.last_error
			), head AS (
				UPDATE audit_chain SET last_seq = $5, last_hash = $6, updated_at = now()
				WHERE id = 1
				RETURNING 1
			)
			SELECT u.event_id, u.outbox_state, u.published_at, u.worm_attempts,
			       u.next_attempt_at, u.last_error, (SELECT count(*) FROM head)
			FROM updated AS u`,
			ids, seqs, prevs, hashes, lastSeq, lastHash)
		if err != nil {
			_ = tx.Rollback(ctx)
			return nil, false, false, fmt.Errorf("link audit events: %w", err)
		}
		for resultRows.Next() {
			var (
				eventID string
				st      linkedStateRow
			)
			if err := resultRows.Scan(&eventID, &st.outboxState, &st.publishedAt,
				&st.attempts, &st.nextAttemptAt, &st.lastError, &headCount); err != nil {
				resultRows.Close()
				_ = tx.Rollback(ctx)
				return nil, false, false, fmt.Errorf("scan linked audit export state: %w", err)
			}
			linkedStates[eventID] = st
		}
		if err := resultRows.Err(); err != nil {
			resultRows.Close()
			_ = tx.Rollback(ctx)
			return nil, false, false, fmt.Errorf("link audit events: %w", err)
		}
		resultRows.Close()
		updatedCount := int64(len(linkedStates))
		if updatedCount != int64(len(pending)) || headCount != 1 {
			// A concurrent writer linked some of the rows between our snapshot
			// and update; retry from a fresh snapshot.
			_ = tx.Rollback(ctx)
			lastErr = fmt.Errorf("link audit events: updated %d rows and %d chain heads, want %d/1",
				updatedCount, headCount, len(pending))
			continue
		}
		if hasSchema0026 {
			linkedRows := make([]linkedAuditExportRow, len(pending))
			for i := range pending {
				st, ok := linkedStates[pending[i].eventID]
				if !ok {
					_ = tx.Rollback(ctx)
					return nil, false, false, fmt.Errorf("link audit events: missing post-update state for %s", pending[i].eventID)
				}
				linkedRows[i] = linkedAuditExportRow{
					Seq: seqs[i], BatchID: pending[i].batchID, State: st.outboxState,
					PublishedAt: st.publishedAt, Attempts: st.attempts,
					NextAttemptAt: st.nextAttemptAt, LastError: st.lastError,
				}
			}
			if err := recordAuditExportRangesTx(ctx, b, linkedRows); err != nil {
				_ = tx.Rollback(ctx)
				return nil, false, false, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, false, false, wrapStorageError(err)
		}
		return linked, more, false, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("link audit events: retry attempts exhausted")
	}
	return nil, false, false, lastErr
}

type pendingAuditLink struct {
	eventID       string
	batchID       string
	state         string
	publishedAt   *time.Time
	attempts      int32
	nextAttemptAt *time.Time
	lastError     string
	appendSeq     int64
	appendPos     int32
	prepared      *audit.PreparedEvent
}

// pendingAuditLinkSelectColumns returns the unlinked-row columns plus the
// append_seq/append_pos keys needed for whole-group bounded linking.
func pendingAuditLinkSelectColumns(hasSchema0026 bool) string {
	cols := `
		event_id, schema_version, request_id, event_type, event_time, recorded_at,
		payload, batch_id, source, projection_version,
		outbox_state, published_at, worm_attempts, next_attempt_at, last_error`
	if hasSchema0026 {
		cols = `
		event_id, schema_version, request_id, event_type, event_time, recorded_at,
		payload, payload_compact, payload_encoding, batch_id, source, projection_version,
		outbox_state, published_at, worm_attempts, next_attempt_at, last_error`
	}
	return cols + `, append_seq, append_pos`
}

// pendingAuditLinkFetchQuery returns the bounded unlinked-row fetch in
// ascending chain-link order, including append_seq/append_pos so the caller
// can stop at a complete append_seq group instead of splitting a device batch.
func pendingAuditLinkFetchQuery(hasSchema0026 bool) string {
	return `
		SELECT ` + pendingAuditLinkSelectColumns(hasSchema0026) + `
		FROM audit_events
		WHERE chain_seq = 0
		ORDER BY append_seq, append_pos, event_id
		LIMIT $1`
}

// pendingAuditLinkFetchByIDsQuery fetches notified committed event IDs. It
// deliberately omits the chain_seq predicate and orders by event_id so the
// planner uses the primary-key index rather than scanning dead entries in the
// partial unlinked index across linked history; the caller filters
// chain_seq=0 in Go and checks the deterministic append_seq prefix in SQL.
func pendingAuditLinkFetchByIDsQuery(hasSchema0026 bool) string {
	return `
		SELECT ` + pendingAuditLinkSelectColumns(hasSchema0026) + `, chain_seq
		FROM audit_events
		WHERE event_id = ANY($1::uuid[])
		ORDER BY event_id
		LIMIT $2`
}

// trimPendingAuditLinkGroup drops a trailing append_seq group that would be
// split by the bounded fetch limit. All rows sharing an append_seq (one device
// batch, or one transaction's events) are linked atomically in one chain
// extension so a batch can never be interleaved by a lower append_seq commit
// that becomes visible between link passes.
func trimPendingAuditLinkGroup(pending []pendingAuditLink, limit int) ([]pendingAuditLink, error) {
	if len(pending) <= limit {
		return pending, nil
	}
	lastIncludedSeq := pending[limit-1].appendSeq
	if pending[limit].appendSeq != lastIncludedSeq {
		return pending[:limit], nil
	}
	end := limit
	for end > 0 && pending[end-1].appendSeq == lastIncludedSeq {
		end--
	}
	if end == 0 {
		return nil, fmt.Errorf("pending audit append_seq group exceeds link batch limit %d", limit)
	}
	return pending[:end], nil
}

func scanPendingAuditLinks(rows pgx.Rows, hasSchema0026 bool, limit int) ([]pendingAuditLink, error) {
	pending := make([]pendingAuditLink, 0, limit)
	for rows.Next() {
		var (
			event         audit.Event
			payload       []byte
			batchID       *string
			publishedAt   *time.Time
			nextAttemptAt *time.Time
			attempts      int32
			lastError     string
			appendSeq     int64
			appendPos     int32
		)
		if hasSchema0026 {
			var (
				payloadCompact  []byte
				payloadEncoding int16
			)
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &payload, &payloadCompact, &payloadEncoding,
				&batchID, &event.Source, &event.ProjectionVersion,
				&event.OutboxState, &publishedAt, &attempts, &nextAttemptAt, &lastError,
				&appendSeq, &appendPos); err != nil {
				return nil, fmt.Errorf("scan unlinked audit event: %w", err)
			}
			decoded, err := decodeCompactPayload(payloadEncoding, payloadCompact, payload)
			if err != nil {
				return nil, err
			}
			event.Payload = decoded
		} else {
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &event.Payload, &batchID, &event.Source,
				&event.ProjectionVersion, &event.OutboxState, &publishedAt, &attempts,
				&nextAttemptAt, &lastError, &appendSeq, &appendPos); err != nil {
				return nil, fmt.Errorf("scan unlinked audit event: %w", err)
			}
		}
		if batchID != nil {
			event.BatchID = *batchID
		}
		prepared, err := audit.PrepareEventPreferred(event)
		if err != nil {
			return nil, err
		}
		event.PublishedAt = publishedAt
		event.WORMAttempts = int(attempts)
		event.NextAttemptAt = nextAttemptAt
		event.LastError = lastError
		pending = append(pending, pendingAuditLink{
			eventID: event.EventID, batchID: event.BatchID, state: event.OutboxState,
			publishedAt: publishedAt, attempts: attempts, nextAttemptAt: nextAttemptAt,
			lastError: lastError, appendSeq: appendSeq, appendPos: appendPos, prepared: prepared,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read unlinked audit events: %w", err)
	}
	return pending, nil
}

// fetchUnlinkedAuditRows reads and prepares unlinked outbox rows in chain
// insertion order for the periodic sweep/optimistic linker path. It returns
// whether more pending rows remained beyond the bounded batch.
func fetchUnlinkedAuditRows(ctx context.Context, b *baseRepo, limit int, hasSchema0026 bool) (auditLinkFetchResult, error) {
	if limit <= 0 {
		limit = auditLinkMaxRows
	}
	rows, err := b.q.Query(ctx, pendingAuditLinkFetchQuery(hasSchema0026), limit+1)
	if err != nil {
		return auditLinkFetchResult{}, fmt.Errorf("read unlinked audit events: %w", err)
	}
	defer rows.Close()
	pending, err := scanPendingAuditLinks(rows, hasSchema0026, limit+1)
	if err != nil {
		return auditLinkFetchResult{}, err
	}
	more := len(pending) > limit
	trimmed, err := trimPendingAuditLinkGroup(pending, limit)
	if err != nil {
		return auditLinkFetchResult{}, err
	}
	return auditLinkFetchResult{pending: trimmed, more: more}, nil
}

// scanNotifiedPendingAuditLinks scans the primary-key hinted query (which
// includes chain_seq as its last column), skips rows already linked, and
// prepares the remaining pending rows.
func scanNotifiedPendingAuditLinks(rows pgx.Rows, hasSchema0026 bool, limit int) ([]pendingAuditLink, error) {
	pending := make([]pendingAuditLink, 0, limit)
	for rows.Next() {
		var (
			event         audit.Event
			payload       []byte
			batchID       *string
			publishedAt   *time.Time
			nextAttemptAt *time.Time
			attempts      int32
			lastError     string
			appendSeq     int64
			appendPos     int32
			chainSeq      int64
		)
		if hasSchema0026 {
			var (
				payloadCompact  []byte
				payloadEncoding int16
			)
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &payload, &payloadCompact, &payloadEncoding,
				&batchID, &event.Source, &event.ProjectionVersion,
				&event.OutboxState, &publishedAt, &attempts, &nextAttemptAt, &lastError,
				&appendSeq, &appendPos, &chainSeq); err != nil {
				return nil, fmt.Errorf("scan notified audit event: %w", err)
			}
			decoded, err := decodeCompactPayload(payloadEncoding, payloadCompact, payload)
			if err != nil {
				return nil, err
			}
			event.Payload = decoded
		} else {
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &event.Payload, &batchID, &event.Source,
				&event.ProjectionVersion, &event.OutboxState, &publishedAt, &attempts,
				&nextAttemptAt, &lastError, &appendSeq, &appendPos, &chainSeq); err != nil {
				return nil, fmt.Errorf("scan notified audit event: %w", err)
			}
		}
		if chainSeq != 0 {
			continue
		}
		if batchID != nil {
			event.BatchID = *batchID
		}
		prepared, err := audit.PrepareEventPreferred(event)
		if err != nil {
			return nil, err
		}
		event.PublishedAt = publishedAt
		event.WORMAttempts = int(attempts)
		event.NextAttemptAt = nextAttemptAt
		event.LastError = lastError
		pending = append(pending, pendingAuditLink{
			eventID: event.EventID, batchID: event.BatchID, state: event.OutboxState,
			publishedAt: publishedAt, attempts: attempts, nextAttemptAt: nextAttemptAt,
			lastError: lastError, appendSeq: appendSeq, appendPos: appendPos, prepared: prepared,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read notified audit events: %w", err)
	}
	return pending, nil
}

// fetchUnlinkedAuditRowsByIDs reads notified committed rows by primary key and
// verifies that they are the complete oldest visible append_seq prefix before
// returning them in deterministic (append_seq, append_pos, event_id) order.
// This prevents hinted notification order/late notifications from linking a
// newer event before any older visible pending row.
func fetchUnlinkedAuditRowsByIDs(ctx context.Context, b *baseRepo, eventIDs []string, hasSchema0026 bool) (auditLinkFetchResult, error) {
	if len(eventIDs) == 0 {
		return auditLinkFetchResult{}, nil
	}
	rows, err := b.q.Query(ctx, pendingAuditLinkFetchByIDsQuery(hasSchema0026), eventIDs, len(eventIDs))
	if err != nil {
		return auditLinkFetchResult{}, fmt.Errorf("read notified unlinked audit events: %w", err)
	}
	defer rows.Close()
	pending, err := scanNotifiedPendingAuditLinks(rows, hasSchema0026, len(eventIDs))
	if err != nil {
		return auditLinkFetchResult{}, err
	}
	if len(pending) == 0 {
		return auditLinkFetchResult{}, nil
	}
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].appendSeq != pending[j].appendSeq {
			return pending[i].appendSeq < pending[j].appendSeq
		}
		if pending[i].appendPos != pending[j].appendPos {
			return pending[i].appendPos < pending[j].appendPos
		}
		return pending[i].eventID < pending[j].eventID
	})
	// Hints are safe only when they cover every visible pending row whose
	// append_seq is at or below the newest hinted row (including the whole
	// append_seq group of the newest row). Otherwise an older or interleaved
	// row is waiting and the caller must use the full ordered fetch.
	pendingIDs := make([]string, len(pending))
	for i := range pending {
		pendingIDs[i] = pending[i].eventID
	}
	maxSeq := pending[len(pending)-1].appendSeq
	var conflict bool
	if err := b.q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM audit_events
			WHERE chain_seq = 0
			  AND append_seq <= $1
			  AND event_id <> ALL($2::uuid[])
		)`, maxSeq, pendingIDs).Scan(&conflict); err != nil {
		return auditLinkFetchResult{}, fmt.Errorf("check older unlinked audit rows: %w", err)
	}
	if conflict {
		return auditLinkFetchResult{hintConflict: true}, nil
	}
	return auditLinkFetchResult{pending: pending}, nil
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
	hasSchema0026, err := b.auditSchemaHas0026(ctx)
	if err != nil {
		return nil, lastSeq, lastHash, err
	}
	query := `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, batch_id, source, projection_version,
		       outbox_state, published_at, worm_attempts, next_attempt_at, last_error
		FROM audit_events
		WHERE chain_seq = 0
		ORDER BY append_seq, append_pos, event_id
		LIMIT $1
		FOR UPDATE`
	if hasSchema0026 {
		query = `
		SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
		       payload, payload_compact, payload_encoding, batch_id, source, projection_version,
		       outbox_state, published_at, worm_attempts, next_attempt_at, last_error
		FROM audit_events
		WHERE chain_seq = 0
		ORDER BY append_seq, append_pos, event_id
		LIMIT $1
		FOR UPDATE`
	}
	rows, err := b.q.Query(ctx, query, limit)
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
			event         audit.Event
			payload       []byte
			batchID       *string
			publishedAt   *time.Time
			nextAttemptAt *time.Time
			attempts      int32
			lastError     string
		)
		if hasSchema0026 {
			var (
				payloadCompact  []byte
				payloadEncoding int16
			)
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &payload, &payloadCompact, &payloadEncoding,
				&batchID, &event.Source, &event.ProjectionVersion,
				&event.OutboxState, &publishedAt, &attempts, &nextAttemptAt, &lastError); err != nil {
				rows.Close()
				return nil, lastSeq, lastHash, fmt.Errorf("scan unlinked audit event: %w", err)
			}
			decoded, err := decodeCompactPayload(payloadEncoding, payloadCompact, payload)
			if err != nil {
				rows.Close()
				return nil, lastSeq, lastHash, err
			}
			event.Payload = decoded
		} else {
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &event.Payload, &batchID, &event.Source,
				&event.ProjectionVersion, &event.OutboxState, &publishedAt, &attempts,
				&nextAttemptAt, &lastError); err != nil {
				rows.Close()
				return nil, lastSeq, lastHash, fmt.Errorf("scan unlinked audit event: %w", err)
			}
		}
		event.PublishedAt = publishedAt
		event.WORMAttempts = int(attempts)
		event.NextAttemptAt = nextAttemptAt
		event.LastError = lastError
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
	exportRows := make([]linkedAuditExportRow, len(pending))
	for i, row := range pending {
		ids[i] = row.event.EventID
		seqs[i] = row.seq
		prevs[i] = row.prev
		hashes[i] = row.hash
		linked[row.event.EventID] = struct{}{}
		exportRows[i] = linkedAuditExportRow{
			Seq: row.seq, BatchID: row.event.BatchID, State: row.event.OutboxState,
			PublishedAt: row.event.PublishedAt, Attempts: int32(row.event.WORMAttempts),
			NextAttemptAt: row.event.NextAttemptAt, LastError: row.event.LastError,
		}
	}
	exportTrackedSet := ""
	if hasSchema0026 {
		exportTrackedSet = ", export_tracked = true"
	}
	if advanceHead {
		var updatedCount, headCount int64
		if err := b.q.QueryRow(ctx, `
			WITH updated AS (
				UPDATE audit_events AS e
				SET chain_seq = v.seq, prev_record_hash = v.prev,
				    record_hash = v.hash`+exportTrackedSet+`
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
		if hasSchema0026 {
			if err := recordAuditExportRangesTx(ctx, b, exportRows); err != nil {
				return nil, lastSeq, lastHash, err
			}
		}
		return linked, lastSeq, lastHash, nil
	}
	tag, err := b.q.Exec(ctx, `
		UPDATE audit_events AS e
		SET chain_seq = v.seq, prev_record_hash = v.prev,
		    record_hash = v.hash`+exportTrackedSet+`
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
	if hasSchema0026 {
		if err := recordAuditExportRangesTx(ctx, b, exportRows); err != nil {
			return nil, lastSeq, lastHash, err
		}
	}
	return linked, lastSeq, lastHash, nil
}

// pendingUnlinkedAuditWatermark captures the highest append_seq among
// unlinked rows currently visible. Waiters drain at least those rows so a
// stream of later commits cannot starve export/purge while still preventing an
// incomplete chain from being exposed. Callers must have checked that the
// append_seq column exists (pre-0019 schemas have no deferred outbox rows).
func (b *baseRepo) pendingUnlinkedAuditWatermark(ctx context.Context) (int64, bool, error) {
	var maxSeq *int64
	if err := b.q.QueryRow(ctx, `SELECT max(append_seq) FROM audit_events WHERE chain_seq = 0`).
		Scan(&maxSeq); err != nil {
		return 0, false, fmt.Errorf("read unlinked audit watermark: %w", err)
	}
	if maxSeq == nil {
		return 0, false, nil
	}
	return *maxSeq, true, nil
}

func (b *baseRepo) hasPendingUnlinkedAuditRows(ctx context.Context) (bool, error) {
	var pending bool
	if err := b.q.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM audit_events WHERE chain_seq = 0)`).Scan(&pending); err != nil {
		return false, fmt.Errorf("check unlinked audit rows: %w", err)
	}
	return pending, nil
}

// waitAuditChainLinked blocks until every unlinked outbox row observed at the
// call has been linked by the background writer (or ctx ends/fails). It must
// not run inside a caller-owned transaction: each query on the pool releases
// its connection before the poll sleep, so a maxConns=1 pool can still hand
// the connection to the linker.
func (b *baseRepo) waitAuditChainLinked(ctx context.Context) error {
	if b == nil {
		return nil
	}
	hasAppendSeq, err := auditAppendSeqColumnExists(ctx, b)
	if err != nil {
		return err
	}
	if !hasAppendSeq {
		// Pre-0019 schemas have no deferred-link representation and every row
		// already carries a positive chain_seq.
		return nil
	}
	return b.waitAuditChainLinkedObserved(ctx)
}

func (b *baseRepo) waitAuditChainLinkedObserved(ctx context.Context) error {
	watermark, pendingAtStart, err := b.pendingUnlinkedAuditWatermark(ctx)
	if err != nil {
		return err
	}
	if !pendingAtStart {
		return nil
	}
	if b.linker == nil {
		return wrapStorageError(fmt.Errorf("audit chain has unlinked outbox rows and no background linker"))
	}
	// Notify once; repeated notifications are deliberately not sent from the
	// poll loop so a failing linker keeps its configured backoff schedule.
	b.linker.Notify()
	delay := time.Millisecond
	for {
		var pending bool
		if err := b.q.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM audit_events
				WHERE chain_seq = 0 AND append_seq <= $1
			)`, watermark).Scan(&pending); err != nil {
			return fmt.Errorf("check unlinked audit rows: %w", err)
		}
		if !pending {
			return nil
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if delay < 25*time.Millisecond {
			delay *= 2
		}
	}
}

// WaitForAuditChainLinked exposes the store-level wait outside any transaction
// so exporters can wait before opening their claim/publish transaction. Each
// poll query uses the pool independently and releases its connection between
// sleeps; no transaction or connection is held while waiting for the linker.
func (s *Store) WaitForAuditChainLinked(ctx context.Context) error {
	if s == nil || s.baseRepo == nil {
		return nil
	}
	hasAppendSeq, err := s.auditAppendSeqColumn(ctx)
	if err != nil {
		return err
	}
	if !hasAppendSeq {
		return nil
	}
	return s.baseRepo.waitAuditChainLinkedObserved(ctx)
}
