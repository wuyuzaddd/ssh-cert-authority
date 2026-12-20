package postgres

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

type linkedAuditExportRow struct {
	Seq           int64
	BatchID       string
	State         string
	PublishedAt   *time.Time
	Attempts      int32
	NextAttemptAt *time.Time
	LastError     string
}

func (r linkedAuditExportRow) state() string {
	if r.State == "" {
		return "PENDING"
	}
	return r.State
}

func (r linkedAuditExportRow) sameLegacyState(other linkedAuditExportRow) bool {
	if r.state() != other.state() || r.LastError != other.LastError || r.Attempts != other.Attempts {
		return false
	}
	if (r.PublishedAt == nil) != (other.PublishedAt == nil) ||
		(r.PublishedAt != nil && !r.PublishedAt.Equal(*other.PublishedAt)) {
		return false
	}
	if (r.NextAttemptAt == nil) != (other.NextAttemptAt == nil) ||
		(r.NextAttemptAt != nil && !r.NextAttemptAt.Equal(*other.NextAttemptAt)) {
		return false
	}
	return true
}

// recordAuditExportRangesTx materializes export state ranges for rows linked
// in the current transaction. Consecutive device-batch rows of one batch form
// a single range; contiguous CA rows form one CA range. A new PENDING run can
// extend the previous PENDING range of the same kind so single CA commits do
// not create one range row per event.
func recordAuditExportRangesTx(ctx context.Context, b *baseRepo, rows []linkedAuditExportRow) error {
	if len(rows) == 0 {
		return nil
	}
	for i := 0; i < len(rows); {
		batchID := rows[i].BatchID
		j := i + 1
		for j < len(rows) &&
			rows[j].BatchID == batchID &&
			rows[j].Seq == rows[j-1].Seq+1 &&
			rows[j].sameLegacyState(rows[i]) {
			j++
		}
		start := rows[i].Seq
		end := rows[j-1].Seq
		first := rows[i]
		state := first.state()
		switch state {
		case "PENDING", "PUBLISHED", "FAILED":
		default:
			state = "PENDING"
		}
		var batchArg any
		if batchID != "" {
			batchArg = batchID
		}
		publishedAt := first.PublishedAt
		if state != "PUBLISHED" {
			publishedAt = nil
		}
		nextAttemptAt := first.NextAttemptAt
		lastErrorValue := truncateLastError(first.LastError)
		if state == "PENDING" {
			tag, err := b.q.Exec(ctx, `
				UPDATE audit_export_ranges
				SET end_seq = $3, updated_at = now()
				WHERE end_seq = $1
				  AND state = 'PENDING'
				  AND batch_id IS NOT DISTINCT FROM $2::uuid
				  AND published_at IS NULL
				  AND attempts = 0
				  AND next_attempt_at IS NULL
				  AND last_error = ''`,
				start-1, batchArg, end)
			if err != nil {
				return fmt.Errorf("extend audit export range %d..%d: %w", start, end, err)
			}
			if tag.RowsAffected() > 0 {
				i = j
				continue
			}
		}
		if _, err := b.q.Exec(ctx, `
			INSERT INTO audit_export_ranges
				(start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			start, end, batchArg, state, publishedAt, first.Attempts,
			nextAttemptAt, lastErrorValue); err != nil {
			return fmt.Errorf("insert audit export range %d..%d: %w", start, end, err)
		}
		i = j
	}
	return nil
}

type auditExportRange struct {
	StartSeq      int64
	EndSeq        int64
	BatchID       *string
	State         string
	PublishedAt   *time.Time
	Attempts      int32
	NextAttemptAt *time.Time
	LastError     string
}

func scanAuditExportRange(row rowScanner) (*auditExportRange, error) {
	var r auditExportRange
	if err := row.Scan(&r.StartSeq, &r.EndSeq, &r.BatchID, &r.State,
		&r.PublishedAt, &r.Attempts, &r.NextAttemptAt, &r.LastError); err != nil {
		return nil, err
	}
	return &r, nil
}

const selectAuditExportRangeColumns = `
	start_seq, end_seq, batch_id::text, state, published_at, attempts,
	next_attempt_at, last_error`

func (b *baseRepo) auditExportRangesTableExists(ctx context.Context) (bool, error) {
	return b.auditSchemaHas0026(ctx)
}

// materializeLegacyAuditExportRanges converts any linked legacy audit row not
// yet represented in audit_export_ranges into contiguous range rows using its
// old outbox_state/published_at/worm_attempts/next_attempt_at/last_error
// columns. New code always links rows together with a range, so the partial
// index makes the no-op check O(1) in steady state. The same grouping is used
// by migration 0026 for existing rows.
func (b *baseRepo) materializeLegacyAuditExportRanges(ctx context.Context) error {
	if !b.inTx {
		return b.withSelfTx(ctx, func(tx *baseRepo) error {
			return tx.materializeLegacyAuditExportRanges(ctx)
		})
	}
	// The harness (and bulk loaders) can analyze audit_events while empty, so
	// stale zero-row statistics otherwise make this check choose a full Seq
	// Scan of the hot audit table on every claim/mark. The partial
	// audit_events_export_legacy_idx is empty in steady state, so force the
	// index-only plan for this single existence query and restore the caller's
	// setting before any other statement in the transaction runs.
	var previous string
	if err := b.q.QueryRow(ctx, `SHOW enable_seqscan`).Scan(&previous); err != nil {
		return fmt.Errorf("read enable_seqscan: %w", err)
	}
	if _, err := b.q.Exec(ctx, `SELECT set_config('enable_seqscan', 'off', true)`); err != nil {
		return fmt.Errorf("disable seqscan for legacy audit export check: %w", err)
	}
	var untracked bool
	err := b.q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM audit_events
			WHERE chain_seq > 0 AND NOT export_tracked
		)`).Scan(&untracked)
	if _, restoreErr := b.q.Exec(ctx, `SELECT set_config('enable_seqscan', $1, true)`, previous); err == nil && restoreErr != nil {
		err = restoreErr
	}
	if err != nil {
		return fmt.Errorf("check legacy audit export rows: %w", err)
	}
	if !untracked {
		return nil
	}
	if _, err := b.q.Exec(ctx, `
		WITH untracked AS (
			SELECT chain_seq, batch_id, outbox_state, published_at, next_attempt_at,
			       worm_attempts, last_error
			FROM audit_events
			WHERE chain_seq > 0 AND NOT export_tracked
		),
		ordered AS (
			SELECT chain_seq, batch_id, outbox_state, published_at, next_attempt_at,
			       worm_attempts, last_error,
			       lag(chain_seq) OVER (ORDER BY chain_seq) AS prev_seq,
			       lag(batch_id) OVER (ORDER BY chain_seq) AS prev_batch,
			       lag(outbox_state) OVER (ORDER BY chain_seq) AS prev_state,
			       lag(published_at) OVER (ORDER BY chain_seq) AS prev_published,
			       lag(next_attempt_at) OVER (ORDER BY chain_seq) AS prev_next,
			       lag(worm_attempts) OVER (ORDER BY chain_seq) AS prev_attempts,
			       lag(last_error) OVER (ORDER BY chain_seq) AS prev_error
			FROM untracked
		),
		marked AS (
			SELECT *,
			       count(*) FILTER (
			           WHERE prev_seq IS NULL
			              OR chain_seq <> prev_seq + 1
			              OR batch_id IS DISTINCT FROM prev_batch
			              OR outbox_state IS DISTINCT FROM prev_state
			              OR published_at IS DISTINCT FROM prev_published
			              OR next_attempt_at IS DISTINCT FROM prev_next
			              OR worm_attempts IS DISTINCT FROM prev_attempts
			              OR last_error IS DISTINCT FROM prev_error
			       ) OVER (ORDER BY chain_seq) AS grp
			FROM ordered
		),
		grouped AS (
			SELECT grp,
			       min(chain_seq) AS start_seq,
			       max(chain_seq) AS end_seq,
			       max(batch_id::text)::uuid AS batch_id,
			       max(outbox_state) AS state,
			       max(published_at) AS published_at,
			       max(worm_attempts) AS attempts,
			       max(next_attempt_at) AS next_attempt_at,
			       max(last_error) AS last_error
			FROM marked
			GROUP BY grp
		),
		inserted AS (
			INSERT INTO audit_export_ranges
				(start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
			SELECT start_seq, end_seq, batch_id,
			       CASE WHEN state IN ('PENDING', 'PUBLISHED', 'FAILED') THEN state ELSE 'PENDING' END,
			       CASE WHEN state = 'PUBLISHED' THEN published_at ELSE NULL END,
			       attempts, next_attempt_at, left(last_error, 2000)
			FROM grouped
			ON CONFLICT (start_seq) DO NOTHING
			RETURNING 1
		)
		UPDATE audit_events
		SET export_tracked = true
		WHERE chain_seq > 0 AND NOT export_tracked`); err != nil {
		return fmt.Errorf("materialize legacy audit export ranges: %w", err)
	}
	return nil
}

// firstDueAuditExportRange returns the earliest PENDING/FAILED range due at
// now whose tail is after cursor.
func (b *baseRepo) firstDueAuditExportRange(ctx context.Context, now time.Time, cursor int64) (*auditExportRange, error) {
	r, err := scanAuditExportRange(b.q.QueryRow(ctx, `
		SELECT `+selectAuditExportRangeColumns+`
		FROM audit_export_ranges
		WHERE state IN ('PENDING', 'FAILED')
		  AND (next_attempt_at IS NULL OR next_attempt_at <= $1)
		  AND end_seq > $2
		ORDER BY start_seq
		LIMIT 1
		FOR UPDATE`, now, cursor))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim audit export range: %w", err)
	}
	return r, nil
}

// splitAuditExportRangeAt splits one range at seq so a CA claim with an
// explicit afterSeq cursor only exports rows strictly after the cursor. The
// returned right-hand range starts at seq+1. The caller holds the audit_export
// advisory lock and the range row is already FOR UPDATE-locked.
func (b *baseRepo) splitAuditExportRangeAt(ctx context.Context, r *auditExportRange, seq int64) (*auditExportRange, error) {
	if seq < r.StartSeq || seq >= r.EndSeq {
		return r, nil
	}
	rightStart := seq + 1
	if _, err := b.q.Exec(ctx, `
		UPDATE audit_export_ranges
		SET end_seq = $2, updated_at = now()
		WHERE start_seq = $1`, r.StartSeq, seq); err != nil {
		return nil, fmt.Errorf("split audit export range at cursor: %w", err)
	}
	if _, err := b.q.Exec(ctx, `
		INSERT INTO audit_export_ranges
			(start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		rightStart, r.EndSeq, r.BatchID, r.State, r.PublishedAt, r.Attempts,
		r.NextAttemptAt, r.LastError); err != nil {
		return nil, fmt.Errorf("split audit export range remainder: %w", err)
	}
	return &auditExportRange{
		StartSeq:      rightStart,
		EndSeq:        r.EndSeq,
		BatchID:       r.BatchID,
		State:         r.State,
		PublishedAt:   r.PublishedAt,
		Attempts:      r.Attempts,
		NextAttemptAt: r.NextAttemptAt,
		LastError:     r.LastError,
	}, nil
}

// trimAuditExportRangeToLimit shrinks a CA range to at most limit rows and
// returns the claimed prefix plus the next range start.
func (b *baseRepo) trimAuditExportRangeToLimit(ctx context.Context, r *auditExportRange, limit int) (*auditExportRange, int64, error) {
	length := r.EndSeq - r.StartSeq + 1
	if length <= int64(limit) {
		return r, r.EndSeq + 1, nil
	}
	sliceEnd := r.StartSeq + int64(limit) - 1
	if _, err := b.q.Exec(ctx, `
		UPDATE audit_export_ranges
		SET end_seq = $2, updated_at = now()
		WHERE start_seq = $1`, r.StartSeq, sliceEnd); err != nil {
		return nil, 0, fmt.Errorf("split CA export range at limit: %w", err)
	}
	if _, err := b.q.Exec(ctx, `
		INSERT INTO audit_export_ranges
			(start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		sliceEnd+1, r.EndSeq, r.BatchID, r.State, r.PublishedAt, r.Attempts,
		r.NextAttemptAt, r.LastError); err != nil {
		return nil, 0, fmt.Errorf("split CA export range remainder: %w", err)
	}
	claimed := *r
	claimed.EndSeq = sliceEnd
	return &claimed, sliceEnd + 1, nil
}

// applyAuditExportRun transitions every row in [runStart, runEnd] from
// PENDING/FAILED to the requested state by updating or splitting range rows.
// It never updates audit_events rows; an already PUBLISHED range is untouched
// just like the old conditional UPDATE.
func (b *baseRepo) applyAuditExportRun(ctx context.Context, runStart, runEnd int64, publish bool, at, nextAttempt time.Time, reason string) error {
	if runEnd < runStart {
		return nil
	}
	r, err := scanAuditExportRange(b.q.QueryRow(ctx, `
		SELECT `+selectAuditExportRangeColumns+`
		FROM audit_export_ranges
		WHERE start_seq <= $1
		ORDER BY start_seq DESC
		LIMIT 1
		FOR UPDATE`, runStart))
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("audit export range covering chain_seq %d is missing", runStart)
	}
	if err != nil {
		return fmt.Errorf("lock audit export range at chain_seq %d: %w", runStart, err)
	}
	if r.EndSeq < runStart {
		return fmt.Errorf("audit export range [%d,%d] does not cover chain_seq %d",
			r.StartSeq, r.EndSeq, runStart)
	}

	for {
		if r.StartSeq > runEnd {
			return nil
		}
		overlapStart := r.StartSeq
		if runStart > overlapStart {
			overlapStart = runStart
		}
		overlapEnd := r.EndSeq
		if runEnd < overlapEnd {
			overlapEnd = runEnd
		}
		originalEnd := r.EndSeq
		if r.State != "PUBLISHED" && overlapStart <= overlapEnd {
			if overlapStart == r.StartSeq && overlapEnd == r.EndSeq {
				if publish {
					if _, err := b.q.Exec(ctx, `
						UPDATE audit_export_ranges
						SET state = 'PUBLISHED', published_at = $2, next_attempt_at = NULL,
						    last_error = '', updated_at = now()
						WHERE start_seq = $1`, r.StartSeq, at); err != nil {
						return fmt.Errorf("publish audit export range %d..%d: %w", r.StartSeq, r.EndSeq, err)
					}
				} else {
					if _, err := b.q.Exec(ctx, `
						UPDATE audit_export_ranges
						SET state = 'FAILED', published_at = NULL, attempts = attempts + 1,
						    next_attempt_at = $2, last_error = $3, updated_at = now()
						WHERE start_seq = $1`, r.StartSeq, nextAttempt, truncateLastError(reason)); err != nil {
						return fmt.Errorf("fail audit export range %d..%d: %w", r.StartSeq, r.EndSeq, err)
					}
				}
			} else {
				if _, err := b.q.Exec(ctx, `
					DELETE FROM audit_export_ranges WHERE start_seq = $1`, r.StartSeq); err != nil {
					return fmt.Errorf("split audit export range %d..%d: %w", r.StartSeq, r.EndSeq, err)
				}
				insertSegment := func(start, end int64, transition bool) error {
					state := r.State
					publishedAt := r.PublishedAt
					attempts := r.Attempts
					nextAt := r.NextAttemptAt
					lastError := r.LastError
					if transition {
						if publish {
							state = "PUBLISHED"
							publishedAt = &at
							nextAt = nil
							lastError = ""
						} else {
							state = "FAILED"
							publishedAt = nil
							attempts++
							nextAt = &nextAttempt
							lastError = truncateLastError(reason)
						}
					}
					_, err := b.q.Exec(ctx, `
						INSERT INTO audit_export_ranges
							(start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
						VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
						start, end, r.BatchID, state, publishedAt, attempts, nextAt, lastError)
					return err
				}
				if r.StartSeq < overlapStart {
					if err := insertSegment(r.StartSeq, overlapStart-1, false); err != nil {
						return fmt.Errorf("split audit export range left: %w", err)
					}
				}
				if err := insertSegment(overlapStart, overlapEnd, true); err != nil {
					return fmt.Errorf("split audit export range middle: %w", err)
				}
				if overlapEnd < r.EndSeq {
					if err := insertSegment(overlapEnd+1, r.EndSeq, false); err != nil {
						return fmt.Errorf("split audit export range right: %w", err)
					}
				}
			}
		}
		if originalEnd >= runEnd {
			return nil
		}
		next, err := scanAuditExportRange(b.q.QueryRow(ctx, `
			SELECT `+selectAuditExportRangeColumns+`
			FROM audit_export_ranges
			WHERE start_seq = $1
			FOR UPDATE`, originalEnd+1))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("audit export range is not contiguous after chain_seq %d", originalEnd)
		}
		if err != nil {
			return fmt.Errorf("read next audit export range after chain_seq %d: %w", originalEnd, err)
		}
		r = next
	}
}

// transitionAuditExportEvents is the range-backed replacement for the old
// per-event UPDATE in MarkAuditExportPublished/MarkAuditExportFailed. It keeps
// the exact PENDING/FAILED-only transition semantics and updates legacy
// unlinked rows only for compatibility fixtures that never enter the chain.
func (b *baseRepo) transitionAuditExportEvents(ctx context.Context, eventIDs []string, publish bool, at, nextAttempt time.Time, reason string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	if err := b.materializeLegacyAuditExportRanges(ctx); err != nil {
		return err
	}
	resolveSeqs := func() ([]int64, int, error) {
		rows, err := b.q.Query(ctx, `
			SELECT chain_seq FROM audit_events
			WHERE event_id = ANY($1::uuid[])`, eventIDs)
		if err != nil {
			return nil, 0, fmt.Errorf("resolve audit export event chain_seq: %w", err)
		}
		var seqs []int64
		unlinked := 0
		for rows.Next() {
			var seq int64
			if err := rows.Scan(&seq); err != nil {
				rows.Close()
				return nil, 0, fmt.Errorf("scan audit export event chain_seq: %w", err)
			}
			if seq > 0 {
				seqs = append(seqs, seq)
			} else {
				unlinked++
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, 0, fmt.Errorf("resolve audit export event chain_seq: %w", err)
		}
		rows.Close()
		return seqs, unlinked, nil
	}
	seqs, unlinked, err := resolveSeqs()
	if err != nil {
		return err
	}
	if unlinked > 0 {
		if publish {
			if _, err := b.q.Exec(ctx, `
				UPDATE audit_events
				SET outbox_state = 'PUBLISHED', published_at = $2,
				    next_attempt_at = NULL, last_error = ''
				WHERE event_id = ANY($1::uuid[]) AND chain_seq = 0
				  AND outbox_state IN ('PENDING', 'FAILED')`, eventIDs, at); err != nil {
				return fmt.Errorf("mark unlinked audit export published: %w", err)
			}
		} else {
			if _, err := b.q.Exec(ctx, `
				UPDATE audit_events
				SET outbox_state = 'FAILED', worm_attempts = worm_attempts + 1,
				    next_attempt_at = $2, last_error = $3, published_at = NULL
				WHERE event_id = ANY($1::uuid[]) AND chain_seq = 0
				  AND outbox_state IN ('PENDING', 'FAILED')`,
				eventIDs, nextAttempt, truncateLastError(reason)); err != nil {
				return fmt.Errorf("mark unlinked audit export failed: %w", err)
			}
		}
		// The background linker may have linked these rows while the legacy
		// UPDATE waited on its row lock (so the chain_seq=0 predicate matched
		// nothing). Re-resolve so those rows transition through their ranges;
		// rows still unlinked carry the legacy state into the linker's range.
		seqs, _, err = resolveSeqs()
		if err != nil {
			return err
		}
	}
	if len(seqs) == 0 {
		return nil
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	seqs = uniqueInt64s(seqs)
	runStart := seqs[0]
	runEnd := seqs[0]
	for _, seq := range seqs[1:] {
		if seq == runEnd {
			continue
		}
		if seq == runEnd+1 {
			runEnd = seq
			continue
		}
		if err := b.applyAuditExportRun(ctx, runStart, runEnd, publish, at, nextAttempt, reason); err != nil {
			return err
		}
		runStart = seq
		runEnd = seq
	}
	return b.applyAuditExportRun(ctx, runStart, runEnd, publish, at, nextAttempt, reason)
}

func uniqueInt64s(sorted []int64) []int64 {
	if len(sorted) < 2 {
		return sorted
	}
	out := sorted[:1]
	for _, value := range sorted[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}
