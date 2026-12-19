package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func auditPayloadCompactColumnsExist(ctx context.Context, b *baseRepo) (bool, error) {
	var exists bool
	if err := b.q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'audit_events'
			  AND column_name = 'payload_compact'
		)`).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect audit_events compact columns: %w", err)
	}
	return exists, nil
}

// BackfillAuditChain fills empty chain hashes for rows that predate S7 and
// re-anchors audit_chain. It processes rows in final chain_seq order, which is
// the order migration 0011 assigns from (recorded_at, event_id).
//
// Verification starts at audit_chain.start_seq with start_hash as the
// predecessor, so a hot-retention purge that removed the first N records does
// not look like a chain break. Only empty prev_record_hash/record_hash values
// are filled; a complete chain is verified and left byte-for-byte unchanged.
//
// The function is idempotent: already-hashed rows are verified, not rewritten.
// It fails closed if existing hashes cannot be reproduced, if the chain is not
// contiguous from the anchor, or if the stored head shows that the tail of the
// chain was deleted.
func BackfillAuditChain(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit chain backfill: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_chain (id, last_seq, last_hash)
		VALUES (1, 0, $1)
		ON CONFLICT (id) DO NOTHING`, audit.GenesisHash); err != nil {
		return fmt.Errorf("initialize audit chain: %w", err)
	}

	var (
		head   audit.ChainHead
		anchor audit.ChainAnchor
	)
	if err := tx.QueryRow(ctx, `
		SELECT last_seq, last_hash, start_seq, start_hash
		FROM audit_chain WHERE id = 1 FOR UPDATE`).
		Scan(&head.LastSeq, &head.LastHash, &anchor.StartSeq, &anchor.StartHash); err != nil {
		return fmt.Errorf("lock audit chain head: %w", err)
	}
	anchor = anchor.Normalize()

	// Any outbox rows that a process left unlinked before a crash are linked
	// first, in insertion order, so the chain is contiguous before verification.
	txRepo := &baseRepo{q: unavailableQuerier{q: tx}, inTx: true}
	hasAppendSeq, err := auditAppendSeqColumnExists(ctx, txRepo)
	if err != nil {
		return err
	}
	hasCompactPayload, err := auditPayloadCompactColumnsExist(ctx, txRepo)
	if err != nil {
		return err
	}
	for {
		linked, nextSeq, nextHash, err := linkUnlinkedRowsTx(ctx, txRepo,
			head.LastSeq, head.LastHash, auditLinkMaxRows, hasAppendSeq, false)
		if err != nil {
			return err
		}
		if len(linked) == 0 {
			break
		}
		head.LastSeq = nextSeq
		head.LastHash = nextHash
	}

	// Rows below the anchor cannot exist: the anchor is either genesis or the
	// first surviving row after a contiguous purge. A row below it, or a gap
	// between the anchor and the first row, means the anchor no longer matches
	// the stored chain. Fail closed instead of silently skipping records.
	var minSeq *int64
	if err := tx.QueryRow(ctx, `SELECT min(chain_seq) FROM audit_events WHERE chain_seq > 0`).Scan(&minSeq); err != nil {
		return fmt.Errorf("read audit chain start: %w", err)
	}
	if minSeq != nil && *minSeq != anchor.StartSeq {
		return fmt.Errorf("audit chain starts at chain_seq %d but anchor is %d", *minSeq, anchor.StartSeq)
	}

	prev := anchor.StartHash
	expectedSeq := anchor.StartSeq
	lastSeq := anchor.StartSeq - 1
	lastHash := anchor.StartHash
	for {
		backfillQuery := `
			SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
			       payload, chain_seq, prev_record_hash, record_hash, projection_version
			FROM audit_events
			WHERE chain_seq > $1
			ORDER BY chain_seq
			LIMIT 1000
			FOR UPDATE`
		if hasCompactPayload {
			backfillQuery = `
			SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
			       payload, payload_compact, payload_encoding, chain_seq,
			       prev_record_hash, record_hash, projection_version
			FROM audit_events
			WHERE chain_seq > $1
			ORDER BY chain_seq
			LIMIT 1000
			FOR UPDATE`
		}
		rows, err := tx.Query(ctx, backfillQuery, lastSeq)
		if err != nil {
			return fmt.Errorf("read audit events for backfill: %w", err)
		}
		batch := make([]audit.Event, 0, 1000)
		for rows.Next() {
			if hasCompactPayload {
				var (
					event          audit.Event
					payload        []byte
					payloadCompact []byte
					payloadEnc     int16
				)
				if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
					&event.EventTime, &event.RecordedAt, &payload, &payloadCompact, &payloadEnc,
					&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash,
					&event.ProjectionVersion); err != nil {
					rows.Close()
					return fmt.Errorf("scan audit event for backfill: %w", err)
				}
				decoded, err := decodeCompactPayload(payloadEnc, payloadCompact, payload)
				if err != nil {
					rows.Close()
					return fmt.Errorf("decode audit event for backfill: %w", err)
				}
				event.Payload = decoded
				batch = append(batch, event)
			} else {
				var event audit.Event
				if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
					&event.EventTime, &event.RecordedAt, &event.Payload,
					&event.ChainSeq, &event.PrevRecordHash, &event.RecordHash,
					&event.ProjectionVersion); err != nil {
					rows.Close()
					return fmt.Errorf("scan legacy audit event for backfill: %w", err)
				}
				batch = append(batch, event)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read audit events for backfill: %w", err)
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}

		for _, event := range batch {
			if event.ChainSeq != expectedSeq {
				return fmt.Errorf("audit chain is not contiguous: found chain_seq %d, want %d", event.ChainSeq, expectedSeq)
			}
			if event.PrevRecordHash == "" && anchor.StartSeq > 1 {
				// A purged chain whose first surviving predecessor hash is
				// missing cannot be re-anchored: the deleted prefix hash is
				// unrecoverable. Refuse instead of inventing a link.
				return fmt.Errorf("audit chain starts at chain_seq %d but prev_record_hash is empty: cannot derive purge anchor",
					event.ChainSeq)
			}
			projected, err := audit.ProjectEvent(event)
			if err != nil {
				return fmt.Errorf("project audit event %s: %w", event.EventID, err)
			}
			wantHash, err := audit.RecordHash(projected, prev)
			if err != nil {
				return fmt.Errorf("hash audit event %s: %w", event.EventID, err)
			}

			if event.PrevRecordHash != "" && event.PrevRecordHash != prev {
				return fmt.Errorf("audit chain break at chain_seq %d: prev_record_hash %s, want %s",
					event.ChainSeq, event.PrevRecordHash, prev)
			}
			if event.ProjectionVersion == 0 {
				return fmt.Errorf("audit event chain_seq %d has projection_version=0; persisted rows must have an explicit projection version",
					event.ChainSeq)
			}
			if event.RecordHash != "" && event.RecordHash != wantHash {
				if event.ProjectionVersion == audit.ProjectionVersionLegacy {
					// A pre-release T115 build hashed v2 rows before
					// projection_version existed, so the migration default marks
					// them v1. If the stored hash matches v2 instead, refuse to
					// guess: rewriting or re-labelling would break the chain.
					alt := event
					alt.ProjectionVersion = audit.ProjectionVersionV14
					if altProjected, altErr := audit.ProjectEvent(alt); altErr == nil {
						if altHash, altHashErr := audit.RecordHash(altProjected, prev); altHashErr == nil &&
							altHash == event.RecordHash {
							return fmt.Errorf("audit_events contains pre-release T115 rows: chain_seq %d event_id %s has projection_version=1 but record_hash %s matches projection v2 (v1 hash %s); refusing to guess projection version",
								event.ChainSeq, event.EventID, event.RecordHash, wantHash)
						}
					}
					return fmt.Errorf("audit chain break at chain_seq %d event_id %s: projection_version=1 record_hash %s matches neither v1 (%s) nor v2",
						event.ChainSeq, event.EventID, event.RecordHash, wantHash)
				}
				return fmt.Errorf("audit chain break at chain_seq %d event_id %s: projection_version=%d record_hash %s, want %s",
					event.ChainSeq, event.EventID, event.ProjectionVersion, event.RecordHash, wantHash)
			}
			if event.RecordHash == "" || event.PrevRecordHash == "" {
				if _, err := tx.Exec(ctx, `
					UPDATE audit_events
					SET prev_record_hash = CASE WHEN prev_record_hash = '' THEN $2 ELSE prev_record_hash END,
					    record_hash = CASE WHEN record_hash = '' THEN $3 ELSE record_hash END
					WHERE event_id = $1 AND (prev_record_hash = '' OR record_hash = '')`,
					event.EventID, prev, wantHash); err != nil {
					return fmt.Errorf("backfill audit event %s: %w", event.EventID, err)
				}
			}

			prev = wantHash
			lastSeq = event.ChainSeq
			lastHash = wantHash
			expectedSeq++
		}
	}

	if head.LastSeq > lastSeq {
		return fmt.Errorf("audit chain head is seq %d but only %d records exist: tail deleted", head.LastSeq, lastSeq)
	}
	if head.LastSeq == lastSeq && head.LastHash != lastHash {
		return fmt.Errorf("audit chain head hash %s, want %s", head.LastHash, lastHash)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE audit_chain SET last_seq = $1, last_hash = $2, updated_at = now() WHERE id = 1`,
		lastSeq, lastHash); err != nil {
		return fmt.Errorf("update audit chain head: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit chain backfill: %w", err)
	}
	return nil
}
