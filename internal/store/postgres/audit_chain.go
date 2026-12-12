package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// BackfillAuditChain fills empty chain hashes for rows that predate S7 and
// re-anchors audit_chain. It processes rows in final chain_seq order, which is
// the order migration 0011 assigns from (recorded_at, event_id).
//
// The function is idempotent: already-hashed rows are verified, not rewritten.
// It fails closed if existing hashes cannot be reproduced or if the stored head
// shows that the tail of the chain was deleted.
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

	var head audit.ChainHead
	if err := tx.QueryRow(ctx, `
		SELECT last_seq, last_hash FROM audit_chain WHERE id = 1 FOR UPDATE`).
		Scan(&head.LastSeq, &head.LastHash); err != nil {
		return fmt.Errorf("lock audit chain head: %w", err)
	}

	prev := audit.GenesisHash
	expectedSeq := int64(1)
	lastSeq := int64(0)
	lastHash := audit.GenesisHash
	for {
		rows, err := tx.Query(ctx, `
			SELECT event_id, schema_version, request_id, event_type, event_time, recorded_at,
			       payload, chain_seq, prev_record_hash, record_hash
			FROM audit_events
			WHERE chain_seq > $1
			ORDER BY chain_seq
			LIMIT 1000
			FOR UPDATE`, lastSeq)
		if err != nil {
			return fmt.Errorf("read audit events for backfill: %w", err)
		}
		batch := make([]audit.Event, 0, 1000)
		for rows.Next() {
			var (
				event   audit.Event
				payload []byte
			)
			if err := rows.Scan(&event.EventID, &event.SchemaVersion, &event.RequestID, &event.EventType,
				&event.EventTime, &event.RecordedAt, &payload, &event.ChainSeq,
				&event.PrevRecordHash, &event.RecordHash); err != nil {
				rows.Close()
				return fmt.Errorf("scan audit event for backfill: %w", err)
			}
			event.Payload = payload
			batch = append(batch, event)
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
			switch {
			case event.RecordHash == "":
				if _, err := tx.Exec(ctx, `
					UPDATE audit_events
					SET prev_record_hash = $2, record_hash = $3
					WHERE event_id = $1 AND record_hash = ''`,
					event.EventID, prev, wantHash); err != nil {
					return fmt.Errorf("backfill audit event %s: %w", event.EventID, err)
				}
			case event.RecordHash != wantHash:
				return fmt.Errorf("audit chain break at chain_seq %d: record_hash %s, want %s",
					event.ChainSeq, event.RecordHash, wantHash)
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
