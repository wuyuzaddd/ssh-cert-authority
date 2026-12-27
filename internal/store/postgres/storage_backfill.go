package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// BackfillAuditStorage copies legacy JSONB/bytea payload values into the compact
// columns added by migration 0026. It is idempotent and resumable: only rows
// still marked encoding 0 are touched, each batch is committed atomically, and
// an interrupted run leaves already-converted rows compact and the rest
// readable through the legacy fallback.
func tableHasColumn(ctx context.Context, pool *pgxpool.Pool, table, column string) (bool, error) {
	var exists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = $1
			  AND column_name = $2
		)`, table, column).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect %s.%s column: %w", table, column, err)
	}
	return exists, nil
}

func BackfillAuditStorage(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return nil
	}
	hasCompact, err := tableHasColumn(ctx, pool, "audit_events", "payload_compact")
	if err != nil {
		return err
	}
	if !hasCompact {
		return fmt.Errorf("%w: BackfillAuditStorage requires migration 0026 columns", ErrAuditStorageMigrationRequired)
	}
	if err := backfillAuditEventPayloads(ctx, pool); err != nil {
		return err
	}
	if err := backfillAuditBatchCanonical(ctx, pool); err != nil {
		return err
	}
	if err := backfillIdempotencyResponses(ctx, pool); err != nil {
		return err
	}
	return nil
}

func backfillAuditEventPayloads(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		rows, err := pool.Query(ctx, `
			SELECT event_id::text, payload::text
			FROM audit_events
			WHERE payload_encoding = 0 AND payload IS NOT NULL
			ORDER BY event_id
			LIMIT 500`)
		if err != nil {
			return fmt.Errorf("read legacy audit payloads: %w", err)
		}
		var (
			ids      []string
			compacts [][]byte
			encs     []int16
		)
		for rows.Next() {
			var (
				id      string
				payload []byte
			)
			if err := rows.Scan(&id, &payload); err != nil {
				rows.Close()
				return fmt.Errorf("scan legacy audit payload: %w", err)
			}
			compact, encoding, err := encodeCompactPayload(payload)
			if err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			compacts = append(compacts, compact)
			encs = append(encs, encoding)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read legacy audit payloads: %w", err)
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		if _, err := pool.Exec(ctx, `
			UPDATE audit_events AS e
			SET payload_compact = v.compact, payload_encoding = v.enc, payload = NULL
			FROM unnest($1::uuid[], $2::bytea[], $3::smallint[])
			     AS v(event_id, compact, enc)
			WHERE e.event_id = v.event_id AND e.payload_encoding = 0`,
			ids, compacts, encs); err != nil {
			return fmt.Errorf("backfill legacy audit payloads: %w", err)
		}
	}
}

func backfillAuditBatchCanonical(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		rows, err := pool.Query(ctx, `
			SELECT batch_id::text, canonical_bytes
			FROM audit_batches
			WHERE canonical_encoding = 0 AND canonical_bytes IS NOT NULL
			ORDER BY batch_id
			LIMIT 500`)
		if err != nil {
			return fmt.Errorf("read legacy audit batch canonical bytes: %w", err)
		}
		var (
			ids      []string
			compacts [][]byte
			encs     []int16
		)
		for rows.Next() {
			var (
				id        string
				canonical []byte
			)
			if err := rows.Scan(&id, &canonical); err != nil {
				rows.Close()
				return fmt.Errorf("scan legacy audit batch canonical bytes: %w", err)
			}
			compact, encoding, err := encodeCompactCanonical(canonical)
			if err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			compacts = append(compacts, compact)
			encs = append(encs, encoding)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read legacy audit batch canonical bytes: %w", err)
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		if _, err := pool.Exec(ctx, `
			UPDATE audit_batches AS b
			SET canonical_compact = v.compact, canonical_encoding = v.enc, canonical_bytes = NULL
			FROM unnest($1::uuid[], $2::bytea[], $3::smallint[])
			     AS v(batch_id, compact, enc)
			WHERE b.batch_id = v.batch_id AND b.canonical_encoding = 0`,
			ids, compacts, encs); err != nil {
			return fmt.Errorf("backfill legacy audit batch canonical bytes: %w", err)
		}
	}
}

func backfillIdempotencyResponses(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		rows, err := pool.Query(ctx, `
			SELECT scope, idempotency_key, response::text
			FROM idempotency_keys
			WHERE response_encoding = 0 AND response IS NOT NULL
			ORDER BY scope, idempotency_key
			LIMIT 500`)
		if err != nil {
			return fmt.Errorf("read legacy idempotency responses: %w", err)
		}
		var (
			scopes   []string
			keys     []string
			compacts [][]byte
			encs     []int16
		)
		for rows.Next() {
			var (
				scope, key string
				response   []byte
			)
			if err := rows.Scan(&scope, &key, &response); err != nil {
				rows.Close()
				return fmt.Errorf("scan legacy idempotency response: %w", err)
			}
			compact, encoding, err := encodeCompactResponse(response)
			if err != nil {
				rows.Close()
				return err
			}
			scopes = append(scopes, scope)
			keys = append(keys, key)
			compacts = append(compacts, compact)
			encs = append(encs, encoding)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read legacy idempotency responses: %w", err)
		}
		rows.Close()
		if len(scopes) == 0 {
			return nil
		}
		if _, err := pool.Exec(ctx, `
			UPDATE idempotency_keys AS k
			SET response_compact = v.compact, response_encoding = v.enc, response = NULL
			FROM unnest($1::text[], $2::text[], $3::bytea[], $4::smallint[])
			     AS v(scope, idempotency_key, compact, enc)
			WHERE k.scope = v.scope AND k.idempotency_key = v.idempotency_key
			  AND k.response_encoding = 0`,
			scopes, keys, compacts, encs); err != nil {
			return fmt.Errorf("backfill legacy idempotency responses: %w", err)
		}
	}
}

// ConvertAuditStorageToLegacy rewrites compact payload columns back into the
// legacy JSONB/bytea columns and copies export range state back onto the
// per-row outbox columns. It is intended for the upgrade-rollback smoke
// fixture and last-resort data downgrades before restoring a pre-0026 schema;
// normal rollback remains backup/restore. Conversion is idempotent.
func ConvertAuditStorageToLegacy(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return nil
	}
	// Restore per-row outbox columns from the range ledger before the fixture
	// removes audit_export_ranges.
	var hasRanges bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('audit_export_ranges') IS NOT NULL`).Scan(&hasRanges); err != nil {
		return fmt.Errorf("inspect audit export ranges table: %w", err)
	}
	if hasRanges {
		if _, err := pool.Exec(ctx, `
			UPDATE audit_events AS e
			SET outbox_state = r.state,
			    published_at = r.published_at,
			    worm_attempts = r.attempts,
			    next_attempt_at = r.next_attempt_at,
			    last_error = r.last_error
			FROM audit_export_ranges r
			WHERE e.chain_seq >= r.start_seq AND e.chain_seq <= r.end_seq`); err != nil {
			return fmt.Errorf("restore legacy outbox columns from ranges: %w", err)
		}
	}
	hasEventCompact, err := tableHasColumn(ctx, pool, "audit_events", "payload_compact")
	if err != nil {
		return err
	}
	if hasEventCompact {
		if err := convertAuditEventPayloadsToLegacy(ctx, pool); err != nil {
			return err
		}
	}
	hasBatchCompact, err := tableHasColumn(ctx, pool, "audit_batches", "canonical_compact")
	if err != nil {
		return err
	}
	if hasBatchCompact {
		if err := convertAuditBatchCanonicalToLegacy(ctx, pool); err != nil {
			return err
		}
	}
	hasIdemCompact, err := tableHasColumn(ctx, pool, "idempotency_keys", "response_compact")
	if err != nil {
		return err
	}
	if hasIdemCompact {
		if err := convertIdempotencyResponsesToLegacy(ctx, pool); err != nil {
			return err
		}
	}
	return nil
}

func convertAuditEventPayloadsToLegacy(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		rows, err := pool.Query(ctx, `
			SELECT event_id::text, payload_compact, payload_encoding
			FROM audit_events
			WHERE payload_encoding IN (1, 2)
			ORDER BY event_id
			LIMIT 500`)
		if err != nil {
			return fmt.Errorf("read compact audit payloads: %w", err)
		}
		var ids, payloads []string
		for rows.Next() {
			var (
				id       string
				compact  []byte
				encoding int16
			)
			if err := rows.Scan(&id, &compact, &encoding); err != nil {
				rows.Close()
				return fmt.Errorf("scan compact audit payload: %w", err)
			}
			decoded, err := decodeCompactPayload(encoding, compact, nil)
			if err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			payloads = append(payloads, string(decoded))
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read compact audit payloads: %w", err)
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		if _, err := pool.Exec(ctx, `
			UPDATE audit_events AS e
			SET payload = v.payload::jsonb, payload_encoding = 0, payload_compact = NULL
			FROM unnest($1::uuid[], $2::text[]) AS v(event_id, payload)
			WHERE e.event_id = v.event_id AND e.payload_encoding IN (1, 2)`,
			ids, payloads); err != nil {
			return fmt.Errorf("restore legacy audit payloads: %w", err)
		}
	}
}

func convertAuditBatchCanonicalToLegacy(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		rows, err := pool.Query(ctx, `
			SELECT batch_id::text, canonical_compact, canonical_encoding
			FROM audit_batches
			WHERE canonical_encoding IN (1, 2)
			ORDER BY batch_id
			LIMIT 500`)
		if err != nil {
			return fmt.Errorf("read compact audit batch canonical bytes: %w", err)
		}
		var ids []string
		var canonicals [][]byte
		for rows.Next() {
			var (
				id       string
				compact  []byte
				encoding int16
			)
			if err := rows.Scan(&id, &compact, &encoding); err != nil {
				rows.Close()
				return fmt.Errorf("scan compact audit batch canonical bytes: %w", err)
			}
			decoded, err := decodeCompactCanonical(encoding, compact, nil)
			if err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			canonicals = append(canonicals, decoded)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read compact audit batch canonical bytes: %w", err)
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		if _, err := pool.Exec(ctx, `
			UPDATE audit_batches AS b
			SET canonical_bytes = v.canonical, canonical_encoding = 0, canonical_compact = NULL
			FROM unnest($1::uuid[], $2::bytea[]) AS v(batch_id, canonical)
			WHERE b.batch_id = v.batch_id AND b.canonical_encoding IN (1, 2)`,
			ids, canonicals); err != nil {
			return fmt.Errorf("restore legacy audit batch canonical bytes: %w", err)
		}
	}
}

func convertIdempotencyResponsesToLegacy(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		rows, err := pool.Query(ctx, `
			SELECT scope, idempotency_key, response_compact, response_encoding
			FROM idempotency_keys
			WHERE response_encoding IN (1, 2)
			ORDER BY scope, idempotency_key
			LIMIT 500`)
		if err != nil {
			return fmt.Errorf("read compact idempotency responses: %w", err)
		}
		var scopes, keys, responses []string
		for rows.Next() {
			var (
				scope, key string
				compact    []byte
				encoding   int16
			)
			if err := rows.Scan(&scope, &key, &compact, &encoding); err != nil {
				rows.Close()
				return fmt.Errorf("scan compact idempotency response: %w", err)
			}
			decoded, err := decodeCompactResponse(encoding, compact, nil)
			if err != nil {
				rows.Close()
				return err
			}
			scopes = append(scopes, scope)
			keys = append(keys, key)
			responses = append(responses, string(decoded))
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read compact idempotency responses: %w", err)
		}
		rows.Close()
		if len(scopes) == 0 {
			return nil
		}
		if _, err := pool.Exec(ctx, `
			UPDATE idempotency_keys AS k
			SET response = v.response::jsonb, response_encoding = 0, response_compact = NULL
			FROM unnest($1::text[], $2::text[], $3::text[]) AS v(scope, idempotency_key, response)
			WHERE k.scope = v.scope AND k.idempotency_key = v.idempotency_key
			  AND k.response_encoding IN (1, 2)`,
			scopes, keys, responses); err != nil {
			return fmt.Errorf("restore legacy idempotency responses: %w", err)
		}
	}
}
