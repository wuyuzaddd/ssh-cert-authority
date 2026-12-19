-- S13/T163: compact internal audit/idempotency storage and range-based export
-- state.
--
-- The wire API, export JSONL/header/manifest/sidecar format, Record_Hash
-- preimage and offline verifier semantics are unchanged. Only CA-private
-- storage representations change:
--   * audit_events.payload, audit_batches.canonical_bytes and
--     idempotency_keys.response move to nullable compact bytea copies with an
--     encoding marker; legacy columns stay readable and are backfilled by
--     BackfillAuditStorage after migrations.
--   * export publication/failure/retry state moves from per-event row UPDATEs
--     to audit_export_ranges (one row per device batch or contiguous CA/legacy
--     range), with a partial index on any legacy rows not yet tracked.
--   * audit_events_batch_idx is dropped: batches are contiguous chain ranges
--     and claim/purge use chain_seq/range boundaries rather than batch_id
--     lookups on the hot table.

-- ---------------------------------------------------------------- payloads --
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS payload_encoding smallint NOT NULL DEFAULT 0;
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS payload_compact bytea;
ALTER TABLE audit_events
    ALTER COLUMN payload DROP NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'audit_events_payload_encoding_check'
          AND conrelid = 'audit_events'::regclass
    ) THEN
        ALTER TABLE audit_events
            ADD CONSTRAINT audit_events_payload_encoding_check CHECK (
                (payload_encoding = 0 AND payload IS NOT NULL)
                OR (payload_encoding IN (1, 2) AND payload_compact IS NOT NULL)
            );
    END IF;
END $$;

-- -------------------------------------------------------------- export state --
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS export_tracked boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS audit_export_ranges (
    start_seq        bigint PRIMARY KEY CHECK (start_seq >= 1),
    end_seq          bigint NOT NULL UNIQUE CHECK (end_seq >= start_seq),
    batch_id         uuid NULL,
    state            text NOT NULL CHECK (state IN ('PENDING', 'PUBLISHED', 'FAILED')),
    published_at     timestamptz NULL,
    attempts         integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  timestamptz NULL,
    last_error       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_export_ranges_due_idx
    ON audit_export_ranges (start_seq)
    WHERE state IN ('PENDING', 'FAILED');

CREATE INDEX IF NOT EXISTS audit_export_ranges_batch_idx
    ON audit_export_ranges (batch_id, start_seq)
    WHERE batch_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS audit_events_export_legacy_idx
    ON audit_events (chain_seq)
    WHERE chain_seq > 0 AND NOT export_tracked;

-- Backfill one range row per contiguous legacy unit from the old per-row
-- outbox columns. Grouping uses batch identity plus every export bookkeeping
-- value so a partial/divergent legacy batch stays represented exactly.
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
)
INSERT INTO audit_export_ranges
    (start_seq, end_seq, batch_id, state, published_at, attempts, next_attempt_at, last_error)
SELECT start_seq, end_seq, batch_id,
       CASE WHEN state IN ('PENDING', 'PUBLISHED', 'FAILED') THEN state ELSE 'PENDING' END,
       CASE WHEN state = 'PUBLISHED' THEN published_at ELSE NULL END,
       attempts, next_attempt_at, left(last_error, 2000)
FROM grouped
ON CONFLICT (start_seq) DO NOTHING;

UPDATE audit_events
SET export_tracked = true
WHERE chain_seq > 0 AND NOT export_tracked;

DROP INDEX IF EXISTS audit_events_batch_idx;

-- --------------------------------------------------------- idempotency rows --
ALTER TABLE idempotency_keys
    ADD COLUMN IF NOT EXISTS response_encoding smallint NOT NULL DEFAULT 0;
ALTER TABLE idempotency_keys
    ADD COLUMN IF NOT EXISTS response_compact bytea;
ALTER TABLE idempotency_keys
    ALTER COLUMN response DROP NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'idempotency_keys_response_encoding_check'
          AND conrelid = 'idempotency_keys'::regclass
    ) THEN
        ALTER TABLE idempotency_keys
            ADD CONSTRAINT idempotency_keys_response_encoding_check CHECK (
                (response_encoding = 0 AND response IS NOT NULL)
                OR (response_encoding IN (1, 2) AND response_compact IS NOT NULL)
            );
    END IF;
END $$;

-- ----------------------------------------------------------- batch records --
ALTER TABLE audit_batches
    ADD COLUMN IF NOT EXISTS canonical_encoding smallint NOT NULL DEFAULT 0;
ALTER TABLE audit_batches
    ADD COLUMN IF NOT EXISTS canonical_compact bytea;
ALTER TABLE audit_batches
    ALTER COLUMN canonical_bytes DROP NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'audit_batches_canonical_encoding_check'
          AND conrelid = 'audit_batches'::regclass
    ) THEN
        ALTER TABLE audit_batches
            ADD CONSTRAINT audit_batches_canonical_encoding_check CHECK (
                (canonical_encoding = 0 AND canonical_bytes IS NOT NULL)
                OR (canonical_encoding IN (1, 2) AND canonical_compact IS NOT NULL)
            );
    END IF;
END $$;

-- Lock-and-get helpers keep the same lock-before-read single-round-trip
-- behavior; they return the compact columns alongside the legacy columns so a
-- new reader can decode either representation. 0022 remains immutable.
DROP FUNCTION IF EXISTS sshca_lock_and_get_idempotency(text, text, text);
CREATE FUNCTION sshca_lock_and_get_idempotency(
    p_lock_key text,
    p_scope text,
    p_key text
) RETURNS TABLE (
    scope text,
    idempotency_key text,
    request_hash text,
    status_code integer,
    response jsonb,
    created_at timestamptz,
    expires_at timestamptz,
    response_compact bytea,
    response_encoding smallint
) LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_lock_key, 0));
    RETURN QUERY
        SELECT k.scope, k.idempotency_key, k.request_hash, k.status_code,
               k.response, k.created_at, k.expires_at,
               k.response_compact, k.response_encoding
        FROM idempotency_keys k
        WHERE k.scope = p_scope AND k.idempotency_key = p_key;
END;
$$;

DROP FUNCTION IF EXISTS sshca_lock_and_get_audit_batch(text, uuid);
CREATE FUNCTION sshca_lock_and_get_audit_batch(
    p_lock_key text,
    p_batch_id uuid
) RETURNS TABLE (
    batch_id uuid,
    device_uuid uuid,
    batch_hash text,
    canonical_bytes bytea,
    signature jsonb,
    receipt jsonb,
    received_at timestamptz,
    canonical_compact bytea,
    canonical_encoding smallint
) LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_lock_key, 0));
    RETURN QUERY
        SELECT b.batch_id, b.device_uuid, b.batch_hash, b.canonical_bytes,
               b.signature, b.receipt, b.received_at,
               b.canonical_compact, b.canonical_encoding
        FROM audit_batches b
        WHERE b.batch_id = p_batch_id;
END;
$$;
