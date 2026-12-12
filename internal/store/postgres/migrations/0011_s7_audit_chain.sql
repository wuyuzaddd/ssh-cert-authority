-- T57: S7 audit hash chain.
--
-- chain_seq is the authoritative record order. Existing rows are numbered by
-- (recorded_at, event_id) before the column becomes NOT NULL; the sequence is
-- then positioned after the last backfilled row. Record hashes for legacy rows
-- are filled by postgres.BackfillAuditChain immediately after migrations, in
-- final chain_seq order (JCS/SHA-256 cannot be expressed portably in SQL).
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS chain_seq bigint;

WITH ordered AS (
    SELECT event_id,
           row_number() OVER (ORDER BY recorded_at, event_id) AS seq
    FROM audit_events
    WHERE chain_seq IS NULL
)
UPDATE audit_events AS event
SET chain_seq = ordered.seq
FROM ordered
WHERE event.event_id = ordered.event_id;

CREATE SEQUENCE IF NOT EXISTS audit_events_chain_seq_seq;

SELECT setval(
    'audit_events_chain_seq_seq',
    COALESCE((SELECT max(chain_seq) FROM audit_events), 0) + 1,
    false
);

ALTER SEQUENCE audit_events_chain_seq_seq OWNED BY audit_events.chain_seq;
ALTER TABLE audit_events
    ALTER COLUMN chain_seq SET DEFAULT nextval('audit_events_chain_seq_seq');
ALTER TABLE audit_events
    ALTER COLUMN chain_seq SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS audit_events_chain_seq_key
    ON audit_events (chain_seq);

-- Single-row chain head. AppendAudit locks this row FOR UPDATE before choosing
-- the next seq/prev hash, so concurrent appends cannot fork.
CREATE TABLE IF NOT EXISTS audit_chain (
    id         integer PRIMARY KEY CHECK (id = 1),
    last_seq   bigint NOT NULL CHECK (last_seq >= 0),
    last_hash  text NOT NULL CHECK (last_hash ~ '^[0-9a-f]{64}$'),
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO audit_chain (id, last_seq, last_hash)
VALUES (1, 0, repeat('0', 64))
ON CONFLICT (id) DO NOTHING;
