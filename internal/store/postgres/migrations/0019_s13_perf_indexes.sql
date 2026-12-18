-- S13 performance indexes and deferred audit-chain linking.
--
-- S13/T157: state-changing transactions commit their audit outbox row in the
-- same transaction (keeping the fail-closed audit insert guarantee), but chain
-- sequence/hash assignment is serialized and batched by the CA audit-chain
-- linker. The outbox row is inserted with chain_seq = 0 (never a valid chain
-- sequence; real sequences start at 1) and receives its immutable chain fields
-- once the linker extends the single audit_chain head. append_seq gives the
-- linker a deterministic insertion order across pending rows; existing rows
-- are ordered by their chain_seq.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS append_seq bigint;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS append_pos integer NOT NULL DEFAULT 0;
CREATE SEQUENCE IF NOT EXISTS audit_events_append_seq_seq;
UPDATE audit_events SET append_seq = chain_seq WHERE append_seq IS NULL AND chain_seq IS NOT NULL;
SELECT setval(
    'audit_events_append_seq_seq',
    GREATEST(
        COALESCE((SELECT max(append_seq) FROM audit_events), 0),
        COALESCE((SELECT max(chain_seq) FROM audit_events), 0),
        1
    ),
    true
);
ALTER SEQUENCE audit_events_append_seq_seq OWNED BY audit_events.append_seq;
ALTER TABLE audit_events
    ALTER COLUMN append_seq SET DEFAULT nextval('audit_events_append_seq_seq');
UPDATE audit_events SET append_seq = nextval('audit_events_append_seq_seq') WHERE append_seq IS NULL;
ALTER TABLE audit_events ALTER COLUMN append_seq SET NOT NULL;

-- Only linked rows participate in the chain; NULL rows are short-lived pending
-- outbox rows waiting for the linker.
CREATE INDEX IF NOT EXISTS audit_events_unlinked_idx
    ON audit_events (append_seq, append_pos)
    WHERE chain_seq = 0;

DROP INDEX IF EXISTS audit_events_chain_seq_key;
CREATE UNIQUE INDEX IF NOT EXISTS audit_events_chain_seq_key
    ON audit_events (chain_seq)
    WHERE chain_seq > 0;

-- The approver inbox query combines Subject, SERVICE owner and routed approver
-- branches with OR. Without matching indexes Postgres had to scan every
-- PENDING request (tens of thousands at 200k-device load) on every inbox call.
CREATE INDEX IF NOT EXISTS certificate_requests_pending_owner_idx
    ON certificate_requests (subject_owner_uuid, created_at, request_id)
    WHERE status = 'PENDING'
      AND subject_type = 'SERVICE'
      AND subject_owner_uuid IS NOT NULL;

CREATE INDEX IF NOT EXISTS certificate_requests_pending_approver_idx
    ON certificate_requests (approver_device_uuid, created_at, request_id)
    WHERE status = 'PENDING'
      AND approver_device_uuid IS NOT NULL;

-- The routed approver array usually repeats the primary device already served
-- by the btree branch. Subtract that primary before indexing so the GIN branch
-- only holds genuine secondary routes and the primary-only workload yields no
-- postings; COALESCE keeps legacy rows whose primary device is NULL searchable.
CREATE INDEX IF NOT EXISTS certificate_requests_pending_approvers_gin_idx
    ON certificate_requests USING gin (
        (COALESCE(approver_device_uuids - approver_device_uuid::text, approver_device_uuids))
    )
    WHERE status = 'PENDING';

-- The WORM exporter claims due rows in chain order. Covering PENDING and
-- FAILED linked rows in one partial index keeps the claim scan O(1) even while
-- a full-profile round leaves hundreds of thousands of pending rows. The two
-- older partial indexes were superseded by this one and only add per-row
-- insert cost on the audit hot path; the S1 outbox/request indexes are also
-- unused by current queries and multiply audit insert cost.
DROP INDEX IF EXISTS audit_events_worm_pending_idx;
DROP INDEX IF EXISTS audit_events_worm_retry_idx;
DROP INDEX IF EXISTS audit_events_outbox_idx;
DROP INDEX IF EXISTS audit_events_request_idx;
CREATE INDEX IF NOT EXISTS audit_events_worm_due_idx
    ON audit_events (chain_seq)
    WHERE outbox_state IN ('PENDING', 'FAILED') AND chain_seq > 0;
