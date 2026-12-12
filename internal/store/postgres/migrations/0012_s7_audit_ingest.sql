-- T58: S7 audit batch ingestion, WORM export bookkeeping and retention.
--
-- audit_batches is the idempotency and provenance record for batches uploaded
-- through POST /v1/audit/events. canonical_bytes is the exact RFC 8785 byte
-- string the device signed; signature and receipt retain the wire objects so a
-- replay returns the original receipt without re-deriving it.
--
-- audit_events keeps the canonical outbox row and adds the batch provenance and
-- WORM forwarder bookkeeping. Existing rows written by the CA are source=CA and
-- have no batch_id. All WORM columns are forwarder metadata, never part of the
-- projected AuditEvent or the hash-chain preimage.

CREATE TABLE IF NOT EXISTS audit_batches (
    batch_id        uuid PRIMARY KEY,
    device_uuid     uuid NOT NULL,
    batch_hash      text NOT NULL CHECK (batch_hash ~ '^[0-9a-f]{64}$'),
    canonical_bytes bytea NOT NULL,
    signature       jsonb NOT NULL,
    receipt         jsonb NOT NULL,
    received_at     timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_batches_device_idx
    ON audit_batches (device_uuid, received_at);

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS batch_id uuid NULL;
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'CA';
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS worm_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NULL;
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS last_error text NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'audit_events_worm_attempts_nonnegative'
          AND conrelid = 'audit_events'::regclass
    ) THEN
        ALTER TABLE audit_events
            ADD CONSTRAINT audit_events_worm_attempts_nonnegative
            CHECK (worm_attempts >= 0);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS audit_events_batch_idx
    ON audit_events (batch_id)
    WHERE batch_id IS NOT NULL;

-- The forwarder claims PENDING rows in chain order. The partial index keeps the
-- hot path small even when the retained table is large.
CREATE INDEX IF NOT EXISTS audit_events_worm_pending_idx
    ON audit_events (chain_seq)
    WHERE outbox_state = 'PENDING';

CREATE INDEX IF NOT EXISTS audit_events_worm_retry_idx
    ON audit_events (next_attempt_at)
    WHERE outbox_state = 'PENDING';
