-- T60: purge-aware audit chain anchor.
--
-- audit_chain.last_seq/last_hash anchor the tail so a deleted last record is
-- detectable. Hot-retention purging also removes a prefix of audit_events,
-- which used to make BackfillAuditChain and the verifiers demand that chain_seq
-- start at 1. start_seq/start_hash are the matching head anchor: the earliest
-- surviving chain_seq and the predecessor hash that record links to.
--
-- New databases start at genesis (1 / 64 zeros). Existing databases are
-- derived from the surviving rows so a database that was already purged once
-- migrates and restarts instead of failing forever:
--   * non-empty table: min(chain_seq) and that row's prev_record_hash;
--   * empty table:     last_seq + 1 and last_hash (the head did not move).
--
-- A pre-S7 database that has not been hash-backfilled yet has empty
-- prev_record_hash values. Its chain still starts at 1, so the anchor falls
-- back to genesis there; BackfillAuditChain fills the row hashes immediately
-- after migrations. The columns are added without defaults first so the
-- derivation sees the real row values instead of a pre-filled default.

ALTER TABLE audit_chain
    ADD COLUMN IF NOT EXISTS start_seq bigint;
ALTER TABLE audit_chain
    ADD COLUMN IF NOT EXISTS start_hash text;

INSERT INTO audit_chain (id, last_seq, last_hash)
VALUES (1, 0, repeat('0', 64))
ON CONFLICT (id) DO NOTHING;

UPDATE audit_chain AS chain
SET start_seq = COALESCE(derived.start_seq, chain.last_seq + 1),
    start_hash = CASE
        WHEN derived.start_seq IS NULL THEN chain.last_hash
        WHEN derived.start_seq = 1 THEN COALESCE(NULLIF(derived.start_hash, ''), repeat('0', 64))
        ELSE COALESCE(NULLIF(derived.start_hash, ''), chain.last_hash)
    END
FROM (
    SELECT min(chain_seq) AS start_seq,
           (SELECT prev_record_hash FROM audit_events ORDER BY chain_seq LIMIT 1) AS start_hash
    FROM audit_events
) AS derived
WHERE chain.id = 1
  AND (chain.start_seq IS NULL OR chain.start_hash IS NULL);

ALTER TABLE audit_chain
    ALTER COLUMN start_seq SET DEFAULT 1;
ALTER TABLE audit_chain
    ALTER COLUMN start_hash SET DEFAULT repeat('0', 64);

UPDATE audit_chain
SET start_seq = COALESCE(start_seq, 1),
    start_hash = COALESCE(start_hash, repeat('0', 64))
WHERE id = 1;

ALTER TABLE audit_chain
    ALTER COLUMN start_seq SET NOT NULL;
ALTER TABLE audit_chain
    ALTER COLUMN start_hash SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'audit_chain_start_seq_check'
          AND conrelid = 'audit_chain'::regclass
    ) THEN
        ALTER TABLE audit_chain
            ADD CONSTRAINT audit_chain_start_seq_check
            CHECK (start_seq >= 1);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'audit_chain_start_hash_check'
          AND conrelid = 'audit_chain'::regclass
    ) THEN
        ALTER TABLE audit_chain
            ADD CONSTRAINT audit_chain_start_hash_check
            CHECK (start_hash ~ '^[0-9a-f]{64}$');
    END IF;
END $$;
