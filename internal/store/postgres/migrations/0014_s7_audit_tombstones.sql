-- T61: per-batch WORM files and hot-retention tombstones.
--
-- WORM export now writes exactly one complete batch per file, so hot-retention
-- purging can remove every hot row of a batch while the immutable file keeps the
-- full record. What the purged rows still have to answer is deduplication: a
-- device that retries an upload after the hot window closed must not create a
-- second copy of an event that is already committed to WORM.
--
-- audit_event_tombstones is that dedup index. It is written in the same
-- transaction as the DELETE of the hot row, before the row disappears:
--
--   * event_id      the identity a retry reuses (and the chain reference an
--                   operator searches for in the WORM files);
--   * batch_id      the audit_batches provenance row (NULL for CA events);
--   * content_hash  SHA-256 of the canonical payload with the server-owned
--                   Prev_Record_Hash/Record_Hash fields removed. It is the same
--                   identity AppendAudit/EventPayloadEqual compare, so a retry
--                   with identical content is a duplicate and a retry with
--                   different content is a conflict;
--   * device_uuid   the uploading device for a DEVICE event, so a tombstoned
--                   event is only a duplicate for the device that wrote it;
--   * purged_at     when the hot row was removed.
--
-- No foreign key to audit_batches: 0014 also allows deleting a batch only once
-- every hot event referencing it is gone and its tombstone is written, so a
-- retained tombstone may legitimately outlive its batch row. The WORM file is
-- the long-lived copy of both the batch canonical bytes and the events.

CREATE TABLE IF NOT EXISTS audit_event_tombstones (
    event_id     uuid PRIMARY KEY,
    batch_id     uuid NULL,
    content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    device_uuid  uuid NULL,
    purged_at    timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_event_tombstones_batch_idx
    ON audit_event_tombstones (batch_id)
    WHERE batch_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS audit_event_tombstones_device_idx
    ON audit_event_tombstones (device_uuid, purged_at)
    WHERE device_uuid IS NOT NULL;
