-- T121: explicit per-row audit projection versioning and device event cursor.
--
-- The record hash is computed over the projected contract AuditEvent. The
-- contract v1.4.0 added six approval/LocalGrant fields to that projection, so
-- rows written before T115 keep the frozen v1.3.0 preimage while new rows use
-- v1.4.0. projection_version records which allowlist hashed the row; the
-- migration never rewrites an existing record_hash or payload.
--
-- Existing rows are v1 by construction in a released database. If an
-- unreleased T115 build already wrote v2-hash rows, BackfillAuditChain (run by
-- Migrate immediately after migrations) detects the mismatch and fails closed.
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS projection_version smallint NOT NULL DEFAULT 1;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'audit_events_projection_version_check'
          AND conrelid = 'audit_events'::regclass
    ) THEN
        ALTER TABLE audit_events
            ADD CONSTRAINT audit_events_projection_version_check
            CHECK (projection_version IN (1, 2));
    END IF;
END $$;

-- Device lifecycle event keyset pagination is newest-first by
-- (created_at DESC, event_id DESC) within one device.
CREATE INDEX IF NOT EXISTS device_events_device_cursor_idx
    ON device_events (device_uuid, created_at DESC, event_id DESC);
