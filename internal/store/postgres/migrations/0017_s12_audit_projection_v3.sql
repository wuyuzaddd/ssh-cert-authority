-- T135: v1.5.0 audit projection allowlist (projection_version=3).
--
-- Contract v1.5.0 adds nine BREAK_GLASS_ACTIVATION fields to the projected
-- AuditEvent. Rows already written keep their stored projection_version and
-- record_hash: v1 is the frozen v1.3.0 allowlist and v2 is the frozen v1.4.0
-- allowlist. New rows are written by the CA with projection_version=3.
--
-- Existing rows keep the 0015 column default (v1) because they were hashed
-- before projection_version existed; application appends always set 3
-- explicitly. The check constraint is widened, never narrowed, so mixed
-- historical chains remain readable and verifiable.
ALTER TABLE audit_events
    DROP CONSTRAINT IF EXISTS audit_events_projection_version_check;

ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_projection_version_check
    CHECK (projection_version IN (1, 2, 3));
