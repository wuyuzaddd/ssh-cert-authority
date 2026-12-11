-- T13 request retention: keep a tombstone so polling an EXPIRED request after
-- cleanup returns 410 REQUEST_EXPIRED instead of 404. Purged rows are retained
-- for audit/tombstone purposes; cleanup never deletes the request row here.
ALTER TABLE certificate_requests
    ADD COLUMN IF NOT EXISTS purged_at timestamptz NULL,
    ADD COLUMN IF NOT EXISTS observed_source_ip text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS effective_public_ip text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ip_resolution text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS declared_ip_class text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS observed_ip_class text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS certificate_requests_purge_idx
    ON certificate_requests (updated_at, request_id)
    WHERE status = 'EXPIRED' AND purged_at IS NULL;
