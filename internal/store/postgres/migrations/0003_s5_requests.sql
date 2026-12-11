-- S5 certificate request/approval API.
-- S1 did not persist the requested OpenSSH certificate options; issuance needs
-- the exact options the caller submitted so the signer can apply policy and
-- produce deterministic extensions/critical options.

ALTER TABLE certificate_requests
    ADD COLUMN IF NOT EXISTS certificate_options jsonb NULL,
    ADD COLUMN IF NOT EXISTS policy_decision text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS policy_denied boolean NOT NULL DEFAULT false;

-- Approval inbox: PENDING requests for one Subject ordered by creation.
CREATE INDEX IF NOT EXISTS certificate_requests_pending_subject_idx
    ON certificate_requests (subject_uuid, created_at, request_id)
    WHERE status = 'PENDING';
