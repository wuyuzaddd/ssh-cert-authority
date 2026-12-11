-- S3 policy routing metadata persisted with certificate requests.
-- approver_fallback_seconds is the policy-controlled fallback window; zero
-- means "use the service default".

ALTER TABLE certificate_requests
    ADD COLUMN IF NOT EXISTS approver_fallback_seconds integer NOT NULL DEFAULT 0;
