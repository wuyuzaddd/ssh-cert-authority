-- S13/T157: remove indexes that only added write amplification to the measured
-- hot paths. Idempotency expiry cleanup is not implemented; expiry scanning is
-- a once-per-minute bounded query; and WORM export uses the chain_seq order
-- index plus a monotonic exporter cursor instead of per-row due-index writes
-- (which also prevented HOT updates when a row became PUBLISHED).
DROP INDEX IF EXISTS idempotency_keys_expiry_idx;
DROP INDEX IF EXISTS certificate_requests_expiry_idx;
DROP INDEX IF EXISTS audit_events_worm_due_idx;
