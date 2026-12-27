-- S13/T157: materialize secondary approver routes in a small btree-indexed
-- table instead of probing a GIN jsonb expression on every pending-inbox page.
-- The GIN index carried every pending request's secondary UUIDs (and its
-- pending list was scanned on each inbox query), which forced either a full
-- pending-table scan or a slow GIN probe as the request table grew.
CREATE TABLE IF NOT EXISTS certificate_request_secondary_routes (
    approver_device_uuid text NOT NULL,
    request_id           uuid NOT NULL REFERENCES certificate_requests (request_id) ON DELETE CASCADE,
    PRIMARY KEY (approver_device_uuid, request_id)
);

CREATE INDEX IF NOT EXISTS certificate_request_secondary_routes_request_idx
    ON certificate_request_secondary_routes (request_id);

INSERT INTO certificate_request_secondary_routes (approver_device_uuid, request_id)
SELECT DISTINCT route, r.request_id
FROM certificate_requests r
CROSS JOIN LATERAL jsonb_array_elements_text(r.approver_device_uuids) AS route
WHERE r.status = 'PENDING'
  AND route <> ''
  AND (r.approver_device_uuid IS NULL OR route <> r.approver_device_uuid::text)
ON CONFLICT DO NOTHING;

DROP INDEX IF EXISTS certificate_requests_pending_approvers_gin_idx;
