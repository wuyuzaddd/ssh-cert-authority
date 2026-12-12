-- T12 two-person approval and policy-gated fallback.
-- approver_fallback_enabled is the policy kill switch; older rows keep the
-- historical fallback behaviour until they are re-evaluated.
-- approver_device_uuids is the ordered routed approver set (primary first) used
-- for the pending inbox and second-approver eligibility checks.
ALTER TABLE certificate_requests
    ADD COLUMN IF NOT EXISTS approver_fallback_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS approver_device_uuids jsonb NOT NULL DEFAULT '[]'::jsonb;
