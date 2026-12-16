-- T133: BreakGlass entitlement management API persistence.
-- S1 created the entitlement/cache tables. The v1.5.0 contract adds the
-- entitlement reason/revocation_reason fields and links cache certificates to
-- their entitlement so revocation can queue unexpired cache serials for KRL.

ALTER TABLE break_glass_entitlements
    ADD COLUMN IF NOT EXISTS reason text NOT NULL DEFAULT '';
ALTER TABLE break_glass_entitlements
    ADD COLUMN IF NOT EXISTS revocation_reason text NULL;

ALTER TABLE break_glass_cache
    ADD COLUMN IF NOT EXISTS entitlement_id text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS break_glass_cache_entitlement_idx
    ON break_glass_cache (entitlement_id)
    WHERE cleared_at IS NULL;
