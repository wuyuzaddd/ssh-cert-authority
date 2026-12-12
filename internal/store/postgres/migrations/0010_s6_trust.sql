-- S6 CA trust management.
--
-- trust_events is an internal management audit stream for CA key, bundle and
-- KRL changes. It is deliberately NOT the contract AuditEvent: the frozen
-- AuditEvent entity is bound to a RequestID and has no trust lifecycle types.
-- These rows are protected by Postgres permissions/backups only; S7 WORM and
-- hash chaining intentionally do not cover them (documented accepted risk).
--
-- The sequences allocate monotonic bundle/KRL versions. Gaps are acceptable
-- (nextval is non-transactional); ordering within a successful generation is
-- enforced by the trust service's advisory lock.

CREATE TABLE IF NOT EXISTS trust_events (
    event_id   uuid PRIMARY KEY,
    kind       text NOT NULL CHECK (kind IN (
        'CA_KEY_ADDED',
        'CA_KEY_DEPRECATED',
        'CA_KEY_REVOKED',
        'BUNDLE_GENERATED',
        'KRL_GENERATED'
    )),
    version    bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    key_id     text NOT NULL DEFAULT '',
    actor      text NOT NULL DEFAULT '',
    reason     text NOT NULL DEFAULT '',
    details    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS trust_events_created_idx
    ON trust_events (created_at, event_id);

CREATE INDEX IF NOT EXISTS trust_events_key_idx
    ON trust_events (key_id, created_at)
    WHERE key_id <> '';

CREATE SEQUENCE IF NOT EXISTS bundle_version_seq;
CREATE SEQUENCE IF NOT EXISTS krl_version_seq;

-- If a database already contains bundles/KRL versions (for example a restored
-- snapshot), continue above the existing maximum instead of colliding with it.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM bundles) THEN
        PERFORM setval('bundle_version_seq', GREATEST((SELECT max(bundle_version) FROM bundles), 1), true);
    END IF;
    IF EXISTS (SELECT 1 FROM krl_versions) THEN
        PERFORM setval('krl_version_seq', GREATEST((SELECT max(krl_version) FROM krl_versions), 1), true);
    END IF;
END $$;
