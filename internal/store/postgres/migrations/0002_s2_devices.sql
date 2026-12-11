-- S2 device identity, enrolment, mTLS binding and revocation.
-- S1 created devices/subjects with the base columns. S2 adds the mTLS binding,
-- optimistic revision, one-time enrolment tokens, device-management audit
-- records, the next-KRL queue and the BreakGlass cache used for clearance.

ALTER TABLE devices ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS mtls_fingerprint_sha256 text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS mtls_not_after timestamptz NULL;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS revocation_reason text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS revoked_by text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS devices_approval_lifecycle_idx
    ON devices (approval_capable, last_approval_at, last_seen_at)
    WHERE approval_capable = true AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token_hash          text PRIMARY KEY,
    device_uuid         uuid NOT NULL,
    client_type         text NOT NULL CHECK (client_type IN ('WINDOWS_GUI', 'LINUX_GUI', 'LINUX_HEADLESS', 'ANDROID_GUI')),
    subject_uuid        uuid NOT NULL,
    subject_account     text NOT NULL,
    subject_type        text NOT NULL CHECK (subject_type IN ('HUMAN', 'SERVICE')),
    owner_subject_uuid  uuid NULL,
    expires_at          timestamptz NOT NULL,
    used_at             timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT enrollment_tokens_subject_rule CHECK (
        (subject_type = 'SERVICE' AND owner_subject_uuid IS NOT NULL)
        OR (subject_type = 'HUMAN' AND owner_subject_uuid IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS enrollment_tokens_device_idx
    ON enrollment_tokens (device_uuid);

CREATE TABLE IF NOT EXISTS device_events (
    event_id     uuid PRIMARY KEY,
    device_uuid  uuid NOT NULL,
    event_type   text NOT NULL CHECK (event_type IN (
        'DEVICE_ENROLLED',
        'DEVICE_REVOKED',
        'APPROVAL_CAPABILITY_REVOKED'
    )),
    actor        text NOT NULL DEFAULT '',
    reason       text NOT NULL DEFAULT '',
    details      jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS device_events_device_idx
    ON device_events (device_uuid, created_at);

-- S6 consumes unassigned rows (krl_version IS NULL) to build the next KRL.
-- S2 only records intent; it does not generate KRL binary.
CREATE TABLE IF NOT EXISTS pending_revocations (
    revocation_id uuid PRIMARY KEY,
    serial        text NOT NULL CHECK (serial ~ '^[0-9]{1,40}$'),
    ca_key_id     text NOT NULL,
    request_id    uuid NULL,
    device_uuid   uuid NULL,
    reason        text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL,
    krl_version   bigint NULL,
    CONSTRAINT pending_revocations_unique UNIQUE (ca_key_id, serial)
);

CREATE INDEX IF NOT EXISTS pending_revocations_pending_idx
    ON pending_revocations (created_at)
    WHERE krl_version IS NULL;

-- S12 populates this table when it pre-issues offline cache certificates.
-- S2 clears entries and queues their serials for revocation.
CREATE TABLE IF NOT EXISTS break_glass_cache (
    cache_id     uuid PRIMARY KEY,
    device_uuid  uuid NOT NULL,
    request_id   uuid NULL,
    serial       text NOT NULL CHECK (serial ~ '^[0-9]{1,40}$'),
    ca_key_id    text NOT NULL,
    expires_at   timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    cleared_at   timestamptz NULL,
    clear_reason text NOT NULL DEFAULT '',
    CONSTRAINT break_glass_cache_unique UNIQUE (ca_key_id, serial)
);

CREATE INDEX IF NOT EXISTS break_glass_cache_device_idx
    ON break_glass_cache (device_uuid)
    WHERE cleared_at IS NULL;
