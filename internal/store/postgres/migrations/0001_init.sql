-- S1 baseline schema for the /v1 CA service.
-- This migration is applied exactly once by schema_migrations. Statements also
-- use IF NOT EXISTS so an operator re-running the file manually on an empty
-- database is safe.

CREATE TABLE IF NOT EXISTS subjects (
    subject_uuid       uuid PRIMARY KEY,
    subject_account    text NOT NULL,
    subject_type       text NOT NULL CHECK (subject_type IN ('HUMAN', 'SERVICE')),
    owner_subject_uuid uuid NULL,
    display_name       text NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT subjects_owner_rule CHECK (
        (subject_type = 'SERVICE' AND owner_subject_uuid IS NOT NULL)
        OR (subject_type = 'HUMAN' AND owner_subject_uuid IS NULL)
    )
);

CREATE TABLE IF NOT EXISTS devices (
    device_uuid         uuid PRIMARY KEY,
    hostname            text NOT NULL,
    platform            text NOT NULL CHECK (platform IN ('LINUX', 'WINDOWS', 'MACOS', 'OTHER')),
    client_type         text NOT NULL CHECK (client_type IN ('WINDOWS_GUI', 'LINUX_GUI', 'LINUX_HEADLESS', 'ANDROID_GUI')),
    approval_capable    boolean NOT NULL DEFAULT false,
    subject_uuid        uuid NOT NULL,
    last_seen_at        timestamptz NULL,
    last_approval_at    timestamptz NULL,
    approval_revoked_at timestamptz NULL,
    revoked_at          timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT devices_only_gui_approve CHECK (
        approval_capable = false OR client_type IN ('WINDOWS_GUI', 'LINUX_GUI', 'ANDROID_GUI')
    )
);

CREATE TABLE IF NOT EXISTS certificate_requests (
    request_id                      uuid PRIMARY KEY,
    status                          text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'ISSUED', 'DENIED', 'EXPIRED', 'CANCELLED', 'FAILED')),
    revision                        bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    created_at                      timestamptz NOT NULL,
    updated_at                      timestamptz NOT NULL,
    expires_at                      timestamptz NOT NULL,

    requested_ttl_seconds           integer NOT NULL CHECK (requested_ttl_seconds > 0),
    effective_ttl_seconds           integer NOT NULL CHECK (effective_ttl_seconds > 0),
    certificate_purpose             text NOT NULL DEFAULT 'STANDARD' CHECK (certificate_purpose IN ('STANDARD', 'BREAK_GLASS_CACHE')),
    break_glass_entitlement_id      text NOT NULL DEFAULT '',

    principals                      text[] NOT NULL CHECK (cardinality(principals) BETWEEN 1 AND 16),
    public_key                      text NOT NULL,
    public_key_fingerprint_sha256   text NOT NULL DEFAULT '',

    subject_uuid                    uuid NOT NULL,
    subject_account                 text NOT NULL DEFAULT '',
    subject_type                    text NOT NULL CHECK (subject_type IN ('HUMAN', 'SERVICE')),
    subject_owner_uuid              uuid NULL,
    approver_device_uuid            uuid NULL,

    initiator_uuid                  uuid NOT NULL,
    initiator_hostname              text NOT NULL DEFAULT '',
    initiator_ip                    text NOT NULL DEFAULT '',
    initiator_platform              text NULL,
    initiator_account               text NOT NULL DEFAULT '',

    target_uuid                     uuid NOT NULL,
    target_hostname                 text NOT NULL DEFAULT '',
    target_ip                       text NOT NULL DEFAULT '',

    connection_mode                 text NOT NULL CHECK (connection_mode IN ('DIRECT', 'VIA_TRANSPORT_HOP')),
    app_context                     text NOT NULL,
    app_context_source              text NOT NULL CHECK (app_context_source IN ('DECLARED', 'PROCESS_TREE', 'UNAVAILABLE')),

    transport_hop_uuid              uuid NULL,
    transport_hop_hostname          text NOT NULL DEFAULT '',
    transport_hop_ip                text NOT NULL DEFAULT '',
    transport_hop_session_id        text NOT NULL DEFAULT '',

    required_approvals              integer NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 0 AND 2),
    single_device_mode              boolean NOT NULL DEFAULT false,

    policy_id                       text NOT NULL DEFAULT '',
    policy_reasons                  jsonb NOT NULL DEFAULT '[]'::jsonb,

    decision                        jsonb NULL,
    failure                         jsonb NULL,
    certificate                     jsonb NULL,

    CONSTRAINT certificate_requests_single_device_rule CHECK (
        single_device_mode = false OR required_approvals <= 1
    ),
    CONSTRAINT certificate_requests_transport_hop_rule CHECK (
        (connection_mode = 'DIRECT'
            AND transport_hop_uuid IS NULL
            AND transport_hop_hostname = ''
            AND transport_hop_ip = ''
            AND transport_hop_session_id = '')
        OR
        (connection_mode = 'VIA_TRANSPORT_HOP'
            AND transport_hop_uuid IS NOT NULL
            AND transport_hop_hostname <> ''
            AND transport_hop_ip <> '')
    )
);

CREATE INDEX IF NOT EXISTS certificate_requests_expiry_idx
    ON certificate_requests (status, expires_at)
    WHERE status = 'PENDING';

CREATE TABLE IF NOT EXISTS approvals (
    approval_id            uuid PRIMARY KEY,
    request_id             uuid NOT NULL REFERENCES certificate_requests (request_id) ON DELETE CASCADE,
    approver_subject_uuid  uuid NOT NULL,
    approver_account       text NOT NULL DEFAULT '',
    approver_device_uuid   uuid NULL,
    decision               text NOT NULL CHECK (decision IN ('APPROVE', 'DENY')),
    reason                 text NOT NULL DEFAULT '',
    auth_method            text NOT NULL DEFAULT '',
    decided_at             timestamptz NOT NULL,
    request_revision       bigint NOT NULL CHECK (request_revision >= 0),
    CONSTRAINT approvals_one_per_subject UNIQUE (request_id, approver_subject_uuid)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope            text NOT NULL,
    idempotency_key  text NOT NULL,
    request_hash     text NOT NULL,
    status_code      integer NOT NULL,
    response         jsonb NOT NULL,
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    PRIMARY KEY (scope, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idempotency_keys_expiry_idx
    ON idempotency_keys (expires_at);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id          uuid PRIMARY KEY,
    schema_version    text NOT NULL,
    request_id        uuid NOT NULL,
    event_type        text NOT NULL,
    event_time        timestamptz NOT NULL,
    recorded_at       timestamptz NOT NULL,
    payload           jsonb NOT NULL,
    prev_record_hash  text NOT NULL DEFAULT '',
    record_hash       text NOT NULL DEFAULT '',
    outbox_state      text NOT NULL DEFAULT 'PENDING' CHECK (outbox_state IN ('PENDING', 'PUBLISHED', 'FAILED')),
    published_at      timestamptz NULL
);

CREATE INDEX IF NOT EXISTS audit_events_outbox_idx
    ON audit_events (outbox_state, recorded_at);

CREATE INDEX IF NOT EXISTS audit_events_request_idx
    ON audit_events (request_id, event_time);

-- S6 owns CA key lifecycle/bundle/KRL behaviour. The tables exist in S1 so the
-- schema is stable for later sessions, but S1 does not read or write them.
CREATE TABLE IF NOT EXISTS ca_keys (
    key_id             text PRIMARY KEY,
    algorithm          text NOT NULL,
    public_key         text NOT NULL,
    fingerprint_sha256 text NOT NULL UNIQUE,
    status             text NOT NULL CHECK (status IN ('ACTIVE', 'DEPRECATED', 'REVOKED')),
    not_before         timestamptz NOT NULL,
    not_after          timestamptz NULL,
    grace_period_ends_at timestamptz NULL,
    deprecated_at      timestamptz NULL,
    revoked_at         timestamptz NULL,
    revocation_reason  text NULL,
    replaced_by_key_id text NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS bundles (
    bundle_version bigint PRIMARY KEY,
    schema_version text NOT NULL DEFAULT '1.0',
    generated_at   timestamptz NOT NULL,
    etag           text NOT NULL DEFAULT '',
    payload        jsonb NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS krl_versions (
    krl_version  bigint PRIMARY KEY,
    generated_at timestamptz NOT NULL,
    etag         text NOT NULL DEFAULT '',
    krl          bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS break_glass_entitlements (
    entitlement_id text PRIMARY KEY,
    subject_uuid   uuid NOT NULL,
    target_uuids   uuid[] NOT NULL DEFAULT '{}',
    max_targets    integer NOT NULL DEFAULT 5 CHECK (max_targets BETWEEN 1 AND 5),
    ttl_seconds    integer NOT NULL DEFAULT 86400 CHECK (ttl_seconds BETWEEN 300 AND 604800),
    not_before     timestamptz NOT NULL,
    not_after      timestamptz NOT NULL,
    approved_by    text NOT NULL DEFAULT '',
    revoked_at     timestamptz NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
