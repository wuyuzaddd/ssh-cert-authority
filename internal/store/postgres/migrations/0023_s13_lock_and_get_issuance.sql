-- S13/T157: single-round-trip lock-and-read helpers for the per-issuance
-- trust and device-authority critical sections. Each helper acquires its
-- transaction-scoped advisory lock before issuing RETURN QUERY, so the read
-- obtains a fresh READ COMMITTED snapshot and cannot miss a mutation that
-- committed while the caller waited on the lock.

CREATE OR REPLACE FUNCTION sshca_lock_trust_and_get_ca_key(
    p_key_id text
) RETURNS TABLE (
    key_id text,
    algorithm text,
    public_key text,
    fingerprint_sha256 text,
    status text,
    not_before timestamptz,
    not_after timestamptz,
    grace_period_ends_at timestamptz,
    deprecated_at timestamptz,
    revoked_at timestamptz,
    revocation_reason text,
    replaced_by_key_id text,
    created_at timestamptz
) LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(1397966915);
    RETURN QUERY
        SELECT k.key_id, k.algorithm, k.public_key, k.fingerprint_sha256, k.status,
               k.not_before, k.not_after, k.grace_period_ends_at, k.deprecated_at,
               k.revoked_at, k.revocation_reason, k.replaced_by_key_id, k.created_at
        FROM ca_keys k
        WHERE k.key_id = p_key_id;
END;
$$;

CREATE OR REPLACE FUNCTION sshca_lock_device_and_get_request(
    p_request_id uuid
) RETURNS TABLE (
    request_id uuid,
    status text,
    revision bigint,
    created_at timestamptz,
    updated_at timestamptz,
    expires_at timestamptz,
    requested_ttl_seconds integer,
    effective_ttl_seconds integer,
    certificate_purpose text,
    break_glass_entitlement_id text,
    principals text[],
    public_key text,
    public_key_fingerprint_sha256 text,
    subject_uuid uuid,
    subject_account text,
    subject_type text,
    subject_owner_uuid uuid,
    approver_device_uuid uuid,
    initiator_uuid uuid,
    initiator_hostname text,
    initiator_ip text,
    initiator_platform text,
    initiator_account text,
    target_uuid uuid,
    target_hostname text,
    target_ip text,
    connection_mode text,
    app_context text,
    app_context_source text,
    transport_hop_uuid uuid,
    transport_hop_hostname text,
    transport_hop_ip text,
    transport_hop_session_id text,
    required_approvals integer,
    single_device_mode boolean,
    approver_fallback_seconds integer,
    approver_fallback_enabled boolean,
    approver_device_uuids jsonb,
    allow_cross_subject_approver boolean,
    approver_routing_reason text,
    policy_id text,
    policy_reasons jsonb,
    policy_decision text,
    policy_denied boolean,
    certificate_options jsonb,
    decision jsonb,
    failure jsonb,
    certificate jsonb,
    purged_at timestamptz,
    observed_source_ip text,
    effective_public_ip text,
    ip_resolution text,
    declared_ip_class text,
    observed_ip_class text,
    device_uuid text,
    device_revoked_at timestamptz
) LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    v_device text;
BEGIN
    SELECT lower(r.initiator_uuid::text) INTO v_device
    FROM certificate_requests r
    WHERE r.request_id = p_request_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(
        encode(sha256(
            convert_to('break_glass_device', 'UTF8') ||
            decode('00', 'hex') ||
            convert_to(v_device, 'UTF8')
        ), 'hex'), 0));
    RETURN QUERY
        SELECT r.request_id, r.status, r.revision, r.created_at, r.updated_at, r.expires_at,
               r.requested_ttl_seconds, r.effective_ttl_seconds, r.certificate_purpose,
               r.break_glass_entitlement_id, r.principals, r.public_key,
               r.public_key_fingerprint_sha256, r.subject_uuid, r.subject_account,
               r.subject_type, r.subject_owner_uuid, r.approver_device_uuid,
               r.initiator_uuid, r.initiator_hostname, r.initiator_ip, r.initiator_platform,
               r.initiator_account, r.target_uuid, r.target_hostname, r.target_ip,
               r.connection_mode, r.app_context, r.app_context_source,
               r.transport_hop_uuid, r.transport_hop_hostname, r.transport_hop_ip,
               r.transport_hop_session_id, r.required_approvals, r.single_device_mode,
               r.approver_fallback_seconds, r.approver_fallback_enabled,
               r.approver_device_uuids, r.allow_cross_subject_approver,
               r.approver_routing_reason, r.policy_id, r.policy_reasons, r.policy_decision,
               r.policy_denied, r.certificate_options, r.decision, r.failure, r.certificate,
               r.purged_at, r.observed_source_ip, r.effective_public_ip, r.ip_resolution,
               r.declared_ip_class, r.observed_ip_class, d.device_uuid::text, d.revoked_at
        FROM certificate_requests r
        LEFT JOIN devices d ON d.device_uuid = r.initiator_uuid
        WHERE r.request_id = p_request_id;
END;
$$;
