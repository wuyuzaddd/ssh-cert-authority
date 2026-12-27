-- S13/T157: combine the transaction-scoped advisory lock and the follow-up read
-- in one server-side round trip without the READ COMMITTED snapshot hazard.
-- A single outer SELECT that calls pg_advisory_xact_lock and joins the table in
-- the same statement keeps the snapshot taken before the lock wait, so a
-- concurrent writer's committed idempotency/audit-batch row would be invisible.
-- A VOLATILE PL/pgSQL function takes a fresh snapshot for the RETURN QUERY
-- after the lock is acquired, preserving read-your-writes-after-lock semantics
-- while keeping the wire round trip at one statement.

CREATE OR REPLACE FUNCTION sshca_lock_and_get_idempotency(
    p_lock_key text,
    p_scope text,
    p_key text
) RETURNS TABLE (
    scope text,
    idempotency_key text,
    request_hash text,
    status_code integer,
    response jsonb,
    created_at timestamptz,
    expires_at timestamptz
) LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_lock_key, 0));
    RETURN QUERY
        SELECT k.scope, k.idempotency_key, k.request_hash, k.status_code,
               k.response, k.created_at, k.expires_at
        FROM idempotency_keys k
        WHERE k.scope = p_scope AND k.idempotency_key = p_key;
END;
$$;

CREATE OR REPLACE FUNCTION sshca_lock_and_get_audit_batch(
    p_lock_key text,
    p_batch_id uuid
) RETURNS TABLE (
    batch_id uuid,
    device_uuid uuid,
    batch_hash text,
    canonical_bytes bytea,
    signature jsonb,
    receipt jsonb,
    received_at timestamptz
) LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_lock_key, 0));
    RETURN QUERY
        SELECT b.batch_id, b.device_uuid, b.batch_hash, b.canonical_bytes,
               b.signature, b.receipt, b.received_at
        FROM audit_batches b
        WHERE b.batch_id = p_batch_id;
END;
$$;
