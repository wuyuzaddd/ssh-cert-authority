-- S13/T161: ordinary certificate issuance shares the trust advisory lock so
-- concurrent signers can proceed in parallel, while CA key/bundle/KRL/trust
-- mutations keep the exclusive transaction-scoped lock in LockTrust.
--
-- 0023 remains immutable as published. This migration replaces only the body
-- of sshca_lock_trust_and_get_ca_key with the same signature, return shape and
-- single-round-trip fresh-snapshot read; the only change is the lock mode,
-- pg_advisory_xact_lock_shared on the same lock key 1397966915. The shared
-- transaction lock is held until the issuance transaction commits or rolls
-- back (across key validation and the signer call), so an exclusive
-- deprecate/revoke/rotation waits for every in-flight signer to finish and
-- subsequent issuance reads the new committed key state.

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
    PERFORM pg_advisory_xact_lock_shared(1397966915);
    RETURN QUERY
        SELECT k.key_id, k.algorithm, k.public_key, k.fingerprint_sha256, k.status,
               k.not_before, k.not_after, k.grace_period_ends_at, k.deprecated_at,
               k.revoked_at, k.revocation_reason, k.replaced_by_key_id, k.created_at
        FROM ca_keys k
        WHERE k.key_id = p_key_id;
END;
$$;
