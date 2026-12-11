-- T10 approval trust chain: register the device signing key at enrolment.
-- The key is the PKIX PEM public key from the enrollment CSR (the same key
-- bound into the device mTLS certificate). Approval assertions verify against
-- this key, so a stolen approver token alone cannot decide a request.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS signing_public_key_pem text NOT NULL DEFAULT '';
