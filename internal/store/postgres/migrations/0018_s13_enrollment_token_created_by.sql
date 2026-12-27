-- S13/T147: record which operator or provisioning tool issued a one-time
-- enrolment token. Only the token hash is stored; the plaintext is never
-- persisted.

ALTER TABLE enrollment_tokens
    ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT '';
