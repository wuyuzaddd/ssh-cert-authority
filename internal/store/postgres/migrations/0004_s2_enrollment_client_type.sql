-- S2-FIX: client_type is authoritative on the one-time enrolment token.
--
-- 0002 creates the column for fresh databases. This migration upgrades
-- databases where 0002 was already applied before the fix. Existing tokens
-- default to LINUX_HEADLESS (the safe, non-approval capability); they cannot be
-- used to enrol a GUI device because the body client_type must match the token.

ALTER TABLE enrollment_tokens
    ADD COLUMN IF NOT EXISTS client_type text NOT NULL DEFAULT 'LINUX_HEADLESS';

ALTER TABLE enrollment_tokens
    ALTER COLUMN client_type DROP DEFAULT;

ALTER TABLE enrollment_tokens
    DROP CONSTRAINT IF EXISTS enrollment_tokens_client_type_check;

ALTER TABLE enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_client_type_check
    CHECK (client_type IN ('WINDOWS_GUI', 'LINUX_GUI', 'LINUX_HEADLESS', 'ANDROID_GUI'));
