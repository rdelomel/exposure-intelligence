-- Phase 7 (step 2): bind profiles and investigations to an account.
-- Existing rows stay NULL (synthetic test data / pre-auth); every new create requires a session.

ALTER TABLE identity_profiles ADD COLUMN account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_identity_profiles_account ON identity_profiles(account_id);

ALTER TABLE investigations ADD COLUMN account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_investigations_account ON investigations(account_id);
