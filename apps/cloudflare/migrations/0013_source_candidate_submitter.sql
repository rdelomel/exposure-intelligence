-- Phase 13: attribute source suggestions to the submitting account.
ALTER TABLE source_candidates ADD COLUMN submitted_by_account_id TEXT REFERENCES accounts(id);
CREATE INDEX IF NOT EXISTS idx_source_candidates_submitter
    ON source_candidates(submitted_by_account_id, created_at);
