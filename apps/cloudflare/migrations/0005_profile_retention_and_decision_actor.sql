-- Phase 5: retention for identity profiles and decision attribution.
-- Profiles follow the same ephemeral policy as free investigation results.

ALTER TABLE identity_profiles ADD COLUMN expires_at TEXT;
ALTER TABLE identity_profiles ADD COLUMN retention_class TEXT NOT NULL DEFAULT 'ephemeral';

-- Profiles created before this migration are synthetic test data: expire them immediately.
UPDATE identity_profiles SET expires_at = created_at WHERE expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_identity_profiles_expiry
    ON identity_profiles(expires_at);

-- Every status decision records who made it. Clients can no longer decide;
-- values are 'system' (server-derived) or a source adapter id in future.
ALTER TABLE identity_relationship_decisions ADD COLUMN decided_by TEXT NOT NULL DEFAULT 'system';
