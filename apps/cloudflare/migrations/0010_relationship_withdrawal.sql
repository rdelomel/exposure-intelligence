-- Phase 10: relationship withdrawal is a lifecycle event, not destructive deletion.
-- Preserve the relationship and its decision history for auditability while marking it inactive.
ALTER TABLE identity_relationships ADD COLUMN withdrawn_at TEXT;
CREATE INDEX IF NOT EXISTS idx_identity_relationships_withdrawn
    ON identity_relationships(withdrawn_at);
