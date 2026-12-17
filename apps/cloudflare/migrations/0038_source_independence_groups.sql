-- Record source-publisher independence separately from source permission.
-- Backfilled groups are provisional: a source is not considered reviewed until a
-- human administrator explicitly confirms the publisher relationship.
ALTER TABLE source_registry ADD COLUMN independence_group TEXT;
ALTER TABLE source_registry ADD COLUMN independence_reviewed_at TEXT;
ALTER TABLE source_registry ADD COLUMN independence_reviewed_by TEXT;

UPDATE source_registry
SET independence_group = source_id
WHERE independence_group IS NULL;

CREATE INDEX IF NOT EXISTS idx_source_registry_independence_group
    ON source_registry(independence_group);
