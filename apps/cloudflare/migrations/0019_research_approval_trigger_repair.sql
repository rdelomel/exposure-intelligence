-- Repair the approval guards from migration 0017.
-- The remote migration ledger recorded 0017, but the expected triggers were
-- absent from sqlite_master. CREATE TRIGGER IF NOT EXISTS makes this additive
-- repair safe for databases where the original triggers already exist.

CREATE TRIGGER IF NOT EXISTS trg_research_target_approved_source_insert
BEFORE INSERT ON research_source_targets
WHEN NEW.enabled = 1 AND NOT EXISTS (
    SELECT 1 FROM source_registry
    WHERE source_id = NEW.source_id
      AND source_type = 'dark_web'
      AND permission_status = 'approved'
      AND enabled = 1
)
BEGIN
    SELECT RAISE(ABORT, 'research target requires an approved and enabled dark-web source');
END;

CREATE TRIGGER IF NOT EXISTS trg_research_target_approved_source_update
BEFORE UPDATE OF enabled, source_id ON research_source_targets
WHEN NEW.enabled = 1 AND NOT EXISTS (
    SELECT 1 FROM source_registry
    WHERE source_id = NEW.source_id
      AND source_type = 'dark_web'
      AND permission_status = 'approved'
      AND enabled = 1
)
BEGIN
    SELECT RAISE(ABORT, 'research target requires an approved and enabled dark-web source');
END;
