-- Phase 17: tightly scoped Tor research collection.
-- No target is seeded or enabled. The global control is disabled by default.
-- This lane collects incident-level metadata only, never stolen records or credentials.

CREATE TABLE IF NOT EXISTS research_collector_control (
    control_id TEXT PRIMARY KEY CHECK (control_id = 'tor-research'),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    kill_switch INTEGER NOT NULL DEFAULT 1 CHECK (kill_switch IN (0, 1)),
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

INSERT OR IGNORE INTO research_collector_control (
    control_id, enabled, kill_switch, updated_at, updated_by
) VALUES (
    'tor-research', 0, 1, '2026-12-14T00:00:00+00:00', 'migration-0017'
);

CREATE TABLE IF NOT EXISTS research_source_targets (
    target_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    onion_origin TEXT NOT NULL CHECK (
        substr(onion_origin, 1, 7) = 'http://' AND
        instr(lower(onion_origin), '.onion') > 0 AND
        instr(onion_origin, '@') = 0 AND
        instr(onion_origin, '?') = 0 AND
        instr(onion_origin, '#') = 0
    ),
    allowed_path_prefixes_json TEXT NOT NULL,
    max_pages INTEGER NOT NULL DEFAULT 5 CHECK (max_pages BETWEEN 1 AND 10),
    max_depth INTEGER NOT NULL DEFAULT 1 CHECK (max_depth BETWEEN 0 AND 2),
    max_bytes_per_page INTEGER NOT NULL DEFAULT 131072 CHECK (max_bytes_per_page BETWEEN 1024 AND 262144),
    min_interval_seconds INTEGER NOT NULL DEFAULT 5 CHECK (min_interval_seconds BETWEEN 2 AND 60),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    authorisation_reference TEXT,
    approved_by TEXT,
    approved_at TEXT,
    review_due_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        enabled = 0 OR (
            authorisation_reference IS NOT NULL AND
            approved_by IS NOT NULL AND
            approved_at IS NOT NULL AND
            review_due_at IS NOT NULL
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_research_source_targets_enabled
    ON research_source_targets(enabled, source_id);

CREATE TABLE IF NOT EXISTS research_collection_runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES research_source_targets(target_id),
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running','succeeded','partial','failed','skipped')),
    pages_requested INTEGER NOT NULL DEFAULT 0,
    pages_accepted INTEGER NOT NULL DEFAULT 0,
    observations_emitted INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    error_code TEXT
);

CREATE INDEX IF NOT EXISTS idx_research_collection_runs_target
    ON research_collection_runs(target_id, started_at);

CREATE TABLE IF NOT EXISTS research_observations (
    observation_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES research_collection_runs(run_id) ON DELETE CASCADE,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    source_reference TEXT NOT NULL CHECK (
        length(source_reference) BETWEEN 1 AND 120 AND
        source_reference NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    document_fingerprint TEXT NOT NULL CHECK (length(document_fingerprint) = 64),
    incident_type TEXT NOT NULL CHECK (
        incident_type IN ('breach_notice','ransomware_claim','security_advisory','dataset_advertisement','other')
    ),
    incident_date TEXT,
    source_published_at TEXT,
    observed_at TEXT NOT NULL,
    UNIQUE(source_id, document_fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_research_observations_source
    ON research_observations(source_id, observed_at);

-- A target cannot be enabled unless its source is explicitly approved and enabled.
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
