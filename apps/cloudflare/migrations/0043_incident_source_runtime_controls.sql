-- D1-backed operational limits for incident-research source adapters.
-- Stores source health and coarse quota counters only; never identifiers or source payloads.
ALTER TABLE incident_research_tasks ADD COLUMN runtime_source_ids_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS incident_source_runtime (
    source_id TEXT PRIMARY KEY REFERENCES source_registry(source_id),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    circuit_opened_at TEXT,
    half_open_task_id TEXT,
    half_open_until TEXT,
    last_success_at TEXT,
    last_failure_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_source_budget_windows (
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    window_kind TEXT NOT NULL CHECK (window_kind IN ('hour','day')),
    window_start TEXT NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0 CHECK (request_count >= 0),
    PRIMARY KEY (source_id, window_kind, window_start)
);
CREATE INDEX IF NOT EXISTS idx_incident_source_budget_expiry
    ON incident_source_budget_windows(window_start);
