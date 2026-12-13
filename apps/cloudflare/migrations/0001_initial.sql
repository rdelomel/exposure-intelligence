CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email', 'phone', 'username', 'name')),
    identifier_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'expired')),
    created_at TEXT NOT NULL,
    completed_at TEXT,
    expires_at TEXT,
    retention_class TEXT NOT NULL DEFAULT 'ephemeral'
);

CREATE INDEX IF NOT EXISTS idx_investigations_status_created
    ON investigations(status, created_at);
CREATE INDEX IF NOT EXISTS idx_investigations_expiry
    ON investigations(status, expires_at);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    exposure_type TEXT NOT NULL,
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    evidence_summary TEXT NOT NULL,
    discovered_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_investigation
    ON findings(investigation_id);
