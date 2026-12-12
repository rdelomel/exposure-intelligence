-- Phase 2: support multiple identifiers per investigation and richer finding provenance.
CREATE TABLE IF NOT EXISTS investigation_identifiers (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email', 'phone', 'username', 'name')),
    identifier_fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_investigation_identifiers_investigation
    ON investigation_identifiers(investigation_id);
CREATE INDEX IF NOT EXISTS idx_investigation_identifiers_fingerprint
    ON investigation_identifiers(identifier_kind, identifier_fingerprint);

ALTER TABLE findings ADD COLUMN source_id TEXT;
ALTER TABLE findings ADD COLUMN source_name TEXT;
ALTER TABLE findings ADD COLUMN source_type TEXT;
ALTER TABLE findings ADD COLUMN source_reference TEXT;
ALTER TABLE findings ADD COLUMN breach_date TEXT;
ALTER TABLE findings ADD COLUMN matched_identifier_id TEXT;
ALTER TABLE findings ADD COLUMN remediation_json TEXT NOT NULL DEFAULT '[]';

CREATE INDEX IF NOT EXISTS idx_findings_source
    ON findings(source_id);
