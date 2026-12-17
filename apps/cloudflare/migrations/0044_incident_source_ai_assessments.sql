-- Store bounded AI source-permission assessments separately from human approval and activation.
CREATE TABLE incident_source_ai_assessments (
    assessment_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id) ON DELETE CASCADE,
    generated_at TEXT NOT NULL,
    model TEXT NOT NULL,
    assessment_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (assessment_status IN ('pending','approved','rejected')),
    recommendation TEXT NOT NULL
        CHECK (recommendation IN ('approve','reject','needs_information')),
    risk_level TEXT NOT NULL
        CHECK (risk_level IN ('low','medium','high','unknown')),
    summary TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    proposed_scope_json TEXT NOT NULL,
    excluded_data_json TEXT NOT NULL,
    unknowns_json TEXT NOT NULL,
    citations_json TEXT NOT NULL,
    reviewed_by TEXT,
    reviewed_at TEXT
);
CREATE INDEX idx_incident_source_ai_assessments_latest
    ON incident_source_ai_assessments(source_id, generated_at DESC);
CREATE UNIQUE INDEX idx_incident_source_ai_assessments_one_pending
    ON incident_source_ai_assessments(source_id) WHERE assessment_status='pending';
