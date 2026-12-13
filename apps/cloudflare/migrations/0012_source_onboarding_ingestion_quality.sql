-- Phase 12: source onboarding, controlled ingestion, evidence quality and health telemetry.

CREATE TABLE IF NOT EXISTS source_candidates (
    candidate_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('public','commercial','community','user_reported','dark_web')),
    operator_name TEXT,
    source_url TEXT,
    discovery_method TEXT NOT NULL,
    discovery_notes TEXT,
    assessment_status TEXT NOT NULL DEFAULT 'discovered' CHECK (
        assessment_status IN ('discovered','pending_review','approved','rejected','deferred')
    ),
    proposed_identifier_kinds_json TEXT NOT NULL DEFAULT '[]',
    proposed_purposes_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_assessments (
    assessment_id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL REFERENCES source_candidates(candidate_id),
    reviewer_reference TEXT NOT NULL,
    permission_access INTEGER NOT NULL DEFAULT 0 CHECK (permission_access IN (0,1)),
    permission_collection INTEGER NOT NULL DEFAULT 0 CHECK (permission_collection IN (0,1)),
    permission_processing INTEGER NOT NULL DEFAULT 0 CHECK (permission_processing IN (0,1)),
    permission_retention INTEGER NOT NULL DEFAULT 0 CHECK (permission_retention IN (0,1)),
    permission_display INTEGER NOT NULL DEFAULT 0 CHECK (permission_display IN (0,1)),
    terms_reviewed INTEGER NOT NULL DEFAULT 0 CHECK (terms_reviewed IN (0,1)),
    privacy_reviewed INTEGER NOT NULL DEFAULT 0 CHECK (privacy_reviewed IN (0,1)),
    provenance_reviewed INTEGER NOT NULL DEFAULT 0 CHECK (provenance_reviewed IN (0,1)),
    retention_reviewed INTEGER NOT NULL DEFAULT 0 CHECK (retention_reviewed IN (0,1)),
    security_reviewed INTEGER NOT NULL DEFAULT 0 CHECK (security_reviewed IN (0,1)),
    jurisdiction_reviewed INTEGER NOT NULL DEFAULT 0 CHECK (jurisdiction_reviewed IN (0,1)),
    decision TEXT NOT NULL CHECK (decision IN ('pending','approved','rejected','deferred')),
    permission_basis TEXT,
    terms_url TEXT,
    retention_policy TEXT,
    display_conditions TEXT,
    review_notes TEXT,
    reviewed_at TEXT NOT NULL,
    review_due_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_source_assessments_candidate
    ON source_assessments(candidate_id, reviewed_at);

CREATE TABLE IF NOT EXISTS source_ingestion_runs (
    run_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running','succeeded','partial','failed','skipped')),
    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('investigation','manual','scheduled','health_check')),
    records_examined INTEGER NOT NULL DEFAULT 0,
    matches_returned INTEGER NOT NULL DEFAULT 0,
    matches_accepted INTEGER NOT NULL DEFAULT 0,
    error_class TEXT,
    duration_ms INTEGER,
    FOREIGN KEY(source_id) REFERENCES source_registry(source_id)
);

CREATE INDEX IF NOT EXISTS idx_source_ingestion_runs_source
    ON source_ingestion_runs(source_id, started_at);

CREATE TABLE IF NOT EXISTS source_health_events (
    event_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    status TEXT NOT NULL CHECK (status IN ('healthy','degraded','unavailable','disabled')),
    check_type TEXT NOT NULL,
    detail_code TEXT,
    observed_at TEXT NOT NULL,
    latency_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_source_health_events_source
    ON source_health_events(source_id, observed_at);

CREATE TABLE IF NOT EXISTS source_evidence_quality (
    quality_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    run_id TEXT NOT NULL REFERENCES source_ingestion_runs(run_id),
    evidence_completeness INTEGER NOT NULL CHECK (evidence_completeness BETWEEN 0 AND 100),
    provenance_completeness INTEGER NOT NULL CHECK (provenance_completeness BETWEEN 0 AND 100),
    date_quality INTEGER NOT NULL CHECK (date_quality BETWEEN 0 AND 100),
    confidence_calibration_status TEXT NOT NULL CHECK (
        confidence_calibration_status IN ('uncalibrated','fixture_only','calibrated')
    ),
    assessed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_source_quality_source
    ON source_evidence_quality(source_id, assessed_at);

CREATE TABLE IF NOT EXISTS source_retention_policies (
    policy_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    evidence_class TEXT NOT NULL,
    retention_seconds INTEGER NOT NULL CHECK (retention_seconds > 0),
    deletion_method TEXT NOT NULL,
    policy_basis TEXT NOT NULL,
    effective_at TEXT NOT NULL,
    expires_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_source_retention_policy
    ON source_retention_policies(source_id, evidence_class, effective_at);
