-- Phase 16: metadata-only continuous intelligence repository.
-- No plaintext identifiers, raw source records, credentials or exposed values are stored.
-- Source approval remains governed by source_registry/source_assessments.

CREATE TABLE IF NOT EXISTS intelligence_identifiers (
    identifier_id TEXT PRIMARY KEY,
    identifier_kind TEXT NOT NULL CHECK (
        identifier_kind IN ('email','phone','username','name')
    ),
    identifier_fingerprint TEXT NOT NULL CHECK (length(identifier_fingerprint) = 64),
    fingerprint_key_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(identifier_kind, identifier_fingerprint, fingerprint_key_version)
);

CREATE INDEX IF NOT EXISTS idx_intelligence_identifiers_lookup
    ON intelligence_identifiers(identifier_kind, identifier_fingerprint, fingerprint_key_version);

CREATE TABLE IF NOT EXISTS exposure_events (
    event_id TEXT PRIMARY KEY,
    identifier_id TEXT NOT NULL REFERENCES intelligence_identifiers(identifier_id) ON DELETE CASCADE,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    source_reference TEXT NOT NULL,
    source_record_fingerprint TEXT NOT NULL CHECK (length(source_record_fingerprint) = 64),
    breach_name TEXT,
    breach_domain TEXT,
    breach_date TEXT,
    source_published_at TEXT,
    discovered_at TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    source_confidence INTEGER CHECK (source_confidence BETWEEN 0 AND 100),
    match_confidence INTEGER NOT NULL CHECK (match_confidence BETWEEN 0 AND 100),
    evidence_basis TEXT NOT NULL CHECK (
        evidence_basis IN (
            'provider_category_metadata',
            'direct_record_metadata',
            'analyst_verified',
            'synthetic_fixture'
        )
    ),
    permission_assessment_id TEXT REFERENCES source_assessments(assessment_id),
    lifecycle_status TEXT NOT NULL DEFAULT 'active' CHECK (
        lifecycle_status IN ('active','quarantined','withdrawn','expired')
    ),
    retention_expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(source_id, source_record_fingerprint, identifier_id)
);

CREATE INDEX IF NOT EXISTS idx_exposure_events_identifier
    ON exposure_events(identifier_id, lifecycle_status, discovered_at);
CREATE INDEX IF NOT EXISTS idx_exposure_events_source
    ON exposure_events(source_id, lifecycle_status, collected_at);
CREATE INDEX IF NOT EXISTS idx_exposure_events_retention
    ON exposure_events(retention_expires_at, lifecycle_status);

CREATE TABLE IF NOT EXISTS exposure_data_points (
    data_point_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES exposure_events(event_id) ON DELETE CASCADE,
    data_class TEXT NOT NULL CHECK (
        data_class IN (
            'email_address','password','username','phone_number','full_name',
            'date_of_birth','physical_address','government_id','drivers_licence',
            'passport','medicare_number','tax_file_number','bank_account',
            'payment_card','security_questions','ip_address','employment',
            'family_details','health','session_token','device_info'
        )
    ),
    status TEXT NOT NULL CHECK (status IN ('true','false','unknown')),
    confidence INTEGER CHECK (confidence BETWEEN 0 AND 100),
    evidence_basis TEXT NOT NULL CHECK (
        evidence_basis IN (
            'provider_category_metadata',
            'direct_record_metadata',
            'analyst_verified',
            'synthetic_fixture'
        )
    ),
    observed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(event_id, data_class)
);

CREATE INDEX IF NOT EXISTS idx_exposure_data_points_event
    ON exposure_data_points(event_id, data_class, status);

CREATE TABLE IF NOT EXISTS evidence_references (
    evidence_reference_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES exposure_events(event_id) ON DELETE CASCADE,
    reference_type TEXT NOT NULL CHECK (
        reference_type IN ('provider_record_id','provider_url','evidence_hash')
    ),
    reference_value TEXT NOT NULL,
    evidence_hash TEXT CHECK (evidence_hash IS NULL OR length(evidence_hash) = 64),
    permission_assessment_id TEXT REFERENCES source_assessments(assessment_id),
    recorded_at TEXT NOT NULL,
    UNIQUE(event_id, reference_type, reference_value)
);

CREATE INDEX IF NOT EXISTS idx_evidence_references_event
    ON evidence_references(event_id);
