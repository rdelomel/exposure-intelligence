-- Incident-led, channel-scoped research orchestration.
-- Findings remain separate from exposure claims; all source access is purpose-gated.

CREATE TABLE IF NOT EXISTS incident_investigations (
    incident_id TEXT PRIMARY KEY CHECK (length(incident_id) = 64),
    incident_key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    organisation_label TEXT,
    incident_date TEXT,
    status TEXT NOT NULL DEFAULT 'candidate'
        CHECK (status IN ('candidate','queued','running','completed','reviewed','rejected')),
    trigger_observation_id TEXT NOT NULL REFERENCES public_breach_report_observations(observation_id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_investigation_reports (
    incident_id TEXT NOT NULL REFERENCES incident_investigations(incident_id) ON DELETE CASCADE,
    observation_id TEXT NOT NULL REFERENCES public_breach_report_observations(observation_id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, observation_id)
);

CREATE TABLE IF NOT EXISTS incident_research_tasks (
    task_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incident_investigations(incident_id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK (channel IN ('open_web','public_telegram','deep_web','dark_web')),
    source_ids_json TEXT NOT NULL,
    query_bundle_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','claimed','completed','failed','skipped')),
    worker_id TEXT,
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 20),
    error_code TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    UNIQUE (incident_id, channel)
);

CREATE INDEX IF NOT EXISTS idx_incident_research_tasks_queue
    ON incident_research_tasks(channel, status, created_at);

CREATE TABLE IF NOT EXISTS incident_research_observations (
    evidence_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incident_investigations(incident_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES incident_research_tasks(task_id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK (channel IN ('open_web','public_telegram','deep_web','dark_web')),
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    source_reference TEXT NOT NULL,
    source_url TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence_type TEXT NOT NULL CHECK (
        evidence_type IN ('official_disclosure','media_report','regulator_notice','threat_actor_claim','technical_indicator','other')
    ),
    reported_status TEXT NOT NULL CHECK (
        reported_status IN ('confirmed_by_source','reported','unverified_claim','unknown')
    ),
    incident_date TEXT,
    data_categories_json TEXT NOT NULL DEFAULT '["unknown"]',
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    observed_at TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    UNIQUE(task_id, source_id, source_reference)
);

CREATE INDEX IF NOT EXISTS idx_incident_research_evidence_incident
    ON incident_research_observations(incident_id, observed_at);
