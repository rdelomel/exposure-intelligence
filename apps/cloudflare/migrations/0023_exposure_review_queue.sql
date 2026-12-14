-- Unverified publisher observations stay separate from customer-correlatable claims.
CREATE TABLE IF NOT EXISTS exposure_review_candidates (
    candidate_id TEXT PRIMARY KEY CHECK (length(candidate_id) = 64),
    source_id TEXT NOT NULL,
    source_family TEXT NOT NULL CHECK (source_family IN ('ransomware_dls','public_telegram','licensed_feed')),
    source_reference TEXT NOT NULL,
    source_url TEXT NOT NULL,
    publisher_label TEXT NOT NULL,
    publisher_actor TEXT,
    published_at TEXT,
    submitted_by TEXT NOT NULL,
    consent_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (consent_confirmed IN (0,1)),
    review_status TEXT NOT NULL CHECK (review_status IN ('pending','approved','rejected','duplicate')),
    reviewer_id TEXT,
    reviewed_at TEXT,
    reviewer_note TEXT,
    organisation TEXT,
    reviewed_domains_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(source_id, source_reference)
);
CREATE INDEX IF NOT EXISTS idx_exposure_review_candidates_status
    ON exposure_review_candidates(review_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_exposure_review_candidates_source
    ON exposure_review_candidates(source_id, created_at DESC);

-- Provider contracts are operational configuration only; never store provider secrets here.
CREATE TABLE IF NOT EXISTS exposure_feed_provider_contracts (
    provider_id TEXT PRIMARY KEY,
    provider_name TEXT NOT NULL,
    permission_status TEXT NOT NULL CHECK (permission_status IN ('pending','approved','rejected','expired')),
    commercial_multitenant INTEGER NOT NULL DEFAULT 0 CHECK (commercial_multitenant IN (0,1)),
    domain_matching INTEGER NOT NULL DEFAULT 0 CHECK (domain_matching IN (0,1)),
    derived_alerts INTEGER NOT NULL DEFAULT 0 CHECK (derived_alerts IN (0,1)),
    aggregate_only INTEGER NOT NULL DEFAULT 0 CHECK (aggregate_only IN (0,1)),
    raw_secrets_suppressed INTEGER NOT NULL DEFAULT 0 CHECK (raw_secrets_suppressed IN (0,1)),
    terms_url TEXT,
    permission_reference TEXT,
    last_reviewed_at TEXT,
    review_due_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);