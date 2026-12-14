-- Metadata-only exposure claim store. No source content, samples or leaked records.
CREATE TABLE IF NOT EXISTS exposure_claims (
    claim_id TEXT PRIMARY KEY CHECK (length(claim_id) = 64),
    correlation_key TEXT NOT NULL CHECK (length(correlation_key) = 64),
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    source_family TEXT NOT NULL CHECK (
        source_family IN ('leak_forum','ransomware_dls','public_telegram',
                          'public_research','public_disclosure','licensed_feed','user_reported')
    ),
    source_reference TEXT NOT NULL,
    source_url_fingerprint TEXT NOT NULL CHECK (length(source_url_fingerprint) = 64),
    published_at TEXT,
    claimed_incident_date TEXT,
    organisation TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    claimed_actor TEXT,
    assessed_actor TEXT,
    data_categories_json TEXT NOT NULL,
    claim_status TEXT NOT NULL CHECK (claim_status IN ('new','updated','withdrawn','unavailable')),
    confidence_score INTEGER NOT NULL CHECK (confidence_score BETWEEN 0 AND 100),
    confidence_band TEXT NOT NULL CHECK (confidence_band IN ('low','moderate','high')),
    confidence_factors_json TEXT NOT NULL,
    corroborating_references_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(source_id, source_reference)
);
CREATE INDEX IF NOT EXISTS idx_exposure_claims_correlation
    ON exposure_claims(correlation_key, claim_status, last_observed_at);
CREATE INDEX IF NOT EXISTS idx_exposure_claims_source
    ON exposure_claims(source_id, last_observed_at);
CREATE INDEX IF NOT EXISTS idx_exposure_claims_domain
    ON exposure_claims(claim_status, last_observed_at);

-- Indexed domain correlation avoids scanning JSON blobs for every customer lookup.
CREATE TABLE IF NOT EXISTS exposure_claim_domains (
    claim_id TEXT NOT NULL REFERENCES exposure_claims(claim_id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    PRIMARY KEY (claim_id, domain)
);
CREATE INDEX IF NOT EXISTS idx_exposure_claim_domains_domain
    ON exposure_claim_domains(domain, claim_id);
