-- Phase 15: ephemeral, metadata-only evidence captured during an explicitly requested source test.
-- No raw identifiers, credentials, source payloads, IPs or stolen values are retained.
CREATE TABLE IF NOT EXISTS source_test_evidence (
    evidence_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL,
    identifier_fingerprint TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    breach_name TEXT,
    breach_domain TEXT,
    breach_date TEXT,
    crawled_at TEXT,
    data_classes_json TEXT NOT NULL DEFAULT '[]',
    evidence_basis TEXT NOT NULL CHECK (evidence_basis IN ('provider_category_metadata')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(account_id, identifier_fingerprint, source_reference)
);
CREATE INDEX IF NOT EXISTS idx_source_test_evidence_expiry
    ON source_test_evidence(expires_at);
CREATE INDEX IF NOT EXISTS idx_source_test_evidence_lookup
    ON source_test_evidence(account_id, identifier_fingerprint, created_at);
