-- Verified customer-to-incident matching and synthetic-only identity-index foundation.
-- This schema contains no raw personal identifiers or breach records.

ALTER TABLE identity_identifiers
    ADD COLUMN fingerprint_key_version TEXT NOT NULL DEFAULT 'legacy-v1';

CREATE TABLE IF NOT EXISTS account_services (
    service_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    service_name TEXT NOT NULL CHECK (length(service_name) BETWEEN 2 AND 120),
    service_domain TEXT NOT NULL CHECK (length(service_domain) BETWEEN 3 AND 253),
    relationship_type TEXT NOT NULL DEFAULT 'customer_declared'
        CHECK (relationship_type = 'customer_declared'),
    joined_before TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(account_id, service_domain)
);
CREATE INDEX IF NOT EXISTS idx_account_services_account
    ON account_services(account_id, created_at);
CREATE INDEX IF NOT EXISTS idx_account_services_domain
    ON account_services(service_domain);

-- Provenance gate for any future identifier dataset. No approval is inferred from
-- discovery, public availability, or a supplier's assertion alone.
CREATE TABLE IF NOT EXISTS identity_ingestion_provenance (
    provenance_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    supplier_name TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose = 'identity_exposure_matching'),
    permission_basis TEXT NOT NULL,
    terms_url TEXT NOT NULL,
    retention_policy TEXT NOT NULL,
    jurisdiction TEXT NOT NULL,
    commercial_reuse_review TEXT NOT NULL CHECK (
        commercial_reuse_review IN ('not_reviewed','approved','prohibited')
    ),
    privacy_review_reference TEXT,
    legal_review_reference TEXT,
    primary_approver TEXT,
    secondary_approver TEXT,
    approval_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (approval_status IN ('pending','approved','rejected','expired')),
    approved_at TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    CHECK (
        approval_status <> 'approved'
        OR (
            primary_approver IS NOT NULL AND secondary_approver IS NOT NULL
            AND primary_approver <> secondary_approver
            AND privacy_review_reference IS NOT NULL
            AND legal_review_reference IS NOT NULL
            AND commercial_reuse_review = 'approved'
        )
    )
);

CREATE TABLE IF NOT EXISTS identity_ingestion_runs (
    run_id TEXT PRIMARY KEY,
    provenance_id TEXT REFERENCES identity_ingestion_provenance(provenance_id),
    mode TEXT NOT NULL CHECK (mode IN ('synthetic','real')),
    dataset_sha256 TEXT NOT NULL CHECK (length(dataset_sha256) = 64),
    dataset_signature TEXT NOT NULL,
    email_key_version TEXT,
    phone_key_version TEXT,
    primary_approver TEXT NOT NULL,
    secondary_approver TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed','blocked','failed')),
    records_examined INTEGER NOT NULL DEFAULT 0 CHECK (records_examined BETWEEN 0 AND 1000000),
    index_entries_written INTEGER NOT NULL DEFAULT 0 CHECK (index_entries_written BETWEEN 0 AND 1000000),
    raw_data_persisted INTEGER NOT NULL DEFAULT 0 CHECK (raw_data_persisted = 0),
    created_at TEXT NOT NULL,
    CHECK (primary_approver <> secondary_approver),
    CHECK (mode <> 'real' OR status = 'blocked')
);

-- HMAC tags are still treated as personal information. The table stores no raw
-- email, phone, name, DOB, address, credential, or source record.
CREATE TABLE IF NOT EXISTS identity_exposure_index (
    index_entry_id TEXT PRIMARY KEY,
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email','phone')),
    identifier_hmac TEXT NOT NULL CHECK (length(identifier_hmac) = 64),
    key_version TEXT NOT NULL,
    incident_reference TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    data_flags_json TEXT NOT NULL,
    provenance_id TEXT NOT NULL REFERENCES identity_ingestion_provenance(provenance_id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(identifier_kind, identifier_hmac, key_version, incident_reference, provenance_id)
);
CREATE INDEX IF NOT EXISTS idx_identity_exposure_lookup
    ON identity_exposure_index(identifier_kind, identifier_hmac, key_version, expires_at);
