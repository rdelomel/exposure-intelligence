CREATE TABLE IF NOT EXISTS org_query_registrations (
    registration_id TEXT PRIMARY KEY,
    organisation_name TEXT NOT NULL CHECK (length(organisation_name) BETWEEN 2 AND 160),
    domain TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    representative_name TEXT NOT NULL,
    representative_email TEXT NOT NULL,
    authority_statement TEXT NOT NULL,
    domain_challenge_digest TEXT NOT NULL,
    domain_challenge_expires_at TEXT NOT NULL,
    domain_verified_at TEXT,
    approval_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (approval_status IN ('pending','approved','rejected')),
    approved_by TEXT,
    approved_at TEXT,
    approval_note TEXT,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(domain, incident_id)
);
CREATE INDEX IF NOT EXISTS idx_org_query_registration_status
    ON org_query_registrations(approval_status, enabled, created_at);
