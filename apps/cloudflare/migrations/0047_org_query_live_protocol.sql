-- Live org_query protocol state (plan Task 5). No identifiers, tokens or raw responses are stored.
-- Live checks remain off: registration.enabled=0 by default, a separate admin live-activation,
-- and a global ORG_QUERY_LIVE_ENABLED switch must all be on.

-- One-use, short-lived consent receipts. The token is pseudonymous: the organisation can
-- compare it with its own records, and the consent screen says so.
CREATE TABLE IF NOT EXISTS org_query_consents (
    consent_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    registration_id TEXT NOT NULL REFERENCES org_query_registrations(registration_id) ON DELETE CASCADE,
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email','phone')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    accepted_at TEXT,   -- set only by the explicit affirmative step; a presented consent is not consent
    declined_at TEXT,
    used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_org_query_consents_expiry ON org_query_consents(expires_at);

-- One row per check; the request nonce is stored so the signed response can be bound to it once.
CREATE TABLE IF NOT EXISTS org_query_checks (
    check_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    registration_id TEXT NOT NULL REFERENCES org_query_registrations(registration_id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL,
    consent_id TEXT NOT NULL,
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email','phone')),
    request_nonce TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','affected','not_found','unknown','failed')),
    categories_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(categories_json)),
    notification_reference TEXT,
    evidence_tier TEXT CHECK (evidence_tier IS NULL OR evidence_tier = 'T3'),
    requested_at TEXT NOT NULL,
    completed_at TEXT,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_query_checks_person
    ON org_query_checks(account_id, registration_id, requested_at);
CREATE INDEX IF NOT EXISTS idx_org_query_checks_registration
    ON org_query_checks(registration_id, requested_at);
CREATE INDEX IF NOT EXISTS idx_org_query_checks_expiry ON org_query_checks(expires_at);

-- Circuit breaker per registration (separate from incident-research source breakers).
CREATE TABLE IF NOT EXISTS org_query_runtime (
    registration_id TEXT PRIMARY KEY REFERENCES org_query_registrations(registration_id) ON DELETE CASCADE,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    circuit_opened_at TEXT,
    updated_at TEXT NOT NULL
);
