-- Single-use organisation notification codes. Only keyed digests and claim metadata persist.
ALTER TABLE org_query_registrations
    ADD COLUMN claim_code_enabled INTEGER NOT NULL DEFAULT 0
    CHECK (claim_code_enabled IN (0,1));

CREATE TABLE IF NOT EXISTS org_claim_codes (
    code_id TEXT PRIMARY KEY,
    registration_id TEXT NOT NULL REFERENCES org_query_registrations(registration_id) ON DELETE CASCADE,
    bound_identifier_id TEXT NOT NULL REFERENCES identity_identifiers(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL,
    code_digest TEXT NOT NULL UNIQUE CHECK (length(code_digest) = 64),
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email','phone')),
    identifier_binding_digest TEXT NOT NULL CHECK (length(identifier_binding_digest) = 64),
    categories_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(categories_json)),
    notification_reference TEXT,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    redeemed_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    issued_by TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_claim_codes_expiry
    ON org_claim_codes(expires_at, redeemed_at);
CREATE INDEX IF NOT EXISTS idx_org_claim_codes_registration
    ON org_claim_codes(registration_id, created_at);

CREATE TABLE IF NOT EXISTS org_claim_redemptions (
    redemption_id TEXT PRIMARY KEY,
    code_id TEXT NOT NULL UNIQUE REFERENCES org_claim_codes(code_id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    registration_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    organisation_name TEXT NOT NULL,
    categories_json TEXT NOT NULL CHECK (json_valid(categories_json)),
    notification_reference TEXT,
    evidence_tier TEXT NOT NULL DEFAULT 'T3' CHECK (evidence_tier = 'T3'),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_claim_redemptions_account
    ON org_claim_redemptions(account_id, expires_at);

CREATE TABLE IF NOT EXISTS org_claim_redemption_attempts (
    attempt_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_claim_attempts_account
    ON org_claim_redemption_attempts(account_id, created_at);
