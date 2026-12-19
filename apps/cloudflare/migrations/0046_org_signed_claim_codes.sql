-- Organisation-authenticated claim-code issuance (plan Task 4).
-- Admin-entered recipient identifiers and per-customer identifier binding are removed.
-- Codes are now issued by the organisation under a registered Ed25519 key and bound to a
-- keyed tag the organisation computes itself, so issuance never looks up a customer.
-- The admin pilot tables are rebuilt, which is destructive, so this migration refuses to run
-- (fails closed, nothing is dropped) if either table holds any row. The operator must first run the
-- read-only preflight in docs/migration-preflight.md, export anything that must be kept, and clear the
-- tables deliberately. Existing admin-issued codes carry recipient-bound identifiers that the new design
-- no longer accepts, so they cannot be migrated in place.
DROP TABLE IF EXISTS _migration_preflight;
CREATE TABLE _migration_preflight (ok INTEGER NOT NULL CHECK (ok = 1));
INSERT INTO _migration_preflight (ok)
SELECT CASE WHEN (SELECT COUNT(*) FROM org_claim_codes) + (SELECT COUNT(*) FROM org_claim_redemptions) = 0 THEN 1 ELSE 0 END;
DROP TABLE _migration_preflight;

DROP TABLE IF EXISTS org_claim_redemptions;
DROP TABLE IF EXISTS org_claim_codes;

CREATE TABLE org_claim_codes (
    code_id TEXT PRIMARY KEY,
    registration_id TEXT NOT NULL REFERENCES org_query_registrations(registration_id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL,
    code_digest TEXT NOT NULL UNIQUE CHECK (length(code_digest) = 64),
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email','phone')),
    binding_tag_digest TEXT NOT NULL CHECK (length(binding_tag_digest) = 64),
    categories_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(categories_json)),
    notification_reference TEXT,
    request_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    redeemed_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    UNIQUE (registration_id, request_id)
);
CREATE INDEX idx_org_claim_codes_expiry ON org_claim_codes(expires_at, redeemed_at);
CREATE INDEX idx_org_claim_codes_registration ON org_claim_codes(registration_id, created_at);

CREATE TABLE org_claim_redemptions (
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
CREATE INDEX idx_org_claim_redemptions_account ON org_claim_redemptions(account_id, expires_at);

-- Registered organisation signing keys (public keys only).
CREATE TABLE IF NOT EXISTS org_signing_keys (
    key_id TEXT PRIMARY KEY,
    registration_id TEXT NOT NULL REFERENCES org_query_registrations(registration_id) ON DELETE CASCADE,
    public_key_b64 TEXT NOT NULL CHECK (length(public_key_b64) BETWEEN 40 AND 48),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_org_signing_keys_registration ON org_signing_keys(registration_id, status);

-- Replay protection: one row per accepted signed request nonce.
CREATE TABLE IF NOT EXISTS org_request_nonces (
    registration_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (registration_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_org_request_nonces_expiry ON org_request_nonces(expires_at);
