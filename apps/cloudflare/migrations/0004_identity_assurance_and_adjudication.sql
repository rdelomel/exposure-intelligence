-- Phase 4: synthetic ownership verification and relationship decision history.
-- Challenge material is stored only as a keyed digest; raw identifiers and codes are never persisted.

ALTER TABLE identity_relationships ADD COLUMN updated_at TEXT;

CREATE TABLE IF NOT EXISTS identity_verification_challenges (
    id TEXT PRIMARY KEY,
    identifier_id TEXT NOT NULL REFERENCES identity_identifiers(id) ON DELETE CASCADE,
    code_digest TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_identity_verification_identifier_created
    ON identity_verification_challenges(identifier_id, created_at);

CREATE INDEX IF NOT EXISTS idx_identity_verification_expiry
    ON identity_verification_challenges(expires_at);

CREATE TABLE IF NOT EXISTS identity_relationship_decisions (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES identity_relationships(id) ON DELETE CASCADE,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL
        CHECK (new_status IN ('user_asserted', 'evidence_supported', 'verified', 'inferred', 'rejected')),
    confidence INTEGER CHECK (confidence BETWEEN 0 AND 100),
    evidence_summary TEXT,
    source_reference TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_identity_relationship_decisions_relationship
    ON identity_relationship_decisions(relationship_id, created_at);
