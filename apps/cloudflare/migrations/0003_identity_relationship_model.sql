-- Phase 3: pseudonymous identity profiles and explicit relationship evidence.
-- Raw identifiers are never stored here; only keyed HMAC fingerprints.

CREATE TABLE IF NOT EXISTS identity_profiles (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('active', 'archived', 'deleted')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identity_identifiers (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES identity_profiles(id) ON DELETE CASCADE,
    identifier_kind TEXT NOT NULL CHECK (identifier_kind IN ('email', 'phone', 'username', 'name')),
    identifier_fingerprint TEXT NOT NULL,
    ownership_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (ownership_status IN ('unverified', 'verification_pending', 'verified', 'rejected')),
    association_basis TEXT NOT NULL
        CHECK (association_basis IN ('user_asserted_grouping', 'verified_ownership', 'evidence_supported', 'inferred')),
    verified_at TEXT,
    verification_method TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_identity_identifiers_profile
    ON identity_identifiers(profile_id);
CREATE INDEX IF NOT EXISTS idx_identity_identifiers_fingerprint
    ON identity_identifiers(identifier_kind, identifier_fingerprint);

CREATE TABLE IF NOT EXISTS identity_relationships (
    id TEXT PRIMARY KEY,
    from_identifier_id TEXT NOT NULL REFERENCES identity_identifiers(id) ON DELETE CASCADE,
    to_identifier_id TEXT NOT NULL REFERENCES identity_identifiers(id) ON DELETE CASCADE,
    relationship_type TEXT NOT NULL
        CHECK (relationship_type IN ('same_person', 'associated_account', 'shared_contact', 'historical_use')),
    relationship_status TEXT NOT NULL
        CHECK (relationship_status IN ('user_asserted', 'evidence_supported', 'verified', 'inferred', 'rejected')),
    confidence INTEGER CHECK (confidence BETWEEN 0 AND 100),
    evidence_summary TEXT,
    source_reference TEXT,
    created_at TEXT NOT NULL,
    CHECK (from_identifier_id <> to_identifier_id)
);

CREATE INDEX IF NOT EXISTS idx_identity_relationships_from
    ON identity_relationships(from_identifier_id);
CREATE INDEX IF NOT EXISTS idx_identity_relationships_to
    ON identity_relationships(to_identifier_id);
CREATE INDEX IF NOT EXISTS idx_identity_relationships_status
    ON identity_relationships(relationship_status);
