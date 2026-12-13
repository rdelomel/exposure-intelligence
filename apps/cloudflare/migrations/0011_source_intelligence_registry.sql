-- Phase 11: governed source registry and reviewable provenance.
-- Live sources remain disabled until permission, terms, retention and review gates are satisfied.

CREATE TABLE IF NOT EXISTS source_registry (
    source_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (
        source_type IN ('synthetic', 'public', 'commercial', 'community', 'user_reported', 'dark_web')
    ),
    operator_name TEXT,
    description TEXT NOT NULL,
    permission_status TEXT NOT NULL CHECK (
        permission_status IN ('synthetic_only', 'pending_review', 'approved', 'suspended', 'rejected')
    ),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    supported_identifier_kinds_json TEXT NOT NULL DEFAULT '[]',
    permitted_purposes_json TEXT NOT NULL DEFAULT '[]',
    collection_method TEXT NOT NULL,
    permission_basis TEXT,
    terms_url TEXT,
    source_url TEXT,
    geographic_scope TEXT,
    data_location TEXT,
    retention_policy TEXT NOT NULL,
    attribution_template TEXT NOT NULL,
    last_reviewed_at TEXT,
    review_due_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        enabled = 0 OR
        (permission_status = 'synthetic_only' AND source_type = 'synthetic') OR
        (permission_status = 'approved' AND permission_basis IS NOT NULL
         AND terms_url IS NOT NULL AND last_reviewed_at IS NOT NULL
         AND review_due_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_source_registry_enabled
    ON source_registry(enabled, permission_status, source_type);

CREATE TABLE IF NOT EXISTS source_review_events (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    decision TEXT NOT NULL CHECK (
        decision IN ('approved', 'suspended', 'rejected', 'renewed', 'metadata_updated')
    ),
    reviewer_reference TEXT,
    permission_basis TEXT,
    terms_url TEXT,
    review_notes TEXT,
    reviewed_at TEXT NOT NULL,
    review_due_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_source_review_events_source
    ON source_review_events(source_id, reviewed_at);

INSERT INTO source_registry (
    source_id, display_name, source_type, operator_name, description,
    permission_status, enabled, supported_identifier_kinds_json,
    permitted_purposes_json, collection_method, permission_basis,
    terms_url, source_url, geographic_scope, data_location,
    retention_policy, attribution_template, last_reviewed_at,
    review_due_at, created_at, updated_at
) VALUES (
    'synthetic-fixtures', 'Exposure Intelligence synthetic fixtures', 'synthetic',
    'Exposure Intelligence', 'Fictional records used only to validate matching and provenance.',
    'synthetic_only', 1, '["email","username"]',
    '["development_testing","quality_assurance","investigation_matching"]',
    'Bundled fictional test fixtures; no external collection.',
    'Original synthetic test data; contains no real breach information.',
    'https://example.invalid/synthetic-fixtures-terms',
    'https://example.invalid/synthetic-fixtures',
    'Not applicable', 'Cloudflare D1 configured region',
    'No external data collected. Findings inherit the four-hour ephemeral investigation TTL.',
    '{display_name} · synthetic test fixture · {source_reference}',
    '2026-12-13T00:00:00+00:00', '2099-12-31T00:00:00+00:00',
    '2026-12-13T00:00:00+00:00', '2026-12-13T00:00:00+00:00'
);

INSERT INTO source_review_events (
    id, source_id, decision, reviewer_reference, permission_basis,
    terms_url, review_notes, reviewed_at, review_due_at
) VALUES (
    'source-review-synthetic-fixtures-v1', 'synthetic-fixtures', 'metadata_updated',
    'system-bootstrap', 'Original synthetic test data; no external source or personal data.',
    'https://example.invalid/synthetic-fixtures-terms',
    'Bootstrap record. This is not an approval for any external source.',
    '2026-12-13T00:00:00+00:00', '2099-12-31T00:00:00+00:00'
);
