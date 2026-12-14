-- Register the owner-operated NAS fixture as pending and disabled.
-- Safe to run after migrations 0017 and 0018 are confirmed in the remote D1 ledger.
-- This does NOT approve the source, enable the target, or release the kill switch.

INSERT OR IGNORE INTO source_registry (
    source_id, display_name, source_type, operator_name, description,
    permission_status, enabled, supported_identifier_kinds_json,
    permitted_purposes_json, collection_method, permission_basis,
    terms_url, source_url, geographic_scope, data_location,
    retention_policy, attribution_template, last_reviewed_at,
    review_due_at, created_at, updated_at
) VALUES (
    'nas-owned-synthetic-fixture',
    'NAS-owned synthetic onion fixture',
    'dark_web',
    'Owner-operated NAS test service',
    'Synthetic HTML notices used only to validate bounded Tor collection and metadata ingestion.',
    'pending_review',
    0,
    '[]',
    '["development_testing","quality_assurance"]',
    'Bounded HTTP retrieval through the isolated NAS Tor SOCKS sidecar; metadata tags only.',
    NULL,
    'https://github.com/rdelomel/exposure-intelligence/blob/main/docs/owned-onion-fixture-authorisation.md',
    'http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion',
    'Owner-operated synthetic fixture only',
    'NAS-hosted synthetic pages; Cloudflare D1 stores metadata only after deployment and migration verification.',
    'Integration-test metadata only; delete test observations and run history after validation.',
    '{display_name} · synthetic test fixture · {source_reference}',
    NULL,
    NULL,
    strftime('%Y-%m-%dT%H:%M:%fZ','now'),
    strftime('%Y-%m-%dT%H:%M:%fZ','now')
);

INSERT OR IGNORE INTO research_source_targets (
    target_id, source_id, onion_origin, allowed_path_prefixes_json,
    max_pages, max_depth, max_bytes_per_page, min_interval_seconds,
    enabled, authorisation_reference, approved_by, approved_at,
    review_due_at, created_at, updated_at, start_path
) VALUES (
    'nas-owned-synthetic-target',
    'nas-owned-synthetic-fixture',
    'http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion',
    '["/research"]',
    3,
    1,
    131072,
    5,
    0,
    NULL,
    NULL,
    NULL,
    NULL,
    strftime('%Y-%m-%dT%H:%M:%fZ','now'),
    strftime('%Y-%m-%dT%H:%M:%fZ','now'),
    '/research/index.html'
);
