-- Seed a disabled target for the repository-owned synthetic onion fixture.
-- This is not a real-source approval and is never returned by the approved-target API.
INSERT OR IGNORE INTO research_source_targets (
    target_id, source_id, onion_origin, allowed_path_prefixes_json,
    max_pages, max_depth, max_bytes_per_page, min_interval_seconds,
    enabled, created_at, updated_at, start_path
) VALUES (
    'nas-synthetic-fixture', 'synthetic-fixtures',
    'http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion',
    '["/research"]', 2, 1, 131072, 5, 0,
    '2026-12-15T00:00:00+00:00', '2026-12-15T00:00:00+00:00',
    '/research/notice-001.html'
);
