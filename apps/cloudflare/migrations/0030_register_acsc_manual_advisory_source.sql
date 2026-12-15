-- Register ACSC for narrowly scoped, manually submitted public advisory metadata.
-- This does not enable automated retrieval, identifier matching, or exposure-claim monitoring.

INSERT INTO source_registry (
    source_id, display_name, source_type, operator_name, description,
    permission_status, enabled, supported_identifier_kinds_json,
    permitted_purposes_json, collection_method, permission_basis,
    terms_url, source_url, geographic_scope, data_location,
    retention_policy, attribution_template, last_reviewed_at,
    review_due_at, created_at, updated_at
) VALUES (
    'acsc-advisories', 'Australian Cyber Security Centre advisories', 'public',
    'Australian Cyber Security Centre',
    'Public security advisory metadata submitted manually for analyst review.',
    'approved', 0, '[]',
    '["public_advisory_monitoring"]',
    'Manual operator submission of bounded RSS/Atom metadata; no automated retrieval.',
    'Narrow metadata-only reuse of non-excluded website material under the cyber.gov.au CC BY 4.0 statement, with attribution. Excludes third-party material, the ACSC logo, Commonwealth Coat of Arms, article bodies and images.',
    'https://www.cyber.gov.au/about-us/copyright',
    'https://www.cyber.gov.au/rss/advisories',
    'Australia', 'Exposure Intelligence D1 metadata store',
    'Advisory metadata retained for analyst review under the public advisory retention policy; no raw feed body or linked article content.',
    '© Commonwealth of Australia 2026.',
    '2026-12-16T00:00:00+00:00', '2027-06-16T00:00:00+00:00',
    '2026-12-16T00:00:00+00:00', '2026-12-16T00:00:00+00:00'
) ON CONFLICT(source_id) DO NOTHING;

INSERT INTO source_review_events (
    id, source_id, decision, reviewer_reference, permission_basis,
    terms_url, review_notes, reviewed_at, review_due_at
) VALUES (
    'source-review-acsc-advisories-v1', 'acsc-advisories', 'approved',
    'operator-approval',
    'Narrow metadata-only reuse of non-excluded website material under the cyber.gov.au CC BY 4.0 statement, with attribution.',
    'https://www.cyber.gov.au/about-us/copyright',
    'Approved for manually submitted public advisory metadata only. Source remains disabled. No automated polling, identifier matching, exposure-claim monitoring, article-body or image republication.',
    '2026-12-16T00:00:00+00:00', '2027-06-16T00:00:00+00:00'
) ON CONFLICT(id) DO NOTHING;
