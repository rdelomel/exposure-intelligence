-- Add metadata-only verification state for AI-discovered source leads.
-- Verification checks public HTTPS reachability only; it does not grant collection permission.
ALTER TABLE source_discovery_candidates ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'not_checked'
    CHECK (verification_status IN ('not_checked','reachable','unreachable','review_required'));
ALTER TABLE source_discovery_candidates ADD COLUMN verification_checked_at TEXT;
ALTER TABLE source_discovery_candidates ADD COLUMN verification_http_status INTEGER
    CHECK (verification_http_status IS NULL OR verification_http_status BETWEEN 100 AND 599);
ALTER TABLE source_discovery_candidates ADD COLUMN verification_content_type TEXT;
ALTER TABLE source_discovery_candidates ADD COLUMN verification_result_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE source_discovery_candidates ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'unclassified'
    CHECK (source_kind IN ('feed_or_api','disclosure_portal','publication','vulnerability_program',
                           'commercial_vendor','framework_or_reference','community_source','unclassified'));
ALTER TABLE source_discovery_candidates ADD COLUMN classification_confidence INTEGER NOT NULL DEFAULT 0
    CHECK (classification_confidence BETWEEN 0 AND 100);
