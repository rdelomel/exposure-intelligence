-- Phase 54: explicit, source-scoped onion incident notice parser profiles.
-- Existing targets retain the original Exposure Intelligence metadata-tag parser.
ALTER TABLE research_source_targets ADD COLUMN parser_profile TEXT NOT NULL DEFAULT 'ei_meta_v1'
    CHECK (parser_profile IN ('ei_meta_v1', 'ransomware_notice_v1'));
