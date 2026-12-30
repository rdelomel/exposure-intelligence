-- Bounded phrase overrides for metadata-only onion notice classification.
ALTER TABLE research_source_targets
ADD COLUMN parser_config_json TEXT NOT NULL DEFAULT '{}';
