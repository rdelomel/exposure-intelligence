-- Persist bounded, non-content provider diagnostics for failed source discovery runs.
ALTER TABLE source_discovery_runs ADD COLUMN error_phase TEXT;
ALTER TABLE source_discovery_runs ADD COLUMN error_diagnostics_json TEXT;
