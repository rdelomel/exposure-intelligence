-- Phase 18: explicit start path for the controlled Tor collector.
-- The start path must remain within one of the target's approved path prefixes.
ALTER TABLE research_source_targets
    ADD COLUMN start_path TEXT NOT NULL DEFAULT '/research';
