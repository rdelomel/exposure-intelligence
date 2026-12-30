-- Phase 53: source-owned query profiles for targeted deep-web monitoring.
-- Profiles are inert configuration. They are read only by the deep-web worker
-- after the source has independently passed approval and activation checks.
ALTER TABLE source_registry ADD COLUMN query_profile_json TEXT;
