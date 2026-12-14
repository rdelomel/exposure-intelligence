-- Store the canonical report digest for safe run-ID idempotency.
-- Legacy rows remain NULL and cannot be treated as verified replays.
ALTER TABLE research_collection_runs ADD COLUMN payload_sha256 TEXT;
