-- Phase 8: shared circuit-breaker state for remote source adapters.
-- Workers are stateless, so breaker state lives in D1. No personal data is stored.
CREATE TABLE IF NOT EXISTS source_circuit (
    source_id TEXT PRIMARY KEY REFERENCES source_registry(source_id),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    opened_at TEXT,
    last_failure_at TEXT,
    last_success_at TEXT
);
