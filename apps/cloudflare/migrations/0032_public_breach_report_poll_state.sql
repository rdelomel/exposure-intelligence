-- Bounded polling state for explicitly activated public breach-report feeds.
-- Polling is also gated by EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED.

CREATE TABLE IF NOT EXISTS public_breach_report_poll_state (
    source_id TEXT PRIMARY KEY REFERENCES source_registry(source_id) ON DELETE CASCADE,
    poll_interval_minutes INTEGER NOT NULL DEFAULT 360
        CHECK (poll_interval_minutes BETWEEN 60 AND 10080),
    next_poll_at TEXT NOT NULL,
    last_attempt_at TEXT,
    last_success_at TEXT,
    etag TEXT,
    last_modified TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0
        CHECK (consecutive_failures BETWEEN 0 AND 20),
    last_status TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_public_breach_report_poll_due
    ON public_breach_report_poll_state(next_poll_at);
