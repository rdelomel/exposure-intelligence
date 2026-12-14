-- Poll telemetry stores operational metadata only; never feed bodies or credentials.
CREATE TABLE IF NOT EXISTS exposure_source_health (
    source_id TEXT PRIMARY KEY REFERENCES source_registry(source_id) ON DELETE CASCADE,
    last_attempt_at TEXT NOT NULL,
    last_success_at TEXT,
    last_outcome TEXT NOT NULL CHECK (
        last_outcome IN ('success','http_error','parse_error','timeout','blocked')
    ),
    last_http_status INTEGER CHECK (last_http_status BETWEEN 100 AND 599),
    last_latency_ms INTEGER NOT NULL CHECK (last_latency_ms BETWEEN 0 AND 300000),
    last_item_count INTEGER NOT NULL CHECK (last_item_count BETWEEN 0 AND 10000),
    last_parse_failures INTEGER NOT NULL CHECK (last_parse_failures BETWEEN 0 AND 10000),
    consecutive_failures INTEGER NOT NULL CHECK (consecutive_failures BETWEEN 0 AND 100000),
    etag_fingerprint TEXT,
    last_modified TEXT,
    health_state TEXT NOT NULL CHECK (
        health_state IN ('healthy','degraded','stale','disabled','review_required')
    ),
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exposure_source_health_state
    ON exposure_source_health(health_state, last_attempt_at);

CREATE TABLE IF NOT EXISTS exposure_source_poll_runs (
    run_id TEXT PRIMARY KEY CHECK (length(run_id) = 36),
    source_id TEXT NOT NULL REFERENCES source_registry(source_id) ON DELETE CASCADE,
    attempted_at TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN ('success','http_error','parse_error','timeout','blocked')
    ),
    http_status INTEGER CHECK (http_status BETWEEN 100 AND 599),
    latency_ms INTEGER NOT NULL CHECK (latency_ms BETWEEN 0 AND 300000),
    item_count INTEGER NOT NULL CHECK (item_count BETWEEN 0 AND 10000),
    parse_failures INTEGER NOT NULL CHECK (parse_failures BETWEEN 0 AND 10000),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exposure_source_poll_runs_source_time
    ON exposure_source_poll_runs(source_id, attempted_at DESC);
