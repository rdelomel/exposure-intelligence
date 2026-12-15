-- Budgeted, opt-in recurring public-web source discovery campaigns.
-- All campaigns are disabled by default; scheduling is separately gated by an environment flag.
CREATE TABLE IF NOT EXISTS source_discovery_campaigns (
    campaign_id TEXT PRIMARY KEY,
    campaign TEXT NOT NULL,
    categories_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    interval_minutes INTEGER NOT NULL DEFAULT 1440 CHECK (interval_minutes BETWEEN 360 AND 10080),
    max_queries INTEGER NOT NULL DEFAULT 2 CHECK (max_queries BETWEEN 1 AND 8),
    max_candidates INTEGER NOT NULL DEFAULT 8 CHECK (max_candidates BETWEEN 1 AND 12),
    max_daily_runs INTEGER NOT NULL DEFAULT 1 CHECK (max_daily_runs BETWEEN 1 AND 4),
    daily_token_budget INTEGER NOT NULL DEFAULT 30000 CHECK (daily_token_budget BETWEEN 1000 AND 100000),
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_discovery_campaigns_due
    ON source_discovery_campaigns(enabled, last_run_at);

CREATE TABLE IF NOT EXISTS source_discovery_campaign_usage (
    campaign_id TEXT NOT NULL REFERENCES source_discovery_campaigns(campaign_id) ON DELETE CASCADE,
    usage_day TEXT NOT NULL,
    run_count INTEGER NOT NULL DEFAULT 0,
    token_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (campaign_id, usage_day)
);
