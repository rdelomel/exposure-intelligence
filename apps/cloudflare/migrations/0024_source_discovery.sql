-- AI-assisted source discovery is a research queue only. It cannot activate sources.
CREATE TABLE IF NOT EXISTS source_discovery_runs (
    run_id TEXT PRIMARY KEY CHECK (length(run_id) = 36),
    campaign TEXT NOT NULL,
    categories_json TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed','failed')),
    candidate_count INTEGER NOT NULL DEFAULT 0 CHECK (candidate_count BETWEEN 0 AND 20),
    search_cost_usd REAL,
    error_code TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_discovery_runs_created
    ON source_discovery_runs(created_at DESC);

CREATE TABLE IF NOT EXISTS source_discovery_candidates (
    candidate_id TEXT PRIMARY KEY CHECK (length(candidate_id) = 64),
    run_id TEXT NOT NULL REFERENCES source_discovery_runs(run_id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    source_category TEXT NOT NULL CHECK (source_category IN (
        'ransomware_dls','breach_forum','public_telegram','initial_access_reporting',
        'stealer_aggregate','public_disclosure','research_blog','licensed_feed','other'
    )),
    source_url TEXT NOT NULL,
    operator_name TEXT,
    summary TEXT NOT NULL,
    relevance_score INTEGER NOT NULL CHECK (relevance_score BETWEEN 0 AND 100),
    credibility_score INTEGER NOT NULL CHECK (credibility_score BETWEEN 0 AND 100),
    access_risk TEXT NOT NULL CHECK (access_risk IN ('low','medium','high','unknown')),
    permission_signal TEXT NOT NULL CHECK (permission_signal IN ('clear_public','licensed_claimed','unclear','restricted','unknown')),
    evidence_json TEXT NOT NULL,
    ai_reasoning TEXT NOT NULL,
    review_status TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending','promoted','rejected','duplicate')),
    promoted_candidate_id TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(source_url)
);
CREATE INDEX IF NOT EXISTS idx_source_discovery_candidates_review
    ON source_discovery_candidates(review_status, relevance_score DESC, created_at DESC);
