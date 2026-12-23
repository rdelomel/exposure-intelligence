-- Persist discovery-triggered AI source assessments without approving or activating sources.
CREATE TABLE IF NOT EXISTS source_discovery_candidate_assessments (
    candidate_id TEXT PRIMARY KEY REFERENCES source_discovery_candidates(candidate_id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed')),
    draft_json TEXT,
    model TEXT,
    token_count INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_discovery_candidate_assessments_status
    ON source_discovery_candidate_assessments(status, created_at);

-- Backfill existing pending candidates so the new workflow is not limited to future discoveries.
INSERT INTO source_discovery_candidate_assessments
    (candidate_id,status,created_at,updated_at)
SELECT candidate_id,'queued',created_at,created_at
FROM source_discovery_candidates
WHERE review_status='pending'
  AND source_category IN ('public_disclosure','research_blog','licensed_feed')
ON CONFLICT(candidate_id) DO NOTHING;
