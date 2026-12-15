-- Public advisories are vulnerability intelligence, not customer exposure claims.
CREATE TABLE IF NOT EXISTS public_advisory_observations (
    observation_id TEXT PRIMARY KEY CHECK (length(observation_id) = 64),
    source_id TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    feed_url TEXT NOT NULL,
    advisory_url TEXT NOT NULL,
    publisher TEXT NOT NULL,
    title TEXT NOT NULL,
    published_at TEXT,
    review_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending','accepted','rejected','duplicate')),
    reviewer_id TEXT,
    reviewer_note TEXT,
    reviewed_at TEXT,
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    UNIQUE(source_id, source_reference),
    CHECK (
        (review_status = 'pending' AND reviewer_id IS NULL AND reviewed_at IS NULL)
        OR
        (review_status <> 'pending' AND reviewer_id IS NOT NULL AND reviewed_at IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_public_advisory_review_queue
    ON public_advisory_observations(review_status, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_public_advisory_source
    ON public_advisory_observations(source_id, last_observed_at DESC);
