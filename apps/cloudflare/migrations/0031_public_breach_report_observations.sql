-- Governed, metadata-only public breach-report observations.
-- These are incident intelligence records, not evidence that a customer is exposed.

CREATE TABLE IF NOT EXISTS public_breach_report_observations (
    observation_id TEXT PRIMARY KEY CHECK (length(observation_id) = 64),
    source_id TEXT NOT NULL REFERENCES source_registry(source_id),
    source_reference TEXT NOT NULL,
    feed_url TEXT NOT NULL,
    report_url TEXT NOT NULL,
    publisher TEXT NOT NULL,
    title TEXT NOT NULL,
    report_type TEXT NOT NULL CHECK (
        report_type IN ('breach_disclosure','ransomware_incident','regulator_notice','research_report','other')
    ),
    organisation_label TEXT,
    incident_date TEXT,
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

CREATE INDEX IF NOT EXISTS idx_public_breach_report_review_queue
    ON public_breach_report_observations(review_status, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_public_breach_report_source
    ON public_breach_report_observations(source_id, last_observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_public_breach_report_organisation
    ON public_breach_report_observations(organisation_label, incident_date);
