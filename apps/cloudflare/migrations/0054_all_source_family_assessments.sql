-- Backfill pending discovery candidates across every supported source family.
-- AI assessment is metadata-only and creates a draft for human review; it does not
-- approve, promote, activate, poll, or grant permission to any source.
INSERT INTO source_discovery_candidate_assessments
    (candidate_id,status,created_at,updated_at)
SELECT candidate_id,'queued',created_at,created_at
FROM source_discovery_candidates
WHERE review_status='pending'
  AND source_category IN (
      'public_disclosure','research_blog','licensed_feed','public_telegram',
      'ransomware_dls','breach_forum','initial_access_reporting',
      'stealer_aggregate','other'
  )
ON CONFLICT(candidate_id) DO NOTHING;
