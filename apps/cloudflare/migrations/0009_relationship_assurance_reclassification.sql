-- Phase 9: correct historical person-level verification derived only from channel control.
-- Two successful ownership challenges prove control of two channels, not that they belong
-- to the same natural person. Preserve the old decision as history and append a reclassification.

INSERT INTO identity_relationship_decisions
    (id, relationship_id, previous_status, new_status, confidence,
     evidence_summary, source_reference, created_at, decided_by)
SELECT
    lower(hex(randomblob(16))),
    r.id,
    r.relationship_status,
    'user_asserted',
    NULL,
    'Reclassified: independent channel ownership challenges do not establish common-person identity.',
    'system:relationship-assurance-reclassification',
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
    'system'
FROM identity_relationships r
WHERE r.relationship_status = 'verified'
  AND r.source_reference = 'system:ownership-challenges';

UPDATE identity_relationships
SET relationship_status = 'user_asserted',
    confidence = NULL,
    evidence_summary = 'Reclassified: independent channel ownership challenges do not establish common-person identity.',
    source_reference = 'system:relationship-assurance-reclassification',
    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE relationship_status = 'verified'
  AND source_reference = 'system:ownership-challenges';
