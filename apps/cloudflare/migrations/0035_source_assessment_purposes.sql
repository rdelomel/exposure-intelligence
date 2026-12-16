-- Record the exact collection purposes approved during source assessment.
ALTER TABLE source_assessments ADD COLUMN permitted_purposes_json TEXT NOT NULL DEFAULT '[]';
