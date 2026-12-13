-- Phase 7: record which classes of data a source says were exposed (never the data itself).
-- Values come from the controlled vocabulary in risk_interpretation.DATA_CLASSES.
ALTER TABLE findings ADD COLUMN data_classes_json TEXT NOT NULL DEFAULT '[]';
