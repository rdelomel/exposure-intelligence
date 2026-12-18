-- Snapshot minimisation (plan Task 3): stored snapshots no longer carry service
-- names, service domains or organisation names. Existing rows were written with
-- those fields inside reports_json/changes_json, which D1 cannot rewrite safely
-- (rows are immutable by trigger). They are derived history only, so remove them;
-- the next re-check forms a new baseline. Display names are resolved at read time.
DELETE FROM customer_incident_snapshots;
