-- Immutable, account-scoped customer incident re-check snapshots.
-- Snapshot payloads contain only the minimal public-claim summary needed for trend history.
CREATE TABLE IF NOT EXISTS customer_incident_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    captured_at TEXT NOT NULL,
    report_count INTEGER NOT NULL CHECK (report_count BETWEEN 0 AND 200),
    new_count INTEGER NOT NULL DEFAULT 0 CHECK (new_count BETWEEN 0 AND 200),
    changed_count INTEGER NOT NULL DEFAULT 0 CHECK (changed_count BETWEEN 0 AND 200),
    continuing_count INTEGER NOT NULL DEFAULT 0 CHECK (continuing_count BETWEEN 0 AND 200),
    not_currently_observed_count INTEGER NOT NULL DEFAULT 0 CHECK (not_currently_observed_count BETWEEN 0 AND 200),
    independent_publishers_count INTEGER NOT NULL DEFAULT 0 CHECK (independent_publishers_count BETWEEN 0 AND 200),
    low_confidence_count INTEGER NOT NULL DEFAULT 0 CHECK (low_confidence_count BETWEEN 0 AND 200),
    moderate_confidence_count INTEGER NOT NULL DEFAULT 0 CHECK (moderate_confidence_count BETWEEN 0 AND 200),
    high_confidence_count INTEGER NOT NULL DEFAULT 0 CHECK (high_confidence_count BETWEEN 0 AND 200),
    reports_json TEXT NOT NULL CHECK (json_valid(reports_json)),
    changes_json TEXT NOT NULL CHECK (json_valid(changes_json)),
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_customer_incident_snapshots_account_time
    ON customer_incident_snapshots(account_id, captured_at DESC);
CREATE INDEX IF NOT EXISTS idx_customer_incident_snapshots_expiry
    ON customer_incident_snapshots(expires_at);

-- Snapshots may be removed by retention or account deletion, but never rewritten.
CREATE TRIGGER IF NOT EXISTS trg_customer_incident_snapshots_immutable
BEFORE UPDATE ON customer_incident_snapshots
BEGIN
    SELECT RAISE(ABORT, 'customer incident snapshots are immutable');
END;
