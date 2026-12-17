-- Persistent, account-scoped remediation checklist. No raw identifiers or source records.
CREATE TABLE IF NOT EXISTS customer_fix_list_items (
    item_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    report_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    evidence_tier TEXT NOT NULL CHECK (evidence_tier IN ('T1','T2')),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 180),
    why TEXT NOT NULL CHECK (length(why) <= 1200),
    steps_json TEXT NOT NULL CHECK (json_valid(steps_json)),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open','completed','superseded')),
    first_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    expires_at TEXT NOT NULL,
    UNIQUE(account_id, report_id, action_id)
);
CREATE INDEX IF NOT EXISTS idx_customer_fix_list_account_status
    ON customer_fix_list_items(account_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_customer_fix_list_expiry
    ON customer_fix_list_items(expires_at);
