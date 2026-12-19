-- T3 integration (plan Task 6).
-- 1. Organisations may attribute specific data classes (controlled vocabulary) in claim codes and
--    org_query answers. Stored separately from the broad claim categories; never inferred from them.
ALTER TABLE org_claim_codes ADD COLUMN confirmed_classes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(confirmed_classes_json));
ALTER TABLE org_claim_redemptions ADD COLUMN confirmed_classes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(confirmed_classes_json));
ALTER TABLE org_query_checks ADD COLUMN confirmed_classes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(confirmed_classes_json));

-- 2. Fix-list items may now carry tier T3. SQLite cannot alter a CHECK, so rebuild preserving rows.
CREATE TABLE customer_fix_list_items_v2 (
    item_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    report_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    evidence_tier TEXT NOT NULL CHECK (evidence_tier IN ('T1','T2','T3')),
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
INSERT INTO customer_fix_list_items_v2 SELECT * FROM customer_fix_list_items;
DROP TABLE customer_fix_list_items;
ALTER TABLE customer_fix_list_items_v2 RENAME TO customer_fix_list_items;
CREATE INDEX IF NOT EXISTS idx_customer_fix_list_account_status
    ON customer_fix_list_items(account_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_customer_fix_list_expiry
    ON customer_fix_list_items(expires_at);
