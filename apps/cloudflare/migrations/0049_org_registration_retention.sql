-- Organisation registration retention and contact minimisation (plan Task 7, decision 2).
-- representative_email / representative_name remain NOT NULL (SQLite cannot relax it without rebuilding
-- every dependent table), so they now hold only a placeholder. The contact lives in
-- representative_email_enc and representative_name_enc (AES-256-GCM, field key in a Worker secret) while operationally necessary and is
-- purged on rejection or closure.
ALTER TABLE org_query_registrations ADD COLUMN representative_email_enc TEXT;
ALTER TABLE org_query_registrations ADD COLUMN representative_name_enc TEXT;
ALTER TABLE org_query_registrations ADD COLUMN next_review_at TEXT;
ALTER TABLE org_query_registrations ADD COLUMN closed_at TEXT;
ALTER TABLE org_query_registrations ADD COLUMN closed_reason TEXT;

-- Existing rows are NOT redacted here: that would silently destroy contacts that may still be needed.
-- Rows whose contact is still plaintext (representative_email_enc IS NULL and the email is not a
-- placeholder) are encrypted in place by the application (admin route
-- POST /v1/admin/org-query/contacts/migrate, and the scheduled sweep once EI_FIELD_ENCRYPTION_KEY is set),
-- which then replaces the plaintext with a placeholder. Nothing is lost; nothing stays readable once migrated.
-- Registrations already approved get a first review date 12 months after approval.
UPDATE org_query_registrations
   SET next_review_at = datetime(approved_at, '+365 days')
 WHERE approval_status='approved' AND approved_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_org_query_registration_review ON org_query_registrations(next_review_at);
CREATE INDEX IF NOT EXISTS idx_org_query_registration_closed ON org_query_registrations(closed_at);
