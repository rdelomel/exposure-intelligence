-- Organisation registration retention and contact minimisation (plan Task 7, decision 2).
-- representative_email / representative_name remain NOT NULL (SQLite cannot relax it without rebuilding
-- every dependent table), so they now hold only a placeholder. The contact lives in
-- representative_email_enc (AES-256-GCM, field key in a Worker secret) while operationally necessary and is
-- purged on rejection or closure.
ALTER TABLE org_query_registrations ADD COLUMN representative_email_enc TEXT;
ALTER TABLE org_query_registrations ADD COLUMN next_review_at TEXT;
ALTER TABLE org_query_registrations ADD COLUMN closed_at TEXT;
ALTER TABLE org_query_registrations ADD COLUMN closed_reason TEXT;

-- Existing rows predate encryption and are synthetic pilot data: remove their plaintext contact.
-- The contact must be re-supplied through the review route.
UPDATE org_query_registrations SET representative_email='[removed]', representative_name='[removed]';
-- Registrations already approved get a first review date 12 months after approval.
UPDATE org_query_registrations
   SET next_review_at = datetime(approved_at, '+365 days')
 WHERE approval_status='approved' AND approved_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_org_query_registration_review ON org_query_registrations(next_review_at);
CREATE INDEX IF NOT EXISTS idx_org_query_registration_closed ON org_query_registrations(closed_at);
