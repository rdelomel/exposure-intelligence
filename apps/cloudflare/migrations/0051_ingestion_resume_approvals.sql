-- Two-person approval for resuming the global ingestion kill switch.
-- Halting remains immediate; this table only governs transitions back to running.
CREATE TABLE IF NOT EXISTS identity_ingestion_resume_requests (
    request_id TEXT PRIMARY KEY,
    requested_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_approval'
        CHECK (status IN ('pending_approval','resumed','rejected','revoked','expired')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identity_ingestion_resume_approvals (
    request_id TEXT NOT NULL REFERENCES identity_ingestion_resume_requests(request_id) ON DELETE CASCADE,
    approver_account_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approve','reject')),
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (request_id, approver_account_id)
);

CREATE INDEX IF NOT EXISTS idx_ingestion_resume_requests_status
    ON identity_ingestion_resume_requests(status, expires_at);

-- Couple the terminal resume transition to the global control update. SQLite executes
-- the trigger in the same statement transaction, so a competing rejection cannot leave
-- a resumed control with a rejected request (or vice versa).
CREATE TRIGGER IF NOT EXISTS trg_ingestion_resume_request_resumed
AFTER UPDATE OF status ON identity_ingestion_resume_requests
WHEN OLD.status='pending_approval' AND NEW.status='resumed'
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM identity_ingestion_controls
            WHERE control_id=1 AND halted=1
        )
        THEN RAISE(ABORT, 'ingestion control missing or not halted')
    END;
    UPDATE identity_ingestion_controls
       SET halted=0, reason=NEW.reason, updated_by=(
               SELECT approver_account_id
               FROM identity_ingestion_resume_approvals
               WHERE request_id=NEW.request_id AND decision='approve'
               ORDER BY created_at DESC LIMIT 1
           ), updated_at=(
               SELECT created_at
               FROM identity_ingestion_resume_approvals
               WHERE request_id=NEW.request_id AND decision='approve'
               ORDER BY created_at DESC LIMIT 1
           )
     WHERE control_id=1 AND halted=1;
END;

-- Reject decisions that arrive after another administrator has already made the
-- request terminal. This closes the stale-read window before the approval INSERT.
CREATE TRIGGER IF NOT EXISTS trg_ingestion_resume_approval_pending_only
BEFORE INSERT ON identity_ingestion_resume_approvals
WHEN NOT EXISTS (
    SELECT 1 FROM identity_ingestion_resume_requests
    WHERE request_id=NEW.request_id
      AND status='pending_approval'
      AND expires_at>NEW.created_at
)
BEGIN
    SELECT RAISE(ABORT, 'resume request is no longer pending or has expired');
END;
