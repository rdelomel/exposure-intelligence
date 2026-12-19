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
