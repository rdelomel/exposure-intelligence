-- Step-up verification before showing customer exposure-category details.
ALTER TABLE sessions ADD COLUMN reauthenticated_at TEXT;

-- A new login itself is a fresh email OTP, so allow an immediate short report view.
UPDATE sessions SET reauthenticated_at=created_at WHERE reauthenticated_at IS NULL;

CREATE TABLE IF NOT EXISTS exposure_report_reauth_challenges (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    identifier_id TEXT NOT NULL REFERENCES identity_identifiers(id) ON DELETE CASCADE,
    code_digest TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_report_reauth_account_created
    ON exposure_report_reauth_challenges(account_id, created_at);
CREATE INDEX IF NOT EXISTS idx_report_reauth_expiry
    ON exposure_report_reauth_challenges(expires_at);
