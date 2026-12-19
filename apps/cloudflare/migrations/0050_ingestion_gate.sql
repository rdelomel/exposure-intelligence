-- Ingestion gate skeleton (plan Task 8). Synthetic data only: nothing here enables a real dataset.
-- 1. Runs may use the gated modes; data_origin can only ever be 'synthetic' (schema-level ban).
CREATE TABLE identity_ingestion_runs_v2 (
    run_id TEXT PRIMARY KEY,
    provenance_id TEXT REFERENCES identity_ingestion_provenance(provenance_id),
    mode TEXT NOT NULL CHECK (mode IN ('synthetic','org_hashed_list','authorised_dataset','real')),
    data_origin TEXT NOT NULL DEFAULT 'synthetic' CHECK (data_origin = 'synthetic'),
    dataset_sha256 TEXT NOT NULL CHECK (length(dataset_sha256) = 64),
    dataset_signature TEXT NOT NULL,
    email_key_version TEXT,
    phone_key_version TEXT,
    primary_approver TEXT NOT NULL,
    secondary_approver TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed','blocked','failed')),
    records_examined INTEGER NOT NULL DEFAULT 0 CHECK (records_examined BETWEEN 0 AND 1000000),
    index_entries_written INTEGER NOT NULL DEFAULT 0 CHECK (index_entries_written BETWEEN 0 AND 1000000),
    raw_data_persisted INTEGER NOT NULL DEFAULT 0 CHECK (raw_data_persisted = 0),
    created_at TEXT NOT NULL,
    CHECK (primary_approver <> secondary_approver),
    CHECK (mode <> 'real' OR status = 'blocked')
);
INSERT INTO identity_ingestion_runs_v2
    (run_id,provenance_id,mode,dataset_sha256,dataset_signature,email_key_version,phone_key_version,
     primary_approver,secondary_approver,status,records_examined,index_entries_written,raw_data_persisted,created_at)
SELECT run_id,provenance_id,mode,dataset_sha256,dataset_signature,email_key_version,phone_key_version,
       primary_approver,secondary_approver,status,records_examined,index_entries_written,raw_data_persisted,created_at
FROM identity_ingestion_runs;
DROP TABLE identity_ingestion_runs;
ALTER TABLE identity_ingestion_runs_v2 RENAME TO identity_ingestion_runs;

-- 2. Provenance for gated modes: route, takedown terms, counsel reference, dataset digest.
ALTER TABLE identity_ingestion_provenance ADD COLUMN acquisition_route TEXT;
ALTER TABLE identity_ingestion_provenance ADD COLUMN takedown_terms TEXT;
ALTER TABLE identity_ingestion_provenance ADD COLUMN counsel_reference TEXT;
ALTER TABLE identity_ingestion_provenance ADD COLUMN dataset_sha256 TEXT;
ALTER TABLE identity_ingestion_provenance ADD COLUMN data_origin TEXT NOT NULL DEFAULT 'synthetic'
    CHECK (data_origin = 'synthetic');

-- 3. Global control: one row. halted=1 blocks every ingestion run (synthetic and gated).
CREATE TABLE IF NOT EXISTS identity_ingestion_controls (
    control_id INTEGER PRIMARY KEY CHECK (control_id = 1),
    halted INTEGER NOT NULL DEFAULT 0 CHECK (halted IN (0,1)),
    reason TEXT,
    updated_by TEXT,
    updated_at TEXT
);
INSERT OR IGNORE INTO identity_ingestion_controls(control_id,halted) VALUES (1,0);

-- 4. Run requests need approval by two distinct administrators, neither of whom requested the run.
CREATE TABLE IF NOT EXISTS identity_ingestion_run_requests (
    request_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK (mode IN ('org_hashed_list','authorised_dataset')),
    provenance_id TEXT NOT NULL REFERENCES identity_ingestion_provenance(provenance_id),
    dataset_sha256 TEXT NOT NULL CHECK (length(dataset_sha256) = 64),
    requested_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_approval'
        CHECK (status IN ('pending_approval','approved','rejected','revoked','consumed','expired')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);
CREATE TABLE IF NOT EXISTS identity_ingestion_run_approvals (
    request_id TEXT NOT NULL REFERENCES identity_ingestion_run_requests(request_id) ON DELETE CASCADE,
    approver_account_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approve','reject')),
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (request_id, approver_account_id)
);
