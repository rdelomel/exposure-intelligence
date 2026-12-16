import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "incident-research-workers"))

import pytest

from identity_ingestion.pipeline import (
    IngestionRejected, SyntheticApproval, reject_real_ingestion, run_synthetic_ingestion,
)

class Keys:
    def key_for(self, kind):
        return (("email-test-key-" if kind == "email" else "phone-test-key-") + "x" * 40, "test-v1")
    def signing_key(self):
        return "dataset-signing-test-key-" + "x" * 40

def approval(**changes):
    values = dict(source_id="synthetic-fixtures", source_type="synthetic",
        purpose="synthetic_validation", approval_status="approved",
        primary_approver="approver-a", secondary_approver="approver-b",
        provenance_reference="fixture:approval-001")
    values.update(changes)
    return SyntheticApproval(**values)

def fixture():
    return [{"email": "Alice@Example.test", "phone": "0412 345 678",
        "data_classes": ["email_address", "phone_number", "date_of_birth"],
        "incident_reference": "fixture:incident-001"}]

def test_pipeline_emits_only_domain_separated_hmac_tags_and_flags():
    result = run_synthetic_ingestion(fixture(), approval(), Keys())
    assert result["mode"] == "synthetic"
    assert result["raw_data_persisted"] is False
    assert result["raw_data_returned"] is False
    assert result["real_ingestion_enabled"] is False
    assert result["index_entry_count"] == 2
    serialised = str(result)
    for raw in ("Alice@Example.test", "0412 345 678", "alice@example.test", "+61412345678"):
        assert raw not in serialised
    assert all(len(item["identifier_hmac"]) == 64 for item in result["index_entries"])
    assert {item["identifier_kind"] for item in result["index_entries"]} == {"email", "phone"}
    assert all(item["key_version"] == "test-v1" for item in result["index_entries"])

def test_email_and_phone_tags_are_domain_separated():
    result = run_synthetic_ingestion(fixture(), approval(), Keys())
    tags = {item["identifier_kind"]: item["identifier_hmac"] for item in result["index_entries"]}
    assert tags["email"] != tags["phone"]

def test_real_supplier_or_real_mode_is_rejected():
    with pytest.raises(IngestionRejected, match="real_ingestion_disabled"):
        run_synthetic_ingestion(fixture(), approval(source_id="real-supplier", source_type="licensed"), Keys())
    with pytest.raises(IngestionRejected, match="real_ingestion_disabled"):
        reject_real_ingestion(fixture(), approval(), Keys())

def test_two_distinct_approvers_are_required():
    with pytest.raises(IngestionRejected, match="independent_approvers_required"):
        run_synthetic_ingestion(fixture(), approval(secondary_approver="approver-a"), Keys())

def test_approval_and_provenance_are_required():
    with pytest.raises(IngestionRejected, match="synthetic_approval_required"):
        run_synthetic_ingestion(fixture(), approval(approval_status="pending"), Keys())
    with pytest.raises(IngestionRejected, match="synthetic_provenance_required"):
        run_synthetic_ingestion(fixture(), approval(provenance_reference="external:dataset"), Keys())

def test_unapproved_fields_are_rejected_not_silently_ignored():
    record = {**fixture()[0], "name": "Alice Example"}
    with pytest.raises(IngestionRejected, match="record_schema_invalid"):
        run_synthetic_ingestion([record], approval(), Keys())

def test_invalid_data_flags_are_rejected():
    record = {**fixture()[0], "data_classes": ["password_value"]}
    with pytest.raises(IngestionRejected, match="data_flags_invalid"):
        run_synthetic_ingestion([record], approval(), Keys())

def test_output_signature_and_dataset_digest_are_present():
    result = run_synthetic_ingestion(fixture(), approval(), Keys())
    assert len(result["dataset_sha256"]) == 64
    assert len(result["dataset_signature"]) == 64
    assert result["primary_approver"] != result["secondary_approver"]

def test_signed_hmac_only_synthetic_import_persists_no_raw_identifiers(worker):
    worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN = "synthetic-import-token-" + "x" * 40
    signing_key = "dataset-signing-test-key-" + "x" * 40
    worker.env.EI_DATASET_SIGNING_KEY = signing_key

    class ImportKeys:
        def key_for(self, kind):
            return (("email-import-key-" if kind == "email" else "phone-import-key-") + "x" * 40, "synthetic-v1")
        def signing_key(self):
            return signing_key

    approval_record = approval()
    output = run_synthetic_ingestion(fixture(), approval_record, ImportKeys())
    response = worker.client.post(
        "/internal/v1/identity-index/synthetic-import",
        headers={"Authorization": "Bearer " + worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN},
        json=output,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "imported"
    assert response.json()["raw_data_persisted"] is False
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 2
    run = worker.db.conn.execute("SELECT mode,status,raw_data_persisted FROM identity_ingestion_runs").fetchone()
    assert tuple(run) == ("synthetic", "completed", 0)
    persisted = str([tuple(row) for row in worker.db.conn.execute("SELECT * FROM identity_exposure_index")])
    assert "Alice@Example.test" not in persisted
    assert "0412 345 678" not in persisted
    duplicate = worker.client.post(
        "/internal/v1/identity-index/synthetic-import",
        headers={"Authorization": "Bearer " + worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN},
        json=output,
    )
    assert duplicate.status_code == 200
    assert duplicate.json()["status"] == "already_imported"
    past = "2000-01-01T00:00:00+00:00"
    worker.db.conn.execute("UPDATE identity_exposure_index SET expires_at=?", (past,))
    asyncio.run(worker.main.expire_results(worker.db))
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0


def test_synthetic_import_rejects_invalid_signature_and_real_mode(worker):
    worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN = "synthetic-import-token-" + "x" * 40
    worker.env.EI_DATASET_SIGNING_KEY = "dataset-signing-test-key-" + "x" * 40

    class ImportKeys:
        def key_for(self, kind):
            return (("email-import-key-" if kind == "email" else "phone-import-key-") + "x" * 40, "synthetic-v1")
        def signing_key(self):
            return worker.env.EI_DATASET_SIGNING_KEY

    output = run_synthetic_ingestion(fixture(), approval(), ImportKeys())
    bad_signature = {**output, "dataset_signature": "0" * 64}
    headers = {"Authorization": "Bearer " + worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN}
    rejected = worker.client.post("/internal/v1/identity-index/synthetic-import", headers=headers, json=bad_signature)
    assert rejected.status_code == 403
    altered_entries = [
        {**output["index_entries"][0], "identifier_hmac": "0" * 64},
        *output["index_entries"][1:],
    ]
    altered_manifest = {**output, "index_entries": altered_entries}
    rejected = worker.client.post("/internal/v1/identity-index/synthetic-import", headers=headers, json=altered_manifest)
    assert rejected.status_code == 403
    real_mode = {**output, "mode": "real"}
    rejected = worker.client.post("/internal/v1/identity-index/synthetic-import", headers=headers, json=real_mode)
    assert rejected.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0
