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
