import pytest
from pydantic import ValidationError

from intelligence_evidence import canonicalise_evidence


def valid_evidence():
    return {
        "schema_version": "1",
        "source_id": "synthetic-fixtures",
        "source_reference": "fixture:record-001",
        "source_record_fingerprint": "a" * 64,
        "identifier_kind": "email",
        "identifier_fingerprint": "b" * 64,
        "fingerprint_key_version": "v1",
        "breach_name": "Synthetic fixture",
        "breach_domain": "example.test",
        "breach_date": "2026-12-01",
        "source_published_at": "2026-12-02T00:00:00Z",
        "discovered_at": "2026-12-03T00:00:00Z",
        "collected_at": "2026-12-03T00:00:00Z",
        "ingested_at": "2026-12-03T00:00:01Z",
        "source_confidence": 90,
        "match_confidence": 100,
        "evidence_basis": "synthetic_fixture",
        "data_points": [{
            "data_class": "password",
            "status": "true",
            "confidence": 90,
            "evidence_basis": "synthetic_fixture",
            "observed_at": "2026-12-03T00:00:00Z",
        }],
    }


def test_accepts_minimised_evidence():
    result = canonicalise_evidence(valid_evidence())
    assert result["identifier_fingerprint"] == "b" * 64
    assert result["data_points"][0]["data_class"] == "password"


def test_rejects_unknown_data_category():
    payload = valid_evidence()
    payload["data_points"][0]["data_class"] = "secret_password_value"
    with pytest.raises(ValidationError):
        canonicalise_evidence(payload)


def test_rejects_plaintext_identifier_fields():
    payload = valid_evidence()
    payload["email"] = "person@example.com"
    with pytest.raises(ValidationError):
        canonicalise_evidence(payload)


def test_rejects_email_in_source_reference():
    payload = valid_evidence()
    payload["source_reference"] = "person@example.com"
    with pytest.raises(ValidationError):
        canonicalise_evidence(payload)


def test_missing_data_point_defaults_unknown_only_when_explicit():
    payload = valid_evidence()
    payload["data_points"][0]["status"] = "unknown"
    payload["data_points"][0]["confidence"] = None
    assert canonicalise_evidence(payload)["data_points"][0]["status"] == "unknown"


def test_false_requires_explicit_record_level_evidence():
    payload = valid_evidence()
    payload["data_points"][0]["status"] = "false"
    with pytest.raises(ValidationError):
        canonicalise_evidence(payload)


def test_rejects_timezone_naive_timestamp():
    payload = valid_evidence()
    payload["collected_at"] = "2026-12-03T00:00:00"
    with pytest.raises(ValidationError):
        canonicalise_evidence(payload)


def test_rejects_duplicate_category_assertions():
    payload = valid_evidence()
    payload["data_points"].append(dict(payload["data_points"][0]))
    with pytest.raises(ValidationError):
        canonicalise_evidence(payload)
