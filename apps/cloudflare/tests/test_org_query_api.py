import pytest
from pydantic import ValidationError


def test_org_query_contract_is_pseudonymous_and_not_found_is_not_safety(worker):
    response = worker.client.get("/v1/org-query/contract")
    assert response.status_code == 200
    data = response.json()
    assert data["version"] == "org_query.v1"
    assert "raw identifier never leaves" in " ".join(data["rules"])
    assert any("not proof of safety" in rule for rule in data["rules"])
    assert "affected | not_found | unknown" in data["response"]["status"]


def test_org_query_registration_requires_authenticated_admin(worker):
    response = worker.client.post("/v1/admin/org-query/registrations", json={})
    assert response.status_code == 401


def test_org_query_domain_validation_rejects_local_and_malformed_domains(worker):
    from org_query_api import OrgQueryRegistrationInput

    base = {
        "organisation_name": "Example Organisation",
        "incident_id": "a" * 64,
        "endpoint_url": "https://api.example.com/v1/org-query/check",
        "representative_name": "Security Officer",
        "representative_email": "security@example.com",
        "authority_statement": "We are authorised by the affected organisation to answer checks for this incident.",
    }
    with pytest.raises(ValidationError):
        OrgQueryRegistrationInput(domain="example.test", **base)
    with pytest.raises(ValidationError):
        OrgQueryRegistrationInput(domain="not a domain", **base)


def test_org_query_endpoint_must_be_https_and_on_registered_domain(worker):
    from org_query_api import OrgQueryRegistrationInput

    base = {
        "organisation_name": "Example Organisation",
        "domain": "example.com",
        "incident_id": "a" * 64,
        "representative_name": "Security Officer",
        "representative_email": "security@example.com",
        "authority_statement": "We are authorised by the affected organisation to answer checks for this incident.",
    }
    with pytest.raises(ValidationError):
        OrgQueryRegistrationInput(endpoint_url="http://api.example.com/check", **base)
    with pytest.raises(ValidationError):
        OrgQueryRegistrationInput(endpoint_url="https://attacker.invalid/check", **base)
    with pytest.raises(ValidationError):
        OrgQueryRegistrationInput(endpoint_url="https://api.example.com/check?redirect=https://attacker.invalid", **base)


def test_org_query_registration_migration_is_disabled_by_default(worker):
    row = worker.db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='org_query_registrations'"
    ).fetchone()
    assert row is not None
    columns = {r["name"] for r in worker.db.conn.execute("PRAGMA table_info(org_query_registrations)")}
    assert {"domain_verified_at", "approval_status", "enabled", "incident_id"} <= columns
    assert worker.db.scalar("SELECT COUNT(*) FROM org_query_registrations") == 0
