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



def test_org_query_admin_routes_require_fresh_five_minute_step_up(worker):
    from datetime import datetime, timedelta, timezone
    import org_query_api

    worker.env.EI_ADMIN_ACCOUNT_IDS = "admin-account"
    worker.main.app.dependency_overrides[org_query_api.current_session] = lambda: {
        "session_id": "admin-session",
        "account_id": "admin-account",
        "reauthenticated_at": None,
    }
    missing = worker.client.get("/v1/admin/org-query/registrations")
    assert missing.status_code == 403
    assert missing.json()["detail"] == "Fresh verification required"

    stale_at = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()
    worker.main.app.dependency_overrides[org_query_api.current_session] = lambda: {
        "session_id": "admin-session",
        "account_id": "admin-account",
        "reauthenticated_at": stale_at,
    }
    stale = worker.client.get("/v1/admin/org-query/registrations")
    assert stale.status_code == 403

    future_at = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
    worker.main.app.dependency_overrides[org_query_api.current_session] = lambda: {
        "session_id": "admin-session",
        "account_id": "admin-account",
        "reauthenticated_at": future_at,
    }
    future = worker.client.get("/v1/admin/org-query/registrations")
    assert future.status_code == 403

    worker.main.app.dependency_overrides[org_query_api.current_session] = lambda: {
        "session_id": "admin-session",
        "account_id": "admin-account",
        "reauthenticated_at": datetime.now(timezone.utc).isoformat(),
    }
    allowed = worker.client.get("/v1/admin/org-query/registrations")
    assert allowed.status_code == 200
    assert allowed.json()["registrations"] == []
