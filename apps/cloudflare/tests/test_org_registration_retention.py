from pathlib import Path
import asyncio
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

import test_org_claim_code_api as claim_tests
from test_org_claim_code_api import REG, OrgSigner, _seed_registration

NOTE = "Periodic review completed after confirming the contact and authority."
CREATE = {
    "organisation_name": "Example Organisation", "domain": "example.com", "incident_id": "a" * 64,
    "endpoint_url": "https://api.example.com/v1/org-query/check",
    "representative_name": "Security Officer", "representative_email": "security@example.com",
    "authority_statement": "We are authorised by the affected organisation to answer checks for this incident.",
}


def _iso(delta):
    return (datetime.now(timezone.utc) + delta).isoformat()


@pytest.fixture
def admin(worker, monkeypatch):
    import org_query_api
    worker.main.app.dependency_overrides[org_query_api.require_admin] = lambda: {
        "account_id": "admin-account", "reauthenticated_at": _iso(timedelta(0))}

    async def corroborated(*args, **kwargs):
        return True

    monkeypatch.setattr(org_query_api, "_incident_is_independently_corroborated", corroborated)
    return worker


def _create(worker, **over):
    return worker.client.post("/v1/admin/org-query/registrations", json={**CREATE, **over})


def _row(worker, registration_id):
    return dict(worker.db.conn.execute(
        "SELECT * FROM org_query_registrations WHERE registration_id=?", (registration_id,)).fetchone())


def test_contact_is_encrypted_at_rest_listed_without_secrets_and_decrypted_only_by_audited_route(admin):
    created = _create(admin)
    assert created.status_code == 200, created.text
    rid = created.json()["registration_id"]
    row = _row(admin, rid)
    assert "security@example.com" not in json.dumps(row) and row["representative_email"] == "[encrypted]"
    assert row["representative_email_enc"].startswith("v1.")
    # the representative's name is encrypted too, not just the email
    assert row["representative_name"] == "[encrypted]" and row["representative_name_enc"].startswith("v1.")
    assert "Security Officer" not in json.dumps(row) and "Security Officer" not in json.dumps(
        admin.client.get("/v1/admin/org-query/registrations").json())

    listed = admin.client.get("/v1/admin/org-query/registrations").json()
    text = json.dumps(listed)
    assert "security@example.com" not in text and "domain_challenge_digest" not in text
    assert listed["registrations"][0]["contact_on_file"] is True

    contact = admin.client.get(f"/v1/admin/org-query/registrations/{rid}/contact")
    assert contact.status_code == 200 and contact.json()["representative_email"] == "security@example.com"
    assert contact.json()["representative_name"] == "Security Officer"
    assert admin.db.scalar("SELECT COUNT(*) FROM audit_events WHERE event_type='org_query_contact_viewed'") == 1
    assert "security@example.com" not in json.dumps(
        [dict(r) for r in admin.db.conn.execute("SELECT * FROM audit_events")])


def test_registration_refuses_to_store_contact_without_encryption_key(admin):
    admin.env.EI_FIELD_ENCRYPTION_KEY = ""
    response = _create(admin)
    assert response.status_code == 503
    assert admin.db.scalar("SELECT COUNT(*) FROM org_query_registrations") == 0


def test_ciphertext_is_bound_to_its_registration(worker):
    import field_encryption
    token = field_encryption.encrypt_field("org-representative-email", "reg-1", "a@example.com")
    assert field_encryption.decrypt_field("org-representative-email", "reg-1", token) == "a@example.com"
    for purpose, aad in (("org-representative-email", "reg-2"), ("other-purpose", "reg-1")):
        with pytest.raises(field_encryption.FieldEncryptionUnavailable):
            field_encryption.decrypt_field(purpose, aad, token)
    assert token != field_encryption.encrypt_field("org-representative-email", "reg-1", "a@example.com")


def test_rejection_purges_contact_immediately_and_approval_sets_review_date_without_enabling(admin):
    import org_query_api
    rejected = _create(admin).json()["registration_id"]
    admin.db.conn.execute("UPDATE org_query_registrations SET domain_verified_at=? WHERE registration_id=?", (_iso(timedelta(0)), rejected))
    r = admin.client.post(f"/v1/admin/org-query/registrations/{rejected}/decision", json={"decision": "reject", "approval_note": NOTE})
    assert r.status_code == 200
    row = _row(admin, rejected)
    assert (row["representative_name"], row["representative_email"], row["representative_email_enc"]) == ("[removed]", "[removed]", None)
    assert admin.client.get(f"/v1/admin/org-query/registrations/{rejected}/contact").status_code == 404

    admin.db.conn.execute("DELETE FROM org_query_registrations")
    approved = _create(admin).json()["registration_id"]
    admin.db.conn.execute("UPDATE org_query_registrations SET domain_verified_at=?", (_iso(timedelta(0)),))
    assert admin.client.post(f"/v1/admin/org-query/registrations/{approved}/decision", json={"decision": "approve", "approval_note": NOTE}).status_code == 200
    row = _row(admin, approved)
    review = datetime.fromisoformat(row["next_review_at"])
    assert abs((review - datetime.now(timezone.utc) - org_query_api.REVIEW_INTERVAL).total_seconds()) < 60
    assert row["enabled"] == 0 and row["representative_email_enc"]


def _seed_active(worker, *, overdue=False):
    _seed_registration(worker, enabled=True)
    worker.db.conn.execute(
        "UPDATE org_query_registrations SET enabled=1,representative_name='Security Officer',representative_email='[encrypted]',next_review_at=?",
        (_iso(timedelta(days=-30) if overdue else timedelta(days=200)),))
    import field_encryption
    worker.db.conn.execute("UPDATE org_query_registrations SET representative_email_enc=? WHERE registration_id=?",
                           (field_encryption.encrypt_field("org-representative-email", REG, "old@example.com"), REG))
    return OrgSigner(worker)


def test_overdue_review_is_flagged_but_never_disables_or_deletes_an_active_registration(admin):
    _seed_active(admin, overdue=True)
    admin.db.conn.execute("UPDATE org_query_registrations SET created_at=?,approved_at=?",
                          (_iso(timedelta(days=-2000)), _iso(timedelta(days=-2000))))
    assert admin.client.get("/v1/admin/org-query/registrations").json()["registrations"][0]["review_overdue"] is True
    asyncio.run(admin.main.expire_results(admin.db))
    row = _row(admin, REG)
    assert row["enabled"] == 1 and row["claim_code_enabled"] == 1 and row["approval_status"] == "approved"
    assert admin.db.scalar("SELECT COUNT(*) FROM org_signing_keys WHERE status='active'") == 1


def test_review_continue_resets_date_and_replaces_contact_both_or_neither(admin):
    _seed_active(admin, overdue=True)
    url = f"/v1/admin/org-query/registrations/{REG}/review"
    assert admin.client.post(url, json={"outcome": "continue", "note": NOTE, "representative_name": "New Person"}).status_code == 422
    ok = admin.client.post(url, json={"outcome": "continue", "note": NOTE,
                                      "representative_name": "New Person", "representative_email": "new@example.com"})
    assert ok.status_code == 200, ok.text
    assert datetime.fromisoformat(ok.json()["next_review_at"]) > datetime.now(timezone.utc) + timedelta(days=360)
    assert admin.client.get(f"/v1/admin/org-query/registrations/{REG}/contact").json()["representative_email"] == "new@example.com"
    assert admin.client.get("/v1/admin/org-query/registrations").json()["registrations"][0]["review_overdue"] is False


def test_review_close_stops_everything_revokes_keys_and_purges_contact(admin):
    _seed_active(admin)
    closed = admin.client.post(f"/v1/admin/org-query/registrations/{REG}/review", json={"outcome": "close", "note": NOTE})
    assert closed.status_code == 200
    row = _row(admin, REG)
    assert (row["enabled"], row["claim_code_enabled"]) == (0, 0)
    assert row["closed_at"] and row["next_review_at"] is None and row["representative_email_enc"] is None
    assert row["representative_name"] == "[removed]" and row["representative_name_enc"] is None
    assert admin.db.scalar("SELECT COUNT(*) FROM org_signing_keys WHERE status='active'") == 0
    again = admin.client.post(f"/v1/admin/org-query/registrations/{REG}/review", json={"outcome": "close", "note": NOTE})
    assert again.status_code == 409


def test_retention_sweep_deletes_decided_after_12_months_and_keeps_everything_else(worker):
    now = datetime.now(timezone.utc)

    def add(name, status, *, approved_at=None, closed_at=None, verified=True, challenge_expires=None, enabled=0):
        worker.db.conn.execute(
            """INSERT INTO org_query_registrations
               (registration_id,organisation_name,domain,incident_id,endpoint_url,representative_name,
                representative_email,authority_statement,domain_challenge_digest,domain_challenge_expires_at,
                domain_verified_at,approval_status,approved_at,closed_at,enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (name, name, name + ".example.com", "d" * 64, f"https://api.{name}.example.com/x", "[removed]", "[removed]",
             "authority statement text long enough", "e" * 64,
             (challenge_expires or now + timedelta(days=1)).isoformat(),
             now.isoformat() if verified else None, status,
             approved_at.isoformat() if approved_at else None, closed_at.isoformat() if closed_at else None,
             enabled, now.isoformat(), now.isoformat()))

    add("rejected-old", "rejected", approved_at=now - timedelta(days=400))
    add("rejected-recent", "rejected", approved_at=now - timedelta(days=300))
    add("closed-old", "approved", approved_at=now - timedelta(days=900), closed_at=now - timedelta(days=366))
    add("closed-recent", "approved", approved_at=now - timedelta(days=900), closed_at=now - timedelta(days=100))
    add("active-ancient", "approved", approved_at=now - timedelta(days=2000), enabled=1)
    add("pending-stale", "pending", verified=False, challenge_expires=now - timedelta(days=100))
    add("pending-fresh", "pending", verified=False, challenge_expires=now - timedelta(days=10))
    add("pending-verified", "pending", verified=True, challenge_expires=now - timedelta(days=500))
    asyncio.run(worker.main.expire_results(worker.db))
    kept = {r["registration_id"] for r in worker.db.conn.execute("SELECT registration_id FROM org_query_registrations")}
    assert kept == {"rejected-recent", "closed-recent", "active-ancient", "pending-fresh", "pending-verified"}


def test_admin_list_is_paginated_without_overlap(admin):
    base = datetime.now(timezone.utc)
    for i in range(5):
        admin.db.conn.execute(
            """INSERT INTO org_query_registrations
               (registration_id,organisation_name,domain,incident_id,endpoint_url,representative_name,
                representative_email,authority_statement,domain_challenge_digest,domain_challenge_expires_at,
                approval_status,enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,'pending',0,?,?)""",
            (f"page-{i}", f"Org {i}", f"o{i}.example.com", "d" * 64, f"https://api.o{i}.example.com/x", "[removed]",
             "[removed]", "authority statement text long enough", "e" * 64, base.isoformat(),
             (base - timedelta(minutes=i)).isoformat(), base.isoformat()))
    first = admin.client.get("/v1/admin/org-query/registrations?limit=2").json()
    second = admin.client.get(f"/v1/admin/org-query/registrations?limit=2&cursor={first['next_cursor']}").json()
    third = admin.client.get(f"/v1/admin/org-query/registrations?limit=2&cursor={second['next_cursor']}").json()
    ids = [r["registration_id"] for page in (first, second, third) for r in page["registrations"]]
    assert ids == [f"page-{i}" for i in range(5)] and third["next_cursor"] is None
    assert admin.client.get("/v1/admin/org-query/registrations?cursor=bad").status_code == 422


# ---- review findings 5-7: migration/re-entry cases ----------------------------------------------

def _legacy_row(admin, rid, status, name="Legacy Person", email="legacy@example.com", closed=None):
    admin.db.conn.execute(
        """INSERT INTO org_query_registrations
           (registration_id,organisation_name,domain,incident_id,endpoint_url,representative_name,
            representative_email,authority_statement,domain_challenge_digest,domain_challenge_expires_at,
            approval_status,enabled,created_at,updated_at,closed_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)""",
        (rid, rid, rid + ".example.com", "d" * 64, f"https://api.{rid}.example.com/x", name, email,
         "authority statement text long enough", "e" * 64, _iso(timedelta(days=1)), status,
         _iso(timedelta(0)), _iso(timedelta(0)), closed),
    )


def test_migration_0049_does_not_destroy_existing_contacts_and_app_encrypts_them_in_place(admin):
    sql = (Path(__file__).resolve().parents[1] / "migrations" / "0049_org_registration_retention.sql").read_text()
    assert "SET representative_email='[removed]'" not in sql  # no blanket redaction
    for rid, status in (("legacy-pending", "pending"), ("legacy-approved", "approved"), ("legacy-rejected", "rejected")):
        _legacy_row(admin, rid, status)
    # before the app pass the pending and approved contacts are still intact (not lost by the migration)
    assert _row(admin, "legacy-pending")["representative_email"] == "legacy@example.com"
    result = admin.client.post("/v1/admin/org-query/contacts/migrate")
    assert result.status_code == 200 and result.json() == {"migrated": 2, "remaining": 0}
    for rid in ("legacy-pending", "legacy-approved"):
        row = _row(admin, rid)
        assert (row["representative_name"], row["representative_email"]) == ("[encrypted]", "[encrypted]")
        assert "legacy@example.com" not in json.dumps(row) and "Legacy Person" not in json.dumps(row)
        contact = admin.client.get(f"/v1/admin/org-query/registrations/{rid}/contact").json()
        assert contact == {"representative_name": "Legacy Person", "representative_email": "legacy@example.com"}
    # rejected rows are not migrated (they are purged by the retention sweep); idempotent re-run is a no-op
    assert _row(admin, "legacy-rejected")["representative_email_enc"] is None
    assert admin.client.post("/v1/admin/org-query/contacts/migrate").json() == {"migrated": 0, "remaining": 0}


def test_contact_migration_without_key_changes_nothing(admin):
    _legacy_row(admin, "legacy-pending", "pending")
    admin.env.EI_FIELD_ENCRYPTION_KEY = ""
    assert admin.client.post("/v1/admin/org-query/contacts/migrate").status_code == 503
    assert _row(admin, "legacy-pending")["representative_email"] == "legacy@example.com"


def test_pending_registration_can_reenter_contact_but_rejected_and_closed_cannot(admin):
    _legacy_row(admin, "p1", "pending", name="[removed]", email="[removed]")
    url = "/v1/admin/org-query/registrations/{}/contact"
    body = {"representative_name": "New Person", "representative_email": "New@Example.com", "note": NOTE}
    assert admin.client.post(url.format("p1"), json=body).status_code == 200
    assert admin.client.get(url.format("p1")).json()["representative_email"] == "new@example.com"
    assert "contact_entered" in admin.db.scalar(
        "SELECT detail FROM audit_events WHERE event_type='org_query_contact_set'")
    _legacy_row(admin, "r1", "rejected", name="[removed]", email="[removed]")
    _legacy_row(admin, "c1", "approved", name="[removed]", email="[removed]", closed=_iso(timedelta(0)))
    assert admin.client.post(url.format("r1"), json=body).status_code == 409
    assert admin.client.post(url.format("c1"), json=body).status_code == 409
    assert admin.client.post(url.format("missing"), json=body).status_code == 404
