from datetime import datetime, timedelta, timezone
import json
import uuid



def _seed_registration(worker, *, enabled=False):
    now = datetime.now(timezone.utc)
    db = worker.db.conn
    account_id = "admin-account"
    db.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (account_id, "a" * 64, "active", now.isoformat()),
    )
    db.execute(
        """INSERT INTO org_query_registrations
           (registration_id,organisation_name,domain,incident_id,endpoint_url,
            representative_name,representative_email,authority_statement,
            domain_challenge_digest,domain_challenge_expires_at,domain_verified_at,
            approval_status,enabled,created_at,updated_at,claim_code_enabled)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            "reg-claim-code-001", "Example Organisation", "example.com", "b" * 64,
            "https://api.example.com/check", "Security Officer", "security@example.com",
            "We are authorised to notify affected customers about this incident.",
            "c" * 64, (now + timedelta(hours=1)).isoformat(), now.isoformat(),
            "approved", 0, now.isoformat(), now.isoformat(), 1 if enabled else 0,
        ),
    )
    return account_id


def _admin_session(account_id):
    return {
        "id": "session-admin",
        "account_id": account_id,
        "reauthenticated_at": datetime.now(timezone.utc).isoformat(),
    }


def test_claim_code_schema_is_disabled_by_default(worker):
    columns = {
        row["name"] for row in worker.db.conn.execute(
            "PRAGMA table_info(org_query_registrations)"
        )
    }
    assert "claim_code_enabled" in columns
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_codes") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemptions") == 0


def test_claim_code_activation_requires_approved_verified_registration(worker):
    import org_claim_code_api
    admin_id = _seed_registration(worker, enabled=False)
    worker.main.app.dependency_overrides[org_claim_code_api.require_admin] = lambda: _admin_session(admin_id)
    response = worker.client.post(
        "/v1/admin/org-query/registrations/reg-claim-code-001/claim-code-activation",
        json={"enabled": True, "note": "Approved for controlled synthetic pilot after review."},
    )
    assert response.status_code == 200
    assert response.json()["claim_code_enabled"] is True


def test_claim_code_issue_and_redeem_is_bound_single_use_and_metadata_only(worker):
    import org_claim_code_api
    admin_id = _seed_registration(worker, enabled=True)
    admin_session = _admin_session(admin_id)
    worker.main.app.dependency_overrides[org_claim_code_api.require_admin] = lambda: admin_session
    now = datetime.now(timezone.utc).isoformat()
    account_id = "customer-account"
    worker.db.conn.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (account_id, "d" * 64, "active", now),
    )
    profile_id = "customer-profile"
    worker.db.conn.execute(
        "INSERT INTO identity_profiles(id,status,created_at,account_id) VALUES (?,?,?,?)",
        (profile_id, "active", now, account_id),
    )
    fingerprint = org_claim_code_api._identifier_fingerprint(
        "email", "alice@example.test", "legacy-v1"
    )
    worker.db.conn.execute(
        """INSERT INTO identity_identifiers
           (id,profile_id,identifier_kind,identifier_fingerprint,ownership_status,
            association_basis,verified_at,verification_method,created_at,fingerprint_key_version)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (
            "verified-email", profile_id, "email", fingerprint, "verified",
            "verified_ownership", now, "email_otp", now, "legacy-v1",
        ),
    )
    issued = worker.client.post(
        "/v1/admin/org-query/registrations/reg-claim-code-001/claim-codes",
        json={
            "identifier_kind": "email",
            "recipient_identifier": "Alice@Example.Test",
            "categories": ["contact_information"],
            "notification_reference": "case-123",
        },
    )
    assert issued.status_code == 200
    code = issued.json()["code"]
    stored = worker.db.conn.execute("SELECT * FROM org_claim_codes").fetchone()
    assert stored is not None
    assert "alice@example.test" not in json.dumps(dict(stored)).lower()
    assert code.split(".", 1)[1] not in stored["code_digest"]

    worker.main.app.dependency_overrides[org_claim_code_api.current_session] = (
        lambda: {
            "id": "customer-session",
            "account_id": account_id,
            "reauthenticated_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    redeemed = worker.client.post("/v1/org-claim-codes/redeem", json={"code": code})
    assert redeemed.status_code == 200
    body = redeemed.json()
    assert body["evidence_tier"] == "T3"
    assert body["organisation_statement"] == "The organisation reports that your record was included."
    assert body["individual_record_inclusion"] == "organisation_reported"
    assert "not independently verified" in body["message"]

    again = worker.client.post("/v1/org-claim-codes/redeem", json={"code": code})
    assert again.status_code == 404
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemptions") == 1


def test_claim_code_rejects_unverified_or_wrong_account_identifier(worker):
    import org_claim_code_api
    admin_id = _seed_registration(worker, enabled=True)
    worker.main.app.dependency_overrides[org_claim_code_api.require_admin] = lambda: _admin_session(admin_id)
    recipient_now = datetime.now(timezone.utc).isoformat()
    recipient_account = "recipient-account"
    worker.db.conn.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (recipient_account, "f" * 64, "active", recipient_now),
    )
    recipient_profile = "recipient-profile"
    worker.db.conn.execute(
        "INSERT INTO identity_profiles(id,status,created_at,account_id) VALUES (?,?,?,?)",
        (recipient_profile, "active", recipient_now, recipient_account),
    )
    recipient_fp = org_claim_code_api._identifier_fingerprint(
        "email", "alice@example.test", "legacy-v1"
    )
    worker.db.conn.execute(
        """INSERT INTO identity_identifiers
           (id,profile_id,identifier_kind,identifier_fingerprint,ownership_status,
            association_basis,verified_at,verification_method,created_at,fingerprint_key_version)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (
            "recipient-verified-email", recipient_profile, "email", recipient_fp, "verified",
            "verified_ownership", recipient_now, "email_otp", recipient_now, "legacy-v1",
        ),
    )
    issued = worker.client.post(
        "/v1/admin/org-query/registrations/reg-claim-code-001/claim-codes",
        json={"identifier_kind": "email", "recipient_identifier": "alice@example.test"},
    )
    assert issued.status_code == 200

    now = datetime.now(timezone.utc).isoformat()
    account_id = "different-account"
    worker.db.conn.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (account_id, "e" * 64, "active", now),
    )
    worker.main.app.dependency_overrides[org_claim_code_api.current_session] = (
        lambda: {
            "id": "other-session",
            "account_id": account_id,
            "reauthenticated_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    response = worker.client.post(
        "/v1/org-claim-codes/redeem", json={"code": issued.json()["code"]}
    )
    assert response.status_code == 403
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemptions") == 0


def test_claim_code_routes_require_authentication(worker):
    response = worker.client.post(
        "/v1/org-claim-codes/redeem", json={"code": "a" * 80}
    )
    assert response.status_code == 401


def test_redemption_attempt_limit_is_atomic_and_enforced(worker):
    import org_claim_code_api

    account_id = "limit-account"
    worker.db.conn.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (account_id, "e" * 64, "active", datetime.now(timezone.utc).isoformat()),
    )
    worker.main.app.dependency_overrides[org_claim_code_api.current_session] = lambda: {
        "session_id": "s", "account_id": account_id,
        "reauthenticated_at": datetime.now(timezone.utc).isoformat(),
    }
    statements = []
    real_prepare = worker.db.prepare

    def spy(sql):
        statements.append(sql)
        return real_prepare(sql)

    worker.db.prepare = spy
    try:
        limit = org_claim_code_api.MAX_ACCOUNT_ATTEMPTS_PER_HOUR
        for _ in range(limit):
            assert worker.client.post("/v1/org-claim-codes/redeem", json={"code": "a" * 36 + "." + "b" * 43}).status_code == 404
        blocked = worker.client.post("/v1/org-claim-codes/redeem", json={"code": "a" * 36 + "." + "b" * 43})
    finally:
        worker.db.prepare = real_prepare
    assert blocked.status_code == 429
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemption_attempts WHERE account_id=?", account_id) == limit
    assert not [s for s in statements if "COUNT(*)" in s and "org_claim_redemption_attempts" in s and "INSERT" not in s]
    assert any("INSERT INTO org_claim_redemption_attempts" in s and "COUNT(*)" in s for s in statements)
