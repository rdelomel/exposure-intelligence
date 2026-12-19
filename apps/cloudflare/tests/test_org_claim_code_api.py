from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import json
import secrets
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey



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


REG = "reg-claim-code-001"
PATH = "/v1/org/claim-codes"


class OrgSigner:
    def __init__(self, worker, registration_id=REG):
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.key_id = str(uuid.uuid4())
        worker.db.conn.execute(
            "INSERT INTO org_signing_keys(key_id,registration_id,public_key_b64,status,created_at,created_by) VALUES (?,?,?,?,?,?)",
            (self.key_id, registration_id, base64.b64encode(public).decode(), "active",
             datetime.now(timezone.utc).isoformat(), "test"),
        )
        self.worker = worker

    def post(self, path, payload, *, timestamp=None, nonce=None, key_id=None, tamper=False):
        import org_signed_requests
        body = json.dumps(payload).encode()
        timestamp = timestamp or datetime.now(timezone.utc).isoformat()
        nonce = nonce or secrets.token_urlsafe(24)
        message = org_signed_requests.canonical_string("POST", path, timestamp, nonce, body)
        signature = base64.b64encode(self.private.sign(message)).decode()
        if tamper:
            body = body.replace(b"a", b"b", 1) if b"a" in body else body + b" "
        return self.worker.client.post(
            path, content=body,
            headers={
                "content-type": "application/json", "x-ei-key-id": key_id or self.key_id,
                "x-ei-timestamp": timestamp, "x-ei-nonce": nonce, "x-ei-signature": signature,
            },
        )


def _binding_tag(registration_id, incident_id, kind, normalised):
    import org_claim_code_api
    key = org_claim_code_api.binding_key(registration_id, incident_id)
    return hmac.new(key.encode(), f"{kind}:{normalised}".encode(), hashlib.sha256).hexdigest()


def _customer(worker, account_id, email, verified=True):
    import org_claim_code_api
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (account_id, account_id[:1] * 64, "active", now),
    )
    worker.db.conn.execute(
        "INSERT INTO identity_profiles(id,status,created_at,account_id) VALUES (?,?,?,?)",
        (account_id + "-profile", "active", now, account_id),
    )
    fingerprint = org_claim_code_api._identifier_fingerprint("email", email, "legacy-v1")
    worker.db.conn.execute(
        """INSERT INTO identity_identifiers
           (id,profile_id,identifier_kind,identifier_fingerprint,ownership_status,
            association_basis,verified_at,verification_method,created_at,fingerprint_key_version)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (account_id + "-email", account_id + "-profile", "email", fingerprint,
         "verified" if verified else "unverified", "verified_ownership", now, "email_otp", now, "legacy-v1"),
    )


def _as(worker, account_id):
    import org_claim_code_api
    worker.main.app.dependency_overrides[org_claim_code_api.current_session] = lambda: {
        "session_id": "s-" + account_id, "account_id": account_id,
        "reauthenticated_at": datetime.now(timezone.utc).isoformat(),
    }


def _issue(worker, signer, email="alice@example.test", **extra):
    tag = _binding_tag(REG, "b" * 64, "email", email)
    payload = {
        "request_id": "req-" + secrets.token_hex(6),
        "recipient_binding": {"kind": "email", "tag": tag},
        "categories": ["contact_information"], "notification_reference": "case-123", **extra,
    }
    return signer.post(PATH, payload), payload


def _redeem(worker, code, email="alice@example.test"):
    return worker.client.post(
        "/v1/org-claim-codes/redeem",
        json={"code": code, "identifier_kind": "email", "identifier": email},
    )


def test_admin_issue_route_is_removed(worker):
    import org_claim_code_api
    admin_id = _seed_registration(worker, enabled=True)
    worker.main.app.dependency_overrides[org_claim_code_api.require_admin] = lambda: _admin_session(admin_id)
    response = worker.client.post(
        f"/v1/admin/org-query/registrations/{REG}/claim-codes",
        json={"identifier_kind": "email", "recipient_identifier": "alice@example.test"},
    )
    assert response.status_code in (404, 405)
    assert not hasattr(org_claim_code_api, "IssueClaimCodeInput")


def test_signed_issue_and_redeem_is_bound_single_use_and_metadata_only(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    _customer(worker, "customer-account", "alice@example.test")
    issued, payload = _issue(worker, signer)
    assert issued.status_code == 200, issued.text
    code = issued.json()["code"]
    stored = json.dumps(dict(worker.db.conn.execute("SELECT * FROM org_claim_codes").fetchone())).lower()
    assert "alice@example.test" not in stored
    assert payload["recipient_binding"]["tag"] not in stored
    assert code.split(".", 1)[1] not in stored

    _as(worker, "customer-account")
    redeemed = _redeem(worker, code)
    assert redeemed.status_code == 200, redeemed.text
    body = redeemed.json()
    assert body["evidence_tier"] == "T3"
    assert body["organisation_statement"] == "The organisation reports that your record was included."
    assert _redeem(worker, code).status_code == 404
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemptions") == 1


def test_issue_does_not_query_identifier_tables(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    statements = []
    real = worker.db.prepare
    worker.db.prepare = lambda sql: statements.append(sql) or real(sql)
    try:
        assert _issue(worker, signer)[0].status_code == 200
    finally:
        worker.db.prepare = real
    assert not [s for s in statements if "identity_identifiers" in s or "identity_profiles" in s]


def test_issue_requires_valid_signature_and_uniform_401(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    other = OrgSigner.__new__(OrgSigner)
    other.private = Ed25519PrivateKey.generate()
    other.key_id, other.worker = signer.key_id, worker
    results = [
        other.post(PATH, {"x": 1}),                                   # wrong key
        signer.post(PATH, {"x": 1}, tamper=True),                      # body altered
        signer.post(PATH, {"x": 1}, key_id=str(uuid.uuid4())),         # unknown key
        signer.post(PATH, {"x": 1}, timestamp=(datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()),
        signer.post(PATH, {"x": 1}, nonce="short"),
        worker.client.post(PATH, json={"x": 1}),                       # unsigned
    ]
    assert {r.status_code for r in results} == {401}
    assert len({r.text for r in results}) == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_codes") == 0


def test_issue_rejects_replayed_nonce_and_duplicate_request_id(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    tag = _binding_tag(REG, "b" * 64, "email", "alice@example.test")
    payload = {"request_id": "req-replay-1", "recipient_binding": {"kind": "email", "tag": tag}}
    timestamp = datetime.now(timezone.utc).isoformat()
    first = signer.post(PATH, payload, timestamp=timestamp, nonce="n" * 24)
    assert first.status_code == 200, first.text
    assert signer.post(PATH, payload, timestamp=timestamp, nonce="n" * 24).status_code == 401
    assert signer.post(PATH, payload).status_code == 409  # fresh nonce, same request_id
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_codes") == 1


def test_issue_requires_approved_activated_registration_and_active_key(worker):
    _seed_registration(worker, enabled=False)
    signer = OrgSigner(worker)
    assert _issue(worker, signer)[0].status_code == 409
    worker.db.conn.execute("UPDATE org_query_registrations SET claim_code_enabled=1")
    assert _issue(worker, signer)[0].status_code == 200
    worker.db.conn.execute("UPDATE org_signing_keys SET status='revoked'")
    assert _issue(worker, signer)[0].status_code == 401


def test_issue_rejects_raw_identifier_and_unknown_fields(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    response = signer.post(PATH, {
        "request_id": "req-raw-0001", "recipient_binding": {"kind": "email", "tag": "a" * 64},
        "recipient_identifier": "alice@example.test",
    })
    assert response.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_codes") == 0


def test_redeem_by_other_account_or_unverified_or_wrong_identifier_fails_uniformly(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    _customer(worker, "customer-account", "alice@example.test")
    _customer(worker, "other-account", "bob@example.test")
    _customer(worker, "unverified-account", "alice@example.test", verified=False)
    code = _issue(worker, signer)[0].json()["code"]

    responses = []
    _as(worker, "other-account")
    responses.append(_redeem(worker, code, "bob@example.test"))      # own verified email, wrong tag
    responses.append(_redeem(worker, code, "alice@example.test"))    # right email, not on this account
    _as(worker, "unverified-account")
    responses.append(_redeem(worker, code, "alice@example.test"))    # right email, unverified
    assert {r.status_code for r in responses} == {403}
    assert len({r.text for r in responses}) == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemptions") == 0
    assert worker.db.scalar("SELECT attempts FROM org_claim_codes") == 3
    _as(worker, "customer-account")
    assert _redeem(worker, code).status_code == 200


def test_binding_key_is_signed_only_and_per_registration_incident(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    assert worker.client.post(PATH + "/binding-key", json={}).status_code == 401
    response = signer.post(PATH + "/binding-key", {})
    assert response.status_code == 200
    import org_claim_code_api
    assert response.json()["binding_key"] == org_claim_code_api.binding_key(REG, "b" * 64)
    assert response.json()["binding_key"] != org_claim_code_api.binding_key(REG, "c" * 64)


def test_admin_registers_and_revokes_signing_keys(worker):
    import org_claim_code_api
    admin_id = _seed_registration(worker, enabled=True)
    worker.main.app.dependency_overrides[org_claim_code_api.require_admin] = lambda: _admin_session(admin_id)
    public = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    note = "Public key received from the organisation's verified representative."
    bad = worker.client.post(f"/v1/admin/org-query/registrations/{REG}/signing-keys",
                             json={"public_key": "A" * 44, "note": note})
    assert bad.status_code == 422
    ok = worker.client.post(f"/v1/admin/org-query/registrations/{REG}/signing-keys",
                            json={"public_key": public, "note": note})
    assert ok.status_code == 200, ok.text
    key_id = ok.json()["key_id"]
    revoked = worker.client.post(f"/v1/admin/org-query/registrations/{REG}/signing-keys/{key_id}/revoke", json={})
    assert revoked.status_code == 200
    assert worker.db.scalar("SELECT status FROM org_signing_keys WHERE key_id=?", key_id) == "revoked"


def test_claim_code_routes_require_authentication(worker):
    response = worker.client.post(
        "/v1/org-claim-codes/redeem",
        json={"code": "a" * 80, "identifier_kind": "email", "identifier": "a@example.test"},
    )
    assert response.status_code == 401


def test_redemption_attempt_limit_is_atomic_and_enforced(worker):
    import org_claim_code_api

    account_id = "limit-account"
    worker.db.conn.execute(
        "INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
        (account_id, "e" * 64, "active", datetime.now(timezone.utc).isoformat()),
    )
    _as(worker, account_id)
    statements = []
    real_prepare = worker.db.prepare

    def spy(sql):
        statements.append(sql)
        return real_prepare(sql)

    worker.db.prepare = spy
    body = {"code": "a" * 36 + "." + "b" * 43, "identifier_kind": "email", "identifier": "a@example.test"}
    try:
        limit = org_claim_code_api.MAX_ACCOUNT_ATTEMPTS_PER_HOUR
        for _ in range(limit):
            assert worker.client.post("/v1/org-claim-codes/redeem", json=body).status_code == 404
        blocked = worker.client.post("/v1/org-claim-codes/redeem", json=body)
    finally:
        worker.db.prepare = real_prepare
    assert blocked.status_code == 429
    assert worker.db.scalar("SELECT COUNT(*) FROM org_claim_redemption_attempts WHERE account_id=?", account_id) == limit
    assert not [s for s in statements if "COUNT(*)" in s and "org_claim_redemption_attempts" in s and "INSERT" not in s]
    assert any("INSERT INTO org_claim_redemption_attempts" in s and "COUNT(*)" in s for s in statements)


def test_issuance_rate_limit_is_atomic_per_registration(worker):
    import org_claim_code_api
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    original = org_claim_code_api.MAX_CODES_PER_REGISTRATION_HOUR
    org_claim_code_api.MAX_CODES_PER_REGISTRATION_HOUR = 2
    try:
        codes = [_issue(worker, signer)[0].status_code for _ in range(3)]
    finally:
        org_claim_code_api.MAX_CODES_PER_REGISTRATION_HOUR = original
    assert codes == [200, 200, 429]


def test_confirmed_classes_are_structured_controlled_and_carried_to_redemption(worker):
    _seed_registration(worker, enabled=True)
    signer = OrgSigner(worker)
    _customer(worker, "customer-account", "alice@example.test")
    # Broad claim categories are not specific classes and are refused in that field.
    bad, _ = _issue(worker, signer, confirmed_classes=["authentication_data_claimed"])
    assert bad.status_code == 422
    technical, _ = _issue(worker, signer, confirmed_classes=["session_token"])
    assert technical.status_code == 422
    issued, _ = _issue(worker, signer, confirmed_classes=["passport", "full_name"])
    assert issued.status_code == 200, issued.text
    _as(worker, "customer-account")
    redeemed = _redeem(worker, issued.json()["code"])
    assert redeemed.status_code == 200
    assert redeemed.json()["confirmed_classes"] == ["full_name", "passport"]
