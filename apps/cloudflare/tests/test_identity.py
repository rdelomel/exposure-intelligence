import asyncio
from datetime import datetime, timedelta, timezone

from test_auth import login

EMAIL, PHONE = "alice@example.test", "+61400000000"
BOB_EMAIL = "bob@example.test"


def ensure_logged_in(w, email=EMAIL):
    """Idempotent: log in if the client has no active session cookie."""
    if w.client.cookies.get("__Host-ei_session"):
        me = w.client.get("/v1/auth/session")
        if me.status_code == 200:
            return me.json()["account_id"]
    return login(w, email).json()["account_id"]


def make_profile(w, identifiers=None, email=EMAIL):
    ensure_logged_in(w, email)
    r = w.client.post("/v1/identity-profiles", json={"identifiers": identifiers or [
        {"kind": "email", "value": EMAIL}, {"kind": "phone", "value": PHONE}]})
    assert r.status_code == 200, r.text
    return r.json()


def make_investigation(w, identifiers=None, email=EMAIL):
    ensure_logged_in(w, email)
    r = w.client.post("/v1/investigations", json={"identifiers": identifiers or [
        {"kind": "email", "value": EMAIL}]})
    assert r.status_code == 200, r.text
    return r.json()


def verify(w, profile, identifier, value, code=None):
    c = w.client.post(
        f"/v1/identity-profiles/{profile['id']}/identifiers/{identifier['id']}/verification-challenges",
        json={"identifier_value": value})
    assert c.status_code == 200, c.text
    c = c.json()
    return w.client.post(f"/v1/identity-verification/{c['challenge_id']}/verify",
                         json={"code": code or c["development_code"]}), c


def relate(w, profile):
    a, b = profile["identifiers"]
    return w.client.post(f"/v1/identity-profiles/{profile['id']}/relationships", json={
        "from_identifier_id": a["id"], "to_identifier_id": b["id"],
        "relationship_type": "same_person"})


# ---- fix 1: clients cannot decide verification state -------------------------------

def test_adjudicate_endpoint_is_gone(worker):
    p = make_profile(worker)
    rel = relate(worker, p).json()
    r = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/relationships/{rel['id']}/adjudicate",
        json={"decision": "verified", "confidence": 100})
    assert r.status_code in (404, 405)


def test_client_cannot_set_status_on_create(worker):
    p = make_profile(worker)
    a, b = p["identifiers"]
    r = worker.client.post(f"/v1/identity-profiles/{p['id']}/relationships", json={
        "from_identifier_id": a["id"], "to_identifier_id": b["id"],
        "relationship_type": "same_person", "relationship_status": "verified", "confidence": 100})
    assert r.status_code == 200
    assert r.json()["relationship_status"] == "user_asserted"
    assert r.json()["confidence"] is None


def test_verifying_both_channels_does_not_verify_same_person_relationship(worker):
    p = make_profile(worker)
    rel = relate(worker, p).json()
    assert rel["relationship_status"] == "user_asserted"
    ok, _ = verify(worker, p, p["identifiers"][0], EMAIL)
    assert ok.status_code == 200
    mid = worker.client.get(f"/v1/identity-profiles/{p['id']}").json()
    assert mid["relationships"][0]["relationship_status"] == "user_asserted"  # one side only
    ok, _ = verify(worker, p, p["identifiers"][1], PHONE)
    assert ok.status_code == 200
    final = worker.client.get(f"/v1/identity-profiles/{p['id']}").json()
    assert final["relationships"][0]["relationship_status"] == "user_asserted"
    assert final["ownership_assurance"] == "all_identifiers_verified"
    assert final["identity_assurance"] == "not_established"
    # Channel control is not person-level relationship evidence.
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_relationship_decisions") == 0


def test_relationship_created_after_channel_verification_remains_user_asserted(worker):
    p = make_profile(worker)
    verify(worker, p, p["identifiers"][0], EMAIL)
    verify(worker, p, p["identifiers"][1], PHONE)
    assert relate(worker, p).json()["relationship_status"] == "user_asserted"


def test_non_same_person_relationships_are_not_auto_verified(worker):
    p = make_profile(worker)
    a, b = p["identifiers"]
    verify(worker, p, a, EMAIL)
    verify(worker, p, b, PHONE)
    r = worker.client.post(f"/v1/identity-profiles/{p['id']}/relationships", json={
        "from_identifier_id": a["id"], "to_identifier_id": b["id"],
        "relationship_type": "associated_account"})
    assert r.json()["relationship_status"] == "user_asserted"


# ---- fix 3: dev codes fail closed -----------------------------------------------------

def test_dev_codes_refused_unless_environment_is_development(worker):
    p = make_profile(worker)
    worker.env.ENVIRONMENT = "production"
    r = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{p['identifiers'][0]['id']}/verification-challenges",
        json={"identifier_value": EMAIL})
    assert r.status_code == 503 and "development_code" not in r.text
    del worker.env.ENVIRONMENT  # unset must also fail closed
    r = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{p['identifiers'][0]['id']}/verification-challenges",
        json={"identifier_value": EMAIL})
    assert r.status_code == 503


def test_dev_codes_refused_for_non_synthetic_identifier(worker):
    p = make_profile(worker, [{"kind": "email", "value": "real.person@gmail.com"}])
    r = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{p['identifiers'][0]['id']}/verification-challenges",
        json={"identifier_value": "real.person@gmail.com"})
    assert r.status_code == 503 and "development_code" not in r.text


# ---- verification hardening -------------------------------------------------------------

def test_wrong_codes_lock_challenge_after_five_attempts(worker):
    p = make_profile(worker)
    ident = p["identifiers"][0]
    c = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{ident['id']}/verification-challenges",
        json={"identifier_value": EMAIL}).json()
    wrong = "111111" if c["development_code"] != "111111" else "222222"
    url = f"/v1/identity-verification/{c['challenge_id']}/verify"
    statuses = [worker.client.post(url, json={"code": wrong}).status_code for _ in range(5)]
    assert statuses == [400, 400, 400, 400, 429]
    # the correct code no longer works once the challenge is locked
    assert worker.client.post(url, json={"code": c["development_code"]}).status_code == 404
    state = worker.client.get(f"/v1/identity-profiles/{p['id']}").json()["identifiers"][0]
    assert state["ownership_status"] == "unverified"


def test_code_is_single_use(worker):
    p = make_profile(worker)
    ok, c = verify(worker, p, p["identifiers"][0], EMAIL)
    assert ok.status_code == 200
    again = worker.client.post(f"/v1/identity-verification/{c['challenge_id']}/verify",
                               json={"code": c["development_code"]})
    assert again.status_code == 404


def test_new_challenge_supersedes_old_one(worker):
    p = make_profile(worker)
    ident = p["identifiers"][0]
    first = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{ident['id']}/verification-challenges",
        json={"identifier_value": EMAIL}).json()
    second = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{ident['id']}/verification-challenges",
        json={"identifier_value": EMAIL}).json()
    old = worker.client.post(f"/v1/identity-verification/{first['challenge_id']}/verify",
                             json={"code": first["development_code"]})
    assert old.status_code == 404
    new = worker.client.post(f"/v1/identity-verification/{second['challenge_id']}/verify",
                             json={"code": second["development_code"]})
    assert new.status_code == 200


def test_expired_challenge_is_rejected(worker):
    p = make_profile(worker)
    ident = p["identifiers"][0]
    c = worker.client.post(
        f"/v1/identity-profiles/{p['id']}/identifiers/{ident['id']}/verification-challenges",
        json={"identifier_value": EMAIL}).json()
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    worker.db.conn.execute("UPDATE identity_verification_challenges SET expires_at = ?", (past,))
    r = worker.client.post(f"/v1/identity-verification/{c['challenge_id']}/verify",
                           json={"code": c["development_code"]})
    assert r.status_code == 410


# ---- retention --------------------------------------------------------------------------

def test_profile_expiry_deletes_everything_and_hides_profile(worker):
    p = make_profile(worker)
    relate(worker, p)
    verify(worker, p, p["identifiers"][0], EMAIL)
    verify(worker, p, p["identifiers"][1], PHONE)
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    worker.db.conn.execute("UPDATE identity_profiles SET expires_at = ?", (past,))
    assert worker.client.get(f"/v1/identity-profiles/{p['id']}").status_code == 404
    asyncio.run(worker.main.expire_results(worker.db))
    for table in ("identity_profiles", "identity_identifiers", "identity_relationships",
                  "identity_relationship_decisions", "identity_verification_challenges"):
        assert worker.db.scalar(f"SELECT COUNT(*) FROM {table}") == 0, table


def test_investigation_expiry_blanks_fingerprint_and_purges_stale_jobs(worker):
    inv = make_investigation(worker)
    assert inv["status"] == "completed" and len(inv["findings"]) == 1
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    worker.db.conn.execute("UPDATE investigations SET expires_at = ?", (past,))
    # a job that never finished
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    worker.db.conn.execute(
        "INSERT INTO investigations (id, identifier_kind, identifier_fingerprint, status, created_at)"
        " VALUES ('stuck', 'email', 'abc', 'running', ?)", (old,))
    asyncio.run(worker.main.expire_results(worker.db))
    rows = {r["id"]: dict(r) for r in worker.db.conn.execute("SELECT * FROM investigations")}
    assert all(v["status"] == "expired" and v["identifier_fingerprint"] == "" for v in rows.values())
    assert worker.db.scalar("SELECT COUNT(*) FROM findings") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM investigation_identifiers") == 0
    # tombstones disappear after 24h
    long_ago = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
    worker.db.conn.execute("UPDATE investigations SET expires_at = ?, created_at = ?", (long_ago, long_ago))
    asyncio.run(worker.main.expire_results(worker.db))
    assert worker.db.scalar("SELECT COUNT(*) FROM investigations") == 0


# ---- existing behaviour still holds --------------------------------------------------------

def test_synthetic_investigation_matches_and_misses(worker):
    hit = make_investigation(worker, identifiers=[
        {"kind": "email", "value": EMAIL}, {"kind": "username", "value": "alice-demo"}])
    assert sorted(f["severity"] for f in hit["findings"]) == ["high", "low"]
    miss = make_investigation(worker, identifiers=[
        {"kind": "email", "value": "nobody@example.test"}])
    assert miss["findings"] == []


def test_cross_profile_identifiers_are_rejected(worker):
    p1, p2 = make_profile(worker), make_profile(worker)
    r = worker.client.post(f"/v1/identity-profiles/{p1['id']}/relationships", json={
        "from_identifier_id": p1["identifiers"][0]["id"],
        "to_identifier_id": p2["identifiers"][0]["id"], "relationship_type": "same_person"})
    assert r.status_code == 422


# ---- step 2: ownership / access matrix -----------------------------------------------------

def test_unauthenticated_profile_and_investigation_routes_are_401(worker):
    assert worker.client.post("/v1/identity-profiles", json={
        "identifiers": [{"kind": "email", "value": EMAIL}]}).status_code == 401
    assert worker.client.post("/v1/investigations", json={
        "identifiers": [{"kind": "email", "value": EMAIL}]}).status_code == 401
    assert worker.client.get("/v1/identity-profiles/any-id").status_code == 401
    assert worker.client.get("/v1/investigations/any-id").status_code == 401


def test_account_b_cannot_read_or_mutate_account_a_objects(worker):
    # Account A creates a profile and an investigation
    alice_id = ensure_logged_in(worker, EMAIL)
    profile = make_profile(worker)
    inv = make_investigation(worker)
    profile_id, inv_id = profile["id"], inv["id"]
    identifier_id = profile["identifiers"][0]["id"]

    # Switch to account B
    worker.client.cookies.clear()
    bob_id = ensure_logged_in(worker, BOB_EMAIL)
    assert bob_id != alice_id

    # Reads return 404 (not 403)
    assert worker.client.get(f"/v1/identity-profiles/{profile_id}").status_code == 404
    assert worker.client.get(f"/v1/investigations/{inv_id}").status_code == 404

    # Mutations return 404
    assert worker.client.post(f"/v1/identity-profiles/{profile_id}/relationships", json={
        "from_identifier_id": identifier_id,
        "to_identifier_id": profile["identifiers"][1]["id"],
        "relationship_type": "same_person",
    }).status_code == 404
    assert worker.client.post(
        f"/v1/identity-profiles/{profile_id}/identifiers/{identifier_id}/verification-challenges",
        json={"identifier_value": EMAIL},
    ).status_code == 404

    # Owner can still read after switching back
    worker.client.cookies.clear()
    ensure_logged_in(worker, EMAIL)
    assert worker.client.get(f"/v1/identity-profiles/{profile_id}").status_code == 200
    assert worker.client.get(f"/v1/investigations/{inv_id}").status_code == 200


def test_profile_and_investigation_are_tagged_with_account_id(worker):
    ensure_logged_in(worker, EMAIL)
    account_id = worker.client.get("/v1/auth/session").json()["account_id"]
    profile = make_profile(worker)
    inv = make_investigation(worker)
    row_p = worker.db.conn.execute(
        "SELECT account_id FROM identity_profiles WHERE id = ?", (profile["id"],)
    ).fetchone()
    row_i = worker.db.conn.execute(
        "SELECT account_id FROM investigations WHERE id = ?", (inv["id"],)
    ).fetchone()
    assert row_p["account_id"] == account_id
    assert row_i["account_id"] == account_id
    # account_id is never returned in the API payload
    assert "account_id" not in profile
    assert "account_id" not in inv
    assert "account_id" not in worker.client.get(f"/v1/identity-profiles/{profile['id']}").json()


# ---- steps 4–5: rate limits and audit on identity routes ------------------------------

def test_profile_create_writes_audit_event(worker):
    p = make_profile(worker)
    row = worker.db.conn.execute(
        "SELECT event_type, object_id, detail FROM audit_events WHERE event_type = 'profile_created'"
    ).fetchone()
    assert row is not None
    assert row["object_id"] == p["id"]
    assert row["detail"].startswith("identifiers:")


def test_investigation_rate_limit_returns_429(worker):
    ensure_logged_in(worker)
    # Lower the limit in DB by pre-seeding the bucket at the ceiling.
    secret = worker.env.IDENTIFIER_HMAC_KEY
    import hmac
    from hashlib import sha256
    key = hmac.new(secret.encode(), f"exposure-intelligence:ratelimit-account:investigation:v1:{worker.client.get('/v1/auth/session').json()['account_id']}".encode(), sha256).hexdigest()
    # Use the same keying as the app via _keyed purpose form
    account_id = worker.client.get("/v1/auth/session").json()["account_id"]
    # Call the app helper
    bucket = worker.main._keyed(secret, "exposure-intelligence:ratelimit-account:investigation:v1", account_id)
    from datetime import datetime, timezone
    worker.db.conn.execute(
        "INSERT INTO rate_limit_buckets (bucket_key, window_start, count) VALUES (?, ?, ?)",
        (bucket, datetime.now(timezone.utc).isoformat(), 20),
    )
    r = worker.client.post("/v1/investigations", json={"identifiers": [{"kind": "email", "value": EMAIL}]})
    assert r.status_code == 429


def test_authenticated_mutations_reject_cross_origin_requests(worker):
    p = make_profile(worker)
    evil = {"origin": "https://attacker.example"}
    profile_payload = {"identifiers": [{"kind": "email", "value": "bob@example.test"}]}
    assert worker.client.post("/v1/identity-profiles", json=profile_payload, headers=evil).status_code == 403
    assert worker.client.post("/v1/investigations", json={
        "identifiers": [{"kind": "email", "value": EMAIL}]}, headers=evil).status_code == 403
    a, b = p["identifiers"]
    relationship = {
        "from_identifier_id": a["id"], "to_identifier_id": b["id"],
        "relationship_type": "same_person",
    }
    assert worker.client.post(
        f"/v1/identity-profiles/{p['id']}/relationships", json=relationship, headers=evil
    ).status_code == 403
    challenge_url = f"/v1/identity-profiles/{p['id']}/identifiers/{a['id']}/verification-challenges"
    assert worker.client.post(challenge_url, json={"identifier_value": EMAIL}, headers=evil).status_code == 403
    challenge = worker.client.post(challenge_url, json={"identifier_value": EMAIL}).json()
    verify_url = f"/v1/identity-verification/{challenge['challenge_id']}/verify"
    assert worker.client.post(verify_url, json={"code": challenge["development_code"]}, headers=evil).status_code == 403
    assert worker.client.post("/v1/auth/logout", headers=evil).status_code == 403


def test_relationship_can_be_withdrawn_by_owning_account(worker):
    p = make_profile(worker)
    rel = relate(worker, p).json()
    worker.db.conn.execute(
        """INSERT INTO identity_relationship_decisions
           (id, relationship_id, previous_status, new_status, confidence,
            evidence_summary, source_reference, created_at, decided_by)
           VALUES (?, ?, 'user_asserted', 'evidence_supported', 80,
                   'Synthetic review note', 'fixture:relationship-review', ?, 'system')""",
        ("decision-before-withdrawal", rel["id"], datetime.now(timezone.utc).isoformat()),
    )
    response = worker.client.delete(
        f"/v1/identity-profiles/{p['id']}/relationships/{rel['id']}"
    )
    assert response.status_code == 200
    assert response.json()["status"] == "withdrawn"
    row = worker.db.conn.execute(
        "SELECT withdrawn_at FROM identity_relationships WHERE id = ?", (rel["id"],)
    ).fetchone()
    assert row["withdrawn_at"] is not None
    # Relationship decision history is retained; withdrawal is not destructive deletion.
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM identity_relationship_decisions WHERE relationship_id = ?", rel["id"]
    ) == 1
    visible = worker.client.get(f"/v1/identity-profiles/{p['id']}").json()["relationships"][0]
    assert visible["withdrawn_at"] is not None
    repeated = worker.client.delete(
        f"/v1/identity-profiles/{p['id']}/relationships/{rel['id']}"
    )
    assert repeated.status_code == 404
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM audit_events WHERE event_type = 'relationship_withdrawn'"
    ) == 1


def test_other_account_cannot_withdraw_relationship(worker):
    owner = ensure_logged_in(worker, EMAIL)
    p = make_profile(worker)
    rel = relate(worker, p).json()
    worker.client.cookies.clear()
    ensure_logged_in(worker, BOB_EMAIL)
    response = worker.client.delete(
        f"/v1/identity-profiles/{p['id']}/relationships/{rel['id']}"
    )
    assert response.status_code == 404


def test_migration_reclassifies_old_channel_only_verified_relationships(worker):
    from pathlib import Path
    p = make_profile(worker)
    a, b = p["identifiers"]
    relationship_id = "legacy-channel-only-link"
    worker.db.conn.execute(
        """INSERT INTO identity_relationships
           (id, from_identifier_id, to_identifier_id, relationship_type,
            relationship_status, confidence, evidence_summary, source_reference, created_at)
           VALUES (?, ?, ?, 'same_person', 'verified', 100,
                   'Both channels verified', 'system:ownership-challenges', ?)""",
        (relationship_id, a["id"], b["id"], datetime.now(timezone.utc).isoformat()),
    )
    migration_path = Path(__file__).resolve().parents[1] / "migrations" / "0009_relationship_assurance_reclassification.sql"
    worker.db.conn.executescript(migration_path.read_text())
    row = worker.db.conn.execute(
        "SELECT relationship_status, confidence, source_reference FROM identity_relationships WHERE id = ?",
        (relationship_id,),
    ).fetchone()
    assert tuple(row) == (
        "user_asserted", None, "system:relationship-assurance-reclassification"
    )
    history = worker.db.conn.execute(
        """SELECT previous_status, new_status, decided_by
           FROM identity_relationship_decisions WHERE relationship_id = ?""",
        (relationship_id,),
    ).fetchone()
    assert tuple(history) == ("verified", "user_asserted", "system")


# ---- synthetic identity index matching -----------------------------------------------------

def _insert_synthetic_identity_index_entry(worker, value, *, kind="email",
                                           incident="fixture:identity-index-001",
                                           source_reference="fixture:index-test-source",
                                           expires=None, key_version="test-v1"):
    """Seed only HMAC and synthetic provenance metadata; never persist the supplied identifier."""
    import json
    from uuid import uuid4

    kind_name = kind.upper()
    setattr(worker.env, f"IDENTIFIER_HMAC_KEY_VERSION_{kind_name}", key_version)
    version_name = key_version.upper().replace("-", "_")
    key_attribute = f"IDENTIFIER_HMAC_KEY_{kind_name}_{version_name}"
    if not getattr(worker.env, key_attribute, ""):
        setattr(worker.env, key_attribute,
                f"{kind}-index-test-key-{version_name.lower()}-" + "x" * 40)
    fingerprint = worker.main.identity_fingerprint(kind, value, key_version)
    provenance_id = "synthetic-index-test-provenance"
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT OR IGNORE INTO identity_ingestion_provenance
           (provenance_id,source_id,supplier_name,source_reference,purpose,permission_basis,
            terms_url,retention_policy,jurisdiction,commercial_reuse_review,approval_status,created_at)
           VALUES (?,'synthetic-fixtures','Fictional test fixtures','fixture:index-test',
                   'identity_exposure_matching','Fictional data only','not_applicable:synthetic',
                   'synthetic_only','not_applicable','not_reviewed','pending',?)""",
        (provenance_id, now),
    )
    worker.db.conn.execute(
        """INSERT INTO identity_exposure_index
           (index_entry_id,identifier_kind,identifier_hmac,key_version,incident_reference,
            source_id,source_reference,data_flags_json,provenance_id,created_at,expires_at)
           VALUES (?,?,?,?,?,'synthetic-fixtures',?,?,?,?,?)""",
        (str(uuid4()), kind, fingerprint, key_version, incident, source_reference,
         json.dumps(["phone_number" if kind == "phone" else "email_address", "password"]), provenance_id, now,
         expires or (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()),
    )


def test_verified_investigation_matches_unexpired_synthetic_identity_index(worker):
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v1"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V1 = "email-index-test-key-" + "x" * 40
    profile = make_profile(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    ok, _ = verify(worker, profile, profile["identifiers"][0], EMAIL)
    assert ok.status_code == 200

    _insert_synthetic_identity_index_entry(worker, EMAIL)
    result = make_investigation(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    index_findings = [f for f in result["findings"]
                      if f["exposure_type"] == "synthetic_identity_index_match"]
    assert len(index_findings) == 1
    assert index_findings[0]["source_reference"] == "fixture:index-test-source"
    assert index_findings[0]["data_classes"] == ["email_address", "password"]


def test_synthetic_identity_index_ignores_expired_and_wrong_identity_entries(worker):
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v1"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V1 = "email-index-test-key-" + "x" * 40
    profile = make_profile(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    ok, _ = verify(worker, profile, profile["identifiers"][0], EMAIL)
    assert ok.status_code == 200

    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    _insert_synthetic_identity_index_entry(worker, EMAIL, expires=past)
    _insert_synthetic_identity_index_entry(
        worker, "someone-else@example.test", incident="fixture:identity-index-002"
    )
    result = make_investigation(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    assert not any(f["exposure_type"] == "synthetic_identity_index_match"
                   for f in result["findings"])


def test_other_account_cannot_query_another_accounts_index_match(worker):
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v1"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V1 = "email-index-test-key-" + "x" * 40
    profile = make_profile(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    ok, _ = verify(worker, profile, profile["identifiers"][0], EMAIL)
    assert ok.status_code == 200
    _insert_synthetic_identity_index_entry(worker, EMAIL)

    # Authenticate Account B while development login codes are available, then
    # exercise the production ownership gate on the investigation request.
    worker.client.cookies.clear()
    ensure_logged_in(worker, BOB_EMAIL)
    worker.env.ENVIRONMENT = "production"
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = "false"
    response = worker.client.post("/v1/investigations", json={
        "identifiers": [{"kind": "email", "value": EMAIL}]
    })
    assert response.status_code == 403


def test_verified_investigation_uses_verified_key_version_after_rotation(worker):
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v1"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V1 = "email-index-test-key-" + "x" * 40
    profile = make_profile(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    ok, _ = verify(worker, profile, profile["identifiers"][0], EMAIL)
    assert ok.status_code == 200

    _insert_synthetic_identity_index_entry(worker, EMAIL, key_version="test-v1")
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v2"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V2 = "email-index-test-key-v2-" + "x" * 40
    worker.env.ENVIRONMENT = "production"
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = "false"

    result = make_investigation(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    index_findings = [f for f in result["findings"]
                      if f["exposure_type"] == "synthetic_identity_index_match"]
    assert len(index_findings) == 1


def test_verified_investigation_queries_all_verified_key_versions(worker):
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v1"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V1 = "email-index-test-key-" + "x" * 40
    first = make_profile(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    ok, _ = verify(worker, first, first["identifiers"][0], EMAIL)
    assert ok.status_code == 200
    _insert_synthetic_identity_index_entry(
        worker, EMAIL, incident="fixture:identity-index-v1",
        source_reference="fixture:index-test-source-v1"
    )

    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "test-v2"
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL_TEST_V2 = "email-index-test-key-v2-" + "x" * 40
    second = make_profile(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    ok, _ = verify(worker, second, second["identifiers"][0], EMAIL)
    assert ok.status_code == 200
    _insert_synthetic_identity_index_entry(
        worker, EMAIL, incident="fixture:identity-index-v2",
        source_reference="fixture:index-test-source-v2", key_version="test-v2"
    )
    worker.env.ENVIRONMENT = "production"
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = "false"

    result = make_investigation(worker, identifiers=[{"kind": "email", "value": EMAIL}])
    index_findings = [f for f in result["findings"]
                      if f["exposure_type"] == "synthetic_identity_index_match"]
    assert len(index_findings) == 2


def test_phone_investigation_uses_verified_key_version_after_rotation(worker):
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_PHONE = "test-v1"
    worker.env.IDENTIFIER_HMAC_KEY_PHONE_TEST_V1 = "phone-index-test-key-" + "x" * 40
    profile = make_profile(worker, identifiers=[{"kind": "phone", "value": PHONE}])
    ok, _ = verify(worker, profile, profile["identifiers"][0], PHONE)
    assert ok.status_code == 200
    _insert_synthetic_identity_index_entry(worker, PHONE, kind="phone")

    worker.env.IDENTIFIER_HMAC_KEY_VERSION_PHONE = "test-v2"
    worker.env.IDENTIFIER_HMAC_KEY_PHONE_TEST_V2 = "phone-index-test-key-v2-" + "x" * 40
    worker.env.ENVIRONMENT = "production"
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = "false"
    result = make_investigation(worker, identifiers=[{"kind": "phone", "value": PHONE}])
    index_findings = [f for f in result["findings"]
                      if f["exposure_type"] == "synthetic_identity_index_match"]
    assert len(index_findings) == 1
