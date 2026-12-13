import asyncio
from datetime import datetime, timedelta, timezone

EMAIL, PHONE = "alice@example.test", "+61400000000"


def make_profile(w, identifiers=None):
    r = w.client.post("/v1/identity-profiles", json={"identifiers": identifiers or [
        {"kind": "email", "value": EMAIL}, {"kind": "phone", "value": PHONE}]})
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


def test_relationship_promoted_by_server_after_both_verified(worker):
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
    assert final["relationships"][0]["relationship_status"] == "verified"
    assert final["ownership_assurance"] == "all_identifiers_verified"
    assert final["identity_assurance"] == "not_established"
    row = worker.db.conn.execute(
        "SELECT decided_by, previous_status, new_status FROM identity_relationship_decisions").fetchall()
    assert [tuple(r) for r in row] == [("system", "user_asserted", "verified")]


def test_relationship_created_after_verification_is_verified_immediately(worker):
    p = make_profile(worker)
    verify(worker, p, p["identifiers"][0], EMAIL)
    verify(worker, p, p["identifiers"][1], PHONE)
    assert relate(worker, p).json()["relationship_status"] == "verified"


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
    r = worker.client.post("/v1/investigations", json={"identifiers": [{"kind": "email", "value": EMAIL}]})
    inv = r.json()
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
    hit = worker.client.post("/v1/investigations", json={"identifiers": [
        {"kind": "email", "value": EMAIL}, {"kind": "username", "value": "alice-demo"}]}).json()
    assert sorted(f["severity"] for f in hit["findings"]) == ["high", "low"]
    miss = worker.client.post("/v1/investigations", json={"identifiers": [
        {"kind": "email", "value": "nobody@example.test"}]}).json()
    assert miss["findings"] == []


def test_cross_profile_identifiers_are_rejected(worker):
    p1, p2 = make_profile(worker), make_profile(worker)
    r = worker.client.post(f"/v1/identity-profiles/{p1['id']}/relationships", json={
        "from_identifier_id": p1["identifiers"][0]["id"],
        "to_identifier_id": p2["identifiers"][0]["id"], "relationship_type": "same_person"})
    assert r.status_code == 422
