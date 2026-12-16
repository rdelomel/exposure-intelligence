from test_auth import login

EMAIL = "alice@example.test"
PHONE = "+61400000000"

def _profile(worker, email=EMAIL, phone=PHONE):
    login(worker, email)
    identifiers = [{"kind": "email", "value": email}]
    if phone:
        identifiers.append({"kind": "phone", "value": phone})
    response = worker.client.post("/v1/identity-profiles", json={"identifiers": identifiers})
    assert response.status_code == 200, response.text
    return response.json()

def _verify(worker, profile, identifier, value):
    challenge = worker.client.post(
        f"/v1/identity-profiles/{profile['id']}/identifiers/{identifier['id']}/verification-challenges",
        json={"identifier_value": value})
    assert challenge.status_code == 200, challenge.text
    body = challenge.json()
    verified = worker.client.post(
        f"/v1/identity-verification/{body['challenge_id']}/verify",
        json={"code": body["development_code"]})
    assert verified.status_code == 200, verified.text

def test_profile_rejects_name_and_username_as_identity_match_keys(worker):
    login(worker)
    response = worker.client.post("/v1/identity-profiles",
        json={"identifiers": [{"kind": "name", "value": "Alice Example"}]})
    assert response.status_code == 422

def test_customer_investigation_requires_own_verified_email_or_phone(worker):
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = False
    profile = _profile(worker, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    own = worker.client.post("/v1/investigations",
        json={"identifiers": [{"kind": "email", "value": EMAIL}]})
    assert own.status_code == 200, own.text
    other = worker.client.post("/v1/investigations",
        json={"identifiers": [{"kind": "email", "value": "bob@example.test"}]})
    assert other.status_code == 403

def test_production_never_allows_unverified_synthetic_lookup(worker):
    login(worker)
    worker.env.ENVIRONMENT = "production"
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = "true"
    response = worker.client.post("/v1/investigations",
        json={"identifiers": [{"kind": "email", "value": EMAIL}]})
    assert response.status_code == 403

def test_webz_diagnostic_requires_an_owned_verified_email(worker):
    worker.env.WEBZ_API_KEY = "test-provider-key"
    login(worker)
    response = worker.client.post("/v1/sources/webz/test",
        json={"kind": "email", "value": "victim@example.test"})
    assert response.status_code == 403
    assert "Verify control" in response.text

def test_phone_normalisation_converts_australian_mobile_to_e164(worker):
    assert worker.main.normalise_identifier("phone", "0412 345 678") == "+61412345678"
    assert worker.main.normalise_identifier("phone", "+61 412 345 678") == "+61412345678"

def test_verified_identifier_is_scoped_to_its_account(worker):
    worker.env.ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS = False
    profile = _profile(worker, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    worker.client.cookies.clear()
    login(worker, "bob@example.test")
    response = worker.client.post("/v1/investigations",
        json={"identifiers": [{"kind": "email", "value": EMAIL}]})
    assert response.status_code == 403

def test_account_services_are_customer_declared_and_private(worker):
    login(worker)
    created = worker.client.post("/v1/account-services",
        json={"service_name": "Example Service", "service_domain": "example.com", "joined_before": "2021-01-01"})
    assert created.status_code == 200, created.text
    service_id = created.json()["service_id"]
    listed = worker.client.get("/v1/account-services")
    assert listed.status_code == 200
    assert listed.json()["services"][0]["relationship_type"] == "customer_declared"
    reports = worker.client.get("/v1/exposure-reports")
    assert reports.status_code == 200
    assert reports.json()["reports"] == []
    deleted = worker.client.delete(f"/v1/account-services/{service_id}")
    assert deleted.status_code == 200

def test_account_services_cannot_be_read_by_another_account(worker):
    login(worker)
    created = worker.client.post("/v1/account-services",
        json={"service_name": "Example Service", "service_domain": "example.com"})
    assert created.status_code == 200
    worker.client.cookies.clear()
    login(worker, "bob@example.test")
    assert worker.client.get("/v1/account-services").json()["services"] == []

def test_versioned_email_hmac_key_is_used_and_recorded(worker):
    worker.env.IDENTIFIER_HMAC_KEY_EMAIL = "email-key-material-" + "x" * 40
    worker.env.IDENTIFIER_HMAC_KEY_VERSION_EMAIL = "v2"
    profile = _profile(worker, phone=None)
    row = worker.db.conn.execute(
        "SELECT identifier_fingerprint,fingerprint_key_version FROM identity_identifiers WHERE id = ?",
        (profile["identifiers"][0]["id"],),
    ).fetchone()
    assert row["fingerprint_key_version"] == "v2"
    assert row["identifier_fingerprint"] != worker.main.fingerprint("email", EMAIL, worker.env.IDENTIFIER_HMAC_KEY)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)


def test_ownership_challenge_rate_limit_is_shared_across_duplicate_profiles(worker):
    first = _profile(worker, phone=None)
    for _ in range(3):
        response = worker.client.post(
            f"/v1/identity-profiles/{first['id']}/identifiers/{first['identifiers'][0]['id']}/verification-challenges",
            json={"identifier_value": EMAIL},
        )
        assert response.status_code == 200
    second = _profile(worker, phone=None)
    limited = worker.client.post(
        f"/v1/identity-profiles/{second['id']}/identifiers/{second['identifiers'][0]['id']}/verification-challenges",
        json={"identifier_value": EMAIL},
    )
    assert limited.status_code == 429
