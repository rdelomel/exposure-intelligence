from pathlib import Path
import pytest
from datetime import datetime, timedelta, timezone

from test_auth import login

EMAIL = "alice@example.test"
PHONE = "+61400000000"


def _all_json_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _all_json_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _all_json_keys(child)


def _all_json_strings(value):
    if isinstance(value, dict):
        for child in value.values():
            yield from _all_json_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _all_json_strings(child)
    elif isinstance(value, str):
        yield value

def _profile(worker, email=EMAIL, phone=PHONE):
    login(worker, email)
    identifiers = [{"kind": "email", "value": email}]
    if phone:
        identifiers.append({"kind": "phone", "value": phone})
    response = worker.client.post("/v1/identity-profiles", json={"identifiers": identifiers})
    assert response.status_code == 200, response.text
    return response.json()

def _verify(worker, profile, identifier, value):
    if identifier.get("ownership_status") == "verified":
        return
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
    first = _profile(worker)
    for _ in range(3):
        response = worker.client.post(
            f"/v1/identity-profiles/{first['id']}/identifiers/{first['identifiers'][1]['id']}/verification-challenges",
            json={"identifier_value": PHONE},
        )
        assert response.status_code == 200
    second = _profile(worker)
    limited = worker.client.post(
        f"/v1/identity-profiles/{second['id']}/identifiers/{second['identifiers'][1]['id']}/verification-challenges",
        json={"identifier_value": PHONE},
    )
    assert limited.status_code == 429

def test_account_to_incident_report_preserves_honest_match_semantics(worker):
    import hashlib
    import json

    login(worker)
    added = worker.client.post("/v1/account-services", json={
        "service_name": "Example Service", "service_domain": "example.com",
        "joined_before": "2020-01-01"})
    assert added.status_code == 200

    for source_id, display_name in (("public-source-a", "Publisher A"), ("public-source-b", "Publisher B")):
        worker.db.conn.execute(
            """INSERT INTO source_registry
               (source_id,display_name,source_type,description,permission_status,enabled,
                supported_identifier_kinds_json,permitted_purposes_json,collection_method,
                permission_basis,terms_url,retention_policy,attribution_template,
                last_reviewed_at,review_due_at,created_at,updated_at)
               VALUES (?,?, 'public','Test source','approved',1,'[]','[\"exposure_claim_monitoring\"]',
                       'metadata feed','test fixture permission','https://example.test/terms',
                       'minimal','{display_name}','2026-12-17','2099-12-31','2026-12-17','2026-12-17')""",
            (source_id, display_name))

    worker.db.conn.execute(
        """INSERT INTO source_registry
           (source_id,display_name,source_type,description,permission_status,enabled,
            supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,retention_policy,attribution_template,
            last_reviewed_at,review_due_at,created_at,updated_at)
           VALUES ('unapproved-source','Unapproved Publisher','public','Test source','pending_review',0,
                   '[]','["exposure_claim_monitoring"]','metadata feed','test fixture permission',
                   'https://example.test/terms','minimal','{display_name}',
                   '2026-12-17','2099-12-31','2026-12-17','2026-12-17')"""
    )

    correlation = hashlib.sha256(b"one public incident cluster").hexdigest()
    claims = [
        ("public-source-a", "ref-a", ["contact_information", "personal_information_claimed"], 65),
        ("public-source-a", "ref-a-repeat", ["contact_information"], 65),
        ("public-source-b", "ref-b", ["contact_information"], 65),
        ("unapproved-source", "ref-unapproved", ["authentication_data_claimed"], 100),
    ]
    for index, (source_id, reference, categories, score) in enumerate(claims):
        claim_id = hashlib.sha256(f"claim-{index}".encode()).hexdigest()
        worker.db.conn.execute(
            """INSERT INTO exposure_claims
               (claim_id,correlation_key,source_id,source_family,source_reference,
                source_url_fingerprint,published_at,claimed_incident_date,organisation,
                domains_json,claimed_actor,assessed_actor,data_categories_json,claim_status,
                confidence_score,confidence_band,confidence_factors_json,
                corroborating_references_json,summary,first_observed_at,last_observed_at,
                created_at,updated_at)
               VALUES (?,?,?,'public_disclosure',?,?,?,?,'Example Organisation',
                       '[\"example.com\"]',NULL,NULL,?,'new',?,?,'[]','[]',
                       'Public incident claim','2026-12-17','2026-12-17','2026-12-17','2026-12-17')""",
            (claim_id, correlation, source_id, reference, hashlib.sha256(reference.encode()).hexdigest(),
             "2026-12-17", "2026-12-10", json.dumps(categories), score,
             "high" if score >= 80 else "moderate" if score >= 55 else "low"))
        worker.db.conn.execute(
            "INSERT INTO exposure_claim_domains (claim_id,domain) VALUES (?,?)",
            (claim_id, "example.com"))

    response = worker.client.get("/v1/exposure-reports")
    assert response.status_code == 200, response.text
    report = response.json()["reports"][0]
    assert report["distinct_source_count"] == 2
    assert report["multiple_source_ids_observed"] is True
    assert report["corroboration"] == {
        "status": "multiple_sources",
        "distinct_source_count": 2,
        "distinct_group_count": 2,
        "all_contributors_reviewed": False,
    }
    assert report["individual_record_inclusion"] == "not_confirmed"
    assert report["account_relationship"] == "customer_declared"
    assert report["data_categories"] == ["contact_information", "personal_information_claimed"]
    assert report["evidence_tier"] == "T2"
    assert report["claim_confidence"] == 65
    assert report["claim_confidence_band"] == "moderate"
    assert "authentication_data_claimed" not in report["data_categories"]
    assert {source["source_id"] for source in report["sources"]} == {"public-source-a", "public-source-b"}
    assert report["customer_message"].find("incident claim") >= 0
    assert "incident report" not in report["customer_message"].lower()
    assert any(item["id"] == "possible_contact_information"
               for item in response.json()["interpretation"]["risks"])
    assert all(item["id"].startswith("claim_")
               for item in response.json()["interpretation"]["actions"])
    assert "confidence" not in set(_all_json_keys(response.json()))
    assert all(item["id"].startswith("claim_") for item in report["claim_actions"])
    conditional_prefix = "If the organisation confirms customer credentials were affected:"
    sensitive_strings = [
        value for value in _all_json_strings(response.json())
        if any(term in value.casefold() for term in ("password", "passcode", "credential", "login"))
    ]
    assert all(value.startswith(conditional_prefix) for value in sensitive_strings)

def test_existing_brevo_setting_selects_channel_specific_email_and_sms(worker):
    worker.env.ENVIRONMENT = "production"
    worker.env.DELIVERY_PROVIDER = "brevo"
    worker.env.BREVO_API_KEY = "brevo-test-key"
    worker.env.BREVO_SENDER_EMAIL = "verify@example.test"
    worker.env.TWILIO_ACCOUNT_SID = "AC" + "a" * 32
    worker.env.TWILIO_AUTH_TOKEN = "twilio-test-auth"
    worker.env.TWILIO_FROM_NUMBER = "+61400000000"
    provider = worker.main.get_delivery_provider()
    assert provider.can_deliver("email", "alice@example.test")
    assert provider.can_deliver("phone", "+61412345678")

def test_customer_can_delete_identity_profile(worker):
    profile = _profile(worker, phone=None)
    deleted = worker.client.delete(f"/v1/identity-profiles/{profile['id']}")
    assert deleted.status_code == 200, deleted.text
    assert worker.client.get("/v1/identity-profiles").json()["profiles"] == []


def test_customer_can_delete_all_declared_services(worker):
    login(worker)
    for name, domain in (("Service A", "service-a.example"), ("Service B", "service-b.example")):
        response = worker.client.post("/v1/account-services",
            json={"service_name": name, "service_domain": domain})
        assert response.status_code == 200
    deleted = worker.client.delete("/v1/account-services")
    assert deleted.status_code == 200
    assert worker.client.get("/v1/account-services").json()["services"] == []

def test_sign_in_email_is_already_verified_when_added_to_identity_profile(worker):
    login(worker, EMAIL)
    response = worker.client.post("/v1/identity-profiles", json={
        "identifiers": [{"kind": "email", "value": EMAIL}],
        "use_login_email": True,
    })
    assert response.status_code == 200, response.text
    identifier = response.json()["identifiers"][0]
    assert identifier["ownership_status"] == "verified"
    row = worker.db.conn.execute(
        "SELECT ownership_status, verification_method FROM identity_identifiers WHERE id=?",
        (identifier["id"],),
    ).fetchone()
    assert row["ownership_status"] == "verified"
    assert row["verification_method"] == "login_email_otp"


def test_phone_ownership_verification_refreshes_four_hour_report_access(worker):
    profile = _profile(worker)
    phone = profile["identifiers"][1]
    assert phone["ownership_status"] == "unverified"
    _verify(worker, profile, phone, PHONE)
    assert worker.client.get("/v1/auth/session").json()["report_access_authorised"] is True
    assert worker.client.get("/v1/exposure-reports").status_code == 200


def test_identifier_verification_authorises_reports_for_four_hours(worker):
    profile = _profile(worker, phone=None)
    identifier = profile["identifiers"][0]
    _verify(worker, profile, identifier, EMAIL)

    session = worker.client.get("/v1/auth/session")
    assert session.status_code == 200
    assert session.json()["report_access_authorised"] is True
    expires_at = session.json()["report_access_expires_at"]
    from datetime import datetime, timedelta, timezone
    expiry = datetime.fromisoformat(expires_at)
    assert timedelta(hours=3, minutes=59) < expiry - datetime.now(timezone.utc) <= timedelta(hours=4, minutes=1)
    assert worker.client.get("/v1/exposure-reports").status_code == 200
    assert worker.client.get("/v1/fix-list").status_code == 200
    assert worker.client.get("/v1/exposure-reports/history").status_code == 200


def test_report_access_expires_after_four_hours_and_requires_new_verification(worker):
    profile = _profile(worker, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    session_id = worker.db.conn.execute(
        "SELECT id FROM sessions ORDER BY created_at DESC LIMIT 1"
    ).fetchone()["id"]
    expired = (datetime.now(timezone.utc) - timedelta(hours=4, seconds=1)).isoformat()
    worker.db.conn.execute("UPDATE sessions SET reauthenticated_at=? WHERE id=?", (expired, session_id))
    locked = worker.client.get("/v1/exposure-reports")
    assert locked.status_code == 428
    status = worker.client.get("/v1/auth/session").json()
    assert status["report_access_authorised"] is False

def test_report_step_up_rejects_mismatched_identifier(worker):
    profile = _profile(worker, phone=None)
    identifier = profile["identifiers"][0]
    _verify(worker, profile, identifier, EMAIL)
    response = worker.client.post("/v1/exposure-reports/reauth-challenges", json={
        "profile_id": profile["id"],
        "identifier_id": identifier["id"],
        "identifier_value": "other@example.test",
    })
    assert response.status_code == 403

def _step_up(worker, profile, identifier, value):
    challenge = worker.client.post("/v1/exposure-reports/reauth-challenges", json={
        "profile_id": profile["id"],
        "identifier_id": identifier["id"],
        "identifier_value": value,
    })
    assert challenge.status_code == 200, challenge.text
    verified = worker.client.post(
        f"/v1/exposure-reports/reauth-challenges/{challenge.json()['challenge_id']}/verify",
        json={"code": challenge.json()["development_code"]},
    )
    assert verified.status_code == 200, verified.text


def test_webz_rejects_email_verified_on_another_account(worker, monkeypatch):
    worker.env.WEBZ_API_KEY = "test-provider-key"
    first_account = _profile(worker, email=EMAIL, phone=None)
    _verify(worker, first_account, first_account["identifiers"][0], EMAIL)

    worker.client.cookies.clear()
    second_account = _profile(worker, email="bob@example.test", phone=None)
    _verify(worker, second_account, second_account["identifiers"][0], "bob@example.test")
    _step_up(worker, second_account, second_account["identifiers"][0], "bob@example.test")

    provider_calls = []

    async def fake_fetch(*args, **kwargs):
        provider_calls.append((args, kwargs))
        raise AssertionError("Webz must not be called for another account's identifier")

    monkeypatch.setattr(worker.main, "fetch", fake_fetch)
    response = worker.client.post(
        "/v1/sources/webz/test",
        json={"kind": "email", "value": EMAIL},
    )
    assert response.status_code == 403
    assert provider_calls == []


def test_webz_rejects_unrelated_email_even_when_account_has_another_verified_email(worker, monkeypatch):
    worker.env.WEBZ_API_KEY = "test-provider-key"
    profile = _profile(worker, email="bob@example.test", phone=None)
    _verify(worker, profile, profile["identifiers"][0], "bob@example.test")
    _step_up(worker, profile, profile["identifiers"][0], "bob@example.test")

    provider_calls = []

    async def fake_fetch(*args, **kwargs):
        provider_calls.append((args, kwargs))
        raise AssertionError("Webz must not be called for an unverified identifier")

    monkeypatch.setattr(worker.main, "fetch", fake_fetch)
    response = worker.client.post(
        "/v1/sources/webz/test",
        json={"kind": "email", "value": "victim@example.test"},
    )
    assert response.status_code == 403
    assert provider_calls == []



def test_corroboration_requires_reviewed_independent_publisher_groups(worker):
    import hashlib
    import json

    login(worker)
    worker.client.post("/v1/account-services", json={
        "service_name": "Example Service", "service_domain": "example.com"})
    for source_id in ("publisher-one", "publisher-two"):
        worker.db.conn.execute(
            """INSERT INTO source_registry
               (source_id,display_name,source_type,description,permission_status,enabled,
                supported_identifier_kinds_json,permitted_purposes_json,collection_method,
                permission_basis,terms_url,retention_policy,attribution_template,
                last_reviewed_at,review_due_at,created_at,updated_at)
               VALUES (?,?,'public','Fixture','approved',1,'[]','["exposure_claim_monitoring"]',
                       'metadata','permission','https://example.test/terms','minimal','{display_name}',
                       '2026-12-17','2099-12-31','2026-12-17','2026-12-17')""",
            (source_id, source_id))
    correlation = hashlib.sha256(b"publisher independence cluster").hexdigest()
    for index, source_id in enumerate(("publisher-one", "publisher-two")):
        claim_id = hashlib.sha256(f"independent-claim-{index}".encode()).hexdigest()
        worker.db.conn.execute(
            """INSERT INTO exposure_claims
               (claim_id,correlation_key,source_id,source_family,source_reference,
                source_url_fingerprint,published_at,claimed_incident_date,organisation,
                domains_json,claimed_actor,assessed_actor,data_categories_json,claim_status,
                confidence_score,confidence_band,confidence_factors_json,
                corroborating_references_json,summary,first_observed_at,last_observed_at,
                created_at,updated_at)
               VALUES (?,?,?,'public_disclosure',?,?,?,'2026-12-10','Example Organisation',
                       '["example.com"]',NULL,NULL,'["unknown"]','new',60,'moderate','[]','[]',
                       'Public incident claim','2026-12-17','2026-12-17','2026-12-17','2026-12-17')""",
            (claim_id, correlation, source_id, f"ref-{index}",
             hashlib.sha256(f"ref-{index}".encode()).hexdigest(), "2026-12-17"))
        worker.db.conn.execute(
            "INSERT INTO exposure_claim_domains (claim_id,domain) VALUES (?,?)",
            (claim_id, "example.com"))

    first = worker.client.get("/v1/exposure-reports").json()["reports"][0]["corroboration"]
    assert first["status"] == "multiple_sources"
    assert first["distinct_group_count"] == 2
    assert first["all_contributors_reviewed"] is False

    # Different source IDs in the same publisher group are still not independent.
    worker.db.conn.execute(
        "UPDATE source_registry SET independence_group='same-publisher' WHERE source_id IN ('publisher-one','publisher-two')")
    same_group = worker.client.get("/v1/exposure-reports").json()["reports"][0]["corroboration"]
    assert same_group["status"] == "multiple_sources"
    assert same_group["distinct_group_count"] == 1

    # Reviewing a shared publisher group still cannot make its syndication independent.
    worker.db.conn.execute(
        """UPDATE source_registry
           SET independence_reviewed_at='2026-12-17T00:00:00+00:00',
               independence_reviewed_by='account:reviewer'
           WHERE source_id IN ('publisher-one','publisher-two')""")
    reviewed_same_group = worker.client.get("/v1/exposure-reports").json()["reports"][0]["corroboration"]
    assert reviewed_same_group["status"] == "multiple_sources"
    assert reviewed_same_group["distinct_group_count"] == 1
    assert reviewed_same_group["all_contributors_reviewed"] is True

    # Two distinct groups only become independent publishers after both are reviewed.
    worker.db.conn.execute(
        """UPDATE source_registry
           SET independence_group=source_id, independence_reviewed_at='2026-12-17T00:00:00+00:00',
               independence_reviewed_by='account:reviewer'
           WHERE source_id IN ('publisher-one','publisher-two')""")
    independent = worker.client.get("/v1/exposure-reports").json()["reports"][0]["corroboration"]
    assert independent["status"] == "independent_publishers"
    assert independent["distinct_group_count"] == 2
    assert independent["all_contributors_reviewed"] is True


def test_admin_source_independence_review_is_audited_and_never_enables_source(worker):
    login(worker)
    account_id = worker.client.get("/v1/auth/session").json()["account_id"]
    worker.db.conn.execute(
        """INSERT INTO source_registry
           (source_id,display_name,source_type,description,permission_status,enabled,
            supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            retention_policy,attribution_template,created_at,updated_at)
           VALUES ('pending-independence','Pending source','public','Fixture','pending_review',0,
                   '[]','[]','metadata','minimal','{display_name}','2026-12-17','2026-12-17')""")
    denied = worker.client.post(
        "/v1/admin/sources/pending-independence/independence",
        json={"independence_group":"publisher-a","reviewed":True},
        headers={"Origin":"https://testserver"})
    assert denied.status_code == 403

    worker.env.EI_ADMIN_ACCOUNT_IDS = account_id
    # The shared TestClient fixture supplies Origin by default; remove it to
    # exercise a genuinely absent Origin header on this request.
    worker.client.headers.pop("Origin", None)
    no_origin = worker.client.post(
        "/v1/admin/sources/pending-independence/independence",
        json={"independence_group":"publisher-a","reviewed":True})
    assert no_origin.status_code == 403
    worker.client.headers["Origin"] = "https://testserver"

    reviewed = worker.client.post(
        "/v1/admin/sources/pending-independence/independence",
        json={"independence_group":"publisher-a","reviewed":True},
        headers={"Origin":"https://testserver"})
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["reviewed"] is True
    assert reviewed.json()["enabled"] is False
    row = worker.db.conn.execute(
        "SELECT independence_group,independence_reviewed_at,independence_reviewed_by,enabled FROM source_registry WHERE source_id='pending-independence'"
    ).fetchone()
    assert row["independence_group"] == "publisher-a"
    assert row["independence_reviewed_at"]
    assert row["independence_reviewed_by"] == "account:" + account_id
    assert row["enabled"] == 0
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM audit_events WHERE event_type='source_independence_reviewed' AND object_id='pending-independence'"
    ) == 1


def _seed_fix_list_claim(worker):
    import hashlib
    import json
    login(worker)
    worker.client.post("/v1/account-services", json={
        "service_name": "Example Service", "service_domain": "example.com"})
    worker.db.conn.execute(
        """INSERT INTO source_registry
           (source_id,display_name,source_type,description,permission_status,enabled,
            supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,retention_policy,attribution_template,
            last_reviewed_at,review_due_at,created_at,updated_at)
           VALUES ('fix-list-source','Fix List Publisher','public','Fixture','approved',1,
                   '[]','["exposure_claim_monitoring"]','metadata','test permission',
                   'https://example.test/terms','minimal','{display_name}',
                   '2026-12-17','2099-12-31','2026-12-17','2026-12-17')"""
    )
    correlation = hashlib.sha256(b"fix-list-incident").hexdigest()
    claim_id = hashlib.sha256(b"fix-list-claim").hexdigest()
    worker.db.conn.execute(
        """INSERT INTO exposure_claims
           (claim_id,correlation_key,source_id,source_family,source_reference,
            source_url_fingerprint,published_at,claimed_incident_date,organisation,
            domains_json,claimed_actor,assessed_actor,data_categories_json,claim_status,
            confidence_score,confidence_band,confidence_factors_json,
            corroborating_references_json,summary,first_observed_at,last_observed_at,
            created_at,updated_at)
           VALUES (?,?, 'fix-list-source','public_disclosure','fix-list-ref',?,
                   '2026-12-17','2026-12-10','Example Organisation',
                   '["example.com"]',NULL,NULL,?,'new',70,'moderate','[]','[]',
                   'Public incident claim','2026-12-17','2026-12-17','2026-12-17','2026-12-17')""",
        (claim_id, correlation, hashlib.sha256(b"fix-list-ref").hexdigest(),
         json.dumps(["contact_information"])))
    worker.db.conn.execute(
        "INSERT INTO exposure_claim_domains (claim_id,domain) VALUES (?,?)",
        (claim_id, "example.com"))


def test_customer_fix_list_is_generated_persisted_and_completion_survives_refresh(worker):
    _seed_fix_list_claim(worker)
    first = worker.client.get("/v1/fix-list")
    assert first.status_code == 200, first.text
    data = first.json()
    assert data["count"] == 2
    assert data["open_count"] == 2
    assert data["completed_count"] == 0
    assert data["retention_days"] == 90
    assert "not proof" in data["coverage_note"]
    item = data["items"][0]
    assert item["action_id"].startswith("claim_")
    assert item["evidence_tier"] == "T2"
    assert item["steps"]

    completed = worker.client.post(
        f"/v1/fix-list/{item['item_id']}/status",
        json={"status": "completed"})
    assert completed.status_code == 200, completed.text
    assert completed.json()["status"] == "completed"

    refreshed = worker.client.get("/v1/fix-list")
    assert refreshed.status_code == 200, refreshed.text
    retained = next(row for row in refreshed.json()["items"] if row["item_id"] == item["item_id"])
    assert retained["status"] == "completed"
    assert refreshed.json()["completed_count"] == 1
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM audit_events WHERE event_type='customer_fix_list_status_changed'"
    ) == 1


def test_customer_fix_list_can_reopen_item_and_is_account_scoped(worker):
    _seed_fix_list_claim(worker)
    initial = worker.client.get("/v1/fix-list").json()
    item = initial["items"][0]
    done = worker.client.post(f"/v1/fix-list/{item['item_id']}/status",
                              json={"status": "completed"})
    assert done.status_code == 200
    reopened = worker.client.post(f"/v1/fix-list/{item['item_id']}/status",
                                  json={"status": "open"})
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "open"

    worker.client.cookies.clear()
    login(worker, "bob@example.test")
    other_account = worker.client.post(
        f"/v1/fix-list/{item['item_id']}/status", json={"status": "completed"})
    assert other_account.status_code == 428 or other_account.status_code == 404


def test_customer_fix_list_requires_fresh_step_up(worker):
    _seed_fix_list_claim(worker)
    session = worker.client.get("/v1/auth/session").json()
    session_id = worker.db.conn.execute(
        "SELECT id FROM sessions WHERE account_id=? ORDER BY created_at DESC LIMIT 1",
        (session["account_id"],),
    ).fetchone()["id"]
    worker.db.conn.execute(
        "UPDATE sessions SET reauthenticated_at=? WHERE id=?",
        ("2000-01-01T00:00:00+00:00", session_id),
    )
    locked = worker.client.get("/v1/fix-list")
    assert locked.status_code == 428


def test_two_incidents_for_one_service_keep_distinct_report_and_fix_list_state(worker):
    import hashlib
    import json

    _seed_fix_list_claim(worker)
    second_correlation = hashlib.sha256(b"second independent incident").hexdigest()
    second_claim_id = hashlib.sha256(b"second incident claim").hexdigest()
    worker.db.conn.execute(
        """INSERT INTO exposure_claims
           (claim_id,correlation_key,source_id,source_family,source_reference,
            source_url_fingerprint,published_at,claimed_incident_date,organisation,
            domains_json,claimed_actor,assessed_actor,data_categories_json,claim_status,
            confidence_score,confidence_band,confidence_factors_json,
            corroborating_references_json,summary,first_observed_at,last_observed_at,
            created_at,updated_at)
           VALUES (?,?,'fix-list-source','public_disclosure','second-incident-ref',?,
                   '2026-12-17','2026-12-12','Second Organisation',
                   '["example.com"]',NULL,NULL,?,'new',70,'moderate','[]','[]',
                   'Second public incident claim','2026-12-17','2026-12-17','2026-12-17','2026-12-17')""",
        (
            second_claim_id,
            second_correlation,
            hashlib.sha256(b"second-incident-ref").hexdigest(),
            json.dumps(["personal_information_claimed"]),
        ),
    )
    worker.db.conn.execute(
        "INSERT INTO exposure_claim_domains (claim_id,domain) VALUES (?,?)",
        (second_claim_id, "example.com"),
    )

    reports_response = worker.client.get("/v1/exposure-reports")
    assert reports_response.status_code == 200, reports_response.text
    reports = reports_response.json()["reports"]
    assert len(reports) == 2
    report_ids = {report["report_id"] for report in reports}
    assert len(report_ids) == 2

    fix_list = worker.client.get("/v1/fix-list")
    assert fix_list.status_code == 200, fix_list.text
    items = fix_list.json()["items"]
    item_report_ids = {item["report_id"] for item in items}
    assert item_report_ids == report_ids

    # Completing an action for one incident must not complete or merge the other.
    first_item = items[0]
    completed = worker.client.post(
        f"/v1/fix-list/{first_item['item_id']}/status",
        json={"status": "completed"},
    )
    assert completed.status_code == 200, completed.text
    refreshed = worker.client.get("/v1/fix-list")
    assert refreshed.status_code == 200, refreshed.text
    refreshed_items = refreshed.json()["items"]
    completed_items = [item for item in refreshed_items if item["status"] == "completed"]
    open_items = [item for item in refreshed_items if item["status"] == "open"]
    assert len(completed_items) == 1
    assert completed_items[0]["report_id"] == first_item["report_id"]
    assert any(item["report_id"] != first_item["report_id"] for item in open_items)



def test_customer_incident_rechecks_create_immutable_history_and_trend(worker):
    import json

    _seed_fix_list_claim(worker)
    profile = _profile(worker, email=EMAIL, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    _step_up(worker, profile, profile["identifiers"][0], EMAIL)

    first = worker.client.post("/v1/exposure-reports/recheck", json={})
    assert first.status_code == 200, first.text
    baseline = first.json()
    assert baseline["report_count"] == 1
    assert baseline["new_count"] == 0
    assert baseline["changes"][0]["status"] == "baseline"

    second = worker.client.post("/v1/exposure-reports/recheck", json={})
    assert second.status_code == 200, second.text
    assert second.json()["continuing_count"] == 1
    assert second.json()["new_count"] == 0

    worker.db.conn.execute(
        "UPDATE exposure_claims SET claim_status='withdrawn' WHERE source_reference='fix-list-ref'"
    )
    third = worker.client.post("/v1/exposure-reports/recheck", json={})
    assert third.status_code == 200, third.text
    assert third.json()["report_count"] == 0
    assert third.json()["not_currently_observed_count"] == 1
    assert third.json()["changes"][0]["status"] == "not_currently_observed"
    assert "does not establish" in third.json()["changes"][0]["note"]

    history = worker.client.get("/v1/exposure-reports/history")
    assert history.status_code == 200, history.text
    data = history.json()
    assert data["count"] == 3
    assert [item["report_count"] for item in reversed(data["snapshots"])] == [1, 1, 0]
    assert [item["continuing_count"] for item in reversed(data["snapshots"])] == [0, 1, 0]
    assert data["trend"][-1]["not_currently_observed_count"] == 1
    # The first snapshot remains a record of what was known at that time.
    oldest = data["snapshots"][-1]
    assert "organisation" not in oldest["reports"][0]
    assert oldest["reports"][0]["display"] == {"label": "A previously observed incident claim"}
    assert oldest["changes"][0]["status"] == "baseline"
    stored = worker.db.conn.execute(
        "SELECT reports_json FROM customer_incident_snapshots WHERE snapshot_id=?",
        (baseline["snapshot_id"],),
    ).fetchone()
    saved_reports = json.loads(stored["reports_json"])
    assert saved_reports[0]["report_id"]
    assert "fix-list-ref" not in stored["reports_json"]
    with pytest.raises(Exception, match="immutable"):
        worker.db.conn.execute(
            "UPDATE customer_incident_snapshots SET report_count=99 WHERE snapshot_id=?",
            (baseline["snapshot_id"],),
        )


def test_customer_incident_history_is_account_scoped(worker):
    _seed_fix_list_claim(worker)
    profile = _profile(worker, email=EMAIL, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    _step_up(worker, profile, profile["identifiers"][0], EMAIL)
    created = worker.client.post("/v1/exposure-reports/recheck", json={})
    assert created.status_code == 200, created.text

    worker.client.cookies.clear()
    other = _profile(worker, email="bob@example.test", phone=None)
    _verify(worker, other, other["identifiers"][0], "bob@example.test")
    _step_up(worker, other, other["identifiers"][0], "bob@example.test")
    history = worker.client.get("/v1/exposure-reports/history")
    assert history.status_code == 200, history.text
    assert history.json()["snapshots"] == []


def test_customer_incident_recheck_requires_fresh_step_up(worker):
    _seed_fix_list_claim(worker)
    session = worker.client.get("/v1/auth/session").json()
    session_id = worker.db.conn.execute(
        "SELECT id FROM sessions WHERE account_id=? ORDER BY created_at DESC LIMIT 1",
        (session["account_id"],),
    ).fetchone()["id"]
    worker.db.conn.execute(
        "UPDATE sessions SET reauthenticated_at=? WHERE id=?",
        ("2000-01-01T00:00:00+00:00", session_id),
    )
    locked = worker.client.post("/v1/exposure-reports/recheck", json={})
    assert locked.status_code == 428


def test_recheck_daily_limit_is_atomic_and_enforced(worker):
    import customer_incident_history_api as history

    _seed_fix_list_claim(worker)
    profile = _profile(worker, email=EMAIL, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    _step_up(worker, profile, profile["identifiers"][0], EMAIL)

    statements = []
    real_prepare = worker.db.prepare

    def spy(sql):
        statements.append(sql)
        # Simulate a concurrent request landing between any standalone count and insert.
        if "COUNT(*)" in sql and "customer_incident_snapshots" in sql and "INSERT" not in sql:
            worker.db.conn.execute("DELETE FROM customer_incident_snapshots WHERE 0")
        return real_prepare(sql)

    worker.db.prepare = spy
    try:
        for _ in range(history.MAX_RECHECKS_PER_DAY):
            assert worker.client.post("/v1/exposure-reports/recheck", json={}).status_code == 200
        blocked = worker.client.post("/v1/exposure-reports/recheck", json={})
    finally:
        worker.db.prepare = real_prepare
    assert blocked.status_code == 429
    assert worker.db.scalar("SELECT COUNT(*) FROM customer_incident_snapshots") == history.MAX_RECHECKS_PER_DAY
    # The count and the insert are one statement: no standalone count precedes the insert.
    assert not [s for s in statements if "COUNT(*)" in s and "customer_incident_snapshots" in s and "INSERT" not in s]
    assert any("INSERT INTO customer_incident_snapshots" in s and "COUNT(*)" in s for s in statements)


def test_snapshots_store_no_service_or_organisation_names_and_resolve_at_read_time(worker):
    _seed_fix_list_claim(worker)
    profile = _profile(worker, email=EMAIL, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    _step_up(worker, profile, profile["identifiers"][0], EMAIL)
    created = worker.client.post("/v1/exposure-reports/recheck", json={})
    assert created.status_code == 200, created.text
    assert created.json()["changes"][0]["display"]["organisation"] == "Example Organisation"

    rows = worker.db.conn.execute(
        "SELECT reports_json,changes_json FROM customer_incident_snapshots"
    ).fetchall()
    assert rows
    service = worker.db.conn.execute("SELECT service_name,service_domain FROM account_services").fetchone()
    for row in rows:
        blob = (row["reports_json"] + row["changes_json"]).lower()
        assert "example organisation" not in blob
        assert service["service_name"].lower() not in blob
        assert service["service_domain"].lower() not in blob

    live = worker.client.get("/v1/exposure-reports/history").json()
    assert live["snapshots"][0]["reports"][0]["display"]["organisation"] == "Example Organisation"

    # Deleting the declared service must not restore names from history.
    worker.db.conn.execute("DELETE FROM account_services")
    after = worker.client.get("/v1/exposure-reports/history").json()
    shown = after["snapshots"][0]["reports"][0]
    assert shown["display"] == {"label": "A previously observed incident claim"}
    assert "example organisation" not in str(after).lower()


def test_snapshot_minimisation_migration_clears_legacy_rows(worker):
    sql = (Path(__file__).resolve().parents[1] / "migrations" / "0045_snapshot_minimisation.sql").read_text()
    assert "DELETE FROM customer_incident_snapshots" in sql

def test_report_endpoints_keep_four_hour_access_after_five_minutes(worker):
    """The session status and every report endpoint share the four-hour policy."""
    profile = _profile(worker, phone=None)
    _verify(worker, profile, profile["identifiers"][0], EMAIL)
    session = worker.client.get("/v1/auth/session").json()
    session_id = worker.db.conn.execute(
        "SELECT id FROM sessions WHERE account_id=? ORDER BY created_at DESC LIMIT 1",
        (session["account_id"],),
    ).fetchone()["id"]
    six_minutes_ago = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()
    worker.db.conn.execute(
        "UPDATE sessions SET reauthenticated_at=? WHERE id=?",
        (six_minutes_ago, session_id),
    )

    status = worker.client.get("/v1/auth/session")
    assert status.status_code == 200
    assert status.json()["report_access_authorised"] is True
    assert worker.client.get("/v1/exposure-reports").status_code == 200
    assert worker.client.get("/v1/exposure-reports/history").status_code == 200
    assert worker.client.get("/v1/fix-list").status_code == 200
