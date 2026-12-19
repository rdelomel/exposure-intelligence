import base64
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from test_org_claim_code_api import REG, OrgSigner, _as, _customer, _seed_registration

EMAIL = "alice@example.test"
INCIDENT = "b" * 64


class MockOrg:
    """Mock organisation server: verifies our signature, answers from its own affected list."""

    def __init__(self, worker, signer, affected=(EMAIL,)):
        import org_query_client
        self.client = org_query_client
        self.signer = signer
        self.worker = worker
        self.key = org_query_client.matching_key(REG, INCIDENT)
        self.affected = {org_query_client.token_for(self.key, "email", e) for e in affected}
        self.calls = []
        self.mode = "normal"
        self.override = {}

    async def fetch(self, url, method="GET", headers=None, body=None, redirect=None, cache=None):
        headers = {k.lower(): v for k, v in headers.items()}
        self.calls.append({"url": url, "body": body, "headers": headers, "redirect": redirect})
        from org_signed_requests import canonical_string
        from urllib.parse import urlsplit
        message = canonical_string("POST", urlsplit(url).path, headers["x-ei-timestamp"], headers["x-ei-nonce"], body)
        public = base64.b64decode(self.client.our_public_key_b64())
        Ed25519PublicKey.from_public_bytes(public).verify(base64.b64decode(headers["x-ei-signature"]), message)
        request = json.loads(body)
        if self.mode == "redirect":
            return SimpleNamespace(status=302, redirected=True, headers={}, body=_stream(b""))
        if self.mode == "down":
            raise RuntimeError("connection refused")
        now = datetime.now(timezone.utc)
        data = {
            "request_id": request["request_id"], "incident_id": request["incident_id"],
            "nonce": request["nonce"],
            "status": "affected" if request["token"] in self.affected else "not_found",
            "issued_at": now.isoformat(), "expires_at": (now + timedelta(days=7)).isoformat(),
        }
        data.update(self.override)
        raw = json.dumps(data).encode()
        issued = data["issued_at"]
        signature = self.signer.private.sign(
            self.client.response_message(data["request_id"], issued, data["nonce"], raw)
        )
        if self.mode == "bad_signature":
            signature = Ed25519PrivateKey.generate().sign(b"x")
        payload = raw if self.mode not in ("oversize", "declared_oversize") else raw + b" " * 6000
        self.last_body = _stream(payload)
        headers_out = {"content-type": "application/json", "x-ei-signature": base64.b64encode(signature).decode()}
        if self.mode == "declared_oversize":
            headers_out["content-length"] = str(len(payload))
        return SimpleNamespace(status=200, redirected=False, body=self.last_body, headers=headers_out)


def _stream(raw, chunk=512):
    """A ReadableStream-like body: getReader().read() yields chunks; cancel() records the abort."""
    state = SimpleNamespace(offset=0, cancelled=False, reads=0)

    class Reader:
        async def read(self):
            state.reads += 1
            if state.offset >= len(raw):
                return SimpleNamespace(done=True, value=None)
            part = raw[state.offset:state.offset + chunk]
            state.offset += chunk
            return SimpleNamespace(done=False, value=part)

        async def cancel(self):
            state.cancelled = True

    stream = SimpleNamespace(getReader=lambda: Reader())
    stream.state = state
    return stream


def _async(value):
    async def inner():
        return value
    return inner


@pytest.fixture
def live(worker, monkeypatch):
    import org_query_check_api, org_query_client
    seed = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    worker.env.EI_ORG_QUERY_SIGNING_KEY = base64.b64encode(seed).decode()
    worker.env.ORG_QUERY_LIVE_ENABLED = "1"
    org_query_check_api.MIN_CHECK_SECONDS = 0
    _seed_registration(worker, enabled=False)
    worker.db.conn.execute("UPDATE org_query_registrations SET enabled=1")
    signer = OrgSigner(worker)
    org = MockOrg(worker, signer)
    monkeypatch.setattr(org_query_client, "fetch", org.fetch)
    _customer(worker, "customer-account", EMAIL)
    _as(worker, "customer-account")
    return SimpleNamespace(worker=worker, org=org, signer=signer, api=org_query_check_api, client=org_query_client)


def _check(live, email=EMAIL, kind="email"):
    consent = live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": kind})
    assert consent.status_code == 200, consent.text
    accepted = live.worker.client.post(f"/v1/org-query/consents/{consent.json()['consent_id']}/accept")
    assert accepted.status_code == 200, accepted.text
    return live.worker.client.post(
        "/v1/org-query/checks",
        json={"consent_id": consent.json()["consent_id"], "identifier_kind": kind, "identifier": email},
    )


def test_affected_result_is_t3_with_organisation_statement(live):
    response = _check(live)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "affected" and body["evidence_tier"] == "T3"
    assert body["organisation_statement"] == "The organisation reports that your record was included."
    listed = live.worker.client.get("/v1/org-query/checks").json()["checks"]
    assert [c["status"] for c in listed] == ["affected"]


def test_check_sends_token_not_identifier_and_org_can_match_it(live):
    assert _check(live).status_code == 200
    call = live.org.calls[0]
    assert EMAIL.encode() not in call["body"] and b"alice" not in call["body"]
    sent = json.loads(call["body"])
    assert sent["token"] == live.client.token_for(live.org.key, "email", EMAIL)
    assert call["redirect"] == "manual" and call["url"].startswith("https://")
    for table in ("org_query_checks", "org_query_consents", "audit_events"):
        dump = json.dumps([dict(r) for r in live.worker.db.conn.execute(f"SELECT * FROM {table}")]).lower()
        assert "alice" not in dump and sent["token"] not in dump


def test_not_found_is_the_organisations_statement_not_proof_of_safety(live):
    live.org.affected = set()
    body = _check(live).json()
    assert body["status"] == "not_found" and body["evidence_tier"] is None
    assert "not proof that you are unaffected" in body["organisation_statement"]


def test_live_checks_are_off_by_default_and_need_every_gate(live):
    live.worker.env.ORG_QUERY_LIVE_ENABLED = "0"
    assert live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).status_code == 404
    live.worker.env.ORG_QUERY_LIVE_ENABLED = "1"
    live.worker.db.conn.execute("UPDATE org_query_registrations SET enabled=0")
    assert live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).status_code == 404
    live.worker.db.conn.execute("UPDATE org_query_registrations SET enabled=1")
    live.worker.db.conn.execute("UPDATE org_signing_keys SET status='revoked'")
    assert live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).status_code == 404
    assert live.org.calls == []


def test_check_requires_unused_unexpired_consent(live):
    r = live.worker.client.post("/v1/org-query/checks", json={"consent_id": "0" * 8 + "-0000-0000-0000-" + "0" * 12, "identifier_kind": "email", "identifier": EMAIL})
    assert r.status_code == 404
    consent = live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).json()
    body = {"consent_id": consent["consent_id"], "identifier_kind": "email", "identifier": EMAIL}
    assert live.worker.client.post("/v1/org-query/checks", json=body).status_code == 404  # presented, not accepted
    assert live.worker.client.post(f"/v1/org-query/consents/{consent['consent_id']}/accept").status_code == 200
    assert live.worker.client.post("/v1/org-query/checks", json=body).status_code == 200
    assert live.worker.client.post("/v1/org-query/checks", json=body).status_code == 404  # single use
    expired = live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).json()
    live.worker.db.conn.execute("UPDATE org_query_consents SET expires_at=? WHERE consent_id=?",
                                ((datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(), expired["consent_id"]))
    body["consent_id"] = expired["consent_id"]
    assert live.worker.client.post(f"/v1/org-query/consents/{expired['consent_id']}/accept").status_code == 404
    assert live.worker.client.post("/v1/org-query/checks", json=body).status_code == 404
    assert len(live.org.calls) == 1
    assert "pseudonymous" in consent["consent_text"] and "Example Organisation" in consent["consent_text"]


def test_other_accounts_consent_and_unverified_identifier_are_refused(live):
    _customer(live.worker, "other-account", "bob@example.test")
    consent = live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).json()
    _as(live.worker, "other-account")
    assert live.worker.client.post(f"/v1/org-query/consents/{consent['consent_id']}/accept").status_code == 404
    r = live.worker.client.post("/v1/org-query/checks", json={"consent_id": consent["consent_id"], "identifier_kind": "email", "identifier": "bob@example.test"})
    assert r.status_code == 404
    _as(live.worker, "customer-account")
    r = _check(live, email="carol@example.test")
    assert r.status_code == 403
    assert live.org.calls == []


@pytest.mark.parametrize("override", [
    {"categories": ["passwords_in_plaintext"]},
    {"categories": ["contact_information"], "status": "not_found"},
    {"notification_reference": "<script>alert(1)</script>"},
    {"notification_reference": "https://evil.example/x"},
    {"extra_field": "x"},
    {"request_id": "someone-else"},
    {"incident_id": "c" * 64},
    {"nonce": "replayed-nonce-from-an-old-request"},
    {"issued_at": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()},
    {"expires_at": (datetime.now(timezone.utc) + timedelta(days=400)).isoformat()},
    {"expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()},
    {"status": "maybe"},
])
def test_invalid_responses_are_rejected_and_record_nothing(live, override):
    live.org.override = override
    response = _check(live)
    assert response.status_code == 502
    assert "No answer was recorded" in response.json()["detail"] and "kept for one day" in response.json()["detail"]
    assert "Nothing was recorded about you" not in response.json()["detail"]
    assert live.worker.db.scalar("SELECT status FROM org_query_checks") == "failed"
    assert live.worker.client.get("/v1/org-query/checks").json()["checks"] == []


def test_valid_categories_from_controlled_vocabulary_are_accepted(live):
    live.org.override = {"categories": ["contact_information"], "notification_reference": "case-42"}
    body = _check(live).json()
    assert body["categories"] == ["contact_information"] and body["notification_reference"] == "case-42"


def test_bad_signature_redirect_and_transport_failure_are_rejected(live):
    for mode in ("bad_signature", "redirect", "down"):
        live.org.mode = mode
        # reset the circuit and person cap between modes
        live.worker.db.conn.execute("DELETE FROM org_query_runtime")
        live.worker.db.conn.execute("DELETE FROM org_query_checks")
        assert _check(live).status_code == 502, mode


def test_stale_response_replayed_for_a_new_request_is_rejected(live):
    assert _check(live).status_code == 200
    captured = json.loads(live.org.calls[0]["body"])
    # An attacker replays a previous valid response for a new request: nonce/request_id differ.
    live.org.override = {"request_id": captured["request_id"], "nonce": captured["nonce"]}
    assert _check(live).status_code == 502


def test_per_person_and_per_registration_caps(live):
    for _ in range(live.api.PERSON_CHECKS_PER_DAY):
        assert _check(live).status_code == 200
    assert _check(live).status_code == 429
    assert len(live.org.calls) == live.api.PERSON_CHECKS_PER_DAY
    live.worker.db.conn.execute("DELETE FROM org_query_checks")
    live.api.REGISTRATION_CHECKS_PER_HOUR = 2
    assert _check(live).status_code == 200
    assert _check(live).status_code == 200
    assert _check(live).status_code == 429


def test_circuit_breaker_opens_after_three_failures_and_allows_one_probe(live):
    live.api.PERSON_CHECKS_PER_DAY = 100
    live.org.mode = "down"
    assert [_check(live).status_code for _ in range(3)] == [502, 502, 502]
    calls = len(live.org.calls)
    assert _check(live).status_code == 503  # open: organisation not contacted
    assert len(live.org.calls) == calls
    live.worker.db.conn.execute(
        "UPDATE org_query_runtime SET circuit_opened_at=?",
        ((datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),))
    live.org.mode = "normal"
    assert _check(live).status_code == 200  # half-open probe succeeds and closes the circuit
    assert live.worker.db.scalar("SELECT consecutive_failures FROM org_query_runtime") == 0


def test_check_timing_floor_applies_on_success_and_failure(live):
    live.api.MIN_CHECK_SECONDS = 0.3
    started = time.monotonic()
    assert _check(live).status_code == 200
    assert time.monotonic() - started >= 0.3
    live.org.mode = "down"
    started = time.monotonic()
    assert _check(live).status_code == 502
    assert time.monotonic() - started >= 0.3


def test_matching_key_endpoint_is_org_signed_and_separate_from_claim_binding_key(live):
    assert live.worker.client.post("/v1/org/query/matching-key", json={}).status_code == 401
    r = live.signer.post("/v1/org/query/matching-key", {})
    assert r.status_code == 200
    import org_claim_code_api
    assert r.json()["matching_key"] == live.client.matching_key(REG, INCIDENT)
    assert r.json()["matching_key"] != org_claim_code_api.binding_key(REG, INCIDENT)


def test_admin_live_activation_requires_key_and_approval_never_enables(live):
    import org_query_check_api
    live.worker.db.conn.execute("UPDATE org_query_registrations SET enabled=0")
    live.worker.db.conn.execute("UPDATE org_signing_keys SET status='revoked'")
    live.worker.main.app.dependency_overrides[org_query_check_api.require_admin] = lambda: {
        "account_id": "admin-account", "reauthenticated_at": datetime.now(timezone.utc).isoformat()}
    note = "Pilot activation after synthetic end-to-end verification."
    url = f"/v1/admin/org-query/registrations/{REG}/live-activation"
    assert live.worker.client.post(url, json={"enabled": True, "note": note}).status_code == 409
    OrgSigner(live.worker)
    assert live.worker.client.post(url, json={"enabled": True, "note": note}).status_code == 200
    assert live.worker.db.scalar("SELECT enabled FROM org_query_registrations") == 1


def test_public_key_is_served_for_organisations_to_verify_requests(live):
    r = live.worker.client.get("/v1/org-query/public-key")
    assert r.status_code == 200 and r.json()["algorithm"] == "Ed25519"
    assert r.json()["public_key"] == live.client.our_public_key_b64()


# ---- review findings 1-4 (regression tests) -------------------------------------------------

def test_matching_key_withheld_when_global_switch_off(live):
    live.worker.env.ORG_QUERY_LIVE_ENABLED = "0"
    r = live.signer.post("/v1/org/query/matching-key", {})
    assert r.status_code == 409 and "matching_key" not in r.text


def test_matching_key_withheld_when_registration_not_activated(live):
    live.worker.db.conn.execute("UPDATE org_query_registrations SET enabled=0")
    r = live.signer.post("/v1/org/query/matching-key", {})
    assert r.status_code == 409 and "matching_key" not in r.text


def test_matching_key_withheld_when_not_approved_or_not_domain_verified(live):
    live.worker.db.conn.execute("UPDATE org_query_registrations SET domain_verified_at=NULL")
    assert live.signer.post("/v1/org/query/matching-key", {}).status_code in (401, 409)
    live.worker.db.conn.execute("UPDATE org_query_registrations SET domain_verified_at=?,approval_status='pending'",
                                (datetime.now(timezone.utc).isoformat(),))
    assert live.signer.post("/v1/org/query/matching-key", {}).status_code in (401, 409)


def test_matching_key_withheld_when_signing_key_revoked(live):
    live.worker.db.conn.execute("UPDATE org_signing_keys SET status='revoked'")
    r = live.signer.post("/v1/org/query/matching-key", {})
    assert r.status_code in (401, 409) and "matching_key" not in r.text


def _audit_events_unused():
    pass


def _audit_events(live):
    return [r[0] for r in live.worker.db.conn.execute("SELECT event_type FROM audit_events ORDER BY rowid").fetchall()]


def test_consent_is_only_presented_until_explicitly_accepted(live):
    consent = live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).json()
    events = _audit_events(live)
    assert "org_query_consent_presented" in events and "org_query_consent_given" not in events
    body = {"consent_id": consent["consent_id"], "identifier_kind": "email", "identifier": EMAIL}
    assert live.worker.client.post("/v1/org-query/checks", json=body).status_code == 404
    assert live.org.calls == []
    assert live.worker.client.post(f"/v1/org-query/consents/{consent['consent_id']}/accept").status_code == 200
    assert "org_query_consent_given" in _audit_events(live)


def test_declined_consent_makes_no_given_event_and_no_outbound_request(live):
    consent = live.worker.client.post("/v1/org-query/consents", json={"registration_id": REG, "identifier_kind": "email"}).json()
    cid = consent["consent_id"]
    assert live.worker.client.post(f"/v1/org-query/consents/{cid}/decline").status_code == 200
    events = _audit_events(live)
    assert "org_query_consent_declined" in events and "org_query_consent_given" not in events
    assert live.worker.client.post(f"/v1/org-query/consents/{cid}/accept").status_code == 404
    assert live.worker.client.post("/v1/org-query/checks", json={"consent_id": cid, "identifier_kind": "email", "identifier": EMAIL}).status_code == 404
    assert live.org.calls == []


def test_oversized_response_is_cut_off_while_streaming(live):
    live.org.mode = "oversize"
    r = _check(live)
    assert r.status_code == 502
    assert live.org.last_body.state.cancelled is True
    assert live.org.last_body.state.offset < 6000 + 500  # stopped near the cap, not after reading everything


def test_declared_oversized_content_length_is_rejected_without_reading(live):
    live.org.mode = "declared_oversize"
    assert _check(live).status_code == 502
    assert live.org.last_body.state.reads == 0


def test_check_fails_closed_if_disabled_between_dispatch_and_persist(live, monkeypatch):
    original = live.org.fetch

    async def fetch_then_disable(*args, **kwargs):
        response = await original(*args, **kwargs)
        live.worker.db.conn.execute("UPDATE org_query_registrations SET enabled=0 WHERE registration_id=?", (REG,))
        return response

    monkeypatch.setattr(live.client, "fetch", fetch_then_disable)
    r = _check(live)
    assert r.status_code == 502
    row = live.worker.db.conn.execute("SELECT status,categories_json,evidence_tier FROM org_query_checks").fetchone()
    assert row[0] == "failed" and row[2] is None


def test_check_fails_closed_if_global_switch_turned_off_in_flight(live, monkeypatch):
    original = live.org.fetch

    async def fetch_then_switch_off(*args, **kwargs):
        response = await original(*args, **kwargs)
        live.worker.env.ORG_QUERY_LIVE_ENABLED = "0"
        return response

    monkeypatch.setattr(live.client, "fetch", fetch_then_switch_off)
    assert _check(live).status_code == 502
    assert live.worker.db.conn.execute("SELECT status FROM org_query_checks").fetchone()[0] == "failed"

def test_confirmed_classes_from_org_are_controlled_and_stored_separately(live):
    live.org.override = {"confirmed_classes": ["password", "email_address"], "categories": ["contact_information"]}
    body = _check(live).json()
    assert body["confirmed_classes"] == ["email_address", "password"]
    assert body["categories"] == ["contact_information"]
    assert json.loads(live.worker.db.scalar("SELECT confirmed_classes_json FROM org_query_checks")) == ["email_address", "password"]


@pytest.mark.parametrize("override", [
    {"confirmed_classes": ["authentication_data_claimed"]},   # broad category is not a specific class
    {"confirmed_classes": ["session_token"]},                  # technical class not attributable
    {"confirmed_classes": ["password"], "status": "not_found"},
    {"confirmed_classes": "password"},
])
def test_invalid_confirmed_classes_are_rejected(live, override):
    live.org.override = override
    assert _check(live).status_code == 502
