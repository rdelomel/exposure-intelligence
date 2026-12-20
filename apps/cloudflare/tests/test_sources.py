from test_auth import login


def ensure_login(worker):
    if worker.client.get("/v1/auth/session").status_code != 200:
        login(worker)


def ensure_verified_email(worker, email="alice@example.test"):
    ensure_login(worker)
    profile_response = worker.client.post("/v1/identity-profiles", json={
        "identifiers": [{"kind": "email", "value": email}]
    })
    assert profile_response.status_code == 200, profile_response.text
    profile = profile_response.json()
    identifier = profile["identifiers"][0]
    challenge = worker.client.post(
        f"/v1/identity-profiles/{profile['id']}/identifiers/{identifier['id']}/verification-challenges",
        json={"identifier_value": email},
    )
    assert challenge.status_code == 200, challenge.text
    code = challenge.json()["development_code"]
    verified = worker.client.post(
        f"/v1/identity-verification/{challenge.json()['challenge_id']}/verify",
        json={"code": code},
    )
    assert verified.status_code == 200, verified.text


def test_source_catalogue_requires_authenticated_account(worker):
    response = worker.client.get("/v1/sources")
    assert response.status_code == 401
    ensure_login(worker)
    response = worker.client.get("/v1/sources")
    assert response.status_code == 200
    payload = response.json()
    assert payload["count"] == 2
    assert payload["live_sources_connected"] is False
    source = next(
        item for item in payload["sources"]
        if item["source_id"] == "synthetic-fixtures"
    )
    assert source["source_type"] == "synthetic"
    assert source["permission_status"] == "synthetic_only"
    assert source["enabled"] is True
    assert source["currently_eligible"] is True
    assert set(source["supported_identifier_kinds"]) == {"email", "phone", "username"}
    assert "investigation_matching" in source["permitted_purposes"]

    acsc = next(item for item in payload["sources"] if item["source_id"] == "acsc-advisories")
    assert acsc["source_type"] == "public"
    assert acsc["permission_status"] == "approved"
    assert acsc["enabled"] is False
    assert acsc["currently_eligible"] is False
    assert acsc["supported_identifier_kinds"] == []
    assert acsc["permitted_purposes"] == ["public_advisory_monitoring"]


def test_synthetic_fixture_findings_use_registry_provenance(worker):
    ensure_login(worker)
    response = worker.client.post("/v1/investigations", json={
        "identifiers": [{"kind": "email", "value": "alice@example.test"}]
    })
    assert response.status_code == 200, response.text
    finding = response.json()["findings"][0]
    assert finding["source_name"] == "Exposure Intelligence synthetic fixtures"
    assert finding["source_type"] == "synthetic"
    assert finding["source_reference"] == "fixture:email-alice-001"
    row = worker.db.conn.execute(
        "SELECT source_id, source_type FROM findings WHERE investigation_id = ?",
        (response.json()["id"],),
    ).fetchone()
    assert row["source_id"] == "synthetic-fixtures"
    assert row["source_type"] == "synthetic"


def test_disabled_source_is_not_executed(worker):
    ensure_login(worker)
    worker.db.conn.execute(
        "UPDATE source_registry SET enabled = 0 WHERE source_id = 'synthetic-fixtures'"
    )
    response = worker.client.post("/v1/investigations", json={
        "identifiers": [{"kind": "email", "value": "alice@example.test"}]
    })
    assert response.status_code == 200, response.text
    assert response.json()["findings"] == []
    assert response.json()["identifiers"][0]["matched"] is False


def test_live_source_cannot_run_without_registry_approval(worker):
    ensure_login(worker)
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id, display_name, source_type, description, permission_status,
            enabled, supported_identifier_kinds_json, permitted_purposes_json,
            collection_method, retention_policy, attribution_template,
            created_at, updated_at
        ) VALUES (
            'unreviewed-live-source', 'Unreviewed live source', 'public',
            'Test source only', 'pending_review', 0, '[\"email\"]',
            '[\"investigation_matching\"]', 'Not configured',
            'Not configured', '{display_name}', '2026-12-13T00:00:00+00:00',
            '2026-12-13T00:00:00+00:00'
        )"""
    )
    # The source is catalogued but no adapter is registered and it is not eligible.
    payload = worker.client.get("/v1/sources").json()
    live = next(s for s in payload["sources"] if s["source_id"] == "unreviewed-live-source")
    assert live["currently_eligible"] is False
    assert payload["live_sources_connected"] is False



def test_webz_test_requires_authenticated_account(worker):
    response = worker.client.post("/v1/sources/webz/test", json={
        "kind": "email", "value": "alice@example.test"
    })
    assert response.status_code == 401


def test_webz_test_reports_missing_secret_without_calling_provider(worker, monkeypatch):
    ensure_login(worker)
    monkeypatch.setattr(worker.main.worker_env, "WEBZ_API_KEY", None, raising=False)
    response = worker.client.post("/v1/sources/webz/test", json={
        "kind": "email", "value": "alice@example.test"
    })
    assert response.status_code == 503
    assert "secret is not configured" in response.json()["detail"]


def test_webz_test_returns_minimal_preview_and_never_persists_credentials(worker, monkeypatch):
    ensure_verified_email(worker)
    class FakeResponse:
        status = 200
        async def json(self):
            return {
                "totalResults": 1, "moreResultsAvailable": 0,
                "totalResultsVerified": True, "requestsLeft": 4,
                "records": [{
                    "uuid": "a" * 40, "type": "infostealer", "sub_type": "stealer_logs",
                    "login_domain": "example.com", "crawled_date": "2026-12-01",
                    "account_info": {"email": "alice@example.test", "password": "secret"},
                    "device_info": {"ip_address": "203.0.113.10", "malware_family": "test"},
                    "breach_info": {"breach_name": "Test log", "breach_date": "2026-11-30",
                                    "compromised_assets": ["emails", "passwords"]},
                    "publication_source_info": {"site_domain": "forum.example"},
                }]
            }
    calls = []
    async def fake_fetch(url, **options):
        calls.append((url, options))
        return FakeResponse()
    monkeypatch.setattr(worker.main, "fetch", fake_fetch)
    monkeypatch.setattr(worker.main.worker_env, "WEBZ_API_KEY", "test-secret", raising=False)
    response = worker.client.post("/v1/sources/webz/test", json={
        "kind": "email", "value": "alice@example.test"
    })
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "success"
    assert result["total_results"] == 1
    assert result["total_results_verified"] is True
    assert result["persisted"] is True
    assert result["evidence_ingested"] == 1
    serialised = str(result)
    assert "alice@example.test" not in serialised
    assert "secret" not in serialised
    assert "203.0.113.10" not in serialised
    assert "malware_family" not in serialised
    row = worker.db.conn.execute(
        "SELECT data_classes_json, breach_name, identifier_fingerprint FROM source_test_evidence"
    ).fetchone()
    assert row is not None
    assert set(__import__("json").loads(row["data_classes_json"])) == {"email_address", "password"}
    assert row["breach_name"] == "Test log"
    assert len(row["identifier_fingerprint"]) == 64
    assert "alice@example.test" not in str(dict(row))
    # Exact email searches use Webz.io's /breaches/getEmail endpoint.
    # The domain-oriented /breaches endpoint is not authorised for personal email domains.
    from urllib.parse import urlparse, parse_qs
    parsed = urlparse(calls[0][0])
    assert parsed.path == "/breaches/getEmail"
    query_params = parse_qs(parsed.query)
    assert query_params["email"] == ["alice@example.test"]
    assert query_params["sort_by"] == ["crawled"]
    assert query_params["order_by"] == ["desc"]
    assert query_params["size"] == ["5"]
    assert int(query_params["crawled_from"][0]) > 0
    # Webz.io requires the token in the query string; it must never be returned to the browser.
    assert query_params["token"] == ["test-secret"]
    assert "test-secret" not in serialised
    assert calls[0][1]["method"] == "GET"
    assert calls[0][1]["headers"] == {"Accept": "application/json"}
    assert calls[0][1]["redirect"] == "manual"
    assert calls[0][1]["cache"] == "no-store"



def test_webz_local_transport_failure_does_not_consume_diagnostic_slot(worker, monkeypatch):
    ensure_verified_email(worker)
    monkeypatch.setattr(worker.main.worker_env, "WEBZ_API_KEY", "test-secret", raising=False)

    async def failed_fetch(url, **options):
        raise TypeError("simulated local Fetch binding failure")

    monkeypatch.setattr(worker.main, "fetch", failed_fetch)
    first = worker.client.post("/v1/sources/webz/test", json={
        "kind": "email", "value": "alice@example.test"
    })
    assert first.status_code == 200
    assert first.json()["error_code"] == "provider_unreachable_or_invalid_response"

    class FakeResponse:
        status = 200
        async def json(self):
            return {"records": [], "totalResults": 0, "requestsLeft": 4}

    async def successful_fetch(url, **options):
        return FakeResponse()

    monkeypatch.setattr(worker.main, "fetch", successful_fetch)
    second = worker.client.post("/v1/sources/webz/test", json={
        "kind": "email", "value": "alice@example.test"
    })
    assert second.status_code == 200, second.text
    result = second.json()
    assert result["status"] == "success"
    assert result["attempts_remaining"] == 2
    assert result["resets_at"]
