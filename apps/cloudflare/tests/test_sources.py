from test_auth import login


def ensure_login(worker):
    if worker.client.get("/v1/auth/session").status_code != 200:
        login(worker)


def test_source_catalogue_requires_authenticated_account(worker):
    response = worker.client.get("/v1/sources")
    assert response.status_code == 401
    ensure_login(worker)
    response = worker.client.get("/v1/sources")
    assert response.status_code == 200
    payload = response.json()
    assert payload["count"] == 1
    assert payload["live_sources_connected"] is False
    source = payload["sources"][0]
    assert source["source_id"] == "synthetic-fixtures"
    assert source["source_type"] == "synthetic"
    assert source["permission_status"] == "synthetic_only"
    assert source["enabled"] is True
    assert source["currently_eligible"] is True
    assert set(source["supported_identifier_kinds"]) == {"email", "username"}
    assert "investigation_matching" in source["permitted_purposes"]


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
