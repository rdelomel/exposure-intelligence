from datetime import datetime, timedelta, timezone

TOKEN = "test-source-health-token-" + ("x" * 40)


def seed_source(worker, *, approved=True):
    now = datetime.now(timezone.utc)
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id, display_name, source_type, description, permission_status,
            enabled, supported_identifier_kinds_json, permitted_purposes_json,
            collection_method, permission_basis, terms_url, retention_policy,
            attribution_template, last_reviewed_at, review_due_at, created_at, updated_at
        ) VALUES (?, ?, 'dark_web', ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("health-test-source", "Health test source", "Synthetic test fixture only",
         "approved" if approved else "pending_review", 1 if approved else 0,
         '["exposure_claim_monitoring"]', "Synthetic test authority",
         "Synthetic fixture only", "https://source.example.test/terms",
         "Metadata only", "{display_name}", now.isoformat(),
         (now + timedelta(days=30)).isoformat(), now.isoformat(), now.isoformat()),
    )


def post_health(worker, **payload):
    worker.env.EI_SOURCE_HEALTH_TOKEN = TOKEN
    return worker.client.post(
        "/internal/v1/source-health", json={"source_id": "health-test-source", **payload},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )


def test_source_health_requires_token_and_approved_source(worker):
    worker.env.EI_SOURCE_HEALTH_TOKEN = TOKEN
    response = worker.client.post("/internal/v1/source-health", json={
        "source_id": "health-test-source", "outcome": "success"
    }, headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 404
    seed_source(worker, approved=False)
    response = post_health(worker, outcome="success")
    assert response.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_source_poll_runs") == 0


def test_source_health_records_success_then_failure_and_recovers(worker):
    seed_source(worker)
    first = post_health(worker, outcome="success", http_status=200,
                        latency_ms=120, item_count=4, parse_failures=0)
    assert first.status_code == 200, first.text
    assert first.json()["health_state"] == "healthy"
    second = post_health(worker, outcome="http_error", http_status=503, latency_ms=500)
    assert second.status_code == 200
    assert second.json()["consecutive_failures"] == 1
    assert second.json()["health_state"] == "degraded"
    third = post_health(worker, outcome="success", http_status=200, item_count=3)
    assert third.status_code == 200
    assert third.json()["consecutive_failures"] == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_source_poll_runs") == 3


def test_source_health_rejects_unknown_fields_and_invalid_values(worker):
    seed_source(worker)
    assert post_health(worker, outcome="success", response_body="never store").status_code == 422
    assert post_health(worker, outcome="downloaded_dump").status_code == 422
    assert post_health(worker, outcome="success", latency_ms=-1).status_code == 422
    assert post_health(worker, outcome="success", etag_fingerprint="secret-token").status_code == 422


def test_source_health_requires_configured_secret(worker):
    seed_source(worker)
    response = worker.client.post("/internal/v1/source-health", json={
        "source_id": "health-test-source", "outcome": "success"
    })
    assert response.status_code == 503


def test_source_health_summary_returns_minimal_metadata(worker):
    seed_source(worker)
    post_health(worker, outcome="success", http_status=200, item_count=2,
                etag_fingerprint="a" * 64)
    response = worker.client.get("/internal/v1/source-health",
        headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200, response.text
    item = response.json()["sources"][0]
    assert item["health_state"] == "healthy"
    assert item["last_item_count"] == 2
    assert "response_body" not in item



def test_source_health_marks_stale_and_disabled_sources(worker):
    seed_source(worker)
    post_health(worker, outcome="success", http_status=200)
    worker.db.conn.execute(
        "UPDATE exposure_source_health SET last_attempt_at=? WHERE source_id=?",
        ((datetime.now(timezone.utc) - timedelta(hours=25)).isoformat(), "health-test-source"),
    )
    response = worker.client.get("/internal/v1/source-health",
        headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.json()["sources"][0]["health_state"] == "stale"

    worker.db.conn.execute(
        "UPDATE source_registry SET enabled=0 WHERE source_id=?",
        ("health-test-source",),
    )
    response = worker.client.get("/internal/v1/source-health?source_id=health-test-source",
        headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.json()["sources"][0]["health_state"] == "disabled"
