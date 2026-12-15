from datetime import datetime, timezone


TOKEN = "test-exposure-claim-token-" + ("x" * 40)


def test_reconciliation_endpoint_clusters_independent_sources_and_preserves_conflicts(worker):
    from test_exposure_claim_api import claim_payload, seed_claim_source

    worker.env.EI_CLAIM_INGEST_TOKEN = TOKEN
    seed_claim_source(worker)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    first = claim_payload(source_reference="claim-one")
    second = claim_payload(source_reference="claim-two", claimed_incident_date="2026-12-11",
                           claimed_actor="Different claimed actor")
    assert worker.client.post("/internal/v1/exposure-claims", json=first, headers=headers).status_code == 200
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id,display_name,source_type,description,permission_status,enabled,
            supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,retention_policy,attribution_template,
            last_reviewed_at,review_due_at,created_at,updated_at
        ) VALUES (?,?,?,?, 'approved',1,'[]','["exposure_claim_monitoring"]','Synthetic adapter',
        'Synthetic authority','https://source2.example.test/terms','Metadata only',
        '{display_name}',?,'2099-12-31T00:00:00+00:00',?,?)""",
        ("test-leak-source-2", "Test source 2", "dark_web", "Synthetic test source",
         now, now, now),
    )
    second["source_id"] = "test-leak-source-2"
    assert worker.client.post("/internal/v1/exposure-claims", json=second, headers=headers).status_code == 200

    result = worker.client.post(
        "/internal/v1/exposure-claims/reconcile?domain=acme.example", headers=headers,
    )
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["observation_count"] == 2
    assert body["cluster_count"] == 1
    cluster = body["clusters"][0]
    assert cluster["independent_source_count"] == 2
    assert cluster["corroborated"] is True
    assert "claimed_incident_date" in {item["field"] for item in cluster["conflicts"]}


def test_reconciliation_endpoint_requires_internal_auth(worker):
    response = worker.client.post("/internal/v1/exposure-claims/reconcile?domain=acme.example")
    assert response.status_code == 503
