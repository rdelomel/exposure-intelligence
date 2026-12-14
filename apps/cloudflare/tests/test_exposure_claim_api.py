from datetime import datetime, timedelta, timezone
from uuid import uuid4


TOKEN = "test-exposure-claim-token-" + ("x" * 40)


def seed_claim_source(worker, *, approved=True):
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id, display_name, source_type, description, permission_status,
            enabled, supported_identifier_kinds_json, permitted_purposes_json,
            collection_method, permission_basis, terms_url, retention_policy,
            attribution_template, last_reviewed_at, review_due_at, created_at, updated_at
        ) VALUES (?, ?, 'dark_web', ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("test-leak-source", "Test leak source", "Synthetic test-only approved fixture",
         "approved" if approved else "pending_review", 1 if approved else 0,
         '["exposure_claim_monitoring"]', "Synthetic test fixture only",
         "Explicit synthetic test authority", "https://source.example.test/terms",
         "Metadata only", "{display_name} {source_reference}",
         now.isoformat(), due, now.isoformat(), now.isoformat()),
    )


def claim_payload(**overrides):
    payload = {
        "source_id": "test-leak-source",
        "source_family": "ransomware_dls",
        "source_reference": "synthetic-victim-001",
        "source_url": "https://source.example.test/victim/acme?session=must-not-store",
        "published_at": "2026-12-14T01:00:00+11:00",
        "claimed_incident_date": "2026-12-10",
        "organisation": "Acme Example Pty Ltd",
        "domains": ["acme.example"],
        "claimed_actor": "Claimed Group",
        "assessed_actor": None,
        "data_categories": ["business_information"],
        "claim_status": "new",
        "corroborating_references": [],
        "summary": "Synthetic test claim only.",
        "confidence": {
            "source_identity": 15, "provenance": 20, "corroboration": 10,
            "freshness": 8, "specificity": 8,
        },
    }
    payload.update(overrides)
    return payload


def test_claim_ingestion_requires_configured_token_and_approved_source(worker):
    worker.env.EI_CLAIM_INGEST_TOKEN = TOKEN
    seed_claim_source(worker, approved=False)
    response = worker.client.post(
        "/internal/v1/exposure-claims", json=claim_payload(),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0


def test_claim_ingestion_stores_only_normalised_metadata_and_is_idempotent(worker):
    worker.env.EI_CLAIM_INGEST_TOKEN = TOKEN
    seed_claim_source(worker)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    first = worker.client.post("/internal/v1/exposure-claims", json=claim_payload(), headers=headers)
    assert first.status_code == 200, first.text
    assert first.json()["created"] is True
    second = worker.client.post("/internal/v1/exposure-claims", json=claim_payload(), headers=headers)
    assert second.status_code == 200
    assert second.json()["created"] is False
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 1
    row = worker.db.conn.execute(
        "SELECT source_url_fingerprint, summary, domains_json FROM exposure_claims"
    ).fetchone()
    assert "session" not in row["source_url_fingerprint"]
    assert row["summary"] == "Synthetic test claim only."
    assert "acme.example" in row["domains_json"]


def test_claim_ingestion_rejects_raw_material_and_unapproved_family(worker):
    worker.env.EI_CLAIM_INGEST_TOKEN = TOKEN
    seed_claim_source(worker)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    raw = worker.client.post(
        "/internal/v1/exposure-claims",
        json=claim_payload(raw_html="<html>not stored</html>"), headers=headers,
    )
    assert raw.status_code == 422
    wrong_family = worker.client.post(
        "/internal/v1/exposure-claims",
        json=claim_payload(source_family="public_telegram"), headers=headers,
    )
    assert wrong_family.status_code == 423


def test_domain_lookup_returns_only_exact_domain_claim_metadata(worker):
    worker.env.EI_CLAIM_INGEST_TOKEN = TOKEN
    seed_claim_source(worker)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    inserted = worker.client.post(
        "/internal/v1/exposure-claims", json=claim_payload(), headers=headers,
    )
    assert inserted.status_code == 200, inserted.text

    found = worker.client.get(
        "/internal/v1/exposure-claims?domain=ACME.EXAMPLE.", headers=headers,
    )
    assert found.status_code == 200, found.text
    body = found.json()
    assert body["domain"] == "acme.example"
    assert body["count"] == 1
    assert body["claims"][0]["organisation"] == "Acme Example Pty Ltd"
    assert body["claims"][0]["source_family"] == "ransomware_dls"
    assert "source_url" not in body["claims"][0]


def test_domain_lookup_requires_internal_token(worker):
    response = worker.client.get("/internal/v1/exposure-claims?domain=acme.example")
    assert response.status_code == 503


def test_domain_lookup_rejects_url_instead_of_hostname(worker):
    worker.env.EI_CLAIM_INGEST_TOKEN = TOKEN
    response = worker.client.get(
        "/internal/v1/exposure-claims?domain=https://acme.example/path",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 422
