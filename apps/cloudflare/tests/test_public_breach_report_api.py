from datetime import datetime, timedelta, timezone
import hashlib

TOKEN = "public-breach-report-test-token-" + ("x" * 40)


def seed_source(worker, *, enabled=True, purpose="public_breach_reporting"):
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id,display_name,source_type,description,permission_status,enabled,
            supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,source_url,retention_policy,attribution_template,
            last_reviewed_at,review_due_at,created_at,updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        ("test-public-report-source", "Example Publisher", "public",
         "Synthetic test-only public report feed", "approved", int(enabled), "[]",
         f'["{purpose}"]', "Approved RSS/Atom metadata-only adapter",
         "Synthetic test permission", "https://publisher.example.test/terms",
         "https://publisher.example.test/rss/breaches.xml", "Metadata only", "{publisher}",
         now.isoformat(), due, now.isoformat(), now.isoformat()),
    )


def record(**overrides):
    item = {
        "source_id": "test-public-report-source",
        "source_reference": "report:" + hashlib.sha256(b"synthetic-report-1").hexdigest(),
        "feed_url": "https://publisher.example.test/rss/breaches.xml",
        "report_url": "https://publisher.example.test/reports/1",
        "publisher": "Example Publisher",
        "title": "Synthetic data breach disclosure",
        "report_type": "breach_disclosure",
        "organisation_label": "Example Organisation",
        "incident_date": "2026-12-10",
        "published_at": "2026-12-15T01:00:00+00:00",
        "record_type": "public_breach_report",
        "requires_analyst_review": True,
    }
    item.update(overrides)
    return item


def auth(worker):
    worker.env.EI_PUBLIC_BREACH_REPORT_TOKEN = TOKEN
    return {"Authorization": f"Bearer {TOKEN}"}


def test_breach_report_intake_requires_enabled_approved_purpose(worker):
    headers = auth(worker)
    seed_source(worker, enabled=False)
    response = worker.client.post(
        "/internal/v1/public-breach-reports",
        json={"source_id": "test-public-report-source", "records": [record()]},
        headers=headers,
    )
    assert response.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 0


def test_breach_report_intake_is_idempotent_and_separate_from_claims(worker):
    headers = auth(worker)
    seed_source(worker)
    payload = {"source_id": "test-public-report-source", "records": [record()]}
    before = worker.db.scalar("SELECT COUNT(*) FROM exposure_claims")
    first = worker.client.post("/internal/v1/public-breach-reports", json=payload, headers=headers)
    second = worker.client.post("/internal/v1/public-breach-reports", json=payload, headers=headers)
    assert first.status_code == 200, first.text
    assert first.json() == {"received": 1, "inserted": 1, "duplicates": 0}
    assert second.json() == {"received": 1, "inserted": 0, "duplicates": 1}
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == before
    row = worker.db.conn.execute(
        "SELECT * FROM public_breach_report_observations"
    ).fetchone()
    assert row["review_status"] == "pending"
    assert row["organisation_label"] == "Example Organisation"


def test_report_review_is_immutable_and_never_creates_claims(worker):
    headers = auth(worker)
    seed_source(worker)
    created = worker.client.post(
        "/internal/v1/public-breach-reports",
        json={"source_id": "test-public-report-source", "records": [record()]},
        headers=headers,
    )
    observation_id = worker.db.scalar("SELECT observation_id FROM public_breach_report_observations")
    path = f"/internal/v1/public-breach-reports/{observation_id}/review"
    decision = {"decision": "accepted", "reviewer_id": "analyst-1",
                "reviewer_note": "Publisher report verified against original disclosure."}
    first = worker.client.post(path, json=decision, headers=headers)
    assert first.status_code == 200, first.text
    assert worker.client.post(path, json=decision, headers=headers).status_code == 409
    changed = {**decision, "decision": "rejected"}
    assert worker.client.post(path, json=changed, headers=headers).status_code == 409
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0


def test_report_ingestion_rejects_article_body_or_unapproved_fields(worker):
    headers = auth(worker)
    seed_source(worker)
    invalid = record(article_body="raw article content must not be retained")
    response = worker.client.post(
        "/internal/v1/public-breach-reports",
        json={"source_id": "test-public-report-source", "records": [invalid]},
        headers=headers,
    )
    assert response.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 0


def test_report_ingestion_rejects_naive_dates_and_bad_references(worker):
    headers = auth(worker)
    seed_source(worker)
    for invalid in (record(published_at="2026-12-15T01:00:00"),
                    record(source_reference="report:not-a-hash")):
        response = worker.client.post(
            "/internal/v1/public-breach-reports",
            json={"source_id": "test-public-report-source", "records": [invalid]},
            headers=headers,
        )
        assert response.status_code == 422


def test_report_intake_requires_its_own_token(worker):
    assert worker.client.get("/internal/v1/public-breach-reports").status_code == 503



def test_report_ingestion_rejects_non_string_report_type(worker):
    headers = auth(worker)
    seed_source(worker)
    response = worker.client.post(
        "/internal/v1/public-breach-reports",
        json={"source_id": "test-public-report-source", "records": [record(report_type=[])]},
        headers=headers,
    )
    assert response.status_code == 422
