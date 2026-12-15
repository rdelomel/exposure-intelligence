from datetime import datetime, timedelta, timezone
import hashlib

TOKEN = "public-advisory-test-token-" + ("x" * 40)


def seed_public_source(worker, *, approved=True, enabled=None, purpose="public_advisory_monitoring"):
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id, display_name, source_type, description, permission_status,
            enabled, supported_identifier_kinds_json, permitted_purposes_json,
            collection_method, permission_basis, terms_url, retention_policy,
            attribution_template, last_reviewed_at, review_due_at, created_at, updated_at
        ) VALUES (?, ?, 'public', ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("test-advisory-source", "Test advisory source", "Synthetic test-only advisory feed",
         "approved" if approved else "pending_review",
         1 if approved and enabled is not False else 0,
         f'["{purpose}"]', "Synthetic test authority only",
         "Explicit synthetic test permission", "https://source.example.test/terms",
         "Metadata only", "{display_name}", now.isoformat(), due,
         now.isoformat(), now.isoformat()),
    )


def advisory_record(**overrides):
    record = {
        "source_id": "test-advisory-source",
        "source_family": "public_disclosure",
        "source_reference": "advisory:" + hashlib.sha256(b"synthetic-advisory-001").hexdigest(),
        "feed_url": "https://source.example.test/feed.xml",
        "publisher": "Example Security Advisories",
        "title": "Synthetic product security advisory",
        "published_at": "2026-12-15T01:00:00+00:00",
        "advisory_url": "https://source.example.test/advisories/001",
        "record_type": "public_advisory",
        "requires_analyst_review": True,
    }
    record.update(overrides)
    return record


def auth(worker):
    worker.env.EI_PUBLIC_ADVISORY_TOKEN = TOKEN
    return {"Authorization": f"Bearer {TOKEN}"}


def test_advisory_intake_requires_approved_purpose_and_is_separate_from_claims(worker):
    headers = auth(worker)
    seed_public_source(worker, approved=False)
    denied = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [advisory_record()]},
        headers=headers,
    )
    assert denied.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM public_advisory_observations") == 0

    worker.db.conn.execute(
        "UPDATE source_registry SET permission_status='approved', enabled=1 WHERE source_id=?",
        ("test-advisory-source",),
    )
    # Advisory intake must add an observation only. It must never create
    # or mutate exposure claims, even when the source is approved.
    claims_before = worker.db.scalar("SELECT COUNT(*) FROM exposure_claims")
    accepted = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [advisory_record()]},
        headers=headers,
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json() == {"received": 1, "inserted": 1, "duplicates": 0}
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == claims_before
    observation = worker.db.conn.execute(
        "SELECT review_status FROM public_advisory_observations"
    ).fetchone()
    assert observation["review_status"] == "pending"
    assert worker.db.scalar("SELECT COUNT(*) FROM public_advisory_observations") == 1


def test_approved_disabled_source_allows_manual_advisory_intake_only(worker):
    headers = auth(worker)
    seed_public_source(worker, enabled=False)
    response = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [advisory_record()]},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"received": 1, "inserted": 1, "duplicates": 0}
    assert worker.db.scalar(
        "SELECT enabled FROM source_registry WHERE source_id='test-advisory-source'"
    ) == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0


def test_advisory_intake_is_idempotent_and_rejects_extra_content(worker):
    headers = auth(worker)
    seed_public_source(worker)
    payload = {"source_id": "test-advisory-source", "records": [advisory_record()]}
    first = worker.client.post("/internal/v1/public-advisories", json=payload, headers=headers)
    second = worker.client.post("/internal/v1/public-advisories", json=payload, headers=headers)
    assert first.json()["inserted"] == 1
    assert second.json()["duplicates"] == 1

    bad = advisory_record(raw_body="must not be accepted")
    response = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [bad]},
        headers=headers,
    )
    assert response.status_code == 422


def test_advisory_source_must_have_specific_monitoring_purpose(worker):
    headers = auth(worker)
    seed_public_source(worker, purpose="exposure_claim_monitoring")
    response = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [advisory_record()]},
        headers=headers,
    )
    assert response.status_code == 423


def test_advisory_review_is_one_way_and_does_not_create_claim(worker):
    headers = auth(worker)
    seed_public_source(worker)
    created = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [advisory_record()]},
        headers=headers,
    )
    assert created.status_code == 200
    row = worker.db.conn.execute(
        "SELECT observation_id FROM public_advisory_observations"
    ).fetchone()
    observation_id = row["observation_id"]
    path = f"/internal/v1/public-advisories/{observation_id}/review"
    decision = {"decision": "accepted", "reviewer_id": "analyst-1",
                "reviewer_note": "Reviewed against publisher advisory"}
    first = worker.client.post(path, json=decision, headers=headers)
    assert first.status_code == 200, first.text
    assert worker.client.post(path, json=decision, headers=headers).status_code == 409
    changed = {**decision, "decision": "rejected"}
    assert worker.client.post(path, json=changed, headers=headers).status_code == 409
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0


def test_advisory_routes_require_dedicated_token(worker):
    assert worker.client.get("/internal/v1/public-advisories").status_code == 503



def test_advisory_review_rejects_non_string_decisions_without_mutating_record(worker):
    headers = auth(worker)
    seed_public_source(worker)
    created = worker.client.post(
        "/internal/v1/public-advisories",
        json={"source_id": "test-advisory-source", "records": [advisory_record()]},
        headers=headers,
    )
    assert created.status_code == 200
    row = worker.db.conn.execute(
        "SELECT observation_id FROM public_advisory_observations"
    ).fetchone()
    observation_id = row["observation_id"]
    path = f"/internal/v1/public-advisories/{observation_id}/review"

    for invalid_decision in ([], {}, 1, True, None):
        response = worker.client.post(
            path,
            json={
                "decision": invalid_decision,
                "reviewer_id": "analyst-1",
                "reviewer_note": "Synthetic validation test",
            },
            headers=headers,
        )
        assert response.status_code == 422, response.text

    status = worker.db.scalar(
        "SELECT review_status FROM public_advisory_observations WHERE observation_id=?",
        observation_id,
    )
    assert status == "pending"
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0
