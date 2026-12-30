from datetime import datetime, timedelta, timezone
import asyncio
import hashlib

TOKEN = "incident-research-test-token-" + ("x" * 40)


def seed_source(worker, source_id, source_type, channel_name, source_url, purposes=None):
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry
           (source_id,display_name,channel_name,source_type,description,permission_status,
            enabled,supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,source_url,retention_policy,attribution_template,
            last_reviewed_at,review_due_at,created_at,updated_at)
           VALUES (?,?,?,?,?,'approved',1,'[]',?,?,?,?,?,?,?,?,?,?,?)""",
        (source_id, channel_name, channel_name, source_type, "Synthetic approved source",
         __import__("json").dumps(purposes or ["incident_research"]),
         "Metadata-only approved collection", "Synthetic test permission",
         "https://example.test/terms", source_url, "Metadata only", "{publisher}",
         now.isoformat(), due, now.isoformat(), now.isoformat()),
    )


def seed_report(worker, title="Example Retailer confirms customer data breach"):
    seed_source(worker, "trigger-news-source", "public", "News feed",
                "https://news.example.test/rss", ["public_breach_reporting"])
    observation_id = hashlib.sha256(b"news-observation").hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO public_breach_report_observations
           (observation_id,source_id,source_reference,feed_url,report_url,publisher,title,
            report_type,organisation_label,incident_date,published_at,first_observed_at,last_observed_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (observation_id, "trigger-news-source", "report:" + hashlib.sha256(b"ref").hexdigest(),
         "https://news.example.test/rss", "https://news.example.test/story/1",
         "Example News", title, "breach_disclosure", None, None, now, now, now),
    )
    return observation_id


def test_news_headline_creates_candidate_and_only_approved_channel_tasks(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(worker, "web-source", "public", "Open Web", "https://publisher.example.com/")
    seed_source(worker, "telegram-source", "community", "Public Telegram", "https://t.me/examplechannel")
    seed_source(worker, "deep-source", "commercial", "Deep Web", "https://deep.example.com/")
    seed_source(worker, "dark-source", "dark_web", "Dark Web", "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion/")

    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    result = asyncio.run(incidents.create_from_report(observation_id))
    assert result["status"] == "queued"
    assert result["tasks_queued"] == 4
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_investigations") == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_research_tasks WHERE status='queued'") == 4
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0


def test_news_candidate_does_not_dispatch_when_feature_flag_is_off(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    result = asyncio.run(incidents.create_from_report(observation_id))
    assert result["status"] == "candidate"
    assert result["dispatch"] == "disabled"
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_research_tasks") == 0


def test_non_breach_headline_does_not_create_candidate(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker, "Example Retailer announces new store opening")
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    assert asyncio.run(incidents.create_from_report(observation_id)) is None
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_investigations") == 0


def test_task_claim_and_metadata_result_submission(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(worker, "web-source", "public", "Open Web", "https://publisher.example.com/")
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    result = asyncio.run(incidents.create_from_report(observation_id))
    task_id = worker.db.scalar(
        "SELECT task_id FROM incident_research_tasks WHERE incident_id=? AND channel='open_web'",
        result["incident_id"],
    )
    headers = {"Authorization": f"Bearer {TOKEN}"}
    worker.env.EI_INCIDENT_RESEARCH_TOKEN = TOKEN

    claim = worker.client.post(
        f"/internal/v1/incident-investigations/tasks/{task_id}/claim",
        json={"worker_id": "web-crawler-01"}, headers=headers,
    )
    assert claim.status_code == 200, claim.text

    payload = {
        "worker_id": "web-crawler-01",
        "status": "completed",
        "observations": [{
            "source_id": "web-source",
            "source_reference": "publisher-report-001",
            "source_url": "https://publisher.example.com/incidents/001",
            "title": "Publisher confirms investigation into incident",
            "evidence_type": "official_disclosure",
            "reported_status": "confirmed_by_source",
            "incident_date": "2026-12-15",
            "data_categories": ["contact_information"],
            "confidence": 80,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }],
    }
    submitted = worker.client.post(
        f"/internal/v1/incident-investigations/tasks/{task_id}/results",
        json=payload, headers=headers,
    )
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["observations_inserted"] == 1
    assert submitted.json()["exposure_claims_created"] == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_research_observations") == 1


def test_task_rejects_evidence_from_unapproved_or_unassigned_source(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(worker, "web-source", "public", "Open Web", "https://publisher.example.com/")
    seed_source(worker, "other-source", "public", "Open Web", "https://other.example.com/", ["public_breach_reporting"])
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    result = asyncio.run(incidents.create_from_report(observation_id))
    task_id = worker.db.scalar(
        "SELECT task_id FROM incident_research_tasks WHERE incident_id=? AND channel='open_web'",
        result["incident_id"],
    )
    worker.env.EI_INCIDENT_RESEARCH_TOKEN = TOKEN
    headers = {"Authorization": f"Bearer {TOKEN}"}
    worker.client.post(
        f"/internal/v1/incident-investigations/tasks/{task_id}/claim",
        json={"worker_id": "web-crawler-01"}, headers=headers,
    )
    payload = {"worker_id": "web-crawler-01", "status": "completed", "observations": [{
        "source_id": "other-source", "source_reference": "not-assigned",
        "source_url": "https://other.example.com/story/1", "title": "Unapproved source result",
        "evidence_type": "media_report", "reported_status": "reported",
        "incident_date": None, "data_categories": ["unknown"], "confidence": 20,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }]}
    response = worker.client.post(
        f"/internal/v1/incident-investigations/tasks/{task_id}/results",
        json=payload, headers=headers,
    )
    assert response.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_research_observations") == 0


def test_incident_api_requires_its_own_service_token(worker):
    assert worker.client.get("/internal/v1/incident-investigations").status_code == 503


def test_task_listing_includes_only_currently_approved_minimal_source_descriptors(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(worker, "web-source", "public", "Open Web", "https://publisher.example.com/")
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    result = asyncio.run(incidents.create_from_report(observation_id))
    worker.env.EI_INCIDENT_RESEARCH_TOKEN = TOKEN
    response = worker.client.get(
        "/internal/v1/incident-investigations/tasks?channel=open_web&status=queued",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    task = response.json()["tasks"][0]
    assert task["sources"] == [{
        "source_id": "web-source",
        "source_url": "https://publisher.example.com/",
        "channel_name": "Open Web",
        "source_type": "public",
    }]
    assert "permission_basis" not in task["sources"][0]
    assert "terms_url" not in task["sources"][0]



def test_deep_web_task_listing_passes_only_source_owned_query_profile(worker):
    import incident_investigation_api as incidents
    import json

    observation_id = seed_report(worker)
    seed_source(worker, "deep-query-source", "commercial", "Deep Web",
                "https://forum.example.test/public/search.json")
    worker.db.conn.execute(
        "UPDATE source_registry SET query_profile_json=? WHERE source_id=?",
        (json.dumps({
            "parameter": "q",
            "operator": "AND",
            "terms": ["Australian organisation", "ransomware notice"],
        }), "deep-query-source"),
    )
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    result = asyncio.run(incidents.create_from_report(observation_id))
    worker.env.EI_INCIDENT_RESEARCH_TOKEN = TOKEN
    response = worker.client.get(
        "/internal/v1/incident-investigations/tasks?channel=deep_web&status=queued",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    task = next(item for item in response.json()["tasks"]
                if item["sources"][0]["source_id"] == "deep-query-source")
    assert task["sources"][0]["query_profile"] == {
        "parameter": "q",
        "operator": "AND",
        "terms": ["Australian organisation", "ransomware notice"],
    }


def test_invalid_deep_web_query_profile_fails_closed_at_task_listing(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(worker, "bad-deep-query-source", "commercial", "Deep Web",
                "https://forum.example.test/public/search.json")
    worker.db.conn.execute(
        "UPDATE source_registry SET query_profile_json=? WHERE source_id=?",
        ("not-json", "bad-deep-query-source"),
    )
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    asyncio.run(incidents.create_from_report(observation_id))
    worker.env.EI_INCIDENT_RESEARCH_TOKEN = TOKEN
    response = worker.client.get(
        "/internal/v1/incident-investigations/tasks?channel=deep_web&status=queued",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    assert all(
        source["source_id"] != "bad-deep-query-source"
        for task in response.json()["tasks"] for source in task["sources"]
    )


def test_source_runtime_breaker_opens_after_three_failures_and_allows_one_probe(worker):
    from datetime import datetime, timedelta, timezone
    import incident_source_runtime_controls as controls

    seed_source(worker, "breaker-source", "public", "Open Web", "https://breaker.example.com/")
    now = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
    for index in range(3):
        task_id = f"failure-task-{index}"
        assert asyncio.run(controls.claim_source(worker.db, "breaker-source", task_id, now))
        asyncio.run(controls.record_source_result(worker.db, "breaker-source", task_id, False, now))
    assert worker.db.scalar(
        "SELECT consecutive_failures FROM incident_source_runtime WHERE source_id=?",
        "breaker-source",
    ) == 3
    assert not asyncio.run(controls.claim_source(
        worker.db, "breaker-source", "too-early", now + timedelta(seconds=30)
    ))
    probe_time = now + timedelta(seconds=61)
    assert asyncio.run(controls.claim_source(
        worker.db, "breaker-source", "half-open-winner", probe_time
    ))
    assert not asyncio.run(controls.claim_source(
        worker.db, "breaker-source", "half-open-loser", probe_time
    ))
    asyncio.run(controls.record_source_result(
        worker.db, "breaker-source", "half-open-winner", True, probe_time
    ))
    assert asyncio.run(controls.claim_source(
        worker.db, "breaker-source", "closed-again", probe_time + timedelta(seconds=1)
    ))


def test_incident_task_claim_returns_only_sources_reserved_by_runtime_controls(worker):
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(worker, "available-source", "public", "Open Web", "https://available.example.com/")
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"
    result = asyncio.run(incidents.create_from_report(observation_id))
    task_id = worker.db.scalar(
        "SELECT task_id FROM incident_research_tasks WHERE incident_id=? AND channel='open_web'",
        result["incident_id"],
    )
    worker.env.EI_INCIDENT_RESEARCH_TOKEN = TOKEN
    response = worker.client.post(
        f"/internal/v1/incident-investigations/tasks/{task_id}/claim",
        json={"worker_id": "web-crawler-01"},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["allowed_source_ids"] == ["available-source"]
    stored = worker.db.scalar(
        "SELECT runtime_source_ids_json FROM incident_research_tasks WHERE task_id=?",
        task_id,
    )
    assert __import__("json").loads(stored) == ["available-source"]


def test_source_runtime_budget_counters_are_global_per_source_and_window(worker):
    from datetime import datetime, timezone
    import incident_source_runtime_controls as controls

    seed_source(worker, "budget-source", "public", "Open Web", "https://budget.example.com/")
    original = controls.SOURCE_HOURLY_TASK_LIMIT
    controls.SOURCE_HOURLY_TASK_LIMIT = 1
    try:
        now = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
        assert asyncio.run(controls.claim_source(worker.db, "budget-source", "budget-task-1", now))
        assert not asyncio.run(controls.claim_source(worker.db, "budget-source", "budget-task-2", now))
    finally:
        controls.SOURCE_HOURLY_TASK_LIMIT = original



def test_approved_but_inactive_telegram_source_never_receives_a_task(worker):
    """Synthetic safety check: approval alone must not dispatch Telegram collection."""
    import incident_investigation_api as incidents

    observation_id = seed_report(worker)
    seed_source(
        worker, "telegram-source", "community", "Public Telegram",
        "https://t.me/synthetic_channel",
    )
    worker.db.conn.execute(
        "UPDATE source_registry SET enabled=0 WHERE source_id='telegram-source'"
    )
    worker.env.EI_INCIDENT_RESEARCH_ENABLED = "true"

    result = asyncio.run(incidents.create_from_report(observation_id))

    assert result["status"] == "candidate"
    assert result["tasks_queued"] == 0
    telegram_task = worker.db.conn.execute(
        "SELECT status,error_code,source_ids_json FROM incident_research_tasks WHERE channel='public_telegram'"
    ).fetchone()
    # A skipped row is deliberately retained for auditability; it must not be queued.
    assert telegram_task is not None
    assert telegram_task["status"] == "skipped"
    assert telegram_task["error_code"] == "no_approved_sources"
    assert telegram_task["source_ids_json"] == "[]"
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM incident_research_tasks WHERE channel='public_telegram' AND status='queued'"
    ) == 0
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM exposure_claims"
    ) == 0
