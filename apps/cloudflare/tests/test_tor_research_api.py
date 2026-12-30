from datetime import datetime, timedelta, timezone
from uuid import uuid4


TOKEN = "test-tor-ingest-token-" + ("x" * 40)


def configure_token(worker):
    worker.env.TOR_RESEARCH_INGEST_TOKEN = TOKEN


def seed_approved_target(worker, *, enabled_control=True, kill_switch=False):
    db = worker.db
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).isoformat()
    db.conn.execute(
        """UPDATE research_collector_control SET enabled=?, kill_switch=?
           WHERE control_id='tor-research'""",
        (1 if enabled_control else 0, 1 if kill_switch else 0),
    )
    db.conn.execute(
        """INSERT INTO source_registry
           (source_id, display_name, source_type, description, permission_status,
            enabled, supported_identifier_kinds_json, permitted_purposes_json,
            collection_method, permission_basis, terms_url, retention_policy,
            attribution_template, last_reviewed_at, review_due_at, created_at, updated_at)
           VALUES (?, ?, 'dark_web', ?, 'approved', 1, '[]', '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("owned-onion-fixture", "Owned synthetic onion fixture",
         "User-owned synthetic test service.", "Explicit owner-authorised fixture",
         "Owner-authorised synthetic test service", "https://example.test/terms",
         "Metadata only; no page bodies.", "{display_name} {source_reference}",
         now.isoformat(), due, now.isoformat(), now.isoformat()),
    )
    db.conn.execute(
        """INSERT INTO research_source_targets
           (target_id, source_id, onion_origin, allowed_path_prefixes_json,
            max_pages, max_depth, max_bytes_per_page, min_interval_seconds,
            enabled, authorisation_reference, approved_by, approved_at,
            review_due_at, created_at, updated_at, start_path)
           VALUES (?, ?, ?, ?, 3, 1, 8192, 5, 1, ?, ?, ?, ?, ?, ?, ?)""",
        ("owned-onion-target", "owned-onion-fixture",
         "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion", '["/research"]',
         "owner-authorisation:test-fixture", "local-test-owner",
         now.isoformat(), due, now.isoformat(), now.isoformat(),
         "/research/index.html"),
    )


def test_research_targets_fail_closed_when_kill_switch_is_engaged(worker):
    configure_token(worker)
    seed_approved_target(worker, kill_switch=True)
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 423
    assert response.json()["detail"] == "Tor research collection is disabled"


def test_research_targets_fail_closed_when_service_token_is_not_configured(worker):
    seed_approved_target(worker)
    response = worker.client.get("/internal/v1/research/targets")
    assert response.status_code == 503


def test_research_targets_reject_invalid_service_token(worker):
    configure_token(worker)
    seed_approved_target(worker)
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": "Bearer incorrect-token"},
    )
    assert response.status_code == 401


def test_research_target_is_returned_only_when_approved_and_current(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE research_source_targets SET parser_profile=? WHERE target_id=?",
        ("ransomware_notice_v1", "owned-onion-target"),
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["count"] == 1
    target = body["targets"][0]
    assert target["target_id"] == "owned-onion-target"
    assert target["start_path"] == "/research/index.html"
    assert target["max_pages"] == 3
    assert target["parser_profile"] == "ransomware_notice_v1"
    assert "authorisation_reference" not in target


def test_research_run_persists_only_metadata_and_is_idempotent(worker):
    configure_token(worker)
    seed_approved_target(worker)
    run_id = str(uuid4())
    now = datetime.now(timezone.utc)
    payload = {
        "run_id": run_id,
        "target_id": "owned-onion-target",
        "started_at": now.isoformat(),
        "completed_at": (now + timedelta(seconds=5)).isoformat(),
        "status": "succeeded",
        "pages_requested": 3,
        "pages_accepted": 3,
        "bytes_received": 1620,
        "error_code": None,
        "observations": [
            {
                "source_reference": "ei-synthetic-notice-001",
                "document_fingerprint": "1a9fdb391c44c38f28eedaeee7e8892cf466eee72c4a1d5d8bcea897de6eb03f",
                "incident_type": "breach_notice",
                "incident_date": "2026-12-01",
            },
            {
                "source_reference": "ei-synthetic-advisory-002",
                "document_fingerprint": "c2ac3b12cd42783d2a3e58e59800312cf81952e1bc447785438509f45aa0c088",
                "incident_type": "security_advisory",
                "incident_date": "2026-12-08",
            },
        ],
    }
    headers = {"Authorization": f"Bearer {TOKEN}"}

    too_many_pages = {**payload, "pages_requested": 4}
    rejected_pages = worker.client.post(
        "/internal/v1/research/runs", json=too_many_pages, headers=headers
    )
    assert rejected_pages.status_code == 422

    too_many_bytes = {
        **payload,
        "pages_accepted": 1,
        "bytes_received": 131073,
    }
    rejected_bytes = worker.client.post(
        "/internal/v1/research/runs", json=too_many_bytes, headers=headers
    )
    assert rejected_bytes.status_code == 422

    first = worker.client.post("/internal/v1/research/runs", json=payload, headers=headers)
    assert first.status_code == 200, first.text
    assert first.json()["observations_submitted"] == 2
    second = worker.client.post("/internal/v1/research/runs", json=payload, headers=headers)
    assert second.status_code == 200
    assert second.json()["already_recorded"] is True

    conflicting_replay = {**payload, "bytes_received": payload["bytes_received"] + 1}
    conflict = worker.client.post(
        "/internal/v1/research/runs", json=conflicting_replay, headers=headers
    )
    assert conflict.status_code == 409
    assert worker.db.scalar("SELECT COUNT(*) FROM research_collection_runs") == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM research_observations") == 2
    rows = worker.db.conn.execute(
        "SELECT source_reference, document_fingerprint, incident_type, incident_date "
        "FROM research_observations ORDER BY source_reference"
    ).fetchall()
    assert [row["source_reference"] for row in rows] == [
        "ei-synthetic-advisory-002", "ei-synthetic-notice-001"
    ]
    assert all(len(row["document_fingerprint"]) == 64 for row in rows)
    columns = {row["name"] for row in worker.db.conn.execute(
        "PRAGMA table_info(research_observations)"
    ).fetchall()}
    assert "page_body" not in columns and "raw_html" not in columns


def test_run_rejected_if_global_kill_switch_is_engaged(worker):
    configure_token(worker)
    seed_approved_target(worker, kill_switch=True)
    response = worker.client.post(
        "/internal/v1/research/runs",
        json={
            "run_id": str(uuid4()), "target_id": "owned-onion-target",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "status": "succeeded", "pages_requested": 0, "pages_accepted": 0,
            "bytes_received": 0, "observations": [],
        },
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 423


def test_synthetic_fixture_run_persists_with_global_tor_kill_switch_engaged(worker):
    configure_token(worker)
    payload = {
        "run_id": str(uuid4()), "target_id": "nas-synthetic-fixture",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "completed_at": (datetime.now(timezone.utc) + timedelta(seconds=5)).isoformat(),
        "status": "succeeded", "pages_requested": 1, "pages_accepted": 1,
        "bytes_received": 610, "error_code": None,
        "observations": [{
            "source_reference": "ei-synthetic-notice-001",
            "document_fingerprint": "1a9fdb391c44c38f28eedaeee7e8892cf466eee72c4a1d5d8bcea897de6eb03f",
            "incident_type": "breach_notice", "incident_date": "2026-12-01",
        }],
    }
    headers = {"Authorization": f"Bearer {TOKEN}"}
    first = worker.client.post("/internal/v1/research/fixture-runs", json=payload, headers=headers)
    assert first.status_code == 200, first.text
    assert first.json()["persisted"] is True
    assert first.json()["observations_submitted"] == 1
    replay = worker.client.post("/internal/v1/research/fixture-runs", json=payload, headers=headers)
    assert replay.status_code == 200 and replay.json()["already_recorded"] is True
    assert worker.db.scalar("SELECT COUNT(*) FROM research_collection_runs") == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM research_observations") == 1
    assert worker.db.scalar("SELECT source_id FROM research_observations") == "synthetic-fixtures"
    control = worker.db.conn.execute("SELECT enabled, kill_switch FROM research_collector_control WHERE control_id='tor-research'").fetchone()
    assert tuple(control) == (0, 1)
    target = worker.db.conn.execute("SELECT enabled FROM research_source_targets WHERE target_id='nas-synthetic-fixture'").fetchone()
    assert target["enabled"] == 0


def test_synthetic_fixture_ingest_rejects_any_other_target(worker):
    configure_token(worker)
    payload = {
        "run_id": str(uuid4()), "target_id": "unapproved-target",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "status": "succeeded", "pages_requested": 0, "pages_accepted": 0,
        "bytes_received": 0, "observations": [],
    }
    response = worker.client.post("/internal/v1/research/fixture-runs", json=payload, headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 404


def test_research_targets_exclude_source_without_explicit_permission(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE source_registry SET permission_status='pending_review', enabled=0 WHERE source_id='owned-onion-fixture'"
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json() == {"targets": [], "count": 0}


def test_research_targets_exclude_disabled_source(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE source_registry SET enabled=0 WHERE source_id='owned-onion-fixture'"
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json() == {"targets": [], "count": 0}


def test_research_targets_exclude_expired_source_and_target_approvals(worker):
    configure_token(worker)
    seed_approved_target(worker)
    expired = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    worker.db.conn.execute(
        "UPDATE source_registry SET review_due_at=? WHERE source_id='owned-onion-fixture'",
        (expired,),
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json() == {"targets": [], "count": 0}

    worker.db.conn.execute(
        "UPDATE source_registry SET review_due_at=? WHERE source_id='owned-onion-fixture'",
        ((datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),),
    )
    worker.db.conn.execute(
        "UPDATE research_source_targets SET review_due_at=? WHERE target_id='owned-onion-target'",
        (expired,),
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json() == {"targets": [], "count": 0}


def test_research_targets_exclude_start_path_outside_approved_prefix(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE research_source_targets SET start_path='/outside/index.html' "
        "WHERE target_id='owned-onion-target'"
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json() == {"targets": [], "count": 0}


def test_research_run_rejects_disabled_target_even_with_valid_token(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE research_source_targets SET enabled=0 WHERE target_id='owned-onion-target'"
    )
    now = datetime.now(timezone.utc)
    response = worker.client.post(
        "/internal/v1/research/runs",
        json={
            "run_id": str(uuid4()), "target_id": "owned-onion-target",
            "started_at": now.isoformat(),
            "completed_at": (now + timedelta(seconds=1)).isoformat(),
            "status": "succeeded", "pages_requested": 0, "pages_accepted": 0,
            "bytes_received": 0, "observations": [],
        },
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 404

def test_research_target_returns_source_specific_parser_config(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE research_source_targets SET parser_profile=?, parser_config_json=? WHERE target_id=?",
        ("ransomware_notice_v1", '{"ransomware_terms":["we have exfiltrated"],"breach_terms":[]}', "owned-onion-target"),
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    target = response.json()["targets"][0]
    assert target["parser_config"] == {
        "ransomware_terms": ["we have exfiltrated"],
        "breach_terms": [],
    }


def test_research_target_with_invalid_parser_config_is_excluded(worker):
    configure_token(worker)
    seed_approved_target(worker)
    worker.db.conn.execute(
        "UPDATE research_source_targets SET parser_config_json=? WHERE target_id=?",
        ('{"unknown_terms":["anything"]}', "owned-onion-target"),
    )
    response = worker.client.get(
        "/internal/v1/research/targets",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json() == {"targets": [], "count": 0}

