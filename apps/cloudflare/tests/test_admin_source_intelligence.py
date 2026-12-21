from datetime import datetime, timedelta, timezone


def login(worker):
    challenge = worker.client.post(
        "/v1/auth/login-challenges", json={"email": "admin@example.test"}
    ).json()
    response = worker.client.post(
        f"/v1/auth/login-challenges/{challenge['challenge_id']}/verify",
        json={"code": challenge["development_code"]},
    )
    assert response.status_code == 200
    return response.json()["account_id"]


def test_admin_source_intelligence_requires_authenticated_allowlisted_account(worker):
    assert worker.client.get("/v1/admin/source-intelligence").status_code == 401
    account_id = login(worker)
    worker.env.EI_ADMIN_ACCOUNT_IDS = "another-account"
    assert worker.client.get("/v1/admin/source-intelligence").status_code == 403
    worker.env.EI_ADMIN_ACCOUNT_IDS = account_id
    response = worker.client.get("/v1/admin/source-intelligence")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["account_id"] == account_id
    assert set(body["counts"]) == {
        "pending_candidates", "approved_sources", "active_sources", "pending_reports"
    }


def test_admin_mutations_require_same_origin_and_admin_session(worker):
    account_id = login(worker)
    worker.env.EI_ADMIN_ACCOUNT_IDS = account_id
    response = worker.client.post(
        "/v1/admin/discovery/runs",
        json={
            "campaign": "Public breach disclosures",
            "categories": ["public_disclosure"],
            "max_candidates": 2,
        },
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert worker.db.scalar("SELECT COUNT(*) FROM source_discovery_runs") == 0


def test_admin_allowlist_is_not_taken_from_browser_input(worker):
    account_id = login(worker)
    worker.env.EI_ADMIN_ACCOUNT_IDS = ""
    response = worker.client.get(
        "/v1/admin/source-intelligence",
        headers={"X-Admin-Account": account_id},
    )
    assert response.status_code == 403


def test_source_assessment_schema_accepts_explicit_channel_name(worker):
    from source_governance_api import SourceAssessment

    due = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    payload = SourceAssessment(
        reviewer_id="test-admin",
        channel_name="Ransomware victim announcements",
        reviewer_note="Public metadata feed with documented permission scope.",
        decision="deferred",
        feed_url="https://example.org/feed.xml",
        terms_url="https://example.org/terms",
        permission_basis="Permission has not yet been confirmed; assessment is deferred.",
        retention_policy="No collection until written permission is verified.",
        attribution_template="{publisher} · {title}",
        review_due_at=due,
        permission_access=False,
        permission_collection=False,
        permission_processing=False,
        permission_retention=False,
        terms_reviewed=False,
        privacy_reviewed=False,
        provenance_reviewed=False,
        retention_reviewed=False,
        security_reviewed=False,
        jurisdiction_reviewed=False,
    )
    assert payload.channel_name == "Ransomware victim announcements"

def test_ai_source_assessment_admin_actions_require_admin_and_same_origin(worker):
    path = "/v1/admin/incident-research-sources/telegram-aussiebreachwatch/ai-assessment"
    assert worker.client.post(path, json={}).status_code == 401
    account_id = login(worker)
    worker.env.EI_ADMIN_ACCOUNT_IDS = account_id
    response = worker.client.post(
        path, json={}, headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_source_ai_assessments") == 0



def test_admin_source_intelligence_exposes_public_feed_poll_operations(worker):
    account_id = login(worker)
    worker.env.EI_ADMIN_ACCOUNT_IDS = account_id
    now = datetime.now(timezone.utc).isoformat()
    due = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_registry
           (source_id,display_name,source_type,operator_name,description,permission_status,
            enabled,supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,source_url,retention_policy,attribution_template,
            last_reviewed_at,review_due_at,created_at,updated_at)
           VALUES (?,?,?,?,?,'approved',1,'[]','[\"public_breach_reporting\"]',?,?,?,?,?,?,?,?,?,?)""",
        ("public-feed-test","Example Publisher","public","Example operator","Metadata feed",
         "RSS/Atom metadata-only","Publisher terms permit metadata polling.",
         "https://example.org/terms","https://example.org/feed.xml",
         "Metadata only; 90 days.","{publisher} · {title}",now,due,now,now),
    )
    worker.db.conn.execute(
        """INSERT INTO public_breach_report_poll_state
           (source_id,poll_interval_minutes,next_poll_at,last_attempt_at,last_success_at,
            consecutive_failures,last_status,updated_at)
           VALUES (?,?,?,?,?,0,'success',?)""",
        ("public-feed-test",360,due,now,now,now),
    )
    response = worker.client.get("/v1/admin/source-intelligence")
    assert response.status_code == 200, response.text
    source = next(x for x in response.json()["sources"] if x["source_id"] == "public-feed-test")
    assert source["poll_interval_minutes"] == 360
    assert source["next_poll_at"] == due
    assert source["last_success_at"] == now
    assert source["last_status"] == "success"
    assert source["consecutive_failures"] == 0
