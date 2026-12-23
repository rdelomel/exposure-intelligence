from datetime import datetime, timedelta, timezone
import hashlib

TOKEN = "source-discovery-test-token-" + ("x" * 40)


def seed_candidate(worker, category="public_disclosure", verification_status="reachable"):
    now = datetime.now(timezone.utc).isoformat()
    run_id = f"test-run-{hashlib.sha256((category + now).encode()).hexdigest()[:32]}"
    worker.db.conn.execute(
        """INSERT INTO source_discovery_runs
           (run_id,campaign,categories_json,model,status,candidate_count,created_at)
           VALUES (?,?,?,?,?,?,?)""",
        (run_id, "Australian breach disclosures", f'["{category}"]', "test-model", "completed", 1, now),
    )
    candidate_id = hashlib.sha256(f"candidate:{category}:{run_id}".encode()).hexdigest()
    worker.db.conn.execute(
        """INSERT INTO source_discovery_candidates
           (candidate_id,run_id,display_name,source_category,source_url,operator_name,summary,
            relevance_score,credibility_score,access_risk,permission_signal,evidence_json,
            ai_reasoning,created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (candidate_id, run_id, "Example breach disclosure feed", category,
         "https://publisher.example.com/security", "Example Publisher",
         "Public incident disclosures and data breach reporting.", 90, 85, "low",
         "unclear", "[]", "Candidate metadata only; rights require independent review.", now),
    )
    worker.db.conn.execute(
        "UPDATE source_discovery_candidates SET verification_status=?,verification_checked_at=? WHERE candidate_id=?",
        (verification_status, now if verification_status == "reachable" else None, candidate_id),
    )
    return candidate_id


def headers(worker):
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = TOKEN
    return {"Authorization": f"Bearer {TOKEN}"}


def assessment(**overrides):
    due = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
    data = {
        "reviewer_id": "analyst-1",
        "channel_name": "Example Publisher · Breach disclosures",
        "reviewer_note": "Reviewed publisher terms and metadata collection scope.",
        "decision": "approved",
        "feed_url": "https://publisher.example.com/rss/breaches.xml",
        "terms_url": "https://publisher.example.com/terms",
        "permission_basis": "Publisher terms explicitly permit retrieval and storage of RSS metadata for this purpose.",
        "retention_policy": "Metadata retained for 24 months; no article bodies or raw datasets.",
        "attribution_template": "{publisher} — {title}",
        "review_due_at": due,
        "permission_access": True,
        "permission_collection": True,
        "permission_processing": True,
        "permission_retention": True,
        "permission_display": False,
        "terms_reviewed": True,
        "privacy_reviewed": True,
        "provenance_reviewed": True,
        "retention_reviewed": True,
        "security_reviewed": True,
        "jurisdiction_reviewed": True,
        "display_conditions": "",
    }
    data.update(overrides)
    return data


def test_source_assessment_approves_but_does_not_activate_candidate(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["decision"] == "approved"
    assert result["enabled"] is False
    source = worker.db.conn.execute(
        "SELECT * FROM source_registry WHERE source_id=?", (result["source_id"],)
    ).fetchone()
    assert source["permission_status"] == "approved"
    assert source["channel_name"] == "Example Publisher · Breach disclosures"
    assert worker.db.scalar("SELECT channel_name FROM source_discovery_candidates WHERE candidate_id=?", candidate_id) == "Example Publisher · Breach disclosures"
    assert source["enabled"] == 0
    assert source["supported_identifier_kinds_json"] == "[]"
    assert source["permitted_purposes_json"] == '["public_breach_reporting"]'
    assert worker.db.scalar("SELECT COUNT(*) FROM source_assessments") == 1


def test_activation_is_separate_and_audited(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    approved = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    source_id = approved.json()["source_id"]
    activated = worker.client.post(
        f"/internal/v1/source-governance/sources/{source_id}/activate",
        json={"reviewer_id": "operator-1", "reviewer_note": "Feed scope and collection endpoint verified."},
        headers=auth,
    )
    assert activated.status_code == 200, activated.text
    assert activated.json()["enabled"] is True
    assert worker.db.scalar("SELECT enabled FROM source_registry WHERE source_id=?", source_id) == 1
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM source_review_events WHERE source_id=? AND decision='metadata_updated'",
        source_id,
    ) == 1
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM public_breach_report_poll_state WHERE source_id=?", source_id
    ) == 1
    assert worker.client.post(
        f"/internal/v1/source-governance/sources/{source_id}/activate",
        json={"reviewer_id": "operator-1", "reviewer_note": "Attempt second activation."},
        headers=auth,
    ).status_code == 409


def test_approval_fails_closed_without_permission_and_review_evidence(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    payload = assessment(permission_collection=False)
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=payload, headers=auth,
    )
    assert response.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2
    assert worker.db.scalar("SELECT COUNT(*) FROM source_assessments") == 0
    assert worker.db.scalar(
        "SELECT review_status FROM source_discovery_candidates WHERE candidate_id=?", candidate_id
    ) == "pending"


def test_non_breach_source_categories_cannot_enter_public_report_approval(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker, "ransomware_dls")
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    assert response.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2


def test_approved_source_cannot_be_activated_after_review_expiry(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    source_id = response.json()["source_id"]
    worker.db.conn.execute(
        "UPDATE source_registry SET review_due_at=? WHERE source_id=?",
        ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), source_id),
    )
    activated = worker.client.post(
        f"/internal/v1/source-governance/sources/{source_id}/activate",
        json={"reviewer_id": "operator-1", "reviewer_note": "Attempt expired source activation."},
        headers=auth,
    )
    assert activated.status_code == 423



def test_candidate_must_be_verified_before_source_assessment(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker, verification_status="not_checked")
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    assert response.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2



def test_stale_reachability_verification_must_be_refreshed(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    stale = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    worker.db.conn.execute(
        "UPDATE source_discovery_candidates SET verification_checked_at=? WHERE candidate_id=?",
        (stale, candidate_id),
    )
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    assert response.status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2


def test_incident_research_purpose_is_explicitly_recorded(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(permitted_purposes=["public_breach_reporting", "incident_research"]),
        headers=auth,
    )
    assert response.status_code == 200, response.text
    source_id = response.json()["source_id"]
    purposes = worker.db.scalar(
        "SELECT permitted_purposes_json FROM source_registry WHERE source_id=?", source_id
    )
    assert purposes == '["incident_research", "public_breach_reporting"]'
    assert worker.db.scalar("SELECT permitted_purposes_json FROM source_assessments") == purposes
    assert worker.db.scalar(
        "SELECT proposed_purposes_json FROM source_candidates WHERE candidate_id=?",
        response.json()["source_candidate_id"],
    ) == purposes


def telegram_registration(**overrides):
    data = {
        "display_name": "Aussie Breach Watch",
        "channel_name": "Telegram · Aussie Breach Watch",
        "source_url": "https://t.me/AussieBreachWatch",
        "terms_url": "https://telegram.org/tos",
        "review_due_at": (datetime.now(timezone.utc) + timedelta(days=90)).isoformat(),
    }
    data.update(overrides)
    return data

def test_telegram_incident_research_source_is_registered_pending_review_and_disabled(worker):
    auth = headers(worker)
    response = worker.client.post(
        "/internal/v1/source-governance/incident-research-sources",
        json=telegram_registration(), headers=auth,
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["source_id"] == "telegram-aussiebreachwatch"
    assert result["channel"] == "public_telegram"
    assert result["enabled"] is False
    source = worker.db.conn.execute(
        "SELECT * FROM source_registry WHERE source_id=?", (result["source_id"],)
    ).fetchone()
    assert source["source_type"] == "community"
    assert source["permission_status"] == "pending_review"
    assert "no collection permission is asserted" in source["permission_basis"]
    assert source["enabled"] == 0
    assert source["permitted_purposes_json"] == '["incident_research"]'
    assert source["attribution_template"] == "{publisher} · {title} · {source_reference}"
    assert worker.db.scalar("SELECT COUNT(*) FROM source_assessments") == 1


def _approve_ai_assessment_fixture(worker, source_id):
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO incident_source_ai_assessments
           (assessment_id,source_id,generated_at,model,assessment_status,recommendation,
            risk_level,summary,findings_json,proposed_scope_json,excluded_data_json,
            unknowns_json,citations_json,reviewed_by,reviewed_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        ("ai-assessment-fixture-" + source_id, source_id, now, "test-model", "approved",
         "approve", "low", "Human-approved fixture assessment for activation regression testing.",
         "[]", "[]", "[]", "[]", "[]", "account:test-admin", now),
    )
    worker.db.conn.execute(
        "UPDATE source_registry SET permission_status='approved',last_reviewed_at=? WHERE source_id=?",
        (now, source_id),
    )
    worker.db.conn.execute(
        """UPDATE source_assessments SET decision='approved',reviewer_reference='account:test-admin',
           reviewed_at=?,permission_access=1,permission_collection=1,permission_processing=1,
           permission_retention=1,terms_reviewed=1,privacy_reviewed=1,provenance_reviewed=1,
           retention_reviewed=1,security_reviewed=1,jurisdiction_reviewed=1
           WHERE candidate_id IN (SELECT candidate_id FROM source_candidates WHERE source_url=?)""",
        (now, "https://t.me/AussieBreachWatch"),
    )


def test_telegram_source_activation_is_separate_and_audited(worker):
    auth = headers(worker)
    response = worker.client.post(
        "/internal/v1/source-governance/incident-research-sources",
        json=telegram_registration(), headers=auth,
    )
    source_id = response.json()["source_id"]
    _approve_ai_assessment_fixture(worker, source_id)
    activated = worker.client.post(
        f"/internal/v1/source-governance/incident-research-sources/{source_id}/activate",
        json={"reviewer_id": "operator-1", "reviewer_note": "Bot admin and channel scope confirmed; begin new-post metadata monitoring."},
        headers=auth,
    )
    assert activated.status_code == 200, activated.text
    assert activated.json()["enabled"] is True
    assert worker.db.scalar("SELECT enabled FROM source_registry WHERE source_id=?", source_id) == 1
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM source_review_events WHERE source_id=? AND decision='metadata_updated'",
        source_id,
    ) == 2


def test_telegram_registration_rejects_legacy_manual_permission_fields(worker):
    auth = headers(worker)
    response = worker.client.post(
        "/internal/v1/source-governance/incident-research-sources",
        json=telegram_registration(permission_collection=False), headers=auth,
    )
    assert response.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2


def test_telegram_source_rejects_non_channel_or_non_telegram_urls(worker):
    auth = headers(worker)
    response = worker.client.post(
        "/internal/v1/source-governance/incident-research-sources",
        json=telegram_registration(source_url="https://example.com/channel"), headers=auth,
    )
    assert response.status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2


def test_telegram_admin_form_is_minimal_ai_assessment_intake():
    from pathlib import Path

    admin_html = Path(__file__).parents[1] / "public" / "admin.html"
    content = admin_html.read_text(encoding="utf-8")
    assert 'id="tg-terms-url"' in content
    assert 'id="tg-terms"' not in content
    assert 'id="tg-basis"' not in content
    assert 'id="tg-terms-reviewed"' not in content
    assert 'terms_url:v("terms-url")' in content
    assert 'Register for AI assessment' in content


def test_publisher_independence_review_can_be_revoked(worker):
    import asyncio
    from source_governance_api import SourceIndependenceReview, review_source_independence

    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    approved = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/assess",
        json=assessment(), headers=auth,
    )
    assert approved.status_code == 200, approved.text
    source_id = approved.json()["source_id"]

    first = asyncio.run(review_source_independence(
        source_id,
        SourceIndependenceReview(independence_group="publisher-network-a", reviewed=True),
        reviewer_id="account:test-admin",
    ))
    assert first["reviewed"] is True
    assert worker.db.scalar(
        "SELECT independence_reviewed_at FROM source_registry WHERE source_id=?", source_id
    )

    revoked = asyncio.run(review_source_independence(
        source_id,
        SourceIndependenceReview(independence_group="publisher-network-a", reviewed=False),
        reviewer_id="account:test-admin",
    ))
    assert revoked["reviewed"] is False
    row = worker.db.conn.execute(
        "SELECT independence_group,independence_reviewed_at,independence_reviewed_by "
        "FROM source_registry WHERE source_id=?", (source_id,)
    ).fetchone()
    assert row["independence_group"] == "publisher-network-a"
    assert row["independence_reviewed_at"] is None
    assert row["independence_reviewed_by"] is None



def test_ai_candidate_assessment_returns_draft_without_recording_or_approving(worker, monkeypatch):
    import asyncio
    import json
    import source_governance_api

    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    worker.env.OPENROUTER_API_KEY = "test-openrouter-key-long-enough"

    draft = {
        "channel_name": "Example breach disclosure feed",
        "feed_url": "https://publisher.example.com/security",
        "terms_url": "https://publisher.example.com/terms",
        "permission_basis": "The public page is reachable, but explicit permission for automated collection, processing and retention was not established. Public accessibility is not permission.",
        "retention_policy": "Metadata only; no article bodies, credentials, raw leaked records or sensitive personal data. Confirm a documented retention period before collection.",
        "attribution_template": "{publisher} · {title} · {report_url}",
        "display_conditions": "Public display permission is unconfirmed; do not display source content.",
        "permitted_purposes": ["public_breach_reporting"],
        "recommended_decision": "deferred",
        "recommendation_rationale": "Defer because the source's permission scope is not established.",
        "analyst_rationale": "The candidate appears relevant to public breach reporting, but reachability does not establish ownership or permission. Terms and collection scope require human verification.",
        "evidence": [{
            "title": "Publisher terms", "url": "https://publisher.example.com/terms",
            "finding": "Terms page identified; exact permission scope requires human review.",
            "permission_relevance": "Potentially relevant terms reference; not proof of permission.",
        }],
    }
    class FakeResponse:
        status = 200
        def __init__(self, payload):
            self.payload = payload
        async def json(self):
            return self.payload

    calls = []
    async def fake_fetch(url, **kwargs):
        calls.append((url, json.loads(kwargs["body"])))
        if url.endswith("/responses"):
            return FakeResponse({
                "status": "completed",
                "output": [
                    {"type": "openrouter:web_search", "status": "completed"},
                    {"type": "message", "status": "completed",
                     "content": [{"type": "output_text", "text": "Public research notes with terms reference."}]},
                ],
            })
        return FakeResponse({
            "model": "openai/gpt-4o-mini",
            "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(draft)}}],
            "usage": {"total_tokens": 100},
        })

    monkeypatch.setattr(source_governance_api, "fetch", fake_fetch)
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/ai-assessment",
        json={}, headers=auth,
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["recommended_decision"] == "deferred"
    assert result["permission_checkboxes_preselected"] is False
    assert result["human_review_required"] is True
    assert result["evidence"][0]["url"] == "https://publisher.example.com/terms"
    assert len(calls) == 2
    research_prompt = calls[0][1]["input"]
    assessment_prompt = calls[1][1]["messages"][1]["content"]
    assert "statutory publication duty is not a licence" in research_prompt
    assert "does not, by itself, grant third parties permission" in assessment_prompt
    assert "access, collection, processing, retention and display" in assessment_prompt
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2
    assert worker.db.scalar("SELECT COUNT(*) FROM source_assessments") == 0
    assert worker.db.scalar(
        "SELECT review_status FROM source_discovery_candidates WHERE candidate_id=?", candidate_id
    ) == "pending"
    saved = worker.db.conn.execute(
        "SELECT status,draft_json,token_count FROM source_discovery_candidate_assessments WHERE candidate_id=?",
        (candidate_id,),
    ).fetchone()
    assert saved is not None
    assert saved["status"] == "completed"
    assert '"human_review_required":true' in saved["draft_json"]
    assert saved["token_count"] == 100
    loaded = worker.client.get(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/ai-assessment",
        headers=auth,
    )
    assert loaded.status_code == 200
    assert loaded.json()["status"] == "completed"
    assert loaded.json()["draft"]["recommended_decision"] == "deferred"


def test_ai_candidate_assessment_rejects_unreachable_candidate_before_provider_call(worker, monkeypatch):
    import source_governance_api

    auth = headers(worker)
    candidate_id = seed_candidate(worker, verification_status="not_checked")
    called = False

    async def fake_fetch(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("provider must not be called")

    monkeypatch.setattr(source_governance_api, "fetch", fake_fetch)
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/ai-assessment",
        json={}, headers=auth,
    )
    assert response.status_code == 423
    assert called is False



def test_every_discovery_source_family_has_a_specialised_ai_profile():
    from source_governance_api import AI_ASSESSMENT_CATEGORIES, REPORT_CATEGORIES, SOURCE_ASSESSMENT_PROFILES

    expected = {
        "public_disclosure", "research_blog", "licensed_feed", "public_telegram",
        "ransomware_dls", "breach_forum", "initial_access_reporting",
        "stealer_aggregate", "other",
    }
    assert AI_ASSESSMENT_CATEGORIES == expected
    assert set(SOURCE_ASSESSMENT_PROFILES) == expected
    # AI research eligibility must not broaden the public breach-report approval route.
    assert REPORT_CATEGORIES == {"public_disclosure", "research_blog", "licensed_feed"}
    assert "Do not visit onion services" in SOURCE_ASSESSMENT_PROFILES["ransomware_dls"]
    assert "Do not access marketplaces" in SOURCE_ASSESSMENT_PROFILES["initial_access_reporting"]
    assert "credentials" in SOURCE_ASSESSMENT_PROFILES["stealer_aggregate"]
    assert "Do not join private groups" in SOURCE_ASSESSMENT_PROFILES["public_telegram"]


def test_failed_ai_assessment_can_be_requeued_without_approving_or_activating(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_discovery_candidate_assessments
           (candidate_id,status,error_code,attempts,created_at,updated_at)
           VALUES (?,'failed','provider_error',2,?,?)""",
        (candidate_id, now, now),
    )
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/ai-assessment/retry",
        headers=auth,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "queued"
    row = worker.db.conn.execute(
        "SELECT status,error_code,attempts,completed_at FROM source_discovery_candidate_assessments WHERE candidate_id=?",
        (candidate_id,),
    ).fetchone()
    assert row["status"] == "queued"
    assert row["error_code"] is None
    assert row["attempts"] == 2
    assert row["completed_at"] is None
    assert worker.db.scalar("SELECT COUNT(*) FROM source_assessments") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM source_registry") == 2


def test_assessment_retry_rejects_non_failed_candidate_job(worker):
    auth = headers(worker)
    candidate_id = seed_candidate(worker)
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_discovery_candidate_assessments
           (candidate_id,status,attempts,created_at,updated_at)
           VALUES (?,'completed',1,?,?)""",
        (candidate_id, now, now),
    )
    response = worker.client.post(
        f"/internal/v1/source-governance/discovery-candidates/{candidate_id}/ai-assessment/retry",
        headers=auth,
    )
    assert response.status_code == 409


def test_assessment_worker_recovers_stale_running_job_as_retryable_failure(worker):
    import asyncio
    from source_governance_api import run_due_discovery_candidate_assessments

    auth = headers(worker)
    worker.env.OPENROUTER_API_KEY = "test-openrouter-key-long-enough"
    candidate_id = seed_candidate(worker)
    stale = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_discovery_candidate_assessments
           (candidate_id,status,attempts,created_at,updated_at)
           VALUES (?,'running',1,?,?)""",
        (candidate_id, stale, stale),
    )
    result = asyncio.run(run_due_discovery_candidate_assessments())
    row = worker.db.conn.execute(
        "SELECT status,error_code FROM source_discovery_candidate_assessments WHERE candidate_id=?",
        (candidate_id,),
    ).fetchone()
    assert result["processed"] == 0
    assert row["status"] == "failed"
    assert row["error_code"] == "stale_worker_timeout"


def test_assessment_worker_stops_before_exceeding_daily_token_budget(worker, monkeypatch):
    import asyncio
    import source_governance_api

    headers(worker)
    worker.env.OPENROUTER_API_KEY = "test-openrouter-key-long-enough"
    completed_id = seed_candidate(worker, category="research_blog")
    candidate_id = seed_candidate(worker)
    now = datetime.now(timezone.utc).isoformat()
    worker.db.conn.execute(
        """INSERT INTO source_discovery_candidate_assessments
           (candidate_id,status,token_count,attempts,created_at,updated_at,completed_at)
           VALUES (?,'completed',22000,1,?,?,?)""",
        (completed_id, now, now, now),
    )
    worker.db.conn.execute(
        """INSERT INTO source_discovery_candidate_assessments
           (candidate_id,status,attempts,created_at,updated_at)
           VALUES (?,'queued',0,?,?)""",
        (candidate_id, now, now),
    )
    called = False

    async def no_provider(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("provider must not be called above the daily budget")

    monkeypatch.setattr(source_governance_api, "fetch", no_provider)
    result = asyncio.run(source_governance_api.run_due_discovery_candidate_assessments())
    assert result["processed"] == 0
    assert result["status"] == "daily_token_budget_exhausted"
    assert called is False
    assert worker.db.scalar(
        "SELECT status FROM source_discovery_candidate_assessments WHERE candidate_id=?", candidate_id
    ) == "queued"
