from datetime import datetime, timedelta, timezone
import hashlib

TOKEN = "source-discovery-test-token-" + ("x" * 40)


def seed_candidate(worker, category="public_disclosure", verification_status="reachable"):
    now = datetime.now(timezone.utc).isoformat()
    run_id = "11111111-1111-4111-8111-111111111111"
    worker.db.conn.execute(
        """INSERT INTO source_discovery_runs
           (run_id,campaign,categories_json,model,status,candidate_count,created_at)
           VALUES (?,?,?,?,?,?,?)""",
        (run_id, "Australian breach disclosures", f'["{category}"]', "test-model", "completed", 1, now),
    )
    candidate_id = hashlib.sha256(f"candidate:{category}".encode()).hexdigest()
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
    assert source["permission_status"] == "pending_review"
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
    due = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
    data = {
        "display_name": "Aussie Breach Watch",
        "channel_name": "Telegram · Aussie Breach Watch",
        "source_url": "https://t.me/AussieBreachWatch",
        "terms_url": "https://telegram.org/tos",
        "permission_basis": "Channel administrator explicitly authorised the bot to read new public posts and process metadata for incident research.",
        "retention_policy": "Metadata only; no message bodies, attachments, credentials or personal data retained.",
        "attribution_template": "{publisher} · {title} · {source_reference}",
        "reviewer_note": "Verified channel ownership, bot access and the permitted metadata-only scope.",
        "review_due_at": due,
        "permission_access": True,
        "permission_collection": True,
        "permission_processing": True,
        "permission_retention": True,
        "terms_reviewed": True,
        "privacy_reviewed": True,
        "provenance_reviewed": True,
        "retention_reviewed": True,
        "security_reviewed": True,
        "jurisdiction_reviewed": True,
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
        "UPDATE source_registry SET permission_status='approved' WHERE source_id=?",
        (source_id,),
    )
    worker.db.conn.execute(
        """UPDATE source_assessments SET decision='approved',reviewer_reference='account:test-admin',
           reviewed_at=? WHERE candidate_id IN (SELECT candidate_id FROM source_candidates WHERE source_url=?)""",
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


def test_telegram_source_rejects_missing_permission_review(worker):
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


def test_telegram_admin_form_has_distinct_terms_url_and_review_checkbox_ids():
    from pathlib import Path

    admin_html = Path(__file__).parents[1] / "public" / "admin.html"
    content = admin_html.read_text(encoding="utf-8")
    assert 'id="tg-terms-url"' in content
    assert 'id="tg-terms-reviewed"' in content
    assert 'id="tg-terms"' not in content
    assert 'terms_url:v("terms-url")' in content
    assert 'terms_reviewed:c("terms-reviewed")' in content
