import asyncio
from datetime import datetime, timedelta, timezone
import json

import pytest
from fastapi import HTTPException

TOKEN = "source-discovery-test-token-" + ("x" * 40)


def telegram_registration():
    return {
        "display_name": "Aussie Breach Watch",
        "channel_name": "Telegram · Aussie Breach Watch",
        "source_url": "https://t.me/AussieBreachWatch",
        "terms_url": "https://telegram.org/tos",
        "review_due_at": (datetime.now(timezone.utc) + timedelta(days=90)).isoformat(),
    }


def _register_telegram(worker):
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = TOKEN
    response = worker.client.post(
        "/internal/v1/source-governance/incident-research-sources",
        json=telegram_registration(),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 200, response.text
    return response.json()["source_id"]


def _seed_assessment(worker, source_id, status="pending"):
    now = datetime.now(timezone.utc).isoformat()
    assessment_id = "ai-review-" + source_id
    worker.db.conn.execute(
        """INSERT INTO incident_source_ai_assessments
           (assessment_id,source_id,generated_at,model,assessment_status,recommendation,
            risk_level,summary,findings_json,proposed_scope_json,excluded_data_json,
            unknowns_json,citations_json)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (assessment_id, source_id, now, "test-model", status, "needs_information",
         "unknown", "Assessment fixture with unresolved permission questions.",
         "[]", "[]", "[]", '["Owner permission not independently established."]', "[]"),
    )
    return assessment_id


def _valid_assessment(citation_url):
    return {
        "summary": "Public evidence identifies the service, but does not establish collection permission.",
        "recommendation": "needs_information",
        "risk_level": "unknown",
        "findings": [{
            "topic": "platform_terms",
            "status": "verified",
            "finding": "The linked platform terms are published by the platform operator.",
            "evidence_urls": [citation_url],
            "caveat": "The terms do not grant this service permission to collect channel content.",
        }],
        "proposed_scope": ["New-post metadata only after explicit authorisation."],
        "excluded_data": ["Message bodies", "Attachments", "Member lists"],
        "unknowns": ["Whether the channel owner authorised this exact collection purpose."],
    }


def test_ai_assessment_accepts_only_provider_search_citations(worker):
    from incident_source_assessment import validate_assessment
    url = "https://telegram.org/tos"
    result = validate_assessment(json.dumps(_valid_assessment(url)), {url})
    assert result["recommendation"] == "needs_information"
    assert result["findings"][0]["status"] == "verified"


def test_ai_assessment_downgrades_unmatched_evidence_urls_without_persisting_them(worker):
    from incident_source_assessment import validate_assessment

    assessment = _valid_assessment("https://example.com/fabricated")
    assessment["findings"][0]["evidence_urls"].append("https://telegram.org/tos")
    result = validate_assessment(json.dumps(assessment), {"https://telegram.org/tos"})

    finding = result["findings"][0]
    assert finding["status"] == "unknown"
    assert finding["evidence_urls"] == ["https://telegram.org/tos"]
    assert "could not be matched" in finding["caveat"]
    assert "example.com" not in json.dumps(result)


def test_ai_assessment_rejects_persisted_personal_identifiers(worker):
    from incident_source_assessment import validate_assessment
    assessment = _valid_assessment("https://telegram.org/tos")
    assessment["summary"] = "The source owner contact is owner@example.com and collection permission is unclear."
    with pytest.raises(ValueError, match="personal identifier"):
        validate_assessment(json.dumps(assessment), {"https://telegram.org/tos"})


def test_ai_generation_uses_public_search_and_persists_bounded_dossier(worker, monkeypatch):
    import incident_source_assessment as module

    source_id = _register_telegram(worker)
    worker.env.OPENROUTER_API_KEY = "test-openrouter-api-key-" + ("x" * 40)
    citation_url = "https://telegram.org/tos"
    research_payload = {
        "status": "completed",
        "output": [
            {"type": "openrouter:web_search", "status": "completed"},
            {"type": "message", "status": "completed", "content": [{
                "type": "output_text",
                "text": "Public research notes about Telegram terms and the channel identity.",
                "annotations": [{"type": "url_citation", "url": citation_url, "title": "Telegram Terms"}],
            }]},
        ],
    }
    assessment_payload = {
        "model": "openai/gpt-4o-mini",
        "choices": [{
            "finish_reason": "stop",
            "message": {"content": json.dumps(_valid_assessment(citation_url))},
        }],
    }

    class FakeResponse:
        status = 200

        def __init__(self, payload):
            self.payload = payload

        async def json(self):
            return self.payload

    payloads = [research_payload, assessment_payload]
    requested = []

    async def fake_fetch(url, **kwargs):
        requested.append(url)
        return FakeResponse(payloads.pop(0))

    monkeypatch.setattr(module, "fetch", fake_fetch)
    result = asyncio.run(module.generate_assessment(source_id))

    assert len(requested) == 2
    assert result["assessment_status"] == "pending"
    assert len(result["findings"]) == 12
    assert result["citations"][0]["url"] == citation_url
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM incident_source_ai_assessments WHERE source_id=?",
        source_id,
    ) == 1
    assert worker.db.scalar(
        "SELECT permission_status FROM source_registry WHERE source_id=?",
        source_id,
    ) == "pending_review"
    assert worker.db.scalar(
        "SELECT enabled FROM source_registry WHERE source_id=?",
        source_id,
    ) == 0



def test_ai_generation_reports_safe_validation_phase_without_provider_content(worker, monkeypatch):
    import incident_source_assessment as module

    source_id = _register_telegram(worker)
    worker.env.OPENROUTER_API_KEY = "test-openrouter-api-key-" + ("x" * 40)
    research_payload = {
        "status": "completed",
        "output": [
            {"type": "openrouter:web_search", "status": "completed"},
            {"type": "message", "status": "completed", "content": [{
                "type": "output_text",
                "text": "Public research notes about Telegram terms and the channel identity.",
                "annotations": [{"type": "url_citation", "url": "https://telegram.org/tos", "title": "Telegram Terms"}],
            }]},
        ],
    }
    assessment_payload = {
        "model": "openai/gpt-4o-mini",
        "choices": [{"finish_reason": "stop", "message": {"content": "not-json"}}],
    }

    class FakeResponse:
        status = 200

        def __init__(self, payload):
            self.payload = payload

        async def json(self):
            return self.payload

    payloads = [research_payload, assessment_payload]

    async def fake_fetch(url, **kwargs):
        return FakeResponse(payloads.pop(0))

    monkeypatch.setattr(module, "fetch", fake_fetch)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(module.generate_assessment(source_id))

    assert exc.value.status_code == 502
    assert "assessment_response_validation" in exc.value.detail
    assert "AI assessment was not valid JSON" in exc.value.detail
    assert "not-json" not in exc.value.detail
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM incident_source_ai_assessments WHERE source_id=?",
        source_id,
    ) == 0


def test_human_approval_records_decision_without_activation(worker):
    from incident_source_assessment import decide_assessment
    source_id = _register_telegram(worker)
    assessment_id = _seed_assessment(worker, source_id)
    result = asyncio.run(decide_assessment(
        source_id, {"decision": "approved"}, "account:test-admin",
    ))
    assert result["assessment_id"] == assessment_id
    assert result["enabled"] is False
    assert worker.db.scalar("SELECT enabled FROM source_registry WHERE source_id=?", source_id) == 0
    assert worker.db.scalar("SELECT permission_status FROM source_registry WHERE source_id=?", source_id) == "approved"
    assert "Administrator attestation" in worker.db.scalar("SELECT permission_basis FROM source_registry WHERE source_id=?", source_id)
    assert worker.db.scalar("SELECT permission_collection FROM source_assessments") == 1
    assert worker.db.scalar(
        "SELECT assessment_status FROM incident_source_ai_assessments WHERE assessment_id=?",
        assessment_id,
    ) == "approved"


def test_human_rejection_disables_source_and_records_rejection(worker):
    from incident_source_assessment import decide_assessment
    source_id = _register_telegram(worker)
    assessment_id = _seed_assessment(worker, source_id)
    result = asyncio.run(decide_assessment(
        source_id, {"decision": "rejected"}, "account:test-admin",
    ))
    assert result["enabled"] is False
    assert worker.db.scalar("SELECT enabled FROM source_registry WHERE source_id=?", source_id) == 0
    assert worker.db.scalar("SELECT permission_status FROM source_registry WHERE source_id=?", source_id) == "rejected"
    assert worker.db.scalar(
        "SELECT assessment_status FROM incident_source_ai_assessments WHERE assessment_id=?",
        assessment_id,
    ) == "rejected"


def test_ai_assessment_decision_is_single_use(worker):
    from incident_source_assessment import decide_assessment
    source_id = _register_telegram(worker)
    _seed_assessment(worker, source_id)
    asyncio.run(decide_assessment(
        source_id, {"decision": "approved"}, "account:test-admin",
    ))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decide_assessment(
            source_id, {"decision": "rejected"}, "account:test-admin",
        ))
    assert exc.value.status_code == 409


def test_ai_decision_requires_a_pending_assessment(worker):
    from incident_source_assessment import decide_assessment
    source_id = _register_telegram(worker)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decide_assessment(
            source_id, {"decision": "approved"}, "account:test-admin",
        ))
    assert exc.value.status_code == 404


def test_ai_decision_requires_admin_reviewer_identity(worker):
    from incident_source_assessment import decide_assessment
    source_id = _register_telegram(worker)
    _seed_assessment(worker, source_id)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decide_assessment(
            source_id, {"decision": "approved"}, "operator",
        ))
    assert exc.value.status_code == 403


def test_incident_research_activation_requires_explicit_ai_approval(worker):
    source_id = _register_telegram(worker)
    response = worker.client.post(
        f"/internal/v1/source-governance/incident-research-sources/{source_id}/activate",
        json={"reviewer_id": "operator-1", "reviewer_note": "Begin collection after review."},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 423
    assert worker.db.scalar("SELECT enabled FROM source_registry WHERE source_id=?", source_id) == 0


def test_admin_renders_ai_assessment_as_review_tile_with_separate_activation():
    from pathlib import Path

    html = Path(__file__).parents[1] / "public" / "admin.html"
    content = html.read_text(encoding="utf-8")
    assert "Generate AI assessment" in content
    assert "Approve source (permission confirmed; collection stays off)" in content
    assert "Reject source" in content
    assert "Activate incident research" in content
    assert "assessment_status" in content
    assert "tg-basis" not in content
    assert "tg-collection" not in content
    assert "Register for AI assessment" in content
