import json


def _insert_candidate(db, candidate_id="a" * 64, source_url="https://example.org/security"):
    db.conn.execute(
        """INSERT INTO source_discovery_runs
           (run_id,campaign,categories_json,model,status,candidate_count,created_at)
           VALUES (?,?,?,?,?,?,?)""",
        ("11111111-1111-4111-8111-111111111111", "verification test",
         json.dumps(["public_disclosure"]), "test", "completed", 1, "2026-01-01T00:00:00Z"),
    )
    db.conn.execute(
        """INSERT INTO source_discovery_candidates
           (candidate_id,run_id,display_name,source_category,source_url,operator_name,summary,
            relevance_score,credibility_score,access_risk,permission_signal,evidence_json,
            ai_reasoning,created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (candidate_id, "11111111-1111-4111-8111-111111111111",
         "Example security disclosure portal", "public_disclosure", source_url, "Example Org",
         "Publishes security advisories and responsible disclosure notices.",
         80, 70, "low", "unclear", json.dumps([
             {"url": "https://example.org/about", "title": "About"}
         ]), "Candidate requires independent review.", "2026-01-01T00:00:00Z"),
    )
    return candidate_id


def test_public_url_guard_rejects_private_and_nonstandard_targets(worker):
    from source_discovery_api import _safe_public_https_url

    assert _safe_public_https_url("https://example.org/security")
    assert not _safe_public_https_url("http://example.org/security")
    assert not _safe_public_https_url("https://127.0.0.1/")
    assert not _safe_public_https_url("https://10.0.0.5/")
    assert not _safe_public_https_url("https://[::1]/")
    assert not _safe_public_https_url("https://example.org:8443/")
    assert not _safe_public_https_url("https://service.internal/")


def test_source_kind_classifier_is_conservative(worker):
    from source_discovery_api import _classify_source_kind

    assert _classify_source_kind(
        "CISA Vulnerability Disclosure Program", "A vulnerability disclosure program", "public_disclosure"
    )[0] == "vulnerability_program"
    assert _classify_source_kind(
        "PsySecure ODSF", "Framework guidance and methodology", "public_disclosure"
    )[0] == "framework_or_reference"
    assert _classify_source_kind("Unknown", "A source with no clear description", "public_disclosure") == (
        "unclassified", 0
    )
    assert _classify_source_kind(
        "Have I Been Pwned", "A service for checking reported data breaches", "public_disclosure"
    ) == ("commercial_vendor", 85)
    assert _classify_source_kind(
        "Security Boulevard", "Coverage of breach and exposure monitoring", "research_blog"
    ) == ("publication", 85)
    assert _classify_source_kind(
        "ShieldView", "Threat intelligence platform for security teams", "other"
    )[0] == "commercial_vendor"
    assert _classify_source_kind(
        "EchelonGraph", "Responsible disclosure programme", "public_disclosure"
    )[0] == "disclosure_portal"


def test_candidate_verification_uses_head_only_and_persists_metadata_not_content(worker, monkeypatch):
    import source_discovery_api

    candidate_id = _insert_candidate(worker.db)
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = "x" * 40
    calls = []

    class Headers:
        def get(self, key):
            return "text/html; charset=utf-8" if key == "content-type" else None

    class FakeResponse:
        status = 200
        headers = Headers()

    async def fake_fetch(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse()

    monkeypatch.setattr(source_discovery_api, "fetch", fake_fetch)
    response = worker.client.post(
        f"/internal/v1/source-discovery/candidates/{candidate_id}/verify",
        headers={"Authorization": f"Bearer {worker.env.EI_SOURCE_DISCOVERY_TOKEN}"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["verification_status"] == "reachable"
    assert payload["source_kind"] == "disclosure_portal"
    assert payload["permission_status"] == "not_assessed"
    assert len(calls) == 2
    assert all(call[1]["method"] == "HEAD" for call in calls)
    assert all(call[1]["redirect"] == "manual" for call in calls)
    stored = worker.db.conn.execute(
        "SELECT verification_result_json FROM source_discovery_candidates WHERE candidate_id=?",
        (candidate_id,),
    ).fetchone()
    assert "page body" not in stored["verification_result_json"]


def test_candidate_verification_fails_closed_on_redirect_and_never_follows(worker, monkeypatch):
    import source_discovery_api

    candidate_id = _insert_candidate(worker.db)
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = "x" * 40

    class Headers:
        def get(self, key):
            return "text/html" if key == "content-type" else None

    class FakeResponse:
        status = 302
        headers = Headers()

    async def fake_fetch(url, **kwargs):
        return FakeResponse()

    monkeypatch.setattr(source_discovery_api, "fetch", fake_fetch)
    response = worker.client.post(
        f"/internal/v1/source-discovery/candidates/{candidate_id}/verify",
        headers={"Authorization": f"Bearer {worker.env.EI_SOURCE_DISCOVERY_TOKEN}"},
    )
    assert response.status_code == 200
    assert response.json()["verification_status"] == "unreachable"
    assert response.json()["checks"][0]["status"] == "redirect_manual_review"


def test_candidate_verification_requires_token(worker):
    candidate_id = _insert_candidate(worker.db)
    response = worker.client.post(
        f"/internal/v1/source-discovery/candidates/{candidate_id}/verify"
    )
    assert response.status_code == 503
