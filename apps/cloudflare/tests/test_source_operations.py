from test_auth import login


def ensure_login(worker):
    if worker.client.get("/v1/auth/session").status_code != 200:
        login(worker)


def test_source_candidate_and_operations_endpoints_are_authenticated(worker):
    assert worker.client.get("/v1/source-candidates").status_code == 401
    ensure_login(worker)
    candidates = worker.client.get("/v1/source-candidates")
    operations = worker.client.get("/v1/sources/operations")
    assert candidates.status_code == 200
    assert candidates.json() == {"candidates": [], "count": 0}
    assert operations.status_code == 200
    source = next(
        item for item in operations.json()["sources"]
        if item["source_id"] == "synthetic-fixtures"
    )
    assert source["latest_health"] is None
    assert source["latest_run_status"] is None


def test_ingestion_run_and_quality_are_recorded_without_raw_identifiers(worker):
    ensure_login(worker)
    response = worker.client.post("/v1/investigations", json={
        "identifiers": [{"kind": "email", "value": "alice@example.test"}]
    })
    assert response.status_code == 200, response.text
    run = worker.db.conn.execute(
        "SELECT * FROM source_ingestion_runs WHERE source_id='synthetic-fixtures'"
    ).fetchone()
    assert run["status"] == "succeeded"
    assert run["trigger_type"] == "investigation"
    assert run["matches_returned"] == 1
    assert run["matches_accepted"] == 1
    assert run["error_class"] is None
    quality = worker.db.conn.execute(
        "SELECT * FROM source_evidence_quality WHERE run_id=?", (run["run_id"],)
    ).fetchone()
    assert quality["evidence_completeness"] == 100
    assert quality["provenance_completeness"] == 100
    assert quality["date_quality"] == 0
    assert quality["confidence_calibration_status"] == "fixture_only"
    health = worker.db.conn.execute(
        "SELECT status, check_type FROM source_health_events WHERE source_id='synthetic-fixtures'"
    ).fetchone()
    assert health["status"] == "healthy"
    assert health["check_type"] == "ingestion"
    # No raw email is written to source operational telemetry.
    telemetry = str(dict(run)) + str(dict(quality)) + str(dict(health))
    assert "alice@example.test" not in telemetry


def test_malformed_adapter_evidence_is_rejected(worker):
    ensure_login(worker)
    match = {
        "exposure_type": "test", "summary": "fixture", "confidence": 99,
        "severity": "high", "source_reference": "fixture:test",
        "remediation": [], "password": "must-not-be-stored",
    }
    assert worker.main.validate_adapter_match(match) is False
    match.pop("password")
    match["confidence"] = 101
    assert worker.main.validate_adapter_match(match) is False


def test_evidence_quality_is_completeness_not_truth_score(worker):
    quality = worker.main.assess_evidence_quality({
        "exposure_type": "test", "summary": "synthetic", "confidence": 99,
        "severity": "high", "source_reference": "fixture:test",
        "breach_date": None, "source_type": "synthetic",
    })
    assert quality == {
        "evidence_completeness": 100,
        "provenance_completeness": 100,
        "date_quality": 0,
        "confidence_calibration_status": "fixture_only",
    }



def test_source_candidate_submission_is_metadata_only_and_not_approval(worker):
    ensure_login(worker)
    response = worker.client.post("/v1/source-candidates", json={
        "display_name": "Candidate intelligence API",
        "source_type": "public",
        "operator_name": "Example operator",
        "source_url": "https://example.com/api",
        "discovery_method": "official documentation",
        "discovery_notes": "Assess API terms, permitted matching, retention and geography.",
        "proposed_identifier_kinds": ["email"],
        "proposed_purposes": ["investigation_matching"],
    })
    assert response.status_code == 200, response.text
    candidate_id = response.json()["candidate_id"]
    assert response.json()["assessment_status"] == "discovered"
    candidate = worker.client.get("/v1/source-candidates").json()["candidates"][0]
    assert candidate["candidate_id"] == candidate_id
    assert candidate["assessment_status"] == "discovered"
    assert candidate["proposed_identifier_kinds"] == ["email"]
    assert candidate["submitted_by_account_id"]
    assert worker.db.conn.execute(
        "SELECT COUNT(*) FROM source_registry WHERE source_id = ?", (candidate_id,)
    ).fetchone()[0] == 0


def test_source_candidate_rejects_non_https_url(worker):
    ensure_login(worker)
    response = worker.client.post("/v1/source-candidates", json={
        "display_name": "Bad URL candidate",
        "source_type": "public",
        "discovery_method": "manual review",
        "source_url": "http://example.com/data",
    })
    assert response.status_code == 422
