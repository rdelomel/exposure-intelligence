import asyncio
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "incident-research-workers"))

import pytest

from identity_ingestion.pipeline import (
    GatedApproval, IngestionRejected, canonical_digest, run_gated_ingestion,
)

TOKEN = "gated-import-token-" + "x" * 40
SIGNING = "dataset-signing-test-key-" + "x" * 40
RAW_RECORDS = [{"email": "Alice@Example.test", "phone": "0491 570 006",
                "data_classes": ["email_address", "phone_number"], "incident_reference": "fixture:incident-001"}]
TAG_RECORDS = [
    {"identifier_kind": "email", "tag": "a" * 64, "key_version": "org-v1",
     "data_classes": ["email_address"], "incident_reference": "fixture:incident-002"},
    {"identifier_kind": "phone", "tag": "b" * 64, "key_version": "org-v1",
     "data_classes": ["phone_number"], "incident_reference": "fixture:incident-002"},
]


class Keys:
    def key_for(self, kind):
        return (("email-key-" if kind == "email" else "phone-key-") + "x" * 40, "synthetic-v1")

    def signing_key(self):
        return SIGNING


def approval(mode, records, **over):
    values = dict(
        mode=mode, source_id="synthetic-gated", source_type="synthetic",
        provenance_reference="fixture:provenance-001", supplier_name="Fictional Supplier",
        acquisition_route="Fictional authorised supply route for tests",
        permission_basis="Fictional permission basis for tests", retention_policy="30 days",
        takedown_terms="Delete within 7 days of a takedown request", counsel_reference="COUNSEL-TEST-1",
        dataset_sha256=canonical_digest(records), primary_approver="admin-a", secondary_approver="admin-b")
    values.update(over)
    return GatedApproval(**values)


# ---- runner -------------------------------------------------------------------------------

def test_real_source_or_incomplete_provenance_is_rejected():
    for bad in (dict(source_type="licensed"), dict(source_id="real-supplier"),
                dict(provenance_reference="supplier-file-2026")):
        with pytest.raises(IngestionRejected, match="real_ingestion_disabled"):
            run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS, **bad), Keys(), halted=False)
    for field in ("acquisition_route", "takedown_terms", "counsel_reference", "permission_basis", "supplier_name"):
        with pytest.raises(IngestionRejected, match="provenance_incomplete"):
            run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS, **{field: " "}), Keys(), halted=False)
    with pytest.raises(IngestionRejected, match="mode_unsupported"):
        run_gated_ingestion("real", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys(), halted=False)


def test_runner_requires_two_distinct_approvers_and_matching_digest():
    with pytest.raises(IngestionRejected, match="independent_approvers_required"):
        run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS, secondary_approver="admin-a"), Keys(), halted=False)
    with pytest.raises(IngestionRejected, match="two_approvers_required"):
        run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS, secondary_approver=""), Keys(), halted=False)
    with pytest.raises(IngestionRejected, match="dataset_digest_mismatch"):
        run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS, dataset_sha256="0" * 64), Keys(), halted=False)


def test_kill_switch_blocks_runner_and_fails_closed_by_default():
    with pytest.raises(IngestionRejected, match="ingestion_halted"):
        run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys(), halted=True)
    with pytest.raises(TypeError):  # halted has no default: callers must state it
        run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys())
    with pytest.raises(IngestionRejected, match="ingestion_halted"):
        run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys(), halted=None)


def test_org_hashed_list_accepts_tags_only_and_rejects_raw_identifiers():
    out = run_gated_ingestion("org_hashed_list", TAG_RECORDS, approval("org_hashed_list", TAG_RECORDS), Keys(), halted=False)
    assert out["mode"] == "org_hashed_list" and out["index_entry_count"] == 2
    assert {e["identifier_hmac"] for e in out["index_entries"]} == {"a" * 64, "b" * 64}
    raw = [{**TAG_RECORDS[0], "email": "alice@example.test"}]
    with pytest.raises(IngestionRejected, match="raw_identifier_not_accepted"):
        run_gated_ingestion("org_hashed_list", raw, approval("org_hashed_list", raw), Keys(), halted=False)
    for bad in ({**TAG_RECORDS[0], "tag": "alice@example.test"}, {**TAG_RECORDS[0], "tag": "A" * 64}):
        with pytest.raises(IngestionRejected, match="tag_invalid"):
            run_gated_ingestion("org_hashed_list", [bad], approval("org_hashed_list", [bad]), Keys(), halted=False)


def test_authorised_dataset_emits_only_hmac_tags():
    out = run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys(), halted=False)
    text = str(out)
    for raw in ("Alice@Example.test", "alice@example.test", "0491 570 006", "+61491570006"):
        assert raw not in text
    assert out["raw_data_persisted"] is False and out["real_ingestion_enabled"] is False and out["data_origin"] == "synthetic"


def test_runner_has_no_network_or_filesystem_access():
    import ast
    tree = ast.parse((ROOT / "incident-research-workers" / "identity_ingestion" / "pipeline.py").read_text())
    imported = set()
    calls = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.add(node.func.id)
    assert imported <= {"__future__", "dataclasses", "hashlib", "hmac", "json", "re", "typing"}, imported
    assert not calls & {"open", "print", "exec", "eval", "__import__"}, calls


# ---- worker gate ---------------------------------------------------------------------------

def _admin(worker, account_id):
    import identity_ingestion_gate_api as gate
    worker.main.app.dependency_overrides[gate.require_admin] = lambda: {
        "account_id": account_id, "reauthenticated_at": datetime.now(timezone.utc).isoformat()}


def _setup_run(worker, mode="authorised_dataset", records=RAW_RECORDS):
    worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN = TOKEN
    worker.env.EI_DATASET_SIGNING_KEY = SIGNING
    for account in ("admin-a", "admin-b", "admin-c"):
        pass
    _admin(worker, "admin-c")
    prov = worker.client.post("/v1/admin/identity-ingestion/provenance", json={
        "supplier_name": "Fictional Supplier", "source_reference": "fixture:provenance-001",
        "acquisition_route": "Fictional authorised supply route for tests",
        "permission_basis": "Fictional permission basis for tests", "terms_url": "https://example.test/terms",
        "retention_policy": "30 days", "takedown_terms": "Delete within 7 days of a takedown request",
        "counsel_reference": "COUNSEL-TEST-1", "jurisdiction": "AU", "dataset_sha256": canonical_digest(records)})
    assert prov.status_code == 200, prov.text
    run = worker.client.post("/v1/admin/identity-ingestion/runs", json={
        "mode": mode, "provenance_id": prov.json()["provenance_id"], "dataset_sha256": canonical_digest(records)})
    assert run.status_code == 200, run.text
    return prov.json()["provenance_id"], run.json()["request_id"]


NOTE = "Reviewed the synthetic provenance and dataset digest for this run."


def _approve(worker, request_id, account, decision="approve"):
    _admin(worker, account)
    return worker.client.post(f"/v1/admin/identity-ingestion/runs/{request_id}/decision",
                              json={"decision": decision, "note": NOTE})


def _import(worker, request_id, mode="authorised_dataset", records=RAW_RECORDS, **over):
    out = run_gated_ingestion(mode, records, approval(mode, records), Keys(), halted=False)
    out = {**out, "request_id": request_id, **over}
    return worker.client.post("/internal/v1/identity-index/gated-import",
                              headers={"Authorization": "Bearer " + TOKEN}, json=out)


def test_import_needs_two_distinct_non_requester_approvals(worker):
    _, request_id = _setup_run(worker)
    assert _import(worker, request_id).status_code == 409                      # no approvals
    assert _approve(worker, request_id, "admin-c").status_code == 403          # requester cannot approve
    assert _approve(worker, request_id, "admin-a").json()["status"] == "pending_approval"
    assert _approve(worker, request_id, "admin-a").status_code == 409          # same approver twice
    assert _import(worker, request_id).status_code == 409                      # one approval is not enough
    assert _approve(worker, request_id, "admin-b").json()["status"] == "approved"
    ok = _import(worker, request_id)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "imported" and ok.json()["real_ingestion_enabled"] is False
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 2
    run = worker.db.conn.execute("SELECT mode,data_origin,status,raw_data_persisted FROM identity_ingestion_runs").fetchone()
    assert tuple(run) == ("authorised_dataset", "synthetic", "completed", 0)
    assert _import(worker, request_id).status_code == 409                      # single use
    persisted = str([tuple(r) for r in worker.db.conn.execute("SELECT * FROM identity_exposure_index")]).lower()
    assert "alice@example.test" not in persisted and "0491" not in persisted


def test_rejection_by_any_approver_stops_the_run(worker):
    _, request_id = _setup_run(worker)
    assert _approve(worker, request_id, "admin-a").status_code == 200
    assert _approve(worker, request_id, "admin-b", "reject").json()["status"] == "rejected"
    assert _approve(worker, request_id, "admin-d").status_code == 409
    assert _import(worker, request_id).status_code == 409


def test_org_hashed_list_import_stores_tags_only(worker):
    _, request_id = _setup_run(worker, "org_hashed_list", TAG_RECORDS)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    ok = _import(worker, request_id, "org_hashed_list", TAG_RECORDS)
    assert ok.status_code == 200, ok.text
    rows = [dict(r) for r in worker.db.conn.execute("SELECT * FROM identity_exposure_index")]
    assert {r["identifier_hmac"] for r in rows} == {"a" * 64, "b" * 64}
    assert all(r["key_version"] == "org-v1" for r in rows)


def test_kill_switch_blocks_requests_approvals_imports_and_the_synthetic_import(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    halt = worker.client.post("/v1/admin/identity-ingestion/halt", json={"halted": True, "reason": "Incident drill: halt all ingestion"})
    assert halt.status_code == 200
    assert _import(worker, request_id).status_code == 423
    assert worker.client.post("/v1/admin/identity-ingestion/runs", json={
        "mode": "authorised_dataset", "provenance_id": "x" * 8, "dataset_sha256": "0" * 64}).status_code == 423
    from test_identity_ingestion import approval as synth_approval, fixture, run_synthetic_ingestion
    synthetic = run_synthetic_ingestion(fixture(), synth_approval(), Keys())
    assert worker.client.post("/internal/v1/identity-index/synthetic-import",
                              headers={"Authorization": "Bearer " + TOKEN}, json=synthetic).status_code == 423
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0

    # The legacy single-admin resume path is explicitly refused.
    direct_resume = worker.client.post(
        "/v1/admin/identity-ingestion/halt",
        json={"halted": False, "reason": "Attempted single-admin resume"})
    assert direct_resume.status_code == 409
    assert worker.db.scalar("SELECT halted FROM identity_ingestion_controls") == 1

    # The requester cannot approve; one approval is insufficient; a repeated identity is rejected.
    _admin(worker, "admin-c")
    created = worker.client.post("/v1/admin/identity-ingestion/resume-requests",
                                 json={"reason": "Incident drill completed; request controlled resumption"})
    assert created.status_code == 200, created.text
    resume_id = created.json()["request_id"]
    assert worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE}).status_code == 403

    _admin(worker, "admin-a")
    first = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert first.status_code == 200 and first.json()["status"] == "pending_approval"
    assert worker.db.scalar("SELECT halted FROM identity_ingestion_controls") == 1
    duplicate = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert duplicate.status_code == 409
    assert worker.db.scalar("SELECT halted FROM identity_ingestion_controls") == 1

    _admin(worker, "admin-b")
    second = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert second.status_code == 200 and second.json()["status"] == "resumed"
    assert worker.db.scalar("SELECT halted FROM identity_ingestion_controls") == 0
    assert _import(worker, request_id).status_code == 200


def test_resume_rejection_keeps_ingestion_halted_and_audits_the_decision(worker):
    _setup_run(worker)
    _admin(worker, "admin-c")
    halted = worker.client.post("/v1/admin/identity-ingestion/halt",
                                json={"halted": True, "reason": "Incident response requires immediate halt"})
    assert halted.status_code == 200
    created = worker.client.post("/v1/admin/identity-ingestion/resume-requests",
                                 json={"reason": "Request resumption after incident review"})
    assert created.status_code == 200
    resume_id = created.json()["request_id"]

    _admin(worker, "admin-a")
    rejected = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "reject", "note": NOTE})
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    _admin(worker, "admin-b")
    later_approval = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert later_approval.status_code == 409
    assert worker.db.scalar("SELECT halted FROM identity_ingestion_controls") == 1
    assert worker.db.scalar(
        "SELECT status FROM identity_ingestion_resume_requests WHERE request_id=?", resume_id) == "rejected"
    events = worker.db.conn.execute(
        "SELECT event_type,account_id FROM audit_events WHERE object_type='identity_ingestion' ORDER BY rowid"
    ).fetchall()
    assert ("ingestion_resume_requested", "admin-c") in [tuple(row) for row in events]
    assert ("ingestion_resume_rejected", "admin-a") in [tuple(row) for row in events]


def test_environment_kill_switch_and_missing_control_row_fail_closed(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    worker.env.EI_INGESTION_KILL_SWITCH = "1"
    assert _import(worker, request_id).status_code == 423
    assert worker.client.post("/v1/admin/identity-ingestion/resume-requests",
                              json={"reason": "Try to resume with environment switch active"}).status_code == 423
    worker.env.EI_INGESTION_KILL_SWITCH = ""
    worker.db.conn.execute("DELETE FROM identity_ingestion_controls")
    assert _import(worker, request_id).status_code == 423
    assert worker.client.post("/v1/admin/identity-ingestion/halt",
                              json={"halted": True, "reason": "Attempt halt with missing row"}).status_code == 503
    assert worker.client.post("/v1/admin/identity-ingestion/resume-requests",
                              json={"reason": "Attempt resume with missing row"}).status_code == 503


def test_real_sources_are_refused_unconditionally_and_by_schema(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    refused = _import(worker, request_id, source_id="real-supplier")
    assert refused.status_code == 423 and "real_ingestion_disabled" in refused.text
    assert _import(worker, request_id, data_origin="real").status_code == 423
    with pytest.raises(sqlite3.IntegrityError):
        worker.db.conn.execute(
            """INSERT INTO identity_ingestion_runs(run_id,mode,data_origin,dataset_sha256,dataset_signature,
               primary_approver,secondary_approver,status,created_at)
               VALUES ('r','authorised_dataset','real',?,?,'a','b','completed','2026-12-19')""", ("0" * 64, "s"))
    with pytest.raises(sqlite3.IntegrityError):
        worker.db.conn.execute(
            """INSERT INTO identity_ingestion_runs(run_id,mode,dataset_sha256,dataset_signature,
               primary_approver,secondary_approver,status,created_at)
               VALUES ('r2','real',?,?,'a','b','completed','2026-12-19')""", ("0" * 64, "s"))
    bad_prov = worker.client.post("/v1/admin/identity-ingestion/provenance", json={
        "supplier_name": "Real Supplier", "source_reference": "supplier-file-2026",
        "acquisition_route": "Purchased from a broker", "permission_basis": "Supplier says it is fine",
        "terms_url": "https://example.test/terms", "retention_policy": "forever",
        "takedown_terms": "None offered at all", "counsel_reference": "none", "jurisdiction": "AU",
        "dataset_sha256": "0" * 64})
    assert bad_prov.status_code == 422


def test_import_rejects_bad_signature_digest_mismatch_and_wrong_approvers(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    assert _import(worker, request_id, dataset_signature="0" * 64).status_code == 403
    assert _import(worker, request_id, dataset_sha256="1" * 64).status_code in (403, 409)
    wrong = run_gated_ingestion("authorised_dataset", RAW_RECORDS,
                                approval("authorised_dataset", RAW_RECORDS, primary_approver="admin-x"), Keys(), halted=False)
    r = worker.client.post("/internal/v1/identity-index/gated-import", headers={"Authorization": "Bearer " + TOKEN},
                           json={**wrong, "request_id": request_id})
    assert r.status_code == 409
    assert worker.client.post("/internal/v1/identity-index/gated-import", json={}).status_code == 401


def test_run_request_requires_provenance_digest_match(worker):
    worker.env.EI_SYNTHETIC_IDENTITY_INGEST_TOKEN = TOKEN
    _admin(worker, "admin-c")
    prov = worker.client.post("/v1/admin/identity-ingestion/provenance", json={
        "supplier_name": "Fictional Supplier", "source_reference": "fixture:provenance-001",
        "acquisition_route": "Fictional authorised supply route for tests",
        "permission_basis": "Fictional permission basis for tests", "terms_url": "https://example.test/terms",
        "retention_policy": "30 days", "takedown_terms": "Delete within 7 days of a takedown request",
        "counsel_reference": "COUNSEL-TEST-1", "jurisdiction": "AU", "dataset_sha256": canonical_digest(RAW_RECORDS)}).json()
    r = worker.client.post("/v1/admin/identity-ingestion/runs", json={
        "mode": "authorised_dataset", "provenance_id": prov["provenance_id"], "dataset_sha256": "2" * 64})
    assert r.status_code == 422


# ---- review hardening: real-data rejection, approvals, replay, kill-switch timing -------------------

REAL_LOOKING = [
    {"email": "jane.citizen@gmail.com"}, {"email": "someone@company.com.au"}, {"email": "x@example.test.evil.com"},
    {"phone": "0412 345 678"}, {"phone": "+61 2 9374 4000"}, {"email": "ok@example.test", "phone": "0400 000 000"},
]


@pytest.mark.parametrize("identifiers", REAL_LOOKING)
def test_runner_rejects_identifiers_that_look_real_whatever_the_labels_say(identifiers):
    records = [{**identifiers, "data_classes": ["email_address"], "incident_reference": "fixture:incident-001"}]
    with pytest.raises(IngestionRejected, match="non_synthetic_identifier"):
        run_gated_ingestion("authorised_dataset", records, approval("authorised_dataset", records), Keys(), halted=False)


def test_gated_import_endpoint_rejects_raw_identifiers_smuggled_into_index_entries(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    good = run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys(), halted=False)
    for smuggled in ("jane.citizen@gmail.com", "0412345678", "A" * 64, "a" * 63):
        bad = {**good, "request_id": request_id,
               "index_entries": [{**good["index_entries"][0], "identifier_hmac": smuggled}] + good["index_entries"][1:]}
        r = worker.client.post("/internal/v1/identity-index/gated-import", headers={"Authorization": "Bearer " + TOKEN}, json=bad)
        assert r.status_code == 422, (smuggled, r.text)
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0


def test_run_request_rejects_real_or_unknown_modes_and_unknown_provenance(worker):
    prov, _ = _setup_run(worker)
    digest = canonical_digest(RAW_RECORDS)
    for mode in ("real", "synthetic", "licensed_feed", ""):
        assert worker.client.post("/v1/admin/identity-ingestion/runs", json={
            "mode": mode, "provenance_id": prov, "dataset_sha256": digest}).status_code == 422
    assert worker.client.post("/v1/admin/identity-ingestion/runs", json={
        "mode": "authorised_dataset", "provenance_id": "gated-does-not-exist", "dataset_sha256": digest}).status_code == 422
    # a provenance row not created by the gated route (e.g. a real-source record) cannot be used
    worker.db.conn.execute("UPDATE identity_ingestion_provenance SET source_id='real-supplier' WHERE provenance_id=?", (prov,))
    assert worker.client.post("/v1/admin/identity-ingestion/runs", json={
        "mode": "authorised_dataset", "provenance_id": prov, "dataset_sha256": digest}).status_code == 422


@pytest.mark.parametrize("override", [
    {"supplier_name": ""}, {"supplier_name": "x"}, {"acquisition_route": "short"}, {"takedown_terms": "none"},
    {"counsel_reference": ""}, {"dataset_sha256": "nothex" * 11}, {"dataset_sha256": "A" * 64},
    {"terms_url": "http://insecure.example.test"}, {"terms_url": "javascript:alert(1)"},
    {"source_reference": "https://supplier.example/real-dump"}, {"source_reference": "fixture:"}, {"source_reference": ""},
    {"unexpected_field": "x"},
])
def test_malformed_provenance_is_rejected_and_nothing_is_stored(worker, override):
    _admin(worker, "admin-c")
    body = {"supplier_name": "Fictional Supplier", "source_reference": "fixture:provenance-001",
            "acquisition_route": "Fictional authorised supply route for tests",
            "permission_basis": "Fictional permission basis for tests", "terms_url": "https://example.test/terms",
            "retention_policy": "30 days", "takedown_terms": "Delete within 7 days of a takedown request",
            "counsel_reference": "COUNSEL-TEST-1", "jurisdiction": "AU", "dataset_sha256": "0" * 64}
    body.update(override)
    assert worker.client.post("/v1/admin/identity-ingestion/provenance", json=body).status_code == 422
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_ingestion_provenance") == 0


def test_same_identity_cannot_supply_both_approvals_even_via_different_requests_or_after_reject(worker):
    _, request_id = _setup_run(worker)
    assert _approve(worker, request_id, "admin-a").status_code == 200
    assert _approve(worker, request_id, "admin-a").status_code == 409
    assert _approve(worker, request_id, "admin-a", "reject").status_code == 409  # cannot flip own decision either
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_ingestion_run_approvals WHERE request_id=?", request_id) == 1
    assert worker.db.scalar("SELECT status FROM identity_ingestion_run_requests") == "pending_approval"
    assert _import(worker, request_id).status_code == 409


def test_approvals_and_provenance_are_audited_with_the_acting_identity(worker):
    prov, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    assert _import(worker, request_id).status_code == 200
    rows = worker.db.conn.execute(
        "SELECT event_type,account_id,object_id FROM audit_events WHERE object_type='identity_ingestion' ORDER BY rowid").fetchall()
    events = [(r[0], r[1]) for r in rows]
    assert ("ingestion_provenance_recorded", "admin-c") in events
    assert ("ingestion_run_requested", "admin-c") in events
    assert events.count(("ingestion_run_approval_recorded", "admin-a")) == 1
    assert events.count(("ingestion_run_approval_recorded", "admin-b")) == 1
    assert any(e[0] == "ingestion_run_fully_approved" for e in events)
    assert any(e[0] == "ingestion_run_imported" for e in events)


def test_revoked_approval_cannot_be_executed_and_revocation_is_audited(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    _admin(worker, "admin-a")
    r = worker.client.post(f"/v1/admin/identity-ingestion/runs/{request_id}/revoke", json={"note": "Withdrawn: dataset digest needs re-review."})
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert _import(worker, request_id).status_code == 409
    assert worker.client.post(f"/v1/admin/identity-ingestion/runs/{request_id}/revoke", json={"note": "Withdrawn again, already revoked."}).status_code == 409
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM audit_events WHERE event_type='ingestion_run_revoked'") == 1


def test_expired_approval_cannot_be_executed_or_completed(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a")
    past = "2020-01-01T00:00:00+00:00"
    worker.db.conn.execute("UPDATE identity_ingestion_run_requests SET expires_at=?", (past,))
    assert _approve(worker, request_id, "admin-b").status_code == 409          # cannot finish approving after expiry
    worker.db.conn.execute("UPDATE identity_ingestion_run_requests SET expires_at=?, status='pending_approval'", ("2999-01-01T00:00:00+00:00",))
    _approve(worker, request_id, "admin-b")
    worker.db.conn.execute("UPDATE identity_ingestion_run_requests SET expires_at=?", (past,))
    assert _import(worker, request_id).status_code == 409                       # approved, then expired
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0


def test_replay_of_a_successful_import_and_of_a_captured_payload_is_refused(worker):
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    out = run_gated_ingestion("authorised_dataset", RAW_RECORDS, approval("authorised_dataset", RAW_RECORDS), Keys(), halted=False)
    payload = {**out, "request_id": request_id}
    first = worker.client.post("/internal/v1/identity-index/gated-import", headers={"Authorization": "Bearer " + TOKEN}, json=payload)
    assert first.status_code == 200
    for _ in range(2):
        again = worker.client.post("/internal/v1/identity-index/gated-import", headers={"Authorization": "Bearer " + TOKEN}, json=payload)
        assert again.status_code == 409
    # a fresh run request cannot reuse another run's approvals
    _, second = _setup_run(worker)
    assert _import(worker, second).status_code == 409
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_ingestion_runs") == 1


def test_kill_switch_turned_on_between_queueing_and_execution_blocks_the_import(worker):
    _, request_id = _setup_run(worker)                       # queued while running
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    worker.db.conn.execute("UPDATE identity_ingestion_controls SET halted=1")   # halted after queue + approval
    r = _import(worker, request_id)
    assert r.status_code == 423
    assert worker.db.scalar("SELECT status FROM identity_ingestion_run_requests") == "approved"  # not consumed
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0


def test_kill_switch_flipped_during_execution_wins_before_the_run_is_consumed(worker, monkeypatch):
    import identity_ingestion_gate_api as gate
    _, request_id = _setup_run(worker)
    _approve(worker, request_id, "admin-a"); _approve(worker, request_id, "admin-b")
    real_now = gate._now

    def flip_then_now():
        worker.db.conn.execute("UPDATE identity_ingestion_controls SET halted=1")  # halt lands mid-verification
        return real_now()

    monkeypatch.setattr(gate, "_now", flip_then_now)
    assert _import(worker, request_id).status_code == 423
    assert worker.db.scalar("SELECT status FROM identity_ingestion_run_requests") == "approved"
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_exposure_index") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_ingestion_runs") == 0


def test_resume_terminal_transition_has_one_winner_and_keeps_control_consistent(worker):
    _admin(worker, "admin-c")
    assert worker.client.post("/v1/admin/identity-ingestion/halt",
                              json={"halted": True, "reason": "Incident response requires immediate halt"}).status_code == 200
    created = worker.client.post("/v1/admin/identity-ingestion/resume-requests",
                                 json={"reason": "Request resumption after independent review"})
    assert created.status_code == 200
    resume_id = created.json()["request_id"]

    _admin(worker, "admin-a")
    first = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert first.status_code == 200 and first.json()["status"] == "pending_approval"

    # Once the second approval atomically wins the pending -> resumed transition,
    # a competing rejection cannot change the terminal request state.
    _admin(worker, "admin-b")
    second = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert second.status_code == 200 and second.json()["status"] == "resumed"

    _admin(worker, "admin-d")
    late_rejection = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "reject", "note": NOTE})
    assert late_rejection.status_code == 409
    assert worker.db.scalar(
        "SELECT status FROM identity_ingestion_resume_requests WHERE request_id=?", resume_id) == "resumed"
    assert worker.db.scalar("SELECT halted FROM identity_ingestion_controls WHERE control_id=1") == 0


def test_resume_transition_fails_closed_if_control_row_disappears(worker):
    _admin(worker, "admin-c")
    assert worker.client.post("/v1/admin/identity-ingestion/halt",
                              json={"halted": True, "reason": "Incident response requires immediate halt"}).status_code == 200
    created = worker.client.post("/v1/admin/identity-ingestion/resume-requests",
                                 json={"reason": "Request resumption after independent review"})
    resume_id = created.json()["request_id"]

    _admin(worker, "admin-a")
    first = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert first.status_code == 200

    worker.db.conn.execute("DELETE FROM identity_ingestion_controls WHERE control_id=1")
    _admin(worker, "admin-b")
    second = worker.client.post(
        f"/v1/admin/identity-ingestion/resume-requests/{resume_id}/decision",
        json={"decision": "approve", "note": NOTE})
    assert second.status_code == 503
    assert worker.db.scalar(
        "SELECT status FROM identity_ingestion_resume_requests WHERE request_id=?", resume_id) == "pending_approval"
    assert worker.db.scalar("SELECT COUNT(*) FROM identity_ingestion_controls") == 0
