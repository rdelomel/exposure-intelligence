"""Gate for the org_hashed_list and authorised_dataset ingestion modes (synthetic skeleton only).

Nothing here can ingest a real dataset: sources must be synthetic, every reference must be a fixture
reference, and the schema forbids any non-synthetic data origin. The point is to build and test the
controls first: provenance, counsel reference, dataset-digest binding, approval by two distinct
administrators (neither the requester), a global kill switch, and signed single-use imports.
"""
from __future__ import annotations

import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env

from org_common import now as _now, require_admin, same_origin as _same_origin

router = APIRouter()

MODES = ("org_hashed_list", "authorised_dataset")
REQUEST_TTL = timedelta(hours=24)
INDEX_TTL = timedelta(days=30)
_FIXTURE = re.compile(r"fixture:[A-Za-z0-9._:-]{3,112}")
_FLAGS = {
    "email_address", "phone_number", "password", "username", "full_name",
    "date_of_birth", "physical_address", "government_id", "drivers_licence",
    "passport", "medicare_number", "tax_file_number", "bank_account",
    "payment_card", "security_questions", "ip_address", "employment",
    "family_details", "health", "session_token", "device_info", "unknown",
}


async def ensure_not_halted(db) -> None:
    """Global kill switch: the environment variable or the D1 control row blocks every ingestion run."""
    if str(getattr(worker_env, "EI_INGESTION_KILL_SWITCH", "") or "") == "1":
        raise HTTPException(status_code=423, detail="Ingestion is halted")
    row = await db.prepare("SELECT halted FROM identity_ingestion_controls WHERE control_id=1").first()
    if row is None or int(row["halted"]):  # a missing control row fails closed
        raise HTTPException(status_code=423, detail="Ingestion is halted")


async def _audit(db, event: str, account_id: str, object_id: str, detail: str) -> None:
    await db.prepare(
        """INSERT INTO audit_events (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), event, account_id, "identity_ingestion", object_id, detail[:500], _now().isoformat()).run()


class ProvenanceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    supplier_name: str = Field(min_length=2, max_length=160)
    source_reference: str
    acquisition_route: str = Field(min_length=10, max_length=500)
    permission_basis: str = Field(min_length=10, max_length=500)
    terms_url: str = Field(pattern=r"^https://[^\s]{4,500}$")
    retention_policy: str = Field(min_length=3, max_length=300)
    takedown_terms: str = Field(min_length=10, max_length=500)
    counsel_reference: str = Field(min_length=3, max_length=120)
    jurisdiction: str = Field(min_length=2, max_length=80)
    dataset_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("source_reference")
    @classmethod
    def synthetic_only(cls, value: str) -> str:
        if not _FIXTURE.fullmatch(value):
            raise ValueError("Only synthetic fixture references are accepted")
        return value


class RunRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["org_hashed_list", "authorised_dataset"]
    provenance_id: str = Field(min_length=8, max_length=64)
    dataset_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class DecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: Literal["approve", "reject"]
    note: str = Field(min_length=20, max_length=1000)


class HaltInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    halted: bool
    reason: str = Field(min_length=10, max_length=500)


class ResumeRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(min_length=10, max_length=500)


@router.post("/v1/admin/identity-ingestion/provenance")
async def create_gated_provenance(payload: ProvenanceInput, request: Request, session=Depends(require_admin)):
    _same_origin(request)
    db = worker_env.DB
    provenance_id = "gated-" + str(uuid4())
    await db.prepare(
        """INSERT INTO identity_ingestion_provenance
           (provenance_id,source_id,supplier_name,source_reference,purpose,permission_basis,terms_url,
            retention_policy,jurisdiction,commercial_reuse_review,approval_status,created_at,
            acquisition_route,takedown_terms,counsel_reference,dataset_sha256)
           VALUES (?,'synthetic-gated',?,?,'identity_exposure_matching',?,?,?,?,'not_reviewed','pending',?,?,?,?,?)"""
    ).bind(
        provenance_id, payload.supplier_name, payload.source_reference, payload.permission_basis,
        payload.terms_url, payload.retention_policy, payload.jurisdiction, _now().isoformat(),
        payload.acquisition_route, payload.takedown_terms, payload.counsel_reference, payload.dataset_sha256,
    ).run()
    await _audit(db, "ingestion_provenance_recorded", session["account_id"], provenance_id, "synthetic_only")
    return {"provenance_id": provenance_id, "data_origin": "synthetic", "real_ingestion_enabled": False}


@router.post("/v1/admin/identity-ingestion/runs")
async def request_ingestion_run(payload: RunRequestInput, request: Request, session=Depends(require_admin)):
    _same_origin(request)
    db = worker_env.DB
    await ensure_not_halted(db)
    provenance = await db.prepare(
        """SELECT dataset_sha256,acquisition_route,takedown_terms,counsel_reference,source_reference
           FROM identity_ingestion_provenance WHERE provenance_id=? AND source_id='synthetic-gated'"""
    ).bind(payload.provenance_id).first()
    if not provenance or not all(provenance[k] for k in (
        "acquisition_route", "takedown_terms", "counsel_reference", "dataset_sha256")):
        raise HTTPException(status_code=422, detail="Complete provenance is required")
    if not hmac.compare_digest(provenance["dataset_sha256"], payload.dataset_sha256):
        raise HTTPException(status_code=422, detail="Dataset digest does not match provenance")
    now = _now()
    request_id = str(uuid4())
    await db.prepare(
        """INSERT INTO identity_ingestion_run_requests
           (request_id,mode,provenance_id,dataset_sha256,requested_by,created_at,expires_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(request_id, payload.mode, payload.provenance_id, payload.dataset_sha256,
           session["account_id"], now.isoformat(), (now + REQUEST_TTL).isoformat()).run()
    await _audit(db, "ingestion_run_requested", session["account_id"], request_id, payload.mode)
    return {"request_id": request_id, "status": "pending_approval", "approvals_required": 2,
            "expires_at": (now + REQUEST_TTL).isoformat()}


@router.post("/v1/admin/identity-ingestion/runs/{request_id}/decision")
async def decide_ingestion_run(request_id: str, payload: DecisionInput, request: Request,
                               session=Depends(require_admin)):
    _same_origin(request)
    db = worker_env.DB
    await ensure_not_halted(db)
    now = _now()
    row = await db.prepare(
        "SELECT requested_by,status,expires_at FROM identity_ingestion_run_requests WHERE request_id=?"
    ).bind(request_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Run request not found")
    if row["status"] != "pending_approval" or row["expires_at"] <= now.isoformat():
        raise HTTPException(status_code=409, detail="Run request is not awaiting approval")
    if row["requested_by"] == session["account_id"]:
        raise HTTPException(status_code=403, detail="The requester cannot approve their own run")
    try:
        await db.prepare(
            """INSERT INTO identity_ingestion_run_approvals
               (request_id,approver_account_id,decision,note,created_at) VALUES (?,?,?,?,?)"""
        ).bind(request_id, session["account_id"], payload.decision, payload.note, now.isoformat()).run()
    except Exception:
        raise HTTPException(status_code=409, detail="You have already decided on this run") from None
    if payload.decision == "reject":
        await db.prepare(
            "UPDATE identity_ingestion_run_requests SET status='rejected' WHERE request_id=? AND status='pending_approval'"
        ).bind(request_id).run()
        await _audit(db, "ingestion_run_rejected", session["account_id"], request_id, payload.note)
        return {"request_id": request_id, "status": "rejected"}
    approved = await db.prepare(
        """UPDATE identity_ingestion_run_requests SET status='approved'
           WHERE request_id=? AND status='pending_approval'
             AND (SELECT COUNT(DISTINCT approver_account_id) FROM identity_ingestion_run_approvals
                  WHERE request_id=? AND decision='approve') >= 2
           RETURNING request_id"""
    ).bind(request_id, request_id).first()
    await _audit(db, "ingestion_run_approval_recorded", session["account_id"], request_id, payload.note)
    if approved:
        await _audit(db, "ingestion_run_fully_approved", session["account_id"], request_id, "two_distinct_approvers")
    return {"request_id": request_id, "status": "approved" if approved else "pending_approval"}


class RevokeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    note: str = Field(min_length=20, max_length=1000)


@router.post("/v1/admin/identity-ingestion/runs/{request_id}/revoke")
async def revoke_ingestion_run(request_id: str, payload: RevokeInput, request: Request,
                               session=Depends(require_admin)):
    """Any administrator can withdraw a pending or approved (not yet consumed) run. Works while halted."""
    _same_origin(request)
    db = worker_env.DB
    revoked = await db.prepare(
        """UPDATE identity_ingestion_run_requests SET status='revoked'
           WHERE request_id=? AND status IN ('pending_approval','approved') RETURNING request_id"""
    ).bind(request_id).first()
    if not revoked:
        raise HTTPException(status_code=409, detail="Run is not revocable")
    await _audit(db, "ingestion_run_revoked", session["account_id"], request_id, payload.note)
    return {"request_id": request_id, "status": "revoked"}


@router.post("/v1/admin/identity-ingestion/halt")
async def set_ingestion_halt(payload: HaltInput, request: Request, session=Depends(require_admin)):
    """One administrator can halt immediately; resumption uses the two-person workflow below."""
    _same_origin(request)
    if not payload.halted:
        raise HTTPException(status_code=409, detail="Resuming ingestion requires a two-person resume request")
    db = worker_env.DB
    changed = await db.prepare(
        """UPDATE identity_ingestion_controls SET halted=1,reason=?,updated_by=?,updated_at=?
           WHERE control_id=1 RETURNING control_id"""
    ).bind(payload.reason, session["account_id"], _now().isoformat()).first()
    if not changed:
        raise HTTPException(status_code=503, detail="Ingestion control record is missing; halt state cannot be updated")
    await _audit(db, "ingestion_halted", session["account_id"], "control", payload.reason)
    return {"halted": True}


@router.post("/v1/admin/identity-ingestion/resume-requests")
async def create_ingestion_resume_request(payload: ResumeRequestInput, request: Request,
                                          session=Depends(require_admin)):
    """Create a resume request while halted. Two other distinct administrators must approve it."""
    _same_origin(request)
    if str(getattr(worker_env, "EI_INGESTION_KILL_SWITCH", "") or "") == "1":
        raise HTTPException(status_code=423, detail="Environment ingestion kill switch is active")
    db = worker_env.DB
    control = await db.prepare(
        "SELECT halted FROM identity_ingestion_controls WHERE control_id=1"
    ).first()
    if control is None:
        raise HTTPException(status_code=503, detail="Ingestion control record is missing")
    if not int(control["halted"]):
        raise HTTPException(status_code=409, detail="Ingestion must be halted before requesting resumption")
    now = _now()
    request_id = str(uuid4())
    expires_at = (now + REQUEST_TTL).isoformat()
    await db.prepare(
        """INSERT INTO identity_ingestion_resume_requests
           (request_id,requested_by,reason,status,created_at,expires_at)
           VALUES (?,?,?,'pending_approval',?,?)"""
    ).bind(request_id, session["account_id"], payload.reason, now.isoformat(), expires_at).run()
    await _audit(db, "ingestion_resume_requested", session["account_id"], request_id, payload.reason)
    return {"request_id": request_id, "status": "pending_approval",
            "approvals_required": 2, "requester_may_not_approve": True, "expires_at": expires_at}


@router.post("/v1/admin/identity-ingestion/resume-requests/{request_id}/decision")
async def decide_ingestion_resume(request_id: str, payload: DecisionInput, request: Request,
                                  session=Depends(require_admin)):
    """Resume only after two distinct administrators, neither the requester, approve."""
    _same_origin(request)
    if str(getattr(worker_env, "EI_INGESTION_KILL_SWITCH", "") or "") == "1":
        raise HTTPException(status_code=423, detail="Environment ingestion kill switch is active")
    db = worker_env.DB
    now = _now()
    resume = await db.prepare(
        "SELECT requested_by,reason,status,expires_at FROM identity_ingestion_resume_requests WHERE request_id=?"
    ).bind(request_id).first()
    if not resume:
        raise HTTPException(status_code=404, detail="Resume request not found")
    if resume["status"] != "pending_approval" or resume["expires_at"] <= now.isoformat():
        raise HTTPException(status_code=409, detail="Resume request is not awaiting approval")
    if resume["requested_by"] == session["account_id"]:
        raise HTTPException(status_code=403, detail="The requester cannot approve their own resume request")
    try:
        await db.prepare(
            """INSERT INTO identity_ingestion_resume_approvals
               (request_id,approver_account_id,decision,note,created_at) VALUES (?,?,?,?,?)"""
        ).bind(request_id, session["account_id"], payload.decision, payload.note, now.isoformat()).run()
    except Exception:
        raise HTTPException(status_code=409, detail="You have already decided on this resume request") from None

    await _audit(db, "ingestion_resume_decision_recorded", session["account_id"], request_id,
                 f"{payload.decision}:{payload.note}")

    if payload.decision == "reject":
        rejected = await db.prepare(
            """UPDATE identity_ingestion_resume_requests SET status='rejected'
               WHERE request_id=? AND status='pending_approval' AND expires_at>?
               RETURNING request_id"""
        ).bind(request_id, now.isoformat()).first()
        if not rejected:
            raise HTTPException(status_code=409, detail="Resume request was already decided or expired")
        await _audit(db, "ingestion_resume_rejected", session["account_id"], request_id, payload.note)
        return {"request_id": request_id, "status": "rejected"}

    try:
        # The conditional status transition is the single winner between competing decisions.
        # A database trigger changes the control row in the same SQLite statement/transaction.
        resumed = await db.prepare(
            """UPDATE identity_ingestion_resume_requests SET status='resumed'
               WHERE request_id=? AND status='pending_approval' AND expires_at>?
                 AND (SELECT COUNT(DISTINCT approver_account_id)
                      FROM identity_ingestion_resume_approvals
                      WHERE request_id=? AND decision='approve') >= 2
               RETURNING request_id"""
        ).bind(request_id, now.isoformat(), request_id).first()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Resume transition could not safely update the ingestion control; ingestion remains fail-closed",
        ) from None

    if resumed:
        await _audit(db, "ingestion_resumed", session["account_id"], "control",
                     f"two_person_approval:{request_id}")
        return {"request_id": request_id, "status": "resumed", "halted": False}

    current = await db.prepare(
        "SELECT status,expires_at FROM identity_ingestion_resume_requests WHERE request_id=?"
    ).bind(request_id).first()
    if not current or current["status"] != "pending_approval" or current["expires_at"] <= now.isoformat():
        raise HTTPException(status_code=409, detail="Resume request was already decided or expired")
    approvals = await db.prepare(
        """SELECT COUNT(DISTINCT approver_account_id) AS total
           FROM identity_ingestion_resume_approvals
           WHERE request_id=? AND decision='approve'"""
    ).bind(request_id).first()
    return {"request_id": request_id, "status": "pending_approval",
            "approvals_received": int(approvals["total"]), "approvals_required": 2}


@router.get("/v1/admin/identity-ingestion/status")
async def ingestion_status(session=Depends(require_admin)):
    row = await worker_env.DB.prepare(
        "SELECT halted,reason,updated_at FROM identity_ingestion_controls WHERE control_id=1"
    ).first()
    return {
        "halted": bool(row and row["halted"]) or str(getattr(worker_env, "EI_INGESTION_KILL_SWITCH", "") or "") == "1",
        "reason": row["reason"] if row else None, "updated_at": row["updated_at"] if row else None,
        "real_ingestion_enabled": False, "modes": list(MODES),
    }


class GatedEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identifier_kind: Literal["email", "phone"]
    identifier_hmac: str = Field(pattern=r"^[a-f0-9]{64}$")
    key_version: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,32}$")
    incident_reference: str
    source_id: str
    source_reference: str
    data_flags: list[str] = Field(min_length=1, max_length=20)

    @field_validator("incident_reference", "source_reference")
    @classmethod
    def fixture_only(cls, value: str) -> str:
        if not _FIXTURE.fullmatch(value):
            raise ValueError("Only synthetic fixture references are accepted")
        return value

    @field_validator("data_flags")
    @classmethod
    def flags(cls, values: list[str]) -> list[str]:
        if any(v not in _FLAGS for v in values):
            raise ValueError("Unsupported data category")
        return sorted(set(values))


class GatedImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["org_hashed_list", "authorised_dataset"]
    request_id: str = Field(min_length=8, max_length=64)
    source_id: str
    provenance_reference: str
    dataset_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    dataset_signature: str = Field(pattern=r"^[a-f0-9]{64}$")
    key_versions: dict[str, str]
    primary_approver: str = Field(min_length=3, max_length=100)
    secondary_approver: str = Field(min_length=3, max_length=100)
    records_examined: int = Field(ge=1, le=1000)
    index_entries: list[GatedEntry] = Field(min_length=1, max_length=2000)
    index_entry_count: int = Field(ge=1, le=2000)
    raw_data_persisted: Literal[False]
    raw_data_returned: Literal[False]
    real_ingestion_enabled: Literal[False]
    data_origin: Literal["synthetic"]


def _authenticate(value: str | None) -> None:
    expected = str(getattr(worker_env, "EI_SYNTHETIC_IDENTITY_INGEST_TOKEN", "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Gated identity import is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


@router.post("/internal/v1/identity-index/gated-import")
async def gated_import(request: Request, authorization: str | None = Header(default=None)):
    _authenticate(authorization)
    db = worker_env.DB
    await ensure_not_halted(db)
    try:
        raw = json.loads(await request.body())
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid body") from None
    # Any non-synthetic source is refused unconditionally, whatever else the payload claims.
    source_id = raw.get("source_id") if isinstance(raw, dict) else None
    if not isinstance(source_id, str) or not source_id.startswith("synthetic-") or raw.get("data_origin") != "synthetic":
        raise HTTPException(status_code=423, detail="real_ingestion_disabled")
    try:
        payload = GatedImport.model_validate(raw)
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid import payload") from None
    if payload.index_entry_count != len(payload.index_entries):
        raise HTTPException(status_code=422, detail="Index entry count does not match payload")
    if set(payload.key_versions) - {"email", "phone"} or not payload.key_versions:
        raise HTTPException(status_code=422, detail="Unsupported key-version channel")
    for entry in payload.index_entries:
        if (entry.source_id != payload.source_id or entry.source_reference != payload.provenance_reference
                or payload.key_versions.get(entry.identifier_kind) != entry.key_version):
            raise HTTPException(status_code=422, detail="Index entry does not match import")

    signing_key = str(getattr(worker_env, "EI_DATASET_SIGNING_KEY", "") or "")
    if len(signing_key) < 32:
        raise HTTPException(status_code=503, detail="Dataset signature verification is not configured")
    signed = {
        "mode": payload.mode, "source_id": payload.source_id, "provenance_reference": payload.provenance_reference,
        "dataset_sha256": payload.dataset_sha256, "key_versions": payload.key_versions,
        "primary_approver": payload.primary_approver, "secondary_approver": payload.secondary_approver,
        "records_examined": payload.records_examined,
        "index_entries": [entry.model_dump() for entry in payload.index_entries],
    }
    message = (f"exposure-intelligence:{payload.mode}-index-output:v1:"
               + json.dumps(signed, sort_keys=True, separators=(",", ":"))).encode()
    if not hmac.compare_digest(hmac.new(signing_key.encode(), message, "sha256").hexdigest(), payload.dataset_signature):
        raise HTTPException(status_code=403, detail="Dataset signature is invalid")

    now = _now()
    run = await db.prepare(
        """SELECT r.provenance_id,r.dataset_sha256,r.mode,r.expires_at,p.source_reference
           FROM identity_ingestion_run_requests r
           JOIN identity_ingestion_provenance p ON p.provenance_id=r.provenance_id
           WHERE r.request_id=? AND r.status='approved'"""
    ).bind(payload.request_id).first()
    if (not run or run["mode"] != payload.mode or run["expires_at"] <= now.isoformat()
            or not hmac.compare_digest(run["dataset_sha256"], payload.dataset_sha256)
            or run["source_reference"] != payload.provenance_reference):
        raise HTTPException(status_code=409, detail="No approved run matches this import")
    approvers = {r["approver_account_id"] for r in (await db.prepare(
        "SELECT approver_account_id FROM identity_ingestion_run_approvals WHERE request_id=? AND decision='approve'"
    ).bind(payload.request_id).all()).results}
    if approvers != {payload.primary_approver, payload.secondary_approver} or len(approvers) != 2:
        raise HTTPException(status_code=409, detail="Approvers do not match the recorded approvals")

    # Re-check the kill switch at the moment of execution, immediately before the run is consumed, so a
    # halt issued after the request was queued or while this import was being verified still wins.
    await ensure_not_halted(db)
    consumed = await db.prepare(
        """UPDATE identity_ingestion_run_requests SET status='consumed',consumed_at=?
           WHERE request_id=? AND status='approved' RETURNING request_id"""
    ).bind(now.isoformat(), payload.request_id).first()
    if not consumed:
        raise HTTPException(status_code=409, detail="Run already consumed")
    run_id = str(uuid4())
    expires = (now + INDEX_TTL).isoformat()
    statements = [db.prepare(
        """INSERT INTO identity_ingestion_runs
           (run_id,provenance_id,mode,data_origin,dataset_sha256,dataset_signature,email_key_version,
            phone_key_version,primary_approver,secondary_approver,status,records_examined,
            index_entries_written,raw_data_persisted,created_at)
           VALUES (?,?,?,'synthetic',?,?,?,?,?,?,'completed',?,?,0,?)"""
    ).bind(run_id, run["provenance_id"], payload.mode, payload.dataset_sha256, payload.dataset_signature,
           payload.key_versions.get("email"), payload.key_versions.get("phone"),
           payload.primary_approver, payload.secondary_approver, payload.records_examined,
           len(payload.index_entries), now.isoformat())]
    for entry in payload.index_entries:
        statements.append(db.prepare(
            """INSERT OR IGNORE INTO identity_exposure_index
               (index_entry_id,identifier_kind,identifier_hmac,key_version,incident_reference,source_id,
                source_reference,data_flags_json,provenance_id,created_at,expires_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)"""
        ).bind(str(uuid4()), entry.identifier_kind, entry.identifier_hmac, entry.key_version,
               entry.incident_reference, entry.source_id, entry.source_reference,
               json.dumps(entry.data_flags), run["provenance_id"], now.isoformat(), expires))
    await db.batch(statements)
    await _audit(db, "ingestion_run_imported", "system", payload.request_id,
                 f"mode={payload.mode};entries={len(payload.index_entries)};approvers={payload.primary_approver},{payload.secondary_approver}")
    return {"status": "imported", "run_id": run_id, "mode": payload.mode,
            "index_entries_written": len(payload.index_entries), "raw_data_persisted": False,
            "real_ingestion_enabled": False, "expires_at": expires}
