"""Human review queue for unverified exposure observations.

Candidates contain publisher labels and provenance only. They are not customer
findings until an authorised reviewer confirms organisation/domain association.
"""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from urllib.parse import urlsplit
from fastapi import APIRouter, Header, HTTPException, Query
from workers import env as worker_env
from exposure_claim_pipeline import normalise_domain

router = APIRouter()
TOKEN_NAME = "EI_EXPOSURE_REVIEW_TOKEN"
HEX64 = re.compile(r"^[a-f0-9]{64}$")
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,99}$")


def _now():
    return datetime.now(timezone.utc).isoformat()


def _auth(value):
    expected = str(getattr(worker_env, TOKEN_NAME, "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Exposure review is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


def _url(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise HTTPException(status_code=422, detail="Invalid source URL")
    p = urlsplit(value)
    if p.scheme != "https" or not p.hostname or p.username or p.password:
        raise HTTPException(status_code=422, detail="Source URL must be HTTPS without credentials")
    return value


def _text(value, field, limit):
    if not isinstance(value, str):
        raise HTTPException(status_code=422, detail=f"Invalid {field}")
    value = " ".join(value.split()).strip()
    if not value or len(value) > limit:
        raise HTTPException(status_code=422, detail=f"Invalid {field}")
    return value


@router.post("/internal/v1/exposure-review/candidates")
async def submit_candidate(payload: dict, authorization: str | None = Header(default=None)):
    _auth(authorization)
    allowed = {"source_id","source_family","source_reference","source_url",
               "publisher_label","publisher_actor","published_at","submitted_by","consent_confirmed"}
    if not isinstance(payload, dict) or set(payload) != allowed:
        raise HTTPException(status_code=422, detail="Candidate fields are incomplete or unsupported")
    source_id = _text(payload["source_id"], "source_id", 100)
    if not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")
    family = payload["source_family"]
    if family not in {"ransomware_dls","public_telegram","licensed_feed"}:
        raise HTTPException(status_code=422, detail="Unsupported source family")
    reference = _text(payload["source_reference"], "source_reference", 160)
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", reference):
        raise HTTPException(status_code=422, detail="Invalid opaque source reference")
    label = _text(payload["publisher_label"], "publisher_label", 200)
    actor = payload["publisher_actor"]
    if actor is not None:
        actor = _text(actor, "publisher_actor", 120)
    published = payload["published_at"]
    if published is not None:
        if not isinstance(published, str) or len(published) > 80:
            raise HTTPException(status_code=422, detail="Invalid published_at")
        try:
            parsed = datetime.fromisoformat(published.replace("Z","+00:00"))
            if parsed.tzinfo is None: raise ValueError()
        except ValueError:
            raise HTTPException(status_code=422, detail="published_at must be timezone-aware ISO-8601")
    submitter = _text(payload["submitted_by"], "submitted_by", 120)
    source_url = _url(payload["source_url"])
    consent = payload["consent_confirmed"]
    if type(consent) is not bool:
        raise HTTPException(status_code=422, detail="consent_confirmed must be boolean")
    if family == "public_telegram":
        parsed_source = urlsplit(source_url)
        if parsed_source.hostname not in {"t.me", "www.t.me"} or consent is not True:
            raise HTTPException(status_code=422, detail="Telegram references must be user-submitted with explicit consent and a public t.me permalink")
    elif consent:
        raise HTTPException(status_code=422, detail="Consent flag is only used for Telegram user submissions")
    candidate_id = hashlib.sha256(f"{source_id}:{reference}".encode()).hexdigest()
    now = _now()
    # Candidate intake never activates a source and never creates an exposure claim.
    await worker_env.DB.prepare(
        """INSERT INTO exposure_review_candidates
           (candidate_id,source_id,source_family,source_reference,source_url,
            publisher_label,publisher_actor,published_at,submitted_by,consent_confirmed,review_status,
            created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,'pending',?,?)
           ON CONFLICT(source_id,source_reference) DO NOTHING"""
    ).bind(candidate_id,source_id,family,reference,source_url,label,actor,published,
           submitter,1 if consent else 0,now,now).run()
    row = await worker_env.DB.prepare(
        "SELECT candidate_id, review_status FROM exposure_review_candidates WHERE source_id=? AND source_reference=?"
    ).bind(source_id,reference).first()
    return {"candidate_id": row["candidate_id"], "review_status": row["review_status"]}


@router.get("/internal/v1/exposure-review/candidates")
async def list_candidates(
    status: str = Query(default="pending", pattern="^(pending|approved|rejected|duplicate|all)$"),
    source_id: str | None = Query(default=None, min_length=2, max_length=100),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    authorization: str | None = Header(default=None),
):
    """List review candidates with bounded status/source filters and offset pagination."""
    _auth(authorization)
    if source_id is not None and not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")

    filters = []
    params = []
    if status != "all":
        filters.append("review_status = ?")
        params.append(status)
    if source_id is not None:
        filters.append("source_id = ?")
        params.append(source_id)
    where = ("WHERE " + " AND ".join(filters)) if filters else ""
    total = await worker_env.DB.prepare(
        f"SELECT COUNT(*) AS total FROM exposure_review_candidates {where}"
    ).bind(*params).first()
    rows = await worker_env.DB.prepare(
        f"""SELECT candidate_id,source_id,source_family,source_reference,source_url,
                   publisher_label,publisher_actor,published_at,submitted_by,consent_confirmed,
                   review_status,created_at FROM exposure_review_candidates
            {where} ORDER BY created_at DESC, candidate_id DESC LIMIT ? OFFSET ?"""
    ).bind(*params, limit, offset).all()
    candidates = rows.results
    total_count = int(total["total"]) if total else 0
    return {
        "count": len(candidates),
        "total": total_count,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(candidates) < total_count,
        "candidates": candidates,
    }


@router.post("/internal/v1/exposure-review/candidates/{candidate_id}/decision")
async def decide_candidate(candidate_id: str, payload: dict,
                           authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not HEX64.fullmatch(candidate_id):
        raise HTTPException(status_code=422, detail="Invalid candidate ID")
    if not isinstance(payload, dict) or set(payload) != {"decision","reviewer_id","reviewer_note","organisation","domains"}:
        raise HTTPException(status_code=422, detail="Decision fields are incomplete or unsupported")
    decision = payload["decision"]
    if decision not in {"approved","rejected","duplicate"}:
        raise HTTPException(status_code=422, detail="Unsupported review decision")
    reviewer = _text(payload["reviewer_id"],"reviewer_id",120)
    note = _text(payload["reviewer_note"],"reviewer_note",500)
    organisation = payload["organisation"]
    domains = payload["domains"]
    if decision == "approved":
        organisation = _text(organisation,"organisation",200)
        if not isinstance(domains,list) or not domains or len(domains)>20:
            raise HTTPException(status_code=422, detail="Approved candidates require reviewed domains")
        try:
            domains = sorted(set(normalise_domain(d) for d in domains))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
    else:
        if organisation is not None or domains not in (None, []):
            raise HTTPException(status_code=422, detail="Rejected/duplicate candidates cannot carry domains")
        domains = None
    now = _now()
    updated = await worker_env.DB.prepare(
        """UPDATE exposure_review_candidates SET review_status=?,reviewer_id=?,reviewed_at=?,
           reviewer_note=?,organisation=?,reviewed_domains_json=?,updated_at=?
           WHERE candidate_id=? AND review_status='pending'
           RETURNING candidate_id"""
    ).bind(decision,reviewer,now,note,organisation,
           json.dumps(domains) if domains is not None else None,now,candidate_id).first()
    if not updated:
        row = await worker_env.DB.prepare(
            "SELECT review_status FROM exposure_review_candidates WHERE candidate_id=?"
        ).bind(candidate_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Candidate not found")
        raise HTTPException(status_code=409, detail="Candidate has already been reviewed")
    return {"candidate_id":candidate_id,"review_status":decision,
            "claim_created":False,"note":"Approval records analyst review only; claim ingestion remains a separate authorised step."}


@router.get("/internal/v1/exposure-review/sources/{source_id}/poll-config")
async def get_poll_config(source_id: str, authorization: str | None = Header(default=None)):
    """Return a minimal, current approval snapshot for the isolated poller."""
    _auth(authorization)
    if not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")
    row = await worker_env.DB.prepare(
        """SELECT source_id,source_type,permission_status,enabled,permitted_purposes_json,
                  permission_basis,terms_url,last_reviewed_at,review_due_at
           FROM source_registry WHERE source_id=?"""
    ).bind(source_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source is not registered")
    health = await worker_env.DB.prepare(
        "SELECT last_attempt_at FROM exposure_source_health WHERE source_id=?"
    ).bind(source_id).first()
    last_poll_epoch = 0.0
    if health and health["last_attempt_at"]:
        try:
            last_poll_epoch = datetime.fromisoformat(health["last_attempt_at"].replace("Z","+00:00")).timestamp()
        except (TypeError,ValueError):
            raise HTTPException(status_code=423, detail="Source poll history is invalid")
    try:
        purposes = json.loads(row["permitted_purposes_json"] or "[]")
    except (TypeError,ValueError):
        raise HTTPException(status_code=423, detail="Source purpose metadata is invalid")
    # Disabled and pending sources are still represented as a fail-closed config;
    # the poller will skip them without making a network request.
    return {
        "source_id":row["source_id"],"source_type":row["source_type"],
        "permission_status":row["permission_status"],"enabled":bool(row["enabled"]),
        "permitted_purposes":purposes,"permission_basis":row["permission_basis"],
        "terms_url":row["terms_url"],"last_reviewed_at":row["last_reviewed_at"],
        "review_due_at":row["review_due_at"],"last_poll_epoch":last_poll_epoch,
    }
