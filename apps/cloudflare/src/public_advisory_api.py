"""Manual governed intake and human review for public security advisory metadata.

Advisories are kept separate from exposure claims: no organisation/domain
association, AI classification, customer finding or automated approval occurs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import re
from urllib.parse import urlsplit

from fastapi import APIRouter, Header, HTTPException, Query
from workers import env as worker_env
from source_registry_governance import SourceNotApproved, require_approved_source

router = APIRouter()
TOKEN_NAME = "EI_PUBLIC_ADVISORY_TOKEN"
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,99}$")
REFERENCE = re.compile(r"^advisory:[a-f0-9]{64}$")
STATUSES = {"accepted", "rejected", "duplicate"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _auth(value: str | None) -> None:
    expected = str(getattr(worker_env, TOKEN_NAME, "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Public advisory intake is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


def _https_url(value: object, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise HTTPException(status_code=422, detail=f"Invalid {field}")
    try:
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail=f"{field} must be HTTPS without credentials")
    return value


def _record(value: object) -> dict:
    required = {"source_id", "source_family", "source_reference", "feed_url",
                "publisher", "title", "published_at", "advisory_url",
                "record_type", "requires_analyst_review"}
    if not isinstance(value, dict) or set(value) != required:
        raise HTTPException(status_code=422, detail="Advisory record fields are incomplete or unsupported")
    if value["source_family"] != "public_disclosure" or value["record_type"] != "public_advisory":
        raise HTTPException(status_code=422, detail="Unsupported advisory record type")
    if value["requires_analyst_review"] is not True:
        raise HTTPException(status_code=422, detail="Analyst review is mandatory")
    source_id = value["source_id"]
    if not isinstance(source_id, str) or not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")
    reference = value["source_reference"]
    if not isinstance(reference, str) or not REFERENCE.fullmatch(reference):
        raise HTTPException(status_code=422, detail="Invalid opaque advisory reference")
    publisher, title = value["publisher"], value["title"]
    if not isinstance(publisher, str) or not 1 <= len(publisher.strip()) <= 200:
        raise HTTPException(status_code=422, detail="Invalid publisher")
    if not isinstance(title, str) or not 1 <= len(title.strip()) <= 300:
        raise HTTPException(status_code=422, detail="Invalid advisory title")
    published = value["published_at"]
    if published is not None:
        if not isinstance(published, str) or len(published) > 80:
            raise HTTPException(status_code=422, detail="Invalid publication date")
        try:
            dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                raise ValueError
        except ValueError:
            raise HTTPException(status_code=422, detail="Publication date must be timezone-aware")
    return {
        "source_id": source_id, "source_reference": reference,
        "feed_url": _https_url(value["feed_url"], "feed_url"),
        "advisory_url": _https_url(value["advisory_url"], "advisory_url"),
        "publisher": " ".join(publisher.split()),
        "title": " ".join(title.split()),
        "published_at": published,
    }


@router.post("/internal/v1/public-advisories")
async def ingest_public_advisories(payload: dict, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not isinstance(payload, dict) or set(payload) != {"source_id", "records"}:
        raise HTTPException(status_code=422, detail="Expected source_id and records")
    source_id, records = payload["source_id"], payload["records"]
    if not isinstance(source_id, str) or not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")
    if not isinstance(records, list) or not 1 <= len(records) <= 50:
        raise HTTPException(status_code=422, detail="Expected 1-50 advisory records")
    clean = [_record(record) for record in records]
    if any(record["source_id"] != source_id for record in clean):
        raise HTTPException(status_code=422, detail="Mixed source IDs are not allowed")
    try:
        await require_approved_source(
            worker_env.DB, source_id, purpose="public_advisory_monitoring",
            expected_source_types={"public"}, require_enabled=False,
        )
    except SourceNotApproved:
        raise HTTPException(status_code=423, detail="Source is not approved for public advisory monitoring")
    now = _now()
    inserted = 0
    for record in clean:
        observation_id = hashlib.sha256(
            f"{source_id}:{record['source_reference']}".encode()
        ).hexdigest()
        existing = await worker_env.DB.prepare(
            "SELECT observation_id FROM public_advisory_observations WHERE source_id=? AND source_reference=?"
        ).bind(source_id, record["source_reference"]).first()
        await worker_env.DB.prepare(
            """INSERT INTO public_advisory_observations
               (observation_id,source_id,source_reference,feed_url,advisory_url,
                publisher,title,published_at,first_observed_at,last_observed_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(source_id,source_reference) DO NOTHING"""
        ).bind(
            observation_id, source_id, record["source_reference"], record["feed_url"],
            record["advisory_url"], record["publisher"], record["title"],
            record["published_at"], now, now,
        ).run()
        if not existing:
            inserted += 1
    return {"received": len(clean), "inserted": inserted, "duplicates": len(clean) - inserted}


@router.get("/internal/v1/public-advisories")
async def list_public_advisories(
    status: str = Query(default="pending", pattern="^(pending|accepted|rejected|duplicate|all)$"),
    limit: int = Query(default=50, ge=1, le=100),
    authorization: str | None = Header(default=None),
):
    _auth(authorization)
    where = "" if status == "all" else "WHERE review_status = ?"
    query = f"""SELECT observation_id,source_id,source_reference,feed_url,advisory_url,
                       publisher,title,published_at,review_status,reviewer_id,
                       reviewer_note,reviewed_at,first_observed_at,last_observed_at
                FROM public_advisory_observations {where}
                ORDER BY COALESCE(published_at, first_observed_at) DESC LIMIT ?"""
    binds = [limit] if status == "all" else [status, limit]
    result = await worker_env.DB.prepare(query).bind(*binds).all()
    return {"count": len(result.results), "observations": [dict(row) for row in result.results]}


@router.post("/internal/v1/public-advisories/{observation_id}/review")
async def review_public_advisory(
    observation_id: str, payload: dict,
    authorization: str | None = Header(default=None),
):
    _auth(authorization)
    if not re.fullmatch(r"[a-f0-9]{64}", observation_id):
        raise HTTPException(status_code=404, detail="Advisory observation not found")
    if not isinstance(payload, dict) or set(payload) != {"decision", "reviewer_id", "reviewer_note"}:
        raise HTTPException(status_code=422, detail="Expected decision, reviewer_id and reviewer_note")
    decision, reviewer, note = payload["decision"], payload["reviewer_id"], payload["reviewer_note"]
    if not isinstance(decision, str) or decision not in STATUSES:
        raise HTTPException(status_code=422, detail="Unsupported review decision")
    if not isinstance(reviewer, str) or not 1 <= len(reviewer.strip()) <= 120:
        raise HTTPException(status_code=422, detail="Reviewer identity is required")
    if not isinstance(note, str) or not 1 <= len(note.strip()) <= 1000:
        raise HTTPException(status_code=422, detail="Reviewer note is required")
    reviewed_at = _now()
    await worker_env.DB.prepare(
        """UPDATE public_advisory_observations
           SET review_status=?, reviewer_id=?, reviewer_note=?, reviewed_at=?, last_observed_at=?
           WHERE observation_id=? AND review_status='pending'"""
    ).bind(decision, reviewer.strip(), note.strip(), reviewed_at, reviewed_at, observation_id).run()
    row = await worker_env.DB.prepare(
        "SELECT review_status, reviewer_id, reviewed_at FROM public_advisory_observations WHERE observation_id=?"
    ).bind(observation_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Advisory observation not found")
    if row["review_status"] != decision or row["reviewer_id"] != reviewer.strip() or row["reviewed_at"] != reviewed_at:
        raise HTTPException(status_code=409, detail="Advisory has already been reviewed")
    return {"observation_id": observation_id, "review_status": decision, "reviewed": True}
