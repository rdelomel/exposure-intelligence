"""Governed metadata-only intake and analyst review for public breach reports.

This is intentionally separate from public security advisories and exposure claims.
No article bodies, credentials, raw leaked records, identity matching or claim creation.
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
from incident_investigation_api import create_from_report

router = APIRouter()
TOKEN_NAME = "EI_PUBLIC_BREACH_REPORT_TOKEN"
REFERENCE = re.compile(r"^report:[a-f0-9]{64}$")
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,99}$")
REPORT_TYPES = {"breach_disclosure", "ransomware_incident", "regulator_notice", "research_report", "other"}
STATUSES = {"accepted", "rejected", "duplicate"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _auth(value: str | None) -> None:
    expected = str(getattr(worker_env, TOKEN_NAME, "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Public breach report intake is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


def _url(value: object, field: str) -> str:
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
    required = {"source_id", "source_reference", "feed_url", "report_url", "publisher",
                "title", "report_type", "organisation_label", "incident_date", "published_at",
                "record_type", "requires_analyst_review"}
    if not isinstance(value, dict) or set(value) != required:
        raise HTTPException(status_code=422, detail="Report record fields are incomplete or unsupported")
    if value["record_type"] != "public_breach_report" or value["requires_analyst_review"] is not True:
        raise HTTPException(status_code=422, detail="Public breach reports require analyst review")
    source_id = value["source_id"]
    if not isinstance(source_id, str) or not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")
    reference = value["source_reference"]
    if not isinstance(reference, str) or not REFERENCE.fullmatch(reference):
        raise HTTPException(status_code=422, detail="Invalid opaque report reference")
    if not isinstance(value["report_type"], str) or value["report_type"] not in REPORT_TYPES:
        raise HTTPException(status_code=422, detail="Unsupported report_type")
    publisher, title = value["publisher"], value["title"]
    if not isinstance(publisher, str) or not 1 <= len(publisher.strip()) <= 200:
        raise HTTPException(status_code=422, detail="Invalid publisher")
    if not isinstance(title, str) or not 1 <= len(title.strip()) <= 300:
        raise HTTPException(status_code=422, detail="Invalid report title")
    organisation = value["organisation_label"]
    if organisation is not None and (not isinstance(organisation, str) or not 1 <= len(organisation.strip()) <= 200):
        raise HTTPException(status_code=422, detail="Invalid organisation label")
    incident_date = value["incident_date"]
    if incident_date is not None:
        if not isinstance(incident_date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", incident_date):
            raise HTTPException(status_code=422, detail="incident_date must be YYYY-MM-DD")
        try:
            datetime.strptime(incident_date, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(status_code=422, detail="incident_date is invalid")
    published = value["published_at"]
    if published is not None:
        if not isinstance(published, str) or len(published) > 80:
            raise HTTPException(status_code=422, detail="Invalid publication date")
        try:
            parsed = datetime.fromisoformat(published.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError
        except ValueError:
            raise HTTPException(status_code=422, detail="published_at must be timezone-aware")
    return {
        "source_id": source_id, "source_reference": reference,
        "feed_url": _url(value["feed_url"], "feed_url"),
        "report_url": _url(value["report_url"], "report_url"),
        "publisher": " ".join(publisher.split()), "title": " ".join(title.split()),
        "report_type": value["report_type"],
        "organisation_label": " ".join(organisation.split()) if organisation else None,
        "incident_date": incident_date, "published_at": published,
    }


@router.post("/internal/v1/public-breach-reports")
async def ingest_public_breach_reports(payload: dict, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not isinstance(payload, dict) or set(payload) != {"source_id", "records"}:
        raise HTTPException(status_code=422, detail="Expected source_id and records")
    source_id, records = payload["source_id"], payload["records"]
    if not isinstance(source_id, str) or not SAFE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="Invalid source_id")
    if not isinstance(records, list) or not 1 <= len(records) <= 50:
        raise HTTPException(status_code=422, detail="Expected 1-50 report records")
    clean = [_record(item) for item in records]
    if any(item["source_id"] != source_id for item in clean):
        raise HTTPException(status_code=422, detail="Mixed source IDs are not allowed")
    try:
        source = await require_approved_source(
            worker_env.DB, source_id, purpose="public_breach_reporting",
            expected_source_types={"public"}, require_enabled=True,
        )
    except SourceNotApproved:
        raise HTTPException(status_code=423, detail="Source is not approved and enabled for public breach reporting")
    approved_publishers = {str(source.get("display_name") or "").casefold(),
                           str(source.get("operator_name") or "").casefold()}
    for item in clean:
        if item["feed_url"] != source.get("source_url"):
            raise HTTPException(status_code=422, detail="feed_url does not match the approved source registry URL")
        if item["publisher"].casefold() not in approved_publishers:
            raise HTTPException(status_code=422, detail="publisher does not match the approved source registry")
    now = _now()
    inserted = 0
    for item in clean:
        observation_id = hashlib.sha256(f"{source_id}:{item['source_reference']}".encode()).hexdigest()
        existing = await worker_env.DB.prepare(
            "SELECT observation_id FROM public_breach_report_observations WHERE source_id=? AND source_reference=?"
        ).bind(source_id, item["source_reference"]).first()
        await worker_env.DB.prepare(
            """INSERT INTO public_breach_report_observations
               (observation_id,source_id,source_reference,feed_url,report_url,publisher,title,
                report_type,organisation_label,incident_date,published_at,first_observed_at,last_observed_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(source_id,source_reference) DO NOTHING"""
        ).bind(
            observation_id, source_id, item["source_reference"], item["feed_url"],
            item["report_url"], item["publisher"], item["title"], item["report_type"],
            item["organisation_label"], item["incident_date"], item["published_at"], now, now,
        ).run()
        if not existing:
            inserted += 1
            await create_from_report(observation_id)
    return {"received": len(clean), "inserted": inserted, "duplicates": len(clean) - inserted}


@router.get("/internal/v1/public-breach-reports")
async def list_public_breach_reports(
    status: str = Query(default="pending", pattern="^(pending|accepted|rejected|duplicate|all)$"),
    limit: int = Query(default=50, ge=1, le=100),
    authorization: str | None = Header(default=None),
):
    _auth(authorization)
    where = "" if status == "all" else "WHERE review_status=?"
    query = f"""SELECT observation_id,source_id,source_reference,feed_url,report_url,publisher,
                       title,report_type,organisation_label,incident_date,published_at,
                       review_status,reviewer_id,reviewer_note,reviewed_at,
                       first_observed_at,last_observed_at
                FROM public_breach_report_observations {where}
                ORDER BY COALESCE(published_at,first_observed_at) DESC LIMIT ?"""
    binds = [limit] if status == "all" else [status, limit]
    rows = await worker_env.DB.prepare(query).bind(*binds).all()
    return {"count": len(rows.results), "observations": [dict(row) for row in rows.results]}


@router.post("/internal/v1/public-breach-reports/{observation_id}/review")
async def review_public_breach_report(observation_id: str, payload: dict,
                                      authorization: str | None = Header(default=None)):
    _auth(authorization)
    if not re.fullmatch(r"[a-f0-9]{64}", observation_id):
        raise HTTPException(status_code=404, detail="Report observation not found")
    if not isinstance(payload, dict) or set(payload) != {"decision", "reviewer_id", "reviewer_note"}:
        raise HTTPException(status_code=422, detail="Expected decision, reviewer_id and reviewer_note")
    decision, reviewer, note = payload["decision"], payload["reviewer_id"], payload["reviewer_note"]
    if not isinstance(decision, str) or decision not in STATUSES:
        raise HTTPException(status_code=422, detail="Unsupported report review decision")
    if not isinstance(reviewer, str) or not 2 <= len(reviewer.strip()) <= 120:
        raise HTTPException(status_code=422, detail="Reviewer identity is required")
    if not isinstance(note, str) or not 1 <= len(note.strip()) <= 1000:
        raise HTTPException(status_code=422, detail="Reviewer note is required")
    reviewed_at = _now()
    await worker_env.DB.prepare(
        """UPDATE public_breach_report_observations
           SET review_status=?,reviewer_id=?,reviewer_note=?,reviewed_at=?,last_observed_at=?
           WHERE observation_id=? AND review_status='pending'"""
    ).bind(decision, reviewer.strip(), note.strip(), reviewed_at, reviewed_at, observation_id).run()
    row = await worker_env.DB.prepare(
        "SELECT review_status,reviewer_id,reviewed_at FROM public_breach_report_observations WHERE observation_id=?"
    ).bind(observation_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Report observation not found")
    if row["review_status"] != decision or row["reviewer_id"] != reviewer.strip() or row["reviewed_at"] != reviewed_at:
        raise HTTPException(status_code=409, detail="Report has already been reviewed")
    return {"observation_id": observation_id, "review_status": decision, "reviewed": True}
