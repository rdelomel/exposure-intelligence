"""Incident-led, purpose-gated research task queue for operational channel crawlers.

News observations create candidate investigations. The queue dispatches bounded metadata
research tasks to independently operated channel workers; it never fetches restricted
sources itself and never creates exposure claims.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import re
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env
from source_registry_governance import SourceNotApproved, require_approved_source
from incident_source_runtime_controls import claim_source, record_source_result

router = APIRouter(prefix="/internal/v1/incident-investigations")
TOKEN_NAME = "EI_INCIDENT_RESEARCH_TOKEN"
CHANNELS = ("open_web", "public_telegram", "deep_web", "dark_web")
CHANNEL_TYPES = {
    "open_web": {"public"},
    "public_telegram": {"community"},
    "deep_web": {"commercial", "community"},
    "dark_web": {"dark_web"},
}
BREACH_TERMS = re.compile(
    r"\b(data breach|data breach|cyber.?attack|ransomware|data leak|"
    r"personal information exposed|customer data exposed|records stolen|"
    r"unauthori[sz]ed access|security incident|data exfiltrat|hacked|"
    r"breach notice|breach disclosure)\b", re.I,
)
SAFE_REFERENCE = re.compile(r"^[A-Za-z0-9._:/-]{1,180}$")
SAFE_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _now()).astimezone(timezone.utc).isoformat()


async def _changes(db, result) -> int:
    meta = getattr(result, "meta", None)
    value = getattr(meta, "changes", None)
    if value is not None:
        return int(value)
    row = await db.prepare("SELECT changes() AS n").first()
    return int(row["n"]) if row else 0


def _auth(value: str | None) -> None:
    expected = str(getattr(worker_env, TOKEN_NAME, "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Incident research integration is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


def _channel_for_source(source: dict) -> str | None:
    label = str(source.get("channel_name") or "").casefold().replace("-", "_")
    if "telegram" in label:
        return "public_telegram"
    if "deep" in label:
        return "deep_web"
    if "dark" in label or "onion" in label or source.get("source_type") == "dark_web":
        return "dark_web"
    if "web" in label or "media" in label or "disclosure" in label:
        return "open_web"
    return None


def _query_bundle(report: dict) -> dict:
    title = " ".join(str(report["title"]).split())[:300]
    organisation = report.get("organisation_label")
    terms = [title]
    if organisation:
        terms.insert(0, str(organisation)[:200])
    return {
        "incident_title": title,
        "organisation": organisation,
        "incident_date": report.get("incident_date"),
        "published_at": report.get("published_at"),
        "search_terms": terms,
        "trigger_source_id": report["source_id"],
        "trigger_source_reference": report["source_reference"],
        "scope": "approved_sources_only",
        "collection": "metadata_only",
        "prohibited": ["credentials", "raw_personal_data", "leaked_records", "private_group_content", "article_bodies"],
    }


async def create_from_report(observation_id: str) -> dict | None:
    """Create/deduplicate a candidate and queue only channels with approved research sources."""
    db = worker_env.DB
    report = await db.prepare(
        """SELECT observation_id,source_id,source_reference,report_url,publisher,title,
                  report_type,organisation_label,incident_date,published_at
           FROM public_breach_report_observations WHERE observation_id=?"""
    ).bind(observation_id).first()
    if not report or not BREACH_TERMS.search(str(report["title"])):
        return None

    title_key = " ".join(str(report["title"]).casefold().split())
    organisation_key = " ".join(str(report["organisation_label"] or "").casefold().split())
    incident_key = sha256((organisation_key + "|" + (report["incident_date"] or "") + "|" + title_key).encode()).hexdigest()
    incident_id = sha256(("incident:" + incident_key).encode()).hexdigest()
    now = _iso()
    await db.prepare(
        """INSERT INTO incident_investigations
           (incident_id,incident_key,title,organisation_label,incident_date,status,
            trigger_observation_id,created_at,updated_at)
           VALUES (?,?,?,?,?,'candidate',?,?,?)
           ON CONFLICT(incident_key) DO NOTHING"""
    ).bind(incident_id, incident_key, report["title"], report["organisation_label"],
           report["incident_date"], observation_id, now, now).run()
    incident = await db.prepare(
        "SELECT incident_id FROM incident_investigations WHERE incident_key=?"
    ).bind(incident_key).first()
    incident_id = incident["incident_id"]
    await db.prepare(
        """INSERT OR IGNORE INTO incident_investigation_reports
           (incident_id,observation_id,linked_at) VALUES (?,?,?)"""
    ).bind(incident_id, observation_id, now).run()

    if str(getattr(worker_env, "EI_INCIDENT_RESEARCH_ENABLED", "")).casefold() != "true":
        return {"incident_id": incident_id, "status": "candidate", "tasks_queued": 0, "dispatch": "disabled"}

    sources = (await db.prepare(
        """SELECT * FROM source_registry
           WHERE enabled=1 AND permission_status='approved'
           ORDER BY source_id LIMIT 200"""
    ).all()).results
    eligible = {channel: [] for channel in CHANNELS}
    for source in sources:
        channel = _channel_for_source(dict(source))
        if not channel:
            continue
        try:
            approved = await require_approved_source(
                db, source["source_id"], purpose="incident_research",
                expected_source_types=CHANNEL_TYPES[channel], require_enabled=True,
            )
        except SourceNotApproved:
            continue
        if len(eligible[channel]) < 20:
            eligible[channel].append(approved["source_id"])

    bundle = _query_bundle(dict(report))
    queued = 0
    for channel in CHANNELS:
        source_ids = eligible[channel]
        task_status = "queued" if source_ids else "skipped"
        error_code = None if source_ids else "no_approved_sources"
        task_id = str(uuid4())
        result = await db.prepare(
            """INSERT INTO incident_research_tasks
               (task_id,incident_id,channel,source_ids_json,query_bundle_json,status,
                error_code,created_at)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(incident_id,channel) DO UPDATE SET
                 source_ids_json=excluded.source_ids_json,
                 query_bundle_json=excluded.query_bundle_json,
                 status=excluded.status,error_code=excluded.error_code,
                 created_at=excluded.created_at
               WHERE incident_research_tasks.status='skipped' AND excluded.status='queued'"""
        ).bind(task_id, incident_id, channel, json.dumps(source_ids),
               json.dumps(bundle, sort_keys=True), task_status, error_code, now).run()
        changes = await _changes(db, result)
        queued += int(bool(changes) and task_status == "queued")
    queued = int((await db.prepare(
        "SELECT COUNT(*) AS n FROM incident_research_tasks WHERE incident_id=? AND status='queued'"
    ).bind(incident_id).first())["n"])
    await db.prepare(
        """UPDATE incident_investigations SET
             status=CASE WHEN ? > 0 THEN 'queued' ELSE status END,updated_at=?
           WHERE incident_id=?"""
    ).bind(queued, now, incident_id).run()
    status = "queued" if queued else "candidate"
    return {"incident_id": incident_id, "status": status,
            "tasks_queued": queued, "channels_with_sources": [k for k, v in eligible.items() if v]}


class ClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    worker_id: str = Field(min_length=3, max_length=100)


class EvidenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source_id: str = Field(min_length=2, max_length=100)
    source_reference: str = Field(min_length=1, max_length=180)
    source_url: str = Field(min_length=8, max_length=2048)
    title: str = Field(min_length=1, max_length=300)
    evidence_type: str = Field(pattern="^(official_disclosure|media_report|regulator_notice|threat_actor_claim|technical_indicator|other)$")
    reported_status: str = Field(pattern="^(confirmed_by_source|reported|unverified_claim|unknown)$")
    incident_date: str | None = Field(default=None, max_length=10)
    data_categories: list[str] = Field(default_factory=lambda: ["unknown"], max_length=12)
    confidence: int = Field(ge=0, le=100)
    observed_at: str = Field(min_length=20, max_length=80)

    @field_validator("source_reference")
    @classmethod
    def _validate_reference(cls, value: str) -> str:
        if not SAFE_REFERENCE.fullmatch(value):
            raise ValueError("Invalid source reference")
        return value

    @field_validator("incident_date")
    @classmethod
    def _validate_date(cls, value: str | None) -> str | None:
        if value is not None and not SAFE_DATE.fullmatch(value):
            raise ValueError("incident_date must be YYYY-MM-DD")
        if value is not None:
            datetime.strptime(value, "%Y-%m-%d")
        return value


class ResultRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker_id: str = Field(min_length=3, max_length=100)
    observations: list[EvidenceInput] = Field(default_factory=list, max_length=20)
    status: str = Field(default="completed", pattern="^(completed|failed|partial)$")
    error_code: str | None = Field(default=None, pattern="^[a-z0-9_]{1,80}$")


@router.get("")
async def list_incidents(
    status: str = Query(default="all", pattern="^(all|candidate|queued|running|completed|reviewed|rejected)$"),
    limit: int = Query(default=50, ge=1, le=100),
    authorization: str | None = Header(default=None),
):
    _auth(authorization)
    where = "" if status == "all" else "WHERE i.status=?"
    binds = [limit] if status == "all" else [status, limit]
    rows = (await worker_env.DB.prepare(
        f"""SELECT i.*,COUNT(DISTINCT r.observation_id) AS report_count,
                   COUNT(DISTINCT t.task_id) AS task_count,
                   COUNT(DISTINCT e.evidence_id) AS evidence_count
            FROM incident_investigations i
            LEFT JOIN incident_investigation_reports r ON r.incident_id=i.incident_id
            LEFT JOIN incident_research_tasks t ON t.incident_id=i.incident_id
            LEFT JOIN incident_research_observations e ON e.incident_id=i.incident_id
            {where} GROUP BY i.incident_id ORDER BY i.created_at DESC LIMIT ?"""
    ).bind(*binds).all()).results
    return {"count": len(rows), "incidents": [dict(row) for row in rows]}


@router.post("/{incident_id}/dispatch")
async def dispatch_incident(incident_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if str(getattr(worker_env, "EI_INCIDENT_RESEARCH_ENABLED", "")).casefold() != "true":
        raise HTTPException(status_code=423, detail="Incident research dispatch is disabled")
    incident = await worker_env.DB.prepare(
        "SELECT trigger_observation_id FROM incident_investigations WHERE incident_id=?"
    ).bind(incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident investigation not found")
    result = await create_from_report(incident["trigger_observation_id"])
    if result is None:
        raise HTTPException(status_code=409, detail="Incident no longer qualifies for automated research")
    return result


@router.get("/tasks")
async def list_tasks(
    channel: str = Query(..., pattern="^(open_web|public_telegram|deep_web|dark_web)$"),
    status: str = Query(default="queued", pattern="^(queued|claimed|completed|failed|skipped|all)$"),
    limit: int = Query(default=20, ge=1, le=100),
    authorization: str | None = Header(default=None),
):
    _auth(authorization)
    now = _iso()
    await worker_env.DB.prepare(
        """UPDATE incident_research_tasks
           SET status='queued',worker_id=NULL,lease_expires_at=NULL,started_at=NULL
           WHERE channel=? AND status='claimed' AND lease_expires_at<=? AND attempts<20"""
    ).bind(channel, now).run()
    await worker_env.DB.prepare(
        """UPDATE incident_research_tasks SET status='failed',error_code='lease_attempts_exhausted',
                  completed_at=?,lease_expires_at=NULL
           WHERE channel=? AND status='claimed' AND lease_expires_at<=? AND attempts>=20"""
    ).bind(now, channel, now).run()
    where = "WHERE t.channel=?" + ("" if status == "all" else " AND t.status=?")
    binds = [channel, limit] if status == "all" else [channel, status, limit]
    rows = (await worker_env.DB.prepare(
        f"""SELECT t.task_id,t.incident_id,t.channel,t.source_ids_json,t.query_bundle_json,
                   t.status,t.attempts,t.created_at,t.started_at,t.lease_expires_at,
                   i.title AS incident_title,i.organisation_label,i.incident_date
            FROM incident_research_tasks t JOIN incident_investigations i ON i.incident_id=t.incident_id
            {where} ORDER BY t.created_at LIMIT ?"""
    ).bind(*binds).all()).results
    tasks = []
    for row in rows:
        item = dict(row)
        item["source_ids"] = json.loads(item.pop("source_ids_json"))
        item["query_bundle"] = json.loads(item.pop("query_bundle_json"))
        # Return only the minimum source descriptor required by the matching channel
        # worker. Revalidate approval here and again when evidence is submitted.
        item["sources"] = []
        for source_id in item["source_ids"]:
            try:
                source = await require_approved_source(
                    worker_env.DB, source_id, purpose="incident_research",
                    expected_source_types=CHANNEL_TYPES[channel], require_enabled=True,
                )
            except SourceNotApproved:
                continue
            source_url = str(source.get("source_url") or "")
            parsed_source_url = urlsplit(source_url)
            if (not parsed_source_url.hostname or parsed_source_url.username
                    or parsed_source_url.password or parsed_source_url.query
                    or parsed_source_url.fragment):
                continue
            descriptor = {
                "source_id": source_id,
                "source_url": source_url,
                "channel_name": source.get("channel_name"),
                "source_type": source.get("source_type"),
            }
            if channel == "deep_web" and source.get("query_profile_json"):
                try:
                    query_profile = json.loads(source["query_profile_json"])
                except (TypeError, ValueError):
                    continue
                if not isinstance(query_profile, dict):
                    continue
                descriptor["query_profile"] = query_profile
            item["sources"].append(descriptor)
        tasks.append(item)
    return {"count": len(tasks), "tasks": tasks}


@router.post("/tasks/{task_id}/claim")
async def claim_task(task_id: str, payload: ClaimRequest, authorization: str | None = Header(default=None)):
    _auth(authorization)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT task_id,status,attempts,source_ids_json,channel FROM incident_research_tasks WHERE task_id=?"
    ).bind(task_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Research task not found")
    if row["status"] != "queued":
        raise HTTPException(status_code=409, detail="Research task is not queued")
    now = _now()
    lease = _iso(now + timedelta(minutes=30))
    result = await db.prepare(
        """UPDATE incident_research_tasks SET status='claimed',worker_id=?,lease_expires_at=?,
                  started_at=?,attempts=attempts+1,runtime_source_ids_json='[]'
           WHERE task_id=? AND status='queued'"""
    ).bind(payload.worker_id, lease, _iso(now), task_id).run()
    changes = await _changes(db, result)
    if not changes:
        raise HTTPException(status_code=409, detail="Research task was claimed by another worker")

    source_ids = json.loads(row["source_ids_json"]) if "source_ids_json" in row else []
    # Revalidate approval and reserve source-level breaker/quota slots at claim time.
    allowed_source_ids = []
    for source_id in source_ids:
        try:
            await require_approved_source(
                db, source_id, purpose="incident_research",
                expected_source_types=CHANNEL_TYPES[row["channel"]], require_enabled=True,
            )
        except SourceNotApproved:
            continue
        if await claim_source(db, source_id, task_id, now):
            allowed_source_ids.append(source_id)
    if not allowed_source_ids:
        await db.prepare(
            """UPDATE incident_research_tasks SET status='queued',worker_id=NULL,
               lease_expires_at=NULL,started_at=NULL WHERE task_id=? AND status='claimed'"""
        ).bind(task_id).run()
        raise HTTPException(status_code=423, detail="No approved sources are currently available within runtime limits")
    await db.prepare(
        "UPDATE incident_research_tasks SET runtime_source_ids_json=? WHERE task_id=?"
    ).bind(json.dumps(allowed_source_ids), task_id).run()
    await db.prepare(
        "UPDATE incident_investigations SET status='running',updated_at=? WHERE incident_id=(SELECT incident_id FROM incident_research_tasks WHERE task_id=?)"
    ).bind(_iso(now), task_id).run()
    return {"task_id": task_id, "status": "claimed", "worker_id": payload.worker_id,
            "lease_expires_at": lease, "allowed_source_ids": allowed_source_ids}


@router.post("/tasks/{task_id}/results")
async def submit_task_results(task_id: str, payload: ResultRequest,
                              authorization: str | None = Header(default=None)):
    _auth(authorization)
    db = worker_env.DB
    task = await db.prepare(
        "SELECT * FROM incident_research_tasks WHERE task_id=?"
    ).bind(task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Research task not found")
    if task["status"] != "claimed":
        raise HTTPException(status_code=409, detail="Research task must be claimed before results are submitted")
    if task["worker_id"] != payload.worker_id:
        raise HTTPException(status_code=403, detail="Research task is claimed by a different worker")
    if task["lease_expires_at"] and task["lease_expires_at"] <= _iso():
        raise HTTPException(status_code=409, detail="Research task lease has expired")
    source_ids = set(json.loads(task.get("runtime_source_ids_json") or "[]")) or set(json.loads(task["source_ids_json"]))
    if payload.status == "completed" and payload.error_code:
        raise HTTPException(status_code=422, detail="Completed task cannot include an error code")
    now = _iso()
    inserted = 0
    for item in payload.observations:
        if item.source_id not in source_ids:
            raise HTTPException(status_code=423, detail="Evidence source is outside this task's approved source set")
        try:
            source = await require_approved_source(
                db, item.source_id, purpose="incident_research",
                expected_source_types=CHANNEL_TYPES[task["channel"]], require_enabled=True,
            )
        except SourceNotApproved:
            raise HTTPException(status_code=423, detail="Evidence source approval is no longer valid")
        if not SAFE_REFERENCE.fullmatch(item.source_reference):
            raise HTTPException(status_code=422, detail="Invalid source reference")
        try:
            parsed = urlsplit(item.source_url)
            registered = urlsplit(source.get("source_url") or "")
            expected_scheme = "http" if task["channel"] == "dark_web" else "https"
            expected_port = 80 if expected_scheme == "http" else 443
            if (not parsed.hostname or parsed.hostname.casefold() != (registered.hostname or "").casefold()
                    or parsed.username or parsed.password or parsed.query or parsed.fragment
                    or parsed.scheme != expected_scheme or parsed.port not in (None, expected_port)):
                raise ValueError
            if task["channel"] == "dark_web" and not parsed.hostname.endswith(".onion"):
                raise ValueError
        except ValueError:
            raise HTTPException(status_code=422, detail="Evidence URL is outside the approved source origin")
        if item.incident_date:
            try:
                datetime.strptime(item.incident_date, "%Y-%m-%d")
            except ValueError:
                raise HTTPException(status_code=422, detail="Invalid incident date")
        try:
            observed = datetime.fromisoformat(item.observed_at.replace("Z", "+00:00"))
            if observed.tzinfo is None:
                raise ValueError
        except ValueError:
            raise HTTPException(status_code=422, detail="observed_at must be timezone-aware")
        categories = item.data_categories or ["unknown"]
        allowed_categories = {"contact_information","business_information","authentication_data_claimed",
            "financial_information_claimed","personal_information_claimed","source_code_claimed",
            "intellectual_property_claimed","internal_documents_claimed","unknown"}
        if any(value not in allowed_categories for value in categories):
            raise HTTPException(status_code=422, detail="Unsupported data category")
        fingerprint = sha256((item.source_id + "|" + item.source_reference + "|" + item.title).encode()).hexdigest()
        evidence_id = sha256((task_id + "|" + item.source_id + "|" + item.source_reference).encode()).hexdigest()
        result = await db.prepare(
            """INSERT INTO incident_research_observations
               (evidence_id,incident_id,task_id,channel,source_id,source_reference,source_url,title,
                evidence_type,reported_status,incident_date,data_categories_json,confidence,observed_at,fingerprint)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(task_id,source_id,source_reference) DO NOTHING"""
        ).bind(evidence_id, task["incident_id"], task_id, task["channel"], item.source_id,
               item.source_reference, item.source_url, " ".join(item.title.split()),
               item.evidence_type, item.reported_status, item.incident_date,
               json.dumps(sorted(set(categories))), item.confidence, item.observed_at, fingerprint).run()
        changes = await _changes(db, result)
        inserted += int(bool(changes))
    runtime_source_ids = json.loads(task.get("runtime_source_ids_json") or "[]")
    for source_id in runtime_source_ids:
        await record_source_result(db, source_id, task_id, payload.status != "failed")
    await db.prepare(
        """UPDATE incident_research_tasks SET status=?,error_code=?,completed_at=?,lease_expires_at=NULL
           WHERE task_id=? AND status='claimed'"""
    ).bind(payload.status, payload.error_code, now, task_id).run()
    remaining = (await db.prepare(
        "SELECT COUNT(*) AS n FROM incident_research_tasks WHERE incident_id=? AND status IN ('queued','claimed')"
    ).bind(task["incident_id"]).first())["n"]
    await db.prepare(
        "UPDATE incident_investigations SET status=?,updated_at=? WHERE incident_id=?"
    ).bind("running" if remaining else "completed", now, task["incident_id"]).run()
    return {"task_id": task_id, "status": payload.status, "observations_received": len(payload.observations),
            "observations_inserted": inserted, "incident_status": "running" if remaining else "completed",
            "exposure_claims_created": 0}
