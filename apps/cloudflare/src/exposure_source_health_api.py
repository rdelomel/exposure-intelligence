"""Authenticated, metadata-only source polling health endpoints."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import re
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException, Query
from workers import env as worker_env

router = APIRouter()
OUTCOMES = {"success", "http_error", "parse_error", "timeout", "blocked"}
FINGERPRINT_RE = re.compile(r"^[a-f0-9]{64}$")


def _now():
    return datetime.now(timezone.utc)


def _iso(value):
    return value.isoformat()


def _authenticate(value: str | None):
    expected = str(getattr(worker_env, "EI_SOURCE_HEALTH_TOKEN", "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Source health reporting is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


async def _approved_source(db, source_id: str):
    row = await db.prepare(
        """SELECT source_id, permission_status, enabled, permitted_purposes_json,
                  permission_basis, terms_url, last_reviewed_at, review_due_at
           FROM source_registry WHERE source_id = ?"""
    ).bind(source_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source is not registered")
    try:
        import json
        purposes = json.loads(row["permitted_purposes_json"] or "[]")
        reviewed = datetime.fromisoformat(row["last_reviewed_at"].replace("Z", "+00:00"))
        due = datetime.fromisoformat(row["review_due_at"].replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        raise HTTPException(status_code=423, detail="Source approval metadata is incomplete")
    if (
        row["permission_status"] != "approved" or int(row["enabled"]) != 1
        or not row["permission_basis"] or not row["terms_url"]
        or "exposure_claim_monitoring" not in purposes
        or reviewed.tzinfo is None or due.tzinfo is None
        or due <= _now()
    ):
        raise HTTPException(status_code=423, detail="Source is not approved for monitoring")
    return row


def _health_state(outcome: str, failures: int, last_success_at: str | None, now: datetime):
    if outcome != "success":
        if failures >= 3:
            return "degraded"
        if last_success_at:
            try:
                last = datetime.fromisoformat(last_success_at.replace("Z", "+00:00"))
                if now - last > timedelta(hours=24):
                    return "stale"
            except ValueError:
                return "stale"
        return "degraded"
    return "healthy"


@router.post("/internal/v1/source-health")
async def record_source_health(payload: dict, authorization: str | None = Header(default=None)):
    _authenticate(authorization)
    allowed = {
        "source_id", "outcome", "http_status", "latency_ms", "item_count",
        "parse_failures", "etag_fingerprint", "last_modified",
    }
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise HTTPException(status_code=422, detail="Unsupported source health fields")
    source_id = payload.get("source_id")
    outcome = payload.get("outcome")
    if not isinstance(source_id, str) or not 1 <= len(source_id) <= 120:
        raise HTTPException(status_code=422, detail="Invalid source_id")
    if outcome not in OUTCOMES:
        raise HTTPException(status_code=422, detail="Invalid poll outcome")
    def integer(name, default, minimum, maximum):
        value = payload.get(name, default)
        if type(value) is not int or not minimum <= value <= maximum:
            raise HTTPException(status_code=422, detail=f"Invalid {name}")
        return value
    status = payload.get("http_status")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise HTTPException(status_code=422, detail="Invalid http_status")
    latency = integer("latency_ms", 0, 0, 300000)
    items = integer("item_count", 0, 0, 10000)
    failures_in_run = integer("parse_failures", 0, 0, 10000)
    etag = payload.get("etag_fingerprint")
    if etag is not None and (not isinstance(etag, str) or not FINGERPRINT_RE.fullmatch(etag)):
        raise HTTPException(status_code=422, detail="etag_fingerprint must be a SHA-256 hex digest")
    modified = payload.get("last_modified")
    if modified is not None and (not isinstance(modified, str) or len(modified) > 80 or "\n" in modified):
        raise HTTPException(status_code=422, detail="Invalid last_modified")
    if outcome == "success" and failures_in_run:
        outcome = "parse_error"

    db = worker_env.DB
    await _approved_source(db, source_id)
    previous = await db.prepare(
        "SELECT consecutive_failures, last_success_at FROM exposure_source_health WHERE source_id = ?"
    ).bind(source_id).first()
    previous_failures = int(previous["consecutive_failures"]) if previous else 0
    last_success = previous["last_success_at"] if previous else None
    now = _now()
    attempted = _iso(now)
    consecutive = 0 if outcome == "success" else previous_failures + 1
    if outcome == "success":
        last_success = attempted
    state = _health_state(outcome, consecutive, last_success, now)
    run_id = str(uuid4())
    await db.prepare(
        """INSERT INTO exposure_source_poll_runs
           (run_id, source_id, attempted_at, outcome, http_status, latency_ms,
            item_count, parse_failures, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"""
    ).bind(run_id, source_id, attempted, outcome, status, latency, items, failures_in_run, attempted).run()
    await db.prepare(
        """INSERT INTO exposure_source_health
           (source_id, last_attempt_at, last_success_at, last_outcome, last_http_status,
            last_latency_ms, last_item_count, last_parse_failures, consecutive_failures,
            etag_fingerprint, last_modified, health_state, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(source_id) DO UPDATE SET
             last_attempt_at=excluded.last_attempt_at, last_success_at=excluded.last_success_at,
             last_outcome=excluded.last_outcome, last_http_status=excluded.last_http_status,
             last_latency_ms=excluded.last_latency_ms, last_item_count=excluded.last_item_count,
             last_parse_failures=excluded.last_parse_failures,
             consecutive_failures=excluded.consecutive_failures,
             etag_fingerprint=excluded.etag_fingerprint, last_modified=excluded.last_modified,
             health_state=excluded.health_state, updated_at=excluded.updated_at"""
    ).bind(source_id, attempted, last_success, outcome, status, latency, items,
           failures_in_run, consecutive, etag, modified, state, attempted).run()
    return {"run_id": run_id, "source_id": source_id, "health_state": state,
            "consecutive_failures": consecutive, "last_attempt_at": attempted}


@router.get("/internal/v1/source-health")
async def get_source_health(
    source_id: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=100),
    authorization: str | None = Header(default=None),
):
    _authenticate(authorization)
    now = _now()
    if source_id:
        registered = await worker_env.DB.prepare(
            "SELECT source_id FROM source_registry WHERE source_id = ?"
        ).bind(source_id).first()
        if not registered:
            raise HTTPException(status_code=404, detail="Source is not registered")
        rows = await worker_env.DB.prepare(
            "SELECT h.* FROM exposure_source_health h WHERE h.source_id = ?"
        ).bind(source_id).all()
    else:
        rows = await worker_env.DB.prepare(
            """SELECT h.* FROM exposure_source_health h
               INNER JOIN source_registry s ON s.source_id=h.source_id
               ORDER BY h.last_attempt_at DESC LIMIT ?"""
        ).bind(limit).all()
    output = []
    for row in rows.results:
        state = row["health_state"]
        source = await worker_env.DB.prepare(
            "SELECT enabled, permission_status, review_due_at FROM source_registry WHERE source_id=?"
        ).bind(row["source_id"]).first()
        if not source:
            continue
        try:
            due = datetime.fromisoformat(source["review_due_at"].replace("Z", "+00:00"))
            if due <= now or source["permission_status"] != "approved":
                state = "review_required"
        except (TypeError, ValueError, AttributeError):
            state = "review_required"
        if int(source["enabled"]) != 1:
            state = "disabled"
        else:
            try:
                attempted = datetime.fromisoformat(row["last_attempt_at"].replace("Z", "+00:00"))
                if now - attempted > timedelta(hours=24) and state == "healthy":
                    state = "stale"
            except (TypeError, ValueError, AttributeError):
                state = "stale"
        output.append({
            "source_id": row["source_id"], "health_state": state,
            "last_attempt_at": row["last_attempt_at"], "last_success_at": row["last_success_at"],
            "last_outcome": row["last_outcome"], "last_http_status": row["last_http_status"],
            "last_latency_ms": row["last_latency_ms"], "last_item_count": row["last_item_count"],
            "last_parse_failures": row["last_parse_failures"],
            "consecutive_failures": row["consecutive_failures"],
            "etag_fingerprint": row["etag_fingerprint"], "last_modified": row["last_modified"],
        })
    return {"count": len(output), "sources": output}
