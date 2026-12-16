"""Bounded scheduled RSS/Atom polling for explicitly activated breach-report sources.

Polling is disabled unless EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED=true. Only approved,
enabled sources with an in-date public_breach_reporting permission are queried. The
adapter stores metadata only; article bodies and arbitrary feed fields are discarded.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import time
from uuid import uuid4

from workers import env as worker_env, fetch

from public_feed_adapters import PublicFeedSource, RSSAtomAdvisoryAdapter
from source_registry_governance import SourceNotApproved, require_approved_source
from incident_investigation_api import create_from_report

MAX_FEED_BYTES = 256 * 1024
MAX_SOURCES_PER_RUN = 3
DEFAULT_INTERVAL_MINUTES = 360
MAX_BACKOFF_MINUTES = 1440
ALLOWED_CONTENT_TYPES = {
    "application/rss+xml", "application/atom+xml", "application/xml",
    "text/xml", "application/rdf+xml",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _header(response, name: str) -> str | None:
    headers = getattr(response, "headers", None)
    value = headers.get(name) if headers and hasattr(headers, "get") else None
    return value[:300] if isinstance(value, str) else None


async def _record_run(db, run_id: str, source_id: str, started: str,
                      status: str, examined: int, inserted: int,
                      error_class: str | None, duration_ms: int) -> None:
    await db.prepare(
        """UPDATE source_ingestion_runs
           SET completed_at=?,status=?,records_examined=?,matches_returned=?,
               matches_accepted=?,error_class=?,duration_ms=?
           WHERE run_id=?"""
    ).bind(_iso(_now()), status, examined, 0, inserted,
           error_class, max(0, min(duration_ms, 300000)), run_id).run()


async def _update_state(db, source_id: str, *, now: datetime, interval: int,
                        status: str, success: bool, etag: str | None,
                        last_modified: str | None, failures: int) -> None:
    delay = interval if success else min(MAX_BACKOFF_MINUTES, max(60, interval) * (2 ** min(failures, 2)))
    await db.prepare(
        """UPDATE public_breach_report_poll_state
           SET last_attempt_at=?,last_success_at=CASE WHEN ?=1 THEN ? ELSE last_success_at END,
               next_poll_at=?,etag=COALESCE(?,etag),last_modified=COALESCE(?,last_modified),
               consecutive_failures=?,last_status=?,updated_at=?
           WHERE source_id=?"""
    ).bind(
        _iso(now), int(success), _iso(now), _iso(now + timedelta(minutes=delay)),
        etag, last_modified, failures, status, _iso(now), source_id,
    ).run()


async def run_due_public_breach_report_polls(max_sources: int = MAX_SOURCES_PER_RUN) -> dict:
    """Poll a small bounded set of due feeds; return safe operational counters only."""
    if str(getattr(worker_env, "EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED", "")).casefold() != "true":
        return {"status": "disabled", "sources_considered": 0, "polls_started": 0, "reports_inserted": 0}

    db = worker_env.DB
    now = _now()
    rows = (await db.prepare(
        """SELECT s.*,p.poll_interval_minutes,p.next_poll_at,p.etag,p.last_modified,
                  p.consecutive_failures
           FROM source_registry s
           JOIN public_breach_report_poll_state p ON p.source_id=s.source_id
           WHERE s.source_type='public' AND s.permission_status='approved' AND s.enabled=1
             AND p.next_poll_at <= ?
           ORDER BY p.next_poll_at ASC LIMIT ?"""
    ).bind(_iso(now), max(1, min(int(max_sources), MAX_SOURCES_PER_RUN))).all()).results

    started_count = 0
    inserted_total = 0
    outcomes = []
    adapter = RSSAtomAdvisoryAdapter()

    for source in rows:
        source_id = source["source_id"]
        interval = int(source["poll_interval_minutes"] or DEFAULT_INTERVAL_MINUTES)
        failures = int(source["consecutive_failures"] or 0)
        run_id = str(uuid4())
        started_at = _iso(_now())
        await db.prepare(
            """INSERT INTO source_ingestion_runs
               (run_id,source_id,started_at,status,trigger_type)
               VALUES (?,?,?,'running','scheduled')"""
        ).bind(run_id, source_id, started_at).run()
        started_count += 1
        timer = time.monotonic()
        examined = 0
        try:
            await require_approved_source(
                db, source_id, purpose="public_breach_reporting",
                expected_source_types={"public"}, require_enabled=True,
            )
            headers = {
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml",
                "User-Agent": "ExposureIntelligence/1.0",
            }
            if source["etag"]:
                headers["If-None-Match"] = source["etag"]
            if source["last_modified"]:
                headers["If-Modified-Since"] = source["last_modified"]
            response = await fetch(
                source["source_url"], method="GET", headers=headers,
                redirect="manual", cache="no-store",
            )
            status = int(response.status)
            etag = _header(response, "etag")
            last_modified = _header(response, "last-modified")
            if status == 304:
                await _record_run(db, run_id, source_id, started_at, "succeeded", 0, 0, None,
                                  int((time.monotonic() - timer) * 1000))
                await _update_state(db, source_id, now=now, interval=interval,
                                    status="not_modified", success=True, etag=etag,
                                    last_modified=last_modified, failures=0)
                outcomes.append({"source_id": source_id, "status": "not_modified", "inserted": 0})
                continue
            if status != 200:
                raise RuntimeError(f"http_{status}")
            content_type = (_header(response, "content-type") or "").split(";", 1)[0].strip().lower()
            if content_type not in ALLOWED_CONTENT_TYPES:
                raise RuntimeError("unsupported_content_type")
            content_length = _header(response, "content-length")
            if content_length:
                try:
                    if int(content_length) > MAX_FEED_BYTES:
                        raise RuntimeError("feed_too_large")
                except ValueError:
                    raise RuntimeError("invalid_content_length")
            raw = await response.bytes()
            if not isinstance(raw, bytes) or not raw or len(raw) > MAX_FEED_BYTES:
                raise RuntimeError("feed_too_large_or_empty")

            feed_source = PublicFeedSource(
                source_id=source_id,
                publisher=source.get("operator_name") or source["display_name"],
                feed_url=source["source_url"],
                record_type="public_breach_report",
                permission_status="approved",
                enabled=True,
                permission_basis=source["permission_basis"],
                terms_url=source["terms_url"],
            )
            records = adapter.parse(raw, feed_source)
            examined = len(records)
            inserted = 0
            for item in records:
                observation_id = hashlib.sha256(
                    f"{source_id}:{item['source_reference']}".encode()
                ).hexdigest()
                existing = await db.prepare(
                    "SELECT observation_id FROM public_breach_report_observations WHERE source_id=? AND source_reference=?"
                ).bind(source_id, item["source_reference"]).first()
                await db.prepare(
                    """INSERT INTO public_breach_report_observations
                       (observation_id,source_id,source_reference,feed_url,report_url,publisher,title,
                        report_type,organisation_label,incident_date,published_at,first_observed_at,last_observed_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(source_id,source_reference) DO NOTHING"""
                ).bind(
                    observation_id, source_id, item["source_reference"], item["feed_url"],
                    item["report_url"], item["publisher"], item["title"], item["report_type"],
                    item["organisation_label"], item["incident_date"], item["published_at"],
                    _iso(now), _iso(now),
                ).run()
                if not existing:
                    inserted += 1
                    # A qualifying headline creates a candidate and channel tasks only
                    # when the independent incident-research feature flag is enabled.
                    await create_from_report(observation_id)
            inserted_total += inserted
            await _record_run(db, run_id, source_id, started_at, "succeeded", examined, inserted,
                              None, int((time.monotonic() - timer) * 1000))
            await _update_state(db, source_id, now=now, interval=interval,
                                status="success", success=True, etag=etag,
                                last_modified=last_modified, failures=0)
            outcomes.append({"source_id": source_id, "status": "success",
                             "examined": examined, "inserted": inserted})
        except SourceNotApproved:
            await _record_run(db, run_id, source_id, started_at, "skipped", examined,
                              0, "source_not_approved", int((time.monotonic() - timer) * 1000))
            await _update_state(db, source_id, now=now, interval=interval,
                                status="source_not_approved", success=False,
                                etag=None, last_modified=None, failures=failures + 1)
            outcomes.append({"source_id": source_id, "status": "skipped", "reason": "source_not_approved"})
        except Exception as exc:
            error_class = type(exc).__name__[:80]
            await _record_run(db, run_id, source_id, started_at, "failed", examined,
                              0, error_class, int((time.monotonic() - timer) * 1000))
            await _update_state(db, source_id, now=now, interval=interval,
                                status="failed", success=False, etag=None,
                                last_modified=None, failures=failures + 1)
            outcomes.append({"source_id": source_id, "status": "failed", "error_class": error_class})

    return {
        "status": "completed", "sources_considered": len(rows),
        "polls_started": started_count, "reports_inserted": inserted_total,
        "outcomes": outcomes,
    }
