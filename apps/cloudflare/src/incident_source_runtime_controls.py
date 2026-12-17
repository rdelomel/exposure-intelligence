"""D1-backed source circuit breakers and coarse incident-research quotas.

These controls apply to public incident research tasks, not customer identifier lookups.
They persist operational counters only; no identifiers or source payloads are stored.
"""
from __future__ import annotations

from datetime import datetime, timezone

FAILURE_THRESHOLD = 3
CIRCUIT_COOLDOWN_SECONDS = 60
HALF_OPEN_LEASE_SECONDS = 120
SOURCE_HOURLY_TASK_LIMIT = 100
SOURCE_DAILY_TASK_LIMIT = 2000


def _utc(value: datetime | None = None) -> datetime:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise ValueError("runtime-control timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


async def _changes(db, result) -> int:
    meta = getattr(result, "meta", None)
    changes = getattr(meta, "changes", None)
    if changes is not None:
        return int(changes)
    row = await db.prepare("SELECT changes() AS n").first()
    return int(row["n"]) if row else 0


async def _consume_budget(db, source_id: str, kind: str, now: datetime, limit: int) -> bool:
    if kind == "hour":
        start = now.replace(minute=0, second=0, microsecond=0)
    else:
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if kind == "day":
        await db.prepare(
            "DELETE FROM incident_source_budget_windows WHERE window_start < ?"
        ).bind(_iso(start.replace(day=max(1, start.day - 2)))).run()
    row = await db.prepare(
        """INSERT INTO incident_source_budget_windows
           (source_id,window_kind,window_start,request_count)
           VALUES (?,?,?,1)
           ON CONFLICT(source_id,window_kind,window_start) DO UPDATE SET
             request_count=incident_source_budget_windows.request_count+1
           WHERE incident_source_budget_windows.request_count < ?
           RETURNING request_count"""
    ).bind(source_id, kind, _iso(start), limit).first()
    return bool(row)


async def claim_source(db, source_id: str, task_id: str, now: datetime | None = None) -> bool:
    """Reserve one source/task slot if its breaker and hourly/daily budgets allow it."""
    now = _utc(now)
    now_s = _iso(now)
    await db.prepare(
        """INSERT OR IGNORE INTO incident_source_runtime
           (source_id,consecutive_failures,updated_at) VALUES (?,0,?)"""
    ).bind(source_id, now_s).run()

    state = await db.prepare(
        "SELECT consecutive_failures,circuit_opened_at,half_open_task_id,half_open_until "
        "FROM incident_source_runtime WHERE source_id=?"
    ).bind(source_id).first()
    if not state:
        return False

    if state["circuit_opened_at"]:
        opened = datetime.fromisoformat(state["circuit_opened_at"])
        if (now - opened).total_seconds() < CIRCUIT_COOLDOWN_SECONDS:
            return False
        lease_until = state["half_open_until"]
        if lease_until and lease_until > now_s:
            return False
        # Exactly one concurrent task can acquire the half-open probe.
        probe_until = _iso(now.replace(microsecond=0) + __import__("datetime").timedelta(seconds=HALF_OPEN_LEASE_SECONDS))
        won = await db.prepare(
            """UPDATE incident_source_runtime
               SET half_open_task_id=?,half_open_until=?,updated_at=?
               WHERE source_id=? AND circuit_opened_at IS NOT NULL
                 AND circuit_opened_at<=? AND (half_open_until IS NULL OR half_open_until<=?)
               RETURNING source_id"""
        ).bind(task_id, probe_until, now_s, source_id,
               _iso(now - __import__("datetime").timedelta(seconds=CIRCUIT_COOLDOWN_SECONDS)),
               now_s).first()
        if not won:
            return False

    # These are task-start quotas, not raw request or customer-account quotas.
    if not await _consume_budget(db, source_id, "hour", now, SOURCE_HOURLY_TASK_LIMIT):
        await _release_probe(db, source_id, task_id, now_s)
        return False
    if not await _consume_budget(db, source_id, "day", now, SOURCE_DAILY_TASK_LIMIT):
        await _release_probe(db, source_id, task_id, now_s)
        return False
    return True


async def _release_probe(db, source_id: str, task_id: str, now_s: str) -> None:
    await db.prepare(
        """UPDATE incident_source_runtime
           SET half_open_task_id=NULL,half_open_until=NULL,updated_at=?
           WHERE source_id=? AND half_open_task_id=?"""
    ).bind(now_s, source_id, task_id).run()


async def record_source_result(db, source_id: str, task_id: str, success: bool,
                               now: datetime | None = None) -> None:
    now = _utc(now)
    now_s = _iso(now)
    if success:
        await db.prepare(
            """UPDATE incident_source_runtime
               SET consecutive_failures=0,circuit_opened_at=NULL,
                   half_open_task_id=NULL,half_open_until=NULL,
                   last_success_at=?,updated_at=?
               WHERE source_id=? AND (half_open_task_id IS NULL OR half_open_task_id=?)"""
        ).bind(now_s, now_s, source_id, task_id).run()
        return

    await db.prepare(
        """UPDATE incident_source_runtime
           SET consecutive_failures=consecutive_failures+1,
               circuit_opened_at=CASE WHEN consecutive_failures+1>=? THEN ? ELSE circuit_opened_at END,
               half_open_task_id=NULL,half_open_until=NULL,
               last_failure_at=?,updated_at=?
           WHERE source_id=?"""
    ).bind(FAILURE_THRESHOLD, now_s, now_s, now_s, source_id).run()
