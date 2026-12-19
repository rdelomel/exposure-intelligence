"""Customer-facing, immutable incident re-check history.

Snapshots capture the currently available approved-claim view. They do not trigger
source polling and never imply that a missing claim has been resolved.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request

import account_exposure_api
from atomic_limits import insert_if_under_limit

router = APIRouter()
RETENTION = timedelta(days=90)
MAX_RECHECKS_PER_DAY = 10
MAX_HISTORY = 30
NEUTRAL_LABEL = "A previously observed incident claim"
_COMPARE_FIELDS = (
    "claimed_incident_date", "evidence_tier",
    "claim_confidence_band", "distinct_source_count", "corroboration",
    "data_categories",
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _now()).isoformat()


def _same_origin(request: Request) -> None:
    account_exposure_api._same_origin(request)


def _snapshot_report(report: dict) -> dict:
    """Keep only opaque ids, comparison states and counts.

    No service names, service domains or organisation names are stored; display
    names are resolved at read time from the live view (see _present).
    """
    return {
        "report_id": str(report.get("report_id") or ""),
        "claimed_incident_date": report.get("claimed_incident_date"),
        "evidence_tier": report.get("evidence_tier", "T1"),
        "claim_confidence_band": report.get("claim_confidence_band", "low"),
        "distinct_source_count": max(0, min(100, int(report.get("distinct_source_count") or 0))),
        "corroboration": str((report.get("corroboration") or {}).get("status") or "single_source"),
        "data_categories": sorted({
            str(value)[:80] for value in (report.get("data_categories") or [])
            if isinstance(value, str)
        })[:30],
    }


_STORED_REPORT_FIELDS = (
    "report_id", "claimed_incident_date", "evidence_tier", "claim_confidence_band",
    "distinct_source_count", "corroboration", "data_categories",
)
_STORED_CHANGE_FIELDS = ("status", "report_id", "changed_fields", "note")


def _display_map(live_reports: list[dict]) -> dict[str, dict]:
    return {
        str(item.get("report_id")): {
            "organisation": str(item.get("organisation") or "")[:180],
            "service": str(item.get("service") or "")[:120],
        }
        for item in live_reports if item.get("report_id")
    }


def _present(items: list, fields: tuple, display: dict[str, dict]) -> list[dict]:
    """Whitelist stored fields and attach display names only if currently resolvable."""
    out = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        clean = {key: item[key] for key in fields if key in item}
        names = display.get(str(item.get("report_id")))
        clean["display"] = dict(names) if names else {"label": NEUTRAL_LABEL}
        out.append(clean)
    return out


def _changes(previous: list[dict] | None, current: list[dict]) -> tuple[list[dict], dict[str, int]]:
    old = {item["report_id"]: item for item in (previous or []) if item.get("report_id")}
    new = {item["report_id"]: item for item in current if item.get("report_id")}
    changes: list[dict] = []
    counts = {"new": 0, "changed": 0, "continuing": 0, "not_currently_observed": 0}
    if previous is None:
        for item in current:
            changes.append({"status": "baseline", "report_id": item["report_id"]})
        return changes, counts
    for report_id, item in new.items():
        if report_id not in old:
            status = "new"
            counts["new"] += 1
            changed_fields = []
        else:
            changed_fields = [
                field for field in _COMPARE_FIELDS if old[report_id].get(field) != item.get(field)
            ]
            status = "changed" if changed_fields else "continuing"
            counts[status] += 1
        changes.append({
            "status": status, "report_id": report_id,
            "changed_fields": changed_fields,
        })
    for report_id, item in old.items():
        if report_id not in new:
            counts["not_currently_observed"] += 1
            changes.append({
                "status": "not_currently_observed", "report_id": report_id,
                "note": "This claim was not present in the latest check. This does not establish that the incident was resolved.",
            })
    return changes, counts


def _summary(reports: list[dict]) -> dict[str, int]:
    return {
        "report_count": len(reports),
        "independent_publishers_count": sum(
            item.get("corroboration") == "independent_publishers" for item in reports
        ),
        "low_confidence_count": sum(item.get("claim_confidence_band") == "low" for item in reports),
        "moderate_confidence_count": sum(item.get("claim_confidence_band") == "moderate" for item in reports),
        "high_confidence_count": sum(item.get("claim_confidence_band") == "high" for item in reports),
    }


@router.post("/v1/exposure-reports/recheck")
async def create_incident_recheck(request: Request, session=Depends(account_exposure_api._current_session)):
    _same_origin(request)
    # Reuse the existing five-minute step-up gate and the same current matching logic.
    live = await account_exposure_api.list_exposure_reports(session)
    account_id = session["account_id"]
    db = account_exposure_api.worker_env.DB
    now = _now()
    now_s = now.isoformat()
    await db.prepare(
        "DELETE FROM customer_incident_snapshots WHERE account_id=? AND expires_at<=?"
    ).bind(account_id, now_s).run()
    previous_row = await db.prepare(
        """SELECT reports_json FROM customer_incident_snapshots
           WHERE account_id=? AND expires_at>? ORDER BY captured_at DESC LIMIT 1"""
    ).bind(account_id, now_s).first()
    previous = None
    if previous_row:
        try:
            decoded = json.loads(previous_row["reports_json"])
            previous = decoded if isinstance(decoded, list) else []
        except (TypeError, ValueError):
            previous = []
    current = [_snapshot_report(item) for item in live["reports"][:200]]
    changes, change_counts = _changes(previous, current)
    summary = _summary(current)
    snapshot_id = str(uuid4())
    expires_at = (now + RETENTION).isoformat()
    inserted = await insert_if_under_limit(
        db,
        """INSERT INTO customer_incident_snapshots
           (snapshot_id,account_id,captured_at,report_count,new_count,changed_count,
            continuing_count,not_currently_observed_count,independent_publishers_count,
            low_confidence_count,moderate_confidence_count,high_confidence_count,
            reports_json,changes_json,expires_at)
           SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?""",
        (
            snapshot_id, account_id, now_s, summary["report_count"],
            change_counts["new"], change_counts["changed"], change_counts["continuing"],
            change_counts["not_currently_observed"], summary["independent_publishers_count"],
            summary["low_confidence_count"], summary["moderate_confidence_count"],
            summary["high_confidence_count"], json.dumps(current, separators=(",", ":")),
            json.dumps(changes, separators=(",", ":")), expires_at,
        ),
        "SELECT COUNT(*) FROM customer_incident_snapshots WHERE account_id=? AND captured_at>?",
        (account_id, (now - timedelta(days=1)).isoformat()),
        MAX_RECHECKS_PER_DAY,
    )
    if not inserted:
        raise HTTPException(status_code=429, detail="Daily re-check limit reached. Try again later.")
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(
        str(uuid4()), "customer_incident_rechecked", account_id,
        "customer_incident_snapshot", snapshot_id,
        f"reports={summary['report_count']};new={change_counts['new']};changed={change_counts['changed']};not_currently_observed={change_counts['not_currently_observed']}",
        now_s,
    ).run()
    return {
        "snapshot_id": snapshot_id, "captured_at": now_s,
        **summary,
        "new_count": change_counts["new"],
        "changed_count": change_counts["changed"],
        "continuing_count": change_counts["continuing"],
        "not_currently_observed_count": change_counts["not_currently_observed"],
        "changes": _present(changes, _STORED_CHANGE_FIELDS, _display_map(live["reports"])),
        "retention_days": RETENTION.days,
        "scope_note": "This re-check evaluates currently available approved public incident claims. It does not initiate source polling or confirm individual record inclusion.",
    }


@router.get("/v1/exposure-reports/history")
async def get_incident_recheck_history(session=Depends(account_exposure_api._current_session)):
    # The live report function enforces fresh step-up and keeps the same privacy boundary.
    live = await account_exposure_api.list_exposure_reports(session)
    display = _display_map(live["reports"])
    now_s = _iso()
    rows = await account_exposure_api.worker_env.DB.prepare(
        """SELECT snapshot_id,captured_at,report_count,new_count,changed_count,
                  continuing_count,not_currently_observed_count,
                  independent_publishers_count,low_confidence_count,
                  moderate_confidence_count,high_confidence_count,
                  reports_json,changes_json,expires_at
           FROM customer_incident_snapshots
           WHERE account_id=? AND expires_at>? ORDER BY captured_at DESC LIMIT ?"""
    ).bind(session["account_id"], now_s, MAX_HISTORY).all()
    snapshots = []
    for row in rows.results:
        item = dict(row)
        for field in ("reports_json", "changes_json"):
            try:
                item[field.removesuffix("_json")] = json.loads(item.pop(field))
            except (TypeError, ValueError):
                item[field.removesuffix("_json")] = []
                item.pop(field, None)
        item["reports"] = _present(item.get("reports"), _STORED_REPORT_FIELDS, display)
        item["changes"] = _present(item.get("changes"), _STORED_CHANGE_FIELDS, display)
        snapshots.append(item)
    return {
        "snapshots": snapshots,
        "count": len(snapshots),
        "retention_days": RETENTION.days,
        "trend": [
            {
                "captured_at": item["captured_at"],
                "report_count": item["report_count"],
                "new_count": item["new_count"],
                "changed_count": item["changed_count"],
                "not_currently_observed_count": item["not_currently_observed_count"],
                "independent_publishers_count": item["independent_publishers_count"],
            }
            for item in reversed(snapshots)
        ],
        "scope_note": "History records what the approved public-claim view showed at each check. A claim absent from a later check is not necessarily resolved.",
    }
