"""Ransomware.live metadata-only source connector.

This one-shot connector reads the public recent-victims API and emits only a small
allowlist of incident-claim metadata. It never fetches victim pages, screenshots,
descriptions, files, ransom notes, indicators, or leaked records. Callers must fetch
the approved source record immediately before polling. Nothing schedules this module.
"""
from __future__ import annotations

import hashlib
import json
import ssl
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

API_URL = "https://api.ransomware.live/v2/recentvictims"
MAX_RESPONSE_BYTES = 1_048_576
MAX_ITEMS = 500
MIN_INTERVAL_SECONDS = 3600
TIMEOUT_SECONDS = 10


class RansomwareLiveError(RuntimeError):
    def __init__(self, code: str, status: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _aware_epoch(value: object) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.timestamp()
    except (TypeError, ValueError, OverflowError):
        return None


def _eligible(source: dict, now: float) -> bool:
    if not isinstance(source, dict):
        return False
    required = (
        "source_id", "source_type", "permission_status", "enabled",
        "permission_basis", "terms_url", "permitted_purposes",
        "last_reviewed_at", "review_due_at", "last_poll_epoch",
    )
    if any(key not in source for key in required):
        return False
    if (
        source["source_type"] not in {"community", "dark_web"}
        or source["permission_status"] != "approved"
        or source["enabled"] is not True
        or not isinstance(source["permission_basis"], str)
        or not source["permission_basis"].strip()
        or not isinstance(source["terms_url"], str)
        or not source["terms_url"].startswith("https://")
        or "exposure_claim_monitoring" not in source["permitted_purposes"]
    ):
        return False
    reviewed = _aware_epoch(source["last_reviewed_at"])
    due = _aware_epoch(source["review_due_at"])
    try:
        last_poll = float(source["last_poll_epoch"])
    except (TypeError, ValueError):
        return False
    return reviewed is not None and due is not None and reviewed <= now < due and now - last_poll >= MIN_INTERVAL_SECONDS


def _text(value: object, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split()).strip()
    return cleaned[:limit] if cleaned else None


def _items(payload: object) -> list[dict]:
    if not isinstance(payload, list) or len(payload) > MAX_ITEMS:
        raise RansomwareLiveError("invalid_response")
    output = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        # Provider field names have changed between API versions. Read only known
        # metadata aliases and deliberately ignore every other field.
        victim = _text(row.get("victim") or row.get("post_title"), 200)
        group = _text(row.get("group") or row.get("group_name"), 120)
        discovered = _text(row.get("discovered") or row.get("published"), 80)
        country = _text(row.get("country"), 80)
        if not victim or not group or not discovered:
            continue
        output.append({
            "victim": victim,
            "group": group,
            "discovered": discovered,
            "country": country,
        })
    return output


def poll_ransomware_live(source: dict, *, now: float | None = None, opener=None) -> dict:
    """Poll once if and only if the supplied source record is currently eligible."""
    current = time.time() if now is None else now
    if not _eligible(source, current):
        return {"status": "skipped", "reason": "source_not_approved_or_interval_not_elapsed", "items": []}
    if opener is None:
        opener = build_opener(_NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    request = Request(
        API_URL,
        headers={"Accept": "application/json", "User-Agent": "ExposureIntelligence/1.0"},
        method="GET",
    )
    started = time.monotonic()
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise RansomwareLiveError("http_error", status)
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        raise RansomwareLiveError("http_error", exc.code) from None
    except TimeoutError:
        raise RansomwareLiveError("timeout") from None
    except URLError as exc:
        raise RansomwareLiveError("timeout" if isinstance(getattr(exc, "reason", None), TimeoutError) else "network_error") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RansomwareLiveError("response_too_large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RansomwareLiveError("invalid_json") from None
    records = _items(payload)
    candidates = []
    for item in records:
        canonical = json.dumps(item, sort_keys=True, separators=(",", ":"))
        candidates.append({
            "source_id": source["source_id"],
            "source_family": "ransomware_dls",
            "source_reference": "ransomware-live:" + hashlib.sha256(canonical.encode()).hexdigest(),
            "source_url": "https://www.ransomware.live/",
            "publisher_label": item["victim"],
            "publisher_actor": item["group"],
            "published_at": item["discovered"],
            "country_hint": item["country"],
            "submitted_by": "ransomware-live-poller",
        })
    return {
        "status": "success",
        "http_status": 200,
        "latency_ms": min(300000, int((time.monotonic() - started) * 1000)),
        "item_count": len(candidates),
        "response_fingerprint": hashlib.sha256(raw).hexdigest(),
        "items": candidates,
    }


async def run_ransomware_live_poll(source: dict, *, submit_candidate, record_health,
                                   now: float | None = None, opener=None) -> dict:
    """Submit minimised candidates through caller-supplied authenticated callbacks."""
    try:
        result = poll_ransomware_live(source, now=now, opener=opener)
    except RansomwareLiveError as exc:
        await record_health({
            "source_id": source.get("source_id", "unknown"),
            "outcome": exc.code,
            "http_status": exc.status,
            "latency_ms": 0,
            "item_count": 0,
            "parse_failures": int(exc.code in {"invalid_json", "invalid_response", "response_too_large"}),
        })
        return {"status": "failed", "outcome": exc.code, "submitted": 0}
    if result["status"] == "skipped":
        return result
    for candidate in result["items"]:
        await submit_candidate(candidate)
    await record_health({
        "source_id": source["source_id"],
        "outcome": "success",
        "http_status": result["http_status"],
        "latency_ms": result["latency_ms"],
        "item_count": result["item_count"],
        "parse_failures": 0,
        "etag_fingerprint": result["response_fingerprint"],
    })
    return {"status": "success", "submitted": result["item_count"], "item_count": result["item_count"]}
