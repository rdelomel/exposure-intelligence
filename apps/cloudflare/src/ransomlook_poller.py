"""Bounded RansomLook API poller; caller supplies an approved source record.

This module is deliberately not scheduled or imported by the Worker entrypoint.
It is suitable for the isolated research runner after a separate control-plane
approval check. It fetches only the documented recent-post JSON endpoint.
"""
from __future__ import annotations
import hashlib
import json
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler

API_URL = "https://www.ransomlook.io/api/posts?days=7"
MAX_RESPONSE_BYTES = 1_048_576
MAX_ITEMS = 500
MIN_INTERVAL_SECONDS = 3600
TIMEOUT_SECONDS = 10


class PollError(RuntimeError):
    def __init__(self, outcome: str, status: int | None = None):
        super().__init__(outcome)
        self.outcome, self.status = outcome, status


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _eligible(source: dict, now: float) -> bool:
    if not isinstance(source, dict):
        return False
    required = ("source_id","source_type","permission_status","enabled","permission_basis",
                "terms_url","permitted_purposes","last_reviewed_at","review_due_at",
                "last_poll_epoch")
    if any(k not in source for k in required):
        return False
    if (source["source_type"] != "dark_web" or source["permission_status"] != "approved" or source["enabled"] is not True
        or not source["permission_basis"] or not source["terms_url"]
        or "exposure_claim_monitoring" not in source["permitted_purposes"]):
        return False
    from datetime import datetime
    try:
        due = datetime.fromisoformat(source["review_due_at"].replace("Z","+00:00")).timestamp()
        reviewed = datetime.fromisoformat(source["last_reviewed_at"].replace("Z","+00:00")).timestamp()
    except (TypeError,ValueError,AttributeError):
        return False
    return reviewed <= now and due > now and now - float(source["last_poll_epoch"]) >= MIN_INTERVAL_SECONDS


def _validate_items(data):
    if not isinstance(data,list) or len(data)>MAX_ITEMS:
        raise PollError("parse_error")
    output=[]
    for item in data:
        if not isinstance(item,dict) or set(item)!={"group_name","post_title","discovered"}:
            raise PollError("parse_error")
        for key,limit in (("group_name",120),("post_title",200),("discovered",80)):
            value=item[key]
            if not isinstance(value,str) or not value.strip() or len(value)>limit:
                raise PollError("parse_error")
        output.append({k:" ".join(item[k].split()) for k in ("group_name","post_title","discovered")})
    return output


def poll_ransomlook(source: dict, *, now: float | None = None,
                    opener=None) -> dict:
    """Return only minimised candidates; does not persist or create customer claims."""
    current=time.time() if now is None else now
    if not _eligible(source,current):
        return {"status":"skipped","reason":"source_not_approved_or_poll_interval_not_elapsed","items":[]}
    if opener is None:
        context=ssl.create_default_context()
        opener=build_opener(_NoRedirect(),HTTPSHandler(context=context))
    request=Request(API_URL,headers={"Accept":"application/json","User-Agent":"ExposureIntelligence/0.1 (security research contact via project owner)"})
    started=time.monotonic()
    try:
        with opener.open(request,timeout=TIMEOUT_SECONDS) as response:
            status=getattr(response,"status",200)
            if status != 200:
                raise PollError("http_error",status)
            raw=response.read(MAX_RESPONSE_BYTES+1)
    except HTTPError as exc:
        raise PollError("http_error",exc.code) from exc
    except TimeoutError as exc:
        raise PollError("timeout") from exc
    except URLError as exc:
        if isinstance(getattr(exc,"reason",None),TimeoutError):
            raise PollError("timeout") from exc
        raise PollError("http_error") from exc
    if len(raw)>MAX_RESPONSE_BYTES:
        raise PollError("parse_error")
    try:
        data=json.loads(raw.decode("utf-8"))
        items=_validate_items(data)
    except (UnicodeDecodeError,json.JSONDecodeError) as exc:
        raise PollError("parse_error") from exc
    candidates=[]
    for item in items:
        material=json.dumps(item,sort_keys=True,separators=(",",":"))
        ref="ransomlook:"+hashlib.sha256(material.encode()).hexdigest()
        candidates.append({
            "source_id":source["source_id"],"source_family":"ransomware_dls",
            "source_reference":ref,"source_url":"https://www.ransomlook.io/",
            "publisher_label":item["post_title"],"publisher_actor":item["group_name"],
            "published_at":item["discovered"],"submitted_by":"ransomlook-poller",
        })
    return {"status":"success","http_status":200,
            "latency_ms":min(300000,int((time.monotonic()-started)*1000)),
            "item_count":len(candidates),"response_fingerprint":hashlib.sha256(raw).hexdigest(),
            "items":candidates}


async def run_ransomlook_poll(source: dict, *, submit_candidate, record_health,
                              now: float | None = None, opener=None) -> dict:
    """Orchestrate one poll using caller-provided authenticated control-plane callbacks.

    The caller is responsible for obtaining source metadata from the control plane
    immediately before this call. Candidate submission and health reporting are
    callbacks so this module never stores API tokens or D1 credentials.
    """
    try:
        result = poll_ransomlook(source, now=now, opener=opener)
    except PollError as exc:
        await record_health({
            "source_id": source.get("source_id", "unknown"),
            "outcome": exc.outcome,
            "http_status": exc.status,
            "latency_ms": 0,
            "item_count": 0,
            "parse_failures": 1 if exc.outcome == "parse_error" else 0,
        })
        return {"status": "failed", "outcome": exc.outcome, "submitted": 0}
    if result["status"] == "skipped":
        return result
    submitted = 0
    for candidate in result["items"]:
        await submit_candidate(candidate)
        submitted += 1
    await record_health({
        "source_id": source["source_id"],
        "outcome": "success",
        "http_status": result["http_status"],
        "latency_ms": result["latency_ms"],
        "item_count": result["item_count"],
        "parse_failures": 0,
        "etag_fingerprint": result["response_fingerprint"],
    })
    return {"status": "success", "submitted": submitted,
            "item_count": result["item_count"]}
