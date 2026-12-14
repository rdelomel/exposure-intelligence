"""One-shot NAS-side RansomLook runner; inert until explicitly invoked.

Required environment:
EI_CONTROL_PLANE_URL, EI_RANSOMLOOK_SOURCE_ID,
EI_EXPOSURE_REVIEW_TOKEN, EI_SOURCE_HEALTH_TOKEN.
Tokens are read only from the process environment and are never logged.
"""
from __future__ import annotations
import json
import os
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.parse import urlsplit
from ransomlook_poller import poll_ransomlook, PollError, TIMEOUT_SECONDS

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def request_json(base, path, token, payload=None):
    url=base.rstrip("/") + path
    parsed=urlsplit(url)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password:
        raise RuntimeError("Control plane URL must be HTTPS")
    body=json.dumps(payload).encode() if payload is not None else None
    req=Request(url,data=body,method="POST" if body is not None else "GET",
                headers={"Authorization":"Bearer "+token,"Accept":"application/json",
                         "Content-Type":"application/json"})
    opener=build_opener(NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req,timeout=TIMEOUT_SECONDS) as response:
            raw=response.read(262145)
            if len(raw)>262144:
                raise RuntimeError("Control plane response exceeded limit")
            return json.loads(raw.decode("utf-8"))
    except (HTTPError,URLError,TimeoutError,UnicodeDecodeError,json.JSONDecodeError) as exc:
        # Never print response bodies or authentication material.
        raise RuntimeError("Control plane request failed") from exc

def main():
    base=os.environ.get("EI_CONTROL_PLANE_URL","").rstrip("/")
    source_id=os.environ.get("EI_RANSOMLOOK_SOURCE_ID","")
    review_token=os.environ.get("EI_EXPOSURE_REVIEW_TOKEN","")
    health_token=os.environ.get("EI_SOURCE_HEALTH_TOKEN","")
    if not all((base,source_id,review_token,health_token)):
        raise RuntimeError("Required RansomLook runner environment is incomplete")
    config=request_json(base,f"/internal/v1/exposure-review/sources/{source_id}/poll-config",review_token)
    def report(payload):
        return request_json(base,"/internal/v1/source-health",health_token,payload)
    def submit(payload):
        return request_json(base,"/internal/v1/exposure-review/candidates",review_token,payload)
    try:
        result=poll_ransomlook(config)
    except PollError as exc:
        report({"source_id":source_id,"outcome":exc.outcome,"http_status":exc.status,
                "latency_ms":0,"item_count":0,
                "parse_failures":1 if exc.outcome=="parse_error" else 0})
        raise
    if result["status"]=="skipped":
        print("RansomLook poll skipped: source is not approved or interval has not elapsed.")
        return 0
    submitted=0
    for item in result["items"]:
        submit(item)
        submitted+=1
    report({"source_id":source_id,"outcome":"success","http_status":200,
            "latency_ms":result["latency_ms"],"item_count":result["item_count"],
            "parse_failures":0,"etag_fingerprint":result["response_fingerprint"]})
    print(f"RansomLook poll completed; {submitted} metadata candidates submitted for analyst review.")
    return 0

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except PollError as exc:
        print(f"RansomLook poll failed: {exc.outcome}",file=sys.stderr)
        raise SystemExit(2)
    except Exception:
        print("RansomLook runner failed; inspect the control-plane health and configuration.",file=sys.stderr)
        raise SystemExit(1)
