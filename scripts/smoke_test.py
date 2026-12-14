#!/usr/bin/env python3
"""Read-only smoke tests for a deployed Exposure Intelligence Worker.

No records are created, no decisions are changed, and no collection is triggered.
Optional internal API tokens are read from environment variables and are never printed.
"""
from __future__ import annotations

import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import Request, urlopen

BASE_URL = os.environ.get(
    "EI_BASE_URL", "https://exposure-intelligence.rdelomel.workers.dev"
).rstrip("/")
TIMEOUT = 15

CHECKS = [
    (
        "review queue",
        "/internal/v1/exposure-review/candidates",
        "EI_EXPOSURE_REVIEW_TOKEN",
        {200},
    ),
    (
        "source health",
        "/internal/v1/source-health",
        "EI_SOURCE_HEALTH_TOKEN",
        {200},
    ),
    (
        "claim lookup",
        "/internal/v1/exposure-claims?domain=example.com",
        "EI_CLAIM_INGEST_TOKEN",
        {200},
    ),
    (
        "Tor research targets (read-only)",
        "/internal/v1/research/targets",
        "TOR_RESEARCH_INGEST_TOKEN",
        {200, 423},  # 423 is the expected fail-closed kill-switch response.
    ),
]


def request(path: str, token: str | None = None) -> tuple[int, str]:
    headers = {"Accept": "application/json", "User-Agent": "EI-read-only-smoke-test/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(urljoin(BASE_URL + "/", path.lstrip("/")), headers=headers)
    try:
        with urlopen(req, timeout=TIMEOUT) as response:
            body = response.read(4096).decode("utf-8", errors="replace")
            return response.status, body
    except HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace")
        return exc.code, body
    except (URLError, TimeoutError, OSError) as exc:
        return 0, str(exc)


def check(name: str, path: str, expected: set[int], token: str | None = None) -> bool:
    status, body = request(path, token)
    ok = status in expected
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}: HTTP {status if status else 'connection error'}")
    if not ok and body:
        # Error bodies are bounded and may contain operational detail, but never request headers.
        print("       " + " ".join(body.split())[:240])
    return ok


def main() -> int:
    print(f"Exposure Intelligence read-only smoke test: {BASE_URL}")
    print("No write operations or source collection will be performed.\n")

    passed = 0
    total = 0

    status, body = request("/")
    total += 1
    if status == 200:
        passed += 1
        print("[PASS] frontend root: HTTP 200")
    else:
        print(f"[FAIL] frontend root: HTTP {status or 'connection error'}")
        if body:
            print("       " + " ".join(body.split())[:240])

    status, body = request("/openapi.json")
    total += 1
    try:
        schema = json.loads(body) if status == 200 else {}
        routes = set(schema.get("paths", {}))
        required = {path.split("?", 1)[0] for _, path, _, _ in CHECKS}
        missing = sorted(required - routes)
        if status == 200 and not missing:
            passed += 1
            print("[PASS] OpenAPI route registration")
        else:
            print(f"[FAIL] OpenAPI route registration: HTTP {status}; missing={missing}")
    except (ValueError, TypeError):
        print(f"[FAIL] OpenAPI route registration: invalid JSON (HTTP {status})")

    print("\nUnauthenticated access-control checks:")
    for name, path, token_env, _ in CHECKS:
        total += 1
        # A configured token should yield 401 without credentials; an unconfigured
        # integration should fail closed with 503.
        if check(name + " rejects anonymous request", path, {401, 503}):
            passed += 1

    authenticated_checks = [
        (name, path, token_env, expected)
        for name, path, token_env, expected in CHECKS
        if os.environ.get(token_env)
    ]
    if authenticated_checks:
        print("\nAuthenticated read-only checks:")
        for name, path, token_env, expected in authenticated_checks:
            total += 1
            if check(name, path, expected, os.environ[token_env]):
                passed += 1
    else:
        print("\nNo optional API tokens supplied; authenticated checks skipped.")

    print(f"\nResult: {passed}/{total} checks passed.")
    if passed != total:
        print("Investigate failed checks before enabling any source collection.")
        return 1
    print("Smoke test completed. No data was created or modified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
