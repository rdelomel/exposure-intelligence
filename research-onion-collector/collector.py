"""One-shot bounded crawler for the explicitly owned NAS synthetic onion fixture."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from dataclasses import asdict
from urllib.parse import urlsplit

from tor_research_collector import ResearchTarget, collect_target
from tor_socks_transport import TorSocksTransport


def required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"Missing required environment variable: {name}")
    return value


async def main() -> int:
    origin = required("EI_ONION_ORIGIN")
    start_path = required("EI_START_PATH")
    prefix = required("EI_ALLOWED_PATH_PREFIX")
    if os.environ.get("EI_APPROVED_FOR_THIS_FIXTURE_TEST") != "true":
        raise SystemExit("Fixture test approval flag is not enabled")

    parsed = urlsplit(origin)
    if parsed.scheme != "http" or not parsed.hostname or not parsed.hostname.endswith(".onion"):
        raise SystemExit("EI_ONION_ORIGIN must be an HTTP onion origin")
    if not start_path.startswith(prefix.rstrip("/") + "/"):
        raise SystemExit("Start path must be within the configured path prefix")

    target = ResearchTarget(
        target_id="nas-synthetic-fixture",
        source_id="nas-synthetic-fixture",
        onion_origin=origin,
        allowed_path_prefixes=(prefix,),
        max_pages=int(os.getenv("EI_MAX_PAGES", "2")),
        max_depth=int(os.getenv("EI_MAX_DEPTH", "1")),
        max_bytes_per_page=int(os.getenv("EI_MAX_BYTES_PER_PAGE", "131072")),
        min_interval_seconds=float(os.getenv("EI_MIN_INTERVAL_SECONDS", "5")),
        enabled=True,
        authorised=True,
        review_current=True,
    )

    async with TorSocksTransport(
        proxy_url=os.getenv("TOR_SOCKS_PROXY_URL", "socks5://tor:9050"),
        timeout_seconds=25,
    ) as transport:
        result = await collect_target(
            target,
            lambda _url, limit: transport(_url, limit),
            start_path=start_path,
        )

    output = {
        "mode": "one_shot_synthetic_fixture",
        "target_id": target.target_id,
        "origin": origin,
        "status": result.status,
        "pages_requested": result.pages_requested,
        "pages_accepted": result.pages_accepted,
        "bytes_received": result.bytes_received,
        "observations": [asdict(item) for item in result.observations],
        "error_code": result.error_code,
        "persisted": False,
    }
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if result.status == "succeeded" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        raise SystemExit(130)
