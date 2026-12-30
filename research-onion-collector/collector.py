"""Bounded crawler for explicitly approved onion research targets."""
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


def configured_prefixes() -> tuple[str, ...]:
    raw = os.getenv("EI_ALLOWED_PATH_PREFIXES_JSON", "").strip()
    if raw:
        try:
            values = json.loads(raw)
        except ValueError as exc:
            raise SystemExit("EI_ALLOWED_PATH_PREFIXES_JSON must be valid JSON") from exc
        if not isinstance(values, list) or not values or any(not isinstance(v, str) for v in values):
            raise SystemExit("Allowed path prefixes must be a non-empty string list")
        return tuple(values)
    return (required("EI_ALLOWED_PATH_PREFIX"),)


async def main() -> int:
    origin = required("EI_ONION_ORIGIN")
    start_path = required("EI_START_PATH")
    prefixes = configured_prefixes()
    approved = (
        os.environ.get("EI_APPROVED_FOR_THIS_RUN") == "true"
        or os.environ.get("EI_APPROVED_FOR_THIS_FIXTURE_TEST") == "true"
    )
    if not approved:
        raise SystemExit("The approved-run flag is not enabled")

    parsed = urlsplit(origin)
    if (
        parsed.scheme != "http" or not parsed.hostname
        or not parsed.hostname.lower().endswith(".onion")
        or parsed.username is not None or parsed.password is not None
        or parsed.port not in (None, 80) or parsed.path not in ("", "/")
        or parsed.query or parsed.fragment
    ):
        raise SystemExit("EI_ONION_ORIGIN must be a plain HTTP onion origin")

    if not any(
        start_path == prefix.rstrip("/")
        or start_path.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    ):
        raise SystemExit("Start path must be within an approved path prefix")

    target_id = os.getenv("EI_TARGET_ID", "nas-synthetic-fixture")
    source_id = os.getenv("EI_SOURCE_ID", "nas-synthetic-fixture")
    raw_parser_config = os.getenv("EI_PARSER_CONFIG_JSON", "{}")
    try:
        parser_config = json.loads(raw_parser_config)
    except ValueError as exc:
        raise SystemExit("EI_PARSER_CONFIG_JSON must be valid JSON") from exc
    if not isinstance(parser_config, dict):
        raise SystemExit("Parser configuration must be a JSON object")

    target = ResearchTarget(
        target_id=target_id,
        source_id=source_id,
        onion_origin=origin,
        allowed_path_prefixes=prefixes,
        max_pages=int(os.getenv("EI_MAX_PAGES", "2")),
        max_depth=int(os.getenv("EI_MAX_DEPTH", "1")),
        max_bytes_per_page=int(os.getenv("EI_MAX_BYTES_PER_PAGE", "131072")),
        min_interval_seconds=float(os.getenv("EI_MIN_INTERVAL_SECONDS", "5")),
        enabled=True,
        authorised=True,
        review_current=True,
        parser_profile=os.getenv("EI_PARSER_PROFILE", "ei_meta_v1"),
        parser_config=parser_config,
    )

    async with TorSocksTransport(
        proxy_url=os.getenv("TOR_SOCKS_PROXY_URL", "socks5://tor:9050"),
        timeout_seconds=25,
    ) as transport:
        result = await collect_target(
            target,
            lambda url, limit: transport(url, limit),
            start_path=start_path,
        )

    output = {
        "mode": "cloudflare_approved_target" if os.getenv("EI_TARGET_ID") else "one_shot_synthetic_fixture",
        "target_id": target.target_id,
        "source_id": target.source_id,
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
