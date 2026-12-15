#!/usr/bin/env python3
"""Collect metadata from curated public cybersecurity RSS/Atom feeds.

This collector is separate from the Tor crawler and Cloudflare ingestion API.
It fetches configured HTTPS feeds and emits metadata only; no article bodies,
descriptions, excerpts, attachments, or arbitrary linked hosts are retained.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
DEFAULT_CATALOGUE = ROOT / "public_feeds.json"
DEFAULT_STATE = Path.home() / ".local/state/exposure-intelligence/public-report-feed-state.json"
STATE_VERSION = 1
MAX_FEED_BYTES = 1_000_000
MAX_ITEMS_PER_FEED = 100
MAX_TOTAL_ITEMS = 500
TIMEOUT_SECONDS = 12
USER_AGENT = "ExposureIntelligence-PublicReportMetadata/0.2 (+metadata-only; publisher attribution retained)"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].split(":")[-1].lower()


def _child_text(element: ET.Element, names: set[str]) -> str | None:
    for child in element.iter():
        if child is element or _local_name(child.tag) not in names:
            continue
        value = (child.text or "").strip()
        if value:
            return value
    return None


def _item_link(item: ET.Element) -> str | None:
    for child in list(item):
        if _local_name(child.tag) != "link":
            continue
        href = child.attrib.get("href")
        value = href.strip() if isinstance(href, str) else (child.text or "").strip()
        if value:
            return value
    return None


def _safe_article_url(value: str, feed_host: str) -> str | None:
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        if (parsed.scheme != "https" or host != feed_host or parsed.username
                or parsed.password or parsed.port not in (None, 443)
                or host.endswith((".onion", ".localhost", ".local", ".internal", ".test"))):
            return None
        return urlunsplit(("https", host, parsed.path or "/", "", ""))
    except ValueError:
        return None


def _parse_feed_with_counts(feed: dict, payload: bytes, collected_at: str | None = None):
    if len(payload) > MAX_FEED_BYTES:
        raise ValueError("feed_too_large")
    upper = payload.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError("xml_doctype_or_entity_rejected")
    root = ET.fromstring(payload)
    feed_host = (urlsplit(feed["feed_url"]).hostname or "").lower()
    records: list[dict] = []
    seen: set[str] = set()
    rejected = 0
    for item in root.iter():
        if _local_name(item.tag) not in {"item", "entry"}:
            continue
        title = _child_text(item, {"title"})
        raw_link = _item_link(item)
        article_url = _safe_article_url(raw_link, feed_host) if raw_link else None
        if not title or not article_url:
            rejected += 1
            continue
        if article_url in seen:
            rejected += 1
            continue
        seen.add(article_url)
        published = _child_text(item, {"pubdate", "published", "updated", "date"})
        records.append({
            "feed_id": feed["id"],
            "publisher": feed["publisher"],
            "title": re.sub(r"\s+", " ", title)[:240],
            "published_at": published[:80] if published else None,
            "url": article_url,
            "collected_at": collected_at or datetime.now(timezone.utc).isoformat(),
        })
        if len(records) >= MAX_ITEMS_PER_FEED:
            break
    return records, rejected


def parse_feed(feed: dict, payload: bytes, collected_at: str | None = None) -> list[dict]:
    """Compatibility wrapper returning accepted metadata records only."""
    return _parse_feed_with_counts(feed, payload, collected_at)[0]


def fetch_feed(feed: dict, opener=None) -> bytes:
    parsed = urlsplit(feed["feed_url"])
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("feed_url_not_allowed")
    if parsed.port not in (None, 443):
        raise ValueError("feed_url_port_not_allowed")
    host = parsed.hostname.lower().rstrip(".")
    if host.endswith((".onion", ".localhost", ".local", ".internal", ".test")):
        raise ValueError("feed_url_host_not_allowed")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("feed_url_ip_literal_not_allowed")
    opener = opener or build_opener(NoRedirect())
    request = Request(feed["feed_url"], headers={
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml",
        "User-Agent": USER_AGENT,
    })
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            if getattr(response, "status", 200) != 200:
                raise ValueError("feed_http_status_not_ok")
            payload = response.read(MAX_FEED_BYTES + 1)
    except HTTPError as exc:
        if 300 <= exc.code < 400:
            raise ValueError("feed_redirect_requires_manual_review") from exc
        raise ValueError(f"feed_http_error_{exc.code}") from exc
    except (URLError, TimeoutError) as exc:
        raise ValueError("feed_network_error") from exc
    if len(payload) > MAX_FEED_BYTES:
        raise ValueError("feed_too_large")
    return payload


def load_state(path: Path) -> dict:
    if not path.exists():
        return {"state_version": STATE_VERSION, "seen_urls": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(state, dict) or state.get("state_version") != STATE_VERSION
                or not isinstance(state.get("seen_urls"), dict)
                or any(not isinstance(url, str) or not isinstance(meta, dict)
                       for url, meta in state["seen_urls"].items())):
            raise ValueError("invalid state structure")
        return state
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        # Fail closed: never silently replace a corrupt history and re-emit old data.
        raise RuntimeError(f"state_file_invalid:{path}") from exc


def save_json_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         prefix=f".{path.name}.", suffix=".tmp",
                                         delete=False) as handle:
            temp_name = handle.name
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def collect_incremental(catalogue: list[dict], state: dict, opener=None):
    """Return only new records and a proposed state; caller persists after output succeeds."""
    records: list[dict] = []
    statuses: list[dict] = []
    seen_urls = state["seen_urls"]
    run_seen: set[str] = set()
    for feed in catalogue:
        if len(records) >= MAX_TOTAL_ITEMS:
            statuses.append({"feed_id": feed.get("id", "unknown"), "status": "not_run",
                             "new": 0, "already_seen": 0, "rejected": 0})
            continue
        try:
            payload = fetch_feed(feed, opener=opener)
            parsed, rejected = _parse_feed_with_counts(feed, payload)
            new_count = already_seen = 0
            for record in parsed:
                url = record["url"]
                if url in seen_urls or url in run_seen:
                    already_seen += 1
                    continue
                run_seen.add(url)
                records.append(record)
                new_count += 1
                if len(records) >= MAX_TOTAL_ITEMS:
                    break
            statuses.append({"feed_id": feed["id"], "status": "ok", "new": new_count,
                             "already_seen": already_seen, "rejected": rejected})
        except Exception as exc:
            reason = str(exc) if str(exc).startswith(("feed_", "xml_")) else "feed_parse_error"
            statuses.append({"feed_id": feed.get("id", "unknown"), "status": "error",
                             "new": 0, "already_seen": 0, "rejected": 0, "error": reason})
    proposed = {"state_version": STATE_VERSION, "seen_urls": dict(seen_urls)}
    now = datetime.now(timezone.utc).isoformat()
    for record in records:
        proposed["seen_urls"][record["url"]] = {
            "first_seen_at": now, "feed_id": record["feed_id"]
        }
    return records, statuses, proposed


def collect(catalogue: list[dict], opener=None) -> tuple[list[dict], list[dict]]:
    """Legacy stateless helper retained for existing callers and tests."""
    records, statuses, _ = collect_incremental(catalogue, {"state_version": STATE_VERSION,
                                                            "seen_urls": {}}, opener)
    legacy_statuses = []
    for status in statuses:
        if "error" in status:
            legacy_statuses.append({"feed_id": status["feed_id"], "status": "error",
                                    "error": status["error"]})
        else:
            legacy_statuses.append({"feed_id": status["feed_id"], "status": status["status"],
                                    "items_added": status.get("new", 0)})
    return records, legacy_statuses


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalogue", type=Path, default=DEFAULT_CATALOGUE)
    parser.add_argument("--output", type=Path, help="Write metadata JSON to this path; stdout by default")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE,
                        help=f"Persistent deduplication state (default: {DEFAULT_STATE})")
    args = parser.parse_args()
    try:
        catalogue = json.loads(args.catalogue.read_text(encoding="utf-8"))
        state = load_state(args.state)
        records, statuses, proposed_state = collect_incremental(catalogue, state)
        result = {
            "schema_version": 2,
            "collection_mode": "public_feed_metadata_only",
            "state_file": str(args.state),
            "records": records,
            "feed_status": statuses,
            "totals": {
                "new": sum(item.get("new", 0) for item in statuses),
                "already_seen": sum(item.get("already_seen", 0) for item in statuses),
                "rejected": sum(item.get("rejected", 0) for item in statuses),
            },
        }
        rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            # Publish output first. A crash before state commit can cause safe re-emission,
            # but cannot silently mark records as delivered when output was not written.
            output_tmp = args.output.with_name(f".{args.output.name}.tmp")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            output_tmp.write_text(rendered, encoding="utf-8")
            os.replace(output_tmp, args.output)
        else:
            sys.stdout.write(rendered)
            sys.stdout.flush()
        save_json_atomic(args.state, proposed_state)
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"collector_error:{type(exc).__name__}", file=sys.stderr)
        return 2
    return 0 if any(item["status"] == "ok" for item in statuses) else 1


if __name__ == "__main__":
    raise SystemExit(main())
