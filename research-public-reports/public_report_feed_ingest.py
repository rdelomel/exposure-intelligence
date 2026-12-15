#!/usr/bin/env python3
"""Collect metadata from a small, curated set of public cybersecurity RSS/Atom feeds.

This tool is intentionally separate from the Tor crawler and Cloudflare ingestion API.
It fetches only configured HTTPS publisher feeds and emits article metadata (never
article bodies, feed descriptions, excerpts, attachments, or arbitrary linked hosts).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import ipaddress
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
DEFAULT_CATALOGUE = ROOT / "public_feeds.json"
MAX_FEED_BYTES = 1_000_000
MAX_ITEMS_PER_FEED = 100
MAX_TOTAL_ITEMS = 500
TIMEOUT_SECONDS = 12
USER_AGENT = "ExposureIntelligence-PublicReportMetadata/0.1 (+metadata-only; publisher attribution retained)"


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
        # Drop fragments and query strings (tracking parameters and accidental tokens).
        return urlunsplit(("https", host, parsed.path or "/", "", ""))
    except ValueError:
        return None


def parse_feed(feed: dict, payload: bytes, collected_at: str | None = None) -> list[dict]:
    if len(payload) > MAX_FEED_BYTES:
        raise ValueError("feed_too_large")
    upper = payload.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError("xml_doctype_or_entity_rejected")
    root = ET.fromstring(payload)
    feed_host = (urlsplit(feed["feed_url"]).hostname or "").lower()
    records = []
    seen: set[str] = set()
    for item in root.iter():
        if _local_name(item.tag) not in {"item", "entry"}:
            continue
        title = _child_text(item, {"title"})
        raw_link = _item_link(item)
        article_url = _safe_article_url(raw_link, feed_host) if raw_link else None
        if not title or not article_url or article_url in seen:
            continue
        seen.add(article_url)
        published = _child_text(item, {"pubdate", "published", "updated", "date"})
        records.append({
            "feed_id": feed["id"],
            "publisher": feed["publisher"],
            "title": re.sub(r"\\s+", " ", title)[:240],
            "published_at": published[:80] if published else None,
            "url": article_url,
            "collected_at": collected_at or datetime.now(timezone.utc).isoformat(),
        })
        if len(records) >= MAX_ITEMS_PER_FEED:
            break
    return records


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


def collect(catalogue: list[dict], opener=None) -> tuple[list[dict], list[dict]]:
    records: list[dict] = []
    statuses: list[dict] = []
    seen: set[str] = set()
    for feed in catalogue:
        try:
            payload = fetch_feed(feed, opener=opener)
            parsed = parse_feed(feed, payload)
            added = 0
            for record in parsed:
                if record["url"] in seen:
                    continue
                seen.add(record["url"])
                records.append(record)
                added += 1
                if len(records) >= MAX_TOTAL_ITEMS:
                    break
            statuses.append({"feed_id": feed["id"], "status": "ok", "items_added": added})
        except Exception as exc:
            # Only a bounded error code is emitted; never print response bodies or URLs.
            reason = str(exc) if str(exc).startswith(("feed_", "xml_")) else "feed_parse_error"
            statuses.append({"feed_id": feed.get("id", "unknown"), "status": "error", "error": reason})
        if len(records) >= MAX_TOTAL_ITEMS:
            break
    return records, statuses


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalogue", type=Path, default=DEFAULT_CATALOGUE)
    parser.add_argument("--output", type=Path, help="Write metadata JSON to this path; stdout by default")
    args = parser.parse_args()
    catalogue = json.loads(args.catalogue.read_text(encoding="utf-8"))
    records, statuses = collect(catalogue)
    result = {
        "schema_version": 1,
        "collection_mode": "public_feed_metadata_only",
        "records": records,
        "feed_status": statuses,
    }
    rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if records or all(item["status"] == "ok" for item in statuses) else 1


if __name__ == "__main__":
    raise SystemExit(main())
