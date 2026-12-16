#!/usr/bin/env python3
"""Incident research queue worker.

Runs outside Cloudflare and consumes only tasks assigned to its channel. Collection is
metadata-only, bounded, and restricted to the exact origin of an approved source.
No response body is persisted or logged. Exposure claims are never created here.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import socket
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit, urlunsplit, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen
import xml.etree.ElementTree as ET

API_ROOT = os.environ.get("EI_CONTROL_PLANE_URL", "").rstrip("/")
TOKEN = os.environ.get("EI_INCIDENT_RESEARCH_TOKEN", "")
CHANNEL = os.environ.get("EI_RESEARCH_CHANNEL", "")
WORKER_ID = os.environ.get("EI_RESEARCH_WORKER_ID", "")
MAX_BYTES = 512_000
TIMEOUT = 12
MAX_ITEMS = 40
USER_AGENT = "ExposureIntelligence-IncidentResearch/1.0 (metadata-only)"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class MetadataParser(HTMLParser):
    """Extract document title and safe public post permalinks; never stores page text."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.in_title = False
        self.meta_title = ""
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag.lower() == "title":
            self.in_title = True
        if tag.lower() == "meta" and values.get("property") in {"og:title", "twitter:title"}:
            self.meta_title = values.get("content", "")[:300]
        if tag.lower() == "a":
            href = values.get("href", "")
            if href.startswith("https://t.me/") and re.fullmatch(
                r"https://t\.me/[A-Za-z0-9_]{5,64}/[0-9]{1,20}/?", href
            ):
                self.links.append(href.rstrip("/"))

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and len("".join(self.title_parts)) < 300:
            self.title_parts.append(data[:300])

    @property
    def title(self):
        return (self.meta_title or " ".join(self.title_parts)).strip()[:300]


def _safe_origin(url: str, *, onion: bool = False) -> tuple[str, str]:
    parsed = urlsplit(url)
    expected_scheme = "http" if onion else "https"
    host = (parsed.hostname or "").lower().rstrip(".")
    if (parsed.scheme != expected_scheme or not host or parsed.username or parsed.password
            or parsed.port not in (None, 80 if onion else 443)
            or parsed.query or parsed.fragment):
        raise ValueError("source_url_not_allowed")
    if onion:
        if not host.endswith(".onion"):
            raise ValueError("dark_web_source_must_be_onion")
    else:
        if host.endswith((".localhost", ".local", ".internal", ".test")):
            raise ValueError("source_host_not_public")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("source_ip_literal_not_allowed")
        # Reject private/reserved DNS answers before opening a request.
        try:
            answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError("source_dns_failed") from exc
        for answer in answers:
            address = ipaddress.ip_address(answer[4][0])
            if not address.is_global:
                raise ValueError("source_dns_resolves_non_public")
    return f"{expected_scheme}://{host}", host


def _fetch(url: str, origin: str, *, max_bytes: int = MAX_BYTES) -> tuple[bytes, str]:
    parsed = urlsplit(url)
    if f"{parsed.scheme}://{(parsed.hostname or '').lower()}" != origin:
        raise ValueError("cross_origin_url_rejected")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("ambiguous_url_rejected")
    request = Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html",
    })
    opener = build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            if response.status != 200:
                raise ValueError("source_http_status_not_ok")
            content_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()
            payload = response.read(max_bytes + 1)
    except HTTPError as exc:
        if 300 <= exc.code < 400:
            raise ValueError("source_redirect_rejected") from exc
        raise ValueError(f"source_http_error_{exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise ValueError("source_network_error") from exc
    if len(payload) > max_bytes:
        raise ValueError("source_response_too_large")
    return payload, content_type


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _feed_records(payload: bytes, origin: str) -> list[tuple[str, str]]:
    upper = payload.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError("unsafe_xml_rejected")
    root = ET.fromstring(payload)
    found: list[tuple[str, str]] = []
    for item in root.iter():
        if _local(item.tag) not in {"item", "entry"}:
            continue
        title = ""
        link = ""
        for child in item.iter():
            name = _local(child.tag)
            if name == "title" and not title:
                title = " ".join("".join(child.itertext()).split())[:300]
            elif name == "link" and not link:
                link = child.attrib.get("href") or (child.text or "").strip()
        if not title or not link:
            continue
        absolute = urljoin(origin + "/", link)
        parsed = urlsplit(absolute)
        if f"{parsed.scheme}://{(parsed.hostname or '').lower()}" != origin:
            continue
        if parsed.query or parsed.fragment or parsed.username or parsed.password:
            continue
        canonical = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
        found.append((title, canonical))
        if len(found) >= MAX_ITEMS:
            break
    return found


def _matches(title: str, bundle: dict) -> bool:
    terms = [str(v).casefold() for v in bundle.get("search_terms", []) if isinstance(v, str) and len(v) >= 4]
    haystack = title.casefold()
    return bool(terms and any(term in haystack for term in terms))


def _observation(source: dict, url: str, title: str, evidence_type: str, status: str, confidence: int):
    reference = re.sub(r"[^A-Za-z0-9._:/-]", "-", urlsplit(url).path.strip("/") or "root")[:160]
    return {
        "source_id": source["source_id"],
        "source_reference": reference,
        "source_url": url,
        "title": title[:300],
        "evidence_type": evidence_type,
        "reported_status": status,
        "incident_date": None,
        "data_categories": ["unknown"],
        "confidence": confidence,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def _telegram_handle(source_url: str) -> str:
    parsed = urlsplit(source_url)
    if parsed.scheme != "https" or parsed.hostname != "t.me" or parsed.query or parsed.fragment:
        raise ValueError("telegram_source_must_be_public_channel_url")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 1 or not re.fullmatch(r"[A-Za-z0-9_]{5,64}", parts[0]):
        raise ValueError("telegram_source_must_be_public_channel_url")
    return parts[0]


def _telegram_state_path():
    return os.environ.get("EI_TELEGRAM_STATE_PATH", "/var/lib/ei/telegram-offset.json")


def _load_telegram_offset() -> int:
    try:
        with open(_telegram_state_path(), "r", encoding="utf-8") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("telegram_offset_state_unreadable") from exc
    offset = state.get("next_offset") if isinstance(state, dict) else None
    if not isinstance(offset, int) or offset < 0:
        raise RuntimeError("telegram_offset_state_invalid")
    return offset


def _save_telegram_offset(offset: int) -> None:
    path = _telegram_state_path()
    temporary = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump({"next_offset": offset}, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        raise RuntimeError("telegram_offset_state_write_failed") from exc


def _fetch_telegram_updates(offset: int) -> list[dict]:
    token = os.environ.get("EI_TELEGRAM_BOT_TOKEN", "").strip()
    if not re.fullmatch(r"[0-9]{5,}:[A-Za-z0-9_-]{20,}", token):
        raise ValueError("telegram_bot_token_not_configured")
    query = urlencode({
        "offset": offset,
        "timeout": 0,
        "allowed_updates": json.dumps(["channel_post", "edited_channel_post"]),
    })
    request = Request(
        f"https://api.telegram.org/bot{token}/getUpdates?{query}",
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urlopen(request, timeout=15) as response:
            payload = json.loads(response.read(1_000_000))
    except Exception as exc:
        raise ValueError(f"telegram_provider_request_failed_{type(exc).__name__.lower()}") from None
    if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("result"), list):
        raise ValueError("telegram_provider_response_invalid")
    return [item for item in payload["result"] if isinstance(item, dict)]


def _telegram_observations(sources: list[dict], bundle: dict, updates: list[dict]) -> list[dict]:
    approved = {}
    for source in sources:
        handle = _telegram_handle(str(source.get("source_url") or ""))
        approved[handle.casefold()] = source
    observations = []
    for update in updates:
        post = update.get("channel_post") or update.get("edited_channel_post")
        if not isinstance(post, dict):
            continue
        chat = post.get("chat")
        if not isinstance(chat, dict) or chat.get("type") != "channel":
            continue
        handle = chat.get("username")
        if not isinstance(handle, str) or handle.casefold() not in approved:
            continue
        message_id = post.get("message_id")
        if not isinstance(message_id, int) or message_id < 1:
            continue
        # Read post text only in memory for matching. Never retain or log it.
        transient_text = post.get("text") or post.get("caption") or ""
        if not isinstance(transient_text, str) or not _matches(transient_text, bundle):
            continue
        source = approved[handle.casefold()]
        permalink = f"https://t.me/{handle}/{message_id}"
        observations.append(_observation(
            source, permalink, "Public Telegram channel post matched incident terms",
            "other", "reported", 20,
        ))
    return observations[:20]


def collect_source(channel: str, source: dict, bundle: dict) -> list[dict]:
    source_url = source.get("source_url", "")
    onion = channel == "dark_web"
    origin, host = _safe_origin(source_url, onion=onion)
    if channel == "open_web":
        payload, content_type = _fetch(source_url, origin)
        if "xml" not in content_type and "rss" not in content_type and "atom" not in content_type:
            raise ValueError("open_web_source_must_be_rss_atom")
        matches = []
        for title, url in _feed_records(payload, origin):
            if _matches(title, bundle):
                matches.append(_observation(source, url, title, "media_report", "reported", 45))
        return matches[:20]

    if channel == "deep_web":
        payload, content_type = _fetch(source_url, origin, max_bytes=128_000)
        if content_type not in {"text/html", "application/xhtml+xml"}:
            raise ValueError("deep_web_source_must_be_html")
        parser = MetadataParser()
        parser.feed(payload.decode("utf-8", errors="replace"))
        if parser.title and _matches(parser.title, bundle):
            return [_observation(source, source_url, parser.title, "other", "unknown", 20)]
        return []

    if channel == "public_telegram":
        # Only public channel landing-page metadata and canonical post permalinks are read.
        # Message bodies, comments, membership data and attachments are never collected.
        if host != "t.me":
            raise ValueError("telegram_source_must_be_t_me")
        parsed = urlsplit(source_url)
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) not in {1, 2} or parts[0] == "s":
            raise ValueError("telegram_source_must_be_public_channel_url")
        handle = parts[-1]
        if not re.fullmatch(r"[A-Za-z0-9_]{5,64}", handle):
            raise ValueError("telegram_channel_handle_invalid")
        page_url = f"https://t.me/s/{handle}"
        payload, content_type = _fetch(page_url, origin, max_bytes=256_000)
        if content_type != "text/html":
            raise ValueError("telegram_preview_not_html")
        parser = MetadataParser()
        parser.feed(payload.decode("utf-8", errors="replace"))
        # A channel title alone is not evidence of an incident. Fail visibly rather
        # than marking the research task complete until a separately approved provider
        # supplies post-level metadata.
        raise ValueError("telegram_post_metadata_provider_not_configured")

    raise ValueError("channel_adapter_not_configured")


def api_request(method: str, path: str, body: dict | None = None) -> dict:
    import urllib.request
    url = API_ROOT + path
    data = json.dumps(body).encode() if body is not None else None
    request = Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    })
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            result = json.loads(response.read(1_000_000))
    except Exception as exc:
        raise RuntimeError(f"control_plane_{method.lower()}_failed:{type(exc).__name__}") from exc
    if not isinstance(result, dict):
        raise RuntimeError("control_plane_invalid_response")
    return result


def run_once() -> int:
    if not API_ROOT.startswith("https://") or len(TOKEN) < 32 or not WORKER_ID or CHANNEL not in {
        "open_web", "public_telegram", "deep_web"
    }:
        raise RuntimeError("worker_configuration_invalid")
    listing = api_request("GET", f"/internal/v1/incident-investigations/tasks?channel={CHANNEL}&status=queued&limit=20")
    tasks = listing.get("tasks")
    if not isinstance(tasks, list):
        raise RuntimeError("task_list_invalid")
    failures = 0
    telegram_updates = []
    telegram_offset = 0
    if CHANNEL == "public_telegram" and tasks:
        telegram_offset = _load_telegram_offset()
        try:
            telegram_updates = _fetch_telegram_updates(telegram_offset)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from None
    all_results_submitted = True
    for task in tasks:
        task_id = task.get("task_id")
        if not isinstance(task_id, str):
            failures += 1
            continue
        try:
            api_request("POST", f"/internal/v1/incident-investigations/tasks/{task_id}/claim",
                        {"worker_id": WORKER_ID})
        except RuntimeError:
            all_results_submitted = False
            continue  # Another worker may have claimed it.
        observations = []
        errors = []
        task_sources = task.get("sources", [])
        if not isinstance(task_sources, list) or not task_sources:
            errors.append("no_currently_approved_sources")
        elif CHANNEL == "public_telegram":
            try:
                observations.extend(_telegram_observations(
                    task_sources, task.get("query_bundle", {}), telegram_updates
                ))
            except Exception as exc:
                errors.append(str(exc) if str(exc).startswith("telegram_") else "telegram_adapter_error")
        else:
            for source in task_sources:
                try:
                    observations.extend(collect_source(CHANNEL, source, task.get("query_bundle", {})))
                except Exception as exc:
                    errors.append(str(exc) if str(exc).startswith(("source_", "open_web_", "deep_web_", "telegram_", "no_currently_", "unsafe_", "cross_", "ambiguous_", "dark_")) else "adapter_error")
        status = "completed" if not errors else ("partial" if observations else "failed")
        error_code = None if status == "completed" else (errors[0][:80] if errors else "adapter_failed")
        try:
            receipt = api_request("POST", f"/internal/v1/incident-investigations/tasks/{task_id}/results", {
                "worker_id": WORKER_ID, "status": status, "error_code": error_code,
                "observations": observations[:20],
            })
            print(json.dumps({"task_id": task_id, "channel": CHANNEL, "status": status,
                              "observations_inserted": receipt.get("observations_inserted", 0),
                              "sources_processed": len(task.get("sources", []))}, separators=(",", ":")))
        except RuntimeError:
            failures += 1
            all_results_submitted = False
    if CHANNEL == "public_telegram" and telegram_updates and all_results_submitted:
        next_offset = max(int(item.get("update_id", 0)) for item in telegram_updates) + 1
        _save_telegram_offset(max(telegram_offset, next_offset))
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Process one bounded queue batch and exit")
    parser.add_argument("--poll-seconds", type=int, default=60,
                        help="Delay between queue polls when running continuously (10-3600)")
    args = parser.parse_args()
    if not 10 <= args.poll_seconds <= 3600:
        parser.error("--poll-seconds must be between 10 and 3600")
    try:
        if args.once:
            return run_once()
        while True:
            try:
                run_once()
            except RuntimeError as exc:
                print(str(exc), file=sys.stderr)
            time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
