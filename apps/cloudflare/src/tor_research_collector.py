"""Bounded, metadata-only crawler core for explicitly authorised onion sources.

This module deliberately has no network implementation. A deployment supplies a
transport that routes through an isolated Tor SOCKS proxy. The collector itself
enforces origin/path scope, response limits, no redirects, no scripts, no forms,
no downloads and no extraction of page bodies or personal data.

Only Exposure Intelligence research metadata tags are interpreted:
  <meta name="ei:incident-type" content="breach_notice">
  <meta name="ei:incident-date" content="2026-12-01">
  <meta name="ei:source-reference" content="incident-123">

A source must be approved separately before a transport is configured or invoked.
"""
from __future__ import annotations

from dataclasses import dataclass
import asyncio
from datetime import date
from hashlib import sha256
from html.parser import HTMLParser
import re
from typing import Awaitable, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

from onion_address import is_valid_v3_onion_host


INCIDENT_TYPES = frozenset({
    "breach_notice",
    "ransomware_claim",
    "security_advisory",
    "dataset_advertisement",
    "other",
})
OPAQUE_REFERENCE = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")


@dataclass(frozen=True)
class ResearchTarget:
    target_id: str
    source_id: str
    onion_origin: str
    allowed_path_prefixes: tuple[str, ...]
    max_pages: int = 5
    max_depth: int = 1
    max_bytes_per_page: int = 131072
    min_interval_seconds: float = 5.0
    enabled: bool = False
    authorised: bool = False
    review_current: bool = False
    parser_profile: str = "ei_meta_v1"
    parser_config: dict | None = None


@dataclass(frozen=True)
class FetchResponse:
    status: int
    final_url: str
    content_type: str
    body: bytes


@dataclass(frozen=True)
class ResearchObservation:
    source_id: str
    source_reference: str
    source_url: str
    document_fingerprint: str
    incident_type: str
    incident_date: str | None


@dataclass(frozen=True)
class CollectionResult:
    status: str
    pages_requested: int
    pages_accepted: int
    bytes_received: int
    observations: tuple[ResearchObservation, ...]
    error_code: str | None = None


FetchFunction = Callable[[str, int], Awaitable[FetchResponse]]


def _normalise_origin(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or not is_valid_v3_onion_host(parsed.hostname)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 80)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Target must be a plain HTTP onion origin without credentials or path")
    return f"http://{parsed.hostname.lower()}"


def _in_scope(url: str, target: ResearchTarget) -> bool:
    parsed = urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}".lower()
    if origin != _normalise_origin(target.onion_origin):
        return False
    if parsed.scheme != "http" or parsed.username or parsed.password:
        return False
    if parsed.query or parsed.fragment:
        return False
    path = parsed.path or "/"
    # Reject encoded separators/traversal and ambiguous path forms before scope checks.
    if "%" in path or "\\" in path or "//" in path or any(part in {".", ".."} for part in path.split("/")):
        return False
    return any(
        path == prefix.rstrip("/") or path.startswith(prefix.rstrip("/") + "/")
        for prefix in target.allowed_path_prefixes
    )


def _canonical_url(url: str) -> str:
    parsed = urlsplit(url)
    # Preserve these components so _in_scope can reject them.
    # Never silently turn a query-bearing URL into a different request.
    return urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/",
        parsed.query,
        parsed.fragment,
    ))


class _MetadataParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.metadata: dict[str, str] = {}
        self.headings: list[str] = []
        self._capture_heading = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        tag = tag.lower()
        if tag == "a":
            href = attrs.get("href")
            if href and len(self.links) < 100:
                self.links.append(href)
        if tag in {"title", "h1", "h2"}:
            self._capture_heading = True
        if tag == "meta":
            name = (attrs.get("name") or attrs.get("property") or "").strip().lower()
            content = (attrs.get("content") or "").strip()
            if name in {
                "ei:incident-type",
                "ei:incident-date",
                "ei:source-reference",
                "og:title",
            } and content:
                self.metadata[name] = content[:300]

    def handle_endtag(self, tag):
        if tag.lower() in {"title", "h1", "h2"}:
            self._capture_heading = False

    def handle_data(self, data):
        if self._capture_heading and data.strip() and len(self.headings) < 12:
            value = " ".join(data.split())[:200]
            if value:
                self.headings.append(value)


def _valid_parser_config(value: dict | None) -> bool:
    if value is None:
        return True
    allowed = {"ransomware_terms", "breach_terms", "advisory_terms"}
    if not isinstance(value, dict) or set(value) - allowed:
        return False
    for phrases in value.values():
        if (
            not isinstance(phrases, (list, tuple))
            or len(phrases) > 20
            or any(not isinstance(item, str) or not item.strip() or len(item.strip()) > 80 for item in phrases)
        ):
            return False
    return True


def _matches_phrase(text: str, phrase: str) -> bool:
    return bool(re.search(r"(?<!\\w)" + re.escape(phrase.strip().casefold()) + r"(?!\\w)", text))


def _extract_observation(
    source_id: str, url: str, parser: _MetadataParser,
    parser_profile: str = "ei_meta_v1",
    parser_config: dict | None = None,
) -> ResearchObservation | None:
    incident_type = parser.metadata.get("ei:incident-type", "").lower()
    source_reference = parser.metadata.get("ei:source-reference", "")
    incident_date = parser.metadata.get("ei:incident-date") or None

    if parser_profile == "ransomware_notice_v1" and (
        incident_type not in INCIDENT_TYPES or not OPAQUE_REFERENCE.fullmatch(source_reference)
    ):
        title_text = " ".join(
            [parser.metadata.get("og:title", ""), *parser.headings]
        ).casefold()[:800]
        defaults = {
            "ransomware_terms": ("ransomware", "we hacked", "we have hacked", "victim of attack", "leak site"),
            "breach_terms": ("data breach", "security incident", "cyber incident", "data leak", "unauthorised access", "unauthorized access"),
            "advisory_terms": ("security advisory", "vulnerability disclosure"),
        }
        terms = {
            key: tuple((parser_config or {}).get(key, defaults[key]))
            for key in defaults
        }
        if any(_matches_phrase(title_text, term) for term in terms["ransomware_terms"]):
            incident_type = "ransomware_claim"
        elif any(_matches_phrase(title_text, term) for term in terms["breach_terms"]):
            incident_type = "breach_notice"
        elif any(_matches_phrase(title_text, term) for term in terms["advisory_terms"]):
            incident_type = "security_advisory"
        else:
            return None
        source_reference = "onion-" + sha256(
            (_canonical_url(url) + "\n" + title_text).encode("utf-8")
        ).hexdigest()[:32]
    elif parser_profile not in {"ei_meta_v1", "ransomware_notice_v1"}:
        return None

    if incident_type not in INCIDENT_TYPES or not OPAQUE_REFERENCE.fullmatch(source_reference):
        return None
    if incident_date:
        try:
            date.fromisoformat(incident_date)
        except ValueError:
            incident_date = None

    fingerprint = sha256(_canonical_url(url).encode("utf-8")).hexdigest()
    return ResearchObservation(
        source_id=source_id,
        source_reference=source_reference,
        source_url=_canonical_url(url),
        document_fingerprint=fingerprint,
        incident_type=incident_type,
        incident_date=incident_date,
    )


async def collect_target(
    target: ResearchTarget,
    fetch: FetchFunction,
    start_path: str | None = None,
) -> CollectionResult:
    """Collect a bounded set of approved research metadata from one onion target.

    The transport must enforce a request timeout and route only through Tor. It must
    not follow redirects. The target is fail-closed unless all approval flags are true.
    """
    if not (target.enabled and target.authorised and target.review_current):
        return CollectionResult("skipped", 0, 0, 0, (), "target_not_approved")
    if target.parser_profile not in {"ei_meta_v1", "ransomware_notice_v1"}:
        return CollectionResult("skipped", 0, 0, 0, (), "parser_profile_not_supported")
    if not _valid_parser_config(target.parser_config):
        return CollectionResult("skipped", 0, 0, 0, (), "parser_config_invalid")
    if not 1 <= target.max_pages <= 10 or not 0 <= target.max_depth <= 2:
        return CollectionResult("skipped", 0, 0, 0, (), "target_budget_invalid")
    if not 1024 <= target.max_bytes_per_page <= 262144:
        return CollectionResult("skipped", 0, 0, 0, (), "byte_budget_invalid")
    try:
        origin = _normalise_origin(target.onion_origin)
    except ValueError:
        return CollectionResult("skipped", 0, 0, 0, (), "invalid_onion_origin")
    if not target.allowed_path_prefixes or any(
        not prefix.startswith("/") or ".." in prefix.split("/") or "%" in prefix or "?" in prefix or "#" in prefix or "\\" in prefix
        for prefix in target.allowed_path_prefixes
    ):
        return CollectionResult("skipped", 0, 0, 0, (), "invalid_path_scope")

    selected_start_path = start_path or target.allowed_path_prefixes[0]
    if not selected_start_path.startswith("/") or not _in_scope(origin + selected_start_path, target):
        return CollectionResult("skipped", 0, 0, 0, (), "invalid_start_path")
    start_url = origin + selected_start_path
    pending: list[tuple[str, int]] = [(start_url, 0)]
    visited: set[str] = set()
    observations: dict[str, ResearchObservation] = {}
    requested = accepted = byte_count = 0
    last_request_at: float | None = None

    while pending and requested < target.max_pages:
        url, depth = pending.pop(0)
        canonical = _canonical_url(url)
        if canonical in visited or not _in_scope(canonical, target):
            continue
        visited.add(canonical)
        requested += 1

        if last_request_at is not None and target.min_interval_seconds > 0:
            elapsed = asyncio.get_running_loop().time() - last_request_at
            wait_for = target.min_interval_seconds - elapsed
            if wait_for > 0:
                await asyncio.sleep(wait_for)
        last_request_at = asyncio.get_running_loop().time()

        try:
            response = await fetch(canonical, target.max_bytes_per_page)
        except Exception:
            return CollectionResult(
                "partial" if accepted else "failed", requested, accepted, byte_count,
                tuple(observations.values()), "transport_error",
            )

        if response.final_url != canonical:
            return CollectionResult(
                "partial" if accepted else "failed", requested, accepted, byte_count,
                tuple(observations.values()), "redirect_or_url_changed",
            )
        if response.status != 200:
            continue
        if response.content_type.split(";", 1)[0].strip().lower() != "text/html":
            continue
        if len(response.body) > target.max_bytes_per_page:
            return CollectionResult(
                "partial" if accepted else "failed", requested, accepted, byte_count,
                tuple(observations.values()), "response_too_large",
            )
        byte_count += len(response.body)
        accepted += 1

        try:
            html = response.body.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        parser = _MetadataParser()
        parser.feed(html)
        observation = _extract_observation(target.source_id, canonical, parser, target.parser_profile, target.parser_config)
        if observation:
            observations[observation.document_fingerprint] = observation

        if depth < target.max_depth:
            for href in parser.links:
                candidate = urljoin(canonical, href)
                candidate = _canonical_url(candidate)
                if _in_scope(candidate, target) and candidate not in visited:
                    pending.append((candidate, depth + 1))
                    if len(pending) + requested >= target.max_pages:
                        break

    return CollectionResult(
        "succeeded", requested, accepted, byte_count, tuple(observations.values())
    )
