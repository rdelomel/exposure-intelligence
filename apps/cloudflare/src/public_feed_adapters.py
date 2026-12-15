"""Generic, metadata-only RSS 2.0 and Atom 1.0 adapters for public disclosures.

No network client is included. Callers supply bounded feed bytes only after
transport, source-governance and permission checks.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path
import re
import tomllib
from typing import Protocol
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

from exposure_claim_pipeline import ClaimValidationError

ATOM_NS = "{http://www.w3.org/2005/Atom}"
MAX_FEED_BYTES = 256 * 1024
MAX_ITEMS = 50
MAX_TITLE_LENGTH = 300
MAX_URL_LENGTH = 2048
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,99}$")


@dataclass(frozen=True)
class PublicFeedSource:
    """Static source metadata; permission fields are descriptive gates, not proof."""
    source_id: str
    publisher: str
    feed_url: str
    adapter: str = "rss_atom"
    source_type: str = "public"
    source_family: str = "public_disclosure"
    record_type: str = "public_advisory"
    permission_status: str = "pending"
    enabled: bool = False
    permission_basis: str = ""
    terms_url: str = ""

    def validate(self) -> None:
        if not isinstance(self.source_id, str) or not SOURCE_ID.fullmatch(self.source_id):
            raise ClaimValidationError("Invalid public feed source_id")
        if not isinstance(self.publisher, str) or not 1 <= len(self.publisher.strip()) <= 200:
            raise ClaimValidationError("Invalid public feed publisher")
        _https_url(self.feed_url, "feed URL")
        if self.adapter != "rss_atom":
            raise ClaimValidationError("Unsupported public feed adapter")
        if self.source_type != "public" or self.source_family != "public_disclosure":
            raise ClaimValidationError("Unsupported public feed source classification")
        if self.record_type not in {"public_advisory", "public_breach_report"}:
            raise ClaimValidationError("Unsupported public feed record type")
        if self.enabled and (self.permission_status != "approved" or
                             not self.permission_basis or not self.terms_url):
            raise ClaimValidationError("Enabled sources require documented permission approval")


class FeedAdapter(Protocol):
    def parse(self, payload: bytes, source: PublicFeedSource) -> list[dict]:
        """Parse one bounded feed into canonical public advisory records."""


def _https_url(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise ClaimValidationError(f"Invalid {label}")
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or
                parsed.password or parsed.port not in (None, 443)):
            raise ValueError
    except ValueError:
        raise ClaimValidationError(f"{label} must be an HTTPS URL without credentials") from None
    return value


def _text(element: ET.Element | None, field: str, maximum: int,
          *, required: bool = True) -> str | None:
    if element is None:
        if required:
            raise ClaimValidationError(f"Feed item is missing {field}")
        return None
    value = " ".join("".join(element.itertext()).split())
    if not value and not required:
        return None
    if not value or len(value) > maximum:
        raise ClaimValidationError(f"Feed {field} is empty or too long")
    return value


def _date(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ClaimValidationError("Feed publication date is invalid") from exc
    if parsed.tzinfo is None:
        raise ClaimValidationError("Feed publication date must include a timezone")
    return parsed.isoformat()


def _rss_link(item: ET.Element) -> str:
    link = _text(item.find("link"), "article URL", MAX_URL_LENGTH)
    return _https_url(link, "article URL")


def _atom_link(item: ET.Element) -> str:
    links = [node for node in item.findall(f"{ATOM_NS}link")
             if node.attrib.get("rel", "alternate") == "alternate"]
    if len(links) != 1:
        raise ClaimValidationError("Atom entry must have exactly one alternate link")
    return _https_url(links[0].attrib.get("href"), "article URL")


class RSSAtomAdvisoryAdapter:
    """Parse ordinary RSS/Atom advisory metadata; never extract article bodies."""
    name = "rss_atom"

    def parse(self, payload: bytes, source: PublicFeedSource) -> list[dict]:
        source.validate()
        if not isinstance(payload, bytes) or not payload or len(payload) > MAX_FEED_BYTES:
            raise ClaimValidationError("Feed must be non-empty bytes no larger than 256 KiB")
        upper = payload.upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            raise ClaimValidationError("DTD and entity declarations are prohibited")
        try:
            root = ET.fromstring(payload)
        except ET.ParseError as exc:
            raise ClaimValidationError("Malformed RSS/Atom XML feed") from exc

        if root.tag == "rss":
            channel = root.find("channel")
            if channel is None:
                raise ClaimValidationError("RSS feed is missing its channel")
            items, kind = channel.findall("item"), "rss"
        elif root.tag == f"{ATOM_NS}feed":
            items, kind = root.findall(f"{ATOM_NS}entry"), "atom"
        else:
            raise ClaimValidationError("Only RSS 2.0 and Atom 1.0 feeds are supported")
        if len(items) > MAX_ITEMS:
            raise ClaimValidationError("Feed exceeds the 50-item processing limit")

        records, seen = [], set()
        for item in items:
            if kind == "rss":
                identifier = _text(item.find("guid"), "GUID", MAX_URL_LENGTH, required=False)
                article_url = _rss_link(item)
                title = _text(item.find("title"), "title", MAX_TITLE_LENGTH)
                published = _text(item.find("pubDate"), "publication date", 80, required=False)
            else:
                identifier = _text(item.find(f"{ATOM_NS}id"), "Atom ID", MAX_URL_LENGTH, required=False)
                article_url = _atom_link(item)
                title = _text(item.find(f"{ATOM_NS}title"), "title", MAX_TITLE_LENGTH)
                published = (_text(item.find(f"{ATOM_NS}published"), "publication date", 80, required=False)
                             or _text(item.find(f"{ATOM_NS}updated"), "updated date", 80, required=False))
            reference_prefix = "report:" if source.record_type == "public_breach_report" else "advisory:"
            reference = reference_prefix + sha256((identifier or article_url).encode("utf-8")).hexdigest()
            if reference in seen:
                continue
            seen.add(reference)
            record = {
                "source_id": source.source_id,
                "source_family": source.source_family,
                "source_reference": reference,
                "feed_url": source.feed_url,
                "publisher": " ".join(source.publisher.split()),
                "title": title,
                "published_at": _date(published),
                ("report_url" if source.record_type == "public_breach_report" else "advisory_url"): article_url,
                "record_type": source.record_type,
                "requires_analyst_review": True,
            }
            if source.record_type == "public_breach_report":
                record.update({
                    "report_type": "breach_disclosure",
                    "organisation_label": None,
                    "incident_date": None,
                })
            records.append(record)
        return records


class AdapterRegistry:
    """Explicit adapter registry; source definitions select an adapter by name."""
    def __init__(self) -> None:
        self._adapters: dict[str, FeedAdapter] = {}

    def register(self, adapter: FeedAdapter) -> None:
        name = getattr(adapter, "name", None)
        if not isinstance(name, str) or not name or name in self._adapters:
            raise ClaimValidationError("Adapter name is missing or already registered")
        self._adapters[name] = adapter

    def get(self, name: str) -> FeedAdapter:
        try:
            return self._adapters[name]
        except KeyError as exc:
            raise ClaimValidationError(f"Unknown feed adapter: {name}") from exc


def load_public_feed_sources(path: str | Path) -> dict[str, PublicFeedSource]:
    """Load declarative TOML source definitions; no network or approval side effects."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ClaimValidationError("Unable to load public feed source definitions") from exc
    entries = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ClaimValidationError("Source definitions must contain [[sources]] entries")
    result = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ClaimValidationError("Invalid public feed source definition")
        try:
            source = PublicFeedSource(**entry)
        except TypeError as exc:
            raise ClaimValidationError("Unsupported public feed source fields") from exc
        source.validate()
        if source.source_id in result:
            raise ClaimValidationError("Duplicate public feed source_id")
        result[source.source_id] = source
    return result


def default_adapter_registry() -> AdapterRegistry:
    registry = AdapterRegistry()
    registry.register(RSSAtomAdvisoryAdapter())
    return registry
