"""Metadata-only parser for ordinary public security advisory RSS/Atom feeds.

This is deliberately separate from exposure_dls_rss: public advisories describe
vulnerabilities and mitigations, not necessarily an organisation's exposure.
No network access, page crawling, attachment handling, claim creation or D1 writes.
"""
from __future__ import annotations

from datetime import datetime
from email.utils import parsedate_to_datetime
from hashlib import sha256
import re
from urllib.parse import urlsplit, urlunsplit
import xml.etree.ElementTree as ET

from exposure_claim_pipeline import ClaimValidationError

ATOM = "{http://www.w3.org/2005/Atom}"
MAX_FEED_BYTES = 256 * 1024
MAX_ITEMS = 50
MAX_TITLE = 300
MAX_PUBLISHER = 200
MAX_URL = 2048
SAFE_SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{1,99}$")


def _https_url(value: str, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_URL:
        raise ClaimValidationError(f"{field} must be an HTTPS URL")
    try:
        parsed = urlsplit(value.strip())
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None):
            raise ValueError
        # Fragments are client-side state and are not part of an advisory identity.
        return urlunsplit(("https", parsed.netloc, parsed.path or "/", parsed.query, ""))
    except ValueError as exc:
        raise ClaimValidationError(f"{field} must be an HTTPS URL without credentials") from exc


def _text(value: str | None, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ClaimValidationError(f"{field} is missing")
    value = " ".join(value.split()).strip()
    if not value or len(value) > limit:
        raise ClaimValidationError(f"{field} must contain 1-{limit} characters")
    return value


def _published(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    value = value.strip()
    try:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ClaimValidationError("Advisory publication date is invalid") from exc
    if parsed.tzinfo is None:
        raise ClaimValidationError("Advisory publication date must include a timezone")
    return parsed.isoformat()


def parse_public_advisory_feed(
    xml_bytes: bytes, *, source_id: str, feed_url: str
) -> list[dict]:
    """Extract only publisher, title, stable reference, date and advisory URL.

    RSS descriptions, content:encoded, Atom content/summary, enclosures,
    categories and arbitrary extension elements are intentionally ignored.
    """
    if not isinstance(source_id, str) or not SAFE_SOURCE_ID.fullmatch(source_id):
        raise ClaimValidationError("Invalid public advisory source_id")
    safe_feed_url = _https_url(feed_url, "feed_url")
    if not isinstance(xml_bytes, bytes) or not xml_bytes or len(xml_bytes) > MAX_FEED_BYTES:
        raise ClaimValidationError("Feed must be non-empty bytes under 256 KiB")
    upper = xml_bytes.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ClaimValidationError("DTD and entity declarations are prohibited")
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ClaimValidationError("Malformed RSS/XML feed") from exc

    is_rss = root.tag == "rss"
    is_atom = root.tag == f"{ATOM}feed"
    if not (is_rss or is_atom):
        raise ClaimValidationError("Only RSS 2.0 or Atom feeds are supported")

    if is_rss:
        channel = root.find("channel")
        if channel is None:
            raise ClaimValidationError("RSS feed is missing channel")
        publisher = _text(channel.findtext("title"), "publisher", MAX_PUBLISHER)
        entries = channel.findall("item")
    else:
        publisher = _text(root.findtext(f"{ATOM}title"), "publisher", MAX_PUBLISHER)
        entries = root.findall(f"{ATOM}entry")

    if len(entries) > MAX_ITEMS:
        raise ClaimValidationError("Feed exceeds the 50-item processing limit")

    results = []
    seen = set()
    for entry in entries:
        title = _text(
            entry.findtext("title" if is_rss else f"{ATOM}title"),
            "advisory title", MAX_TITLE,
        )
        if is_rss:
            stable_id = (entry.findtext("guid") or "").strip()
            advisory_url = (entry.findtext("link") or "").strip()
            published_raw = entry.findtext("pubDate")
            # RSS GUID is optional; a canonical HTTPS link is a safe stable fallback.
            stable_id = stable_id or advisory_url
        else:
            stable_id = (entry.findtext(f"{ATOM}id") or "").strip()
            published_raw = (entry.findtext(f"{ATOM}published") or
                             entry.findtext(f"{ATOM}updated"))
            links = [
                node for node in entry.findall(f"{ATOM}link")
                if node.attrib.get("rel", "alternate") == "alternate"
            ]
            if len(links) != 1:
                raise ClaimValidationError("Atom entry must have exactly one alternate link")
            advisory_url = links[0].attrib.get("href", "")

        if not stable_id:
            raise ClaimValidationError("Advisory is missing a stable GUID or Atom ID")
        safe_advisory_url = _https_url(advisory_url, "advisory_url")
        published_at = _published(published_raw)
        # Hash publisher-controlled identifiers; do not expose arbitrary GUID values.
        reference = "advisory:" + sha256(stable_id.encode("utf-8")).hexdigest()
        if reference in seen:
            continue
        seen.add(reference)
        results.append({
            "source_id": source_id,
            "source_family": "public_disclosure",
            "source_reference": reference,
            "feed_url": safe_feed_url,
            "publisher": publisher,
            "title": title,
            "published_at": published_at,
            "advisory_url": safe_advisory_url,
            "record_type": "public_advisory",
            "requires_analyst_review": True,
        })
    return results
