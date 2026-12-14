"""Bounded RSS/Atom metadata parser for approved ransomware DLS feeds.

Only explicitly namespaced Exposure Intelligence claim metadata is extracted.
Titles, descriptions, enclosures, arbitrary text, attachments and page bodies are ignored.
This module performs no network requests; a separate approved transport must supply bytes.
"""
from __future__ import annotations

from datetime import datetime
from email.utils import parsedate_to_datetime
from hashlib import sha256
import xml.etree.ElementTree as ET

from exposure_claim_pipeline import ClaimValidationError
from exposure_source_adapters import adapt_dls_rss_item

NS = "urn:exposure-intelligence:claim:v1"
ATOM = "{http://www.w3.org/2005/Atom}"
MAX_FEED_BYTES = 256 * 1024
MAX_ITEMS = 50
MAX_DOMAINS = 20
MAX_CATEGORIES = 12
MAX_FIELD = 500


def _tag(name: str) -> str:
    return f"{{{NS}}}{name}"


def _one(parent: ET.Element, name: str, *, required: bool = True) -> str | None:
    values = parent.findall(_tag(name))
    if len(values) > 1 or (required and len(values) != 1):
        raise ClaimValidationError(f"RSS claim must contain exactly one {name}")
    if not values:
        return None
    value = (values[0].text or "").strip()
    if not value or len(value) > MAX_FIELD:
        raise ClaimValidationError(f"RSS {name} is empty or too long")
    return value


def _many(parent: ET.Element, name: str, limit: int) -> list[str]:
    values = [(node.text or "").strip() for node in parent.findall(_tag(name))]
    if len(values) > limit or any(not value or len(value) > MAX_FIELD for value in values):
        raise ClaimValidationError(f"RSS {name} count or value is invalid")
    return values


def parse_approved_dls_rss(xml_bytes: bytes, *, source_id: str) -> list[dict]:
    """Convert a bounded feed containing EI-namespaced metadata into claim payloads."""
    if not isinstance(xml_bytes, bytes) or not xml_bytes or len(xml_bytes) > MAX_FEED_BYTES:
        raise ClaimValidationError("RSS feed must be non-empty bytes under 256 KiB")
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
        items = channel.findall("item") if channel is not None else []
    else:
        items = root.findall(f"{ATOM}entry")
    if len(items) > MAX_ITEMS:
        raise ClaimValidationError("RSS feed exceeds the 50-item processing limit")

    claims = []
    for item in items:
        metadata_nodes = item.findall(_tag("claim"))
        if not metadata_nodes:
            continue
        if len(metadata_nodes) != 1:
            raise ClaimValidationError("Feed item must contain at most one EI claim element")
        meta = metadata_nodes[0]
        allowed_children = {_tag(name) for name in ("organisation", "domain", "incident-date", "claimed-actor", "data-category", "status", "summary", "confidence", "corroborating-reference")}
        if any(child.tag not in allowed_children for child in list(meta)):
            raise ClaimValidationError("EI claim contains unsupported metadata fields")
        if is_rss:
            reference = (item.findtext("guid") or "").strip()
            permalink = (item.findtext("link") or "").strip()
            published = (item.findtext("pubDate") or "").strip()
        else:
            reference = (item.findtext(f"{ATOM}id") or "").strip()
            published = (item.findtext(f"{ATOM}published") or
                         item.findtext(f"{ATOM}updated") or "").strip()
            links = [node for node in item.findall(f"{ATOM}link")
                     if node.attrib.get("rel", "alternate") == "alternate"]
            permalink = links[0].attrib.get("href", "") if len(links) == 1 else ""

        if not reference:
            raise ClaimValidationError("Feed item is missing a stable GUID or Atom ID")
        # Hash feed identifiers: GUIDs are often URLs and are not safe opaque IDs.
        reference = "rss:" + sha256(reference.encode("utf-8")).hexdigest()

        try:
            try:
                parsed = datetime.fromisoformat(published.replace("Z", "+00:00"))
            except ValueError:
                parsed = parsedate_to_datetime(published)
        except (TypeError, ValueError) as exc:
            raise ClaimValidationError("Feed publication date must be a valid timezone-aware RSS/Atom date") from exc
        if parsed.tzinfo is None:
            raise ClaimValidationError("Feed publication date must include a timezone")

        factors = meta.find(_tag("confidence"))
        if factors is None:
            raise ClaimValidationError("RSS claim is missing confidence assessment")
        try:
            required_factors = {"source_identity", "provenance", "corroboration", "freshness", "specificity"}
            if set(factors.attrib) != required_factors:
                raise ValueError("unexpected confidence attributes")
            confidence = {key: int(factors.attrib[key]) for key in required_factors}
        except (KeyError, ValueError) as exc:
            raise ClaimValidationError("RSS confidence factors are incomplete or invalid") from exc

        record = {
            "source_id": source_id,
            "item_id": reference,
            "permalink": permalink,
            "published_at": parsed.isoformat(),
            "claim": {
                "organisation": _one(meta, "organisation"),
                "domains": _many(meta, "domain", MAX_DOMAINS),
                "claimed_incident_date": _one(meta, "incident-date", required=False),
                "claimed_actor": _one(meta, "claimed-actor", required=False),
                "data_categories": _many(meta, "data-category", MAX_CATEGORIES) or ["unknown"],
                "claim_status": _one(meta, "status", required=False) or "new",
                "summary": _one(meta, "summary"),
                "confidence": confidence,
                "corroborating_references": _many(meta, "corroborating-reference", 20),
            },
        }
        claims.append(adapt_dls_rss_item(record))
    return claims
