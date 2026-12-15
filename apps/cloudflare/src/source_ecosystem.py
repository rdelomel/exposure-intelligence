"""Governed source discovery contracts and partner catalogue.

This module classifies candidate metadata only. It does not fetch, approve or activate sources.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from hashlib import sha256
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

SOURCE_CHANNELS = {
    "open_web": {"enabled": True, "description": "Public publisher sites, feeds and disclosure portals"},
    "public_telegram": {"enabled": False, "description": "Public channel metadata via official or contracted API only"},
    "onion_references": {"enabled": False, "description": "Externally referenced onion-source leads; no Tor requests"},
    "partner_api": {"enabled": False, "description": "Documented, licensed provider APIs"},
    "researcher_submission": {"enabled": False, "description": "Analyst-submitted public source references"},
}

PARTNER_CATALOGUE = [
    {
        "provider_id": "leakcheck-public",
        "name": "LeakCheck Public API",
        "category": "breach_exposure_lookup",
        "access_tier": "free",
        "authentication": "not_required_per_public_api_description",
        "commercial_use": "attribution_required_and_terms_review",
        "capabilities": ["email_lookup", "username_lookup", "breach_source_metadata", "exposed_data_type_metadata"],
        "data_minimisation": "metadata_only_api_tier",
        "status": "candidate_not_connected",
        "documentation_url": "https://leakcheck.io/data-breach-api",
        "constraints": ["No bulk collection", "Customer-authorised identifiers only", "Display required attribution"],
    },
    {
        "provider_id": "dehashed-search",
        "name": "DeHashed Search API",
        "category": "breach_exposure_lookup",
        "access_tier": "subscription_or_credits",
        "authentication": "api_subscription",
        "commercial_use": "written_confirmation_required",
        "capabilities": ["authorised_identifier_search"],
        "data_minimisation": "provider_response_must_be_filtered_to_metadata",
        "status": "candidate_not_connected",
        "documentation_url": "https://dehashed.com/api",
        "constraints": ["No bulk dataset ingestion", "No credential or raw-record retention", "Confirm commercial rights"],
    },
]

@dataclass(frozen=True)
class SourceCandidate:
    candidate_id: str
    channel: str
    display_name: str
    source_url: str
    operator: str | None
    category: str
    evidence_urls: tuple[str, ...]
    permission_status: str = "not_assessed"
    review_status: str = "pending"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["evidence_urls"] = list(self.evidence_urls)
        return result


def canonical_public_url(value: str) -> str:
    """Canonicalise public HTTPS URLs and strip query/fragment tracking tokens."""
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("Invalid source URL")
    parsed = urlsplit(value.strip())
    host = (parsed.hostname or "").casefold().rstrip(".")
    if parsed.scheme.casefold() != "https" or not host or parsed.username or parsed.password:
        raise ValueError("Only public HTTPS URLs without credentials are accepted")
    if host.endswith((".onion", ".localhost", ".local", ".internal", ".test")):
        raise ValueError("Non-public web destinations are not accepted by the web adapter")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid HTTPS port") from exc
    if port not in (None, 443):
        raise ValueError("Non-standard HTTPS ports are not accepted")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host:
            raise ValueError("Invalid public hostname")
    else:
        if not address.is_global:
            raise ValueError("Private or non-global IP destinations are not accepted")
    path = parsed.path or "/"
    return urlunsplit(("https", host, path, "", ""))


def candidate_id(channel: str, source_url: str) -> str:
    canonical = canonical_public_url(source_url)
    return sha256(f"{channel}:{canonical}".encode()).hexdigest()


def make_candidate(*, channel: str, display_name: str, source_url: str,
                   category: str, operator: str | None = None,
                   evidence_urls: list[str] | None = None) -> SourceCandidate:
    if channel not in SOURCE_CHANNELS:
        raise ValueError("Unsupported discovery channel")
    name = " ".join(display_name.split())
    if not 2 <= len(name) <= 160:
        raise ValueError("Invalid source display name")
    canonical = canonical_public_url(source_url)
    evidence = tuple(sorted({canonical_public_url(url) for url in (evidence_urls or [])[:5]}))
    if operator is not None and (not isinstance(operator, str) or len(operator) > 160):
        raise ValueError("Invalid operator name")
    return SourceCandidate(candidate_id(channel, canonical), channel, name, canonical,
                           operator.strip() if operator else None, category, evidence)


def deduplicate_candidates(candidates: list[SourceCandidate]) -> list[SourceCandidate]:
    """Deduplicate by canonical URL and preserve the strongest evidence set."""
    by_url: dict[str, SourceCandidate] = {}
    for item in candidates:
        previous = by_url.get(item.source_url)
        if previous is None:
            by_url[item.source_url] = item
        else:
            by_url[item.source_url] = SourceCandidate(
                candidate_id=item.candidate_id, channel=item.channel,
                display_name=previous.display_name, source_url=item.source_url,
                operator=previous.operator or item.operator, category=previous.category,
                evidence_urls=tuple(sorted(set(previous.evidence_urls) | set(item.evidence_urls))),
                permission_status="not_assessed", review_status="pending")
    return sorted(by_url.values(), key=lambda item: item.candidate_id)


def source_family_key(*, operator: str | None, canonical_host: str) -> str:
    """A grouping hint for detecting syndicated sources, never proof of independence."""
    value = (operator or canonical_host).casefold().strip()
    return sha256(value.encode()).hexdigest()


def partner_catalogue() -> list[dict[str, Any]]:
    """Return a defensive copy of the static provider catalogue."""
    return [dict(item, capabilities=list(item["capabilities"]), constraints=list(item["constraints"]))
            for item in PARTNER_CATALOGUE]
