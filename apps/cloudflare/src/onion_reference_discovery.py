"""Disabled-by-default onion source reference intake.

Only externally supplied references are recorded. No Tor client, DNS request, HTTP request,
onion page visit, page-body fetch or hidden-service enumeration is implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit


@dataclass(frozen=True)
class OnionReference:
    reference_id: str
    onion_host: str
    referring_url: str
    discovered_at: str
    access_state: str = "not_visited"


def validate_onion_reference(*, onion_url: str, referring_url: str,
                              discovered_at: str, tor_research_enabled: bool = False) -> OnionReference:
    if tor_research_enabled:
        raise ValueError("This intake lane does not implement Tor access; use the separately governed collector")
    parsed = urlsplit(onion_url)
    host = (parsed.hostname or "").casefold()
    if parsed.scheme not in {"http", "https"} or not host.endswith(".onion"):
        raise ValueError("An onion reference URL is required")
    if parsed.username or parsed.password or parsed.port not in (None, 80, 443):
        raise ValueError("Unsupported onion reference URL")
    if len(host) > 70:
        raise ValueError("Invalid onion host")
    ref = urlsplit(referring_url)
    if ref.scheme != "https" or not ref.hostname or ref.hostname.endswith(".onion"):
        raise ValueError("An external public HTTPS referring page is required")
    if not isinstance(discovered_at, str) or len(discovered_at) > 40:
        raise ValueError("Discovery timestamp is required")
    # Store host and external provenance only; discard onion path/query/fragment.
    reference_id = sha256(f"{host}|{ref.netloc}|{ref.path}".encode()).hexdigest()
    return OnionReference(reference_id, host, referring_url, discovered_at)
