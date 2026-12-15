"""Public Telegram source discovery contract.

A deployment must supply an official Telegram API integration or contracted provider.
This module accepts source references only; it never reads private groups or message bodies.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import urlsplit

PUBLIC_PERMALINK = re.compile(r"^https://t\.me/[A-Za-z0-9_]{5,64}/[0-9]{1,20}/?$")


@dataclass(frozen=True)
class TelegramSourceReference:
    channel_handle: str
    public_permalink: str
    provider: str
    discovered_at: str


def validate_public_reference(payload: dict) -> TelegramSourceReference:
    if not isinstance(payload, dict):
        raise ValueError("Telegram reference must be an object")
    allowed = {"channel_handle", "public_permalink", "provider", "discovered_at", "visibility"}
    if set(payload) - allowed:
        raise ValueError("Only public source-reference metadata is accepted")
    if payload.get("visibility") != "public":
        raise ValueError("Only explicitly public Telegram channels are eligible")
    handle = payload.get("channel_handle")
    if not isinstance(handle, str) or not re.fullmatch(r"[A-Za-z0-9_]{5,64}", handle):
        raise ValueError("Invalid public channel handle")
    permalink = payload.get("public_permalink")
    if not isinstance(permalink, str) or not PUBLIC_PERMALINK.fullmatch(permalink):
        raise ValueError("A public t.me channel post permalink is required")
    parsed = urlsplit(permalink)
    if parsed.netloc.casefold() != "t.me":
        raise ValueError("Only canonical t.me public permalinks are accepted")
    provider = payload.get("provider")
    discovered = payload.get("discovered_at")
    if not isinstance(provider, str) or not 2 <= len(provider) <= 100:
        raise ValueError("Provider identity is required")
    if not isinstance(discovered, str) or len(discovered) > 40:
        raise ValueError("Discovery timestamp is required")
    return TelegramSourceReference(handle, permalink.rstrip("/"), provider, discovered)


class TelegramPublicDiscoveryAdapter:
    """Provider-neutral adapter boundary; intentionally performs no network requests."""

    channel = "public_telegram"
    enabled_by_default = False
    permitted_visibility = "public"
    prohibited_material = ("private_group_content", "member_lists", "message_bodies",
                           "attachments", "credentials", "session_tokens", "raw_leaked_data")

    def parse_provider_reference(self, payload: dict) -> TelegramSourceReference:
        return validate_public_reference(payload)
