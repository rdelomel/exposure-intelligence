"""Metadata-only adapters for approved public DLS and Telegram references.

Accept reviewer-curated metadata only. No fetching, raw body parsing, private groups,
downloads, credential collection or media ingestion.
"""
from __future__ import annotations
import re
from hashlib import sha256
import json
from typing import Any
from exposure_claim_pipeline import ClaimValidationError, normalise_claim

DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
OPAQUE = re.compile(r"^[A-Za-z0-9._:-]{1,160}$")

def _text(value: Any, field: str, limit: int = 240) -> str:
    if not isinstance(value, str):
        raise ClaimValidationError(f"{field} must be text")
    value = " ".join(value.split()).strip()
    if not value or len(value) > limit:
        raise ClaimValidationError(f"{field} must contain 1-{limit} characters")
    return value

def _domains(values: Any) -> list[str]:
    if not isinstance(values, list) or not values or len(values) > 20:
        raise ClaimValidationError("domains must contain 1-20 reviewed hostnames")
    result = []
    for value in values:
        domain = _text(value, "domain", 253).casefold().rstrip(".")
        if not DOMAIN.fullmatch(domain):
            raise ClaimValidationError("Only reviewed hostnames may be supplied")
        result.append(domain)
    return sorted(set(result))

def _claim(record: dict[str, Any], family: str, reference: str, url: str) -> dict[str, Any]:
    allowed = {"source_id", "organisation", "domains", "published_at",
               "claimed_incident_date", "claimed_actor", "data_categories",
               "claim_status", "summary", "confidence", "corroborating_references"}
    if not isinstance(record, dict) or set(record) - allowed:
        raise ClaimValidationError("Claim contains unsupported fields")
    payload = {
        "source_id": _text(record.get("source_id"), "source_id", 100),
        "source_family": family, "source_reference": reference, "source_url": url,
        "published_at": record.get("published_at"),
        "claimed_incident_date": record.get("claimed_incident_date"),
        "organisation": _text(record.get("organisation"), "organisation", 200),
        "domains": _domains(record.get("domains")),
        "claimed_actor": record.get("claimed_actor"), "assessed_actor": None,
        "data_categories": record.get("data_categories", ["unknown"]),
        "claim_status": record.get("claim_status", "new"),
        "corroborating_references": record.get("corroborating_references", []),
        "summary": _text(record.get("summary"), "summary", 500),
        "confidence": record.get("confidence"),
    }
    normalise_claim(payload)
    return payload

def adapt_dls_rss_item(item: dict[str, Any]) -> dict[str, Any]:
    """Map a reviewed DLS feed metadata item; not raw RSS or page content."""
    if not isinstance(item, dict) or set(item) != {
        "source_id", "item_id", "permalink", "published_at", "claim"
    }:
        raise ClaimValidationError("DLS item has missing or unsupported fields")
    item_id = _text(item["item_id"], "item_id", 160)
    if not OPAQUE.fullmatch(item_id):
        raise ClaimValidationError("DLS item_id must be an opaque reference")
    claim = dict(item["claim"])
    if claim.get("published_at") not in (None, item["published_at"]):
        raise ClaimValidationError("Conflicting publication timestamps")
    claim["source_id"] = item["source_id"]
    claim["published_at"] = item["published_at"]
    return _claim(claim, "ransomware_dls", item_id,
                  _text(item["permalink"], "permalink", 2048))

def adapt_public_telegram_post(post: dict[str, Any]) -> dict[str, Any]:
    """Map a reviewed public Telegram post reference, never its message body."""
    allowed = {"source_id", "channel_id", "post_id", "public_channel",
               "permalink", "published_at", "claim"}
    if not isinstance(post, dict) or set(post) != allowed:
        raise ClaimValidationError("Telegram post has missing or unsupported fields")
    if post["public_channel"] is not True:
        raise ClaimValidationError("Only public-channel post references are supported")
    channel = _text(str(post["channel_id"]), "channel_id", 80)
    post_id = _text(str(post["post_id"]), "post_id", 80)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", channel) or not re.fullmatch(r"[0-9]+", post_id):
        raise ClaimValidationError("Invalid public channel or post reference")
    permalink = _text(post["permalink"], "permalink", 2048)
    if not permalink.startswith("https://t.me/"):
        raise ClaimValidationError("Telegram permalink must reference a public t.me post")
    claim = dict(post["claim"])
    if claim.get("published_at") not in (None, post["published_at"]):
        raise ClaimValidationError("Conflicting publication timestamps")
    claim["source_id"] = post["source_id"]
    claim["published_at"] = post["published_at"]
    return _claim(claim, "public_telegram", f"telegram:{channel}:{post_id}", permalink)


def adapt_ransomlook_post(post: dict[str, Any], *, source_id: str,
                          reviewed_domains: list[str], reviewer_summary: str,
                          confidence: dict[str, int]) -> dict[str, Any]:
    """Map RansomLook's documented recent-post fields after analyst domain review.

    The API's post_title is a publisher-supplied victim label, not proof of identity.
    This adapter never derives a domain from that title. An analyst must supply
    reviewed_domains before the claim can enter customer-domain correlation.
    """
    if not isinstance(post, dict) or set(post) != {"group_name", "post_title", "discovered"}:
        raise ClaimValidationError("RansomLook post must contain only documented metadata fields")
    group = _text(post["group_name"], "group_name", 120)
    victim_label = _text(post["post_title"], "post_title", 200)
    discovered = _text(post["discovered"], "discovered", 80)
    domains = _domains(reviewed_domains)
    material = json.dumps(
        {"group_name": group, "post_title": victim_label, "discovered": discovered},
        sort_keys=True, separators=(",", ":"),
    )
    reference = "ransomlook:" + sha256(material.encode("utf-8")).hexdigest()
    record = {
        "source_id": _text(source_id, "source_id", 100),
        "organisation": victim_label,
        "domains": domains,
        "published_at": discovered,
        "claimed_actor": group,
        "data_categories": ["unknown"],
        "claim_status": "new",
        "summary": _text(reviewer_summary, "reviewer_summary", 500),
        "confidence": confidence,
    }
    return _claim(
        record, "ransomware_dls", reference,
        "https://www.ransomlook.io/api/posts",
    )
