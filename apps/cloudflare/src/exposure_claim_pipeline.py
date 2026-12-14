"""Metadata-only exposure claim normalisation and confidence scoring.

Adapters must supply structured claim metadata from an approved source. This module
never fetches sources, parses arbitrary stolen material, or accepts leaked records.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import date, datetime, timezone
from hashlib import sha256
import json
import re
from typing import Any
from urllib.parse import urlsplit

DATA_CATEGORIES = frozenset({
    "contact_information", "business_information", "authentication_data_claimed",
    "financial_information_claimed", "personal_information_claimed",
    "source_code_claimed", "intellectual_property_claimed",
    "internal_documents_claimed", "unknown",
})
CLAIM_STATUSES = frozenset({"new", "updated", "withdrawn", "unavailable"})
SOURCE_FAMILIES = frozenset({
    "leak_forum", "ransomware_dls", "public_telegram",
    "public_research", "public_disclosure", "licensed_feed", "user_reported",
})
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")
SAFE_REF = re.compile(r"^[A-Za-z0-9._:-]{1,160}$")
FORBIDDEN_KEYS = frozenset({
    "password", "credential", "cookie", "session_token", "raw_log",
    "stealer_log", "dump", "database", "records", "sample_data",
    "attachment", "archive", "file_contents", "page_body", "raw_html",
})


class ClaimValidationError(ValueError):
    """Input is malformed or includes material outside the metadata contract."""


def _clean_text(value: Any, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ClaimValidationError(f"{field} must be text")
    value = " ".join(value.split()).strip()
    if not value or len(value) > limit:
        raise ClaimValidationError(f"{field} must contain 1-{limit} characters")
    return value


def normalise_domain(value: str) -> str:
    value = _clean_text(value, "domain", 253).casefold().rstrip(".")
    if "://" in value or "/" in value or "@" in value or ":" in value:
        raise ClaimValidationError("Provide a hostname, not a URL, path, email or port")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ClaimValidationError("Invalid internationalised domain") from exc
    if not DOMAIN_RE.fullmatch(value):
        raise ClaimValidationError("Invalid fully-qualified domain")
    return value


def _source_url_fingerprint(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ClaimValidationError("Source reference URL must be HTTP(S)")
    if parsed.username or parsed.password:
        raise ClaimValidationError("Source URL must not contain credentials")
    # Do not retain query strings or fragments, which may contain tokens.
    canonical = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or '/'}"
    return sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ExposureClaim:
    claim_id: str
    correlation_key: str
    source_id: str
    source_family: str
    source_reference: str
    source_url_fingerprint: str
    published_at: str | None
    claimed_incident_date: str | None
    organisation: str
    domains: tuple[str, ...]
    claimed_actor: str | None
    assessed_actor: str | None
    data_categories: tuple[str, ...]
    claim_status: str
    confidence_score: int
    confidence_band: str
    confidence_factors: dict[str, int]
    corroborating_references: tuple[str, ...]
    summary: str


def _date_or_none(value: Any, field: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ClaimValidationError(f"{field} must be an ISO date or timestamp")
    try:
        if "T" in value:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError
            return parsed.astimezone(timezone.utc).isoformat()
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise ClaimValidationError(f"{field} must be a valid ISO date or timezone-aware timestamp") from exc


def score_confidence(*, source_identity: int, provenance: int,
                     corroboration: int, freshness: int, specificity: int) -> tuple[int, str, dict[str, int]]:
    """Weighted evidence score; inputs are reviewer assessments, not model certainty."""
    factors = {
        "source_identity": source_identity,
        "provenance": provenance,
        "corroboration": corroboration,
        "freshness": freshness,
        "specificity": specificity,
    }
    limits = {"source_identity": 30, "provenance": 25, "corroboration": 25,
              "freshness": 10, "specificity": 10}
    for key, value in factors.items():
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= limits[key]:
            raise ClaimValidationError(f"{key} score must be between 0 and {limits[key]}")
    score = sum(factors.values())
    band = "high" if score >= 80 else "moderate" if score >= 55 else "low"
    return score, band, factors


def normalise_claim(payload: dict[str, Any]) -> ExposureClaim:
    """Validate one structured, metadata-only claim supplied by an approved adapter."""
    if not isinstance(payload, dict):
        raise ClaimValidationError("Claim must be an object")
    forbidden = FORBIDDEN_KEYS.intersection(str(k).casefold() for k in payload)
    if forbidden:
        raise ClaimValidationError("Input contains prohibited raw-data fields")
    allowed = {
        "source_id", "source_family", "source_reference", "source_url",
        "published_at", "claimed_incident_date", "organisation", "domains",
        "claimed_actor", "assessed_actor", "data_categories", "claim_status",
        "corroborating_references", "summary", "confidence",
    }
    extra = set(payload) - allowed
    if extra:
        raise ClaimValidationError("Unexpected claim fields: " + ", ".join(sorted(extra)))

    source_id = _clean_text(payload.get("source_id"), "source_id", 100)
    family = payload.get("source_family")
    if family not in SOURCE_FAMILIES:
        raise ClaimValidationError("Unsupported source family")
    source_ref = _clean_text(payload.get("source_reference"), "source_reference", 160)
    if not SAFE_REF.fullmatch(source_ref):
        raise ClaimValidationError("Source reference contains unsupported characters")
    source_url_fp = _source_url_fingerprint(_clean_text(payload.get("source_url"), "source_url", 2048))
    organisation = _clean_text(payload.get("organisation"), "organisation", 200)

    raw_domains = payload.get("domains", [])
    if not isinstance(raw_domains, list) or len(raw_domains) > 20:
        raise ClaimValidationError("domains must be a list of at most 20 hostnames")
    domains = tuple(sorted(set(normalise_domain(d) for d in raw_domains)))
    if not domains:
        raise ClaimValidationError("At least one affected organisation domain is required")

    categories = payload.get("data_categories", ["unknown"])
    if not isinstance(categories, list) or not categories or len(categories) > 12:
        raise ClaimValidationError("data_categories must contain 1-12 controlled values")
    if any(not isinstance(c, str) or c not in DATA_CATEGORIES for c in categories):
        raise ClaimValidationError("Unsupported data category")
    categories = tuple(sorted(set(categories)))

    status = payload.get("claim_status", "new")
    if status not in CLAIM_STATUSES:
        raise ClaimValidationError("Unsupported claim status")
    published = _date_or_none(payload.get("published_at"), "published_at")
    incident = _date_or_none(payload.get("claimed_incident_date"), "claimed_incident_date")

    confidence = payload.get("confidence", {})
    if not isinstance(confidence, dict) or set(confidence) != {
        "source_identity", "provenance", "corroboration", "freshness", "specificity"
    }:
        raise ClaimValidationError("All five confidence assessment factors are required")
    score, band, factors = score_confidence(**confidence)

    refs = payload.get("corroborating_references", [])
    if not isinstance(refs, list) or len(refs) > 20:
        raise ClaimValidationError("corroborating_references must be a list of at most 20 URLs")
    ref_fps = tuple(sorted({_source_url_fingerprint(_clean_text(u, "corroborating reference", 2048)) for u in refs}))

    claimed_actor = payload.get("claimed_actor")
    if claimed_actor is not None:
        claimed_actor = _clean_text(claimed_actor, "claimed_actor", 120)
    assessed_actor = payload.get("assessed_actor")
    if assessed_actor is not None:
        assessed_actor = _clean_text(assessed_actor, "assessed_actor", 120)
    summary = _clean_text(payload.get("summary"), "summary", 500)

    # Stable source-observation ID; a separate correlation key groups likely duplicate
    # claims across sources without asserting that the claims are true.
    claim_id = sha256(f"{source_id}:{source_ref}".encode()).hexdigest()
    correlation_material = "|".join((
        domains[0], incident or "date-unknown", (claimed_actor or "actor-unknown").casefold(),
        ",".join(categories),
    ))
    correlation_key = sha256(correlation_material.encode()).hexdigest()

    return ExposureClaim(
        claim_id=claim_id, correlation_key=correlation_key,
        source_id=source_id, source_family=family, source_reference=source_ref,
        source_url_fingerprint=source_url_fp, published_at=published,
        claimed_incident_date=incident, organisation=organisation, domains=domains,
        claimed_actor=claimed_actor, assessed_actor=assessed_actor,
        data_categories=categories, claim_status=status,
        confidence_score=score, confidence_band=band, confidence_factors=factors,
        corroborating_references=ref_fps, summary=summary,
    )


def claim_to_dict(claim: ExposureClaim) -> dict[str, Any]:
    """JSON-safe representation suitable for a persistence adapter."""
    value = asdict(claim)
    for key in ("domains", "data_categories", "corroborating_references"):
        value[key] = list(value[key])
    return value


def serialise_claim(claim: ExposureClaim) -> str:
    return json.dumps(claim_to_dict(claim), sort_keys=True, separators=(",", ":"))
