"""Deterministic, metadata-only source usefulness evaluation.

This module is an offline triage aid. It does not fetch sources, create exposure
claims, or alter source approval/activation. Australian relevance is explicit
only when the source supplies an AU country field; names and wording are not
treated as proof of Australian location.
"""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit


def _parse_datetime(value):
    if not isinstance(value, str) or not value or len(value) > 80:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _au_relevance(item):
    country = item.get("country_code", item.get("country"))
    if isinstance(country, str) and country.strip().casefold() in {"au", "aus", "australia"}:
        return "explicit_au"
    return "unconfirmed"


def _freshness(item, now):
    published = _parse_datetime(item.get("published") or item.get("observed_at"))
    if published is None or published > now:
        return "unknown"
    age_days = (now - published).total_seconds() / 86400
    if age_days <= 7:
        return "fresh"
    if age_days <= 30:
        return "recent"
    return "stale"


def _reference_quality(item):
    reference = item.get("source_reference")
    url = item.get("source_url")
    if not isinstance(reference, str) or not reference.strip() or not isinstance(url, str):
        return "weak"
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "weak"
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return "weak"
    return "strong"


def assess_source_usefulness(observations, now=None):
    """Score a batch of bounded observations without asserting incident truth.

    Corroboration requires the same explicit incident_key from two distinct
    source IDs. Duplicate detection uses source_id + source_reference, so two
    independent publishers are not collapsed into one observation.
    """
    current = _parse_datetime(now) if now else datetime.now(timezone.utc)
    if current is None:
        raise ValueError("now must be an ISO-8601 timestamp")
    prepared = []
    for raw in observations if isinstance(observations, list) else []:
        item = raw if isinstance(raw, dict) else {}
        prepared.append({
            "source_id": item.get("source_id") if isinstance(item.get("source_id"), str) else "",
            "source_reference": item.get("source_reference") if isinstance(item.get("source_reference"), str) else "",
            "incident_key": item.get("incident_key") if isinstance(item.get("incident_key"), str) else "",
            "australian_relevance": _au_relevance(item),
            "freshness": _freshness(item, current),
            "reference_quality": _reference_quality(item),
        })

    source_sets = {}
    for item in prepared:
        key = item["incident_key"].strip().casefold()
        source = item["source_id"].strip().casefold()
        if key and source:
            source_sets.setdefault(key, set()).add(source)

    seen = set()
    results = []
    for item in prepared:
        dedupe_key = (item["source_id"].strip().casefold(),
                      item["source_reference"].strip().casefold())
        duplicate = bool(dedupe_key[0] and dedupe_key[1] and dedupe_key in seen)
        if dedupe_key[0] and dedupe_key[1]:
            seen.add(dedupe_key)
        sources = source_sets.get(item["incident_key"].strip().casefold(), set())
        corroboration = "multi_source" if len(sources) >= 2 else "single_source"
        score = 0
        score += 30 if item["australian_relevance"] == "explicit_au" else 0
        score += {"fresh": 20, "recent": 12, "stale": 0, "unknown": 0}[item["freshness"]]
        score += 20 if item["reference_quality"] == "strong" else 0
        score += 30 if corroboration == "multi_source" else 0
        if duplicate:
            score = max(0, score - 25)
        results.append({
            **item,
            "corroboration": corroboration,
            "duplicate": duplicate,
            "score": score,
            "triage": "priority" if score >= 70 else "review" if score >= 35 else "low_signal",
        })

    return {
        "items": results,
        "summary": {
            "observations": len(results),
            "explicit_au": sum(x["australian_relevance"] == "explicit_au" for x in results),
            "fresh": sum(x["freshness"] == "fresh" for x in results),
            "independently_corroborated": sum(
                x["corroboration"] == "multi_source" and not x["duplicate"] for x in results
            ),
            "duplicates": sum(x["duplicate"] for x in results),
        },
    }
