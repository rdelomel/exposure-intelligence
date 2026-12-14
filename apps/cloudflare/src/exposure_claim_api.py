"""Authenticated metadata-only claim ingestion API for approved source adapters."""
from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json

from fastapi import APIRouter, Header, HTTPException
from workers import env as worker_env

from exposure_claim_pipeline import ClaimValidationError, normalise_claim, claim_to_dict

router = APIRouter()
FAMILY_SOURCE_TYPES = {
    "leak_forum": {"dark_web"},
    "ransomware_dls": {"dark_web"},
    "public_telegram": {"public", "community"},
    "public_research": {"public", "community"},
    "public_disclosure": {"public"},
    "licensed_feed": {"commercial"},
    "user_reported": {"user_reported"},
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _authenticate(value: str | None) -> None:
    expected = str(getattr(worker_env, "EI_CLAIM_INGEST_TOKEN", "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Claim ingestion is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


async def _approved_source(db, source_id: str, source_family: str):
    row = await db.prepare(
        """SELECT source_id, source_type, permission_status, enabled,
                  permitted_purposes_json, permission_basis, terms_url,
                  last_reviewed_at, review_due_at
           FROM source_registry WHERE source_id = ?"""
    ).bind(source_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source is not registered")
    try:
        purposes = json.loads(row["permitted_purposes_json"] or "[]")
        due = datetime.fromisoformat(row["review_due_at"].replace("Z", "+00:00"))
        reviewed = datetime.fromisoformat(row["last_reviewed_at"].replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        raise HTTPException(status_code=423, detail="Source approval metadata is incomplete")
    if (
        row["permission_status"] != "approved" or int(row["enabled"]) != 1
        or not row["permission_basis"] or not row["terms_url"]
        or "exposure_claim_monitoring" not in purposes
        or due.tzinfo is None or reviewed.tzinfo is None
        or due <= datetime.now(timezone.utc)
        or row["source_type"] not in FAMILY_SOURCE_TYPES.get(source_family, set())
    ):
        raise HTTPException(status_code=423, detail="Source is not approved for exposure claim ingestion")
    return row


@router.post("/internal/v1/exposure-claims")
async def ingest_exposure_claim(payload: dict, authorization: str | None = Header(default=None)):
    _authenticate(authorization)
    try:
        claim = normalise_claim(payload)
    except ClaimValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    db = worker_env.DB
    await _approved_source(db, claim.source_id, claim.source_family)
    data = claim_to_dict(claim)
    now = _now()
    existing = await db.prepare(
        "SELECT claim_id FROM exposure_claims WHERE source_id = ? AND source_reference = ?"
    ).bind(claim.source_id, claim.source_reference).first()
    if existing:
        await db.prepare(
            """UPDATE exposure_claims SET correlation_key=?, source_family=?,
               source_url_fingerprint=?, published_at=?, claimed_incident_date=?,
               organisation=?, domains_json=?, claimed_actor=?, assessed_actor=?,
               data_categories_json=?, claim_status=?, confidence_score=?,
               confidence_band=?, confidence_factors_json=?,
               corroborating_references_json=?, summary=?, last_observed_at=?, updated_at=?
               WHERE source_id=? AND source_reference=?"""
        ).bind(
            claim.correlation_key, claim.source_family, claim.source_url_fingerprint,
            claim.published_at, claim.claimed_incident_date, claim.organisation,
            json.dumps(data["domains"]), claim.claimed_actor, claim.assessed_actor,
            json.dumps(data["data_categories"]), claim.claim_status,
            claim.confidence_score, claim.confidence_band,
            json.dumps(claim.confidence_factors, sort_keys=True),
            json.dumps(data["corroborating_references"]), claim.summary, now, now,
            claim.source_id, claim.source_reference,
        ).run()
        return {"claim_id": claim.claim_id, "created": False, "updated": True}
    await db.prepare(
        """INSERT INTO exposure_claims (
            claim_id, correlation_key, source_id, source_family, source_reference,
            source_url_fingerprint, published_at, claimed_incident_date,
            organisation, domains_json, claimed_actor, assessed_actor,
            data_categories_json, claim_status, confidence_score, confidence_band,
            confidence_factors_json, corroborating_references_json, summary,
            first_observed_at, last_observed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
    ).bind(
        claim.claim_id, claim.correlation_key, claim.source_id, claim.source_family,
        claim.source_reference, claim.source_url_fingerprint, claim.published_at,
        claim.claimed_incident_date, claim.organisation, json.dumps(data["domains"]),
        claim.claimed_actor, claim.assessed_actor, json.dumps(data["data_categories"]),
        claim.claim_status, claim.confidence_score, claim.confidence_band,
        json.dumps(claim.confidence_factors, sort_keys=True),
        json.dumps(data["corroborating_references"]), claim.summary, now, now, now, now,
    ).run()
    return {"claim_id": claim.claim_id, "created": True, "updated": False}
