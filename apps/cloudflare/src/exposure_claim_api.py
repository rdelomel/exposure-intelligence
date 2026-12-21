"""Authenticated metadata-only claim ingestion API for approved source adapters."""
from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json

from fastapi import APIRouter, Header, HTTPException, Query
from workers import env as worker_env

from exposure_claim_pipeline import ClaimValidationError, normalise_claim, claim_to_dict, normalise_domain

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
        await db.prepare("DELETE FROM exposure_claim_domains WHERE claim_id = ?").bind(claim.claim_id).run()
        for domain in data["domains"]:
            await db.prepare("INSERT INTO exposure_claim_domains (claim_id, domain) VALUES (?, ?)").bind(claim.claim_id, domain).run()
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
    for domain in data["domains"]:
        await db.prepare("INSERT INTO exposure_claim_domains (claim_id, domain) VALUES (?, ?)").bind(claim.claim_id, domain).run()
    return {"claim_id": claim.claim_id, "created": True, "updated": False}



@router.get("/internal/v1/exposure-claims")
async def find_exposure_claims(
    domain: str = Query(min_length=3, max_length=253),
    limit: int = Query(default=50, ge=1, le=100),
    authorization: str | None = Header(default=None),
):
    """Find claim metadata correlated to one exact customer domain."""
    _authenticate(authorization)
    try:
        domain = normalise_domain(domain)
    except ClaimValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    result = await worker_env.DB.prepare(
        """SELECT c.claim_id, c.correlation_key, c.source_id, c.source_family,
                  c.source_reference, c.source_url_fingerprint, c.published_at,
                  c.claimed_incident_date, c.organisation, c.claimed_actor,
                  c.assessed_actor, c.data_categories_json, c.claim_status,
                  c.confidence_score, c.confidence_band, c.confidence_factors_json,
                  c.corroborating_references_json, c.summary,
                  c.first_observed_at, c.last_observed_at
           FROM exposure_claims c
           INNER JOIN exposure_claim_domains d ON d.claim_id = c.claim_id
           WHERE d.domain = ?
           ORDER BY c.last_observed_at DESC
           LIMIT ?"""
    ).bind(domain, limit).all()
    claims = []
    for row in result.results:
        claims.append({
            "claim_id": row["claim_id"], "correlation_key": row["correlation_key"],
            "source_id": row["source_id"], "source_family": row["source_family"],
            "source_reference": row["source_reference"],
            "source_url_fingerprint": row["source_url_fingerprint"],
            "published_at": row["published_at"],
            "claimed_incident_date": row["claimed_incident_date"],
            "organisation": row["organisation"], "domains": [domain],
            "claimed_actor": row["claimed_actor"], "assessed_actor": row["assessed_actor"],
            "data_categories": json.loads(row["data_categories_json"]),
            "claim_status": row["claim_status"], "confidence_score": row["confidence_score"],
            "confidence_band": row["confidence_band"],
            "confidence_factors": json.loads(row["confidence_factors_json"]),
            "corroborating_references": json.loads(row["corroborating_references_json"]),
            "summary": row["summary"], "first_observed_at": row["first_observed_at"],
            "last_observed_at": row["last_observed_at"],
        })
    return {"domain": domain, "count": len(claims), "claims": claims}



@router.post("/internal/v1/exposure-claims/reconcile")
async def reconcile_exposure_claims(
    domain: str = Query(min_length=3, max_length=253),
    limit: int = Query(default=100, ge=2, le=100),
    authorization: str | None = Header(default=None),
):
    """Return deterministic, provenance-preserving clusters for one exact domain."""
    _authenticate(authorization)
    try:
        domain = normalise_domain(domain)
    except ClaimValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    from exposure_reconciliation import reconcile_claims

    rows = (await worker_env.DB.prepare(
        """SELECT c.claim_id, c.source_id, c.source_family, c.organisation,
                  c.claimed_incident_date, c.claimed_actor, c.data_categories_json,
                  c.claim_status, c.summary, c.published_at,
                  CASE WHEN s.independence_reviewed_at IS NOT NULL
                             AND s.independence_reviewed_by IS NOT NULL
                       THEN COALESCE(s.independence_group, c.source_id)
                       ELSE c.source_id END AS independence_group
           FROM exposure_claims c
           INNER JOIN exposure_claim_domains d ON d.claim_id = c.claim_id
           LEFT JOIN source_registry s ON s.source_id = c.source_id
           WHERE d.domain = ?
           ORDER BY c.last_observed_at DESC LIMIT ?"""
    ).bind(domain, limit).all()).results
    observations = []
    for row in rows:
        observations.append({
            "claim_id": row["claim_id"],
            "source_id": row["source_id"],
            "independence_group": row["independence_group"],
            "source_family": row["source_family"],
            "organisation": row["organisation"],
            "domains": [domain],
            "claimed_incident_date": row["claimed_incident_date"],
            "claimed_actor": row["claimed_actor"],
            "data_categories": json.loads(row["data_categories_json"] or "[]"),
            "claim_status": row["claim_status"],
            "summary": row["summary"],
            "published_at": row["published_at"],
        })
    result = reconcile_claims(observations)
    return {
        "domain": domain,
        **result,
        "note": "Clusters represent likely related claims, not verified incidents. Original claims and source provenance are preserved. AI suggestions and source approvals are not applied.",
    }
