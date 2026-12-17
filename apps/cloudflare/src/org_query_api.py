"""Gated organisation-side matching registration and contract foundation.

This module does not perform customer checks. Registrations require DNS proof,
a corroborated public incident claim, explicit authority review and a separate
future activation step. No affected-person list is stored here.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
import secrets
from urllib.parse import quote, urlsplit
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env, fetch

router = APIRouter()
DOMAIN_TTL = timedelta(hours=24)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_s() -> str:
    return _now().isoformat()


def _secret() -> str:
    value = str(getattr(worker_env, "IDENTIFIER_HMAC_KEY", "") or "")
    if len(value) < 32:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    return value


def _digest(purpose: str, value: str) -> str:
    return hmac.new(_secret().encode(), f"exposure-intelligence:{purpose}:v1:{value}".encode(), hashlib.sha256).hexdigest()


def _normalise_domain(value: str) -> str:
    raw = value.strip().rstrip(".").casefold()
    try:
        domain = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Enter a valid organisation domain") from exc
    if len(domain) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise ValueError("Enter a valid registrable organisation domain")
    if domain.endswith((".test", ".localhost", ".local")):
        raise ValueError("Synthetic and local domains cannot register for organisation checks")
    return domain


def _validate_endpoint(value: str, domain: str) -> str:
    parsed = urlsplit(value.strip())
    host = (parsed.hostname or "").casefold().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Endpoint host is invalid") from exc
    if (
        parsed.scheme != "https" or not host
        or not (host == domain or host.endswith("." + domain))
        or parsed.username or parsed.password
        or parsed.port not in (None, 443)
        or parsed.query or parsed.fragment
        or not parsed.path.startswith("/")
    ):
        raise ValueError("Endpoint must be HTTPS on the organisation domain or a subdomain, without credentials, query or fragment")
    return value.strip()


class OrgQueryRegistrationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    organisation_name: str = Field(min_length=2, max_length=160)
    domain: str = Field(min_length=4, max_length=253)
    incident_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    endpoint_url: str = Field(min_length=12, max_length=500)
    representative_name: str = Field(min_length=2, max_length=120)
    representative_email: str = Field(min_length=5, max_length=254)
    authority_statement: str = Field(min_length=30, max_length=1500)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return _normalise_domain(value)

    @field_validator("representative_email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        value = value.casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid representative email")
        return value

    @field_validator("endpoint_url")
    @classmethod
    def valid_endpoint(cls, value: str, info) -> str:
        domain = info.data.get("domain")
        if not domain:
            raise ValueError("Domain must be supplied before endpoint")
        return _validate_endpoint(value, domain)


class OrgQueryApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: str = Field(pattern="^(approve|reject)$")
    approval_note: str = Field(min_length=20, max_length=1500)


async def current_session(request: Request):
    token = request.cookies.get("__Host-ei_session")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    now = _now()
    digest = _digest("session", token)
    row = await worker_env.DB.prepare(
        """SELECT s.id,s.account_id,s.absolute_expires_at,s.reauthenticated_at
           FROM sessions s JOIN accounts a ON a.id=s.account_id
           WHERE s.token_digest=? AND s.revoked_at IS NULL AND a.status='active'
             AND s.idle_expires_at>? AND s.absolute_expires_at>?"""
    ).bind(digest, now.isoformat(), now.isoformat()).first()
    if not row:
        raise HTTPException(status_code=401, detail="Authentication required")
    return {"session_id": row["id"], "account_id": row["account_id"], "reauthenticated_at": row["reauthenticated_at"]}


def _recent_step_up(session: dict) -> None:
    value = session.get("reauthenticated_at")
    if not value:
        raise HTTPException(status_code=403, detail="Fresh verification required")
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=403, detail="Fresh verification required") from None
    now = _now()
    if stamp.tzinfo is None or now - stamp > timedelta(minutes=5) or stamp > now:
        raise HTTPException(status_code=403, detail="Fresh verification required")


async def require_admin(session=Depends(current_session)):
    allowed = {v.strip() for v in str(getattr(worker_env, "EI_ADMIN_ACCOUNT_IDS", "") or "").split(",") if v.strip()}
    if not allowed or session["account_id"] not in allowed:
        raise HTTPException(status_code=403, detail="Administrator access required")
    _recent_step_up(session)
    return session


def _same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=403, detail="Origin header required")
    parsed = urlsplit(origin)
    if (
        parsed.scheme != request.url.scheme
        or parsed.netloc.casefold() != (request.headers.get("host") or "").casefold()
        or parsed.path not in ("", "/") or parsed.query or parsed.fragment
        or parsed.username or parsed.password
        or request.headers.get("sec-fetch-site", "").lower() == "cross-site"
    ):
        raise HTTPException(status_code=403, detail="Cross-origin request refused")


async def _incident_is_independently_corroborated(db, incident_id: str, domain: str) -> bool:
    row = await db.prepare(
        """SELECT COUNT(DISTINCT c.source_id) AS source_count,
                  COUNT(DISTINCT COALESCE(s.independence_group,c.source_id)) AS group_count,
                  SUM(CASE WHEN s.independence_reviewed_at IS NULL
                                 OR s.independence_reviewed_by IS NULL THEN 1 ELSE 0 END) AS unreviewed
           FROM exposure_claims c
           JOIN exposure_claim_domains d ON d.claim_id=c.claim_id AND d.domain=?
           JOIN source_registry s ON s.source_id=c.source_id
           WHERE c.correlation_key=? AND c.claim_status IN ('new','updated')
             AND s.permission_status='approved' AND s.enabled=1
             AND s.permission_basis IS NOT NULL AND s.terms_url IS NOT NULL
             AND s.last_reviewed_at IS NOT NULL AND s.review_due_at>?
             AND EXISTS (SELECT 1 FROM json_each(s.permitted_purposes_json) p
                         WHERE p.value='exposure_claim_monitoring')"""
    ).bind(domain, incident_id, _now_s()).first()
    return bool(row and int(row["source_count"] or 0) >= 2
                and int(row["group_count"] or 0) >= 2
                and int(row["unreviewed"] or 0) == 0)


@router.get("/v1/org-query/contract")
async def org_query_contract():
    return {
        "version": "org_query.v1",
        "purpose": "One consented, organisation-side check for a verified identifier against one approved incident.",
        "request": {
            "request_id": "UUID", "incident_id": "64-character incident correlation key",
            "identifier_kind": "email | phone", "token": "64-character keyed HMAC hex",
            "timestamp": "UTC ISO-8601", "nonce": "high-entropy single-use value",
            "consent_record_id": "server-issued consent receipt ID", "signature": "HMAC-SHA-256 hex",
        },
        "response": {
            "request_id": "same request UUID", "incident_id": "same incident key",
            "status": "affected | not_found | unknown", "categories": "optional controlled broad-category list",
            "notification_reference": "optional opaque organisation reference",
            "issued_at": "UTC ISO-8601", "expires_at": "UTC ISO-8601", "signature": "HMAC-SHA-256 hex",
        },
        "rules": [
            "One identifier kind and one incident per request.",
            "The raw identifier never leaves Exposure Intelligence.",
            "The token is pseudonymous, not anonymous; the organisation may identify the person by comparing it with records it already holds.",
            "No URLs, HTML, arbitrary fields or redirects are accepted in responses.",
            "not_found is the organisation's statement, not proof of safety.",
            "This contract is documented only; live checks remain disabled pending consent and replay-protection implementation.",
        ],
    }


@router.post("/v1/admin/org-query/registrations")
async def create_org_query_registration(
    payload: OrgQueryRegistrationInput, request: Request,
    session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    if not await _incident_is_independently_corroborated(db, payload.incident_id, payload.domain):
        raise HTTPException(status_code=422, detail="Registration requires a currently approved, independently reviewed public incident claim associated with this domain")
    existing = await db.prepare(
        "SELECT registration_id FROM org_query_registrations WHERE domain=? AND incident_id=?"
    ).bind(payload.domain, payload.incident_id).first()
    if existing:
        raise HTTPException(status_code=409, detail="An organisation registration already exists for this domain and incident")
    now = _now()
    registration_id = str(uuid4())
    challenge = "ei-org-query-verification=" + secrets.token_urlsafe(32)
    await db.prepare(
        """INSERT INTO org_query_registrations
           (registration_id,organisation_name,domain,incident_id,endpoint_url,
            representative_name,representative_email,authority_statement,
            domain_challenge_digest,domain_challenge_expires_at,approval_status,
            enabled,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,'pending',0,?,?)"""
    ).bind(
        registration_id, payload.organisation_name, payload.domain, payload.incident_id,
        payload.endpoint_url, payload.representative_name, payload.representative_email,
        payload.authority_statement, _digest("org-domain", registration_id + ":" + challenge),
        (now + DOMAIN_TTL).isoformat(), now.isoformat(), now.isoformat(),
    ).run()
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), "org_query_registration_created", session["account_id"],
           "org_query_registration", registration_id, "pending_dns_and_authority_review", now.isoformat()).run()
    return {
        "registration_id": registration_id,
        "approval_status": "pending",
        "enabled": False,
        "dns_record": {"type": "TXT", "name": "_exposure-intelligence." + payload.domain, "value": challenge},
        "expires_at": (now + DOMAIN_TTL).isoformat(),
        "notice": "The TXT value is shown once. DNS verification, authority review and separate activation are required. No organisation checks can run yet.",
    }


@router.post("/v1/admin/org-query/registrations/{registration_id}/verify-domain")
async def verify_org_query_domain(
    registration_id: str, request: Request, session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        """SELECT registration_id,domain,domain_challenge_digest,domain_challenge_expires_at,
                  domain_verified_at FROM org_query_registrations WHERE registration_id=?"""
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if row["domain_verified_at"]:
        return {"registration_id": registration_id, "domain_verified": True}
    if datetime.fromisoformat(row["domain_challenge_expires_at"]) <= _now():
        raise HTTPException(status_code=410, detail="DNS verification challenge expired")
    query = "https://cloudflare-dns.com/dns-query?name=" + quote("_exposure-intelligence." + row["domain"], safe="") + "&type=TXT"
    try:
        response = await fetch(query, headers={"accept": "application/dns-json"}, redirect="manual", cache="no-store")
        if int(response.status) != 200:
            raise ValueError("DNS lookup failed")
        result = await response.json()
        answers = result.get("Answer", []) if isinstance(result, dict) else []
        verified = False
        for answer in answers:
            if answer.get("type") != 16:
                continue
            value = str(answer.get("data", "")).replace('"', "")
            if _digest("org-domain", registration_id + ":" + value) == row["domain_challenge_digest"]:
                verified = True
                break
    except Exception:
        verified = False
    if not verified:
        raise HTTPException(status_code=422, detail="The required DNS TXT challenge was not found")
    now = _now_s()
    await db.prepare(
        "UPDATE org_query_registrations SET domain_verified_at=?,updated_at=? WHERE registration_id=? AND domain_verified_at IS NULL"
    ).bind(now, now, registration_id).run()
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), "org_query_domain_verified", session["account_id"],
           "org_query_registration", registration_id, "dns_txt", now).run()
    return {"registration_id": registration_id, "domain_verified": True, "approval_status": "pending"}


@router.post("/v1/admin/org-query/registrations/{registration_id}/decision")
async def decide_org_query_registration(
    registration_id: str, payload: OrgQueryApprovalInput, request: Request,
    session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT registration_id,domain_verified_at,approval_status,enabled FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if payload.decision == "approve" and not row["domain_verified_at"]:
        raise HTTPException(status_code=409, detail="Domain control must be verified before approval")
    now = _now_s()
    status = "approved" if payload.decision == "approve" else "rejected"
    await db.prepare(
        """UPDATE org_query_registrations
           SET approval_status=?,approved_by=?,approved_at=?,approval_note=?,updated_at=?,enabled=0
           WHERE registration_id=?"""
    ).bind(status, "account:" + session["account_id"], now, payload.approval_note, now, registration_id).run()
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), "org_query_registration_decided", session["account_id"],
           "org_query_registration", registration_id, status + ":authority_review_required", now).run()
    return {"registration_id": registration_id, "approval_status": status, "enabled": False,
            "notice": "Approval does not activate matching. Incident authority and operational controls must be separately approved."}


@router.get("/v1/admin/org-query/registrations")
async def list_org_query_registrations(session=Depends(require_admin)):
    rows = (await worker_env.DB.prepare(
        """SELECT registration_id,organisation_name,domain,incident_id,endpoint_url,
                  representative_name,representative_email,authority_statement,
                  domain_verified_at,domain_challenge_expires_at,approval_status,
                  approved_by,approved_at,approval_note,enabled,created_at,updated_at
           FROM org_query_registrations ORDER BY created_at DESC LIMIT 100"""
    ).all()).results
    return {"registrations": [dict(row) for row in rows], "count": len(rows)}
