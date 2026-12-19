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

from org_confirmation import ORG_ATTRIBUTED_CLASSES
from field_encryption import FieldEncryptionUnavailable, decrypt_field, encrypt_field
from org_common import (
    constant_time_equals, current_session, digest as _digest, now as _now,
    recent_step_up as _recent_step_up, require_admin, same_origin as _same_origin,
)

router = APIRouter()
DOMAIN_TTL = timedelta(hours=24)


def _now_s() -> str:
    return _now().isoformat()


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
        "authentication": {
            "algorithm": "Ed25519",
            "our_public_key": "GET /v1/org-query/public-key",
            "request_headers": ["X-EI-Key-Id", "X-EI-Timestamp", "X-EI-Nonce", "X-EI-Signature"],
            "request_signature_over": "EI-ORG-V1\\nPOST\\n<path>\\n<timestamp>\\n<nonce>\\n<sha256 hex of body>",
            "response_signature_over": "EI-ORG-V1\\nRESPONSE\\n<request_id>\\n<issued_at>\\n<nonce>\\n<sha256 hex of body>",
            "response_header": "X-EI-Signature (base64, signed with your registered key)",
            "matching_key": "POST /v1/org/query/matching-key (organisation-signed)",
        },
        "request": {
            "version": "org_query.v1", "request_id": "UUID", "incident_id": "64-character incident correlation key",
            "identifier_kind": "email | phone", "token": "hex HMAC-SHA256(matching_key, 'org-query:v1:<kind>:<normalised identifier>')",
            "timestamp": "UTC ISO-8601", "nonce": "high-entropy single-use value",
            "consent_record_id": "server-issued consent receipt ID",
        },
        "response": {
            "request_id": "same request UUID", "incident_id": "same incident key", "nonce": "same nonce",
            "status": "affected | not_found | unknown",
            "categories": "optional, affected only, controlled broad-category list",
            "confirmed_classes": "optional, affected only, specific classes you explicitly state, from: " + ", ".join(sorted(ORG_ATTRIBUTED_CLASSES)),
            "notification_reference": "optional, affected only, opaque reference [A-Za-z0-9._:-]{1,120}",
            "issued_at": "UTC ISO-8601 within 5 minutes of receipt", "expires_at": "UTC ISO-8601, at most 30 days after issued_at",
        },
        "rules": [
            "One identifier kind and one incident per request.",
            "The raw identifier never leaves Exposure Intelligence.",
            "The token is pseudonymous, not anonymous; the organisation may identify the person by comparing it with records it already holds.",
            "Responses must be HTTP 200 application/json, at most 4096 bytes, with exactly the fields above. Redirects, URLs, HTML and extra fields are rejected.",
            "not_found is the organisation's statement, not proof of safety.",
            "Live checks run only when approved, domain-verified, administrator-activated, signed with a registered key, and the global switch is on.",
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
    try:
        contact_enc = encrypt_field("org-representative-email", registration_id, payload.representative_email)
        name_enc = encrypt_field("org-representative-name", registration_id, payload.representative_name)
    except FieldEncryptionUnavailable:
        raise HTTPException(status_code=503, detail="Contact encryption is not configured") from None
    challenge = "ei-org-query-verification=" + secrets.token_urlsafe(32)
    await db.prepare(
        """INSERT INTO org_query_registrations
           (registration_id,organisation_name,domain,incident_id,endpoint_url,
            representative_name,representative_email,representative_email_enc,representative_name_enc,authority_statement,
            domain_challenge_digest,domain_challenge_expires_at,approval_status,
            enabled,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'pending',0,?,?)"""
    ).bind(
        registration_id, payload.organisation_name, payload.domain, payload.incident_id,
        payload.endpoint_url, "[encrypted]", "[encrypted]", contact_enc, name_enc,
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
            if constant_time_equals(_digest("org-domain", registration_id + ":" + value), row["domain_challenge_digest"]):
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
    review_at = (_now() + REVIEW_INTERVAL).isoformat() if status == "approved" else None
    await db.prepare(
        """UPDATE org_query_registrations
           SET approval_status=?,approved_by=?,approved_at=?,approval_note=?,updated_at=?,enabled=0,
               next_review_at=?
           WHERE registration_id=?"""
    ).bind(status, "account:" + session["account_id"], now, payload.approval_note, now, review_at, registration_id).run()
    if status == "rejected":
        await _purge_contact(db, registration_id)
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), "org_query_registration_decided", session["account_id"],
           "org_query_registration", registration_id, status + ":authority_review_required", now).run()
    return {"registration_id": registration_id, "approval_status": status, "enabled": False,
            "notice": "Approval does not activate matching. Incident authority and operational controls must be separately approved."}


REVIEW_INTERVAL = timedelta(days=365)
DECIDED_RETENTION = timedelta(days=365)       # deleted 12 months after rejection or closure
STALE_PENDING_RETENTION = timedelta(days=90)  # never-verified registrations, after the DNS challenge expired


async def _purge_contact(db, registration_id: str) -> None:
    """Delete the representative's name and email once no longer required."""
    await db.prepare(
        """UPDATE org_query_registrations
           SET representative_name='[removed]',representative_email='[removed]',representative_email_enc=NULL,
               representative_name_enc=NULL
           WHERE registration_id=?"""
    ).bind(registration_id).run()


async def _store_contact(db, registration_id: str, name: str, email: str) -> None:
    """Encrypt name and email (raises FieldEncryptionUnavailable) and keep only placeholders in plaintext."""
    email_enc = encrypt_field("org-representative-email", registration_id, email)
    name_enc = encrypt_field("org-representative-name", registration_id, name)
    await db.prepare(
        """UPDATE org_query_registrations
           SET representative_name='[encrypted]',representative_email='[encrypted]',
               representative_email_enc=?,representative_name_enc=?
           WHERE registration_id=?"""
    ).bind(email_enc, name_enc, registration_id).run()


_PLACEHOLDERS = ("[encrypted]", "[removed]")


async def migrate_plaintext_contacts(db, limit: int = 100) -> dict:
    """Encrypt contacts stored in plaintext before migration 0049, then drop the plaintext.

    Idempotent and loss-free: a row is only rewritten after both values encrypted successfully.
    Rows already carrying a placeholder or ciphertext are untouched. Raises FieldEncryptionUnavailable
    if the key is missing, leaving every row exactly as it was.
    """
    rows = (await db.prepare(
        """SELECT registration_id,representative_name,representative_email FROM org_query_registrations
           WHERE representative_email_enc IS NULL AND representative_email NOT IN ('[encrypted]','[removed]')
             AND closed_at IS NULL AND approval_status != 'rejected'
           LIMIT ?"""
    ).bind(limit).all()).results
    migrated = 0
    for row in rows:
        await _store_contact(db, row["registration_id"], row["representative_name"], row["representative_email"])
        migrated += 1
    remaining = (await db.prepare(
        """SELECT COUNT(*) AS n FROM org_query_registrations
           WHERE representative_email_enc IS NULL AND representative_email NOT IN ('[encrypted]','[removed]')
             AND closed_at IS NULL AND approval_status != 'rejected'"""
    ).first())["n"]
    return {"migrated": migrated, "remaining": remaining}


@router.post("/v1/admin/org-query/contacts/migrate")
async def migrate_contacts(request: Request, session=Depends(require_admin)):
    _same_origin(request)
    try:
        result = await migrate_plaintext_contacts(worker_env.DB)
    except FieldEncryptionUnavailable:
        raise HTTPException(status_code=503, detail="Contact encryption is not configured") from None
    await _audit(worker_env.DB, "org_query_contacts_migrated", session["account_id"], "all",
                 f"migrated={result['migrated']};remaining={result['remaining']}")
    return result


class OrgContactInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    representative_name: str = Field(min_length=2, max_length=120)
    representative_email: str = Field(min_length=5, max_length=254)
    note: str = Field(min_length=20, max_length=1500)

    @field_validator("representative_email")
    @classmethod
    def _email(cls, value: str) -> str:
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("invalid email")
        return value.lower()


@router.post("/v1/admin/org-query/registrations/{registration_id}/contact")
async def set_registration_contact(
    registration_id: str, payload: OrgContactInput, request: Request, session=Depends(require_admin),
):
    """Controlled (re-)entry of the representative contact for a pending or approved registration."""
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT approval_status,closed_at FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if row["approval_status"] not in ("pending", "approved") or row["closed_at"]:
        raise HTTPException(status_code=409, detail="Contact can only be set on pending or active approved registrations")
    try:
        await _store_contact(db, registration_id, payload.representative_name, payload.representative_email)
    except FieldEncryptionUnavailable:
        raise HTTPException(status_code=503, detail="Contact encryption is not configured") from None
    await _audit(db, "org_query_contact_set", session["account_id"], registration_id, "contact_entered:" + payload.note)
    return {"registration_id": registration_id, "contact_on_file": True}


async def _audit(db, event: str, account_id: str, registration_id: str, detail: str) -> None:
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), event, account_id, "org_query_registration", registration_id, detail[:500], _now_s()).run()


class OrgQueryReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    outcome: str = Field(pattern="^(continue|close)$")
    note: str = Field(min_length=20, max_length=1500)
    representative_name: str | None = Field(default=None, min_length=2, max_length=120)
    representative_email: str | None = Field(default=None, min_length=5, max_length=254)

    @field_validator("representative_email")
    @classmethod
    def validate_review_email(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Representative email is invalid")
        return value


@router.get("/v1/admin/org-query/registrations")
async def list_org_query_registrations(limit: int = 50, cursor: str | None = None, session=Depends(require_admin)):
    """Paginated. Never returns challenge digests, the contact email or other secrets."""
    limit = max(1, min(int(limit), 100))
    after_created, after_id = ("9999-12-31", "~")
    if cursor:
        try:
            after_created, after_id = cursor.split("|", 1)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid cursor") from None
    now_s = _now_s()
    rows = (await worker_env.DB.prepare(
        """SELECT registration_id,organisation_name,domain,incident_id,endpoint_url,
                  (representative_email_enc IS NOT NULL) AS contact_on_file,
                  authority_statement,domain_verified_at,domain_challenge_expires_at,approval_status,
                  approved_by,approved_at,approval_note,enabled,next_review_at,closed_at,
                  created_at,updated_at
           FROM org_query_registrations
           WHERE (created_at < ?) OR (created_at = ? AND registration_id < ?)
           ORDER BY created_at DESC, registration_id DESC LIMIT ?"""
    ).bind(after_created, after_created, after_id, limit + 1).all()).results
    page = [dict(row) for row in rows[:limit]]
    for item in page:
        item["contact_on_file"] = bool(item["contact_on_file"])
        item["review_overdue"] = bool(
            item["approval_status"] == "approved" and not item["closed_at"]
            and item["next_review_at"] and item["next_review_at"] <= now_s
        )
    next_cursor = f"{page[-1]['created_at']}|{page[-1]['registration_id']}" if len(rows) > limit and page else None
    return {"registrations": page, "count": len(page), "next_cursor": next_cursor}


@router.get("/v1/admin/org-query/registrations/{registration_id}/contact")
async def view_registration_contact(registration_id: str, session=Depends(require_admin)):
    """Decrypt the representative's email for a deliberate, audited operational contact."""
    db = worker_env.DB
    row = await db.prepare(
        "SELECT representative_name_enc,representative_email_enc FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row or not row["representative_email_enc"]:
        raise HTTPException(status_code=404, detail="No contact on file")
    try:
        email = decrypt_field("org-representative-email", registration_id, row["representative_email_enc"])
        name = (decrypt_field("org-representative-name", registration_id, row["representative_name_enc"])
                if row["representative_name_enc"] else None)
    except FieldEncryptionUnavailable:
        raise HTTPException(status_code=503, detail="Contact decryption unavailable") from None
    await _audit(db, "org_query_contact_viewed", session["account_id"], registration_id, "decrypted_for_contact")
    return {"representative_name": name, "representative_email": email}


@router.post("/v1/admin/org-query/registrations/{registration_id}/review")
async def review_org_query_registration(
    registration_id: str, payload: OrgQueryReviewInput, request: Request, session=Depends(require_admin),
):
    """Periodic review of an approved registration. Continue resets the 12-month review date; close shuts it down."""
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT approval_status,closed_at FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if row["approval_status"] != "approved" or row["closed_at"]:
        raise HTTPException(status_code=409, detail="Only active approved registrations are reviewed")
    now = _now()
    if payload.outcome == "continue":
        if bool(payload.representative_name) != bool(payload.representative_email):
            raise HTTPException(status_code=422, detail="Provide both representative name and email, or neither")
        if payload.representative_email:
            try:
                await _store_contact(db, registration_id, payload.representative_name, payload.representative_email)
            except FieldEncryptionUnavailable:
                raise HTTPException(status_code=503, detail="Contact encryption is not configured") from None
        await db.prepare(
            "UPDATE org_query_registrations SET next_review_at=?,updated_at=? WHERE registration_id=?"
        ).bind((now + REVIEW_INTERVAL).isoformat(), now.isoformat(), registration_id).run()
        await _audit(db, "org_query_registration_reviewed", session["account_id"], registration_id, "continue:" + payload.note)
        return {"registration_id": registration_id, "outcome": "continue",
                "next_review_at": (now + REVIEW_INTERVAL).isoformat()}
    # Close: stop every organisation-side capability, revoke keys, purge the contact.
    await db.prepare(
        """UPDATE org_query_registrations
           SET enabled=0,claim_code_enabled=0,closed_at=?,closed_reason=?,next_review_at=NULL,updated_at=?
           WHERE registration_id=?"""
    ).bind(now.isoformat(), payload.note[:500], now.isoformat(), registration_id).run()
    await db.prepare(
        "UPDATE org_signing_keys SET status='revoked',revoked_at=? WHERE registration_id=? AND status='active'"
    ).bind(now.isoformat(), registration_id).run()
    await _purge_contact(db, registration_id)
    await _audit(db, "org_query_registration_closed", session["account_id"], registration_id, "closed:" + payload.note)
    return {"registration_id": registration_id, "outcome": "close", "closed_at": now.isoformat()}
