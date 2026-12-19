"""Single-use organisation notification codes (T3 claim confirmation).

Codes are high-entropy bearer secrets issued by the organisation itself under a
registered Ed25519 signing key (see org_signed_requests). Each code is bound to a
keyed tag the organisation computes for its recipient, so issuance never looks up
a customer and administrators never enter recipient identifiers. Redemption
requires the redeemer to enter their own identifier, which must be verified on
their account. Only keyed digests and minimal incident metadata persist.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
import secrets
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env

from atomic_limits import insert_if_under_limit
from org_confirmation import ORG_ATTRIBUTED_CLASSES
from org_signed_requests import decode_public_key, verify_signed_request
from org_common import (
    constant_time_equals, current_session, digest as _digest, now as _now, secret as _secret,
    recent_step_up as _recent_step_up, require_admin, same_origin as _same_origin,
)

router = APIRouter()
CODE_TTL = timedelta(days=30)
REDEMPTION_TTL = timedelta(days=90)
MAX_CODE_ATTEMPTS = 5
MAX_ACCOUNT_ATTEMPTS_PER_HOUR = 10
MAX_CODES_PER_REGISTRATION_HOUR = 50
ALLOWED_CATEGORIES = {
    "authentication_data_claimed", "financial_information_claimed",
    "contact_information", "personal_information_claimed",
    "business_information", "source_code_claimed",
    "intellectual_property_claimed", "internal_documents_claimed", "unknown",
}


def _normalise(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "email":
        value = value.casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise HTTPException(status_code=422, detail="Enter a valid email address")
        return value
    digits = re.sub(r"\D", "", value)
    if len(digits) == 10 and digits.startswith("0"):
        digits = "61" + digits[1:]
    elif not (7 <= len(digits) <= 15):
        raise HTTPException(status_code=422, detail="Enter a phone number with 7 to 15 digits")
    return "+" + digits


def _identifier_fingerprint(kind: str, value: str, key_version: str) -> str:
    if key_version == "legacy-v1":
        key = _secret()
        message = f"exposure-intelligence:v1:{kind}:{value}".encode()
    else:
        kind_name = kind.upper()
        version_name = key_version.upper().replace("-", "_")
        key = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind_name}_{version_name}", "") or "")
        if not key:
            key = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind_name}", "") or "")
        if len(key) < 32:
            raise HTTPException(status_code=503, detail="Verified identifier key is unavailable")
        message = f"exposure-intelligence:identity-index:{key_version}:{kind}:{value}".encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def _current_key_version(kind: str) -> str:
    configured = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_VERSION_{kind.upper()}", "v2") or "v2")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", configured):
        raise HTTPException(status_code=503, detail="Identifier key version configuration is invalid")
    version_name = configured.upper().replace("-", "_")
    versioned = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind.upper()}_{version_name}", "") or "")
    channel = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind.upper()}", "") or "")
    return configured if len(versioned or channel) >= 32 else "legacy-v1"


class ActivationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    enabled: bool
    note: str = Field(min_length=20, max_length=1000)


class RecipientBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(pattern="^(email|phone)$")
    tag: str = Field(pattern="^[0-9a-f]{64}$")


class SignedIssueInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    request_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{8,64}$")
    recipient_binding: RecipientBinding
    categories: list[str] = Field(default_factory=list, max_length=9)
    notification_reference: str | None = Field(default=None, max_length=120)
    # Specific classes the organisation explicitly states (controlled vocabulary). Never inferred from categories.
    confirmed_classes: list[str] = Field(default_factory=list, max_length=21)

    @field_validator("confirmed_classes")
    @classmethod
    def validate_confirmed_classes(cls, values: list[str]) -> list[str]:
        if any(value not in ORG_ATTRIBUTED_CLASSES for value in values):
            raise ValueError("Unsupported confirmed data class")
        return sorted(set(values))

    @field_validator("notification_reference")
    @classmethod
    def validate_notification_reference(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9._:-]{1,120}", value):
            raise ValueError("Notification reference must be an opaque reference, not free text")
        return value

    @field_validator("categories")
    @classmethod
    def validate_categories(cls, values: list[str]) -> list[str]:
        if any(value not in ALLOWED_CATEGORIES for value in values):
            raise ValueError("Unsupported incident category")
        return sorted(set(values))


class SigningKeyInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    public_key: str = Field(min_length=40, max_length=48)
    note: str = Field(min_length=20, max_length=500)

    @field_validator("public_key")
    @classmethod
    def validate_key(cls, value: str) -> str:
        decode_public_key(value)
        return value


class RedeemClaimCodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    code: str = Field(min_length=80, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    identifier_kind: str = Field(pattern="^(email|phone)$")
    identifier: str = Field(min_length=7, max_length=320)


async def _audit(db, event: str, account_id: str, object_id: str, detail: str):
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), event, account_id, "org_claim_code", object_id, detail, _now().isoformat()).run()


@router.post("/v1/admin/org-query/registrations/{registration_id}/claim-code-activation")
async def set_claim_code_activation(
    registration_id: str, payload: ActivationInput, request: Request,
    session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT registration_id,approval_status,domain_verified_at FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if payload.enabled and (row["approval_status"] != "approved" or not row["domain_verified_at"]):
        raise HTTPException(status_code=409, detail="Registration must be approved and domain-verified before activation")
    await db.prepare(
        "UPDATE org_query_registrations SET claim_code_enabled=?,updated_at=? WHERE registration_id=?"
    ).bind(1 if payload.enabled else 0, _now().isoformat(), registration_id).run()
    await _audit(db, "org_claim_code_activation_changed", session["account_id"], registration_id,
                 ("enabled:" if payload.enabled else "disabled:") + payload.note)
    return {"registration_id": registration_id, "claim_code_enabled": payload.enabled}


MAX_ACTIVE_KEYS = 2


def binding_key(registration_id: str, incident_id: str) -> str:
    """Per-organisation, per-incident tag key, derived from the service secret."""
    return _digest("org-claim-binding-key", registration_id + ":" + incident_id)


def _binding_tag(key: str, kind: str, normalised: str) -> str:
    return hmac.new(key.encode(), f"{kind}:{normalised}".encode(), hashlib.sha256).hexdigest()


@router.post("/v1/admin/org-query/registrations/{registration_id}/signing-keys")
async def register_org_signing_key(
    registration_id: str, payload: SigningKeyInput, request: Request,
    session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT approval_status,domain_verified_at FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if row["approval_status"] != "approved" or not row["domain_verified_at"]:
        raise HTTPException(status_code=409, detail="Registration must be approved and domain-verified first")
    active = await db.prepare(
        "SELECT COUNT(*) AS n FROM org_signing_keys WHERE registration_id=? AND status='active'"
    ).bind(registration_id).first()
    if int(active["n"] or 0) >= MAX_ACTIVE_KEYS:
        raise HTTPException(status_code=409, detail="Revoke an existing signing key first")
    key_id = str(uuid4())
    await db.prepare(
        "INSERT INTO org_signing_keys(key_id,registration_id,public_key_b64,status,created_at,created_by) VALUES (?,?,?,?,?,?)"
    ).bind(key_id, registration_id, payload.public_key, "active", _now().isoformat(),
           "account:" + session["account_id"]).run()
    await _audit(db, "org_signing_key_registered", session["account_id"], key_id, payload.note)
    return {"key_id": key_id, "status": "active"}


@router.post("/v1/admin/org-query/registrations/{registration_id}/signing-keys/{key_id}/revoke")
async def revoke_org_signing_key(
    registration_id: str, key_id: str, request: Request, session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    revoked = await db.prepare(
        """UPDATE org_signing_keys SET status='revoked',revoked_at=?
           WHERE key_id=? AND registration_id=? AND status='active' RETURNING key_id"""
    ).bind(_now().isoformat(), key_id, registration_id).first()
    if not revoked:
        raise HTTPException(status_code=404, detail="Active signing key not found")
    await _audit(db, "org_signing_key_revoked", session["account_id"], key_id, "revoked")
    return {"key_id": key_id, "status": "revoked"}


async def _signed_registration(request: Request, body: bytes) -> dict:
    auth = await verify_signed_request(request, body)
    registration = await worker_env.DB.prepare(
        """SELECT registration_id,incident_id,approval_status,domain_verified_at,claim_code_enabled
           FROM org_query_registrations WHERE registration_id=?"""
    ).bind(auth["registration_id"]).first()
    if (
        not registration or registration["approval_status"] != "approved"
        or not registration["domain_verified_at"] or not registration["claim_code_enabled"]
    ):
        raise HTTPException(status_code=409, detail="Organisation claim-code issuance is not approved and activated")
    return {**dict(registration), "key_id": auth["key_id"]}


@router.post("/v1/org/claim-codes/binding-key")
async def get_binding_key(request: Request):
    """Organisation-signed. Returns the tag key for this registration and incident."""
    registration = await _signed_registration(request, await request.body())
    return {
        "binding_key": binding_key(registration["registration_id"], registration["incident_id"]),
        "algorithm": "HMAC-SHA256",
        "tag_input": "{kind}:{normalised identifier}; email lowercased and trimmed, phone as +E.164 digits",
        "kinds": ["email", "phone"],
    }


@router.post("/v1/org/claim-codes")
async def issue_org_claim_code(request: Request):
    """Organisation-signed issuance. No customer lookup and no raw recipient identifier."""
    raw = await request.body()
    registration = await _signed_registration(request, raw)
    try:
        payload = SignedIssueInput.model_validate_json(raw)
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid issuance request") from None
    db = worker_env.DB
    registration_id = registration["registration_id"]
    code_id = str(uuid4())
    token = secrets.token_urlsafe(32)
    code_digest = _digest("org-claim-code", code_id + ":" + token)
    kind = payload.recipient_binding.kind
    tag_digest = _digest("org-claim-tag", code_id + ":" + kind + ":" + payload.recipient_binding.tag)
    now = _now()
    expires = now + CODE_TTL
    duplicate = await db.prepare(
        "SELECT 1 AS x FROM org_claim_codes WHERE registration_id=? AND request_id=?"
    ).bind(registration_id, payload.request_id).first()
    if duplicate:
        raise HTTPException(status_code=409, detail="Duplicate request_id")
    inserted = await insert_if_under_limit(
        db,
        """INSERT INTO org_claim_codes
           (code_id,registration_id,incident_id,code_digest,identifier_kind,binding_tag_digest,
            categories_json,confirmed_classes_json,notification_reference,request_id,key_id,expires_at,created_at)
           SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?""",
        (
            code_id, registration_id, registration["incident_id"], code_digest, kind, tag_digest,
            json.dumps(payload.categories), json.dumps(payload.confirmed_classes), payload.notification_reference, payload.request_id,
            registration["key_id"], expires.isoformat(), now.isoformat(),
        ),
        "SELECT COUNT(*) FROM org_claim_codes WHERE registration_id=? AND created_at>=?",
        (registration_id, (now - timedelta(hours=1)).isoformat()),
        MAX_CODES_PER_REGISTRATION_HOUR,
    )
    if not inserted:
        raise HTTPException(status_code=429, detail="Organisation claim-code issuance limit reached")
    await _audit(db, "org_claim_code_issued", "org:" + registration["key_id"], code_id,
                 "signed_issuance;bound;ttl_days=30")
    return {"code_id": code_id, "code": code_id + "." + token, "expires_at": expires.isoformat()}


@router.post("/v1/org-claim-codes/redeem")
async def redeem_org_claim_code(
    payload: RedeemClaimCodeInput, request: Request,
    session=Depends(current_session),
):
    _same_origin(request)
    _recent_step_up(session)
    db = worker_env.DB
    now = _now()
    account_id = session["account_id"]
    allowed = await insert_if_under_limit(
        db,
        "INSERT INTO org_claim_redemption_attempts(attempt_id,account_id,created_at) SELECT ?,?,?",
        (str(uuid4()), account_id, now.isoformat()),
        "SELECT COUNT(*) FROM org_claim_redemption_attempts WHERE account_id=? AND created_at>=?",
        (account_id, (now - timedelta(hours=1)).isoformat()),
        MAX_ACCOUNT_ATTEMPTS_PER_HOUR,
    )
    if not allowed:
        raise HTTPException(status_code=429, detail="Claim-code redemption limit reached")

    try:
        code_id, token = payload.code.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable") from None
    if not re.fullmatch(r"[0-9a-f-]{36}", code_id):
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable")
    row = await db.prepare(
        """SELECT code_id,registration_id,incident_id,code_digest,identifier_kind,
                  binding_tag_digest,categories_json,confirmed_classes_json,
                  notification_reference,expires_at
           FROM org_claim_codes
           WHERE code_id=? AND redeemed_at IS NULL AND expires_at>? AND attempts<?"""
    ).bind(code_id, now.isoformat(), MAX_CODE_ATTEMPTS).first()
    if not row:
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable")
    supplied_code_digest = _digest("org-claim-code", code_id + ":" + token)
    if not hmac.compare_digest(supplied_code_digest, row["code_digest"]):
        await db.prepare(
            "UPDATE org_claim_codes SET attempts=attempts+1 WHERE code_id=? AND attempts<? AND redeemed_at IS NULL"
        ).bind(code_id, MAX_CODE_ATTEMPTS).run()
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable")

    # The redeemer enters their own identifier. It must be verified on THIS account, and the
    # organisation's keyed tag for it must match the one bound to the code. Both failures
    # return the same response and consume an attempt on the code.
    matched = False
    if payload.identifier_kind == row["identifier_kind"]:
        try:
            normalised = _normalise(payload.identifier_kind, payload.identifier)
        except HTTPException:
            normalised = None
        if normalised is not None:
            owned = (await db.prepare(
                """SELECT i.identifier_fingerprint,i.fingerprint_key_version
                   FROM identity_identifiers i JOIN identity_profiles p ON p.id=i.profile_id
                   WHERE p.account_id=? AND p.status='active' AND i.identifier_kind=?
                     AND i.ownership_status='verified'"""
            ).bind(account_id, payload.identifier_kind).all()).results
            on_account = any(
                constant_time_equals(
                    _identifier_fingerprint(payload.identifier_kind, normalised, item["fingerprint_key_version"]),
                    item["identifier_fingerprint"],
                )
                for item in owned
            )
            if on_account:
                key = binding_key(row["registration_id"], row["incident_id"])
                supplied = _digest(
                    "org-claim-tag",
                    code_id + ":" + row["identifier_kind"] + ":" + _binding_tag(key, row["identifier_kind"], normalised),
                )
                matched = constant_time_equals(supplied, row["binding_tag_digest"])
    if not matched:
        await db.prepare(
            "UPDATE org_claim_codes SET attempts=attempts+1 WHERE code_id=? AND attempts<? AND redeemed_at IS NULL"
        ).bind(code_id, MAX_CODE_ATTEMPTS).run()
        raise HTTPException(status_code=403, detail="Claim code does not match an identifier verified on this account")

    registration = await db.prepare(
        """SELECT organisation_name,approval_status,domain_verified_at,claim_code_enabled
           FROM org_query_registrations WHERE registration_id=?"""
    ).bind(row["registration_id"]).first()
    if not registration or registration["approval_status"] != "approved" or not registration["domain_verified_at"] or not registration["claim_code_enabled"]:
        raise HTTPException(status_code=410, detail="Organisation claim-code programme is no longer active")

    redeemed_at = now.isoformat()
    claimed = await db.prepare(
        """UPDATE org_claim_codes SET redeemed_at=?,redeemed_account_id=?
           WHERE code_id=? AND redeemed_at IS NULL AND expires_at>? RETURNING code_id"""
    ).bind(redeemed_at, account_id, code_id, redeemed_at).first()
    if not claimed:
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable")
    redemption_id = str(uuid4())
    expires = now + REDEMPTION_TTL
    await db.prepare(
        """INSERT INTO org_claim_redemptions
           (redemption_id,code_id,account_id,registration_id,incident_id,
            organisation_name,categories_json,confirmed_classes_json,notification_reference,
            evidence_tier,created_at,expires_at)
           VALUES (?,?,?,?,?,?,?,?,?, 'T3',?,?)"""
    ).bind(
        redemption_id, code_id, account_id, row["registration_id"], row["incident_id"],
        registration["organisation_name"], row["categories_json"], row["confirmed_classes_json"],
        row["notification_reference"], redeemed_at, expires.isoformat(),
    ).run()
    await _audit(db, "org_claim_code_redeemed", account_id, redemption_id, "organisation_reported_inclusion")
    return {
        "status": "redeemed",
        "evidence_tier": "T3",
        "incident_id": row["incident_id"],
        "organisation": registration["organisation_name"],
        "organisation_statement": "The organisation reports that your record was included.",
        "categories": json.loads(row["categories_json"] or "[]"),
        "confirmed_classes": json.loads(row["confirmed_classes_json"] or "[]"),
        "notification_reference": row["notification_reference"],
        "individual_record_inclusion": "organisation_reported",
        "expires_at": expires.isoformat(),
        "message": "This records the organisation's statement; Exposure Intelligence has not independently verified the underlying affected-person list.",
    }


@router.get("/v1/org-claim-codes")
async def list_org_claim_redemptions(session=Depends(current_session)):
    _recent_step_up(session)
    rows = (await worker_env.DB.prepare(
        """SELECT redemption_id,incident_id,organisation_name,categories_json,confirmed_classes_json,
                  notification_reference,evidence_tier,created_at,expires_at
           FROM org_claim_redemptions WHERE account_id=? AND expires_at>?
           ORDER BY created_at DESC LIMIT 50"""
    ).bind(session["account_id"], _now().isoformat()).all()).results
    return {
        "redemptions": [
            {k: v for k, v in dict(row).items() if k != "confirmed_classes_json"} | {
                "categories": json.loads(row["categories_json"] or "[]"),
                "confirmed_classes": json.loads(row["confirmed_classes_json"] or "[]"),
            }
            for row in rows
        ],
        "count": len(rows),
    }
