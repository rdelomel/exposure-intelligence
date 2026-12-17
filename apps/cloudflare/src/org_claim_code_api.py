"""Single-use organisation notification codes (T3 claim confirmation).

Codes are high-entropy bearer secrets bound to a verified email or phone.
Only keyed digests and minimal incident metadata persist. Issuance is
admin-controlled until an organisation-authenticated issuance channel exists.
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


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _secret() -> str:
    value = str(getattr(worker_env, "IDENTIFIER_HMAC_KEY", "") or "")
    if len(value) < 32:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    return value


def _digest(purpose: str, value: str) -> str:
    message = f"exposure-intelligence:{purpose}:v1:{value}".encode()
    return hmac.new(_secret().encode(), message, hashlib.sha256).hexdigest()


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


def _recent_step_up(session: dict) -> None:
    value = session.get("reauthenticated_at")
    if not value:
        raise HTTPException(status_code=403, detail="Fresh verification required")
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=403, detail="Fresh verification required") from None
    now = _now()
    if stamp.tzinfo is None or now - stamp > timedelta(minutes=5) or stamp > now:
        raise HTTPException(status_code=403, detail="Fresh verification required")


def _same_origin(request: Request) -> None:
    from urllib.parse import urlsplit
    origin = request.headers.get("origin")
    parsed = urlsplit(origin or "")
    if (
        not origin or parsed.scheme != request.url.scheme
        or parsed.netloc.casefold() != (request.headers.get("host") or "").casefold()
        or parsed.path not in ("", "/") or parsed.query or parsed.fragment
        or parsed.username or parsed.password
        or request.headers.get("sec-fetch-site", "").lower() == "cross-site"
    ):
        raise HTTPException(status_code=403, detail="Cross-origin request refused")


async def current_session(request: Request):
    token = request.cookies.get("__Host-ei_session")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    now = _now().isoformat()
    row = await worker_env.DB.prepare(
        """SELECT s.id,s.account_id,s.reauthenticated_at FROM sessions s
           JOIN accounts a ON a.id=s.account_id
           WHERE s.token_digest=? AND s.revoked_at IS NULL AND a.status='active'
             AND s.idle_expires_at>? AND s.absolute_expires_at>?"""
    ).bind(_digest("session", token), now, now).first()
    if not row:
        raise HTTPException(status_code=401, detail="Authentication required")
    return dict(row)


async def require_admin(session=Depends(current_session)):
    allowed = {v.strip() for v in str(getattr(worker_env, "EI_ADMIN_ACCOUNT_IDS", "") or "").split(",") if v.strip()}
    if not allowed or session["account_id"] not in allowed:
        raise HTTPException(status_code=403, detail="Administrator access required")
    _recent_step_up(session)
    return session


class ActivationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    enabled: bool
    note: str = Field(min_length=20, max_length=1000)


class IssueClaimCodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    identifier_kind: str = Field(pattern="^(email|phone)$")
    recipient_identifier: str = Field(min_length=7, max_length=320)
    categories: list[str] = Field(default_factory=list, max_length=9)
    notification_reference: str | None = Field(default=None, max_length=120)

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


class RedeemClaimCodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    code: str = Field(min_length=80, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")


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


@router.post("/v1/admin/org-query/registrations/{registration_id}/claim-codes")
async def issue_org_claim_code(
    registration_id: str, payload: IssueClaimCodeInput, request: Request,
    session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    registration = await db.prepare(
        """SELECT registration_id,incident_id,organisation_name,approval_status,
                  domain_verified_at,claim_code_enabled
           FROM org_query_registrations WHERE registration_id=?"""
    ).bind(registration_id).first()
    if not registration:
        raise HTTPException(status_code=404, detail="Registration not found")
    if registration["approval_status"] != "approved" or not registration["domain_verified_at"] or not registration["claim_code_enabled"]:
        raise HTTPException(status_code=409, detail="Organisation claim-code issuance is not approved and activated")
    issued = await db.prepare(
        "SELECT COUNT(*) AS n FROM org_claim_codes WHERE registration_id=? AND created_at>=?"
    ).bind(registration_id, (_now() - timedelta(hours=1)).isoformat()).first()
    if int(issued["n"] or 0) >= MAX_CODES_PER_REGISTRATION_HOUR:
        raise HTTPException(status_code=429, detail="Organisation claim-code issuance limit reached")

    value = _normalise(payload.identifier_kind, payload.recipient_identifier)
    # Bind to the exact fingerprint version already verified on an active EI profile.
    # This avoids silently breaking codes for older profiles after key rotation.
    verified_rows = await db.prepare(
        """SELECT i.id,i.identifier_fingerprint,i.fingerprint_key_version
           FROM identity_identifiers i JOIN identity_profiles p ON p.id=i.profile_id
           WHERE i.identifier_kind=? AND i.ownership_status='verified' AND p.status='active'"""
    ).bind(payload.identifier_kind).all()
    matched_identifier_id = None
    matched_fingerprint = None
    for identifier in verified_rows.results:
        candidate = _identifier_fingerprint(
            payload.identifier_kind, value, identifier["fingerprint_key_version"]
        )
        if hmac.compare_digest(candidate, identifier["identifier_fingerprint"]):
            if matched_identifier_id is not None:
                raise HTTPException(status_code=409, detail="Recipient identifier is verified on multiple accounts; resolve ownership before issuing a code")
            matched_identifier_id = identifier["id"]
            matched_fingerprint = identifier["identifier_fingerprint"]
    if not matched_fingerprint:
        raise HTTPException(
            status_code=422,
            detail="The recipient must first verify this email or phone on an Exposure Intelligence account",
        )
    code_id = str(uuid4())
    token = secrets.token_urlsafe(32)
    code_digest = _digest("org-claim-code", code_id + ":" + token)
    binding = _digest("org-claim-binding", code_id + ":" + payload.identifier_kind + ":" + matched_fingerprint)
    now = _now()
    expires = now + CODE_TTL
    await db.prepare(
        """INSERT INTO org_claim_codes
           (code_id,registration_id,bound_identifier_id,incident_id,code_digest,identifier_kind,
            identifier_binding_digest,categories_json,notification_reference,
            expires_at,created_at,issued_by)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"""
    ).bind(
        code_id, registration_id, matched_identifier_id, registration["incident_id"], code_digest,
        payload.identifier_kind, binding, json.dumps(payload.categories),
        payload.notification_reference, expires.isoformat(), now.isoformat(),
        "account:" + session["account_id"],
    ).run()
    await _audit(db, "org_claim_code_issued", session["account_id"], code_id,
                 "identifier_bound;ttl_days=30")
    return {
        "code_id": code_id,
        "code": code_id + "." + token,
        "expires_at": expires.isoformat(),
        "delivery": "Admin-controlled pilot: pass this one-time code to the organisation for its own notification channel. The raw recipient identifier is not stored.",
    }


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
    recent_attempts = await db.prepare(
        "SELECT COUNT(*) AS n FROM org_claim_redemption_attempts WHERE account_id=? AND created_at>=?"
    ).bind(account_id, (now - timedelta(hours=1)).isoformat()).first()
    if int(recent_attempts["n"] or 0) >= MAX_ACCOUNT_ATTEMPTS_PER_HOUR:
        raise HTTPException(status_code=429, detail="Claim-code redemption limit reached")
    await db.prepare(
        "INSERT INTO org_claim_redemption_attempts(attempt_id,account_id,created_at) VALUES (?,?,?)"
    ).bind(str(uuid4()), account_id, now.isoformat()).run()

    try:
        code_id, token = payload.code.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable") from None
    if not re.fullmatch(r"[0-9a-f-]{36}", code_id):
        raise HTTPException(status_code=404, detail="Claim code is invalid or unavailable")
    row = await db.prepare(
        """SELECT code_id,registration_id,incident_id,code_digest,identifier_kind,
                  identifier_binding_digest,bound_identifier_id,categories_json,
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

    identifier = await db.prepare(
        """SELECT i.identifier_kind,i.identifier_fingerprint
           FROM identity_identifiers i JOIN identity_profiles p ON p.id=i.profile_id
           WHERE i.id=? AND p.account_id=? AND p.status='active'
             AND i.ownership_status='verified'"""
    ).bind(row["bound_identifier_id"], account_id).first()
    matched = False
    if identifier and identifier["identifier_kind"] == row["identifier_kind"]:
        expected = _digest(
            "org-claim-binding",
            code_id + ":" + row["identifier_kind"] + ":" + identifier["identifier_fingerprint"],
        )
        matched = hmac.compare_digest(expected, row["identifier_binding_digest"])
    if not matched:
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
            organisation_name,categories_json,notification_reference,evidence_tier,
            created_at,expires_at)
           VALUES (?,?,?,?,?,?,?,?, 'T3',?,?)"""
    ).bind(
        redemption_id, code_id, account_id, row["registration_id"], row["incident_id"],
        registration["organisation_name"], row["categories_json"],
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
        "notification_reference": row["notification_reference"],
        "individual_record_inclusion": "organisation_reported",
        "expires_at": expires.isoformat(),
        "message": "This records the organisation's statement; Exposure Intelligence has not independently verified the underlying affected-person list.",
    }


@router.get("/v1/org-claim-codes")
async def list_org_claim_redemptions(session=Depends(current_session)):
    _recent_step_up(session)
    rows = (await worker_env.DB.prepare(
        """SELECT redemption_id,incident_id,organisation_name,categories_json,
                  notification_reference,evidence_tier,created_at,expires_at
           FROM org_claim_redemptions WHERE account_id=? AND expires_at>?
           ORDER BY created_at DESC LIMIT 50"""
    ).bind(session["account_id"], _now().isoformat()).all()).results
    return {
        "redemptions": [
            {**dict(row), "categories": json.loads(row["categories_json"] or "[]")}
            for row in rows
        ],
        "count": len(rows),
    }
