"""Live org_query checks: consent, signed request/response, limits, breaker.

Live checks are off unless ALL of these hold: ORG_QUERY_LIVE_ENABLED=1, the registration is
approved and domain-verified, an administrator has activated it (enabled=1), and it has an
active organisation signing key. Approval alone never enables checks.

The signed-in account enters its own identifier, which must be verified on that account.
Only a keyed pseudonymous token leaves Exposure Intelligence; nothing identifying is stored.
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from workers import env as worker_env

import org_query_client
from atomic_limits import insert_if_under_limit
from org_claim_code_api import ALLOWED_CATEGORIES, _identifier_fingerprint, _normalise
from org_confirmation import ORG_ATTRIBUTED_CLASSES
from org_common import (
    constant_time_equals, current_session, now as _now, recent_step_up as _recent_step_up,
    require_admin, same_origin as _same_origin,
)
from org_signed_requests import decode_public_key, verify_signed_request

router = APIRouter()

CONSENT_TTL = timedelta(minutes=10)
FAILED_RESULT_TTL = timedelta(days=1)
PERSON_CHECKS_PER_DAY = 3
REGISTRATION_CHECKS_PER_HOUR = 200
FAILURE_THRESHOLD = 3
CIRCUIT_COOLDOWN = timedelta(seconds=60)
MIN_CHECK_SECONDS = 1.0  # uniform response timing floor for the check route

CONSENT_TEXT = (
    "{organisation} will receive a check from you for this incident. The check uses a "
    "pseudonymous token, not your email or phone, but {organisation} may be able to recognise "
    "you by comparing it with records it already holds. You can decline; nothing is sent unless you continue."
)
STATEMENTS = {
    "affected": "The organisation reports that your record was included.",
    "not_found": "The organisation reports it found no matching record. This is the organisation's statement, not proof that you are unaffected.",
    "unknown": "The organisation could not determine whether your record was included.",
}


class ActivationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    enabled: bool
    note: str = Field(min_length=20, max_length=1000)


class ConsentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    registration_id: str = Field(pattern=r"^[A-Za-z0-9-]{8,64}$")
    identifier_kind: str = Field(pattern="^(email|phone)$")


class CheckInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    consent_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    identifier_kind: str = Field(pattern="^(email|phone)$")
    identifier: str = Field(min_length=7, max_length=320)


async def _audit(db, event: str, account_id: str, object_id: str, detail: str):
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), event, account_id, "org_query", object_id, detail, _now().isoformat()).run()


def _globally_enabled() -> bool:
    return str(getattr(worker_env, "ORG_QUERY_LIVE_ENABLED", "") or "") == "1"


async def _active_keys(db, registration_id: str) -> list[bytes]:
    rows = (await db.prepare(
        "SELECT public_key_b64 FROM org_signing_keys WHERE registration_id=? AND status='active'"
    ).bind(registration_id).all()).results
    return [decode_public_key(row["public_key_b64"]) for row in rows]


async def _live_registration(db, registration_id: str) -> dict | None:
    if not _globally_enabled():
        return None
    row = await db.prepare(
        """SELECT registration_id,organisation_name,domain,incident_id,endpoint_url
           FROM org_query_registrations
           WHERE registration_id=? AND approval_status='approved' AND domain_verified_at IS NOT NULL
             AND enabled=1"""
    ).bind(registration_id).first()
    if not row or not await _active_keys(db, registration_id):
        return None
    return dict(row)


@router.get("/v1/org-query/public-key")
async def org_query_public_key():
    try:
        return {"key_id": org_query_client.OUR_KEY_ID, "algorithm": "Ed25519",
                "public_key": org_query_client.our_public_key_b64()}
    except org_query_client.OrgQueryError:
        raise HTTPException(status_code=503, detail="Signing key not configured") from None


@router.post("/v1/org/query/matching-key")
async def org_matching_key(request: Request):
    """Organisation-signed. Returns the per-organisation, per-incident matching key."""
    auth = await verify_signed_request(request, await request.body())
    # The key lets its holder compute tokens offline, so it is released only while live matching
    # is fully on: global switch, approved + domain-verified, admin-activated, active signing key.
    row = await _live_registration(worker_env.DB, auth["registration_id"])
    if not row:
        raise HTTPException(status_code=409, detail="Live organisation matching is not enabled")
    return {
        "matching_key": org_query_client.matching_key(row["registration_id"], row["incident_id"]),
        "algorithm": "HMAC-SHA256",
        "token_input": "org-query:v1:{kind}:{normalised identifier}; email lowercased and trimmed, phone as +E.164 digits",
    }


@router.post("/v1/admin/org-query/registrations/{registration_id}/live-activation")
async def set_live_activation(
    registration_id: str, payload: ActivationInput, request: Request, session=Depends(require_admin),
):
    _same_origin(request)
    db = worker_env.DB
    row = await db.prepare(
        "SELECT approval_status,domain_verified_at FROM org_query_registrations WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Registration not found")
    if payload.enabled and (
        row["approval_status"] != "approved" or not row["domain_verified_at"]
        or not await _active_keys(db, registration_id)
    ):
        raise HTTPException(status_code=409, detail="Registration must be approved, domain-verified and have an active signing key")
    await db.prepare(
        "UPDATE org_query_registrations SET enabled=?,updated_at=? WHERE registration_id=?"
    ).bind(1 if payload.enabled else 0, _now().isoformat(), registration_id).run()
    await _audit(db, "org_query_live_activation_changed", session["account_id"], registration_id,
                 ("enabled:" if payload.enabled else "disabled:") + payload.note)
    return {"registration_id": registration_id, "enabled": payload.enabled, "global_switch": _globally_enabled()}


@router.get("/v1/org-query/available")
async def available_organisations(session=Depends(current_session)):
    if not _globally_enabled():
        return {"organisations": []}
    rows = (await worker_env.DB.prepare(
        """SELECT registration_id,organisation_name FROM org_query_registrations
           WHERE approval_status='approved' AND domain_verified_at IS NOT NULL AND enabled=1
           ORDER BY organisation_name LIMIT 50"""
    ).all()).results
    live = []
    for row in rows:
        if await _active_keys(worker_env.DB, row["registration_id"]):
            live.append({"registration_id": row["registration_id"], "organisation_name": row["organisation_name"]})
    return {"organisations": live}


@router.post("/v1/org-query/consents")
async def create_consent(payload: ConsentInput, request: Request, session=Depends(current_session)):
    _same_origin(request)
    _recent_step_up(session)
    db = worker_env.DB
    registration = await _live_registration(db, payload.registration_id)
    if not registration:
        raise HTTPException(status_code=404, detail="Organisation checks are not available")
    now = _now()
    consent_id = str(uuid4())
    await db.prepare(
        """INSERT INTO org_query_consents
           (consent_id,account_id,registration_id,identifier_kind,created_at,expires_at)
           VALUES (?,?,?,?,?,?)"""
    ).bind(consent_id, session["account_id"], payload.registration_id, payload.identifier_kind,
           now.isoformat(), (now + CONSENT_TTL).isoformat()).run()
    await _audit(db, "org_query_consent_presented", session["account_id"], consent_id, "consent_presented")
    return {
        "consent_id": consent_id, "requires_acceptance": True, "expires_at": (now + CONSENT_TTL).isoformat(),
        "organisation": registration["organisation_name"],
        "consent_text": CONSENT_TEXT.format(organisation=registration["organisation_name"]),
    }


@router.post("/v1/org-query/consents/{consent_id}/accept")
async def accept_consent(consent_id: str, request: Request, session=Depends(current_session)):
    """The explicit affirmative step, sent immediately before the check."""
    _same_origin(request)
    _recent_step_up(session)
    now = _now()
    row = await worker_env.DB.prepare(
        """UPDATE org_query_consents SET accepted_at=?
           WHERE consent_id=? AND account_id=? AND accepted_at IS NULL AND declined_at IS NULL
             AND used_at IS NULL AND expires_at>? RETURNING consent_id"""
    ).bind(now.isoformat(), consent_id, session["account_id"], now.isoformat()).first()
    if not row:
        raise HTTPException(status_code=404, detail="Consent is missing, used, declined or expired")
    await _audit(worker_env.DB, "org_query_consent_given", session["account_id"], consent_id, "consent_accepted")
    return {"consent_id": consent_id, "accepted": True}


@router.post("/v1/org-query/consents/{consent_id}/decline")
async def decline_consent(consent_id: str, request: Request, session=Depends(current_session)):
    _same_origin(request)
    now = _now()
    row = await worker_env.DB.prepare(
        """UPDATE org_query_consents SET declined_at=?,used_at=?
           WHERE consent_id=? AND account_id=? AND accepted_at IS NULL AND declined_at IS NULL
             AND used_at IS NULL RETURNING consent_id"""
    ).bind(now.isoformat(), now.isoformat(), consent_id, session["account_id"]).first()
    if row:
        await _audit(worker_env.DB, "org_query_consent_declined", session["account_id"], consent_id, "consent_declined")
    return {"consent_id": consent_id, "accepted": False}


async def _breaker_allows(db, registration_id: str, now: datetime) -> bool:
    row = await db.prepare(
        "SELECT consecutive_failures,circuit_opened_at FROM org_query_runtime WHERE registration_id=?"
    ).bind(registration_id).first()
    if not row or int(row["consecutive_failures"]) < FAILURE_THRESHOLD or not row["circuit_opened_at"]:
        return True
    if datetime.fromisoformat(row["circuit_opened_at"]) > now - CIRCUIT_COOLDOWN:
        return False
    claimed = await db.prepare(
        """UPDATE org_query_runtime SET circuit_opened_at=?,updated_at=?
           WHERE registration_id=? AND circuit_opened_at=? RETURNING registration_id"""
    ).bind(now.isoformat(), now.isoformat(), registration_id, row["circuit_opened_at"]).first()
    return bool(claimed)  # exactly one half-open probe per cooldown


async def _breaker_record(db, registration_id: str, success: bool, now: datetime) -> None:
    stamp = now.isoformat()
    if success:
        await db.prepare(
            """INSERT INTO org_query_runtime(registration_id,consecutive_failures,circuit_opened_at,updated_at)
               VALUES (?,0,NULL,?)
               ON CONFLICT(registration_id) DO UPDATE SET consecutive_failures=0,circuit_opened_at=NULL,updated_at=?"""
        ).bind(registration_id, stamp, stamp).run()
        return
    await db.prepare(
        """INSERT INTO org_query_runtime(registration_id,consecutive_failures,circuit_opened_at,updated_at)
           VALUES (?,1,NULL,?)
           ON CONFLICT(registration_id) DO UPDATE SET
             consecutive_failures=org_query_runtime.consecutive_failures+1,
             circuit_opened_at=CASE WHEN org_query_runtime.consecutive_failures+1>=?
                                    THEN ? ELSE org_query_runtime.circuit_opened_at END,
             updated_at=?"""
    ).bind(registration_id, stamp, FAILURE_THRESHOLD, stamp, stamp).run()


async def _pad(started: float) -> None:
    remaining = MIN_CHECK_SECONDS - (time.monotonic() - started)
    if remaining > 0:
        await asyncio.sleep(remaining)


@router.post("/v1/org-query/checks")
async def run_org_query_check(payload: CheckInput, request: Request, session=Depends(current_session)):
    started = time.monotonic()
    try:
        return await _run_check(payload, request, session)
    finally:
        await _pad(started)


async def _run_check(payload: CheckInput, request: Request, session) -> dict:
    _same_origin(request)
    _recent_step_up(session)
    db = worker_env.DB
    now = _now()
    account_id = session["account_id"]
    consent = await db.prepare(
        """UPDATE org_query_consents SET used_at=?
           WHERE consent_id=? AND account_id=? AND accepted_at IS NOT NULL AND declined_at IS NULL
             AND used_at IS NULL AND expires_at>?
           RETURNING registration_id,identifier_kind"""
    ).bind(now.isoformat(), payload.consent_id, account_id, now.isoformat()).first()
    if not consent or consent["identifier_kind"] != payload.identifier_kind:
        raise HTTPException(status_code=404, detail="Consent is missing, used or expired")
    registration = await _live_registration(db, consent["registration_id"])
    if not registration:
        raise HTTPException(status_code=404, detail="Organisation checks are not available")

    normalised = _normalise(payload.identifier_kind, payload.identifier)
    owned = (await db.prepare(
        """SELECT i.identifier_fingerprint,i.fingerprint_key_version
           FROM identity_identifiers i JOIN identity_profiles p ON p.id=i.profile_id
           WHERE p.account_id=? AND p.status='active' AND i.identifier_kind=?
             AND i.ownership_status='verified'"""
    ).bind(account_id, payload.identifier_kind).all()).results
    if not any(
        constant_time_equals(
            _identifier_fingerprint(payload.identifier_kind, normalised, item["fingerprint_key_version"]),
            item["identifier_fingerprint"],
        ) for item in owned
    ):
        raise HTTPException(status_code=403, detail="That identifier is not verified on this account")

    if not await _breaker_allows(db, registration["registration_id"], now):
        raise HTTPException(status_code=503, detail="This organisation is temporarily unavailable. Try again later.")

    check_id = str(uuid4())
    inserted = await insert_if_under_limit(
        db,
        """INSERT INTO org_query_checks
           (check_id,account_id,registration_id,incident_id,consent_id,identifier_kind,
            request_nonce,status,requested_at,expires_at)
           SELECT ?,?,?,?,?,?,?,'pending',?,?""",
        (check_id, account_id, registration["registration_id"], registration["incident_id"],
         payload.consent_id, payload.identifier_kind, "pending", now.isoformat(),
         (now + FAILED_RESULT_TTL).isoformat()),
        f"""SELECT ((SELECT COUNT(*) FROM org_query_checks WHERE account_id=? AND registration_id=? AND requested_at>=?)>={PERSON_CHECKS_PER_DAY})
               OR ((SELECT COUNT(*) FROM org_query_checks WHERE registration_id=? AND requested_at>=?)>={REGISTRATION_CHECKS_PER_HOUR})""",
        (account_id, registration["registration_id"], (now - timedelta(days=1)).isoformat(),
         registration["registration_id"], (now - timedelta(hours=1)).isoformat()),
        1,
    )
    if not inserted:
        raise HTTPException(status_code=429, detail="Organisation check limit reached")

    async def remember_nonce(nonce: str):
        await db.prepare("UPDATE org_query_checks SET request_nonce=? WHERE check_id=?").bind(nonce, check_id).run()

    try:
        result = await org_query_client.call_organisation(
            registration, request_id=check_id, kind=payload.identifier_kind, normalised=normalised,
            consent_id=payload.consent_id, public_keys=await _active_keys(db, registration["registration_id"]),
            allowed_categories=set(ALLOWED_CATEGORIES), allowed_classes=set(ORG_ATTRIBUTED_CLASSES),
            on_nonce=remember_nonce,
        )
    except org_query_client.OrgQueryError:
        result = None
    done = _now()
    # Fail closed if the feature or this registration was switched off while the call was in flight.
    if result is not None and not await _live_registration(db, registration["registration_id"]):
        result = None
        aborted = True
    else:
        aborted = False
    await _breaker_record(db, registration["registration_id"], result is not None, done)
    if result is None:
        await db.prepare(
            "UPDATE org_query_checks SET status='failed',completed_at=? WHERE check_id=? AND status='pending'"
        ).bind(done.isoformat(), check_id).run()
        await _audit(db, "org_query_check_completed", account_id, check_id, "aborted_disabled" if aborted else "failed")
        raise HTTPException(
            status_code=502,
            detail="No answer was recorded. The organisation did not return a valid answer, or checks were switched off. "
                   "Your identifier and any organisation response were not stored; only a record that a check was attempted is kept for one day.",
        )
    recorded = await db.prepare(
        """UPDATE org_query_checks SET status=?,categories_json=?,confirmed_classes_json=?,notification_reference=?,
               evidence_tier=?,completed_at=?,expires_at=?
           WHERE check_id=? AND status='pending' RETURNING check_id"""
    ).bind(
        result["status"], json.dumps(result["categories"]), json.dumps(result["confirmed_classes"]),
        result["notification_reference"],
        "T3" if result["status"] == "affected" else None, done.isoformat(), result["expires_at"], check_id,
    ).first()
    if not recorded:
        raise HTTPException(status_code=409, detail="Check already completed")
    await _audit(db, "org_query_check_completed", account_id, check_id, "status=" + result["status"])
    return _present(check_id, registration["organisation_name"], registration["incident_id"], result)


def _present(check_id: str, organisation: str, incident_id: str, result: dict) -> dict:
    return {
        "check_id": check_id, "organisation": organisation, "incident_id": incident_id,
        "status": result["status"],
        "evidence_tier": "T3" if result["status"] == "affected" else None,
        "organisation_statement": STATEMENTS[result["status"]],
        "categories": result["categories"], "confirmed_classes": result.get("confirmed_classes", []),
        "notification_reference": result["notification_reference"],
        "expires_at": result["expires_at"],
    }


@router.get("/v1/org-query/checks")
async def list_org_query_checks(session=Depends(current_session)):
    _recent_step_up(session)
    rows = (await worker_env.DB.prepare(
        """SELECT c.check_id,c.incident_id,c.status,c.categories_json,c.confirmed_classes_json,c.notification_reference,
                  c.expires_at,r.organisation_name
           FROM org_query_checks c JOIN org_query_registrations r ON r.registration_id=c.registration_id
           WHERE c.account_id=? AND c.status IN ('affected','not_found','unknown') AND c.expires_at>?
           ORDER BY c.completed_at DESC LIMIT 50"""
    ).bind(session["account_id"], _now().isoformat()).all()).results
    return {"checks": [
        _present(r["check_id"], r["organisation_name"], r["incident_id"], {
            "status": r["status"], "categories": json.loads(r["categories_json"] or "[]"),
            "confirmed_classes": json.loads(r["confirmed_classes_json"] or "[]"),
            "notification_reference": r["notification_reference"], "expires_at": r["expires_at"],
        }) for r in rows
    ]}
