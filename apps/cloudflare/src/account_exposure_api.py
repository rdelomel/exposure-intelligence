"""Customer-owned account declarations and honest incident matching.

This router matches customer-declared service relationships to public incident claims.
It never infers that the customer's individual record was included in an incident.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import json
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env

from exposure_claim_pipeline import ClaimValidationError, normalise_domain
from risk_interpretation import normalise_data_classes

router = APIRouter()
SESSION_COOKIE = "__Host-ei_session"
SESSION_IDLE = timedelta(minutes=30)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat()


def _keyed(secret: str, purpose: str, value: str) -> str:
    return hmac.new(secret.encode(), f"{purpose}:{value}".encode(), "sha256").hexdigest()


async def _current_session(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    secret = str(getattr(worker_env, "IDENTIFIER_HMAC_KEY", "") or "")
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    now = _now()
    digest = _keyed(secret, "exposure-intelligence:session:v1", token)
    row = await worker_env.DB.prepare(
        """SELECT s.id, s.account_id, s.absolute_expires_at, s.reauthenticated_at
           FROM sessions s JOIN accounts a ON a.id=s.account_id
           WHERE s.token_digest=? AND s.revoked_at IS NULL AND a.status='active'
             AND s.idle_expires_at>? AND s.absolute_expires_at>?"""
    ).bind(digest, now.isoformat(), now.isoformat()).first()
    if not row:
        raise HTTPException(status_code=401, detail="Authentication required")
    idle = min(now + SESSION_IDLE, datetime.fromisoformat(row["absolute_expires_at"]))
    await worker_env.DB.prepare(
        "UPDATE sessions SET last_seen_at=?, idle_expires_at=? WHERE id=?"
    ).bind(now.isoformat(), idle.isoformat(), row["id"]).run()
    return {"session_id": row["id"], "account_id": row["account_id"], "reauthenticated_at": row["reauthenticated_at"]}


def _same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=403, detail="Origin header required")
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(origin)
        valid = (
            parsed.scheme == request.url.scheme
            and parsed.netloc.casefold() == (request.headers.get("host") or "").casefold()
            and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
            and not parsed.username and not parsed.password
        )
    except ValueError:
        valid = False
    if not valid or request.headers.get("sec-fetch-site", "").lower() == "cross-site":
        raise HTTPException(status_code=403, detail="Cross-origin request refused")


class AccountServiceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    service_name: str = Field(min_length=2, max_length=120)
    service_domain: str = Field(min_length=3, max_length=253)
    joined_before: str | None = Field(default=None, max_length=10)

    @field_validator("joined_before")
    @classmethod
    def _date(cls, value: str | None) -> str | None:
        if value is not None:
            datetime.strptime(value, "%Y-%m-%d")
        return value


def _remediation(categories: list[str]) -> list[dict]:
    actions = {
        "email_address": ("Protect your email account", "Use a unique password, enable MFA and review recovery options. Be alert for targeted phishing."),
        "phone_number": ("Protect your mobile number", "Set a carrier account PIN or port-out lock. Watch for unexpected SIM or number-transfer activity."),
        "password": ("Change reused passwords", "Change the password on the affected service and anywhere it was reused. Enable MFA or passkeys."),
        "date_of_birth": ("Watch for identity misuse", "Be cautious of callers using personal details to sound legitimate. Contact organisations through independently verified channels."),
        "physical_address": ("Be alert to targeted contact", "Treat unexpected mail, calls or messages using your address as untrusted until independently verified."),
        "government_id": ("Get identity-support advice", "Contact the issuing authority if the organisation confirms identity-document exposure. In Australia, consider IDCARE support."),
        "drivers_licence": ("Get identity-support advice", "Contact the issuing authority if the organisation confirms licence exposure. In Australia, consider IDCARE support."),
        "passport": ("Get identity-support advice", "Contact the issuing authority if the organisation confirms passport exposure. In Australia, consider IDCARE support."),
        "medicare_number": ("Get identity-support advice", "Contact Services Australia if Medicare details were involved and seek IDCARE guidance."),
        "tax_file_number": ("Protect your tax identity", "Contact the ATO through its official channels if TFN exposure is confirmed."),
        "bank_account": ("Review financial activity", "Contact your bank using the number on your card or its official website and review recent transactions."),
        "payment_card": ("Review card activity", "Contact your card issuer through its official app or number and ask whether replacement is appropriate."),
        "health": ("Protect sensitive information", "Be alert to targeted scams using health details and contact the organisation's privacy team for advice."),
        "unknown": ("Check the organisation's notice", "Use the organisation's official website to confirm what information was involved and what protective steps it recommends."),
    }
    result = []
    for category in categories or ["unknown"]:
        item = actions.get(category)
        if item and item[0] not in [x["title"] for x in result]:
            result.append({"title": item[0], "steps": [item[1]]})
    if not result:
        item = actions["unknown"]
        result.append({"title": item[0], "steps": [item[1]]})
    return result


@router.get("/v1/identity-profiles")
async def list_identity_profiles(session=Depends(_current_session)):
    rows = await worker_env.DB.prepare(
        """SELECT id,status,created_at,expires_at,retention_class
           FROM identity_profiles WHERE account_id=? AND status='active'
             AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC LIMIT 20"""
    ).bind(session["account_id"], _now_iso()).all()
    profiles = []
    for row in rows.results:
        identifiers = await worker_env.DB.prepare(
            """SELECT id,identifier_kind,ownership_status,verified_at,verification_method,
                      fingerprint_key_version,created_at
               FROM identity_identifiers WHERE profile_id=? ORDER BY created_at"""
        ).bind(row["id"]).all()
        profiles.append({
            **dict(row),
            "identifiers": [dict(item) for item in identifiers.results],
            "identity_assurance": "not_established",
        })
    return {"profiles": profiles, "count": len(profiles)}


@router.get("/v1/account-services")
async def list_account_services(session=Depends(_current_session)):
    rows = await worker_env.DB.prepare(
        """SELECT service_id,service_name,service_domain,relationship_type,joined_before,created_at
           FROM account_services WHERE account_id=? ORDER BY service_name LIMIT 100"""
    ).bind(session["account_id"]).all()
    return {"services": [dict(row) for row in rows.results], "count": len(rows.results)}


@router.post("/v1/account-services")
async def add_account_service(
    payload: AccountServiceInput, request: Request, session=Depends(_current_session)
):
    _same_origin(request)
    try:
        domain = normalise_domain(payload.service_domain)
    except ClaimValidationError as exc:
        raise HTTPException(status_code=422, detail="Enter a valid service domain") from exc
    name = payload.service_name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Enter a service name")
    db = worker_env.DB
    count = await db.prepare(
        "SELECT COUNT(*) AS n FROM account_services WHERE account_id=?"
    ).bind(session["account_id"]).first()
    if int(count["n"]) >= 100:
        raise HTTPException(status_code=429, detail="Account service limit reached")
    existing = await db.prepare(
        "SELECT service_id FROM account_services WHERE account_id=? AND service_domain=?"
    ).bind(session["account_id"], domain).first()
    now = _now_iso()
    if existing:
        await db.prepare(
            """UPDATE account_services SET service_name=?,joined_before=?,updated_at=?
               WHERE service_id=? AND account_id=?"""
        ).bind(name, payload.joined_before, now, existing["service_id"], session["account_id"]).run()
        service_id = existing["service_id"]
        created = False
    else:
        service_id = str(uuid4())
        await db.prepare(
            """INSERT INTO account_services
               (service_id,account_id,service_name,service_domain,relationship_type,
                joined_before,created_at,updated_at)
               VALUES (?,?,?,?,'customer_declared',?,?,?)"""
        ).bind(service_id, session["account_id"], name, domain, payload.joined_before, now, now).run()
        created = True
    await db.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), "account_service_declared", session["account_id"],
           "account_service", service_id, "domain_only", now).run()
    return {"service_id": service_id, "created": created, "relationship_type": "customer_declared"}


@router.delete("/v1/account-services")
async def delete_all_account_services(request: Request, session=Depends(_current_session)):
    _same_origin(request)
    await worker_env.DB.prepare(
        "DELETE FROM account_services WHERE account_id=?"
    ).bind(session["account_id"]).run()
    return {"status": "deleted", "scope": "all_account_services"}


@router.delete("/v1/account-services/{service_id}")
async def delete_account_service(
    service_id: str, request: Request, session=Depends(_current_session)
):
    _same_origin(request)
    row = await worker_env.DB.prepare(
        "SELECT service_id FROM account_services WHERE service_id=? AND account_id=?"
    ).bind(service_id, session["account_id"]).first()
    if not row:
        raise HTTPException(status_code=404, detail="Account service not found")
    await worker_env.DB.prepare(
        "DELETE FROM account_services WHERE service_id=? AND account_id=?"
    ).bind(service_id, session["account_id"]).run()
    return {"status": "deleted", "service_id": service_id}


@router.get("/v1/exposure-reports")
async def list_exposure_reports(session=Depends(_current_session)):
    """Match declared service domains to public claims, never to a person's record."""
    try:
        reauthenticated_at = datetime.fromisoformat(session["reauthenticated_at"]) if session.get("reauthenticated_at") else None
        now = _now()
        fresh = bool(
            reauthenticated_at
            and reauthenticated_at <= now + timedelta(minutes=1)
            and now - reauthenticated_at <= timedelta(minutes=5)
        )
    except (TypeError, ValueError):
        fresh = False
    if not fresh:
        raise HTTPException(status_code=428, detail="Fresh email or phone verification is required before viewing exposure report details")
    db = worker_env.DB
    services = (await db.prepare(
        """SELECT service_id,service_name,service_domain,joined_before
           FROM account_services WHERE account_id=? ORDER BY service_name"""
    ).bind(session["account_id"]).all()).results
    reports = []
    for service in services:
        rows = (await db.prepare(
            """SELECT c.correlation_key,c.source_id,c.source_reference,
                      c.published_at,c.claimed_incident_date,c.organisation,
                      c.data_categories_json,c.confidence_score,
                      c.confidence_band,c.last_observed_at,
                      COALESCE(s.display_name,c.source_id) AS source_name,
                      (SELECT COUNT(DISTINCT c2.source_id) FROM exposure_claims c2
                       JOIN source_registry s2 ON s2.source_id=c2.source_id
                       WHERE c2.correlation_key=c.correlation_key
                         AND c2.claim_status IN ('new','updated')
                         AND s2.permission_status='approved' AND s2.enabled=1
                         AND s2.permission_basis IS NOT NULL AND s2.terms_url IS NOT NULL
                         AND s2.last_reviewed_at IS NOT NULL AND s2.review_due_at>?
                         AND EXISTS (SELECT 1 FROM json_each(s2.permitted_purposes_json) p
                                     WHERE p.value='exposure_claim_monitoring')) AS distinct_source_count
               FROM exposure_claims c
               JOIN exposure_claim_domains d ON d.claim_id=c.claim_id
               JOIN source_registry s ON s.source_id=c.source_id
                 AND s.permission_status='approved' AND s.enabled=1
                 AND s.permission_basis IS NOT NULL AND s.terms_url IS NOT NULL
                 AND s.last_reviewed_at IS NOT NULL AND s.review_due_at>?
                 AND EXISTS (SELECT 1 FROM json_each(s.permitted_purposes_json) p
                             WHERE p.value='exposure_claim_monitoring')
               WHERE d.domain=? AND c.claim_status IN ('new','updated')
               ORDER BY c.last_observed_at DESC LIMIT 100"""
        ).bind(_now_iso(), _now_iso(), service["service_domain"]).all()).results
        grouped: dict[str, dict] = {}
        for row in rows:
            key = row["correlation_key"]
            item = grouped.setdefault(key, {
                "organisation": row["organisation"],
                "claimed_incident_date": row["claimed_incident_date"],
                "published_at": row["published_at"],
                "last_observed_at": row["last_observed_at"],
                "data_categories": set(),
                "sources": [],
                "distinct_source_count": int(row["distinct_source_count"] or 0),
                "source_confidence": [],
            })
            try:
                item["data_categories"].update(normalise_data_classes(json.loads(row["data_categories_json"] or "[]")))
            except (TypeError, ValueError):
                item["data_categories"].add("unknown")
            if row["source_id"] not in [source["source_id"] for source in item["sources"]]:
                item["sources"].append({
                    "source_id": row["source_id"],
                    "source_name": row["source_name"],
                    "source_reference": row["source_reference"],
                })
            item["source_confidence"].append({
                "source_id": row["source_id"],
                "score": int(row["confidence_score"]),
                "band": row["confidence_band"],
            })
        for item in grouped.values():
            categories = sorted(item["data_categories"] or {"unknown"})
            incident_date = item["claimed_incident_date"]
            joined_before = service["joined_before"]
            reports.append({
                "service": service["service_name"],
                "service_domain": service["service_domain"],
                "account_relationship": "customer_declared",
                "joined_before": joined_before,
                "account_predates_claimed_incident": bool(joined_before and incident_date and joined_before <= incident_date),
                "organisation": item["organisation"],
                "claimed_incident_date": incident_date,
                "published_at": item["published_at"],
                "last_observed_at": item["last_observed_at"],
                "incident_assessment": "public_incident_claim",
                "distinct_source_count": item["distinct_source_count"],
                "multiple_source_ids_observed": item["distinct_source_count"] >= 2,
                "data_categories": categories,
                "sources": item["sources"],
                "source_confidence": item["source_confidence"],
                "individual_record_inclusion": "not_confirmed",
                "customer_message": (
                    "You declared an account with this service. Public sources report an incident "
                    "associated with the organisation and domain. This does not establish whether "
                    "your individual record was included."
                ),
                "remediation": _remediation(categories),
            })
    reports.sort(key=lambda item: item["last_observed_at"] or "", reverse=True)
    return {
        "reports": reports[:200],
        "count": min(len(reports), 200),
        "methodology": (
            "Matches are based on customer-declared service domains and public incident claims. "
            "Distinct source count counts registered source IDs, not repeated posts. Distinct IDs are not necessarily independent publishers. "
            "Neither a domain match nor corroboration proves an individual record was included."
        ),
    }
