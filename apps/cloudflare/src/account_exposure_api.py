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

from exposure_claim_pipeline import DATA_CATEGORIES, ClaimValidationError, normalise_domain
from claim_interpretation import evidence_tier, interpret_claims
from org_confirmation import STATEMENT as T3_STATEMENT, interpret_org_confirmation, max_severity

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
                                     WHERE p.value='exposure_claim_monitoring')) AS distinct_source_count,
                      (SELECT COUNT(DISTINCT COALESCE(s2.independence_group,c2.source_id))
                       FROM exposure_claims c2 JOIN source_registry s2 ON s2.source_id=c2.source_id
                       WHERE c2.correlation_key=c.correlation_key
                         AND c2.claim_status IN ('new','updated')
                         AND s2.permission_status='approved' AND s2.enabled=1
                         AND s2.permission_basis IS NOT NULL AND s2.terms_url IS NOT NULL
                         AND s2.last_reviewed_at IS NOT NULL AND s2.review_due_at>?
                         AND EXISTS (SELECT 1 FROM json_each(s2.permitted_purposes_json) p
                                     WHERE p.value='exposure_claim_monitoring')) AS distinct_group_count,
                      (NOT EXISTS (
                         SELECT 1 FROM exposure_claims c3 JOIN source_registry s3 ON s3.source_id=c3.source_id
                         WHERE c3.correlation_key=c.correlation_key
                           AND c3.claim_status IN ('new','updated')
                           AND s3.permission_status='approved' AND s3.enabled=1
                           AND s3.permission_basis IS NOT NULL AND s3.terms_url IS NOT NULL
                           AND s3.last_reviewed_at IS NOT NULL AND s3.review_due_at>?
                           AND EXISTS (SELECT 1 FROM json_each(s3.permitted_purposes_json) p
                                       WHERE p.value='exposure_claim_monitoring')
                           AND (s3.independence_reviewed_at IS NULL OR s3.independence_reviewed_by IS NULL)
                      )) AS all_contributors_reviewed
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
        ).bind(_now_iso(), _now_iso(), _now_iso(), _now_iso(), service["service_domain"]).all()).results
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
                "distinct_group_count": int(row["distinct_group_count"] or 0),
                "all_contributors_reviewed": bool(row["all_contributors_reviewed"]),
                "source_confidence": [],
            })
            try:
                raw_categories = json.loads(row["data_categories_json"] or "[]")
                if not isinstance(raw_categories, list):
                    raise ValueError("data categories must be a list")
                item["data_categories"].update(
                    category for category in raw_categories
                    if isinstance(category, str) and category in DATA_CATEGORIES
                )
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
        for report_id, item in grouped.items():
            categories = sorted(item["data_categories"] or {"unknown"})
            incident_date = item["claimed_incident_date"]
            joined_before = service["joined_before"]
            report = {
                "report_id": report_id,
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
                "corroboration": {
                    "status": (
                        "single_source" if item["distinct_source_count"] <= 1
                        else "independent_publishers" if item["distinct_group_count"] >= 2 and item["all_contributors_reviewed"]
                        else "multiple_sources"
                    ),
                    "distinct_source_count": item["distinct_source_count"],
                    "distinct_group_count": item["distinct_group_count"],
                    "all_contributors_reviewed": item["all_contributors_reviewed"],
                },
                "data_categories": categories,
                "sources": item["sources"],
                "source_confidence": item["source_confidence"],
                "claim_confidence": max((entry["score"] for entry in item["source_confidence"]), default=0),
                "claim_confidence_band": (
                    "high" if max((entry["score"] for entry in item["source_confidence"]), default=0) >= 80
                    else "moderate" if max((entry["score"] for entry in item["source_confidence"]), default=0) >= 55
                    else "low"
                ),
                "evidence_tier": evidence_tier({"data_categories": categories}),
                "individual_record_inclusion": "not_confirmed",
                "customer_message": (
                    "You declared an account with this service. Public sources make an incident claim "
                    "associated with the organisation and domain. This does not establish whether "
                    "your individual record was included."
                ),
            }
            report["claim_actions"] = interpret_claims([report])["actions"]
            reports.append(report)
    for incident_id, record in (await _load_t3_records(db, session["account_id"])).items():
        targets = [r for r in reports if r["report_id"] == incident_id]
        if not targets:
            orphan = _orphan_t3_report(record)
            reports.append(orphan)
            targets = [orphan]
        for target in targets:
            _apply_t3(target, record)
    reports.sort(key=lambda item: item["last_observed_at"] or "", reverse=True)
    await _reconcile_customer_fix_list(session["account_id"], reports[:200])
    return {
        "reports": reports[:200],
        "count": min(len(reports), 200),
        "interpretation": _combine_interpretation(reports[:200]),
        "methodology": (
            "Matches are based on customer-declared service domains and public incident claims. "
            "Distinct source count counts registered source IDs, not repeated posts. Distinct IDs are not necessarily independent publishers. "
            "Neither a domain match nor corroboration proves an individual record was included."
        ),
    }


async def _load_t3_records(db, account_id: str) -> dict[str, dict]:
    """Organisation-reported inclusion for this account only, merged per incident.

    Sources: redeemed claim codes and affected org_query answers. Raw identifiers are never involved.
    """
    now = _now_iso()
    records: dict[str, dict] = {}

    def add(source, incident_id, organisation, categories_json, classes_json, reference):
        rec = records.setdefault(incident_id, {
            "incident_id": incident_id, "organisation": organisation, "sources": set(),
            "categories": set(), "confirmed_classes": set(), "notification_reference": None,
        })
        rec["sources"].add(source)
        rec["categories"].update(json.loads(categories_json or "[]"))
        rec["confirmed_classes"].update(json.loads(classes_json or "[]"))
        rec["notification_reference"] = rec["notification_reference"] or reference

    for row in (await db.prepare(
        """SELECT incident_id,organisation_name,categories_json,confirmed_classes_json,notification_reference
           FROM org_claim_redemptions WHERE account_id=? AND expires_at>?"""
    ).bind(account_id, now).all()).results:
        add("claim_code", row["incident_id"], row["organisation_name"], row["categories_json"],
            row["confirmed_classes_json"], row["notification_reference"])
    for row in (await db.prepare(
        """SELECT c.incident_id,r.organisation_name,c.categories_json,c.confirmed_classes_json,c.notification_reference
           FROM org_query_checks c JOIN org_query_registrations r ON r.registration_id=c.registration_id
           WHERE c.account_id=? AND c.status='affected' AND c.evidence_tier='T3' AND c.expires_at>?"""
    ).bind(account_id, now).all()).results:
        add("org_query", row["incident_id"], row["organisation_name"], row["categories_json"],
            row["confirmed_classes_json"], row["notification_reference"])
    for rec in records.values():
        rec["sources"] = sorted(rec["sources"])
        rec["categories"] = sorted(rec["categories"])
        rec["confirmed_classes"] = sorted(rec["confirmed_classes"])
    return records


def _apply_t3(report: dict, record: dict) -> None:
    interp = interpret_org_confirmation(record)
    report["evidence_tier"] = "T3"
    report["organisation_confirmation"] = {
        "statement": T3_STATEMENT, "sources": record["sources"],
        "notification_reference": record["notification_reference"],
        "confirmed_classes": interp["confirmed_classes"], "categories": record["categories"],
    }
    report["individual_record_inclusion"] = "reported_by_organisation"
    report["customer_message"] = (
        T3_STATEMENT + " Exposure Intelligence has not independently verified the organisation's records."
    )
    report["claim_actions"] = interp["actions"]
    report["t3_interpretation"] = interp


def _orphan_t3_report(record: dict) -> dict:
    """A T3 incident the customer has no declared service for: built only from the organisation's statement."""
    return {
        "report_id": record["incident_id"], "service": "", "service_domain": "",
        "organisation": record["organisation"], "claimed_incident_date": None, "last_observed_at": None,
        "corroboration": {"status": "organisation_statement", "distinct_source_count": 0,
                          "distinct_group_count": 0, "all_contributors_reviewed": False},
        "data_categories": record["categories"] or ["unknown"], "sources": [], "source_confidence": [],
        "claim_confidence": 0, "claim_confidence_band": "low", "distinct_source_count": 0,
    }


def _combine_interpretation(reports: list[dict]) -> dict:
    base = interpret_claims([r for r in reports if r.get("evidence_tier") != "T3"])
    t3 = [r["t3_interpretation"] for r in reports if r.get("evidence_tier") == "T3"]
    if not t3:
        return base
    risks = {r["id"]: r for r in base["risks"]}
    actions = {a["id"]: a for a in base["actions"]}
    for interp in t3:
        for risk in interp["risks"]:
            current = risks.get(risk["id"])
            if current is None or max_severity(current["severity"], risk["severity"]) != current["severity"]:
                risks[risk["id"]] = risk
        for action in interp["actions"]:
            current = actions.get(action["id"])
            if current is None or action["priority"] < current["priority"]:
                actions[action["id"]] = action
    overall = max_severity(base["overall"], *(i["overall"] for i in t3))
    return {
        **base, "kind": "claim_and_organisation_interpretation", "overall": overall,
        "risks": sorted(risks.values(), key=lambda r: r["id"]),
        "actions": sorted(actions.values(), key=lambda a: (a["priority"], a["id"])),
        "individual_record_inclusion": "reported_by_organisation",
        "organisation_reported_incidents": len(t3),
    }


class FixListStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: str = Field(pattern="^(open|completed)$")


async def _reconcile_customer_fix_list(account_id: str, reports: list[dict]) -> None:
    """Persist current claim actions while retaining customer completion state."""
    now = _now_iso()
    expires = (_now() + timedelta(days=90)).isoformat()
    db = worker_env.DB
    await db.prepare(
        "DELETE FROM customer_fix_list_items WHERE account_id=? AND expires_at<=?"
    ).bind(account_id, now).run()
    active_keys = set()
    for report in reports:
        report_id = str(report.get("report_id") or "")
        if not report_id:
            continue
        for action in report.get("claim_actions", []):
            action_id = action.get("id")
            if not isinstance(action_id, str) or not action_id.startswith(("claim_", "t3_")):
                continue
            active_keys.add((report_id, action_id))
            item_id = _keyed(
                str(getattr(worker_env, "IDENTIFIER_HMAC_KEY", "")),
                "customer-fix-list:v1",
                account_id + ":" + report_id + ":" + action_id,
            )
            await db.prepare(
                """INSERT INTO customer_fix_list_items
                   (item_id,account_id,report_id,action_id,evidence_tier,title,why,
                    steps_json,status,first_seen_at,updated_at,completed_at,expires_at)
                   VALUES (?,?,?,?,?,?,?,?,'open',?,?,NULL,?)
                   ON CONFLICT(account_id,report_id,action_id) DO UPDATE SET
                     evidence_tier=excluded.evidence_tier,
                     title=excluded.title, why=excluded.why,
                     steps_json=excluded.steps_json, updated_at=excluded.updated_at,
                     status=CASE WHEN customer_fix_list_items.status='superseded'
                                 THEN 'open' ELSE customer_fix_list_items.status END"""
            ).bind(
                item_id, account_id, report_id, action_id,
                report.get("evidence_tier", "T1"), str(action.get("title", "Review action"))[:180],
                str(action.get("why", ""))[:1200],
                json.dumps(action.get("steps", [])[:10], separators=(",", ":")),
                now, now, expires,
            ).run()
    existing = (await db.prepare(
        "SELECT item_id,report_id,action_id FROM customer_fix_list_items WHERE account_id=? AND status='open'"
    ).bind(account_id).all()).results
    for item in existing:
        if (item["report_id"], item["action_id"]) not in active_keys:
            await db.prepare(
                "UPDATE customer_fix_list_items SET status='superseded',updated_at=? WHERE item_id=? AND account_id=? AND status='open'"
            ).bind(now, item["item_id"], account_id).run()


@router.get("/v1/fix-list")
async def get_customer_fix_list(session=Depends(_current_session)):
    # Reuse the report endpoint's fresh-step-up gate and reconcile against current claims.
    report_data = await list_exposure_reports(session)
    now = _now_iso()
    rows = (await worker_env.DB.prepare(
        """SELECT item_id,report_id,action_id,evidence_tier,title,why,steps_json,
                  status,first_seen_at,updated_at,completed_at,expires_at
           FROM customer_fix_list_items
           WHERE account_id=? AND expires_at>? AND status!='superseded'
           ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, first_seen_at DESC
           LIMIT 300"""
    ).bind(session["account_id"], now).all()).results
    items = []
    for row in rows:
        item = dict(row)
        try:
            item["steps"] = json.loads(item.pop("steps_json"))
        except (TypeError, ValueError):
            item["steps"] = []
            item.pop("steps_json", None)
        items.append(item)
    open_count = sum(item["status"] == "open" for item in items)
    completed_count = sum(item["status"] == "completed" for item in items)
    return {
        "items": items, "count": len(items), "open_count": open_count,
        "completed_count": completed_count,
        "progress_percent": round(completed_count * 100 / len(items)) if items else 0,
        "retention_days": 90,
        "coverage_note": "This checklist reflects currently matched public incident claims and suggested actions. It is not a complete inventory of incidents; it is not proof that an individual record was included.",
    }


@router.post("/v1/fix-list/{item_id}/status")
async def update_customer_fix_list_status(
    item_id: str, payload: FixListStatusRequest, request: Request,
    session=Depends(_current_session),
):
    _same_origin(request)
    # Completion changes are account-private and require the same fresh verification as report details.
    await list_exposure_reports(session)
    row = await worker_env.DB.prepare(
        "SELECT item_id,status FROM customer_fix_list_items WHERE item_id=? AND account_id=? AND expires_at>?"
    ).bind(item_id, session["account_id"], _now_iso()).first()
    if not row or row["status"] == "superseded":
        raise HTTPException(status_code=404, detail="Fix-list item not found")
    now = _now_iso()
    completed_at = now if payload.status == "completed" else None
    await worker_env.DB.prepare(
        """UPDATE customer_fix_list_items SET status=?,completed_at=?,updated_at=?
           WHERE item_id=? AND account_id=?"""
    ).bind(payload.status, completed_at, now, item_id, session["account_id"]).run()
    await worker_env.DB.prepare(
        """INSERT INTO audit_events
           (id,event_type,account_id,object_type,object_id,detail,created_at)
           VALUES (?,?,?,?,?,?,?)"""
    ).bind(str(uuid4()), "customer_fix_list_status_changed", session["account_id"],
           "customer_fix_list_item", item_id, payload.status, now).run()
    return {"item_id": item_id, "status": payload.status, "completed_at": completed_at}
