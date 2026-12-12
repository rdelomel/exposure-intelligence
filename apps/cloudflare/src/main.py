from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
import re
import secrets
from typing import Protocol
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from workers import asgi, env as worker_env

app = FastAPI(title="Exposure Intelligence", version="0.4.0")
RESULT_TTL = timedelta(hours=4)
ALLOWED_KINDS = {"email", "phone", "username", "name"}
MAX_IDENTIFIERS = 10

# Fictional fixtures only. Never replace these with real breach data without
# source permission, privacy assessment and an approved adapter.
SYNTHETIC_RECORDS = [
    {
        "kind": "email", "value": "alice@example.test",
        "source_id": "synthetic-fixture-001",
        "source_name": "Exposure Intelligence synthetic fixture",
        "source_type": "synthetic", "source_reference": "fixture:email-alice-001",
        "exposure_type": "synthetic_test_exposure", "confidence": 99, "severity": "high",
        "summary": "Synthetic fixture match only; this is not a real breach record.",
        "breach_date": None,
        "remediation": [
            "This is a fictional test result; no account action is required.",
            "In a live investigation, independently verify the source and affected service before taking action.",
        ],
    },
    {
        "kind": "username", "value": "alice-demo",
        "source_id": "synthetic-fixture-002",
        "source_name": "Exposure Intelligence synthetic fixture",
        "source_type": "synthetic", "source_reference": "fixture:username-alice-002",
        "exposure_type": "synthetic_test_exposure", "confidence": 95, "severity": "low",
        "summary": "Synthetic fixture match only; this is not a real breach record.",
        "breach_date": None,
        "remediation": [
            "This is a fictional test result; no account action is required.",
            "A username match alone does not establish that two accounts belong to the same person.",
        ],
    },
]


class IdentifierInput(BaseModel):
    kind: str = Field(pattern="^(email|phone|username|name)$")
    value: str = Field(min_length=1, max_length=320)


class InvestigationRequest(BaseModel):
    identifiers: list[IdentifierInput] = Field(min_length=1, max_length=MAX_IDENTIFIERS)




class IdentityProfileRequest(BaseModel):
    identifiers: list[IdentifierInput] = Field(min_length=1, max_length=MAX_IDENTIFIERS)



class IdentityRelationshipRequest(BaseModel):
    from_identifier_id: str
    to_identifier_id: str
    relationship_type: str = Field(pattern="^(same_person|associated_account|shared_contact|historical_use)$")
    relationship_status: str = Field(pattern="^(user_asserted|evidence_supported|inferred|rejected)$")
    confidence: int | None = Field(default=None, ge=0, le=100)
    evidence_summary: str | None = Field(default=None, max_length=500)
    source_reference: str | None = Field(default=None, max_length=500)

class VerificationChallengeRequest(BaseModel):
    identifier_value: str = Field(min_length=1, max_length=320)


class VerificationCodeRequest(BaseModel):
    code: str = Field(pattern="^[0-9]{6}$")


class RelationshipAdjudicationRequest(BaseModel):
    decision: str = Field(pattern="^(user_asserted|evidence_supported|verified|inferred|rejected)$")
    confidence: int | None = Field(default=None, ge=0, le=100)
    evidence_summary: str | None = Field(default=None, max_length=500)
    source_reference: str | None = Field(default=None, max_length=500)


class SourceAdapter(Protocol):
    source_id: str

    async def search(self, kind: str, identifier_fingerprint: str, secret: str) -> list[dict]:
        """Return only permitted, minimal match evidence for one identifier."""
        ...


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def normalise_identifier(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "email":
        value = value.casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise HTTPException(status_code=422, detail="Enter a valid email address")
    elif kind == "phone":
        digits = re.sub(r"\D", "", value)
        if not 7 <= len(digits) <= 15:
            raise HTTPException(status_code=422, detail="Enter a phone number with 7 to 15 digits")
        value = ("+" if value.startswith("+") else "") + digits
    elif kind == "username":
        value = value.casefold()
        if not re.fullmatch(r"[a-z0-9_.-]{1,64}", value):
            raise HTTPException(status_code=422, detail="Username may contain letters, numbers, dots, underscores and hyphens")
    elif kind == "name":
        value = " ".join(value.split()).casefold()
        if len(value) < 2:
            raise HTTPException(status_code=422, detail="Enter a name with at least two characters")
    return value


def fingerprint(kind: str, value: str, secret: str) -> str:
    message = f"exposure-intelligence:v1:{kind}:{value}".encode()
    return hmac.new(secret.encode(), message, sha256).hexdigest()


class SyntheticFixtureAdapter:
    source_id = "synthetic-fixtures"

    async def search(self, kind: str, identifier_fingerprint: str, secret: str) -> list[dict]:
        matches = []
        for record in SYNTHETIC_RECORDS:
            if record["kind"] != kind:
                continue
            candidate = fingerprint(
                record["kind"], normalise_identifier(record["kind"], record["value"]), secret
            )
            if hmac.compare_digest(candidate, identifier_fingerprint):
                matches.append(record)
        return matches


SOURCE_ADAPTERS: list[SourceAdapter] = [SyntheticFixtureAdapter()]


def d1():
    return worker_env.DB


@app.get("/health/live")
async def live():
    return {"status": "ok", "runtime": "cloudflare-workers-python"}


@app.get("/health/ready")
async def ready(request: Request):
    try:
        await d1().prepare("SELECT 1 AS ok").first()
        return {"status": "ready", "database": "d1"}
    except Exception:
        raise HTTPException(status_code=503, detail="Database unavailable")


@app.post("/v1/investigations")
async def create_investigation(payload: InvestigationRequest, request: Request):
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")

    normalised = []
    seen = set()
    for item in payload.identifiers:
        if item.kind not in ALLOWED_KINDS:
            raise HTTPException(status_code=422, detail="Unsupported identifier kind")
        value = normalise_identifier(item.kind, item.value)
        key = (item.kind, value)
        if key in seen:
            continue
        seen.add(key)
        normalised.append({"kind": item.kind, "value": value})
    if not normalised:
        raise HTTPException(status_code=422, detail="At least one unique identifier is required")

    investigation_id = str(uuid4())
    created_at = now_iso()
    expires = (datetime.now(timezone.utc) + RESULT_TTL).isoformat()
    db = d1()
    identifiers = []
    statements = []

    for item in normalised:
        identifiers.append({
            "id": str(uuid4()),
            "kind": item["kind"],
            "fingerprint": fingerprint(item["kind"], item["value"], secret),
            "matched": False,
        })

    first = identifiers[0]
    statements.append(
        db.prepare(
            """INSERT INTO investigations
               (id, identifier_kind, identifier_fingerprint, status, created_at, retention_class)
               VALUES (?, ?, ?, 'running', ?, 'ephemeral')"""
        ).bind(investigation_id, first["kind"], first["fingerprint"], created_at)
    )
    for item in identifiers:
        statements.append(
            db.prepare(
                """INSERT INTO investigation_identifiers
                   (id, investigation_id, identifier_kind, identifier_fingerprint)
                   VALUES (?, ?, ?, ?)"""
            ).bind(item["id"], investigation_id, item["kind"], item["fingerprint"])
        )

    findings = []
    try:
        for item in identifiers:
            for adapter in SOURCE_ADAPTERS:
                for match in await adapter.search(item["kind"], item["fingerprint"], secret):
                    item["matched"] = True
                    findings.append({
                        **match,
                        "matched_identifier_id": item["id"],
                        "matched_identifier_kind": item["kind"],
                    })

        completed = now_iso()
        for finding in findings:
            statements.append(
                db.prepare(
                    """INSERT INTO findings
                       (id, investigation_id, exposure_type, confidence, severity,
                        evidence_summary, discovered_at, source_id, source_name,
                        source_type, source_reference, breach_date,
                        matched_identifier_id, remediation_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
                ).bind(
                    str(uuid4()), investigation_id, finding["exposure_type"],
                    finding["confidence"], finding["severity"], finding["summary"],
                    completed, finding["source_id"], finding["source_name"],
                    finding["source_type"], finding["source_reference"],
                    finding["breach_date"], finding["matched_identifier_id"],
                    json.dumps(finding["remediation"]),
                )
            )
        statements.append(
            db.prepare(
                """UPDATE investigations
                   SET status = 'completed', completed_at = ?, expires_at = ?
                   WHERE id = ? AND status = 'running'"""
            ).bind(completed, expires, investigation_id)
        )
        await db.batch(statements)
    except Exception:
        await db.prepare(
            "UPDATE investigations SET status = 'failed' WHERE id = ?"
        ).bind(investigation_id).run()
        raise HTTPException(status_code=500, detail="Investigation processing failed")

    return {
        "id": investigation_id, "status": "completed",
        "created_at": created_at, "completed_at": completed, "expires_at": expires,
        "retention_class": "ephemeral",
        "identity_note": "Identifiers submitted together are grouped for this investigation only; their ownership or relationship has not been verified.",
        "identifiers": [{"kind": item["kind"], "matched": item["matched"]} for item in identifiers],
        "findings": [
            {
                "exposure_type": finding["exposure_type"],
                "confidence": finding["confidence"], "severity": finding["severity"],
                "evidence_summary": finding["summary"], "discovered_at": completed,
                "source_name": finding["source_name"], "source_type": finding["source_type"],
                "source_reference": finding["source_reference"],
                "breach_date": finding["breach_date"],
                "matched_identifier_kind": finding["matched_identifier_kind"],
                "remediation": finding["remediation"],
            }
            for finding in findings
        ],
    }



@app.post("/v1/identity-profiles")
async def create_identity_profile(payload: IdentityProfileRequest):
    """Create a pseudonymous profile; grouping is not proof of identity."""
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    normalised, seen = [], set()
    for item in payload.identifiers:
        value = normalise_identifier(item.kind, item.value)
        key = (item.kind, value)
        if key in seen:
            continue
        seen.add(key)
        normalised.append({"kind": item.kind, "fingerprint": fingerprint(item.kind, value, secret)})
    if not normalised:
        raise HTTPException(status_code=422, detail="At least one unique identifier is required")
    profile_id, created_at, db = str(uuid4()), now_iso(), d1()
    statements = [db.prepare(
        "INSERT INTO identity_profiles (id, status, created_at) VALUES (?, 'active', ?)"
    ).bind(profile_id, created_at)]
    response_identifiers = []
    for item in normalised:
        identifier_id = str(uuid4())
        statements.append(db.prepare(
            """INSERT INTO identity_identifiers
               (id, profile_id, identifier_kind, identifier_fingerprint,
                ownership_status, association_basis, created_at)
               VALUES (?, ?, ?, ?, 'unverified', 'user_asserted_grouping', ?)"""
        ).bind(identifier_id, profile_id, item["kind"], item["fingerprint"], created_at))
        response_identifiers.append({
            "id": identifier_id, "kind": item["kind"],
            "ownership_status": "unverified",
            "association_basis": "user_asserted_grouping",
        })
    await db.batch(statements)
    return {
        "id": profile_id, "status": "active", "created_at": created_at,
        "identity_assurance": "unverified",
        "message": "Identifiers were grouped at the user's request. Ownership and common-person identity have not been verified.",
        "identifiers": response_identifiers,
    }



@app.post("/v1/identity-profiles/{profile_id}/relationships")
async def create_identity_relationship(profile_id: str, payload: IdentityRelationshipRequest):
    if payload.from_identifier_id == payload.to_identifier_id:
        raise HTTPException(status_code=422, detail="A relationship requires two different identifiers")
    if payload.relationship_status == "evidence_supported" and not (
        payload.evidence_summary and payload.source_reference
    ):
        raise HTTPException(
            status_code=422,
            detail="Evidence-supported relationships require an evidence summary and source reference",
        )
    if payload.relationship_status == "inferred" and payload.confidence is None:
        raise HTTPException(status_code=422, detail="Inferred relationships require a confidence score")

    db = d1()
    profile = await db.prepare(
        "SELECT id FROM identity_profiles WHERE id = ?"
    ).bind(profile_id).first()
    if not profile:
        raise HTTPException(status_code=404, detail="Identity profile not found")
    pair = await db.prepare(
        """SELECT COUNT(*) AS count FROM identity_identifiers
           WHERE profile_id = ? AND id IN (?, ?)"""
    ).bind(profile_id, payload.from_identifier_id, payload.to_identifier_id).first()
    if pair["count"] != 2:
        raise HTTPException(status_code=422, detail="Both identifiers must belong to this profile")

    relationship_id, created_at = str(uuid4()), now_iso()
    await db.prepare(
        """INSERT INTO identity_relationships
           (id, from_identifier_id, to_identifier_id, relationship_type,
            relationship_status, confidence, evidence_summary, source_reference, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"""
    ).bind(
        relationship_id, payload.from_identifier_id, payload.to_identifier_id,
        payload.relationship_type, payload.relationship_status, payload.confidence,
        payload.evidence_summary, payload.source_reference, created_at,
    ).run()
    return {
        "id": relationship_id,
        "relationship_type": payload.relationship_type,
        "relationship_status": payload.relationship_status,
        "confidence": payload.confidence,
        "message": "Relationship recorded with its supplied evidence status. This does not verify ownership of either identifier.",
        "created_at": created_at,
    }



@app.post("/v1/identity-profiles/{profile_id}/identifiers/{identifier_id}/verification-challenges")
async def create_verification_challenge(
    profile_id: str, identifier_id: str, payload: VerificationChallengeRequest
):
    """Issue a short-lived development challenge for synthetic email/phone fixtures only."""
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    dev_codes_enabled = str(getattr(worker_env, "ENABLE_DEV_VERIFICATION_CODES", "")).lower() == "true"
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    db = d1()
    identifier = await db.prepare(
        """SELECT id, identifier_kind, identifier_fingerprint, ownership_status
           FROM identity_identifiers WHERE id = ? AND profile_id = ?"""
    ).bind(identifier_id, profile_id).first()
    if not identifier:
        raise HTTPException(status_code=404, detail="Identifier not found")
    kind = identifier["identifier_kind"]
    if identifier["ownership_status"] == "verified":
        raise HTTPException(status_code=409, detail="Identifier ownership is already verified")
    if kind not in {"email", "phone"}:
        raise HTTPException(status_code=422, detail="Only email and phone identifiers support ownership challenges")
    value = normalise_identifier(kind, payload.identifier_value)
    expected = fingerprint(kind, value, secret)
    if not hmac.compare_digest(expected, identifier["identifier_fingerprint"]):
        raise HTTPException(status_code=422, detail="Supplied value does not match this profile identifier")

    synthetic = (kind == "email" and value.endswith(".test")) or (
        kind == "phone" and re.sub(r"\\D", "", value) == "61400000000"
    )
    if not (dev_codes_enabled and synthetic):
        raise HTTPException(
            status_code=503,
            detail="No email/SMS delivery provider is configured. Only explicitly enabled synthetic fixtures can be verified in this development build.",
        )

    recent = await db.prepare(
        """SELECT COUNT(*) AS count FROM identity_verification_challenges
           WHERE identifier_id = ? AND created_at >= ?"""
    ).bind(identifier_id, (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()).first()
    if recent["count"] >= 3:
        raise HTTPException(status_code=429, detail="Challenge limit reached; try again later")

    challenge_id = str(uuid4())
    code = f"{secrets.randbelow(1_000_000):06d}"
    digest = hmac.new(
        secret.encode(), f"identity-verification:v1:{challenge_id}:{code}".encode(), sha256
    ).hexdigest()
    created = datetime.now(timezone.utc)
    expires = (created + timedelta(minutes=10)).isoformat()
    await db.batch([
        db.prepare(
            """INSERT INTO identity_verification_challenges
               (id, identifier_id, code_digest, attempts, expires_at, created_at)
               VALUES (?, ?, ?, 0, ?, ?)"""
        ).bind(challenge_id, identifier_id, digest, expires, created.isoformat()),
        db.prepare(
            """UPDATE identity_identifiers SET ownership_status = 'verification_pending'
               WHERE id = ? AND ownership_status <> 'verified'"""
        ).bind(identifier_id),
    ])
    return {
        "challenge_id": challenge_id,
        "channel": kind,
        "expires_at": expires,
        "development_code": code,
        "message": "Development-only synthetic challenge. The code is returned here solely because no delivery provider is configured. Never enable this response for real identifiers.",
    }


@app.post("/v1/identity-verification/{challenge_id}/verify")
async def verify_identifier_challenge(challenge_id: str, payload: VerificationCodeRequest):
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    db = d1()
    challenge = await db.prepare(
        """SELECT c.id, c.identifier_id, c.code_digest, c.attempts,
                  c.expires_at, c.consumed_at
           FROM identity_verification_challenges c WHERE c.id = ?"""
    ).bind(challenge_id).first()
    if not challenge or challenge["consumed_at"]:
        raise HTTPException(status_code=404, detail="Challenge not found or already used")
    if challenge["expires_at"] <= now_iso():
        expired_at = now_iso()
        await db.batch([
            db.prepare(
                "UPDATE identity_verification_challenges SET consumed_at = ? WHERE id = ?"
            ).bind(expired_at, challenge_id),
            db.prepare(
                """UPDATE identity_identifiers SET ownership_status = 'unverified'
                   WHERE id = ? AND ownership_status = 'verification_pending'"""
            ).bind(challenge["identifier_id"]),
        ])
        raise HTTPException(status_code=410, detail="Verification challenge expired")
    if challenge["attempts"] >= 5:
        raise HTTPException(status_code=429, detail="Verification attempt limit reached")
    supplied = hmac.new(
        secret.encode(),
        f"identity-verification:v1:{challenge_id}:{payload.code}".encode(),
        sha256,
    ).hexdigest()
    if not hmac.compare_digest(supplied, challenge["code_digest"]):
        attempts = challenge["attempts"] + 1
        await db.prepare(
            """UPDATE identity_verification_challenges
               SET attempts = ?, consumed_at = CASE WHEN ? >= 5 THEN ? ELSE consumed_at END
               WHERE id = ?"""
        ).bind(attempts, attempts, now_iso(), challenge_id).run()
        if attempts >= 5:
            await db.prepare(
                """UPDATE identity_identifiers SET ownership_status = 'unverified'
                   WHERE id = ? AND ownership_status = 'verification_pending'"""
            ).bind(challenge["identifier_id"]).run()
            raise HTTPException(status_code=429, detail="Verification attempt limit reached")
        raise HTTPException(status_code=400, detail="Incorrect verification code")
    verified_at = now_iso()
    await db.batch([
        db.prepare(
            """UPDATE identity_verification_challenges SET consumed_at = ?
               WHERE id = ? AND consumed_at IS NULL"""
        ).bind(verified_at, challenge_id),
        db.prepare(
            """UPDATE identity_identifiers
               SET ownership_status = 'verified', association_basis = 'verified_ownership',
                   verified_at = ?, verification_method = 'synthetic_email_or_phone_challenge'
               WHERE id = ?"""
        ).bind(verified_at, challenge["identifier_id"]),
    ])
    return {
        "status": "verified",
        "ownership_status": "verified",
        "verified_at": verified_at,
        "message": "Control of this synthetic email/phone identifier was demonstrated. This does not prove that other identifiers in the profile belong to the same person.",
    }


@app.post("/v1/identity-profiles/{profile_id}/relationships/{relationship_id}/adjudicate")
async def adjudicate_identity_relationship(
    profile_id: str, relationship_id: str, payload: RelationshipAdjudicationRequest
):
    """Record an explicit evidence decision and append an immutable decision-history row."""
    if payload.decision in {"evidence_supported", "verified"} and not (
        payload.evidence_summary and payload.source_reference
    ):
        raise HTTPException(
            status_code=422,
            detail="Evidence-supported and verified decisions require an evidence summary and source reference",
        )
    if payload.decision == "inferred" and payload.confidence is None:
        raise HTTPException(status_code=422, detail="Inferred decisions require a confidence score")
    db = d1()
    relationship = await db.prepare(
        """SELECT r.id, r.relationship_status, r.relationship_type,
                  a.ownership_status AS from_ownership_status,
                  b.ownership_status AS to_ownership_status
           FROM identity_relationships r
           JOIN identity_identifiers a ON a.id = r.from_identifier_id
           JOIN identity_identifiers b ON b.id = r.to_identifier_id
           WHERE r.id = ? AND a.profile_id = ? AND b.profile_id = ?"""
    ).bind(relationship_id, profile_id, profile_id).first()
    if not relationship:
        raise HTTPException(status_code=404, detail="Relationship not found")
    if payload.decision == "verified" and (
        relationship["from_ownership_status"] != "verified"
        or relationship["to_ownership_status"] != "verified"
    ):
        raise HTTPException(
            status_code=409,
            detail="A relationship cannot be verified until both identifiers have independently verified ownership",
        )
    if payload.decision == "verified" and payload.confidence is None:
        confidence = 100
    else:
        confidence = payload.confidence
    changed_at = now_iso()
    await db.batch([
        db.prepare(
            """INSERT INTO identity_relationship_decisions
               (id, relationship_id, previous_status, new_status, confidence,
                evidence_summary, source_reference, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)"""
        ).bind(
            str(uuid4()), relationship_id, relationship["relationship_status"],
            payload.decision, confidence, payload.evidence_summary,
            payload.source_reference, changed_at,
        ),
        db.prepare(
            """UPDATE identity_relationships
               SET relationship_status = ?, confidence = ?, evidence_summary = ?,
                   source_reference = ?, updated_at = ?
               WHERE id = ?"""
        ).bind(
            payload.decision, confidence, payload.evidence_summary,
            payload.source_reference, changed_at, relationship_id,
        ),
    ])
    return {
        "id": relationship_id,
        "previous_status": relationship["relationship_status"],
        "relationship_status": payload.decision,
        "confidence": confidence,
        "updated_at": changed_at,
        "message": "Decision recorded with an append-only history entry. Verified relationships require independent ownership verification of both identifiers.",
    }


@app.get("/v1/identity-profiles/{profile_id}")
async def read_identity_profile(profile_id: str):
    db = d1()
    profile = await db.prepare(
        "SELECT id, status, created_at FROM identity_profiles WHERE id = ?"
    ).bind(profile_id).first()
    if not profile:
        raise HTTPException(status_code=404, detail="Identity profile not found")
    identifiers = await db.prepare(
        """SELECT id, identifier_kind, ownership_status, association_basis,
                  verified_at, verification_method, created_at
           FROM identity_identifiers WHERE profile_id = ? ORDER BY created_at"""
    ).bind(profile_id).all()
    relationships = await db.prepare(
        """SELECT r.id, r.relationship_type, r.relationship_status, r.confidence,
                  r.evidence_summary, r.source_reference, r.created_at, r.updated_at,
                  a.identifier_kind AS from_identifier_kind,
                  b.identifier_kind AS to_identifier_kind
           FROM identity_relationships r
           JOIN identity_identifiers a ON a.id = r.from_identifier_id
           JOIN identity_identifiers b ON b.id = r.to_identifier_id
           WHERE a.profile_id = ? OR b.profile_id = ? ORDER BY r.created_at"""
    ).bind(profile_id, profile_id).all()
    return {
        **dict(profile),
        "identity_assurance": "not_established",
        "ownership_assurance": (
            "all_identifiers_verified" if identifiers.results and all(
                item["ownership_status"] == "verified" for item in identifiers.results
            ) else "partially_verified" if any(
                item["ownership_status"] == "verified" for item in identifiers.results
            ) else "unverified"
        ),
        "identifiers": [dict(item) for item in identifiers.results],
        "relationships": [dict(item) for item in relationships.results],
    }


@app.get("/v1/investigations/{investigation_id}")
async def read_investigation(investigation_id: str, request: Request):
    db = d1()
    row = await db.prepare(
        """SELECT id, status, created_at, completed_at, expires_at, retention_class
           FROM investigations WHERE id = ?"""
    ).bind(investigation_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Investigation not found or expired")
    if row["expires_at"] and row["expires_at"] <= now_iso():
        await db.prepare("DELETE FROM findings WHERE investigation_id = ?").bind(investigation_id).run()
        await db.prepare("DELETE FROM investigation_identifiers WHERE investigation_id = ?").bind(investigation_id).run()
        await db.prepare("UPDATE investigations SET status = 'expired' WHERE id = ?").bind(investigation_id).run()
        raise HTTPException(status_code=404, detail="Investigation not found or expired")

    findings_result = await db.prepare(
        """SELECT f.id, f.exposure_type, f.confidence, f.severity, f.evidence_summary,
                  f.discovered_at, f.source_name, f.source_type, f.source_reference,
                  f.breach_date, ii.identifier_kind AS matched_identifier_kind,
                  f.remediation_json
           FROM findings f
           LEFT JOIN investigation_identifiers ii ON ii.id = f.matched_identifier_id
           WHERE f.investigation_id = ?"""
    ).bind(investigation_id).all()
    identifier_result = await db.prepare(
        """SELECT identifier_kind, COUNT(*) AS count
           FROM investigation_identifiers WHERE investigation_id = ?
           GROUP BY identifier_kind"""
    ).bind(investigation_id).all()
    findings = []
    for item in findings_result.results:
        finding = dict(item)
        finding["remediation"] = json.loads(finding.pop("remediation_json") or "[]")
        findings.append(finding)
    return {
        **dict(row),
        "identifiers": [dict(item) for item in identifier_result.results],
        "findings": findings,
    }


async def expire_results(db):
    expired = await db.prepare(
        "SELECT id FROM investigations WHERE status = 'completed' AND expires_at <= ?"
    ).bind(now_iso()).all()
    for row in expired.results:
        await db.prepare("DELETE FROM findings WHERE investigation_id = ?").bind(row["id"]).run()
        await db.prepare("DELETE FROM investigation_identifiers WHERE investigation_id = ?").bind(row["id"]).run()
        await db.prepare("UPDATE investigations SET status = 'expired' WHERE id = ?").bind(row["id"]).run()


@app.get("/{path:path}", include_in_schema=False)
async def frontend(path: str, request: Request):
    asset_path = path or "index.html"
    asset_response = await worker_env.ASSETS.fetch(f"https://assets.local/{asset_path}")
    return Response(
        content=await asset_response.bytes(),
        status_code=asset_response.status,
        headers=asset_response.headers,
    )


ASGIEntrypoint = asgi.entrypoint(app)


class Default(ASGIEntrypoint):
    async def scheduled(self, controller, env, ctx):
        print(f"Scheduled retention cleanup started: {controller.cron}")
        await expire_results(worker_env.DB)
        print("Scheduled retention cleanup completed")
