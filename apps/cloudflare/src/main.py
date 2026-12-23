from datetime import datetime, timedelta, timezone
from hashlib import sha256
import base64
import hmac
import json
import re
import secrets
from typing import Optional, Protocol
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from workers import asgi, env as worker_env, fetch
from risk_interpretation import interpret, normalise_data_classes
from tor_research_api import router as tor_research_router
from exposure_claim_api import router as exposure_claim_router
from exposure_source_health_api import router as exposure_source_health_router
from exposure_review_api import router as exposure_review_router
from source_discovery_api import router as source_discovery_router
from source_discovery_campaign_api import router as source_discovery_campaign_router
from public_advisory_api import router as public_advisory_router
from source_governance_api import router as source_governance_router
from public_breach_report_api import router as public_breach_report_router
from incident_investigation_api import router as incident_investigation_router
from account_exposure_api import router as account_exposure_router
from identity_index_api import router as identity_index_router
from identity_ingestion_gate_api import router as identity_ingestion_gate_router
from org_query_api import router as org_query_router
from org_claim_code_api import router as org_claim_code_router
from org_query_check_api import router as org_query_check_router
from customer_incident_history_api import router as customer_incident_history_router
import source_discovery_api as source_discovery_module
import source_governance_api as source_governance_module
import incident_source_assessment as incident_source_assessment_module
import public_breach_report_api as public_breach_report_module

app = FastAPI(title="Exposure Intelligence", version="0.8.0")
app.include_router(tor_research_router)
app.include_router(exposure_claim_router)
app.include_router(exposure_source_health_router)
app.include_router(exposure_review_router)
app.include_router(source_discovery_router)
app.include_router(source_discovery_campaign_router)
app.include_router(public_advisory_router)
app.include_router(source_governance_router)
app.include_router(public_breach_report_router)
app.include_router(incident_investigation_router)
app.include_router(account_exposure_router)
app.include_router(identity_index_router)
app.include_router(identity_ingestion_gate_router)
app.include_router(org_query_router)
app.include_router(org_claim_code_router)
app.include_router(org_query_check_router)
app.include_router(customer_incident_history_router)
RESULT_TTL = timedelta(hours=4)
PROFILE_TTL = timedelta(days=365)
STALE_JOB_AFTER = timedelta(hours=1)
TOMBSTONE_TTL = timedelta(hours=24)
MAX_CODE_ATTEMPTS = 5
LOGIN_CODE_TTL = timedelta(minutes=10)
LOGIN_CHALLENGES_PER_HOUR = 3
LOGIN_CHALLENGES_PER_IP_HOUR = 20
OWNERSHIP_CHALLENGES_PER_HOUR = 3
OWNERSHIP_CHALLENGES_PER_ACCOUNT_HOUR = 20
IDENTIFIER_OWNERSHIP_CHALLENGES_PER_HOUR = 3
IDENTIFIER_INVESTIGATIONS_PER_HOUR = 10
REPORT_REAUTH_PER_IDENTIFIER_HOUR = 3
REPORT_REAUTH_PER_ACCOUNT_HOUR = 10
REPORT_REAUTH_PER_IP_HOUR = 20
REPORT_REAUTH_VALIDITY = timedelta(hours=4)
INVESTIGATIONS_PER_ACCOUNT_HOUR = 20
INVESTIGATIONS_PER_IP_HOUR = 40
PROFILES_PER_ACCOUNT_HOUR = 20
RATE_LIMIT_WINDOW = timedelta(hours=1)
AUDIT_RETENTION = timedelta(days=30)
SESSION_IDLE = timedelta(minutes=30)
SESSION_ABSOLUTE = timedelta(hours=8)
SESSION_COOKIE = "__Host-ei_session"
ALLOWED_KINDS = {"email", "phone", "username", "name"}
MAX_IDENTIFIERS = 10

# Fictional fixtures only. Never replace these with real breach data without
# source permission, privacy assessment and an approved adapter.
SYNTHETIC_RECORDS = [
    {
        "kind": "email", "value": "alice@example.test",
        "source_id": "synthetic-fixtures",
        "source_name": "Exposure Intelligence synthetic fixture",
        "source_type": "synthetic", "source_reference": "fixture:email-alice-001",
        "exposure_type": "synthetic_test_exposure", "confidence": 99, "severity": "high",
        "summary": "Synthetic fixture match only; this is not a real breach record.",
        "breach_date": None,
        "data_classes": ["email_address", "password", "phone_number", "date_of_birth"],
        "remediation": [
            "This is a fictional test result; no account action is required.",
            "In a live investigation, independently verify the source and affected service before taking action.",
        ],
    },
    {
        "kind": "username", "value": "alice-demo",
        "source_id": "synthetic-fixtures",
        "source_name": "Exposure Intelligence synthetic fixture",
        "source_type": "synthetic", "source_reference": "fixture:username-alice-002",
        "exposure_type": "synthetic_test_exposure", "confidence": 95, "severity": "low",
        "summary": "Synthetic fixture match only; this is not a real breach record.",
        "breach_date": None,
        "data_classes": ["username", "email_address"],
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
    use_login_email: bool = False



class IdentityRelationshipRequest(BaseModel):
    """Clients may only *assert* a relationship. Every other status is derived server-side."""
    from_identifier_id: str
    to_identifier_id: str
    relationship_type: str = Field(pattern="^(same_person|associated_account|shared_contact|historical_use)$")


class VerificationChallengeRequest(BaseModel):
    identifier_value: str = Field(min_length=1, max_length=320)


class VerificationCodeRequest(BaseModel):
    code: str = Field(pattern="^[0-9]{6}$")


class ExposureReportReauthRequest(BaseModel):
    model_config = {"extra": "forbid"}
    profile_id: str = Field(min_length=1, max_length=80)
    identifier_id: str = Field(min_length=1, max_length=80)
    identifier_value: str = Field(min_length=1, max_length=320)


class LoginChallengeRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class LoginVerifyRequest(BaseModel):
    code: str = Field(pattern="^[0-9]{6}$")


class WebzTestRequest(BaseModel):
    kind: str = Field(default="email", pattern="^email$")
    value: str = Field(min_length=3, max_length=320)


class SourceCandidateRequest(BaseModel):
    display_name: str = Field(min_length=2, max_length=120)
    source_type: str = Field(pattern="^(public|commercial|community|user_reported|dark_web)$")
    operator_name: str = Field(default="", max_length=120)
    source_url: str = Field(default="", max_length=500)
    discovery_method: str = Field(min_length=3, max_length=80)
    discovery_notes: str = Field(default="", max_length=1000)
    proposed_identifier_kinds: list[str] = Field(default_factory=list, max_length=4)
    proposed_purposes: list[str] = Field(default_factory=list, max_length=5)


class SourceAdapter(Protocol):
    source_id: str
    source_type: str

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
        if len(digits) == 10 and digits.startswith("0"):
            digits = "61" + digits[1:]
        elif len(digits) == 11 and digits.startswith("61"):
            pass
        elif not 7 <= len(digits) <= 15:
            raise HTTPException(status_code=422, detail="Enter a phone number with 7 to 15 digits")
        value = "+" + digits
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


def identity_key_version(kind: str) -> str:
    """Choose a per-channel key version; retain legacy-v1 compatibility until migrated."""
    kind_name = kind.upper()
    version = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_VERSION_{kind_name}", "v2") or "v2")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", version):
        raise HTTPException(status_code=503, detail="Identifier key version configuration is invalid")
    version_name = version.upper().replace("-", "_")
    versioned_key = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind_name}_{version_name}", "") or "")
    channel_key = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind_name}", "") or "")
    return version if versioned_key or channel_key else "legacy-v1"


def identity_fingerprint(kind: str, value: str, key_version: str) -> str:
    if key_version == "legacy-v1":
        return fingerprint(kind, value, _secret())
    kind_name, version_name = kind.upper(), key_version.upper().replace("-", "_")
    key = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind_name}_{version_name}", "") or "")
    if not key:
        key = str(getattr(worker_env, f"IDENTIFIER_HMAC_KEY_{kind_name}", "") or "")
    if len(key) < 32:
        raise HTTPException(status_code=503, detail="Versioned identifier key is unavailable")
    message = f"exposure-intelligence:identity-index:{key_version}:{kind}:{value}".encode()
    return hmac.new(key.encode(), message, sha256).hexdigest()


class SyntheticFixtureAdapter:
    source_id = "synthetic-fixtures"
    source_type = "synthetic"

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

    async def search_index(
        self, db, kind: str, identifier_hmac: str, key_version: str
    ) -> list[dict]:
        """Read unexpired synthetic index matches using the same versioned HMAC contract."""
        if kind not in {"email", "phone"} or not key_version:
            return []
        rows = await db.prepare(
            """SELECT incident_reference, source_reference, data_flags_json, created_at
               FROM identity_exposure_index
               WHERE identifier_kind = ? AND identifier_hmac = ? AND key_version = ?
                 AND source_id = 'synthetic-fixtures' AND expires_at > ?
               ORDER BY created_at DESC LIMIT 20"""
        ).bind(kind, identifier_hmac, key_version, now_iso()).all()
        matches = []
        for row in rows.results:
            try:
                data_flags = json.loads(row["data_flags_json"] or "[]")
            except (TypeError, ValueError):
                continue
            if not isinstance(data_flags, list) or not all(
                isinstance(flag, str) and flag in _ALLOWED_INDEX_DATA_FLAGS for flag in data_flags
            ):
                continue
            matches.append({
                "exposure_type": "synthetic_identity_index_match",
                "summary": "A synthetic identity-index fixture matched this verified identifier.",
                "confidence": 90,
                "severity": "medium",
                "source_reference": row["source_reference"],
                "breach_date": None,
                "remediation": ["This is synthetic test evidence only; no real-world action is required."],
                "data_classes": data_flags,
                "discovered_at": row["created_at"],
            })
        return matches


_ALLOWED_INDEX_DATA_FLAGS = {
    "email_address", "phone_number", "password", "username", "full_name",
    "date_of_birth", "physical_address", "government_id", "drivers_licence",
    "passport", "medicare_number", "tax_file_number", "bank_account",
    "payment_card", "security_questions", "ip_address", "employment",
    "family_details", "health", "session_token", "device_info", "unknown",
}


SOURCE_ADAPTERS: list[SourceAdapter] = [SyntheticFixtureAdapter()]


async def eligible_source(db, adapter: SourceAdapter, identifier_kind: str):
    """Return registry metadata only when the source is currently authorised to run.

    Synthetic fixtures use the explicit synthetic_only state. Every future external
    adapter must be approved, enabled, in-date, and have a documented permission basis
    and terms URL. Unknown or stale sources fail closed.
    """
    row = await db.prepare(
        """SELECT * FROM source_registry
           WHERE source_id = ? AND enabled = 1"""
    ).bind(adapter.source_id).first()
    if not row or row["source_type"] != adapter.source_type:
        return None
    try:
        supported = json.loads(row["supported_identifier_kinds_json"] or "[]")
        purposes = json.loads(row["permitted_purposes_json"] or "[]")
    except (TypeError, ValueError):
        return None
    if identifier_kind not in supported or "investigation_matching" not in purposes:
        return None
    if adapter.source_type == "synthetic":
        return row if row["permission_status"] == "synthetic_only" else None
    if row["permission_status"] != "approved":
        return None
    if not row["permission_basis"] or not row["terms_url"] or not row["last_reviewed_at"] or not row["review_due_at"]:
        return None
    try:
        if datetime.fromisoformat(row["review_due_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
            return None
    except (TypeError, ValueError):
        return None
    return row


def d1():
    return worker_env.DB


def dev_codes_allowed() -> bool:
    """Dev verification codes need BOTH an explicit development environment and the flag.

    Fails closed: a deployment that does not declare ENVIRONMENT=development can never
    return codes in an API response, whatever the flag says.
    """
    return (
        str(getattr(worker_env, "ENVIRONMENT", "")).lower() == "development"
        and str(getattr(worker_env, "ENABLE_DEV_VERIFICATION_CODES", "")).lower() == "true"
    )


# ---------------------------------------------------------------------------------
# Delivery providers (step 3).
# Codes are issued server-side; a provider only *delivers* them. Real email/SMS
# providers must not be wired until APP 8 (cross-border disclosure) is checked for
# the provider's region. Until then only the dev provider is selectable.
# ---------------------------------------------------------------------------------

class DeliveryProvider(Protocol):
    name: str

    def can_deliver(self, channel: str, address: str) -> bool:
        """Whether this provider will accept the destination (no side effects)."""
        ...

    async def send_code(self, channel: str, address: str, code: str, purpose: str) -> dict:
        """Deliver a one-time code. Returns a small result dict (never log the code).

        purpose is a short tag such as 'login' or 'ownership' for provider templates.
        """
        ...


class DevDeliveryProvider:
    """Returns the code in the API response for synthetic fixtures only.

    Never sends network traffic. Enabled only when ENVIRONMENT=development and the
    ENABLE_DEV_VERIFICATION_CODES flag is set. Addresses must be .test emails or the
    synthetic AU phone fixture.
    """

    name = "dev"

    def can_deliver(self, channel: str, address: str) -> bool:
        if not dev_codes_allowed():
            return False
        if channel == "email":
            return address.endswith(".test")
        if channel == "phone":
            return re.sub(r"\D", "", address) == "61400000000"
        return False

    async def send_code(self, channel: str, address: str, code: str, purpose: str) -> dict:
        if not self.can_deliver(channel, address):
            raise HTTPException(status_code=503, detail="Delivery not available for this destination")
        # Code is returned to the caller for automated tests; never emailed.
        return {
            "provider": self.name,
            "channel": channel,
            "expose_code": True,
            "code": code,
            "message": "Development-only delivery. The code is returned in the API response because no real provider is configured.",
        }


class BrevoDeliveryProvider:
    """Send one-time authentication codes through Brevo transactional email."""
    name = "brevo"
    endpoint = "https://api.brevo.com/v3/smtp/email"
    def __init__(self):
        self.api_key = str(getattr(worker_env, "BREVO_API_KEY", "") or "").strip()
        self.sender_email = str(getattr(worker_env, "BREVO_SENDER_EMAIL", "") or "").strip()
        self.sender_name = str(getattr(worker_env, "BREVO_SENDER_NAME", "Exposure Intelligence") or "Exposure Intelligence").strip()
    def can_deliver(self, channel: str, address: str) -> bool:
        return channel == "email" and bool(self.api_key and self.sender_email) and bool(re.fullmatch("[^\\s@]+@[^\\s@]+\\.[^\\s@]+", address))
    async def send_code(self, channel: str, address: str, code: str, purpose: str) -> dict:
        if not self.can_deliver(channel, address):
            raise HTTPException(status_code=503, detail="Transactional email delivery is not configured")
        subject = "Your Aussie Breach Watch sign-in code" if purpose == "login" else "Your Aussie Breach Watch verification code"
        payload = {"sender": {"name": self.sender_name, "email": self.sender_email}, "to": [{"email": address}], "subject": subject, "textContent": f"Your Aussie Breach Watch code is {code}.\n\nType it into the Aussie Breach Watch website to sign in. It expires in 10 minutes and can be used once.\n\nNever share this code. We will never phone and ask for it. If you did not request it, ignore this email."}
        try:
            response = await fetch(self.endpoint, method="POST", headers={"accept": "application/json", "api-key": self.api_key, "content-type": "application/json"}, body=json.dumps(payload))
        except Exception:
            raise HTTPException(status_code=503, detail="Verification email could not be delivered") from None
        if response.status < 200 or response.status >= 300:
            raise HTTPException(status_code=503, detail="Verification email could not be delivered")
        return {"provider": self.name, "channel": "email", "expose_code": False}

class TwilioDeliveryProvider:
    """Optional SMS delivery through Twilio's fixed HTTPS Messages endpoint."""
    name = "twilio"
    endpoint = "https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"

    def __init__(self):
        self.account_sid = str(getattr(worker_env, "TWILIO_ACCOUNT_SID", "") or "").strip()
        self.auth_token = str(getattr(worker_env, "TWILIO_AUTH_TOKEN", "") or "").strip()
        self.from_number = str(getattr(worker_env, "TWILIO_FROM_NUMBER", "") or "").strip()

    def can_deliver(self, channel: str, address: str) -> bool:
        return bool(
            channel == "phone" and self.account_sid and self.auth_token and self.from_number
            and re.fullmatch(r"AC[a-fA-F0-9]{32}", self.account_sid)
            and re.fullmatch(r"\+[1-9][0-9]{7,14}", self.from_number)
            and re.fullmatch(r"\+[1-9][0-9]{7,14}", address)
        )

    async def send_code(self, channel: str, address: str, code: str, purpose: str) -> dict:
        if not self.can_deliver(channel, address):
            raise HTTPException(status_code=503, detail="SMS verification delivery is not configured")
        from urllib.parse import urlencode
        auth = base64.b64encode(f"{self.account_sid}:{self.auth_token}".encode()).decode()
        body = urlencode({
            "From": self.from_number,
            "To": address,
            "Body": f"Your Exposure Intelligence verification code is {code}. It expires in 10 minutes. Do not share this code.",
        })
        try:
            response = await fetch(
                self.endpoint.format(sid=self.account_sid), method="POST",
                headers={"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                body=body, cache="no-store", redirect="manual",
            )
        except Exception:
            raise HTTPException(status_code=503, detail="Verification SMS could not be delivered") from None
        if int(response.status) < 200 or int(response.status) >= 300:
            raise HTTPException(status_code=503, detail="Verification SMS could not be delivered")
        return {"provider": self.name, "channel": "phone", "expose_code": False}


class MultiChannelDeliveryProvider:
    """Select email and SMS delivery independently; unavailable channels fail closed."""
    name = "multi"

    def __init__(self):
        self.dev = DevDeliveryProvider()
        self.email = BrevoDeliveryProvider()
        self.sms = TwilioDeliveryProvider()

    def _for(self, channel: str):
        if dev_codes_allowed():
            return self.dev
        if channel == "email":
            return self.email
        if channel == "phone":
            return self.sms
        return NullDeliveryProvider()

    def can_deliver(self, channel: str, address: str) -> bool:
        return self._for(channel).can_deliver(channel, address)

    async def send_code(self, channel: str, address: str, code: str, purpose: str) -> dict:
        return await self._for(channel).send_code(channel, address, code, purpose)


class NullDeliveryProvider:
    """Fail-closed provider: never delivers. Used when no real provider is configured
    outside development, or when DELIVERY_PROVIDER is unset/unknown in production."""

    name = "null"

    def can_deliver(self, channel: str, address: str) -> bool:
        return False

    async def send_code(self, channel: str, address: str, code: str, purpose: str) -> dict:
        raise HTTPException(
            status_code=503,
            detail="No delivery provider is configured. Codes cannot be sent to real addresses until a provider is selected and APP 8 is reviewed.",
        )


def get_delivery_provider() -> DeliveryProvider:
    """Select the delivery provider from env. Defaults to dev in development, null otherwise.

    To add a real provider later: implement DeliveryProvider, register it here under a
    name, set DELIVERY_PROVIDER, and confirm the provider's region against APP 8.
    """
    choice = str(getattr(worker_env, "DELIVERY_PROVIDER", "") or "").strip().lower()
    if not choice:
        choice = "dev" if dev_codes_allowed() else "null"
    if choice == "dev":
        return DevDeliveryProvider()
    if choice in {"brevo", "twilio", "multi", ""}:
        return MultiChannelDeliveryProvider()
    return NullDeliveryProvider()


def client_ip(request: Request) -> str:
    """Best-effort client IP. Prefer CF-Connecting-IP on Cloudflare."""
    return (
        request.headers.get("cf-connecting-ip")
        or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        or (request.client.host if request.client else "")
        or "unknown"
    )


def ip_bucket_key(secret: str, purpose: str, ip: str) -> str:
    return _keyed(secret, f"exposure-intelligence:ratelimit-ip:{purpose}:v1", ip)


async def consume_rate_limit(db, bucket_key: str, limit: int, window: timedelta = RATE_LIMIT_WINDOW) -> bool:
    """Atomically consume one fixed-window request slot using a single D1 upsert.

    The conditional UPSERT serialises competing updates to the same bucket. When the
    window expires it resets to one; at the ceiling the WHERE clause prevents another
    increment and RETURNING yields no row.
    """
    now = datetime.now(timezone.utc)
    now_s = now.isoformat()
    cutoff = (now - window).isoformat()
    row = await db.prepare(
        """INSERT INTO rate_limit_buckets (bucket_key, window_start, count)
           VALUES (?, ?, 1)
           ON CONFLICT(bucket_key) DO UPDATE SET
             window_start = CASE
               WHEN rate_limit_buckets.window_start <= ? THEN excluded.window_start
               ELSE rate_limit_buckets.window_start END,
             count = CASE
               WHEN rate_limit_buckets.window_start <= ? THEN 1
               ELSE rate_limit_buckets.count + 1 END
           WHERE rate_limit_buckets.window_start <= ?
              OR rate_limit_buckets.count < ?
           RETURNING count"""
    ).bind(bucket_key, now_s, cutoff, cutoff, cutoff, limit).first()
    return bool(row and row["count"] <= limit)


async def release_rate_limit(db, bucket_key: str) -> None:
    """Return a reserved slot when the provider request never produced an HTTP response."""
    await db.prepare(
        """UPDATE rate_limit_buckets SET count = CASE WHEN count > 0 THEN count - 1 ELSE 0 END
           WHERE bucket_key = ? AND window_start > ?"""
    ).bind(bucket_key, (datetime.now(timezone.utc) - RATE_LIMIT_WINDOW).isoformat()).run()


async def rate_limit_status(db, bucket_key: str, limit: int) -> dict:
    row = await db.prepare(
        "SELECT window_start, count FROM rate_limit_buckets WHERE bucket_key = ?"
    ).bind(bucket_key).first()
    now = datetime.now(timezone.utc)
    if not row:
        return {"attempts_remaining": limit, "resets_at": None}
    start = datetime.fromisoformat(row["window_start"].replace("Z", "+00:00"))
    if start <= now - RATE_LIMIT_WINDOW:
        return {"attempts_remaining": limit, "resets_at": None}
    return {
        "attempts_remaining": max(0, limit - int(row["count"])),
        "resets_at": (start + RATE_LIMIT_WINDOW).isoformat(),
    }


async def audit(
    db,
    event_type: str,
    *,
    account_id: Optional[str] = None,
    object_type: Optional[str] = None,
    object_id: Optional[str] = None,
    detail: Optional[str] = None,
) -> None:
    """Append a security event. Never pass raw identifiers or codes into detail."""
    await db.prepare(
        """INSERT INTO audit_events
           (id, event_type, account_id, object_type, object_id, detail, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)"""
    ).bind(
        str(uuid4()), event_type, account_id, object_type, object_id, detail, now_iso()
    ).run()



async def get_active_profile(db, profile_id: str):
    profile = await db.prepare(
        "SELECT id, status, created_at, expires_at, retention_class FROM identity_profiles WHERE id = ?"
    ).bind(profile_id).first()
    if not profile or (profile["expires_at"] and profile["expires_at"] <= now_iso()):
        raise HTTPException(status_code=404, detail="Identity profile not found or expired")
    return profile


async def evaluate_relationships(db, profile_id: str) -> None:
    """Keep identifier ownership separate from person-level relationship assurance.

    Verifying control of two channels does not establish that they belong to the same
    natural person. Relationship status therefore remains user_asserted until separate,
    attributable relationship evidence has been reviewed under an explicit policy.
    This function is intentionally non-promoting; it is retained as the hook for a
    future evidence-review workflow.
    """
    return None


async def expire_investigation(db, investigation_id: str) -> None:
    await db.batch([
        db.prepare("DELETE FROM findings WHERE investigation_id = ?").bind(investigation_id),
        db.prepare("DELETE FROM investigation_identifiers WHERE investigation_id = ?").bind(investigation_id),
        # Blank the legacy fingerprint column: it is NOT NULL, and an expired row must not keep it.
        db.prepare(
            "UPDATE investigations SET status = 'expired', identifier_fingerprint = '' WHERE id = ?"
        ).bind(investigation_id),
    ])


async def delete_profile(db, profile_id: str) -> None:
    owned = "(SELECT id FROM identity_identifiers WHERE profile_id = ?)"
    await db.batch([
        db.prepare(
            f"""DELETE FROM identity_relationship_decisions WHERE relationship_id IN
                (SELECT id FROM identity_relationships
                 WHERE from_identifier_id IN {owned} OR to_identifier_id IN {owned})"""
        ).bind(profile_id, profile_id),
        db.prepare(
            f"DELETE FROM identity_relationships WHERE from_identifier_id IN {owned} OR to_identifier_id IN {owned}"
        ).bind(profile_id, profile_id),
        db.prepare(
            f"DELETE FROM identity_verification_challenges WHERE identifier_id IN {owned}"
        ).bind(profile_id),
        db.prepare("DELETE FROM identity_identifiers WHERE profile_id = ?").bind(profile_id),
        db.prepare("DELETE FROM identity_profiles WHERE id = ?").bind(profile_id),
    ])


# ---------------------------------------------------------------------------------
# Accounts and sessions (passwordless email code).
# Step 2: profile and investigation routes require a session and enforce ownership
# (foreign objects return 404, never 403).
# ---------------------------------------------------------------------------------

def _keyed(secret: str, purpose: str, value: str) -> str:
    return hmac.new(secret.encode(), f"{purpose}:{value}".encode(), sha256).hexdigest()


def account_fingerprint(secret: str, email: str) -> str:
    # Separate domain from identifier fingerprints so the two can never be joined.
    return _keyed(secret, "exposure-intelligence:account-email:v1", email)


def session_digest(secret: str, token: str) -> str:
    return _keyed(secret, "exposure-intelligence:session:v1", token)


def login_code_digest(secret: str, challenge_id: str, code: str) -> str:
    return _keyed(secret, "exposure-intelligence:login-code:v1", f"{challenge_id}:{code}")


def require_same_origin(request: Request) -> None:
    """Require an exact same-origin HTTPS browser request for every state mutation.

    SameSite cookies remain defence in depth. Comparing parsed scheme and authority
    avoids accepting lookalike hosts or same-site sibling subdomains.
    """
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=403, detail="Origin header required")
    try:
        parsed = urlsplit(origin)
        request_host = (request.headers.get("host") or "").casefold()
        origin_host = parsed.netloc.casefold()
        valid = (
            parsed.scheme == request.url.scheme
            and parsed.hostname is not None
            and origin_host == request_host
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        valid = False
    if not valid or request.headers.get("sec-fetch-site", "").lower() == "cross-site":
        raise HTTPException(status_code=403, detail="Cross-origin request refused")


def _secret() -> str:
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    return secret


async def current_session(request: Request):
    """Dependency: resolve the session cookie to an active session, or 401."""
    token = request.cookies.get(SESSION_COOKIE)
    unauthenticated = HTTPException(status_code=401, detail="Authentication required")
    if not token:
        raise unauthenticated
    db, now = d1(), datetime.now(timezone.utc)
    row = await db.prepare(
        """SELECT s.id, s.account_id, s.absolute_expires_at, s.reauthenticated_at FROM sessions s JOIN accounts a ON a.id = s.account_id
           WHERE s.token_digest = ? AND s.revoked_at IS NULL AND a.status = 'active'
             AND s.idle_expires_at > ? AND s.absolute_expires_at > ?"""
    ).bind(session_digest(_secret(), token), now.isoformat(), now.isoformat()).first()
    if not row:
        raise unauthenticated
    idle = min(now + SESSION_IDLE, datetime.fromisoformat(row["absolute_expires_at"]))
    await db.prepare(
        "UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ?"
    ).bind(now.isoformat(), idle.isoformat(), row["id"]).run()
    return {"session_id": row["id"], "account_id": row["account_id"], "reauthenticated_at": row["reauthenticated_at"]}


def require_recent_reauthentication(session: dict) -> None:
    try:
        verified_at = datetime.fromisoformat(session["reauthenticated_at"]) if session.get("reauthenticated_at") else None
        now = datetime.now(timezone.utc)
        recent = bool(
            verified_at
            and verified_at <= now + timedelta(minutes=1)
            and now - verified_at <= REPORT_REAUTH_VALIDITY
        )
    except (TypeError, ValueError):
        recent = False
    if not recent:
        raise HTTPException(
            status_code=428,
            detail="Fresh email or phone verification is required before viewing exposure details",
        )


async def get_owned_profile(db, profile_id: str, account_id: str):
    """Active profile belonging to this account, or 404 (never 403)."""
    profile = await db.prepare(
        """SELECT id, status, created_at, expires_at, retention_class, account_id
           FROM identity_profiles WHERE id = ? AND account_id = ?"""
    ).bind(profile_id, account_id).first()
    if not profile or (profile["expires_at"] and profile["expires_at"] <= now_iso()):
        raise HTTPException(status_code=404, detail="Identity profile not found or expired")
    return profile


async def get_owned_investigation(db, investigation_id: str, account_id: str):
    """Investigation belonging to this account, or 404 (never 403)."""
    row = await db.prepare(
        """SELECT id, status, created_at, completed_at, expires_at, retention_class, account_id
           FROM investigations WHERE id = ? AND account_id = ?"""
    ).bind(investigation_id, account_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Investigation not found or expired")
    return row


@app.post("/v1/auth/login-challenges")
async def create_login_challenge(payload: LoginChallengeRequest, request: Request):
    """Start a login. The response is identical whether or not a code was issued, so it
    cannot be used to probe accounts, eligibility or rate-limit state."""
    require_same_origin(request)
    secret = _secret()
    email = normalise_identifier("email", payload.email)
    fp = account_fingerprint(secret, email)
    db, now = d1(), datetime.now(timezone.utc)
    challenge_id = str(uuid4())
    expires = (now + LOGIN_CODE_TTL).isoformat()
    response = {
        "challenge_id": challenge_id,
        "expires_at": expires,
        "message": "If this address can receive a code, one has been sent.",
    }
    recent = await db.prepare(
        "SELECT COUNT(*) AS count FROM auth_challenges WHERE email_fingerprint = ? AND created_at >= ?"
    ).bind(fp, (now - timedelta(hours=1)).isoformat()).first()
    provider = get_delivery_provider()
    deliverable = provider.can_deliver("email", email)
    ip_ok = await consume_rate_limit(
        db, ip_bucket_key(secret, "login", client_ip(request)), LOGIN_CHALLENGES_PER_IP_HOUR
    )
    if recent["count"] >= LOGIN_CHALLENGES_PER_HOUR or not deliverable or not ip_ok:
        await audit(db, "login_challenge_decoy", detail="rate_limit_or_undeliverable")
        return response  # decoy: nothing stored, nothing sent
    code = f"{secrets.randbelow(1_000_000):06d}"
    await db.batch([
        db.prepare(
            "UPDATE auth_challenges SET consumed_at = ? WHERE email_fingerprint = ? AND consumed_at IS NULL"
        ).bind(now.isoformat(), fp),
        db.prepare(
            """INSERT INTO auth_challenges
               (id, email_fingerprint, code_digest, attempts, expires_at, created_at)
               VALUES (?, ?, ?, 0, ?, ?)"""
        ).bind(challenge_id, fp, login_code_digest(secret, challenge_id, code), expires, now.isoformat()),
    ])
    delivery = await provider.send_code("email", email, code, purpose="login")
    if delivery.get("expose_code"):
        response["development_code"] = delivery["code"]
        response["delivery_provider"] = delivery["provider"]
    return response


@app.post("/v1/auth/login-challenges/{challenge_id}/verify")
async def verify_login_challenge(challenge_id: str, payload: LoginVerifyRequest, request: Request):
    require_same_origin(request)
    secret, db = _secret(), d1()
    now = datetime.now(timezone.utc)
    bad = HTTPException(status_code=400, detail="Incorrect or expired code")
    claimed = await db.prepare(
        """UPDATE auth_challenges SET attempts = attempts + 1
           WHERE id = ? AND consumed_at IS NULL AND attempts < ? AND expires_at > ?
           RETURNING email_fingerprint, code_digest, attempts"""
    ).bind(challenge_id, MAX_CODE_ATTEMPTS, now.isoformat()).first()
    if not claimed:
        raise bad  # unknown, expired, used and locked all look the same
    if not hmac.compare_digest(login_code_digest(secret, challenge_id, payload.code), claimed["code_digest"]):
        if claimed["attempts"] >= MAX_CODE_ATTEMPTS:
            await db.prepare(
                "UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL"
            ).bind(now.isoformat(), challenge_id).run()
        raise bad
    consumed = await db.prepare(
        "UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL RETURNING id"
    ).bind(now.isoformat(), challenge_id).first()
    if not consumed:
        raise bad

    fp = claimed["email_fingerprint"]
    account = await db.prepare("SELECT id, status FROM accounts WHERE email_fingerprint = ?").bind(fp).first()
    if account and account["status"] != "active":
        raise bad
    if not account:
        account = {"id": str(uuid4())}
        await db.prepare(
            "INSERT OR IGNORE INTO accounts (id, email_fingerprint, status, created_at) VALUES (?, ?, 'active', ?)"
        ).bind(account["id"], fp, now.isoformat()).run()
        account = await db.prepare("SELECT id FROM accounts WHERE email_fingerprint = ?").bind(fp).first()

    token = secrets.token_urlsafe(32)
    absolute = now + SESSION_ABSOLUTE
    await db.batch([
        db.prepare("UPDATE accounts SET last_login_at = ? WHERE id = ?").bind(now.isoformat(), account["id"]),
        db.prepare(
            """INSERT INTO sessions (id, account_id, token_digest, created_at, last_seen_at,
                                     idle_expires_at, absolute_expires_at, reauthenticated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)"""
        ).bind(str(uuid4()), account["id"], session_digest(secret, token), now.isoformat(),
               now.isoformat(), (now + SESSION_IDLE).isoformat(), absolute.isoformat(), now.isoformat()),
    ])
    await audit(db, "login_success", account_id=account["id"], object_type="session", detail="passwordless")
    response = JSONResponse({"status": "authenticated", "account_id": account["id"],
                             "expires_at": absolute.isoformat()})
    response.set_cookie(
        SESSION_COOKIE, token, max_age=int(SESSION_ABSOLUTE.total_seconds()),
        path="/", secure=True, httponly=True, samesite="strict",
    )
    return response


@app.post("/v1/exposure-reports/reauth-challenges")
async def create_exposure_report_reauth_challenge(
    payload: ExposureReportReauthRequest,
    request: Request,
    session=Depends(current_session),
):
    require_same_origin(request)
    db = d1()
    profile = await get_owned_profile(db, payload.profile_id, session["account_id"])
    identifier = await db.prepare(
        """SELECT id,identifier_kind,identifier_fingerprint,fingerprint_key_version,ownership_status
           FROM identity_identifiers WHERE id=? AND profile_id=?"""
    ).bind(payload.identifier_id, profile["id"]).first()
    if not identifier or identifier["ownership_status"] != "verified":
        raise HTTPException(status_code=403, detail="Choose an identifier already verified on your own profile")
    kind = identifier["identifier_kind"]
    value = normalise_identifier(kind, payload.identifier_value)
    candidate = identity_fingerprint(kind, value, identifier["fingerprint_key_version"])
    if not hmac.compare_digest(candidate, identifier["identifier_fingerprint"]):
        raise HTTPException(status_code=403, detail="The supplied value does not match your verified identifier")

    secret = _secret()
    provider = get_delivery_provider()
    if not provider.can_deliver(kind, value):
        raise HTTPException(status_code=503, detail="A verification delivery provider is not configured for this channel")
    identifier_bucket = _keyed(
        secret, "exposure-intelligence:ratelimit-identifier:report-reauth:v1",
        f"{kind}:{fingerprint(kind, value, secret)}",
    )
    account_bucket = _keyed(
        secret, "exposure-intelligence:ratelimit-account:report-reauth:v1",
        session["account_id"],
    )
    client_ip = request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "unknown")
    ip_bucket = _keyed(secret, "exposure-intelligence:ratelimit-ip:report-reauth:v1", client_ip)
    if not await consume_rate_limit(db, identifier_bucket, REPORT_REAUTH_PER_IDENTIFIER_HOUR):
        raise HTTPException(status_code=429, detail="Fresh verification limit reached for this identifier")
    if not await consume_rate_limit(db, account_bucket, REPORT_REAUTH_PER_ACCOUNT_HOUR):
        raise HTTPException(status_code=429, detail="Fresh verification limit reached for this account")
    if not await consume_rate_limit(db, ip_bucket, REPORT_REAUTH_PER_IP_HOUR):
        raise HTTPException(status_code=429, detail="Fresh verification limit reached for this connection")

    challenge_id = str(uuid4())
    code = f"{secrets.randbelow(1_000_000):06d}"
    code_digest = _keyed(secret, "exposure-intelligence:report-reauth-code:v1", f"{challenge_id}:{code}")
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=10)
    await db.prepare(
        """INSERT INTO exposure_report_reauth_challenges
           (id,account_id,session_id,identifier_id,code_digest,attempts,expires_at,created_at)
           VALUES (?,?,?,?,?,0,?,?)"""
    ).bind(challenge_id, session["account_id"], session["session_id"], identifier["id"],
           code_digest, expires.isoformat(), now.isoformat()).run()
    try:
        delivery = await provider.send_code(kind, value, code, "exposure_report_reauthentication")
    except HTTPException:
        await db.prepare(
            "UPDATE exposure_report_reauth_challenges SET consumed_at=? WHERE id=?"
        ).bind(now.isoformat(), challenge_id).run()
        await release_rate_limit(db, identifier_bucket)
        await release_rate_limit(db, account_bucket)
        await release_rate_limit(db, ip_bucket)
        raise
    await audit(db, "exposure_report_reauth_challenge_created",
                account_id=session["account_id"], object_type="session",
                object_id=session["session_id"], detail=kind)
    return {
        "challenge_id": challenge_id,
        "channel": kind,
        "expires_at": expires.isoformat(),
        "delivery": delivery,
        "development_code": code if dev_codes_allowed() else None,
    }


@app.post("/v1/exposure-reports/reauth-challenges/{challenge_id}/verify")
async def verify_exposure_report_reauth_challenge(
    challenge_id: str,
    payload: VerificationCodeRequest,
    request: Request,
    session=Depends(current_session),
):
    require_same_origin(request)
    db = d1()
    now = datetime.now(timezone.utc)
    challenge = await db.prepare(
        """SELECT id,code_digest,attempts,expires_at FROM exposure_report_reauth_challenges
           WHERE id=? AND account_id=? AND session_id=? AND consumed_at IS NULL"""
    ).bind(challenge_id, session["account_id"], session["session_id"]).first()
    if not challenge:
        raise HTTPException(status_code=404, detail="Verification challenge not found or already used")
    if datetime.fromisoformat(challenge["expires_at"]) <= now:
        raise HTTPException(status_code=410, detail="Verification challenge expired")
    if int(challenge["attempts"]) >= 5:
        raise HTTPException(status_code=429, detail="Too many incorrect verification attempts")
    expected = _keyed(_secret(), "exposure-intelligence:report-reauth-code:v1",
                      f"{challenge_id}:{payload.code}")
    if not hmac.compare_digest(expected, challenge["code_digest"]):
        await db.prepare(
            "UPDATE exposure_report_reauth_challenges SET attempts=attempts+1 WHERE id=?"
        ).bind(challenge_id).run()
        raise HTTPException(status_code=400, detail="Verification code is incorrect")
    now_s = now.isoformat()
    await db.batch([
        db.prepare(
            "UPDATE exposure_report_reauth_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL"
        ).bind(now_s, challenge_id),
        db.prepare(
            "UPDATE sessions SET reauthenticated_at=? WHERE id=? AND account_id=? AND revoked_at IS NULL"
        ).bind(now_s, session["session_id"], session["account_id"]),
    ])
    await audit(db, "exposure_report_reauthenticated", account_id=session["account_id"],
                object_type="session", object_id=session["session_id"], detail="one_time_code")
    return {"status": "reauthenticated", "valid_for_seconds": int(REPORT_REAUTH_VALIDITY.total_seconds())}


@app.get("/v1/auth/session")
async def read_session(session=Depends(current_session)):
    verified_at = session.get("reauthenticated_at")
    expires_at = None
    if verified_at:
        try:
            expires_at = (datetime.fromisoformat(verified_at) + REPORT_REAUTH_VALIDITY).isoformat()
        except (TypeError, ValueError):
            verified_at = None
    return {
        "authenticated": True,
        "account_id": session["account_id"],
        "report_access_authorised": bool(verified_at and expires_at and datetime.fromisoformat(expires_at) > datetime.now(timezone.utc)),
        "report_access_expires_at": expires_at,
    }


def _admin_account_ids() -> set[str]:
    raw = str(getattr(worker_env, "EI_ADMIN_ACCOUNT_IDS", "") or "")
    return {value.strip() for value in raw.split(",") if value.strip()}


async def require_admin(session=Depends(current_session)):
    """Admin access is an explicit server-side account allowlist, never a UI flag."""
    if not _admin_account_ids() or session["account_id"] not in _admin_account_ids():
        raise HTTPException(status_code=403, detail="Administrator access required")
    return session


@app.get("/admin", include_in_schema=False)
async def private_admin_page(session=Depends(current_session)):
    # The page contains no privileged data or credentials. Every data/action API
    # below independently enforces the authenticated administrator allowlist.
    asset_response = await worker_env.ASSETS.fetch("https://assets.local/admin.html")
    return Response(content=await asset_response.bytes(), status_code=asset_response.status,
                    headers={"Cache-Control": "no-store"})


@app.get("/v1/admin/source-intelligence")
async def admin_source_intelligence(session=Depends(require_admin)):
    db = d1()
    candidates = (await db.prepare(
        """SELECT candidate_id,run_id,display_name,channel_name,source_category,source_url,
                  operator_name,summary,relevance_score,credibility_score,access_risk,
                  permission_signal,evidence_json,ai_reasoning,review_status,
                  verification_status,verification_checked_at,verification_http_status,
                  verification_content_type,source_kind,classification_confidence,created_at
           FROM source_discovery_candidates
           ORDER BY CASE review_status WHEN 'pending' THEN 0 ELSE 1 END,
                    relevance_score DESC,created_at DESC LIMIT 100"""
    ).all()).results
    sources = (await db.prepare(
        """SELECT s.source_id,s.display_name,s.channel_name,s.operator_name,s.source_url,s.permission_status,
                  s.enabled,s.permitted_purposes_json,s.permission_basis,s.terms_url,s.retention_policy,
                  s.attribution_template,s.last_reviewed_at,s.review_due_at,s.independence_group,s.independence_reviewed_at,s.independence_reviewed_by,s.created_at,
                  p.poll_interval_minutes,p.next_poll_at,p.last_attempt_at,p.last_success_at,
                  p.consecutive_failures,p.last_status
           FROM source_registry s
           LEFT JOIN public_breach_report_poll_state p ON p.source_id=s.source_id
           WHERE s.source_type='public'
           ORDER BY s.enabled DESC,s.display_name LIMIT 100"""
    ).all()).results
    research_sources = (await db.prepare(
        """SELECT source_id,display_name,channel_name,operator_name,source_type,source_url,
                  permission_status,enabled,permitted_purposes_json,permission_basis,terms_url,
                  retention_policy,attribution_template,collection_method,last_reviewed_at,review_due_at,independence_group,independence_reviewed_at,independence_reviewed_by,created_at
           FROM source_registry
           WHERE source_type='community' AND permitted_purposes_json LIKE '%incident_research%'
           ORDER BY enabled DESC,display_name LIMIT 100"""
    ).all()).results
    research_assessments = (await db.prepare(
        """SELECT a.assessment_id,a.source_id,a.generated_at,a.model,a.assessment_status,
                  a.recommendation,a.risk_level,a.summary,a.findings_json,a.proposed_scope_json,
                  a.excluded_data_json,a.unknowns_json,a.citations_json,a.reviewed_by,a.reviewed_at
           FROM incident_source_ai_assessments a
           WHERE a.generated_at=(SELECT MAX(x.generated_at) FROM incident_source_ai_assessments x
                                 WHERE x.source_id=a.source_id)
           ORDER BY a.generated_at DESC LIMIT 100"""
    ).all()).results
    reports = (await db.prepare(
        """SELECT observation_id,source_id,source_reference,feed_url,report_url,publisher,title,
                  report_type,organisation_label,incident_date,published_at,review_status,
                  reviewer_id,reviewer_note,reviewed_at,first_observed_at,last_observed_at
           FROM public_breach_report_observations
           WHERE review_status='pending'
           ORDER BY COALESCE(published_at,first_observed_at) DESC LIMIT 100"""
    ).all()).results
    runs = (await db.prepare(
        """SELECT run_id,campaign,categories_json,model,status,candidate_count,created_at
           FROM source_discovery_runs ORDER BY created_at DESC LIMIT 20"""
    ).all()).results
    return {
        "account_id": session["account_id"],
        "counts": {
            "pending_candidates": sum(1 for row in candidates if row["review_status"] == "pending"),
            "approved_sources": sum(1 for row in sources if row["permission_status"] == "approved"),
            "active_sources": sum(1 for row in sources if int(row["enabled"]) == 1),
            "pending_reports": len(reports),
        },
        "candidates": [dict(row) for row in candidates],
        "sources": [dict(row) for row in sources],
        "research_sources": [dict(row) for row in research_sources],
        "research_assessments": [dict(row) for row in research_assessments],
        "pending_reports": [dict(row) for row in reports],
        "discovery_runs": [dict(row) for row in runs],
    }


@app.post("/v1/admin/discovery/runs")
async def admin_create_discovery_run(payload: source_discovery_module.DiscoveryRequest,
                                     request: Request, session=Depends(require_admin)):
    require_same_origin(request)
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_discovery_module.create_discovery_run(payload, authorization="Bearer " + token)


@app.post("/v1/admin/discovery-candidates/{candidate_id}/verify")
async def admin_verify_discovery_candidate(candidate_id: str, request: Request,
                                           session=Depends(require_admin)):
    require_same_origin(request)
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_discovery_module.verify_discovery_candidate(
        candidate_id, authorization="Bearer " + token
    )


@app.post("/v1/admin/discovery-candidates/{candidate_id}/ai-assessment")
async def admin_ai_assess_discovery_candidate(candidate_id: str, request: Request,
                                              session=Depends(require_admin)):
    require_same_origin(request)
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_governance_module.ai_assess_candidate(
        candidate_id, authorization="Bearer " + token
    )


@app.post("/v1/admin/discovery-candidates/{candidate_id}/ai-assessment/retry")
async def admin_retry_ai_assessment(candidate_id: str, request: Request,
                                    session=Depends(require_admin)):
    require_same_origin(request)
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_governance_module.retry_discovery_candidate_ai_assessment(
        candidate_id, authorization="Bearer " + token
    )


@app.post("/v1/admin/discovery-candidates/{candidate_id}/assess")
async def admin_assess_discovery_candidate(candidate_id: str,
        payload: source_governance_module.SourceAssessment, request: Request,
        session=Depends(require_admin)):
    require_same_origin(request)
    payload.reviewer_id = str(payload.reviewer_id).strip()
    # The signed-in administrator identity is authoritative; do not trust a
    # reviewer identity supplied by browser JavaScript.
    payload.reviewer_id = "account:" + session["account_id"]
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_governance_module.assess_candidate(
        candidate_id, payload, authorization="Bearer " + token
    )


@app.post("/v1/admin/sources/{source_id}/independence")
async def admin_review_source_independence(
        source_id: str, payload: source_governance_module.SourceIndependenceReview,
        request: Request, session=Depends(require_admin)):
    require_same_origin(request)
    return await source_governance_module.review_source_independence(
        source_id, payload, reviewer_id="account:" + session["account_id"]
    )


@app.post("/v1/admin/sources/{source_id}/activate")
async def admin_activate_source(source_id: str, payload: dict, request: Request,
                                session=Depends(require_admin)):
    require_same_origin(request)
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Activation rationale is required")
    payload = {"reviewer_id": "account:" + session["account_id"],
               "reviewer_note": payload.get("reviewer_note", "")}
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_governance_module.activate_source(
        source_id, payload, authorization="Bearer " + token
    )




@app.post("/v1/admin/incident-research-sources")
async def admin_register_incident_research_source(
        payload: source_governance_module.IncidentResearchSourceRegistration,
        request: Request, session=Depends(require_admin)):
    require_same_origin(request)
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_governance_module.register_incident_research_source(
        payload, authorization="Bearer " + token,
        reviewer_id="account:" + session["account_id"]
    )


@app.post("/v1/admin/incident-research-sources/{source_id}/activate")
async def admin_activate_incident_research_source(source_id: str, payload: dict,
        request: Request, session=Depends(require_admin)):
    require_same_origin(request)
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Activation rationale is required")
    payload = {"reviewer_id": "account:" + session["account_id"],
               "reviewer_note": payload.get("reviewer_note", "")}
    token = str(getattr(worker_env, "EI_SOURCE_DISCOVERY_TOKEN", "") or "")
    return await source_governance_module.activate_incident_research_source(
        source_id, payload, authorization="Bearer " + token
    )


@app.post("/v1/admin/incident-research-sources/{source_id}/ai-assessment")
async def admin_generate_incident_source_assessment(source_id: str, request: Request,
        session=Depends(require_admin)):
    require_same_origin(request)
    return await incident_source_assessment_module.generate_assessment(source_id)


@app.post("/v1/admin/incident-research-sources/{source_id}/ai-decision")
async def admin_decide_incident_source_assessment(source_id: str, payload: dict,
        request: Request, session=Depends(require_admin)):
    require_same_origin(request)
    return await incident_source_assessment_module.decide_assessment(
        source_id, payload, reviewer_id="account:" + session["account_id"]
    )


@app.post("/v1/admin/breach-reports/{observation_id}/review")
async def admin_review_breach_report(observation_id: str, payload: dict,
                                     request: Request, session=Depends(require_admin)):
    require_same_origin(request)
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Review decision is required")
    payload = {**payload, "reviewer_id": "account:" + session["account_id"]}
    token = str(getattr(worker_env, "EI_PUBLIC_BREACH_REPORT_TOKEN", "") or "")
    return await public_breach_report_module.review_public_breach_report(
        observation_id, payload, authorization="Bearer " + token
    )


@app.post("/v1/auth/logout")
async def logout(request: Request, session=Depends(current_session)):
    require_same_origin(request)
    db = d1()
    await db.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ?").bind(now_iso(), session["session_id"]).run()
    await audit(db, "logout", account_id=session["account_id"], object_type="session", object_id=session["session_id"])
    response = JSONResponse({"status": "logged_out"})
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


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


def assess_evidence_quality(match: dict) -> dict:
    """Deterministic completeness checks, not a claim that evidence is true."""
    evidence_fields = ("exposure_type", "summary", "confidence", "severity")
    provenance_fields = ("source_reference",)
    date_present = bool(match.get("breach_date"))
    evidence = round(100 * sum(bool(match.get(k) is not None and match.get(k) != "") for k in evidence_fields) / len(evidence_fields))
    provenance = round(100 * sum(bool(match.get(k)) for k in provenance_fields) / len(provenance_fields))
    return {
        "evidence_completeness": evidence,
        "provenance_completeness": provenance,
        "date_quality": 100 if date_present else 0,
        # Confidence values are not statistically calibrated for the synthetic fixture.
        "confidence_calibration_status": "fixture_only" if match.get("source_type") == "synthetic" else "uncalibrated",
    }


def validate_adapter_match(match: dict) -> bool:
    """Reject malformed or over-broad adapter payloads before persistence."""
    if not isinstance(match, dict):
        return False
    required = ("exposure_type", "summary", "confidence", "severity", "source_reference", "remediation")
    if any(key not in match for key in required):
        return False
    if not isinstance(match["confidence"], int) or not 0 <= match["confidence"] <= 100:
        return False
    if match["severity"] not in {"low", "medium", "high", "critical"}:
        return False
    if not isinstance(match["summary"], str) or len(match["summary"]) > 1000:
        return False
    if not isinstance(match["source_reference"], str) or len(match["source_reference"]) > 256:
        return False
    if not isinstance(match["remediation"], list) or len(match["remediation"]) > 10:
        return False
    if "data_classes" in match and (
        not isinstance(match["data_classes"], list) or len(match["data_classes"]) > 40
        or not all(isinstance(c, str) and len(c) <= 40 for c in match["data_classes"])
    ):
        return False
    # Never persist credential material or arbitrary adapter fields.
    forbidden = {"password", "credential", "cookie", "session", "token", "raw_record", "dump"}
    return not any(str(key).casefold() in forbidden for key in match)


@app.post("/v1/sources/webz/test")
async def test_webz_connector(
    payload: WebzTestRequest, request: Request, session=Depends(current_session)
):
    """One-shot Webz.io diagnostic. Results are returned minimally and never persisted."""
    require_same_origin(request)
    require_recent_reauthentication(session)
    secret = getattr(worker_env, "WEBZ_API_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Webz.io API secret is not configured")
    value = normalise_identifier("email", payload.value)
    hmac_secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not hmac_secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")

    db = d1()
    owned_rows = await db.prepare(
        """SELECT i.identifier_fingerprint, i.fingerprint_key_version FROM identity_identifiers i
           JOIN identity_profiles p ON p.id = i.profile_id
           WHERE p.account_id = ? AND p.status = 'active'
             AND i.identifier_kind = 'email' AND i.ownership_status = 'verified'
             AND (p.expires_at IS NULL OR p.expires_at > ?)"""
    ).bind(session["account_id"], now_iso()).all()
    owned = any(
        hmac.compare_digest(identity_fingerprint("email", value, row["fingerprint_key_version"]), row["identifier_fingerprint"])
        for row in owned_rows.results
    )
    if not owned:
        raise HTTPException(status_code=403, detail="Verify control of this email on your own identity profile before running a provider diagnostic")

    account_key = _keyed(
        hmac_secret, "exposure-intelligence:ratelimit-account:webz-test:v1",
        session["account_id"]
    )
    identifier_bucket = _keyed(
        hmac_secret, "exposure-intelligence:ratelimit-identifier:webz-test:v1",
        f"email:{fingerprint('email', value, hmac_secret)}"
    )
    diagnostic_limit = 3
    if not await consume_rate_limit(db, identifier_bucket, diagnostic_limit):
        raise HTTPException(status_code=429, detail="Provider diagnostic limit reached for this verified identifier; try again later")
    if not await consume_rate_limit(db, account_key, diagnostic_limit):
        limit_status = await rate_limit_status(db, account_key, diagnostic_limit)
        raise HTTPException(status_code=429, detail={
            "message": "Webz.io diagnostic limit reached. No provider request was made.",
            **limit_status,
        })

    # Webz.io's account-enabled exact-email lookup is /breaches/getEmail.
    # /breaches is the domain-search endpoint and rejects personal email domains.
    # Keep the provider token in the query string, but never log or return this URL.
    from urllib.parse import urlencode
    crawled_from_ms = int((datetime.now(timezone.utc) - timedelta(days=365)).timestamp() * 1000)
    query = urlencode({
        "token": secret,
        "email": value,
        "crawled_from": crawled_from_ms,
        "sort_by": "crawled",
        "order_by": "desc",
        "size": 5,
    })
    url = f"https://api.webz.io/breaches/getEmail?{query}"
    started = datetime.now(timezone.utc)
    stage = "request"
    try:
        # Python Workers exposes the Fetch options as keyword arguments.
        # Passing a JavaScript-style options dict as the second positional argument
        # can fail at the Python-to-JavaScript FFI boundary with TypeError.
        response = await fetch(
            url,
            method="GET",
            headers={"Accept": "application/json"},
            cache="no-store",
            redirect="manual",
        )
        status = int(response.status)
        if status != 200:
            error_map = {
                400: "invalid_query_or_time_filter",
                401: "invalid_token_or_missing_data_breaches_permission",
                402: "email_or_domain_verification_required",
                403: "domain_not_authorised_or_raw_mode_not_permitted",
                404: "endpoint_or_token_resource_not_found",
                429: "rate_limit_or_credit_exhausted",
            }
            await audit(
                db, "webz_test_completed", account_id=session["account_id"],
                object_type="source_test", detail=f"http_{status}"
            )
            return {
                "provider": "webz.io", "status": "error", "http_status": status,
                "error_code": error_map.get(status, "provider_request_failed"),
                "duration_ms": int((datetime.now(timezone.utc) - started).total_seconds() * 1000),
                "persisted": False,
            }
        if 300 <= status < 400:
            return {
                "provider": "webz.io", "status": "error", "http_status": status,
                "error_code": "unexpected_provider_redirect", "persisted": False,
            }
        stage = "response_json"
        payload_out = await response.json()
        if not isinstance(payload_out, dict) or not isinstance(payload_out.get("records", []), list):
            raise ValueError("Unexpected Webz.io response shape")
    except Exception as exc:
        # No HTTP response means the request did not demonstrably reach Webz.io.
        # Refund the local diagnostic slot so runtime/transport failures do not exhaust it.
        await release_rate_limit(db, account_key)
        await release_rate_limit(db, identifier_bucket)
        # Do not expose exception text: it may contain the URL and API token.
        await audit(
            db, "webz_test_completed", account_id=session["account_id"],
            object_type="source_test", detail=f"transport_{type(exc).__name__[:40]}"
        )
        return {
            "provider": "webz.io", "status": "error",
            "error_code": "provider_unreachable_or_invalid_response" if stage == "request" else "provider_response_invalid",
            "error_stage": stage,
            "error_class": type(exc).__name__[:80],
            "persisted": False,
        }

    records = payload_out.get("records", [])
    previews = []
    for record in records[:10]:
        if not isinstance(record, dict):
            continue
        breach = record.get("breach_info") if isinstance(record.get("breach_info"), dict) else {}
        device = record.get("device_info") if isinstance(record.get("device_info"), dict) else {}
        source = record.get("publication_source_info") if isinstance(record.get("publication_source_info"), dict) else {}
        assets = breach.get("compromised_assets", [])
        if not isinstance(assets, list):
            assets = []
        record_type = str(record.get("type") or "unknown")[:40]
        previews.append({
            "record_id": str(record.get("uuid") or breach.get("uuid") or "")[:80],
            "record_type": record_type,
            "sub_type": str(record.get("sub_type") or "")[:60],
            "breach_name": str(breach.get("breach_name") or "")[:160],
            "breach_domain": str(breach.get("breach_domain") or record.get("login_domain") or "")[:160],
            "breach_date": str(breach.get("breach_date") or device.get("exfiltration_date") or "")[:40] or None,
            "crawled_date": str(record.get("crawled_date") or "")[:40] or None,
            "data_classes": [str(item)[:40] for item in assets[:20] if isinstance(item, str)],
            "source_domain": str(source.get("site_domain") or "")[:160],
            "published_date": str(source.get("published_date") or "")[:40] or None,
            "is_premium": bool(source.get("is_premium", False)),
        })

    # Store only a short-lived, pseudonymous evidence summary for this explicitly
    # requested personal diagnostic. Never persist provider payloads or exposed values.
    identifier_fingerprint = fingerprint("email", value, hmac_secret)
    category_map = {
        "email": "email_address", "emails": "email_address", "email_address": "email_address",
        "password": "password", "passwords": "password", "username": "username",
        "usernames": "username", "phone": "phone_number", "phones": "phone_number",
        "phone_numbers": "phone_number", "full_name": "full_name", "names": "full_name",
        "date_of_birth": "date_of_birth", "dob": "date_of_birth",
        "address": "physical_address", "addresses": "physical_address",
        "physical_address": "physical_address", "payment_card": "payment_card",
        "payment_cards": "payment_card", "credit_card": "payment_card",
        "credit_cards": "payment_card", "bank_account": "bank_account",
        "bank_accounts": "bank_account", "passport": "passport",
        "drivers_licence": "drivers_licence", "government_id": "government_id",
        "ip_address": "ip_address", "ip_addresses": "ip_address",
    }
    expires_at = (datetime.now(timezone.utc) + RESULT_TTL).isoformat()
    evidence_statements = []
    for record in records[:50]:
        if not isinstance(record, dict):
            continue
        breach = record.get("breach_info") if isinstance(record.get("breach_info"), dict) else {}
        assets = breach.get("compromised_assets", [])
        if not isinstance(assets, list):
            assets = []
        classes = sorted({category_map[item.strip().casefold()] for item in assets
                          if isinstance(item, str) and item.strip().casefold() in category_map})
        record_ref = str(record.get("uuid") or breach.get("uuid") or "")[:80]
        if not record_ref:
            continue
        evidence_statements.append(db.prepare(
            """INSERT INTO source_test_evidence
               (evidence_id, account_id, source_id, identifier_fingerprint, source_reference,
                breach_name, breach_domain, breach_date, crawled_at, data_classes_json,
                evidence_basis, created_at, expires_at)
               VALUES (?, ?, 'webz-test', ?, ?, ?, ?, ?, ?, ?, 'provider_category_metadata', ?, ?)
               ON CONFLICT(account_id, identifier_fingerprint, source_reference) DO UPDATE SET
                 breach_name=excluded.breach_name, breach_domain=excluded.breach_domain,
                 breach_date=excluded.breach_date, crawled_at=excluded.crawled_at,
                 data_classes_json=excluded.data_classes_json,
                 created_at=excluded.created_at, expires_at=excluded.expires_at"""
        ).bind(
            str(uuid4()), session["account_id"], identifier_fingerprint, record_ref,
            str(breach.get("breach_name") or "")[:160],
            str(breach.get("breach_domain") or record.get("login_domain") or "")[:160],
            str(breach.get("breach_date") or "")[:40] or None,
            str(record.get("crawled_date") or "")[:40] or None,
            json.dumps(classes), now_iso(), expires_at
        ))
    if evidence_statements:
        await db.batch(evidence_statements)

    await audit(
        db, "webz_test_completed", account_id=session["account_id"],
        object_type="source_test",
        detail=f"matches:{len(records)};verified:{payload_out.get('totalResultsVerified')}"
    )
    return {
        "provider": "webz.io",
        "status": "success",
        "http_status": status,
        **(await rate_limit_status(db, account_key, diagnostic_limit)),
        "query_scope": "exact_email",
        "time_window": "provider_default_last_365_days",
        "total_results": payload_out.get("totalResults", len(records)),
        "records_returned": len(records),
        "more_results_available": payload_out.get("moreResultsAvailable", 0),
        "total_results_verified": payload_out.get("totalResultsVerified"),
        "requests_left": payload_out.get("requestsLeft"),
        "duration_ms": int((datetime.now(timezone.utc) - started).total_seconds() * 1000),
        "preview": previews,
        "preview_limit": 10,
        "persisted": bool(evidence_statements),
        "evidence_ingested": len(evidence_statements),
        "evidence_expires_at": expires_at if evidence_statements else None,
        "notice": "Only pseudonymous source metadata and controlled data categories were stored for four hours. Credential values, email addresses, device identifiers and raw source records were not stored.",
    }


@app.post("/v1/source-candidates")
async def submit_source_candidate(
    payload: SourceCandidateRequest, request: Request, session=Depends(current_session)
):
    """Submit a metadata-only source suggestion; this does not approve or query it."""
    require_same_origin(request)
    allowed_kinds = {"email", "phone", "username", "name"}
    allowed_purposes = {"investigation_matching", "development_testing", "quality_assurance", "monitoring"}
    if any(kind not in allowed_kinds for kind in payload.proposed_identifier_kinds):
        raise HTTPException(status_code=422, detail="Unsupported proposed identifier kind")
    if any(purpose not in allowed_purposes for purpose in payload.proposed_purposes):
        raise HTTPException(status_code=422, detail="Unsupported proposed purpose")
    if payload.source_url:
        parsed = urlsplit(payload.source_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise HTTPException(status_code=422, detail="Source URL must be an HTTPS URL")
    candidate_id, created_at = str(uuid4()), now_iso()
    await d1().prepare(
        """INSERT INTO source_candidates
           (candidate_id, display_name, source_type, operator_name, source_url,
            discovery_method, discovery_notes, assessment_status,
            proposed_identifier_kinds_json, proposed_purposes_json,
            created_at, updated_at, submitted_by_account_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'discovered', ?, ?, ?, ?, ?)"""
    ).bind(
        candidate_id, payload.display_name.strip(), payload.source_type,
        payload.operator_name.strip() or None, payload.source_url.strip() or None,
        payload.discovery_method.strip(), payload.discovery_notes.strip(),
        json.dumps(sorted(set(payload.proposed_identifier_kinds))),
        json.dumps(sorted(set(payload.proposed_purposes))),
        created_at, created_at, session["account_id"],
    ).run()
    await audit(d1(), "source_candidate_submitted", account_id=session["account_id"],
                object_type="source_candidate", object_id=candidate_id,
                detail="metadata_only")
    return {"candidate_id": candidate_id, "assessment_status": "discovered", "created_at": created_at}


@app.get("/v1/source-candidates")
async def list_source_candidates(session=Depends(current_session)):
    rows = await d1().prepare(
        """SELECT candidate_id, display_name, source_type, operator_name, source_url,
                  discovery_method, discovery_notes, assessment_status, submitted_by_account_id,
                  proposed_identifier_kinds_json, proposed_purposes_json, created_at, updated_at
           FROM source_candidates ORDER BY created_at DESC"""
    ).all()
    candidates = []
    for row in rows.results:
        item = dict(row)
        item["proposed_identifier_kinds"] = json.loads(item.pop("proposed_identifier_kinds_json") or "[]")
        item["proposed_purposes"] = json.loads(item.pop("proposed_purposes_json") or "[]")
        candidates.append(item)
    return {"candidates": candidates, "count": len(candidates)}


@app.get("/v1/sources/operations")
async def source_operations(session=Depends(current_session)):
    db = d1()
    rows = await db.prepare(
        """SELECT s.source_id, s.display_name, s.permission_status, s.enabled,
                  (SELECT status FROM source_health_events h WHERE h.source_id=s.source_id
                   ORDER BY observed_at DESC LIMIT 1) AS latest_health,
                  (SELECT observed_at FROM source_health_events h WHERE h.source_id=s.source_id
                   ORDER BY observed_at DESC LIMIT 1) AS last_health_at,
                  (SELECT status FROM source_ingestion_runs r WHERE r.source_id=s.source_id
                   ORDER BY started_at DESC LIMIT 1) AS latest_run_status,
                  (SELECT completed_at FROM source_ingestion_runs r WHERE r.source_id=s.source_id
                   ORDER BY started_at DESC LIMIT 1) AS last_run_at,
                  (SELECT AVG(evidence_completeness) FROM source_evidence_quality q
                   WHERE q.source_id=s.source_id) AS avg_evidence_completeness,
                  (SELECT AVG(provenance_completeness) FROM source_evidence_quality q
                   WHERE q.source_id=s.source_id) AS avg_provenance_completeness
           FROM source_registry s ORDER BY s.display_name"""
    ).all()
    return {"sources": [dict(row) for row in rows.results], "count": len(rows.results)}


@app.get("/v1/sources")
async def list_sources(session=Depends(current_session)):
    """Return the account-visible source catalogue, not raw source records or credentials."""
    rows = await d1().prepare(
        """SELECT source_id, display_name, source_type, operator_name, description,
                  permission_status, enabled, supported_identifier_kinds_json,
                  permitted_purposes_json, collection_method, permission_basis,
                  terms_url, source_url, geographic_scope, data_location,
                  retention_policy, attribution_template, last_reviewed_at, review_due_at
           FROM source_registry ORDER BY source_type, display_name"""
    ).all()
    result = []
    for row in rows.results:
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        item["supported_identifier_kinds"] = json.loads(item.pop("supported_identifier_kinds_json") or "[]")
        item["permitted_purposes"] = json.loads(item.pop("permitted_purposes_json") or "[]")
        adapter_connected = any(adapter.source_id == item["source_id"] for adapter in SOURCE_ADAPTERS)
        if item["source_type"] == "synthetic":
            policy_eligible = item["permission_status"] == "synthetic_only"
        else:
            try:
                review_in_date = bool(
                    item["review_due_at"] and
                    datetime.fromisoformat(item["review_due_at"].replace("Z", "+00:00")) > datetime.now(timezone.utc)
                )
            except (TypeError, ValueError):
                review_in_date = False
            policy_eligible = bool(
                item["permission_status"] == "approved" and item["permission_basis"]
                and item["terms_url"] and item["last_reviewed_at"] and review_in_date
            )
        item["adapter_connected"] = adapter_connected
        item["currently_eligible"] = bool(item["enabled"] and policy_eligible)
        item["active_for_matching"] = bool(item["currently_eligible"] and adapter_connected)
        result.append(item)
    return {
        "sources": result,
        "count": len(result),
        "live_sources_connected": any(
            item["active_for_matching"] and item["source_type"] != "synthetic" for item in result
        ),
    }


@app.post("/v1/investigations")
async def create_investigation(
    payload: InvestigationRequest, request: Request, session=Depends(current_session)
):
    require_same_origin(request)
    require_recent_reauthentication(session)
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")

    db = d1()
    account_key = _keyed(secret, "exposure-intelligence:ratelimit-account:investigation:v1", session["account_id"])
    if not await consume_rate_limit(db, account_key, INVESTIGATIONS_PER_ACCOUNT_HOUR):
        await audit(db, "investigation_rate_limited", account_id=session["account_id"], detail="account")
        raise HTTPException(status_code=429, detail="Investigation limit reached; try again later")
    if not await consume_rate_limit(db, ip_bucket_key(secret, "investigation", client_ip(request)), INVESTIGATIONS_PER_IP_HOUR):
        await audit(db, "investigation_rate_limited", account_id=session["account_id"], detail="ip")
        raise HTTPException(status_code=429, detail="Investigation limit reached; try again later")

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

    synthetic_only = (
        str(getattr(worker_env, "ENVIRONMENT", "")).lower() == "development"
        and str(getattr(worker_env, "ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS", "")).lower() == "true"
        and all(
            (item["kind"] == "email" and item["value"].endswith(".test"))
            or (item["kind"] == "phone" and re.sub(r"\\D", "", item["value"]) == "61400000000")
            or (item["kind"] == "username" and item["value"] == "alice-demo")
            for item in normalised
        )
    )
    verified_key_versions_by_identifier = {}
    if not synthetic_only:
        for item in normalised:
            if item["kind"] not in {"email", "phone"}:
                raise HTTPException(status_code=422, detail="Only verified email and phone identifiers can be checked")
            verified_rows = await db.prepare(
                """SELECT i.identifier_fingerprint, i.fingerprint_key_version FROM identity_identifiers i
                   JOIN identity_profiles p ON p.id = i.profile_id
                   WHERE p.account_id = ? AND p.status = 'active'
                     AND i.identifier_kind = ? AND i.ownership_status = 'verified'
                     AND (p.expires_at IS NULL OR p.expires_at > ?)"""
            ).bind(session["account_id"], item["kind"], now_iso()).all()
            matching_key_versions = set()
            for row in verified_rows.results:
                key_version = row["fingerprint_key_version"]
                if not key_version:
                    continue
                try:
                    candidate = identity_fingerprint(item["kind"], item["value"], key_version)
                except HTTPException:
                    # A version whose key has been retired cannot be revalidated.
                    continue
                if hmac.compare_digest(candidate, row["identifier_fingerprint"]):
                    matching_key_versions.add(str(key_version))
            matching_key_versions = sorted(matching_key_versions)
            if not matching_key_versions:
                raise HTTPException(status_code=403, detail="Only identifiers verified on your own identity profile can be checked")
            # Retain the versions actually recorded on this account's verified rows.
            verified_key_versions_by_identifier[(item["kind"], item["value"])] = matching_key_versions
            identifier_bucket = _keyed(
                secret, "exposure-intelligence:ratelimit-identifier:investigation:v1",
                f"{item['kind']}:{fingerprint(item['kind'], item['value'], secret)}"
            )
            if not await consume_rate_limit(db, identifier_bucket, IDENTIFIER_INVESTIGATIONS_PER_HOUR):
                await audit(db, "investigation_rate_limited", account_id=session["account_id"], detail="identifier")
                raise HTTPException(status_code=429, detail="Investigation limit reached for this identifier; try again later")

    investigation_id = str(uuid4())
    created_at = now_iso()
    expires = (datetime.now(timezone.utc) + RESULT_TTL).isoformat()
    identifiers = []
    statements = []

    for item in normalised:
        index_key_versions = verified_key_versions_by_identifier.get(
            (item["kind"], item["value"]), []
        )
        if synthetic_only and item["kind"] in {"email", "phone"}:
            index_key_versions = [identity_key_version(item["kind"])]
        index_lookups = []
        for key_version in index_key_versions:
            try:
                index_lookups.append({
                    "key_version": key_version,
                    "fingerprint": identity_fingerprint(item["kind"], item["value"], key_version),
                })
            except HTTPException:
                # A retired, unavailable key cannot be queried; do not fail the whole investigation.
                continue
        identifiers.append({
            "id": str(uuid4()),
            "kind": item["kind"],
            "fingerprint": fingerprint(item["kind"], item["value"], secret),
            "index_lookups": index_lookups,
            "matched": False,
        })

    first = identifiers[0]
    statements.append(
        db.prepare(
            """INSERT INTO investigations
               (id, identifier_kind, identifier_fingerprint, status, created_at, retention_class, account_id)
               VALUES (?, ?, ?, 'running', ?, 'ephemeral', ?)"""
        ).bind(investigation_id, first["kind"], first["fingerprint"], created_at, session["account_id"])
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
                registry = await eligible_source(db, adapter, item["kind"])
                if not registry:
                    continue
                run_id, run_started = str(uuid4()), now_iso()
                await db.prepare(
                    """INSERT INTO source_ingestion_runs
                       (run_id, source_id, started_at, status, trigger_type)
                       VALUES (?, ?, ?, 'running', 'investigation')"""
                ).bind(run_id, registry["source_id"], run_started).run()
                started_clock = datetime.now(timezone.utc)
                try:
                    matches = await adapter.search(item["kind"], item["fingerprint"], secret)
                    if isinstance(adapter, SyntheticFixtureAdapter):
                        for lookup in item.get("index_lookups", []):
                            matches.extend(await adapter.search_index(
                                db, item["kind"], lookup["fingerprint"], lookup["key_version"]
                            ))
                    accepted = []
                    for match in matches:
                        if not validate_adapter_match(match):
                            continue
                        accepted.append(match)
                    duration_ms = int((datetime.now(timezone.utc) - started_clock).total_seconds() * 1000)
                    run_status = "succeeded" if len(accepted) == len(matches) else "partial"
                    await db.prepare(
                        """UPDATE source_ingestion_runs SET completed_at=?, status=?,
                           records_examined=?, matches_returned=?, matches_accepted=?, duration_ms=?
                           WHERE run_id=?"""
                    ).bind(now_iso(), run_status, 1, len(matches), len(accepted), duration_ms, run_id).run()
                    await db.prepare(
                        """INSERT INTO source_health_events
                           (event_id, source_id, status, check_type, detail_code, observed_at, latency_ms)
                           VALUES (?, ?, 'healthy', 'ingestion', ?, ?, ?)"""
                    ).bind(str(uuid4()), registry["source_id"], run_status, now_iso(), duration_ms).run()
                    for match in accepted:
                        quality = assess_evidence_quality({**match, "source_type": registry["source_type"]})
                        await db.prepare(
                            """INSERT INTO source_evidence_quality
                               (quality_id, source_id, run_id, evidence_completeness,
                                provenance_completeness, date_quality,
                                confidence_calibration_status, assessed_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?)"""
                        ).bind(
                            str(uuid4()), registry["source_id"], run_id,
                            quality["evidence_completeness"], quality["provenance_completeness"],
                            quality["date_quality"], quality["confidence_calibration_status"], now_iso()
                        ).run()
                        item["matched"] = True
                        findings.append({
                            **match,
                            "source_id": registry["source_id"],
                            "source_name": registry["display_name"],
                            "source_type": registry["source_type"],
                            "matched_identifier_id": item["id"],
                            "matched_identifier_kind": item["kind"],
                        })
                except Exception as source_error:
                    duration_ms = int((datetime.now(timezone.utc) - started_clock).total_seconds() * 1000)
                    await db.prepare(
                        """UPDATE source_ingestion_runs SET completed_at=?, status='failed',
                           error_class=?, duration_ms=? WHERE run_id=?"""
                    ).bind(now_iso(), type(source_error).__name__[:80], duration_ms, run_id).run()
                    await db.prepare(
                        """INSERT INTO source_health_events
                           (event_id, source_id, status, check_type, detail_code, observed_at, latency_ms)
                           VALUES (?, ?, 'unavailable', 'ingestion', 'adapter_error', ?, ?)"""
                    ).bind(str(uuid4()), registry["source_id"], now_iso(), duration_ms).run()
                    print(f"source adapter failed: {registry['source_id']}:{type(source_error).__name__}")

        completed = now_iso()
        for finding in findings:
            statements.append(
                db.prepare(
                    """INSERT INTO findings
                       (id, investigation_id, exposure_type, confidence, severity,
                        evidence_summary, discovered_at, source_id, source_name,
                        source_type, source_reference, breach_date,
                        matched_identifier_id, remediation_json, data_classes_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
                ).bind(
                    str(uuid4()), investigation_id, finding["exposure_type"],
                    finding["confidence"], finding["severity"], finding["summary"],
                    completed, finding["source_id"], finding["source_name"],
                    finding["source_type"], finding["source_reference"],
                    finding["breach_date"], finding["matched_identifier_id"],
                    json.dumps(finding["remediation"]),
                    json.dumps(normalise_data_classes(finding.get("data_classes"))),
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
    except Exception as exc:
        # db.batch() is atomic: nothing was persisted. Log the type only, never request data.
        print(f"investigation failed: {type(exc).__name__}")
        raise HTTPException(status_code=500, detail="Investigation processing failed")

    await audit(db, "investigation_created", account_id=session["account_id"],
                object_type="investigation", object_id=investigation_id,
                detail=f"findings:{len(findings)}")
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
                "data_classes": normalise_data_classes(finding.get("data_classes")),
            }
            for finding in findings
        ],
        "interpretation": interpret(findings),
    }



@app.post("/v1/identity-profiles")
async def create_identity_profile(
    payload: IdentityProfileRequest, request: Request, session=Depends(current_session)
):
    """Create a pseudonymous profile owned by the logged-in account; grouping is not proof of identity."""
    require_same_origin(request)
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    db = d1()
    account_key = _keyed(secret, "exposure-intelligence:ratelimit-account:profile:v1", session["account_id"])
    if not await consume_rate_limit(db, account_key, PROFILES_PER_ACCOUNT_HOUR):
        await audit(db, "profile_rate_limited", account_id=session["account_id"], detail="account")
        raise HTTPException(status_code=429, detail="Profile creation limit reached; try again later")
    profile_id, created_at = str(uuid4()), now_iso()
    account = await db.prepare(
        "SELECT email_fingerprint FROM accounts WHERE id = ?"
    ).bind(session["account_id"]).first()
    normalised, seen = [], set()
    for item in payload.identifiers:
        if item.kind not in {"email", "phone"}:
            raise HTTPException(status_code=422, detail="Only email and phone identifiers can be added to a verified identity profile")
        value = normalise_identifier(item.kind, item.value)
        key = (item.kind, value)
        if key in seen:
            continue
        seen.add(key)
        key_version = identity_key_version(item.kind)
        login_email_verified = bool(
            payload.use_login_email and item.kind == "email" and account
            and hmac.compare_digest(account["email_fingerprint"], account_fingerprint(secret, value))
        )
        normalised.append({
            "kind": item.kind,
            "fingerprint": identity_fingerprint(item.kind, value, key_version),
            "key_version": key_version,
            "ownership_status": "verified" if login_email_verified else "unverified",
            "association_basis": "verified_ownership" if login_email_verified else "user_asserted_grouping",
            "verified_at": created_at if login_email_verified else None,
            "verification_method": "login_email_otp" if login_email_verified else None,
        })
    if not normalised:
        raise HTTPException(status_code=422, detail="At least one unique identifier is required")
    profile_expires = (datetime.now(timezone.utc) + PROFILE_TTL).isoformat()
    statements = [db.prepare(
        """INSERT INTO identity_profiles (id, status, created_at, expires_at, retention_class, account_id)
           VALUES (?, 'active', ?, ?, 'account_scoped', ?)"""
    ).bind(profile_id, created_at, profile_expires, session["account_id"])]
    response_identifiers = []
    for item in normalised:
        identifier_id = str(uuid4())
        statements.append(db.prepare(
            """INSERT INTO identity_identifiers
               (id, profile_id, identifier_kind, identifier_fingerprint, fingerprint_key_version,
                ownership_status, association_basis, verified_at, verification_method, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
        ).bind(
            identifier_id, profile_id, item["kind"], item["fingerprint"], item["key_version"],
            item["ownership_status"], item["association_basis"], item["verified_at"],
            item["verification_method"], created_at,
        ))
        response_identifiers.append({
            "id": identifier_id, "kind": item["kind"],
            "ownership_status": item["ownership_status"],
            "association_basis": item["association_basis"],
        })
    await db.batch(statements)
    await audit(db, "profile_created", account_id=session["account_id"],
                object_type="profile", object_id=profile_id,
                detail=f"identifiers:{len(response_identifiers)}")
    return {
        "id": profile_id, "status": "active", "created_at": created_at,
        "expires_at": profile_expires, "retention_class": "ephemeral",
        "identity_assurance": "partially_verified" if any(item["ownership_status"] == "verified" for item in normalised) else "unverified",
        "message": "The email used to sign in is verified when you choose to reuse it in this profile. Other email addresses and mobile numbers require their own one-time verification.",
        "identifiers": response_identifiers,
    }



@app.post("/v1/identity-profiles/{profile_id}/relationships")
async def create_identity_relationship(
    profile_id: str, payload: IdentityRelationshipRequest, request: Request,
    session=Depends(current_session)
):
    """Record a user-asserted relationship. Status beyond 'user_asserted' is server-derived."""
    require_same_origin(request)
    if payload.from_identifier_id == payload.to_identifier_id:
        raise HTTPException(status_code=422, detail="A relationship requires two different identifiers")

    db = d1()
    await get_owned_profile(db, profile_id, session["account_id"])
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
            relationship_status, created_at)
           VALUES (?, ?, ?, ?, 'user_asserted', ?)"""
    ).bind(
        relationship_id, payload.from_identifier_id, payload.to_identifier_id,
        payload.relationship_type, created_at,
    ).run()
    # If both identifiers were already verified, derive the resulting status now.
    await evaluate_relationships(db, profile_id)
    current = await db.prepare(
        "SELECT relationship_status, confidence FROM identity_relationships WHERE id = ?"
    ).bind(relationship_id).first()
    await audit(db, "relationship_created", account_id=session["account_id"],
                object_type="relationship", object_id=relationship_id,
                detail=payload.relationship_type)
    return {
        "id": relationship_id,
        "relationship_type": payload.relationship_type,
        "relationship_status": current["relationship_status"],
        "confidence": current["confidence"],
        "message": "Relationship recorded. Its status is derived by the server from ownership evidence; the client cannot set it.",
        "created_at": created_at,
    }


@app.delete("/v1/identity-profiles/{profile_id}/relationships/{relationship_id}")
async def withdraw_identity_relationship(
    profile_id: str, relationship_id: str, request: Request,
    session=Depends(current_session)
):
    """Withdraw a user-asserted relationship and its decision history."""
    require_same_origin(request)
    db = d1()
    await get_owned_profile(db, profile_id, session["account_id"])
    row = await db.prepare(
        """SELECT r.id FROM identity_relationships r
           JOIN identity_identifiers a ON a.id = r.from_identifier_id
           JOIN identity_identifiers b ON b.id = r.to_identifier_id
           WHERE r.id = ? AND a.profile_id = ? AND b.profile_id = ?
             AND r.withdrawn_at IS NULL"""
    ).bind(relationship_id, profile_id, profile_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Relationship not found")
    withdrawn_at = now_iso()
    await db.prepare(
        """UPDATE identity_relationships
           SET withdrawn_at = ?, updated_at = ?
           WHERE id = ? AND withdrawn_at IS NULL"""
    ).bind(withdrawn_at, withdrawn_at, relationship_id).run()
    await audit(db, "relationship_withdrawn", account_id=session["account_id"],
                object_type="relationship", object_id=relationship_id, detail="user_withdrawn")
    return {"status": "withdrawn", "id": relationship_id, "withdrawn_at": withdrawn_at}

@app.post("/v1/identity-profiles/{profile_id}/identifiers/{identifier_id}/verification-challenges")
async def create_verification_challenge(
    profile_id: str,
    identifier_id: str,
    payload: VerificationChallengeRequest,
    request: Request,
    session=Depends(current_session),
):
    """Issue a short-lived one-time code through the configured email or SMS provider."""
    require_same_origin(request)
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    db = d1()
    await get_owned_profile(db, profile_id, session["account_id"])
    identifier = await db.prepare(
        """SELECT id, identifier_kind, identifier_fingerprint, fingerprint_key_version, ownership_status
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
    expected = identity_fingerprint(kind, value, identifier["fingerprint_key_version"])
    if not hmac.compare_digest(expected, identifier["identifier_fingerprint"]):
        raise HTTPException(status_code=422, detail="Supplied value does not match this profile identifier")

    provider = get_delivery_provider()
    if not provider.can_deliver(kind, value):
        raise HTTPException(
            status_code=503,
            detail="No delivery provider can send to this destination. Real addresses require a configured provider after APP 8 review.",
        )

    account_rl = _keyed(secret, "exposure-intelligence:ratelimit-account:ownership:v1", session["account_id"])
    if not await consume_rate_limit(db, account_rl, OWNERSHIP_CHALLENGES_PER_ACCOUNT_HOUR):
        await audit(db, "ownership_challenge_rate_limited", account_id=session["account_id"],
                    object_type="profile", object_id=profile_id, detail="account")
        raise HTTPException(status_code=429, detail="Challenge limit reached; try again later")

    identifier_bucket = _keyed(
        secret, "exposure-intelligence:ratelimit-identifier:ownership:v1",
        f"{kind}:{fingerprint(kind, value, secret)}"
    )
    if not await consume_rate_limit(db, identifier_bucket, IDENTIFIER_OWNERSHIP_CHALLENGES_PER_HOUR):
        await audit(db, "ownership_challenge_rate_limited", account_id=session["account_id"],
                    object_type="identifier", object_id=identifier_id, detail="identifier")
        raise HTTPException(status_code=429, detail="Challenge limit reached for this identifier; try again later")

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
        # A new challenge supersedes any earlier open one, so only one code is ever valid.
        db.prepare(
            """UPDATE identity_verification_challenges SET consumed_at = ?
               WHERE identifier_id = ? AND consumed_at IS NULL"""
        ).bind(created.isoformat(), identifier_id),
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
    delivery = await provider.send_code(kind, value, code, purpose="ownership")
    result = {
        "challenge_id": challenge_id,
        "channel": kind,
        "expires_at": expires,
        "delivery_provider": delivery["provider"],
        "message": delivery.get(
            "message",
            "A verification code has been sent if this destination can receive one.",
        ),
    }
    if delivery.get("expose_code"):
        result["development_code"] = delivery["code"]
    return result


@app.post("/v1/identity-verification/{challenge_id}/verify")
async def verify_identifier_challenge(
    challenge_id: str, payload: VerificationCodeRequest, request: Request,
    session=Depends(current_session)
):
    require_same_origin(request)
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    db = d1()
    now = now_iso()

    # Ownership: challenge must belong to an identifier on a profile owned by this account.
    owned = await db.prepare(
        """SELECT c.identifier_id, i.identifier_kind FROM identity_verification_challenges c
           JOIN identity_identifiers i ON i.id = c.identifier_id
           JOIN identity_profiles p ON p.id = i.profile_id
           WHERE c.id = ? AND p.account_id = ?"""
    ).bind(challenge_id, session["account_id"]).first()
    if not owned:
        raise HTTPException(status_code=404, detail="Challenge not found or already used")

    # Atomically claim one attempt. Concurrent guesses cannot exceed MAX_CODE_ATTEMPTS.
    claimed = await db.prepare(
        """UPDATE identity_verification_challenges SET attempts = attempts + 1
           WHERE id = ? AND consumed_at IS NULL AND attempts < ? AND expires_at > ?
           RETURNING identifier_id, code_digest, attempts"""
    ).bind(challenge_id, MAX_CODE_ATTEMPTS, now).first()
    if not claimed:
        row = await db.prepare(
            "SELECT identifier_id, consumed_at, expires_at FROM identity_verification_challenges WHERE id = ?"
        ).bind(challenge_id).first()
        if not row or row["consumed_at"]:
            raise HTTPException(status_code=404, detail="Challenge not found or already used")
        if row["expires_at"] <= now:
            await db.batch([
                db.prepare(
                    "UPDATE identity_verification_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL"
                ).bind(now, challenge_id),
                db.prepare(
                    """UPDATE identity_identifiers SET ownership_status = 'unverified'
                       WHERE id = ? AND ownership_status = 'verification_pending'"""
                ).bind(row["identifier_id"]),
            ])
            raise HTTPException(status_code=410, detail="Verification challenge expired")
        raise HTTPException(status_code=429, detail="Verification attempt limit reached")

    supplied = hmac.new(
        secret.encode(),
        f"identity-verification:v1:{challenge_id}:{payload.code}".encode(),
        sha256,
    ).hexdigest()
    if not hmac.compare_digest(supplied, claimed["code_digest"]):
        if claimed["attempts"] >= MAX_CODE_ATTEMPTS:
            await db.batch([
                db.prepare(
                    "UPDATE identity_verification_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL"
                ).bind(now_iso(), challenge_id),
                db.prepare(
                    """UPDATE identity_identifiers SET ownership_status = 'unverified'
                       WHERE id = ? AND ownership_status = 'verification_pending'"""
                ).bind(claimed["identifier_id"]),
            ])
            raise HTTPException(status_code=429, detail="Verification attempt limit reached")
        raise HTTPException(status_code=400, detail="Incorrect verification code")

    # Single-use: only one concurrent correct submission can consume the challenge.
    verified_at = now_iso()
    consumed = await db.prepare(
        """UPDATE identity_verification_challenges SET consumed_at = ?
           WHERE id = ? AND consumed_at IS NULL RETURNING id"""
    ).bind(verified_at, challenge_id).first()
    if not consumed:
        raise HTTPException(status_code=404, detail="Challenge not found or already used")
    await db.batch([
        db.prepare(
            """UPDATE identity_identifiers
               SET ownership_status = 'verified', association_basis = 'verified_ownership',
                   verified_at = ?, verification_method = ?
               WHERE id = ?"""
        ).bind(verified_at, f"{owned['identifier_kind']}_otp", claimed["identifier_id"]),
        # The same successful ownership challenge authorises this signed-in session
        # to view report details; customers must not complete a second OTP challenge.
        db.prepare(
            """UPDATE sessions SET reauthenticated_at = ?
               WHERE id = ? AND account_id = ? AND revoked_at IS NULL"""
        ).bind(verified_at, session["session_id"], session["account_id"]),
    ])
    owner = await db.prepare(
        "SELECT profile_id FROM identity_identifiers WHERE id = ?"
    ).bind(claimed["identifier_id"]).first()
    if owner:
        await evaluate_relationships(db, owner["profile_id"])
    await audit(db, "ownership_verified", account_id=session["account_id"],
                object_type="identifier", object_id=claimed["identifier_id"], detail="challenge_ok")
    return {
        "status": "verified",
        "ownership_status": "verified",
        "verified_at": verified_at,
        "message": "Control of this email or phone was demonstrated through a one-time code. This does not establish legal identity or exclusive ownership, and does not prove that other identifiers in the profile belong to the same person.",
    }


@app.delete("/v1/identity-profiles/{profile_id}")
async def delete_identity_profile(
    profile_id: str, request: Request, session=Depends(current_session)
):
    require_same_origin(request)
    db = d1()
    await get_owned_profile(db, profile_id, session["account_id"])
    await delete_profile(db, profile_id)
    await audit(db, "identity_profile_deleted", account_id=session["account_id"],
                object_type="profile", object_id=profile_id, detail="user_requested")
    return {"status": "deleted", "profile_id": profile_id}


@app.get("/v1/identity-profiles/{profile_id}")
async def read_identity_profile(profile_id: str, session=Depends(current_session)):
    db = d1()
    profile = await get_owned_profile(db, profile_id, session["account_id"])
    identifiers = await db.prepare(
        """SELECT id, identifier_kind, ownership_status, association_basis,
                  verified_at, verification_method, created_at
           FROM identity_identifiers WHERE profile_id = ? ORDER BY created_at"""
    ).bind(profile_id).all()
    relationships = await db.prepare(
        """SELECT r.id, r.relationship_type, r.relationship_status, r.confidence,
                  r.evidence_summary, r.source_reference, r.created_at, r.updated_at,
                  r.withdrawn_at,
                  a.identifier_kind AS from_identifier_kind,
                  b.identifier_kind AS to_identifier_kind
           FROM identity_relationships r
           JOIN identity_identifiers a ON a.id = r.from_identifier_id
           JOIN identity_identifiers b ON b.id = r.to_identifier_id
           WHERE a.profile_id = ? OR b.profile_id = ? ORDER BY r.created_at"""
    ).bind(profile_id, profile_id).all()
    # Never expose account_id in the public profile payload.
    public = {k: v for k, v in dict(profile).items() if k != "account_id"}
    return {
        **public,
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
async def read_investigation(
    investigation_id: str, request: Request, session=Depends(current_session)
):
    require_recent_reauthentication(session)
    db = d1()
    row = await get_owned_investigation(db, investigation_id, session["account_id"])
    if row["expires_at"] and row["expires_at"] <= now_iso():
        await expire_investigation(db, investigation_id)
        raise HTTPException(status_code=404, detail="Investigation not found or expired")

    findings_result = await db.prepare(
        """SELECT f.id, f.exposure_type, f.confidence, f.severity, f.evidence_summary,
                  f.discovered_at, f.source_name, f.source_type, f.source_reference,
                  f.breach_date, ii.identifier_kind AS matched_identifier_kind,
                  f.remediation_json, f.data_classes_json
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
        finding["data_classes"] = json.loads(finding.pop("data_classes_json") or "[]")
        findings.append(finding)
    public = {k: v for k, v in dict(row).items() if k != "account_id"}
    return {
        **public,
        "identifiers": [dict(item) for item in identifier_result.results],
        "findings": findings,
        "interpretation": interpret(findings),
    }


async def expire_results(db):
    """Retention sweep: expired results, stale jobs, expired profiles, old tombstones."""
    now = datetime.now(timezone.utc)
    now_s = now.isoformat()

    # 1. Purge tombstones (rows already marked expired) after TOMBSTONE_TTL.
    await db.prepare(
        "DELETE FROM investigations WHERE status = 'expired' AND COALESCE(expires_at, created_at) <= ?"
    ).bind((now - TOMBSTONE_TTL).isoformat()).run()

    # 2. Expire completed results past their TTL, plus jobs that never finished.
    expired = await db.prepare(
        """SELECT id FROM investigations
           WHERE (status = 'completed' AND expires_at <= ?)
              OR (status IN ('queued', 'running', 'failed') AND created_at <= ?)"""
    ).bind(now_s, (now - STALE_JOB_AFTER).isoformat()).all()
    for row in expired.results:
        await expire_investigation(db, row["id"])

    # 2b. Sessions past absolute expiry or revoked >1h ago; spent or expired login codes.
    await db.prepare(
        "DELETE FROM sessions WHERE absolute_expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)"
    ).bind(now_s, (now - timedelta(hours=1)).isoformat()).run()
    await db.prepare(
        # Keep rows for the 1h rate-limit window, even when consumed or superseded.
        "DELETE FROM auth_challenges WHERE created_at <= ?"
    ).bind((now - timedelta(hours=1)).isoformat()).run()
    # 2c. Rate-limit buckets whose window is outside the retention window.
    await db.prepare(
        "DELETE FROM rate_limit_buckets WHERE window_start <= ?"
    ).bind((now - RATE_LIMIT_WINDOW).isoformat()).run()
    # 2d. Synthetic HMAC index entries have a separate short retention period.
    await db.prepare(
        "DELETE FROM identity_exposure_index WHERE expires_at <= ?"
    ).bind(now_s).run()
    await db.prepare(
        "DELETE FROM exposure_report_reauth_challenges WHERE expires_at <= ? OR consumed_at <= ?"
    ).bind(now_s, (now - timedelta(days=1)).isoformat()).run()

    await db.prepare(
        "DELETE FROM org_claim_redemptions WHERE expires_at <= ?"
    ).bind(now_s).run()
    await db.prepare(
        """DELETE FROM org_claim_codes
           WHERE (redeemed_at IS NULL AND expires_at <= ?)
              OR (redeemed_at IS NOT NULL AND redeemed_at <= ?)"""
    ).bind(now_s, (now - timedelta(days=90)).isoformat()).run()
    # Encrypt any contact still held in plaintext from before migration 0049 (no-op without the key).
    try:
        import org_query_api
        from field_encryption import FieldEncryptionUnavailable
        await org_query_api.migrate_plaintext_contacts(db)
    except FieldEncryptionUnavailable:
        pass
    # Organisation registrations: decided (rejected/closed) records go 12 months after the decision.
    # Approved, active registrations are never deleted by age; they are reviewed (next_review_at).
    # Never-verified pending registrations go 90 days after their DNS challenge expired.
    await db.prepare(
        """DELETE FROM org_query_registrations
           WHERE (approval_status='rejected' AND approved_at <= ?)
              OR (closed_at IS NOT NULL AND closed_at <= ?)
              OR (approval_status='pending' AND domain_verified_at IS NULL AND domain_challenge_expires_at <= ?)"""
    ).bind(
        (now - timedelta(days=365)).isoformat(), (now - timedelta(days=365)).isoformat(),
        (now - timedelta(days=90)).isoformat(),
    ).run()
    await db.prepare("DELETE FROM org_query_consents WHERE expires_at <= ?").bind(now_s).run()
    await db.prepare("DELETE FROM org_query_checks WHERE expires_at <= ?").bind(now_s).run()
    await db.prepare(
        "DELETE FROM org_request_nonces WHERE expires_at <= ?"
    ).bind(now_s).run()
    await db.prepare(
        "DELETE FROM org_claim_redemption_attempts WHERE created_at <= ?"
    ).bind((now - timedelta(days=1)).isoformat()).run()

    # 2e. Audit events past retention (no identifiers stored; still time-bound).
    await db.prepare(
        "DELETE FROM source_test_evidence WHERE expires_at <= ?"
    ).bind(now_s).run()

    await db.prepare(
        "DELETE FROM customer_incident_snapshots WHERE expires_at <= ?"
    ).bind(now_s).run()

    await db.prepare(
        "DELETE FROM audit_events WHERE created_at <= ?"
    ).bind((now - AUDIT_RETENTION).isoformat()).run()

    # 3. Delete expired identity profiles with everything hanging off them.
    profiles = await db.prepare(
        "SELECT id FROM identity_profiles WHERE expires_at IS NOT NULL AND expires_at <= ?"
    ).bind(now_s).all()
    for row in profiles.results:
        await delete_profile(db, row["id"])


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
        # Source discovery is separately opt-in and remains off unless an operator
        # explicitly configures EI_SOURCE_DISCOVERY_SCHEDULE_ENABLED=true.
        from source_discovery_campaign_api import run_due_campaigns
        discovery_result = await run_due_campaigns()
        print("Scheduled source discovery: " + json.dumps(discovery_result, separators=(",", ":")))
        # Candidate assessments are queued by discovery and run independently of
        # campaign discovery opt-in. This performs public metadata research only.
        from source_governance_api import run_due_discovery_candidate_assessments
        assessment_result = await run_due_discovery_candidate_assessments()
        print("Scheduled candidate assessments: " + json.dumps(assessment_result, separators=(",", ":")))
        # Public breach-report polling has an independent global opt-in and also
        # requires each source to have been explicitly approved and activated.
        from public_breach_report_poller import run_due_public_breach_report_polls
        report_result = await run_due_public_breach_report_polls()
        print("Scheduled public breach-report polling: " + json.dumps(report_result, separators=(",", ":")))
