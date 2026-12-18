"""Outbound org_query client: build the signed request, fetch, strictly parse the signed response.

The raw identifier never reaches this module's outputs: only a keyed token is sent.
Responses are accepted only if they are small, non-redirected JSON with exactly the expected
fields, correctly signed by an active registered organisation key, fresh, and bound to our
request id, incident and nonce.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from uuid import uuid4

from workers import env as worker_env, fetch

from org_common import digest
from org_signed_requests import canonical_string, decode_public_key

VERSION = "org_query.v1"
OUR_KEY_ID = "ei-org-query-1"
MAX_RESPONSE_BYTES = 4096
REQUEST_TIMEOUT_SECONDS = 8
MAX_RESULT_TTL = timedelta(days=30)
SKEW = timedelta(minutes=5)
STATUSES = {"affected", "not_found", "unknown"}
_RESPONSE_FIELDS = {
    "request_id", "incident_id", "nonce", "status", "categories",
    "notification_reference", "confirmed_classes", "issued_at", "expires_at",
}
_REF = re.compile(r"[A-Za-z0-9._:-]{1,120}")


class OrgQueryError(Exception):
    """Any failure to obtain a valid organisation answer. Message is internal-only."""


def matching_key(registration_id: str, incident_id: str) -> str:
    """Per-organisation, per-incident key, domain-separated from the claim-code binding key."""
    return digest("org-query-matching-key", registration_id + ":" + incident_id)


def token_for(key: str, kind: str, normalised: str) -> str:
    return hmac.new(key.encode(), f"org-query:v1:{kind}:{normalised}".encode(), hashlib.sha256).hexdigest()


def _our_private_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    raw = str(getattr(worker_env, "EI_ORG_QUERY_SIGNING_KEY", "") or "")
    try:
        seed = base64.b64decode(raw, validate=True)
        if len(seed) != 32:
            raise ValueError
        return Ed25519PrivateKey.from_private_bytes(seed)
    except Exception:
        raise OrgQueryError("signing key not configured") from None


def our_public_key_b64() -> str:
    from cryptography.hazmat.primitives import serialization
    public = _our_private_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(public).decode()


def _validate_endpoint(endpoint_url: str, domain: str) -> str:
    parts = urlsplit(endpoint_url)
    host = (parts.hostname or "").casefold()
    if (
        parts.scheme != "https" or parts.username or parts.password or parts.fragment
        or parts.port not in (None, 443) or not host
        or not (host == domain or host.endswith("." + domain))
    ):
        raise OrgQueryError("endpoint not permitted")
    return parts.path or "/"


def build_request(registration: dict, *, request_id: str, kind: str, normalised: str, consent_id: str):
    """Return (body_bytes, headers, nonce, path)."""
    now = datetime.now(timezone.utc)
    nonce = secrets.token_urlsafe(24)
    timestamp = now.isoformat()
    token = token_for(matching_key(registration["registration_id"], registration["incident_id"]), kind, normalised)
    body = json.dumps(
        {
            "version": VERSION, "request_id": request_id, "incident_id": registration["incident_id"],
            "identifier_kind": kind, "token": token, "timestamp": timestamp, "nonce": nonce,
            "consent_record_id": consent_id,
        },
        separators=(",", ":"), sort_keys=True,
    ).encode()
    path = _validate_endpoint(registration["endpoint_url"], registration["domain"])
    message = canonical_string("POST", path, timestamp, nonce, body)
    signature = base64.b64encode(_our_private_key().sign(message)).decode()
    headers = {
        "content-type": "application/json", "accept": "application/json",
        "x-ei-key-id": OUR_KEY_ID, "x-ei-timestamp": timestamp, "x-ei-nonce": nonce,
        "x-ei-signature": signature,
    }
    return body, headers, nonce, path


def response_message(request_id: str, issued_at: str, nonce: str, body: bytes) -> bytes:
    return "\n".join(
        ["EI-ORG-V1", "RESPONSE", request_id, issued_at, nonce, hashlib.sha256(body).hexdigest()]
    ).encode()


def parse_response(raw: bytes, headers, *, expected: dict, public_keys: list[bytes],
                   allowed_categories: set[str], allowed_classes: set[str] = frozenset()) -> dict:
    """Validate a signed organisation response. Raises OrgQueryError on any deviation."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if len(raw) > MAX_RESPONSE_BYTES:
        raise OrgQueryError("response too large")
    if "application/json" not in str(headers.get("content-type", "")).lower():
        raise OrgQueryError("not json")
    try:
        data = json.loads(raw)
    except ValueError:
        raise OrgQueryError("invalid json") from None
    if not isinstance(data, dict) or not set(data) <= _RESPONSE_FIELDS:
        raise OrgQueryError("unexpected fields")
    required = {"request_id", "incident_id", "nonce", "status", "issued_at", "expires_at"}
    if not required <= set(data):
        raise OrgQueryError("missing fields")
    if (
        data["request_id"] != expected["request_id"] or data["incident_id"] != expected["incident_id"]
        or data["nonce"] != expected["nonce"]
    ):
        raise OrgQueryError("response not bound to request")
    if data["status"] not in STATUSES:
        raise OrgQueryError("bad status")
    categories = data.get("categories", [])
    if (
        not isinstance(categories, list) or len(categories) > 9
        or any(not isinstance(c, str) or c not in allowed_categories for c in categories)
    ):
        raise OrgQueryError("bad categories")
    classes = data.get("confirmed_classes", [])
    if (
        not isinstance(classes, list) or len(classes) > 21
        or any(not isinstance(c, str) or c not in allowed_classes for c in classes)
    ):
        raise OrgQueryError("bad confirmed classes")
    reference = data.get("notification_reference")
    if reference is not None and not (isinstance(reference, str) and _REF.fullmatch(reference)):
        raise OrgQueryError("bad reference")
    if data["status"] != "affected" and (categories or reference or classes):
        raise OrgQueryError("details only allowed for affected")
    try:
        issued = datetime.fromisoformat(str(data["issued_at"]).replace("Z", "+00:00"))
        expires = datetime.fromisoformat(str(data["expires_at"]).replace("Z", "+00:00"))
    except ValueError:
        raise OrgQueryError("bad timestamps") from None
    now = datetime.now(timezone.utc)
    if (
        issued.tzinfo is None or expires.tzinfo is None or abs(now - issued) > SKEW
        or expires <= now or expires - issued > MAX_RESULT_TTL
    ):
        raise OrgQueryError("stale or unbounded response")
    try:
        signature = base64.b64decode(headers.get("x-ei-signature", ""), validate=True)
    except Exception:
        raise OrgQueryError("bad signature encoding") from None
    message = response_message(data["request_id"], data["issued_at"], data["nonce"], raw)
    for key in public_keys:
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            break
        except (InvalidSignature, ValueError):
            continue
    else:
        raise OrgQueryError("signature invalid")
    return {
        "status": data["status"], "categories": sorted(set(categories)),
        "confirmed_classes": sorted(set(classes)),
        "notification_reference": reference, "expires_at": expires.isoformat(),
    }


async def read_capped(response, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    """Read at most `limit` bytes from the response stream; fail closed on anything larger.

    Content-Length is only an early reject, never relied on. The body is read chunk by chunk
    and the stream is cancelled as soon as the cap is exceeded. A response with no readable
    stream is refused rather than buffered whole.
    """
    headers = {str(k).lower(): v for k, v in dict(getattr(response, "headers", {}) or {}).items()}
    declared = headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise OrgQueryError("response too large")
        except ValueError:
            raise OrgQueryError("bad content-length") from None
    body = getattr(response, "body", None)
    if body is None or not hasattr(body, "getReader"):
        raise OrgQueryError("no streaming body")
    reader = body.getReader()
    received = bytearray()
    try:
        while True:
            chunk = await reader.read()
            if chunk.done:
                break
            value = chunk.value
            received += bytes(value.to_py()) if hasattr(value, "to_py") else bytes(value)
            if len(received) > limit:
                raise OrgQueryError("response too large")
    except OrgQueryError:
        try:
            await reader.cancel()
        except Exception:
            pass
        raise
    except Exception:
        raise OrgQueryError("read failure") from None
    return bytes(received)


async def call_organisation(registration: dict, *, request_id: str, kind: str, normalised: str,
                            consent_id: str, public_keys: list[bytes], allowed_categories: set[str],
                            allowed_classes: set[str] = frozenset(), on_nonce=None) -> dict:
    body, headers, nonce, _ = build_request(
        registration, request_id=request_id, kind=kind, normalised=normalised, consent_id=consent_id
    )
    if on_nonce:
        await on_nonce(nonce)
    try:
        response = await asyncio.wait_for(
            fetch(registration["endpoint_url"], method="POST", headers=headers, body=body,
                  redirect="manual", cache="no-store"),
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except Exception:
        raise OrgQueryError("transport failure") from None
    if getattr(response, "status", 0) != 200 or getattr(response, "redirected", False):
        raise OrgQueryError("non-200 or redirect")
    raw = await read_capped(response)
    return parse_response(
        raw, {k.lower(): v for k, v in dict(response.headers).items()},
        expected={"request_id": request_id, "incident_id": registration["incident_id"], "nonce": nonce},
        public_keys=public_keys, allowed_categories=allowed_categories, allowed_classes=allowed_classes,
    )
