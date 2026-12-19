"""Verification of organisation-signed machine requests (Ed25519 + nonce replay protection).

Canonical string (UTF-8, newline separated):
  EI-ORG-V1 / METHOD / PATH / TIMESTAMP / NONCE / SHA256_HEX(raw body)
Headers: X-EI-Key-Id, X-EI-Timestamp (ISO 8601 UTC), X-EI-Nonce, X-EI-Signature (base64).
Every authentication failure returns the same 401 so callers learn nothing about which check failed.
"""
from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request
from workers import env as worker_env

SKEW = timedelta(minutes=5)
NONCE_TTL = timedelta(minutes=15)
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")
_KEY_ID = re.compile(r"[0-9a-f-]{36}")


def _reject() -> HTTPException:
    return HTTPException(status_code=401, detail="Signed request rejected")


def canonical_string(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    return "\n".join(
        ["EI-ORG-V1", method.upper(), path, timestamp, nonce, hashlib.sha256(body).hexdigest()]
    ).encode()


def decode_public_key(public_key_b64: str) -> bytes:
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except Exception:
        raise ValueError("Public key must be base64") from None
    if len(raw) != 32:
        raise ValueError("Public key must be a raw 32-byte Ed25519 key")
    return raw


def _verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:  # pragma: no cover - environment without the package
        raise HTTPException(status_code=503, detail="Signature verification unavailable") from None
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


async def verify_signed_request(request: Request, body: bytes) -> dict:
    """Return {"registration_id", "key_id"} for a valid, fresh, non-replayed request."""
    key_id = request.headers.get("x-ei-key-id", "")
    timestamp = request.headers.get("x-ei-timestamp", "")
    nonce = request.headers.get("x-ei-nonce", "")
    signature_b64 = request.headers.get("x-ei-signature", "")
    if not _KEY_ID.fullmatch(key_id) or not _NONCE.fullmatch(nonce) or not timestamp or not signature_b64:
        raise _reject()
    try:
        stamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception:
        raise _reject() from None
    now = datetime.now(timezone.utc)
    if stamp.tzinfo is None or abs(now - stamp) > SKEW:
        raise _reject()
    db = worker_env.DB
    key = await db.prepare(
        """SELECT k.registration_id,k.public_key_b64
           FROM org_signing_keys k JOIN org_query_registrations r ON r.registration_id=k.registration_id
           WHERE k.key_id=? AND k.status='active' AND r.approval_status='approved'
             AND r.domain_verified_at IS NOT NULL"""
    ).bind(key_id).first()
    if not key:
        raise _reject()
    message = canonical_string(request.method, request.url.path, timestamp, nonce, body)
    if not _verify(decode_public_key(key["public_key_b64"]), signature, message):
        raise _reject()
    # Consume the nonce only after the signature is valid, so unauthenticated callers cannot fill the table.
    await db.prepare(
        "DELETE FROM org_request_nonces WHERE expires_at<=?"
    ).bind(now.isoformat()).run()
    try:
        await db.prepare(
            "INSERT INTO org_request_nonces(registration_id,nonce,expires_at) VALUES (?,?,?)"
        ).bind(key["registration_id"], nonce, (now + NONCE_TTL).isoformat()).run()
    except Exception:
        raise _reject() from None
    return {"registration_id": key["registration_id"], "key_id": key_id}
