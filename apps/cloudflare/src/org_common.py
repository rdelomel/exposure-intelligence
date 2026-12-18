"""Shared session, admin, origin and digest helpers for organisation modules.

One implementation so security checks cannot drift between org_query_api and
org_claim_code_api. Behaviour is unchanged from the per-module copies.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from workers import env as worker_env

STEP_UP_WINDOW = timedelta(minutes=5)


def now() -> datetime:
    return datetime.now(timezone.utc)


def secret() -> str:
    value = str(getattr(worker_env, "IDENTIFIER_HMAC_KEY", "") or "")
    if len(value) < 32:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")
    return value


def digest(purpose: str, value: str) -> str:
    message = f"exposure-intelligence:{purpose}:v1:{value}".encode()
    return hmac.new(secret().encode(), message, hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a).encode(), str(b).encode())


def recent_step_up(session: dict) -> None:
    value = session.get("reauthenticated_at")
    if not value:
        raise HTTPException(status_code=403, detail="Fresh verification required")
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=403, detail="Fresh verification required") from None
    current = now()
    if stamp.tzinfo is None or current - stamp > STEP_UP_WINDOW or stamp > current:
        raise HTTPException(status_code=403, detail="Fresh verification required")


def same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=403, detail="Origin header required")
    parsed = urlsplit(origin)
    if (
        parsed.scheme != request.url.scheme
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
    stamp = now().isoformat()
    row = await worker_env.DB.prepare(
        """SELECT s.id,s.account_id,s.absolute_expires_at,s.reauthenticated_at
           FROM sessions s JOIN accounts a ON a.id=s.account_id
           WHERE s.token_digest=? AND s.revoked_at IS NULL AND a.status='active'
             AND s.idle_expires_at>? AND s.absolute_expires_at>?"""
    ).bind(digest("session", token), stamp, stamp).first()
    if not row:
        raise HTTPException(status_code=401, detail="Authentication required")
    return {
        "session_id": row["id"], "account_id": row["account_id"],
        "reauthenticated_at": row["reauthenticated_at"],
    }


async def require_admin(session=Depends(current_session)):
    allowed = {v.strip() for v in str(getattr(worker_env, "EI_ADMIN_ACCOUNT_IDS", "") or "").split(",") if v.strip()}
    if not allowed or session["account_id"] not in allowed:
        raise HTTPException(status_code=403, detail="Administrator access required")
    recent_step_up(session)
    return session
