from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from workers import asgi, env as worker_env

app = FastAPI(title="Exposure Intelligence", version="0.3.0")
RESULT_TTL = timedelta(hours=4)
ALLOWED_KINDS = {"email", "phone", "username", "name"}

# Fictional fixtures only. Never replace these with real breach data without
# source permission, privacy assessment and an approved adapter.
SYNTHETIC_RECORDS = [
    {
        "kind": "email",
        "value": "alice@example.test",
        "exposure_type": "synthetic_test_exposure",
        "confidence": 99,
        "severity": "high",
        "summary": "Synthetic fixture match only; this is not a real breach record.",
    },
    {
        "kind": "username",
        "value": "alice-demo",
        "exposure_type": "synthetic_test_exposure",
        "confidence": 95,
        "severity": "low",
        "summary": "Synthetic fixture match only; this is not a real breach record.",
    },
]


class InvestigationRequest(BaseModel):
    identifier_kind: str = Field(pattern="^(email|phone|username|name)$")
    identifier: str = Field(min_length=1, max_length=320)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def fingerprint(kind: str, value: str, secret: str) -> str:
    # Domain separation prevents identical values in different identifier
    # namespaces from producing the same fingerprint.
    message = f"exposure-intelligence:v1:{kind}:{value.strip().casefold()}".encode()
    return hmac.new(secret.encode(), message, sha256).hexdigest()


def d1():
    # Cloudflare Python Workers exposes bindings through workers.env.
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


@app.post("/v1/investigations", status_code=202)
async def create_investigation(payload: InvestigationRequest, request: Request):
    if payload.identifier_kind not in ALLOWED_KINDS:
        raise HTTPException(status_code=422, detail="Unsupported identifier kind")
    secret = getattr(worker_env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        raise HTTPException(status_code=503, detail="Service configuration incomplete")

    investigation_id = str(uuid4())
    created_at = now_iso()
    digest = fingerprint(payload.identifier_kind, payload.identifier, secret)
    await worker_env.DB.prepare(
        """INSERT INTO investigations
           (id, identifier_kind, identifier_fingerprint, status, created_at, retention_class)
           VALUES (?, ?, ?, 'queued', ?, 'ephemeral')"""
    ).bind(investigation_id, payload.identifier_kind, digest, created_at).run()

    return {
        "id": investigation_id,
        "status": "queued",
        "message": "Synthetic investigation queued.",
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
        await db.prepare(
            "UPDATE investigations SET status = 'expired' WHERE id = ?"
        ).bind(investigation_id).run()
        raise HTTPException(status_code=404, detail="Investigation not found or expired")

    findings_result = await db.prepare(
        """SELECT id, exposure_type, confidence, severity, evidence_summary, discovered_at
           FROM findings WHERE investigation_id = ?"""
    ).bind(investigation_id).all()
    return {
        **dict(row),
        "findings": [dict(item) for item in findings_result.results],
    }


async def process_and_expire(env):
    db = env.DB
    secret = getattr(env, "IDENTIFIER_HMAC_KEY", None)
    if not secret:
        return

    queued = await db.prepare(
        """SELECT id, identifier_kind, identifier_fingerprint
           FROM investigations WHERE status = 'queued'
           ORDER BY created_at LIMIT 20"""
    ).all()

    for job in queued.results:
        job_id = job["id"]
        await db.prepare(
            "UPDATE investigations SET status = 'running' WHERE id = ? AND status = 'queued'"
        ).bind(job_id).run()
        try:
            statements = []
            for record in SYNTHETIC_RECORDS:
                if record["kind"] != job["identifier_kind"]:
                    continue
                candidate = fingerprint(record["kind"], record["value"], secret)
                if hmac.compare_digest(candidate, job["identifier_fingerprint"]):
                    statements.append(
                        db.prepare(
                            """INSERT INTO findings
                               (id, investigation_id, exposure_type, confidence, severity, evidence_summary, discovered_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?)"""
                        ).bind(
                            str(uuid4()), job_id, record["exposure_type"],
                            record["confidence"], record["severity"],
                            record["summary"], now_iso()
                        )
                    )
            completed = datetime.now(timezone.utc)
            expires = (completed + RESULT_TTL).isoformat()
            statements.append(
                db.prepare(
                    """UPDATE investigations
                       SET status = 'completed', completed_at = ?, expires_at = ?
                       WHERE id = ? AND status = 'running'"""
                ).bind(completed.isoformat(), expires, job_id)
            )
            if statements:
                await db.batch(statements)
        except Exception:
            await db.prepare(
                "UPDATE investigations SET status = 'failed' WHERE id = ?"
            ).bind(job_id).run()

    # Delete findings before marking expired. This runs every five minutes.
    expired = await db.prepare(
        "SELECT id FROM investigations WHERE status = 'completed' AND expires_at <= ?"
    ).bind(now_iso()).all()
    for row in expired.results:
        await db.prepare("DELETE FROM findings WHERE investigation_id = ?").bind(row["id"]).run()
        await db.prepare(
            "UPDATE investigations SET status = 'expired' WHERE id = ?"
        ).bind(row["id"]).run()




@app.get("/{path:path}", include_in_schema=False)
async def frontend(path: str, request: Request):
    # Serve the static interface from the Workers Static Assets binding.
    asset_path = path or "index.html"
    asset_response = await worker_env.ASSETS.fetch(f"https://assets.local/{asset_path}")
    return Response(
        content=await asset_response.bytes(),
        status_code=asset_response.status,
        headers=asset_response.headers,
    )


# Extend the ASGI entrypoint class so HTTP requests continue to be handled
# by FastAPI while Cron events are handled by the Worker class method.
ASGIEntrypoint = asgi.entrypoint(app)


class Default(ASGIEntrypoint):
    async def scheduled(self, controller, env, ctx):
        # This ASGI-derived entrypoint does not reliably receive the scheduled
        # event's env argument. Use the same workers.env binding proxy used by
        # the working HTTP handlers (D1 and secrets are available there).
        print(f"Scheduled investigation processor started: {controller.cron}")
        await process_and_expire(worker_env)
        print("Scheduled investigation processor completed")
