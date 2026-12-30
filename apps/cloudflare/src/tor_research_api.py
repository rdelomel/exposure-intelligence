"""Authenticated control-plane API for the isolated Tor research runner.

The NAS runner receives only currently approved target configuration and submits
minimised collection telemetry plus incident metadata. It never receives D1 access.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import hashlib
import hmac
import json
import re
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env

from onion_address import is_valid_v3_onion_host

router = APIRouter()
HEX_64 = re.compile(r"^[a-f0-9]{64}$")
OPAQUE_REFERENCE = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")
ERROR_CODE = re.compile(r"^[a-z0-9_]{1,80}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat()


def _parse_aware(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Timestamp must be ISO 8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


class ResearchObservationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source_reference: str = Field(min_length=1, max_length=120)
    document_fingerprint: str
    incident_type: Literal[
        "breach_notice", "ransomware_claim", "security_advisory",
        "dataset_advertisement", "other",
    ]
    incident_date: str | None = None

    @field_validator("source_reference")
    @classmethod
    def validate_reference(cls, value: str) -> str:
        if not OPAQUE_REFERENCE.fullmatch(value):
            raise ValueError("Source reference must be an opaque reference")
        return value

    @field_validator("document_fingerprint")
    @classmethod
    def validate_fingerprint(cls, value: str) -> str:
        if not HEX_64.fullmatch(value):
            raise ValueError("Fingerprint must be 64 lowercase hexadecimal characters")
        return value

    @field_validator("incident_date")
    @classmethod
    def validate_incident_date(cls, value: str | None) -> str | None:
        if value is not None:
            date.fromisoformat(value)
        return value


class ResearchRunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    target_id: str = Field(min_length=1, max_length=100)
    started_at: str
    completed_at: str
    status: Literal["succeeded", "partial", "failed", "skipped"]
    pages_requested: int = Field(ge=0, le=10)
    pages_accepted: int = Field(ge=0, le=10)
    bytes_received: int = Field(ge=0, le=2_621_440)
    error_code: str | None = Field(default=None, max_length=80)
    observations: list[ResearchObservationInput] = Field(default_factory=list, max_length=10)

    @field_validator("run_id")
    @classmethod
    def validate_run_id(cls, value: str) -> str:
        return str(UUID(value))

    @field_validator("started_at", "completed_at")
    @classmethod
    def validate_timestamps(cls, value: str) -> str:
        _parse_aware(value)
        return value

    @field_validator("error_code")
    @classmethod
    def validate_error_code(cls, value: str | None) -> str | None:
        if value is not None and not ERROR_CODE.fullmatch(value):
            raise ValueError("Invalid error code")
        return value


def _authenticate(authorization: str | None) -> None:
    expected = str(getattr(worker_env, "TOR_RESEARCH_INGEST_TOKEN", "") or "")
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Research runner integration is not configured")
    supplied = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


def _validate_target_origin(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        return bool(
            parsed.scheme == "http"
            and parsed.hostname
            and is_valid_v3_onion_host(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 80)
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def _valid_prefix(prefix: str) -> bool:
    if not prefix.startswith("/") or prefix == "/" or "%" in prefix or "\\" in prefix:
        return False
    return not any(part in {".", ".."} for part in prefix.split("/")) and "//" not in prefix


async def _approved_target(db, target_id: str):
    control = await db.prepare(
        """SELECT enabled, kill_switch FROM research_collector_control
           WHERE control_id = 'tor-research'"""
    ).first()
    if not control or int(control["enabled"]) != 1 or int(control["kill_switch"]) != 0:
        raise HTTPException(status_code=423, detail="Tor research collection is disabled")

    row = await db.prepare(
        """SELECT t.target_id, t.source_id, t.onion_origin,
                  t.allowed_path_prefixes_json, t.start_path, t.parser_profile, t.parser_config_json, t.max_pages,
                  t.max_depth, t.max_bytes_per_page, t.min_interval_seconds,
                  t.authorisation_reference, t.approved_by, t.approved_at,
                  t.review_due_at AS target_review_due_at,
                  s.permission_status, s.enabled AS source_enabled,
                  s.source_type, s.permission_basis, s.terms_url,
                  s.last_reviewed_at, s.review_due_at AS source_review_due_at
           FROM research_source_targets t
           JOIN source_registry s ON s.source_id = t.source_id
           WHERE t.target_id = ? AND t.enabled = 1"""
    ).bind(target_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Approved research target not found")

    now = _now()
    try:
        target_due = _parse_aware(row["target_review_due_at"])
        source_due = _parse_aware(row["source_review_due_at"])
        _parse_aware(row["approved_at"])
        _parse_aware(row["last_reviewed_at"])
    except (TypeError, ValueError):
        raise HTTPException(status_code=423, detail="Research approval is incomplete or invalid")

    if (
        row["source_type"] != "dark_web"
        or row["permission_status"] != "approved"
        or int(row["source_enabled"]) != 1
        or not row["permission_basis"]
        or not row["terms_url"]
        or not row["authorisation_reference"]
        or not row["approved_by"]
        or target_due <= now
        or source_due <= now
        or not _validate_target_origin(row["onion_origin"])
    ):
        raise HTTPException(status_code=423, detail="Research source approval is not current")

    try:
        prefixes = json.loads(row["allowed_path_prefixes_json"])
    except (TypeError, ValueError):
        raise HTTPException(status_code=423, detail="Research target path scope is invalid")
    start_path = row["start_path"]
    if (
        not isinstance(prefixes, list) or not prefixes
        or any(not isinstance(p, str) or not _valid_prefix(p) for p in prefixes)
        or not isinstance(start_path, str)
        or not start_path.startswith("/")
        or "%" in start_path or "?" in start_path or "#" in start_path
        or "\\" in start_path or "//" in start_path
        or any(part in {".", ".."} for part in start_path.split("/"))
        or not any(
            start_path == p.rstrip("/")
            or start_path.startswith(p.rstrip("/") + "/")
            for p in prefixes
        )
    ):
        raise HTTPException(status_code=423, detail="Research target path scope is invalid")

    parser_profile = row["parser_profile"] or "ei_meta_v1"
    if parser_profile not in {"ei_meta_v1", "ransomware_notice_v1"}:
        raise HTTPException(status_code=423, detail="Research target parser profile is invalid")

    try:
        raw_parser_config = row["parser_config_json"] or "{}"
        parser_config = json.loads(raw_parser_config)
        allowed_config_keys = {"ransomware_terms", "breach_terms", "advisory_terms"}
        if not isinstance(parser_config, dict) or set(parser_config) - allowed_config_keys:
            raise ValueError("Unsupported parser configuration")
        for key, values in parser_config.items():
            if (
                not isinstance(values, list) or len(values) > 20
                or any(not isinstance(value, str) or not value.strip() or len(value.strip()) > 80 for value in values)
            ):
                raise ValueError("Invalid parser phrase list")
            parser_config[key] = list(dict.fromkeys(value.strip() for value in values))
    except (TypeError, ValueError):
        raise HTTPException(status_code=423, detail="Research target parser configuration is invalid")

    return {
        "target_id": row["target_id"],
        "source_id": row["source_id"],
        "onion_origin": row["onion_origin"],
        "allowed_path_prefixes": prefixes,
        "start_path": start_path,
        "parser_profile": parser_profile,
        "parser_config": parser_config,
        "max_pages": int(row["max_pages"]),
        "max_depth": int(row["max_depth"]),
        "max_bytes_per_page": int(row["max_bytes_per_page"]),
        "min_interval_seconds": int(row["min_interval_seconds"]),
    }


@router.get("/internal/v1/research/targets")
async def list_research_targets(authorization: str | None = Header(default=None)):
    _authenticate(authorization)
    db = worker_env.DB
    control = await db.prepare(
        """SELECT enabled, kill_switch FROM research_collector_control
           WHERE control_id = 'tor-research'"""
    ).first()
    if not control or int(control["enabled"]) != 1 or int(control["kill_switch"]) != 0:
        raise HTTPException(status_code=423, detail="Tor research collection is disabled")

    rows = await db.prepare(
        "SELECT target_id FROM research_source_targets WHERE enabled = 1 ORDER BY target_id"
    ).all()
    targets = []
    for row in rows.results:
        try:
            targets.append(await _approved_target(db, row["target_id"]))
        except HTTPException as exc:
            if exc.status_code not in (404, 423):
                raise
    return {"targets": targets, "count": len(targets)}


async def _persist_research_run(db, payload: ResearchRunInput, target: dict):
    started = _parse_aware(payload.started_at)
    completed = _parse_aware(payload.completed_at)
    if completed < started:
        raise HTTPException(status_code=422, detail="Run completion precedes its start")
    if payload.pages_accepted > payload.pages_requested:
        raise HTTPException(status_code=422, detail="Accepted page count exceeds requested page count")
    if payload.pages_requested > target["max_pages"]:
        raise HTTPException(status_code=422, detail="Requested page count exceeds approved target budget")
    if payload.bytes_received > payload.pages_accepted * target["max_bytes_per_page"]:
        raise HTTPException(status_code=422, detail="Received bytes exceed accepted page budget")
    if payload.status == "succeeded" and payload.error_code is not None:
        raise HTTPException(status_code=422, detail="Successful run cannot include an error code")
    canonical_payload = json.dumps(payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical_payload).hexdigest()
    existing = await db.prepare("SELECT target_id, payload_sha256 FROM research_collection_runs WHERE run_id = ?").bind(payload.run_id).first()
    if existing:
        if existing["target_id"] == payload.target_id and existing["payload_sha256"] == payload_sha256:
            return {"run_id": payload.run_id, "already_recorded": True, "persisted": True}
        raise HTTPException(status_code=409, detail="Run identifier already exists with a different or unverifiable payload")
    observed_at = _now_iso()
    statements = [db.prepare(
        """INSERT INTO research_collection_runs
           (run_id, target_id, started_at, completed_at, status, pages_requested, pages_accepted,
            observations_emitted, bytes_received, error_code, payload_sha256)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
    ).bind(payload.run_id, payload.target_id, payload.started_at, payload.completed_at,
           payload.status, payload.pages_requested, payload.pages_accepted,
           len(payload.observations), payload.bytes_received, payload.error_code, payload_sha256)]
    for item in payload.observations:
        statements.append(db.prepare(
            """INSERT OR IGNORE INTO research_observations
               (observation_id, run_id, source_id, source_reference, document_fingerprint,
                incident_type, incident_date, source_published_at, observed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)"""
        ).bind(str(uuid4()), payload.run_id, target["source_id"], item.source_reference,
               item.document_fingerprint, item.incident_type, item.incident_date, observed_at))
    await db.batch(statements)
    return {"run_id": payload.run_id, "already_recorded": False,
            "observations_submitted": len(payload.observations), "persisted": True}

@router.post("/internal/v1/research/fixture-runs")
async def record_synthetic_fixture_run(payload: ResearchRunInput, authorization: str | None = Header(default=None)):
    """Persist metadata from the single owned fixture without enabling Tor research."""
    _authenticate(authorization)
    if payload.target_id != "nas-synthetic-fixture":
        raise HTTPException(status_code=404, detail="Synthetic fixture target not found")
    db = worker_env.DB
    row = await db.prepare(
        """SELECT t.target_id, t.source_id, t.onion_origin, t.enabled, t.max_pages,
                  t.max_bytes_per_page, s.source_type, s.permission_status,
                  s.enabled AS source_enabled
           FROM research_source_targets t JOIN source_registry s ON s.source_id = t.source_id
           WHERE t.target_id = ?"""
    ).bind("nas-synthetic-fixture").first()
    if not row or row["source_id"] != "synthetic-fixtures" or row["source_type"] != "synthetic" or row["permission_status"] != "synthetic_only" or int(row["source_enabled"]) != 1 or int(row["enabled"]) != 0 or row["onion_origin"] != "http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion":
        raise HTTPException(status_code=423, detail="Owned synthetic fixture is not configured")
    target = {"source_id": row["source_id"], "max_pages": int(row["max_pages"]), "max_bytes_per_page": int(row["max_bytes_per_page"])}
    return await _persist_research_run(db, payload, target)

@router.post("/internal/v1/research/runs")
async def record_research_run(
    payload: ResearchRunInput,
    authorization: str | None = Header(default=None),
):
    _authenticate(authorization)
    db = worker_env.DB
    target = await _approved_target(db, payload.target_id)

    return await _persist_research_run(db, payload, target)
