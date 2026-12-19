"""Internal import boundary for HMAC-only synthetic identity index entries.

The endpoint accepts only the signed output contract from the isolated synthetic runner.
It cannot accept raw identifiers or real supplier datasets.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import json
import re
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from workers import env as worker_env

from identity_ingestion_gate_api import ensure_not_halted

router = APIRouter()


class IndexEntryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identifier_kind: Literal["email", "phone"]
    identifier_hmac: str = Field(pattern=r"^[a-f0-9]{64}$")
    key_version: str = Field(min_length=1, max_length=32)
    incident_reference: str = Field(min_length=8, max_length=120)
    source_id: Literal["synthetic-fixtures"]
    source_reference: str = Field(min_length=8, max_length=120)
    data_flags: list[str] = Field(min_length=1, max_length=20)

    @field_validator("incident_reference", "source_reference")
    @classmethod
    def _fixture_reference(cls, value: str) -> str:
        if not value.startswith("fixture:") or not re.fullmatch(r"[A-Za-z0-9._:-]{8,120}", value):
            raise ValueError("Only synthetic fixture references are accepted")
        return value

    @field_validator("data_flags")
    @classmethod
    def _flags(cls, values: list[str]) -> list[str]:
        allowed = {
            "email_address", "phone_number", "password", "username", "full_name",
            "date_of_birth", "physical_address", "government_id", "drivers_licence",
            "passport", "medicare_number", "tax_file_number", "bank_account",
            "payment_card", "security_questions", "ip_address", "employment",
            "family_details", "health", "session_token", "device_info", "unknown",
        }
        if any(value not in allowed for value in values):
            raise ValueError("Unsupported data category")
        return sorted(set(values))


class SyntheticIndexImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["synthetic"]
    source_id: Literal["synthetic-fixtures"]
    provenance_reference: str = Field(min_length=8, max_length=120)
    dataset_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    dataset_signature: str = Field(pattern=r"^[a-f0-9]{64}$")
    key_versions: dict[str, str]
    primary_approver: str = Field(min_length=3, max_length=100)
    secondary_approver: str = Field(min_length=3, max_length=100)
    records_examined: int = Field(ge=1, le=1000)
    index_entries: list[IndexEntryInput] = Field(min_length=1, max_length=2000)
    index_entry_count: int = Field(ge=1, le=2000)
    raw_data_persisted: Literal[False]
    raw_data_returned: Literal[False]
    real_ingestion_enabled: Literal[False]

    @field_validator("provenance_reference")
    @classmethod
    def _provenance(cls, value: str) -> str:
        if not value.startswith("fixture:") or not re.fullmatch(r"[A-Za-z0-9._:-]{8,120}", value):
            raise ValueError("Only synthetic fixture provenance is accepted")
        return value


def _authenticate(value: str | None) -> None:
    expected = str(getattr(worker_env, "EI_SYNTHETIC_IDENTITY_INGEST_TOKEN", "") or "")
    supplied = value[7:] if value and value.startswith("Bearer ") else ""
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Synthetic identity import is not configured")
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorised")


@router.post("/internal/v1/identity-index/synthetic-import")
async def import_synthetic_identity_index(
    payload: SyntheticIndexImport,
    authorization: str | None = Header(default=None),
):
    _authenticate(authorization)
    await ensure_not_halted(worker_env.DB)
    if payload.primary_approver == payload.secondary_approver:
        raise HTTPException(status_code=422, detail="Two distinct approvers are required")
    if payload.index_entry_count != len(payload.index_entries):
        raise HTTPException(status_code=422, detail="Index entry count does not match payload")
    if set(payload.key_versions) - {"email", "phone"}:
        raise HTTPException(status_code=422, detail="Unsupported key-version channel")
    if not payload.key_versions or any(not value for value in payload.key_versions.values()):
        raise HTTPException(status_code=422, detail="Key versions are required")
    for entry in payload.index_entries:
        if entry.source_id != payload.source_id or entry.source_reference != payload.provenance_reference:
            raise HTTPException(status_code=422, detail="Index entry provenance does not match import")
        if payload.key_versions.get(entry.identifier_kind) != entry.key_version:
            raise HTTPException(status_code=422, detail="Index entry key version does not match import")

    signing_key = str(getattr(worker_env, "EI_DATASET_SIGNING_KEY", "") or "")
    if len(signing_key) < 32:
        raise HTTPException(status_code=503, detail="Synthetic dataset signature verification is not configured")
    signed_payload = {
        "mode": payload.mode,
        "source_id": payload.source_id,
        "provenance_reference": payload.provenance_reference,
        "dataset_sha256": payload.dataset_sha256,
        "key_versions": payload.key_versions,
        "primary_approver": payload.primary_approver,
        "secondary_approver": payload.secondary_approver,
        "records_examined": payload.records_examined,
        "index_entries": [entry.model_dump() for entry in payload.index_entries],
    }
    signature_message = (
        "exposure-intelligence:synthetic-index-output:v1:"
        + json.dumps(signed_payload, sort_keys=True, separators=(",", ":"))
    ).encode()
    expected = hmac.new(signing_key.encode(), signature_message, "sha256").hexdigest()
    if not hmac.compare_digest(expected, payload.dataset_signature):
        raise HTTPException(status_code=403, detail="Synthetic dataset signature is invalid")

    db = worker_env.DB
    prior = await db.prepare(
        "SELECT run_id FROM identity_ingestion_runs WHERE dataset_sha256=? AND mode='synthetic' LIMIT 1"
    ).bind(payload.dataset_sha256).first()
    if prior:
        return {"status": "already_imported", "run_id": prior["run_id"], "index_entries_written": 0}

    now = datetime.now(timezone.utc)
    now_s = now.isoformat()
    expires = (now + timedelta(days=30)).isoformat()
    provenance_id = "synthetic-identity-index-fixture-v1"
    run_id = str(uuid4())
    statements = [
        db.prepare(
            """INSERT OR IGNORE INTO identity_ingestion_provenance
               (provenance_id,source_id,supplier_name,source_reference,purpose,
                permission_basis,terms_url,retention_policy,jurisdiction,
                commercial_reuse_review,approval_status,created_at)
               VALUES (?,'synthetic-fixtures','Bundled fictional fixtures',?,
                       'identity_exposure_matching','Fictional data only',
                       'not_applicable:synthetic','synthetic_only','not_applicable',
                       'not_reviewed','pending',?)"""
        ).bind(provenance_id, payload.provenance_reference, now_s),
        db.prepare(
            """INSERT INTO identity_ingestion_runs
               (run_id,provenance_id,mode,dataset_sha256,dataset_signature,
                email_key_version,phone_key_version,primary_approver,secondary_approver,
                status,records_examined,index_entries_written,raw_data_persisted,created_at)
               VALUES (?,?, 'synthetic',?,?,?,?,?,?,'completed',?,?,0,?)"""
        ).bind(
            run_id, provenance_id, payload.dataset_sha256, payload.dataset_signature,
            payload.key_versions.get("email"), payload.key_versions.get("phone"),
            payload.primary_approver, payload.secondary_approver,
            payload.records_examined, len(payload.index_entries), now_s,
        ),
    ]
    for entry in payload.index_entries:
        statements.append(db.prepare(
            """INSERT OR IGNORE INTO identity_exposure_index
               (index_entry_id,identifier_kind,identifier_hmac,key_version,
                incident_reference,source_id,source_reference,data_flags_json,
                provenance_id,created_at,expires_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)"""
        ).bind(
            str(uuid4()), entry.identifier_kind, entry.identifier_hmac,
            entry.key_version, entry.incident_reference, entry.source_id,
            entry.source_reference, json.dumps(entry.data_flags), provenance_id,
            now_s, expires,
        ))
    await db.batch(statements)
    return {
        "status": "imported",
        "run_id": run_id,
        "index_entries_written": len(payload.index_entries),
        "raw_data_persisted": False,
        "real_ingestion_enabled": False,
        "expires_at": expires,
    }
