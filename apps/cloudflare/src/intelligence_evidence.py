"""Canonical, metadata-only evidence contract for continuous intelligence ingestion.

This module deliberately has no provider, network, database or Cloudflare dependencies.
It validates already-minimised evidence. It must never receive a raw source record or
a plaintext user identifier.
"""
from datetime import datetime, timezone
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DATA_CLASSES = frozenset({
    "email_address", "password", "username", "phone_number", "full_name",
    "date_of_birth", "physical_address", "government_id", "drivers_licence",
    "passport", "medicare_number", "tax_file_number", "bank_account",
    "payment_card", "security_questions", "ip_address", "employment",
    "family_details", "health", "session_token", "device_info",
})
EVIDENCE_BASES = {
    "provider_category_metadata", "direct_record_metadata",
    "analyst_verified", "synthetic_fixture",
}
HEX_64 = re.compile(r"^[a-f0-9]{64}$")


class EvidenceDataPoint(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    data_class: str
    status: Literal["true", "false", "unknown"] = "unknown"
    confidence: int | None = Field(default=None, ge=0, le=100)
    evidence_basis: Literal[
        "provider_category_metadata", "direct_record_metadata",
        "analyst_verified", "synthetic_fixture",
    ]
    observed_at: str

    @field_validator("data_class")
    @classmethod
    def known_data_class(cls, value: str) -> str:
        if value not in DATA_CLASSES:
            raise ValueError("Unknown data category")
        return value

    @field_validator("observed_at")
    @classmethod
    def valid_observed_at(cls, value: str) -> str:
        _parse_timestamp(value)
        return value

    @model_validator(mode="after")
    def false_requires_explicit_evidence(self):
        if self.status == "false" and self.evidence_basis not in {
            "direct_record_metadata", "analyst_verified"
        }:
            raise ValueError("A false assertion requires explicit record-level or analyst evidence")
        return self


class CanonicalExposureEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    schema_version: Literal["1"] = "1"
    source_id: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    source_reference: str = Field(min_length=1, max_length=200)
    source_record_fingerprint: str
    identifier_kind: Literal["email", "phone", "username", "name"]
    identifier_fingerprint: str
    fingerprint_key_version: str = Field(min_length=1, max_length=32)
    breach_name: str | None = Field(default=None, max_length=160)
    breach_domain: str | None = Field(default=None, max_length=253)
    breach_date: str | None = None
    source_published_at: str | None = None
    discovered_at: str
    collected_at: str
    ingested_at: str
    source_confidence: int | None = Field(default=None, ge=0, le=100)
    match_confidence: int = Field(ge=0, le=100)
    evidence_basis: Literal[
        "provider_category_metadata", "direct_record_metadata",
        "analyst_verified", "synthetic_fixture",
    ]
    data_points: list[EvidenceDataPoint] = Field(min_length=1, max_length=21)

    @field_validator("source_record_fingerprint", "identifier_fingerprint")
    @classmethod
    def valid_fingerprint(cls, value: str) -> str:
        if not HEX_64.fullmatch(value):
            raise ValueError("Fingerprint must be a 64-character lowercase hex HMAC")
        return value

    @field_validator("source_reference")
    @classmethod
    def opaque_source_reference(cls, value: str) -> str:
        # Avoid accidentally placing an email address or URL in the opaque reference field.
        if "@" in value or "://" in value or any(ch.isspace() for ch in value):
            raise ValueError("Source reference must be an opaque non-PII reference")
        return value

    @field_validator("breach_date")
    @classmethod
    def valid_breach_date(cls, value: str | None) -> str | None:
        if value is not None:
            datetime.strptime(value, "%Y-%m-%d")
        return value

    @field_validator("source_published_at", "discovered_at", "collected_at", "ingested_at")
    @classmethod
    def valid_timestamps(cls, value: str | None) -> str | None:
        if value is not None:
            _parse_timestamp(value)
        return value

    @model_validator(mode="after")
    def unique_categories(self):
        classes = [point.data_class for point in self.data_points]
        if len(classes) != len(set(classes)):
            raise ValueError("Only one data-point assertion per category is allowed per event")
        return self


def _parse_timestamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Timestamp must be ISO 8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def canonicalise_evidence(payload: dict) -> dict:
    """Validate and return a JSON-compatible canonical evidence envelope."""
    evidence = CanonicalExposureEvidence.model_validate(payload)
    return evidence.model_dump(mode="json")
