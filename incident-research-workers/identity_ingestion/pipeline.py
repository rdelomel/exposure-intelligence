"""In-memory, synthetic-only identifier HMAC pipeline.

No network, filesystem, logging, database or control-plane access is performed here.
Real datasets are rejected unconditionally; enabling them requires a future reviewed
implementation, not an environment flag.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import re
from typing import Protocol


ALLOWED_FLAGS = {
    "email_address", "phone_number", "password", "username", "full_name",
    "date_of_birth", "physical_address", "government_id", "drivers_licence",
    "passport", "medicare_number", "tax_file_number", "bank_account",
    "payment_card", "security_questions", "ip_address", "employment",
    "family_details", "health", "session_token", "device_info", "unknown",
}


class IngestionRejected(ValueError):
    pass


@dataclass(frozen=True)
class SyntheticApproval:
    source_id: str
    source_type: str
    purpose: str
    approval_status: str
    primary_approver: str
    secondary_approver: str
    provenance_reference: str


class KeyProvider(Protocol):
    def key_for(self, kind: str) -> tuple[str, str]: ...
    def signing_key(self) -> str: ...


def normalise(kind: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IngestionRejected("identifier_invalid")
    value = value.strip()
    if kind == "email":
        value = value.casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise IngestionRejected("email_invalid")
        return value
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        if len(digits) == 10 and digits.startswith("0"):
            digits = "61" + digits[1:]
        elif len(digits) == 11 and digits.startswith("61"):
            pass
        elif not 7 <= len(digits) <= 15:
            raise IngestionRejected("phone_invalid")
        return "+" + digits
    raise IngestionRejected("identifier_kind_unsupported")


def _tag(kind: str, value: str, key: str, version: str) -> str:
    message = f"exposure-intelligence:identity-index:{version}:{kind}:{value}".encode()
    return hmac.new(key.encode(), message, sha256).hexdigest()


def run_synthetic_ingestion(
    records: list[dict],
    approval: SyntheticApproval,
    key_provider: KeyProvider,
) -> dict:
    """Return HMAC-only index entries from fictional records; never persist input."""
    if approval.source_type != "synthetic" or approval.source_id != "synthetic-fixtures":
        raise IngestionRejected("real_ingestion_disabled")
    if approval.purpose != "synthetic_validation" or approval.approval_status != "approved":
        raise IngestionRejected("synthetic_approval_required")
    if not approval.primary_approver.strip() or not approval.secondary_approver.strip():
        raise IngestionRejected("two_approvers_required")
    if approval.primary_approver == approval.secondary_approver:
        raise IngestionRejected("independent_approvers_required")
    if not approval.provenance_reference.startswith("fixture:"):
        raise IngestionRejected("synthetic_provenance_required")
    if not isinstance(records, list) or not 1 <= len(records) <= 1000:
        raise IngestionRejected("record_count_out_of_bounds")

    # Digest/signature are computed in memory. Neither raw input nor its fields are
    # returned, logged, written to disk, or sent to a network service.
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    dataset_digest = sha256(canonical).hexdigest()
    entries: dict[tuple[str, str, str, str], set[str]] = {}
    versions: dict[str, str] = {}
    for record in records:
        if not isinstance(record, dict) or set(record) - {"email", "phone", "data_classes", "incident_reference"}:
            raise IngestionRejected("record_schema_invalid")
        incident_reference = record.get("incident_reference")
        if not isinstance(incident_reference, str) or not incident_reference.startswith("fixture:"):
            raise IngestionRejected("synthetic_incident_reference_required")
        flags = record.get("data_classes", ["unknown"])
        if not isinstance(flags, list) or len(flags) > 20 or any(flag not in ALLOWED_FLAGS for flag in flags):
            raise IngestionRejected("data_flags_invalid")
        flags = set(flags or ["unknown"])
        if not record.get("email") and not record.get("phone"):
            raise IngestionRejected("record_has_no_supported_identifier")
        for kind in ("email", "phone"):
            raw = record.get(kind)
            if raw is None:
                continue
            value = normalise(kind, raw)
            key, version = key_provider.key_for(kind)
            if not key or not version:
                raise IngestionRejected("key_unavailable")
            versions[kind] = version
            tag = _tag(kind, value, key, version)
            entry_key = (kind, tag, version, incident_reference)
            entries.setdefault(entry_key, set()).update(flags)

    output_entries = [
        {
            "identifier_kind": kind,
            "identifier_hmac": tag,
            "key_version": version,
            "incident_reference": incident_reference,
            "source_id": approval.source_id,
            "source_reference": approval.provenance_reference,
            "data_flags": sorted(flags),
        }
        for (kind, tag, version, incident_reference), flags in sorted(entries.items())
    ]
    signed_payload = {
        "mode": "synthetic",
        "source_id": approval.source_id,
        "provenance_reference": approval.provenance_reference,
        "dataset_sha256": dataset_digest,
        "key_versions": versions,
        "primary_approver": approval.primary_approver,
        "secondary_approver": approval.secondary_approver,
        "records_examined": len(records),
        "index_entries": output_entries,
    }
    signature_message = (
        "exposure-intelligence:synthetic-index-output:v1:"
        + json.dumps(signed_payload, sort_keys=True, separators=(",", ":"))
    ).encode()
    signature = hmac.new(key_provider.signing_key().encode(), signature_message, sha256).hexdigest()
    return {
        "mode": "synthetic",
        "source_id": approval.source_id,
        "provenance_reference": approval.provenance_reference,
        "dataset_sha256": dataset_digest,
        "dataset_signature": signature,
        "key_versions": versions,
        "primary_approver": approval.primary_approver,
        "secondary_approver": approval.secondary_approver,
        "records_examined": len(records),
        "index_entries": output_entries,
        "index_entry_count": len(output_entries),
        "raw_data_persisted": False,
        "raw_data_returned": False,
        "real_ingestion_enabled": False,
    }


def reject_real_ingestion(*_args, **_kwargs):
    """Permanent fail-closed placeholder until a separately reviewed implementation exists."""
    raise IngestionRejected("real_ingestion_disabled")
