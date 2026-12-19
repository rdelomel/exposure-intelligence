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


# ---------------------------------------------------------------------------------------------
# Gated modes (plan Task 8): org_hashed_list and authorised_dataset.
#
# Skeleton only. Both modes accept SYNTHETIC data and nothing else: the source must be synthetic,
# every reference must be a fixture reference, and any non-synthetic source is rejected
# unconditionally with real_ingestion_disabled, whatever the provenance says. The gate exists so
# the controls (provenance, counsel reference, dataset digest binding, two distinct approvers,
# kill switch) are built and tested before any supplier is considered.
# ---------------------------------------------------------------------------------------------

GATED_MODES = ("org_hashed_list", "authorised_dataset")
_PROVENANCE_FIELDS = (
    "supplier_name", "acquisition_route", "permission_basis", "retention_policy",
    "takedown_terms", "counsel_reference", "dataset_sha256",
)


@dataclass(frozen=True)
class GatedApproval:
    mode: str
    source_id: str
    source_type: str
    provenance_reference: str
    supplier_name: str
    acquisition_route: str
    permission_basis: str
    retention_policy: str
    takedown_terms: str
    counsel_reference: str
    dataset_sha256: str
    primary_approver: str
    secondary_approver: str
    approval_status: str = "approved"


def canonical_digest(records) -> str:
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return sha256(canonical).hexdigest()


def _check_gate(mode: str, records, approval: GatedApproval, halted: bool) -> str:
    if halted is not False:
        raise IngestionRejected("ingestion_halted")  # fail closed: caller must pass halted=False explicitly
    if mode not in GATED_MODES or approval.mode != mode:
        raise IngestionRejected("mode_unsupported")
    if (
        approval.source_type != "synthetic" or not approval.source_id.startswith("synthetic-")
        or not approval.provenance_reference.startswith("fixture:")
    ):
        raise IngestionRejected("real_ingestion_disabled")
    if approval.approval_status != "approved":
        raise IngestionRejected("approval_required")
    if any(not str(getattr(approval, name, "")).strip() for name in _PROVENANCE_FIELDS):
        raise IngestionRejected("provenance_incomplete")
    if not approval.primary_approver.strip() or not approval.secondary_approver.strip():
        raise IngestionRejected("two_approvers_required")
    if approval.primary_approver == approval.secondary_approver:
        raise IngestionRejected("independent_approvers_required")
    if not isinstance(records, list) or not 1 <= len(records) <= 1000:
        raise IngestionRejected("record_count_out_of_bounds")
    digest = canonical_digest(records)
    if not hmac.compare_digest(digest, approval.dataset_sha256):
        raise IngestionRejected("dataset_digest_mismatch")
    return digest


# Content-level synthetic check for authorised_dataset: labels alone are not trusted. Raw emails must use
# a reserved/test domain (RFC 2606 / 6761) and phones must sit in the ACMA block reserved for fictional
# use (0491 570 xxx). Anything else is treated as potentially real and rejected. (ACMA block per the
# regulator's published drama-number list; confirm before relying on it.)
_RESERVED_EMAIL_DOMAINS = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|[a-z0-9-]+\.(?:test|invalid|example)|test|invalid|example)$")
_FICTIONAL_PHONE = re.compile(r"^(?:\+?61|0)491570\d{3}$")


def _require_synthetic_identifier(kind: str, raw) -> None:
    if not isinstance(raw, str):
        raise IngestionRejected("non_synthetic_identifier")
    if kind == "email":
        domain = raw.strip().lower().rpartition("@")[2]
        if not domain or not _RESERVED_EMAIL_DOMAINS.search(domain):
            raise IngestionRejected("non_synthetic_identifier")
    else:
        digits = re.sub(r"[\s()-]", "", raw)
        if not _FICTIONAL_PHONE.fullmatch(digits):
            raise IngestionRejected("non_synthetic_identifier")


def _flags(record) -> set[str]:
    flags = record.get("data_classes", ["unknown"])
    if not isinstance(flags, list) or len(flags) > 20 or any(flag not in ALLOWED_FLAGS for flag in flags):
        raise IngestionRejected("data_flags_invalid")
    return set(flags or ["unknown"])


def _signed_output(mode: str, approval: GatedApproval, digest: str, versions: dict, entries: list,
                   examined: int, key_provider: KeyProvider) -> dict:
    signed = {
        "mode": mode, "source_id": approval.source_id, "provenance_reference": approval.provenance_reference,
        "dataset_sha256": digest, "key_versions": versions, "primary_approver": approval.primary_approver,
        "secondary_approver": approval.secondary_approver, "records_examined": examined, "index_entries": entries,
    }
    message = (
        f"exposure-intelligence:{mode}-index-output:v1:" + json.dumps(signed, sort_keys=True, separators=(",", ":"))
    ).encode()
    return {
        **{k: v for k, v in signed.items()},
        "dataset_signature": hmac.new(key_provider.signing_key().encode(), message, sha256).hexdigest(),
        "index_entry_count": len(entries),
        "raw_data_persisted": False, "raw_data_returned": False, "real_ingestion_enabled": False,
        "data_origin": "synthetic",
    }


def run_gated_ingestion(mode: str, records: list[dict], approval: GatedApproval,
                        key_provider: KeyProvider, *, halted: bool) -> dict:
    """Gated skeleton for org_hashed_list and authorised_dataset (synthetic data only).

    authorised_dataset: records hold raw synthetic identifiers; they are normalised and HMAC'd in memory.
    org_hashed_list: records hold only organisation-computed tags; raw identifiers are rejected outright.
    """
    digest = _check_gate(mode, records, approval, halted)
    entries: dict[tuple, set[str]] = {}
    versions: dict[str, str] = {}
    for record in records:
        if not isinstance(record, dict):
            raise IngestionRejected("record_schema_invalid")
        reference = record.get("incident_reference")
        if not isinstance(reference, str) or not reference.startswith("fixture:"):
            raise IngestionRejected("synthetic_incident_reference_required")
        flags = _flags(record)
        if mode == "org_hashed_list":
            if set(record) - {"identifier_kind", "tag", "incident_reference", "data_classes", "key_version"}:
                raise IngestionRejected("raw_identifier_not_accepted")
            kind, tag, version = record.get("identifier_kind"), record.get("tag"), record.get("key_version")
            if kind not in ("email", "phone") or not isinstance(tag, str) or not re.fullmatch(r"[a-f0-9]{64}", tag):
                raise IngestionRejected("tag_invalid")
            if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,32}", version):
                raise IngestionRejected("key_version_invalid")
            versions[kind] = version
            entries.setdefault((kind, tag, version, reference), set()).update(flags)
            continue
        if set(record) - {"email", "phone", "data_classes", "incident_reference"}:
            raise IngestionRejected("record_schema_invalid")
        if not record.get("email") and not record.get("phone"):
            raise IngestionRejected("record_has_no_supported_identifier")
        for kind in ("email", "phone"):
            raw = record.get(kind)
            if raw is None:
                continue
            _require_synthetic_identifier(kind, raw)
            key, version = key_provider.key_for(kind)
            if not key or not version:
                raise IngestionRejected("key_unavailable")
            versions[kind] = version
            entries.setdefault((kind, _tag(kind, normalise(kind, raw), key, version), version, reference), set()).update(flags)
    output = [
        {
            "identifier_kind": kind, "identifier_hmac": tag, "key_version": version,
            "incident_reference": reference, "source_id": approval.source_id,
            "source_reference": approval.provenance_reference, "data_flags": sorted(flags),
        }
        for (kind, tag, version, reference), flags in sorted(entries.items())
    ]
    return _signed_output(mode, approval, digest, versions, output, len(records), key_provider)
