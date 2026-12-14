"""Strict aggregate-only adapter contract for licensed stealer exposure providers.

No provider-specific network calls or secrets are implemented here. A provider
must be contract-approved and return only domain-level exposure metadata.
"""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime
from exposure_claim_pipeline import ClaimValidationError, normalise_domain

REQUIRED_CONTRACT = (
    "permission_status","commercial_multitenant","domain_matching",
    "derived_alerts","aggregate_only","raw_secrets_suppressed",
    "terms_url","permission_reference","last_reviewed_at","review_due_at","enabled",
)


def validate_provider_contract(contract: dict, *, now: datetime) -> None:
    if not isinstance(contract,dict) or any(k not in contract for k in REQUIRED_CONTRACT):
        raise ClaimValidationError("Provider contract approval metadata is incomplete")
    if (contract["permission_status"]!="approved" or contract["enabled"] is not True
        or any(contract[k] is not True for k in (
            "commercial_multitenant","domain_matching","derived_alerts",
            "aggregate_only","raw_secrets_suppressed"))):
        raise ClaimValidationError("Provider is not approved for aggregate multi-tenant use")
    for key in ("last_reviewed_at","review_due_at"):
        try:
            parsed=datetime.fromisoformat(contract[key].replace("Z","+00:00"))
            if parsed.tzinfo is None: raise ValueError()
        except (TypeError,ValueError,AttributeError) as exc:
            raise ClaimValidationError("Provider review dates must be timezone-aware") from exc
    due=datetime.fromisoformat(contract["review_due_at"].replace("Z","+00:00"))
    if due <= now:
        raise ClaimValidationError("Provider contract review is overdue")
    if not contract["terms_url"].startswith("https://") or not contract["permission_reference"]:
        raise ClaimValidationError("Provider contract requires terms and written permission reference")


def adapt_aggregate_exposure(item: dict, *, provider_id: str,
                             contract: dict, now: datetime) -> dict:
    validate_provider_contract(contract,now=now)
    allowed={"domain","organisation","observed_at","event_type","confidence","provider_reference"}
    if not isinstance(item,dict) or set(item)!=allowed:
        raise ClaimValidationError("Provider item contains unsupported or sensitive fields")
    domain=normalise_domain(item["domain"])
    organisation=item["organisation"]
    if not isinstance(organisation,str) or not 1<=len(organisation.strip())<=200:
        raise ClaimValidationError("Invalid organisation")
    if item["event_type"] not in {"stealer_exposure","credential_exposure","employee_exposure"}:
        raise ClaimValidationError("Unsupported aggregate event type")
    if not isinstance(item["provider_reference"],str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}",item["provider_reference"]):
        raise ClaimValidationError("Invalid provider reference")
    try:
        observed=datetime.fromisoformat(item["observed_at"].replace("Z","+00:00"))
        if observed.tzinfo is None: raise ValueError()
    except (TypeError,ValueError,AttributeError) as exc:
        raise ClaimValidationError("observed_at must be timezone-aware ISO-8601") from exc
    confidence=item["confidence"]
    if type(confidence) is not int or not 0<=confidence<=100:
        raise ClaimValidationError("confidence must be an integer from 0 to 100")
    reference="licensed:"+hashlib.sha256(f"{provider_id}:{item['provider_reference']}".encode()).hexdigest()
    return {"provider_id":provider_id,"source_reference":reference,"domain":domain,
            "organisation":" ".join(organisation.split()),"observed_at":observed.isoformat(),
            "event_type":item["event_type"],"confidence":confidence}
