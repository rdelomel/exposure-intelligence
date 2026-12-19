"""Interpretation of organisation-reported inclusion (tier T3).

T1/T2 are public incident claims and never establish inclusion. T3 exists only when an
organisation itself reports that this person's record was included (claim-code redemption or an
affected org_query answer). Pure functions, no I/O.

Vocabularies stay separate and are never bridged by inference:
- broad claim categories (claim_interpretation) describe what a public claim mentions;
- ORG_ATTRIBUTED_CLASSES are specific classes an organisation explicitly states, in a structured
  field. Only these can reach the deterministic rules in risk_interpretation.
High and critical severities are therefore reachable only from T3 with explicit classes. They
come from the same deterministic rules, never automatically from the tier.
"""
from __future__ import annotations

from claim_interpretation import interpret_claims
from risk_interpretation import DATA_CLASSES, interpret as interpret_classes

STATEMENT = "The organisation reports that your record was included."

# Specific classes an organisation may attribute. Technical telemetry classes are excluded.
ORG_ATTRIBUTED_CLASSES = frozenset(DATA_CLASSES) - {"ip_address", "device_info", "session_token"}

_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalise_confirmed_classes(values) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return sorted({v for v in values if isinstance(v, str) and v in ORG_ATTRIBUTED_CLASSES})


def max_severity(*values: str) -> str:
    return max(values, key=lambda v: _SEVERITY_RANK.get(v, 0), default="none")


def t3_base_action() -> dict:
    return {
        "id": "t3_follow_organisation_instructions", "priority": 1,
        "title": "Follow the organisation's instructions",
        "why": STATEMENT + " Its own notification is the authority on what was involved and what to do.",
        "steps": [
            "Read the notification the organisation sent you.",
            "Contact the organisation using details from its official website, not links in unexpected messages.",
        ],
        "links": [], "triggered_by": ["organisation_reported_inclusion"],
    }


def interpret_org_confirmation(record: dict) -> dict:
    """record: {organisation, incident_id, categories, confirmed_classes}.

    Without explicit confirmed_classes the result is limited to the broad-claim rules
    (severity capped at medium). With them, the deterministic class rules decide, so high or
    critical are possible but never automatic.
    """
    classes = normalise_confirmed_classes(record.get("confirmed_classes"))
    categories = [c for c in (record.get("categories") or []) if isinstance(c, str)] or ["unknown"]
    # The organisation itself states inclusion, so the broad rules use the high band.
    broad = interpret_claims([{"data_categories": categories, "claim_confidence_band": "high"}])
    risks = [dict(r, basis="broad_claim_category") for r in broad["risks"]]
    actions = list(broad["actions"])
    overall = broad["overall"]
    if classes:
        specific = interpret_classes([{
            "source_name": str(record.get("organisation") or "Organisation")[:180],
            "source_reference": str(record.get("incident_id") or "")[:64],
            "confidence": 100, "data_classes": classes, "breach_date": None,
            "source_type": "organisation_confirmation",
        }])
        for risk in specific["risks"]:
            risks.append({
                "id": "t3_" + risk["id"], "severity": risk["severity"], "title": risk["title"],
                "why": risk["explanation"], "basis": "organisation_attributed_classes",
                "classes": risk["basis"],
            })
        for action in specific["actions"]:
            actions.append({
                "id": "t3_" + action["id"], "priority": action["priority"], "title": action["title"],
                "why": action["why"], "steps": list(action["steps"]), "links": list(action["links"]),
                "triggered_by": ["t3_" + t for t in action["triggered_by"]],
            })
        overall = max_severity(overall, specific["overall"])
    actions.append(t3_base_action())
    actions.sort(key=lambda a: (a["priority"], a["id"]))
    return {
        "tier": "T3", "overall": overall, "risks": risks, "actions": actions,
        "confirmed_classes": classes,
        "high_critical_eligible": bool(classes),
        "individual_record_inclusion": "reported_by_organisation",
        "statement": STATEMENT,
    }
