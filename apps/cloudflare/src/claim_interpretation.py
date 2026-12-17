"""Conservative interpretation of broad public incident claims.

This module is deliberately separate from risk_interpretation: broad incident
claims are not evidence that a particular person's data was exposed.
"""
from __future__ import annotations

from datetime import date

from risk_interpretation import LINKS

MAX_CLAIM_SEVERITY = "medium"
_SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2}

# These are claim categories, not specific personal-data classes.
_ORGANISATION_ONLY = {
    "business_information",
    "source_code_claimed",
    "intellectual_property_claimed",
    "internal_documents_claimed",
}

_RULES = {
    "authentication_data_claimed": {
        "risk": ("possible_authentication_data", "medium",
                 "Possible authentication information claim",
                 "The incident claim mentions authentication information. The organisation's notice is needed to establish what type of information was involved."),
        "actions": [
            ("claim_read_notice", 2, "Read the organisation's notice",
             "Check the organisation's official notice for the information involved and its recommended steps.",
             ["Open the organisation's official website directly and review its incident notice."], []),
            ("claim_enable_mfa", 3, "Review multi-factor authentication",
             "Additional sign-in protection may help when the organisation confirms it is appropriate.",
             ["If the organisation confirms customer credentials were affected: enable multi-factor authentication or a passkey on that service."], ["acsc"]),
            ("claim_conditional_password_change", 2, "Follow confirmed sign-in guidance",
             "Do not assume sign-in secrets were involved; follow the organisation's confirmation.",
             ["If the organisation confirms customer credentials were affected: change your password on that service and anywhere you reused it."], ["acsc"]),
        ],
    },
    "financial_information_claimed": {
        "risk": ("possible_financial_information", "medium",
                 "Possible financial information claim",
                 "The incident claim mentions financial information, but does not establish that your individual record or payment details were included."),
        "actions": [
            ("claim_monitor_statements", 2, "Monitor relevant financial activity",
             "Review statements and transaction alerts for activity you do not recognise.",
             ["Review recent statements and turn on transaction alerts where available."], []),
            ("claim_contact_bank_if_card_details_used", 2, "Contact your bank if card details are confirmed",
             "Your bank can advise whether any account or card protection is appropriate.",
             ["If the organisation confirms your card or bank details were involved, contact your bank using its official app or the number on your card."], []),
        ],
    },
    "contact_information": {
        "risk": ("possible_contact_information", "low",
                 "Possible contact information claim",
                 "The incident claim mentions contact information. This may increase the plausibility of targeted messages, but does not establish individual inclusion."),
        "actions": [
            ("claim_watch_for_targeted_scams", 3, "Watch for targeted scams",
             "Be cautious of unexpected contact that refers to the organisation or incident.",
             ["Treat unexpected calls, texts and emails as untrusted until independently verified."], ["acsc"]),
            ("claim_verify_unexpected_requests", 3, "Verify unexpected requests independently",
             "Scammers may use an incident claim to create urgency or impersonate an organisation.",
             ["Contact the organisation using details from its official website, not links or numbers in an unexpected message."], ["acsc"]),
        ],
    },
    "personal_information_claimed": {
        "risk": ("possible_personal_information", "low",
                 "Possible personal information claim",
                 "The incident claim mentions personal information but does not identify the specific information or establish individual inclusion."),
        "actions": [
            ("claim_read_notice", 2, "Read the organisation's notice",
             "The organisation's official notice is the best source for what information it says was involved.",
             ["Review the organisation's official incident notice and any advice it provides."], []),
            ("claim_contact_idcare_if_documents_confirmed", 3, "Seek identity support if documents are confirmed",
             "Specialist support may help if the organisation confirms identity documents were involved.",
             ["If the organisation confirms identity-document exposure, consider contacting IDCARE for guidance."], ["idcare"]),
        ],
    },
    "unknown": {
        "risk": ("possible_unknown_claim", "low",
                 "Unspecified incident claim",
                 "The source does not identify a specific information category. Check the organisation's notice before taking action."),
        "actions": [
            ("claim_read_notice", 2, "Read the organisation's notice",
             "Use the organisation's official notice to understand what it says happened.",
             ["Open the organisation's official website directly and review its incident notice."], []),
        ],
    },
}


def evidence_tier(report: dict) -> str:
    """T1 is an associated incident claim; T2 adds a broad claimed category."""
    categories = report.get("data_categories") or ["unknown"]
    return "T1" if set(categories) <= {"unknown"} else "T2"


def interpret_claims(reports: list[dict], today: date | None = None) -> dict:
    """Interpret public claims without inferring an individual's record inclusion."""
    del today  # Reserved for deterministic future freshness rules; no date inference today.
    risks_by_id = {}
    actions_by_id = {}
    notes = []

    for report in reports or []:
        categories = set(report.get("data_categories") or ["unknown"])
        band = report.get("claim_confidence_band", "low")
        if band not in {"low", "moderate", "high"}:
            band = "low"

        for category in sorted(categories):
            if category in _ORGANISATION_ONLY:
                notes.append(
                    "This claim concerns organisational information and does not create a personal remediation action."
                )
                continue
            rule = _RULES.get(category, _RULES["unknown"])
            risk_id, severity, title, why = rule["risk"]
            effective_severity = min(
                severity,
                MAX_CLAIM_SEVERITY,
                "low" if band == "low" else MAX_CLAIM_SEVERITY,
                key=lambda value: _SEVERITY_ORDER[value],
            )
            existing_risk = risks_by_id.get(risk_id)
            if existing_risk is None:
                risks_by_id[risk_id] = {
                    "id": risk_id,
                    "severity": effective_severity,
                    "claim_category": category,
                    "title": title,
                    "why": why,
                }
            elif _SEVERITY_ORDER[effective_severity] > _SEVERITY_ORDER[existing_risk["severity"]]:
                # A stronger, separately assessed claim may raise the category's
                # severity; a low-band claim alone can never raise it above low.
                existing_risk["severity"] = effective_severity

            # A low reviewer-assessed claim score gets only the notice action.
            for action in rule["actions"]:
                action_id, priority, action_title, action_why, steps, link_keys = action
                if band == "low" and action_id != "claim_read_notice":
                    continue
                existing = actions_by_id.get(action_id)
                if existing:
                    existing["priority"] = min(existing["priority"], priority)
                    existing["triggered_by"] = sorted(set(existing["triggered_by"]) | {risk_id})
                    continue
                actions_by_id[action_id] = {
                    "id": action_id,
                    "priority": min(priority, 3),
                    "title": action_title,
                    "why": action_why,
                    "steps": list(steps),
                    "links": [LINKS[key] for key in link_keys],
                    "triggered_by": [risk_id],
                }

    risks = sorted(risks_by_id.values(), key=lambda item: (
        _SEVERITY_ORDER[item["severity"]], item["id"]
    ))
    actions = sorted(actions_by_id.values(), key=lambda item: (item["priority"], item["id"]))
    overall = max((risk["severity"] for risk in risks), key=lambda value: _SEVERITY_ORDER[value], default="none")
    return {
        "version": 1,
        "kind": "public_claim_interpretation",
        "overall": overall,
        "risks": risks,
        "actions": actions,
        "notes": sorted(set(notes)),
        "match_basis": "customer_declared_service_domain",
        "individual_record_inclusion": "not_confirmed",
    }
