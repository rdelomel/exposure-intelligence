import itertools
import json
import re
from pathlib import Path

from exposure_claim_pipeline import DATA_CATEGORIES
from risk_interpretation import DATA_CLASSES
from claim_interpretation import interpret_claims

SRC = Path(__file__).resolve().parents[1] / "src"


def _report(categories, band="high"):
    return {
        "data_categories": list(categories),
        "claim_confidence": 90 if band == "high" else 30,
        "claim_confidence_band": band,
        "individual_record_inclusion": "not_confirmed",
    }


def _walk_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_keys(child)


def test_every_category_subset_stays_capped():
    categories = sorted(DATA_CATEGORIES)
    for size in range(len(categories) + 1):
        for subset in itertools.combinations(categories, size):
            result = interpret_claims([_report(subset)])
            assert result["overall"] in {"none", "low", "medium"}
            assert all(risk["severity"] in {"low", "medium"} for risk in result["risks"])
            assert all(action["priority"] in {2, 3} for action in result["actions"])


def test_broad_categories_never_emit_specific_risks_or_actions():
    risk_source = (SRC / "risk_interpretation.py").read_text()
    specific_risk_ids = set(re.findall(r'_risk\(\s*["\']([^"\']+)', risk_source))
    specific_action_ids = set(re.findall(r'add\(["\']([^"\']+)', risk_source))
    specific_ids = specific_risk_ids | specific_action_ids

    result = interpret_claims([_report(DATA_CATEGORIES)])
    assert all(item["id"].startswith("possible_") for item in result["risks"])
    assert all(item["id"].startswith("claim_") for item in result["actions"])
    assert not ({item["id"] for item in result["risks"] + result["actions"]} & specific_ids)


def test_all_categories_together_still_no_identity_fraud_kit():
    result = interpret_claims([_report(DATA_CATEGORIES)])
    assert "identity_fraud_kit" not in {item["id"] for item in result["risks"]}


def test_organisation_only_category_is_t2_without_customer_action():
    result = interpret_claims([_report(["business_information"])])
    assert result["risks"] == []
    assert result["actions"] == []
    assert result["notes"]


def test_organisation_only_categories_create_no_customer_actions():
    categories = {
        "business_information", "source_code_claimed",
        "intellectual_property_claimed", "internal_documents_claimed",
    }
    result = interpret_claims([_report(categories)])
    assert result["actions"] == []
    assert result["risks"] == []


def test_low_band_claim_gets_notice_action_only():
    result = interpret_claims([_report(["authentication_data_claimed"], "low")])
    assert [item["id"] for item in result["actions"]] == ["claim_read_notice"]

def test_low_band_claim_is_capped_at_low_risk():
    result = interpret_claims([_report(["authentication_data_claimed"], "low")])
    assert result["overall"] == "low"
    assert result["risks"] == [{
        "id": "possible_authentication_data",
        "severity": "low",
        "claim_category": "authentication_data_claimed",
        "title": "Possible authentication information claim",
        "why": "The incident claim mentions authentication information. The organisation's notice is needed to establish what type of information was involved.",
    }]


def test_higher_confidence_claim_can_raise_same_category_above_low_band():
    low = _report(["authentication_data_claimed"], "low")
    high = _report(["authentication_data_claimed"], "high")
    for reports in ([low, high], [high, low]):
        result = interpret_claims(reports)
        assert result["overall"] == "medium"
        assert result["risks"][0]["severity"] == "medium"



def test_low_band_incident_actions_are_gated_independently():
    result = interpret_claims([
        _report(["authentication_data_claimed"], "low"),
        _report(["contact_information"], "high"),
    ])
    action_ids = {item["id"] for item in result["actions"]}
    assert "claim_enable_mfa" not in action_ids
    assert "claim_conditional_password_change" not in action_ids
    assert "claim_watch_for_targeted_scams" in action_ids


def test_claim_interpretation_has_no_match_confidence_key():
    result = interpret_claims([_report(["authentication_data_claimed"])])
    assert "confidence" not in set(_walk_keys(result))
    assert "accounts" not in result
    assert "matched" not in json.dumps(result).lower()


def test_output_uses_only_broad_claim_categories():
    result = interpret_claims([_report(DATA_CATEGORIES)])
    emitted = {risk["claim_category"] for risk in result["risks"]}
    assert emitted <= DATA_CATEGORIES
    assert not (emitted & DATA_CLASSES)


def test_authentication_password_change_is_conditional():
    result = interpret_claims([_report(["authentication_data_claimed"])])
    action = next(item for item in result["actions"]
                  if item["id"] == "claim_conditional_password_change")
    assert action["steps"] == [
        "If the organisation confirms customer credentials were affected: change your password on that service and anywhere you reused it."
    ]


def _walk_strings(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key != "id":
                yield from _walk_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_strings(child)
    elif isinstance(value, str):
        yield value


def test_every_password_related_interpretation_string_is_conditional():
    result = interpret_claims([_report(["authentication_data_claimed"])])
    prefix = "If the organisation confirms customer credentials were affected:"
    sensitive = [
        value for value in _walk_strings(result)
        if any(term in value.casefold() for term in ("password", "passcode", "credential", "login"))
    ]
    assert sensitive
    assert all(value.startswith(prefix) for value in sensitive)
