import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import risk_interpretation as ri  # noqa: E402

from test_identity import make_investigation  # noqa: E402

TODAY = date(2026, 12, 13)


def f(name, classes, conf=95, when="2025-06-01", synthetic=False, ref=None):
    return {"source_name": name, "source_reference": ref or f"ref:{name}", "confidence": conf,
            "data_classes": classes, "breach_date": when,
            "source_type": "synthetic" if synthetic else "breach_database"}


def run(*findings):
    return ri.interpret(list(findings), today=TODAY)


def ids(out):
    return {r["id"] for r in out["risks"]}


def action_ids(out):
    return {a["id"] for a in out["actions"]}


# ---- rules ---------------------------------------------------------------------------

def test_no_findings_means_no_risk():
    out = run()
    assert out["overall"] == "none" and out["risks"] == [] and out["actions"] == []


def test_email_only_exposure_produces_no_compound_risk():
    assert run(f("A", ["email_address"]))["risks"] == []


def test_sim_swap_needs_phone_dob_and_email_or_name():
    assert "sim_swap_takeover" not in ids(run(f("A", ["phone_number", "email_address"])))
    assert "sim_swap_takeover" not in ids(run(f("A", ["phone_number", "date_of_birth"])))
    out = run(f("A", ["phone_number", "email_address", "date_of_birth"]))
    assert "sim_swap_takeover" in ids(out) and "lock_phone_number" in action_ids(out)


def test_classes_combine_across_different_sources():
    out = run(f("A", ["phone_number", "email_address"]), f("B", ["date_of_birth"]))
    risk = next(r for r in out["risks"] if r["id"] == "sim_swap_takeover")
    assert risk["sources"] == ["A", "B"]


def test_identity_fraud_kit_severity_rises_with_government_id():
    base = run(f("A", ["full_name", "date_of_birth", "physical_address"]))
    assert next(r for r in base["risks"] if r["id"] == "identity_fraud_kit")["severity"] == "high"
    plus = run(f("A", ["full_name", "date_of_birth", "physical_address", "drivers_licence"]))
    assert next(r for r in plus["risks"] if r["id"] == "identity_fraud_kit")["severity"] == "critical"
    assert plus["overall"] == "critical"
    assert {"credit_ban", "replace_licence"} <= action_ids(plus)


def test_each_government_document_gets_its_own_australian_action():
    out = run(f("A", ["passport", "medicare_number", "tax_file_number"]))
    assert {"replace_passport", "replace_medicare", "protect_tfn"} <= action_ids(out)
    urls = {l["url"] for a in out["actions"] for l in a["links"]}
    assert {"https://www.passports.gov.au", "https://www.servicesaustralia.gov.au",
            "https://www.ato.gov.au"} <= urls


def test_password_in_two_distinct_sources_flags_reuse():
    out = run(f("A", ["password"]), f("B", ["password"]))
    assert "password_reuse_likely" in ids(out) and "change_reused_passwords" in action_ids(out)


def test_same_source_twice_is_not_reuse():
    out = run(f("A", ["password"], ref="r1"), f("A", ["password"], ref="r1"))
    assert "password_reuse_likely" not in ids(out) and "password_exposed" in ids(out)


def test_recent_password_exposure_is_more_urgent_than_old():
    old = run(f("A", ["password"], when="2016-01-01"))
    new = run(f("A", ["password"], when="2026-03-01"))
    assert next(r for r in old["risks"])["severity"] == "medium"
    assert next(r for r in new["risks"])["severity"] == "high"
    assert next(a for a in old["actions"])["priority"] == 2
    assert next(a for a in new["actions"])["priority"] == 1


def test_unknown_breach_date_is_not_treated_as_recent():
    out = run(f("A", ["password"], when=None))
    assert next(r for r in out["risks"])["severity"] == "medium"


def test_session_or_device_data_is_critical_and_leads_the_plan():
    out = run(f("A", ["session_token"]), f("B", ["password"]))
    assert out["overall"] == "critical"
    assert out["risks"][0]["id"] == "device_or_session_compromise"
    assert out["actions"][0]["id"] == "secure_device"


def test_financial_and_health_and_scam_rules():
    out = run(f("A", ["payment_card", "health"]),
              f("B", ["phone_number", "email_address", "full_name"]))
    assert {"financial_details_exposed", "sensitive_health_data", "targeted_scam"} <= ids(out)
    assert "contact_bank" in action_ids(out)


# ---- trust boundaries -------------------------------------------------------------------

def test_low_confidence_matches_never_drive_risks_or_actions():
    out = run(f("A", ["session_token", "password", "payment_card"], conf=40))
    assert out["risks"] == [] and out["actions"] == []
    assert out["possible_matches_excluded"] == 1
    assert out["accounts"][0]["status"] == "possible"


def test_unknown_data_classes_are_dropped_not_trusted():
    assert ri.normalise_data_classes(["password", "PASSWORD", "plaintext_dump", 7, None]) == ["password"]
    assert ri.normalise_data_classes("password") == [] and ri.normalise_data_classes(None) == []
    assert run(f("A", ["made_up_class"]))["risks"] == []


def test_synthetic_sources_are_labelled_synthetic():
    out = run(f("S", ["session_token"], synthetic=True))
    assert out["risks"][0]["synthetic"] is True and out["actions"][0]["synthetic"] is True
    mixed = run(f("S", ["password"], synthetic=True), f("R", ["password"]))
    assert next(r for r in mixed["risks"])["synthetic"] is False


def test_actions_are_deduplicated_and_ordered_deterministically():
    findings = [f("A", ["password"]), f("B", ["password"]), f("C", ["session_token"])]
    a, b = run(*findings), run(*reversed(findings))
    assert a["actions"] == b["actions"] and a["risks"] == b["risks"]
    assert len([x for x in a["actions"] if x["id"] == "secure_device"]) == 1
    prios = [x["priority"] for x in a["actions"]]
    assert prios == sorted(prios)


def test_every_risk_names_evidence_and_every_action_names_its_trigger():
    out = run(f("A", ["phone_number", "email_address", "date_of_birth", "password"]))
    for r in out["risks"]:
        assert r["basis"] and r["sources"] and r["explanation"]
    risk_ids = {r["id"] for r in out["risks"]}
    for a in out["actions"]:
        assert a["triggered_by"] and set(a["triggered_by"]) <= risk_ids and a["steps"]


def test_account_map_lists_each_source_newest_first_with_classes_only():
    out = run(f("Old", ["email_address"], when="2018-01-01"),
              f("New", ["password"], when="2026-01-01"), f("Undated", ["username"], when=None))
    assert [a["service"] for a in out["accounts"]] == ["New", "Old", "Undated"]
    assert all(set(a) >= {"service", "data_classes", "status", "next_step"} for a in out["accounts"])


def test_all_links_are_https_and_official_domains():
    allowed = ("idcare.org", "cyber.gov.au", "equifax.com.au", "experian.com.au", "illion.com.au",
               "servicesaustralia.gov.au", "my.gov.au", "passports.gov.au", "ato.gov.au")
    for link in ri.LINKS.values():
        assert link["url"].startswith("https://www.") or link["url"].startswith("https://my.")
        assert link["url"].split("//")[1].removeprefix("www.") in allowed


# ---- end to end through the API ------------------------------------------------------------

def test_investigation_response_and_readback_include_interpretation(worker):
    inv = make_investigation(worker, [{"kind": "email", "value": "alice@example.test"}])
    out = inv["interpretation"]
    assert "password_exposed" in {r["id"] for r in out["risks"]}
    assert all(r["synthetic"] for r in out["risks"])
    assert inv["findings"][0]["data_classes"] == ["date_of_birth", "email_address", "password", "phone_number"]
    again = worker.client.get(f"/v1/investigations/{inv['id']}").json()
    assert again["interpretation"] == out


def test_no_match_gives_empty_interpretation(worker):
    inv = make_investigation(worker, [{"kind": "email", "value": "nobody@example.test"}])
    assert inv["interpretation"]["overall"] == "none"


def test_adapter_payload_with_bad_data_classes_is_rejected(worker):
    ok = {"exposure_type": "x", "summary": "s", "confidence": 90, "severity": "low",
          "source_reference": "r", "remediation": []}
    assert worker.main.validate_adapter_match(ok)
    assert not worker.main.validate_adapter_match({**ok, "data_classes": "password"})
    assert not worker.main.validate_adapter_match({**ok, "data_classes": [1, 2]})
    assert not worker.main.validate_adapter_match({**ok, "data_classes": ["x"] * 41})
