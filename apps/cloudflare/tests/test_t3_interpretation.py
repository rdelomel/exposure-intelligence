import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from test_org_claim_code_api import REG, _seed_registration
from test_verified_account_matching import _seed_fix_list_claim

MATCHED_INCIDENT = hashlib.sha256(b"fix-list-incident").hexdigest()
OTHER_INCIDENT = "b" * 64  # incident of the seeded registration
BANNED = ("probably affected", "your data was found", "dark web", "you are safe", "incident report")


# ---- pure interpretation -------------------------------------------------------------------

def test_t3_without_specific_classes_is_capped_at_medium_and_uses_only_broad_rules():
    from org_confirmation import interpret_org_confirmation
    result = interpret_org_confirmation({
        "organisation": "Org", "incident_id": "a" * 64,
        "categories": ["authentication_data_claimed", "financial_information_claimed", "contact_information"],
        "confirmed_classes": [],
    })
    assert result["tier"] == "T3" and result["overall"] in ("low", "medium")
    assert result["high_critical_eligible"] is False
    assert not [r for r in result["risks"] if r["id"].startswith("t3_")]
    # Broad categories keep their conditional wording: no credential confirmation is invented.
    step_text = json.dumps(result["actions"])
    assert "If the organisation confirms customer credentials were affected" in step_text


def test_t3_with_explicit_specific_classes_can_reach_high_but_not_automatically():
    from org_confirmation import interpret_org_confirmation
    base = {"organisation": "Org", "incident_id": "a" * 64, "categories": ["contact_information"]}
    high = interpret_org_confirmation({**base, "confirmed_classes": ["passport", "drivers_licence", "full_name", "date_of_birth"]})
    assert high["overall"] in ("high", "critical") and high["high_critical_eligible"] is True
    assert all(a["id"].startswith(("t3_", "claim_")) for a in high["actions"])
    mild = interpret_org_confirmation({**base, "confirmed_classes": ["email_address"]})
    assert mild["overall"] in ("low", "medium")  # a T3 record alone does not raise severity


def test_broad_categories_never_bridge_to_specific_classes():
    from org_confirmation import interpret_org_confirmation, normalise_confirmed_classes
    assert normalise_confirmed_classes(["authentication_data_claimed", "financial_information_claimed", "password"]) == ["password"]
    result = interpret_org_confirmation({
        "organisation": "Org", "incident_id": "a" * 64, "categories": ["authentication_data_claimed"],
        "confirmed_classes": ["authentication_data_claimed"],
    })
    assert not [r for r in result["risks"] if r["id"].startswith("t3_")]
    assert result["confirmed_classes"] == []


def test_only_t3_can_exceed_medium_and_tiers_t1_t2_never_return_t3():
    from claim_interpretation import evidence_tier, interpret_claims
    categories = ["authentication_data_claimed", "financial_information_claimed", "personal_information_claimed", "contact_information"]
    assert interpret_claims([{"data_categories": categories, "claim_confidence_band": "high"}])["overall"] in ("low", "medium")
    assert evidence_tier({"data_categories": categories}) in ("T1", "T2")
    assert evidence_tier({"data_categories": ["unknown"]}) == "T1"


def test_confirmed_class_vocabulary_excludes_technical_telemetry():
    from org_confirmation import ORG_ATTRIBUTED_CLASSES
    assert not ORG_ATTRIBUTED_CLASSES & {"ip_address", "device_info", "session_token"}
    assert {"password", "passport", "payment_card"} <= ORG_ATTRIBUTED_CLASSES


# ---- integration ---------------------------------------------------------------------------

def _setup(worker):
    _seed_fix_list_claim(worker)
    account_id = worker.db.conn.execute("SELECT id FROM accounts ORDER BY created_at LIMIT 1").fetchone()["id"]
    _seed_registration(worker, enabled=False)
    return account_id


def _redemption(worker, account_id, incident_id, *, categories=("contact_information",), classes=(),
                expires_in=timedelta(days=30), organisation="Example Organisation"):
    db = worker.db.conn
    db.execute("PRAGMA foreign_keys = OFF")
    try:
        code_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        db.execute(
            """INSERT INTO org_claim_codes
               (code_id,registration_id,incident_id,code_digest,identifier_kind,binding_tag_digest,
                request_id,key_id,expires_at,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (code_id, REG, incident_id, uuid.uuid4().hex * 2, "email", "c" * 64, "req-" + code_id[:8],
             "k", (now + timedelta(days=1)).isoformat(), now.isoformat()))
        db.execute(
            """INSERT INTO org_claim_redemptions
               (redemption_id,code_id,account_id,registration_id,incident_id,organisation_name,
                categories_json,confirmed_classes_json,notification_reference,evidence_tier,created_at,expires_at)
               VALUES (?,?,?,?,?,?,?,?,?,'T3',?,?)""",
            (str(uuid.uuid4()), code_id, account_id, REG, incident_id, organisation,
             json.dumps(list(categories)), json.dumps(list(classes)), "case-1", now.isoformat(),
             (now + expires_in).isoformat()))
    finally:
        db.execute("PRAGMA foreign_keys = ON")


def test_redemption_upgrades_matching_report_to_t3_and_adds_t3_fix_list_items(worker):
    account_id = _setup(worker)
    before = worker.client.get("/v1/exposure-reports").json()["reports"][0]
    assert before["evidence_tier"] == "T2" and "organisation_confirmation" not in before
    _redemption(worker, account_id, MATCHED_INCIDENT, classes=["passport", "drivers_licence", "full_name", "date_of_birth"])

    body = worker.client.get("/v1/exposure-reports").json()
    report = body["reports"][0]
    assert report["evidence_tier"] == "T3"
    assert report["organisation_confirmation"]["statement"] == "The organisation reports that your record was included."
    assert report["individual_record_inclusion"] == "reported_by_organisation"
    assert body["interpretation"]["overall"] in ("high", "critical")
    assert body["interpretation"]["kind"] == "claim_and_organisation_interpretation"

    fix = worker.client.get("/v1/fix-list").json()
    ids = {item["action_id"] for item in fix["items"] if item["status"] == "open"}
    assert "t3_follow_organisation_instructions" in ids
    assert any(i.startswith("t3_") and i != "t3_follow_organisation_instructions" for i in ids)
    assert {item["evidence_tier"] for item in fix["items"] if item["status"] == "open"} == {"T3"}

    item = next(i for i in fix["items"] if i["action_id"] == "t3_follow_organisation_instructions")
    done = worker.client.post(f"/v1/fix-list/{item['item_id']}/status", json={"status": "completed"})
    assert done.status_code == 200
    again = worker.client.get("/v1/fix-list").json()
    assert next(i for i in again["items"] if i["item_id"] == item["item_id"])["status"] == "completed"


def test_t3_without_specific_classes_stays_capped_in_customer_report(worker):
    account_id = _setup(worker)
    _redemption(worker, account_id, MATCHED_INCIDENT, categories=("authentication_data_claimed", "financial_information_claimed"))
    body = worker.client.get("/v1/exposure-reports").json()
    assert body["reports"][0]["evidence_tier"] == "T3"
    assert body["interpretation"]["overall"] in ("low", "medium")
    assert body["reports"][0]["organisation_confirmation"]["confirmed_classes"] == []


def test_t3_for_incident_without_declared_service_appears_from_organisation_statement(worker):
    account_id = _setup(worker)
    _redemption(worker, account_id, OTHER_INCIDENT, organisation="Other Organisation")
    reports = worker.client.get("/v1/exposure-reports").json()["reports"]
    orphan = next(r for r in reports if r["report_id"] == OTHER_INCIDENT)
    assert orphan["evidence_tier"] == "T3" and orphan["organisation"] == "Other Organisation"
    assert orphan["corroboration"]["status"] == "organisation_statement" and orphan["sources"] == []
    assert next(r for r in reports if r["report_id"] == MATCHED_INCIDENT)["evidence_tier"] == "T2"
    assert worker.client.post("/v1/exposure-reports/recheck", json={}).status_code == 200  # history handles orphans


def test_expired_and_other_accounts_redemptions_do_not_create_t3(worker):
    account_id = _setup(worker)
    other = "other-account"
    worker.db.conn.execute("INSERT INTO accounts(id,email_fingerprint,status,created_at) VALUES (?,?,?,?)",
                           (other, "f" * 64, "active", datetime.now(timezone.utc).isoformat()))
    _redemption(worker, account_id, MATCHED_INCIDENT, expires_in=timedelta(seconds=-5))
    _redemption(worker, other, MATCHED_INCIDENT)
    reports = worker.client.get("/v1/exposure-reports").json()["reports"]
    assert [r["evidence_tier"] for r in reports] == ["T2"]


def test_affected_org_query_check_is_t3_but_not_found_is_not(worker):
    account_id = _setup(worker)
    db = worker.db.conn
    now = datetime.now(timezone.utc)
    for status, tier in (("not_found", None), ("affected", "T3")):
        db.execute("PRAGMA foreign_keys = OFF")
        db.execute(
            """INSERT INTO org_query_checks
               (check_id,account_id,registration_id,incident_id,consent_id,identifier_kind,request_nonce,
                status,categories_json,confirmed_classes_json,evidence_tier,requested_at,completed_at,expires_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (str(uuid.uuid4()), account_id, REG, MATCHED_INCIDENT, "c", "email", "n", status,
             "[]", "[]", tier, now.isoformat(), now.isoformat(), (now + timedelta(days=5)).isoformat()))
        db.execute("PRAGMA foreign_keys = ON")
        tiers = [r["evidence_tier"] for r in worker.client.get("/v1/exposure-reports").json()["reports"]]
        assert tiers == (["T2"] if status == "not_found" else ["T3"])
        db.execute("DELETE FROM org_query_checks")


def test_t3_customer_output_uses_approved_wording_only(worker):
    account_id = _setup(worker)
    _redemption(worker, account_id, MATCHED_INCIDENT, classes=["password", "email_address"])
    text = (json.dumps(worker.client.get("/v1/exposure-reports").json())
            + json.dumps(worker.client.get("/v1/fix-list").json())).lower()
    assert not [phrase for phrase in BANNED if phrase in text]
    assert "the organisation reports that your record was included." in text
