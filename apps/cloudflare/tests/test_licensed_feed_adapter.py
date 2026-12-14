from datetime import datetime, timezone
from exposure_claim_pipeline import ClaimValidationError
from licensed_feed_adapter import adapt_aggregate_exposure

NOW=datetime(2026,12,14,tzinfo=timezone.utc)
CONTRACT={"permission_status":"approved","commercial_multitenant":True,"domain_matching":True,
          "derived_alerts":True,"aggregate_only":True,"raw_secrets_suppressed":True,
          "terms_url":"https://provider.example/terms","permission_reference":"signed-agreement-123",
          "last_reviewed_at":"2026-12-01T00:00:00+00:00","review_due_at":"2027-01-01T00:00:00+00:00","enabled":True}
ITEM={"domain":"example.com","organisation":"Example Co","observed_at":"2026-12-13T12:00:00+00:00",
      "event_type":"stealer_exposure","confidence":80,"provider_reference":"event-123"}

def test_aggregate_adapter_requires_full_contract_and_returns_minimal_metadata():
    result=adapt_aggregate_exposure(ITEM,provider_id="provider-a",contract=CONTRACT,now=NOW)
    assert result["domain"]=="example.com"
    assert result["source_reference"].startswith("licensed:")
    assert "password" not in result

def test_aggregate_adapter_rejects_raw_secret_fields_and_unapproved_contract():
    bad={**ITEM,"password":"must never enter"}
    try: adapt_aggregate_exposure(bad,provider_id="provider-a",contract=CONTRACT,now=NOW)
    except ClaimValidationError: pass
    else: raise AssertionError("Raw secret field accepted")
    contract={**CONTRACT,"commercial_multitenant":False}
    try: adapt_aggregate_exposure(ITEM,provider_id="provider-a",contract=contract,now=NOW)
    except ClaimValidationError: pass
    else: raise AssertionError("Unlicensed provider accepted")
