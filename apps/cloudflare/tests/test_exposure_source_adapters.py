import pytest
from exposure_claim_pipeline import ClaimValidationError
from exposure_source_adapters import adapt_dls_rss_item, adapt_public_telegram_post

CONFIDENCE = {"source_identity": 20, "provenance": 20, "corroboration": 10, "freshness": 8, "specificity": 8}
CLAIM = {
    "organisation": "Example Holdings", "domains": ["example.test"],
    "claimed_incident_date": "2026-12-10", "claimed_actor": "Claimed Actor",
    "data_categories": ["business_information"],
    "summary": "Reviewed metadata says the publisher claims an exposure.",
    "confidence": CONFIDENCE, "corroborating_references": [],
}

def dls(**extra):
    value = {"source_id": "synthetic-dls", "item_id": "victim-001",
             "permalink": "https://dls.example.test/victims/example",
             "published_at": "2026-12-14T01:00:00+11:00", "claim": CLAIM}
    value.update(extra)
    return value

def telegram(**extra):
    value = {"source_id": "synthetic-public-telegram", "channel_id": "public_channel",
             "post_id": "12345", "public_channel": True,
             "permalink": "https://t.me/public_channel/12345",
             "published_at": "2026-12-14T01:00:00+11:00", "claim": CLAIM}
    value.update(extra)
    return value

def test_adapts_reviewed_ransomware_dls_feed_item():
    result = adapt_dls_rss_item(dls())
    assert result["source_family"] == "ransomware_dls"
    assert result["source_reference"] == "victim-001"
    assert result["assessed_actor"] is None

def test_adapts_only_public_telegram_post_reference():
    result = adapt_public_telegram_post(telegram())
    assert result["source_family"] == "public_telegram"
    assert result["source_reference"] == "telegram:public_channel:12345"

def test_rejects_private_telegram_channel():
    with pytest.raises(ClaimValidationError, match="Only public-channel"):
        adapt_public_telegram_post(telegram(public_channel=False))

def test_rejects_raw_telegram_message_or_media_fields():
    with pytest.raises(ClaimValidationError):
        adapt_public_telegram_post(telegram(message_text="raw text"))

def test_rejects_dls_html_or_archive_payload():
    with pytest.raises(ClaimValidationError):
        adapt_dls_rss_item(dls(html="<html>not accepted</html>"))

def test_rejects_non_telegram_permalink():
    with pytest.raises(ClaimValidationError):
        adapt_public_telegram_post(telegram(permalink="https://example.test/post"))

def test_rejects_unreviewed_domain_values():
    bad = {**CLAIM, "domains": ["https://example.test/dump"]}
    with pytest.raises(ClaimValidationError):
        adapt_dls_rss_item(dls(claim=bad))
