import json
import pytest

from source_ecosystem import (
    canonical_public_url, make_candidate, deduplicate_candidates, partner_catalogue,
)
from telegram_public_discovery import validate_public_reference
from onion_reference_discovery import validate_onion_reference
from source_discovery_scheduler import validate_campaign, campaign_due
from ai_reconciliation import build_reconciliation_prompt, validate_reconciliation_proposals


def test_public_url_canonicalisation_strips_tracking_and_rejects_onion():
    assert canonical_public_url("https://Example.com/a?token=secret#x") == "https://example.com/a"
    with pytest.raises(ValueError):
        canonical_public_url("https://hiddenservice.onion/")
    with pytest.raises(ValueError):
        canonical_public_url("https://127.0.0.1/admin")
    with pytest.raises(ValueError):
        canonical_public_url("https://example.com:8443/")


def test_candidate_deduplication_preserves_distinct_evidence():
    a = make_candidate(channel="open_web", display_name="Example", source_url="https://example.com/feed?x=1",
                       category="research_blog", evidence_urls=["https://example.com/about"])
    b = make_candidate(channel="open_web", display_name="Example", source_url="https://example.com/feed",
                       category="research_blog", evidence_urls=["https://example.com/security"])
    result = deduplicate_candidates([a, b])
    assert len(result) == 1
    assert set(result[0].evidence_urls) == {"https://example.com/about", "https://example.com/security"}


def test_partner_catalogue_is_metadata_only_and_not_connected():
    values = partner_catalogue()
    assert {item["provider_id"] for item in values} == {"leakcheck-public", "dehashed-search"}
    assert all(item["status"] == "candidate_not_connected" for item in values)
    assert all("raw" not in item["data_minimisation"] for item in values)


def test_telegram_accepts_public_post_reference_only():
    result = validate_public_reference({
        "channel_handle": "ExampleChannel", "public_permalink": "https://t.me/ExampleChannel/123",
        "provider": "official-api", "discovered_at": "2026-12-15T00:00:00Z", "visibility": "public",
    })
    assert result.channel_handle == "ExampleChannel"
    with pytest.raises(ValueError):
        validate_public_reference({
            "channel_handle": "ExampleChannel", "public_permalink": "https://t.me/ExampleChannel/123",
            "provider": "official-api", "discovered_at": "now", "visibility": "private",
        })
    with pytest.raises(ValueError):
        validate_public_reference({
            "channel_handle": "ExampleChannel", "public_permalink": "https://t.me/ExampleChannel/123",
            "provider": "official-api", "discovered_at": "now", "visibility": "public",
            "message_body": "raw post text",
        })


def test_onion_reference_intake_never_visits_and_requires_external_referrer():
    ref = validate_onion_reference(
        onion_url="http://abcdefghijklmnop.onion/private/path?x=1",
        referring_url="https://research.example/report", discovered_at="2026-12-15T00:00:00Z",
    )
    assert ref.access_state == "not_visited"
    assert ref.onion_host == "abcdefghijklmnop.onion"
    with pytest.raises(ValueError):
        validate_onion_reference(
            onion_url="http://abcdefghijklmnop.onion/", referring_url="https://example.onion/",
            discovered_at="now",
        )
    with pytest.raises(ValueError):
        validate_onion_reference(
            onion_url="http://abcdefghijklmnop.onion/", referring_url="https://research.example/",
            discovered_at="now", tor_research_enabled=True,
        )


def test_campaign_defaults_disabled_and_enforces_budgets():
    campaign = validate_campaign({"campaign_id": "public-web", "name": "Public web research",
                                  "categories": ["research_blog"]})
    assert campaign.enabled is False
    assert campaign_due(campaign=campaign, last_run_at=None, runs_today=0, spend_today_usd=0) == (False, "disabled")
    with pytest.raises(ValueError):
        validate_campaign({"campaign_id": "bad", "name": "bad", "categories": ["x"],
                           "max_queries": 99})


def test_campaign_due_respects_run_limit_and_interval():
    campaign = validate_campaign({"campaign_id": "public-web", "name": "Public web research",
                                  "categories": ["research_blog"], "enabled": True,
                                  "interval_minutes": 360, "max_daily_runs": 2})
    assert campaign_due(campaign=campaign, last_run_at=None, runs_today=0, spend_today_usd=0)[0]
    assert campaign_due(campaign=campaign, last_run_at=None, runs_today=2, spend_today_usd=0) == (False, "daily_run_limit")


def test_ai_reconciliation_prompt_rejects_unapproved_fields():
    with pytest.raises(ValueError):
        build_reconciliation_prompt([{"claim_id": "a", "source_id": "s", "page_body": "no"}])


def test_ai_reconciliation_proposals_are_review_only_and_validated():
    payload = json.dumps({"proposals": [{
        "observation_ids": ["a", "b"], "action": "suggest_merge",
        "reasons": ["Shared domain and incident date"], "conflicts": [], "confidence": 82,
    }]})
    result = validate_reconciliation_proposals(payload, {"a", "b"})
    assert result[0]["status"] == "awaiting_analyst_review"
    with pytest.raises(ValueError):
        validate_reconciliation_proposals(payload, {"a"})
