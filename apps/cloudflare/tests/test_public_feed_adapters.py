from pathlib import Path

import pytest

from exposure_claim_pipeline import ClaimValidationError
from public_feed_adapters import (
    PublicFeedSource, RSSAtomAdvisoryAdapter, default_adapter_registry,
    load_public_feed_sources,
)

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "source_definitions" / "public_feeds.toml"


def source(source_id="acsc-advisories", feed_url="https://feeds.example.test/advisories.xml"):
    return PublicFeedSource(source_id=source_id, publisher="Example Publisher", feed_url=feed_url)


def rss(guid="notice-001", title="Security advisory",
        link="https://publisher.example.test/advisory/1",
        date="Tue, 15 Dec 2026 01:00:00 +0000"):
    return f"""<?xml version="1.0"?>
    <rss version="2.0"><channel><title>Feed title ignored</title><item>
      <guid>{guid}</guid><title>{title}</title><link>{link}</link><pubDate>{date}</pubDate>
      <description>Long article body is not copied.</description>
    </item></channel></rss>""".encode()


def atom(identifier="urn:example:notice:001"):
    return f"""<?xml version="1.0"?>
    <feed xmlns="http://www.w3.org/2005/Atom"><title>Feed title ignored</title>
      <entry><id>{identifier}</id><title>Atom security advisory</title>
      <link rel="alternate" href="https://publisher.example.test/atom/1"/>
      <updated>2026-12-15T01:00:00Z</updated><content>Article body is not copied.</content>
      </entry></feed>""".encode()


def test_rss_and_atom_produce_canonical_contract():
    adapter = RSSAtomAdvisoryAdapter()
    rss_record = adapter.parse(rss(), source("one"))[0]
    atom_record = adapter.parse(atom(), source("two"))[0]
    required = {
        "source_id", "source_family", "source_reference", "feed_url", "publisher",
        "title", "published_at", "advisory_url", "record_type", "requires_analyst_review",
    }
    assert set(rss_record) == required == set(atom_record)
    assert rss_record["source_reference"].startswith("advisory:")
    assert rss_record["requires_analyst_review"] is True
    assert atom_record["published_at"] == "2026-12-15T01:00:00+00:00"


def test_second_rss_source_plugs_in_without_engine_changes():
    adapter = RSSAtomAdvisoryAdapter()
    first = adapter.parse(rss(), source("acsc-advisories"))[0]
    second = adapter.parse(rss(guid="another-source-99"), source("synthetic-rss-example"))[0]
    assert first["source_id"] == "acsc-advisories"
    assert second["source_id"] == "synthetic-rss-example"
    assert first["source_reference"] != second["source_reference"]


def test_duplicate_items_are_deduplicated_within_feed():
    item = rss().split(b"<item>", 1)[1].split(b"</item>", 1)[0]
    payload = b"<rss><channel><item>" + item + b"</item><item>" + item + b"</item></channel></rss>"
    assert len(RSSAtomAdvisoryAdapter().parse(payload, source())) == 1


def test_missing_guid_uses_article_url_as_stable_identity():
    record = RSSAtomAdvisoryAdapter().parse(rss().replace(b"<guid>notice-001</guid>", b""), source())[0]
    assert record["source_reference"].startswith("advisory:")


@pytest.mark.parametrize("payload", [
    b"<!DOCTYPE rss [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><rss/>",
    b"<not-a-feed/>", b"<rss><channel>",
])
def test_rejects_unsafe_or_malformed_xml(payload):
    with pytest.raises(ClaimValidationError):
        RSSAtomAdvisoryAdapter().parse(payload, source())


def test_rejects_oversized_feed_and_item_count():
    with pytest.raises(ClaimValidationError, match="256 KiB"):
        RSSAtomAdvisoryAdapter().parse(b" " * (256 * 1024 + 1), source())
    item = rss().split(b"<item>", 1)[1].split(b"</item>", 1)[0]
    many = b"<rss><channel>" + b"".join(b"<item>" + item + b"</item>" for _ in range(51)) + b"</channel></rss>"
    with pytest.raises(ClaimValidationError, match="50-item"):
        RSSAtomAdvisoryAdapter().parse(many, source())


@pytest.mark.parametrize("url", [
    "http://publisher.example.test/advisory",
    "https://user:pass@publisher.example.test/advisory",
    "https://publisher.example.test:8443/advisory",
])
def test_rejects_non_https_or_credential_bearing_article_urls(url):
    payload = rss().replace(b"https://publisher.example.test/advisory/1", url.encode())
    with pytest.raises(ClaimValidationError):
        RSSAtomAdvisoryAdapter().parse(payload, source())


def test_rejects_timezone_naive_dates():
    with pytest.raises(ClaimValidationError, match="timezone"):
        RSSAtomAdvisoryAdapter().parse(rss(date="2026-12-15T01:00:00"), source())


def test_registry_is_explicit_and_rejects_duplicate_adapter_names():
    registry = default_adapter_registry()
    assert isinstance(registry.get("rss_atom"), RSSAtomAdvisoryAdapter)
    with pytest.raises(ClaimValidationError, match="already registered"):
        registry.register(RSSAtomAdvisoryAdapter())


def test_acsc_metadata_permission_is_documented_but_collection_remains_disabled():
    sources = load_public_feed_sources(SOURCES)
    acsc = sources["acsc-advisories"]
    assert acsc.adapter == "rss_atom"
    assert acsc.permission_status == "approved"
    assert acsc.enabled is False
    assert "CC BY 4.0" in acsc.permission_basis
    assert acsc.terms_url == "https://www.cyber.gov.au/about-us/copyright"
    synthetic = sources["synthetic-rss-example"]
    assert synthetic.permission_status == "pending"
    assert synthetic.enabled is False


def test_enabled_source_requires_explicit_permission_evidence():
    with pytest.raises(ClaimValidationError, match="documented permission"):
        PublicFeedSource(
            source_id="bad-source", publisher="Example", feed_url="https://example.test/feed",
            enabled=True, permission_status="approved",
        ).validate()


def test_public_breach_report_feed_uses_separate_report_contract():
    feed_source = PublicFeedSource(
        source_id="breach-reports", publisher="Example Publisher",
        feed_url="https://feeds.example.test/breaches.xml",
        record_type="public_breach_report", permission_status="approved",
        enabled=True, permission_basis="Synthetic test permission",
        terms_url="https://publisher.example.test/terms",
    )
    record = RSSAtomAdvisoryAdapter().parse(rss(), feed_source)[0]
    assert record["source_reference"].startswith("report:")
    assert record["report_url"] == "https://publisher.example.test/advisory/1"
    assert record["report_type"] == "breach_disclosure"
    assert record["organisation_label"] is None
    assert record["incident_date"] is None
    assert record["record_type"] == "public_breach_report"
    assert "advisory_url" not in record
    assert record["requires_analyst_review"] is True


def test_breach_report_feed_rejects_unapproved_or_unenabled_source():
    with pytest.raises(ClaimValidationError, match="enabled sources"):
        PublicFeedSource(
            source_id="breach-reports", publisher="Example Publisher",
            feed_url="https://feeds.example.test/breaches.xml",
            record_type="public_breach_report", enabled=True,
            permission_status="pending",
        ).validate()
