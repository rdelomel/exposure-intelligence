import pytest

from exposure_claim_pipeline import ClaimValidationError
from public_advisory_feed import parse_public_advisory_feed

FEED_URL = "https://advisories.example.test/feed.xml"


def rss(items=None):
    if items is None:
        items = """
        <item>
          <title>Security update for Example Product</title>
          <guid>urn:example:advisory:123</guid>
          <link>https://advisories.example.test/advisories/123</link>
          <pubDate>Tue, 15 Dec 2026 01:00:00 +0000</pubDate>
          <description>DO_NOT_STORE_DESCRIPTION</description>
          <content:encoded xmlns:content="http://purl.org/rss/1.0/modules/content/">DO_NOT_STORE_BODY</content:encoded>
          <enclosure url="https://advisories.example.test/payload.zip" type="application/zip"/>
        </item>"""
    return f"""<?xml version="1.0"?>
    <rss version="2.0"><channel><title>Example Security Advisories</title>{items}</channel></rss>""".encode()


def atom():
    return b"""<?xml version="1.0"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Example Atom Advisories</title>
      <entry>
        <id>urn:example:atom:456</id>
        <title>Critical vulnerability advisory</title>
        <updated>2026-12-15T02:30:00Z</updated>
        <link rel="alternate" href="https://advisories.example.test/atom/456"/>
        <summary>DO_NOT_STORE_SUMMARY</summary>
        <content>DO_NOT_STORE_CONTENT</content>
      </entry>
    </feed>"""


def test_rss_extracts_only_allowlisted_metadata():
    records = parse_public_advisory_feed(
        rss(), source_id="cisa-advisories", feed_url=FEED_URL
    )
    assert len(records) == 1
    record = records[0]
    assert record["source_family"] == "public_disclosure"
    assert record["publisher"] == "Example Security Advisories"
    assert record["title"] == "Security update for Example Product"
    assert record["source_reference"].startswith("advisory:")
    assert record["advisory_url"].endswith("/advisories/123")
    assert record["requires_analyst_review"] is True
    assert "domains" not in record and "claim_id" not in record
    assert "DO_NOT_STORE" not in str(record)
    assert "payload.zip" not in str(record)


def test_atom_feed_supported_and_body_ignored():
    records = parse_public_advisory_feed(
        atom(), source_id="atom-advisories", feed_url=FEED_URL
    )
    assert len(records) == 1
    assert records[0]["title"] == "Critical vulnerability advisory"
    assert records[0]["published_at"] == "2026-12-15T02:30:00+00:00"
    assert "DO_NOT_STORE" not in str(records)


def test_duplicate_guid_is_deduplicated():
    item = rss().split(b"<item>", 1)[1].split(b"</item>", 1)[0]
    records = parse_public_advisory_feed(
        b"<rss><channel><title>Publisher</title><item>" + item +
        b"</item><item>" + item + b"</item></channel></rss>",
        source_id="test-feed", feed_url=FEED_URL,
    )
    assert len(records) == 1


@pytest.mark.parametrize("url", [
    "http://advisories.example.test/feed.xml",
    "https://user:pass@advisories.example.test/feed.xml",
    "file:///etc/passwd",
    "javascript:alert(1)",
])
def test_rejects_unsafe_feed_url(url):
    with pytest.raises(ClaimValidationError):
        parse_public_advisory_feed(rss(), source_id="test-feed", feed_url=url)


@pytest.mark.parametrize("link", [
    "http://advisories.example.test/advisory/1",
    "https://user:pass@advisories.example.test/advisory/1",
    "file:///etc/passwd",
])
def test_rejects_unsafe_advisory_links(link):
    payload = rss().replace(
        b"https://advisories.example.test/advisories/123", link.encode()
    )
    with pytest.raises(ClaimValidationError):
        parse_public_advisory_feed(payload, source_id="test-feed", feed_url=FEED_URL)


def test_rejects_missing_timezone_and_unsafe_xml():
    bad_date = rss().replace(
        b"Tue, 15 Dec 2026 01:00:00 +0000", b"Tue, 15 Dec 2026 01:00:00"
    )
    with pytest.raises(ClaimValidationError):
        parse_public_advisory_feed(bad_date, source_id="test-feed", feed_url=FEED_URL)
    with pytest.raises(ClaimValidationError):
        parse_public_advisory_feed(
            b"<!DOCTYPE rss [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><rss/>",
            source_id="test-feed", feed_url=FEED_URL,
        )


def test_rejects_oversized_and_overfull_feeds():
    with pytest.raises(ClaimValidationError, match="256 KiB"):
        parse_public_advisory_feed(
            b" " * (256 * 1024 + 1), source_id="test-feed", feed_url=FEED_URL
        )
    item = rss().split(b"<item>", 1)[1].split(b"</item>", 1)[0]
    many = b"<rss><channel><title>Publisher</title>" + b"".join(
        b"<item>" + item + b"</item>" for _ in range(51)
    ) + b"</channel></rss>"
    with pytest.raises(ClaimValidationError, match="50-item"):
        parse_public_advisory_feed(many, source_id="test-feed", feed_url=FEED_URL)


def test_rejects_missing_stable_reference_or_link():
    no_reference_or_link = rss().replace(
        b"<guid>urn:example:advisory:123</guid>", b""
    ).replace(
        b"<link>https://advisories.example.test/advisories/123</link>", b""
    )
    with pytest.raises(ClaimValidationError):
        parse_public_advisory_feed(
            no_reference_or_link, source_id="test-feed", feed_url=FEED_URL
        )
    no_link = rss().replace(
        b"<link>https://advisories.example.test/advisories/123</link>", b""
    )
    with pytest.raises(ClaimValidationError):
        parse_public_advisory_feed(no_link, source_id="test-feed", feed_url=FEED_URL)
