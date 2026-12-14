import pytest

from exposure_claim_pipeline import ClaimValidationError
from exposure_dls_rss import parse_approved_dls_rss

NS = "urn:exposure-intelligence:claim:v1"


def feed(meta=None):
    if meta is None:
        meta = f"""
      <ei:claim xmlns:ei="{NS}">
        <ei:organisation>Example Holdings</ei:organisation>
        <ei:domain>example.test</ei:domain>
        <ei:incident-date>2026-12-10</ei:incident-date>
        <ei:claimed-actor>Claimed Actor</ei:claimed-actor>
        <ei:data-category>business_information</ei:data-category>
        <ei:summary>Publisher claims an exposure; not independently verified.</ei:summary>
        <ei:confidence source_identity="20" provenance="20" corroboration="10" freshness="8" specificity="8"/>
      </ei:claim>"""
    return f"""<?xml version="1.0"?>
    <rss version="2.0"><channel><title>Ignored title</title><item>
      <guid>victim-001</guid><link>https://dls.example.test/victim/1</link>
      <pubDate>2026-12-14T01:00:00+11:00</pubDate>
      <description>IGNORED_RAW_DESCRIPTION_AND_NOT_STORED</description>
      {meta}
    </item></channel></rss>""".encode()


def test_parses_only_explicit_namespaced_claim_metadata():
    claims = parse_approved_dls_rss(feed(), source_id="synthetic-dls")
    assert len(claims) == 1
    assert claims[0]["source_family"] == "ransomware_dls"
    assert claims[0]["organisation"] == "Example Holdings"
    assert claims[0]["domains"] == ["example.test"]
    assert claims[0]["source_reference"].startswith("rss:")
    assert len(claims[0]["source_reference"]) == 68
    assert "description" not in claims[0]
    assert "IGNORED_RAW_DESCRIPTION" not in str(claims)


def test_ignores_items_without_explicit_ei_claim_metadata():
    claims = parse_approved_dls_rss(feed(meta=""), source_id="synthetic-dls")
    assert claims == []


@pytest.mark.parametrize("payload", [
    b"<!DOCTYPE rss [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><rss/>",
    b"<notrss/>", b"<rss><channel>",
])
def test_rejects_unsafe_or_malformed_xml(payload):
    with pytest.raises(ClaimValidationError):
        parse_approved_dls_rss(payload, source_id="synthetic-dls")


def test_rejects_feed_over_size_limit():
    with pytest.raises(ClaimValidationError, match="256 KiB"):
        parse_approved_dls_rss(b" " * (256 * 1024 + 1), source_id="synthetic-dls")


def test_rejects_missing_timezone_and_bad_domain():
    bad_date = feed().replace(b"2026-12-14T01:00:00+11:00", b"2026-12-14T01:00:00")
    with pytest.raises(ClaimValidationError):
        parse_approved_dls_rss(bad_date, source_id="synthetic-dls")
    bad_domain = feed().replace(b"example.test</ei:domain>", b"https://example.test/dump</ei:domain>")
    with pytest.raises(ClaimValidationError):
        parse_approved_dls_rss(bad_domain, source_id="synthetic-dls")


def test_rejects_unbounded_item_count():
    item = feed().split(b"<item>", 1)[1].split(b"</item>", 1)[0]
    many = b"<rss><channel>" + b"".join(b"<item>" + item + b"</item>" for _ in range(51)) + b"</channel></rss>"
    with pytest.raises(ClaimValidationError, match="50-item"):
        parse_approved_dls_rss(many, source_id="synthetic-dls")
