import json
import urllib.error
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from public_report_feed_ingest import collect, fetch_feed, parse_feed


FEED = {
    "id": "unit42",
    "publisher": "Unit 42",
    "feed_url": "https://unit42.paloaltonetworks.com/feed/",
}


def test_parse_rss_keeps_only_attributed_metadata():
    payload = b"""<?xml version="1.0"?>
    <rss version="2.0"><channel><item>
      <title>Example ransomware campaign report</title>
      <link>https://unit42.paloaltonetworks.com/example-report/?utm_source=rss#top</link>
      <pubDate>Mon, 14 Dec 2026 10:00:00 GMT</pubDate>
      <description>DO NOT STORE THIS FULL ARTICLE EXCERPT</description>
    </item></channel></rss>"""
    result = parse_feed(FEED, payload, "2026-12-15T00:00:00+00:00")
    assert result == [{
        "feed_id": "unit42",
        "publisher": "Unit 42",
        "title": "Example ransomware campaign report",
        "published_at": "Mon, 14 Dec 2026 10:00:00 GMT",
        "url": "https://unit42.paloaltonetworks.com/example-report/",
        "collected_at": "2026-12-15T00:00:00+00:00",
    }]
    assert "DO NOT STORE" not in json.dumps(result)


def test_parse_atom_feed():
    payload = b"""<feed xmlns="http://www.w3.org/2005/Atom">
      <entry><title>Threat report</title><link rel="alternate" href="https://unit42.paloaltonetworks.com/report"/>
      <updated>2026-12-14T12:00:00Z</updated></entry></feed>"""
    result = parse_feed(FEED, payload)
    assert len(result) == 1
    assert result[0]["title"] == "Threat report"
    assert result[0]["published_at"] == "2026-12-14T12:00:00Z"


@pytest.mark.parametrize("url", [
    "http://unit42.paloaltonetworks.com/report",
    "https://evil.example/report",
    "https://user:pass@unit42.paloaltonetworks.com/report",
    "https://unit42.paloaltonetworks.com:8443/report",
])
def test_parse_rejects_non_https_or_external_article_links(url):
    payload = f"""<rss><channel><item><title>Report</title><link>{url}</link></item></channel></rss>""".encode()
    assert parse_feed(FEED, payload) == []


def test_parse_rejects_doctype_and_entities():
    payload = b'<!DOCTYPE rss [<!ENTITY x "expanded">]><rss><channel/></rss>'
    with pytest.raises(ValueError, match="doctype_or_entity"):
        parse_feed(FEED, payload)


def test_parse_rejects_oversized_payload():
    with pytest.raises(ValueError, match="too_large"):
        parse_feed(FEED, b"x" * 1_000_001)


def test_collect_deduplicates_records_across_feeds():
    payload = b"<rss><channel><item><title>Same</title><link>https://unit42.paloaltonetworks.com/same</link></item></channel></rss>"

    class FakeResponse:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return payload

    class FakeOpener:
        def open(self, request, timeout):
            return FakeResponse()

    records, statuses = collect([FEED, FEED], opener=FakeOpener())
    assert len(records) == 1
    assert statuses == [
        {"feed_id": "unit42", "status": "ok", "items_added": 1},
        {"feed_id": "unit42", "status": "ok", "items_added": 0},
    ]


def test_feed_errors_are_bounded_and_do_not_include_response_body():
    class FakeOpener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(request.full_url, 403, "blocked", {}, None)

    records, statuses = collect([FEED], opener=FakeOpener())
    assert records == []
    assert statuses == [{"feed_id": "unit42", "status": "error", "error": "feed_http_error_403"}]


def test_fetch_rejects_ip_literal_and_onion_hosts_before_network_access():
    class NeverOpen:
        def open(self, *args, **kwargs):
            raise AssertionError("network must not be called")

    for url in ("https://127.0.0.1/feed.xml", "https://example.onion/feed.xml"):
        feed = {**FEED, "feed_url": url}
        with pytest.raises(ValueError):
            fetch_feed(feed, opener=NeverOpen())
