import json
import urllib.error
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from public_report_feed_ingest import (\n    collect, collect_incremental, fetch_feed, load_state, parse_feed, save_json_atomic,\n)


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



def _fake_opener(payload):
    class FakeResponse:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return payload

    class FakeOpener:
        def open(self, request, timeout):
            return FakeResponse()
    return FakeOpener()


def test_incremental_collection_marks_first_run_new_and_second_run_seen():
    payload = b"""<rss><channel>
      <item><title>New report</title><link>https://unit42.paloaltonetworks.com/new</link></item>
      <item><title>Bad external link</title><link>https://evil.example/report</link></item>
      <item><title>Missing link</title></item>
    </channel></rss>"""
    state = {"state_version": 1, "seen_urls": {}}

    first, first_status, proposed = collect_incremental([FEED], state, _fake_opener(payload))
    assert len(first) == 1
    assert first_status == [{
        "feed_id": "unit42", "status": "ok", "new": 1,
        "already_seen": 0, "rejected": 2,
    }]
    assert state["seen_urls"] == {}  # collection itself never commits caller state

    second, second_status, proposed_again = collect_incremental(
        [FEED], proposed, _fake_opener(payload)
    )
    assert second == []
    assert second_status == [{
        "feed_id": "unit42", "status": "ok", "new": 0,
        "already_seen": 1, "rejected": 2,
    }]
    assert proposed_again["seen_urls"] == proposed["seen_urls"]


def test_state_round_trip_and_corrupt_state_fails_closed(tmp_path):
    path = tmp_path / "state.json"
    state = {"state_version": 1, "seen_urls": {
        "https://unit42.paloaltonetworks.com/old": {
            "first_seen_at": "2026-12-15T00:00:00+00:00", "feed_id": "unit42"
        }
    }}
    save_json_atomic(path, state)
    assert load_state(path) == state

    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="state_file_invalid"):
        load_state(path)
    assert path.read_text(encoding="utf-8") == "{not-json"


def test_interrupted_collection_does_not_mutate_or_commit_state():
    first_payload = b"""<rss><channel><item><title>First</title>
      <link>https://unit42.paloaltonetworks.com/first</link></item></channel></rss>"""
    state = {"state_version": 1, "seen_urls": {}}

    class InterruptingOpener:
        calls = 0
        def open(self, request, timeout):
            self.calls += 1
            if self.calls == 1:
                return _fake_opener(first_payload).open(request, timeout)
            raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        collect_incremental([FEED, FEED], state, InterruptingOpener())
    assert state == {"state_version": 1, "seen_urls": {}}
