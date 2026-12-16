"""Tests for the external incident worker's bounded metadata adapters."""
import importlib.util
from pathlib import Path
import sys

WORKER_PATH = Path(__file__).resolve().parents[2] / "research-workers" / "incident_worker.py"
spec = importlib.util.spec_from_file_location("incident_worker", WORKER_PATH)
worker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = worker
spec.loader.exec_module(worker)


def test_feed_parser_keeps_only_same_origin_title_and_link():
    payload = b"""<?xml version='1.0'?><rss><channel>
      <item><title>Example confirms data breach</title><link>https://news.example.com/story/1?utm=x</link></item>
      <item><title>Offsite link</title><link>https://other.example.net/story/2</link></item>
    </channel></rss>"""
    records = worker._feed_records(payload, "https://news.example.com")
    assert records == [("Example confirms data breach", "https://news.example.com/story/1")]


def test_feed_parser_rejects_dtd_and_entities():
    payload = b"<!DOCTYPE rss [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><rss/>"
    try:
        worker._feed_records(payload, "https://news.example.com")
    except ValueError as exc:
        assert str(exc) == "unsafe_xml_rejected"
    else:
        raise AssertionError("unsafe XML should be rejected")


def test_telegram_parser_extracts_only_public_permalink_and_title():
    parser = worker.MetadataParser()
    parser.feed('<meta property="og:title" content="Public channel"><a href="https://t.me/channel_123/456">post</a>')
    assert parser.title == "Public channel"
    assert parser.links == ["https://t.me/channel_123/456"]


def test_search_match_requires_a_nontrivial_term():
    assert worker._matches("Example Retailer breach notice", {"search_terms": ["Example Retailer"]})
    assert not worker._matches("Example Retailer breach notice", {"search_terms": ["ret"]})


def test_registered_source_url_rejects_query_and_credentials():
    for value in ("https://user:pass@example.com/rss", "https://example.com/rss?token=x"):
        try:
            worker._safe_origin(value)
        except ValueError:
            pass
        else:
            raise AssertionError("unsafe source URL should be rejected")
