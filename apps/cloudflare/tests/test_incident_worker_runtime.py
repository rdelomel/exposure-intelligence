"""Tests for the external incident worker's bounded metadata adapters."""
import importlib.util
from pathlib import Path
import sys

WORKER_PATH = Path(__file__).resolve().parents[3] / "research-workers" / "incident_worker.py"
spec = importlib.util.spec_from_file_location("incident_worker", WORKER_PATH)
worker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = worker
spec.loader.exec_module(worker)


def test_feed_parser_keeps_only_same_origin_title_and_link():
    payload = b"""<?xml version='1.0'?><rss><channel>
      <item><title>Example confirms data breach</title><link>https://news.example.com/story/1</link></item>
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


def test_telegram_adapter_fails_closed_without_post_metadata_provider(monkeypatch):
    monkeypatch.setattr(worker, "_safe_origin", lambda url, onion=False: ("https://t.me", "t.me"))
    monkeypatch.setattr(worker, "_fetch", lambda *args, **kwargs: (b"<html></html>", "text/html"))
    try:
        worker.collect_source(
            "public_telegram",
            {"source_id": "telegram-source", "source_url": "https://t.me/examplechannel"},
            {"search_terms": ["Example Retailer"]},
        )
    except ValueError as exc:
        assert str(exc) == "telegram_post_metadata_provider_not_configured"
    else:
        raise AssertionError("Telegram must not be marked complete without post-level metadata")


def test_telegram_matches_only_approved_public_channel_and_emits_permalink_metadata():
    source = {"source_id": "telegram-source", "source_url": "https://t.me/examplechannel"}
    updates = [
        {"update_id": 10, "channel_post": {
            "chat": {"type": "channel", "username": "examplechannel"},
            "message_id": 42,
            "text": "Example Retailer confirms a data breach",
        }},
        {"update_id": 11, "channel_post": {
            "chat": {"type": "channel", "username": "unapprovedchannel"},
            "message_id": 43,
            "text": "Example Retailer confirms a data breach",
        }},
        {"update_id": 12, "message": {
            "chat": {"type": "private", "username": "examplechannel"},
            "message_id": 44,
            "text": "Example Retailer confirms a data breach",
        }},
    ]
    found = worker._telegram_observations(
        [source], {"search_terms": ["Example Retailer"]}, updates
    )
    assert len(found) == 1
    assert found[0]["source_url"] == "https://t.me/examplechannel/42"
    assert found[0]["source_reference"] == "examplechannel/42"
    assert found[0]["title"] == "Public Telegram channel post matched incident terms"
    assert "Example Retailer confirms a data breach" not in str(found[0])


def test_telegram_offset_state_is_persisted_atomically_as_json(monkeypatch, tmp_path):
    state_path = tmp_path / "telegram" / "offset.json"
    monkeypatch.setenv("EI_TELEGRAM_STATE_PATH", str(state_path))
    worker._save_telegram_offset(1234)
    assert worker._load_telegram_offset() == 1234
