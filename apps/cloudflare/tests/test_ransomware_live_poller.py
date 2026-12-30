import asyncio
import json

from ransomware_live_poller import (
    API_URL,
    RansomwareLiveError,
    poll_ransomware_live,
    run_ransomware_live_poll,
)

NOW = 1798500000.0
SOURCE = {
    "source_id": "ransomware-live",
    "source_type": "community",
    "permission_status": "approved",
    "enabled": True,
    "permission_basis": "Provider terms reviewed for metadata monitoring",
    "terms_url": "https://www.ransomware.live/",
    "permitted_purposes": ["exposure_claim_monitoring"],
    "last_reviewed_at": "2026-12-01T00:00:00+00:00",
    "review_due_at": "2027-02-01T00:00:00+00:00",
    "last_poll_epoch": NOW - 7200,
}


class Response:
    status = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, n=-1):
        return self.body[:n]


class Opener:
    def __init__(self, body):
        self.body = body
        self.request = None

    def open(self, request, timeout):
        self.request = request
        assert timeout == 10
        return Response(self.body)


def test_poll_requires_approved_enabled_current_source_and_interval():
    assert poll_ransomware_live({**SOURCE, "enabled": False}, now=NOW)["status"] == "skipped"
    assert poll_ransomware_live({**SOURCE, "permission_status": "pending"}, now=NOW)["status"] == "skipped"
    assert poll_ransomware_live({**SOURCE, "last_poll_epoch": NOW - 10}, now=NOW)["status"] == "skipped"
    assert poll_ransomware_live({**SOURCE, "review_due_at": "2026-12-02T00:00:00+00:00"}, now=NOW)["status"] == "skipped"


def test_poll_uses_public_api_and_returns_only_allowlisted_metadata():
    body = json.dumps([{
        "victim": "Example Australian Company",
        "group": "Example Group",
        "country": "Australia",
        "discovered": "2026-12-28",
        "description": "must not be returned",
        "website": "https://example.test",
        "files": ["dump.zip"],
        "emails": ["person@example.test"],
    }]).encode()
    opener = Opener(body)
    result = poll_ransomware_live(SOURCE, now=NOW, opener=opener)
    assert opener.request.full_url == API_URL
    assert result["item_count"] == 1
    candidate = result["items"][0]
    assert candidate["publisher_label"] == "Example Australian Company"
    assert candidate["publisher_actor"] == "Example Group"
    assert candidate["country_hint"] == "Australia"
    assert candidate["source_reference"].startswith("ransomware-live:")
    assert "description" not in candidate
    assert "website" not in candidate
    assert "emails" not in candidate
    assert "files" not in candidate
    assert "domains" not in candidate


def test_poll_supports_known_provider_field_aliases_and_skips_incomplete_rows():
    body = json.dumps([
        {"post_title": "Victim", "group_name": "Actor", "published": "2026-12-20"},
        {"victim": "Missing actor", "discovered": "2026-12-20"},
    ]).encode()
    result = poll_ransomware_live(SOURCE, now=NOW, opener=Opener(body))
    assert result["item_count"] == 1
    assert result["items"][0]["publisher_label"] == "Victim"


def test_poll_rejects_oversized_or_non_list_responses():
    for body in (b" " * (1024 * 1024 + 1), json.dumps({"victims": []}).encode()):
        try:
            poll_ransomware_live(SOURCE, now=NOW, opener=Opener(body))
        except RansomwareLiveError:
            pass
        else:
            raise AssertionError("Invalid response accepted")


def test_orchestrator_submits_candidates_and_reports_health():
    submitted, health = [], []

    async def submit(candidate):
        submitted.append(candidate)

    async def report(item):
        health.append(item)

    body = json.dumps([{
        "victim": "Example Co", "group": "Actor", "discovered": "2026-12-29"
    }]).encode()
    result = asyncio.run(run_ransomware_live_poll(
        SOURCE, submit_candidate=submit, record_health=report,
        now=NOW, opener=Opener(body),
    ))
    assert result["submitted"] == 1
    assert submitted[0]["source_family"] == "ransomware_dls"
    assert health[0]["outcome"] == "success"
    assert len(health[0]["etag_fingerprint"]) == 64
