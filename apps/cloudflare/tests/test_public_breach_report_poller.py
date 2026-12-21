from datetime import datetime, timedelta, timezone
import hashlib


def seed_pollable_source(worker, *, enabled=True):
    now = datetime.now(timezone.utc)
    due = (now + timedelta(days=30)).isoformat()
    feed_url = "https://publisher.example.com/rss/breaches.xml"
    worker.db.conn.execute(
        """INSERT INTO source_registry (
            source_id,display_name,source_type,operator_name,description,permission_status,
            enabled,supported_identifier_kinds_json,permitted_purposes_json,collection_method,
            permission_basis,terms_url,source_url,geographic_scope,data_location,
            retention_policy,attribution_template,last_reviewed_at,review_due_at,created_at,updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        ("pollable-report-source", "Example Publisher", "public", "Example Publisher",
         "Synthetic test-only report feed", "approved", int(enabled), "[]",
         '["public_breach_reporting"]', "RSS/Atom metadata only",
         "Synthetic test permission", "https://publisher.example.com/terms", feed_url,
         "Public web", "Test D1", "Metadata only", "{publisher}",
         now.isoformat(), due, now.isoformat(), now.isoformat()),
    )
    worker.db.conn.execute(
        """INSERT INTO public_breach_report_poll_state
           (source_id,poll_interval_minutes,next_poll_at,updated_at)
           VALUES (?,?,?,?)""",
        ("pollable-report-source", 360, (now - timedelta(minutes=5)).isoformat(), now.isoformat()),
    )


def rss_feed():
    return b"""<?xml version="1.0"?>
    <rss version="2.0"><channel><title>Example Publisher</title><item>
      <guid>breach-report-001</guid>
      <title>Example organisation confirms data breach</title>
      <link>https://publisher.example.com/reports/001</link>
      <pubDate>Tue, 15 Dec 2026 01:00:00 +0000</pubDate>
      <description>This body must never be persisted.</description>
      <content:encoded xmlns:content="http://purl.org/rss/1.0/modules/content/">
        Raw article body must never be persisted.
      </content:encoded>
    </item></channel></rss>"""


def test_poller_is_globally_disabled_by_default(worker, monkeypatch):
    import public_breach_report_poller as poller

    seed_pollable_source(worker)
    calls = []

    async def fake_fetch(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("poller must remain disabled")

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    result = __import__("asyncio").run(poller.run_due_public_breach_report_polls())
    assert result["status"] == "disabled"
    assert calls == []
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 0


def test_poller_collects_only_metadata_from_approved_enabled_source(worker, monkeypatch):
    import public_breach_report_poller as poller

    seed_pollable_source(worker)
    worker.env.EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED = "true"

    class Headers(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    class FakeResponse:
        status = 200
        headers = Headers({
            "content-type": "application/rss+xml; charset=utf-8",
            "content-length": str(len(rss_feed())),
            "etag": '"feed-v1"',
            "last-modified": "Tue, 15 Dec 2026 01:00:00 GMT",
        })

        async def bytes(self):
            return rss_feed()

    calls = []

    async def fake_fetch(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse()

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    result = __import__("asyncio").run(poller.run_due_public_breach_report_polls())
    assert result["status"] == "completed"
    assert result["polls_started"] == 1
    assert result["reports_inserted"] == 1
    assert calls[0][0] == "https://publisher.example.com/rss/breaches.xml"
    assert calls[0][1]["redirect"] == "manual"
    assert calls[0][1]["cache"] == "no-store"

    row = worker.db.conn.execute(
        "SELECT * FROM public_breach_report_observations"
    ).fetchone()
    assert row["review_status"] == "pending"
    assert row["publisher"] == "Example Publisher"
    assert row["title"] == "Example organisation confirms data breach"
    assert row["report_url"] == "https://publisher.example.com/reports/001"
    assert row["source_reference"].startswith("report:")
    assert row["organisation_label"] is None
    assert row["incident_date"] is None
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_investigations") == 1
    assert worker.db.scalar("SELECT status FROM incident_investigations") == "candidate"
    assert worker.db.scalar(
        "SELECT status FROM source_ingestion_runs WHERE source_id='pollable-report-source'"
    ) == "succeeded"
    state = worker.db.conn.execute(
        "SELECT last_status,etag,consecutive_failures FROM public_breach_report_poll_state"
    ).fetchone()
    assert state["last_status"] == "success"
    assert state["etag"] == '"feed-v1"'
    assert state["consecutive_failures"] == 0
    stored = str(dict(row))
    assert "Raw article body" not in stored
    assert "This body must never be persisted" not in stored


def test_poller_rejects_oversized_feed_before_reading_body(worker, monkeypatch):
    import public_breach_report_poller as poller

    seed_pollable_source(worker)
    worker.env.EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED = "true"

    class Headers(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    class FakeResponse:
        status = 200
        headers = Headers({
            "content-type": "application/rss+xml",
            "content-length": str(poller.MAX_FEED_BYTES + 1),
        })
        read_called = False

        async def bytes(self):
            self.read_called = True
            raise AssertionError("oversized response should be rejected before body read")

    response = FakeResponse()

    async def fake_fetch(*args, **kwargs):
        return response

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    result = __import__("asyncio").run(poller.run_due_public_breach_report_polls())
    assert result["reports_inserted"] == 0
    assert response.read_called is False
    assert worker.db.scalar(
        "SELECT status FROM source_ingestion_runs WHERE source_id='pollable-report-source'"
    ) == "failed"
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 0


def test_poller_does_not_run_disabled_or_unapproved_source(worker, monkeypatch):
    import public_breach_report_poller as poller

    seed_pollable_source(worker, enabled=False)
    worker.env.EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED = "true"
    calls = []

    async def fake_fetch(*args, **kwargs):
        calls.append(args)
        raise AssertionError("disabled source must not be fetched")

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    result = __import__("asyncio").run(poller.run_due_public_breach_report_polls())
    assert result["polls_started"] == 0
    assert calls == []



def test_poller_deduplicates_the_same_feed_observation_across_runs(worker, monkeypatch):
    import asyncio
    import public_breach_report_poller as poller

    seed_pollable_source(worker)
    worker.env.EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED = "true"

    class Headers(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    class FakeResponse:
        status = 200
        headers = Headers({
            "content-type": "application/rss+xml",
            "content-length": str(len(rss_feed())),
            "etag": '"feed-v1"',
        })

        async def bytes(self):
            return rss_feed()

    calls = []

    async def fake_fetch(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse()

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    first = asyncio.run(poller.run_due_public_breach_report_polls())
    observation_id = worker.db.scalar("SELECT observation_id FROM public_breach_report_observations")
    worker.env.EI_PUBLIC_BREACH_REPORT_TOKEN = "public-breach-report-test-token-" + ("x" * 40)
    reviewed = worker.client.post(
        f"/internal/v1/public-breach-reports/{observation_id}/review",
        json={
            "decision": "accepted",
            "reviewer_id": "synthetic-reviewer",
            "reviewer_note": "Synthetic fixture reviewed against its original reference.",
        },
        headers={"Authorization": f"Bearer {worker.env.EI_PUBLIC_BREACH_REPORT_TOKEN}"},
    )
    assert reviewed.status_code == 200, reviewed.text
    worker.db.conn.execute(
        "UPDATE public_breach_report_poll_state SET next_poll_at=? WHERE source_id=?",
        ((datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
         "pollable-report-source"),
    )
    second = asyncio.run(poller.run_due_public_breach_report_polls())

    assert first["reports_inserted"] == 1
    assert second["reports_inserted"] == 0
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM incident_investigations") == 1
    assert worker.db.scalar("SELECT COUNT(*) FROM exposure_claims") == 0
    assert len(calls) == 2


def test_poller_uses_conditional_request_and_accepts_not_modified(worker, monkeypatch):
    import asyncio
    import public_breach_report_poller as poller

    seed_pollable_source(worker)
    worker.env.EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED = "true"
    worker.db.conn.execute(
        "UPDATE public_breach_report_poll_state SET etag=? WHERE source_id=?",
        ('"known-feed-v1"', "pollable-report-source"),
    )

    class FakeResponse:
        status = 304
        headers = {}

        async def bytes(self):
            raise AssertionError("304 responses must not read a body")

    calls = []

    async def fake_fetch(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse()

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    result = asyncio.run(poller.run_due_public_breach_report_polls())

    assert result["reports_inserted"] == 0
    assert calls[0][1]["headers"]["If-None-Match"] == '"known-feed-v1"'
    assert worker.db.scalar(
        "SELECT last_status FROM public_breach_report_poll_state WHERE source_id=?",
        "pollable-report-source",
    ) == "not_modified"
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 0


def test_poller_blocks_source_after_permission_review_expires(worker, monkeypatch):
    import asyncio
    import public_breach_report_poller as poller

    seed_pollable_source(worker)
    worker.env.EI_PUBLIC_BREACH_REPORT_POLLING_ENABLED = "true"
    worker.db.conn.execute(
        "UPDATE source_registry SET review_due_at=? WHERE source_id=?",
        ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
         "pollable-report-source"),
    )
    calls = []

    async def fake_fetch(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("expired source permission must block network access")

    monkeypatch.setattr(poller, "fetch", fake_fetch)
    result = asyncio.run(poller.run_due_public_breach_report_polls())

    assert result["polls_started"] == 1
    assert calls == []
    assert worker.db.scalar(
        "SELECT last_status FROM public_breach_report_poll_state WHERE source_id=?",
        "pollable-report-source",
    ) == "source_not_approved"
    assert worker.db.scalar("SELECT COUNT(*) FROM public_breach_report_observations") == 0
