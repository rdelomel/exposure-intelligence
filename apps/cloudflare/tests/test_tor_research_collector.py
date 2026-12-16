import asyncio

from tor_research_collector import FetchResponse, ResearchTarget, collect_target


ORIGIN = "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion"


def approved_target(**overrides):
    values = {
        "target_id": "test-target",
        "source_id": "authorised-onion-research",
        "onion_origin": ORIGIN,
        "allowed_path_prefixes": ("/research",),
        "max_pages": 5,
        "max_depth": 1,
        "max_bytes_per_page": 8192,
        "min_interval_seconds": 0,
        "enabled": True,
        "authorised": True,
        "review_current": True,
    }
    values.update(overrides)
    return ResearchTarget(**values)


def test_collects_only_explicit_incident_metadata():
    html = b"""
    <html><head>
      <meta name="ei:incident-type" content="breach_notice">
      <meta name="ei:incident-date" content="2026-12-01">
      <meta name="ei:source-reference" content="notice-2026-001">
    </head><body>
      <p>Body content must not be returned or persisted.</p>
      <a href="/research/next">Next</a>
      <a href="http://outside.example/">Outside</a>
    </body></html>
    """

    async def fetch(url, max_bytes):
        assert url.startswith(ORIGIN + "/research")
        return FetchResponse(200, url, "text/html; charset=utf-8", html)

    result = asyncio.run(collect_target(approved_target(max_pages=1), fetch))
    assert result.status == "succeeded"
    assert result.pages_accepted == 1
    assert len(result.observations) == 1
    assert result.observations[0].source_reference == "notice-2026-001"
    assert result.observations[0].source_url == ORIGIN + "/research"
    assert result.observations[0].incident_type == "breach_notice"
    assert not hasattr(result.observations[0], "body")
    assert not hasattr(result.observations[0], "email")


def test_disabled_or_unapproved_target_never_calls_transport():
    called = False

    async def fetch(url, max_bytes):
        nonlocal called
        called = True
        raise AssertionError("transport must not be called")

    result = asyncio.run(collect_target(approved_target(enabled=False), fetch))
    assert result.status == "skipped"
    assert result.error_code == "target_not_approved"
    assert called is False


def test_rejects_non_onion_origin():
    async def fetch(url, max_bytes):
        raise AssertionError("transport must not be called")

    result = asyncio.run(collect_target(
        approved_target(onion_origin="http://example.com"), fetch
    ))
    assert result.status == "skipped"
    assert result.error_code == "invalid_onion_origin"

def test_rejects_malformed_v3_onion_origin():
    async def fetch(url, max_bytes):
        raise AssertionError("transport must not be called")

    for hostname in (
        "short.onion",
        "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kea.onion",
        "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kea0.onion",
        "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3keda.onion",
    ):
        result = asyncio.run(collect_target(
            approved_target(onion_origin=f"http://{hostname}"), fetch
        ))
        assert result.status == "skipped"
        assert result.error_code == "invalid_onion_origin"


def test_rejects_redirects():
    async def fetch(url, max_bytes):
        return FetchResponse(302, ORIGIN + "/research/login", "text/html", b"")

    result = asyncio.run(collect_target(approved_target(max_pages=1), fetch))
    assert result.status == "failed"
    assert result.error_code == "redirect_or_url_changed"


def test_does_not_follow_out_of_scope_or_query_links():
    html = b"""
    <a href="/research/allowed">allowed</a>
    <a href="/admin">admin</a>
    <a href="/research/item?token=abc">query</a>
    <a href="http://outside.onion/research">other onion</a>
    """
    called = []

    async def fetch(url, max_bytes):
        called.append(url)
        return FetchResponse(200, url, "text/html", html)

    result = asyncio.run(collect_target(approved_target(max_pages=5), fetch))
    assert result.status == "succeeded"
    assert called == [
        ORIGIN + "/research",
        ORIGIN + "/research/allowed",
    ]


def test_rejects_oversized_response():
    async def fetch(url, max_bytes):
        return FetchResponse(200, url, "text/html", b"x" * (max_bytes + 1))

    result = asyncio.run(collect_target(approved_target(max_pages=1), fetch))
    assert result.error_code == "response_too_large"


def test_never_creates_observation_from_arbitrary_page_text():
    html = b"<html><body>email password leak credentials</body></html>"

    async def fetch(url, max_bytes):
        return FetchResponse(200, url, "text/html", html)

    result = asyncio.run(collect_target(approved_target(max_pages=1), fetch))
    assert result.observations == ()

def test_uses_explicit_start_path_within_allowed_scope():
    requested = []

    async def fetch(url, max_bytes):
        requested.append(url)
        return FetchResponse(200, url, "text/html", b"<html></html>")

    result = asyncio.run(collect_target(
        approved_target(max_pages=1),
        fetch,
        start_path="/research/notice-001.html",
    ))
    assert result.status == "succeeded"
    assert requested == [ORIGIN + "/research/notice-001.html"]


def test_rejects_explicit_start_path_outside_allowed_scope():
    async def fetch(url, max_bytes):
        raise AssertionError("out-of-scope start path must not be fetched")

    result = asyncio.run(collect_target(
        approved_target(),
        fetch,
        start_path="/admin",
    ))
    assert result.status == "skipped"
    assert result.error_code == "invalid_start_path"
