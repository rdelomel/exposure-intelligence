import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from tor_socks_transport import (
    TorSocksTransport,
    TorTransportConfigurationError,
)


VALID_ONION = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion"


class FakeContent:
    def __init__(self, chunks):
        self.chunks = chunks

    async def iter_chunked(self, size):
        for chunk in self.chunks:
            yield chunk


class FakeResponse:
    def __init__(self, url, status=200, headers=None, chunks=None):
        self.url = url
        self.status = status
        self.headers = headers or {"Content-Type": "text/html; charset=utf-8"}
        self.content = FakeContent(chunks or [b"<html>synthetic</html>"])


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.calls = []
        self.closed = False

    @asynccontextmanager
    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        yield self.response

    async def close(self):
        self.closed = True


def test_proxy_must_be_private_tor_endpoint():
    with pytest.raises(TorTransportConfigurationError):
        TorSocksTransport("socks5://proxy.example:9050")
    with pytest.raises(TorTransportConfigurationError):
        TorSocksTransport("http://tor:9050")
    assert TorSocksTransport("socks5://tor:9050")
    assert TorSocksTransport("socks5://127.0.0.1:9050")


def test_only_plain_http_onion_urls_are_accepted():
    transport = TorSocksTransport(session_factory=lambda *_: None)
    for url in (
        f"https://{VALID_ONION}/",
        "http://example.com/",
        f"http://user@{VALID_ONION}/",
        f"http://{VALID_ONION}/path?token=x",
        f"http://{VALID_ONION}/path#fragment",
    ):
        with pytest.raises(ValueError):
            asyncio.run(transport(url, 8192))

    with pytest.raises(ValueError):
        asyncio.run(transport("http://invalid.onion/", 8192))


def test_fetch_uses_no_redirects_and_returns_bounded_response():
    url = "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion/research/notice-001.html"
    response = FakeResponse(url, chunks=[b"<html>", b"synthetic</html>"])
    session = FakeSession(response)

    async def factory(proxy_url, timeout):
        assert proxy_url == "socks5://tor:9050"
        assert timeout == 20.0
        return session

    transport = TorSocksTransport(session_factory=factory)
    result = asyncio.run(transport(url, 8192))

    assert result.status == 200
    assert result.final_url == url
    assert result.body == b"<html>synthetic</html>"
    assert session.calls[0][1]["allow_redirects"] is False
    asyncio.run(transport.close())
    assert session.closed


def test_redirect_is_returned_but_never_followed():
    url = "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion/research/notice-001.html"
    session = FakeSession(FakeResponse(
        url, status=302, headers={"Location": "/login", "Content-Type": "text/html"},
        chunks=[b""],
    ))

    async def factory(*_):
        return session

    transport = TorSocksTransport(session_factory=factory)
    result = asyncio.run(transport(url, 8192))
    assert result.status == 302
    assert len(session.calls) == 1
    assert session.calls[0][1]["allow_redirects"] is False


def test_rejects_oversized_declared_response_before_reading():
    url = "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion/research/notice-001.html"
    session = FakeSession(FakeResponse(
        url, headers={"Content-Type": "text/html", "Content-Length": "9000"},
        chunks=[b"should-not-be-read"],
    ))

    async def factory(*_):
        return session

    transport = TorSocksTransport(session_factory=factory)
    with pytest.raises(ValueError, match="response_too_large"):
        asyncio.run(transport(url, 8192))


def test_rejects_oversized_stream_even_without_content_length():
    url = "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion/research/notice-001.html"
    session = FakeSession(FakeResponse(
        url, headers={"Content-Type": "text/html"},
        chunks=[b"x" * 8192, b"y"],
    ))

    async def factory(*_):
        return session

    transport = TorSocksTransport(session_factory=factory)
    with pytest.raises(ValueError, match="response_too_large"):
        asyncio.run(transport(url, 8192))
