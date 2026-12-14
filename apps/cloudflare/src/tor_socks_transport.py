"""Strict HTTP-over-Tor transport for the controlled research collector.

Install the optional `tor-research` dependency group. The SOCKS proxy must be
a private Tor sidecar reachable on the collector's isolated network. This
transport never falls back to a direct connection and never follows redirects.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

from onion_address import is_valid_v3_onion_host

from tor_research_collector import FetchResponse


class TorTransportConfigurationError(ValueError):
    """Raised when the configured proxy is not an approved local Tor endpoint."""


def _validate_proxy_url(proxy_url: str) -> str:
    parsed = urlsplit(proxy_url)
    if (
        parsed.scheme != "socks5"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
        or parsed.port is None
    ):
        raise TorTransportConfigurationError(
            "TOR_SOCKS_PROXY_URL must be a plain socks5 URL with an explicit port"
        )

    host = parsed.hostname.lower()
    allowed = host in {"localhost", "tor"}
    try:
        allowed = allowed or ip_address(host).is_loopback
    except ValueError:
        pass
    if not allowed:
        raise TorTransportConfigurationError(
            "Tor SOCKS proxy must be localhost, loopback, or the private Docker service 'tor'"
        )
    if not 1 <= parsed.port <= 65535:
        raise TorTransportConfigurationError("Tor SOCKS proxy port is invalid")
    return proxy_url


def _validate_onion_url(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or not is_valid_v3_onion_host(parsed.hostname)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 80)
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Transport accepts only plain HTTP v3 onion URLs without query or fragment")


class TorSocksTransport:
    """Reusable bounded fetcher; instantiate only inside an isolated collector."""

    def __init__(
        self,
        proxy_url: str = "socks5://tor:9050",
        timeout_seconds: float = 20.0,
        session_factory: Any | None = None,
    ) -> None:
        self.proxy_url = _validate_proxy_url(proxy_url)
        if not 1 <= timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be between 1 and 60")
        self.timeout_seconds = timeout_seconds
        self._session_factory = session_factory
        self._session = None

    async def _get_session(self):
        if self._session is None:
            if self._session_factory is None:
                try:
                    import aiohttp
                    from aiohttp_socks import ProxyConnector
                except ImportError as exc:
                    raise RuntimeError(
                        "Install the optional tor-research dependencies to enable Tor transport"
                    ) from exc

                connector = ProxyConnector.from_url(
                    self.proxy_url,
                    rdns=True,
                    limit=1,
                    limit_per_host=1,
                )
                timeout = aiohttp.ClientTimeout(
                    total=self.timeout_seconds,
                    connect=min(10.0, self.timeout_seconds),
                    sock_read=min(10.0, self.timeout_seconds),
                )
                self._session = aiohttp.ClientSession(
                    connector=connector,
                    timeout=timeout,
                    cookie_jar=aiohttp.DummyCookieJar(),
                    trust_env=False,
                    auto_decompress=False,
                    headers={
                        "Accept": "text/html",
                        "Accept-Encoding": "identity",
                        "User-Agent": "ExposureIntelligence-AuthorisedResearch/1.0",
                    },
                )
            else:
                self._session = await self._session_factory(self.proxy_url, self.timeout_seconds)
        return self._session

    async def __call__(self, url: str, max_bytes: int) -> FetchResponse:
        _validate_onion_url(url)
        if not 1024 <= max_bytes <= 262144:
            raise ValueError("max_bytes must be between 1 KiB and 256 KiB")

        session = await self._get_session()
        # Redirects are deliberately disabled. A 3xx response is returned as-is
        # and the collector will not follow it.
        async with session.get(url, allow_redirects=False) as response:
            declared_length = response.headers.get("Content-Length")
            if declared_length:
                try:
                    if int(declared_length) > max_bytes:
                        raise ValueError("response_too_large")
                except ValueError as exc:
                    if str(exc) == "response_too_large":
                        raise
                    # Invalid Content-Length is ignored; streamed bytes remain bounded.

            chunks: list[bytes] = []
            total = 0
            async for chunk in response.content.iter_chunked(8192):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("response_too_large")
                chunks.append(chunk)

            return FetchResponse(
                status=response.status,
                final_url=str(response.url),
                content_type=response.headers.get("Content-Type", ""),
                body=b"".join(chunks),
            )

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.close()
