"""Webz.io source connector for bounded intelligence discovery.

Supports metadata-only search and segmentation for News, Blogs, Forums, Reviews,
and Dark Web APIs. It deliberately does not ingest article/post bodies, credentials,
personal identifiers, breach records, cached pages, or attachments. This module is
an opt-in research connector; it is not scheduled or imported by the Worker entrypoint.
"""
from __future__ import annotations

import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import Request, build_opener, HTTPSHandler
import ssl
from typing import Any, Callable

BASE_URL = "https://api.webz.io"
MAX_RESPONSE_BYTES = 2_000_000
MAX_RESULTS = 100
TIMEOUT_SECONDS = 12

PRODUCTS = {
    "news": {"search": "/api/news", "segment": "/seg_api/news", "list_key": "posts", "auth": "bearer"},
    "blogs": {"search": "/api/blogs", "segment": "/seg_api/blogs", "list_key": "posts", "auth": "bearer"},
    "forums": {"search": "/api/forums", "segment": "/seg_api/forums", "list_key": "posts", "auth": "bearer"},
    "reviews": {"search": "/reviewFilter", "segment": "/reviewSeg", "list_key": "reviews", "auth": "query"},
    "dark_web": {"search": "/cyberFilter", "segment": "/cyberSeg", "list_key": "cyberDocs", "auth": "query"},
}
OPEN_SEGMENT_FIELDS = {
    "thread.site", "thread.site_suffix", "thread.site_full", "thread.site_section",
    "thread.site_type", "thread.country", "thread.url", "author", "language",
    "site_category", "sentiment", "category", "published", "locations", "persons",
    "organizations", "person.positive", "person.negative", "person.neutral",
    "organization.positive", "organization.negative", "organization.neutral",
    "trust.bias", "trust.category", "trust.source.type",
}
DARK_SEGMENT_FIELDS = {
    "author", "author_extended.display_name", "language", "published",
    "site.domain", "site.full_domain", "site.type", "site.country", "site.category",
    "thread.url", "thread.published", "extended.file_type", "extended.network",
    "enriched.category", "enriched.persons", "enriched.organizations",
    "enriched.cyber_risk.value", "enriched.cyber_risk.content_risk",
    "enriched.cyber_risk.site_risk", "enriched.cyber_risk.actor_risk",
    "sys_info.crawled",
}
REVIEW_SEGMENT_FIELDS = {"item.site", "item.site_suffix", "item.site_full",
                         "item.site_type", "item.country", "item.published",
                         "author", "published", "language", "site_category", "rating"}


class WebzError(RuntimeError):
    """Sanitised connector error; never includes request URLs or API credentials."""

    def __init__(self, code: str, status: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status


def _clean_text(value: Any, limit: int = 300) -> str | None:
    if not isinstance(value, str):
        return None
    value = " ".join(value.split()).strip()
    return value[:limit] if value else None


def _number(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if abs(value) < 1_000_000_000 else None


class WebzClient:
    """Small synchronous client intended for a separately invoked research runner."""

    def __init__(self, token: str, *, opener=None, timeout: int = TIMEOUT_SECONDS):
        if not isinstance(token, str) or len(token.strip()) < 8 or len(token) > 512:
            raise ValueError("A valid Webz.io API token is required")
        self._token = token.strip()
        self._opener = opener or build_opener(HTTPSHandler(context=ssl.create_default_context()))
        self._timeout = max(2, min(int(timeout), 30))

    def _get(self, product: str, path: str, params: dict[str, Any]) -> dict:
        spec = PRODUCTS.get(product)
        if not spec:
            raise WebzError("unsupported_product")
        if not path.startswith("/") or path.startswith("//"):
            raise WebzError("invalid_endpoint")
        query = {k: v for k, v in params.items() if v is not None}
        headers = {"Accept": "application/json", "User-Agent": "ExposureIntelligence-WebzConnector/1.0"}
        if spec["auth"] == "query":
            query["token"] = self._token
        else:
            headers["Authorization"] = f"Bearer {self._token}"
        url = BASE_URL + path + (("?" + urlencode(query, doseq=True)) if query else "")
        request = Request(url, headers=headers, method="GET")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise WebzError("http_error", status)
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            # Do not expose provider error body or URL; it may contain request details.
            raise WebzError("unauthorised" if exc.code == 401 else "http_error", exc.code) from None
        except TimeoutError:
            raise WebzError("timeout") from None
        except URLError:
            raise WebzError("network_error") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise WebzError("response_too_large")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise WebzError("invalid_json") from None
        if not isinstance(payload, dict):
            raise WebzError("invalid_response")
        return payload

    def segment(self, product: str, query: str, field: str, *,
                ts: int | None = None, offset: int = 0,
                include_syndicated: bool = False) -> dict:
        spec = PRODUCTS.get(product)
        if not spec:
            raise WebzError("unsupported_product")
        allowed = (DARK_SEGMENT_FIELDS if product == "dark_web" else
                   REVIEW_SEGMENT_FIELDS if product == "reviews" else OPEN_SEGMENT_FIELDS)
        if not isinstance(field, str) or field not in allowed:
            raise WebzError("invalid_segmentation_field")
        if not isinstance(query, str) or len(query) > 1000:
            raise WebzError("invalid_query")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= 99:
            raise WebzError("invalid_offset")
        if ts is not None and (isinstance(ts, bool) or not isinstance(ts, int) or ts <= 0):
            raise WebzError("invalid_timestamp")
        params = {"q": query, "field": field, "from": offset, "ts": ts}
        if product in {"news", "blogs", "forums"} and include_syndicated:
            params["includeSyndicated"] = "true"
        path = "/cyberSeg" if product == "dark_web" else "/reviewSeg" if product == "reviews" else spec["segment"]
        payload = self._get(product, path, params)
        rows = payload.get("segmentation")
        if not isinstance(rows, list):
            raise WebzError("invalid_segmentation_response")
        buckets = []
        for row in rows[:10]:
            if not isinstance(row, dict):
                continue
            label = _clean_text(row.get(field), 300)
            count = _number(row.get("num_docs"))
            if label is not None and count is not None and count >= 0:
                buckets.append({"label": label, "count": int(count)})
        return {
            "provider": "webz.io", "product": product, "query": query,
            "field": field, "buckets": buckets,
            "total_results": _number(payload.get("total_results", payload.get("totalResults"))),
            "more_results_available": _number(payload.get("more_results_available", payload.get("moreResultsAvailable"))),
            "requests_left": _number(payload.get("requests_left", payload.get("requestsLeft"))),
            "next_available": bool(payload.get("next")),
        }

    def search_metadata(self, product: str, query: str, *, size: int = 10,
                        ts: int | None = None) -> dict:
        """Fetch posts but return only allowlisted metadata, never bodies/identifiers."""
        spec = PRODUCTS.get(product)
        if not spec:
            raise WebzError("unsupported_product")
        if not isinstance(query, str) or not query.strip() or len(query) > 1000:
            raise WebzError("invalid_query")
        if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 25:
            raise WebzError("invalid_size")
        params = {"q": query, "size": size, "ts": ts}
        payload = self._get(product, spec["search"], params)
        records = payload.get(spec["list_key"])
        if not isinstance(records, list):
            raise WebzError("invalid_search_response")
        results = []
        for record in records[:size]:
            if not isinstance(record, dict):
                continue
            thread = record.get("thread") if isinstance(record.get("thread"), dict) else {}
            site = record.get("site") if isinstance(record.get("site"), dict) else {}
            extended = record.get("extended") if isinstance(record.get("extended"), dict) else {}
            enriched = record.get("enriched") if isinstance(record.get("enriched"), dict) else {}
            risk = enriched.get("cyber_risk") if isinstance(enriched.get("cyber_risk"), dict) else {}
            results.append({
                "reference": _clean_text(record.get("uuid") or record.get("id"), 120),
                "url": _clean_text(record.get("url") or thread.get("url"), 1000),
                "title": _clean_text(record.get("title") or record.get("name"), 300),
                "published_at": _clean_text(record.get("published") or thread.get("published"), 80),
                "source": _clean_text(thread.get("site_full") or thread.get("site") or site.get("domain"), 200),
                "country": _clean_text(thread.get("country") or site.get("country"), 80),
                "language": _clean_text(record.get("language"), 60),
                "network": _clean_text(extended.get("network"), 60),
                "category": _clean_text(record.get("category") or enriched.get("category"), 120),
                "cyber_risk": _number(risk.get("value")),
            })
        return {
            "provider": "webz.io", "product": product, "results": results,
            "total_results": _number(payload.get("total_results", payload.get("totalResults"))),
            "more_results_available": _number(payload.get("more_results_available", payload.get("moreResultsAvailable"))),
            "next_available": bool(payload.get("next")),
        }


def profile_source_interest(client: WebzClient, query: str, *, products=None) -> dict:
    """Run a bounded, low-credit source-interest profile; never persists results."""
    selected = list(products or ("news", "blogs", "forums", "reviews", "dark_web"))
    if len(selected) > 5 or any(p not in PRODUCTS for p in selected):
        raise WebzError("invalid_product_selection")
    profiles = {}
    for product in selected:
        fields = (["extended.network", "site.domain", "enriched.category", "language"]
                  if product == "dark_web" else
                  ["thread.site", "language", "organizations", "thread.country"]
                  if product == "news" else
                  ["thread.site", "language", "thread.country"]
                  if product in {"blogs", "forums"} else
                  ["item.site", "language", "rating"])
        profile = {}
        for field in fields:
            try:
                profile[field] = client.segment(product, query, field)
            except WebzError as exc:
                profile[field] = {"error": exc.code, "status": exc.status}
        profiles[product] = profile
    return {"provider": "webz.io", "query": query, "profiles": profiles}
