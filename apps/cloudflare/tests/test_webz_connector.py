import json
import pytest
from webz_connector import WebzClient, WebzError, profile_source_interest, BASE_URL

class Response:
    status = 200
    def __init__(self, data): self.data = json.dumps(data).encode()
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, n=-1): return self.data[:n]

class Opener:
    def __init__(self, data): self.data, self.requests = data, []
    def open(self, request, timeout):
        self.requests.append((request, timeout))
        return Response(self.data)

def client(data):
    opener = Opener(data)
    return WebzClient("test-token-123456", opener=opener), opener

def test_open_web_segmentation_uses_bearer_and_returns_buckets_only():
    c, o = client({"segmentation":[{"thread.site":"abc.test","num_docs":12}],
                   "total_results":1,"requests_left":98})
    result = c.segment("news", "ransomware Australia", "thread.site")
    req = o.requests[0][0]
    assert req.full_url.startswith(BASE_URL + "/seg_api/news?")
    assert req.get_header("Authorization") == "Bearer test-token-123456"
    assert result["buckets"] == [{"label":"abc.test","count":12}]

def test_dark_web_segmentation_uses_token_query_and_no_body():
    c, o = client({"segmentation":[{"extended.network":"tor","num_docs":3}]})
    result = c.segment("dark_web", "Australian breach", "extended.network")
    assert "token=test-token-123456" in o.requests[0][0].full_url
    assert result["buckets"] == [{"label":"tor","count":3}]

def test_rejects_unapproved_segmentation_field_before_network():
    c, o = client({})
    with pytest.raises(WebzError, match="invalid_segmentation_field"):
        c.segment("dark_web", "x", "enriched.email.value")
    assert not o.requests

def test_search_metadata_drops_full_text_and_sensitive_entities():
    c, _ = client({"cyberDocs":[{
        "uuid":"abc","url":"https://example.test/post","title":"Incident claim",
        "text":"raw stolen data must never be returned","published":"2026-12-01",
        "extended":{"network":"tor"},"enriched":{
            "emails":["person@example.test"],"domains":["example.test"],
            "cyber_risk":{"value":7}
        }
    }]})
    result = c.search_metadata("dark_web", "example.test", size=5)
    assert result["results"][0]["title"] == "Incident claim"
    assert "text" not in result["results"][0]
    assert "emails" not in result["results"][0]
    assert result["results"][0]["cyber_risk"] == 7

def test_search_uses_expected_vertical_envelopes():
    for product, key, endpoint in [
        ("news","posts","/api/news"),("blogs","posts","/api/blogs"),
        ("forums","posts","/api/forums"),("reviews","reviews","/reviewFilter")
    ]:
        c, o = client({key:[{"title":"Example","url":"https://example.test"}]})
        c.search_metadata(product, "example", size=1)
        assert endpoint in o.requests[0][0].full_url

def test_rejects_invalid_size_and_product():
    c, o = client({"posts":[]})
    with pytest.raises(WebzError, match="invalid_size"):
        c.search_metadata("news", "example", size=100)
    with pytest.raises(WebzError, match="unsupported_product"):
        c.segment("breaches", "example", "language")
    assert not o.requests

def test_profile_runs_bounded_segmentation_calls():
    c, o = client({"segmentation":[]})
    result = profile_source_interest(c, "Australian ransomware", products=["dark_web"])
    assert set(result["profiles"]["dark_web"]) == {
        "extended.network","site.domain","enriched.category","language"
    }
    assert len(o.requests) == 4

def test_token_never_appears_in_connector_error():
    class Broken:
        def open(self, request, timeout):
            from urllib.error import HTTPError
            raise HTTPError(request.full_url, 401, "bad", {}, None)
    c = WebzClient("secret-token-12345", opener=Broken())
    with pytest.raises(WebzError) as exc:
        c.segment("dark_web", "x", "extended.network")
    assert "secret-token" not in str(exc.value)
    assert exc.value.code == "unauthorised"

def test_bad_json_is_sanitised():
    class Bad(Response):
        def __init__(self): self.data = b"not-json"
    class BadOpener:
        def open(self, request, timeout): return Bad()
    c = WebzClient("test-token-123456", opener=BadOpener())
    with pytest.raises(WebzError, match="invalid_json"):
        c.segment("news", "x", "language")
