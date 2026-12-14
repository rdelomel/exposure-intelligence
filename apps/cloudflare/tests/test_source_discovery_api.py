
def _candidate():
    return {
        "name": "Example disclosure feed", "category": "public_disclosure",
        "url": "https://example.com/security", "operator": "Example",
        "summary": "Public security disclosure and incident notification feed.",
        "relevance_score": 80, "credibility_score": 70, "access_risk": "low",
        "permission_signal": "unclear",
        "evidence": [{"url": "https://example.com/about", "title": "About", "snippet": "Official operator page."}],
        "reasoning": "The operator publishes a public disclosure page; terms still require review.",
    }


def test_discovery_candidate_validation_accepts_bounded_https_metadata(worker):
    from source_discovery_api import _validate_candidate
    item = _validate_candidate(_candidate())
    assert item is not None
    assert item["category"] == "public_disclosure"
    assert item["evidence"] == [{"url": "https://example.com/about", "title": "About"}]
    assert "snippet" not in item["evidence"][0]


def test_discovery_candidate_rejects_non_https_or_credential_urls(worker):
    from source_discovery_api import _safe_https_url, _validate_candidate
    item = _candidate()
    item["url"] = "http://example.com/security"
    assert _validate_candidate(item) is None
    assert not _safe_https_url("https://user:pass@example.com/")
    assert not _safe_https_url("http://example.com/")


def test_discovery_candidate_rejects_unbounded_scores_and_extra_fields(worker):
    from source_discovery_api import _validate_candidate
    item = _candidate()
    item["relevance_score"] = 101
    assert _validate_candidate(item) is None
    item = _candidate()
    item["raw_leak"] = "must never be accepted"
    assert _validate_candidate(item) is None


def test_discovery_candidate_rejects_unsafe_evidence_url(worker):
    from source_discovery_api import _validate_candidate
    item = _candidate()
    item["evidence"][0]["url"] = "http://example.com/evidence"
    assert _validate_candidate(item) is None


def test_discovery_output_parser_accepts_valid_candidate_envelope(worker):
    import json
    from source_discovery_api import _parse_discovery_output

    candidate = _candidate()
    assert _parse_discovery_output(json.dumps({"candidates": [candidate]})) == [candidate]


def test_discovery_output_parser_rejects_invalid_json_without_repair(worker):
    import json
    import pytest
    from source_discovery_api import _parse_discovery_output

    with pytest.raises(json.JSONDecodeError):
        _parse_discovery_output('{"candidates": [')


def test_discovery_output_parser_rejects_wrong_envelope(worker):
    import json
    import pytest
    from source_discovery_api import _parse_discovery_output

    with pytest.raises(ValueError, match="invalid shape"):
        _parse_discovery_output(json.dumps({"results": []}))


def test_discovery_output_prefix_classification_is_safe_and_bounded(worker):
    from source_discovery_api import _classify_output_prefix

    assert _classify_output_prefix('{"candidates": []}') == "json_object"
    assert _classify_output_prefix('[{"candidate": 1}]') == "json_array"
    assert _classify_output_prefix('```json\n{}') == "markdown_fence"
    assert _classify_output_prefix('<html>error</html>') == "markup"
    assert _classify_output_prefix('Provider returned an error') == "prose_or_unknown"
    assert _classify_output_prefix('   ') == "empty"
