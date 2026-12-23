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
    assert _classify_output_prefix("```json\\n{}") == "markdown_fence"
    assert _classify_output_prefix("<html>error</html>") == "markup"
    assert _classify_output_prefix("Provider returned an error") == "prose_or_unknown"
    assert _classify_output_prefix("   ") == "empty"

def test_research_response_extractor_accepts_openrouter_search_events(worker):
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [
            {"type": "openrouter:web_search", "status": "completed"},
            {"type": "reasoning", "status": "completed"},
            {"type": "openrouter:web_search", "status": "completed"},
            {"type": "message", "status": "completed",
             "content": [{"type": "output_text", "text": "Source A: https://example.com"}]},
        ],
    }
    assert _extract_responses_text(response) == "Source A: https://example.com"


def test_research_response_extractor_retains_standard_search_event_support(worker):
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [
            {"type": "web_search_call", "status": "completed"},
            {"type": "message", "status": "completed",
             "content": [{"type": "output_text", "text": "Source A: https://example.com"}]},
        ],
    }
    assert _extract_responses_text(response) == "Source A: https://example.com"


def test_research_response_extractor_rejects_failed_openrouter_search(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [
            {"type": "openrouter:web_search", "status": "failed"},
            {"type": "message", "status": "completed",
             "content": [{"type": "output_text", "text": "Unverified source notes"}]},
        ],
    }
    with pytest.raises(ValueError, match="no completed web search"):
        _extract_responses_text(response)


def test_research_response_extractor_rejects_tool_call_only_response(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [{"type": "web_search_call", "status": "completed"}],
    }
    with pytest.raises(ValueError, match="no completed text"):
        _extract_responses_text(response)


def test_research_response_extractor_rejects_message_without_completed_search(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [{
            "type": "message", "status": "completed",
            "content": [{"type": "output_text", "text": "Invented source notes"}],
        }],
    }
    with pytest.raises(ValueError, match="no completed web search"):
        _extract_responses_text(response)


def test_research_response_extractor_rejects_failed_search_call(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [
            {"type": "web_search_call", "status": "failed"},
            {"type": "message", "status": "completed",
             "content": [{"type": "output_text", "text": "Unverified notes"}]},
        ],
    }
    with pytest.raises(ValueError, match="no completed web search"):
        _extract_responses_text(response)


def test_research_response_extractor_rejects_incomplete_response(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    with pytest.raises(ValueError, match="not completed"):
        _extract_responses_text({"status": "incomplete", "output": []})


def test_assessment_extractor_accepts_completed_json_text(worker):
    from source_discovery_api import _extract_chat_completion_text

    text, tokens = _extract_chat_completion_text({
        "model": "openai/gpt-4o-mini",
        "choices": [{"finish_reason": "stop", "message": {"content": '{"candidates": []}'}}],
        "usage": {"total_tokens": 123},
    })
    assert text == '{"candidates": []}'
    assert tokens == 123


def test_assessment_extractor_rejects_tool_calls(worker):
    import pytest
    from source_discovery_api import _extract_chat_completion_text

    with pytest.raises(ValueError, match="did not finish normally"):
        _extract_chat_completion_text({
            "choices": [{"finish_reason": "tool_calls", "message": {"content": None, "tool_calls": []}}],
        })


def test_assessment_extractor_rejects_refusal(worker):
    import pytest
    from source_discovery_api import _extract_chat_completion_text

    with pytest.raises(ValueError, match="refused"):
        _extract_chat_completion_text({
            "choices": [{"finish_reason": "stop", "message": {"content": None, "refusal": "No"}}],
        })




def test_candidate_schema_only_allows_requested_categories(worker):
    from source_discovery_api import _candidate_schema

    schema = _candidate_schema(4, ["public_disclosure", "research_blog"])
    allowed = schema["properties"]["candidates"]["items"]["properties"]["category"]["enum"]
    assert allowed == ["public_disclosure", "research_blog"]


def test_openrouter_discovery_uses_separate_research_and_assessment_requests(worker, monkeypatch):
    import asyncio
    import json
    import source_discovery_api

    worker.env.OPENROUTER_API_KEY = "test-openrouter-key-long-enough"
    calls = []

    class FakeResponse:
        status = 200

        def __init__(self, payload):
            self.payload = payload

        async def json(self):
            return self.payload

    async def fake_fetch(url, **kwargs):
        calls.append((url, json.loads(kwargs["body"])))
        if url.endswith("/responses"):
            return FakeResponse({
                "status": "completed",
                "output": [
                    {"type": "openrouter:web_search", "status": "completed"},
                    {"type": "message", "status": "completed",
                     "content": [{"type": "output_text", "text": "Example source at https://example.com/security"}]},
                ],
                "usage": {"total_tokens": 50},
            })
        return FakeResponse({
            "model": "openai/gpt-4o-mini",
            "choices": [{"finish_reason": "stop",
                         "message": {"content": json.dumps({"candidates": [_candidate()]})}}],
            "usage": {"total_tokens": 75},
        })

    monkeypatch.setattr(source_discovery_api, "fetch", fake_fetch)
    candidates, model, tokens = asyncio.run(
        source_discovery_api._openrouter_discover("test campaign", ["public_disclosure"], 3)
    )

    assert len(candidates) == 1
    assert model == "openai/gpt-4o-mini"
    assert tokens == 125
    assert len(calls) == 2
    research_url, research_body = calls[0]
    assessment_url, assessment_body = calls[1]
    assert research_url.endswith("/responses")
    assert assessment_url.endswith("/chat/completions")
    assert research_body["tools"][0]["type"] == "openrouter:web_search"
    assert research_body["tool_choice"] == "required"
    assert "text" not in research_body
    assert "tools" not in assessment_body
    assert assessment_body["response_format"]["type"] == "json_schema"
    assert "RESEARCH NOTES (UNTRUSTED)" in assessment_body["messages"][1]["content"]



def test_source_discovery_diagnostic_error_contains_only_safe_metadata(worker):
    from source_discovery_api import SourceDiscoveryDiagnosticError

    error = SourceDiscoveryDiagnosticError(
        "research_response_validation",
        "research response contained no completed web search",
        {"root_type": "dict", "response_status": "completed",
         "output_type": "list", "output_item_count": 1,
         "output_items": [{"type": "message", "status": "completed"}]},
    )
    assert error.phase == "research_response_validation"
    assert error.reason == "research response contained no completed web search"
    assert "query" not in str(error.response_metadata)
    assert "text" not in str(error.response_metadata)


def test_responses_diagnostic_metadata_exposes_shape_not_content(worker):
    from source_discovery_api import _responses_diagnostic_metadata

    metadata = _responses_diagnostic_metadata({
        "id": "provider-id",
        "status": "completed",
        "output": [
            {"type": "web_search_call", "status": "completed",
             "query": "sensitive search query"},
            {"type": "message", "status": "completed",
             "content": [{"type": "output_text", "text": "PRIVATE MODEL OUTPUT"}]},
        ],
    })

    assert metadata["response_status"] == "completed"
    assert metadata["output_item_count"] == 2
    assert metadata["output_items"] == [
        {"type": "web_search_call", "status": "completed"},
        {"type": "message", "status": "completed", "content_types": ["output_text"]},
    ]
    assert "PRIVATE MODEL OUTPUT" not in str(metadata)
    assert "sensitive search query" not in str(metadata)


def test_responses_diagnostic_metadata_handles_unexpected_shapes(worker):
    from source_discovery_api import _responses_diagnostic_metadata

    assert _responses_diagnostic_metadata("not-json-object") == {"root_type": "str"}
    metadata = _responses_diagnostic_metadata({"status": "failed", "output": "unexpected"})
    assert metadata == {
        "root_type": "dict",
        "response_status": "failed",
        "output_type": "str",
    }


def test_responses_diagnostic_metadata_bounds_output_items(worker):
    from source_discovery_api import _responses_diagnostic_metadata

    metadata = _responses_diagnostic_metadata({
        "status": "completed",
        "output": [{"type": "web_search_call", "status": "completed"} for _ in range(20)],
    })
    assert len(metadata["output_items"]) == 12
    assert metadata["output_item_count"] == 20



def test_research_validation_failure_has_safe_specific_reason(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [
            {"type": "web_search_call", "status": "completed"},
            {"type": "message", "status": "completed",
             "content": [{"type": "refusal", "refusal": "PRIVATE PROVIDER CONTENT"}]},
        ],
    }
    with pytest.raises(ValueError, match="no completed text message"):
        _extract_responses_text(response)


def test_responses_diagnostic_metadata_is_suitable_for_split_logs(worker):
    from source_discovery_api import _responses_diagnostic_metadata

    metadata = _responses_diagnostic_metadata({
        "status": "completed",
        "output": [
            {"type": "web_search_call", "status": "completed", "query": "PRIVATE QUERY"},
            {"type": "message", "status": "completed",
             "content": [{"type": "output_text", "text": "PRIVATE RESPONSE"}]},
        ],
    })
    items = metadata.pop("output_items")
    assert metadata == {
        "root_type": "dict",
        "response_status": "completed",
        "output_type": "list",
        "output_item_count": 2,
    }
    assert items == [
        {"type": "web_search_call", "status": "completed"},
        {"type": "message", "status": "completed", "content_types": ["output_text"]},
    ]
    assert "PRIVATE" not in str(metadata) + str(items)


def test_new_discovery_candidates_from_all_nine_families_are_queued_automatically(worker, monkeypatch):
    import asyncio
    import source_discovery_api

    token = "source-discovery-test-token-" + ("x" * 40)
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = token
    categories = [
        "public_disclosure", "research_blog", "licensed_feed", "public_telegram",
        "ransomware_dls", "breach_forum", "initial_access_reporting",
        "stealer_aggregate", "other",
    ]
    for offset in (0, 5):
        batch = categories[offset:offset + 5]
        candidates = []
        for index, category in enumerate(batch):
            item = _candidate()
            item["category"] = category
            item["name"] = f"Example source family {category}"
            item["url"] = f"https://example{offset + index}.com/security"
            candidates.append(item)

        async def fake_discover(*args, _candidates=candidates, **kwargs):
            return _candidates, "openai/gpt-4o-mini", 100

        monkeypatch.setattr(source_discovery_api, "_openrouter_discover", fake_discover)
        response = worker.client.post(
            "/internal/v1/source-discovery/runs",
            json={"campaign": "test public sources", "categories": batch, "max_candidates": 8},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200, response.text
        assert response.json()["candidate_count"] == len(candidates)

    assert worker.db.scalar("SELECT COUNT(*) FROM source_discovery_candidates") == 9
    assert worker.db.scalar(
        "SELECT COUNT(*) FROM source_discovery_candidate_assessments WHERE status='queued'"
    ) == 9
    queued_categories = {
        row[0] for row in worker.db.conn.execute(
            """SELECT c.source_category FROM source_discovery_candidate_assessments q
               JOIN source_discovery_candidates c ON c.candidate_id=q.candidate_id"""
        ).fetchall()
    }
    assert queued_categories == set(categories)
