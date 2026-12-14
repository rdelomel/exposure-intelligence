undefined

def test_research_response_extractor_uses_completed_message_after_tool_call(worker):
    import pytest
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


def test_research_response_extractor_rejects_tool_call_only_response(worker):
    import pytest
    from source_discovery_api import _extract_responses_text

    response = {
        "status": "completed",
        "output": [{"type": "web_search_call", "status": "completed"}],
    }
    with pytest.raises(ValueError, match="no completed text"):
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


def test_openrouter_discovery_uses_separate_research_and_assessment_requests(worker, monkeypatch):
    import asyncio
    import json
    from types import SimpleNamespace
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
                    {"type": "web_search_call", "status": "completed"},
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
    assert "text" not in research_body
    assert "tools" not in assessment_body
    assert assessment_body["response_format"]["type"] == "json_schema"
    assert "RESEARCH NOTES (UNTRUSTED)" in assessment_body["messages"][1]["content"]
