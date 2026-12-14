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
