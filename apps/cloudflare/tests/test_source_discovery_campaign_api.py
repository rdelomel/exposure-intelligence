TOKEN = "test-source-discovery-token-" + ("x" * 40)


def test_campaign_creation_is_disabled_by_default_and_requires_auth(worker):
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = TOKEN
    payload = {
        "campaign_id": "public-web-daily",
        "campaign": "Find public cybersecurity disclosure and research sources",
        "categories": ["public_disclosure", "research_blog"],
    }
    denied = worker.client.post("/internal/v1/source-discovery/campaigns", json=payload)
    assert denied.status_code == 401
    created = worker.client.post(
        "/internal/v1/source-discovery/campaigns", json=payload,
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert created.status_code == 200, created.text
    assert created.json()["enabled"] is False
    listed = worker.client.get(
        "/internal/v1/source-discovery/campaigns",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert listed.status_code == 200
    assert listed.json()["campaigns"][0]["enabled"] is False


def test_campaign_rejects_excessive_query_and_category_budgets(worker):
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = TOKEN
    payload = {
        "campaign_id": "public-web-daily",
        "campaign": "Find public cybersecurity disclosure and research sources",
        "categories": ["public_disclosure"],
        "max_queries": 99,
    }
    response = worker.client.post(
        "/internal/v1/source-discovery/campaigns", json=payload,
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    assert response.status_code == 422


def test_scheduled_campaign_runner_is_disabled_unless_explicitly_enabled(worker):
    import asyncio
    from source_discovery_campaign_api import run_due_campaigns
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = TOKEN
    result = asyncio.run(run_due_campaigns())
    assert result == {"status": "disabled", "campaigns_considered": 0, "runs_started": 0}


def test_scheduled_campaign_runner_does_not_run_when_schedule_flag_is_off(worker):
    import asyncio
    from source_discovery_campaign_api import run_due_campaigns
    worker.env.EI_SOURCE_DISCOVERY_TOKEN = TOKEN
    worker.env.EI_SOURCE_DISCOVERY_SCHEDULE_ENABLED = "false"
    result = asyncio.run(run_due_campaigns())
    assert result["status"] == "disabled"
