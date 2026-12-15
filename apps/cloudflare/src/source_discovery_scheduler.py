"""Budgeted recurring discovery campaign planner.

Pure scheduling logic only. No background job is activated by importing this module.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

MAX_QUERIES_PER_RUN = 8
MAX_CANDIDATES_PER_RUN = 12
MAX_RUNS_PER_DAY = 4
MAX_DAILY_SPEND_USD = 1.00
MIN_INTERVAL_MINUTES = 360


@dataclass(frozen=True)
class DiscoveryCampaign:
    campaign_id: str
    name: str
    categories: tuple[str, ...]
    interval_minutes: int = 1440
    max_queries: int = 4
    max_candidates: int = 8
    max_daily_runs: int = 1
    daily_budget_usd: float = 0.25
    enabled: bool = False


def validate_campaign(payload: dict) -> DiscoveryCampaign:
    allowed = {"campaign_id", "name", "categories", "interval_minutes", "max_queries",
               "max_candidates", "max_daily_runs", "daily_budget_usd", "enabled"}
    if not isinstance(payload, dict) or set(payload) - allowed:
        raise ValueError("Invalid campaign fields")
    campaign_id, name = payload.get("campaign_id"), payload.get("name")
    categories = payload.get("categories")
    if not isinstance(campaign_id, str) or not 3 <= len(campaign_id) <= 80:
        raise ValueError("Invalid campaign ID")
    if not isinstance(name, str) or not 3 <= len(name) <= 120:
        raise ValueError("Invalid campaign name")
    if not isinstance(categories, list) or not 1 <= len(categories) <= 5:
        raise ValueError("One to five discovery categories are required")
    if any(not isinstance(value, str) or not value for value in categories):
        raise ValueError("Invalid campaign category")
    interval = payload.get("interval_minutes", 1440)
    queries = payload.get("max_queries", 4)
    candidates = payload.get("max_candidates", 8)
    runs = payload.get("max_daily_runs", 1)
    budget = payload.get("daily_budget_usd", 0.25)
    enabled = payload.get("enabled", False)
    if type(interval) is not int or not MIN_INTERVAL_MINUTES <= interval <= 10080:
        raise ValueError("Campaign interval must be between 6 hours and 7 days")
    if type(queries) is not int or not 1 <= queries <= MAX_QUERIES_PER_RUN:
        raise ValueError("Query budget exceeded")
    if type(candidates) is not int or not 1 <= candidates <= MAX_CANDIDATES_PER_RUN:
        raise ValueError("Candidate budget exceeded")
    if type(runs) is not int or not 1 <= runs <= MAX_RUNS_PER_DAY:
        raise ValueError("Daily run budget exceeded")
    if not isinstance(budget, (int, float)) or isinstance(budget, bool) or not 0 <= budget <= MAX_DAILY_SPEND_USD:
        raise ValueError("Daily spend budget exceeded")
    if type(enabled) is not bool:
        raise ValueError("enabled must be boolean")
    return DiscoveryCampaign(campaign_id, name, tuple(sorted(set(categories))), interval,
                             queries, candidates, runs, float(budget), enabled)


def campaign_due(*, campaign: DiscoveryCampaign, last_run_at: str | None,
                 runs_today: int, spend_today_usd: float,
                 now: datetime | None = None) -> tuple[bool, str]:
    """Return due status and reason; disabled campaigns can never run."""
    if not campaign.enabled:
        return False, "disabled"
    if runs_today >= campaign.max_daily_runs:
        return False, "daily_run_limit"
    if spend_today_usd >= campaign.daily_budget_usd:
        return False, "daily_budget_exhausted"
    if last_run_at:
        try:
            last = datetime.fromisoformat(last_run_at.replace("Z", "+00:00"))
        except ValueError:
            return False, "invalid_last_run"
        if last.tzinfo is None:
            return False, "invalid_last_run"
        current = now or datetime.now(timezone.utc)
        if (current - last).total_seconds() < campaign.interval_minutes * 60:
            return False, "interval_not_elapsed"
    return True, "due"


def campaign_run_limits(campaign: DiscoveryCampaign) -> dict[str, Any]:
    return {"max_queries": campaign.max_queries, "max_candidates": campaign.max_candidates,
            "max_daily_runs": campaign.max_daily_runs, "daily_budget_usd": campaign.daily_budget_usd,
            "enabled": campaign.enabled}
