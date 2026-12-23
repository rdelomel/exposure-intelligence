"""Opt-in recurring public-web source discovery campaigns.

A campaign creates reviewable source candidates only. It cannot approve, poll or activate sources.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from workers import env as worker_env

from source_discovery_api import (
    CATEGORIES, TOKEN_NAME, _auth, _now, _openrouter_discover, _validate_candidate,
)

router = APIRouter(prefix="/internal/v1/source-discovery")


class CampaignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    campaign_id: str = Field(min_length=3, max_length=80, pattern=r"^[a-z0-9][a-z0-9._-]+$")
    campaign: str = Field(min_length=3, max_length=120)
    categories: list[str] = Field(min_length=1, max_length=5)
    enabled: bool = False
    interval_minutes: int = Field(default=1440, ge=360, le=10080)
    max_queries: int = Field(default=2, ge=1, le=8)
    max_candidates: int = Field(default=8, ge=1, le=12)
    max_daily_runs: int = Field(default=1, ge=1, le=4)
    daily_token_budget: int = Field(default=30000, ge=1000, le=100000)


@router.post("/campaigns")
async def save_campaign(payload: CampaignRequest, authorization: str | None = Header(default=None)):
    _auth(authorization)
    if any(category not in CATEGORIES for category in payload.categories):
        raise HTTPException(status_code=422, detail="Unsupported discovery category")
    now = _now()
    await worker_env.DB.prepare(
        """INSERT INTO source_discovery_campaigns
           (campaign_id,campaign,categories_json,enabled,interval_minutes,max_queries,
            max_candidates,max_daily_runs,daily_token_budget,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(campaign_id) DO UPDATE SET
             campaign=excluded.campaign,categories_json=excluded.categories_json,
             enabled=excluded.enabled,interval_minutes=excluded.interval_minutes,
             max_queries=excluded.max_queries,max_candidates=excluded.max_candidates,
             max_daily_runs=excluded.max_daily_runs,daily_token_budget=excluded.daily_token_budget,
             updated_at=excluded.updated_at"""
    ).bind(payload.campaign_id, payload.campaign, json.dumps(sorted(set(payload.categories))),
           int(payload.enabled), payload.interval_minutes, payload.max_queries,
           payload.max_candidates, payload.max_daily_runs, payload.daily_token_budget, now, now).run()
    return {"campaign_id": payload.campaign_id, "enabled": payload.enabled,
            "status": "saved", "note": "Campaign execution also requires EI_SOURCE_DISCOVERY_SCHEDULE_ENABLED=true. Candidate sources remain unapproved."}


@router.get("/campaigns")
async def list_campaigns(authorization: str | None = Header(default=None)):
    _auth(authorization)
    rows = (await worker_env.DB.prepare(
        """SELECT campaign_id,campaign,categories_json,enabled,interval_minutes,max_queries,
                  max_candidates,max_daily_runs,daily_token_budget,last_run_at,created_at,updated_at
           FROM source_discovery_campaigns ORDER BY campaign_id"""
    ).all()).results
    campaigns = []
    for row in rows:
        item = dict(row)
        item["categories"] = json.loads(item.pop("categories_json"))
        item["enabled"] = bool(item["enabled"])
        campaigns.append(item)
    return {"count": len(campaigns), "campaigns": campaigns}


async def run_due_campaigns(max_campaigns: int = 2) -> dict:
    """Run only explicitly enabled campaigns when called by an opted-in scheduled trigger."""
    if str(getattr(worker_env, "EI_SOURCE_DISCOVERY_SCHEDULE_ENABLED", "")).casefold() != "true":
        return {"status": "disabled", "campaigns_considered": 0, "runs_started": 0}
    if len(str(getattr(worker_env, TOKEN_NAME, "") or "")) < 32:
        return {"status": "not_configured", "campaigns_considered": 0, "runs_started": 0}
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()
    day = now_dt.date().isoformat()
    db = worker_env.DB
    rows = (await db.prepare(
        """SELECT * FROM source_discovery_campaigns WHERE enabled=1
           ORDER BY last_run_at ASC LIMIT ?"""
    ).bind(max(1, min(max_campaigns, 4))).all()).results
    started = 0
    outcomes = []
    for campaign in rows:
        usage = await db.prepare(
            "SELECT run_count,token_count FROM source_discovery_campaign_usage WHERE campaign_id=? AND usage_day=?"
        ).bind(campaign["campaign_id"], day).first()
        run_count = int(usage["run_count"]) if usage else 0
        token_count = int(usage["token_count"]) if usage else 0
        if run_count >= int(campaign["max_daily_runs"]):
            outcomes.append({"campaign_id": campaign["campaign_id"], "status": "daily_run_limit"})
            continue
        if token_count >= int(campaign["daily_token_budget"]):
            outcomes.append({"campaign_id": campaign["campaign_id"], "status": "daily_token_budget_exhausted"})
            continue
        if campaign["last_run_at"]:
            try:
                previous = datetime.fromisoformat(campaign["last_run_at"].replace("Z", "+00:00"))
            except (TypeError, ValueError):
                outcomes.append({"campaign_id": campaign["campaign_id"], "status": "invalid_last_run"})
                continue
            if previous.tzinfo is None or (now_dt - previous).total_seconds() < int(campaign["interval_minutes"]) * 60:
                outcomes.append({"campaign_id": campaign["campaign_id"], "status": "not_due"})
                continue
        categories = json.loads(campaign["categories_json"])
        run_id = __import__("uuid").uuid4().__str__()
        model_name = str(getattr(worker_env, "OPENROUTER_DISCOVERY_MODEL", "") or "openai/gpt-4o-mini")
        await db.prepare(
            """INSERT INTO source_discovery_runs
               (run_id,campaign,categories_json,model,status,candidate_count,created_at)
               VALUES (?,?,?,?,'failed',0,?)"""
        ).bind(run_id, campaign["campaign"], campaign["categories_json"], model_name, now).run()
        started += 1
        try:
            candidates, model, tokens = await _openrouter_discover(
                campaign["campaign"], categories, int(campaign["max_candidates"]),
                query_budget=int(campaign["max_queries"]),
            )
            accepted = 0
            for raw in candidates[:int(campaign["max_candidates"])]:
                item = _validate_candidate(raw)
                if not item:
                    continue
                candidate_id = hashlib.sha256(item["url"].rstrip("/").lower().encode()).hexdigest()
                inserted = await db.prepare(
                    """INSERT INTO source_discovery_candidates
                       (candidate_id,run_id,display_name,source_category,source_url,operator_name,
                        summary,relevance_score,credibility_score,access_risk,permission_signal,
                        evidence_json,ai_reasoning,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(source_url) DO NOTHING RETURNING candidate_id"""
                ).bind(candidate_id,run_id,item["name"],item["category"],item["url"],item["operator"],
                       item["summary"],item["relevance_score"],item["credibility_score"],
                       item["access_risk"],item["permission_signal"],json.dumps(item["evidence"]),
                       item["reasoning"],now).first()
                if inserted:
                    accepted += 1
                    if item["category"] in {"public_disclosure", "research_blog", "licensed_feed", "public_telegram", "ransomware_dls", "breach_forum", "initial_access_reporting", "stealer_aggregate", "other"}:
                        await db.prepare(
                            """INSERT INTO source_discovery_candidate_assessments
                               (candidate_id,status,created_at,updated_at)
                               VALUES (?,'queued',?,?) ON CONFLICT(candidate_id) DO NOTHING"""
                        ).bind(candidate_id, now, now).run()
            token_count += int(tokens or 0)
            await db.prepare(
                "UPDATE source_discovery_runs SET model=?,status='completed',candidate_count=? WHERE run_id=?"
            ).bind(model, accepted, run_id).run()
            await db.prepare(
                """INSERT INTO source_discovery_campaign_usage(campaign_id,usage_day,run_count,token_count)
                   VALUES (?,?,1,?) ON CONFLICT(campaign_id,usage_day) DO UPDATE SET
                   run_count=run_count+1,token_count=token_count+excluded.token_count"""
            ).bind(campaign["campaign_id"], day, int(tokens or 0)).run()
            await db.prepare("UPDATE source_discovery_campaigns SET last_run_at=?,updated_at=? WHERE campaign_id=?"
                             ).bind(now, now, campaign["campaign_id"]).run()
            outcomes.append({"campaign_id": campaign["campaign_id"], "status": "completed",
                             "run_id": run_id, "candidate_count": accepted, "tokens": int(tokens or 0)})
        except Exception as exc:
            await db.prepare(
                """UPDATE source_discovery_runs SET error_code='scheduled_run_failed',
                   error_phase=? WHERE run_id=?"""
            ).bind(type(exc).__name__[:80], run_id).run()
            await db.prepare("UPDATE source_discovery_campaigns SET last_run_at=?,updated_at=? WHERE campaign_id=?"
                             ).bind(now, now, campaign["campaign_id"]).run()
            outcomes.append({"campaign_id": campaign["campaign_id"], "status": "failed",
                             "error_type": type(exc).__name__})
    return {"status": "completed", "campaigns_considered": len(rows),
            "runs_started": started, "outcomes": outcomes}
