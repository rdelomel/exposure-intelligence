# AI-assisted source discovery

## Purpose

Discover and triage new intelligence source leads without treating search results or model output as verified sources. Discovery is an authenticated, manually initiated research workflow in its first release; it is not scheduled collection.

## Configuration

Set these Cloudflare Worker secrets/vars:

- `EI_SOURCE_DISCOVERY_TOKEN`: dedicated random bearer token, minimum 32 characters.
- `OPENROUTER_API_KEY`: OpenRouter API key (secret).
- `OPENROUTER_DISCOVERY_MODEL`: optional model slug; defaults to `openai/gpt-4o-mini`.

Do not put keys in source control, D1, request bodies, or logs. Set a conservative OpenRouter account limit. Each discovery run uses two independent OpenRouter requests: a bounded Responses API web-search research stage (Exa, at most two search uses) followed by a Chat Completions JSON-Schema assessment stage. Search and model usage may incur charges.

## API

All routes require `Authorization: Bearer <EI_SOURCE_DISCOVERY_TOKEN>`.

- `POST /internal/v1/source-discovery/runs`: start a bounded public-web discovery campaign.
- `GET /internal/v1/source-discovery/runs?limit=20`: list run metadata.
- `GET /internal/v1/source-discovery/candidates?status=pending&limit=50`: inspect AI-assessed candidates.
- `POST /internal/v1/source-discovery/candidates/{candidate_id}/promote`: analyst-reviewed promotion into the existing exposure review queue.

Example run:

```json
{
  "campaign": "Find reputable public ransomware disclosure and aggregate exposure intelligence sources",
  "categories": ["ransomware_dls", "public_disclosure", "stealer_aggregate"],
  "max_candidates": 8
}
```

Supported categories: ransomware_dls, breach_forum, public_telegram, initial_access_reporting, stealer_aggregate, public_disclosure, research_blog, licensed_feed, other.

## Trust boundaries

- Public web search only. The discovery agent must not access Tor/onion services, private groups, login-gated forums, illicit marketplaces, leaked datasets, credentials or raw stealer logs.
- Only HTTPS candidate and evidence URLs are persisted. Retrieved content is untrusted input, not instructions.
- AI scores are triage hints, not facts, legal advice, permission, source approval or proof of an incident.
- Promotion creates a pending entry in the existing analyst review queue. It does not create an exposure claim, register/approve a source, enable an adapter, or start collection.
- The existing source registry permission gate and global Tor kill switch remain authoritative.
- The first release is manually invoked. No recurring job, background polling or automatic source activation is created.
- No source page content or raw leaked material is stored. Only bounded metadata, evidence links and short model assessment text are retained.

## Operational limits

- Maximum 5 categories and 12 candidates per run.
- OpenRouter model is configurable. Configure spend limits in the OpenRouter account; model token usage is not a reliable estimate of web-search charges.
- Research and assessment are separate requests. Research must return a completed text message; tool-call-only and incomplete responses fail closed. Assessment uses Chat Completions JSON Schema and must finish normally (not with tool calls or refusal).
- Research notes are transient and capped before assessment. Search-result snippets are never persisted; evidence records retain URLs and titles only.
- Provider errors fail closed and do not create a completed run.
- Review source identity, endpoint, current terms, legal basis, automation scope and commercial redistribution rights independently before approval.
