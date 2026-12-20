# Source discovery, collection and reconciliation

## Objective

Continuously increase source diversity and reconcile observations from independent sources while preserving provenance, permissions, costs and privacy. The platform has four separate planes:

1. **Discovery** — find candidate publishers, channels, feeds and API providers.
2. **Governance** — verify identity, terms, permission basis, privacy, retention, attribution and commercial rights. Human approval is mandatory.
3. **Collection** — bounded adapters for approved sources only.
4. **Intelligence** — normalise observations, reconcile duplicates and conflicts, and expose evidence-backed findings.

AI output is untrusted triage metadata. It cannot approve sources, set permission status, enable an adapter, change the Tor kill switch or declare an incident verified.

## Implemented in this milestone

### 1. Reconciliation foundation

- `apps/cloudflare/src/exposure_reconciliation.py` provides deterministic, explainable matching of normalised claims.
- Shared organisation domain is required for an association.
- Pair scoring uses domain (45), organisation name (20), incident date (15), claimed actor (10) and data-category overlap (10).
- Date, actor, organisation and category conflicts are retained.
- Repeated observations from one source do not count as independent corroboration. Reviewed publisher-independence groups also collapse syndication/shared-ownership sources into one corroborating publisher; unreviewed sources fall back to their individual source IDs.
- Original observations and source IDs remain attached to every cluster.
- `POST /internal/v1/exposure-claims/reconcile?domain=...` exposes reconciliation for persisted claims, protected by the claim-ingestion token.
- A cluster means likely related claims, not a verified incident.

### 2. Open-web discovery and recurring campaigns

The existing OpenRouter web-search discovery flow is the initial discovery engine. It searches public web sources and then separately assesses structured candidate metadata. It is not a general-purpose recursive web spider.

- Recurring campaigns are stored in D1 and run from the existing five-minute Worker scheduled trigger.
- Campaigns are disabled by default and require both an explicit campaign enablement and `EI_SOURCE_DISCOVERY_SCHEDULE_ENABLED=true`.
- Each campaign has a minimum six-hour interval, query-call limit, candidate limit, daily run limit and daily token budget.
- The scheduled runner processes at most two campaigns per tick.
- Candidates remain unapproved and are not polled or activated.
- Existing candidate URL deduplication is retained.
- No search result snippets or page bodies are persisted.

### 3. Telegram public-source discovery contract

`telegram_public_discovery.py` accepts only public `t.me/<channel>/<post>` permalinks and channel metadata from an official API or contracted provider. It rejects private visibility and message-body/attachment fields. It is a provider-neutral boundary, not a connected Telegram client; no Telegram credentials or account sessions have been added.

### 4. Onion-source reference lane

`onion_reference_discovery.py` accepts an externally referenced onion hostname and a public HTTPS referring page. It stores no path, query or page body and never makes a Tor request. The global Tor research kill switch remains engaged. No live onion source is visited or polled.

### 5. Partner API catalogue

`source_ecosystem.py` includes candidate catalogue entries for LeakCheck Public API and DeHashed Search API. Both remain disconnected. LeakCheck's public API entry records attribution and terms review requirements; DeHashed remains subject to commercial-rights confirmation. No credentials, lookups or provider requests have been made. Only customer-authorised, purpose-limited queries should be considered for future adapters.

### 6. Source adapter and governance contracts

- Candidate canonicalisation removes query strings and fragments and rejects non-public destinations.
- Candidate deduplication merges evidence references without treating mirrors as independent publishers.
- `source_registry_governance.py` checks approved status, enabled state, purpose, permission basis, terms URL and review currency at runtime.
- The existing claim-ingestion API continues to enforce the approved source registry before accepting claims.

### 7. AI-assisted reconciliation proposals

`ai_reconciliation.py` builds a bounded prompt from normalised metadata only and validates structured proposals. Allowed outcomes are suggestions to merge, separate, flag a conflict or request more evidence. Every result is marked `awaiting_analyst_review`; it does not modify claims or establish truth.

## Discovery channels and boundaries

| Channel | Current implementation | Collection boundary |
|---|---|---|
| Open web | OpenRouter public web search; scheduled campaigns are opt-in | Public source discovery; no unrestricted recursive crawl |
| Public Telegram | Provider-neutral public permalink validator | No private groups, message bodies, member lists, credentials or attachments |
| Onion references | External-reference metadata intake only | No Tor requests; global kill switch remains engaged |
| Partner APIs | LeakCheck and DeHashed candidate catalogue | Not connected; legal, commercial and privacy review required |
| Researcher submissions | Existing analyst review processes | Review queue; no implicit trust |

Do not implement anti-bot evasion, account rotation, fake identities, private-channel access, CAPTCHA bypass, credential harvesting, raw stealer-log ingestion, purchases of stolen data, or downloads of dumps and archives. A public URL or search result is not permission.

## Remaining integration prerequisites

1. Select and configure a Telegram official/contracted provider; review its API terms and credentials before connecting it.
2. Confirm provider terms, commercial rights, attribution, data location, retention and customer-authorised lookup semantics before connecting LeakCheck or DeHashed.
3. Keep onion network access disabled until separately authorised and reviewed; external references alone do not authorise a visit.
4. Add production rate limits, spend accounting and operational alerting after selecting exact provider pricing.
5. Add entity-alias and syndication datasets from analyst-reviewed evidence; never infer source independence from different URLs alone.

## Operational acceptance gates

Before any source is polled:
1. Exact source identity and endpoint are verified.
2. Current terms, API conditions, permission basis and commercial rights are reviewed.
3. Privacy, jurisdiction, retention, deletion and attribution are documented.
4. Adapter emits only approved metadata fields.
5. Per-source budgets, rate limits, circuit breakers and kill switches are tested.
6. Synthetic fixtures cover duplicates, reposts, conflicts, false claims, malicious input and withdrawn claims.
7. Source registry approval and current review date are checked at runtime.

No campaign is enabled by default. No source is automatically promoted. No new API secret, partner connection, Telegram session or live onion collection is enabled by this milestone.
