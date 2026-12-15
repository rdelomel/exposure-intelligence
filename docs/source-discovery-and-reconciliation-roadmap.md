# Source discovery, collection and reconciliation roadmap

## Objective

Increase source diversity continuously while maintaining provenance, licensing and collection controls. The platform has four separate planes:

1. **Discovery** — find candidate publishers, channels, feeds and API providers.
2. **Governance** — verify identity, terms, permission basis, privacy, retention, attribution and commercial rights; human approval is mandatory.
3. **Collection** — bounded adapters for approved sources only.
4. **Intelligence** — normalise observations, reconcile duplicates and conflicts, and expose evidence-backed findings.

AI output is untrusted triage metadata. It cannot approve sources, set permission status, enable an adapter, change the Tor kill switch or declare an incident verified.

## Discovery channels

| Channel | Discovery method | Collection boundary | Initial state |
|---|---|---|---|
| Open web | Search APIs / bounded public-web research; follow publisher-owned source indexes and RSS/Atom links | Public HTTPS metadata, rate-limited; no unrestricted recursive crawl | Existing manual AI discovery |
| Public Telegram | Official Telegram API or a contracted provider; identify public channels and public post references | Public channels only; no private groups, member lists, credentials, attachments or raw leaked content | Discovery-only, disabled |
| Onion services | Curated public references and reputable external research; source identity review before any access | Tor network research remains globally disabled; no live onion requests in this milestone | Disabled by kill switch |
| Partner APIs | Search provider documentation, pricing, terms, API catalogues and partner referrals | Customer-authorised, purpose-limited lookups or licensed aggregate metadata; no bulk dataset ingestion | Candidate-only |
| Community / researcher submissions | Authenticated analyst-submitted URLs and evidence | Review queue; no implicit trust | Candidate-only |

Do not implement anti-bot evasion, account rotation, fake identities, private-channel access, CAPTCHA bypass, credential harvesting, raw stealer-log ingestion, purchases of stolen data, or downloads of dumps and archives. A public URL or a search result is not permission.

## AI source discovery service

The current Cloudflare source-discovery API is a manually invoked, bounded public-web workflow using OpenRouter web search and a separate structured assessment call. It creates candidates, not approved sources. It currently does not perform a general recursive crawler, Telegram collection or onion discovery.

The intended next iterations are:
- Add scheduled, budget-capped public-web discovery campaigns using approved search APIs and source-seed expansion.
- Add a separate public Telegram discovery connector using documented API/provider access, initially recording channel identity and public post references only.
- Add a disabled onion-candidate research lane. It must not make Tor requests while the global research kill switch is engaged. Discovery from external references can be performed without visiting onion services.
- Add a partner catalogue with API capability, price tier, free quota, commercial-use terms, geography, retention, supported identifiers, data categories and contract status.
- Deduplicate candidate sources by canonical URL, operator identity and feed/API endpoint. Track source family and repost/syndication relationships.
- Apply per-run query, page, byte, request, token and spend budgets. Add stop conditions and operator-visible run history.

Candidate ranking should consider relevance, source identity confidence, independent references, freshness, access risk, data minimisation, permission signals, cost and likely incremental coverage. Cost and coverage estimates are hypotheses until validated.

## Observation reconciliation

The new `apps/cloudflare/src/exposure_reconciliation.py` module implements a deterministic first-pass reconciliation engine for normalised metadata-only claims.

- Domain overlap is mandatory to link two observations.
- Pair scoring is explainable: shared domain (45), organisation-name match (20), exact incident date (15), claimed actor match (10), and data-category overlap (10).
- Conflicting dates, actors, organisation names and data categories are retained as conflict records.
- Multiple posts from one source do not count as independent corroboration.
- Every original observation remains attached to the cluster.
- A cluster means "likely related observations", not "verified incident".

This first implementation is intentionally deterministic. AI can later assist with entity aliases and ambiguous evidence, but it must propose resolutions with reasons; it must not overwrite source claims.

## Operational acceptance gates

Before any source is polled:
1. Exact source identity and endpoint are verified.
2. Current terms, API conditions, permission basis and commercial rights are reviewed.
3. Privacy, jurisdiction, retention, deletion and attribution are documented.
4. Adapter emits only approved metadata fields.
5. Per-source budgets, rate limits, circuit breakers and kill switches are tested.
6. Synthetic fixtures cover duplicates, reposts, conflicts, false claims, malicious input and withdrawn claims.
7. Source registry approval and current review date are checked at runtime.

No migration, D1 persistence, automatic candidate promotion, new API secret, scheduled job or live collection is enabled by this milestone.
