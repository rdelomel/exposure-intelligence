# Dark-web source implementation notes — December 2026

## 1. Source health telemetry (implemented)

Migration: `0022_exposure_source_health.sql`

Tables:
- `exposure_source_health`: latest health snapshot per source.
- `exposure_source_poll_runs`: bounded operational history.

The authenticated internal API accepts only source ID, a controlled poll outcome, HTTP status, latency, item count, parse-failure count, a SHA-256 ETag fingerprint and a bounded Last-Modified value. It rejects response bodies, arbitrary error text, downloaded content and unknown fields.

Routes:
- `POST /internal/v1/source-health`
- `GET /internal/v1/source-health`
- Optional exact `source_id` filter; list limit 1–100.

The separate `EI_SOURCE_HEALTH_TOKEN` must be at least 32 characters. The source must be enabled, approved, have a documented permission basis and terms URL, include `exposure_claim_monitoring` in permitted purposes and have a current review date. Disabled or unapproved sources cannot submit health telemetry.

Health states are `healthy`, `degraded`, `stale`, `disabled` and `review_required`. Poll failures do not alter source approval. Health telemetry is operational evidence, not permission to collect.

## 2. RansomLook: first public DLS aggregator candidate

Official references:
- About / source and licence statement: https://www.ransomlook.io/about
- API documentation: https://www.ransomlook.io/doc/
- Recent posts endpoint documented by the project: `https://www.ransomlook.io/api/posts?days=7`

The project's About page describes blog monitoring and victim extraction, says its data reflects public claims that are not independently verified, and states that website content, API responses and datasets are available under CC BY 4.0, including commercial reuse with attribution. The codebase itself is AGPL-3.0; the data licence and software licence are distinct.

The API documentation demonstrates a no-key recent-post request and the fields `group_name`, `post_title` and `discovered`. Full database export is a separate API-key operation and is not part of the initial integration.

### Adapter status

Implemented offline adapter: `adapt_ransomlook_post`.

It:
- accepts only the three documented post fields;
- treats `post_title` as a publisher-supplied victim label, not a verified organisation identity;
- preserves `group_name` as the publisher-claimed actor;
- generates an opaque SHA-256 observation reference;
- requires an analyst-reviewed domain list before creating a customer-correlatable claim;
- never derives domains from victim labels;
- ignores and rejects all extra fields.

This is a parser/mapping implementation, not a live poller. No API requests have been made by the application and RansomLook is not registered or approved in D1.

### Proposed pilot controls (not activated)

- One request per hourly run at most; the API documentation does not publish a numeric rate limit, so begin conservatively.
- Request only the documented recent-post endpoint with a seven-day window.
- Cap response size and item count in the transport before JSON parsing.
- Parse only the documented fields; reject unexpected types and oversized values.
- Deduplicate by the adapter's opaque reference.
- Attribute every customer-facing claim to RansomLook and link to the publisher.
- Retain claim metadata only; never retrieve screenshots, attachments, leak samples, victim files or attacker-site content.
- Do not infer that a listing is a confirmed breach.
- Obtain a reviewer decision and source registry approval before enabling any poller.

## 3. Ransomware.live: do not use as a commercial feed without written permission

Independent current reporting describes its terms as allowing free non-commercial use with attribution while requiring prior written permission for commercial use, and prohibiting raw-data/API redistribution. A third-party source registry also records commercial-use restrictions. Exposure Intelligence is intended to become a service, so do not ingest its feed or API into a commercial product unless the operator gives written permission covering this use.

References:
- https://mamoruhacker.com/en/blog/ransomware-leak-site-monitoring/
- https://ransomscope.com/terms

This is a candidate for a later permission request, not an approved free source.

## 4. Telegram: public visibility is not a blanket collection permission

The Telegram Bot Developer Terms expressly prohibit using a bot to scrape public group/channel contents to create large datasets, machine-learning models or AI products. This is directly relevant to a platform that would aggregate threat claims.

Reference:
- https://telegram.org/tos/bot-developers

Consequently:
- Do not build a general Telegram channel scraper using the Bot API.
- Do not assume MTProto access makes bulk collection permissible.
- Do not join private groups, use invite links to bypass access restrictions, or collect member lists, credentials, logs or media.
- Prefer a licensed CTI provider with explicit downstream commercial rights, a documented partnership/API agreement, or user-submitted post references reviewed under a clear policy.
- Keep the existing public Telegram adapter as a metadata mapping function only; it is not a channel poller and does not confer permission to collect channel contents.

## 5. Licensed aggregate stealer-exposure feeds

No provider is approved yet. The procurement/qualification requirement is a written licence that expressly permits:
- commercial use in a customer-facing exposure monitoring service;
- domain or organisation matching;
- storage of derived metadata and retention period;
- customer alerting and disclosure;
- onward display of derived findings and attribution conditions;
- deletion/correction handling and breach notification;
- confirmation that raw credentials, cookies, tokens and stealer logs are not required to be ingested or retained.

A free demo, API key or marketing page is not a licence. Do not acquire or test credentials, buy stolen data, or ingest raw stealer logs.

## 6. Current activation state

- RansomLook adapter: implemented and unit-tested offline.
- RansomLook live source: not registered, not approved, not enabled, no live polling.
- Telegram: metadata adapter only; no channel collection.
- Ransomware.live: commercial-use permission not established; do not ingest.
- Licensed stealer aggregate feed: provider not selected or approved.
- Source health API: implemented; requires a separately configured secret and an approved source.
- Global Tor research kill switch: remains engaged.
- No source approval, D1 migration application, deployment or external collection was performed as part of this work.
