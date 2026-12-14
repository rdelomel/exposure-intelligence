# Exposure Intelligence — continuous intelligence architecture

**Status:** Architecture baseline; collection lanes remain disabled until their source permissions and runtime controls are approved.

## Decision

Use a hybrid model with two independently governed collection lanes feeding one canonical evidence pipeline:

1. **Licensed intelligence lane:** provider APIs and licensed feeds. Initial commercial candidate: FireIntel XTI, subject to written confirmation of persistent indexing, matching against verified user-submitted identifiers, derived-data retention, and customer-facing display rights. No provider is approved by this architecture decision.
2. **Controlled research lane:** an isolated Cloudflare Container for our own test onion service and other explicitly authorised research sources. No unrestricted marketplace crawling, credential-dump harvesting, access-control bypass, CAPTCHA bypass, authentication reuse, or anti-bot evasion.

Both lanes produce the same canonical, minimised evidence envelope. The user-facing API searches the repository; it does not initiate a provider or Tor query for each user lookup.

## Cloudflare-native deployment shape

- Existing Python Worker: public application API, source registry, permissions, scheduling trigger, queue producer, ingestion validation and user lookup.
- Cloudflare Queues: durable asynchronous work dispatch. Separate collection and evidence-processing queues; configure retries and dead-letter queues.
- Durable Objects: per-source coordinator state, lease/lock, schedule cursor, rate-limit state, checkpoint and container lifecycle coordination.
- Cloudflare Containers: isolated collector runtime(s). Keep provider and Tor research roles in separate images or separately constrained deployments, with distinct secrets and egress policies.
- D1: structured metadata, identifier HMAC index, evidence events, data points, source provenance and audit.
- R2: not in initial scope. Consider only for an approved, encrypted evidence artefact use case with explicit retention and access controls.

### Important compatibility and deployment caveat

The current application is a Python Worker configured by root `wrangler.jsonc`. Cloudflare documents Containers as Durable-Object-backed and demonstrates their Worker entrypoint/configuration using the Container API. Before adding Container bindings to the existing Python Worker, validate the supported Python/JavaScript interop and deployment path. Do not assume that a Python Worker can directly export the JavaScript Container class shown in the examples.

Cloudflare's Container deployment documentation also describes building/pushing container images as part of deployment. The project owner does not have a local Docker environment, so the first Container deployment must be proven through a supported remote/Workers Builds workflow before it becomes a required deployment step. Until then, keep Container configuration out of the live Worker deployment.

Official references:
- https://developers.cloudflare.com/containers/
- https://developers.cloudflare.com/containers/configuration/wrangler/
- https://developers.cloudflare.com/containers/configuration/workers-connections/
- https://developers.cloudflare.com/workers/languages/python/
- https://developers.cloudflare.com/queues/
- https://developers.cloudflare.com/durable-objects/

## Collection workflow

1. Cron Trigger asks the source scheduler for due work.
2. Scheduler checks source approval, permission scope, review expiry, source budget and pause state.
3. Durable Object acquires a per-source lease and reads the source checkpoint.
4. Scheduler publishes a minimal collection job to the relevant Queue.
5. Collector Container consumes bounded work and uses only the source's approved access method.
6. Collector emits a canonical evidence envelope; raw response bodies and exposed values are discarded in memory.
7. Evidence processor rechecks source permission and schema, normalises categories, calculates keyed identifier fingerprints, deduplicates, and writes metadata to D1.
8. Checkpoint and run telemetry are updated; failures are retried within limits or dead-lettered.
9. Source health and spend telemetry are updated. Permission expiry or withdrawal pauses the source and quarantines affected evidence for review.

Queues are at-least-once delivery: processing must be idempotent. Do not assume ordered delivery.

## Lane A — licensed intelligence

The adapter contract is provider-neutral. A source may provide API search, a licensed feed, scheduled exports, or a scoped collection service. The adapter must not be allowed to decide its own approval state.

Initial candidate: FireIntel XTI. Its published XTI offering advertises scoped primary-source collection and a white-label API from US$399/month with a three-month minimum. Lower-cost self-service tiers are not assumed to grant database-ingestion or redistribution rights. Obtain written answers before activation.

Webz.io is not approved as the continuous source: its Cyber Addendum requires a legal-entity account and verified domains for Cyber API queries, and its restrictions need to be assessed against our consumer-facing use case. Keep the existing Webz diagnostic isolated and disabled from scheduled collection.

HIBP is not the repository backbone: its current terms prohibit building a substantially similar breach database/search service, notwithstanding its paid-service allowance for certain own-customer lookups. XposedOrNot also requires explicit written authorisation for redistribution/resale. Neither is enabled as a feed.

## Lane B — controlled Tor research

- Start only with an onion service we operate and synthetic fixtures.
- Maintain an explicit host allowlist and written source authorisation.
- Enforce depth, page, byte, concurrency, request-rate and runtime budgets.
- Respect source instructions and stop on access restrictions, authentication requirements, CAPTCHAs or anti-automation controls.
- Do not collect raw credentials, cookies, tokens, card numbers, identity-document values or complete leaked datasets.
- Extract only approved metadata and data-category indicators.
- Keep this lane isolated from user-facing credentials and provider secrets.
- Provide a global stop switch and per-source pause/revocation.

## Evidence and lookup principles

- Store keyed HMAC-SHA-256 identifier fingerprints for deterministic matching. Do not use plain SHA-256 for email addresses.
- Reversible encryption of identifiers is not required for matching. Add AES-256-GCM ciphertext only if a separately approved operational requirement exists.
- Keep encryption and HMAC keys separate, versioned, and outside D1.
- Never persist raw passwords, session cookies, auth tokens, payment-card values, complete source records or raw crawled pages.
- A source-reported category is not proof that a usable secret was present. Store the evidence basis and confidence.
- `true` means positively indicated by evidence; `false` means the source explicitly and reliably attested absence for the relevant record; `unknown` means not assessed or insufficient evidence. Missing data defaults to unknown.
- A match on an email does not prove that other usernames, phone numbers or identities belong to the same person.
- Distinguish breach date, source publication date, discovery/crawl date and ingestion date.
- “No match” means no evidence found in the indexed, approved sources—not proof that the identifier was never exposed.

## Retention

Source evidence retention and free-user report retention are separate controls. The four-hour free report TTL does not define the underlying intelligence retention. Every source needs a documented evidence class, lawful/contractual basis, retention period, deletion method and review date. On source withdrawal, stop collection immediately and quarantine affected evidence pending deletion/retention review.

## Delivery sequence

1. Repository schema and canonical evidence validator.
2. Synthetic ingestion and lookup tests.
3. Queue-based collection and processing contracts.
4. Durable Object source coordinator.
5. Container compatibility and remote build/deploy proof.
6. FireIntel licensing enquiry and, if approved, first provider adapter.
7. Controlled Tor research Container against our own onion fixture. The transport implementation lives in `apps/cloudflare/src/tor_socks_transport.py` and uses the optional `tor-research` dependency group. It requires a private SOCKS5 Tor sidecar named `tor` on the collector's isolated network; it does not use the NAS Tor container's disabled SOCKS listener.
8. User-facing repository-backed report.
9. Operational hardening, deletion verification, spend controls and incident response.
