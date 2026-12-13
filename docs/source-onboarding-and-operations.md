# Source onboarding and operations

This document describes the six-step source intelligence operating model. The current release implements the registry, candidate/assessment records, adapter execution gate, ingestion telemetry, deterministic evidence-completeness checks, retention-policy records and source operations endpoints. It does not connect a live external source.

## 1. Source discovery

Discovery is metadata-only. Record a candidate in `source_candidates` with its operator, official URL, discovery method, notes, proposed identifier types and proposed purposes. Do not fetch, scrape, bulk download or test personal records during discovery.

Candidate states are `discovered`, `pending_review`, `approved`, `rejected` and `deferred`. A candidate is not a source registry entry and cannot be queried by investigations.

The current API exposes the candidate queue through authenticated `GET /v1/source-candidates`. Candidate creation and approval remain controlled operational changes; there is intentionally no self-service endpoint that lets an ordinary account approve a source.

## 2. Permission and legal assessment

Each candidate assessment is recorded in `source_assessments`. The checklist separately records permission to access, collect, process, retain and display; review of terms, privacy, provenance, retention, security and jurisdiction; the reviewer; decision; permission basis; terms URL; retention policy; display conditions; and review dates.

A source must not be enabled until the permission basis and terms have been reviewed and the relevant permissions are evidenced. A public URL or publicly reachable dataset is not, on its own, permission to reuse personal data. Legal review must consider Australian privacy obligations and any relevant overseas law, contracts, copyright/database rights, confidentiality, source terms and cross-border handling. This engineering workflow records decisions; it does not make the legal decision.

## 3. Adapter implementation contract

Each adapter has a stable source ID and source type and implements `search(kind, identifier_fingerprint, secret)`. It receives a keyed fingerprint, not the raw identifier. It must return a small allow-listed evidence object: exposure type, short summary, confidence, severity, source-specific reference, optional breach date and remediation steps.

The Worker validates each result before persistence. It rejects malformed values, out-of-range confidence, invalid severity, overlong summaries/references, excessive remediation lists and obvious credential-bearing fields. Adapters must never return passwords, hashes, cookies, tokens, full records or unrelated personal data. Source credentials belong in Worker secrets, never D1.

An adapter is still inert unless its registry row is enabled and eligible. External sources additionally require approved permission status, permission basis, terms URL and an in-date review.

## 4. Controlled ingestion and matching

The current path is synchronous and user-triggered. For each eligible adapter/identifier pair, the Worker records an ingestion run, invokes the adapter, validates returned evidence, stores only accepted minimal matches, and records duration, counts and health status. Adapter failures are isolated: they mark that source run unavailable without discarding results from other sources or failing the entire investigation.

The current adapter is a local synthetic fixture. It is not a live feed and no external ingestion occurs. Before adding a remote adapter, introduce explicit timeout, bounded response size, provider rate limiting, retry/backoff, circuit breaker and per-source budget. Do not bulk mirror source datasets.

## 5. Provenance and evidence quality

The registry is authoritative for source ID, name and type. Findings retain the source-specific reference and discovery timestamp; breach date remains a separate optional field. Match confidence, risk severity and identity relationship confidence remain separate.

The first quality indicators are deterministic completeness checks:
- Evidence completeness: presence of exposure type, summary, confidence and severity.
- Provenance completeness: presence of a source-specific reference.
- Date quality: whether a breach date is present.
- Confidence calibration: explicitly uncalibrated for external sources until evaluated against labelled ground truth.

These are metadata-quality indicators, not proof of authenticity, correctness or statistical accuracy. Synthetic confidence is marked `fixture_only`.

## 6. Health and retention operations

Each ingestion records a `source_ingestion_runs` row. `source_health_events` records healthy, degraded, unavailable or disabled states without recording personal identifiers or raw response bodies. `source_evidence_quality` stores the quality assessment for accepted matches. `source_retention_policies` records evidence class, retention duration, deletion method and policy basis.

Authenticated `GET /v1/sources/operations` returns the latest run/health status and aggregate completeness indicators. The current retention policy for free investigations remains four hours. Source-level policy must never extend that product-level limit; the most restrictive applicable retention requirement wins. The policy table is a record of intended rules; enforcement must be wired into each evidence persistence and expiry path before any source-specific longer or shorter retention is relied upon.

## Operational endpoints

- `GET /v1/source-candidates` — metadata-only discovery queue.
- `GET /v1/sources` — registry and eligibility.
- `GET /v1/sources/operations` — run, health and quality overview.

All require an authenticated application session. There are no public source-management or source-approval routes.

## Before enabling the first external source

1. Complete and retain a signed-off assessment.
2. Verify access and reuse rights for the exact fields and purposes.
3. Confirm provider geography, subprocessors and cross-border disclosure.
4. Define per-source minimisation, TTL, deletion and user display rules.
5. Establish provenance and false-positive correction/takedown handling.
6. Test with synthetic fixtures and a provider sandbox, not real people's identifiers.
7. Add timeouts, limits, retries, circuit breaking and alerting.
8. Obtain security and privacy review before production enablement.
