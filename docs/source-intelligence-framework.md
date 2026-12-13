# Source intelligence framework

## Purpose

The source registry is the control plane for any intelligence source that may be queried by an investigation. An adapter is not permitted to execute merely because code exists for it. It must also be registered, enabled and eligible under its source-specific permission and review metadata.

The current implementation is intentionally limited to one bundled synthetic adapter. No live breach, dark-web, public, commercial or community source is connected.

## Source lifecycle

1. **Discovered** — source is identified, but no collection is performed.
2. **Pending review** — terms, permission basis, data provenance, privacy impact, retention and display rights are assessed.
3. **Approved** — a documented permission basis and terms URL are recorded, with a reviewer and review-due date.
4. **Enabled** — the source can be queried only while approval remains current and the requested identifier type and purpose are permitted.
5. **Suspended / rejected** — the adapter is not eligible to run. Findings already collected remain governed by their original retention and remediation policy.

A source review must be repeated when terms, ownership, collection methods, data location, permitted use or retention conditions change. Expired review dates fail closed.

## Registry fields

The D1 `source_registry` table records:

- Stable source ID, display name, source type and operator.
- Description and permission status.
- Enabled state.
- Supported identifier kinds and permitted purposes.
- Collection method and permission basis.
- Terms and source URLs.
- Geographic scope and declared data location.
- Retention policy and attribution template.
- Last-reviewed and review-due timestamps.

The `source_review_events` table preserves source governance decisions. It is not a substitute for retaining the actual legal assessment and source contract in the organisation's controlled records.

## Adapter contract and execution gate

Adapters implement the `SourceAdapter` protocol and return only minimal, permitted match evidence. They must not return passwords, session cookies, access tokens, full stolen records or unrelated personal information.

Before each adapter is called, the Worker checks the matching registry record:

- Registry row exists and is enabled.
- Adapter source ID and source type match the registry.
- Requested identifier kind is supported.
- `investigation_matching` is a permitted purpose.
- Synthetic adapters must be marked `synthetic_only`.
- External adapters must be `approved`, have a permission basis and terms URL, and have a review date that has not expired.

Unknown, disabled, unreviewed, mismatched or stale sources are skipped. There is no fallback that treats public accessibility as permission.

## Provenance in findings

The registry is authoritative for source ID, display name and source type. Each finding also retains a source-specific reference, discovery timestamp and (where available) breach date. Match confidence, risk severity and identity relationship confidence remain separate measures.

The source catalogue endpoint `GET /v1/sources` requires an application session. It exposes source governance metadata, adapter connectivity and current eligibility, not source credentials or raw source content.

## Current synthetic source

The only enabled source is `synthetic-fixtures`. It contains fictional test records for `alice@example.test` and `alice-demo`. It is permitted only for development testing, quality assurance and the controlled investigation-matching path. Its references are fixture IDs, not real breach records.

## Adding a real source

Do not add a real source until all of the following are documented and reviewed:

- Permission to access, collect, process, match, retain and display the data.
- Contractual terms, licence, robots/API conditions and rate limits where relevant.
- Privacy impact, sensitive-data handling, source and subject jurisdiction, and cross-border transfers.
- Exact fields collected, minimisation/transformation, retention and deletion.
- Provenance quality, date semantics, false-positive handling and confidence methodology.
- Attribution requirements, user-facing wording and correction/takedown process.
- Security controls, access boundaries, incident response and source failure behaviour.

Only after approval should a source-specific adapter and registry entry be introduced. Keep source-specific secrets in Worker secrets, never D1 or source metadata. Begin with a small permitted integration; do not bulk ingest or mirror a dataset.
