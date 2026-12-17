# Customer incident progress and re-check history

## Purpose

Give customers an account-private history of what the approved public incident-claim view showed at each explicit re-check. This is a history of Exposure Intelligence's available evidence, not proof that a person's record was included.

## Behaviour

- `POST /v1/exposure-reports/recheck` explicitly captures a snapshot after the existing five-minute email/phone step-up check and same-origin validation.
- Re-check evaluates claims already present in the application. It does not start a crawler, poll a source, or enable a source.
- The first snapshot is a baseline. Later snapshots label reports as `new`, `changed`, or `continuing`.
- A report present in the prior snapshot but absent from the current view is labelled `not_currently_observed`. This is deliberately not called resolved or withdrawn: absence from the current approved view does not establish incident resolution.
- `GET /v1/exposure-reports/history` returns up to 30 snapshots and a chronological trend.
- Re-checks are limited to 10 per account per rolling 24-hour window.
- Snapshots expire after 90 days. Account deletion cascades to snapshots.

## Data minimisation

Snapshots store only report identifiers, customer-declared service name/domain, organisation label, claimed incident date, broad data categories, evidence tier, confidence band, source count, corroboration label, and last-observed timestamp. They do not store source references/URLs, article text, message bodies, attachments, raw breach records, credentials, or individual-level match claims.

Snapshot rows are immutable after insertion. Expired snapshots are removed by the existing scheduled retention sweep.

## Trend semantics

Counts describe the current snapshot and its comparison with the immediately preceding snapshot. Confidence and corroboration counts are descriptive; they are not proof of individual inclusion. The trend is based on explicit customer re-checks, not a continuous or real-time monitoring guarantee.

## Privacy and safety

Both endpoints reuse the existing account session and five-minute step-up gate. All reads and writes are account-scoped. Re-check creation is same-origin protected and audited. A customer cannot request another account's snapshot history.
