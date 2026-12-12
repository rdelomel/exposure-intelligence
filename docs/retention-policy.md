# Retention policy (initial design)

This document is a design baseline, not a legal determination. Final periods must be reviewed against applicable privacy, consumer, contractual and source-specific requirements.

## Free investigations

- Target expiry: **4 hours after investigation completion**.
- Expiry applies to findings and temporary evidence, not merely the visible result page.
- Delete or irreversibly anonymise associated records from the primary database and application-managed temporary storage.
- Do not include identifiers or findings in logs, analytics, queues or error reports.
- If processing fails, apply a short bounded failure-retention period and clean up safely.

## Paid monitoring

- Retain only the minimal profile and findings needed to provide the subscribed service.
- Retention is tied to an active subscription and a clearly disclosed policy.
- On cancellation, provide a defined wind-down and deletion process; do not retain indefinitely.
- Account closure and deletion requests must trigger deletion workflows across dependent stores.

## Deletion scope

Deletion design must cover:
- Primary database rows and dependent records.
- Job queues and retry/dead-letter state.
- Caches and temporary files.
- Search indexes, if introduced.
- Logs and observability platforms (which should not contain sensitive findings).
- Provider backups, noting that backup copies may persist until their documented expiry.

## Source-specific constraints

A source may impose stricter retention, display, attribution or deletion rules. Enforce those rules per adapter and never override them with the platform default.

## Operational proof

Record deletion events without retaining the sensitive data being deleted. Test expiry and deletion as automated controls, including retries and partial failures.
