# Retention policy (initial design)

This document is a design baseline, not a legal determination. Final periods must be reviewed against applicable privacy, consumer, contractual and source-specific requirements.

## Development investigations and identity profiles

- Target expiry: **4 hours after investigation completion**. Identity profiles currently use the same four-hour ephemeral period.
- Expiry applies to findings and temporary evidence, not merely the visible result page.
- Retrieval checks expiry; the scheduled cleanup trigger physically deletes expired findings and dependent identifier/profile records.
- Physical cleanup can lag expiry by the cleanup interval (currently five minutes) and platform backup/log retention is separate.
- If processing fails, apply a short bounded failure-retention period and clean up safely.
- Current development data is synthetic only.

## Accounts and authentication

- Sessions expire after 30 minutes of inactivity, with an eight-hour absolute lifetime, and can be revoked server-side.
- Login and ownership challenges are single-use and expire after ten minutes.
- Rate-limit buckets are retained only for their one-hour window.
- Application audit events have a 30-day retention period and are then deleted by the scheduled cleanup.

## Future paid monitoring

- Paid/persistent profiles are not implemented.
- Retain only the minimum profile and findings needed to provide the subscribed service.
- Retention must be tied to an active subscription and a clearly disclosed policy.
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

Record deletion events without retaining the sensitive data being deleted. Test expiry and deletion as automated controls, including retries and partial failures. Do not describe four-hour application TTL as a guarantee that every Cloudflare backup, trace or platform log copy is erased within four hours.
