# Delivery plan and implementation status

## Completed on main

### A — Security and identity hardening

- Passwordless login challenges are single-use, time-limited and stored as keyed digests.
- Sessions use random tokens stored as HMAC digests, secure cookies, idle/absolute expiry and server-side revocation.
- Profiles and investigations are scoped to the authenticated account; related child-resource mutations verify ownership and return 404 for foreign objects.
- Every state-changing browser route requires an exact same-origin request. SameSite cookies remain defence in depth.
- D1 fixed-window rate limits use a single conditional UPSERT with `RETURNING`, avoiding read/update/read races.
- Relationship creation is audited. Users can withdraw their own relationships; withdrawals remove associated decision-history rows.
- The development code response is gated by both development environment and explicit opt-in. Unknown providers fail closed.

### B — Identity evidence model

- Identifier ownership and person-level identity assurance are distinct.
- Email/phone challenge success proves control of that channel at that time; it does not prove common-person identity.
- Username and name values are not ownership proof.
- Submitting identifiers together creates a user-asserted grouping only.
- A relationship remains `user_asserted` until a future evidence-review process has attributable evidence and an approved decision policy. No automatic promotion occurs.
- Relationship withdrawal is supported and audited.
- Migration `0009` reclassifies legacy `same_person` links that were automatically marked verified from channel-control checks alone.

### C — Production foundations

- Observability sampling has been reduced and automatic invocation logs disabled. Application log messages must remain content-free.
- Smart Placement is documented as a performance optimisation, not a data-residency guarantee.
- Deployment, retention, security and data-classification documentation is aligned with the current implementation.
- Production readiness is tracked separately in [production-readiness.md](production-readiness.md).

## Still required before real users or real intelligence sources

1. Create a separate production Worker and D1 database. Do not point production at the current development database.
2. Confirm the actual D1 database location/jurisdiction in Cloudflare. Smart Placement does not establish Australian data residency.
3. Configure production variables and secrets; remove development verification-code exposure. The current Wrangler configuration remains explicitly development-only.
4. Integrate a real email/SMS provider only after provider-region, privacy and contractual review.
5. Complete a privacy impact assessment, data-flow inventory, threat model, legal/source-permission review and independent penetration test.
6. Define reviewed relationship-evidence standards, challenge/appeal handling and human adjudication before any relationship is presented as verified.
7. Design persistent monitoring and paid retention only after consent, cancellation, deletion and subscription requirements are specified.
8. Keep real breach sources, ads, billing and monitoring out of the current MVP.

## Engineering constraints

- The current matcher is synchronous and synthetic-only. Long-running parsing or large-scale matching belongs in a separately operated service, not an oversized Worker request.
- The current D1 schema is SQLite-compatible. PostgreSQL is not part of the deployed Cloudflare MVP.
- Four-hour expiry is a product target enforced on reads and by the cleanup trigger. Physical deletion can lag the scheduled sweep; provider backups and Cloudflare platform retention require separate review.
