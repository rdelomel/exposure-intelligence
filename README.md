# Exposure Intelligence

Privacy-first exposure investigation and monitoring platform, initially focused on Australian users.

> **Status: private Cloudflare development MVP.** Customer-facing exposure checks remain on synthetic fixtures; production incident monitoring is not enabled. Source discovery and research integrations are governed separately and do not imply that a source is approved, active or used for customer matching. Email-code sign-in uses the configured Brevo delivery integration; SMS verification is not enabled.

## Current architecture

- **Runtime/API:** Python 3.13 Worker using FastAPI and Cloudflare's ASGI adapter.
- **Database:** Cloudflare D1 (SQLite-compatible).
- **Frontend:** Cloudflare Workers Static Assets.
- **Retention:** ephemeral investigation results expire after four hours; customer incident re-check snapshots and fix-list items are retained for up to 90 days; identity profiles are retained for up to 365 days; declared services remain until removed or account deletion. A five-minute Cron Trigger performs eligible physical cleanup.
- **Access:** Cloudflare Access protects the private development hostname; application passwordless sessions and account-level object authorisation are also implemented.
- **Source control/deployment:** GitHub and Cloudflare Workers Builds.

The earlier PostgreSQL/SQLAlchemy Docker scaffold remains as portable groundwork. It is not the active Cloudflare deployment path.

## Implemented capabilities

- Passwordless email-code sign-in for synthetic `.test` addresses, with single-use challenges and hashed session tokens.
- Secure `HttpOnly`, `Secure`, `SameSite=Strict` session cookie; idle and absolute expiry; server-side revocation.
- Account ownership checks for profiles, investigations and their child resources. Foreign objects return 404.
- Up to 10 identifiers per investigation: email, phone, username and name.
- Keyed HMAC-SHA-256 fingerprints; raw identifier values are not stored by the application.
- Explicit identity profiles and user-asserted relationships.
- Separate identifier-channel ownership from person-level relationship assurance. Verifying control of two channels does **not** establish that they belong to the same person.
- User withdrawal of a relationship, with an audit event and preserved decision history.
- Migration `0009` corrects legacy relationships that were incorrectly marked verified based only on channel ownership.
- Atomic D1 fixed-window rate limits, append-only application audit events and expiry cleanup.
- Synthetic fixtures only: `alice@example.test` and `alice-demo`.
- Governed source registry with permission status, permitted purposes, supported identifiers, retention, attribution and review dates.
- Source adapters fail closed unless their registry entry is enabled and eligible; only the synthetic fixture adapter is connected.
- Authenticated source catalogue at `GET /v1/sources`.

## Organisation-side matching (synthetic pilot, live checks off by default)

- Evidence tiers: T1 (declared account plus an approved public incident claim), T2 (plus broad claimed categories), T3 (an organisation reports the person's record was included: claim code or `org_query`). Only T3 can reach high or critical risk, and only through explicit organisation-stated data classes.
- `org_query`: registration (independent corroboration, DNS proof, authority statement, human approval, separate admin activation), signed Ed25519 request and response with replay protection, per-person consent, caps and a circuit breaker. Contract at `GET /v1/org-query/contract`.
- `org_claim_code`: organisation-signed issuance bound to a keyed tag; no administrator-entered recipient identifiers. See `docs/org-claim-code-signing.md`.
- Retention: decided registrations deleted 12 months after the decision; approved registrations reviewed at least every 12 months and never auto-expired; representative name and email both encrypted at rest and purged on rejection or closure.
- Required Worker secrets for these features: `EI_ORG_QUERY_SIGNING_KEY`, `EI_FIELD_ENCRYPTION_KEY`, `ORG_QUERY_LIVE_ENABLED` (leave unset or `0` until approved).

## Security and privacy boundary

This is still a development environment, not a public service. Development verification codes are returned only when both `ENVIRONMENT=development` and `ENABLE_DEV_VERIFICATION_CODES=true`, and only for synthetic destinations. The delivery interface fails closed outside that mode.

Do not submit real personal identifiers or process real breach data yet. Before a real-user pilot, complete the production-readiness gates in [docs/production-readiness.md](docs/production-readiness.md), including a privacy impact assessment, source-permission review, production isolation, data-location verification and independent security testing.

Never collect or store passwords, session cookies, access tokens or whole stolen datasets. Public or Tor accessibility does not itself grant permission to collect, process, retain or republish personal information.

## Repository layout

```text
apps/
  api/                 Earlier portable FastAPI + SQLAlchemy scaffold
  cloudflare/
    src/main.py        Cloudflare FastAPI Worker and D1 lifecycle
    public/            Static MVP interface
    migrations/        D1 SQL migrations
    tests/             SQLite-backed tests using the real migrations
workers/
  intelligence/        Future background-processing boundary
docs/
  architecture.md
  cloudflare-deployment.md
  data-classification.md
  next-feature-plan.md
  production-readiness.md
  retention-policy.md
  security-baseline.md
wrangler.jsonc         Cloudflare Workers configuration
pyproject.toml         Python Worker dependencies
```

## Tests

Run from a Python 3.13 environment with `uv`:

```bash
uv run --group dev pytest apps/cloudflare/tests
```

The test harness stubs the Cloudflare `workers` module and runs the FastAPI application against SQLite using the repository's actual D1 migration files. It does not replace a deployed Cloudflare smoke test.
