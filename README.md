# Exposure Intelligence

Privacy-first exposure investigation and monitoring platform, initially focused on Australian users.

> **Status: private Cloudflare MVP.** The current Cloudflare deployment path uses synthetic data only. It does not connect to live breach, dark-web, or commercial intelligence sources.

## Current deployment direction

The active deployment path is Cloudflare-native:

- **Runtime/API:** Python 3.13 Worker with FastAPI.
- **Database:** Cloudflare D1 (SQLite-compatible).
- **Frontend:** Cloudflare Workers Static Assets.
- **Retention cleanup:** Cron Trigger every five minutes; user-initiated synthetic matching runs immediately in the API request.
- **Private access:** Cloudflare Access protecting the `workers.dev` hostname.
- **Source control:** GitHub.

The previous PostgreSQL/SQLAlchemy Docker scaffold remains in the repository as portable development groundwork. The Cloudflare branch uses D1 to avoid an external database and application host.

## Cloudflare deployment

See [docs/cloudflare-deployment.md](docs/cloudflare-deployment.md) for the setup steps.

At a high level:

1. Create a D1 database and put its ID in `wrangler.jsonc`.
2. Apply the D1 migration.
3. Add the `IDENTIFIER_HMAC_KEY` as a Cloudflare Worker secret.
4. Deploy with Wrangler or connect the repository to Cloudflare Workers Builds.
5. Enable Cloudflare Access on the Worker and allow only your email address.

A `workers.dev` URL is publicly routable by default. It is not private until Cloudflare Access is enabled and correctly configured.

## MVP behaviour

- Submit up to 10 email, phone, username or name identifiers in one synthetic investigation.
- Each submitted value is normalised and converted to a keyed HMAC fingerprint; raw identifiers are not stored by the application.
- Synthetic matching runs immediately when the user submits an investigation; no queue or polling is needed in this MVP.\n- Source adapters isolate source-specific matching; the current adapter searches fictional fixtures only.\n- Findings carry source provenance, match confidence, severity and remediation separately.\n- Identifiers submitted together are grouped for one investigation, not assumed to belong to the same person.
- Completed free results expire four hours after processing; Cron performs physical cleanup every five minutes.
- Findings are deleted on expiry; retrieval also checks expiry.
- The only positive fixtures are `alice@example.test` and `alice-demo`.

## Repository layout

```text
apps/
  api/                 Earlier portable FastAPI + SQLAlchemy scaffold
  cloudflare/
    src/main.py        Cloudflare FastAPI Worker and D1 lifecycle
    public/            Static MVP interface
    migrations/        D1 SQL migrations
  web/                 Frontend implementation notes
workers/
  intelligence/        Background processing boundary
docs/
  cloudflare-deployment.md
  architecture.md
  data-classification.md
  retention-policy.md
  security-baseline.md
wrangler.jsonc         Cloudflare Workers deployment configuration
pyproject.toml         Cloudflare Python Worker dependencies
```

## Security and privacy boundary

This remains a synthetic-only development environment. The endpoints do not yet implement user authentication, identifier ownership verification, per-user authorisation, billing, or real source adapters. Cloudflare Access protects the development application perimeter; it does not replace application-level authentication and authorisation required for a public service.

Do not submit real personal identifiers or process real breach data until source permissions, a privacy impact assessment, threat modelling, ownership verification, application-level authorisation, deletion controls and independent security review are complete.

Never store passwords, session cookies, authentication tokens or entire stolen datasets. Public availability of a dataset does not itself grant permission to collect, process, retain or republish it.
