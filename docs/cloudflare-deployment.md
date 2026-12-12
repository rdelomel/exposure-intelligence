# Cloudflare deployment

This deployment path runs the MVP on Cloudflare without a local Docker host or external application server.

## Runtime

- Python 3.13+ Worker with FastAPI through Cloudflare's ASGI adapter.
- D1 database for investigation metadata and minimal synthetic findings.
- Workers Static Assets for the small private MVP interface.
- Cron Trigger every five minutes to process queued synthetic jobs and expire findings.
- `workers.dev` hostname protected by Cloudflare Access.
- GitHub remains the source of truth.

## First-time Cloudflare setup

1. Install Node.js and the current Wrangler CLI on any machine with a browser/terminal, or use Cloudflare's browser-based tooling where available.
2. Authenticate Wrangler: `npx wrangler login`.
3. Create the D1 database: `npx wrangler d1 create exposure-intelligence`.
4. Copy the returned database UUID into `wrangler.jsonc`, replacing `REPLACE_WITH_D1_DATABASE_ID`.
5. Apply the schema: `npx wrangler d1 migrations apply exposure-intelligence --remote`.
6. Set the HMAC secret: `npx wrangler secret put IDENTIFIER_HMAC_KEY`. Use a randomly generated secret of at least 32 bytes. Do not commit it.
7. Deploy: `npx wrangler deploy`.
8. In Cloudflare Dashboard, open Workers & Pages > exposure-intelligence > Settings / Domains & Routes and enable Cloudflare Access for the Worker's workers.dev URL. Set an allow policy for your own email address only. Protect the Worker itself so all its associated URLs are covered.
9. Test `/health/live`, `/health/ready`, then submit the fictional `alice@example.test` fixture.

## GitHub deployment

Connect the repository to Cloudflare Workers Builds if you want automatic deployments. Configure the production branch deliberately; do not deploy the feature branch to a public hostname. Keep secrets in Cloudflare, not GitHub Actions variables or repository files.

## Important limitations

- The current Worker is synthetic-only. It is not an operational breach-search service.
- The UI submits investigations; the Cron Trigger processes them within approximately five minutes.
- Four-hour expiry is enforced by the scheduled job and also checked when a result is retrieved. Physical deletion can therefore lag by up to one cron interval unless retrieval triggers it sooner.
- D1 is SQLite-compatible, not PostgreSQL. This Cloudflare-native branch intentionally replaces the earlier SQLAlchemy/PostgreSQL runtime. If PostgreSQL becomes a requirement, use Cloudflare Hyperdrive with a separately hosted PostgreSQL database instead.
- The existing Docker/SQLAlchemy scaffold remains in the repository as historical portable development work; this branch is the Cloudflare deployment path.
- Cloudflare Access is essential. A workers.dev URL is publicly routable by default; the hostname alone is not private.
- No user authentication, identifier ownership verification, per-user authorisation, billing, real source adapters, or monitoring subscriptions are implemented.
- Do not use real personal identifiers or real breach data until those controls, source permissions, privacy assessment and security review are complete.

## Data minimisation

The Worker stores only an HMAC-SHA-256 fingerprint of the submitted identifier, the investigation lifecycle, and minimal synthetic findings. The HMAC secret is a Cloudflare Worker secret. Application code does not log submitted identifiers. Review Cloudflare account logging, observability, backup and retention settings before any real-user pilot.
