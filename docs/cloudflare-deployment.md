# Cloudflare deployment

This guide describes the current private development deployment. It is not a production deployment guide.

## Current resources

- Worker: `exposure-intelligence`
- D1 database: `exposure-intelligence-db`
- D1 binding: `DB`
- Source repository: `rdelomel/exposure-intelligence`
- Active branch: `main`

## Workers Builds

In Cloudflare Dashboard, open **Workers & Pages > exposure-intelligence > Settings > Build**:

- Repository: `rdelomel/exposure-intelligence`
- Production branch: `main`
- Root directory: `/`
- Build command: `uv run pywrangler d1 migrations apply exposure-intelligence-db --remote`
- Deploy command: `uv run pywrangler deploy`

The build command applies pending migrations before deployment. The current migration set is `0001` through `0017`. Migration `0016` creates the metadata-only intelligence identifier index, exposure events, data-point assertions and evidence references. Migration `0017` adds the disabled Tor research kill switch, explicit onion target registry, bounded collection run telemetry and metadata-only incident observations. It seeds no onion targets and leaves the global collector disabled with the kill switch engaged. Migration `0011` creates the governed source registry and review-event ledger, and seeds the synthetic fixture source. Only that synthetic source is enabled. Migration `0009` reclassifies legacy relationships that had been marked verified solely because both channels passed ownership challenges. Migration `0010` adds a non-destructive withdrawal timestamp so decision history is retained. Do not manually replay migrations that Cloudflare has already recorded.

## Secrets and development variables

Create the Worker secret `IDENTIFIER_HMAC_KEY` using a cryptographically random value of at least 32 bytes. Never commit it or send it in chat.

The root Wrangler configuration deliberately remains a private development environment:

- `ENVIRONMENT=development`
- `ENABLE_DEV_VERIFICATION_CODES=true`
- `DELIVERY_PROVIDER=dev`

The code path additionally restricts development code responses to synthetic destinations (reserved `.test` email addresses and the documented synthetic phone fixture). This configuration must not be copied into a public deployment.

## Access and smoke tests

1. Keep Cloudflare Access enabled for the exact `workers.dev` hostname. Allow only the intended development account.
2. Confirm `/health/live` and `/health/ready` work through Access.
3. Sign in using a synthetic `.test` email address and the development code returned by the API.
4. Create a profile with fictional identifiers only.
5. Verify a synthetic email/phone channel if required for testing.
6. Confirm that verifying two channels does not change a `same_person` relationship from `user_asserted`.
7. Create and withdraw a relationship; confirm the withdrawal audit event.
8. Submit `alice@example.test` and confirm the synthetic finding is returned.
9. Confirm the result/profile expires after four hours and the scheduled cleanup removes expired records.

## Security behaviour

- Application passwordless sessions and account-scoped object authorisation are implemented.
- State-changing browser routes require an exact same-origin `Origin` header. `SameSite=Strict` is additional protection, not the sole CSRF control.
- D1 rate-limit consumption is a single conditional UPSERT.
- Application audit events contain opaque IDs and event codes, not raw identifiers, codes or findings.
- Development verification codes are never returned unless both development gates are enabled and the destination is a synthetic fixture.
- Real email/SMS delivery is not configured. Unknown providers fail closed.

## Observability

The Wrangler configuration keeps logs and traces enabled for development but samples them (25% logs, 10% traces) and disables automatic invocation logs. Do not add submitted identifiers, verification codes, finding text, cookies, tokens or source records to log messages.

Cloudflare platform logs, traces, backups and account-level retention are separate from the application's four-hour result TTL. Review those settings before any real-user pilot.

## Data location and placement

The Worker uses Smart Placement as a latency optimisation. It is **not** a data-residency control and does not prove that requests or data remain in Australia.

The existing D1 database was created before this hardening pass. Confirm its actual location/jurisdiction in the Cloudflare dashboard and retain evidence of that setting. Do not infer D1 location from the Worker colo shown in a trace. If the required jurisdiction cannot be confirmed for the existing database, create a separate database with the appropriate supported location setting and migrate deliberately; do not point a production Worker at the development database.

## Production is not configured

There is currently no production Worker, production D1 database, production delivery provider or production Wrangler environment configured in this repository.

Before creating one:

1. Provision a separate production Worker and D1 database. Wrangler environments do not inherit variables or bindings; repeat the required D1, asset, variable and trigger bindings explicitly.
2. Set `ENVIRONMENT=production`, `ENABLE_DEV_VERIFICATION_CODES=false` (or omit it), and `DELIVERY_PROVIDER=null` until an approved delivery provider is integrated.
3. Add the HMAC secret to the production Worker separately.
4. Apply migrations to the production D1 database only after reviewing the target database ID and backup/recovery plan.
5. Configure production domain, WAF, Access/authentication policy, alerting and observability independently.
6. Verify data location, subprocessors, cross-border disclosures and retention before processing real identifiers.

Do not add a production environment block pointing at the development D1 database. Wrangler bindings and variables are environment-specific and non-inheritable. See the official [Wrangler environment documentation](https://developers.cloudflare.com/workers/wrangler/environments/).

## Known limitations

- Synthetic fixtures are the only enabled intelligence source.
- No real email/SMS delivery, billing, subscriptions or ongoing monitoring.
- Profiles and investigations use ephemeral four-hour retention; paid/persistent profile retention is not implemented.
- The current matcher is synchronous and intended only for small synthetic fixtures.
- Cloudflare Access is a perimeter control and does not replace application authentication, account authorisation or a privacy/legal review.


Migration `0012_source_onboarding_ingestion_quality.sql` adds source discovery candidates, permission assessment records, ingestion run telemetry, source health events, evidence-quality measurements and source-specific retention policy records.

Migration `0013_source_candidate_submitter.sql` attributes metadata-only source suggestions to the submitting application account.

Migration `0014_finding_data_classes.sql` records controlled data categories reported by an approved source, without storing the exposed values. Migration `0015_source_test_evidence.sql` adds a separate four-hour, metadata-only evidence store for explicitly requested Webz personal diagnostics; it does not enable Webz as a standard investigation source.


## Continuous intelligence architecture (not yet deployed)

The hybrid design is documented in:
- `docs/continuous-intelligence-architecture.md`
- `docs/intelligence-data-model.md`
- `docs/source-lane-a-assessment.md`

Migration `0016_intelligence_repository.sql` adds the first metadata-only intelligence repository tables. The canonical evidence validator is `apps/cloudflare/src/intelligence_evidence.py`, with unit tests in `apps/cloudflare/tests/test_intelligence_evidence.py`.

**Important:** migration 0016 has been committed but has not been confirmed applied to the remote D1 database. Apply it through the configured Workers Build migration command or the documented remote migration command, then verify the migration ledger before testing any repository integration.

Cloudflare Containers are not yet configured in `wrangler.jsonc`. The current application is a Python Worker. Container deployment requires a Durable Object class and Container configuration; validate Python Worker interoperability and the Workers Builds image-build path before adding these bindings. The project owner does not have local Docker, so do not make a local-Docker deployment step a prerequisite. The bounded metadata-only crawler core is in `apps/cloudflare/src/tor_research_collector.py`, with transport-independent tests in `apps/cloudflare/tests/test_tor_research_collector.py`. It accepts an injected transport only after target approval flags are true; the eventual transport must use an isolated Tor SOCKS proxy, enforce a hard timeout and response-size limit before buffering, and must not follow redirects. No onion target is seeded. The crawler is not connected to the Worker, Queues, Durable Objects or a Container and no Tor traffic is currently generated. No FireIntel adapter is enabled.

Cloudflare documentation:
- [Containers configuration](https://developers.cloudflare.com/containers/configuration/wrangler/)
- [Containers and Workers connections](https://developers.cloudflare.com/containers/configuration/workers-connections/)
- [Python Workers](https://developers.cloudflare.com/workers/languages/python/)
- [Queues](https://developers.cloudflare.com/queues/)
- [Durable Objects](https://developers.cloudflare.com/durable-objects/)
