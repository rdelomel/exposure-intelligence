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

The build command applies pending migrations before deployment. The current migration set is `0001` through `0018`. Migration `0016` creates the metadata-only intelligence identifier index, exposure events, data-point assertions and evidence references. Migration `0017` adds the disabled Tor research kill switch, explicit onion target registry, bounded collection run telemetry and metadata-only incident observations. Migration `0018` adds the explicit start path, which is validated against each target's approved path prefixes. It seeds no onion targets and leaves the global collector disabled with the kill switch engaged. Migration `0011` creates the governed source registry and review-event ledger, and seeds the synthetic fixture source. Only that synthetic source is enabled. Migration `0009` reclassifies legacy relationships that had been marked verified solely because both channels passed ownership challenges. Migration `0010` adds a non-destructive withdrawal timestamp so decision history is retained. Do not manually replay migrations that Cloudflare has already recorded.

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

**Remote migration status:** migrations 0016–0018 are committed, but their application to the remote D1 database must be confirmed from the D1 migration ledger before the NAS bridge is used. The configured Workers Build command applies pending migrations before deployment; do not assume a GitHub test run proves a Cloudflare deployment or migration succeeded. Migration `0027_owned_synthetic_research_fixture.sql` adds one disabled target for the repository-owned synthetic onion fixture; it does not approve or enable that target.

Cloudflare Containers are not yet configured in `wrangler.jsonc`. The current application remains a Python Worker. Container deployment requires a Durable Object class and Container configuration; validate Python Worker interoperability and the Workers Builds image-build path before adding these bindings. The project owner does not have local Docker, so do not make a local-Docker deployment step a prerequisite. The bounded metadata-only crawler core is in `apps/cloudflare/src/tor_research_collector.py`, with transport-independent tests in `apps/cloudflare/tests/test_tor_research_collector.py`. The NAS Tor collector has passed a three-page synthetic fixture test through the isolated SOCKS sidecar. The Python Worker control-plane API and NAS host bridge are now implemented, but remote deployment and D1 persistence still require verification. No onion target is seeded; the global kill switch remains engaged. No automated collection schedule is enabled. No FireIntel adapter is enabled.

Cloudflare documentation:
- [Containers configuration](https://developers.cloudflare.com/containers/configuration/wrangler/)
- [Containers and Workers connections](https://developers.cloudflare.com/containers/configuration/workers-connections/)
- [Python Workers](https://developers.cloudflare.com/workers/languages/python/)
- [Queues](https://developers.cloudflare.com/queues/)
- [Durable Objects](https://developers.cloudflare.com/durable-objects/)


## Controlled Tor research runner integration

The existing Python Worker exposes two internal endpoints for the isolated NAS runner:

- `GET /internal/v1/research/targets` returns only enabled targets whose global control, source approval, source review and target review are all current.
- `POST /internal/v1/research/runs` accepts bounded run telemetry and metadata-only observations. Run IDs are idempotent; observations are deduplicated by source and document fingerprint.

Configure the Worker secret `TOR_RESEARCH_INGEST_TOKEN` with a cryptographically random value of at least 32 bytes. The NAS host sends it as a Bearer token. If the Worker hostname is protected by Cloudflare Access, also configure an Access Service Token and supply its client ID and secret from the NAS host. Neither token belongs in Git or in the collector container.

The NAS bridge is `research-onion-collector/cloudflare_runner.py`. Run it on the NAS host, from the checked-out repository; it calls the Worker over HTTPS, starts the existing collector service with the approved target settings, and posts only the resulting metadata. The collector container remains on its isolated Docker network and reaches onion destinations only through the Tor SOCKS sidecar. The bridge does not receive D1 credentials.

Required NAS-host environment variables:

- `EI_CONTROL_PLANE_URL`: HTTPS origin of the Exposure Intelligence Worker, with no path.
- `EI_CONTROL_PLANE_TOKEN`: same value configured as the Worker secret `TOR_RESEARCH_INGEST_TOKEN`.
- `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET`: required only when the Worker is protected by an Access policy that uses service tokens.

After the D1 migrations and the owner-approved target have been configured, rebuild the collector image and run the bridge manually from the NAS host:

```bash
cd /home/rdelomel/exposure-intelligence/research-onion-collector
docker-compose build collector
export EI_CONTROL_PLANE_URL="https://<your-worker-hostname>"
read -rsp "Worker ingest token: " EI_CONTROL_PLANE_TOKEN; echo
export EI_CONTROL_PLANE_TOKEN
# If Cloudflare Access service authentication is required, export both CF_ACCESS_CLIENT_ID
# and CF_ACCESS_CLIENT_SECRET before continuing.
python3 cloudflare_runner.py
```

The bridge returns without starting a collector when Cloudflare reports that the kill switch is engaged or no approved target is available. Do not put either token in Git, shell history or chat.

The global control remains disabled (`enabled=0`, `kill_switch=1`). Migration 0027 seeds only the disabled `nas-synthetic-fixture` target, mapped to the existing `synthetic-fixtures` source-registry record; no external research targets are seeded. A deliberately disabled registration script is provided at `research-onion-collector/register-owned-fixture.sql`. After confirming migrations 0017 and 0018 in the remote D1 ledger, it can be run to register the NAS fixture as `pending_review` and disabled:

```bash
uv run pywrangler d1 execute exposure-intelligence-db --remote --file research-onion-collector/register-owned-fixture.sql
```

Review `docs/owned-onion-fixture-authorisation.md` before changing the source to `approved` or enabling its target. The registration script does not approve or enable anything. The global control must remain disabled until the source and target reviews are recorded and the owner deliberately releases the kill switch. Do not enable a source merely because an onion address is reachable.

This is the first control-plane integration, not yet a continuously scheduled production service. The NAS bridge can be run manually after the owner-authorised fixture target has been approved and the global control deliberately enabled. Only after a successful manual Cloudflare/D1 round trip should it be scheduled. The future Cloudflare Container deployment remains a separate step; it must not weaken the collector's network isolation or bypass these D1 approval checks.

### One-shot synthetic fixture round trip

The dedicated `POST /internal/v1/research/fixture-runs` endpoint accepts only the fixed `nas-synthetic-fixture` target mapped to the enabled `synthetic-fixtures` registry record. It persists run telemetry and explicit incident metadata using the existing idempotent research tables. It deliberately does not consult or change the global Tor research switch because it cannot start a crawl; the caller runs the fixed, owned fixture locally and submits its result. The fixture target itself remains disabled and is never returned by the approved-target endpoint.

After PR #31 is merged and the Workers Build has applied migration 0027 and deployed the endpoint, set the Worker secret `TOR_RESEARCH_INGEST_TOKEN` to a random value of at least 32 bytes. From a repository checkout on a machine with Docker Engine and Docker Compose v2, run:

```bash
cd ~/exposure-intelligence
export EI_CONTROL_PLANE_URL="https://<your-worker-hostname>"
read -rsp "Worker ingest token: " EI_CONTROL_PLANE_TOKEN; echo
export EI_CONTROL_PLANE_TOKEN
python3 research-onion-collector/cloudflare_runner.py --fixture-once
unset EI_CONTROL_PLANE_TOKEN
```

The command runs only the fixed synthetic onion origin and `/research` path, with a two-page maximum, then submits metadata to the fixture endpoint. It does not submit page bodies, enable the target, release the kill switch, or start a schedule. If Cloudflare Access requires a service token, also export `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` locally. Never put either token in Git or chat.
