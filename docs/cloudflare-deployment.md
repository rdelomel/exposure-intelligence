# Cloudflare deployment

This guide includes historical setup notes. The current root Wrangler configuration is production-configured; do not follow older development-only instructions below without checking the current-status notes first.

## Current status — 18 December 2026

- Worker: `exposure-intelligence` (`https://exposure-intelligence.rdelomel.workers.dev`).
- D1 binding: `DB` → `exposure-intelligence-db` (database ID is declared in `wrangler.jsonc`; verify its jurisdiction in Cloudflare).
- Root `wrangler.jsonc` declares `ENVIRONMENT=production`, `ENABLE_DEV_VERIFICATION_CODES=false`, and `DELIVERY_PROVIDER=brevo`.
- Brevo email verification was smoke-tested successfully. This does not constitute a vendor privacy/contract review or a full production-readiness sign-off.
- Production smoke tests passed for `/health/live`, `/health/ready`, the homepage, authentication challenge/verification, session issuance, `/admin`, logout and session revocation.
- A separate production D1 database has not been evidenced. Confirm whether this database contains any earlier development data before onboarding real users.
- Wrangler observability has logs enabled with persistence, `invocation_logs=true`, 25% log sampling and 10% trace sampling. Application TTLs do not govern Cloudflare platform logs, traces or backups.
- Main currently contains migrations `0001`–`0044`. Migration `0044_incident_source_ai_assessments.sql` is already present on `main`; do not reuse or renumber it. The reported draft stack has been renumbered sequentially: #91 `0045`–`0046`, #92 `0047`, #93 `0048`, #94 `0049`, and Task 8 PR #96 `0050`. These changes are still draft-only and have not been applied to remote D1.
- Public advisory and public breach-report observations are not proof of individual inclusion. Organisation matching remains draft-only and is not enabled in production.

The production smoke test is not a penetration test, privacy impact assessment, residency confirmation, or approval to ingest real personal/breach data.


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
- Build command: `uv run --group dev pytest -q apps/cloudflare/tests && uv run pywrangler d1 migrations apply exposure-intelligence-db --remote`
- Deploy command: `uv run pywrangler deploy`

The configured build command applies pending migrations before deployment. The current migration set on `main` is `0001` through `0044`. Migration `0016` creates the metadata-only intelligence identifier index, exposure events, data-point assertions and evidence references. Migration `0017` adds the disabled Tor research kill switch, explicit onion target registry, bounded collection run telemetry and metadata-only incident observations. Migration `0018` adds the explicit start path, which is validated against each target's approved path prefixes. It seeds no onion targets and leaves the global collector disabled with the kill switch engaged. Migration `0011` creates the governed source registry and review-event ledger, and seeds the synthetic fixture source. Only that synthetic source is enabled. Migration `0009` reclassifies legacy relationships that had been marked verified solely because both channels passed ownership challenges. Migration `0010` adds a non-destructive withdrawal timestamp so decision history is retained. Do not manually replay migrations that Cloudflare has already recorded.

## Secrets and runtime variables

Create the Worker secret `IDENTIFIER_HMAC_KEY` using a cryptographically random value of at least 32 bytes. Never commit it or send it in chat.

The root Wrangler configuration currently declares `ENVIRONMENT=production`, `ENABLE_DEV_VERIFICATION_CODES=false`, and `DELIVERY_PROVIDER=brevo`. Brevo email delivery was smoke-tested. Never expose secret values in Git or chat; verify required Worker secrets directly in Cloudflare.

## Access and smoke tests

Production smoke tests already completed: `/health/live` and `/health/ready` returned HTTP 200; homepage returned HTTP 200; unauthenticated session access returned HTTP 401 as expected; Brevo verification email arrived; verification issued an authenticated session; `/admin` was accessible to the authorised account; logout revoked the session and subsequent session access returned HTTP 401. These checks do not replace the outstanding security, privacy, data-location and operational gates in `production-readiness.md`.

## Security behaviour

- Application passwordless sessions and account-scoped object authorisation are implemented.
- State-changing browser routes require an exact same-origin `Origin` header. `SameSite=Strict` is additional protection, not the sole CSRF control.
- D1 rate-limit consumption is a single conditional UPSERT.
- Application audit events contain opaque IDs and event codes, not raw identifiers, codes or findings.
- Development verification codes are never returned unless both development gates are enabled and the destination is a synthetic fixture.
- Brevo email verification is configured and was smoke-tested. SMS is not configured. Unknown delivery providers fail closed.

## Observability

The current root Wrangler configuration enables persistent logs and invocation logs, with 25% log sampling and 10% trace sampling. Do not add submitted identifiers, verification codes, finding text, cookies, tokens or source records to log messages. Verify Cloudflare platform retention and inspect for sensitive payload capture before real-user use.

Cloudflare platform logs, traces, backups and account-level retention are separate from the application's four-hour result TTL. Review those settings before any real-user pilot.

## Data location and placement

The Worker uses Smart Placement as a latency optimisation. It is **not** a data-residency control and does not prove that requests or data remain in Australia.

The existing D1 database was created before this hardening pass. Confirm its actual location/jurisdiction in the Cloudflare dashboard and retain evidence of that setting. Do not infer D1 location from the Worker colo shown in a trace. If the required jurisdiction cannot be confirmed for the existing database, create a separate database with the appropriate supported location setting and migrate deliberately; do not point a production Worker at the development database.

## Production configuration and remaining gates

A production Worker configuration and Brevo email delivery are present in root `wrangler.jsonc`; production smoke tests have succeeded. This is not evidence that a separate production D1 database exists or that the existing database is isolated from development data.

Before onboarding real users or processing real exposure data:

1. Confirm the D1 database ID and actual jurisdiction in Cloudflare; determine whether a clean, separate production database is required.
2. Verify required Worker secrets are configured without exposing their values; keep development verification disabled.
3. Review Brevo processing region, subprocessors, contractual terms and privacy disclosures. SMS is not configured.
4. Review persistent invocation logs, platform retention, backups, access logging, alerting and incident response.
5. Complete the independent security review, privacy impact assessment and legal/source-permission review.
6. Verify migrations against the remote D1 ledger. Do not infer remote migration state from the repository or a GitHub test run.
7. Do not merge or deploy organisation-matching PRs #91–#94 or Task 8 PR #96 until the security findings, destructive-migration data-preservation preflight, full-stack validation and preview-runtime compatibility checks are resolved.

Do not repoint the production Worker at a development D1 database. Wrangler environment bindings and variables are environment-specific and non-inheritable. See the official [Wrangler environment documentation](https://developers.cloudflare.com/workers/wrangler/environments/).

## Known limitations

- Source registry and public intelligence workflows exist, but source approval, purpose scope and activation remain source-specific; do not infer that all sources are live.
- Brevo email verification is configured; SMS, billing, subscriptions and paid persistent monitoring are not confirmed as implemented.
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

Cloudflare Containers are not yet configured in `wrangler.jsonc`. The current application remains a Python Worker. Container deployment requires a Durable Object class and Container configuration; validate Python Worker interoperability and the Workers Builds image-build path before adding these bindings. The bounded metadata-only crawler core is in `apps/cloudflare/src/tor_research_collector.py`, with transport-independent tests in `apps/cloudflare/tests/test_tor_research_collector.py`. The NAS Tor collector has passed a synthetic fixture test through the isolated SOCKS sidecar. The owned synthetic fixture round trip also passed with one page, one observation and `persisted=true`. This validates only the owned synthetic path; it does not authorise or validate collection from external onion targets. Only the disabled, repository-owned synthetic fixture target is seeded; no external onion targets are approved. The global kill switch remains engaged. No automated collection schedule is enabled. No FireIntel adapter is enabled.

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

PR #31 is merged and the owned synthetic fixture endpoint has been deployed and smoke-tested. The following repeatable check is limited to the fixed synthetic fixture; it does not authorise or start an external collection target. Set the Worker secret `TOR_RESEARCH_INGEST_TOKEN` to a random value of at least 32 bytes. From a repository checkout on a machine with Docker Engine and Docker Compose v2, run:

```bash
cd ~/exposure-intelligence
export EI_CONTROL_PLANE_URL="https://<your-worker-hostname>"
read -rsp "Worker ingest token: " EI_CONTROL_PLANE_TOKEN; echo
export EI_CONTROL_PLANE_TOKEN
python3 research-onion-collector/cloudflare_runner.py --fixture-once
unset EI_CONTROL_PLANE_TOKEN
```

The command runs only the fixed synthetic onion origin and `/research` path, with a two-page maximum, then submits metadata to the fixture endpoint. It does not submit page bodies, enable the target, release the kill switch, or start a schedule. If Cloudflare Access requires a service token, also export `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` locally. Never put either token in Git or chat.
