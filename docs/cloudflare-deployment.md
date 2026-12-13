# Cloudflare deployment

This deployment path runs the MVP on Cloudflare without a local Docker host or external application server.

## Runtime

- Python 3.13+ Worker with FastAPI through Cloudflare's ASGI adapter.
- D1 database for investigation metadata and minimal synthetic findings.
- Workers Static Assets for the small private MVP interface.
- Cron Trigger every five minutes for retention cleanup only; user-initiated synthetic investigations run synchronously.
- `workers.dev` hostname protected by Cloudflare Access.
- GitHub remains the source of truth.

## Confirmed Cloudflare resources

- Worker: `exposure-intelligence`
- D1 database: `exposure-intelligence-db`
- D1 binding: `DB`

## Configure Workers Builds

In Cloudflare Dashboard, open **Workers & Pages > exposure-intelligence > Settings > Build** and configure:

- Repository: `rdelomel/exposure-intelligence`
- Production branch: `feature/cloudflare-native` (temporary while this MVP is under development)
- Root directory: `/`
- Build command: `uv run pywrangler d1 migrations apply exposure-intelligence-db --remote`
- Deploy command: `uv run pywrangler deploy`

Use the exact D1 database name `exposure-intelligence-db` in the migration command, not the lowercase text `db`. Wrangler accepts a configured database name or binding; using the database name avoids case mismatches and accidental selection of another binding. The configured `migrations_dir` points Wrangler to `apps/cloudflare/migrations`.

Workers Builds provides `uv`; Pywrangler packages the Python dependencies for deployment. The build command applies any pending D1 migrations before deployment. Wrangler tracks applied migrations, so rerunning this command does not reapply an already-recorded migration.

## First deployment and access controls

1. In **Workers & Pages > exposure-intelligence > Settings > Variables and Secrets**, add a secret named `IDENTIFIER_HMAC_KEY`. Use a cryptographically random value of at least 32 bytes. Do not commit it or send it in chat.
2. Save the Workers Builds settings and trigger a deployment from the `feature/cloudflare-native` branch.
3. Confirm the build log shows migrations `0001_initial.sql` through `0004_identity_assurance_and_adjudication.sql` applied and the Worker deployed.
4. Open **Workers & Pages > exposure-intelligence > Settings > Domains & Routes** and confirm the `workers.dev` hostname is enabled.
5. Protect the Worker hostname with Cloudflare Access. Create a self-hosted application for the exact `workers.dev` hostname and an allow policy for your own email address only. Do not rely on the hostname being obscure; it is publicly routable unless Access protects it.
6. Test `/health/live` and `/health/ready` while authenticated through Access.
7. Submit the fictional `alice@example.test` fixture through the interface. Synthetic matching runs immediately in the request. Cron runs every five minutes only to clean up expired records.

## Identity and relationship model (Phase 3)

Migration `0003_identity_relationship_model.sql` adds:

- `identity_profiles`: opaque profile IDs and lifecycle state; no person's name or raw identifier is stored.
- `identity_identifiers`: identifier type plus keyed HMAC fingerprint, ownership state and the basis on which it was associated with a profile.
- `identity_relationships`: explicit links between identifier records, with relationship type, status, confidence and optional evidence/source reference.

The private MVP exposes:
- `POST /v1/identity-profiles` with `{"identifiers":[{"kind":"email","value":"alice@example.test"},{"kind":"username","value":"alice-demo"}]}`
- `GET /v1/identity-profiles/{profile_id}`
- `POST /v1/identity-profiles/{profile_id}/relationships`

Creating a profile records a `user_asserted_grouping` only. Every identifier starts as `unverified`; this does not prove ownership or that all identifiers belong to one person. The endpoint returns opaque IDs and status, never fingerprints or submitted values.

Relationships must be recorded explicitly between two identifiers already attached to the same profile. Supported types are `same_person`, `associated_account`, `shared_contact` and `historical_use`. Supported statuses are `user_asserted`, `evidence_supported`, `inferred` and `rejected`. Evidence-supported links require both an evidence summary and source reference; inferred links require a confidence score. The API does not allow relationships to be marked `verified` at creation. Verification and adjudication are handled through the Phase 4 workflows below.

Apply the migration through the existing Workers Builds migration command, then deploy. Test only with the fictional fixture values while the application remains behind Cloudflare Access.

## Important limitations

- The current Worker is synthetic-only. It is not an operational breach-search service.
- The UI submits investigations and receives completed synthetic results in the same request. Cron is used only for four-hour retention cleanup.
- Four-hour expiry is checked when a result is retrieved; physical deletion by the cleanup Cron can lag by up to one five-minute interval.
- D1 is SQLite-compatible, not PostgreSQL. This Cloudflare-native branch intentionally replaces the earlier SQLAlchemy/PostgreSQL runtime. If PostgreSQL becomes a requirement, use Cloudflare Hyperdrive with a separately hosted PostgreSQL database instead.
- The existing Docker/SQLAlchemy scaffold remains in the repository as historical portable development work; this branch is the Cloudflare deployment path.
- Cloudflare Access is essential. A `workers.dev` URL is publicly routable by default; the hostname alone is not private.
- No application-level user authentication, identifier ownership verification, per-user authorisation, billing, real source adapters, or monitoring subscriptions are implemented. Access is currently intended only to protect a single-user development environment.
- Do not use real personal identifiers or real breach data until those controls, source permissions, privacy assessment and security review are complete.

## Data minimisation

The Worker stores HMAC-SHA-256 fingerprints for submitted identifiers, the investigation lifecycle, and minimal synthetic findings. Raw identifier values are not persisted. The HMAC secret is a Cloudflare Worker secret. Application code does not log submitted identifiers. Review Cloudflare account logging, observability, backup and retention settings before any real-user pilot.


## Identity assurance and relationship adjudication (Phase 4)

Migration `0004_identity_assurance_and_adjudication.sql` adds:
- `identity_verification_challenges`: one-time challenge digests, expiry, attempt count and consumption timestamp. The raw code is never stored.
- `identity_relationship_decisions`: append-only decision history recording prior/new status, confidence, evidence summary, source reference and timestamp.
- `updated_at` on `identity_relationships`.

### Synthetic email/phone ownership test

This phase deliberately does not send email or SMS. It supports only synthetic fixtures while the application is private behind Cloudflare Access.

1. Add a non-secret Worker variable `ENABLE_DEV_VERIFICATION_CODES=true` in **Settings > Variables and Secrets**. This enables the test-only code response. Do not enable it for a public or real-user deployment.
2. Create a profile containing `alice@example.test` (or the reserved synthetic phone fixture `+61400000000`).
3. Request a challenge:
   `POST /v1/identity-profiles/{profile_id}/identifiers/{identifier_id}/verification-challenges`
   with JSON `{"identifier_value":"alice@example.test"}`.
4. The response includes `development_code` for this synthetic fixture only. It expires after 10 minutes and is limited to three challenge requests per identifier per hour.
5. Submit `POST /v1/identity-verification/{challenge_id}/verify` with JSON `{"code":"123456"}` using the actual returned code. A challenge is single-use and permits at most five attempts.
6. Read the profile again. The identifier should show `ownership_status: verified` and `verification_method: synthetic_email_or_phone_challenge`.

Only email and phone support ownership challenges. Username and name are not proof-of-control channels. The API verifies control of one identifier; it does not prove that other identifiers in the same profile belong to the same person.

### Relationship adjudication

Create a relationship first using `POST /v1/identity-profiles/{profile_id}/relationships`. Then adjudicate it using:

`POST /v1/identity-profiles/{profile_id}/relationships/{relationship_id}/adjudicate`

Example body:

```json
{
  "decision": "evidence_supported",
  "confidence": 85,
  "evidence_summary": "Synthetic test evidence links the two identifiers.",
  "source_reference": "fixture:relationship-evidence-001"
}
```

Supported decisions are `user_asserted`, `evidence_supported`, `verified`, `inferred` and `rejected`. Evidence-supported and verified decisions require both an evidence summary and source reference. Inferred decisions require a confidence score. A verified relationship additionally requires independently verified ownership of both linked identifiers. The decision is recorded in `identity_relationship_decisions`; the current relationship row is updated for efficient reads.

The profile API reports identifier ownership assurance separately and does not infer that a whole profile represents one person merely because all identifiers are individually controlled. Relationship confidence is not exposure-match confidence or risk severity.

### Production boundary

The development code response is intentionally a test harness, not a delivery mechanism. Before any real-user use:
- remove/disable `ENABLE_DEV_VERIFICATION_CODES`;
- integrate a real email/SMS provider with delivery, abuse controls and provider-side secrets;
- add application-level authentication and per-profile authorisation;
- add robust rate limiting and monitoring across distributed requests;
- review challenge delivery, privacy, retention and threat model;
- replace synthetic evidence with source-permitted evidence and an explicit adjudication policy.

Do not use real email addresses, phone numbers or personal identifiers in this development phase.


## Environment gate for development codes (v0.5.0)

`ENVIRONMENT` and `ENABLE_DEV_VERIFICATION_CODES` are now declared in `wrangler.jsonc`
(`vars`) so a deploy cannot silently drop them. Verification codes are only ever returned
in an API response when **both** `ENVIRONMENT=development` and the flag are set, and only
for synthetic fixtures. Any production deployment must set `ENVIRONMENT=production` and
remove the flag; with `ENVIRONMENT` unset the gate fails closed.

If you previously added these variables in the dashboard, remove the dashboard copies:
the values in `wrangler.jsonc` take over on the next deploy.

## Running the tests locally

```
uv run --group dev pytest apps/cloudflare/tests
```

The tests stub the Cloudflare `workers` module and run the app against sqlite using the
real migrations, so no Cloudflare account or Docker is needed.
