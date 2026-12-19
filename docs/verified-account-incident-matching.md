# Verified account-to-incident matching and gated identity index

## What is implemented

1. Customer identity profiles accept email and phone only. Names, dates of birth and addresses are not identity-match keys.
2. Ownership challenges use the existing one-time verification mechanism. Brevo can deliver email; an optional Twilio SMS adapter is available when configured. Exposure-category reports require a fresh one-time code within the previous five minutes, bound to the current session and an already-verified identifier. Australian mobile numbers are normalised to E.164.
3. Personal investigations and the Webz exact-email diagnostic require the submitted email/phone to be verified on an identity profile owned by the signed-in account. The only bypass is the fictional .test/synthetic phone fixture in an explicitly declared development environment with ENABLE_UNVERIFIED_SYNTHETIC_INVESTIGATIONS=true; this bypass cannot operate in production.
4. Customers can declare services they use. Reports match exact declared service domains against public exposure claims and return source provenance, distinct-source counts, claimed data categories and a practical remediation checklist.
5. The HMAC ingestion package is a standalone, no-network, no-filesystem, synthetic-only runner. It emits only HMAC tags, category flags, key versions and a signed manifest covering the dataset digest and every index entry. Any non-synthetic source is rejected unconditionally. The D1 schema includes provenance and HMAC-index structures. A signed internal import endpoint accepts synthetic HMAC output only; no real dataset ingestion endpoint is enabled.

## Honest match semantics

A customer-declared service relationship plus a public claim about that service is an account-to-incident match, not proof that the customer's individual record was included. Repeated reports from one registered source ID do not increase the distinct-source count. Distinct IDs are not necessarily independent publishers. The API always returns individual_record_inclusion=not_confirmed for this pathway.

The UI and API must not say "probably affected" based solely on a domain match, source count or confidence score. A breached organisation's report and a customer's account relationship are separate facts.

## Verification and delivery

- Email: Brevo transactional delivery using the existing runtime BREVO_API_KEY, BREVO_SENDER_EMAIL and optional sender name.
- SMS: optional Twilio provider using runtime-only TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and TWILIO_FROM_NUMBER.
- Set DELIVERY_PROVIDER=multi explicitly, or keep the existing brevo setting: the multi-channel selector uses Brevo for email and Twilio for phone when the corresponding runtime credentials exist. No credentials belong in source control or chat.
- Twilio delivery is unavailable unless all three runtime settings are present. The implementation does not configure an account, buy credits or assess Twilio's regional processing terms; review APP 8 and supplier terms before enabling it.
- Verification proves control at the time of the challenge, not legal identity or exclusive ownership. Shared email addresses and reassigned mobile numbers remain relevant limitations.

## HMAC and key rotation

Verified identity profiles are retained for up to 365 days and can be deleted by the account owner. Declared account services remain until the customer removes them or deletes their account. The current profile matcher preserves the repository's existing IDENTIFIER_HMAC_KEY compatibility and records fingerprint_key_version=legacy-v1. It also supports optional per-channel IDENTIFIER_HMAC_KEY_EMAIL and IDENTIFIER_HMAC_KEY_PHONE secrets, with optional IDENTIFIER_HMAC_KEY_VERSION_EMAIL and IDENTIFIER_HMAC_KEY_VERSION_PHONE labels; version-specific keys may use IDENTIFIER_HMAC_KEY_EMAIL_V2 and IDENTIFIER_HMAC_KEY_PHONE_V2. If no per-channel key is configured, the legacy key remains in use. The isolated ingestion prototype uses separate synthetic email, phone and dataset-signing keys and labels each key version. These are deliberately separate interfaces; do not mix their tags until a reviewed KMS/HSM-backed key service establishes a shared versioned key contract.

When a key changes, old HMACs cannot be re-derived from tags. Retain the old version only for a bounded migration window, or re-ingest from an authorised supplier after approval. Never retain raw identifiers solely to simplify key rotation. Production key custody should move to a dedicated KMS/HSM-backed service; this PR does not claim that Worker environment secrets are equivalent to an HSM.

## Synthetic ingestion runner

From the repository root, create temporary synthetic-only keys and run:

    export EI_HMAC_EMAIL_KEY="$(openssl rand -hex 32)"
    export EI_HMAC_PHONE_KEY="$(openssl rand -hex 32)"
    export EI_DATASET_SIGNING_KEY="$(openssl rand -hex 32)"
    docker compose -f incident-research-workers/identity-ingestion.compose.yml build
    docker compose -f incident-research-workers/identity-ingestion.compose.yml run --rm synthetic-identity-ingestion
    unset EI_HMAC_EMAIL_KEY EI_HMAC_PHONE_KEY EI_DATASET_SIGNING_KEY

The container runs with network_mode=none, a read-only root filesystem, no Linux capabilities and a non-root UID. It loads only the bundled fictional fixture. It cannot read user-supplied datasets, call D1, call the Worker or accept a real source. Its output contains HMAC tags and synthetic metadata only.

The Worker exposes a separate internal import endpoint at POST /internal/v1/identity-index/synthetic-import. It accepts only the signed HMAC-only synthetic output, requires a dedicated runtime token, verifies the signed output manifest, checks two distinct fixture approver references, and persists only HMAC tags, data-category flags, key versions and provenance. The import endpoint rejects any real mode and any raw/unknown fields. Imported synthetic entries expire after 30 days.

For a synthetic end-to-end import, configure the same temporary EI_DATASET_SIGNING_KEY in the Worker runtime and the container environment, plus a separate EI_SYNTHETIC_IDENTITY_INGEST_TOKEN in the Worker runtime. Then pipe the container output from the trusted host to the Worker:

    docker compose -f incident-research-workers/identity-ingestion.compose.yml run --rm -T synthetic-identity-ingestion | \
      curl --fail-with-body -sS -X POST \
        https://exposure-intelligence.rdelomel.workers.dev/internal/v1/identity-index/synthetic-import \
        -H "Authorization: Bearer $EI_SYNTHETIC_IDENTITY_INGEST_TOKEN" \
        -H "Content-Type: application/json" --data-binary @-

The container itself has no network access; the host shell performs the separate HTTPS submission. Synthetic profile identifiers expire from the HMAC index after 30 days, while the account's own verified identifiers follow the 365-day profile retention period. The signing key and import token must be generated and stored through your secret-management process, never pasted into chat or committed. This is a synthetic smoke test only.

## Gated ingestion modes (skeleton, synthetic data only)

`org_hashed_list` (organisation supplies tags it computed with a per-incident key; raw identifiers are rejected) and `authorised_dataset` (supplier records are HMAC'd in memory) exist only as a tested skeleton. They accept synthetic data and nothing else: sources must start with `synthetic-`, every reference must be `fixture:`, and the schema allows only `data_origin='synthetic'`. A non-synthetic source returns 423 `real_ingestion_disabled` whatever the provenance says.

Controls built and tested before any supplier is considered:

- Provenance record with supplier, acquisition route, permission basis, retention, takedown terms, counsel reference and dataset SHA-256 (`POST /v1/admin/identity-ingestion/provenance`).
- Run request bound to that digest, approved by two distinct administrators, neither the requester (`.../runs`, `.../runs/{id}/decision`). A rejection by anyone stops the run. Approvals expire after 24 hours.
- Single-use signed import (`POST /internal/v1/identity-index/gated-import`): the signed output must match the approved run, digest, provenance and the two recorded approvers; the run is consumed atomically.
- Revocation: any administrator can withdraw a pending or approved, unconsumed run (`.../runs/{id}/revoke`, audited); a revoked run cannot be imported.
- Content check, not just labels: `authorised_dataset` rejects any raw email outside reserved test domains and any phone outside the ACMA fictional block (0491 570 xxx) with `non_synthetic_identifier`. `org_hashed_list` accepts 64-hex tags only. Index entries in an import must be 64-hex tags, so raw identifiers cannot be smuggled in.
- Audit: provenance, request, each approval, full approval, revocation and import are all recorded with the acting account.
- Global kill switch: `EI_INGESTION_KILL_SWITCH=1`, or `POST /v1/admin/identity-ingestion/halt` (D1 control row). It blocks requests, approvals and every import, including the synthetic one. A missing control row fails closed. It is checked again at execution, immediately before the run is consumed, so a halt issued after queueing or mid-verification still wins. The runner requires an explicit `halted=False`.
- The runner module imports only hashlib, hmac, json, re, dataclasses and typing, and calls no I/O functions (tested).

The real-data gate below is unchanged: none of this enables a real dataset.

## Real-data gate

Real ingestion is not implemented and cannot be enabled with an environment variable. Before a future real-data path is considered, require:

- Counsel-approved written legal/privacy assessment for the supplier, original acquisition, purpose and onward processing.
- A provenance record, explicit permission basis, terms, retention, jurisdiction and commercial reuse assessment.
- Two distinct approvers and a separately documented privacy/legal review reference.
- Dedicated KMS/HSM key custody and versioned keys.
- An isolated runner with no outbound network, no disk staging, no swap/core dumps and tested log redaction.
- A supplier deletion/takedown path, customer rights workflow and an index-specific NDB incident response plan.
- End-to-end tests proving raw records never reach D1, logs, telemetry, control-plane APIs or customer reports.

The migration's real-mode ingestion-run constraint is intentionally status=blocked. No route or worker in this release accepts real breach datasets.
