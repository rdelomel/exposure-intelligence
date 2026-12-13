# Architecture

## Current deployed MVP

```text
Browser
  |
  v
Cloudflare Access (private development perimeter)
  |
  v
Cloudflare Worker
  |-- Python 3.13 + FastAPI (ASGI)
  |-- Passwordless sessions and account-level authorisation
  |-- CSRF/origin checks, rate limits and audit events
  |-- Synchronous synthetic source adapter
  |-- Workers Static Assets (UI)
  |
  v
Cloudflare D1
  |-- Accounts and hashed sessions
  |-- Identity profiles and identifier fingerprints
  |-- Investigations and minimal synthetic findings
  |-- Relationship decision history
  |-- Rate-limit buckets and audit events
```

The active Cloudflare deployment uses D1 (SQLite-compatible), not PostgreSQL. The earlier PostgreSQL/SQLAlchemy container scaffold remains in the repository as portable groundwork, but it is not part of the deployed runtime.

## Identity and evidence boundaries

- An account is the authenticated customer identity.
- A profile is a user-managed grouping of identifiers; it is not proof that those identifiers belong to one natural person.
- An identifier is represented by type and keyed HMAC fingerprint. Raw submitted values are not persisted.
- Ownership verification demonstrates control of a supported channel at a point in time.
- Person-level relationships require separate evidence. Two individually controlled channels do not prove a common person.
- Relationship states are explicit: user asserted, evidence supported, inferred, verified or rejected. The current MVP only records user assertions; it does not perform person-level adjudication.
- Match confidence, relationship confidence and risk severity are separate concepts.
- Source permission status, adapter connectivity and eligibility are separate; only the enabled synthetic fixture source can currently run.

## Investigation flow

1. Browser authenticates through a passwordless development challenge.
2. API resolves the session and scopes the operation to its account.
3. API validates the same-origin request and applies rate limits.
4. Identifiers are normalised and converted to keyed HMAC fingerprints.
5. The synthetic fixture adapter checks each identifier transiently.
6. Only minimal fixture findings and provenance are stored.
7. The result is returned with confidence, severity, provenance and remediation separately.
8. Four-hour expiry is enforced on retrieval and by the scheduled cleanup process.

## Security controls

- Random session tokens are stored only as keyed digests; cookies are Secure, HttpOnly and SameSite=Strict.
- Object-level access checks are applied to profiles, investigations and child resources.
- All state-changing browser routes require an exact same-origin Origin header.
- D1 rate limits use conditional atomic UPSERTs.
- Audit events exclude raw identifiers, verification codes, credentials and finding content.
- Development verification-code exposure is explicitly gated and restricted to synthetic destinations.
- Cloudflare Access remains enabled for the private development hostname.

## Future production architecture

Do not add live sources to the current Worker. A future production design must first establish data residency, legal source permissions, APP/privacy controls, provider contracts and independent security assurance.

Long-running parsing and large-scale matching should run in a separately operated processing service. Keep the Worker responsible for request validation, identity/session controls, orchestration and small bounded tasks. Source adapters must enforce source-specific collection, retention, attribution and display constraints.

## Deferred

- Real breach, dark-web or commercial source adapters.
- Real email/SMS delivery.
- Persistent paid profiles and monitoring subscriptions.
- Billing and advertising.
- Large-scale streaming matching and bulk dataset storage.
- Production database and Worker environment.
