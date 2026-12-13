# Architecture

## Logical view

```text
User
  |
  v
Cloudflare DNS / WAF / edge
  |
  +--> Cloudflare Pages (frontend)
  |
  v
Container-hosted Python FastAPI
  |
  +--> PostgreSQL (system of record)
  |
  +--> PostgreSQL-backed job queue (initial approach)
             |
             v
       Python intelligence worker
             |
             +--> approved source adapters
```

## Components

- **Cloudflare:** DNS, edge protection, WAF and static frontend hosting.
- **FastAPI:** request validation, identity/session controls, investigation lifecycle and API authorisation.
- **PostgreSQL:** users, verified identifiers, investigation state, source registry, minimal findings, subscriptions and audit events.
- **Worker:** asynchronous parsing, matching, scheduled monitoring and expiry.
- **GitHub:** source control and review workflow.

Use a portable container for the Python API and worker. Do not force long-running parsing into Cloudflare Workers. Confirm data-processing regions, subprocessors and contractual terms for every hosting provider before production use; do not assume Australian data residency.

## Data flow

1. User submits an identifier and completes ownership verification where applicable.
2. API applies rate limits, anti-enumeration controls and authorisation.
3. API creates an investigation and queues work.
4. Worker checks source permission metadata and processes approved sources.
5. Matching is performed transiently where feasible.
6. Only minimum permitted evidence is stored with provenance and confidence.
7. Results are presented with remediation guidance.
8. Free results expire automatically; paid retention follows a documented subscription policy.

## Key design choices

- PostgreSQL-backed queue first; introduce Redis only when measured throughput justifies it.
- HMAC-SHA-256 fingerprints for identifier lookup, using a secret held outside the database. Use domain separation and plan controlled key rotation.
- Separate risk severity from match confidence.
- Model a person separately from identifiers and relationships. Email/phone ownership can be verified; a name or username alone is not proof of identity.
- Keep source adapters isolated so source-specific terms and retention constraints are enforceable.

## Deferred

No Kubernetes, OpenSearch, paid AI service, commercial intelligence feed or bulk dataset warehouse in the initial MVP.


## Phase 2: multi-identifier intelligence engine

The Cloudflare MVP runs a synchronous synthetic investigation through a source-adapter boundary. A request may include up to 10 identifiers. Values are normalised and HMAC-fingerprinted; raw values are not persisted.

Each submitted identifier is represented separately in `investigation_identifiers`. Findings retain a reference to the matched identifier and minimal source provenance. Submitting identifiers together is an investigation convenience only; it does not establish identity ownership or a relationship between those identifiers.

The initial `SyntheticFixtureAdapter` is the only enabled adapter. A future adapter must pass the source-permission gate documented in `security-baseline.md` before it can be enabled.
