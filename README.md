# Exposure Intelligence

Privacy-first exposure investigation and monitoring platform, initially focused on Australian users.

> **Status: foundation / MVP scaffold.** This repository does not yet connect to live breach, dark-web, or commercial intelligence sources. It uses synthetic data only until source permissions, privacy controls, identity verification, and legal review are in place.

## Initial architecture

- **Edge and frontend:** Cloudflare DNS, WAF and Pages.
- **API:** Python 3.12 and FastAPI, packaged as a portable container.
- **Database:** PostgreSQL.
- **Background processing:** separate Python worker; PostgreSQL-backed job lifecycle initially.
- **Source control:** GitHub.

Cloudflare is the edge and frontend platform, not the execution environment for long-running parsing workloads. The API and worker are deployable to a container host; keep that deployment portable.

## Repository layout

```text
apps/
  api/                 FastAPI application, models and tests
  web/                 Frontend implementation notes
workers/
  intelligence/        Background processing boundary
docs/                  Architecture, classification, retention and security
docker-compose.yml     Local PostgreSQL + API development environment
```

## Local development

Requirements: Docker Compose.

1. Copy `.env.example` to `.env`.
2. Replace the development secret values before exposing anything beyond localhost.
3. Start the services:

   ```bash
   docker compose up --build
   ```

4. Check the API at [http://localhost:8000/health/live](http://localhost:8000/health/live).
5. API documentation is available at [http://localhost:8000/docs](http://localhost:8000/docs).

The readiness endpoint checks database connectivity. The liveness endpoint does not.

## Current scope

- FastAPI service skeleton.
- SQLAlchemy data model for users, identifiers, investigations, sources, findings, monitoring subscriptions and audit events.
- HMAC-based identifier fingerprint utility.
- PostgreSQL local development dependency.
- Worker placeholder and baseline tests.
- Initial architecture, data-classification, retention and security documentation.

## Not implemented

Authentication, identifier ownership verification, billing, real source adapters, production job scheduling, notifications, user-facing frontend, and production operational controls are not implemented. Do not use this scaffold to investigate real people or process real breach data.

## Privacy and security principles

- Do not store passwords, session cookies, authentication tokens or entire stolen datasets.
- Match transiently where permitted; retain only the minimum evidence needed to explain a finding.
- Separate match confidence from risk severity.
- Distinguish breach occurrence date from discovery date.
- Treat names and usernames as weak identifiers unless independently verified.
- Keep sensitive identifiers and findings out of application logs.
- Apply short-lived free-investigation retention and explicit deletion controls.
- Public availability of a dataset does not itself grant permission to collect, process, retain or republish it.

See [docs/architecture.md](docs/architecture.md), [docs/data-classification.md](docs/data-classification.md), [docs/retention-policy.md](docs/retention-policy.md) and [docs/security-baseline.md](docs/security-baseline.md).

## Development

Run tests inside the API container:

```bash
docker compose run --rm api pytest
```

This is an early scaffold, not a security-certified or production-ready service. Complete a privacy impact assessment, threat model, source-rights assessment and independent security review before onboarding real users.
