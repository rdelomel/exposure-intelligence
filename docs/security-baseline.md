# Security baseline

## Current development controls

The private Cloudflare MVP implements:
- Passwordless synthetic email-code login with HMAC-digested one-time challenges.
- HMAC-digested session tokens, Secure/HttpOnly/SameSite=Strict cookies, idle and absolute expiry, and server-side revocation.
- Account-level object authorisation for profiles, investigations and their child resources.
- Exact same-origin checks for state-changing browser routes.
- Atomic D1 fixed-window rate-limit consumption.
- Application audit events that exclude raw identifiers, codes and finding content.
- Synthetic-only delivery and source fixtures.
- Four-hour ephemeral retention for investigations and identity profiles.

Cloudflare Access remains enabled as a development perimeter. It is not a substitute for application-level authentication or object-level authorisation.

## Before real users or real exposure data

- Complete a privacy impact assessment and data-flow inventory.
- Complete a threat model covering enumeration, account takeover, insider access, source poisoning, data leakage, cross-tenant access and denial of service.
- Obtain legal review of the service model and each intelligence source's permitted use.
- Confirm actual database and processing locations, subprocessors and cross-border disclosures. Smart Placement is not a residency guarantee.
- Configure a separate production Worker, D1 database, variables and secrets. Never share the development database.
- Integrate a real email/SMS provider only after provider-region and contractual review.
- Disable development verification-code responses and verify fail-closed behaviour.
- Complete independent security review and penetration testing appropriate to launch scope.
- Define incident response, customer support, deletion and breach notification procedures.

## Application controls

- TLS for all external connections.
- Encrypt sensitive data at rest and restrict database access.
- Store HMAC keys and other secrets in a managed secret store, not source control or database rows.
- Apply rate limits and anti-enumeration controls to authentication, ownership challenges and investigations.
- Apply object-level authorisation to every investigation, profile, relationship, challenge and finding.
- Require same-origin validation on all state-changing browser routes; retain SameSite cookies as defence in depth.
- Validate and safely parse all source data as untrusted input.
- Audit sensitive access and administrative actions without logging sensitive payloads.
- Review relationship decisions under an explicit evidence standard; channel ownership alone is not common-person proof.

## Logging and telemetry

- Never log raw identifiers, finding content, credentials, verification codes, cookies or tokens.
- Use opaque correlation IDs and exception classes only.
- Keep third-party analytics and advertising scripts off sensitive result pages.
- Restrict log access and define platform log/trace retention.
- The current Wrangler configuration samples logs/traces and disables automatic invocation logs. Reassess sampling and persistence before production.

## Source adapter gate

Every adapter must document:
- Source owner and provenance.
- Access method and authorisation.
- Permitted purpose, collection, processing, retention and display.
- Rate limits and operational constraints.
- Data fields returned and minimisation strategy.
- Confidence limitations and known false-positive risks.
- Contact and takedown process.

Tor accessibility or public availability does not by itself establish lawful permission to collect, process, retain or republish personal information.

## Incident readiness

Prepare an incident response plan, access revocation process, backup recovery procedures, breach assessment workflow and customer communications before launch.
