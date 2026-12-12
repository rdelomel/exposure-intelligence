# Security baseline

## Before real users or real exposure data

- Complete a privacy impact assessment and data-flow inventory.
- Complete a threat model covering enumeration, account takeover, insider access, source poisoning, data leakage and denial of service.
- Obtain legal review of the service model and each intelligence source's permitted use.
- Implement authentication, verified identifier ownership and object-level authorisation.
- Obtain an independent security review and penetration test appropriate to launch scope.

## Application controls

- TLS for all external connections.
- Encrypt sensitive data at rest and restrict database access.
- Store HMAC keys and other secrets in a managed secret store, not source control or database rows.
- Rate-limit investigation creation and verification attempts; prevent identifier enumeration.
- Apply object-level authorisation to every investigation and finding.
- Use secure session cookies, CSRF protections where applicable, and a restrictive Content Security Policy.
- Validate and safely parse all source data as untrusted input.
- Audit sensitive access and administrative actions.

## Logging and telemetry

- Never log raw identifiers, finding content, credentials or tokens.
- Use opaque correlation IDs.
- Keep third-party analytics and advertising scripts off sensitive result pages.
- Restrict log access and define log retention.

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
