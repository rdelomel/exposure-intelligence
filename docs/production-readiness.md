# Production readiness gates

**Status: not production-ready.** The current deployment is a private synthetic-data development environment. This checklist records work that must be completed before real users or real exposure intelligence are introduced.

## 1. Application and identity assurance

- [x] Passwordless development authentication and server-side sessions.
- [x] Account-level object authorisation for profiles and investigations.
- [x] Same-origin validation for state-changing browser routes.
- [x] Atomic rate-limit consumption.
- [x] Audit events for security-relevant account/profile/investigation actions.
- [x] Separate identifier-channel ownership from person-level relationship assurance.
- [x] Reclassify legacy relationships previously marked verified from channel control alone.
- [ ] Review authentication threat model and test account recovery, email compromise and session revocation.
- [ ] Establish a documented relationship-evidence standard, human review, appeal/correction and withdrawal process.
- [ ] Complete independent application security review and penetration test.

## 2. Cloudflare environment and data location

- [ ] Create a separate production Worker and D1 database; do not reuse development data.
- [ ] Confirm the actual D1 database location/jurisdiction in Cloudflare and record evidence.
- [ ] Confirm processing locations and contractual terms for Cloudflare services, support, backups and subprocessors.
- [ ] Treat Smart Placement only as a latency feature, not proof of Australian data residency.
- [ ] Configure production variables, bindings and secrets independently. Wrangler environment variables and bindings are not inherited automatically.
- [ ] Set production to fail closed: `ENVIRONMENT=production`, development-code flag omitted/false, delivery provider null until approved.
- [ ] Verify backup, restore, access logging, alerting and incident-response procedures.

## 3. Privacy and legal

- [ ] Complete a privacy impact assessment and end-to-end data-flow inventory.
- [ ] Assess applicable Australian Privacy Act and Australian Privacy Principles obligations with qualified advice, including cross-border disclosure and security/deletion practices.
- [ ] Document collection notices, purposes, consent/authority, access/correction/deletion handling and retention.
- [ ] Assess whether the product's exposure matching, profiling and risk presentation create additional legal or consumer obligations.
- [ ] Review each source's licence, terms, authorisation, purpose limits, retention, display and takedown requirements.
- [ ] Do not treat public websites, dumps or Tor availability as permission to collect or republish personal information.

## 4. Delivery and customer operations

- [ ] Select and contract a real email/SMS provider only after confirming processing region, subprocessors and privacy terms.
- [ ] Keep verification codes single-use, short-lived, rate-limited and out of logs.
- [ ] Define account support, compromised-account recovery and security incident communications.
- [ ] Define customer deletion and account closure workflows across databases, logs, backups and any future processors.
- [ ] Define support access controls and audit administrative access.

## 5. Data lifecycle and observability

- [x] Four-hour ephemeral TTL for development investigations and profiles.
- [x] Scheduled cleanup of expired application records.
- [x] Thirty-day application audit retention.
- [x] Reduced observability sampling and disabled automatic invocation logs in Wrangler.
- [ ] Confirm Cloudflare logs/traces/backups retention separately from application TTL.
- [ ] Demonstrate deletion and restore behaviour with automated operational tests.
- [ ] Ensure no sensitive request payloads, identifiers, codes, findings, tokens or cookies are sent to logs, analytics or third-party scripts.

## 6. Intelligence processing

- [x] Source-adapter interface and synthetic fixture adapter.
- [ ] Source registry with permission and retention metadata.
- [ ] Approved source agreements and legal basis for every live adapter.
- [ ] Threat model source poisoning, false positives, stale records and attribution errors.
- [ ] Design a separately operated processing service for long-running parsing and large-scale matching; do not overload the Worker request runtime.
- [ ] Ensure findings distinguish discovery date, breach date, source provenance, match confidence and severity.

## Release decision

A production release requires evidence that all relevant unchecked items are complete, reviewed and approved. This checklist is an engineering control register, not legal advice or a certification.
