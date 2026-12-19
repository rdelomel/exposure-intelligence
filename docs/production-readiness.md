# Production readiness gates

**Status: production-configured and smoke-tested; not approved for real-user or real-intelligence release.** The Worker is configured with `ENVIRONMENT=production`, development verification codes disabled, and Brevo email delivery. Production smoke tests succeeded for health/readiness, the homepage, authentication challenge and verification, session issuance, admin access, logout, and session revocation. These checks do not establish independent security sign-off, Australian data residency, legal readiness, or permission to process real exposure data. The current configuration uses Worker `exposure-intelligence` and D1 `exposure-intelligence-db`; a separate production D1 database has not been evidenced.

## 1. Application and identity assurance

- [x] Passwordless email authentication and server-side sessions; development verification codes are disabled in the production configuration.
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

- [ ] Confirm/provision an isolated production Worker and D1 database if required. Current config binds `exposure-intelligence` to the existing `exposure-intelligence-db`; do not assume dev/prod data separation.
- [ ] Confirm the actual D1 database location/jurisdiction in Cloudflare and record evidence.
- [ ] Confirm processing locations and contractual terms for Cloudflare services, support, backups and subprocessors.
- [ ] Treat Smart Placement only as a latency feature, not proof of Australian data residency.
- [x] Production runtime variables are configured in root `wrangler.jsonc` (`ENVIRONMENT=production`, `ENABLE_DEV_VERIFICATION_CODES=false`, `DELIVERY_PROVIDER=brevo`). [ ] Independently verify required Worker secrets and bindings; secret values must never be committed or copied into chat.
- [x] Production environment is fail-closed for development verification (`ENVIRONMENT=production`, `ENABLE_DEV_VERIFICATION_CODES=false`). Brevo email delivery is configured; vendor/privacy/contract review remains open below.
- [ ] Verify backup, restore, access logging, alerting and incident-response procedures.

## 3. Privacy and legal

- [ ] Complete a privacy impact assessment and end-to-end data-flow inventory.
- [ ] Assess applicable Australian Privacy Act and Australian Privacy Principles obligations with qualified advice, including cross-border disclosure and security/deletion practices.
- [ ] Document collection notices, purposes, consent/authority, access/correction/deletion handling and retention.
- [ ] Assess whether the product's exposure matching, profiling and risk presentation create additional legal or consumer obligations.
- [ ] Review each source's licence, terms, authorisation, purpose limits, retention, display and takedown requirements.
- [ ] Do not treat public websites, dumps or Tor availability as permission to collect or republish personal information.

## 4. Delivery and customer operations

- [x] Brevo email delivery is configured and a verification-email smoke test succeeded. [ ] Complete provider contract, processing-region, subprocessor and privacy review. SMS delivery is not configured.
- [ ] Keep verification codes single-use, short-lived, rate-limited and out of logs.
- [ ] Define account support, compromised-account recovery and security incident communications.
- [ ] Define customer deletion and account closure workflows across databases, logs, backups and any future processors.
- [ ] Define support access controls and audit administrative access.

## 5. Data lifecycle and observability

- [x] Four-hour ephemeral TTL for development investigations and profiles.
- [x] Scheduled cleanup of expired application records.
- [x] Thirty-day application audit retention.
- [x] Wrangler observability sampling is configured (25% logs / 10% traces). **Invocation logs and log persistence are enabled** in `wrangler.jsonc`; confirm platform log retention and prove sensitive request data is not captured before real-user use.
- [ ] Confirm Cloudflare logs/traces/backups retention separately from application TTL.
- [ ] Demonstrate deletion and restore behaviour with automated operational tests.
- [ ] Ensure no sensitive request payloads, identifiers, codes, findings, tokens or cookies are sent to logs, analytics or third-party scripts.

## 6. Intelligence processing

- [x] Source-adapter interface and synthetic fixture adapter.
- [x] Source registry with permission, purpose, review and retention metadata is implemented. [ ] Complete source-specific legal/permission review and activation approval for every source used.
- [ ] Approved source agreements and legal basis for every live adapter.
- [ ] Threat model source poisoning, false positives, stale records and attribution errors.
- [ ] Design a separately operated processing service for long-running parsing and large-scale matching; do not overload the Worker request runtime.
- [ ] Ensure findings distinguish discovery date, breach date, source provenance, match confidence and severity.

## Release decision

A production release requires evidence that all relevant unchecked items are complete, reviewed and approved. This checklist is an engineering control register, not legal advice or a certification.


## Deployment evidence and boundaries

- The production smoke test is an operational check, not a penetration test or release approval.
- The root Wrangler configuration currently points to the named D1 database above. Its actual jurisdiction and whether it is isolated from any prior development data remain unverified.
- The production configuration has persistent invocation logs enabled. Application-level retention settings do not control Cloudflare platform logs, traces or backups.
- Public advisory and breach-report observation features are distinct from verified individual inclusion. Public claims must not be presented as confirmation that a customer's record was included.
- Organisation-side matching remains draft-only in PRs #91–#94 and is not approved for merge, deployment or activation. The migration-number collision has been corrected in the reported draft branch sequence (0045–0049); destructive-migration data-preservation, security fixes and final stack validation remain outstanding. Task 8 is draft PR #96 (migration 0050) and remains synthetic-only.
