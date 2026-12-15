# Tor research data handling, retention and audit review

**Review status:** engineering review completed; operational and legal sign-off outstanding.  
**Scope:** the Tor research collector, Cloudflare ingestion API, D1 research tables, NAS runner and Cloudflare observability configuration.  
**Collection boundary:** this review does not approve or enable any real source. The owned synthetic fixture remains the only authorised crawler test target.

## 1. Data observed in the current implementation

| Stage | Data handled | Current behaviour |
|---|---|---|
| Fetch | HTML response bytes | Held in collector process memory for parsing; response size is bounded per page. |
| Parse | Three allow-listed metadata fields | Extracts incident type, incident date and opaque source reference. It does not intentionally extract page text, credentials or personal records. |
| Fingerprint | Canonical URL SHA-256 | Stored as a document fingerprint. This is a URL-derived fingerprint, not a content hash. |
| Runner report | Target/run IDs, timestamps, status, page/byte counts, error code and observations | Sent to the authenticated Cloudflare API. |
| D1 run record | Run metadata and canonical payload digest | Stored in `research_collection_runs`. |
| D1 observation | Source ID/reference, fingerprint, incident type/date and observed timestamp | Stored in `research_observations`; no raw HTML/page-body column is defined. |

The API rejects unexpected observation fields, validates opaque references and fingerprints, enforces page/byte budgets, and uses a payload digest for idempotent run submission. The NAS runner does not receive D1 credentials.

## 2. Existing controls

- The global Tor research control is seeded disabled with the kill switch engaged.
- A live target must be enabled and joined to an enabled, approved `dark_web` source.
- Source permission basis, terms URL, authorisation reference, approver, approval timestamp and current source/target review dates are required.
- The origin must be a valid v3 onion HTTP origin; the configured start path must be inside an explicit allowed path prefix.
- Page count, depth, response bytes and request interval are bounded.
- The collector rejects redirects, out-of-scope links, query/fragment paths, encoded or ambiguous traversal paths, non-HTML responses and oversized pages.
- The collector only interprets the three documented metadata tags and does not persist raw page bodies.
- The dedicated synthetic-fixture endpoint accepts only the fixed fixture target and verifies that it remains disabled in the normal target registry.

## 3. Retention findings and gaps

### Implemented or declared

- The general application retention policy documents four-hour development investigation/profile expiry and 30-day application audit retention.
- The general cleanup process handles application investigation/profile records and application audit events.
- The source registry contains a `retention_policy` description field.

### Not yet enforced or evidenced for Tor research data

1. **No Tor-specific expiry:** the research run and observation schemas have no expiry/deletion timestamp or source-specific retention deadline.
2. **Policy text is not enforcement:** `source_registry.retention_policy` is descriptive metadata; the ingestion path does not interpret it or schedule deletion from it.
3. **No demonstrated cleanup:** no automated deletion of `research_collection_runs` or `research_observations` has been identified in the current Tor research implementation.
4. **No source-specific deletion workflow:** stricter source terms, takedown requests, or withdrawal of permission are not yet connected to deletion of existing observations.
5. **Backups and platform logs:** the general four-hour and 30-day application periods do not establish deletion from Cloudflare backups, persisted invocation logs, support systems or other platform-held copies.

**Decision:** do not collect from a real source until a source-specific retention period is approved and implemented, including deletion tests and documented treatment of backups/platform logs. Do not infer a universal retention period for Tor observations from the general application policy.

## 4. Audit and observability findings

- A run row provides an operational record of each submitted collection run, including target, times, status, counters, error code and payload digest.
- An observation row provides source provenance and observation time.
- The run schema does not record a human approver, approval reference snapshot, source permission version, or an immutable record of who changed source/target approval.
- The research API does not currently emit a dedicated audit event for target-list access, run ingestion, approval rejection, or source/target state changes.
- The NAS runner can print a bounded tail of Docker stderr on failure. Keep this diagnostic output free of response bodies, credentials, tokens and personal data; consider replacing raw stderr with classified error codes.
- Wrangler currently enables persisted invocation logs and sampling. Query-string redaction is enabled and trace persistence is disabled, but this does not prove that request/response bodies or all platform diagnostic data are absent from logs.

**Decision:** before a real-source pilot, add attributable approval/change audit events and collection access/run audit events, verify log redaction with a deliberately sensitive synthetic marker, and document platform log/backup retention from the deployed Cloudflare account settings.

## 5. Required actions before any real-source pilot

| Priority | Action | Exit evidence |
|---|---|---|
| P0 | Define and approve per-source retention periods and deletion triggers | Signed source assessment/authorisation and recorded retention value |
| P0 | Implement scheduled expiry/deletion for Tor runs and observations | Automated expiry, retry and partial-failure tests |
| P0 | Implement source withdrawal/takedown deletion workflow | Test proving affected observations and run-linked records are deleted or quarantined as required |
| P0 | Add attributable audit events for approval changes, target listing and collection runs | Tests for actor, source/target, action, timestamp and outcome; no sensitive payloads |
| P0 | Confirm Cloudflare invocation-log, analytics, backup and support retention | Evidence captured from deployed account settings and provider terms |
| P1 | Reduce failure diagnostics to safe classified codes | Test proving no response content, token or sensitive value reaches stderr |
| P1 | Add a synthetic canary test for log redaction and deletion | CI/operational test report |
| P1 | Review source-specific display, attribution and takedown obligations | Approved source-specific operating record |

## 6. Pilot gate

A real-source pilot remains **not authorised**. The gate is not satisfied by reachability, public accessibility, an HTTP 200 response, or a source candidate's presence in the registry.

Before a pilot, the source must have explicit documented permission for the proposed collection method and purpose, an approved narrow scope, a current review date, an agreed retention/deletion rule, and a named approver. The global kill switch must remain engaged until a separate explicit pilot authorisation and change plan are approved.

## 7. Review limitations

This is a repository-level engineering review. It does not inspect the live D1 contents, Cloudflare account-level log/backup settings, contractual terms, or legal basis for any third-party source. Those require account evidence and qualified legal/privacy review. This document is not a legal determination or certification.
