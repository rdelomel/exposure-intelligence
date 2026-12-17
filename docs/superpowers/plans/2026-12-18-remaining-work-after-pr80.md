# Remaining Work After PR #80 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the gaps between `main` (origin/main at 3b4eb6d, PRs #66-#82) and the approved architecture, in the approved order, without accepting any real dataset.

**Architecture:** Layers A/B/C and tiers T1-T3 as in the spec. Steps 0-2 and the registration/claim-code/history halves of steps 3-4 are built. This plan covers what is left: hardening what shipped, the live `org_query` protocol, org-authenticated claim codes, T3 interpretation, and the ingestion skeleton extension.

**Tech Stack:** Cloudflare Python Worker (Pyodide), FastAPI, D1; tests `cd apps/cloudflare && python3 -m pytest tests -q` (457 pass on main).

**Spec:** `docs/superpowers/specs/2026-12-17-exposure-matching-architecture-design.md`

## Status of the approved order (verified against main)

| Step | State | Where |
|---|---|---|
| 0 Webz gate + cross-account tests | Code done (#66, #67). Deployment itself succeeded; the GitHub Workers Builds check reports failed and is investigated separately (decision 9) | - |
| 1 Tiers, claim interpretation, independence | Done (#68-#75) | `claim_interpretation.py`, `account_exposure_api.py`, migration 0038 |
| 2 Fix list, progress, re-check history | Done (#74, #76) | migrations 0039, 0042; `customer_incident_history_api.py`. Deviation accepted: history tracks claim changes (new / changed / continuing / not_currently_observed), not "risk improved". Absence is never "resolved". |
| 2 Scan flow and coverage wording | Copy audit in #81; verify in Task 7 | - |
| 3 `org_query` | **Registration and contract only** (#72, #77). No live protocol | `org_query_api.py`, migration 0040 |
| 4 `org_claim_code` | Admin-mediated pilot (#73) | `org_claim_code_api.py`, migration 0041 |
| 5 Ingestion skeleton | Not started | - |
| Research-worker guards | Done (#78-#80); PR #8 closed | `incident_source_runtime_controls.py`, migration 0043 |

## Approval decisions (Remi, 2026-12-18) - binding on all tasks

1. **Snapshots (Task 3):** remove service names and domains from stored snapshots. Keep only opaque identifiers, incident references, comparison states and minimal counts. Retention stays 90 days. Resolve display names at read time; a deleted service shows a neutral label and its information is never restored.
2. **Org registration retention (Task 7):** default 12 months after the registration decision. Active registrations are reviewed periodically and never auto-expire solely on age. Representative email is minimised separately, encrypted while operationally necessary, and deleted when no longer required.
3. **Claim codes (Task 4):** admin-issued issuance is disabled (off by default, unreachable in production) until organisation-authenticated issuance ships. No administrator-entered recipient identifiers and no customer lookup oracle.
4. **org_query (Task 5):** live organisation checks stay disabled until the signed, consent-based, replay-protected protocol is complete.
5. **T3 (Task 6):** preserve the T1/T2/T3 distinction. Only T3 may be eligible for high/critical assessment, never automatically.
6. **Hardening (Tasks 1, 2, 7):** atomic redemption and daily re-check limits, constant-time digest comparison, one shared auth helper module, representative-email retention.
7. **Crawler and source expansion stays paused** until this plan is implemented and reviewed.
8. **No automatic merge or deploy.** Tasks run in order, one reviewable draft PR per bounded milestone, migrations from 0044.
9. **CI:** the earlier Cloudflare deployment log showed a successful deployment while the GitHub Workers Builds check showed failed. Investigate the integration check separately; do not treat it as a deployment failure or as blocking.

## Global Constraints

- Synthetic data only. No real personal identifiers in development. HMAC secrets and API tokens are never committed or shared.
- Never display passwords, stolen values or masked fragments. No ads on findings pages.
- Banned wording: "probably affected", "your data was found", "dark web" (until a licensed feed is live), "you are safe". Use "incident claim", never "incident report".
- T3 wording is exactly "The organisation reports that your record was included."
- Matching runs only on the signed-in account's own verified identifiers. No admin or test route may query an unverified identifier or look up customers by identifier. No raw identifiers in logs, DB or adapters. No names, DOB or addresses as match keys.
- Broad `DATA_CATEGORIES` and specific `risk_interpretation.DATA_CLASSES` are never bridged by inference. Claim confidence is `claim_confidence`, never `confidence`.
- Do not add Claude co-author or session trailers to commits.
- PRs: `gh pr create` is blocked; use `gh api repos/rdelomel/exposure-intelligence/pulls -f ... -F draft=true`.
- Migrations continue from 0044.

## Review Focus

- A forwarded or shared claim code is redeemed by a different account: must fail without revealing which check failed.
- An admin issuing a code must not learn whether any customer holds the supplied identifier.
- Replayed, stale or out-of-order org_query responses must be rejected.
- An org returning categories outside the controlled vocabulary or URLs/HTML must be rejected.
- Deleting a declared service must remove service names/domains from derived rows.
- Concurrent re-checks or redemption attempts must not exceed their limits.

---

### Task 1: Shared admin and session helpers, constant-time compares

**Why:** `current_session`, `_same_origin`, `require_admin`, `_normalise`, `_identifier_fingerprint`, `_current_key_version` are copied across `org_query_api.py` and `org_claim_code_api.py`; drift risk on security code. DNS challenge digest uses `==`.

**Files:** Create `apps/cloudflare/src/org_common.py`; modify `org_query_api.py`, `org_claim_code_api.py`; test `tests/test_org_common.py`.

**Interfaces:** Produces `org_common.current_session(request)`, `same_origin(request)`, `require_admin(request) -> dict` (admin allowlist + fresh step-up), `normalise_identifier(kind, value)`, `identifier_fingerprints(kind, value, db)` (all active key versions), `constant_time_equals(a, b) -> bool`.

- [ ] Step 1: Failing tests: `test_require_admin_rejects_stale_stepup`, `test_require_admin_rejects_non_allowlisted`, `test_same_origin_rejects_foreign_origin`, `test_constant_time_equals_used_for_dns_challenge` (patch `hmac.compare_digest`, assert called).
- [ ] Step 2: Run; expect FAIL (module missing).
- [ ] Step 3: Move helpers into `org_common.py` unchanged in behaviour; both org modules import them; DNS digest compare uses `hmac.compare_digest`.
- [ ] Step 4: Full suite passes (457+ new).
- [ ] Step 5: Commit.

### Task 2: Atomic attempt and re-check limits

**Files:** modify `org_claim_code_api.py`, `customer_incident_history_api.py`; migrations `0044_rate_limit_counters.sql` if a counter table is needed; tests in existing files.

**Interfaces:** Produces `consume_rate_slot(db, scope, subject, window_seconds, limit) -> bool` using a single `INSERT … SELECT … WHERE (SELECT COUNT(*) …) < ?` statement and checking rows changed.

- [ ] Step 1: Failing tests `test_redeem_attempt_limit_is_atomic_under_interleaving` and `test_recheck_daily_limit_is_atomic` using FakeD1 with an interleaving hook between check and insert.
- [ ] Step 2: Run; expect FAIL.
- [ ] Step 3: Implement `consume_rate_slot` and use it for the 10/h redeem limit and the 10/day re-check limit.
- [ ] Step 4: Suite passes. Step 5: Commit.

### Task 3: Snapshot field minimisation and purge on service deletion

**Decision (default, Remi may override):** snapshots store `report_id`, `organisation`, band, corroboration, categories. They do not store `service` or `service_domain`. Display names are re-joined at read time from the live declared service, so deleting a service removes the name from history views.

**Files:** modify `customer_incident_history_api.py` (`_snapshot_report`, history read), new migration `0045_snapshot_service_fields_purge.sql` that nulls existing `service`/`service_domain` inside `reports_json`/`changes_json` is not feasible in SQL on D1 JSON blobs reliably, so instead delete snapshots older than the migration and let baselines re-form; test `tests/test_customer_incident_history.py`.

- [ ] Step 1: Failing tests `test_snapshot_rows_contain_no_service_name_or_domain` (scan raw `reports_json`/`changes_json`), `test_history_after_service_deletion_has_no_service_name`.
- [ ] Step 2: Run; expect FAIL.
- [ ] Step 3: Implement; migration clears existing snapshots (documented in the migration header and PR body).
- [ ] Step 4: Suite passes. Step 5: Commit.

### Task 4: Org-authenticated claim-code issuance (remove admin identifier lookup)

**Problem:** issuance takes a raw recipient identifier from an admin and scans all verified identifiers of that kind, computing an HMAC per row. That is an admin lookup oracle, does not scale, and T3 rests on admin attestation rather than organisation authentication.

**Files:** modify `org_claim_code_api.py`; migration `0046_org_signing_keys.sql` (registered public key per registration, `key_id`, `status`, `created_at`, `revoked_at`); tests `tests/test_org_claim_code_api.py`.

**Interfaces:** Produces `POST /v1/org/claim-codes` (organisation-signed request, not admin session): body `{registration_id, incident_id, request_id, timestamp, nonce, categories[], recipient_binding?: {kind, tag}}` with an Ed25519 signature header and `key_id`. `recipient_binding.tag` is the org's keyed tag computed with the per-organisation-per-incident key from Task 5, so we never receive the raw identifier. At redemption, compare the tag against the redeemer's own verified identifiers computed under the same key (no customer lookup at issuance).

- [ ] Step 1: Failing tests: `test_issue_requires_valid_org_signature`, `test_issue_rejects_replayed_request_id`, `test_issue_rejects_timestamp_outside_window`, `test_issue_does_not_query_identifier_table` (assert zero SELECTs on `identity_identifiers`), `test_redeem_by_other_account_fails_uniformly`.
- [ ] Step 2: Run; expect FAIL.
- [ ] Step 3: Implement signature verification, nonce store with TTL, tag binding. Keep the admin issue route behind `claim_code_pilot_enabled`, default off, and disabled in production config until this task ships; remove it once the signed route is live.
- [ ] Step 4: Suite passes. Step 5: Commit.

### Task 5: org_query live protocol

**Files:** create `apps/cloudflare/src/org_query_client.py`, `tests/mock_org_server.py`, `tests/test_org_query_protocol.py`; modify `org_query_api.py`; migration `0047_org_query_keys_and_consent.sql` (per-organisation-per-incident matching key id, `org_query_consents`, `org_query_requests` with request id/nonce/status, no identifiers).

**Interfaces:** Produces `build_signed_request(registration, incident, identifier_kind, verified_identifier, consent_id) -> dict` (token `HMAC(org_incident_key, kind-separated normalised identifier)`, request_id, timestamp, nonce, consent id); `parse_signed_response(raw) -> OrgResponse` with strict schema `affected | not_found | unknown`, optional categories from the controlled T3 vocabulary (Task 6), bounded TTL; `POST /v1/org-query/checks` (step-up, same-origin, own verified identifier only, requires recorded consent).

- [ ] Step 1: Failing tests against the mock org server: `test_check_sends_token_not_identifier`, `test_response_with_unknown_category_rejected`, `test_response_with_url_or_html_rejected`, `test_stale_or_replayed_response_rejected`, `test_not_found_is_shown_as_organisation_statement_not_safety`, `test_check_requires_consent_record`, `test_per_org_and_per_person_caps`, `test_circuit_breaker_opens_after_three_failures` (reuse `incident_source_runtime_controls` pattern, keyed by registration id, separate from research tasks), `test_endpoint_redirect_refused`.
- [ ] Step 2: Run; expect FAIL.
- [ ] Step 3: Implement client with redirect refusal, timeout, uniform response timing. Live checks stay behind `enabled=0` default; approval never enables.
- [ ] Step 4: Add consent screen copy (frontend) naming the organisation and stating the organisation receives a pseudonymous check; decline path.
- [ ] Step 5: Suite passes. Step 6: Commit.

### Task 6: T3 vocabulary, interpretation and fix-list integration

**Problem:** redemptions are stored but never surface in reports, `interpret_claims` or the fix list. Claim-code `ALLOWED_CATEGORIES` is the broad vocabulary, so T3 cannot yet say more than T2.

**Files:** modify `claim_interpretation.py`, `account_exposure_api.py`, `org_claim_code_api.py`; test `tests/test_t3_interpretation.py`.

**Interfaces:** Produces `ORG_ATTRIBUTED_CLASSES` (controlled list of specific classes an organisation may attribute, separate from broad categories); `interpret_org_confirmation(redemption_or_response) -> list[Action]`. Severity high/critical is allowed only when the class is org-attributed and structured; it is eligible, never automatic. Wording "The organisation reports that your record was included."

- [ ] Step 1: Failing tests: `test_redemption_raises_report_to_tier_t3`, `test_t3_without_specific_class_stays_medium_cap`, `test_t3_specific_class_may_reach_high`, `test_no_inference_between_broad_and_specific`, `test_t3_actions_appear_in_fix_list_and_are_reconciled`, `test_t3_wording_exact`.
- [ ] Step 2: Run; expect FAIL.
- [ ] Step 3: Implement; fix-list actions from T3 use a `t3_` id prefix.
- [ ] Step 4: Suite passes. Step 5: Commit.

### Task 7: Retention, copy and documentation audit

**Files:** modify `main.py` sweeps, README, privacy and terms pages, `tests/test_copy_rules.py`.

- [ ] Step 1: Failing tests: `test_org_registrations_representative_email_purged_after_retention` (retention period set by Remi; default 12 months after decision), `test_admin_registration_list_excludes_challenge_digests_and_is_paginated`, `test_public_copy_contains_no_banned_phrases` (scan templates and API strings for the banned list and for "incident report").
- [ ] Step 2: Run; expect FAIL where copy or retention is missing.
- [ ] Step 3: Implement; update README/privacy/terms to describe tags, tiers, org checks, consent and the not-found wording.
- [ ] Step 4: Suite passes. Step 5: Commit.

### Task 8: Ingestion skeleton extension (step 5)

**Files:** modify the synthetic ingestion runner and signed import endpoint; migration `0048_ingestion_provenance.sql`; tests `tests/test_ingestion_gate.py`.

**Interfaces:** Produces modes `org_hashed_list` and `authorised_dataset`; provenance record (supplier, route, permission, dataset SHA-256, retention, takedown terms, counsel reference); `approve_run(run_id, approver)` requiring two distinct approvers; global kill switch.

- [ ] Step 1: Failing tests: `test_real_mode_rejected_without_provenance`, `test_run_requires_two_distinct_approvers`, `test_kill_switch_blocks_all_runs`, `test_runner_has_no_network_or_filesystem`, `test_org_hashed_list_stores_tags_only`.
- [ ] Step 2: Run; expect FAIL. Step 3: Implement; real data stays rejected regardless. Step 4: Suite passes. Step 5: Commit.

## Not in this plan (human actions)

- Dashboard log and fix for the failing Workers Builds check; confirm a green build.
- Send provider RFIs (SpyCloud, Constella, Webz.io) and the HIBP clause 2.1(a)(v) question.
- Privacy and cyber legal advice (ten counsel questions in the spec) before any real dataset.
- Brevo sender domain/DMARC; protect the `workers.dev` hostname with Cloudflare Access.
- Decide retention period for org registrations (Task 7) and whether snapshot minimisation (Task 3) is acceptable.

## Self-review

- Spec coverage: org_query steps (contract, registration done; keys, signing, replay, consent, mock, limits in Task 5), claim codes (Tasks 4, 6), ingestion (Task 8), counsel items (human). Webz closure depends on the build fix (human).
- The plan has no task that adds a crawler source; this remains blocked until Remi approves, consistent with the prior rule now satisfied (step 2 done).
