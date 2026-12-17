# Evidence Tiers, Fix List and Scan Flow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A signed-in person with verified identifiers and declared services gets an honest, tiered exposure report, a prioritised fix list they can tick off, and a re-check that shows progress.

**Architecture:** Build on the matcher already on `main` (`account_exposure_api.py`, PR #66). First preserve broad public-claim categories and repair category-specific remediation. Add a separate pure `claim_interpretation.py` module with its own broad-category rules and hard severity/action caps; do not call or modify `risk_interpretation`. Then label reports with evidence tiers and persist claim actions as a per-account checklist plus one snapshot per explicit re-check. UI is updated on the existing pages.

**Tech Stack:** Cloudflare Python Worker, FastAPI, D1, pytest with `FakeD1` and the stubbed `workers` module (`apps/cloudflare/tests/conftest.py`), plain HTML/JS.

**Spec:** `docs/superpowers/specs/2026-12-17-exposure-matching-architecture-design.md` (this plan covers its build-order steps 0 to 2; `org_query`, `org_claim_code` and the ingestion extension get separate plans afterwards).

## Global Constraints

- Base on current `main` (after PR #66). The older plan `2026-12-14-scan-and-fix-list.md` is superseded.
- Synthetic data only; no real provider adapter, crawler or stolen-data handling.
- No raw identifiers in logs or DB; checklist and snapshot rows hold playbook action ids, risk ids and severities only, never service names or domains.
- Evidence tiers: T1 = account declared + approved public incident claim associated with the declared service domain; T2 = T1 + any broad claimed category. An organisation-only category (such as `business_information`) still makes T2 but creates no customer action. T3 is reserved (interface only, nothing produces it yet). T1/T2 are possible claims, not confirmed individual matches. Their separate claim interpretation is capped at severity `medium`; no action has priority 1. A single source is not described as corroborated.
- Wording: never "probably affected", "your data was found", or "dark web" in API copy or UI. Reports keep `individual_record_inclusion: "not_confirmed"`. No ads on results pages.
- Exposure detail needs a fresh step-up code (`require_recent_reauthentication(session)`, 5 minutes). Foreign objects return 404. State-changing routes call `require_same_origin(request)`.
- Tests: `cd apps/cloudflare && python3 -m pytest tests -q`; extra `TestClient`s must send `Origin: https://testserver`.
- Next migrations: `0038` adds source independence groups; `0039` creates checklist and snapshot tables. Do not add fabricated Claude co-author or session trailers to commits.

## Review Focus

1. A verified email that belongs to another account cannot be used through the Webz diagnostic, and the provider is not called (Task 0).
2. Broad claim categories are preserved without mapping to specific personal-data classes; a report with only `unknown` is T1 (Task 1).
3. Every subset of the nine broad categories stays at or below medium severity, has no priority-1 action, and emits no specific personal-data risk or action (Task 1).
4. A single-source leak-site claim is labelled `single_source`, never corroborated or independent; separate source IDs sharing an independence group are `multiple_sources` (Task 1).
5. Declared service with no claims: empty report, empty today list, copy "No public incident claims found for the services you declared. This is not a guarantee." never "safe" (Tasks 1 and 4).
6. Removing a declared service resolves its checklist items on the next re-check without deleting ticked ones (Task 2).
7. Reading the checklist without a fresh step-up returns 428; another account's item id returns 404 and changes nothing (Task 2).
8. Checklist and snapshot rows contain no service name or domain (Tasks 2 and 3).

---

### Task 0: Close out the Webz gate

**Files:** Test: `apps/cloudflare/tests/test_verified_account_matching.py`

**Consumes:** `/v1/sources/webz/test`, `_profile` and `_verify` helpers in that test file.

- [x] Regression tests added in PR #67 for cross-account and unrelated-email Webz attempts; provider fetch is asserted not to run.
- [x] PR #67 merged to `main` and deployed (user-confirmed).
- [ ] Cloudflare Workers Builds integration check: inspect the Dashboard build log and resolve or document the external build-check failure; do not confuse it with passing application tests.

### Task 1: Evidence tiers and interpretation

**Files:**
- Modify: `apps/cloudflare/src/account_exposure_api.py`, `apps/cloudflare/src/source_governance_api.py`, `apps/cloudflare/src/main.py`
- Create: `apps/cloudflare/src/claim_interpretation.py`
- Test: `apps/cloudflare/tests/test_evidence_tiers.py`, `apps/cloudflare/tests/test_claim_interpretation.py`
- Migration: `apps/cloudflare/migrations/0038_source_independence_groups.sql`

**Interfaces:**
- Produces:
  - `async def build_reports(db, account_id: str) -> list[dict]`: the report-building body of `list_exposure_reports`, extracted with no behaviour change (the route keeps its step-up check and calls this).
  - Preserve the claim pipeline's broad `DATA_CATEGORIES` through report grouping; do not pass them through `normalise_data_classes`. Fix `_remediation` to recognise the broad keys.
  - `def evidence_tier(report: dict) -> str` returning `"T1"` when categories are only `["unknown"]`, else `"T2"`. T1 does not require corroboration.
  - Migration adds nullable `independence_group`, `independence_reviewed_at`, `independence_reviewed_by`; backfill group to `source_id` provisionally. Do not set defaults in either INSERT in `source_governance_api.py`; all reads use `COALESCE(independence_group, source_id)`.
  - Keep `distinct_source_count` as contributing source-ID count; add `distinct_group_count` and `all_contributors_reviewed` over the same approved, enabled, permitted-purpose, `new`/`updated` rows as the current matcher query. One ID = `single_source`; multiple IDs in one group = `multiple_sources`; multiple groups with any unreviewed contributor = `multiple_sources`; at least two groups with all reviewed = `independent_publishers`. Add admin-session `POST /v1/admin/sources/{source_id}/independence` in `main.py`, logic in `source_governance_api.py`, using `require_admin` and same-origin. Reviewer comes from session, not body. Payload `{independence_group, reviewed: bool}`; safe-ID validation. Changed/true sets fresh markers; changed/false clears; unchanged/true sets; unchanged/false no-op. Audit `source_independence_reviewed` records old/new group, reviewer/time. It cannot enable a source.
  - `def interpret_claims(reports: list[dict], today=None) -> dict` in `claim_interpretation.py`: pure rules over broad categories only. Output shape: `{version, kind: "public_claim_interpretation", overall: "none"|"low"|"medium", risks: [{id: "possible_*", severity, claim_category, title, why}], actions: [{id: "claim_*", priority: 2|3, title, why, steps, links, triggered_by}], notes: [string], match_basis, individual_record_inclusion}`; confidence is per report, not global. No `confidence` key, `accounts` list or `matched` wording. Organisation-only categories appear in `notes` only. `build_reports` computes per-report `claim_confidence` from the highest reviewer score among only approved, enabled, permitted-purpose sources with `new`/`updated` observations. Bands: low 0–54, moderate 55–79, high 80–100. Exclude unapproved/disabled/ineligible sources even if their score is higher. Gate actions per report; low-band report gets only its notice action even beside a high-band report. Dedupe risk IDs by category. No exact `confidence` key anywhere in `/v1/exposure-reports` JSON. `MAX_CLAIM_SEVERITY="medium"`; priority never 1.
  - Stable persisted action IDs/priorities: authentication → `possible_authentication_data` medium; `claim_read_notice` (2), `claim_enable_mfa` (3), `claim_conditional_password_change` (2); financial → `possible_financial_information` medium; `claim_monitor_statements` (2), `claim_contact_bank_if_card_details_used` (2); contact → `possible_contact_information` low; `claim_watch_for_targeted_scams` (3), `claim_verify_unexpected_requests` (3); personal → `possible_personal_information` low; `claim_read_notice` (2), `claim_contact_idcare_if_documents_confirmed` (3); unknown → `possible_unknown_claim` low; `claim_read_notice` (2). Organisation-only categories produce a note only. Low-band report gets only `claim_read_notice` (2).
  - Conditional password step starts exactly `If the organisation confirms customer credentials were affected: change your password on that service and anywhere you reused it.` Remove legacy `remediation` or generate it from the same table. Recursively scan all response strings (titles, why, steps, notes, remediation) for password, passcode, credential(s) and login; any password-change instruction must carry the exact conditional prefix.
  - `risk_interpretation.py` remains unchanged. Do not create `reports_to_findings`, do not pass claim confidence as match confidence, and do not add a severity-cap parameter to the existing interpreter.
  - `/v1/exposure-reports` response gains per-report `evidence_tier` and `corroboration`, plus top-level `interpretation` from `interpret_claims`. Existing specific-investigation behaviour is untouched.

- [ ] **Step 1: Write failing tests first for the live bug**: `test_matcher_preserves_broad_categories`, `test_claim_and_specific_vocabularies_do_not_overlap`, and `_remediation` coverage for every broad category. Confirm existing output currently collapses every public claim category to `unknown`.
- [ ] **Step 2: Before creating migration 0038, re-check the current main migration directory and open PRs for a competing 0038; if another session has claimed it, choose the next free sequential number and update all plan references. PR #8's stale migration 0015 must be renumbered when that PR is rebased; do not use its stale number as evidence that 0038 is free.**
- [ ] **Step 3: Add source independence migration and reviewed-group administration**. Add nullable `independence_group`, `independence_reviewed_at`, `independence_reviewed_by`; backfill only provisional `independence_group=source_id`. Do not set defaults in either source-registry INSERT in `source_governance_api.py`. Every matcher query uses `COALESCE(independence_group, source_id)`. Add admin-session `POST /v1/admin/sources/{source_id}/independence` in `main.py`, logic in `source_governance_api.py`, following `/v1/admin/sources/{id}/activate`, `require_admin` and same-origin enforcement. Reviewer is taken from the session, never request body. Payload `{independence_group, reviewed: bool}` with safe-ID validation. Changed group + reviewed=true sets fresh markers; changed + false clears markers; unchanged + true sets markers; unchanged + false is a no-op. Audit event `source_independence_reviewed` records old/new group, reviewer and time. Test non-admin 403, missing Origin 403, audit row written, no source enablement, and the corroboration truth table.
- [ ] **Step 4: Add claim interpretation tests**: `test_unknown_only_report_is_t1`, `test_known_categories_report_is_t2`, `test_organisation_only_category_is_t2_without_customer_action`, `test_no_report_is_not_labelled_t3`, `test_every_category_subset_stays_capped` (derive the subset count from `len(DATA_CATEGORIES)`, not a hard-coded 512; never above medium and no priority 1), `test_broad_categories_never_emit_specific_risks_or_actions` (all emitted action IDs start with `claim_` and are disjoint from specific playbook IDs; dynamically scan `risk_interpretation.py` for `add("…"` IDs so newly added specific IDs are included), `test_all_categories_together_still_no_identity_fraud_kit`, `test_organisation_only_categories_create_no_customer_actions`, `test_output_contains_no_specific_class_names`, `test_single_source_is_not_labelled_corroborated`, `test_low_band_claim_gets_notice_action_only`, and `test_claim_interpretation_has_no_match_confidence_key` (recursive assertion: no exact `confidence` key anywhere in `/v1/exposure-reports` JSON; per-report `claim_confidence` excludes unapproved/higher-score source and uses `moderate` for 55–79), `test_low_band_incident_actions_are_gated_independently` (low-band incident beside high-band incident), `test_authentication_steps_are_conditional` (recursive full-response string scan covers risk/action titles, why, legacy remediation, notes; terms password/passcode/credential(s)/login), and `test_customer_message_says_claim_not_report`. Also add `test_unreviewed_default_groups_are_not_independent`, `test_two_ids_in_one_group_are_multiple_sources`, `test_two_reviewed_groups_are_independent_publishers`, and truth-table coverage where two groups with one unreviewed contributor gives `multiple_sources`. Add route tests: non-admin 403, missing Origin 403, audit row written, and no source enablement. The broad-category guard must assert every action ID starts `claim_` and is disjoint from the specific playbook IDs; derive the specific-ID set from every `add("…"` call in `risk_interpretation.py` so future playbook IDs are included automatically.
- [ ] **Step 5: Extract** `build_reports`; run the full suite, expect all existing tests pass.
- [ ] **Step 6: Implement** `evidence_tier`, `claim_interpretation.interpret_claims`, the category-preservation fix and `_remediation` keys, and add `evidence_tier`, `corroboration` and `interpretation` to the route response. Change the existing customer-facing `customer_message` to say "incident claim", not "incident report". Do not alter `risk_interpretation`.
- [ ] **Step 7: Run** the full suite, including existing specific-class interpretation tests; expected all pass.
- [ ] **Step 8: Commit** `Add evidence tiers and separate claim interpretation`.

### Task 2: Persistent checklist, re-check and progress

**Files:**
- Create: `apps/cloudflare/migrations/0039_action_items_and_snapshots.sql`, `apps/cloudflare/src/checklist.py`, `apps/cloudflare/tests/test_checklist.py`
- Modify: `apps/cloudflare/src/main.py` (include router and extend `expire_results`)

**Interfaces:**
- Consumes: `build_reports`, `interpret_claims` (Task 1), `current_session`, `require_recent_reauthentication`, `require_same_origin`, `audit`.
- Produces:
  - Tables `action_items(id, account_id REFERENCES accounts ON DELETE CASCADE, action_id, status CHECK IN ('open','done','resolved_by_scan'), created_at, updated_at, done_at, expires_at, UNIQUE(account_id, action_id))` and `scan_snapshots(id, account_id REFERENCES accounts ON DELETE CASCADE, overall, risk_ids_json, open_actions, created_at, expires_at)`. Expiry 90 days (my call; no identifiers or service names stored), swept in `expire_results`.
  - `async def sync_action_items(db, account_id: str, actions: list[dict]) -> None`: new actions `open`; untriggered `open` become `resolved_by_scan`; `done` untouched; retriggered `resolved_by_scan` reopens.
  - `async def list_action_items(db, account_id: str, actions: list[dict]) -> dict` returning `{"items": [...], "today": first 3 open by priority, "open_count": int}`.
  - `async def record_snapshot(db, account_id: str, interpretation: dict, open_actions: int) -> None`; `def progress_trend(snapshots: list[dict]) -> str` returning `first_scan|improved|unchanged|worse` (severity order, then risk count).
  - Routes: `GET /v1/checklist` (step-up; stored items plus `today`), `POST /v1/checklist/rescan` (step-up, same origin; recompute from reports, sync, snapshot, return checklist and `trend`), `PATCH /v1/checklist/{action_id}` body `{"done": bool}` (session only, same origin, 404 for others).

- [ ] **Step 1: Write failing tests**: sync (`test_sync_creates_open_items`, `test_resync_resolves_untriggered_open_item`, `test_done_items_survive_resync`, `test_retriggered_item_reopens`), routes (`test_get_checklist_requires_step_up_428`, `test_patch_marks_done`, `test_patch_other_accounts_item_404_and_unchanged`, `test_patch_requires_same_origin`, `test_unauthenticated_401`), progress (`test_first_scan_trend`, `test_trend_improved_when_service_removed`, `test_trend_worse_when_new_risk`, `test_trend_unchanged`), privacy (`test_rows_hold_no_service_name_or_domain`, `test_snapshots_scoped_to_account`).
- [ ] **Step 2: Run** `python3 -m pytest tests/test_checklist.py -q`. Expected: FAIL.
- [ ] **Step 3: Write** the migration and `checklist.py` with the signatures above; add the routes and the expiry sweep.
- [ ] **Step 4: Run** the full suite. Expected: all pass.
- [ ] **Step 5: Commit** `Add persistent fix list, re-check and progress`.

### Task 3: Honest coverage copy

**Files:**
- Modify: `apps/cloudflare/src/account_exposure_api.py`
- Test: `apps/cloudflare/tests/test_coverage_copy.py`

**Interfaces:**
- Builder calls: define `progress_trend` ordering explicitly as `none < low < medium`, separate from the specific playbook `SEVERITY_ORDER`. Build maximal synthetic findings, run `risk_interpretation.interpret`, dynamically collect risk/action IDs, and assert the set is non-empty and includes `credit_ban` before using it as the forbidden-ID set. Audit forbidden phrases and stale “incident report” copy across API and `index.html`, `account.html`, FAQ, privacy and terms pages; replace “fictional test fixtures only” wording that is now out of date.
- Produces: `COVERAGE_STATEMENT` (constant) included in `/v1/exposure-reports` and `/v1/checklist` as `coverage`: "Based on public incident claims about the services you tell us you use. We can't see whether your own record was included."; and `NO_REPORTS_MESSAGE` = "No public incident claims found for the services you declared. This is not a guarantee."

- [ ] **Step 1: Write failing tests**: `test_coverage_present_on_reports_and_checklist`, `test_no_reports_message_when_empty`, `test_api_copy_never_contains_forbidden_phrases` (assert none of `probably affected`, `dark web`, `your data was found`, `you are safe` appear in any response body, including the synthetic fixtures).
- [ ] **Step 2: Run** the file. Expected: FAIL.
- [ ] **Step 3: Implement** the constants and wire them in.
- [ ] **Step 4: Run** the full suite. Expected: all pass.
- [ ] **Step 5: Commit** `Add honest coverage statement`.

### Task 4: One-page flow in the UI

**Files:** Modify `apps/cloudflare/public/account.html`, `apps/cloudflare/public/index.html`; Create `apps/cloudflare/public/services.json`; Test: `apps/cloudflare/tests/test_public_ui.py`

**Interfaces:**
- Consumes: `/v1/auth/*`, `/v1/identity-profiles`, verification routes, `/v1/account-services`, `/v1/exposure-reports`, `/v1/checklist`, `/v1/checklist/rescan`, `PATCH /v1/checklist/{action_id}`.
- Produces: `services.json`, a hand-maintained list of common Australian services as `{"name": str, "domain": str}` (names and domains only, no incident data; verify each domain before committing).

- [ ] **Step 1: Extend** `test_public_ui.py` to assert: `account.html` contains elements `checklist`, `today`, `coverage`, `recheck`, `progress`, and `services.json` is valid JSON with unique domains and no key other than `name` and `domain`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_public_ui.py -q`. Expected: FAIL.
- [ ] **Step 3: Build the dashboard flow** in `account.html`: sign in, verify email (existing flow), quick-add services from `services.json` chips, results with `coverage`, "Do these today" (the `today` list), full list with tick boxes calling `PATCH`, a "Re-check" button calling `rescan`, and a progress line from `trend`. Zero results show `NO_REPORTS_MESSAGE`. Build DOM with `textContent`/the page's existing helpers, never `innerHTML` with server data. Step-up expiry (428) prompts for a new code.
- [ ] **Step 4: Verify**: `node --check` the extracted script; run a Playwright smoke test on a local server with a synthetic account (no console errors; tick persists after reload; page text has none of the forbidden phrases).
- [ ] **Step 5: Run** the full suite. Expected: all pass.
- [ ] **Step 6: Commit** `Build the one-page exposure and fix list flow`.

### Task 5: Docs and deploy check

**Files:** Create `docs/evidence-tiers-and-fix-list.md`; Modify `docs/retention-policy.md`, `docs/verified-account-incident-matching.md`, `README.md` (status section now says synthetic-only and no real delivery, which is out of date)

- [ ] **Step 1: Write** the doc: tiers, wording rules, endpoints, what is stored, retention (90 days for checklist and snapshots).
- [ ] **Step 2: Update** the retention policy, matching doc and README status.
- [ ] **Step 3: Deploy check** after merge: migrations 0038 and 0039 apply, `checklist.py` imports in the deployed Worker (fold into `main.py` if the build reports an import error), and the Workers Builds check is green.
- [ ] **Step 4: Commit** `Document evidence tiers and fix list`.

## Open decisions for Remi
- Login email as an auto-verified identifier (one fewer code) would require storing the account and identifier fingerprints on the same short-lived challenge row, which weakens their deliberate separation. This plan keeps the existing explicit verification. Decide later.
- 90 day retention for checklist and snapshots is my call.

## Self-review
- Spec coverage: steps 0 to 2 of the approved order (Webz test, tiers and interpretation, checklist, progress, scan flow, coverage wording). Steps 3 to 5 (`org_query`, claim codes, ingestion extension) need their own plans; PR #8 controls must be rebased first.
- Types: `build_reports`, `evidence_tier`, `interpret_claims`, `sync_action_items`, `list_action_items`, `record_snapshot`, `progress_trend` are defined once and reused consistently. Task 2 consumes `interpret_claims` only; `reports_to_findings` and `interpret(severity_cap)` are prohibited.
- Proportion: five code tasks, signatures and tests only.
- Task 2 uses only `interpret_claims(...)` output and its `actions` list for checklist persistence; there is no `reports_to_findings` bridge and no call to `risk_interpretation.interpret`.
- The public-facing coverage, empty-state and customer message strings consistently say `incident claim`, never `incident report`. The authentication guard recursively checks every response string for password/passcode/credential/login wording.
