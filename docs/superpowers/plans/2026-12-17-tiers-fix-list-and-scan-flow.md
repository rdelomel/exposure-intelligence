# Evidence Tiers, Fix List and Scan Flow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A signed-in person with verified identifiers and declared services gets an honest, tiered exposure report, a prioritised fix list they can tick off, and a re-check that shows progress.

**Architecture:** Build on the matcher already on `main` (`account_exposure_api.py`, PR #66). Extract report building into a function, label each report with an evidence tier, run it through `risk_interpretation` with a severity cap, and persist the resulting actions as a per-account checklist plus one snapshot per explicit re-check. UI is updated on the existing pages.

**Tech Stack:** Cloudflare Python Worker, FastAPI, D1, pytest with `FakeD1` and the stubbed `workers` module (`apps/cloudflare/tests/conftest.py`), plain HTML/JS.

**Spec:** `docs/superpowers/specs/2026-12-17-exposure-matching-architecture-design.md` (this plan covers its build-order steps 0 to 2; `org_query`, `org_claim_code` and the ingestion extension get separate plans afterwards).

## Global Constraints

- Base on current `main` (after PR #66). The older plan `2026-12-14-scan-and-fix-list.md` is superseded.
- Synthetic data only; no real provider adapter, crawler or stolen-data handling.
- No raw identifiers in logs or DB; checklist and snapshot rows hold playbook action ids, risk ids and severities only, never service names or domains.
- Evidence tiers: T1 account declared + incident corroborated; T2 = T1 + claimed categories; T3 is reserved (interface only, nothing produces it yet). T1/T2 are "possible" and capped at severity `medium`; never `critical` or `high`.
- Wording: never "probably affected", "your data was found", or "dark web" in API copy or UI. Reports keep `individual_record_inclusion: "not_confirmed"`. No ads on results pages.
- Exposure detail needs a fresh step-up code (`require_recent_reauthentication(session)`, 5 minutes). Foreign objects return 404. State-changing routes call `require_same_origin(request)`.
- Tests: `cd apps/cloudflare && python3 -m pytest tests -q`; extra `TestClient`s must send `Origin: https://testserver`.
- Next migrations are `0038` and later. Commits end with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_01LsETy4GLWyKtQsrARAu1QK`.

## Review Focus

1. A verified email that belongs to another account cannot be used through the Webz diagnostic, and the provider is not called (Task 0).
2. A report whose categories are only `unknown` is T1, produces no risk above `low`, and is never labelled T3 (Task 1).
3. Declared service with no claims: empty report, empty today list, copy "No public incident reports found for the services you declared. This is not a guarantee." never "safe" (Tasks 1 and 4).
4. Removing a declared service resolves its checklist items on the next re-check without deleting ticked ones (Task 2).
5. Reading the checklist without a fresh step-up returns 428; another account's item id returns 404 and changes nothing (Task 2).
6. Checklist and snapshot rows contain no service name or domain (Tasks 2 and 3).

---

### Task 0: Close out the Webz gate

**Files:** Test: `apps/cloudflare/tests/test_verified_account_matching.py`

**Consumes:** `/v1/sources/webz/test`, `_profile` and `_verify` helpers in that test file.

- [ ] **Step 1: Write failing/regression tests**: `test_webz_rejects_email_verified_on_another_account` (account A verifies `EMAIL`; account B, with step-up, posts `EMAIL`; assert 403 and the monkeypatched provider `fetch` was never called) and `test_webz_rejects_unrelated_email_even_when_account_has_another_verified_email`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_verified_account_matching.py -q`. Expected: pass (route already gates); if either fails, fix the route's ownership comparison in `main.py`.
- [ ] **Step 3: Human check (not code):** open the failing "Workers Builds" check for PR #66 in Cloudflare and record the cause in the PR; confirm the deploy works.
- [ ] **Step 4: Commit** `Test Webz ownership across accounts`.

### Task 1: Evidence tiers and interpretation

**Files:**
- Modify: `apps/cloudflare/src/account_exposure_api.py`, `apps/cloudflare/src/risk_interpretation.py`
- Test: `apps/cloudflare/tests/test_evidence_tiers.py`

**Interfaces:**
- Produces:
  - `async def build_reports(db, account_id: str) -> list[dict]`: the report-building body of `list_exposure_reports`, extracted with no behaviour change (the route keeps its step-up check and calls this).
  - `def evidence_tier(report: dict) -> str` returning `"T1"` when categories are only `["unknown"]`, else `"T2"`.
  - `def reports_to_findings(reports: list[dict]) -> list[dict]`: one finding per report with `source_name=organisation`, `source_reference=<correlation key or organisation+date>`, `confidence=100`, `data_classes=categories`, `breach_date=claimed_incident_date`, `source_type="public_claim"`.
  - `interpret(findings, today=None, severity_cap: str | None = None) -> dict` in `risk_interpretation.py`: when `severity_cap` is set, any risk or action priority above that severity is lowered to it, each risk gets `"possibility": "possible"`, and `overall` respects the cap.
  - `/v1/exposure-reports` response gains per-report `evidence_tier` and top-level `interpretation` (from `interpret(..., severity_cap="medium")`). Existing `remediation` field stays unchanged.

- [ ] **Step 1: Write failing tests**: `test_unknown_only_report_is_t1`, `test_known_categories_report_is_t2`, `test_no_report_is_labelled_t3`, `test_t1_t2_interpretation_never_exceeds_medium` (use a report with `government_id` and `password`, assert `overall` is `medium` or lower and no risk has severity `high` or `critical`), `test_empty_reports_have_empty_actions`, `test_interpret_without_cap_is_unchanged` (existing rules still reach `critical`), `test_extracted_build_reports_matches_route_output`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_evidence_tiers.py -q`. Expected: FAIL.
- [ ] **Step 3: Extract** `build_reports`; run the full suite, expect all existing tests pass unchanged.
- [ ] **Step 4: Implement** `evidence_tier`, `reports_to_findings`, `severity_cap`, and add `evidence_tier` and `interpretation` to the route response.
- [ ] **Step 5: Run** the full suite. Expected: all pass.
- [ ] **Step 6: Commit** `Add evidence tiers and capped interpretation for account matches`.

### Task 2: Persistent checklist, re-check and progress

**Files:**
- Create: `apps/cloudflare/migrations/0038_action_items_and_snapshots.sql`, `apps/cloudflare/src/checklist.py`, `apps/cloudflare/tests/test_checklist.py`
- Modify: `apps/cloudflare/src/main.py` (include router and extend `expire_results`)

**Interfaces:**
- Consumes: `build_reports`, `reports_to_findings`, `interpret` (Task 1), `current_session`, `require_recent_reauthentication`, `require_same_origin`, `audit`.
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
- Produces: `COVERAGE_STATEMENT` (constant) included in `/v1/exposure-reports` and `/v1/checklist` as `coverage`: "Based on public incident reports about the services you tell us you use. We can't see whether your own record was included."; and `NO_REPORTS_MESSAGE` = "No public incident reports found for the services you declared. This is not a guarantee."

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
- [ ] **Step 3: Deploy check** after merge: migration 0038 applies, `checklist.py` imports in the deployed Worker (fold into `main.py` if the build reports an import error), and the Workers Builds check is green.
- [ ] **Step 4: Commit** `Document evidence tiers and fix list`.

## Open decisions for Remi
- Login email as an auto-verified identifier (one fewer code) would require storing the account and identifier fingerprints on the same short-lived challenge row, which weakens their deliberate separation. This plan keeps the existing explicit verification. Decide later.
- 90 day retention for checklist and snapshots is my call.

## Self-review
- Spec coverage: steps 0 to 2 of the approved order (Webz test, tiers and interpretation, checklist, progress, scan flow, coverage wording). Steps 3 to 5 (`org_query`, claim codes, ingestion extension) need their own plans; PR #8 controls must be rebased first.
- Types: `build_reports`, `reports_to_findings`, `evidence_tier`, `interpret(severity_cap)`, `sync_action_items`, `list_action_items`, `record_snapshot`, `progress_trend` are defined once and reused consistently.
- Proportion: five code tasks, signatures and tests only.
