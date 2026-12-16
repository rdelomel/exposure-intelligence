# Scan and Fix List Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A person verifies their login email, runs a scan, and gets a prioritised, trackable fix list that shows risk falling on re-scan.

**Architecture:** Interpretation output (`risk_interpretation.interpret`) is persisted per account as checklist items keyed by action id, plus a small snapshot per scan (overall severity and risk ids only). A new `POST /v1/scans` runs the existing investigation pipeline for the login email, which the server treats as verified because the login code proved control of it. The UI becomes one page.

**Tech Stack:** Cloudflare Python Worker, FastAPI, D1 (SQLite), pytest with `FakeD1` (see `apps/cloudflare/tests/conftest.py`), plain HTML/JS in `apps/cloudflare/public/index.html`.

**Spec:** `docs/superpowers/specs/2026-12-14-scan-and-fix-list-design.md`

## Global Constraints

- Synthetic data only; no real provider adapter, crawling or stolen-data handling.
- No raw identifiers in logs or DB; stored rows hold rule ids, action ids and keyed fingerprints only.
- No ads on results pages. No masked values. Never show passwords or stolen values.
- Wording: "known data breaches" until a licensed feed is approved; never "dark web" unless such a source is live (Australian Consumer Law).
- Unauthenticated: 401. Another account's object: 404, never 403. State-changing routes call `require_same_origin(request)`.
- Tests run with `cd apps/cloudflare && python3 -m pytest tests -q`. Extra `TestClient`s must send header `Origin: https://testserver`.
- Base branch: `main` after PR #8 (adapter controls) merges; it supplies `identifier_owner_verified` and the verified-owner gate used in Task 3. Migrations here are numbered 0016+ (0015 belongs to PR #8).
- Commits end with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_01LsETy4GLWyKtQsrARAu1QK`.

## Review Focus

1. Re-scan where a previously open action is no longer triggered: item becomes `resolved_by_scan`, ticked items stay ticked, nothing is deleted (Task 1).
2. Ticking another account's item id returns 404 and changes nothing (Task 1).
3. Scanning an email that is not the login email is not auto-verified; verified-owner sources are skipped with `owner_not_verified` (Task 3).
4. Zero findings shows "No exposures found in known data breaches", never "safe", and an empty today list (Task 4).
5. Login email in different case or with surrounding spaces still matches the account (Task 3).
6. Snapshots and checklist rows contain no identifier or fingerprint of the person's email (Tasks 1 and 2).

---

### Task 1: Persistent checklist

**Files:**
- Create: `apps/cloudflare/migrations/0016_action_items.sql`, `apps/cloudflare/src/checklist.py`, `apps/cloudflare/tests/test_checklist.py`
- Modify: `apps/cloudflare/src/main.py` (routes, retention sweep in `expire_results`)

**Interfaces:**
- Consumes: `interpret(findings)["actions"]` (each action has `id`, `priority`, `title`, `why`, `steps`, `links`, `triggered_by`), `current_session`, `d1()`, `require_same_origin`, `audit`.
- Produces:
  - Table `action_items(id TEXT PK, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, action_id TEXT NOT NULL, status TEXT CHECK IN ('open','done','resolved_by_scan'), created_at, updated_at, done_at, expires_at, UNIQUE(account_id, action_id))`.
  - `async def sync_action_items(db, account_id: str, actions: list[dict]) -> None`: inserts new actions as `open`; actions no longer present and still `open` become `resolved_by_scan`; `done` rows are untouched; a `resolved_by_scan` action that is triggered again reopens.
  - `async def list_action_items(db, account_id: str, actions: list[dict]) -> dict` returning `{"items": [...action fields + "status"], "today": [first 3 open by action priority], "open_count": int}`.
  - `PATCH /v1/checklist/{action_id}` body `{"done": bool}` returns the updated item; `GET /v1/checklist` returns `list_action_items` for the account's latest scan actions.

- [ ] **Step 1: Write failing tests** in `test_checklist.py`: `test_sync_creates_open_items`, `test_resync_marks_untriggered_open_item_resolved_by_scan`, `test_done_items_survive_resync`, `test_retriggered_resolved_item_reopens`, `test_patch_marks_done_and_sets_done_at`, `test_patch_other_accounts_item_returns_404_and_changes_nothing`, `test_unauthenticated_returns_401`, `test_patch_requires_same_origin`, `test_rows_contain_no_identifier_values` (dump the table; assert the test email and its fingerprint are absent).
- [ ] **Step 2: Run** `python3 -m pytest tests/test_checklist.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Write the migration and `checklist.py`** with the signatures above. `expires_at` = created_at + 90 days (my call: the checklist is only useful if it outlives the 4 hour result window; it holds no identifiers, and is removed with the account).
- [ ] **Step 4: Add routes** `GET /v1/checklist` and `PATCH /v1/checklist/{action_id}` to `main.py`; `GET` derives actions from the account's most recent unexpired investigation (404-free: empty list if none). Add deletion of expired `action_items` to `expire_results`.
- [ ] **Step 5: Run** the full suite. Expected: all pass.
- [ ] **Step 6: Commit** `Add persistent fix-list checklist`.

### Task 2: Scan snapshots and progress

**Files:**
- Create: `apps/cloudflare/migrations/0017_scan_snapshots.sql`, `apps/cloudflare/tests/test_progress.py`
- Modify: `apps/cloudflare/src/checklist.py`, `apps/cloudflare/src/main.py`

**Interfaces:**
- Consumes: `interpret` output (`overall`, `risks[].id`), `SEVERITY_ORDER` from `risk_interpretation`.
- Produces:
  - Table `scan_snapshots(id, account_id REFERENCES accounts ON DELETE CASCADE, overall TEXT, risk_ids_json TEXT, open_actions INTEGER, created_at, expires_at)`; 90 day expiry, swept in `expire_results`.
  - `async def record_snapshot(db, account_id: str, interpretation: dict, open_actions: int) -> None`.
  - `GET /v1/progress` returns `{"snapshots": [... newest first, max 12], "trend": "improved"|"unchanged"|"worse"|"first_scan"}` comparing the last two snapshots by `SEVERITY_ORDER`, then by risk count.

- [ ] **Step 1: Write failing tests**: `test_first_scan_trend`, `test_trend_improved_when_severity_drops`, `test_trend_worse_when_new_risk_appears`, `test_trend_unchanged`, `test_snapshot_holds_only_rule_ids` (no email, no fingerprint, no finding text), `test_progress_scoped_to_account`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_progress.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `record_snapshot`, the trend computation and `GET /v1/progress`.
- [ ] **Step 4: Run** the full suite. Expected: all pass.
- [ ] **Step 5: Commit** `Add scan snapshots and progress trend`.

### Task 3: One-step scan of the login email

**Files:**
- Create: `apps/cloudflare/tests/test_scan.py`
- Modify: `apps/cloudflare/src/main.py`

**Interfaces:**
- Consumes: `account_fingerprint(secret, email)`, `fingerprint(kind, value, secret)`, `normalise_identifier`, `identifier_owner_verified`, the existing investigation pipeline, `sync_action_items`, `record_snapshot`.
- Produces:
  - `async def run_investigation(db, secret: str, account_id: str, identifiers: list[dict]) -> dict`: the body of `create_investigation` after identifier normalisation and rate limits, extracted with no behaviour change. `create_investigation` calls it.
  - `POST /v1/scans` body `{"email": str}`. If `account_fingerprint(secret, normalise_identifier("email", email))` equals the session account's `email_fingerprint`, the server creates a profile with the email identifier `ownership_status='verified'`, `association_basis='verified_ownership'`, `verification_method='login_code'`, then runs the investigation. Otherwise the identifier is created `unverified` and sources that require a verified owner are skipped (`owner_not_verified`). Response is the investigation payload plus `checklist` (from `list_action_items`) and `coverage` (Task 4 label); it also calls `sync_action_items` and `record_snapshot`.
  - Rate limits reuse the investigation limits.

- [ ] **Step 1: Refactor** `create_investigation` into `run_investigation`; run the full suite, expected all existing tests pass unchanged.
- [ ] **Step 2: Write failing tests**: `test_scan_of_login_email_is_verified_and_runs_gated_source` (fake remote adapter pattern from `test_adapter_controls.py`), `test_scan_of_other_email_is_not_verified_and_gated_source_skipped`, `test_login_email_matches_with_case_and_whitespace`, `test_scan_requires_session_and_same_origin`, `test_scan_is_rate_limited`, `test_scan_syncs_checklist_and_records_snapshot`, `test_rescan_with_fewer_risks_resolves_items`.
- [ ] **Step 3: Run** `python3 -m pytest tests/test_scan.py -q`. Expected: FAIL.
- [ ] **Step 4: Implement** `POST /v1/scans`.
- [ ] **Step 5: Run** the full suite. Expected: all pass.
- [ ] **Step 6: Commit** `Add one-step scan of the login email`.

### Task 4: One-page UI and honest coverage wording

**Files:**
- Modify: `apps/cloudflare/public/index.html`, `apps/cloudflare/src/main.py`
- Create: `apps/cloudflare/tests/test_coverage_label.py`

**Interfaces:**
- Consumes: `/v1/auth/login-challenges`, `/v1/auth/login-challenges/{id}/verify`, `/v1/scans`, `/v1/checklist`, `/v1/progress`, source registry (migration 0011 `source_registry`; read its source-type values before coding).
- Produces: `def coverage_label(approved_sources: list[dict]) -> str`: returns `"known data breaches"` unless an approved source of the licensed credential or dark-web feed type is present (confirm the exact type value in 0011/0012), then `"known data breaches and criminal-forum data"`. Included in the scan response as `coverage`.

- [ ] **Step 1: Write failing tests**: `test_label_is_known_breaches_for_synthetic_and_hibp_sources`, `test_label_changes_only_with_licensed_feed_source`, `test_zero_findings_response_has_empty_today_list`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_coverage_label.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `coverage_label` and wire it into the scan response.
- [ ] **Step 4: Rebuild the page** as one flow: email field and bot check, code entry, then results with headline, "Do these today" (the `today` list), full list with tick boxes calling `PATCH /v1/checklist/{action_id}`, and a progress line from `/v1/progress`. Zero findings text: "No exposures found in known data breaches. This isn't a guarantee you're safe." Headline text uses `coverage`; the string "dark web" must not appear unless `coverage` says so. Build DOM with the existing `el()` helper (no `innerHTML` with server data).
- [ ] **Step 5: Verify**: `node --check` on the extracted script; run the Playwright smoke script (`scratchpad/smoke.py` pattern) against a local server with a synthetic account; confirm no console errors, the code flow works, a tick persists after reload, and the page text contains no "dark web".
- [ ] **Step 6: Run** the full suite. Expected: all pass.
- [ ] **Step 7: Commit** `One-page scan UI with honest coverage wording`.

### Task 5: Docs and deploy check

**Files:**
- Create: `docs/scan-and-fix-list.md`
- Modify: `docs/next-feature-plan.md` (mark this feature done), `docs/retention-policy.md` (90 day checklist and snapshot retention)

- [ ] **Step 1: Write** `docs/scan-and-fix-list.md`: flow, endpoints, what is stored, retention, wording rule.
- [ ] **Step 2: Update** the retention policy with the two new tables and their 90 day expiry.
- [ ] **Step 3: Deploy check**: after merge, confirm Workers Builds applies migrations 0016 and 0017 and that `checklist.py`, `risk_interpretation.py` and `source_controls.py` import in the deployed Worker. If the build reports an import error, fold the modules into `main.py`.
- [ ] **Step 4: Commit** `Document scan and fix list`.

## Self-review

- Spec coverage: one page flow (Tasks 3, 4), persistent tasks and tick-off (1), re-scan shows risk falling (2, 3), verification marks email verified (3), wording rule (4), non-goals respected (no adapters, no ads, no masking), retention call flagged (1).
- Type consistency: `sync_action_items`, `list_action_items`, `record_snapshot`, `run_investigation`, `coverage_label` are defined once and used with the same signatures.
- Calls made by me, for Remi to check: 90 day retention for checklist and snapshots; checklist keyed by action id per account (not per investigation); trend defined by severity then risk count; today list is the first three open actions.
