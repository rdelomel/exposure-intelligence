# Scan and fix list: design (short)

Status: approved by Remi 2026-12-14 ("Yes" to the proposed design).

## Intent and why
The product must be more useful than a breach lookup. A person should leave knowing what an attacker can do with what is exposed and what to do first, and be able to track it. Breach sources are interchangeable inputs; the value is interpretation plus a guided, trackable remediation plan.

## What the person sees
1. One page: enter email, pass a bot check, enter the emailed code.
2. Scan result: a risk headline, "do these 3 things today", and the full action list.
3. A checklist saved to their account. Ticking an item records it. A re-scan shows risk falling.

## Goals
- Turn interpretation output (risks, actions) into persistent, trackable tasks per account.
- One-page scan flow: login-code verification also marks the email verified, so verified-owner gated sources can run.
- Source wording follows the live sources: "known breaches" until a licensed feed is signed; "dark web" claims only once true (Australian Consumer Law).

## Non-goals
- No real provider adapter, crawling or stolen-data handling in this work.
- No ads on results pages. No masked values, no passwords or stolen values shown.
- No account inventory / mailbox scan (later, consent-based).

## Anti-goals
- Findings pages that list leaks without next steps.
- Any claim of coverage the sources do not have.

## Constraints
- Cloudflare Python Worker + FastAPI + D1; synthetic data only until sources are approved.
- No raw identifiers in logs or DB; tasks store rule ids and action ids, not values.
- Existing auth, ownership, rate-limit and retention rules apply; task data follows the 4 hour ephemeral policy unless the person saves an account (builder to confirm retention in plan).
- Cost control: verified email only, per-account and global budgets (PR #8 controls).

## Approaches considered
1. **Fix list on top of the existing interpretation engine (chosen).** No new data needed; biggest gap from HIBP; works with any adapter.
2. Australian breach-disclosure layer first. Higher differentiation but needs a curated data set and ongoing upkeep; better after the flow exists.
3. Wait for a licensed feed. Blocked on contracts; nothing to show meanwhile.

## Decided by Remi
Approach 1 first. Both the RFI (SpyCloud, Constella, Webz.io, per-lookup or capped pricing, pilot) and the HIBP clause 2.1(a)(v) question go out in parallel; they do not block this work.

## Left to the builder
Task schema and migration, API shape, UI layout, copy, how verification and scan combine into one flow, retention handling for saved checklists. Calls made in the plan are marked as such.
