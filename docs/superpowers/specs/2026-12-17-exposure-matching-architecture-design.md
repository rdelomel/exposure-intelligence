# Exposure matching architecture (design)

Status: approved in principle by Remi (with the five amendments below, now folded in). Supersedes the build order in `2026-12-14-scan-and-fix-list-design.md`; that spec's goals still stand.
Not legal advice. Items marked "counsel" need a lawyer before any real dataset is accepted.

## Already built on `main` (as of PR #66, 2026-12-17)
- Webz diagnostic now needs a fresh step-up code and an email verified on the caller's own profile; account and identifier rate limits.
- Verified email/phone profiles (E.164 for AU mobiles), declared services (`/v1/account-services`) and `/v1/exposure-reports` matching declared domains to public claims. Output always says `individual_record_inclusion: not_confirmed`.
- Synthetic-only HMAC ingestion runner (no network, no filesystem) and a signed synthetic import endpoint; real mode is blocked.
- PR #67 adds regression tests proving Webz cannot be used with another account's verified email or an unrelated email; the provider is not called in either case.
- Update 2026-12-18 (PRs #68-#82 on main): tiers T1/T2, claim interpretation, independence groups, persistent fix list and progress, re-check history, `org_query` registration (no live checks), admin-mediated `org_claim_code` pilot, research-worker circuit breaker and budgets. Remaining work is in `docs/superpowers/plans/2026-12-18-remaining-work-after-pr80.md`.
- Superseded (original statement, kept for history): not built: evidence-tier labels, claim-specific interpretation, persistent checklist and progress, one-page scan flow, coverage wording, `org_query`, `org_claim_code`.
- Deployment: PR #66's Cloudflare Workers Build integration check failed independently of the passing application tests. PR #67's application tests pass; the Cloudflare build-pipeline issue still needs its actual Dashboard log and a green build confirmation.

## Intent
Tell Australians something genuinely useful about their possible exposure: which declared services have a public incident claim, what broad data categories the claim names, whether their own record is confirmed, and what to do. Not a list of breached companies, and not a copy of HIBP.

## Goals
- Match a person's verified identifiers and declared accounts against approved public incident claims; report corroboration separately from the tier basis.
- Support several ways of learning "your record was included", so the product does not depend on us holding any affected-person dataset.
- Build almost all of the product before a single real breach dataset is accepted.
- Report honestly: never imply individual exposure from an organisation-level incident.

## Non-goals and anti-goals
- No crawler that fetches or parses stolen content (dumps, stealer logs, personal records). Crawlers stay claims-only (layer A).
- No arbitrary lookups: matching runs only on the signed-in account's own verified identifiers. No admin or test route may query an unverified identifier.
- No names, DOB or addresses as match keys; they are never indexed.
- Failure even if it "works": a product that says "your data is on the dark web" without a licensed or confirmed basis.

## Layers
- **A. Public incident intelligence (claims only).** Existing pollers, reconciliation and review. Output: public incident claims (organisation, domain, date, broad claimed data categories, provenance, reviewer-assessed claim confidence, and a separate corroboration label). Repeats from one publisher count once. A single-source claim remains a claim, not a corroborated incident.
- **B. Person-to-incident matching.** Verified email and phone, plus accounts the person declares (later: consented inbox scan for sign-up receipts), matched against layer A incidents and layer C results.
- **C. Record confirmation (supplier modes, below).** The only layer that may say "your record was included".

## Evidence tiers (what we may say)
| Tier | Basis | Allowed wording |
|---|---|---|
| T1 | Account declared + an approved public incident claim associated with the service domain | "You declared an account with X. Public sources contain an incident claim associated with X. Your individual record is not confirmed." |
| T2 | T1 + one or more broad claimed data categories, including organisation-only categories | "The public claim names [broad category/categories]. We can't confirm your record was included." |
| T3 | An organisation or authorised supplier reports inclusion via a C mode | "X reports that your record was included." (or "X says you are not in its affected list", never "you are safe") |

A signed response proves which organisation made the statement, not that the statement is correct; wording attributes it to the organisation.

Evidence tier is separate from risk severity. T1/T2 are "possible exposure": claim-specific actions only, with a hard maximum severity of `medium` and action priority no higher than 2 (priority 3 is lower). T2 is a statement about what the public claim names, not a promise of customer remediation: a claim containing only organisation-side categories is still T2 but produces no customer action. T3 makes a high or critical assessment *eligible*; the actual severity still depends on explicitly attributed categories, incident age and remediation already done. Existing `risk_interpretation` remains unchanged and is not called for T1/T2 public claims.

## Supplier modes (layer C)
Each source declares one mode. Default is `claims_only`.

| Mode | Who holds affected data | We hold | Build now? |
|---|---|---|---|
| `claims_only` | nobody (public claims) | incident metadata | yes (exists) |
| `org_query` | the organisation | nothing; per-check result | yes, against a mock org |
| `org_claim_code` | the organisation | HMAC of unredeemed codes | yes |
| `org_hashed_list` | organisation hashes locally | keyed tags only | skeleton, gated |
| `authorised_dataset` | supplier supplies records | keyed tags + flags, raw discarded in memory | skeleton on synthetic data, gated |

### org_query (organisation-side matching)
The organisation answers "is this person in your affected list?" and we never hold the list.
- Registration requires all of: verified control of the relevant domain; evidence linking the organisation to a layer A corroborated incident; confirmation that it is authorised to answer affected-person checks for that incident; and a named representative with an audit trail. Domain control alone is not enough (it would let a domain owner claim authority over an unrelated incident). Approval is a human decision recorded in the audit log.
- Keys: a separate matching key per organisation and per incident, domain-separated by identifier kind and purpose. Registers an HTTPS endpoint and a signing key. No arbitrary or redirecting URLs.
- Request (signed by us): keyed token `HMAC(org_incident_key, kind-separated normalised verified identifier)`, incident id, request id, timestamp, nonce, consent record id. Replay protection on both sides. No raw identifier leaves us. One identifier kind per check.
- Consent: the token is pseudonymous, not anonymous. The organisation can compare it with its own records and may identify the customer. The consent screen says the organisation will receive a check from this person, names it, and lets them decline.
- Response (signed, strict schema): `affected | not_found | unknown`, optional category list from our controlled vocabulary, optional notification reference. Never URLs or HTML. TTL bounded.
- Limits: per-organisation and per-person volume caps, timeout, circuit breaker (PR #8 controls), uniform timing. `not_found` is shown as the organisation's statement, never as proof of safety.
- The organisation learns only that a person it already holds checked; it cannot enumerate other users.
- Later option: OPRF/PSI so the organisation learns nothing about the identifier.

### org_claim_code (notification companion)
The organisation notifies affected people itself and includes a single-use code or link. We hold no list; we hold keyed digests of unredeemed codes. Codes are high entropy, single-use, time-limited and guess-rate-limited, and bound to the incident and, where the organisation supplies it, to the verified identifier the notification went to, so a forwarded code cannot be redeemed by someone else. Redeeming a code on a verified account records T3 for that incident only. We mint codes via an authenticated API, or accept signed tokens.

### org_hashed_list
The organisation hashes its affected list locally with a per-incident key and uploads tags only. We never see raw identifiers. We hold personal information (tags), so this is gated like `authorised_dataset`.

### authorised_dataset (disabled by default)
Transient ingestion of a lawfully supplied dataset: extract identifiers in memory, keyed-HMAC, keep tags and boolean data-class flags, discard raw. Technical gate, not policy: no run without a provenance record (supplier, route, permission, dataset SHA-256, retention and takedown terms, counsel reference), two approvers, a global kill switch, and an isolated runner with no outbound network. Real data is rejected until the gate is satisfied. Permission alone does not make acquisition or our processing lawful (counsel).

## Design rules for any stored tag
- Keyed HMAC-SHA-256, domain-separated per kind and per purpose. Key outside D1 and normal Worker config (KMS/HSM class custody), versioned. Raw is discarded, so rotation needs a re-ingest path through the supplier.
- The tag index is personal information and is treated as such.
- Show category detail only after a fresh verification code; show the minimum.
- Rate limit per verified identifier and per account, not only per IP. Uniform responses for unknown or unverified identifiers.
- Suppression list: a person can opt out, and takedown deletes affected tags.
- Re-verify when an identifier changes. Account has shared-inbox and reassigned-number caveats in the UI copy.
- Admin routes cannot look up identifiers. `/v1/sources/webz/test` now requires a fresh step-up and an email explicitly verified on the signed-in account's own profile; cross-account and unrelated-email regression tests are in PR #67.

## What gets built before any real dataset (approved order)
0. Close out Webz: add the cross-account ownership test, resolve the failing Workers Build, deploy. (Gate is merged; this is verification.)
1. Fix broad-claim category preservation in the existing matcher and align `_remediation` with the broad claim vocabulary. Add a separate `claim_interpretation.interpret_claims` module; do not bridge broad categories into specific personal-data classes or change `risk_interpretation`. T1 is a declared account plus an approved public incident claim; T2 adds broad claimed categories; T3 interface only.
2. Persistent fix list, checklist and progress; one-page scan flow and honest coverage wording.
3. `org_query`: OpenAPI contract, signed request/response with replay protection, organisation registration workflow, consent screen, mock organisation server in tests.
4. `org_claim_code`: issuance, identifier binding, redemption, single-use protection.
5. Extend the existing synthetic ingestion skeleton to `org_hashed_list` and `authorised_dataset` provenance and two-approver gate. Real datasets stay rejected.
No new crawler sources until step 2 is done.

## Constraints
Cloudflare Python Worker, FastAPI, D1; synthetic data only; no raw identifiers in logs or DB; tests per existing conventions; retention for results 90 days for tier and checklist rows (no identifiers), tags per source retention policy set before activation.

## Questions for counsel (before any real dataset)
1. Does collecting identifiers about non-customers need APP 5 notice, and is it impracticable here? What is the APP 3 basis?
2. Does the small business exemption apply, given the "trading in personal information" carve-out?
3. Do category flags (health, ID) make the index sensitive information (APP 3.3)?
4. Which supplier routes are acceptable (breached organisation, regulator or law enforcement, licensed provider with lawful-acquisition warranty)? What warranties and indemnities do we need?
5. Criminal Code Division 372 and state identity-crime exposure for transient processing of supplied datasets.
6. APP 8 for Cloudflare/D1 location, Brevo, and any provider.
7. NDB scheme and incident response obligations for the tag index.
8. Access, correction and deletion handling (APP 12/13) for people who never used the service.
9. ACL wording rules for coverage claims (incl. "dark web").
10. Whether org_query makes us a processor or a controller, and the contract terms with organisations.

## Approaches considered
1. **Layered modes with honest tiers (chosen):** useful with zero real datasets; each mode adds confirmation without us holding data where possible.
2. Ingestion-first (accept datasets, build index): fastest route to T3 but highest legal and security exposure; rejected for now.
3. Claims-only news aggregator: safe but not useful to individuals; rejected as the end state.

## Claim category taxonomy and interpretation rules

The matcher must preserve `DATA_CATEGORIES` from `exposure_claim_pipeline` as a separate vocabulary. `normalise_data_classes` belongs to the specific personal-data investigation vocabulary; the two vocabularies must not be bridged by inference. Broad categories never imply specific classes (for example, `contact_information` does not imply email, and `authentication_data_claimed` does not imply passwords). Organisation-only categories must appear in a `notes` list without customer risks or remediation actions.

Claim confidence is calculated per incident report in `build_reports`, using only approved, enabled source rows permitted for the relevant purpose and in the current `new`/`updated` result set. For each report, `claim_confidence` is the highest eligible reviewer score (0–100); band it `low` (0–54), `moderate` (55–79), or `high` (80–100), matching the existing pipeline's band vocabulary. Unapproved, disabled or purpose-ineligible sources must not contribute, even if their score is higher. Gate actions separately per report: a low-band report permits only its notice action, regardless of another report's band. Dedupe risk IDs by category across reports, preserving per-report confidence and action gating. It must be named `claim_confidence`, never passed as `confidence` to `risk_interpretation`, and never presented as a confirmed personal match. No key named exactly `confidence` may occur anywhere in the exposure-reports JSON. The public-claim interpreter emits no `confidence` key.

Corroboration is separate from T1/T2 and has exactly these labels: `single_source`, `multiple_sources`, `independent_publishers`. Keep `distinct_source_count` as contributing source-ID count. Add `distinct_group_count` and `all_contributors_reviewed` over the same approved, enabled, permitted-purpose, `new`/`updated` source rows as the current matcher query. Use `COALESCE(independence_group, source_id)` for effective groups. Derive labels: one source ID = `single_source`; multiple IDs in one group = `multiple_sources`; multiple groups with any unreviewed contributor = `multiple_sources`; at least two groups with all contributors reviewed = `independent_publishers`. Add nullable `source_registry.independence_group`, `independence_reviewed_at`, `independence_reviewed_by`; backfill group to source_id provisionally, with review markers null. Do not set application defaults in source-registration INSERTs. Add admin-session `POST /v1/admin/sources/{source_id}/independence` in `main.py`, logic in `source_governance_api.py`, following `/v1/admin/sources/{id}/activate`, `require_admin` and same-origin enforcement. Reviewer comes from session, never body. Payload `{independence_group, reviewed: bool}`; validate safe-ID pattern. Changed group + reviewed=true sets fresh markers; changed + false clears markers; unchanged + true sets markers; unchanged + false is no-op. Audit event `source_independence_reviewed` records old/new group, reviewer and time. It cannot enable a source or change collection permissions.

A `low` claim-confidence band permits only a read-the-organisation's-notice action for that incident; it does not suppress actions for other incidents. Organisation-only categories (`business_information`, `source_code_claimed`, `intellectual_property_claimed`, `internal_documents_claimed`) are informational and create no customer remediation actions. `claim_interpretation.interpret_claims(reports, today=None)` returns `{version, kind: "public_claim_interpretation", overall, risks, actions, notes, match_basis, individual_record_inclusion}; each report object carries its own `claim_confidence` and `claim_confidence_band`; overall is `none|low|medium`; risk IDs start `possible_`; action IDs start `claim_` and priority is only 2 or 3. Risks carry severity, claim_category, title and why. Actions carry title, why, steps, links and triggered_by. Set `match_basis="customer_declared_service_domain"` and `individual_record_inclusion="not_confirmed"`; never emit a `confidence` key or an `accounts` list.

| Broad category | Possible risk / severity | Customer action rule |
|---|---|---|
| `authentication_data_claimed` | `possible_authentication_data` / medium | Read the organisation's notice; enable MFA/passkey; password action only conditionally. |
| `financial_information_claimed` | `possible_financial_information` / medium | Monitor statements; contact bank if card details were used. |
| `contact_information` | `possible_contact_information` / low | Expect targeted scams; verify requests before acting. |
| `personal_information_claimed` | `possible_personal_information` / low | Read notice; contact IDCARE only if identity documents are confirmed. |
| `business_information`, `source_code_claimed`, `intellectual_property_claimed`, `internal_documents_claimed` | informational / none | No customer actions. |
| `unknown` | `possible_unknown_claim` / low | Read the organisation's official notice. |

For authentication data, the password step must begin exactly: **"If the organisation confirms customer credentials were affected: change your password on that service and anywhere you reused it."** No other string in the complete interpretation or exposure-report response may imply a customer's password, passcode, credentials or login were exposed without this conditional prefix. Remove legacy `remediation` or generate it from the same claim-action table. Apply the guard recursively to every string, including risk/action titles, `why`, steps, notes and remediation. Low-band reports permit only their notice action.

The independence-review route is `POST /v1/admin/sources/{source_id}/independence`, registered in `main.py` and implemented in `source_governance_api.py`, using the admin session, `require_admin` and same-origin enforcement. Reviewer comes from the session. Payload `{independence_group, reviewed: bool}` uses safe-ID validation and the four changed/unchanged and reviewed true/false semantics above. It writes `source_independence_reviewed` with old/new group and cannot enable a source.

Still left to the builder: signing scheme details, consent UI, and how the matcher consumes declared accounts.
