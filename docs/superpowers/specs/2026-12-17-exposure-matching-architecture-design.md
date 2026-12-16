# Exposure matching architecture (design)

Status: draft for Remi's approval. Supersedes the build order in `2026-12-14-scan-and-fix-list-design.md`; that spec's goals still stand.
Not legal advice. Items marked "counsel" need a lawyer before any real dataset is accepted.

## Intent
Tell Australians something genuinely useful about their exposure: which of their accounts were involved in a corroborated incident, what was likely taken, whether their own record is confirmed, and what to do. Not a list of breached companies, and not a copy of HIBP.

## Goals
- Match a person's verified identifiers and declared accounts against corroborated incidents.
- Support several ways of learning "your record was included", so the product does not depend on us holding any affected-person dataset.
- Build almost all of the product before a single real breach dataset is accepted.
- Report honestly: never imply individual exposure from an organisation-level incident.

## Non-goals and anti-goals
- No crawler that fetches or parses stolen content (dumps, stealer logs, personal records). Crawlers stay claims-only (layer A).
- No arbitrary lookups: matching runs only on the signed-in account's own verified identifiers. No admin or test route may query an unverified identifier.
- No names, DOB or addresses as match keys; they are never indexed.
- Failure even if it "works": a product that says "your data is on the dark web" without a licensed or confirmed basis.

## Layers
- **A. Public incident intelligence (claims only).** Existing pollers, reconciliation and review. Output: corroborated incidents (organisation, domain, date, claimed data categories, provenance, corroboration score). Repeats from one publisher count once.
- **B. Person-to-incident matching.** Verified email and phone, plus accounts the person declares (later: consented inbox scan for sign-up receipts), matched against layer A incidents and layer C results.
- **C. Record confirmation (supplier modes, below).** The only layer that may say "your record was included".

## Evidence tiers (what we may say)
| Tier | Basis | Allowed wording |
|---|---|---|
| T1 | Account declared + incident corroborated | "You have an account with X. X reported an incident." |
| T2 | T1 + claimed categories | "…involving emails and dates of birth. We can't confirm your record was included." |
| T3 | Record confirmed by a C mode | "X confirms your record was included." (or "X says you are not in its affected list", never "you are safe") |

Interpretation rules (`risk_interpretation`) treat T1/T2 as "possible": soft tasks only, never critical. Only T3 may drive critical or high risk from that incident.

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
- Registration: the organisation must map to a layer A corroborated incident for a domain it controls (verified out of band). It receives a per-incident matching key and registers an HTTPS endpoint and a signing key. No corroborated incident, no registration; this stops anyone self-registering to harvest checks.
- Request (signed by us): keyed token `HMAC(org_key, normalised verified identifier)`, incident id, nonce, consent record id. No raw identifier leaves us. One identifier kind per check (email or phone).
- Consent: the person sees the organisation's name and what is sent before each check, and can decline.
- Response (signed, strict schema): `affected | not_found | unknown`, optional category list from our controlled vocabulary, optional notification reference. Never URLs or HTML. TTL bounded.
- Limits: per-organisation and per-person volume caps, timeout, circuit breaker (PR #8 controls), uniform timing. `not_found` is shown as the organisation's statement, never as proof of safety.
- The organisation learns only that a person it already holds checked; it cannot enumerate other users.
- Later option: OPRF/PSI so the organisation learns nothing about the identifier.

### org_claim_code (notification companion)
The organisation notifies affected people itself and includes a single-use code or link. We hold no list; we hold digests of unredeemed codes. Redeeming a code on a verified account records T3 for that incident only. We mint codes via an authenticated API, or accept signed tokens.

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
- Admin routes cannot look up identifiers. The existing `/v1/sources/webz/test` route violates this today (any signed-in account, any email) and must be gated or removed first.

## What gets built before any real dataset
1. Account declarations and the account-to-incident matcher with T1 to T3 tiers and wording (synthetic incidents).
2. Fix list, checklist and progress (existing plan tasks 1 and 2).
3. One-page scan flow and honest coverage wording (existing plan tasks 3 and 4).
4. org_query contract (OpenAPI), request signing/verification, consent screen, and a mock organisation server in tests.
5. org_claim_code mint and redeem.
6. Ingestion skeleton for `org_hashed_list` and `authorised_dataset` on synthetic data, behind the technical gate.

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

## Left to the builder
API shapes, table schemas, signing scheme details, consent UI, the exact controlled category vocabulary reuse, how the matcher consumes declared accounts.
