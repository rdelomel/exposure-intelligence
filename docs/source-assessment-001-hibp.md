# Source assessment 001: first real provider

Status: **recommendation, not approval.** Prepared 2026-12-13 from public documentation only. No provider has been contacted, no real identifier has been sent anywhere, and nothing here is legal advice. The decision, and the sign-off the source framework requires, stay with the founder after privacy/legal review.

## Revised framing (founder feedback, 2026-12-13)

The product is not a second HIBP. Its value is real, personal data points about the user and what to do about them: which of *their* accounts, credentials, sessions, phone numbers and personal details are exposed, and where. HIBP only knows "this email was in breach X". That makes HIBP the **commodity baseline layer**, not the core, and its "similar service" clause (below) is a reason not to build the core on it.

Where the differentiated data points come from, in order of how soon they are usable:

1. **Licensed identity-intelligence feeds** (infostealer, credential, session and PII exposure, with phone/username/name linkage). The only lawful route to dark-web-derived data for a startup is a contract with a provider that already holds it. Shown to the user as redacted signals ("credentials for service X appeared in an infostealer log dated Y; device likely infected"), never as passwords or records. See the RFI below.
2. **Australian breach disclosures matched to the user's own services.** OAIC notifications, regulator and company notices (for example large Australian incidents) cross-referenced with services the user says they use. Public, citable, no stolen data handled.
3. **User-consented first-party data.** With explicit consent the user can connect their own mailbox to discover which services hold their data (signup and receipt emails), then match those to known breaches. High value, but needs OAuth verification and a heavier security review. Later phase.
4. **Other public footprint checks on the verified user's own identifiers.** Each needs its own terms review. No scraping.

Not an option: running our own dark-web collection. Handling stolen data directly carries legal exposure (Privacy Act, Criminal Code identification-information offences) that a licence from an existing holder does not.

## Recommendation

Use **Have I Been Pwned (HIBP)** as the first, baseline adapter, narrowly scoped:

- email identifiers only, and only emails whose ownership the user has already verified in this app;
- on-demand lookups triggered by the user, never bulk or scheduled;
- the **k-anonymity email search**, so HIBP receives a hash prefix, not the address;
- breach and paste metadata only, with HIBP attribution on every result shown.

Build and test the adapter against HIBP's **test key** and test addresses before buying anything. Do not build it until the written clarification in "Questions for HIBP" comes back.

Run the commercial-provider RFI in parallel, because that is where the real product value is. Exclude the gray-market "breach search" sites outright.

## RFI for commercial identity-intelligence providers (SpyCloud, Constella, Flare, Hudson Rock, Recorded Future and others)

Send the same questions to each and compare the written answers:

1. Consumer-facing rights: may results about an individual be shown to that individual in a free, ad-supported service? Any white-label, attribution or branding conditions?
2. Lookup keys: email, phone (Australian numbers), username, name. Which, and how are matches scored?
3. Response fields: can we receive a redacted signal (exposure type, domain, date, device-infection flag) with no plaintext passwords, cookies or tokens?
4. Australian coverage and freshness: share of Australian identities, median age of infostealer data, update cadence.
5. Provenance: how is the data obtained, and what is the legal basis they rely on? Will they warrant it in the contract?
6. Retention: may we cache results for four hours? May we store monitoring state for paid users, and for how long?
7. Pricing: per lookup and per monitored identity, minimum commitment, overage, sandbox or pilot terms.
8. Data location, sub-processors, DPA, and breach-notification obligations in both directions.
9. Correction and takedown: how do users dispute a finding, and how fast are removals propagated?
10. False-positive rate and any labelled-data evaluation we can run in a sandbox.

## Why start with HIBP at all

It is cheap, Australian-operated, well documented, has a test key, and exercises the whole external-adapter path (verification gate, timeouts, budgets, attribution, retention) with the least legal risk, so the same controls are ready when a commercial feed is approved.

## Why HIBP first

| Criterion | HIBP | Notes |
|---|---|---|
| Provenance | Strong | Curated breach catalogue with `IsVerified`, `IsFabricated`, `IsSensitive`, `IsSpamList` flags. We can map these straight into confidence and filtering. |
| Operator | Australian entity | Superlative Enterprises Pty Ltd, Queensland law and courts. |
| Identifiers | **Email only** | No phone or username lookup. Multi-identifier correlation stays synthetic until a second source. |
| What comes back | Breach name, date, data classes | No passwords from any endpoint. Fits our minimisation rule well. |
| Price | Low to start | Core 1 is US$4.39/month (annual billing) but only 10 requests/min. Core 3 (US$36.99/month, 100 RPM) is a realistic pilot size. k-anonymity access may need a Pro plan (US$379+/month); the pricing page is ambiguous. |
| Retention | Their side | Privacy policy: searches are not stored; web logs up to 31 days. Our side: results live four hours, which matches our policy. |
| Hosting | Azure, Western US | Per their privacy policy. Sub-processors include Microsoft, Cloudflare, Stripe, SendGrid, Zendesk and Anthropic (support tickets). |
| Attribution | Required | Breach and paste data is CC BY 4.0; terms clause 2.1(d)(iv) requires visible attribution when showing results to anyone other than yourself. |

## Findings that change the design

1. **Stealer logs are not usable for consumers.** The stealer-log email search needs the address's domain verified on the HIBP dashboard, and needs a Pro plan. A consumer's gmail.com address will never qualify. The highest-value data class in our original pitch is therefore unavailable from HIBP; it is a reason to evaluate a second provider later, not a reason to work around this.
2. **The "similar service" clause is the main risk.** Terms clause 2.1(a)(v) prohibits building or operating "a breach database, breach search engine or similar service". Our product is arguably a consumer breach checker. There is a narrow exception for paid email search access: you may query addresses supplied by your own users and show results inside your own product, including a paid offering. Our design fits that exception only if (a) we query only addresses the user supplied and verified, and (b) HIBP agrees that a free, ad-supported exposure report counts. That needs HIBP's written answer, not our reading.
3. **No resale or redistribution.** Clause 2.1(a)(iii) bars offering the service or data "as a product in its own right". We must present HIBP data as one input to our own assessment and remediation, never as a pass-through lookup.
4. **Solicitation wording.** Clause 2.1(b) prohibits use that could be "construed as solicitation". Keep ads and affiliate links off any page that shows HIBP-derived findings, as already planned.
5. **K-anonymity rules.** Clause 3.3(d): non-matching suffixes must be discarded immediately and not retained or analysed.

## Architecture gap to fix before the adapter

Today `SourceAdapter.search(kind, identifier_fingerprint, secret)` receives only our keyed fingerprint. HIBP's k-anonymity search needs a hash of the normalised email (confirm the exact algorithm and normalisation from the API docs before coding). A fingerprint cannot produce that.

Proposed change, small and testable with the synthetic adapter first:

- Add an adapter capability declaring the lookup material it needs (`fingerprint`, or `email_hash_prefix`).
- Derive that material in the request handler from the raw value held in memory only, pass it for the single call, and never log or persist it.
- Gate the adapter so it runs only for identifiers with `ownership_status = verified`.
- Add the controls the framework already lists as prerequisites for any remote adapter: request timeout, response size cap, retry with backoff, circuit breaker, per-source budget. HIBP rate limits are per key, so budget enforcement is also a cost control.
- Map HIBP flags to our confidence and severity deterministically (fabricated and spam-list breaches excluded or heavily down-weighted; sensitive breaches never listed by name without extra care).

## Other providers

| Provider | Verdict | Reason |
|---|---|---|
| SpyCloud | Evaluate later | Quote-based; Vendr reports a median annual price of about US$19,920 (range US$10,800 to US$157,360), driven by identities monitored. Direct API access includes plaintext passwords and session cookies, which conflicts with our minimisation rule unless limited to its exposure-signal API. Consumer-facing display rights, retention rights and lookup keys are not stated publicly. Needs a sales RFI. |
| Constella | Evaluate later | Has a reseller/partner programme and an identity intelligence API using hashed identifiers. Pricing, terms and Australian coverage not public. Not assessed beyond that. |
| Flare, Enzoic, Hudson Rock, Breachsense, Recorded Future | Park | Business-security products. The only comparison found was written by one of them (Breachsense), so treat its claims as unverified. |
| DeHashed, LeakCheck, Snusbase and similar | **Exclude** | Gray-market aggregators. Provenance cannot be established, they commonly return plaintext passwords, and the source framework's rule is that availability is not permission. |

## Questions for HIBP (send before building)

1. Does a free, ad-supported consumer exposure report that queries only email addresses verified by the user fall within the narrow exception to clause 2.1(a)(v)? If ads are the issue, does a free service with a paid monitoring tier change the answer?
2. Which plan includes k-anonymity email search, and does it work for arbitrary consumer addresses (no domain verification)?
3. Is transient caching of results for four hours inside our own product permitted, given clause 2.1(d)(iii)?
4. Exact attribution wording and placement required on our results page.
5. Do you have a DPA we can sign as controller, and which Azure region processes k-anonymity queries?
6. What happens to our access if a breach is flagged sensitive: are there display restrictions?

## Privacy and legal items for the lawyer

- Whether sending a hash prefix of an email address to HIBP is a disclosure of personal information, and how APP 8 applies given HIBP is Australian but stores data on Azure in the US.
- Collection notice wording for the verified-email lookup (APP 5) and purpose limits (APP 6).
- Whether our correlation and risk profiling creates further obligations.
- Whether the Privacy Act small business exemption applies to the entity that will run this. Do not assume a free service is exempt.
- The entity and insurance questions already in `docs/production-readiness.md`.

## Suggested sequence

1. Send the questions above to HIBP. Wait for the answer.
2. In parallel: add the adapter lookup-material capability and the remote-adapter controls, tested with the synthetic adapter.
3. Build the HIBP adapter against the documented test key (`00000000000000000000000000000000`) and `hibp-integration-tests.com` addresses. No real addresses.
4. Record the assessment in `source_assessments` only after legal sign-off; enable in the registry as `external`, approved, with a review date.
5. Pilot on Core 3 with a handful of founder-owned addresses before any wider use.

## Sources

- [HIBP API documentation](https://haveibeenpwned.com/API/v3)
- [HIBP terms of use](https://haveibeenpwned.com/TermsOfUse)
- [HIBP subscription plans](https://haveibeenpwned.com/Subscription)
- [HIBP privacy policy](https://haveibeenpwned.com/Privacy)
- [HIBP data processing addendum](https://haveibeenpwned.com/DPA)
- [SpyCloud: product teams](https://spycloud.com/audience/product-teams/) and [FAQs](https://spycloud.com/faqs/)
- [Vendr: SpyCloud pricing data](https://www.vendr.com/marketplace/spycloud)
- [Constella partners](https://constella.ai/solutions/resellers-and-partners/)
- [Breachsense: HIBP alternatives](https://www.breachsense.com/alternatives/have-i-been-pwned/) (vendor-authored)

Facts above come from pages fetched on 2026-12-12 and 2026-12-13. Pricing and terms change; re-check before relying on them.


## Revalidation addendum — 2026-12-14

The official API documentation, subscription page and Terms of Use were rechecked on 2026-12-14. This addendum supersedes any conflicting plan or terms interpretation above; it does not constitute approval.

### Confirmed API and commercial position

- The current API is v3. Authenticated email searches require an API key and an identifying `User-Agent`.
- Direct email search sends the full email address in the request path to HIBP. It is available on Core, Pro and High RPM.
- K-anonymity email search is explicitly Pro / High RPM only. The documented method is: trim whitespace, lowercase the email, SHA-1 hash it, send the first **six** hexadecimal characters, then match the returned suffix locally. This is a SHA-1 lookup protocol, not a substitute for our keyed HMAC fingerprint.
- Current published entry prices are Core 1 US$4.39/month (US$52.68/year billed annually), Core 3 US$36.99/month (US$443.88/year), and Pro 1 US$379/month (US$4,548/year). The plan finder currently lists Pro as the first tier with k-anonymity. Reconfirm the exact tier, rate limit and checkout currency before purchase.
- HIBP provides a test key and integration-test email addresses. Use only those for adapter tests; the test key is not a general free production key.
- The breach-account API returns breach names by default. Full breach metadata is a separate lookup. The public API excludes sensitive and retired breaches; unverified breaches are included by default unless explicitly filtered. The adapter should initially request/filter conservatively and preserve provider flags rather than flattening them into a binary "compromised" assertion.
- HIBP's API documentation states breach and paste API data is CC BY 4.0 and requires visible attribution wherever the data is represented. Pwned Passwords has separate terms and is not part of this source adapter.

### Terms clarification

The current Terms of Use are dated **27 October 2026**. They retain the restriction against building or operating a breach database, breach search engine or substantially similar service.

The current terms also contain an express clarification: under a **Paid Service that includes email-address search**, a subscriber may query individual email addresses supplied by, or relating to, its own users, customers or clients and display results to them within its own product or service, including a paid offering, provided the other restrictions (including similar-service, solicitation and attribution restrictions) are met.

This is more specific than the earlier summary, but it does not remove the central product-fit question. We still need HIBP's written confirmation that Exposure Intelligence's proposed consumer-facing product and its free/ad-supported tier fit the permitted use. We must not infer that buying Pro automatically authorises every product model or every use of results. The solicitation restriction and the "substantially the same functionality" restriction remain material.

### Updated decision

**Status remains: candidate / conditional — not approved, not enabled.**

1. The low-cost Core plan does not provide k-anonymity. Using it would disclose the full email address to HIBP and is not the preferred privacy design.
2. The privacy-preserving HIBP route appears to require Pro, currently published from US$379/month billed annually. That is a material cost for an early MVP and should not be purchased until HIBP confirms the use case.
3. Do not implement a live HIBP adapter or send real user identifiers yet. Continue only with synthetic tests and adapter-boundary work that does not make provider calls.
4. Ask HIBP to confirm in writing: (a) our exact consumer product and free/ad-supported tier; (b) whether a Pro subscription is sufficient for user-supplied, user-verified email lookups; (c) four-hour transient result caching; (d) required attribution; and (e) data processing, region and cross-border details.
5. If HIBP's answer is restrictive or the Pro cost is uneconomic, keep it as a research/benchmark source and prioritise an RFI for licensed identity-intelligence providers. Do not weaken the no-raw-identifier principle merely to fit a cheaper plan.

### Sources rechecked

- API v3: https://haveibeenpwned.com/API/V3
- Subscription and plan comparison: https://haveibeenpwned.com/Subscription
- Terms of Use (last updated 27 October 2026): https://haveibeenpwned.com/TermsOfUse
- HIBP test API guidance: https://support.haveibeenpwned.com/hc/en-au/articles/10388846218511-Do-you-provide-free-trials-sample-data-or-free-API-Keys
