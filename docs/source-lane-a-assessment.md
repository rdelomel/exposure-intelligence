# Lane A source assessment — commercial intelligence

**Decision:** FireIntel XTI is the first candidate to evaluate, not an approved source.

## Why FireIntel

Its public XTI offering describes scoped primary-source collection, breach and dark-web search, investigation capabilities, controlled exports and a white-label API. The published starting price is US$399/month with a minimum three-month engagement. Its self-service tiers start lower, but those plans do not advertise the white-label API; do not infer that they grant rights to ingest, persist, derive or redistribute provider data.

Reference: https://fireintel.net/pricing

## Written questions before purchase

1. May Exposure Intelligence persistently ingest API/feed results into its own internal searchable index?
2. May the index match records against verified email addresses submitted by our own end users?
3. May we retain keyed identifier fingerprints and derived category indicators after the source result is no longer available?
4. May we display source name, breach name/date, exposed data categories, confidence and a source reference to the affected user?
5. Are free and paid consumer-facing lookups permitted, including a free tier?
6. Does the licence permit derived analytics and deduplication across sources?
7. Which data classes are returned: email, password-presence indicator, username, phone, personal details, payment data, session/cookie/token indicators?
8. Are raw credentials or complete records ever returned, and can they be disabled or redacted at source?
9. What are the API quotas, concurrency limits, polling/feed mechanisms, coverage windows and completeness indicators?
10. What are the source provenance, discovery timestamps, breach dates, confidence semantics and correction process?
11. What are the permitted retention periods, deletion obligations, data location, subprocessors and cross-border processing arrangements?
12. Is there a low-volume pilot or startup price for a limited Australian consumer service?

## Acceptance criteria

Do not enable the adapter until written terms explicitly cover:
- access and collection;
- persistent internal indexing;
- matching against user-submitted verified identifiers;
- derived data storage;
- end-user display and attribution;
- free and paid service model;
- retention, deletion and data location;
- incident notification and support.

## Other candidates

- Webz.io: keep as a technical diagnostic only. Current Cyber Addendum limits Cyber API use to legal entities and Verified Domains. It is not approved for end-user arbitrary email lookups or continuous ingestion.
- Have I Been Pwned: useful as a reference for user-initiated checks, but current terms prohibit building a substantially similar breach database/search service. Not selected as our repository feed.
- XposedOrNot: commercial API use requires attribution; redistribution/resale requires explicit written authorisation. Could be reconsidered only with a written licence.
- RansomLook: supplementary ransomware victim/claim intelligence, not a broad personal email exposure source. It may later enrich organisation/domain context but should not be represented as an email-breach feed.

## Current implementation state

The adapter interface and source governance remain provider-neutral. All external sources remain disabled until the source registry has an approved assessment. No FireIntel API key or collection job should be configured from this document alone.
