# Governed public breach-report intelligence

This workflow is separate from vulnerability advisories and customer exposure claims.

## End-to-end lifecycle

1. Run public-web discovery with categories `public_disclosure`, `research_blog` and/or `licensed_feed`.
2. Verify a candidate using the existing HEAD-only verification endpoint. Reachability is not trust or permission.
3. Review the original operator terms, collection rights, processing, retention, privacy, provenance, security and jurisdiction.
4. Submit the assessment through the source-governance API. Approval creates a source-registry record with `enabled=0`.
5. A second explicit activation action enables the source for `public_breach_reporting` only.
6. Fetch a bounded RSS/Atom feed using the generic `rss_atom` adapter and submit only metadata to the public breach report intake.
7. Analysts accept, reject or mark each observation as duplicate. Decisions are one-way and audited.

## Discovery

Use the existing `POST /internal/v1/source-discovery/runs` endpoint with a focused campaign, for example:

```json
{
  "campaign": "Australian and international public data-breach disclosures, regulator notifications, ransomware incident reports and reputable breach research. Prefer primary disclosures, regulator notices, official RSS/Atom feeds and established security researchers. Exclude vulnerability advisories unless they describe a confirmed data breach.",
  "categories": ["public_disclosure", "research_blog", "licensed_feed"],
  "max_candidates": 10
}
```

Discovery uses public web search. It does not crawl restricted services, Tor/onion sites, private groups or leaked datasets. AI relevance and credibility scores are triage hints only.

## Assess and approve a candidate

Use `GET /internal/v1/source-governance/discovery-candidates?status=pending` to list candidates.

`POST /internal/v1/source-governance/discovery-candidates/{candidate_id}/assess` requires:
- Reviewer identity and rationale.
- A concrete RSS/Atom feed URL and the operator's terms URL.
- A documented permission basis and retention policy.
- Explicit access, collection, processing and retention permission.
- Terms, privacy, provenance, retention, security and jurisdiction review.
- A future review-due timestamp.

An approved source is registered but remains disabled. Display permission is recorded separately and is not required for metadata collection. If display permission is granted, its conditions must be documented.

## Activate

`POST /internal/v1/source-governance/sources/{source_id}/activate` requires a second reviewer identity and rationale. It rechecks approval currency and the collection permission evidence. Activation is limited to `public_breach_reporting`; it does not authorise identifier matching or exposure-claim monitoring.

## Collect and review reports

Configure `PublicFeedSource(record_type="public_breach_report")` and parse bounded RSS/Atom bytes with `RSSAtomAdvisoryAdapter`. The adapter returns title, publisher, source reference, publication date and report URL. It does not copy article bodies, descriptions, enclosures or images. Organisation and incident date remain unset unless independently supplied and verified by an analyst.

Submit 1–50 metadata records to `POST /internal/v1/public-breach-reports`. The source must be approved, enabled and current for `public_breach_reporting`. Intake is idempotent.

Use `GET /internal/v1/public-breach-reports?status=pending` and `POST /internal/v1/public-breach-reports/{observation_id}/review` for analyst review. Accepted means the report metadata has been reviewed; it does not mean the organisation's breach is independently proven, nor does it create a customer exposure claim.

## Authentication and safety

- Source discovery and governance use `EI_SOURCE_DISCOVERY_TOKEN` (minimum 32 characters).
- Report intake and review use a separate `EI_PUBLIC_BREACH_REPORT_TOKEN` (minimum 32 characters).
- Keep both tokens in server-side secret storage. Never embed them in a browser bundle.
- No automatic scheduler or feed poller is enabled by this change. Collection must be deliberately orchestrated after source approval and activation.
- Do not store report bodies, leaked datasets, credentials or raw personal information in this metadata pipeline.
- Source permission is purpose-specific and time-bounded. Reassess sources before the review-due date.
