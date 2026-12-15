# Public advisory feed ingestion: review and implementation boundary

## Architecture review (main at acfbf56)

### Existing components

- `exposure_dls_rss.py` is a metadata parser for the project's own namespaced claim vocabulary. It deliberately ignores ordinary publisher descriptions and cannot parse CISA-style advisories into claims.
- `exposure_claim_pipeline.py` requires at least one affected organisation domain and confidence factors. A general CVE/security advisory usually has neither a confirmed affected organisation nor an exposure claim, so it is the wrong persistence model.
- `exposure_review_candidates` (migration 0023) allows only `ransomware_dls`, `public_telegram`, and `licensed_feed`; it is not a generic public-advisory queue.
- `exposure_claim_api.py` recognises `public_disclosure`, but its governance gate requires an approved public source and `exposure_claim_monitoring`, then the claim schema requires organisation domains. That path must not be used for generic advisories.
- `source_registry_governance.py` supplies a reusable fail-closed registry check. Approval is purpose-specific, time-bounded and requires terms and a permission basis.
- `ransomlook_poller.py` is an isolated, hard-coded RansomLook poller for `dark_web` sources. It is not a generic feed transport.
- Source discovery and source review are intentionally separate from source activation and claim ingestion. Preserve that separation.

### Security and correctness observations

1. **CISA GET/HEAD mismatch:** the direct GET returned 403 while the verifier's HEAD returned 200. Treat the source as inaccessible/unverified until GET behaviour and permission are independently established. HEAD reachability is not proof of feed retrieval or collection rights.
2. **Public advisory != organisation exposure:** advisory metadata must be stored and classified separately. Never infer affected customers, domains, incidents or compromise from a publisher title.
3. **Review queue schema gap:** migration 0023 excludes `public_disclosure`; do not widen that claim-oriented queue as a shortcut.
4. **No generic safe transport:** the current DLS parser accepts bytes but does not fetch. A future transport needs HTTPS-only URL policy, DNS/IP SSRF controls, redirect revalidation, strict timeouts, response byte limits, content-type checks and no cookies/auth.
5. **Source approval is not universal permission:** source type, collection purpose, jurisdiction, terms, retention, display and review expiry must be assessed before polling. A discovery score or `clear_public` signal is not permission.
6. **Claim ingestion is a separate authority:** no AI classification may approve sources, set customer domains, create claims or declare incidents verified.
7. **Production configuration needs remediation:** the last observed Worker deployment reported `ENVIRONMENT=development`, `ENABLE_DEV_VERIFICATION_CODES=true` and `DELIVERY_PROVIDER=dev`. Treat this as a production-readiness blocker; verify current settings and change only through an approved release/configuration process.
8. **Existing poller hardening:** `ransomlook_poller.py` is bounded and disables redirects, but relies on the caller to obtain fresh control-plane approval immediately before polling. It should remain isolated; its caller and deployment controls need independent review.

## Implemented in this branch

- Added a pure RSS 2.0 / Atom parser for ordinary public security advisories.
- Extracts only publisher, title, stable hashed item reference, timezone-aware publication timestamp, feed URL and advisory URL.
- Ignores descriptions, summaries, content, enclosures and arbitrary extension fields.
- Rejects DTD/entity declarations, non-HTTPS URLs, URL credentials, missing stable IDs/links, malformed dates, oversized feeds and feeds over 50 items.
- Deduplicates repeated publisher IDs within one feed.
- Marks every record as requiring analyst review.
- Does not fetch, crawl, persist, classify with AI, create exposure claims or correlate customer domains.

## Deliberately not enabled

No real source has been approved or polled. No campaign, scheduler, Worker route or D1 ingestion has been added. The CISA feed remains unapproved and its GET 403 remains unresolved.

## Next implementation stage

After fixture tests and code review, design a separate advisory observation/review table and authenticated intake endpoint. Only then design an isolated transport with DNS/IP SSRF protections, redirect revalidation, strict response controls and registry approval checks. Keep advisory classification as a proposal; analyst adjudication remains mandatory. Customer exposure correlation requires separate, evidence-backed organisation/domain assessment.
