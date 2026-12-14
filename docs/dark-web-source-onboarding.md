# Dark-web intelligence source onboarding

## Objective

Build useful, defensible exposure intelligence coverage from a governed portfolio of sources. A source is not crawlable merely because its address is known or reachable through Tor. Every source must have a recorded identity, a documented permission basis, a narrow collection scope, an accountable reviewer and an expiry/review date.

This runbook complements the existing `source_candidates`, `source_assessments`, `source_registry`, `source_review_events` and `research_source_targets` data model. It does not create an approval, enable a source, or change the global Tor research kill switch.

## Coverage strategy

Build coverage in layers rather than relying on a large list of unverified onion links:

1. **Licensed threat-intelligence feeds and APIs** — first choice for repeatable, contractually defined coverage. Prioritise providers that supply breach/ransomware incident metadata, provenance, timestamps, confidence and permitted customer matching.
2. **Public incident and victim-notice sources** — official advisories, incident disclosures, regulator notices and public ransomware incident summaries. Prefer documented feeds, APIs or publisher-approved access.
3. **Community and researcher-maintained indexes** — candidate discovery only until the operator, provenance, terms, reliability and collection permission are established.
4. **Explicitly authorised onion sources** — narrow, source-specific monitoring of public-facing claims or notices where the source owner/operator's permission and terms allow the proposed access and processing.
5. **User-reported leads** — investigation leads requiring independent validation; never treat a submitted URL or screenshot as verified evidence.

The first two layers can provide useful real-world coverage while onion-source governance is being completed. They must use their own approved ingestion adapters and must not be routed through the Tor crawler by default.

## Source lifecycle

A source progresses through these states:

`discovered → pending_review → approved → enabled`

Alternative terminal or pause states are `rejected`, `deferred` and `suspended`. Approval and enablement are separate decisions. A source may be approved for a limited purpose but remain disabled until its adapter, controls and test evidence pass.

### 1. Discover and register a candidate

Create a `source_candidates` record with:

- stable candidate ID and display name;
- source type (`dark_web`, `public`, `commercial`, `community` or `user_reported`);
- operator/publisher, if known;
- exact source URL or onion origin (do not guess or normalise away evidence);
- discovery method and date;
- a concise description of what the source publishes;
- proposed identifier types and permitted purposes.

A candidate record is not permission to access the source. Do not automatically probe candidate URLs.

### 2. Establish permission and scope

Before any collection, retain evidence addressing each of these independently:

- **Access:** may the platform visit the source at all?
- **Collection:** may it automatically retrieve the proposed pages or feed?
- **Processing:** may it extract the proposed metadata and compare it with customer-provided identifiers?
- **Retention:** what derived evidence may be stored, for how long, and on what basis?
- **Display:** what may be shown to a customer, including attribution and source references?

Record the permission basis, the applicable terms or written authorisation, the reviewer, the review timestamp and a review/expiry date. If any permission is unknown, ambiguous or contradicted by terms, leave the candidate pending or reject it. Public accessibility alone is not evidence of permission for every form of automated collection or downstream processing.

For onion sources, record the exact v3 onion origin, exact path prefixes, start path, allowed request method/content types, rate limit, page/depth/byte budgets, redirect policy, and any excluded paths. No wildcard onion domains or broad crawl scopes.

### 3. Assess source quality and risk

The reviewer must document:

- **Identity and provenance:** who operates it, how that is known, and whether the source is primary, secondary or an aggregator.
- **Relevance:** which incident types and geographies it covers; whether it provides stable references and dates.
- **Reliability:** historical accuracy, duplicate rate, corrections, false claims and corroboration options.
- **Freshness:** publication cadence, observed lag and last successful update.
- **Security:** content is untrusted input; no scripts, downloads, attachments, forms, authentication attempts or executable content.
- **Privacy:** no collection of credentials, access tokens, raw stolen datasets, private communications or unrelated personal information. Avoid retaining raw page bodies.
- **Legal/contractual basis:** jurisdiction, terms, written permission and any restrictions on matching, retention or display.
- **Operational risk:** availability, rate limits, service impact, Tor egress constraints and a kill-switch path.

A source with unverifiable provenance or repeated fabricated claims should not be used as a basis for customer alerts.

### 4. Test without customer impact

Use a test account and synthetic identifiers. Record source test evidence and quality results. Verify:

- the adapter accesses only the approved origin and path;
- redirects and out-of-scope links are rejected;
- response size, page count, depth, timeouts and request rate are bounded;
- only approved metadata fields are extracted;
- raw source content and unrelated personal data are not persisted;
- duplicate notices are deduplicated;
- timestamps, references, attribution and confidence are represented correctly;
- errors are observable and the source can be disabled immediately.

Do not use real customer identifiers during source qualification. A successful network request is not a successful quality test.

### 5. Approve, enable and review

Approval requires all applicable assessment flags in `source_assessments` to be complete, including permission, terms, privacy, provenance, retention, security and jurisdiction review. The decision, reviewer reference, evidence basis, notes and review due date must be recorded.

For an onion target, the source approval is not sufficient on its own. The target must also have a separately approved origin/path/budget scope and current authorisation. The global research control must remain disabled until the operator explicitly authorises a controlled test window.

Review sources at least by their recorded due date and sooner after a terms change, ownership change, security incident, material accuracy issue or complaint. Suspend immediately if permission becomes unclear or the source behaves outside its approved scope.

## Onion-source operating rules

- One source and one explicit path scope per target.
- Use only the isolated NAS Tor SOCKS transport; never expose SOCKS to the LAN or public internet.
- No directory enumeration, broad crawling, authentication, bypassing access controls, forms, uploads, downloads or redirect following.
- No collection or storage of leaked credentials, passwords, tokens, private records or raw stolen datasets.
- Extract only approved incident metadata and opaque source references. Store fingerprints and provenance rather than page bodies.
- Do not infer that a ransomware claim is true. Treat it as an unverified claim until corroborated.
- Enforce per-source rate limits, per-run budgets, an overnight execution window, a non-overlap lock and a hard stop.
- Re-check approval and the global kill switch immediately before each target and before persisting results.

## Initial coverage backlog

These are source *classes* to investigate, not pre-approved sources or asserted onion addresses:

| Priority | Source class | Value | Preferred acquisition |
|---|---|---|---|
| P1 | Licensed breach/exposure intelligence provider | Structured breach metadata, provenance and customer matching | Contracted API/feed |
| P1 | Public ransomware incident/victim-notice index | Incident claims, organisation names, dates and references | Approved API/feed or publisher-approved access |
| P1 | Official breach disclosures and security advisories | Corroboration and high-confidence incident context | Official API, RSS or permitted public pages |
| P2 | Researcher-maintained dark-web monitoring index | Discovery and corroboration of public claims | Documented API/feed and explicit terms |
| P2 | Individual onion-hosted public claim/notice pages | Direct source observation | Written authorisation and narrow approved target |
| P3 | User-submitted source leads | Expand candidate discovery | Manual triage; never auto-crawl |

Do not populate the production registry with guessed onion URLs or lists copied from unverified directories. Candidate discovery and source approval are distinct workflows.

## Named leak-intelligence candidates (discovery only)

The following names are prioritised for research because they are associated in public reporting or secondary source lists with breach claims, leak announcements or cybercrime discussions. This is a discovery backlog, not a verified directory, permission grant, or instruction to visit or crawl any site.

| Candidate | Intended intelligence | Initial disposition | Qualification notes |
|---|---|---|---|
| ShinyHunters-branded data leak site | Victim/organisation claims and publication metadata | `pending_review`; disabled | See [ShinyHunters source assessment](source-assessments/shinyhunters-2026-12.md). Current operator identity is unresolved. |
| DarkForums | Public breach and data-leak discussions | `discovered`; disabled | Independently establish current operator, exact source identity, terms and access scope. |
| BHF | Public claims/discussions relevant to corporate exposure | `discovered`; disabled | Avoid combo lists, credentials and stealer-log contents; metadata-only purpose must be established. |
| Cracked | Public breach/exposure claims and historical references | `discovered`; disabled | Verify current status and distinguish authentic service from clones or successors. |
| LeakBase | Historical breach/exposure references | `deferred`; disabled | Treat as historical research unless independently verified evidence establishes a current, authorised source. |
| BreachForums-branded services | Historical claims and attribution context | `deferred`; disabled | Do not assume a similarly named successor or clone is authentic. |

For all candidates, the only proposed initial product purpose is to identify and assess public claims about organisational exposure. Do not ingest credentials, combo lists, stealer logs, private messages, stolen records or downloadable datasets. A candidate remains non-operational until its own assessment is complete.

A source-specific assessment should record the evidence date and source URLs, identity confidence, permission basis, terms, exact permitted scope, quality limitations, reviewer and review date. Do not register guessed onion addresses or infer current availability from historical reporting.

## Definition of real coverage

Do not describe the platform as having real dark-web coverage until at least one non-synthetic source has:

1. a documented permission basis and current terms review;
2. a completed source assessment and recorded approval;
3. an enabled, separately scoped target or approved feed adapter;
4. a successful test with synthetic identifiers and quality evidence;
5. provenance, confidence, freshness and attribution captured end-to-end;
6. monitoring, rate limits, retention and emergency disablement tested.

The NAS-owned synthetic fixture remains a transport/integration test only. It must never be counted as a production intelligence source.
