# Exposure intelligence source ecosystem

## Purpose

Prioritise sources that publish signals of organisational exposure. The product collects **claim metadata and provenance**, not the underlying stolen material. All entries below are discovery categories, not verified services, approved sources, or crawl instructions.

## Source families and ingestion contracts

| Family | Typical signals | Preferred ingestion path | Default state |
|---|---|---|---|
| Breach / leak forums | Public posts claiming corporate databases, breaches or access incidents | Approved public pages, documented APIs, licensed feeds, researcher-submitted references | Candidate / disabled |
| Ransomware data-leak sites (DLS) | Named victims, extortion claims, publication updates | Narrow, low-rate metadata adapter for an approved public announcement surface | Candidate / disabled |
| Public Telegram channels | Publicly posted breach claims and threat-actor announcements | Official Telegram API / approved provider, public channels only, metadata-first | Candidate / disabled |
| Initial-access broker reporting | Claims that access to an organisation is offered or transferred | Public reporting, licensed intelligence, or authorised non-transactional metadata feeds | Candidate / disabled |
| Public stealer-log reporting | Aggregate evidence that an organisation/domain appears in an exposure campaign | Licensed aggregate exposure feed or reputable research report; never raw logs | Candidate / disabled |
| Public incident disclosures | Organisation disclosures, regulator notices, security advisories | RSS, APIs, public web pages and structured feeds | Candidate / disabled |
| Community / ecosystem discussion | Source status, attribution disputes, infrastructure changes | Public research and human-reviewed references | Candidate / disabled |

## Candidate taxonomy from discovery research

Names supplied in discovery research (including DarkForums, XSS, Exploit, BHF, Dread and Altenen) must be entered as candidate labels only. Their status, ownership, current address, successor relationships, language, availability and access conditions require independent, dated verification. Seized or legacy names (including BreachForums, RaidForums, Cracked, Nulled, LeakBase and RAMP) must not be assumed authentic when a clone or successor appears.

Threat actor names (for example ransomware brands) are labels attached to claims, not trusted identities. Keep the publisher's claimed actor separate from analyst-assessed attribution.

## Explicit exclusions

Do not build or use:
- sock-puppet account pools, fake identities or account-sharing infrastructure;
- CAPTCHA-solving, anti-bot evasion, browser-fingerprint spoofing or session-cookie automation;
- credential harvesting, password testing, session-token collection or raw stealer-log ingestion;
- private Telegram group access, invitation abuse or scraping private messages;
- purchasing access, stolen datasets or illicit goods;
- downloading archives, database dumps, samples or victim files.

When a source requires authentication, bypassing a technical restriction, or collection outside a documented permission basis, mark it unavailable for automated collection and seek a licensed or authorised feed instead.

## Metadata contract

An approved adapter may submit only:
- source ID and opaque post/reference ID;
- source family and source URL fingerprint;
- publication timestamp and claimed incident date;
- organisation name and explicitly stated organisation domains;
- publisher-claimed actor label and separately assessed attribution;
- broad controlled data categories (never actual values);
- claim status (new, updated, withdrawn, unavailable);
- short neutral summary that contains no personal records;
- corroborating reference fingerprints;
- reviewer-assessed confidence factors.

No raw page body, HTML, screenshots, attachments, leaked samples, email addresses, phone numbers, usernames, passwords, cookies, tokens, or records enter the claim pipeline.

## Confidence and correlation

The initial transparent score is a reviewer assessment, not an ML prediction:

| Factor | Maximum |
|---|---:|
| Source identity confidence | 30 |
| Provenance / evidence quality | 25 |
| Independent corroboration | 25 |
| Freshness | 10 |
| Claim specificity | 10 |
| **Total** | **100** |

Bands: low below 55; moderate 55–79; high 80–100. A high score is not proof that the alleged breach occurred. Attribution is never inferred from the publisher's claimed actor label.

The correlation key groups likely duplicate claims by primary domain, claimed incident date, claimed actor label and data categories. It is a triage aid, not a determination that two posts describe the same incident. Preserve each source observation and its provenance independently. Corroboration counts reviewed publisher-independence groups rather than raw source IDs: sources known to share ownership or syndicate the same report must use the same group. An administrator must record the ownership/syndication review before the group affects corroboration. Until reviewed, each source falls back to its own source ID; this avoids accidentally suppressing corroboration based on unverified assumptions. Revoking a review restores that fallback.

## Cost-aware collection

- Prefer RSS, APIs, public disclosure feeds and licensed aggregate feeds over repeated full-page crawling.
- Poll sources at conservative intervals; use conditional requests or provider cursors where supported.
- Store fingerprints and normalised metadata, not copies of source content.
- Deduplicate before enrichment; use deterministic rules before invoking any AI.
- Reserve AI for ambiguous organisation resolution and analyst summaries after minimisation.
- Apply per-source page, byte, time and request budgets; exponential backoff and circuit breakers.
- Keep collection scheduling independent from the Cloudflare Worker application cron.
- Track source health and evidence freshness; stale or disputed sources automatically lose confidence.

## Telegram-specific controls

Only public channels and content accessible through documented, permitted API use are in scope. Store channel identity, public post reference, timestamp and exposure-claim metadata. Do not join private groups, evade invitation controls, collect member lists, or ingest credentials and raw logs. Honour API terms, rate limits, deletions and retention requirements.

## Acceptance criteria for a source adapter

1. Source identity and current endpoint have dated evidence.
2. Terms, legal basis and automated access scope are reviewed.
3. Adapter has a bounded request budget and explicit stop conditions.
4. Parser emits only the metadata contract above.
5. Synthetic fixtures cover duplicates, false claims, actor ambiguity, malformed domains, withdrawn claims and malicious HTML.
6. No external network access occurs in unit tests.
7. Source approval, review expiry and global kill switch are checked before runtime collection.


## Implemented DLS RSS parser contract

`apps/cloudflare/src/exposure_dls_rss.py` provides a bounded parser for RSS 2.0 and Atom feeds. It performs no network requests. It accepts only an explicit `urn:exposure-intelligence:claim:v1` metadata element inside each item/entry and ignores titles, descriptions, enclosures, arbitrary HTML and other feed text.

The parser enforces a 256 KiB feed limit, a 50-item limit, a 20-domain limit, timezone-aware publication dates, controlled categories and the shared claim validator. DTD/entity declarations are rejected. Items without the explicit metadata element are skipped.

**Compatibility limitation:** ordinary ransomware DLS RSS feeds generally do not publish this custom metadata namespace. They will not automatically produce claims. A source-specific, reviewed mapping step is still required; do not infer domains or organisations from arbitrary descriptions. The next integration stage must use an approved feed endpoint and a documented mapping for that source.
