# Source publisher shortlist and permission assessment

**Status:** research shortlist only — no source in this document is approved, registered, enabled or authorised for collection.

**Assessment date:** 21 December 2026  
**Purpose:** identify a small, defensible publisher set for later legal, privacy and technical review. This is not an instruction to poll, scrape, crawl or ingest any source.

## Decision rules

- Discovery, publisher identity, permission, source approval, activation and polling are separate decisions.
- Public reachability, RSS availability, an open API, a Creative Commons licence claim, or an AI recommendation does not by itself establish permission for this product's commercial use, retention, matching or display.
- Prefer first-party organisation disclosures and regulator/ASX notices as evidence. Media and aggregator records are leads unless corroborated.
- Store only the minimum permitted metadata and original source reference. Never collect article bodies, credentials, personal records, attachments or leaked datasets.
- Do not directly visit ransomware leak sites or onion services. Any future ransomware metadata adapter must use a reviewed, documented third-party API and remain separately gated.
- No candidate below should be treated as an independent corroborating publisher until ownership and syndication relationships have been checked and recorded in the source-independence review.

## Candidate register

| Candidate | Why it is relevant | Ownership / independence evidence | Permission assessment | Recommendation |
|---|---|---|---|---|
| First-party organisation statements, ASX announcements and regulator notices | Strongest available public evidence for what an organisation or regulator actually said. | Publisher is the affected organisation, ASX-listed entity or regulator for each record. Record the specific issuer, not a generic “media” source. | Public access does not automatically grant bulk collection, long-term retention or republication rights. Use direct links and analyst-entered minimal facts pending legal review; seek permission before automated collection. | **Priority evidence class**, not one generic feed. |
| OzBreach | Australian public-interest incident register; its methodology describes inclusion criteria and separates confirmed disclosures, reporting and unknowns. | Independent register; exact operating entity and relationships to other publishers still need verification. | Public pages are useful research references. No product-specific permission for automated collection, retention or onward matching has been established. | **Research/reference lead only.** Use as a discovery index, then follow its original references. |
| Cyber Daily | Australian cyber-sector publisher with relevant incident reporting. | Its terms identify Momentum Markets Pty Ltd as publisher. Treat it as one publisher group; do not count republished Momentum network material as independent. | Terms acknowledge access via RSS but reserve copyright and prohibit copying, republishing or distribution without express permission. RSS availability is not a licence for our intended use. | **Permission inquiry required** before feed ingestion or persistent headline storage. |
| Recorded Future News / The Record | International cybersecurity reporting with relevant breach and ransomware coverage; a public RSS index is available. | Treat as Recorded Future News, not as a separate publisher for each tag/feed. Check syndication and ownership for each item. | The RSS listing demonstrates feed availability, not rights for commercial collection, retention, matching or display. Product-specific permission remains unknown. | **Permission inquiry / terms review required.** |
| RansomLook | Potentially useful structured ransomware-claim metadata without operating our own leak-site crawler. | Open-source project and API; upstream project identity, API operator and source relationships must be verified against the canonical project before use. | Upstream project material states CC BY 4.0 for its website/API/data. Verify the canonical licence, API terms, attribution requirements and whether all fields are covered. Treat every entry as an actor's allegation, not a confirmed breach. | **Conditional technical candidate** for a bounded API-only adapter after legal and provenance review. No Tor visits or direct DLS collection. |
| Aus Data Breaches | Australian breach-news discovery and links to original disclosures. | Aggregator; individual live-wire entries belong to the originating publishers. | Its terms allow short extracts with credit and a link, but expressly state that live-wire headlines/articles belong to publishers. That is not blanket permission to ingest the feed or repurpose publisher content. | **Discovery lead only** unless the relevant rights holders grant permission. |
| BleepingComputer | Established international security publisher and incident reporting. | Bleeping Computer LLC is named in its terms. | Current terms limit copying to personal, non-commercial use and prohibit indexing or building a business from contributions without written authorisation. | **Do not ingest** for this commercial product unless written permission is obtained. |

## Important exclusions and distinctions

- **ACSC advisories:** useful security-advisory intelligence, but advisories and CVEs are not breach disclosures and must never create a customer exposure claim. Keep the existing ACSC advisory path separate.
- **OAIC Notifiable Data Breaches statistics:** useful aggregate context, not an incident-level customer matching feed. Do not infer named organisations or individuals from aggregate statistics.
- **Aus Data Breaches / OzBreach / other aggregators:** multiple sites can repeat one original disclosure. The original organisation statement remains the primary evidence; syndication is not independent corroboration.
- **Ransomware/DLS claims:** actor-published victim names are unverified allegations unless independently corroborated. Never imply that an actor's post proves data theft or an individual's record inclusion.

## Required evidence before a source can be approved

For each exact channel/feed, record:

1. Legal publisher/operator identity and the entity controlling the feed.
2. Canonical feed/API URL and current terms/privacy URLs.
3. Evidence that the operator permits this product's specific access, collection, processing, retention, matching and display purposes.
4. Exact permitted fields, request limits, attribution, retention and deletion/takedown conditions.
5. Hosting/data-location and security review.
6. Primary-source and syndication relationships, including a reviewed independence group.
7. Reviewer, rationale, review date and next review due date.

If any item is unknown, leave it unknown and do not approve. Human approval must not automatically activate collection. Activation and the global polling switch remain separate controls.

## References reviewed

- [OzBreach — About the register](https://www.ozbreach.com/about)
- [OzBreach — Editorial methodology](https://www.ozbreach.com/methodology)
- [Cyber Daily — About](https://www.cyberdaily.au/about-us)
- [Cyber Daily — Terms and Conditions](https://www.cyberdaily.au/terms-and-conditions)
- [Cyber Daily — Copyright, Legal and Disclaimers](https://www.cyberdaily.au/copyright-legal-and-disclaimers)
- [The Record — RSS index](https://therecord.media/tag/rss)
- [RansomLook — project repository and licence](https://github.com/RansomLook/RansomLook)
- [RansomLook — glossary](https://www.ransomlook.io/glossary)
- [Aus Data Breaches — Terms of Use](https://ausdatabreaches.com/terms/)
- [BleepingComputer — Terms of Use](https://www.bleepingcomputer.com/terms-of-use/)
- [ACSC — Reporting cyber security incidents](https://www.cyber.gov.au/report-a-cyber-security-incident)
