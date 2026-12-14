# Source assessment: ShinyHunters-branded data leak site

- Assessment date: 2026-12-14
- Candidate type: dark-web data leak / extortion claim publication
- Candidate operator: ShinyHunters (claimed; not independently established for the newly announced site)
- Candidate state: `pending_review`
- Source approval: **not approved**
- Collection target: **not registered**
- Collection enabled: **no**
- Global Tor research control: must remain disabled until a separate, explicit operational approval

## Executive assessment

A new Tor leak site announced a ShinyHunters return in November 2026. The available public evidence supports the narrower conclusion that the publisher of the announcement had access to two historical ShinyHunters private signing keys. It does **not** establish that the original operators control the new site, that the new operation is continuous with the historical group, or that the site is currently available.

**Identity assessment: disputed / unresolved.** Do not label observations from this candidate as verified ShinyHunters activity. If this source is ever approved, preserve the publisher's self-attribution separately from Exposure Intelligence's attribution assessment.

## Public evidence reviewed

1. **BleepingComputer, 24 November 2026** — reports that the new site appeared on 23 November and that BleepingComputer verified signatures on two messages using historical 2020 ShinyHunters keys. The article records these fingerprints:
   - Historical RaidForums key: `1FC4D0B1DEE914BB05B57FABF1F1B98A51C989B3`
   - Historical Empire Market key: `828537C15F43F135A8317153CD16A1660CC7CE51`
   - Replacement key announced in March 2026: `F4953411767DE71BEDCDABCB76F4E26F7A20978A`
   - New key announced in November 2026: `27DA9D5B183247CADFC322880ABC63E30F73822E`

   BleepingComputer notes that the two 2020 keys had been revoked in March 2026, that the November messages it examined were not signed by the March replacement key, and that the historical keys had circulated among multiple people. Its reporting therefore establishes access to the old private keys, not definitive operator identity or continuity.

   Reference: https://www.bleepingcomputer.com/news/security/shinyhunters-resurfaces-after-fbi-arrests-uses-old-pgp-keys-as-proof/

2. **Fortra, 9 December 2026** — independently summarises the identity uncertainty and reports that the new site had not named new victims at the time of its article. It also distinguishes the separate INCEPTION leak site from the ShinyHunters-branded claim and notes that INCEPTION denied being ShinyHunters.

   Reference: https://www.fortra.com/blog/shinyhunters-is-back-what-you-need-to-know

3. **SecurityWeek, 25 November 2026** — reports the claimed return and separately discusses Okta's observations of possible historical links between a voice-phishing cluster and INCEPTION. This is not proof that INCEPTION is operated by ShinyHunters.

   Reference: https://www.securityweek.com/shinyhunters-claims-comeback-new-inception-group-rejects-alleged-ties/

These are secondary reporting sources. They are evidence for this assessment, not permission to access or collect from the onion service. Re-check for newer reporting before any future decision.

## Identity and attribution findings

| Question | Finding | Confidence |
|---|---|---|
| Did a new site claim to be ShinyHunters? | Yes, according to contemporaneous reporting. | High |
| Were historical ShinyHunters signatures verified by a reputable reporter? | Yes, for the messages examined by BleepingComputer. | High |
| Does this prove the original operators control the new site? | No. | High |
| Is continuity with the March 2026 replacement key established? | Not by the November signatures described in the reporting. | High |
| Is the new site currently available and stable? | Not established by the evidence reviewed here. | Low / unknown |
| Is automated collection authorised? | No permission evidence has been established. | Unknown; not approved |

Do not treat a valid signature as proof of a person's identity, current group membership, legal authority, or permission to collect the site.

## Proposed intelligence purpose

If identity, access and collection permission are later established, consider a narrowly scoped metadata-only adapter for public organisational exposure claims.

Potential fields:

- publisher's claimed actor name (verbatim and separately from assessed attribution);
- organisation name and domain(s) explicitly named in the notice;
- publication timestamp and claimed incident date, preserving source timezone/precision;
- opaque source post/reference identifier;
- broad claimed data categories, using a controlled vocabulary;
- claim status (new, updated, withdrawn, unavailable);
- source URL fingerprint and provenance;
- corroboration references, assessment confidence and reviewer rationale.

Do not collect or retain stolen data, sample records, credentials, passwords, session tokens, stealer logs, combo lists, private messages, attachments, archives or arbitrary page text. Do not download files to establish whether a claim is genuine.

## Permission and access assessment

| Control | Status | Required evidence / action |
|---|---|---|
| Source identity | Disputed | Independent evidence of current operator continuity; do not rely solely on self-assertion or revoked historical keys. |
| Current exact origin | Unknown | Obtain from independently attributable, current reporting; do not guess, enumerate or follow untrusted link lists. |
| Permission to access | Unknown | Legal/terms review and documented basis for the proposed access. |
| Permission for automated retrieval | Unknown | Explicitly establish whether the proposed automation is permitted. |
| Permission for metadata processing and customer matching | Unknown | Document legal/contractual basis and purpose limitations. |
| Retention and customer display | Unknown | Document permissible derived data, retention, attribution and disclosure conditions. |
| Rate limits and path scope | Not defined | Set only after access and collection scope are approved. |
| Security/privacy review | Not completed | Review untrusted content handling, data minimisation and operational safeguards. |

Public reachability, a published onion address, or the absence of a login prompt is not by itself approval for automated collection.

## Proposed qualification sequence

1. Reassess current identity evidence from independent reporting and cryptographic evidence, including revocation status and whether the March 2026 replacement key can be independently linked.
2. Record the exact current source origin only when obtained from a trustworthy, attributable source. Do not add a guessed onion address to the registry.
3. Complete legal, terms, access, automation, processing, retention and display reviews. If any required basis remains unclear, leave the candidate pending or reject it.
4. Define a single-origin, exact-path, low-rate scope with strict request, byte, page and time budgets, redirect rejection and no downloads, forms, authentication or access-control bypass.
5. Validate the parser offline using synthetic announcements and test only with synthetic customer identifiers.
6. Obtain explicit reviewer approval, then separately approve the target. Keep the global kill switch disabled until an operator authorises a controlled test window.

## Decision

**Do not enable or crawl this candidate at this time.**

Retain it as a high-priority research candidate because leak-claim metadata could be valuable to Exposure Intelligence. The immediate engineering work can proceed offline: build the synthetic announcement fixtures, extraction schema, attribution separation, confidence model, deduplication and alert pipeline. This creates useful progress without treating an unresolved criminal-site identity as trusted or assuming collection permission.
