# Aggregate stealer-exposure provider qualification — December 2026

## Objective

Obtain useful organisation/domain-level infostealer exposure signals without acquiring, downloading, parsing or retaining raw stealer logs, credentials, cookies, session tokens or stolen archives.

A provider API key or free trial is not permission to redistribute results to customers. Any provider used by Exposure Intelligence must expressly permit a commercial multi-tenant service, customer-domain matching, derived alerts, retention and customer-facing disclosure.

## Candidate assessment

### SOCRadar

Official responsible-disclosure programme:
https://socradar.io/responsible-disclosure/

- SOCRadar describes a free, non-sales-led notification programme for selected credible findings, including infostealer and ransomware exposures.
- The programme is a best-effort disclosure channel, not continuous monitoring, a feed, or a promise to investigate every organisation.
- It may be useful as an occasional independent research notification route, but it is not a machine-ingestion source.

SOCRadar Free Edition:
https://socradar.io/resources/report/socradar-products-bannerabout-socradar-free-edition/

- Its published Free Edition exclusions include deep/dark-web source monitoring, API integrations, and service-provider use.
- It is therefore not a viable foundation for Exposure Intelligence's core monitoring or a multi-customer integration.

SOCRadar platform terms:
https://socradar.io/terms-of-service/

- The published terms limit CTI data to the customer's internal business purposes and prohibit making the data available to third parties.
- Do not ingest or republish platform data in Exposure Intelligence without a separate written agreement explicitly granting those rights.

Disposition: use the responsible-disclosure programme only as a voluntary notification route; do not use Free Edition or platform data as a commercial data feed.

### Dark Radar

Official API documentation:
https://docs.darkradar.com/docs/

- The API documents event retrieval for employee leaks, customer leaks and portfolio monitoring, with webhook support.
- The documentation also exposes raw log archive download capabilities. Exposure Intelligence must not call those endpoints.
- The API appears technically relevant, but public documentation reviewed here does not establish pricing or downstream commercial redistribution rights.

Qualification questions:
1. Is there an affordable API-only or start-up tier?
2. Does the contract permit a multi-tenant customer-facing exposure monitoring service?
3. Can the integration return only aggregate exposure metadata (domain, event time, source class, confidence, opaque reference) without raw records?
4. Can raw archive endpoints be disabled at account/API-key level?
5. What are the retention, deletion, attribution, regional processing and breach-notification obligations?

Disposition: strongest technical candidate for a future vendor conversation, but not approved and not assumed affordable.

### SpyCloud

Official API overview:
https://spycloud.com/products/spycloud-api/

- Its API supports identity and domain searches and includes infostealer-related information.
- The vendor documentation describes highly sensitive response categories, including passwords, cookie counts, PII and device/application data.
- No pricing or downstream redistribution permission was established from the public documentation reviewed.

Qualification questions are the same as Dark Radar, with particular emphasis on response minimisation and whether the vendor can suppress secrets and raw identity artifacts before delivery.

Disposition: technically relevant but likely an enterprise procurement path; not approved and not assumed affordable.

## Recommended low-cost sequence

1. Use RansomLook as the first DLS aggregator candidate, subject to source registry review and a bounded public API pilot. Its own site states CC BY 4.0 applies to its API responses and datasets, including commercial reuse with attribution.
2. Build the metadata-only adapter and internal health controls before adding a paid stealer provider.
3. Use SOCRadar's responsible-disclosure channel for occasional selected notifications, not as a continuous data feed.
4. Request a no-cost technical/pricing discussion with Dark Radar and ask specifically for an aggregate-only response mode and written MSP/MSSP/customer-facing rights.
5. Do not pay for SpyCloud or any other provider until unit economics are known and the product can prevent raw secret ingestion.

## Required contract checklist

A provider is not approved until the source registry contains:
- signed terms or written permission for commercial multi-tenant use;
- explicit customer-domain matching and customer alert rights;
- downstream display/derived-data rights and required attribution;
- permitted data fields and technical ability to suppress raw secrets;
- retention, deletion, correction and incident-notification requirements;
- rate limits, availability commitments, support contacts and price model;
- data residency/subprocessor information and applicable privacy terms;
- review owner, approval date and review due date.

No provider credentials have been requested or configured. No provider API has been called. This document does not approve or activate any source.
