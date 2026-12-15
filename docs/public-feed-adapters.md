# Generic public feed adapters

## Design

Public feed connectors are split into three layers:

1. Source definition in apps/cloudflare/source_definitions/public_feeds.toml:
   identity, publisher, feed URL, adapter name and permission metadata.
2. Adapter in apps/cloudflare/src/public_feed_adapters.py:
   format-specific parsing of bounded bytes into the canonical public-advisory record.
3. Manual governed ingestion in public_advisory_api.py:
   validates the record, checks source_registry approval for
   public_advisory_monitoring, stores metadata idempotently and requires analyst review.
   This token-protected endpoint is a manual submission path; it accepts an approved
   source even when its general enabled flag is false. Automated retrieval must continue
   to require enabled=true through the default governance gate.

The parser does not fetch URLs, approve sources, write to D1, create exposure claims,
or activate collection. Transport and scheduling are separate and must call the
existing source-governance gate with its default require_enabled=true before retrieval.

## Canonical record

The RSS/Atom adapter emits the exact contract accepted by
POST /internal/v1/public-advisories:

- source_id, source_family, source_reference
- feed_url, publisher, title, published_at, advisory_url
- record_type, requires_analyst_review

The reference is a SHA-256 digest of the stable feed GUID/Atom ID, falling back
to the article URL when the feed has no stable identifier. Descriptions, article
bodies, enclosures and arbitrary feed content are not copied.

## Adding a source

Add a [[sources]] entry to the TOML catalogue with a unique source_id, publisher,
HTTPS feed URL and adapter name. The same rss_atom adapter handles RSS 2.0 and
Atom 1.0; a second feed requires no ingestion-engine change.

A new format gets its own adapter implementing FeedAdapter.parse(payload, source)
and is registered explicitly in default_adapter_registry().

## Safety and ACSC state

- Feed payload limit: 256 KiB; item limit: 50.
- DTD/entity declarations are rejected.
- Feed and article URLs must be HTTPS, without URL credentials or non-standard ports.
- Publication dates, when supplied, must be timezone-aware.
- The parser does not fetch linked article pages.
- Every record requires analyst review.
- ACSC metadata permission is recorded as approved in the source catalogue and runtime registry; `enabled=0` remains in force.
- The manual advisory intake endpoint may accept explicitly submitted ACSC metadata while the source remains disabled. It does not fetch the feed.
- Automated transport/scheduling remains blocked unless a future, separately reviewed change enables the source and uses the default enabled-source gate.
- The synthetic example remains pending and disabled.

The ACSC live endpoint was tested on 15 December 2026: HTTP 200,
application/rss+xml, 3,712 bytes, and five entries parsed successfully by
the rss_atom adapter. No D1 ingestion or scheduled retrieval was performed.

The cyber.gov.au copyright statement applies CC BY 4.0 to website material except
the Commonwealth Coat of Arms, ACSC logo, third-party content and other
specifically excluded material. Required attribution is:
"© Commonwealth of Australia 2026."
Source terms: https://www.cyber.gov.au/about-us/copyright

The approval recorded here is deliberately narrow: metadata-only use of
non-excluded material with attribution. It is not blanket permission to copy
article bodies, images, logos or third-party material. Reassess those uses
separately. Source-registry approval and an explicit enablement decision are
still required before any production ingestion or polling.
