# Generic public feed adapters

## Design

Public feed connectors are split into three layers:

1. Source definition in apps/cloudflare/source_definitions/public_feeds.toml:
   identity, publisher, feed URL, adapter name and permission metadata.
2. Adapter in apps/cloudflare/src/public_feed_adapters.py:
   format-specific parsing of bounded bytes into the canonical public-advisory record.
3. Governed ingestion in public_advisory_api.py:
   validates the record, checks source_registry approval for
   public_advisory_monitoring, stores metadata idempotently and requires analyst review.

The parser does not fetch URLs, approve sources, write to D1, create exposure claims,
or activate collection. Transport and scheduling are separate and must call the
existing source-governance gate before retrieval.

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
- Both example source definitions are pending and disabled.

The ACSC endpoint is a candidate only. Live GET behaviour, feed format, terms,
licence, attribution and permitted use have not been validated by this implementation.
Do not enable or poll it until those checks and source-registry approval are complete.
