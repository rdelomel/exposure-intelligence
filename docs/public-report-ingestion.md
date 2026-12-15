# Public cyber report metadata ingestion

**Status:** initial public/free feed catalogue and local metadata-only collector.  
**Scope:** conventional HTTPS RSS/Atom feeds published by government agencies and security research teams.  
**Not in scope:** Tor, onion services, leak sites, private forums, Telegram, credential data, full report/article text, attachments, or commercial APIs.

## Sources

The initial catalogue is in [public_feeds.json](public_feeds.json). It contains public feeds from:

- Australian Cyber Security Centre (ACSC)
- US Cybersecurity and Infrastructure Security Agency (CISA)
- CERT-EU
- UK National Cyber Security Centre
- Palo Alto Networks Unit 42
- Cisco Talos
- Google Cloud Threat Intelligence
- Microsoft Security Blog
- The DFIR Report

The feeds are public and can be read without a paid subscription or API key. This is an access statement, not a grant of commercial republication rights. The catalogue deliberately records `commercial_reuse: not_assessed`; verify each publisher's terms before using any metadata in a paid service.

## Running locally

From the repository root:

```bash
python3 research-public-reports/public_report_feed_ingest.py
```

Optionally write the JSON result to a local file:

```bash
python3 research-public-reports/public_report_feed_ingest.py --output /tmp/ei-public-report-metadata.json
```

The collector uses only Python's standard library. It does not require Docker, Tor, API keys or paid services.

## Data minimisation and safety

Each collected record contains only:

- feed ID and publisher attribution
- report/article title
- publisher-supplied publication date, if present
- canonical HTTPS article URL
- collection timestamp

It intentionally discards RSS descriptions, Atom summaries, article bodies, images, attachments, author names and arbitrary external links. It strips URL query strings and fragments to avoid retaining tracking parameters or accidental tokens. Article links are accepted only when they use HTTPS and the exact publisher host used by the feed.

Network controls are bounded: 12-second timeout, 1 MB maximum feed response, 100 entries per feed and 500 records per run. Redirects are rejected for manual review. XML DTD/entity declarations are rejected. Errors contain bounded status codes only, not response bodies.

The tool writes metadata to stdout or a caller-selected local file. It does not write to D1, create source candidates, approve sources, or trigger any crawler.

## Operational boundary

- Treat every report as an intelligence lead, not proof that a breach claim is true.
- Corroborate important claims with independent reporting and primary advisories.
- A public report mentioning an onion address does not authorise collection from that address.
- Public accessibility, feed inclusion, reachability and confidence scores are never permission.
- Keep the global Tor research kill switch engaged. No real onion source is selected or authorised by this feature.
- Preserve publisher attribution and link users to the original report.
- Before commercial use, assess publisher terms, copyright, privacy and applicable Australian legal obligations.

## Validation

Run the isolated unit tests with:

```bash
python3 -m pytest research-public-reports/tests
```

These tests use synthetic RSS/Atom fixtures and make no network requests.
