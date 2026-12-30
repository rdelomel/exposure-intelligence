# Webz.io connector (opt-in)

This integration provides bounded metadata discovery for Webz.io News, Blogs, Forums,
Reviews and Dark Web APIs. It is a separately invoked research connector and is not
imported by the Cloudflare Worker, scheduled, or enabled by default.

## Capabilities

- Search metadata: `WebzClient.search_metadata(product, query, size=10)`
- Segmentation: `WebzClient.segment(product, query, field)`
- Source-interest profile: `profile_source_interest(client, query)`
- Open-web products: News, Blogs, Forums, Reviews
- Dark-web product: Cyber/Dark Web search and segmentation

Search responses are reduced to an allowlist of post metadata. Full text, article bodies,
email/phone/credential values, breach records, attachments, cached pages and images are
never returned by this connector. Segmentation returns aggregate bucket labels and counts.

## Configuration

Supply the Webz.io token at runtime from a secret store or environment variable. Never
commit it, include it in logs, or put it into a source record. The client uses Bearer
authentication for News/Blogs/Forums and the documented token query parameter for
Reviews and Dark Web endpoints. API permissions are product-specific; a 401 is surfaced
as a sanitised `unauthorised` result.

## Example (manual research runner only)

```python
import os
from webz_connector import WebzClient, profile_source_interest

client = WebzClient(os.environ["WEBZ_API_TOKEN"])
profile = profile_source_interest(
    client,
    '"Australian organisation" AND (ransomware OR data breach)',
    products=["news", "blogs", "forums", "dark_web"],
)
print(profile)
```

A profile makes one segmentation request per selected field (four per product in the
default profile). Each segmentation request consumes one Webz.io credit. It is not a
collection run and does not create exposure claims.

## Deliberate exclusions

The Data Breaches, MFA Bypass, Non-Human Identity and credential-oriented endpoints are
not wired into this connector. Their result sets can contain passwords, session tokens,
API keys, personal identifiers or other sensitive records. Exposure Intelligence will
not ingest those records. Any future integration must be designed around provider-side
verified-domain queries and minimal exposure-status metadata only.

No API calls are made until a human invokes the runner with a configured token. No source
is automatically approved, activated, or matched to a customer from a Webz.io result.
