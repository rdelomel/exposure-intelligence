# Intelligence worker

This process is intentionally separate from the API request lifecycle.

Planned responsibilities:
1. Claim queued investigations with concurrency-safe database locking.
2. Load only verified identifiers authorised for the investigation.
3. Invoke enabled source adapters whose permitted-use metadata has been reviewed.
4. Match transiently and retain only the minimum permitted evidence.
5. Record source provenance, breach date and discovery date separately.
6. Complete the investigation and set its expiry.
7. Delete expired ephemeral results and associated temporary material.

Do not download or retain entire stolen datasets. Do not ingest credentials, session cookies, tokens or other authentication secrets. Do not enable a source until its access method, terms, legal basis, rate limits, retention and display rules are documented and approved.

The current worker is a placeholder only.
