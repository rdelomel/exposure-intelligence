# Intelligence worker

## Current MVP implementation

The API queues investigations in PostgreSQL. Run the worker once with:

```bash
docker compose --profile worker run --rm worker
```

The current worker uses only the fictional records in `apps/api/app/synthetic_source.py`. It matches keyed identifier fingerprints, stores a minimal synthetic finding, completes the investigation and sets a four-hour expiry. Each subsequent worker run also removes findings for due investigations and marks those investigations expired.

This is a single-process, run-once development worker. It is not yet a continuously running scheduler or a concurrency-safe multi-worker queue.

## Planned production responsibilities

1. Claim queued investigations with concurrency-safe database locking.
2. Load only verified identifiers authorised for the investigation.
3. Invoke enabled source adapters whose permitted-use metadata has been reviewed.
4. Match transiently and retain only the minimum permitted evidence.
5. Record source provenance, breach date and discovery date separately.
6. Complete the investigation and set its expiry.
7. Delete expired ephemeral results and associated temporary material.

Do not download or retain entire stolen datasets. Do not ingest credentials, session cookies, tokens or other authentication secrets. Do not enable a source until its access method, terms, legal basis, rate limits, retention and display rules are documented and approved.

The API currently has no authentication or per-user authorisation. Keep the service local and synthetic-only until those controls are implemented.
