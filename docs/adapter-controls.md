# Remote adapter controls

Controls every remote source adapter passes through before it can touch a real identifier. They exist so a source has to earn its way in: registry approval says it *may* run; these controls decide whether it *does* on a given call and what happens when it misbehaves. All are exercised in `tests/test_adapter_controls.py` with a fake remote adapter. No real source is connected.

Code: `apps/cloudflare/src/source_controls.py` (timeouts, retries, circuit breaker, size bound) and `source_preflight` in `main.py`. Migration 0015 adds `source_circuit`.

## Order of checks per identifier and source

1. **Registry eligibility** (existing): enabled, approved, in-date review, identifier kind and purpose permitted.
2. **Verified-owner gate**: if the adapter sets `requires_verified_owner`, the identifier must be verified by the *same account* in a live profile. Grouping an identifier is not enough. Every real adapter must set this.
3. **Circuit breaker**: three consecutive failures open it for 60 seconds. After that exactly one request wins the half-open probe (atomic update); success closes it, failure reopens it. State is in D1 because Workers are stateless.
4. **Budgets**: `hourly_budget` (all accounts) and `account_hourly_budget`, using the existing atomic rate limiter. Checked last, so skipped lookups use no budget.
5. **Call**: 5 s per attempt, 8 s total deadline, up to 2 retries with backoff for `TransientSourceError` only. Other errors are not retried.
6. **Result bounds**: at most 25 matches per lookup, each validated by `validate_adapter_match`. Adapters must read responses with `parse_bounded_json` (256 KiB cap).

A skipped source is recorded as a `skipped` ingestion run with the reason, and the response lists it under `skipped_sources` (source name, kind, reason) so the UI can say what to do. Other sources are unaffected by any single source's failure.

## Lookup material

Some providers need a transform of the identifier, not our keyed fingerprint (for example a hash prefix for k-anonymity search). An adapter may define a pure, synchronous `derive_query(kind, value)`. The handler calls it with the normalised value held in memory and passes only the result to `search(..., query=...)`. The value is removed before anything is persisted, and neither it nor the derived query is logged or stored (tested).

## Adapter checklist (before registering a real source)

- `requires_verified_owner = True`.
- Set `timeout_s`, `max_retries`, `hourly_budget`, `account_hourly_budget` from the provider's limits and your plan.
- Raise `TransientSourceError` only for retryable failures (429, 5xx, connection reset).
- Read responses only through `parse_bounded_json`.
- Return only allow-listed fields, and `data_classes` from the controlled vocabulary.
- Credentials in Worker secrets, never D1 or source metadata.
- Honour the provider's attribution and caching terms.

## Known limits

- Breaker state is per source, not per region or endpoint.
- The 60 s cooldown and threshold of 3 are starting values; tune against real provider behaviour.
- A half-open probe slot is consumed even if the budget check then refuses the call.
- Per-source `timeout_s` cannot exceed the 8 s total deadline in effect.
