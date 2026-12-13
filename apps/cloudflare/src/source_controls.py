"""Runtime controls for remote source adapters.

No Cloudflare imports; D1 is passed in. Covers: per-call timeout and overall deadline,
bounded retry with backoff for transient failures, response size bounds, and a
D1-backed circuit breaker (Workers are stateless, so breaker state is shared in D1).

None of this stores identifiers or source payloads.
"""
import asyncio
import json
from datetime import datetime, timedelta, timezone

DEFAULT_TIMEOUT_S = 5.0
DEFAULT_TOTAL_DEADLINE_S = 8.0
DEFAULT_MAX_RETRIES = 2
BACKOFF_S = (0.2, 0.6)
MAX_RESPONSE_BYTES = 256 * 1024
MAX_MATCHES_PER_LOOKUP = 25
CIRCUIT_FAILURE_THRESHOLD = 3
CIRCUIT_COOLDOWN = timedelta(seconds=60)

_sleep = asyncio.sleep  # indirection so tests can run without real delays


class TransientSourceError(Exception):
    """Raise from an adapter for failures worth retrying (HTTP 429/5xx, network reset)."""


class SourceTimeout(Exception):
    """The source did not answer within the allowed time."""


class SourceResponseTooLarge(ValueError):
    """The source response exceeded the configured size bound."""


def parse_bounded_json(text: str, max_bytes: int = MAX_RESPONSE_BYTES):
    """Parse a source response only if it is within bounds. Adapters must use this."""
    if len(text.encode("utf-8")) > max_bytes:
        raise SourceResponseTooLarge("response exceeds size bound")
    return json.loads(text)


async def run_with_controls(call, *, timeout_s=DEFAULT_TIMEOUT_S, max_retries=DEFAULT_MAX_RETRIES,
                            total_deadline_s=DEFAULT_TOTAL_DEADLINE_S):
    """Run `call()` (an async callable). Retries only TransientSourceError.

    Each attempt is bounded by timeout_s and the whole sequence by total_deadline_s, so a
    user request can never wait longer than the deadline however many retries remain.
    """
    async def attempts():
        attempt = 0
        while True:
            try:
                return await asyncio.wait_for(call(), timeout_s)
            except asyncio.TimeoutError:
                raise SourceTimeout("source attempt timed out")
            except TransientSourceError:
                if attempt >= max_retries:
                    raise
                await _sleep(BACKOFF_S[min(attempt, len(BACKOFF_S) - 1)])
                attempt += 1

    try:
        return await asyncio.wait_for(attempts(), total_deadline_s)
    except asyncio.TimeoutError:
        raise SourceTimeout("source deadline exceeded")


# ---- circuit breaker ------------------------------------------------------------------

async def circuit_allows(db, source_id: str, now: datetime | None = None) -> bool:
    """True if a call may proceed.

    Closed: always. Open: refused until the cooldown passes. After the cooldown exactly one
    caller wins the half-open probe (atomic UPDATE); everyone else is refused until that
    probe succeeds or fails.
    """
    now = now or datetime.now(timezone.utc)
    row = await db.prepare("SELECT opened_at FROM source_circuit WHERE source_id = ?").bind(source_id).first()
    if not row or not row["opened_at"]:
        return True
    won = await db.prepare(
        """UPDATE source_circuit SET opened_at = ?
           WHERE source_id = ? AND opened_at IS NOT NULL AND opened_at <= ?
           RETURNING source_id"""
    ).bind(now.isoformat(), source_id, (now - CIRCUIT_COOLDOWN).isoformat()).first()
    return bool(won)


async def record_success(db, source_id: str, now: datetime | None = None) -> None:
    now_s = (now or datetime.now(timezone.utc)).isoformat()
    await db.prepare(
        """INSERT INTO source_circuit (source_id, consecutive_failures, opened_at, last_success_at)
           VALUES (?, 0, NULL, ?)
           ON CONFLICT(source_id) DO UPDATE SET
             consecutive_failures = 0, opened_at = NULL, last_success_at = excluded.last_success_at"""
    ).bind(source_id, now_s).run()


async def record_failure(db, source_id: str, now: datetime | None = None) -> None:
    now_s = (now or datetime.now(timezone.utc)).isoformat()
    await db.prepare(
        """INSERT INTO source_circuit (source_id, consecutive_failures, opened_at, last_failure_at)
           VALUES (?, 1, CASE WHEN 1 >= ? THEN ? END, ?)
           ON CONFLICT(source_id) DO UPDATE SET
             consecutive_failures = source_circuit.consecutive_failures + 1,
             opened_at = CASE WHEN source_circuit.consecutive_failures + 1 >= ?
                              THEN ? ELSE source_circuit.opened_at END,
             last_failure_at = excluded.last_failure_at"""
    ).bind(source_id, CIRCUIT_FAILURE_THRESHOLD, now_s, now_s, CIRCUIT_FAILURE_THRESHOLD, now_s).run()
