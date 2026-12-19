"""Atomic "insert only if under limit" helper for D1.

A separate COUNT then INSERT lets concurrent requests all pass the check.
Here the count and the insert are one statement, so the limit holds.
"""
from __future__ import annotations


async def rows_changed(db, result) -> int:
    meta = getattr(result, "meta", None)
    changes = getattr(meta, "changes", None)
    if changes is not None:
        return int(changes)
    row = await db.prepare("SELECT changes() AS n").first()
    return int(row["n"]) if row else 0


async def insert_if_under_limit(
    db, insert_sql: str, insert_params: tuple, count_sql: str, count_params: tuple, limit: int,
) -> bool:
    """insert_sql is "INSERT INTO t(cols)" ; values come from a SELECT guarded by the count.

    The values are bound as a SELECT list: insert_sql must be of the form
    "INSERT INTO t(a,b,c) SELECT ?,?,?" and the guard is appended.
    Returns True when a row was inserted.
    """
    result = await db.prepare(
        f"{insert_sql} WHERE ({count_sql}) < ?"
    ).bind(*insert_params, *count_params, limit).run()
    return await rows_changed(db, result) == 1
