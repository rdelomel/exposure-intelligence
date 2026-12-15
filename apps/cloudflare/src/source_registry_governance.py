"""Runtime governance gates for source adapters."""
from __future__ import annotations

from datetime import datetime, timezone
import json


class SourceNotApproved(RuntimeError):
    pass


async def require_approved_source(db, source_id: str, *, purpose: str,
                                  expected_source_types: set[str] | None = None,
                                  require_enabled: bool = True) -> dict:
    row = await db.prepare("SELECT * FROM source_registry WHERE source_id=?").bind(source_id).first()
    if not row:
        raise SourceNotApproved("Source is not registered")
    try:
        purposes = json.loads(row["permitted_purposes_json"] or "[]")
        reviewed = datetime.fromisoformat(row["last_reviewed_at"].replace("Z", "+00:00"))
        due = datetime.fromisoformat(row["review_due_at"].replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        raise SourceNotApproved("Source approval metadata is incomplete")
    if (row["permission_status"] != "approved"
            or (require_enabled and int(row["enabled"]) != 1)
            or not row["permission_basis"] or not row["terms_url"]
            or purpose not in purposes or reviewed.tzinfo is None or due.tzinfo is None
            or due <= datetime.now(timezone.utc)
            or (expected_source_types and row["source_type"] not in expected_source_types)):
        raise SourceNotApproved("Source is not approved for this purpose and activation state")
    return dict(row)
