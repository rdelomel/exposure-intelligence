"""Minimal single-process worker for the synthetic MVP workflow."""
from datetime import datetime, timezone

from sqlalchemy import select

from app.config import get_settings
from app.db import SessionLocal
from app.investigations import complete_investigation, expire_investigation
from app.models import ExposureFinding, Investigation, InvestigationStatus
from app.security import fingerprint_identifier
from app.synthetic_source import SYNTHETIC_RECORDS


def process_queued(db) -> int:
    jobs = db.scalars(
        select(Investigation)
        .where(Investigation.status == InvestigationStatus.queued)
        .order_by(Investigation.created_at)
        .limit(25)
    ).all()
    processed = 0
    secret = get_settings().identifier_hmac_key

    for job in jobs:
        job.status = InvestigationStatus.running
        db.commit()
        try:
            for record in SYNTHETIC_RECORDS:
                if record["kind"] != job.identifier_kind:
                    continue
                candidate = fingerprint_identifier(record["kind"], record["value"], secret)
                if candidate != job.identifier_fingerprint:
                    continue
                db.add(ExposureFinding(
                    investigation_id=job.id,
                    identifier_fingerprint=job.identifier_fingerprint,
                    exposure_type=record["exposure_type"],
                    confidence=record["confidence"],
                    severity=record["severity"],
                    evidence_summary=record["summary"],
                ))
            db.flush()
            complete_investigation(db, job)
            processed += 1
        except Exception:
            db.rollback()
            failed = db.get(Investigation, job.id)
            if failed:
                failed.status = InvestigationStatus.failed
                db.commit()
    return processed


def expire_due(db) -> int:
    now = datetime.now(timezone.utc)
    due = db.scalars(
        select(Investigation).where(
            Investigation.status == InvestigationStatus.completed,
            Investigation.expires_at <= now,
        )
    ).all()
    for investigation in due:
        expire_investigation(db, investigation)
    return len(due)


def run_once() -> dict[str, int]:
    with SessionLocal() as db:
        return {"processed": process_queued(db), "expired": expire_due(db)}


if __name__ == "__main__":
    print(run_once())
