from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ExposureFinding, Investigation, InvestigationStatus
from app.security import fingerprint_identifier

FREE_RESULT_TTL = timedelta(hours=4)
ALLOWED_IDENTIFIER_KINDS = {"email", "phone", "username", "name"}


def create_investigation(db: Session, kind: str, value: str) -> Investigation:
    if kind not in ALLOWED_IDENTIFIER_KINDS:
        raise ValueError("Unsupported identifier kind")
    if not value or len(value.strip()) > 320:
        raise ValueError("Identifier must be between 1 and 320 characters")

    fingerprint = fingerprint_identifier(
        kind, value, get_settings().identifier_hmac_key
    )
    investigation = Investigation(
        identifier_kind=kind,
        identifier_fingerprint=fingerprint,
        status=InvestigationStatus.queued,
        retention_class="ephemeral",
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)
    return investigation


def get_investigation(db: Session, investigation_id: UUID):
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        return None

    now = datetime.now(timezone.utc)
    expiry = investigation.expires_at
    if expiry and expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry and expiry <= now:
        expire_investigation(db, investigation)
        return None

    findings = db.scalars(
        select(ExposureFinding).where(
            ExposureFinding.investigation_id == investigation.id
        )
    ).all()
    return investigation, findings


def complete_investigation(db: Session, investigation: Investigation) -> None:
    now = datetime.now(timezone.utc)
    investigation.status = InvestigationStatus.completed
    investigation.completed_at = now
    investigation.expires_at = now + FREE_RESULT_TTL
    db.commit()


def expire_investigation(db: Session, investigation: Investigation) -> None:
    db.query(ExposureFinding).filter(
        ExposureFinding.investigation_id == investigation.id
    ).delete(synchronize_session=False)
    investigation.status = InvestigationStatus.expired
    db.commit()
