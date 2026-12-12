from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.investigations import create_investigation, get_investigation
from app.models import ExposureFinding, Investigation, InvestigationStatus
from app.worker import expire_due, process_queued


def make_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()


def test_synthetic_match_completes_and_returns_finding():
    db = make_db()
    investigation = create_investigation(db, "email", "alice@example.test")

    assert investigation.status == InvestigationStatus.queued
    assert process_queued(db) == 1

    result = get_investigation(db, investigation.id)
    assert result is not None
    completed, findings = result
    assert completed.status == InvestigationStatus.completed
    assert completed.expires_at - completed.completed_at == timedelta(hours=4)
    assert len(findings) == 1
    assert findings[0].confidence == 99
    assert findings[0].severity == "high"
    db.close()


def test_non_matching_identifier_completes_without_findings():
    db = make_db()
    investigation = create_investigation(db, "email", "nobody@example.test")

    assert process_queued(db) == 1
    result = get_investigation(db, investigation.id)
    assert result is not None
    assert result[0].status == InvestigationStatus.completed
    assert result[1] == []
    db.close()


def test_expiry_removes_findings_and_marks_investigation_expired():
    db = make_db()
    investigation = create_investigation(db, "email", "alice@example.test")
    process_queued(db)
    investigation = db.get(Investigation, investigation.id)
    investigation.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    assert expire_due(db) == 1
    assert db.scalars(select(ExposureFinding)).all() == []
    assert db.get(Investigation, investigation.id).status == InvestigationStatus.expired
    assert get_investigation(db, investigation.id) is None
    db.close()
