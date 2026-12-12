from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import engine, get_db
from app.investigations import create_investigation, get_investigation

settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.2.0")


class InvestigationRequest(BaseModel):
    identifier_kind: str = Field(pattern="^(email|phone|username|name)$")
    identifier: str = Field(min_length=1, max_length=320)


@app.get("/health/live", tags=["health"])
def live():
    return {"status": "ok"}


@app.get("/health/ready", tags=["health"])
def ready():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ready", "database": "ok"}
    except Exception:
        raise HTTPException(status_code=503, detail="Database unavailable")


@app.get(settings.api_prefix, tags=["meta"])
def api_root():
    return {"service": settings.app_name, "version": "0.2.0", "status": "synthetic-mvp"}


@app.post(f"{settings.api_prefix}/investigations", status_code=202, tags=["investigations"])
def submit_investigation(payload: InvestigationRequest, db: Session = Depends(get_db)):
    """Queue a synthetic-only investigation. Authentication is not implemented."""
    try:
        investigation = create_investigation(
            db, payload.identifier_kind, payload.identifier
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {
        "id": str(investigation.id),
        "status": investigation.status.value,
        "message": "Investigation queued. Run the worker to process the synthetic fixture source.",
    }


@app.get(f"{settings.api_prefix}/investigations/{{investigation_id}}", tags=["investigations"])
def read_investigation(investigation_id: UUID, db: Session = Depends(get_db)):
    result = get_investigation(db, investigation_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Investigation not found or expired")
    investigation, findings = result
    return {
        "id": str(investigation.id),
        "status": investigation.status.value,
        "created_at": investigation.created_at,
        "completed_at": investigation.completed_at,
        "expires_at": investigation.expires_at,
        "retention_class": investigation.retention_class,
        "findings": [
            {
                "id": str(item.id),
                "exposure_type": item.exposure_type,
                "confidence": item.confidence,
                "severity": item.severity,
                "breach_date": item.breach_date,
                "discovered_at": item.discovered_at,
                "evidence_summary": item.evidence_summary,
            }
            for item in findings
        ],
    }
