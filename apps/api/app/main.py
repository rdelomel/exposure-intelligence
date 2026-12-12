from fastapi import FastAPI
from sqlalchemy import text

from app.config import get_settings
from app.db import engine

settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.1.0")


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
        # Do not return connection strings or internal exception details.
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="Database unavailable")


@app.get(settings.api_prefix, tags=["meta"])
def api_root():
    return {"service": settings.app_name, "version": "0.1.0", "status": "foundation"}
