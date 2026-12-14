"""Healthcheck endpoints."""
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.core.audit import get_audit_write_failure_count
from app.core.config import get_app_env, get_graph_engine
from app.persistence.db import get_db

router = APIRouter(tags=["health"])


@router.get("/health/live")
def live():
    return {"status": "ok"}


@router.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    env = get_app_env()
    graph_engine = get_graph_engine()
    return {
        "status": "ok",
        "postgresql": "ready",
        "graph": "pg_native" if graph_engine == "pg_native" else "asynchronous",
        "graph_engine": graph_engine,
        "environment": env,
        "fuzz_allowed": env == "fuzz",
        "audit_write_failures": get_audit_write_failure_count(),
    }
