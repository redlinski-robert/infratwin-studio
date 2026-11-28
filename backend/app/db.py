"""Compatibility re-exports for persistence.db (used by Alembic and tests)."""
from app.persistence.db import Base, DATABASE_URL, SessionLocal, engine, get_db

__all__ = ["Base", "DATABASE_URL", "SessionLocal", "engine", "get_db"]
