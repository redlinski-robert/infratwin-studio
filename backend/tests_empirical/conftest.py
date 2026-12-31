"""Isolated test fixtures for empirical validation API & RBAC contract tests."""
from __future__ import annotations

import atexit
import os
from pathlib import Path
import tempfile

import pytest
from fastapi.testclient import TestClient

_TMP_DIR = tempfile.TemporaryDirectory(prefix="infratwin_empirical_test_", ignore_cleanup_errors=True)
os.environ.setdefault("DATABASE_URL", "sqlite:///" + str(Path(_TMP_DIR.name) / "empirical_test.db"))
os.environ.setdefault("AUTO_CREATE_SCHEMA", "1")

from app.core.audit import reset_audit_write_failure_count  # noqa: E402
from app.core.auth import reset_auth_deny_throttle  # noqa: E402
from app.db import Base, engine  # noqa: E402

atexit.register(engine.dispose)
from app.domain.event_explorer import reset_audit_read_dedupe_cache  # noqa: E402
from app.domain.graph_engine import reset_graph_engine_cache  # noqa: E402
from app.main import app  # noqa: E402
from app.registry.case_studies import clear_case_study_cache  # noqa: E402


@pytest.fixture
def empirical_client():
    """Fresh SQLite-backed FastAPI TestClient for empirical case-study endpoints."""
    Base.metadata.drop_all(engine)
    reset_audit_write_failure_count()
    reset_auth_deny_throttle()
    reset_audit_read_dedupe_cache()
    reset_graph_engine_cache()
    clear_case_study_cache()
    with TestClient(app) as client:
        yield client
    clear_case_study_cache()
