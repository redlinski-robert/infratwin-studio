"""Session fixtures for real PostgreSQL 17 + Neo4j 5.26 integration tests.

Creates an isolated ephemeral PostgreSQL database before importing app modules so
`AUTO_CREATE_SCHEMA=0` and Alembic migrations 0001..0008 are exercised end-to-end
without touching any shared DEV or TEST data.
"""
from __future__ import annotations

import os
import secrets
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _require_pg_admin_url() -> str:
    admin_url = os.environ.get("INTEGRATION_PG_ADMIN_URL")
    if admin_url:
        return admin_url
    db_url = os.environ.get("DATABASE_URL", "")
    if db_url.startswith("postgresql"):
        parsed = make_url(db_url)
        return parsed.set(database="postgres").render_as_string(hide_password=False)
    raise RuntimeError(
        "PostgreSQL integration tests require INTEGRATION_PG_ADMIN_URL or a postgresql DATABASE_URL."
    )


def _require_neo4j_env() -> None:
    if not os.environ.get("NEO4J_URI") or not os.environ.get("NEO4J_PASSWORD"):
        raise RuntimeError(
            "Neo4j integration tests require NEO4J_URI and NEO4J_PASSWORD environment variables."
        )


_PG_ADMIN_URL = _require_pg_admin_url()
_require_neo4j_env()

_EPHEMERAL_DB_NAME = f"infratwin_it_{uuid.uuid4().hex[:10]}"
_EPHEMERAL_DB_URL = (
    make_url(_PG_ADMIN_URL)
    .set(database=_EPHEMERAL_DB_NAME)
    .render_as_string(hide_password=False)
)


def _create_database(admin_url: str, db_name: str) -> None:
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    finally:
        admin_engine.dispose()


def _drop_database(admin_url: str, db_name: str) -> None:
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db_name AND pid <> pg_backend_pid()"
                ),
                {"db_name": db_name},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
    finally:
        admin_engine.dispose()


def _run_alembic(db_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    env["AUTO_CREATE_SCHEMA"] = "0"
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


# Provision isolated PostgreSQL 17 database and run migrations 0001..0008 before importing app
_create_database(_PG_ADMIN_URL, _EPHEMERAL_DB_NAME)
_UPGRADE_RESULT = _run_alembic(_EPHEMERAL_DB_URL, "upgrade", "head")
if _UPGRADE_RESULT.returncode != 0:
    _drop_database(_PG_ADMIN_URL, _EPHEMERAL_DB_NAME)
    raise RuntimeError(
        f"alembic upgrade head failed on {_EPHEMERAL_DB_NAME}:\n"
        f"STDOUT:\n{_UPGRADE_RESULT.stdout}\nSTDERR:\n{_UPGRADE_RESULT.stderr}"
    )

os.environ["DATABASE_URL"] = _EPHEMERAL_DB_URL
os.environ["AUTO_CREATE_SCHEMA"] = "0"
os.environ.setdefault("INFRATWIN_AUTH_MODE", "single_user")
os.environ.setdefault("INFRATWIN_SECRETS_KEY", secrets.token_urlsafe(32))

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.persistence.db import engine as app_engine  # noqa: E402
from app.persistence.neo4j_graph import driver as neo4j_driver, init_graph  # noqa: E402


@pytest.fixture(scope="session")
def pg_admin_url() -> str:
    return _PG_ADMIN_URL


@pytest.fixture
def fresh_pg_db_url(pg_admin_url: str):
    """Provision an isolated empty PostgreSQL 17 database for migration/trigger tests."""
    explicit = os.getenv("PG_MIGRATION_TEST_DATABASE_URL", "").strip()
    if explicit and explicit.startswith("postgresql"):
        yield explicit
        return
    db_name = f"infratwin_mig_it_{uuid.uuid4().hex[:10]}"
    db_url = make_url(pg_admin_url).set(database=db_name).render_as_string(hide_password=False)
    _create_database(pg_admin_url, db_name)
    try:
        yield db_url
    finally:
        _drop_database(pg_admin_url, db_name)


@pytest.fixture(scope="session")
def integration_db_url() -> str:
    return _EPHEMERAL_DB_URL


@pytest.fixture(scope="session")
def run_alembic():
    return _run_alembic


@pytest.fixture(scope="session")
def neo4j_drv():
    with neo4j_driver() as drv:
        init_graph(drv)
        yield drv


@pytest.fixture(scope="session")
def tracked_twin_ids(neo4j_drv):
    twin_ids: list[str] = []
    yield twin_ids
    for tid in twin_ids:
        neo4j_drv.execute_query(
            "MATCH (n) WHERE n.twin_id = $twin DETACH DELETE n",
            twin=tid,
        )


@pytest.fixture
def api_client():
    with TestClient(app) as client:
        yield client


def pytest_sessionfinish(session, exitstatus):
    app_engine.dispose()
    _drop_database(_PG_ADMIN_URL, _EPHEMERAL_DB_NAME)
