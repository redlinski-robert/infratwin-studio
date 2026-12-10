"""PostgreSQL 17 integration test for INFRA-29 (LOG-03) & INFRA-31 (QA-LOG-01):
- Runs `alembic upgrade head` & `alembic check` cleanly on PostgreSQL 17
- Tests Event Explorer TZ-aware keyset pagination, RBAC isolation, correlation timeline,
  secret-redacted JSON & CSV-formula-safe export, append-only PG trigger, and retention/archival.
"""
from __future__ import annotations

import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import io
import os
import subprocess
import sys
from pathlib import Path
import threading
import time
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from app.core.audit import (
    AuditLockTimeoutError,
    archive_and_prune_audit_logs,
    record_audit,
    record_audit_durable,
    verify_audit_chain,
)
from app.core.auth import Actor
from app.core.structured_logging import prune_structured_events
from app.domain.event_explorer import (
    InvalidEventQueryError,
    encode_cursor,
    export_events,
    get_correlation_timeline,
    query_event_explorer,
    reset_audit_read_dedupe_cache,
)
from app.persistence.models import AuditLog, Project, ProjectMembership, StructuredEvent, User

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _run_alembic(db_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DATABASE_URL": db_url}
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.integration
def test_pg17_event_explorer_pagination_rbac_export_and_append_only_trigger(fresh_pg_db_url: str):
    db_url = fresh_pg_db_url.strip()
    if not db_url or not db_url.startswith("postgresql"):
        pytest.skip("Set PG_MIGRATION_TEST_DATABASE_URL or INTEGRATION_PG_ADMIN_URL to a PostgreSQL 17 database.")

    up = _run_alembic(db_url, "upgrade", "head")
    assert up.returncode == 0, up.stderr + up.stdout
    chk = _run_alembic(db_url, "check")
    assert chk.returncode == 0, chk.stderr + chk.stdout

    engine = sa.create_engine(db_url)
    PgSession = sessionmaker(bind=engine, expire_on_commit=False)

    pid_a, pid_b = str(uuid.uuid4()), str(uuid.uuid4())
    uid_viewer, uid_auditor = str(uuid.uuid4()), str(uuid.uuid4())
    corr_id = f"pg17-corr-{uuid.uuid4().hex[:12]}"
    base_ts = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)

    with PgSession() as db:
        db.add_all(
            [
                Project(id=pid_a, name="PG17-Proj-A", description=""),
                Project(id=pid_b, name="PG17-Proj-B", description=""),
                User(
                    id=uid_viewer,
                    username="pg_viewer",
                    display_name="PG Viewer",
                    password_hash="x",
                    global_role="member",
                    is_active=True,
                ),
                User(
                    id=uid_auditor,
                    username="pg_auditor",
                    display_name="PG Auditor",
                    password_hash="x",
                    global_role="member",
                    is_active=True,
                ),
            ]
        )
        db.flush()
        db.add_all(
            [
                ProjectMembership(project_id=pid_a, user_id=uid_viewer, role="viewer"),
                ProjectMembership(project_id=pid_a, user_id=uid_auditor, role="auditor"),
            ]
        )
        for i in range(5):
            db.add(
                StructuredEvent(
                    event_id=str(uuid.uuid4()),
                    schema_version="1.0",
                    timestamp=base_ts + timedelta(seconds=i * 5),
                    category="COMPONENT",
                    level="INFO",
                    module="infratwin.pg17",
                    source="api",
                    action=f"=PG_FORMULA_{i}" if i == 0 else f"pg.comp.{i}",
                    outcome="success",
                    correlation_id=corr_id if i == 2 else f"pg-other-{i}",
                    actor_id="pg_admin",
                    actor_type="user",
                    project_id=pid_a,
                    component_id="pg-db-01",
                    details={"api_key": "sk-proj-PG17SecretValue1234567890", "seq": i},
                )
            )
        db.add(
            StructuredEvent(
                event_id=str(uuid.uuid4()),
                schema_version="1.0",
                timestamp=base_ts + timedelta(seconds=50),
                category="COMPONENT",
                level="INFO",
                module="infratwin.pg17",
                source="api",
                action="pg.foreign.event",
                outcome="success",
                actor_id="pg_admin",
                actor_type="user",
                project_id=pid_b,
                details={},
            )
        )
        record_audit(
            db,
            actor_id="pg_admin",
            actor_name="pg_admin",
            actor_role="admin",
            action="pg.model.save",
            resource_type="twin",
            resource_id="twin-pg-a",
            project_id=pid_a,
            correlation_id=corr_id,
            details={"ok": True},
        )
        db.commit()

    viewer_actor = Actor(id=uid_viewer, username="pg_viewer", display_name="PG Viewer", global_role="member", auth_mode="rbac")
    auditor_actor = Actor(id=uid_auditor, username="pg_auditor", display_name="PG Auditor", global_role="member", auth_mode="rbac")

    with PgSession() as db:
        # 1. TZ-aware keyset pagination on PostgreSQL 17 with strict project scope
        p1 = query_event_explorer(db, viewer_actor, tab="technical", limit=2, order="desc", record_audit_read=False)
        assert p1["total_count"] == 5
        assert len(p1["items"]) == 2
        assert p1["has_more"] is True
        p2 = query_event_explorer(
            db, viewer_actor, tab="technical", limit=2, order="desc", cursor=p1["next_cursor"], record_audit_read=False
        )
        p3 = query_event_explorer(
            db, viewer_actor, tab="technical", limit=2, order="desc", cursor=p2["next_cursor"], record_audit_read=False
        )
        all_items = p1["items"] + p2["items"] + p3["items"]
        assert len(all_items) == 5
        assert len({x["event_id"] for x in all_items}) == 5
        assert all(x["project_id"] == pid_a for x in all_items)

        # 2. Auditor sees unified correlation timeline across structured_events + audit_logs
        tl = get_correlation_timeline(db, auditor_actor, corr_id)
        stores = {i["source_store"] for i in tl["items"]}
        assert stores == {"structured_event", "audit_log"}

        # 3. Export CSV on PostgreSQL 17 redacts secrets and escapes leading '=' formula
        csv_body, _, _ = export_events(db, viewer_actor, tab="technical", fmt="csv", project_id=pid_a, order="asc")
        assert "PG17SecretValue" not in csv_body
        parsed_csv = list(csv.DictReader(io.StringIO(csv_body)))
        assert parsed_csv[0]["action"].startswith("'=")

        # 4. PostgreSQL native append-only trigger blocks direct SQL UPDATE/DELETE on audit_logs
        first_audit = db.scalar(sa.select(AuditLog).order_by(AuditLog.chain_seq.asc()).limit(1))
        assert first_audit is not None
        with pytest.raises(DBAPIError):
            db.execute(sa.text("UPDATE audit_logs SET action = 'hacked' WHERE id = :id"), {"id": first_audit.id})
        db.rollback()

        # 5. Technical retention pruning never deletes audit_logs; authorized audit archival passes PG trigger & verify
        audit_count_before = db.scalar(sa.select(sa.func.count(AuditLog.id)))
        prune_structured_events(db, retention_days=1, max_rows=3)
        assert db.scalar(sa.select(sa.func.count(AuditLog.id))) == audit_count_before

        arch = archive_and_prune_audit_logs(
            db,
            before_timestamp=datetime.now(timezone.utc) + timedelta(minutes=1),
            created_by="pg17-test",
        )
        assert arch["archived_count"] >= 1
        assert verify_audit_chain(db)["valid"] is True

    # 6. Concurrent PostgreSQL transactions serialize via pg_advisory_xact_lock with zero chain forks/gaps
    def pg_concurrent_audit(idx: int) -> None:
        with PgSession() as sess:
            record_audit(
                sess,
                actor_id="pg_conc",
                actor_name="pg_conc",
                actor_role="admin",
                action=f"pg.concurrent.{idx}",
                resource_type="project",
                resource_id=pid_a,
                project_id=pid_a,
            )
            sess.commit()

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(pg_concurrent_audit, i) for i in range(12)]
        for f in futs:
            f.result()

    with PgSession() as db:
        rep = verify_audit_chain(db)
        assert rep["valid"] is True, rep["issues"]
        assert rep["checked_count"] >= 12

    # 7. Identical TIMESTAMPTZ values across page boundaries paginate deterministically on PG17
    same_ts = datetime(2026, 12, 1, 12, 30, 0, tzinfo=timezone.utc)
    tie_comp = f"pg17-tie-{uuid.uuid4().hex[:8]}"
    with PgSession() as db:
        for i in range(6):
            db.add(
                StructuredEvent(
                    event_id=str(uuid.uuid4()),
                    schema_version="1.0",
                    timestamp=same_ts,
                    category="COMPONENT",
                    level="INFO",
                    module="infratwin.pg17.tie",
                    source="api",
                    action=f"pg.tie.{i}",
                    outcome="success",
                    actor_id="pg_admin",
                    actor_type="user",
                    project_id=pid_a,
                    component_id=tie_comp,
                    details={"i": i},
                )
            )
        db.commit()

    with PgSession() as db:
        desc_ids: list[str] = []
        cursor: str | None = None
        while True:
            page = query_event_explorer(
                db,
                viewer_actor,
                tab="technical",
                component_id=tie_comp,
                limit=2,
                order="desc",
                cursor=cursor,
                record_audit_read=False,
            )
            desc_ids.extend(item["event_id"] for item in page["items"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]

        asc_ids: list[str] = []
        cursor = None
        while True:
            page = query_event_explorer(
                db,
                viewer_actor,
                tab="technical",
                component_id=tie_comp,
                limit=2,
                order="asc",
                cursor=cursor,
                record_audit_read=False,
            )
            asc_ids.extend(item["event_id"] for item in page["items"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]

        assert len(desc_ids) == 6
        assert len(set(desc_ids)) == 6
        assert asc_ids == list(reversed(desc_ids))

        # 8. Out-of-bounds cursors fail with InvalidEventQueryError (422), never PG DataError (500)
        for tab_name, bad_payload in (
            ("technical", {"tab": "technical", "order": "desc", "ts_us": 10**20, "id": 1}),
            ("technical", {"tab": "technical", "order": "desc", "ts_us": 1_700_000_000_000_000, "id": 1 << 63}),
            ("audit", {"tab": "audit", "order": "desc", "chain_seq": 1 << 63}),
        ):
            with pytest.raises(InvalidEventQueryError):
                query_event_explorer(
                    db,
                    auditor_actor,
                    tab=tab_name,  # type: ignore[arg-type]
                    cursor=encode_cursor(bad_payload),
                    record_audit_read=False,
                )

    # 9. Advisory lock + durable audit/read concurrency (no Python RLock inversion) AND lock_timeout fast-fail
    reset_audit_read_dedupe_cache()
    lock_acquired = threading.Event()
    durable_done = threading.Event()
    durable_errors: list[BaseException] = []

    def holder_tx() -> None:
        with PgSession() as sess_a:
            record_audit(
                sess_a,
                actor_id="pg_holder",
                actor_name="pg_holder",
                actor_role="admin",
                action="pg.lock.holder.1",
                resource_type="project",
                resource_id=pid_a,
                project_id=pid_a,
            )
            lock_acquired.set()
            # Keep advisory lock open briefly, then write a second audit row in the SAME tx.
            # With RLock bypassed on PG, Thread B waiting on pg_advisory_xact_lock cannot deadlock Thread A!
            time.sleep(0.15)
            record_audit(
                sess_a,
                actor_id="pg_holder",
                actor_name="pg_holder",
                actor_role="admin",
                action="pg.lock.holder.2",
                resource_type="project",
                resource_id=pid_a,
                project_id=pid_a,
            )
            sess_a.commit()

    def concurrent_durable_writer() -> None:
        try:
            assert lock_acquired.wait(timeout=5.0)
            record_audit_durable(
                bind=engine,
                actor_id="pg_durable",
                actor_name="pg_durable",
                actor_role="admin",
                action="auth.denied",
                resource_type="events.audit",
                resource_id=pid_a,
                outcome="denied",
            )
        except BaseException as exc:  # pragma: no cover - surfaced via assertion below
            durable_errors.append(exc)
        finally:
            durable_done.set()

    t_holder = threading.Thread(target=holder_tx)
    t_durable = threading.Thread(target=concurrent_durable_writer)
    t_holder.start()
    t_durable.start()
    t_holder.join(timeout=10.0)
    t_durable.join(timeout=10.0)
    assert not t_holder.is_alive(), "Deadlock detected in holder transaction!"
    assert not t_durable.is_alive(), "Deadlock detected in concurrent durable writer!"
    assert durable_done.is_set()
    assert durable_errors == [], f"Unexpected error during concurrent durable write: {durable_errors}"

    # Verify lock_timeout fails fast with AuditLockTimeoutError instead of hanging when advisory lock is held
    with PgSession() as stuck_sess:
        record_audit(
            stuck_sess,
            actor_id="pg_stuck",
            actor_name="pg_stuck",
            actor_role="admin",
            action="pg.stuck.tx",
            resource_type="project",
            resource_id=pid_a,
            project_id=pid_a,
        )
        t0 = time.monotonic()
        with pytest.raises(AuditLockTimeoutError):
            record_audit_durable(
                bind=engine,
                lock_timeout_ms=150,
                actor_id="pg_timeout",
                actor_name="pg_timeout",
                actor_role="admin",
                action="audit.read",
                resource_type="audit_log",
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 3.0, f"lock_timeout took unexpectedly long: {elapsed:.2f}s"
        stuck_sess.rollback()

    # 10. HIGH-2 on PG17: Global admin querying Audit with NO filters (no WHERE) gets exact total_count (>10)
    pg_admin_actor = Actor(
        id="pg_global_admin",
        username="pg_global_admin",
        display_name="PG Admin",
        global_role="admin",
        auth_mode="rbac",
    )
    with PgSession() as db:
        actual_audit_rows = int(db.scalar(sa.select(sa.func.count(AuditLog.id))) or 0)
        assert actual_audit_rows >= 14
        unfiltered = query_event_explorer(db, pg_admin_actor, tab="audit", limit=5, record_audit_read=False)
        assert unfiltered["total_count"] == actual_audit_rows
        assert unfiltered["total_count_capped"] is False

        rep_final = verify_audit_chain(db)
        assert rep_final["valid"] is True, rep_final["issues"]
    engine.dispose()
