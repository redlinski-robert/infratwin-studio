"""Real PostgreSQL 17 (ADR-012 pg_native) integration tests.

Covers:
1. Clean Alembic schema recreation from 0001 to head (>=0020) and `alembic check` on PostgreSQL 17.
2. ADR-012 PostgreSQL-native graph engine (`pg_native`): synchronous `/graph` & `/impact`,
   single-flight LRU cache, P07 historical revision reconstruction, and Stage 3 schema cleanup.
3. LOG-01 structured events on PostgreSQL 17 (TIMESTAMPTZ UTC, indexes, filters, retention).
4. LOG-02 & AUD-01 concurrent serialized hash-chain, DB append-only trigger, rollback, and archival retention.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import make_url

from app.domain.graph_engine import get_graph_cache_stats
from app.persistence.db import SessionLocal


def _sample_components_rev1() -> list[dict]:
    return [
        {
            "id": "vm-01",
            "name": "App Host VM",
            "type_key": "virtual_machine",
            "type_version": 1,
            "properties": {"cpu_cores": 8, "memory_gb": 32, "storage_gb": 500},
            "layout": {"x": 80, "y": 100},
        },
        {
            "id": "api-01",
            "name": "Orders API",
            "type_key": "fastapi",
            "type_version": 1,
            "properties": {"cpu_cores": 2, "memory_gb": 4},
            "layout": {"x": 360, "y": 100},
        },
        {
            "id": "db-01",
            "name": "Orders PostgreSQL",
            "type_key": "postgresql",
            "type_version": 1,
            "properties": {"cpu_cores": 4, "memory_gb": 16, "storage_gb": 200},
            "layout": {"x": 640, "y": 100},
        },
    ]


def _sample_relationships_rev1() -> list[dict]:
    return [
        {
            "id": "rel-host-api",
            "source": "api-01",
            "target": "vm-01",
            "type_key": "HOSTED_ON",
            "properties": {},
        },
        {
            "id": "rel-host-db",
            "source": "db-01",
            "target": "vm-01",
            "type_key": "HOSTED_ON",
            "properties": {},
        },
        {
            "id": "rel-api-db",
            "source": "api-01",
            "target": "db-01",
            "type_key": "REQUIRES",
            "properties": {"protocol": "TCP", "port": 5432, "failure_impact": "unavailable"},
        },
    ]


def _create_test_twin(api_client, tracked_twin_ids: list[str], prefix: str) -> tuple[str, str]:
    suffix = uuid.uuid4().hex[:8]
    p = api_client.post(
        "/api/v1/projects",
        json={"name": f"{prefix}-proj-{suffix}", "description": "PG17 integration test"},
    )
    assert p.status_code == 201, p.text
    project_id = p.json()["id"]

    t = api_client.post(f"/api/v1/projects/{project_id}/twins", json={"name": "SyncBaseline"})
    assert t.status_code == 201, t.text
    twin_id = t.json()["id"]
    tracked_twin_ids.append(twin_id)
    return project_id, twin_id


def test_alembic_clean_recreation_0001_to_head_and_check(pg_admin_url, run_alembic):
    """Recreates schema from scratch (0001 -> head) on a blank PostgreSQL 17 DB and runs alembic check."""
    fresh_db = f"infratwin_mig_{uuid.uuid4().hex[:10]}"
    fresh_url = make_url(pg_admin_url).set(database=fresh_db).render_as_string(hide_password=False)

    admin_engine = create_engine(pg_admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{fresh_db}"'))

        # Verify server is real PostgreSQL 17
        fresh_engine = create_engine(fresh_url)
        try:
            with fresh_engine.connect() as conn:
                pg_ver = conn.execute(text("SHOW server_version")).scalar_one()
                assert pg_ver.startswith("17."), f"Expected PostgreSQL 17.x, got {pg_ver}"
        finally:
            fresh_engine.dispose()

        # Walk migrations from base through 0001..head (0021+) and verify single linear head
        heads = run_alembic(fresh_url, "heads")
        assert heads.returncode == 0, heads.stderr
        head_lines = [line.strip() for line in heads.stdout.splitlines() if line.strip()]
        assert len(head_lines) == 1, f"Expected a single Alembic head, got: {head_lines}"
        head_rev = head_lines[0].split()[0]
        assert head_rev.isdigit() and int(head_rev) >= 21, f"Expected head revision >= 0021, got: {head_rev}"

        hist = run_alembic(fresh_url, "history")
        assert hist.returncode == 0, hist.stderr
        for num in range(1, int(head_rev) + 1):
            rev = f"{num:04d}"
            assert rev in hist.stdout, f"Missing migration {rev} in alembic history"

        up = run_alembic(fresh_url, "upgrade", "head")
        assert up.returncode == 0, f"alembic upgrade head failed:\n{up.stdout}\n{up.stderr}"

        cur = run_alembic(fresh_url, "current")
        assert cur.returncode == 0, cur.stderr
        assert f"{head_rev} (head)" in cur.stdout, f"Unexpected current revision: {cur.stdout}"

        chk = run_alembic(fresh_url, "check")
        assert chk.returncode == 0, f"alembic check detected drift:\n{chk.stdout}\n{chk.stderr}"

        # Confirm critical tables created exclusively via Alembic (AUTO_CREATE_SCHEMA=0) and legacy outbox/graph_revision dropped
        verify_engine = create_engine(fresh_url)
        try:
            insp = inspect(verify_engine)
            tables = set(insp.get_table_names())
            twin_cols = {c["name"] for c in insp.get_columns("digital_twins")}
        finally:
            verify_engine.dispose()
        required_tables = {
            "alembic_version",
            "projects",
            "digital_twins",
            "project_components",
            "components",
            "relationships",
            "graph_revisions",
            "secrets",
            "audit_logs",
            "audit_checkpoints",
            "structured_events",
            "simulation_executions",
            "users",
            "user_sessions",
            "project_memberships",
            "proxmox_observations",
        }
        assert required_tables.issubset(tables), f"Missing tables: {required_tables - tables}"
        assert "outbox_events" not in tables, "Legacy outbox_events table should be absent after 0020"
        assert "graph_revision" not in twin_cols, "Legacy digital_twins.graph_revision column should be absent after 0020"
        assert "environments" not in tables, "Legacy environments table should be absent after 0021"
        assert "environment_id" not in twin_cols, "Legacy digital_twins.environment_id column should be absent after 0021"
        assert "legacy_environment_name" not in twin_cols, "Legacy digital_twins.legacy_environment_name column should be absent after 0021"
    finally:
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db_name AND pid <> pg_backend_pid()"
                ),
                {"db_name": fresh_db},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{fresh_db}"'))
        admin_engine.dispose()


def test_pg17_adr012_pg_native_graph_impact_and_cache_e2e(
    api_client, tracked_twin_ids
):
    """ADR-012 PG17 integration: synchronous /graph & /impact without Neo4j, cache, and P07 historical revisions."""
    ready = api_client.get("/health/ready")
    assert ready.status_code == 200, ready.text
    assert ready.json()["graph"] == "pg_native"
    assert ready.json()["graph_engine"] == "pg_native"

    suffix = uuid.uuid4().hex[:8]
    proj = api_client.post(
        "/api/v1/projects",
        json={"name": f"adr012-pg-{suffix}", "description": "PG17 native graph engine test"},
    )
    assert proj.status_code == 201, proj.text
    project_id = proj.json()["id"]

    twin_res = api_client.post(f"/api/v1/projects/{project_id}/twins", json={"name": "PgNativeBaseline"})
    assert twin_res.status_code == 201, twin_res.text
    twin_id = twin_res.json()["id"]
    tracked_twin_ids.append(twin_id)
    assert twin_res.json()["graph_revision"] == 0

    comps = _sample_components_rev1() + [
        {
            "id": "child-role-01",
            "name": "Internal Worker",
            "type_key": "fastapi",
            "type_version": 1,
            "parent_id": "vm-01",
            "properties": {"cpu_cores": 1, "memory_gb": 1},
            "layout": {"x": 120, "y": 140},
        }
    ]
    save1 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": comps,
            "relationships": _sample_relationships_rev1(),
        },
    )
    assert save1.status_code == 200, save1.text
    assert save1.json()["revision"] == 1
    assert save1.json()["graph_revision"] == 1

    # Synchronous /graph read (200 immediately, zero 409) + cache hit on second call
    g1 = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert g1.status_code == 200, g1.text
    g1_data = g1.json()
    assert g1_data["revision"] == 1
    assert g1_data["projected_revision"] == 1
    assert g1_data["project_id"] == project_id
    assert len(g1_data["nodes"]) == 4
    assert len(g1_data["edges"]) == 3
    assert g1_data["containment"] == [{"parent_id": "vm-01", "child_id": "child-role-01"}]

    hits_before = get_graph_cache_stats()["hits"]
    g1_cached = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert g1_cached.status_code == 200
    assert g1_cached.json() == g1_data
    assert get_graph_cache_stats()["hits"] > hits_before

    # Synchronous /impact (projection_stale=False, source=postgresql, includes upward & explicit propagation)
    imp = api_client.get(f"/api/v1/twins/{twin_id}/components/db-01/impact")
    assert imp.status_code == 200, imp.text
    imp_data = imp.json()
    assert imp_data["projection_stale"] is False
    assert imp_data["source"] == "postgresql"
    assert any(c["id"] == "api-01" for c in imp_data["affected_components"])

    # Revision 2 swap & containment change must immediately invalidate cache (zero stale reads)
    save2 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 1,
            "components": _sample_components_rev1()[:2],
            "relationships": [_sample_relationships_rev1()[0]],
        },
    )
    assert save2.status_code == 200, save2.text
    g2 = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert g2.status_code == 200
    assert g2.json()["revision"] == 2
    assert len(g2.json()["nodes"]) == 2
    assert g2.json()["containment"] == []

    # ADR-012 Stage 2 (P07): Historical revision 1 remains reconstructible on PG17 with BYTEA payload
    revs_res = api_client.get(f"/api/v1/twins/{twin_id}/revisions")
    assert revs_res.status_code == 200, revs_res.text
    assert revs_res.json()["total_revisions"] == 3  # rev 0, 1, 2
    g1_hist = api_client.get(f"/api/v1/twins/{twin_id}/graph?revision=1")
    assert g1_hist.status_code == 200, g1_hist.text
    assert g1_hist.json()["revision"] == 1
    assert len(g1_hist.json()["nodes"]) == 4
    assert g1_hist.json()["containment"] == [{"parent_id": "vm-01", "child_id": "child-role-01"}]

    # Cleanup
    assert api_client.delete(f"/api/v1/projects/{project_id}").status_code == 204


def test_log01_postgres_structured_events_utc_filters_and_retention(api_client, tracked_twin_ids):
    """LOG-01 PostgreSQL 17 integration: TIMESTAMPTZ UTC storage, indexes, filters, and retention."""
    from datetime import datetime, timedelta, timezone
    from app.core.structured_logging import (
        emit_event,
        prune_structured_events,
        query_structured_events,
    )
    from app.persistence.models import StructuredEvent

    project_id, twin_id = _create_test_twin(api_client, tracked_twin_ids, "log01-pg")

    save = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "components": _sample_components_rev1(),
            "relationships": _sample_relationships_rev1(),
            "expected_revision": 0,
        },
    )
    assert save.status_code == 200, save.text

    # Emit an explicit event and verify PostgreSQL TIMESTAMPTZ + indexes + filters
    emit_event(
        module="infratwin.pg-test",
        source="api",
        action="pg.integration.ping",
        category="DATABASE",
        level="INFO",
        outcome="success",
        duration_ms=4.25,
        project_id=project_id,
        details={"status_code": 200},
    )

    with SessionLocal() as db:
        idx_names = {idx["name"] for idx in inspect(db.bind).get_indexes("structured_events")}
        assert "ix_structured_events_ts_category" in idx_names
        assert "ix_structured_events_project_ts" in idx_names

        db_events = query_structured_events(db, category="DATABASE", project_id=project_id)
        assert len(db_events) >= 1
        assert db_events[0]["timestamp"].endswith("Z")
        assert db_events[0]["duration_ms"] == 4.25

        comp_events = query_structured_events(
            db, category="COMPONENT", action="component.changed", project_id=project_id
        )
        assert len(comp_events) >= 1

        # Insert an aged event (40 days old) and verify retention deletes it cleanly on PostgreSQL 17
        aged_id = str(uuid.uuid4())
        db.add(
            StructuredEvent(
                event_id=aged_id,
                schema_version="1.0",
                timestamp=datetime.now(timezone.utc) - timedelta(days=40),
                category="SYSTEM",
                level="INFO",
                module="infratwin.pg-retention",
                source="system",
                action="pg.old.event",
                outcome="success",
                project_id=project_id,
                details={},
            )
        )
        db.commit()

        pruned = prune_structured_events(db, retention_days=30, max_rows=50000)
        assert pruned >= 1
        still_there = db.scalar(select(StructuredEvent).where(StructuredEvent.event_id == aged_id))
        assert still_there is None

    api_client.delete(f"/api/v1/projects/{project_id}")


def test_log02_aud01_postgres_concurrency_immutability_trigger_and_correlation(
    api_client, tracked_twin_ids
):
    """LOG-02 & AUD-01 PostgreSQL 17 integration: concurrent serialized hash-chain, DB append-only trigger, rollback, retention, and API/Audit correlation."""
    from concurrent.futures import ThreadPoolExecutor
    from sqlalchemy.exc import DBAPIError
    from app.core.audit import (
        archive_and_prune_audit_logs,
        record_audit,
        verify_audit_chain,
    )
    from app.core.correlation import new_span_id, new_trace_id
    from app.core.structured_logging import query_structured_events
    from app.persistence.models import AuditLog

    project_id, twin_id = _create_test_twin(api_client, tracked_twin_ids, "aud01-pg")

    # 1. End-to-end correlation: API -> http.access -> AuditLog -> component.changed
    corr_id = f"pg-corr-{uuid.uuid4().hex[:12]}"
    trace_id = new_trace_id()
    save = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        headers={
            "X-Correlation-Id": corr_id,
            "traceparent": f"00-{trace_id}-{new_span_id()}-01",
        },
        json={
            "schema_version": "0.1",
            "components": _sample_components_rev1(),
            "relationships": _sample_relationships_rev1(),
            "expected_revision": 0,
        },
    )
    assert save.status_code == 200, save.text
    assert save.headers["X-Correlation-Id"] == corr_id

    with SessionLocal() as db:
        evs = query_structured_events(db, correlation_id=corr_id)
        actions = {e["action"] for e in evs}
        assert {"http.access", "component.changed"}.issubset(actions)
        audit_row = db.scalar(
            select(AuditLog).where(AuditLog.action == "model.save", AuditLog.correlation_id == corr_id)
        )
        assert audit_row is not None
        assert audit_row.request_id == save.headers["X-Request-Id"]
        comp_ev = next(e for e in evs if e["action"] == "component.changed")
        assert comp_ev["trace_id"] == trace_id
        assert comp_ev["parent_event_id"] == audit_row.event_id
        access_ev = next(e for e in evs if e["action"] == "http.access")
        assert access_ev["trace_id"] == trace_id
        assert access_ev["request_id"] == audit_row.request_id

    # 2. Concurrent PostgreSQL 17 hash-chain inserts via pg_advisory_xact_lock (ZERO forks/gaps)
    def _concurrent_insert(idx: int) -> int:
        with SessionLocal() as sess:
            row = record_audit(
                sess,
                actor_id="pg-worker",
                actor_name="pg-worker",
                actor_role="admin",
                action="pg.concurrent.write",
                resource_type="project",
                resource_id=project_id,
                project_id=project_id,
                details={"worker_index": idx},
            )
            sess.commit()
            return row.chain_seq

    with ThreadPoolExecutor(max_workers=8) as pool:
        seqs = list(pool.map(_concurrent_insert, range(10)))
    assert len(set(seqs)) == 10

    # 3. Rollback leaves zero orphan & preserves continuity
    with SessionLocal() as db:
        record_audit(
            db,
            actor_id="pg-worker",
            actor_name="pg-worker",
            actor_role="admin",
            action="pg.rollback.test",
            resource_type="project",
            project_id=project_id,
        )
        db.rollback()
        assert verify_audit_chain(db)["valid"] is True

    # 4. PostgreSQL engine trigger blocks raw SQL UPDATE and unauthorized raw SQL DELETE
    with SessionLocal() as db:
        first_row = db.scalar(select(AuditLog).order_by(AuditLog.chain_seq.asc()).limit(1))
        assert first_row is not None

        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(
                text("UPDATE audit_logs SET action = 'hacked' WHERE id = :rid"),
                {"rid": first_row.id},
            )
        db.rollback()

        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(
                text("DELETE FROM audit_logs WHERE id = :rid"),
                {"rid": first_row.id},
            )
        db.rollback()

        # 5. Authorized archival retention succeeds via SET LOCAL and keeps chain verifiable
        rows = list(db.scalars(select(AuditLog).order_by(AuditLog.chain_seq.asc())))
        assert len(rows) >= 5
        cutoff = rows[3].timestamp
        archived = archive_and_prune_audit_logs(db, before_timestamp=cutoff, created_by="pg-auditor")
        assert archived["archived_count"] >= 1
        assert archived["checkpoint"]["reason"] == "retention_archive"
        assert verify_audit_chain(db)["valid"] is True

    api_client.delete(f"/api/v1/projects/{project_id}")
