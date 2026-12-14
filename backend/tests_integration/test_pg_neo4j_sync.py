"""Real PostgreSQL 17 (ADR-012 pg_native default) + optional legacy Neo4j 5.26 integration tests.

Covers:
1. Clean Alembic schema recreation from 0001 to head and `alembic check` on PostgreSQL 17.
2. ADR-012 PostgreSQL-native graph engine (`pg_native`): synchronous `/graph` & `/impact`, cache, zero Outbox growth.
3. Optional legacy rollback (`@pytest.mark.neo4j_legacy`, IT-SYNC-001) Outbox -> graph_worker -> Neo4j 5.26 lifecycle:
   - Model save while worker is paused (409 on /graph, postgresql fallback on /impact).
   - Worker catch-up without duplicate nodes, /impact switching to source=neo4j.
   - Transient Neo4j unavailability: PG write stays unblocked, outbox row is preserved,
     API falls back safely, and replay succeeds once Neo4j recovers.
   - Stale / out-of-order outbox events never regress Neo4j to an older revision.
   - Full rebuild replay after Neo4j graph loss restores exact nodes and edges.
   - Twin deletion removes projected nodes from Neo4j.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import make_url

from app.domain.graph_engine import get_graph_cache_stats
from app.persistence.db import SessionLocal
from app.persistence.models import Outbox, Twin
from app.workers.graph_worker import process_one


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
        json={"name": f"{prefix}-proj-{suffix}", "description": "PG+Neo4j integration test"},
    )
    assert p.status_code == 201, p.text
    project_id = p.json()["id"]

    e = api_client.post(f"/api/v1/projects/{project_id}/environments", json={"name": "TEST"})
    assert e.status_code == 201, e.text
    env_id = e.json()["id"]

    t = api_client.post(f"/api/v1/environments/{env_id}/twins", json={"name": "SyncBaseline"})
    assert t.status_code == 201, t.text
    twin_id = t.json()["id"]
    tracked_twin_ids.append(twin_id)
    return project_id, twin_id


def _drain_outbox(neo4j_drv, max_steps: int = 20) -> int:
    processed = 0
    for _ in range(max_steps):
        if not process_one(neo4j_drv):
            break
        processed += 1
    return processed


def _count_neo4j_components(neo4j_drv, twin_id: str) -> int:
    records, _, _ = neo4j_drv.execute_query(
        "MATCH (n:Component {twin_id: $twin}) RETURN count(n) AS cnt",
        twin=twin_id,
    )
    return int(records[0]["cnt"])


def test_alembic_clean_recreation_0001_to_0008_and_check(pg_admin_url, run_alembic):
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

        # Walk migrations from base through 0001..head (0018+) and verify single linear head
        heads = run_alembic(fresh_url, "heads")
        assert heads.returncode == 0, heads.stderr
        head_lines = [line.strip() for line in heads.stdout.splitlines() if line.strip()]
        assert len(head_lines) == 1, f"Expected a single Alembic head, got: {head_lines}"
        head_rev = head_lines[0].split()[0]
        assert head_rev.isdigit() and int(head_rev) >= 19, f"Expected head revision >= 0019, got: {head_rev}"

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

        # Confirm critical tables created exclusively via Alembic (AUTO_CREATE_SCHEMA=0)
        verify_engine = create_engine(fresh_url)
        try:
            tables = set(inspect(verify_engine).get_table_names())
        finally:
            verify_engine.dispose()
        required_tables = {
            "alembic_version",
            "projects",
            "environments",
            "digital_twins",
            "project_components",
            "components",
            "relationships",
            "graph_revisions",
            "outbox_events",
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
    api_client, tracked_twin_ids, monkeypatch
):
    """ADR-012 PG17 integration: synchronous /graph & /impact without Neo4j, zero outbox growth, cache & rename parity."""
    monkeypatch.setenv("GRAPH_ENGINE", "pg_native")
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

    # Zero outbox rows emitted in pg_native mode
    with SessionLocal() as db:
        assert list(db.scalars(select(Outbox).where(Outbox.twin_id == twin_id))) == []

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
    with SessionLocal() as db:
        assert list(db.scalars(select(Outbox).where(Outbox.twin_id == twin_id))) == []


@pytest.mark.neo4j_legacy
def test_it_sync_001_outbox_worker_pause_catchup_and_deletion(
    api_client, neo4j_drv, tracked_twin_ids, monkeypatch
):
    """IT-SYNC-001: verifies rev 1 sync, worker stop + rev 2 save, 409/PG fallback, catch-up, and delete."""
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    project_id, twin_id = _create_test_twin(api_client, tracked_twin_ids, "it-sync-001")
    _drain_outbox(neo4j_drv)

    # Step 1: Save revision 1 and project into Neo4j
    save1 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "components": _sample_components_rev1(),
            "relationships": _sample_relationships_rev1(),
            "expected_revision": 0,
        },
    )
    assert save1.status_code == 200, save1.text
    assert save1.json()["revision"] == 1

    # Before worker runs, /graph must return 409 and /impact must fall back to PostgreSQL
    graph_before = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_before.status_code == 409
    impact_pg = api_client.get(f"/api/v1/twins/{twin_id}/components/db-01/impact")
    assert impact_pg.status_code == 200
    assert impact_pg.json()["source"] == "postgresql"
    assert any(c["id"] == "api-01" for c in impact_pg.json()["affected_components"])

    # Run graph-worker to project revision 1
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 3

    graph_rev1 = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_rev1.status_code == 200, graph_rev1.text
    assert graph_rev1.json()["revision"] == 1
    assert len(graph_rev1.json()["nodes"]) == 3
    assert len(graph_rev1.json()["edges"]) == 3

    impact_neo1 = api_client.get(f"/api/v1/twins/{twin_id}/components/db-01/impact")
    assert impact_neo1.status_code == 200
    assert impact_neo1.json()["source"] == "neo4j"
    assert any(c["id"] == "api-01" for c in impact_neo1.json()["affected_components"])

    # Step 2: Worker paused -> save revision 2 (add cache-01 + REQUIRES edge)
    comps_rev2 = _sample_components_rev1() + [
        {
            "id": "cache-01",
            "name": "Session Redis",
            "type_key": "redis",
            "type_version": 1,
            "properties": {"cpu_cores": 1, "memory_gb": 2},
            "layout": {"x": 640, "y": 260},
        }
    ]
    rels_rev2 = _sample_relationships_rev1() + [
        {
            "id": "rel-api-cache",
            "source": "api-01",
            "target": "cache-01",
            "type_key": "REQUIRES",
            "properties": {"protocol": "TCP", "port": 6379},
        }
    ]
    save2 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "components": comps_rev2,
            "relationships": rels_rev2,
            "expected_revision": 1,
        },
    )
    assert save2.status_code == 200, save2.text
    assert save2.json()["revision"] == 2

    # Step 3: While worker is paused, /graph returns 409 and /impact falls back to PostgreSQL
    assert api_client.get(f"/api/v1/twins/{twin_id}/graph").status_code == 409
    impact_pg2 = api_client.get(f"/api/v1/twins/{twin_id}/components/cache-01/impact")
    assert impact_pg2.status_code == 200
    assert impact_pg2.json()["source"] == "postgresql"
    assert any(c["id"] == "api-01" for c in impact_pg2.json()["affected_components"])

    # Step 4: Resume worker -> Neo4j catches up to revision 2 with zero duplicates
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 4

    graph_rev2 = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_rev2.status_code == 200
    assert graph_rev2.json()["revision"] == 2
    assert len(graph_rev2.json()["nodes"]) == 4
    assert len(graph_rev2.json()["edges"]) == 4

    impact_neo2 = api_client.get(f"/api/v1/twins/{twin_id}/components/cache-01/impact")
    assert impact_neo2.status_code == 200
    assert impact_neo2.json()["source"] == "neo4j"
    assert any(c["id"] == "api-01" for c in impact_neo2.json()["affected_components"])

    # Step 5: Delete project -> outbox removes projected Neo4j nodes
    del_res = api_client.delete(f"/api/v1/projects/{project_id}")
    assert del_res.status_code == 204
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 0


@pytest.mark.neo4j_legacy
def test_neo4j_transient_outage_preserves_outbox_and_recovers(
    api_client, neo4j_drv, tracked_twin_ids, monkeypatch
):
    """Simulates Neo4j unavailability: PG writes succeed, outbox is retained, replay recovers."""
    from neo4j import GraphDatabase
    from neo4j.exceptions import ServiceUnavailable

    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    project_id, twin_id = _create_test_twin(api_client, tracked_twin_ids, "it-sync-outage")
    _drain_outbox(neo4j_drv)

    save1 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "components": _sample_components_rev1(),
            "relationships": _sample_relationships_rev1(),
            "expected_revision": 0,
        },
    )
    assert save1.status_code == 200, save1.text
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 3

    def unavailable_driver():
        return GraphDatabase.driver(
            "bolt://127.0.0.1:1", connection_timeout=1, max_transaction_retry_time=0
        )

    # Use the real driver against a closed local port and disable its backoff for this test.
    down_shared = unavailable_driver()
    try:
        with monkeypatch.context() as outage:
            outage.setattr("app.persistence.neo4j_graph.driver", unavailable_driver)
            outage.setattr("app.persistence.neo4j_graph.get_shared_driver", lambda: down_shared)
            g_down = api_client.get(f"/api/v1/twins/{twin_id}/graph")
            assert g_down.status_code == 503
            imp_fallback = api_client.get(f"/api/v1/twins/{twin_id}/components/db-01/impact")
            assert imp_fallback.status_code == 200
            assert imp_fallback.json()["source"] == "postgresql"

            # The API still commits revision 2 to PostgreSQL during the outage.
            save2 = api_client.put(
                f"/api/v1/twins/{twin_id}/model",
                json={
                    "schema_version": "0.1",
                    "components": _sample_components_rev1()[:2],
                    "relationships": [_sample_relationships_rev1()[0]],
                    "expected_revision": 1,
                },
            )
            assert save2.status_code == 200, save2.text
            assert save2.json()["revision"] == 2

            with unavailable_driver() as down_driver, pytest.raises(ServiceUnavailable):
                process_one(down_driver)
    finally:
        down_shared.close()

    # Outbox event must still exist in PostgreSQL and graph_revision must remain 1
    with SessionLocal() as db:
        pending = list(db.scalars(select(Outbox).where(Outbox.twin_id == twin_id)))
        twin = db.get(Twin, twin_id)
        assert len(pending) >= 1
        assert twin is not None
        assert twin.graph_revision == 1

    # Once Neo4j recovers, worker replays outbox and converges to revision 2 (2 components)
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 2

    graph_recovered = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_recovered.status_code == 200
    assert graph_recovered.json()["revision"] == 2
    assert len(graph_recovered.json()["nodes"]) == 2

    api_client.delete(f"/api/v1/projects/{project_id}")
    _drain_outbox(neo4j_drv)


@pytest.mark.neo4j_legacy
def test_stale_outbox_events_and_full_replay_rebuild(
    api_client, neo4j_drv, tracked_twin_ids, monkeypatch
):
    """Stale/late outbox rows never regress Neo4j, and rebuild replay recovers dropped graph data."""
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    project_id, twin_id = _create_test_twin(api_client, tracked_twin_ids, "it-sync-replay")
    _drain_outbox(neo4j_drv)

    save1 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "components": _sample_components_rev1(),
            "relationships": _sample_relationships_rev1(),
            "expected_revision": 0,
        },
    )
    assert save1.status_code == 200, save1.text
    comps_rev2 = _sample_components_rev1() + [
        {
            "id": "mq-01",
            "name": "Event Broker",
            "type_key": "rabbitmq",
            "type_version": 1,
            "properties": {"cpu_cores": 2, "memory_gb": 4},
            "layout": {"x": 640, "y": 280},
        }
    ]
    save2 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "components": comps_rev2,
            "relationships": _sample_relationships_rev1(),
            "expected_revision": 1,
        },
    )
    assert save2.status_code == 200, save2.text
    assert save2.json()["revision"] == 2
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 4

    # Inject a late/stale outbox event for revision 1 and ensure projection stays at revision 2
    with SessionLocal.begin() as db:
        db.add(Outbox(twin_id=twin_id, revision=1))

    assert _drain_outbox(neo4j_drv) >= 1
    with SessionLocal() as db:
        twin = db.get(Twin, twin_id)
        remaining = list(db.scalars(select(Outbox).where(Outbox.twin_id == twin_id)))
        assert twin is not None
        assert twin.graph_revision == 2
        assert remaining == []
    assert _count_neo4j_components(neo4j_drv, twin_id) == 4

    # Simulate Neo4j data loss for this twin and enqueue full replay (as rebuild_graph.py does)
    neo4j_drv.execute_query(
        "MATCH (n:Component {twin_id: $twin}) DETACH DELETE n",
        twin=twin_id,
    )
    assert _count_neo4j_components(neo4j_drv, twin_id) == 0

    with SessionLocal.begin() as db:
        twin = db.get(Twin, twin_id)
        assert twin is not None
        twin.graph_revision = -1
        db.add(Outbox(twin_id=twin.id, revision=twin.revision))

    assert api_client.get(f"/api/v1/twins/{twin_id}/graph").status_code == 409
    assert _drain_outbox(neo4j_drv) >= 1
    assert _count_neo4j_components(neo4j_drv, twin_id) == 4

    graph_rebuilt = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_rebuilt.status_code == 200
    graph = graph_rebuilt.json()
    assert graph["revision"] == 2
    assert sorted(node["id"] for node in graph["nodes"]) == sorted(node["id"] for node in comps_rev2)
    assert sorted((edge["source"], edge["target"], edge["type_key"]) for edge in graph["edges"]) == sorted(
        (edge["source"], edge["target"], edge["type_key"]) for edge in _sample_relationships_rev1()
    )

    api_client.delete(f"/api/v1/projects/{project_id}")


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


@pytest.mark.neo4j_legacy
def test_dom04_dom05_pg_neo4j_direct_project_twin_identity_and_stale_projection(
    api_client, neo4j_drv, tracked_twin_ids, monkeypatch
):
    """DOM-04/DOM-05 (Scenario AB): direct Project->Twin syncs project_id & component_uid to Neo4j and detects stale TwinProjection."""
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    suffix = uuid.uuid4().hex[:8]
    proj = api_client.post(
        "/api/v1/projects",
        json={"name": f"dom05-pg-proj-{suffix}", "description": "Direct project twin PG/Neo4j test"},
    )
    assert proj.status_code == 201, proj.text
    project_id = proj.json()["id"]

    twin_res = api_client.post(f"/api/v1/projects/{project_id}/twins", json={"name": "DirectBaseline"})
    assert twin_res.status_code == 201, twin_res.text
    twin = twin_res.json()
    twin_id = twin["id"]
    tracked_twin_ids.append(twin_id)
    assert twin["project_id"] == project_id
    assert twin["environment_id"] is None

    save = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": _sample_components_rev1(),
            "relationships": _sample_relationships_rev1(),
        },
    )
    assert save.status_code == 200, save.text

    # Before worker runs: /graph returns 409 and /impact falls back to PostgreSQL with projection_stale=True
    assert api_client.get(f"/api/v1/twins/{twin_id}/graph").status_code == 409
    imp_pg = api_client.get(f"/api/v1/twins/{twin_id}/components/db-01/impact")
    assert imp_pg.status_code == 200
    assert imp_pg.json()["source"] == "postgresql"
    assert imp_pg.json()["projection_stale"] is True

    # Worker projects direct twin to Neo4j with project_id, component_uid, and TwinProjection revision=1
    assert _drain_outbox(neo4j_drv) >= 1
    graph_res = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_res.status_code == 200, graph_res.text
    graph_data = graph_res.json()
    assert graph_data["project_id"] == project_id
    assert graph_data["projected_revision"] == 1
    assert len(graph_data["nodes"]) == 3
    assert all(n["component_uid"] for n in graph_data["nodes"])
    assert all(n["project_id"] == project_id for n in graph_data["nodes"])

    # Simulate out-of-band Neo4j projection lag -> /graph MUST reject stale Neo4j projection with 409
    neo4j_drv.execute_query(
        "MATCH (p:TwinProjection {twin_id: $twin}) SET p.revision = 0",
        twin=twin_id,
    )
    stale_graph = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert stale_graph.status_code == 409

    # Cleanup
    api_client.delete(f"/api/v1/projects/{project_id}")
    _drain_outbox(neo4j_drv)
    assert _count_neo4j_components(neo4j_drv, twin_id) == 0


@pytest.mark.neo4j_legacy
def test_pg17_write_model_renames_swaps_and_neo4j_monotonic_projection_e2e(
    api_client, neo4j_drv, tracked_twin_ids, monkeypatch
):
    """Gate E2E on live PG 17 + Neo4j 5.26: REV-01 chain/swap/inversion, REV-04 out-of-order guard, empty TrustBoundary."""
    from types import SimpleNamespace
    from app.domain.repository import read_model
    from app.persistence.neo4j_graph import project, project_security

    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")

    project_id, twin_id = _create_test_twin(api_client, tracked_twin_ids, "gate-rev01-rev04")

    # 1. Seed initial hierarchy on PG 17: Alpha + Beta + parent/child X
    rev1 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {"id": "c1", "name": "Alpha", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}},
                {"id": "c2", "name": "Beta", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 100, "y": 0}},
                {"id": "z_node", "name": "X", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 200, "y": 0}},
                {"id": "a_node", "name": "X", "type_key": "physical_server", "type_version": 1, "parent_id": "z_node", "properties": {}, "layout": {"x": 210, "y": 20}},
            ],
            "relationships": [
                {"id": "r1", "source": "c1", "target": "c2", "type_key": "REQUIRES", "properties": {}},
                {"id": "r2", "source": "c2", "target": "z_node", "type_key": "REQUIRES", "properties": {}},
            ],
        },
    )
    assert rev1.status_code == 200, rev1.text
    assert _drain_outbox(neo4j_drv) >= 1
    with SessionLocal() as db:
        model_rev1 = read_model(db, twin_id)

    # 2. Chain rename (c1->Beta, c2->Gamma) + parent-child inversion (a_node root, z_node child of a_node) + delete single edge r2
    rev2 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 1,
            "components": [
                {"id": "c1", "name": "Beta", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}},
                {"id": "c2", "name": "Gamma", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 100, "y": 0}},
                {"id": "a_node", "name": "X", "type_key": "physical_server", "type_version": 1, "parent_id": None, "properties": {}, "layout": {"x": 200, "y": 0}},
                {"id": "z_node", "name": "X", "type_key": "physical_server", "type_version": 1, "parent_id": "a_node", "properties": {}, "layout": {"x": 210, "y": 20}},
            ],
            "relationships": [
                {"id": "r1", "source": "c1", "target": "c2", "type_key": "REQUIRES", "properties": {}},
            ],
        },
    )
    assert rev2.status_code == 200, rev2.text

    # 3. Pure swap Beta <-> Gamma without deleting either node + CAS conflict check
    stale_cas = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 1,
            "components": [],
            "relationships": [],
        },
    )
    assert stale_cas.status_code == 409

    rev3 = api_client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 2,
            "components": [
                {"id": "c1", "name": "Gamma", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}},
                {"id": "c2", "name": "Beta", "type_key": "physical_server", "type_version": 1, "properties": {}, "layout": {"x": 100, "y": 0}},
                {"id": "a_node", "name": "X", "type_key": "physical_server", "type_version": 1, "parent_id": None, "properties": {}, "layout": {"x": 200, "y": 0}},
                {"id": "z_node", "name": "X", "type_key": "physical_server", "type_version": 1, "parent_id": "a_node", "properties": {}, "layout": {"x": 210, "y": 20}},
            ],
            "relationships": [
                {"id": "r1", "source": "c1", "target": "c2", "type_key": "REQUIRES", "properties": {}},
            ],
        },
    )
    assert rev3.status_code == 200, rev3.text
    assert _drain_outbox(neo4j_drv) >= 1

    # Verify Neo4j 5.26 reflects rev 3 with single edge r1 (r2 removed cleanly) and inverted containment
    graph_rev3 = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_rev3.status_code == 200, graph_rev3.text
    g3 = graph_rev3.json()
    assert g3["projected_revision"] == 3
    assert [e["id"] for e in g3["edges"]] == ["r1"]
    assert g3["containment"] == [{"parent_id": "a_node", "child_id": "z_node"}]

    # 4. REV-04 live Neo4j monotonicity guard: projecting stale rev 1 after rev 3 MUST return False and preserve rev 3!
    applied_stale = project(neo4j_drv, twin_id, model_rev1, project_id=project_id, revision=1)
    assert applied_stale is False
    graph_after_stale = api_client.get(f"/api/v1/twins/{twin_id}/graph")
    assert graph_after_stale.status_code == 200
    assert graph_after_stale.json()["projected_revision"] == 3
    assert [e["id"] for e in graph_after_stale.json()["edges"]] == ["r1"]

    # 5. Live Neo4j empty TrustBoundary projection (0 members) + NEW-04 write-locked stale guard & zero _lock residue
    empty_tb = SimpleNamespace(
        id="tb-empty-1",
        code="TB-EMPTY",
        name="Empty Boundary",
        boundary_type="dmz",
        member_component_ids=[],
    )
    assert project_security(neo4j_drv, twin_id, [empty_tb], [], [], revision=3) is True
    assert project_security(neo4j_drv, twin_id, [], [], [], revision=1) is False
    tb_cnt_recs, _, _ = neo4j_drv.execute_query(
        "MATCH (tb:TrustBoundary {twin_id: $twin, boundary_id: 'tb-empty-1'}) RETURN count(tb) AS cnt",
        twin=twin_id,
    )
    assert int(tb_cnt_recs[0]["cnt"]) == 1
    lock_recs, _, _ = neo4j_drv.execute_query(
        "MATCH (p:TwinProjection {twin_id: $twin}) RETURN p._lock AS lock_val, p.revision AS rev",
        twin=twin_id,
    )
    assert len(lock_recs) == 1
    assert lock_recs[0]["lock_val"] is None
    assert int(lock_recs[0]["rev"]) == 3

    # Cleanup
    api_client.delete(f"/api/v1/projects/{project_id}")
    _drain_outbox(neo4j_drv)
    assert _count_neo4j_components(neo4j_drv, twin_id) == 0
