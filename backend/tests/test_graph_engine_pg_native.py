"""ADR-012 tests: PgNativeGraphEngine contract parity, single-flight LRU cache, zero-Neo4j boot, and legacy rollback."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import sys
import threading
import time

import pytest
from sqlalchemy import select

from app.core.structured_logging import sanitize_details
from app.domain.graph_engine import (
    PreparedGraphSnapshot,
    RevisionGraphCache,
    _CachedEdge,
    _CachedNode,
    _bind_cache_key,
    get_graph_cache_stats,
    reset_graph_engine_cache,
    schedule_graph_cache_invalidation,
)
from app.domain.repository import read_model
from app.domain.validation import compute_impact_from_model
from app.persistence.db import SessionLocal, engine
from app.persistence.models import ComponentType, Outbox, Twin
from sqlalchemy.orm import Session
from tests.conftest import create_twin

P = "/api/v1"


def _node(
    cid: str,
    type_key: str,
    *,
    name: str | None = None,
    parent_id: str | None = None,
    properties: dict | None = None,
) -> dict:
    return {
        "id": cid,
        "name": name or cid,
        "type_key": type_key,
        "type_version": 1,
        "parent_id": parent_id,
        "properties": properties or {},
        "layout": {"x": 0, "y": 0},
    }


def _edge(
    eid: str,
    source: str,
    target: str,
    type_key: str = "REQUIRES",
    properties: dict | None = None,
) -> dict:
    return {
        "id": eid,
        "source": source,
        "target": target,
        "type_key": type_key,
        "properties": properties or {},
    }


@pytest.mark.contract
@pytest.mark.integration
def test_pg_native_graph_contract_ordering_containment_and_adr011_blueprint_scope(client):
    """Verify /graph contract parity: nodes sorted by name, edges by id, containment, and ADR-011 blueprint_only scope."""
    proj, _, twin = create_twin(client, "GraphContract")
    payload = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            _node("host-1", "physical_server", name="Zeta Host"),
            _node("art-1", "artifactory", name="Alpha Artifactory"),
            _node("api-1", "fastapi", name="Beta API"),
            _node("db-1", "postgresql", name="Gamma DB"),
            _node("repo-child", "artifactory_repo_local", name="Delta Repo", parent_id="art-1"),
        ],
        "relationships": [
            _edge("e-02", "api-1", "db-1", "REQUIRES"),
            _edge("e-01", "art-1", "host-1", "HOSTED_ON"),
            _edge("e-03", "api-1", "host-1", "HOSTED_ON"),
        ],
    }
    res = client.put(f"{P}/twins/{twin['id']}/model", json=payload)
    assert res.status_code == 200, res.text
    assert res.json()["revision"] == 1
    assert res.json()["graph_revision"] == 1

    g_res = client.get(f"{P}/twins/{twin['id']}/graph")
    assert g_res.status_code == 200, g_res.text
    g = g_res.json()

    assert g["revision"] == 1
    assert g["projected_revision"] == 1
    assert g["project_id"] == proj["id"]
    assert [n["name"] for n in g["nodes"]] == [
        "Alpha Artifactory",
        "Beta API",
        "Delta Repo",
        "Gamma DB",
        "Zeta Host",
    ]
    assert all(n["project_id"] == proj["id"] for n in g["nodes"])
    assert all(n["component_uid"] for n in g["nodes"])

    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["repo-child"]["parent_id"] == "art-1"
    assert by_id["repo-child"]["presentation_scope"] == "blueprint_only"
    assert by_id["repo-child"]["blueprint_domain"] == "artifactory"
    assert by_id["art-1"]["presentation_scope"] == "main_graph"
    assert by_id["host-1"]["presentation_scope"] == "both"

    assert [e["id"] for e in g["edges"]] == ["e-01", "e-02", "e-03"]
    assert g["containment"] == [{"parent_id": "art-1", "child_id": "repo-child"}]

    # Zero Outbox rows emitted in pg_native mode
    with SessionLocal() as db:
        assert list(db.scalars(select(Outbox))) == []


@pytest.mark.contract
@pytest.mark.regression
def test_pg_native_impact_exact_parity_with_reference_model_and_sibling_bounce_guard(client):
    """PgNativeGraphEngine.query_component_impact must be 100% identical to compute_impact_from_model."""
    _, _, twin = create_twin(client, "ImpactParity")
    payload = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            _node("host", "virtual_machine", name="App Host"),
            _node("child-a", "fastapi", name="Child A", parent_id="host"),
            _node("child-b", "redis", name="Child B", parent_id="host"),
            _node("frontend", "nginx", name="Public Nginx"),
            _node("monitor", "prometheus", name="Prometheus"),
            _node("db", "postgresql", name="Primary DB"),
        ],
        "relationships": [
            _edge("r1", "frontend", "host", "REQUIRES"),
            _edge("r2", "host", "db", "REQUIRES"),
            _edge("r3", "child-a", "db", "REQUIRES"),
            _edge("r4", "monitor", "host", "MONITORED_BY"),
            _edge("r5", "frontend", "child-b", "OPTIONAL"),
        ],
    }
    assert client.put(f"{P}/twins/{twin['id']}/model", json=payload).status_code == 200

    with SessionLocal() as db:
        model = read_model(db, twin["id"])

    for cid in ("host", "child-a", "child-b", "frontend", "monitor", "db"):
        for depth in (1, 2, 6):
            api_res = client.get(f"{P}/twins/{twin['id']}/components/{cid}/impact?max_depth={depth}")
            assert api_res.status_code == 200, api_res.text
            got = api_res.json()
            expected = compute_impact_from_model(model, cid, max_depth=depth)
            assert got["projection_stale"] is False
            assert got["source"] == "postgresql"
            assert got["component_id"] == expected["component_id"]
            assert got["affected_components"] == expected["affected_components"]
            assert got["dependencies"] == expected["dependencies"]

    # Sibling-bounce guard: failure of child-a propagates upward to host and frontend, NOT into sibling child-b
    imp_child_a = client.get(f"{P}/twins/{twin['id']}/components/child-a/impact").json()
    affected_ids = {item["id"] for item in imp_child_a["affected_components"]}
    assert {"host", "frontend"}.issubset(affected_ids)
    assert "child-b" not in affected_ids
    assert "monitor" not in affected_ids

    # Unknown component returns 404
    assert client.get(f"{P}/twins/{twin['id']}/components/does-not-exist/impact").status_code == 404


@pytest.mark.regression
def test_pg_native_cache_hit_invalidation_and_type_meta_rev14_refresh(client):
    """Cache serves hits on unchanged revisions, invalidates on save/delete, and refreshes on ComponentType edit (REV-14)."""
    reset_graph_engine_cache()
    _, _, twin = create_twin(client, "CacheLifecycle")
    assert (
        client.put(
            f"{P}/twins/{twin['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [_node("api", "fastapi", name="Orders API")],
                "relationships": [],
            },
        ).status_code
        == 200
    )

    # First read -> miss; second read -> hit; impact read -> hit (same snapshot)
    assert client.get(f"{P}/twins/{twin['id']}/graph").status_code == 200
    s1 = get_graph_cache_stats()
    assert s1["misses"] == 1
    assert s1["hits"] == 0
    assert s1["entries"] == 1

    assert client.get(f"{P}/twins/{twin['id']}/graph").status_code == 200
    assert client.get(f"{P}/twins/{twin['id']}/components/api/impact").status_code == 200
    s2 = get_graph_cache_stats()
    assert s2["hits"] == 2
    assert s2["misses"] == 1

    # Save revision 2 -> evicts rev 1, subsequent read returns rev 2 (zero stale reads)
    assert (
        client.put(
            f"{P}/twins/{twin['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 1,
                "components": [
                    _node("api", "fastapi", name="Orders API"),
                    _node("db", "postgresql", name="Orders DB"),
                ],
                "relationships": [_edge("r1", "api", "db", "REQUIRES")],
            },
        ).status_code
        == 200
    )
    g2 = client.get(f"{P}/twins/{twin['id']}/graph").json()
    assert g2["revision"] == 2
    assert len(g2["nodes"]) == 2
    assert get_graph_cache_stats()["entries"] == 1

    # REV-14: In-place mutation of ComponentType.presentation_scope must immediately invalidate cached /graph output
    with SessionLocal() as db:
        ct = db.get(ComponentType, ("fastapi", 1))
        assert ct is not None
        orig_scope = ct.presentation_scope
        try:
            ct.presentation_scope = "logical_only"
            db.commit()
            g_updated = client.get(f"{P}/twins/{twin['id']}/graph").json()
            by_id = {n["id"]: n for n in g_updated["nodes"]}
            assert by_id["api"]["presentation_scope"] == "logical_only"
        finally:
            ct.presentation_scope = orig_scope
            db.commit()

    # Delete twin -> evicts cached entry immediately
    assert client.delete(f"{P}/twins/{twin['id']}").status_code == 204
    assert get_graph_cache_stats()["entries"] == 0


@pytest.mark.perf_gate
def test_revision_graph_cache_single_flight_and_memory_bounded_eviction():
    """Verify single-flight coalescing (16 concurrent cold-miss threads -> 1 load) and memory-bounded LRU eviction."""
    cache = RevisionGraphCache(max_entries_provider=lambda: 8, max_bytes_provider=lambda: 3500)
    load_count = 0
    load_lock = threading.Lock()
    barrier = threading.Barrier(16)

    def _make_snapshot(twin_id: str, rev: int, est_bytes: int = 1200) -> PreparedGraphSnapshot:
        node = _CachedNode(
            id="n1",
            component_uid="u1",
            name="Node 1",
            type_key="fastapi",
            type_version=1,
            parent_id=None,
            presentation_scope="main_graph",
            blueprint_domain=None,
        )
        edge = _CachedEdge(id="e1", source="n1", target="n1", type_key="REQUIRES")
        return PreparedGraphSnapshot(
            twin_id=twin_id,
            project_id="proj-1",
            revision=rev,
            ordered_nodes=(node,),
            ordered_edges=(edge,),
            ordered_containment=(),
            nodes_by_id={"n1": node},
            outgoing={},
            incoming_avail={},
            children_of={},
            estimated_bytes=est_bytes,
        )

    def _slow_loader() -> PreparedGraphSnapshot:
        nonlocal load_count
        time.sleep(0.05)
        with load_lock:
            load_count += 1
        return _make_snapshot("twin-sf", 1, est_bytes=1200)

    key_sf = ("bind-1", "twin-sf", 1, "proj-1", ())

    def _worker(_idx: int) -> int:
        barrier.wait(timeout=5.0)
        snap = cache.get_or_load(key_sf, _slow_loader)
        return snap.revision

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(_worker, range(16)))

    assert results == [1] * 16
    assert load_count == 1
    stats = cache.stats()
    assert stats["misses"] == 1
    assert stats["coalesced"] == 15

    # Memory-bounded eviction: 3500 byte budget holds at most 2 snapshots of 1200 bytes when 4 twins load
    for idx in range(4):
        k = ("bind-1", f"twin-mem-{idx}", 1, "proj-1", ())
        cache.get_or_load(k, lambda i=idx: _make_snapshot(f"twin-mem-{i}", 1, est_bytes=1200))

    stats_after = cache.stats()
    assert stats_after["estimated_bytes"] <= 3500
    assert stats_after["entries"] <= 2
    assert stats_after["evictions"] >= 3

    # Late older revision must never evict an already-cached newer revision for the same twin
    mono_cache = RevisionGraphCache(max_entries_provider=lambda: 8, max_bytes_provider=lambda: 65536)
    k_rev2 = ("bind-1", "twin-mono", 2, "proj-1", ())
    k_rev1 = ("bind-1", "twin-mono", 1, "proj-1", ())
    mono_cache.get_or_load(k_rev2, lambda: _make_snapshot("twin-mono", 2, est_bytes=1200))
    snap_old = mono_cache.get_or_load(k_rev1, lambda: _make_snapshot("twin-mono", 1, est_bytes=1200))
    assert snap_old.revision == 1
    # rev=2 must remain warm in cache (next access is a hit, not a miss)
    hits_before = mono_cache.stats()["hits"]
    snap_new = mono_cache.get_or_load(k_rev2, lambda: _make_snapshot("twin-mono", 2, est_bytes=1200))
    assert snap_new.revision == 2
    assert mono_cache.stats()["hits"] == hits_before + 1
    assert mono_cache.stats()["entries"] == 1


@pytest.mark.regression
def test_pg_native_bind_key_connection_parity_post_commit_invalidation_and_lifecycle_logging(client):
    """Verify Connection-bound sessions share cache keys, rollback preserves cache, and system.lifecycle logs graph_engine."""
    # 1. Connection-bound Session resolves same cache bind key as Engine-bound Session
    with engine.connect() as conn:
        with Session(bind=engine) as sess_engine, Session(bind=conn) as sess_conn:
            assert _bind_cache_key(sess_engine) == _bind_cache_key(sess_conn)

    # 2. schedule_graph_cache_invalidation preserves cache on rollback and evicts on commit
    reset_graph_engine_cache()
    _, _, twin = create_twin(client, "PostCommitCache")
    assert client.get(f"{P}/twins/{twin['id']}/graph").status_code == 200
    assert get_graph_cache_stats()["entries"] == 1

    with SessionLocal() as db:
        schedule_graph_cache_invalidation(db, twin["id"])
        db.rollback()
    assert get_graph_cache_stats()["entries"] == 1

    with SessionLocal() as db:
        schedule_graph_cache_invalidation(db, twin["id"])
        db.commit()
    assert get_graph_cache_stats()["entries"] == 0

    # 3. structured_logging allows `graph_engine` in system.lifecycle details with zero filtered keys
    cleaned = sanitize_details(
        "system.lifecycle",
        {
            "phase": "startup",
            "auth_mode": "single_user",
            "environment": "dev",
            "graph_engine": "pg_native",
            "app_version": "0.2.0-dev",
            "auto_create_schema": True,
        },
    )
    assert cleaned["graph_engine"] == "pg_native"
    assert "_filtered_keys" not in cleaned


@pytest.mark.smoke
@pytest.mark.regression
def test_pg_native_zero_neo4j_dependency_and_health_ready(client, monkeypatch):
    """Verify pg_native runs cleanly with empty NEO4J_PASSWORD, dead NEO4J_URI, and reports graph=pg_native."""
    monkeypatch.setenv("GRAPH_ENGINE", "pg_native")
    monkeypatch.setenv("NEO4J_PASSWORD", "")
    monkeypatch.setenv("NEO4J_URI", "bolt://127.0.0.1:1")
    sys.modules.pop("app.persistence.neo4j_graph", None)

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    body = ready.json()
    assert body["graph"] == "pg_native"
    assert body["graph_engine"] == "pg_native"

    _, _, twin = create_twin(client, "NoNeo4j")
    assert (
        client.put(
            f"{P}/twins/{twin['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [_node("n1", "postgresql", name="Core DB")],
                "relationships": [],
            },
        ).status_code
        == 200
    )
    assert client.get(f"{P}/twins/{twin['id']}/graph").status_code == 200
    assert client.get(f"{P}/twins/{twin['id']}/components/n1/impact").status_code == 200
    assert "app.persistence.neo4j_graph" not in sys.modules


@pytest.mark.regression
def test_legacy_neo4j_rollback_flag_restores_outbox_and_409_pending(client, monkeypatch):
    """Setting GRAPH_ENGINE=neo4j restores legacy asynchronous Outbox + 409 /graph + PG /impact fallback."""
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["graph"] == "asynchronous"
    assert ready.json()["graph_engine"] == "neo4j"

    _, _, twin = create_twin(client, "RollbackTwin")
    assert twin["graph_revision"] == -1

    res = client.put(
        f"{P}/twins/{twin['id']}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [_node("a", "fastapi", name="API"), _node("b", "postgresql", name="DB")],
            "relationships": [_edge("r1", "a", "b", "REQUIRES")],
        },
    )
    assert res.status_code == 200
    assert res.json()["revision"] == 1
    assert res.json()["graph_revision"] == -1

    with SessionLocal() as db:
        outbox_rows = list(db.scalars(select(Outbox).where(Outbox.twin_id == twin["id"])))
        assert len(outbox_rows) == 2  # twin.create (rev 0) + model.save (rev 1)

    assert client.get(f"{P}/twins/{twin['id']}/graph").status_code == 409
    imp = client.get(f"{P}/twins/{twin['id']}/components/b/impact")
    assert imp.status_code == 200
    assert imp.json()["projection_stale"] is True
    assert imp.json()["source"] == "postgresql"


@pytest.mark.regression
def test_pg_native_handles_legacy_preexisting_twin_with_lagging_graph_revision(client):
    """Twins persisted prior to ADR-012 (graph_revision=-1) must work immediately in pg_native without DB migration."""
    _, _, twin = create_twin(client, "PreADR012Twin")
    with SessionLocal.begin() as db:
        row = db.get(Twin, twin["id"])
        assert row is not None
        row.graph_revision = -1

    model_res = client.get(f"{P}/twins/{twin['id']}/model")
    assert model_res.status_code == 200
    assert model_res.json()["graph_revision"] == model_res.json()["revision"]

    graph_res = client.get(f"{P}/twins/{twin['id']}/graph")
    assert graph_res.status_code == 200
    assert graph_res.json()["revision"] == 0
    assert graph_res.json()["projected_revision"] == 0
