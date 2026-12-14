"""ADR-012 Stage 2 (P07) tests: canonical SHA-256, compressed Checkpoint+Delta, pruning, backfill, and historical reads."""
from __future__ import annotations

import copy

import pytest
from sqlalchemy import delete, select

from app.domain.graph_engine import get_graph_cache_stats, reset_graph_engine_cache
from app.domain.graph_revisions import (
    CODEC_JSON_ZLIB,
    CODEC_NONE,
    GraphRevisionIntegrityError,
    GraphRevisionNotFoundError,
    apply_model_delta,
    backfill_graph_revisions,
    canonical_model_dict,
    compute_model_delta,
    compute_model_state_hash,
    decode_p07_payload,
    encode_p07_payload,
    prune_graph_revisions_before,
    reconstruct_model_at_revision,
)
from app.persistence.db import SessionLocal
from app.persistence.models import GraphRevision, Snapshot
from tests.conftest import create_twin

P = "/api/v1"


def _node(
    cid: str,
    type_key: str = "fastapi",
    *,
    name: str | None = None,
    parent_id: str | None = None,
    properties: dict | None = None,
    x: float = 0.0,
    y: float = 0.0,
) -> dict:
    return {
        "id": cid,
        "name": name or cid,
        "type_key": type_key,
        "type_version": 1,
        "parent_id": parent_id,
        "properties": properties if properties is not None else {},
        "layout": {"x": x, "y": y},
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
        "properties": properties if properties is not None else {},
    }


@pytest.mark.contract
def test_p07_canonical_hash_order_independence_strict_bool_int_and_delta_roundtrip():
    """Verify canonical SHA-256 determinism, strict True!=1 property diffs, rewired-edge safety, and codec guards."""
    m_a = {
        "schema_version": "0.1",
        "components": [
            _node("n2", "postgresql", name="DB", properties={"ha": True, "replicas": 1}, x=-0.0, y=10.0),
            _node("n1", "fastapi", name="API", properties={"port": 8000}, x=0.0, y=0.0),
        ],
        "relationships": [
            _edge("e1", "n1", "n2", "REQUIRES", {"timeout_ms": 500}),
        ],
    }
    m_b = {
        "schema_version": "0.1",
        "components": list(reversed(m_a["components"])),
        "relationships": list(m_a["relationships"]),
    }
    # Order-independent & -0.0 normalized to 0.0
    assert compute_model_state_hash(m_a) == compute_model_state_hash(m_b)

    # Strict bool vs int distinction (True != 1, False != 0)
    m_int = copy.deepcopy(m_a)
    m_int["components"][0]["properties"]["ha"] = 1
    assert compute_model_state_hash(m_a) != compute_model_state_hash(m_int)

    canon_a = canonical_model_dict(m_a)
    canon_int = canonical_model_dict(m_int)
    delta_bool_int = compute_model_delta(canon_a, canon_int, base_revision=1, target_revision=2)
    assert delta_bool_int["is_noop"] is False
    comps_map = {c["id"]: copy.deepcopy(c) for c in canon_a["components"]}
    rels_map = {r["id"]: copy.deepcopy(r) for r in canon_a["relationships"]}
    apply_model_delta(comps_map, rels_map, delta_bool_int)
    rebuilt = {
        "schema_version": "0.1",
        "components": sorted(comps_map.values(), key=lambda c: c["id"]),
        "relationships": sorted(rels_map.values(), key=lambda r: r["id"]),
    }
    assert compute_model_state_hash(rebuilt) == compute_model_state_hash(canon_int)
    assert type(comps_map["n2"]["properties"]["ha"]) is int

    # Rewired edge survives when its previous target node is deleted in the same delta
    m_rewired = {
        "schema_version": "0.1",
        "components": [
            _node("n1", "fastapi", name="API", properties={"port": 8080}),
            _node("n3", "postgresql", name="New DB"),
        ],
        "relationships": [
            _edge("e1", "n1", "n3", "REQUIRES", {"tls": True}),
        ],
    }
    canon_rewired = canonical_model_dict(m_rewired)
    delta_rw = compute_model_delta(canon_a, canon_rewired, base_revision=1, target_revision=2)
    comps_rw = {c["id"]: copy.deepcopy(c) for c in canon_a["components"]}
    rels_rw = {r["id"]: copy.deepcopy(r) for r in canon_a["relationships"]}
    apply_model_delta(comps_rw, rels_rw, delta_rw)
    assert "n2" not in comps_rw
    assert "e1" in rels_rw and rels_rw["e1"]["target"] == "n3"
    assert compute_model_state_hash(
        {
            "schema_version": "0.1",
            "components": sorted(comps_rw.values(), key=lambda c: c["id"]),
            "relationships": sorted(rels_rw.values(), key=lambda r: r["id"]),
        }
    ) == compute_model_state_hash(canon_rewired)

    # Codec roundtrip & defensive error handling
    blob, raw_len, codec = encode_p07_payload(canon_a)
    assert codec == CODEC_JSON_ZLIB
    assert raw_len > 0 and len(blob) > 0
    assert decode_p07_payload(blob, codec=codec) == canon_a

    with pytest.raises(GraphRevisionIntegrityError):
        decode_p07_payload(blob, codec="unknown_codec")
    with pytest.raises(GraphRevisionIntegrityError):
        decode_p07_payload(b"not-valid-zlib", codec=CODEC_JSON_ZLIB)


@pytest.mark.integration
@pytest.mark.regression
def test_p07_checkpoint_interval_noop_and_historical_graph_impact_reads(client, monkeypatch):
    """Verify periodic checkpoints (k=3), SHA-256 noop rows, /revisions API, and historical /graph + /impact caching."""
    monkeypatch.setenv("INFRATWIN_GRAPH_CHECKPOINT_INTERVAL", "3")
    reset_graph_engine_cache()

    _, _, twin = create_twin(client, "P07HistoryTwin")
    tid = twin["id"]

    # Rev 0 checkpoint created automatically on twin creation
    revs_0 = client.get(f"{P}/twins/{tid}/revisions").json()
    assert revs_0["total_revisions"] == 1
    assert revs_0["items"][0]["revision"] == 0
    assert revs_0["items"][0]["kind"] == "checkpoint"

    # Rev 1 (delta from rev 0): host + db
    rev1_payload = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            _node("host", "physical_server", name="Core Host"),
            _node("db", "postgresql", name="Primary DB"),
        ],
        "relationships": [
            _edge("e1", "db", "host", "HOSTED_ON"),
        ],
    }
    assert client.put(f"{P}/twins/{tid}/model", json=rev1_payload).status_code == 200

    # Rev 2 (identical state -> zero-payload noop!)
    rev2_payload = {**rev1_payload, "expected_revision": 1}
    assert client.put(f"{P}/twins/{tid}/model", json=rev2_payload).status_code == 200

    # Rev 3 (distance from ckpt 0 == 3 >= k -> periodic checkpoint!): adds api -> db
    rev3_payload = {
        "schema_version": "0.1",
        "expected_revision": 2,
        "components": [
            _node("host", "physical_server", name="Core Host"),
            _node("db", "postgresql", name="Primary DB"),
            _node("api", "fastapi", name="Orders API"),
        ],
        "relationships": [
            _edge("e1", "db", "host", "HOSTED_ON"),
            _edge("e2", "api", "db", "REQUIRES"),
        ],
    }
    assert client.put(f"{P}/twins/{tid}/model", json=rev3_payload).status_code == 200

    # Rev 4 (delta from ckpt 3): adds web -> api
    rev4_payload = {
        "schema_version": "0.1",
        "expected_revision": 3,
        "components": [
            _node("host", "physical_server", name="Core Host"),
            _node("db", "postgresql", name="Primary DB"),
            _node("api", "fastapi", name="Orders API"),
            _node("web", "nginx", name="Edge Nginx"),
        ],
        "relationships": [
            _edge("e1", "db", "host", "HOSTED_ON"),
            _edge("e2", "api", "db", "REQUIRES"),
            _edge("e3", "web", "api", "REQUIRES"),
        ],
    }
    assert client.put(f"{P}/twins/{tid}/model", json=rev4_payload).status_code == 200

    # Inspect /revisions metadata and P07 kinds
    hist = client.get(f"{P}/twins/{tid}/revisions").json()
    assert hist["total_revisions"] == 5
    assert hist["checkpoint_count"] == 2  # rev 0 & rev 3
    assert hist["delta_count"] == 2  # rev 1 & rev 4
    assert hist["noop_count"] == 1  # rev 2

    by_rev = {item["revision"]: item for item in hist["items"]}
    assert by_rev[0]["kind"] == "checkpoint" and by_rev[0]["checkpoint_revision"] == 0
    assert by_rev[1]["kind"] == "delta" and by_rev[1]["checkpoint_revision"] == 0
    assert by_rev[2]["kind"] == "noop" and by_rev[2]["stored_bytes"] == 0 and by_rev[2]["codec"] == CODEC_NONE
    assert by_rev[2]["state_hash"] == by_rev[1]["state_hash"]
    assert by_rev[3]["kind"] == "checkpoint" and by_rev[3]["checkpoint_revision"] == 3
    assert by_rev[4]["kind"] == "delta" and by_rev[4]["checkpoint_revision"] == 3

    # Reconstruct every revision via /revisions/{rev} and verify exact component counts & SHA-256
    for r, exp_nodes in ((0, 0), (1, 2), (2, 2), (3, 3), (4, 4)):
        res = client.get(f"{P}/twins/{tid}/revisions/{r}")
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["revision"] == r
        assert len(data["model"]["components"]) == exp_nodes
        assert compute_model_state_hash(data["model"]) == data["state_hash"]

    # Historical /graph?revision=1 vs live /graph (rev 4)
    g_live = client.get(f"{P}/twins/{tid}/graph").json()
    assert g_live["revision"] == 4 and len(g_live["nodes"]) == 4

    g_hist1 = client.get(f"{P}/twins/{tid}/graph?revision=1").json()
    assert g_hist1["revision"] == 1 and g_hist1["projected_revision"] == 1
    assert {n["id"] for n in g_hist1["nodes"]} == {"host", "db"}

    # Second historical read hits RAM cache alongside live revision (entries == 2, hits increases)
    stats_before = get_graph_cache_stats()
    assert stats_before["entries"] == 2
    g_hist1_cached = client.get(f"{P}/twins/{tid}/graph?revision=1").json()
    assert g_hist1_cached == g_hist1
    assert get_graph_cache_stats()["hits"] == stats_before["hits"] + 1

    # Historical /impact?revision=1 vs live /impact (at rev 1, db has no api/web dependents; at rev 4 it has api+web)
    imp_rev1 = client.get(f"{P}/twins/{tid}/components/db/impact?revision=1").json()
    assert {c["id"] for c in imp_rev1["affected_components"]} == set()

    imp_rev4 = client.get(f"{P}/twins/{tid}/components/db/impact").json()
    assert {c["id"] for c in imp_rev4["affected_components"]} == {"api", "web"}

    # Missing revision returns 404, negative returns 422
    assert client.get(f"{P}/twins/{tid}/revisions/99").status_code == 404
    assert client.get(f"{P}/twins/{tid}/graph?revision=99").status_code == 404
    assert client.get(f"{P}/twins/{tid}/revisions/-1").status_code == 422

    # Legacy GRAPH_ENGINE=neo4j explicitly rejects historical /graph?revision=1 with 400
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    assert client.get(f"{P}/twins/{tid}/graph?revision=1").status_code == 400
    assert client.get(f"{P}/twins/{tid}/components/db/impact?revision=1").status_code == 400


@pytest.mark.integration
@pytest.mark.regression
def test_p07_deltas_since_and_safe_checkpoint_pruning(client, monkeypatch):
    """Verify incremental /revisions/deltas sync, checkpoint boundary signaling, and chain-preserving pruning."""
    monkeypatch.setenv("INFRATWIN_GRAPH_CHECKPOINT_INTERVAL", "4")
    _, _, twin = create_twin(client, "P07PruneAndSync")
    tid = twin["id"]

    comps = [_node("n0", "physical_server", name="Base Host")]
    rels: list[dict] = []
    for rev in range(1, 7):
        comps = [
            *comps,
            _node(f"n{rev}", "fastapi", name=f"Svc {rev}"),
        ]
        rels = [*rels, _edge(f"e{rev}", f"n{rev}", "n0", "HOSTED_ON")]
        res = client.put(
            f"{P}/twins/{tid}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": rev - 1,
                "components": comps,
                "relationships": rels,
            },
        )
        assert res.status_code == 200, res.text

    # rev 0=ckpt, 1..3=delta, 4=ckpt, 5..6=delta
    # Incremental deltas since rev 4 -> contiguous [rev 5, rev 6], client replay matches rev 6 SHA-256!
    delta_res = client.get(f"{P}/twins/{tid}/revisions/deltas?since_revision=4")
    assert delta_res.status_code == 200, delta_res.text
    ddata = delta_res.json()
    assert ddata["contiguous"] is True
    assert ddata["current_revision"] == 6
    assert [d["revision"] for d in ddata["deltas"]] == [5, 6]

    rev4_data = client.get(f"{P}/twins/{tid}/revisions/4").json()
    rev6_data = client.get(f"{P}/twins/{tid}/revisions/6").json()
    c_map = {c["id"]: copy.deepcopy(c) for c in canonical_model_dict(rev4_data["model"])["components"]}
    r_map = {r["id"]: copy.deepcopy(r) for r in canonical_model_dict(rev4_data["model"])["relationships"]}
    for step in ddata["deltas"]:
        apply_model_delta(c_map, r_map, step["delta"])
    client_rebuilt_hash = compute_model_state_hash(
        {
            "schema_version": "0.1",
            "components": sorted(c_map.values(), key=lambda c: c["id"]),
            "relationships": sorted(r_map.values(), key=lambda r: r["id"]),
        }
    )
    assert client_rebuilt_hash == rev6_data["state_hash"]

    # Requesting deltas across checkpoint rev 4 (since_revision=1) signals checkpoint_boundary
    cross_ckpt = client.get(f"{P}/twins/{tid}/revisions/deltas?since_revision=1").json()
    assert cross_ckpt["contiguous"] is False
    assert cross_ckpt["reason"] == "checkpoint_boundary"

    # Prune revisions < 2: rev 2 was a delta anchored to ckpt 0 -> must be promoted to checkpoint 2!
    with SessionLocal.begin() as db:
        deleted = prune_graph_revisions_before(db, tid, keep_from_revision=2)
        assert deleted == 2  # rev 0 & rev 1 removed

    with SessionLocal() as db:
        row2 = db.get(GraphRevision, (tid, 2))
        row3 = db.get(GraphRevision, (tid, 3))
        assert row2 is not None and row2.kind == "checkpoint" and row2.checkpoint_revision == 2
        assert row3 is not None and row3.kind == "delta" and row3.checkpoint_revision == 2
        # All surviving revisions 2..6 reconstruct cleanly with verified SHA-256
        for r in range(2, 7):
            m, row = reconstruct_model_at_revision(db, tid, r, verify_hash=True)
            assert len(m.components) == r + 1
            assert row.revision == r
        with pytest.raises(GraphRevisionNotFoundError):
            reconstruct_model_at_revision(db, tid, 1)

    # Deltas since pruned revision 1 must report history_gap
    pruned_sync = client.get(f"{P}/twins/{tid}/revisions/deltas?since_revision=1").json()
    assert pruned_sync["contiguous"] is False
    assert pruned_sync["reason"] == "history_gap"
    assert pruned_sync["min_available_revision"] == 2

    # Deltas with since_revision > current_revision must report ahead_of_server (never contiguous=True)
    ahead_sync = client.get(f"{P}/twins/{tid}/revisions/deltas?since_revision=99").json()
    assert ahead_sync["contiguous"] is False
    assert ahead_sync["reason"] == "ahead_of_server"
    assert ahead_sync["current_revision"] == 6

    # Guard against wiping all revisions when keep_from_revision > max_rev
    with SessionLocal.begin() as db:
        with pytest.raises(ValueError, match="Cannot prune all revisions"):
            prune_graph_revisions_before(db, tid, keep_from_revision=999)
    with SessionLocal() as db:
        assert db.get(GraphRevision, (tid, 6)) is not None


@pytest.mark.integration
@pytest.mark.regression
def test_p07_idempotent_backfill_from_legacy_snapshots_and_integrity_tamper_detection(client):
    """Verify idempotent backfill from legacy `snapshots` + live twin with 100% SHA-256 parity and tamper detection."""
    _, _, twin = create_twin(client, "P07BackfillTwin")
    tid = twin["id"]

    # Create rev 1 + snapshot, rev 2 + snapshot, rev 3 (live only)
    for rev in (1, 2, 3):
        comps = [_node(f"c{i}", "postgresql", name=f"Node {i}") for i in range(1, rev + 1)]
        assert (
            client.put(
                f"{P}/twins/{tid}/model",
                json={"schema_version": "0.1", "expected_revision": rev - 1, "components": comps, "relationships": []},
            ).status_code
            == 200
        )
        if rev in (1, 2):
            assert client.post(f"{P}/twins/{tid}/snapshots", json={"name": f"Snap rev {rev}"}).status_code == 201

    # Simulate pre-Stage-2 database by clearing graph_revisions while keeping snapshots & live twin intact
    with SessionLocal.begin() as db:
        db.execute(delete(GraphRevision).where(GraphRevision.twin_id == tid))
        snaps = list(db.scalars(select(Snapshot).where(Snapshot.twin_id == tid)))
        assert len(snaps) == 2

    # First backfill: restores rev 1 & rev 2 from snapshots + rev 3 from live twin, all SHA-256 verified
    with SessionLocal.begin() as db:
        stats1 = backfill_graph_revisions(db, twin_id=tid, verify_hash=True)
    assert stats1["twins_scanned"] == 1
    assert stats1["snapshots_backfilled"] == 2
    assert stats1["live_revisions_backfilled"] == 1
    assert stats1["revisions_created"] == 3
    assert stats1["verified_count"] == 3

    # Second backfill is 100% idempotent
    with SessionLocal.begin() as db:
        stats2 = backfill_graph_revisions(db, twin_id=tid, verify_hash=True)
    assert stats2["revisions_created"] == 0
    assert stats2["skipped_existing"] >= 3

    # All backfilled revisions reconstruct identically via API
    for rev in (1, 2, 3):
        res = client.get(f"{P}/twins/{tid}/revisions/{rev}")
        assert res.status_code == 200
        assert len(res.json()["model"]["components"]) == rev

    # Tamper detection: corrupted state_hash raises GraphRevisionIntegrityError and API returns generic safe HTTP 500
    with SessionLocal.begin() as db:
        row3 = db.get(GraphRevision, (tid, 3))
        assert row3 is not None
        row3.state_hash = "0" * 64

    with SessionLocal() as db:
        with pytest.raises(GraphRevisionIntegrityError):
            reconstruct_model_at_revision(db, tid, 3, verify_hash=True)
    tampered_res = client.get(f"{P}/twins/{tid}/revisions/3")
    assert tampered_res.status_code == 500
    assert "00000000" not in tampered_res.text
    assert "SHA-256 mismatch" not in tampered_res.text


@pytest.mark.regression
def test_p07_immutability_across_layout_save_and_snapshot_and_resilient_legacy_backfill(client):
    """PUT /layout + POST /snapshots must never mutate an existing GraphRevision, and backfill skips malformed legacy snapshots."""
    proj, _, twin = create_twin(client, "P07Immutability")
    tid = twin["id"]

    assert (
        client.put(
            f"{P}/twins/{tid}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [_node("n1", "fastapi", name="Orders API", x=10.0, y=20.0)],
                "relationships": [],
            },
        ).status_code
        == 200
    )

    with SessionLocal() as db:
        before = db.get(GraphRevision, (tid, 1))
        assert before is not None
        orig_kind = before.kind
        orig_hash = before.state_hash
        orig_bytes = before.stored_bytes

    # In-place layout update (ADR-007: no revision bump) followed by named snapshot creation
    layout_res = client.put(
        f"{P}/twins/{tid}/layout",
        json={"positions": {"n1": {"x": 420.0, "y": 510.0}}},
    )
    assert layout_res.status_code == 200, layout_res.text
    assert client.post(f"{P}/twins/{tid}/snapshots", json={"name": "After layout drag"}).status_code == 201

    with SessionLocal() as db:
        after = db.get(GraphRevision, (tid, 1))
        assert after is not None
        assert after.kind == orig_kind
        assert after.state_hash == orig_hash
        assert after.stored_bytes == orig_bytes

    # Backfill resilience: malformed/negative-rev legacy snapshots are skipped without aborting valid ones
    twin_legacy_res = client.post(
        f"{P}/projects/{proj['id']}/twins", json={"name": "P07LegacyResilience"}
    )
    assert twin_legacy_res.status_code == 201, twin_legacy_res.text
    tlid = twin_legacy_res.json()["id"]
    assert (
        client.put(
            f"{P}/twins/{tlid}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [_node("db1", "postgresql", name="Legacy DB")],
                "relationships": [],
            },
        ).status_code
        == 200
    )
    with SessionLocal.begin() as db:
        db.execute(delete(GraphRevision).where(GraphRevision.twin_id == tlid))
        # Negative revision snapshot + malformed snapshot missing component `id`
        db.add(Snapshot(twin_id=tlid, name="BadNegRev", revision=-1, model={}))
        db.add(
            Snapshot(
                twin_id=tlid,
                name="BadMissingId",
                revision=0,
                model={"schema_version": "0.1", "components": [{"name": "Broken"}], "relationships": []},
            )
        )
    with SessionLocal.begin() as db:
        stats = backfill_graph_revisions(db, twin_id=tlid, verify_hash=True)
    assert stats["skipped_invalid"] == 2
    assert stats["live_revisions_backfilled"] == 1
    assert stats["verified_count"] == 1


@pytest.mark.security
def test_p07_revisions_and_historical_graph_enforce_rbac_cross_project_isolation(client, monkeypatch):
    """Verify anonymous (401) and cross-project unauthorized (403) callers are blocked from P07 revision endpoints."""
    proj_a, _, twin_a = create_twin(client, "AlphaRevTwin")
    proj_b = client.post(f"{P}/projects", json={"name": "BetaRevProj"}).json()
    assert (
        client.put(
            f"{P}/twins/{twin_a['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [_node("n1", "postgresql", name="Alpha DB")],
                "relationships": [],
            },
        ).status_code
        == 200
    )

    alice = client.post(
        f"{P}/auth/users",
        json={"username": "rev_alice", "display_name": "Alice", "password": "AlicePassword123!", "global_role": "member"},
    ).json()
    bob = client.post(
        f"{P}/auth/users",
        json={"username": "rev_bob", "display_name": "Bob", "password": "BobPassword123!", "global_role": "member"},
    ).json()
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": alice["id"], "role": "viewer"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_b['id']}/members", json={"user_id": bob["id"], "role": "architect"}).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "P07RbacMasterKey2026LocalSafe!")

    def _auth_headers(username: str, password: str) -> dict[str, str]:
        res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
        assert res.status_code == 200, res.text
        return {"Authorization": f"Bearer {res.json()['access_token']}"}

    h_alice = _auth_headers("rev_alice", "AlicePassword123!")
    h_bob = _auth_headers("rev_bob", "BobPassword123!")

    tid = twin_a["id"]
    endpoints = (
        f"{P}/twins/{tid}/revisions",
        f"{P}/twins/{tid}/revisions/1",
        f"{P}/twins/{tid}/revisions/deltas?since_revision=0",
        f"{P}/twins/{tid}/graph?revision=1",
        f"{P}/twins/{tid}/components/n1/impact?revision=1",
    )
    for url in endpoints:
        assert client.get(url).status_code == 401, f"Expected 401 anonymous on {url}"
        assert client.get(url, headers=h_bob).status_code == 403, f"Expected 403 cross-project on {url}"
        assert client.get(url, headers=h_alice).status_code == 200, f"Expected 200 member on {url}"
