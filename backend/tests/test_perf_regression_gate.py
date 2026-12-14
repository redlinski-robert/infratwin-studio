"""Lightweight CI Performance Regression Gate & Wave 1 Optimization Verification (INFRA-366 / 362 / 385 / 386)."""
from __future__ import annotations

import copy
import json
import time
from typing import Any

import pytest
from sqlalchemy import event, select

from app.domain.failure_sim import simulate_failure
from app.domain.repository import read_model, write_model
from app.domain.schemas import Edge, FailureSimulationRequest, Model, Node, Position
from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConfidentialityState,
    ExecutionState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.sim_engine import (
    CompareCondition,
    ComponentSnapshot,
    DependencyGroupSpec,
    DependencyOperator,
    FailoverContract,
    FailureDomainKind,
    FailureDomainSpec,
    FieldRefExpr,
    LiteralScalarExpr,
    PropagationEngine,
    RelationshipSnapshot,
    RuleApplicability,
    SetDimensionEffect,
    SimulationWorldState,
    TerminationStatus,
    TransitionRule,
)
from app.domain.threat_engine import assign_component_codes
from app.domain.validation import validate_model
from app.domain.vulnerabilities import detect_misconfigurations_with_unknowns
from app.persistence import neo4j_graph
from app.persistence.db import SessionLocal, engine
from app.persistence.models import Environment, Project, Twin
from app.workers import graph_worker


def _make_world(n_nodes: int) -> tuple[
    SimulationWorldState,
    list[DependencyGroupSpec],
    list[FailoverContract],
    list[FailureDomainSpec],
]:
    comps: list[ComponentSnapshot] = []
    rels: list[RelationshipSnapshot] = []
    n_hosts = max(4, n_nodes // 20)
    for h in range(n_hosts):
        uid = f"host-{h:04d}"
        comps.append(
            ComponentSnapshot(
                state=ComponentState(
                    component_uid=uid,
                    type_key="server",
                    availability=AvailabilityState.OPERATIONAL,
                    execution=ExecutionState.RUNNING,
                    security=SecurityState.TRUSTED,
                    confidentiality=ConfidentialityState.INTACT,
                ),
                category="Compute",
                properties={"failure_domain": f"rack-{h % 4}"},
            )
        )
    comps.append(
        ComponentSnapshot(
            state=ComponentState(
                component_uid="ctrl-0000",
                type_key="firewall",
                availability=AvailabilityState.OPERATIONAL,
                execution=ExecutionState.RUNNING,
                security=SecurityState.TRUSTED,
                confidentiality=ConfidentialityState.INTACT,
            ),
            category="Security",
            properties={"mode": "enforce"},
        )
    )
    n_svcs = n_nodes - n_hosts - 1
    for s in range(n_svcs):
        uid = f"svc-{s:04d}"
        comps.append(
            ComponentSnapshot(
                state=ComponentState(
                    component_uid=uid,
                    type_key="api_service",
                    availability=AvailabilityState.OPERATIONAL,
                    execution=ExecutionState.RUNNING,
                    security=SecurityState.TRUSTED,
                    confidentiality=ConfidentialityState.INTACT,
                    capabilities=CapabilitySet(statuses={"request_handling": CapabilityStatus.AVAILABLE}),
                ),
                category="Application",
                properties={"tier": s % 4},
            )
        )
        rels.append(
            RelationshipSnapshot(
                relationship_id=f"rh-{s:04d}",
                source_uid=uid,
                target_uid=f"host-{s % n_hosts:04d}",
                type_key="HOSTED_ON",
            )
        )
        if s >= 1:
            rels.append(
                RelationshipSnapshot(
                    relationship_id=f"rr-{s:04d}",
                    source_uid=uid,
                    target_uid=f"svc-{s - 1:04d}",
                    type_key="REQUIRES",
                )
            )
        if s % 3 == 0:
            rels.append(
                RelationshipSnapshot(
                    relationship_id=f"rp-{s:04d}",
                    source_uid=uid,
                    target_uid="ctrl-0000",
                    type_key="PROTECTED_BY",
                    properties={"status": "implemented", "mode": "enforce", "effectiveness": 0.9},
                )
            )

    groups = [
        DependencyGroupSpec(
            group_id=f"grp-{g:03d}",
            consumer_uid=f"svc-{g + 2:04d}",
            member_uids=(f"svc-{g:04d}", f"svc-{g + 1:04d}"),
            operator=DependencyOperator.OR,
        )
        for g in range(0, min(n_svcs - 3, 24), 3)
    ]
    failovers = [
        FailoverContract(
            primary_uid=f"svc-{f:04d}",
            standby_uid=f"svc-{f + 1:04d}",
            failover_mechanism_works=True,
            failover_mode="automatic",
        )
        for f in range(0, min(n_svcs - 2, 16), 2)
    ]
    domains = [
        FailureDomainSpec(
            domain_id="fd.custom.rack_0",
            name="Rack 0",
            kind=FailureDomainKind.RACK,
            member_component_uids=tuple(f"host-{h:04d}" for h in range(n_hosts) if h % 4 == 0),
        )
    ]
    world = SimulationWorldState.from_components(comps, relationships=rels)
    return world, groups, failovers, domains


@pytest.mark.perf_gate
def test_perf_gate_propagation_scaling_and_world_index_sharing() -> None:
    """Verify PreparedWorldIndex sharing, equality transparency, and sub-quadratic propagation scaling."""
    w_small, g_small, f_small, d_small = _make_world(100)
    snap_before = copy.deepcopy(w_small)
    idx_before = w_small.get_index()
    assert w_small == snap_before  # Private index cache must remain transparent to value equality

    prop = PropagationEngine(max_steps=200, max_events=20_000)

    def _min_run_s(world, groups, failovers, domains, runs: int = 3):
        best = float("inf")
        last_res = None
        for _ in range(runs):
            t_start = time.perf_counter()
            last_res = prop.propagate(
                world,
                initial_trigger_uids=["host-0000"],
                event_class=EventClass.AVAILABILITY_LOSS,
                dependency_groups=groups,
                failover_contracts=failovers,
                explicit_domains=domains,
            )
            best = min(best, time.perf_counter() - t_start)
        return max(best, 1e-4), last_res

    dt_small, res_small = _min_run_s(w_small, g_small, f_small, d_small)
    assert res_small is not None and res_small.termination_status == TerminationStatus.FIXED_POINT
    # Static topology index must be shared across CoW state transitions without rebuilding
    assert res_small.final_world._cached_index is idx_before

    w_large, g_large, f_large, d_large = _make_world(400)
    w_large.get_index()  # Symmetric with w_small.get_index() above
    dt_large, res_large = _min_run_s(w_large, g_large, f_large, d_large)
    assert res_large is not None and res_large.termination_status == TerminationStatus.FIXED_POINT
    # 4x node scale must remain well below quadratic (16x) even under noisy CI load
    assert dt_large / dt_small < 12.0, f"Scaling ratio {dt_large / dt_small:.2f}x exceeded sub-quadratic budget"
    assert dt_large < 2.0, f"400-node propagation took {dt_large:.3f}s (budget < 2.0s)"


@pytest.mark.perf_gate
def test_perf_gate_oscillation_xor_exact_detection() -> None:
    """Verify incremental XOR oscillation detector catches A -> B -> A cycles accurately."""
    world = SimulationWorldState.from_components(
        [
            ComponentSnapshot(
                state=ComponentState(
                    component_uid="n1",
                    type_key="api_service",
                    availability=AvailabilityState.OPERATIONAL,
                    execution=ExecutionState.RUNNING,
                ),
            )
        ]
    )
    rule_down = TransitionRule(
        rule_id="osc.down",
        version="1.0.0",
        trigger_event_types=("osc.tick",),
        applicability=RuleApplicability(component_uids=("n1",)),
        preconditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.state.availability"),
            right=LiteralScalarExpr(value="operational"),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
    )
    rule_up = TransitionRule(
        rule_id="osc.up",
        version="1.0.0",
        trigger_event_types=("osc.tick",),
        applicability=RuleApplicability(component_uids=("n1",)),
        preconditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.state.availability"),
            right=LiteralScalarExpr(value="degraded"),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="operational"),),
    )
    res = PropagationEngine(max_steps=20).propagate(
        world,
        initial_trigger_uids=["n1"],
        event_class=EventClass.AVAILABILITY_LOSS,
        transition_rules=[rule_down, rule_up],
        rule_trigger_event_type="osc.tick",
    )
    assert res.termination_status == TerminationStatus.OSCILLATION_DETECTED
    assert res.oscillation_cycle_start_step == 0
    assert res.oscillation_cycle_end_step == 2
    assert res.oscillation_involved_components == ("n1",)


@pytest.mark.perf_gate
def test_perf_gate_failure_sim_descending_chain_and_failover_requeue(client) -> None:
    """Verify O((V+E) log V) worklist handles reversed-ID chains and delayed failover peer failure."""
    # 1. Reversed chain: c-0000 depends on c-0001 ... depends on c-0079 (failing c-0079 cascades all 80)
    comps: list[Node] = []
    rels: list[Edge] = []
    n = 80
    for i in range(n):
        comps.append(
            Node(
                id=f"c-{i:04d}",
                name=f"Node-{i:04d}",
                type_key="fastapi",
                type_version=1,
                properties={"cpu_cores": 2, "memory_gb": 4},
                layout=Position(x=float(i * 10), y=0.0),
            )
        )
        if i < n - 1:
            rels.append(
                Edge(
                    id=f"e-{i:04d}",
                    source=f"c-{i:04d}",
                    target=f"c-{i + 1:04d}",
                    type_key="REQUIRES",
                    properties={},
                )
            )

    # 2. Delayed failover invalidation:
    #    app_dep -> REQUIRES -> primary; primary -> FAILOVER_TO -> standby; standby -> REQUIRES -> c-0000
    #    When c-0079 and primary both fail directly, standby starts healthy (so app_dep initially gets
    #    protected_failover), then c-0000 fails down the chain -> standby fails -> primary loses failover ->
    #    app_dep MUST be re-evaluated and upgraded to failed_cascade!
    for cid, cname in (("z_primary", "Primary"), ("z_standby", "Standby"), ("z_app_dep", "AppDep")):
        comps.append(
            Node(
                id=cid,
                name=cname,
                type_key="fastapi",
                type_version=1,
                properties={"cpu_cores": 2, "memory_gb": 4},
                layout=Position(x=0.0, y=100.0),
            )
        )
    rels.extend(
        [
            Edge(id="e-app-prim", source="z_app_dep", target="z_primary", type_key="REQUIRES", properties={}),
            Edge(id="e-prim-stby", source="z_primary", target="z_standby", type_key="FAILOVER_TO", properties={}),
            Edge(id="e-stby-chain", source="z_standby", target="c-0000", type_key="REQUIRES", properties={}),
        ]
    )

    with SessionLocal() as db:
        t0 = time.perf_counter()
        res = simulate_failure(
            db,
            FailureSimulationRequest(
                model=Model(components=comps, relationships=rels),
                failed_component_ids=["c-0079", "z_primary"],
                failure_mode="crash_outage",
            ),
        )
        elapsed = time.perf_counter() - t0

    status_by_id = {c["component_id"]: c["status"] for c in res["affected_components"]}
    assert status_by_id["c-0000"] == "failed_cascade"
    assert status_by_id["z_standby"] == "failed_cascade"
    assert status_by_id["z_app_dep"] == "failed_cascade"
    assert set(res["graph_overlay"]["failed_cascade_ids"]) >= {"c-0000", "z_standby", "z_app_dep"}
    assert elapsed < 1.5


@pytest.mark.perf_gate
def test_perf_gate_sql_query_budgets_and_incremental_write_edge_cases(client) -> None:
    """Enforce O(1) SQL query budgets on codes/misconfigs and verify safe incremental write_model()."""
    n_comps = 80
    comps = [
        Node(
            id=f"c-{i:03d}",
            name=f"Svc-{i:03d}",
            type_key="fastapi",
            type_version=1,
            properties={
                "cpu_cores": 2,
                "memory_gb": 4,
                "active_misconfigs": ["RMQ_GUEST_DEFAULT"] if i % 2 == 0 else [],
            },
            layout=Position(x=float(i * 10), y=0.0),
        )
        for i in range(n_comps)
    ]
    rels = [
        Edge(id=f"r-{i:03d}", source=f"c-{i:03d}", target=f"c-{i - 1:03d}", type_key="REQUIRES", properties={})
        for i in range(1, n_comps)
    ]
    base_model = Model(components=comps, relationships=rels)
    edited_model = Model(
        components=[
            c.model_copy(update={"properties": {**c.properties, "cpu_cores": 8}}) if i == 0 else c
            for i, c in enumerate(comps)
        ],
        relationships=list(rels),
    )

    sql_log: list[str] = []

    def _capture(_conn, _cursor, statement: str, *_args: Any) -> None:
        sql_log.append(statement.strip())

    with SessionLocal() as db:
        proj = Project(name="PerfGateSQLProj", description="")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="PERF")
        db.add(env)
        db.flush()
        twin = Twin(project_id=proj.id, environment_id=env.id, name="PerfGateTwin")
        db.add(twin)
        db.commit()

        types = validate_model(db, base_model)
        write_model(db, twin, base_model)
        db.commit()

        event.listen(engine, "before_cursor_execute", _capture)
        try:
            # 1. Incremental 1-node edit: ZERO DELETEs and low O(1) statement count
            sql_log.clear()
            write_model(db, twin, edited_model)
            db.flush()
            edit_sql = list(sql_log)
            assert not any(s.upper().startswith("DELETE") for s in edit_sql), (
                f"1-node edit should not emit DELETE statements: {edit_sql}"
            )
            assert len(edit_sql) <= 25, f"Incremental 1-node edit emitted too many SQL statements ({len(edit_sql)})"

            # 2. assign_component_codes(..., persist=True) on 80 new components: O(1) queries (batch insert)
            sql_log.clear()
            codes = assign_component_codes(db, twin.id, edited_model, types, persist=True)
            assert len(codes) == n_comps
            assert len(sql_log) <= 5, f"assign_component_codes(persist=True) emitted N+1 queries: {len(sql_log)}"

            # 3. detect_misconfigurations_with_unknowns on 40 components with active_misconfigs: 1 batch SELECT
            sql_log.clear()
            found, _unk = detect_misconfigurations_with_unknowns(edited_model, types, db=db)
            assert any(f["code"] == "RMQ_GUEST_DEFAULT" for f in found)
            assert len(sql_log) <= 3, f"detect_misconfigurations emitted N+1 queries: {len(sql_log)}"
        finally:
            event.remove(engine, "before_cursor_execute", _capture)

        # 4. Incremental diff edge cases: name swap + delete parent while reparenting child + edge re-wire
        swap_model = Model(
            components=[
                Node(id="p1", name="Alpha", type_key="physical_server", type_version=1, properties={}, layout=Position(x=0, y=0)),
                Node(id="p2", name="Beta", type_key="physical_server", type_version=1, properties={}, layout=Position(x=100, y=0)),
                Node(id="ch1", name="Child", type_key="fastapi", type_version=1, parent_id="p1", properties={}, layout=Position(x=0, y=50)),
            ],
            relationships=[
                Edge(id="e1", source="ch1", target="p1", type_key="HOSTED_ON", properties={}),
            ],
        )
        write_model(db, twin, swap_model)
        db.commit()

        # Swap Alpha <-> Beta names, delete p1 while moving ch1 to root, and re-wire e1 -> p2
        mutated_model = Model(
            components=[
                Node(id="p2", name="Alpha", type_key="physical_server", type_version=1, properties={}, layout=Position(x=100, y=0)),
                Node(id="p3", name="Beta", type_key="physical_server", type_version=1, properties={}, layout=Position(x=200, y=0)),
                Node(id="ch1", name="Child", type_key="fastapi", type_version=1, parent_id=None, properties={}, layout=Position(x=0, y=50)),
            ],
            relationships=[
                Edge(id="e1", source="ch1", target="p2", type_key="HOSTED_ON", properties={}),
            ],
        )
        write_model(db, twin, mutated_model)
        db.commit()

        loaded = read_model(db, twin.id)
        by_id = {c.id: c for c in loaded.components}
        assert set(by_id.keys()) == {"p2", "p3", "ch1"}
        assert by_id["p2"].name == "Alpha"
        assert by_id["ch1"].parent_id is None
        assert len(loaded.relationships) == 1
        assert loaded.relationships[0].target == "p2"

        # 5. REV-01 regressions: true chain rename, pure A<->B swap without delete, and parent-child inversion
        chain_base = Model(
            components=[
                Node(id="c1", name="Alpha", type_key="physical_server", type_version=1, properties={}, layout=Position(x=0, y=0)),
                Node(id="c2", name="Beta", type_key="physical_server", type_version=1, properties={}, layout=Position(x=100, y=0)),
            ],
            relationships=[],
        )
        write_model(db, twin, chain_base)
        db.commit()

        # 5a. Chain rename: c1 -> Beta, c2 -> Gamma
        chain_next = Model(
            components=[
                Node(id="c1", name="Beta", type_key="physical_server", type_version=1, properties={}, layout=Position(x=0, y=0)),
                Node(id="c2", name="Gamma", type_key="physical_server", type_version=1, properties={}, layout=Position(x=100, y=0)),
            ],
            relationships=[],
        )
        write_model(db, twin, chain_next)
        db.commit()
        by_id_chain = {c.id: c for c in read_model(db, twin.id).components}
        assert by_id_chain["c1"].name == "Beta" and by_id_chain["c2"].name == "Gamma"

        # 5b. Pure swap without deleting either node: c1 <-> c2
        pure_swap = Model(
            components=[
                Node(id="c1", name="Gamma", type_key="physical_server", type_version=1, properties={}, layout=Position(x=0, y=0)),
                Node(id="c2", name="Beta", type_key="physical_server", type_version=1, properties={}, layout=Position(x=100, y=0)),
            ],
            relationships=[],
        )
        write_model(db, twin, pure_swap)
        db.commit()
        by_id_swap = {c.id: c for c in read_model(db, twin.id).components}
        assert by_id_swap["c1"].name == "Gamma" and by_id_swap["c2"].name == "Beta"

        # 5c. Parent-child inversion with identical name "X"
        inv_base = Model(
            components=[
                Node(id="z_node", name="X", type_key="physical_server", type_version=1, properties={}, layout=Position(x=0, y=0)),
                Node(id="a_node", name="X", type_key="physical_server", type_version=1, parent_id="z_node", properties={}, layout=Position(x=10, y=10)),
            ],
            relationships=[],
        )
        write_model(db, twin, inv_base)
        db.commit()
        inv_flipped = Model(
            components=[
                Node(id="a_node", name="X", type_key="physical_server", type_version=1, parent_id=None, properties={}, layout=Position(x=0, y=0)),
                Node(id="z_node", name="X", type_key="physical_server", type_version=1, parent_id="a_node", properties={}, layout=Position(x=10, y=10)),
            ],
            relationships=[],
        )
        write_model(db, twin, inv_flipped)
        db.commit()
        by_id_inv = {c.id: c for c in read_model(db, twin.id).components}
        assert by_id_inv["a_node"].parent_id is None and by_id_inv["a_node"].name == "X"
        assert by_id_inv["z_node"].parent_id == "a_node" and by_id_inv["z_node"].name == "X"

        # 6. NEW-10: type-strict property diff (int 1 vs bool True) & validator cache tag invalidation
        from app.domain.validation import get_cached_schema_validator, json_values_strictly_equal
        from app.persistence.models import Component

        assert json_values_strictly_equal({"x": 1}, {"x": True}) is False
        assert json_values_strictly_equal({"x": [0]}, {"x": [False]}) is False
        assert json_values_strictly_equal({"x": 1, "y": [True]}, {"x": 1, "y": [True]}) is True

        bool_int_m1 = Model(
            components=[
                Node(
                    id="bt1",
                    name="BoolIntNode",
                    type_key="physical_server",
                    type_version=1,
                    properties={"cpu_cores": 1},
                    layout=Position(x=0, y=0),
                )
            ],
            relationships=[],
        )
        write_model(db, twin, bool_int_m1)
        db.commit()
        # Simulate pre-existing bool value in JSON properties where Python dict.__eq__ would treat {True} == {1}
        comp_row = db.get(Component, (twin.id, "bt1"))
        assert comp_row is not None
        comp_row.properties = {"cpu_cores": True}
        db.commit()

        write_model(db, twin, bool_int_m1)
        db.commit()
        reloaded_bt = read_model(db, twin.id).components[0]
        assert type(reloaded_bt.properties["cpu_cores"]) is int and reloaded_bt.properties["cpu_cores"] == 1

        v_int = get_cached_schema_validator(
            {"type": "object", "properties": {"x": {"const": 1}}},
            cache_tag=("comp", "_bool_int_test", 1),
        )
        v_bool = get_cached_schema_validator(
            {"type": "object", "properties": {"x": {"const": True}}},
            cache_tag=("comp", "_bool_int_test", 1),
        )
        assert v_int is not v_bool


@pytest.mark.perf_gate
def test_perf_gate_request_body_limit_413(client, monkeypatch) -> None:
    """Verify INFRATWIN_MAX_REQUEST_BODY_BYTES enforces HTTP 413 for JSON and chunked non-JSON Content-Types (REV-10)."""
    monkeypatch.setenv("INFRATWIN_MAX_REQUEST_BODY_BYTES", "2048")

    # Small valid request succeeds
    ok_resp = client.post("/api/v1/projects", json={"name": "SmallBodyProj", "description": "ok"})
    assert ok_resp.status_code == 201

    # Oversized JSON payload rejected cleanly with 413
    oversized = {"name": "BigBodyProj", "description": "x" * 3000}
    big_resp = client.post("/api/v1/projects", json=oversized)
    assert big_resp.status_code == 413
    assert "maximum allowed size" in big_resp.json()["detail"].lower()

    # Chunked streaming requests (no Content-Length) across JSON, octet-stream, multipart, and yaml -> all 413 (REV-10)
    def _chunk_gen(payload: bytes):
        for start in range(0, len(payload), 512):
            yield payload[start : start + 512]

    for ctype, raw_payload in (
        ("application/json", json.dumps({"name": "ChunkJson", "description": "j" * 3000}).encode("utf-8")),
        ("application/octet-stream", b"\x01\x02" * 1600),
        ("multipart/form-data; boundary=----itb", b"------itb\r\n" + b"M" * 3000 + b"\r\n------itb--"),
        ("application/x-yaml", b"name: BigYaml\ndescription: " + b"y" * 3000),
    ):
        resp = client.post(
            "/api/v1/projects",
            content=_chunk_gen(raw_payload),
            headers={"Content-Type": ctype},
        )
        assert resp.status_code == 413, f"Chunked {ctype} bypassed 413 guard (got {resp.status_code})"
        assert "maximum allowed size" in resp.json()["detail"].lower()
        assert resp.headers.get("x-content-type-options") == "nosniff"

    # NEW-08: Valid small chunked JSON POST still succeeds with 201
    small_chunked = client.post(
        "/api/v1/projects",
        content=_chunk_gen(json.dumps({"name": "SmallChunkedProj", "description": "ok"}).encode("utf-8")),
        headers={"Content-Type": "application/json"},
    )
    assert small_chunked.status_code == 201, small_chunked.text
    proj_id = small_chunked.json()["id"]

    # NEW-08: Oversized chunked body on GET, DELETE, and bodyless POST routes (/replay) MUST also return 413 + sec headers
    for method, url, ctype in (
        ("GET", "/api/v1/projects", "application/octet-stream"),
        ("GET", "/api/v1/projects", "application/json"),
        ("DELETE", f"/api/v1/projects/{proj_id}", "application/octet-stream"),
        ("POST", f"/api/v1/projects/{proj_id}/simulations/executions/nonexistent/replay", "application/octet-stream"),
    ):
        resp_edge = client.request(
            method,
            url,
            content=_chunk_gen(b"Z" * 3000),
            headers={"Content-Type": ctype},
        )
        assert resp_edge.status_code == 413, f"Chunked {method} {url} ({ctype}) returned {resp_edge.status_code}"
        assert resp_edge.headers.get("x-content-type-options") == "nosniff"

    # P1 regression: client http.disconnect mid-chunked-stream MUST abort without dispatching a truncated body
    import asyncio
    from app.main import RequestBodySizeLimitMiddleware

    downstream_called = False
    sent_messages: list[dict[str, Any]] = []

    async def _fake_app(_scope, _receive, _send) -> None:
        nonlocal downstream_called
        downstream_called = True

    mw = RequestBodySizeLimitMiddleware(_fake_app)
    incoming = iter(
        [
            {"type": "http.request", "body": b'{"partial":', "more_body": True},
            {"type": "http.disconnect"},
        ]
    )

    async def _recv() -> dict[str, Any]:
        return next(incoming)

    async def _send(msg: dict[str, Any]) -> None:
        sent_messages.append(msg)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/projects",
        "headers": [(b"transfer-encoding", b"chunked"), (b"content-type", b"application/json")],
    }
    asyncio.run(mw(scope, _recv, _send))
    assert downstream_called is False, "Middleware dispatched truncated request after http.disconnect"
    assert sent_messages == []


@pytest.mark.perf_gate
def test_perf_gate_neo4j_incremental_cypher_and_decoupled_worker(client, monkeypatch) -> None:
    """Verify incremental Neo4j Cypher projection, revision monotonicity guard (REV-04), and live _TYPE_META_CACHE (REV-14)."""
    executed_queries: list[str] = []
    fake_prev_rev: dict[str, int | None] = {"value": None}

    class _FakeResult:
        def __init__(self, prev_rev: int | None = None) -> None:
            self._prev_rev = prev_rev

        def consume(self) -> None:
            return None

        def single(self):
            return {"prev_rev": self._prev_rev}

    class _FakeTx:
        def run(self, query: str, **_params: Any) -> _FakeResult:
            executed_queries.append(query)
            return _FakeResult(fake_prev_rev["value"])

    class _FakeSession:
        def __enter__(self) -> "_FakeSession":
            return self

        def __exit__(self, *_exc: Any) -> None:
            return None

        def execute_write(self, fn) -> Any:
            return fn(_FakeTx())

    class _FakeDriver:
        def session(self) -> _FakeSession:
            return _FakeSession()

    model = Model(
        components=[
            Node(id="n1", name="Web", type_key="fastapi", type_version=1, properties={}, layout=Position(x=0, y=0)),
            Node(id="n2", name="DB", type_key="postgresql", type_version=1, properties={}, layout=Position(x=10, y=0)),
        ],
        relationships=[
            Edge(id="r1", source="n1", target="n2", type_key="REQUIRES", properties={}),
        ],
    )
    applied_ok = neo4j_graph.project(_FakeDriver(), "twin-inc-1", model, project_id="proj-1", revision=6)
    assert applied_ok is True
    assert any("MERGE (n:Component {twin_id: $twin, component_id: row.id})" in q for q in executed_queries)
    assert any("WHERE NOT n.component_id IN $active_ids" in q for q in executed_queries)
    assert not any(q.strip() == "MATCH (n:Component {twin_id: $twin}) DETACH DELETE n" for q in executed_queries)

    # REV-04: Out-of-order stale revision (rev 5 after rev 6) MUST be skipped without overwriting components
    executed_queries.clear()
    fake_prev_rev["value"] = 6
    applied_stale = neo4j_graph.project(_FakeDriver(), "twin-inc-1", model, project_id="proj-1", revision=5)
    assert applied_stale is False
    assert not any("MERGE (n:Component" in q for q in executed_queries)

    # NEW-04: project_security() MUST acquire write-lock (MERGE + SET p._lock) on TwinProjection & reject stale revisions
    executed_queries.clear()
    sec_stale = neo4j_graph.project_security(_FakeDriver(), "twin-inc-1", [], [], [], revision=5)
    assert sec_stale is False
    assert any("MERGE (p:TwinProjection {twin_id: $twin}) SET p._lock = $sync_marker" in q for q in executed_queries)
    assert any("REMOVE p._lock" in q for q in executed_queries)
    assert not any("TrustBoundary" in q for q in executed_queries)

    executed_queries.clear()
    fake_prev_rev["value"] = 6
    sec_ok = neo4j_graph.project_security(_FakeDriver(), "twin-inc-1", [], [], [], revision=6)
    assert sec_ok is True
    assert any("MERGE (p:TwinProjection {twin_id: $twin}) SET p._lock = $sync_marker" in q for q in executed_queries)
    assert any("REMOVE p._lock" in q for q in executed_queries)

    # Deletion cleanup path (revision=None, empty security lists) uses MATCH (no orphan TwinProjection MERGE)
    executed_queries.clear()
    sec_del = neo4j_graph.project_security(_FakeDriver(), "twin-inc-1", [], [], [], revision=None)
    assert sec_del is True
    assert not any("MERGE (p:TwinProjection" in q for q in executed_queries)
    assert any("MATCH (p:TwinProjection {twin_id: $twin}) SET p._lock = $sync_marker" in q for q in executed_queries)
    fake_prev_rev["value"] = None

    # Verify decoupled graph_worker does not hold PG row locks across Neo4j writes and invalidates _TYPE_META_CACHE on edits
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    proj = client.post("/api/v1/projects", json={"name": "WorkerDecoupledProj"}).json()
    env = client.post(f"/api/v1/projects/{proj['id']}/environments", json={"name": "DEV"}).json()
    twin = client.post(f"/api/v1/environments/{env['id']}/twins", json={"name": "WorkerTwin"}).json()
    assert (
        client.put(
            f"/api/v1/twins/{twin['id']}/model",
            json={
                "schema_version": "0.1",
                "components": [{"id": "c1", "name": "API", "type_key": "fastapi", "properties": {}}],
                "relationships": [],
                "expected_revision": 0,
            },
        ).status_code
        == 200
    )

    graph_worker.clear_type_meta_cache()
    concurrent_db_ok = False

    def _project_hook(drv, tid, mod, **kwargs) -> bool:
        nonlocal concurrent_db_ok
        # Opening an independent PG transaction during Neo4j projection must succeed without blocking
        with SessionLocal() as other_db:
            t_row = other_db.scalar(select(Twin).where(Twin.id == tid))
            concurrent_db_ok = t_row is not None and t_row.revision == kwargs.get("revision")
        return True

    monkeypatch.setattr(graph_worker, "project", _project_hook)
    monkeypatch.setattr(graph_worker, "project_security", lambda *_a, **_kw: True)

    assert graph_worker.process_one(_FakeDriver()) is True
    assert concurrent_db_ok is True
    assert graph_worker._TYPE_META_CACHE is not None
    with SessionLocal() as db:
        t_after = db.get(Twin, twin["id"])
        assert t_after is not None and t_after.graph_revision == 1

        # REV-14: In-place edit of ComponentType.presentation_scope must invalidate _TYPE_META_CACHE immediately
        from app.persistence.models import ComponentType

        ct = db.get(ComponentType, ("fastapi", 1))
        assert ct is not None
        orig_scope = ct.presentation_scope
        try:
            ct.presentation_scope = "logical_only"
            db.commit()
            refreshed_meta = graph_worker._get_type_meta(db)
            assert refreshed_meta[("fastapi", 1)]["presentation_scope"] == "logical_only"
        finally:
            ct.presentation_scope = orig_scope
            db.commit()
            graph_worker.clear_type_meta_cache()

    # NEW-10: Failed pg_advisory_unlock MUST invalidate pg_lock_conn so session lock never leaks into pool
    invalidated = {"called": False, "closed": False}

    class _FakePgLockConn:
        def execution_options(self, **_kw):
            return self

        def execute(self, stmt, _params=None):
            if "pg_advisory_unlock" in str(stmt):
                raise RuntimeError("simulated unlock drop")

            class _Res:
                def scalar(self):
                    return True

            return _Res()

        def invalidate(self) -> None:
            invalidated["called"] = True

        def close(self) -> None:
            invalidated["closed"] = True

    class _FakePgBind:
        class dialect:
            name = "postgresql"

        def connect(self):
            return _FakePgLockConn()

    class _FakeSessionCtx:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def get_bind(self):
            return _FakePgBind()

        def scalars(self, _stmt):
            return [twin["id"]]

        def connection(self, **_kw):
            return None

        def scalar(self, _stmt):
            return None

    monkeypatch.setattr(graph_worker, "SessionLocal", lambda: _FakeSessionCtx())
    assert graph_worker.process_one(_FakeDriver()) is False
    assert invalidated["called"] is True and invalidated["closed"] is True


@pytest.mark.perf_gate
def test_perf_gate_wave2_rule_ir_validator_and_state_updates() -> None:
    """Wave 2 gate: verify cached Draft202012Validator, fast ComponentState.with_updates(), and PreparedRuleSet IR."""
    from decimal import Decimal
    from app.domain.sim_engine import (
        SimulationEngine,
        SimulationEvent,
        SimulationMode,
        prepare_rule_set,
    )
    from app.domain.validation import get_cached_schema_validator

    # 1. Cached Draft202012Validator must reuse identical instance across calls
    sample_schema = {
        "type": "object",
        "properties": {"name": {"type": "string"}, "ports": {"type": "integer"}},
        "additionalProperties": False,
    }
    v1 = get_cached_schema_validator(sample_schema)
    v2 = get_cached_schema_validator(dict(sample_schema))
    assert v1 is v2

    # 2. 2,000 ComponentState.with_updates() calls stay well under 250ms budget
    base_state = ComponentState(
        component_uid="c-perf-1",
        type_key="api_service",
        availability=AvailabilityState.OPERATIONAL,
        execution=ExecutionState.RUNNING,
        security=SecurityState.TRUSTED,
        confidentiality=ConfidentialityState.INTACT,
    )
    t0 = time.perf_counter()
    st = base_state
    for i in range(2000):
        st = st.with_updates(
            dimensions={
                StateDimension.AVAILABILITY: (
                    AvailabilityState.DEGRADED if i % 2 == 0 else AvailabilityState.OPERATIONAL
                )
            }
        )
    dt_state = time.perf_counter() - t0
    assert dt_state < 0.25, f"2000 ComponentState.with_updates took {dt_state:.3f}s (budget < 0.25s)"

    # 3. PreparedRuleSet compiles once and evaluates 200 events x 20 rules quickly
    world, _, _, _ = _make_world(40)
    rules = [
        TransitionRule(
            rule_id=f"gate.r{i:02d}",
            version="1.0.0",
            trigger_event_types=(f"evt.{i % 4}",),
            applicability=RuleApplicability(type_keys=("api_service",)),
            preconditions=CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.properties.tier"),
                right=LiteralScalarExpr(value=i % 4),
            ),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
            ),
        )
        for i in range(20)
    ]
    prepared = prepare_rule_set(rules)
    events = [
        SimulationEvent(
            event_type=f"evt.{i % 4}",
            target_component_uid=f"svc-{i % 30:04d}",
            occurred_at_ms=Decimal(i),
        )
        for i in range(200)
    ]
    t1 = time.perf_counter()
    run_res = SimulationEngine(max_events=2000).run(
        world,
        mode=SimulationMode.DISCRETE_TIME,
        initial_events=events,
        rules=prepared,
    )
    dt_rules = time.perf_counter() - t1
    assert run_res.processed_event_count == 200
    assert dt_rules < 0.50, f"200-event compiled IR run took {dt_rules:.3f}s (budget < 0.50s)"

