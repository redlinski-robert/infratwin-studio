"""Lightweight CI Performance Regression Gate & Wave 1 Optimization Verification (INFRA-366 / 362 / 385 / 386)."""
from __future__ import annotations

import copy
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


@pytest.mark.perf_gate
def test_perf_gate_request_body_limit_413(client, monkeypatch) -> None:
    """Verify INFRATWIN_MAX_REQUEST_BODY_BYTES enforces HTTP 413 Payload Too Large."""
    monkeypatch.setenv("INFRATWIN_MAX_REQUEST_BODY_BYTES", "2048")

    # Small valid request succeeds
    ok_resp = client.post("/api/v1/projects", json={"name": "SmallBodyProj", "description": "ok"})
    assert ok_resp.status_code == 201

    # Oversized payload rejected cleanly with 413
    oversized = {"name": "BigBodyProj", "description": "x" * 3000}
    big_resp = client.post("/api/v1/projects", json=oversized)
    assert big_resp.status_code == 413
    assert "maximum allowed size" in big_resp.json()["detail"].lower()


@pytest.mark.perf_gate
def test_perf_gate_neo4j_incremental_cypher_and_decoupled_worker(client, monkeypatch) -> None:
    """Verify incremental Neo4j Cypher projection (no blind DETACH DELETE) and decoupled graph_worker PG tx."""
    executed_queries: list[str] = []

    class _FakeResult:
        def consume(self) -> None:
            return None

    class _FakeTx:
        def run(self, query: str, **_params: Any) -> _FakeResult:
            executed_queries.append(query)
            return _FakeResult()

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
    neo4j_graph.project(_FakeDriver(), "twin-inc-1", model, project_id="proj-1", revision=3)
    assert any("MERGE (n:Component {twin_id: $twin, component_id: row.id})" in q for q in executed_queries)
    assert any("WHERE NOT n.component_id IN $active_ids" in q for q in executed_queries)
    assert not any(q.strip() == "MATCH (n:Component {twin_id: $twin}) DETACH DELETE n" for q in executed_queries)

    # Verify decoupled graph_worker does not hold PG row locks across Neo4j writes and caches ComponentType metadata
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

    def _project_hook(drv, tid, mod, **kwargs) -> None:
        nonlocal concurrent_db_ok
        # Opening an independent PG transaction during Neo4j projection must succeed without blocking
        with SessionLocal() as other_db:
            t_row = other_db.scalar(select(Twin).where(Twin.id == tid))
            concurrent_db_ok = t_row is not None and t_row.revision == kwargs.get("revision")

    monkeypatch.setattr(graph_worker, "project", _project_hook)
    monkeypatch.setattr(graph_worker, "project_security", lambda *_a, **_kw: None)

    assert graph_worker.process_one(_FakeDriver()) is True
    assert concurrent_db_ok is True
    assert graph_worker._TYPE_META_CACHE is not None
    with SessionLocal() as db:
        t_after = db.get(Twin, twin["id"])
        assert t_after is not None and t_after.graph_revision == 1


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

