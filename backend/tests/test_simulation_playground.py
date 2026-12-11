"""Comprehensive unit, integration, conservation, API, and scaling tests for Simulation Playground."""
from __future__ import annotations

import copy
import math
import tracemalloc
import pytest
from fastapi.testclient import TestClient

from app.domain.schemas import Edge, Model, Node, Position
from app.domain.settings import SETTINGS_REGISTRY, _validate_value
from app.domain.sim_engine.ast_dsl import AstEvaluationError, AstValidationError
from app.domain.sim_engine.compute_contracts import DataPresenceState
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.playground import (
    ActorProfile,
    ActorRoleKind,
    BrushFalloffKind,
    InteractionMechanism,
    ModifierScope,
    ModifierStackItem,
    ModifierType,
    NoiseGeneratorSpec,
    NoiseKind,
    NoiseMode,
    OperatorEdge,
    OperatorEvalContext,
    OperatorGraph,
    OperatorNode,
    PlaygroundSimulationRequest,
    RetryPolicySpec,
    RetryStormParams,
    RetryStrategyKind,
    SculptBrushParams,
    SculptOperationRequest,
    SculptSelectionMode,
    SculptToolKind,
    SimulationGranularity,
    TimeWindowSpec,
    build_retry_storm_model,
    compile_modifier_stack,
    evaluate_operator_graph,
    lower_operator_graph_to_ast_expr,
    preview_sculpt_brush,
    run_playground_simulation,
    run_retry_storm_experiment,
    sample_noise_series,
    validate_operator_graph,
)
from app.domain.sim_engine.runtime import CancellationToken
from app.domain.simulation_contract import compute_model_domain_signature
from app.main import app


def test_playground_setting_flag_registered() -> None:
    defn = SETTINGS_REGISTRY.get("visualization.experimental_simulation_playground")
    assert defn is not None
    assert defn.value_type == "bool"
    assert defn.default_value is True
    assert _validate_value(defn, False) is False
    assert _validate_value(defn, True) is True


# ---------------------------------------------------------------------------
# 1. Operator Editor determinism, validation, Rule IR bridge & safety
# ---------------------------------------------------------------------------


def test_operator_graph_determinism_and_rule_ir_lowering() -> None:
    graph = OperatorGraph(
        id="op_det",
        name="Clamped Scale",
        nodes=(
            OperatorNode(id="c1", op_type="constant", params={"value": 100.0}),
            OperatorNode(id="c2", op_type="constant", params={"value": 1.25}),
            OperatorNode(id="mul", op_type="multiply"),
            OperatorNode(id="cl", op_type="clamp", params={"min": 0.0, "max": 120.0}),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="c1", source_port="out", target_node="mul", target_port="a"),
            OperatorEdge(id="e2", source_node="c2", source_port="out", target_node="mul", target_port="b"),
            OperatorEdge(id="e3", source_node="mul", source_port="out", target_node="cl", target_port="value"),
        ),
        output_node_id="cl",
    )
    val = validate_operator_graph(graph)
    assert val.valid is True
    assert val.rule_ir_compatible is True
    assert val.cycle_nodes == ()

    r1 = evaluate_operator_graph(graph, OperatorEvalContext(sim_time_sec=10.0, seed=42))
    r2 = evaluate_operator_graph(graph, OperatorEvalContext(sim_time_sec=10.0, seed=42))
    assert r1.output_value == 120.0
    assert r1 == r2

    lowered = lower_operator_graph_to_ast_expr(graph)
    assert lowered is not None
    assert lowered.kind == "clamp"


def test_operator_graph_validation_rejects_cycles_types_units_divzero_and_nonfinite() -> None:
    # Cycle detection
    cyclic = OperatorGraph(
        id="op_cyc",
        nodes=(
            OperatorNode(id="n1", op_type="add"),
            OperatorNode(id="n2", op_type="add"),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="n1", source_port="out", target_node="n2", target_port="a"),
            OperatorEdge(id="e2", source_node="n2", source_port="out", target_node="n1", target_port="a"),
        ),
    )
    res_cyc = validate_operator_graph(cyclic)
    assert not res_cyc.valid
    assert "DEPENDENCY_CYCLE" in {i.code for i in res_cyc.issues}
    assert set(res_cyc.cycle_nodes) == {"n1", "n2"}

    # Port type mismatch (boolean -> number)
    type_err = OperatorGraph(
        id="op_type",
        nodes=(
            OperatorNode(id="t1", op_type="threshold", params={"value": 0.9, "threshold": 0.5}),
            OperatorNode(id="add1", op_type="add", params={"b": 1.0}),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="t1", source_port="out", target_node="add1", target_port="a"),
        ),
    )
    res_type = validate_operator_graph(type_err)
    assert not res_type.valid
    assert "PORT_TYPE_MISMATCH" in {i.code for i in res_type.issues}

    # Physical unit mismatch (ms + GB)
    unit_err = OperatorGraph(
        id="op_unit",
        nodes=(
            OperatorNode(id="u1", op_type="constant", params={"value": 10.0}, unit="ms"),
            OperatorNode(id="u2", op_type="constant", params={"value": 5.0}, unit="GB"),
            OperatorNode(id="add1", op_type="add"),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="u1", source_port="out", target_node="add1", target_port="a"),
            OperatorEdge(id="e2", source_node="u2", source_port="out", target_node="add1", target_port="b"),
        ),
    )
    res_unit = validate_operator_graph(unit_err)
    assert not res_unit.valid
    assert "UNIT_MISMATCH" in {i.code for i in res_unit.issues}

    # Static division by zero
    div0 = OperatorGraph(
        id="op_div0",
        nodes=(
            OperatorNode(id="a", op_type="constant", params={"value": 10.0}),
            OperatorNode(id="z", op_type="constant", params={"value": 0.0}),
            OperatorNode(id="d", op_type="divide"),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="a", source_port="out", target_node="d", target_port="a"),
            OperatorEdge(id="e2", source_node="z", source_port="out", target_node="d", target_port="b"),
        ),
    )
    res_div0 = validate_operator_graph(div0)
    assert not res_div0.valid
    assert "DIVISION_BY_ZERO" in {i.code for i in res_div0.issues}

    # Runtime division by zero via dynamic expression (10 - 10 = 0)
    dyn_div0 = OperatorGraph(
        id="op_dyn_div0",
        nodes=(
            OperatorNode(id="a", op_type="constant", params={"value": 10.0}),
            OperatorNode(id="s", op_type="subtract"),
            OperatorNode(id="d", op_type="divide"),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="a", source_port="out", target_node="s", target_port="a"),
            OperatorEdge(id="e2", source_node="a", source_port="out", target_node="s", target_port="b"),
            OperatorEdge(id="e3", source_node="a", source_port="out", target_node="d", target_port="a"),
            OperatorEdge(id="e4", source_node="s", source_port="out", target_node="d", target_port="b"),
        ),
    )
    with pytest.raises(AstEvaluationError, match="Division by zero"):
        evaluate_operator_graph(dyn_div0)

    # Non-finite constant rejected
    nan_graph = OperatorGraph(
        id="op_nan",
        nodes=(OperatorNode(id="n", op_type="constant", params={"value": float("nan")}),),
    )
    res_nan = validate_operator_graph(nan_graph)
    assert not res_nan.valid
    assert "NON_FINITE_VALUE" in {i.code for i in res_nan.issues}


def test_operator_temporal_statistical_and_domain_nodes() -> None:
    graph = OperatorGraph(
        id="op_full",
        nodes=(
            OperatorNode(id="t", op_type="simulation_time"),
            OperatorNode(id="tw", op_type="time_window", params={"start_sec": 15.0, "end_sec": 75.0}),
            OperatorNode(id="curv", op_type="curve", params={"points": [[0.0, 1.0], [30.0, 2.0], [120.0, 1.0]]}),
            OperatorNode(id="cond", op_type="conditional"),
            OperatorNode(id="one", op_type="constant", params={"value": 1.0}),
            OperatorNode(id="err", op_type="error_rate", params={"component_id": "app_1"}),
            OperatorNode(id="add", op_type="add"),
        ),
        edges=(
            OperatorEdge(id="e1", source_node="t", source_port="out", target_node="curv", target_port="x"),
            OperatorEdge(id="e2", source_node="tw", source_port="active", target_node="cond", target_port="cond"),
            OperatorEdge(id="e3", source_node="curv", source_port="out", target_node="cond", target_port="if_true"),
            OperatorEdge(id="e4", source_node="one", source_port="out", target_node="cond", target_port="if_false"),
            OperatorEdge(id="e5", source_node="cond", source_port="out", target_node="add", target_port="a"),
            OperatorEdge(id="e6", source_node="err", source_port="out", target_node="add", target_port="b"),
        ),
        output_node_id="add",
    )
    res = evaluate_operator_graph(
        graph,
        OperatorEvalContext(sim_time_sec=30.0, component_states={"app_1": {"error_rate": 0.25}}),
    )
    assert math.isclose(float(res.output_value), 2.25, rel_tol=1e-6)


# ---------------------------------------------------------------------------
# 2. Noise Generator reproducibility & modes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", list(NoiseKind))
def test_noise_generators_reproducible_and_bounded(kind: NoiseKind) -> None:
    spec = NoiseGeneratorSpec(
        kind=kind,
        mode=NoiseMode.TEMPORAL,
        amplitude=10.0,
        frequency=0.2,
        seed=42,
        bias=5.0,
        minimum=-20.0,
        maximum=30.0,
    )
    s1 = sample_noise_series(spec, 40)
    s2 = sample_noise_series(spec, 40)
    assert s1 == s2
    assert len(s1) == 40
    assert all(-20.0 <= v <= 30.0 for v in s1)

    diff_seed = spec.model_copy(update={"seed": 99})
    s3 = sample_noise_series(diff_seed, 40)
    assert s3 != s1


def test_noise_correlated_vs_independent_entities() -> None:
    corr_spec = NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, mode=NoiseMode.CORRELATED, seed=42, amplitude=5.0)
    ind_spec = NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, mode=NoiseMode.INDEPENDENT, seed=42, amplitude=5.0)
    assert sample_noise_series(corr_spec, 20, entity_key="app_1") == sample_noise_series(corr_spec, 20, entity_key="app_2")
    assert sample_noise_series(ind_spec, 20, entity_key="app_1") != sample_noise_series(ind_spec, 20, entity_key="app_2")


# ---------------------------------------------------------------------------
# 3. Sculpt Mode selection separation, Mask, Base Model Immutability & Modifiers
# ---------------------------------------------------------------------------


def test_sculpt_spatial_distance_never_conflated_with_graph_distance() -> None:
    # app_1 and db_1 are directly connected in graph (hop=1) but placed FAR apart spatially;
    # isolated_node is NOT connected in graph at all, but placed right next to app_1 spatially!
    model = Model(
        schema_version="0.1",
        components=[
            Node(id="app_1", name="App 1", type_key="app_service", layout=Position(x=100, y=100)),
            Node(id="db_1", name="DB 1", type_key="postgresql", layout=Position(x=2000, y=2000)),
            Node(id="isolated", name="Isolated Node", type_key="app_service", layout=Position(x=110, y=105)),
        ],
        relationships=[
            Edge(id="r1", source="app_1", target="db_1", type_key="READS_WRITES"),
        ],
    )
    sig_before = compute_model_domain_signature(model)

    spatial = preview_sculpt_brush(
        model,
        SculptOperationRequest(
            tool=SculptToolKind.DEGRADE,
            anchor_component_id="app_1",
            brush=SculptBrushParams(selection_mode=SculptSelectionMode.SPATIAL_DISTANCE, radius=50.0),
        ),
    )
    spatial_ids = {t.component_id for t in spatial.affected_components}
    assert spatial_ids == {"app_1", "isolated"}

    graph_sel = preview_sculpt_brush(
        model,
        SculptOperationRequest(
            tool=SculptToolKind.DEGRADE,
            anchor_component_id="app_1",
            brush=SculptBrushParams(selection_mode=SculptSelectionMode.GRAPH_DISTANCE, max_hops=1),
        ),
    )
    graph_ids = {t.component_id for t in graph_sel.affected_components}
    assert graph_ids == {"app_1", "db_1"}

    # Moving db_1 layout coordinates MUST NOT change graph_distance selection!
    moved_model = copy.deepcopy(model)
    moved_model.components[1].layout = Position(x=5000, y=5000)
    graph_sel_moved = preview_sculpt_brush(
        moved_model,
        SculptOperationRequest(
            tool=SculptToolKind.DEGRADE,
            anchor_component_id="app_1",
            brush=SculptBrushParams(selection_mode=SculptSelectionMode.GRAPH_DISTANCE, max_hops=1),
        ),
    )
    assert {t.component_id for t in graph_sel_moved.affected_components} == {"app_1", "db_1"}
    assert compute_model_domain_signature(model) == sig_before


def test_sculpt_mask_protection_and_p2_unimplemented_tools() -> None:
    model = build_retry_storm_model()
    preview = preview_sculpt_brush(
        model,
        SculptOperationRequest(
            tool=SculptToolKind.FAILURE_BRUSH,
            anchor_component_id="lb_1",
            brush=SculptBrushParams(selection_mode=SculptSelectionMode.GRAPH_DISTANCE, max_hops=1),
            existing_masked_ids=("app_1",),
        ),
    )
    assert preview.implemented is True
    assert "app_1" in preview.excluded_masked_ids
    assert "app_1" not in {t.component_id for t in preview.affected_components}
    assert "app_2" in {t.component_id for t in preview.affected_components}

    # P2 tool reports implemented=False cleanly
    p2_prev = preview_sculpt_brush(model, SculptOperationRequest(tool=SculptToolKind.CLONE))
    assert p2_prev.implemented is False
    assert p2_prev.modifier_preview is None


def test_modifier_stack_non_destructive_and_stack_vs_chronological_order() -> None:
    model = build_retry_storm_model()
    sig_before = compute_model_domain_signature(model)
    snapshot_copy = model.model_dump(mode="json")

    mods = (
        ModifierStackItem(
            id="m_late_in_time_early_in_stack",
            order=1,
            name="Recovery at T=75",
            modifier_type=ModifierType.RECOVERY_EVENT,
            scope=ModifierScope(component_ids=("app_2",)),
            time_window=TimeWindowSpec(start_sec=75.0),
            priority=150,
        ),
        ModifierStackItem(
            id="m_early_in_time_late_in_stack",
            order=2,
            name="Failure at T=30",
            modifier_type=ModifierType.COMPONENT_FAILURE,
            scope=ModifierScope(component_ids=("app_2",)),
            time_window=TimeWindowSpec(start_sec=30.0),
            priority=200,
        ),
        ModifierStackItem(
            id="m_cut",
            order=3,
            name="Cut LB->app_2",
            modifier_type=ModifierType.SCULPT_OPERATION,
            params={"tool": "cut"},
            scope=ModifierScope(relationship_ids=("rel_lb_app2",)),
        ),
    )
    delta = compile_modifier_stack(model, mods)

    # Stack composition order follows `order` (1, 2, 3), while chronological runtime events are sorted by time (30s before 75s)!
    assert delta.stack_execution_order == ("m_late_in_time_early_in_stack", "m_early_in_time_late_in_stack", "m_cut")
    assert len(delta.scheduled_events) == 2
    assert delta.scheduled_events[0].occurred_at_ms < delta.scheduled_events[1].occurred_at_ms
    assert delta.scheduled_events[0].event_type == "playground.component_failure"
    assert delta.scheduled_events[1].event_type == "playground.component_recovery"
    assert delta.deactivated_relationship_ids == ("rel_lb_app2",)

    # Base model is strictly immutable!
    assert compute_model_domain_signature(model) == sig_before
    assert model.model_dump(mode="json") == snapshot_copy


# ---------------------------------------------------------------------------
# 4. Retry Storm Reference Experiment: Conservation, Determinism & Emergent Dynamics
# ---------------------------------------------------------------------------


def test_retry_storm_experiment_conservation_determinism_and_emergent_behavior() -> None:
    params = RetryStormParams(seed=42)
    res1 = run_retry_storm_experiment(params)
    res2 = run_retry_storm_experiment(params)

    # 1. Exact bit-for-bit determinism for fixed seed=42 (excluding wall-clock timing)
    def _det_summary(s):
        return s.model_copy(update={"execution_wall_ms": 0.0})

    assert _det_summary(res1.scenario_a_normal.summary) == _det_summary(res2.scenario_a_normal.summary)
    assert _det_summary(res1.scenario_b_fixed_retry.summary) == _det_summary(res2.scenario_b_fixed_retry.summary)
    assert _det_summary(res1.scenario_c_exp_backoff_jitter.summary) == _det_summary(res2.scenario_c_exp_backoff_jitter.summary)
    assert res1.scenario_b_fixed_retry.frames == res2.scenario_b_fixed_retry.frames

    sa = res1.scenario_a_normal
    sb = res1.scenario_b_fixed_retry
    sc = res1.scenario_c_exp_backoff_jitter

    # 2. Exact request & attempt conservation across all 3 scenarios
    for scenario in (sa, sb, sc):
        assert scenario.status == "COMPLETED"
        assert len(scenario.frames) == 120
        assert scenario.summary.request_conservation_ok is True
        assert scenario.summary.attempt_conservation_ok is True
        assert scenario.summary.total_attempts == (
            scenario.summary.total_original_requests + scenario.summary.total_retry_requests
        )

    # 3. Comparable input stream: original requests are identical across A, B, C!
    assert sa.summary.total_original_requests == sb.summary.total_original_requests
    assert sb.summary.total_original_requests == sc.summary.total_original_requests

    # 4. Emergent queueing dynamics (NOT hardcoded):
    # Scenario A has no outage -> minimal errors & retries vs B/C
    assert sa.summary.total_failed_attempts < sb.summary.total_failed_attempts
    assert sa.summary.total_retry_requests < sb.summary.total_retry_requests
    # Scenario B (fixed short retry, higher max_retries) amplifies retry volume substantially vs Scenario C
    assert sb.summary.total_retry_requests > sc.summary.total_retry_requests
    assert sb.summary.peak_retry_rps > sc.summary.peak_retry_rps
    assert sb.summary.total_failed_attempts > sc.summary.total_failed_attempts

    # 5. Heatmap metrics distinguish DataPresenceState.NOT_APPLICABLE from ZERO
    frame_t40 = sb.frames[40]
    app2_snap = frame_t40.components["app_2"]
    assert app2_snap.availability == "unavailable"
    assert app2_snap.metrics["cpu_utilization"].presence == DataPresenceState.NOT_APPLICABLE
    assert app2_snap.metrics["cpu_utilization"].value is None
    # app_1 is overloaded & becomes SPOF while app_2 is down
    app1_snap = frame_t40.components["app_1"]
    assert app1_snap.metrics["spof"].value == 100.0
    # At T=10 (before failure), app_1 has real redundancy with app_2 in different AZ -> SPOF is ZERO!
    app1_t10 = sb.frames[10].components["app_1"]
    assert app1_t10.metrics["spof"].presence == DataPresenceState.ZERO
    assert app1_t10.metrics["spof"].value == 0.0


def test_simulation_cancellation_and_cut_modifier_effect() -> None:
    model = build_retry_storm_model()
    sig_before = compute_model_domain_signature(model)

    token = CancellationToken()
    token.cancel("user_aborted")
    res_cancel = run_playground_simulation(
        PlaygroundSimulationRequest(model=model, duration_sec=60, seed=42),
        cancel_token=token,
    )
    assert res_cancel.status == "CANCELLED"
    assert len(res_cancel.frames) == 0

    # Cut both LB->App links -> 100% requests fail at LB without deleting edges from base model!
    res_cut = run_playground_simulation(
        PlaygroundSimulationRequest(
            model=model,
            duration_sec=10,
            seed=42,
            modifiers=(
                ModifierStackItem(
                    id="cut_all",
                    order=1,
                    name="Cut both backend links",
                    modifier_type=ModifierType.SCULPT_OPERATION,
                    params={"tool": "cut"},
                    scope=ModifierScope(relationship_ids=("rel_lb_app1", "rel_lb_app2")),
                ),
            ),
        )
    )
    assert res_cut.summary.total_completed_requests == 0
    assert res_cut.summary.total_failed_attempts > 0
    assert res_cut.summary.request_conservation_ok is True
    assert compute_model_domain_signature(model) == sig_before


def test_icmp_monitoring_actor_does_not_retry() -> None:
    model = build_retry_storm_model()
    icmp_actor = ActorProfile(
        id="icmp_probes",
        name="ICMP Monitor",
        role=ActorRoleKind.MONITORING_AGENT,
        population_size=50,
        base_request_rate_rps=20.0,
        retry_probability=0.0,
        wait_probability=1.0,
        abandon_probability=0.0,
        interaction_mechanism=InteractionMechanism.ICMP_MONITORING,
        error_reaction="constant_probe",
        retry_policy=RetryPolicySpec(strategy=RetryStrategyKind.NONE, max_retries=0),
    )
    res = run_playground_simulation(
        PlaygroundSimulationRequest(
            model=model,
            duration_sec=20,
            seed=42,
            actors=(icmp_actor,),
            modifiers=(
                ModifierStackItem(
                    id="fail_lb",
                    order=1,
                    name="Fail LB",
                    modifier_type=ModifierType.COMPONENT_FAILURE,
                    scope=ModifierScope(component_ids=("lb_1",)),
                ),
            ),
        )
    )
    assert res.summary.total_retry_requests == 0
    assert res.summary.request_conservation_ok is True


# ---------------------------------------------------------------------------
# 5. Scaling Performance Tests: 100, 1 000, 10 000, 100 000 actors (Cohort O(1))
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("population", [100, 1_000, 10_000, 100_000])
def test_cohort_simulation_scaling_100_to_100k_actors(population: int) -> None:
    scale_factor = population / 1000.0
    params = RetryStormParams(
        population_size=population,
        duration_sec=120,
        base_rps=max(10.0, 100.0 * scale_factor),
        app_capacity_rps=max(7.5, 75.0 * scale_factor),
        db_capacity_rps=max(26.0, 260.0 * scale_factor),
        queue_limit=max(50, int(150 * scale_factor)),
        seed=42,
        granularity=SimulationGranularity.COHORT,
    )
    tracemalloc.start()
    try:
        res = run_retry_storm_experiment(params)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert res.scenario_b_fixed_retry.status == "COMPLETED"
    assert res.scenario_b_fixed_retry.summary.request_conservation_ok is True
    assert res.scenario_b_fixed_retry.summary.attempt_conservation_ok is True
    # Cohort runtime stays fast (< 2000ms) and memory-bounded (< 64 MB) even at 100,000 actors!
    assert res.scenario_b_fixed_retry.summary.execution_wall_ms < 2000.0
    assert peak_bytes < 64 * 1024 * 1024


# ---------------------------------------------------------------------------
# 6. FastAPI HTTP Integration Tests
# ---------------------------------------------------------------------------


def test_playground_http_endpoints_end_to_end(client) -> None:
    cat = client.get("/api/v1/playground/catalog")
    assert cat.status_code == 200
    body = cat.json()
    assert "EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE" in body["banner"]
    assert len(body["operators"]) >= 35
    assert len(body["noise_generators"]) == 10
    assert len(body["actor_presets"]) == 9
    assert len(body["sculpt_tools"]) == 14
    assert len(body["heatmap_metrics"]) == 12

    # Noise preview endpoint
    noise_resp = client.post(
        "/api/v1/playground/noise/preview",
        json={"spec": {"kind": "gaussian", "seed": 42, "amplitude": 5.0}, "steps": 25},
    )
    assert noise_resp.status_code == 200
    assert len(noise_resp.json()["values"]) == 25

    # Operator validate + evaluate
    op_graph = {
        "id": "api_op",
        "name": "API Add",
        "nodes": [
            {"id": "a", "op_type": "constant", "params": {"value": 12.0}},
            {"id": "b", "op_type": "constant", "params": {"value": 30.0}},
            {"id": "sum", "op_type": "add"},
        ],
        "edges": [
            {"id": "e1", "source_node": "a", "source_port": "out", "target_node": "sum", "target_port": "a"},
            {"id": "e2", "source_node": "b", "source_port": "out", "target_node": "sum", "target_port": "b"},
        ],
        "output_node_id": "sum",
    }
    v_resp = client.post("/api/v1/playground/operators/validate", json=op_graph)
    assert v_resp.status_code == 200
    assert v_resp.json()["valid"] is True
    assert v_resp.json()["rule_ir_compatible"] is True

    e_resp = client.post("/api/v1/playground/operators/evaluate", json={"graph": op_graph})
    assert e_resp.status_code == 200
    assert e_resp.json()["output_value"] == 42.0

    # Sculpt preview endpoint
    model_json = body["retry_storm_model"]
    sc_resp = client.post(
        "/api/v1/playground/sculpt/preview",
        json={
            "model": model_json,
            "operation": {
                "tool": "degrade",
                "anchor_component_id": "app_1",
                "brush": {"selection_mode": "graph_distance", "max_hops": 1, "strength": 0.6},
            },
        },
    )
    assert sc_resp.status_code == 200
    assert len(sc_resp.json()["affected_components"]) >= 2

    # Retry Storm endpoint
    rs_resp = client.post("/api/v1/playground/experiments/retry-storm", json={"seed": 42, "duration_sec": 120})
    assert rs_resp.status_code == 200
    rs_data = rs_resp.json()
    assert rs_data["scenario_a_normal"]["summary"]["request_conservation_ok"] is True
    assert rs_data["scenario_b_fixed_retry"]["summary"]["request_conservation_ok"] is True
    assert rs_data["scenario_c_exp_backoff_jitter"]["summary"]["request_conservation_ok"] is True

    # Invalid population rejected with 422
    bad_resp = client.post("/api/v1/playground/experiments/retry-storm", json={"population_size": 999_999})
    assert bad_resp.status_code == 422
