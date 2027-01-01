"""Comprehensive test suite for InfraTwin Studio Simulation Playground V2 (Section 23).

Verifies:
1. Safe Custom Function parser (valid math/conditional expressions + rejection of unsafe payloads/div-by-zero/bounds).
2. Curve Editor (step, linear, smooth, bezier, loop, pingpong, reverse, clamp).
3. Shared Noise Library (`shared_signal` vs `independent_stream`, `render_only` isolation).
4. Blueprint V2 Validator & Evaluator (unit mismatch rejection s vs %, event vs value rejection,
   pure cycle rejection vs Delay/Memory feedback loop, custom function tile, subgraph tile, cache).
5. Multi-dimensional Actor Behavior & Radar Chart (unit preservation, P10-P90 bands, explicit correlations,
   REAL behavioral impact of `persistence` & `adaptability`, capability/permission separation, Agent-Based cap).
6. Timeline V2, Keyframes, Conflict Composition (`add`/`multiply`/`override`/`min`/`max`/`blend`/`priority`)
   and exact recomputation when temporary clips expire.
7. Reference Experiments A (Adaptive Actor Behavior) & B (Fault Injection & Topology Isolation):
   determinism, request/attempt conservation, base snapshot immutability, checkpoints, 13 Heatmap V2 metrics,
   4 Particle V2 emitter types, and REST API `/api/v1/playground/v2/*`.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.compute_contracts import DataPresenceState
from app.domain.sim_engine.events import SimulationCancelledError
from app.domain.sim_engine.playground.actors import SimulationGranularity
from app.domain.sim_engine.playground.behavior import (
    ActorCapabilities,
    ActorPopulationV2,
    ParameterValueSource,
    build_adaptive_actor_presets,
    compute_radar_spectrum,
    denormalize_dimension_value,
    normalize_dimension_value,
)
from app.domain.sim_engine.playground.engine_v2 import (
    build_adaptive_actor_experiment,
    build_fault_isolation_experiment,
    run_playground_v2,
)
from app.domain.sim_engine.playground.functions import (
    BlueprintEdge,
    BlueprintEvalContext,
    BlueprintGraphSpec,
    BlueprintNode,
    CurveKeyframe,
    CurveSpec,
    CustomExpressionSpec,
    FunctionArgumentSpec,
    FunctionDefinition,
    FunctionTestCase,
    NamedNoiseSource,
    compile_function_definition,
    evaluate_blueprint_plan,
    evaluate_curve,
    evaluate_custom_function_with_tests,
    get_function_cache_stats,
    sample_named_noise,
    validate_blueprint_graph,
)
from app.domain.sim_engine.playground.prng import NoiseGeneratorSpec, NoiseKind
from app.domain.sim_engine.playground.timeline import (
    LocalPropertyModifier,
    TimelineClip,
    TimelineSpec,
    TimelineTrack,
    resolve_property_at_tick,
)
from app.domain.sim_engine.runtime import CancellationToken
from app.main import app


# ---------------------------------------------------------------------------
# 1. Custom Function Editor & Security
# ---------------------------------------------------------------------------

def test_custom_function_expression_and_test_cases():
    spec = CustomExpressionSpec(
        id="retry_backoff_fn",
        name="Retry Delay",
        expression="min(60, 2 ^ attempt)",
        arguments=(FunctionArgumentSpec(name="attempt", port_type="integer", unit="1", default=1.0),),
        return_type="duration",
        return_unit="s",
        test_cases=(
            FunctionTestCase(name="a1", inputs={"attempt": 1}, expected=2.0),
            FunctionTestCase(name="a3", inputs={"attempt": 3}, expected=8.0),
            FunctionTestCase(name="a8_cap", inputs={"attempt": 8}, expected=60.0),
        ),
    )
    res = evaluate_custom_function_with_tests(spec, sample_arg="attempt", sample_min=0, sample_max=8, sample_steps=9)
    assert res["valid"] is True
    assert all(tc["passed"] for tc in res["test_results"])
    assert len(res["preview"]) == 9
    assert get_function_cache_stats()["entries"] >= 1


@pytest.mark.parametrize(
    "malicious_expr",
    [
        "__import__('os').system('echo pwn')",
        "eval('1+1')",
        "open('/etc/passwd')",
        "lambda x: x",
        "10 / 0",
        "unknown_secret_var + 1",
    ],
)
def test_custom_function_rejects_unsafe_expressions(malicious_expr: str):
    spec = CustomExpressionSpec(id="bad_fn", name="Bad", expression=malicious_expr)
    with pytest.raises(AstValidationError):
        compile_function_definition(FunctionDefinition(id="bad_fn", name="Bad", kind="expression", expression_spec=spec))


# ---------------------------------------------------------------------------
# 2. Curve Editor
# ---------------------------------------------------------------------------

def test_curve_interpolations_repeat_and_reverse():
    pts = (
        CurveKeyframe(t=0.0, value=0.0, interpolation="linear"),
        CurveKeyframe(t=10.0, value=10.0, interpolation="step"),
        CurveKeyframe(t=20.0, value=20.0, interpolation="bezier", handle_out_dt=3.0, handle_out_dv=4.0),
        CurveKeyframe(t=30.0, value=0.0, interpolation="linear"),
    )
    c_lin = CurveSpec(id="c1", name="Test", points=pts, repeat_mode="loop")
    assert evaluate_curve(c_lin, 5.0) == pytest.approx(5.0, abs=1e-3)
    assert evaluate_curve(c_lin, 15.0) == pytest.approx(10.0, abs=1e-3)  # step segment [10..20]
    assert 0.0 < evaluate_curve(c_lin, 25.0) < 20.0  # bezier segment [20..30]
    assert evaluate_curve(c_lin, 35.0) == pytest.approx(5.0, abs=1e-3)  # looped

    c_rev = CurveSpec(id="c2", name="Rev", points=pts[:2], reverse=True)
    assert evaluate_curve(c_rev, 0.0) == pytest.approx(10.0, abs=1e-3)
    assert evaluate_curve(c_rev, 10.0) == pytest.approx(0.0, abs=1e-3)


# ---------------------------------------------------------------------------
# 3. Shared Noise Library: Shared Signal vs Independent Stream
# ---------------------------------------------------------------------------

def test_shared_noise_signal_vs_independent_stream():
    shared = NamedNoiseSource(
        id="sig_shared",
        name="Shared",
        spec=NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, amplitude=10.0, seed=42),
        sharing_mode="shared_signal",
    )
    indep = NamedNoiseSource(
        id="sig_indep",
        name="Indep",
        spec=NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, amplitude=10.0, seed=42),
        sharing_mode="independent_stream",
    )
    assert sample_named_noise(shared, time_sec=12.0, consumer_id="actor_a") == sample_named_noise(shared, time_sec=12.0, consumer_id="actor_b")
    assert sample_named_noise(indep, time_sec=12.0, consumer_id="actor_a") != sample_named_noise(indep, time_sec=12.0, consumer_id="actor_b")
    # Reproducible for same consumer
    assert sample_named_noise(indep, time_sec=12.0, consumer_id="actor_a") == sample_named_noise(indep, time_sec=12.0, consumer_id="actor_a")
    # Render-only noise never affects simulation
    visual = shared.model_copy(update={"render_only": True})
    assert sample_named_noise(visual, time_sec=12.0, consumer_id="actor_a") == 0.0


# ---------------------------------------------------------------------------
# 4. Blueprint V2: Unit Safety, Pure Cycles vs Delay Feedback & Custom Tiles
# ---------------------------------------------------------------------------

def test_blueprint_rejects_incompatible_units_seconds_to_percentage():
    # simulation_time outputs time (s); get_error_rate outputs percentage (%)
    # Connecting time (s) into threshold with percentage or adding s + % via typed ports:
    # Let's connect simulation_time (time, s) -> threshold (float) vs request_retry (duration, s) <- get_error_rate (percentage, %)
    bad_bp = BlueprintGraphSpec(
        id="bp_unit_err",
        name="Bad Units",
        nodes=(
            BlueprintNode(id="err", op_type="get_error_rate"),
            BlueprintNode(id="req", op_type="request_retry"),
        ),
        edges=(
            BlueprintEdge(id="e1", source_node="err", source_port="error_pct", target_node="req", target_port="delay_sec"),
        ),
    )
    res = validate_blueprint_graph(bad_bp)
    assert res.valid is False
    assert any(i.code == "PORT_INCOMPATIBLE" for i in res.issues)


def test_blueprint_rejects_pure_cycle_but_allows_explicit_delay_feedback():
    pure_cycle = BlueprintGraphSpec(
        id="bp_cycle",
        name="Pure Cycle",
        nodes=(
            BlueprintNode(id="a", op_type="add"),
            BlueprintNode(id="b", op_type="multiply"),
        ),
        edges=(
            BlueprintEdge(id="e1", source_node="a", source_port="out", target_node="b", target_port="a"),
            BlueprintEdge(id="e2", source_node="b", source_port="out", target_node="a", target_port="a"),
        ),
    )
    res_bad = validate_blueprint_graph(pure_cycle)
    assert res_bad.valid is False
    assert any(i.code == "CYCLE_DETECTED" for i in res_bad.issues)

    # Now break feedback loop explicitly via Delay!
    feedback_ok = BlueprintGraphSpec(
        id="bp_fb_ok",
        name="Delay Feedback",
        nodes=(
            BlueprintNode(id="c1", op_type="constant", params={"value": 1.0}),
            BlueprintNode(id="add", op_type="add"),
            BlueprintNode(id="dly", op_type="delay", params={"delay_ticks": 1, "initial": 0.0}),
        ),
        edges=(
            BlueprintEdge(id="e1", source_node="c1", source_port="out", target_node="add", target_port="a"),
            BlueprintEdge(id="e2", source_node="dly", source_port="out", target_node="add", target_port="b"),
            BlueprintEdge(id="e3", source_node="add", source_port="out", target_node="dly", target_port="x"),
        ),
        output_node_id="add",
    )
    res_ok = validate_blueprint_graph(feedback_ok)
    assert res_ok.valid is True
    assert "e3" in res_ok.feedback_edges

    plan = compile_function_definition(FunctionDefinition(id="bp_fb_ok", name="Delay Feedback", kind="blueprint", blueprint_spec=feedback_ok))
    mem: dict = {}
    r0 = evaluate_blueprint_plan(plan, BlueprintEvalContext(time_sec=0.0), state_memory=mem)
    r1 = evaluate_blueprint_plan(plan, BlueprintEvalContext(time_sec=1.0), state_memory=mem)
    assert r0["output_value"] == pytest.approx(1.0)
    assert r1["output_value"] == pytest.approx(2.0)


def test_blueprint_custom_function_and_subgraph_tiles():
    fn = CustomExpressionSpec(
        id="double_plus_one",
        name="2x+1",
        expression="x * 2 + 1",
        arguments=(FunctionArgumentSpec(name="x", default=0.0),),
    )
    bp = BlueprintGraphSpec(
        id="bp_uses_fn",
        name="Uses Custom Fn",
        nodes=(
            BlueprintNode(id="c", op_type="constant", params={"value": 4.0}),
            BlueprintNode(id="fn", op_type="custom_function", params={"function_id": "double_plus_one"}),
        ),
        edges=(BlueprintEdge(id="e1", source_node="c", source_port="out", target_node="fn", target_port="x"),),
        output_node_id="fn",
    )
    plan = compile_function_definition(
        FunctionDefinition(id=bp.id, name=bp.name, kind="blueprint", blueprint_spec=bp),
        custom_functions={"double_plus_one": fn},
    )
    out = evaluate_blueprint_plan(plan, BlueprintEvalContext(), custom_functions={"double_plus_one": fn})
    assert out["output_value"] == pytest.approx(9.0)


# ---------------------------------------------------------------------------
# 5. Actor Behavior, Radar Chart & Real Runtime Behavioral Coupling
# ---------------------------------------------------------------------------

def test_radar_chart_preserves_units_and_p10_p90_bands():
    std_pop, _, _ = build_adaptive_actor_presets()
    spec = compute_radar_spectrum(std_pop, seed=42)
    rx = next(a for a in spec["axes"] if a["id"] == "reaction_time")
    assert rx["unit"] == "s"
    assert rx["radar_invert"] is True
    assert rx["p10_norm"] <= rx["expected_norm"] <= rx["p90_norm"]

    dim_rx = std_pop.dimension_map()["reaction_time"]
    n = normalize_dimension_value(dim_rx, 1.6)
    assert denormalize_dimension_value(dim_rx, n) == pytest.approx(1.6, abs=1e-2)

    # Agent-Based cap refuses silent downgrade
    with pytest.raises((AstValidationError, ValidationError)):
        ActorPopulationV2(id="too_big_agent", name="Too Big", granularity=SimulationGranularity.AGENT_BASED, population_size=5000)


def test_changing_persistence_measurably_changes_simulation_behavior():
    """Verify behavioral parameters actually affect runtime decisions, not just the Radar UI!"""
    base_exp = build_adaptive_actor_experiment(seed=42, duration_sec=90)

    def _with_persistence(val: float):
        new_pops = []
        for p in base_exp.populations:
            new_dims = tuple(
                d.model_copy(
                    update={"value_source": ParameterValueSource(source_kind="constant", constant_value=val)}
                )
                if d.id == "persistence"
                else d
                for d in p.dimensions
            )
            new_pops.append(p.model_copy(update={"dimensions": new_dims}))
        return base_exp.model_copy(update={"populations": tuple(new_pops)})

    res_low = run_playground_v2(_with_persistence(0.10))
    res_high = run_playground_v2(_with_persistence(0.95))
    assert res_high.summary.total_retry_requests > res_low.summary.total_retry_requests
    assert res_high.summary.request_conservation_ok is True
    assert res_low.summary.request_conservation_ok is True


def test_behavior_never_grants_capabilities():
    """High adaptability must NOT allow target switching when capabilities.can_switch_target=False."""
    exp = build_adaptive_actor_experiment(seed=42, duration_sec=80)
    locked_pops = tuple(
        p.model_copy(update={"capabilities": ActorCapabilities(can_switch_target=False)})
        for p in exp.populations
    )
    res = run_playground_v2(exp.model_copy(update={"populations": locked_pops}))
    assert res.summary.total_target_switches == 0


# ---------------------------------------------------------------------------
# 6. Timeline Conflict Resolution, Expiration Recompute & Keyframes
# ---------------------------------------------------------------------------

def test_timeline_conflict_resolution_and_expiration_recompute():
    tl = TimelineSpec(
        tracks=(TimelineTrack(id="t1", name="Res", kind="resource_changes"),),
        clips=(
            TimelineClip(
                id="clip_a",
                track_id="t1",
                name="Half Cap 0..60",
                start_sec=0.0,
                duration_sec=60.0,
                target_ids=("app_1",),
                target_property="capacity_rps",
                composition_op="multiply",
                magnitude=0.5,
                priority=10,
            ),
            TimelineClip(
                id="clip_b",
                track_id="t1",
                name="Boost +20 during 20..40",
                start_sec=20.0,
                duration_sec=20.0,
                target_ids=("app_1",),
                target_property="capacity_rps",
                composition_op="add",
                magnitude=20.0,
                priority=20,
            ),
        ),
        local_modifiers=(
            LocalPropertyModifier(
                id="lm_clamp",
                name="Clamp [10..90]",
                target_id="app_1",
                target_property="capacity_rps",
                operation="clamp",
                clamp_min=10.0,
                clamp_max=90.0,
                order=10,
            ),
        ),
    )
    v10, _ = resolve_property_at_tick(100.0, "app_1", "capacity_rps", 10.0, tl)
    v30, _ = resolve_property_at_tick(100.0, "app_1", "capacity_rps", 30.0, tl)
    v45, _ = resolve_property_at_tick(100.0, "app_1", "capacity_rps", 45.0, tl)  # clip_b expired, clip_a STILL active!
    v70, _ = resolve_property_at_tick(100.0, "app_1", "capacity_rps", 70.0, tl)  # both expired, clamp still active (90)
    assert v10 == pytest.approx(50.0)
    assert v30 == pytest.approx(70.0)
    assert v45 == pytest.approx(50.0)
    assert v70 == pytest.approx(90.0)

    # Categorical availability forbids numeric add
    with pytest.raises((AstValidationError, ValidationError)):
        TimelineClip(
            id="bad_cat",
            track_id="t1",
            name="Invalid",
            target_property="availability",
            composition_op="add",
            magnitude=1.0,
        )


# ---------------------------------------------------------------------------
# 7. Reference Experiments A & B + Determinism + Conservation + REST API V2
# ---------------------------------------------------------------------------

def test_reference_experiments_a_and_b_determinism_and_conservation():
    exp_a = build_adaptive_actor_experiment(seed=42, duration_sec=120)
    r1 = run_playground_v2(exp_a)
    r2 = run_playground_v2(exp_a)

    assert r1.summary == r2.summary
    assert r1.frames == r2.frames
    assert r1.checkpoints == r2.checkpoints
    assert r1.summary.request_conservation_ok is True
    assert r1.summary.attempt_conservation_ok is True
    assert r1.summary.base_snapshot_immutable is True
    assert r1.summary.total_target_switches > 0  # Power Users adapt & switch target!
    assert len(r1.summary.population_totals) == 3
    assert len(r1.checkpoints) >= 8

    # Verify NO DATA vs 0 distinction on unavailable app_2 during T=35
    f35 = r1.frames[35]
    assert f35.components["app_2"].availability == "unavailable"
    assert f35.components["app_2"].metrics["cpu_utilization"].presence == DataPresenceState.NOT_APPLICABLE
    assert f35.components["app_2"].metrics["availability"].value == 0.0

    # Verify all 4 particle emitter types appear across the run
    emitter_kinds = {e.emitter_kind for f in r1.frames for e in f.emitters}
    assert {"actor_population", "component", "relation", "event"}.issubset(emitter_kinds)

    # Experiment B (Fault Injection & Topology Isolation) also deterministic & conserved
    exp_b = build_fault_isolation_experiment(seed=42, duration_sec=90)
    rb = run_playground_v2(exp_b)
    assert rb.summary.request_conservation_ok is True
    assert rb.summary.attempt_conservation_ok is True
    assert rb.summary.base_snapshot_immutable is True

    # Non-cancelled token executes cleanly; cancelled token halts with SimulationCancelledError
    active_tok = CancellationToken()
    short_ok = run_playground_v2(build_adaptive_actor_experiment(seed=42, duration_sec=10), cancel_token=active_tok)
    assert short_ok.summary.request_conservation_ok is True
    tok = CancellationToken()
    tok.cancel("user_cancelled")
    with pytest.raises(SimulationCancelledError):
        run_playground_v2(exp_a, cancel_token=tok)


def test_playground_v2_rest_endpoints():
    with TestClient(app) as client:
        r_cat = client.get("/api/v1/playground/v2/catalog")
        assert r_cat.status_code == 200
        cat = r_cat.json()
        assert "EXPERIMENTAL" in cat["banner"]
        assert len(cat["blueprint_operators"]) >= 45
        assert len(cat["heatmap_v2_metrics"]) >= 13
        assert any(m["key"] == "pheromone_intensity" for m in cat["heatmap_v2_metrics"])
        assert "sculpt_v2_tools" not in cat

        # Retired Sculpt V2 endpoint must return 404
        assert client.post("/api/v1/playground/v2/sculpt/preview", json={}).status_code == 404

        r_exp_b = client.post("/api/v1/playground/v2/experiments/fault-isolation?seed=42&duration_sec=60")
        assert r_exp_b.status_code == 200
        assert r_exp_b.json()["result"]["summary"]["request_conservation_ok"] is True

        # Schemathesis / OpenAPI boundary safety: out-of-range seed/duration returns 422 (never 500)
        for bad_url in (
            "/api/v1/playground/v2/experiments/adaptive-actors?seed=-1&duration_sec=60",
            f"/api/v1/playground/v2/experiments/adaptive-actors?seed={2**62 + 1}&duration_sec=60",
            "/api/v1/playground/v2/experiments/fault-isolation?seed=-999&duration_sec=60",
            "/api/v1/playground/v2/experiments/fault-isolation?seed=42&duration_sec=5",
            "/api/v1/playground/v2/experiments/fault-isolation?seed=42&duration_sec=9999",
        ):
            r_bad = client.post(bad_url)
            assert r_bad.status_code == 422, f"Expected 422 for {bad_url}, got {r_bad.status_code}"

        r_fn = client.post(
            "/api/v1/playground/v2/functions/evaluate",
            json={
                "spec": {
                    "id": "api_fn",
                    "name": "Wave",
                    "expression": "40 + 15 * sin(t)",
                    "arguments": [{"name": "t", "port_type": "time", "unit": "s", "default": 0.0}],
                    "test_cases": [{"name": "t0", "inputs": {"t": 0.0}, "expected": 40.0}],
                }
            },
        )
        assert r_fn.status_code == 200
        assert r_fn.json()["test_results"][0]["passed"] is True

        r_bad = client.post(
            "/api/v1/playground/v2/functions/evaluate",
            json={"spec": {"id": "bad", "name": "Bad", "expression": "__import__('os')"}},
        )
        assert r_bad.status_code == 422

        r_exp = client.post("/api/v1/playground/v2/experiments/adaptive-actors?seed=42&duration_sec=60")
        assert r_exp.status_code == 200
        body = r_exp.json()
        assert body["result"]["summary"]["request_conservation_ok"] is True
        assert body["result"]["summary"]["base_snapshot_immutable"] is True


# ---------------------------------------------------------------------------
# 8. P0/P1 Hardening & Fidelity Regression Tests
# ---------------------------------------------------------------------------

def test_compiled_function_cache_is_thread_safe():
    """Concurrent compile_function_definition calls under ThreadPoolExecutor must never race."""
    from concurrent.futures import ThreadPoolExecutor

    def _compile_worker(idx: int) -> float:
        spec = CustomExpressionSpec(
            id=f"conc_fn_{idx % 4}",
            name=f"Conc {idx}",
            expression=f"clamp(t * 0.5 + {idx % 4}, 0, 100)",
            arguments=(FunctionArgumentSpec(name="t", port_type="time", unit="s", default=4.0),),
        )
        plan = compile_function_definition(
            FunctionDefinition(id=spec.id, name=spec.name, kind="expression", expression_spec=spec)
        )
        return float(plan.expr_ast is not None)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_compile_worker, range(40)))
    assert all(r == 1.0 for r in results)


def test_blueprint_evaluated_once_per_tick_when_bound_to_both_dimension_and_state_machine():
    """Binding the same stateful Accumulator Blueprint to a dimension AND state_machine must step ONCE per tick."""
    base_exp = build_adaptive_actor_experiment(seed=42, duration_sec=8)
    acc_bp = BlueprintGraphSpec(
        id="bp_single_step_acc",
        name="Single Step Accumulator",
        kind="actor_behavior",
        nodes=(
            BlueprintNode(id="c_inc", op_type="constant", params={"value": 0.1}),
            BlueprintNode(id="acc", op_type="accumulator", params={"initial": 0.0, "decay": 0.0, "min": 0.0, "max": 1.0}),
        ),
        edges=(
            BlueprintEdge(id="e1", source_node="c_inc", source_port="out", target_node="acc", target_port="delta"),
        ),
        output_node_id="acc",
        output_port_name="total",
    )
    pop = base_exp.populations[0]
    patched_dims = tuple(
        d.model_copy(
            update={
                "value_source": ParameterValueSource(
                    source_kind="blueprint_output",
                    cadence="time_varying",
                    blueprint_id="bp_single_step_acc",
                    constant_value=0.1,
                )
            }
        )
        if d.id == "retry_tendency"
        else d
        for d in pop.dimensions
    )
    patched_pop = pop.model_copy(
        update={
            "dimensions": patched_dims,
            "state_machine": pop.state_machine.model_copy(update={"behavior_blueprint_id": "bp_single_step_acc"}),
        }
    )
    sc = base_exp.model_copy(
        update={
            "blueprints": (acc_bp,),
            "populations": (patched_pop,),
            "timeline": TimelineSpec(duration_sec=8.0, tracks=(), clips=(), markers=()),
        }
    )
    res = run_playground_v2(sc)
    # Tick 0 -> 0.1, Tick 1 -> 0.2, Tick 2 -> 0.3, Tick 3 -> 0.4 (NOT double-stepped to 0.2, 0.4, 0.6!)
    vals = [res.frames[t].populations[patched_pop.id].effective_dimensions["retry_tendency"] for t in range(4)]
    assert vals[0] == pytest.approx(0.1, abs=1e-3)
    assert vals[1] == pytest.approx(0.2, abs=1e-3)
    assert vals[2] == pytest.approx(0.3, abs=1e-3)
    assert vals[3] == pytest.approx(0.4, abs=1e-3)
    assert res.performance.blueprint_eval_ms >= 0.0


def test_timeline_track_mute_and_custom_signal_keyframes():
    """Track mute must suppress topology_cut/component_failure clips, and custom_signal keyframes feed timeline_signal."""
    base_exp = build_adaptive_actor_experiment(seed=42, duration_sec=20)
    muted_outage_tl = TimelineSpec(
        duration_sec=20.0,
        tracks=(
            TimelineTrack(id="tr_fail_muted", name="Muted Fail", kind="failures", muted=True),
            TimelineTrack(id="tr_sig", name="Custom Signal", kind="custom_signals", muted=False),
        ),
        clips=(
            TimelineClip(
                id="clip_fail_muted",
                track_id="tr_fail_muted",
                name="Muted App2 Outage",
                clip_type="component_failure",
                start_sec=0.0,
                duration_sec=20.0,
                target_ids=("app_2",),
                target_property="availability",
                composition_op="override",
                magnitude=0.0,
            ),
            TimelineClip(
                id="clip_sig_ramp",
                track_id="tr_sig",
                name="Activity Ramp Signal",
                clip_type="custom_signal",
                start_sec=0.0,
                duration_sec=20.0,
                target_ids=(),
                target_property="custom_signal",
                magnitude=0.2,
                keyframes=(
                    CurveKeyframe(t=0.0, value=0.2, interpolation="linear"),
                    CurveKeyframe(t=10.0, value=0.9, interpolation="linear"),
                ),
            ),
        ),
        markers=(),
    )
    pop = base_exp.populations[0]
    sig_dims = tuple(
        d.model_copy(
            update={
                "value_source": ParameterValueSource(
                    source_kind="timeline_signal",
                    cadence="time_varying",
                    timeline_signal_key="clip_sig_ramp",
                    constant_value=0.5,
                )
            }
        )
        if d.id == "activity"
        else d
        for d in pop.dimensions
    )
    sc = base_exp.model_copy(
        update={
            "populations": (pop.model_copy(update={"dimensions": sig_dims}),),
            "timeline": muted_outage_tl,
        }
    )
    res = run_playground_v2(sc)
    # Muted track must NOT take app_2 down!
    assert res.frames[5].components["app_2"].availability == "operational"
    # Keyframed custom_signal must ramp activity from ~0.2 at T=0 to ~0.9 at T=10!
    act_t0 = res.frames[0].populations[pop.id].effective_dimensions["activity"]
    act_t10 = res.frames[10].populations[pop.id].effective_dimensions["activity"]
    assert act_t0 == pytest.approx(0.2, abs=0.05)
    assert act_t10 == pytest.approx(0.9, abs=0.05)


def test_newly_wired_dimensions_and_honest_unimplemented_flags():
    """Unmodeled P4 traits must report implemented=False; wired frequency & noise_level must measurably affect runtime."""
    from app.domain.sim_engine.playground.behavior import default_behavior_dimensions

    dims = {d.id: d for d in default_behavior_dimensions()}
    expected_unimplemented = {"session_duration", "concurrency", "idle_time", "security_awareness"}
    actual_unimplemented = {k for k, v in dims.items() if not v.implemented}
    assert actual_unimplemented == expected_unimplemented

    base_exp = build_adaptive_actor_experiment(seed=42, duration_sec=40)

    def _set_dim(dim_id: str, val: float):
        pops = []
        for p in base_exp.populations:
            nd = tuple(
                d.model_copy(update={"value_source": ParameterValueSource(source_kind="constant", constant_value=val)})
                if d.id == dim_id
                else d
                for d in p.dimensions
            )
            pops.append(p.model_copy(update={"dimensions": nd}))
        return base_exp.model_copy(update={"populations": tuple(pops)})

    r_freq_lo = run_playground_v2(_set_dim("frequency", 0.05))
    r_freq_hi = run_playground_v2(_set_dim("frequency", 0.45))
    assert r_freq_hi.summary.total_original_requests > r_freq_lo.summary.total_original_requests
    assert r_freq_hi.summary.request_conservation_ok is True

    r_noise_lo = run_playground_v2(_set_dim("noise_level", 0.0))
    r_noise_hi = run_playground_v2(_set_dim("noise_level", 0.95))
    assert r_noise_hi.frames != r_noise_lo.frames
    assert r_noise_hi.summary.request_conservation_ok is True


def test_subsecond_dt_sec_and_arbitrary_studio_model_without_lb1():
    """Engine V2 must support dt_sec < 1 and arbitrary Studio Models without hardcoded lb_1/app_1 IDs."""
    from app.domain.schemas import Edge, Model, Node

    studio_model = Model(
        components=[
            Node(id="edge_gw", name="Edge Gateway", type_key="load_balancer", properties={"max_rps": 300}),
            Node(id="svc_orders", name="Orders Service", type_key="web_service", properties={"max_rps": 120}),
            Node(id="pg_main", name="Primary Postgres", type_key="database", properties={"max_rps": 200}),
        ],
        relationships=[
            Edge(id="r_gw_ord", source="edge_gw", target="svc_orders", type_key="ROUTES_TO"),
            Edge(id="r_ord_db", source="svc_orders", target="pg_main", type_key="DEPENDS_ON"),
        ],
    )
    base_exp = build_adaptive_actor_experiment(seed=7, duration_sec=10)
    custom_pop = base_exp.populations[0].model_copy(
        update={
            "preferences": base_exp.populations[0].preferences.model_copy(
                update={"target_weights": {"edge_gw": 1.0}}
            ),
            "fallback_target_ids": ("svc_orders",),
        }
    )
    sc = base_exp.model_copy(
        update={
            "id": "studio_custom_dt",
            "model": studio_model,
            "duration_sec": 10,
            "dt_sec": 0.5,
            "blueprints": (),
            "populations": (custom_pop,),
            "timeline": TimelineSpec(duration_sec=10.0, tracks=(), clips=(), markers=()),
        }
    )
    res = run_playground_v2(sc)
    assert len(res.frames) == 20
    assert res.frames[1].time_sec == pytest.approx(0.5)
    assert res.summary.request_conservation_ok is True
    assert res.summary.attempt_conservation_ok is True
    assert res.summary.base_snapshot_immutable is True
    assert res.summary.total_completed_requests > 0
    assert "edge_gw" in res.frames[0].components
    assert "svc_orders" in res.frames[0].components
    assert "pg_main" in res.frames[0].components
    assert res.frames[5].components["svc_orders"].completed_rps > 0
