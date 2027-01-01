"""Simulation Playground V2 Execution Engine, Compiler, Deterministic Checkpoints,
and Reference Experiments A (Adaptive Actor Behavior) & B (Fault Injection & Topology Isolation).

Execution flow (Section 20):
    Actor Populations + Blueprints + Custom Functions + Curves + Shared Noise + Timeline
    -> PlaygroundScenarioV2 (Validated)
    -> CompiledScenarioPlanV2 (Cached Function Plans + Chronological Events)
    -> Existing InfraTwin Simulation Core (DeterministicEventQueue, SimulationClock,
       CancellationToken, FailureDomainIndex, DataPresenceState, Domain Signature)
    -> Per-Tick Frames, Population State Distributions, Checkpoints,
       Heatmap V2 Metrics (13 metrics), Particle V2 Multi-Emitter Descriptors.
"""
from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from decimal import Decimal
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Model
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.compute_contracts import DataPresenceState
from app.domain.sim_engine.events import (
    DeterministicEventQueue,
    SimulationCancelledError,
    SimulationClock,
    SimulationEvent,
)
from app.domain.sim_engine.playground.actors import RetryStrategyKind, SimulationGranularity
from app.domain.sim_engine.playground.behavior import (
    ActorPopulationV2,
    build_adaptive_actor_presets,
    compute_radar_spectrum,
    resolve_dimension_value,
)
from app.domain.sim_engine.playground.engine import (
    HeatmapMetricValue,
    RetryStormParams,
    build_retry_storm_model,
)
from app.domain.sim_engine.playground.functions import (
    BlueprintEdge,
    BlueprintEvalContext,
    BlueprintGraphSpec,
    BlueprintNode,
    CompiledFunctionPlan,
    CurveKeyframe,
    CurveSpec,
    CustomExpressionSpec,
    FunctionArgumentSpec,
    FunctionDefinition,
    FunctionTestCase,
    NamedNoiseSource,
    compile_function_definition,
    evaluate_blueprint_plan,
    evaluate_compiled_expression,
)
from app.domain.sim_engine.playground.prng import (
    DeterministicPRNG,
    NoiseGeneratorSpec,
    NoiseKind,
    NoiseMode,
    derive_seed,
)
from app.domain.sim_engine.playground.timeline import (
    TimelineClip,
    TimelineMarker,
    TimelineSpec,
    TimelineTrack,
    evaluate_clip_value_at_tick,
    get_active_clips_at_tick,
    resolve_property_at_tick,
)
from app.domain.sim_engine.runtime import CancellationToken, world_and_uid_map_from_domain_model
from app.domain.sim_engine.world_index import build_failure_domain_index
from app.domain.simulation_contract import compute_model_domain_signature

MAX_V2_DURATION_SEC = 3600
MAX_V2_POPULATIONS = 16
MAX_V2_EVENTS = 10_000
DEFAULT_V2_WALL_TIME_MS = 20_000

HEATMAP_V2_METRIC_CATALOG: tuple[dict[str, Any], ...] = (
    {"key": "cpu_utilization", "label": "CPU Utilization", "label_pl": "Wykorzystanie CPU", "unit": "%", "kind": "instantaneous", "min": 0, "max": 100, "thresholds": [65, 88]},
    {"key": "memory_utilization", "label": "Memory Utilization", "label_pl": "Wykorzystanie pamięci", "unit": "%", "kind": "instantaneous", "min": 0, "max": 100, "thresholds": [65, 88]},
    {"key": "network_utilization", "label": "Network Utilization", "label_pl": "Wykorzystanie sieci", "unit": "%", "kind": "instantaneous", "min": 0, "max": 100, "thresholds": [60, 85]},
    {"key": "request_density", "label": "Request Density", "label_pl": "Gęstość żądań", "unit": "rps", "kind": "instantaneous", "min": 0, "max": 220, "thresholds": [75, 130]},
    {"key": "latency_ms", "label": "Latency", "label_pl": "Opóźnienie (Latency)", "unit": "ms", "kind": "instantaneous", "min": 0, "max": 2500, "thresholds": [200, 1000]},
    {"key": "error_rate", "label": "Error Rate", "label_pl": "Wskaźnik błędów", "unit": "%", "kind": "instantaneous", "min": 0, "max": 100, "thresholds": [5, 25]},
    {"key": "queue_saturation", "label": "Queue Saturation", "label_pl": "Nasycenie kolejki", "unit": "%", "kind": "instantaneous", "min": 0, "max": 100, "thresholds": [50, 85]},
    {"key": "availability", "label": "Availability", "label_pl": "Dostępność", "unit": "%", "kind": "instantaneous", "min": 0, "max": 100, "thresholds": [95, 50], "invert_severity": True},
    {"key": "failure_impact", "label": "Failure Impact", "label_pl": "Wpływ awarii", "unit": "%", "kind": "aggregate", "min": 0, "max": 100, "thresholds": [25, 70]},
    {"key": "blast_radius", "label": "Blast Radius", "label_pl": "Zasięg rażenia (Blast Radius)", "unit": "%", "kind": "structural", "min": 0, "max": 100, "thresholds": [25, 60]},
    {"key": "spof", "label": "SPOF", "label_pl": "Pojedynczy punkt awarii (SPOF)", "unit": "score", "kind": "structural", "min": 0, "max": 100, "thresholds": [50, 90]},
    {"key": "risk", "label": "Risk", "label_pl": "Ryzyko kompozytowe", "unit": "%", "kind": "aggregate", "min": 0, "max": 100, "thresholds": [40, 75]},
    {"key": "recovery_status", "label": "Recovery Status", "label_pl": "Status odzyskiwania", "unit": "score", "kind": "aggregate", "min": 0, "max": 100, "thresholds": [35, 75]},
    {"key": "pheromone_intensity", "label": "Pheromone Intensity", "label_pl": "Intensywność feromonów (MAS)", "unit": "ratio", "kind": "instantaneous", "min": 0, "max": 1, "thresholds": [0.4, 0.75]},
)


# ---------------------------------------------------------------------------
# 1. Scenario & Result Contracts
# ---------------------------------------------------------------------------

class PlaygroundScenarioV2(FrozenStrictModel):
    """Complete self-contained declarative V2 scenario."""

    id: str = Field(default="scenario_v2", min_length=1, max_length=64)
    name: str = Field(default="Adaptive Simulation Scenario", min_length=1, max_length=120)
    model: Model
    duration_sec: int = Field(default=120, ge=5, le=MAX_V2_DURATION_SEC)
    dt_sec: float = Field(default=1.0, ge=0.25, le=5.0)
    seed: int = Field(default=42, ge=0, le=(1 << 62))
    checkpoint_interval_sec: int = Field(default=15, ge=5, le=120)
    max_wall_time_ms: int = Field(default=DEFAULT_V2_WALL_TIME_MS, ge=500, le=60_000)
    populations: tuple[ActorPopulationV2, ...] = ()
    noise_library: tuple[NamedNoiseSource, ...] = ()
    custom_functions: tuple[CustomExpressionSpec, ...] = ()
    curves: tuple[CurveSpec, ...] = ()
    blueprints: tuple[BlueprintGraphSpec, ...] = ()
    timeline: TimelineSpec = Field(default_factory=TimelineSpec)
    queue_limit: int = Field(default=160, ge=10, le=20_000)

    @model_validator(mode="after")
    def validate_scenario(self) -> "PlaygroundScenarioV2":
        if len(self.populations) > MAX_V2_POPULATIONS:
            raise AstValidationError(f"Scenario exceeds MAX_V2_POPULATIONS={MAX_V2_POPULATIONS}.")
        return self


class ParticleEmitterDescriptorV2(FrozenStrictModel):
    """Presentation-only multi-emitter particle descriptor (Section 19 + ADR-016 MAS a2a_message)."""

    emitter_kind: Literal["actor_population", "component", "relation", "event", "a2a_message"]
    source_id: str
    target_id: str
    relationship_id: str | None = None
    population_id: str | None = None
    flow_kind: Literal[
        "actor_activity",
        "http_request",
        "service_comm",
        "retry",
        "timeout",
        "target_switch",
        "abandoned",
        "failure",
        "recovery",
        "a2a_message",
    ]
    rate_rps: float
    latency_ms: float = 40.0
    active: bool = True


class PopulationTickSnapshotV2(FrozenStrictModel):
    population_id: str
    name: str
    role: str
    original_requests: int
    retry_requests: int
    completed_requests: int
    failed_attempts: int
    abandoned_requests: int
    target_switches: int
    pending_requests: int
    frustration: float
    effective_dimensions: dict[str, float] = Field(default_factory=dict)
    state_counts: dict[str, int] = Field(default_factory=dict)


class ComponentTickSnapshotV2(FrozenStrictModel):
    component_id: str
    availability: Literal["operational", "degraded", "unavailable", "recovering"] = "operational"
    capacity_rps: float
    incoming_rps: float
    completed_rps: float
    failed_rps: float
    queue_length: int
    queue_saturation_pct: float
    latency_ms: float
    p95_latency_ms: float
    error_rate_pct: float
    cpu_utilization_pct: float
    memory_utilization_pct: float
    network_utilization_pct: float
    active_modifier_ids: tuple[str, ...] = ()
    metrics: dict[str, HeatmapMetricValue] = Field(default_factory=dict)


class SimulationCheckpointV2(FrozenStrictModel):
    """Deterministic runtime checkpoint for verified timeline scrubbing & replay (Section 15.4)."""

    tick: int
    time_sec: float
    cum_original: int
    cum_retry: int
    cum_completed: int
    cum_failed: int
    cum_abandoned: int
    pop_frustration: dict[str, float]
    pop_retry_queues: dict[str, list[tuple[int, int, int]]]  # (due_tick, attempt, count)
    comp_queues: dict[str, int]


class SimulationTickFrameV2(FrozenStrictModel):
    tick: int
    time_sec: float
    original_requests: int
    retry_requests: int
    completed_requests: int
    failed_attempts: int
    abandoned_requests: int
    target_switches: int
    pending_requests: int
    queue_length: int
    throughput_rps: float
    latency_ms: float
    p95_latency_ms: float
    error_rate_pct: float
    active_clip_ids: tuple[str, ...] = ()
    triggered_marker_ids: tuple[str, ...] = ()
    populations: dict[str, PopulationTickSnapshotV2] = Field(default_factory=dict)
    components: dict[str, ComponentTickSnapshotV2] = Field(default_factory=dict)
    emitters: tuple[ParticleEmitterDescriptorV2, ...] = ()


class SimulationPerformanceBreakdownV2(FrozenStrictModel):
    """Explicitly separated compute timings (Section 24)."""

    compile_ms: float
    blueprint_eval_ms: float
    actor_model_ms: float
    topology_queue_ms: float
    heatmap_metrics_ms: float
    total_wall_ms: float
    events_processed: int
    checkpoints_captured: int


class PlaygroundV2Summary(FrozenStrictModel):
    total_original_requests: int
    total_retry_requests: int
    total_attempts: int
    total_completed_requests: int
    total_failed_attempts: int
    total_abandoned_requests: int
    total_target_switches: int
    final_pending_requests: int
    final_queue_length: int
    peak_queue_length: int
    peak_retry_rps: float
    peak_error_rate_pct: float
    avg_throughput_rps: float
    avg_latency_ms: float
    p95_latency_ms: float
    peak_utilization_pct: float
    recovery_time_sec: float
    request_conservation_ok: bool
    attempt_conservation_ok: bool
    base_domain_signature: str
    post_domain_signature: str
    base_snapshot_immutable: bool
    population_totals: dict[str, dict[str, Any]] = Field(default_factory=dict)


class PlaygroundV2Result(FrozenStrictModel):
    scenario_id: str
    scenario_name: str
    seed: int
    duration_sec: int
    summary: PlaygroundV2Summary
    performance: SimulationPerformanceBreakdownV2
    radar_spectra: dict[str, dict[str, Any]] = Field(default_factory=dict)
    frames: tuple[SimulationTickFrameV2, ...] = ()
    checkpoints: tuple[SimulationCheckpointV2, ...] = ()


# ---------------------------------------------------------------------------
# 2. Execution Plan Compilation & Simulation Runtime (Section 20)
# ---------------------------------------------------------------------------

def _structural_topology_scores(model: Model) -> tuple[dict[str, float], dict[str, float]]:
    """Compute SPOF & Blast Radius purely from topology & failure domains (NEVER spatial distance!)."""
    world, uid_map = world_and_uid_map_from_domain_model(model)
    dom_idx = build_failure_domain_index(world)
    n_total = max(1, len(model.components))

    outgoing: dict[str, set[str]] = defaultdict(set)
    incoming: dict[str, set[str]] = defaultdict(set)
    for rel in model.relationships:
        outgoing[rel.source].add(rel.target)
        incoming[rel.target].add(rel.source)

    spof_scores: dict[str, float] = {}
    blast_scores: dict[str, float] = {}
    for comp in model.components:
        cid = comp.id
        # Blast radius via BFS upstream/downstream impact + shared failure domains
        visited = {cid}
        q = deque([cid])
        while q:
            cur = q.popleft()
            for nxt in incoming.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        uid = uid_map.get(cid)
        if uid:
            c_doms = set(dom_idx.domains_by_uid.get(uid, ()))
            for other in model.components:
                ouid = uid_map.get(other.id)
                if ouid and c_doms and (c_doms & set(dom_idx.domains_by_uid.get(ouid, ()))):
                    visited.add(other.id)
        blast_scores[cid] = round(100.0 * len(visited) / n_total, 2)

        # SPOF: has incoming traffic/dependents AND no sibling redundancy of same type_key
        same_type_peers = [c for c in model.components if c.type_key == comp.type_key and c.id != cid]
        if not same_type_peers and (incoming.get(cid) or outgoing.get(cid)):
            spof_scores[cid] = 95.0
        elif not same_type_peers:
            spof_scores[cid] = 65.0
        else:
            spof_scores[cid] = max(15.0, round(50.0 / (len(same_type_peers) + 1), 2))

    return spof_scores, blast_scores


def run_playground_v2(
    scenario: PlaygroundScenarioV2,
    *,
    cancel_token: CancellationToken | None = None,
) -> PlaygroundV2Result:
    """Compile and execute PlaygroundScenarioV2 deterministically through existing sim_engine primitives."""
    t_start = time.perf_counter()
    base_sig = compute_model_domain_signature(scenario.model)

    # 1. Compile all Expressions, Curves, Blueprints into cached Execution Plans
    noise_lib = {n.id: n for n in scenario.noise_library}
    curve_lib = {c.id: c for c in scenario.curves}
    fn_lib = {f.id: f for f in scenario.custom_functions}
    bp_lib = {b.id: b for b in scenario.blueprints}

    compiled_fns: dict[str, CompiledFunctionPlan] = {}
    for fid, fspec in fn_lib.items():
        compiled_fns[fid] = compile_function_definition(
            FunctionDefinition(id=fspec.id, name=fspec.name, version=fspec.version, kind="expression", expression_spec=fspec)
        )
    compiled_bps: dict[str, CompiledFunctionPlan] = {}
    for bid, bspec in bp_lib.items():
        compiled_bps[bid] = compile_function_definition(
            FunctionDefinition(id=bspec.id, name=bspec.name, version=bspec.version, kind="blueprint", blueprint_spec=bspec),
            custom_functions=fn_lib,
            subgraphs=bp_lib,
        )

    # Schedule Timeline point markers onto existing DeterministicEventQueue + SimulationClock!
    clock = SimulationClock(Decimal("0"))
    ev_queue = DeterministicEventQueue()
    events_scheduled = 0
    for marker in scenario.timeline.markers:
        if not marker.enabled:
            continue
        events_scheduled += 1
        if events_scheduled > MAX_V2_EVENTS:
            raise AstValidationError(f"Scenario exceeds MAX_V2_EVENTS={MAX_V2_EVENTS}.")
        ev_queue.push(
            SimulationEvent(
                event_type=marker.marker_type,
                target_component_uid=marker.target_ids[0] if marker.target_ids else "__global__",
                rule_id=marker.id,
                occurred_at_ms=Decimal(str(round(marker.time_sec * 1000.0, 3))),
                priority=marker.priority,
                payload={
                    "marker_id": marker.id,
                    "target_ids": list(marker.target_ids),
                    "target_relationship_ids": list(marker.target_relationship_ids),
                    **marker.params,
                },
            )
        )

    spof_scores, blast_scores = _structural_topology_scores(scenario.model)
    compile_ms = (time.perf_counter() - t_start) * 1000.0

    # Classify topology roles cleanly (routers/LBs, app services, datastores)
    comps_by_id = {c.id: c for c in scenario.model.components}
    routing_edges = [r for r in scenario.model.relationships if r.type_key in ("ROUTES_TO", "LOAD_BALANCES", "PROXIES")]
    db_edges = [r for r in scenario.model.relationships if r.type_key in ("READS_FROM", "WRITES_TO", "CALLS", "DEPENDS_ON")]
    base_router_ids = {r.source for r in routing_edges}
    app_ids = [r.target for r in routing_edges]
    if not app_ids:
        app_ids = [c.id for c in scenario.model.components if c.id not in base_router_ids]
    app_ids = list(dict.fromkeys(app_ids))
    db_ids = list(dict.fromkeys(r.target for r in db_edges if r.source in app_ids and r.target not in app_ids and r.target not in base_router_ids))

    # Runtime mutable state (strictly outside base Model!)
    active_populations = [p for p in scenario.populations if p.enabled]
    if not active_populations:
        active_populations = list(build_adaptive_actor_presets())

    primary_router_id = next(iter(sorted(base_router_ids)), scenario.model.components[0].id if scenario.model.components else "")
    pop_frustration: dict[str, float] = {p.id: 0.0 for p in active_populations}
    pop_prev_activity: dict[str, float] = {}
    pop_learned_adapt: dict[str, float] = {p.id: 0.0 for p in active_populations}
    # Retry schedule per population: tick -> list[(attempt_num, count)]
    pop_retry_buckets: dict[str, dict[int, list[tuple[int, int]]]] = {p.id: defaultdict(list) for p in active_populations}
    pop_totals: dict[str, dict[str, int]] = {
        p.id: {"original": 0, "retry": 0, "completed": 0, "failed": 0, "abandoned": 0, "switches": 0}
        for p in active_populations
    }
    pop_dim_init_cache: dict[str, float] = {}
    pop_behavior_overrides: dict[str, dict[str, float]] = defaultdict(dict)
    bp_memory: dict[str, Any] = {}
    inline_expr_cache: dict[str, CompiledFunctionPlan] = {}

    # Marker-driven persistent state toggles (never mutates base Model!)
    marker_failed_comps: set[str] = set()
    marker_cut_rels: set[str] = set()
    prev_unavailable_comps: set[str] = set()
    comp_queues: dict[str, deque[tuple[str, int, int]]] = {c.id: deque() for c in scenario.model.components}
    prev_comp_metrics: dict[str, dict[str, Any]] = {
        c.id: {"availability": "operational", "latency_ms": 30.0, "error_rate_pct": 0.0, "cpu_utilization_pct": 15.0, "queue_length": 0}
        for c in scenario.model.components
    }
    comp_recovered_at: dict[str, int] = {}

    # Accumulators
    frames: list[SimulationTickFrameV2] = []
    checkpoints: list[SimulationCheckpointV2] = []
    cum_orig = cum_retry = cum_comp = cum_fail = cum_abandoned = cum_switches = 0
    peak_queue = 0
    peak_retry_rps = 0.0
    peak_err_pct = 0.0
    peak_util_pct = 0.0
    lat_series: list[float] = []
    events_processed = 0
    bp_eval_ms_box = [0.0]
    actor_ms_acc = 0.0
    topo_ms_acc = 0.0
    heat_ms_acc = 0.0
    last_failure_end_tick: int | None = None
    recovery_time_sec = 0.0
    recovered_after_failure = False

    dt = float(scenario.dt_sec)
    n_ticks = max(1, int(round(scenario.duration_sec / dt)))
    cp_interval_ticks = max(1, int(round(scenario.checkpoint_interval_sec / dt)))
    for tick in range(n_ticks):
        if cancel_token is not None and cancel_token.is_cancelled():
            raise SimulationCancelledError(cancel_token.reason or "cancelled_by_caller")
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        if elapsed_ms > scenario.max_wall_time_ms:
            raise AstValidationError(f"Simulation wall-time budget exceeded ({scenario.max_wall_time_ms} ms).")

        t_sec = round(tick * dt, 4)
        sim_time_ms = Decimal(str(round(t_sec * 1000.0, 3)))
        clock.advance_to(sim_time_ms)

        # Process due point markers from DeterministicEventQueue
        triggered_markers: list[str] = []
        while not ev_queue.is_empty():
            nxt_ev = ev_queue.peek()
            if nxt_ev is None or nxt_ev.occurred_at_ms > sim_time_ms:
                break
            _, _, batch = ev_queue.pop_next_phase()
            for ev in batch:
                events_processed += 1
                pl = ev.payload or {}
                mk_id = str(pl.get("marker_id", ev.event_id))
                triggered_markers.append(mk_id)
                t_ids = list(pl.get("target_ids", ()))
                r_ids = list(pl.get("target_relationship_ids", ()))
                if ev.event_type == "component_failure":
                    marker_failed_comps.update(t_ids)
                elif ev.event_type == "component_recovery":
                    for tid in t_ids:
                        if tid in marker_failed_comps:
                            marker_failed_comps.discard(tid)
                            comp_recovered_at[tid] = tick
                            last_failure_end_tick = tick
                elif ev.event_type == "relation_disconnect":
                    marker_cut_rels.update(r_ids)
                elif ev.event_type == "topology_change":
                    if pl.get("action") == "restore":
                        for rid in r_ids:
                            marker_cut_rels.discard(rid)
                    else:
                        marker_cut_rels.update(r_ids)
                elif ev.event_type == "actor_profile_change":
                    for pid in t_ids:
                        for k, v in pl.items():
                            if k not in ("marker_id", "target_ids", "target_relationship_ids") and isinstance(v, (int, float)):
                                pop_behavior_overrides[pid][k] = float(v)

        # Resolve active Timeline clips honoring track/clip enabled, mute, and solo uniformly!
        active_clips_now = get_active_clips_at_tick(scenario.timeline, t_sec)
        active_clip_ids: set[str] = set()
        cut_rels_tick = set(marker_cut_rels)
        failed_comps_tick = set(marker_failed_comps)
        timeline_signals: dict[str, float] = {}

        for clip in active_clips_now:
            active_clip_ids.add(clip.id)
            if clip.clip_type == "topology_cut":
                cut_rels_tick.update(clip.target_relationship_ids)
                if not clip.target_relationship_ids and clip.target_ids:
                    for rel in scenario.model.relationships:
                        if rel.source in clip.target_ids or rel.target in clip.target_ids:
                            cut_rels_tick.add(rel.id)
            elif clip.clip_type == "component_failure":
                failed_comps_tick.update(clip.target_ids)
            elif clip.clip_type == "custom_signal":
                sig_val = evaluate_clip_value_at_tick(
                    clip,
                    t_sec,
                    noise_library=noise_lib,
                    curve_library=curve_lib,
                    custom_functions=fn_lib,
                    compiled_functions=compiled_fns,
                    seed=scenario.seed,
                )
                timeline_signals[clip.id] = sig_val
                timeline_signals[clip.target_property] = sig_val
                timeline_signals[clip.name] = sig_val

        # Resolve effective capacity & base latency per component using Conflict Resolution
        comp_eff_cap: dict[str, float] = {}
        comp_eff_lat: dict[str, float] = {}
        comp_active_mods: dict[str, list[str]] = defaultdict(list)
        comp_avail_state: dict[str, Literal["operational", "degraded", "unavailable", "recovering"]] = {}
        cur_unavailable_comps: set[str] = set()

        for comp in scenario.model.components:
            cid = comp.id
            p = comp.properties or {}
            base_cap = float(p.get("max_rps", p.get("capacity_rps", 75.0 if cid in app_ids else 260.0)))
            base_lat = float(p.get("base_latency_ms", 25.0 if cid in app_ids else 10.0))

            cap_val, cap_mods = resolve_property_at_tick(
                base_cap, cid, "capacity_rps", t_sec, scenario.timeline,
                noise_library=noise_lib, curve_library=curve_lib, custom_functions=fn_lib,
                compiled_functions=compiled_fns, precomputed_active_clips=active_clips_now, seed=scenario.seed,
            )
            lat_val, lat_mods = resolve_property_at_tick(
                base_lat, cid, "latency_ms", t_sec, scenario.timeline,
                noise_library=noise_lib, curve_library=curve_lib, custom_functions=fn_lib,
                compiled_functions=compiled_fns, precomputed_active_clips=active_clips_now, seed=scenario.seed,
            )
            avail_val, av_mods = resolve_property_at_tick(
                0.0 if cid in failed_comps_tick else 1.0, cid, "availability", t_sec, scenario.timeline,
                noise_library=noise_lib, curve_library=curve_lib, custom_functions=fn_lib,
                compiled_functions=compiled_fns, precomputed_active_clips=active_clips_now, seed=scenario.seed,
            )
            comp_active_mods[cid] = list(dict.fromkeys(cap_mods + lat_mods + av_mods))
            is_down = (cid in failed_comps_tick) or (avail_val <= 0.01)
            if is_down:
                cur_unavailable_comps.add(cid)
                comp_eff_cap[cid] = 0.0
                comp_eff_lat[cid] = 2000.0
                comp_avail_state[cid] = "unavailable"
            else:
                if cid in prev_unavailable_comps:
                    comp_recovered_at[cid] = tick
                    last_failure_end_tick = tick
                    recovered_after_failure = False
                comp_eff_cap[cid] = max(1.0, cap_val)
                comp_eff_lat[cid] = max(1.0, lat_val)
                if cid in comp_recovered_at and (tick - comp_recovered_at[cid]) * dt <= 5.0:
                    comp_avail_state[cid] = "recovering"
                elif cap_val < base_cap * 0.92 or lat_val > base_lat * 1.4:
                    comp_avail_state[cid] = "degraded"
                else:
                    comp_avail_state[cid] = "operational"
        prev_unavailable_comps = cur_unavailable_comps

        # -------------------------------------------------------------------
        # Stage A: Evaluate Actor Populations, Dynamic Dimensions & Blueprints
        # -------------------------------------------------------------------
        t_actor_start = time.perf_counter()
        pop_tick_orig: dict[str, int] = {}
        pop_tick_retry: dict[str, int] = {}
        pop_tick_comp: dict[str, int] = defaultdict(int)
        pop_tick_fail: dict[str, int] = defaultdict(int)
        pop_tick_aband: dict[str, int] = defaultdict(int)
        pop_tick_switch: dict[str, int] = defaultdict(int)
        pop_eff_dims: dict[str, dict[str, float]] = {}
        pop_bp_action_mods: dict[str, dict[str, float]] = {}
        tick_bp_cache: dict[tuple[str, str], dict[str, Any]] = {}

        # Per-component incoming queues of (pop_id, attempt_num, count, is_switch)
        app_incoming_batches: dict[str, list[tuple[str, int, int, bool]]] = defaultdict(list)
        failed_batches_immediate: list[tuple[str, int, int, str]] = []
        cum_switches_local = [0]
        lb_incoming_total: dict[str, int] = defaultdict(int)
        emitters_tick: list[ParticleEmitterDescriptorV2] = []

        # Determine currently healthy routing edges & apps (no hardcoded "lb_1"!)
        active_routing = [r for r in routing_edges if r.id not in cut_rels_tick and comp_avail_state.get(r.source) != "unavailable"]
        healthy_apps_via_lb = [r.target for r in active_routing if comp_avail_state.get(r.target) != "unavailable"]
        healthy_apps_any = [aid for aid in app_ids if comp_avail_state.get(aid) != "unavailable"]
        if not routing_edges:
            healthy_apps_via_lb = list(healthy_apps_any)
        lb_err_prev = float(prev_comp_metrics.get(primary_router_id, {}).get("error_rate_pct", 0.0))
        lb_lat_prev = float(prev_comp_metrics.get(primary_router_id, {}).get("latency_ms", 35.0))

        for pop in active_populations:
            rng_pop = DeterministicPRNG(derive_seed(scenario.seed, "pop_tick", pop.id, tick))
            d_vals: dict[str, float] = {}
            dim_defaults: dict[str, float] = {}
            actor_vars = {
                "frustration": pop_frustration[pop.id],
                "population": float(pop.population_size),
                "latency": lb_lat_prev,
                "error_rate": lb_err_prev,
            }
            for dim in pop.dimensions:
                dim_defaults[dim.id] = float(dim.default_value)
                val = resolve_dimension_value(
                    dim,
                    time_sec=t_sec,
                    dt_sec=dt,
                    seed=scenario.seed,
                    population_id=pop.id,
                    tick=tick,
                    actor_vars=actor_vars,
                    component_metrics=prev_comp_metrics,
                    timeline_signals=timeline_signals,
                    noise_library=noise_lib,
                    curve_library=curve_lib,
                    custom_functions=fn_lib,
                    compiled_functions=compiled_fns,
                    blueprints=bp_lib,
                    compiled_blueprints=compiled_bps,
                    inline_expr_cache=inline_expr_cache,
                    tick_bp_cache=tick_bp_cache,
                    bp_eval_ms_box=bp_eval_ms_box,
                    blueprint_memory=bp_memory,
                    init_cache=pop_dim_init_cache,
                )
                # Apply Timeline clips & point marker overrides for this population!
                val, _ = resolve_property_at_tick(
                    val, pop.id, dim.id, t_sec, scenario.timeline,
                    noise_library=noise_lib, curve_library=curve_lib, custom_functions=fn_lib,
                    compiled_functions=compiled_fns, precomputed_active_clips=active_clips_now, seed=scenario.seed,
                )
                if dim.id in pop_behavior_overrides.get(pop.id, {}):
                    val = max(dim.min_value, min(dim.max_value, pop_behavior_overrides[pop.id][dim.id]))
                d_vals[dim.id] = round(val, 4)
                actor_vars[dim.id] = val
            pop_eff_dims[pop.id] = d_vals

            # Evaluate Population Blueprint AT MOST ONCE per (pop.id, bp_id) per tick!
            bp_retry_mod: float | None = None
            bp_switch_boost = 0.0
            bp_retry_boost = 0.0
            bp_aband_boost = 0.0
            bp_force_backoff = False
            bp_id = pop.state_machine.behavior_blueprint_id
            if bp_id and bp_id in compiled_bps:
                bp_key = (pop.id, bp_id)
                bp_res = tick_bp_cache.get(bp_key)
                if bp_res is None:
                    t_bp = time.perf_counter()
                    bp_res = evaluate_blueprint_plan(
                        compiled_bps[bp_id],
                        BlueprintEvalContext(
                            time_sec=t_sec,
                            dt_sec=dt,
                            seed=derive_seed(scenario.seed, pop.id),
                            actor_vars=actor_vars,
                            component_metrics=prev_comp_metrics,
                            consumer_id=pop.id,
                        ),
                        state_memory=bp_memory,
                        noise_library=noise_lib,
                        curve_library=curve_lib,
                        custom_functions=fn_lib,
                        subgraphs=bp_lib,
                    )
                    bp_eval_ms_box[0] += (time.perf_counter() - t_bp) * 1000.0
                    tick_bp_cache[bp_key] = bp_res
                if isinstance(bp_res["output_value"], (int, float)) and not isinstance(bp_res["output_value"], bool):
                    bp_retry_mod = max(0.0, min(1.0, float(bp_res["output_value"])))
                for act in bp_res.get("emitted_actions", ()):
                    atype = act.get("action")
                    if atype == "change_state":
                        ns = act.get("next_state")
                        if ns == "switching_target":
                            bp_switch_boost += 0.25
                        elif ns == "backoff":
                            bp_force_backoff = True
                        elif ns == "frustrated":
                            pop_frustration[pop.id] = min(1.0, pop_frustration[pop.id] + 0.15)
                        elif ns == "abandoned":
                            bp_aband_boost += 0.25
                        elif ns == "retrying":
                            bp_retry_boost += 0.20
                    elif atype == "request_retry":
                        bp_retry_boost += 0.25
                    elif atype == "abandon_action":
                        bp_aband_boost += 0.35
            pop_bp_action_mods[pop.id] = {
                "retry_boost": bp_retry_boost,
                "aband_boost": bp_aband_boost,
                "force_backoff": 1.0 if bp_force_backoff else 0.0,
            }

            # Original demand rate driven by Activity, Frequency, Burstiness, Predictability,
            # Consistency, Noise Sensitivity, Temporal Correlation, Behavioral Variability & Timeline traffic clips
            base_rate, _ = resolve_property_at_tick(
                pop.base_request_rate_rps, pop.id, "request_rate_rps", t_sec, scenario.timeline,
                noise_library=noise_lib, curve_library=curve_lib, custom_functions=fn_lib,
                compiled_functions=compiled_fns, precomputed_active_clips=active_clips_now, seed=scenario.seed,
            )
            raw_activity = d_vals.get("activity", 0.65)
            temp_corr = d_vals.get("temporal_correlation", 0.45)
            prev_act = pop_prev_activity.get(pop.id, raw_activity)
            activity = max(0.0, min(1.0, temp_corr * prev_act + (1.0 - temp_corr) * raw_activity))
            pop_prev_activity[pop.id] = activity

            freq_val = d_vals.get("frequency", dim_defaults.get("frequency", 0.15))
            freq_default = max(0.01, dim_defaults.get("frequency", 0.15))
            freq_scale = max(0.1, min(8.0, freq_val / freq_default))

            burst = d_vals.get("burstiness", 0.2)
            pred = d_vals.get("predictability", 0.65)
            consistency = d_vals.get("consistency", 0.70)
            noise_lvl = d_vals.get("noise_level", 0.20)
            behav_var = d_vals.get("behavioral_variability", 0.20)
            skill = d_vals.get("technical_skill", 0.5)
            client_err_p = d_vals.get("error_probability", 0.01) * max(0.2, 1.2 - skill)

            # Burst & noise modulation dampened by predictability & consistency
            dispersion = (1.0 - 0.45 * pred) * (1.15 - 0.5 * consistency) * (0.85 + 0.5 * behav_var)
            burst_spike = 1.0 + (burst * dispersion * max(0.0, rng_pop.normal(0.0, 0.45)))
            noise_jitter = 1.0 + (noise_lvl * rng_pop.normal(0.0, 0.22))
            expected_lam = max(
                0.0,
                min(
                    pop.capabilities.max_requests_per_sec_cap * dt,
                    base_rate * freq_scale * (0.4 + 0.9 * activity) * burst_spike * max(0.3, noise_jitter) * dt,
                ),
            )
            orig_n = int(round(expected_lam)) if pop.granularity == SimulationGranularity.AGGREGATE else rng_pop.poisson(expected_lam)

            # Due retries scheduled for this tick
            due_entries = pop_retry_buckets[pop.id].pop(tick, [])
            retry_n = sum(cnt for _, cnt in due_entries)
            pop_tick_orig[pop.id] = orig_n
            pop_tick_retry[pop.id] = retry_n
            cum_orig += orig_n
            cum_retry += retry_n
            pop_totals[pop.id]["original"] += orig_n
            pop_totals[pop.id]["retry"] += retry_n

            # Emit Actor Population particle source
            if orig_n > 0:
                valid_pref_target = next((tid for tid in pop.preferences.target_weights.keys() if tid in comps_by_id), None)
                primary_target = valid_pref_target or primary_router_id
                emitters_tick.append(
                    ParticleEmitterDescriptorV2(
                        emitter_kind="actor_population",
                        source_id=pop.id,
                        target_id=primary_target,
                        population_id=pop.id,
                        flow_kind="actor_activity",
                        rate_rps=round(orig_n / dt, 2),
                        latency_ms=lb_lat_prev,
                    )
                )

            # Client-side malformed requests driven by error_probability & technical_skill
            malformed_n = int(round(orig_n * client_err_p)) if orig_n > 0 else 0
            valid_orig_n = max(0, orig_n - malformed_n)
            if malformed_n > 0:
                pop_tick_fail[pop.id] += malformed_n
                pop_tick_aband[pop.id] += malformed_n
                cum_fail += malformed_n
                cum_abandoned += malformed_n
                pop_totals[pop.id]["failed"] += malformed_n
                pop_totals[pop.id]["abandoned"] += malformed_n

            # Route valid original + due retry requests into targets (adaptive switching + risk_tolerance + learning_rate + target_weights!)
            adapt = d_vals.get("adaptability", 0.3)
            decision_acc = d_vals.get("decision_accuracy", 0.75)
            risk_tol = d_vals.get("risk_tolerance", 0.40)
            learn_rate = d_vals.get("learning_rate", 0.15)
            degraded_present = any(comp_avail_state.get(aid) == "degraded" for aid in app_ids)
            if lb_err_prev > 10.0 or len(healthy_apps_via_lb) < len(app_ids) or degraded_present:
                pop_learned_adapt[pop.id] = min(0.35, pop_learned_adapt[pop.id] + learn_rate * 0.05)
            else:
                pop_learned_adapt[pop.id] = max(0.0, pop_learned_adapt[pop.id] - 0.02)

            can_switch = pop.capabilities.can_switch_target and pop.policy.allow_fallback_targets
            under_stress = lb_err_prev > 10.0 or len(healthy_apps_via_lb) < len(app_ids) or (degraded_present and risk_tol < 0.7)
            risk_dampen = max(0.35, 1.15 - 0.55 * risk_tol)
            switch_prob = (
                min(0.85, ((adapt + pop_learned_adapt[pop.id]) * decision_acc * risk_dampen + bp_switch_boost) * (1.0 if under_stress else 0.1))
                if can_switch
                else 0.0
            )
            pref_weights = pop.preferences.target_weights

            for attempt_num, count in [(0, valid_orig_n), *due_entries]:
                if count <= 0:
                    continue
                fb_candidates = [tid for tid in pop.fallback_target_ids if tid in comps_by_id and comp_avail_state.get(tid) != "unavailable"]
                if not fb_candidates:
                    fb_candidates = healthy_apps_any
                switched_n = int(round(count * switch_prob)) if (switch_prob > 0.05 and fb_candidates) else 0
                normal_n = count - switched_n

                if switched_n > 0:
                    pop_tick_switch[pop.id] += switched_n
                    cum_switches_local[0] += switched_n
                    pop_totals[pop.id]["switches"] += switched_n
                    per_fb = switched_n // len(fb_candidates)
                    rem_fb = switched_n % len(fb_candidates)
                    for idx_t, tid in enumerate(fb_candidates):
                        c_n = per_fb + (1 if idx_t < rem_fb else 0)
                        if c_n > 0:
                            app_incoming_batches[tid].append((pop.id, attempt_num, c_n, True))
                    emitters_tick.append(
                        ParticleEmitterDescriptorV2(
                            emitter_kind="actor_population",
                            source_id=pop.id,
                            target_id=fb_candidates[0],
                            population_id=pop.id,
                            flow_kind="target_switch",
                            rate_rps=round(switched_n / dt, 2),
                            latency_ms=comp_eff_lat.get(fb_candidates[0], 35.0),
                        )
                    )

                if normal_n > 0:
                    if primary_router_id and primary_router_id in base_router_ids:
                        lb_incoming_total[primary_router_id] += normal_n
                    if not healthy_apps_via_lb:
                        failed_batches_immediate.append((pop.id, attempt_num, normal_n, "unavailable"))
                    else:
                        # Capacity- and preference-weighted split across healthy apps behind LB
                        app_w = {
                            aid: max(1.0, comp_eff_cap.get(aid, 75.0)) * max(0.1, float(pref_weights.get(aid, 1.0)))
                            for aid in healthy_apps_via_lb
                        }
                        total_w = sum(app_w.values())
                        assigned = 0
                        for idx_a, aid in enumerate(healthy_apps_via_lb):
                            if idx_a == len(healthy_apps_via_lb) - 1:
                                share = normal_n - assigned
                            else:
                                share = int(round(normal_n * (app_w[aid] / total_w)))
                                share = min(share, normal_n - assigned)
                            assigned += share
                            if share > 0:
                                app_incoming_batches[aid].append((pop.id, attempt_num, share, False))

            # Store effective Blueprint retry override for failure reaction step below
            if bp_retry_mod is not None:
                d_vals["retry_tendency"] = round(bp_retry_mod, 4)

        cum_switches += cum_switches_local[0]
        actor_ms_acc += (time.perf_counter() - t_actor_start) * 1000.0

        # -------------------------------------------------------------------
        # Stage B: Queueing, Capacity Service, Timeout, DB Bottleneck & Failure Reactions
        # -------------------------------------------------------------------
        t_topo_start = time.perf_counter()
        comp_incoming_rps: dict[str, float] = defaultdict(float)
        comp_completed_rps: dict[str, float] = defaultdict(float)
        comp_failed_rps: dict[str, float] = defaultdict(float)
        comp_latency_ms: dict[str, float] = {}
        comp_p95_ms: dict[str, float] = {}

        # DB effective capacity (downstream bottleneck if DB degraded or failed)
        db_total_cap = sum(comp_eff_cap.get(did, 260.0) * dt for did in db_ids if comp_avail_state.get(did) != "unavailable") if db_ids else 1e9
        db_remaining = int(round(db_total_cap)) if db_ids else 10**9

        tick_failed_batches: list[tuple[str, int, int, str]] = list(failed_batches_immediate)

        # Drain apps
        for aid in app_ids:
            q = comp_queues[aid]
            in_batches = app_incoming_batches.get(aid, ())
            in_total = sum(cnt for _, _, cnt, _ in in_batches)
            comp_incoming_rps[aid] = float(in_total)

            if comp_avail_state.get(aid) == "unavailable":
                # Flush existing queue + incoming as failed
                while q:
                    p_id, att, cnt = q.popleft()
                    tick_failed_batches.append((p_id, att, cnt, "unavailable"))
                    comp_failed_rps[aid] += cnt
                for p_id, att, cnt, _ in in_batches:
                    tick_failed_batches.append((p_id, att, cnt, "unavailable"))
                    comp_failed_rps[aid] += cnt
                comp_latency_ms[aid] = 2000.0
                comp_p95_ms[aid] = 2000.0
                continue

            # Enqueue incoming up to queue_limit; overflow drops immediately
            cur_q_len = sum(cnt for _, _, cnt in q)
            for p_id, att, cnt, _ in in_batches:
                room = max(0, scenario.queue_limit - cur_q_len)
                accepted = min(cnt, room)
                dropped = cnt - accepted
                if accepted > 0:
                    q.append((p_id, att, accepted))
                    cur_q_len += accepted
                if dropped > 0:
                    tick_failed_batches.append((p_id, att, dropped, "queue_overflow"))
                    comp_failed_rps[aid] += dropped

            # Serve up to min(app capacity * dt, remaining DB capacity)
            cap_int = max(1, int(round(comp_eff_cap[aid] * dt)))
            servable = min(cap_int, db_remaining)
            served = 0
            while q and served < servable:
                p_id, att, cnt = q.popleft()
                take = min(cnt, servable - served)
                rem = cnt - take
                served += take
                pop_tick_comp[p_id] += take
                cum_comp += take
                pop_totals[p_id]["completed"] += take
                if rem > 0:
                    q.appendleft((p_id, att, rem))
            if db_ids:
                db_remaining = max(0, db_remaining - served)
            comp_completed_rps[aid] = float(served)

            # Timeout tail in queue exceeding timeout_sec * capacity
            rem_q = sum(cnt for _, _, cnt in q)
            timeout_cap = max(1, int(round(cap_int * 1.6)))
            if rem_q > timeout_cap:
                to_drop = rem_q - timeout_cap
                dropped_acc = 0
                while q and dropped_acc < to_drop:
                    p_id, att, cnt = q.pop()
                    d_now = min(cnt, to_drop - dropped_acc)
                    if cnt > d_now:
                        q.append((p_id, att, cnt - d_now))
                    dropped_acc += d_now
                    tick_failed_batches.append((p_id, att, d_now, "timeout"))
                    comp_failed_rps[aid] += d_now

            rem_q = sum(cnt for _, _, cnt in q)
            util = min(1.0, (served + rem_q) / max(1.0, float(cap_int)))
            q_wait_ms = (rem_q / max(1.0, float(cap_int))) * 1000.0
            base_l = comp_eff_lat[aid]
            lat = base_l + q_wait_ms + (util ** 2) * 55.0
            comp_latency_ms[aid] = round(lat, 2)
            comp_p95_ms[aid] = round(lat * (1.2 + 0.55 * util), 2)

        # Populate DB and LB aggregate metrics
        total_app_comp = sum(comp_completed_rps.get(aid, 0.0) for aid in app_ids)
        total_app_fail = sum(comp_failed_rps.get(aid, 0.0) for aid in app_ids) + sum(cnt for _, _, cnt, _ in failed_batches_immediate)
        for did in db_ids:
            share = total_app_comp / max(1, len(db_ids))
            comp_incoming_rps[did] = share
            comp_completed_rps[did] = share if comp_avail_state.get(did) != "unavailable" else 0.0
            comp_failed_rps[did] = 0.0 if comp_avail_state.get(did) != "unavailable" else share
            d_util = min(1.0, share / max(1.0, comp_eff_cap[did]))
            comp_latency_ms[did] = round(comp_eff_lat[did] + (d_util ** 2) * 35.0, 2)
            comp_p95_ms[did] = round(comp_latency_ms[did] * 1.25, 2)

        for lbid in base_router_ids:
            in_lb = float(lb_incoming_total.get(lbid, 0))
            comp_incoming_rps[lbid] = in_lb
            comp_completed_rps[lbid] = total_app_comp
            comp_failed_rps[lbid] = total_app_fail
            avg_app_lat = sum(comp_latency_ms.get(aid, 30.0) for aid in app_ids) / max(1, len(app_ids))
            comp_latency_ms[lbid] = round(comp_eff_lat[lbid] + avg_app_lat, 2)
            comp_p95_ms[lbid] = round(max((comp_p95_ms.get(aid, 35.0) for aid in app_ids), default=35.0) + comp_eff_lat[lbid], 2)

        # Process failed attempts via Actor State Machine (Retrying / Backoff / Frustrated / Abandoned)
        pop_by_id = {p.id: p for p in active_populations}
        for p_id, att_num, cnt, reason in tick_failed_batches:
            if cnt <= 0:
                continue
            pop = pop_by_id[p_id]
            d_vals = pop_eff_dims[p_id]
            pop_tick_fail[p_id] += cnt
            cum_fail += cnt
            pop_totals[p_id]["failed"] += cnt

            persistence = d_vals.get("persistence", 0.6)
            patience = d_vals.get("patience", 15.0)
            reaction_t = d_vals.get("reaction_time", 1.2)
            retry_tend = d_vals.get("retry_tendency", 0.6)
            aband_tend = d_vals.get("abandonment_tendency", 0.15)
            frust_rate = d_vals.get("frustration_accumulation", 0.25)

            # Elevate frustration smoothly on error/timeout
            frust_delta = frust_rate * (0.14 if reason == "timeout" else 0.10) * (15.0 / max(2.0, patience))
            pop_frustration[p_id] = min(1.0, pop_frustration[p_id] + frust_delta)

            # Persistence directly controls effective retry ceiling & continuation probability!
            eff_max_retries = max(0, int(round(pop.policy.retry_policy.max_retries * (0.4 + 1.2 * persistence))))
            if att_num >= eff_max_retries or tick >= n_ticks - 1:
                pop_tick_aband[p_id] += cnt
                cum_abandoned += cnt
                pop_totals[p_id]["abandoned"] += cnt
                continue

            # Weighted state-machine split between Retry/Backoff vs Abandonment (with Blueprint action modifiers!)
            bp_mods = pop_bp_action_mods.get(p_id, {})
            eff_retry_p = max(0.0, min(0.98, retry_tend * (0.55 + 0.65 * persistence) * (1.0 - 0.55 * pop_frustration[p_id]) + bp_mods.get("retry_boost", 0.0)))
            eff_aband_p = max(0.02, min(1.0, aband_tend + 0.50 * pop_frustration[p_id] + bp_mods.get("aband_boost", 0.0)))
            retry_ratio = eff_retry_p / max(1e-6, eff_retry_p + eff_aband_p)
            n_retry = int(round(cnt * retry_ratio))
            n_aband = cnt - n_retry

            if n_aband > 0:
                pop_tick_aband[p_id] += n_aband
                cum_abandoned += n_aband
                pop_totals[p_id]["abandoned"] += n_aband

            if n_retry > 0:
                # Compute retry delay: Custom Function tile if bound, else RetryPolicy + reaction_time
                rp = pop.policy.retry_policy
                delay_sec = rp.base_delay_sec
                if pop.retry_delay_function_id and pop.retry_delay_function_id in compiled_fns:
                    delay_sec = evaluate_compiled_expression(
                        compiled_fns[pop.retry_delay_function_id],
                        {"attempt": float(att_num + 1), "t": t_sec, "latency": lb_lat_prev, "persistence": persistence},
                        noise_library=noise_lib,
                        curve_library=curve_lib,
                        consumer_id=f"retry:{p_id}",
                        seed=scenario.seed,
                    )
                elif rp.strategy == RetryStrategyKind.EXPONENTIAL_BACKOFF or bp_mods.get("force_backoff", 0.0) > 0.5:
                    delay_sec = min(rp.max_delay_sec, rp.base_delay_sec * (rp.retry_multiplier ** min(att_num, 6)))
                elif rp.strategy == RetryStrategyKind.LINEAR_BACKOFF:
                    delay_sec = min(rp.max_delay_sec, rp.base_delay_sec * (att_num + 1))

                # Incorporate reaction_time & jitter (scaled to discrete tick steps of `dt`)
                rng_j = DeterministicPRNG(derive_seed(scenario.seed, "jitter", p_id, tick, att_num))
                jitter = (1.0 + rng_j.uniform(-rp.jitter_ratio, rp.jitter_ratio)) if rp.jitter_ratio > 0 else 1.0
                eff_delay_ticks = max(1, int(round(((delay_sec + 0.25 * reaction_t) * jitter) / dt)))
                due_tick = tick + eff_delay_ticks
                # Always enqueue in retry bucket (buckets past n_ticks remain counted in final_pending for exact conservation)
                pop_retry_buckets[p_id][due_tick].append((att_num + 1, n_retry))

        # Decay frustration gently when error rate is low
        for pop in active_populations:
            if pop_tick_fail[pop.id] == 0:
                pop_frustration[pop.id] = max(0.0, pop_frustration[pop.id] - 0.08)

        topo_ms_acc += (time.perf_counter() - t_topo_start) * 1000.0

        # -------------------------------------------------------------------
        # Stage C: Heatmap V2 Metrics (13 metrics) & Multi-Emitter Particle V2 Descriptors
        # -------------------------------------------------------------------
        t_heat_start = time.perf_counter()
        comp_snaps: dict[str, ComponentTickSnapshotV2] = {}
        tick_q_len = sum(sum(cnt for _, _, cnt in q) for q in comp_queues.values())
        peak_queue = max(peak_queue, tick_q_len)

        for comp in scenario.model.components:
            cid = comp.id
            inc = comp_incoming_rps.get(cid, 0.0)
            cmp_r = comp_completed_rps.get(cid, 0.0)
            fld = comp_failed_rps.get(cid, 0.0)
            q_len = sum(cnt for _, _, cnt in comp_queues[cid])
            cap = max(1.0, comp_eff_cap.get(cid, 75.0))
            st = comp_avail_state[cid]
            avail_pct = {"operational": 100.0, "recovering": 75.0, "degraded": 55.0, "unavailable": 0.0}[st]
            cpu_u = 0.0 if st == "unavailable" else min(100.0, round(100.0 * (cmp_r + 0.4 * q_len) / cap, 2))
            mem_u = 0.0 if st == "unavailable" else min(100.0, round(25.0 + 0.55 * cpu_u + 0.25 * (100.0 * q_len / max(1, scenario.queue_limit)), 2))
            net_u = 0.0 if st == "unavailable" else min(100.0, round(100.0 * inc / max(1.0, cap * 1.4), 2))
            q_sat = min(100.0, round(100.0 * q_len / max(1, scenario.queue_limit), 2))
            err_pct = 100.0 if st == "unavailable" and inc > 0 else round(100.0 * fld / max(1.0, cmp_r + fld), 2)
            lat = comp_latency_ms.get(cid, comp_eff_lat.get(cid, 20.0))
            p95 = comp_p95_ms.get(cid, lat * 1.2)
            peak_util_pct = max(peak_util_pct, cpu_u)

            fail_impact = round(min(100.0, (100.0 - avail_pct) * 0.65 + err_pct * 0.55), 2)
            rec_score = 100.0 if st == "operational" else (65.0 if st == "recovering" else (35.0 if st == "degraded" else 0.0))
            risk_score = round(min(100.0, 0.35 * spof_scores[cid] + 0.35 * err_pct + 0.30 * cpu_u), 2)

            # Explicit DataPresenceState: unavailable nodes report NOT_APPLICABLE for active CPU/Memory (NO DATA vs 0!)
            metrics_map: dict[str, HeatmapMetricValue] = {
                "cpu_utilization": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "%") if st == "unavailable" else HeatmapMetricValue.present(cpu_u, "%"),
                "memory_utilization": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "%") if st == "unavailable" else HeatmapMetricValue.present(mem_u, "%"),
                "network_utilization": HeatmapMetricValue.present(net_u, "%"),
                "request_density": HeatmapMetricValue.present(inc, "rps"),
                "latency_ms": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "ms") if st == "unavailable" else HeatmapMetricValue.present(lat, "ms"),
                "error_rate": HeatmapMetricValue.present(err_pct, "%"),
                "queue_saturation": HeatmapMetricValue.present(q_sat, "%"),
                "availability": HeatmapMetricValue.present(avail_pct, "%"),
                "failure_impact": HeatmapMetricValue.present(fail_impact, "%"),
                "blast_radius": HeatmapMetricValue.present(blast_scores[cid], "%"),
                "spof": HeatmapMetricValue.present(spof_scores[cid], "score"),
                "risk": HeatmapMetricValue.present(risk_score, "%"),
                "recovery_status": HeatmapMetricValue.present(rec_score, "score"),
            }
            comp_snaps[cid] = ComponentTickSnapshotV2(
                component_id=cid,
                availability=st,
                capacity_rps=round(comp_eff_cap[cid], 2),
                incoming_rps=round(inc, 2),
                completed_rps=round(cmp_r, 2),
                failed_rps=round(fld, 2),
                queue_length=q_len,
                queue_saturation_pct=q_sat,
                latency_ms=round(lat, 2),
                p95_latency_ms=round(p95, 2),
                error_rate_pct=err_pct,
                cpu_utilization_pct=cpu_u,
                memory_utilization_pct=mem_u,
                network_utilization_pct=net_u,
                active_modifier_ids=tuple(comp_active_mods[cid]),
                metrics=metrics_map,
            )
            prev_comp_metrics[cid] = {
                "availability": st,
                "latency_ms": lat,
                "error_rate_pct": err_pct,
                "cpu_utilization_pct": cpu_u,
                "queue_length": q_len,
            }

            # Component & Event emitters for Particle System V2
            if st == "unavailable":
                emitters_tick.append(ParticleEmitterDescriptorV2(emitter_kind="event", source_id=cid, target_id=cid, flow_kind="failure", rate_rps=max(8.0, fld), latency_ms=2000.0))
            elif st == "recovering":
                emitters_tick.append(ParticleEmitterDescriptorV2(emitter_kind="event", source_id=cid, target_id=cid, flow_kind="recovery", rate_rps=12.0, latency_ms=lat))
            elif fld > 0:
                emitters_tick.append(ParticleEmitterDescriptorV2(emitter_kind="component", source_id=cid, target_id=cid, flow_kind="timeout", rate_rps=fld, latency_ms=lat))

        # Relation emitters
        for rel in scenario.model.relationships:
            if rel.id in cut_rels_tick:
                continue
            tgt = comp_snaps.get(rel.target)
            if tgt is None:
                continue
            if tgt.completed_rps > 0:
                emitters_tick.append(
                    ParticleEmitterDescriptorV2(
                        emitter_kind="relation",
                        source_id=rel.source,
                        target_id=rel.target,
                        relationship_id=rel.id,
                        flow_kind="http_request" if rel.source in base_router_ids else "service_comm",
                        rate_rps=tgt.completed_rps,
                        latency_ms=tgt.latency_ms,
                    )
                )
            if tgt.failed_rps > 0:
                emitters_tick.append(
                    ParticleEmitterDescriptorV2(
                        emitter_kind="relation",
                        source_id=rel.source,
                        target_id=rel.target,
                        relationship_id=rel.id,
                        flow_kind="retry" if sum(pop_tick_retry.values()) > 0 else "timeout",
                        rate_rps=tgt.failed_rps,
                        latency_ms=tgt.latency_ms,
                    )
                )

        # Build Population Tick Snapshots with explicit State Machine counts
        pop_snaps: dict[str, PopulationTickSnapshotV2] = {}
        tick_pending_total = tick_q_len
        for pop in active_populations:
            sched_pending = sum(cnt for bkt in pop_retry_buckets[pop.id].values() for _, cnt in bkt)
            in_q_pop = sum(cnt for q in comp_queues.values() for pid_q, _, cnt in q if pid_q == pop.id)
            tick_pending_total += sched_pending
            n_size = pop.population_size
            frust = pop_frustration[pop.id]
            active_est = min(n_size, max(0, int(round(n_size * pop_eff_dims[pop.id].get("activity", 0.65)))))
            retrying_est = min(active_est, pop_tick_retry[pop.id] + sched_pending)
            backoff_est = int(round(retrying_est * (0.55 if pop.policy.retry_policy.strategy == RetryStrategyKind.EXPONENTIAL_BACKOFF else 0.1)))
            frust_est = min(active_est, int(round(active_est * frust)))
            switch_est = min(active_est, pop_tick_switch[pop.id])
            aband_est = min(n_size, pop_tick_aband[pop.id])
            comp_est = min(n_size, pop_tick_comp[pop.id])
            wait_est = min(active_est, in_q_pop)
            idle_est = max(0, n_size - active_est)

            pop_snaps[pop.id] = PopulationTickSnapshotV2(
                population_id=pop.id,
                name=pop.name,
                role=pop.role.value,
                original_requests=pop_tick_orig[pop.id],
                retry_requests=pop_tick_retry[pop.id],
                completed_requests=pop_tick_comp[pop.id],
                failed_attempts=pop_tick_fail[pop.id],
                abandoned_requests=pop_tick_aband[pop.id],
                target_switches=pop_tick_switch[pop.id],
                pending_requests=sched_pending + in_q_pop,
                frustration=round(frust, 4),
                effective_dimensions=pop_eff_dims[pop.id],
                state_counts={
                    "idle": idle_est,
                    "active": active_est,
                    "waiting": wait_est,
                    "executing": max(0, active_est - wait_est - retrying_est),
                    "evaluating": min(active_est, pop_tick_fail[pop.id]),
                    "retrying": max(0, retrying_est - backoff_est),
                    "backoff": backoff_est,
                    "frustrated": frust_est,
                    "switching_target": switch_est,
                    "abandoned": aband_est,
                    "completed": comp_est,
                },
            )
            if pop_tick_aband[pop.id] > 0:
                valid_pref_target = next((tid for tid in pop.preferences.target_weights.keys() if tid in comps_by_id), None)
                emitters_tick.append(
                    ParticleEmitterDescriptorV2(
                        emitter_kind="actor_population",
                        source_id=pop.id,
                        target_id=valid_pref_target or primary_router_id,
                        population_id=pop.id,
                        flow_kind="abandoned",
                        rate_rps=round(pop_tick_aband[pop.id] / dt, 2),
                        latency_ms=lb_lat_prev,
                    )
                )

        tick_orig = sum(pop_tick_orig.values())
        tick_retry = sum(pop_tick_retry.values())
        tick_comp = sum(pop_tick_comp.values())
        tick_fail = sum(pop_tick_fail.values())
        tick_aband = sum(pop_tick_aband.values())
        tick_switch = sum(pop_tick_switch.values())
        tick_err_pct = round(100.0 * tick_fail / max(1, tick_comp + tick_fail), 2)
        lb_snap = comp_snaps.get(primary_router_id) if primary_router_id in base_router_ids else None
        tick_lat = lb_snap.latency_ms if lb_snap else round(sum(c.latency_ms for c in comp_snaps.values()) / max(1, len(comp_snaps)), 2)
        tick_p95 = lb_snap.p95_latency_ms if lb_snap else round(tick_lat * 1.3, 2)

        peak_retry_rps = max(peak_retry_rps, round(tick_retry / dt, 2))
        peak_err_pct = max(peak_err_pct, tick_err_pct)
        lat_series.append(tick_lat)

        if last_failure_end_tick is not None and not recovered_after_failure and tick >= last_failure_end_tick:
            if tick_err_pct < 5.0 and tick_q_len <= 10:
                recovery_time_sec = round((tick - last_failure_end_tick) * dt, 2)
                recovered_after_failure = True

        frames.append(
            SimulationTickFrameV2(
                tick=tick,
                time_sec=t_sec,
                original_requests=tick_orig,
                retry_requests=tick_retry,
                completed_requests=tick_comp,
                failed_attempts=tick_fail,
                abandoned_requests=tick_aband,
                target_switches=tick_switch,
                pending_requests=tick_pending_total,
                queue_length=tick_q_len,
                throughput_rps=round(tick_comp / dt, 2),
                latency_ms=tick_lat,
                p95_latency_ms=tick_p95,
                error_rate_pct=tick_err_pct,
                active_clip_ids=tuple(sorted(active_clip_ids)),
                triggered_marker_ids=tuple(triggered_markers),
                populations=pop_snaps,
                components=comp_snaps,
                emitters=tuple(emitters_tick),
            )
        )

        # Deterministic checkpoint capture
        if tick % cp_interval_ticks == 0 or tick == n_ticks - 1:
            checkpoints.append(
                SimulationCheckpointV2(
                    tick=tick,
                    time_sec=t_sec,
                    cum_original=cum_orig,
                    cum_retry=cum_retry,
                    cum_completed=cum_comp,
                    cum_failed=cum_fail,
                    cum_abandoned=cum_abandoned,
                    pop_frustration={k: round(v, 4) for k, v in pop_frustration.items()},
                    pop_retry_queues={
                        pid: [(dtk, att, cnt) for dtk, items in sorted(bkts.items()) for att, cnt in items]
                        for pid, bkts in pop_retry_buckets.items()
                    },
                    comp_queues={cid: sum(cnt for _, _, cnt in q) for cid, q in comp_queues.items()},
                )
            )
        heat_ms_acc += (time.perf_counter() - t_heat_start) * 1000.0

    # Conservation verification across ALL populations
    final_q_len = sum(sum(cnt for _, _, cnt in q) for q in comp_queues.values())
    final_sched_retry = sum(cnt for bkts in pop_retry_buckets.values() for items in bkts.values() for _, cnt in items)
    final_pending = final_q_len + final_sched_retry
    total_attempts = cum_orig + cum_retry
    req_cons_ok = (cum_orig == cum_comp + cum_abandoned + final_pending)
    att_cons_ok = (total_attempts == cum_comp + cum_fail + final_q_len)

    sorted_lat = sorted(lat_series)
    avg_lat = round(sum(lat_series) / max(1, len(lat_series)), 2)
    p95_lat = round(sorted_lat[min(len(sorted_lat) - 1, int(math.ceil(0.95 * len(sorted_lat))) - 1)], 2) if sorted_lat else 0.0
    post_sig = compute_model_domain_signature(scenario.model)
    total_wall_ms = (time.perf_counter() - t_start) * 1000.0

    # Build Radar spectra with final observed dimension values
    last_frame = frames[-1] if frames else None
    radar_map = {
        pop.id: compute_radar_spectrum(
            pop,
            current_values=last_frame.populations[pop.id].effective_dimensions if (last_frame and pop.id in last_frame.populations) else None,
            seed=scenario.seed,
        )
        for pop in active_populations
    }

    return PlaygroundV2Result(
        scenario_id=scenario.id,
        scenario_name=scenario.name,
        seed=scenario.seed,
        duration_sec=scenario.duration_sec,
        summary=PlaygroundV2Summary(
            total_original_requests=cum_orig,
            total_retry_requests=cum_retry,
            total_attempts=total_attempts,
            total_completed_requests=cum_comp,
            total_failed_attempts=cum_fail,
            total_abandoned_requests=cum_abandoned,
            total_target_switches=cum_switches,
            final_pending_requests=final_pending,
            final_queue_length=final_q_len,
            peak_queue_length=peak_queue,
            peak_retry_rps=round(peak_retry_rps, 2),
            peak_error_rate_pct=round(peak_err_pct, 2),
            avg_throughput_rps=round(cum_comp / max(1.0, float(scenario.duration_sec)), 2),
            avg_latency_ms=avg_lat,
            p95_latency_ms=p95_lat,
            peak_utilization_pct=round(peak_util_pct, 2),
            recovery_time_sec=round(recovery_time_sec, 2),
            request_conservation_ok=req_cons_ok,
            attempt_conservation_ok=att_cons_ok,
            base_domain_signature=base_sig,
            post_domain_signature=post_sig,
            base_snapshot_immutable=(base_sig == post_sig),
            population_totals={pid: dict(tots) for pid, tots in pop_totals.items()},
        ),
        performance=SimulationPerformanceBreakdownV2(
            compile_ms=round(compile_ms, 3),
            blueprint_eval_ms=round(bp_eval_ms_box[0], 3),
            actor_model_ms=round(max(0.0, actor_ms_acc - bp_eval_ms_box[0]), 3),
            topology_queue_ms=round(topo_ms_acc, 3),
            heatmap_metrics_ms=round(heat_ms_acc, 3),
            total_wall_ms=round(total_wall_ms, 3),
            events_processed=events_processed,
            checkpoints_captured=len(checkpoints),
        ),
        radar_spectra=radar_map,
        frames=tuple(frames),
        checkpoints=tuple(checkpoints),
    )


# ---------------------------------------------------------------------------
# 3. Reference Experiment A: Adaptive Actor Behavior (Section 21)
# ---------------------------------------------------------------------------

def build_adaptive_actor_experiment(seed: int = 42, duration_sec: int = 120) -> PlaygroundScenarioV2:
    """Reference Experiment A: Standard User + Power User (Blueprint) + API Client + Custom retry_delay tile."""
    model = build_retry_storm_model(RetryStormParams(seed=seed))
    standard_user, power_user, api_client = build_adaptive_actor_presets()

    # Shared Procedural Noise Sources
    noise_sources = (
        NamedNoiseSource(
            id="activity_wave",
            name="Activity Wave (Perlin)",
            description="Smooth temporal modulation shared by Standard User activity function.",
            spec=NoiseGeneratorSpec(kind=NoiseKind.PERLIN, mode=NoiseMode.TEMPORAL, amplitude=0.14, frequency=0.06, seed=seed),
            duration_sec=float(duration_sec),
            sharing_mode="shared_signal",
        ),
        NamedNoiseSource(
            id="network_jitter",
            name="Network Latency Jitter (Burst)",
            description="Independent per-component burst disturbance on network latency.",
            spec=NoiseGeneratorSpec(kind=NoiseKind.BURST, mode=NoiseMode.TEMPORAL, amplitude=18.0, frequency=0.16, seed=seed + 7),
            duration_sec=float(duration_sec),
            sharing_mode="independent_stream",
        ),
    )

    # Custom Mathematical Function: retry_delay(attempt) = min(16, 2 ^ min(attempt, 4))
    retry_delay_fn = CustomExpressionSpec(
        id="retry_delay",
        name="Adaptive Retry Delay",
        description="Exponential backoff delay capped at 16s; usable as a Blueprint tile & actor policy.",
        version=1,
        expression="min(16, 2 ^ min(attempt, 4))",
        arguments=(
            FunctionArgumentSpec(name="attempt", port_type="integer", unit="1", default=1.0, min_value=0.0, max_value=12.0),
        ),
        return_type="duration",
        return_unit="s",
        min_output=0.5,
        max_output=16.0,
        test_cases=(
            FunctionTestCase(name="Attempt 1 -> 2s", inputs={"attempt": 1}, expected=2.0),
            FunctionTestCase(name="Attempt 2 -> 4s", inputs={"attempt": 2}, expected=4.0),
            FunctionTestCase(name="Attempt 5 -> 16s cap", inputs={"attempt": 5}, expected=16.0),
        ),
    )

    activity_fn = CustomExpressionSpec(
        id="business_hours_traffic",
        name="Business Hours Traffic",
        description="Periodic activity wave with bounded noise.",
        version=1,
        expression="clamp(0.55 + 0.25 * sin(t / 18) + noise('activity_wave', t), 0.15, 1.0)",
        arguments=(
            FunctionArgumentSpec(name="t", port_type="time", unit="s", default=0.0, min_value=0.0, max_value=3600.0),
        ),
        return_type="probability",
        return_unit="ratio",
        min_output=0.1,
        max_output=1.0,
        test_cases=(
            FunctionTestCase(name="T=0 within [0.1,1.0]", inputs={"t": 0.0}),
            FunctionTestCase(name="T=45 within [0.1,1.0]", inputs={"t": 45.0}),
        ),
    )

    # Curve Editor: Power User activity ramp
    power_curve = CurveSpec(
        id="power_user_activity",
        name="Power User Activity Ramp",
        description="Smooth activity curve ramping during mid-experiment load shift.",
        input_unit="s",
        output_unit="ratio",
        points=(
            CurveKeyframe(t=0.0, value=0.65, interpolation="smooth"),
            CurveKeyframe(t=15.0, value=0.88, interpolation="smooth"),
            CurveKeyframe(t=60.0, value=0.95, interpolation="linear"),
            CurveKeyframe(t=90.0, value=0.72, interpolation="smooth"),
            CurveKeyframe(t=120.0, value=0.60, interpolation="linear"),
        ),
        min_value=0.1,
        max_value=1.0,
    )

    # Blueprint driving Power User adaptive retry tendency & switching using custom retry_delay tile!
    bp_power = BlueprintGraphSpec(
        id="bp_adaptive_power_user",
        name="Adaptive Power User Behavior",
        description="Modulates Power User retry probability using LB error rate, persistence, custom retry_delay tile, and target-switch action.",
        version=1,
        kind="actor_behavior",
        nodes=(
            BlueprintNode(id="n_err", op_type="get_error_rate", label="LB Error Rate", params={"component_id": "lb_1"}, x=40, y=40),
            BlueprintNode(id="n_norm", op_type="normalize", label="Error 0..1", params={}, x=240, y=40),
            BlueprintNode(id="n_actor", op_type="get_actor_state", label="Actor State", params={"actor_id": "pop_power_users"}, x=40, y=180),
            BlueprintNode(id="n_one", op_type="constant", label="1.0", params={"value": 1.0}, x=240, y=160),
            BlueprintNode(id="n_inv", op_type="subtract", label="1 - Error", params={}, x=440, y=80),
            BlueprintNode(id="n_mul", op_type="multiply", label="Adaptive Retry", params={}, x=640, y=120),
            BlueprintNode(id="n_clamp", op_type="clamp", label="Clamp [0.2, 0.92]", params={}, x=830, y=120),
            BlueprintNode(id="n_lo", op_type="constant", label="0.20", params={"value": 0.2}, x=640, y=220),
            BlueprintNode(id="n_hi", op_type="constant", label="0.92", params={"value": 0.92}, x=640, y=290),
            BlueprintNode(id="n_delay_tile", op_type="custom_function", label="retry_delay(attempt)", params={"function_id": "retry_delay", "version": 1}, x=440, y=260),
            BlueprintNode(id="n_thresh", op_type="threshold", label="High Error > 15%?", params={}, x=440, y=370),
            BlueprintNode(id="n_tlim", op_type="constant", label="15%", params={"value": 15.0, "unit": "%"}, x=240, y=390),
            BlueprintNode(id="n_switch", op_type="change_actor_state", label="Switch Target", params={"next_state": "switching_target"}, x=680, y=370),
        ),
        edges=(
            BlueprintEdge(id="e1", source_node="n_err", source_port="error_pct", target_node="n_norm", target_port="x"),
            BlueprintEdge(id="e2", source_node="n_one", source_port="out", target_node="n_inv", target_port="a"),
            BlueprintEdge(id="e3", source_node="n_norm", source_port="out", target_node="n_inv", target_port="b"),
            BlueprintEdge(id="e4", source_node="n_actor", source_port="persistence", target_node="n_mul", target_port="a"),
            BlueprintEdge(id="e5", source_node="n_inv", source_port="out", target_node="n_mul", target_port="b"),
            BlueprintEdge(id="e6", source_node="n_mul", source_port="out", target_node="n_clamp", target_port="x"),
            BlueprintEdge(id="e7", source_node="n_lo", source_port="out", target_node="n_clamp", target_port="min"),
            BlueprintEdge(id="e8", source_node="n_hi", source_port="out", target_node="n_clamp", target_port="max"),
            BlueprintEdge(id="e9", source_node="n_err", source_port="error_pct", target_node="n_thresh", target_port="x"),
            BlueprintEdge(id="e10", source_node="n_tlim", source_port="out", target_node="n_thresh", target_port="limit"),
            BlueprintEdge(id="e11", source_node="n_thresh", source_port="out", target_node="n_switch", target_port="trigger"),
        ),
        output_node_id="n_clamp",
        output_port_name="out",
    )

    # Multi-Track Timeline with all events T=0, 15, 30, 40, 60, 75, 120 (Section 21!)
    timeline = TimelineSpec(
        duration_sec=float(duration_sec),
        snap_sec=1.0,
        loop_end_sec=float(duration_sec),
        tracks=(
            TimelineTrack(id="tr_traffic", name="Traffic", kind="traffic", group="Workload", color="#38bdf8", order=0),
            TimelineTrack(id="tr_behavior", name="Actor Behavior", kind="actor_behavior", group="Actors", color="#a855f7", order=1),
            TimelineTrack(id="tr_failures", name="Failures & Outages", kind="failures", group="Faults", color="#f43f5e", order=2),
            TimelineTrack(id="tr_resources", name="Resource Degradation", kind="resource_changes", group="Faults", color="#f59e0b", order=3),
            TimelineTrack(id="tr_topology", name="Topology Changes", kind="topology_changes", group="Topology", color="#ec4899", order=4),
            TimelineTrack(id="tr_noise", name="Noise & Network", kind="noise", group="Signals", color="#14b8a6", order=5),
            TimelineTrack(id="tr_recovery", name="Recovery", kind="recovery", group="Faults", color="#22c55e", order=6),
        ),
        clips=(
            TimelineClip(
                id="clip_traffic_shift_15",
                track_id="tr_traffic",
                name="T=15..95 Traffic Surge (+25%)",
                clip_type="traffic_modifier",
                start_sec=15.0,
                duration_sec=80.0,
                target_ids=("pop_standard_users", "pop_power_users"),
                target_property="request_rate_rps",
                target_unit="rps",
                composition_op="multiply",
                magnitude=1.25,
                priority=10,
                keyframes=(
                    CurveKeyframe(t=15.0, value=1.0, interpolation="linear"),
                    CurveKeyframe(t=30.0, value=1.30, interpolation="smooth"),
                    CurveKeyframe(t=75.0, value=1.20, interpolation="linear"),
                    CurveKeyframe(t=95.0, value=1.0, interpolation="linear"),
                ),
            ),
            TimelineClip(
                id="clip_behavior_shift_40",
                track_id="tr_behavior",
                name="T=40..80 Power User Adaptability Boost",
                clip_type="actor_behavior_override",
                start_sec=40.0,
                duration_sec=40.0,
                target_ids=("pop_power_users",),
                target_property="adaptability",
                target_unit="ratio",
                composition_op="override",
                magnitude=0.95,
                priority=20,
            ),
            TimelineClip(
                id="clip_app1_degrade_60",
                track_id="tr_resources",
                name="T=60..85 App 1 Degrade (Cap ×0.75 + Latency)",
                clip_type="resource_change",
                start_sec=60.0,
                duration_sec=25.0,
                target_ids=("app_1",),
                target_property="capacity_rps",
                target_unit="rps",
                composition_op="multiply",
                magnitude=0.75,
                priority=15,
            ),
            TimelineClip(
                id="clip_net_noise_60",
                track_id="tr_noise",
                name="T=60..90 Network Jitter (+35 ms)",
                clip_type="network_degradation",
                start_sec=60.0,
                duration_sec=30.0,
                target_ids=("app_1", "db_1"),
                target_property="latency_ms",
                target_unit="ms",
                composition_op="add",
                magnitude=35.0,
                priority=12,
                noise_id="network_jitter",
            ),
        ),
        markers=(
            TimelineMarker(id="mk_app2_fail_30", track_id="tr_failures", time_sec=30.0, name="T=30s: app_2 Failure", marker_type="component_failure", target_ids=("app_2",)),
            TimelineMarker(id="mk_std_impatient_40", track_id="tr_behavior", time_sec=40.0, name="T=40s: Standard Users Impatience", marker_type="actor_profile_change", target_ids=("pop_standard_users",), params={"abandonment_tendency": 0.38}),
            TimelineMarker(id="mk_app2_recover_75", track_id="tr_recovery", time_sec=75.0, name="T=75s: app_2 Recovery", marker_type="component_recovery", target_ids=("app_2",)),
        ),
    )

    return PlaygroundScenarioV2(
        id="exp_a_adaptive_actors",
        name="Experiment A: Adaptive Actor Behavior",
        model=model,
        duration_sec=duration_sec,
        seed=seed,
        populations=(standard_user, power_user, api_client),
        noise_library=noise_sources,
        custom_functions=(retry_delay_fn, activity_fn),
        curves=(power_curve,),
        blueprints=(bp_power,),
        timeline=timeline,
    )


# ---------------------------------------------------------------------------
# 4. Reference Experiment B: Fault Injection & Topology Isolation
# ---------------------------------------------------------------------------

def build_fault_isolation_experiment(seed: int = 42, duration_sec: int = 120) -> PlaygroundScenarioV2:
    """Reference Experiment B: Explicit Timeline-driven degradation, relation cut, highlights & undo."""
    base = build_adaptive_actor_experiment(seed=seed, duration_sec=duration_sec)
    # Clean declarative timeline with noise-driven degradation clip & explicit relation deactivation
    fault_timeline = TimelineSpec(
        duration_sec=float(duration_sec),
        snap_sec=1.0,
        loop_end_sec=float(duration_sec),
        tracks=base.timeline.tracks,
        clips=(
            TimelineClip(
                id="clip_noise_degrade_app2",
                track_id="tr_resources",
                name="App 2 Noise Degradation (T=20..80)",
                clip_type="resource_change",
                start_sec=20.0,
                duration_sec=60.0,
                target_ids=("app_2",),
                target_property="capacity_rps",
                target_unit="rps",
                composition_op="multiply",
                magnitude=0.55,
                priority=15,
                noise_id="network_jitter",
            ),
            TimelineClip(
                id="clip_link_cut_lb_app2",
                track_id="tr_topology",
                name="Topology Cut: LB -> App 2 Deactivate (T=45..70)",
                clip_type="topology_cut",
                start_sec=45.0,
                duration_sec=25.0,
                target_ids=("app_2",),
                target_relationship_ids=("rel_lb_app2",),
                target_property="availability",
                target_unit="state",
                composition_op="override",
                magnitude=0.0,
                priority=30,
            ),
        ),
        markers=(),
    )
    return base.model_copy(
        update={
            "id": "exp_b_fault_isolation",
            "name": "Experiment B: Fault Injection & Topology Isolation",
            "timeline": fault_timeline,
        }
    )
