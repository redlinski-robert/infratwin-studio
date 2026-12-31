"""Discrete-time Playground Simulation Engine & Retry Storm Reference Experiment.

Integrates directly with InfraTwin's existing simulation architecture:
- Uses `Model` (readonly), `world_and_uid_map_from_domain_model()`, `DeterministicEventQueue`,
  `SimulationClock`, `SimulationEvent`, `ConflictPolicy`, `CancellationToken`, `DataPresenceState`,
  `build_failure_domain_index()`, and `SimulationVisualizationOutput`.
- Explicit queueing, load-balancing, timeout, retry, abandonment, and recovery dynamics with
  exact request conservation invariants at every discrete tick.
- Strictly decouples simulation outcomes from rendering FPS and particle counts.
- Produces 12 typed heatmap metrics per component (with explicit `DataPresenceState` distinguishing
  `zero` from `not_applicable` / `unknown`), aggregated particle flow descriptors, and full recorded
  per-tick timeline frames for deterministic scrubbing.
"""
from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from decimal import Decimal
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Edge, Model, Node, Position
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.compute_contracts import DataPresenceState
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.events import DeterministicEventQueue, SimulationClock
from app.domain.sim_engine.playground.actors import (
    ActorProfile,
    ActorRoleKind,
    CohortActorRuntime,
    InteractionMechanism,
    RetryPolicySpec,
    RetryStrategyKind,
    SimulationGranularity,
)
from app.domain.sim_engine.playground.modifiers import (
    ModifierScope,
    ModifierStackItem,
    ModifierType,
    ScenarioGraphDelta,
    TimeWindowSpec,
    compile_modifier_stack,
)
from app.domain.sim_engine.playground.operators import OperatorGraph
from app.domain.sim_engine.playground.prng import (
    NoiseGeneratorSpec,
    NoiseKind,
    NoiseMode,
    sample_noise_value,
)
from app.domain.sim_engine.runtime import CancellationToken, world_and_uid_map_from_domain_model
from app.domain.sim_engine.world_index import build_failure_domain_index
from app.domain.simulation_contract import (
    SimulationComponentState,
    SimulationDimensions,
    SimulationRelationshipTrace,
    SimulationTraceStep,
    SimulationVisualizationOutput,
    compute_model_domain_signature,
)

MAX_SIM_DURATION_SEC = 3600
MAX_SIM_TICKS = 3600
DEFAULT_WALL_TIME_MS = 15_000


class HeatmapMetricValue(FrozenStrictModel):
    """Metric value carrying explicit DataPresenceState so UI never confuses 0 with No Data."""

    presence: DataPresenceState
    value: float | None = None
    unit: str = ""

    @classmethod
    def present(cls, val: float, unit: str = "") -> "HeatmapMetricValue":
        f = round(float(val), 4)
        return cls(
            presence=DataPresenceState.ZERO if abs(f) <= 1e-9 else DataPresenceState.VALUE,
            value=0.0 if abs(f) <= 1e-9 else f,
            unit=unit,
        )

    @classmethod
    def absent(cls, presence: DataPresenceState = DataPresenceState.NOT_APPLICABLE, unit: str = "") -> "HeatmapMetricValue":
        return cls(presence=presence, value=None, unit=unit)


HEATMAP_METRIC_CATALOG: tuple[dict[str, Any], ...] = (
    {"key": "cpu_utilization", "label": "CPU Utilization", "label_pl": "Wykorzystanie CPU", "unit": "%", "min": 0, "max": 100, "thresholds": [60, 85]},
    {"key": "memory_utilization", "label": "Memory Utilization", "label_pl": "Wykorzystanie pamięci", "unit": "%", "min": 0, "max": 100, "thresholds": [65, 88]},
    {"key": "network_utilization", "label": "Network Utilization", "label_pl": "Wykorzystanie sieci", "unit": "%", "min": 0, "max": 100, "thresholds": [60, 85]},
    {"key": "request_density", "label": "Request Density", "label_pl": "Gęstość żądań", "unit": "rps", "min": 0, "max": 250, "thresholds": [80, 140]},
    {"key": "latency_ms", "label": "Latency", "label_pl": "Opóźnienie (Latency)", "unit": "ms", "min": 0, "max": 2500, "thresholds": [200, 1000]},
    {"key": "error_rate", "label": "Error Rate", "label_pl": "Wskaźnik błędów", "unit": "%", "min": 0, "max": 100, "thresholds": [5, 25]},
    {"key": "failure_propagation", "label": "Failure Propagation", "label_pl": "Propagacja awarii", "unit": "%", "min": 0, "max": 100, "thresholds": [25, 70]},
    {"key": "blast_radius", "label": "Blast Radius", "label_pl": "Zasięg rażenia (Blast Radius)", "unit": "%", "min": 0, "max": 100, "thresholds": [25, 60]},
    {"key": "spof", "label": "SPOF Risk", "label_pl": "Pojedynczy punkt awarii (SPOF)", "unit": "score", "min": 0, "max": 100, "thresholds": [50, 90]},
    {"key": "attack_exposure", "label": "Attack Exposure", "label_pl": "Ekspozycja na atak", "unit": "%", "min": 0, "max": 100, "thresholds": [35, 70]},
    {"key": "risk", "label": "Composite Risk", "label_pl": "Ryzyko (Risk)", "unit": "%", "min": 0, "max": 100, "thresholds": [40, 75]},
    {"key": "recovery_status", "label": "Recovery Status", "label_pl": "Status odzyskiwania", "unit": "score", "min": 0, "max": 100, "thresholds": [35, 75]},
)


class ComponentTickSnapshot(FrozenStrictModel):
    component_id: str
    availability: Literal["operational", "degraded", "unavailable", "recovering"] = "operational"
    capacity_rps: float
    incoming_rps: float
    completed_rps: float
    failed_rps: float
    queue_length: int
    latency_ms: float
    p95_latency_ms: float
    error_rate_pct: float
    cpu_utilization_pct: float
    memory_utilization_pct: float
    network_utilization_pct: float
    metrics: dict[str, HeatmapMetricValue] = Field(default_factory=dict)


class EdgeFlowDescriptor(FrozenStrictModel):
    """Aggregated flow descriptor driving presentation particles (strictly read-only downstream data)."""

    relationship_id: str
    source_id: str
    target_id: str
    flow_kind: Literal[
        "http_request",
        "service_comm",
        "network_traffic",
        "queue_message",
        "retry",
        "error",
        "timeout",
        "security_event",
        "recovery",
        "abandoned",
    ]
    rate_rps: float
    latency_ms: float
    active: bool = True


class SimulationTickFrame(FrozenStrictModel):
    tick: int
    time_sec: float
    original_requests: int
    retry_requests: int
    completed_requests: int
    failed_requests: int
    abandoned_requests: int
    pending_requests: int
    queue_length: int
    throughput_rps: float
    latency_ms: float
    p95_latency_ms: float
    error_rate_pct: float
    resource_utilization_pct: float
    affected_actors: int
    active_events: tuple[str, ...] = ()
    components: dict[str, ComponentTickSnapshot] = Field(default_factory=dict)
    edge_flows: tuple[EdgeFlowDescriptor, ...] = ()


class SimulationSummaryMetrics(FrozenStrictModel):
    total_original_requests: int
    total_retry_requests: int
    total_attempts: int
    total_completed_requests: int
    total_failed_attempts: int
    total_abandoned_requests: int
    final_pending_requests: int
    final_queue_length: int
    peak_queue_length: int
    peak_retry_rps: float
    peak_error_rate_pct: float
    avg_throughput_rps: float
    avg_latency_ms: float
    p95_latency_ms: float
    peak_utilization_pct: float
    recovery_time_sec: float | None
    peak_affected_actors: int
    request_conservation_ok: bool
    attempt_conservation_ok: bool
    execution_wall_ms: float
    events_processed: int


class PlaygroundSimulationRequest(FrozenStrictModel):
    scenario_id: str = Field(default="playground_run", min_length=1, max_length=64)
    scenario_name: str = Field(default="Playground Experiment", min_length=1, max_length=120)
    model: Model
    duration_sec: int = Field(default=120, ge=1, le=MAX_SIM_DURATION_SEC)
    dt_sec: float = Field(default=1.0, ge=0.25, le=10.0)
    seed: int = Field(default=42, ge=0, le=(1 << 62))
    actors: tuple[ActorProfile, ...] = ()
    modifiers: tuple[ModifierStackItem, ...] = ()
    operators: tuple[OperatorGraph, ...] = ()
    conflict_policy: ConflictPolicy = ConflictPolicy.PRIORITY_WINS
    max_wall_time_ms: int = Field(default=DEFAULT_WALL_TIME_MS, ge=50, le=120_000)
    max_events: int = Field(default=100_000, ge=10, le=250_000)

    @model_validator(mode="after")
    def validate_tick_budget(self) -> "PlaygroundSimulationRequest":
        ticks = int(math.ceil(self.duration_sec / self.dt_sec))
        if ticks > MAX_SIM_TICKS:
            raise AstValidationError(f"Requested simulation ticks ({ticks}) exceed MAX_SIM_TICKS ({MAX_SIM_TICKS}).")
        return self


class PlaygroundSimulationResult(FrozenStrictModel):
    scenario_id: str
    scenario_name: str
    status: Literal["COMPLETED", "CANCELLED", "PARTIAL_LIMIT_EXCEEDED"] = "COMPLETED"
    limit_reason: str | None = None
    seed: int
    duration_sec: int
    dt_sec: float
    base_domain_signature: str
    delta: ScenarioGraphDelta
    frames: tuple[SimulationTickFrame, ...]
    summary: SimulationSummaryMetrics
    visualization_output: SimulationVisualizationOutput


class RetryStormParams(FrozenStrictModel):
    """Configurable synthetic parameters for the Retry Storm reference experiment (Section 12)."""

    population_size: int = Field(default=1000, ge=10, le=100_000)
    duration_sec: int = Field(default=120, ge=30, le=600)
    base_rps: float = Field(default=100.0, ge=1.0, le=50_000.0)
    app_capacity_rps: float = Field(default=75.0, ge=1.0, le=50_000.0)
    db_capacity_rps: float = Field(default=260.0, ge=1.0, le=100_000.0)
    queue_limit: int = Field(default=150, ge=5, le=100_000)
    timeout_sec: float = Field(default=2.0, ge=0.2, le=60.0)
    retry_probability: float = Field(default=0.60, ge=0.0, le=1.0)
    wait_probability: float = Field(default=0.25, ge=0.0, le=1.0)
    abandon_probability: float = Field(default=0.15, ge=0.0, le=1.0)
    disturbance_start_sec: int = Field(default=15, ge=0, le=500)
    disturbance_amplitude_rps: float = Field(default=18.0, ge=0.0, le=10_000.0)
    failure_start_sec: int = Field(default=30, ge=1, le=500)
    recovery_sec: int = Field(default=75, ge=2, le=590)
    fixed_retry_delay_sec: float = Field(default=1.0, ge=0.2, le=30.0)
    fixed_max_retries: int = Field(default=8, ge=0, le=30)
    backoff_base_delay_sec: float = Field(default=1.0, ge=0.2, le=30.0)
    backoff_max_delay_sec: float = Field(default=16.0, ge=1.0, le=120.0)
    backoff_jitter_ratio: float = Field(default=0.35, ge=0.0, le=1.0)
    backoff_max_retries: int = Field(default=3, ge=0, le=30)
    seed: int = Field(default=42, ge=0, le=(1 << 62))
    granularity: SimulationGranularity = SimulationGranularity.COHORT

    @model_validator(mode="after")
    def validate_experiment_bounds(self) -> "RetryStormParams":
        if self.retry_probability + self.wait_probability + self.abandon_probability > 1.0001:
            raise AstValidationError("retry_probability + wait_probability + abandon_probability cannot exceed 1.0.")
        if self.recovery_sec <= self.failure_start_sec:
            raise AstValidationError("recovery_sec must be strictly greater than failure_start_sec.")
        if self.recovery_sec >= self.duration_sec:
            raise AstValidationError("recovery_sec must be strictly less than duration_sec.")
        return self


class RetryStormComparisonResult(FrozenStrictModel):
    params: RetryStormParams
    base_model: Model
    scenario_a_normal: PlaygroundSimulationResult
    scenario_b_fixed_retry: PlaygroundSimulationResult
    scenario_c_exp_backoff_jitter: PlaygroundSimulationResult


def build_retry_storm_model(params: RetryStormParams | None = None) -> Model:
    """Build the synthetic Retry Storm reference topology (1 LB, 2 App instances, 1 Database)."""
    p = params or RetryStormParams()
    return Model(
        schema_version="0.1",
        components=[
            Node(
                id="lb_1",
                component_uid="uid-lb-1",
                name="Edge Load Balancer",
                type_key="load_balancer",
                type_version=1,
                properties={
                    "layer": "network",
                    "exposed_public": True,
                    "max_rps": max(500.0, p.base_rps * 5.0),
                    "queue_limit": max(200, p.queue_limit * 2),
                    "base_latency_ms": 4.0,
                    "timeout_sec": p.timeout_sec,
                    "cpu_cores": 4,
                    "memory_gb": 8,
                    "role": "ingress",
                },
                layout=Position(x=80, y=180),
            ),
            Node(
                id="app_1",
                component_uid="uid-app-1",
                name="App Instance 1",
                type_key="app_service",
                type_version=1,
                properties={
                    "layer": "application",
                    "max_rps": p.app_capacity_rps,
                    "queue_limit": p.queue_limit,
                    "base_latency_ms": 22.0,
                    "timeout_sec": p.timeout_sec,
                    "cpu_cores": 4,
                    "memory_gb": 8,
                    "role": "app",
                    "failure_domain": "az-a",
                },
                layout=Position(x=360, y=80),
            ),
            Node(
                id="app_2",
                component_uid="uid-app-2",
                name="App Instance 2",
                type_key="app_service",
                type_version=1,
                properties={
                    "layer": "application",
                    "max_rps": p.app_capacity_rps,
                    "queue_limit": p.queue_limit,
                    "base_latency_ms": 22.0,
                    "timeout_sec": p.timeout_sec,
                    "cpu_cores": 4,
                    "memory_gb": 8,
                    "role": "app",
                    "failure_domain": "az-b",
                },
                layout=Position(x=360, y=280),
            ),
            Node(
                id="db_1",
                component_uid="uid-db-1",
                name="Primary Database",
                type_key="postgresql",
                type_version=1,
                properties={
                    "layer": "data",
                    "max_rps": p.db_capacity_rps,
                    "queue_limit": max(250, p.queue_limit * 2),
                    "base_latency_ms": 12.0,
                    "timeout_sec": max(2.5, p.timeout_sec),
                    "cpu_cores": 8,
                    "memory_gb": 32,
                    "role": "database",
                    "backup_enabled": True,
                    "rto_target_minutes": 15,
                },
                layout=Position(x=660, y=180),
            ),
        ],
        relationships=[
            Edge(id="rel_lb_app1", relationship_uid="ruid-1", source="lb_1", target="app_1", type_key="ROUTES_TO"),
            Edge(id="rel_lb_app2", relationship_uid="ruid-2", source="lb_1", target="app_2", type_key="ROUTES_TO"),
            Edge(id="rel_app1_db", relationship_uid="ruid-3", source="app_1", target="db_1", type_key="READS_WRITES"),
            Edge(id="rel_app2_db", relationship_uid="ruid-4", source="app_2", target="db_1", type_key="READS_WRITES"),
            Edge(id="rel_app_ha", relationship_uid="ruid-5", source="app_1", target="app_2", type_key="FAILOVER_TO"),
        ],
    )


def _compute_structural_spof_and_blast(
    model: Model,
    failed_ids: set[str],
    deactivated_rel_ids: set[str],
) -> tuple[dict[str, float], dict[str, float]]:
    """Derive SPOF and Blast Radius strictly from topology, redundancy edges, and failure domains (NOT geometry)."""
    n_comps = max(1, len(model.components))
    active_rels = [r for r in model.relationships if r.id not in deactivated_rel_ids]

    # Build dependency graph (provider -> dependent consumers) & redundancy peers
    dependents: dict[str, set[str]] = defaultdict(set)
    providers_by_consumer: dict[str, list[str]] = defaultdict(list)
    redundancy_peers: dict[str, set[str]] = defaultdict(set)
    for r in active_rels:
        if r.type_key in ("FAILOVER_TO", "REPLICATES_TO"):
            redundancy_peers[r.source].add(r.target)
            redundancy_peers[r.target].add(r.source)
        elif r.type_key in ("ROUTES_TO", "CONNECTS_TO", "READS_WRITES", "READS_FROM", "WRITES_TO", "REQUIRES", "CALLS_API", "HOSTED_ON"):
            dependents[r.target].add(r.source)
            providers_by_consumer[r.source].append(r.target)

    # Also detect sibling load-balanced targets (two healthy targets sharing same upstream router)
    lb_groups: dict[str, list[str]] = defaultdict(list)
    for r in active_rels:
        if r.type_key == "ROUTES_TO" and r.target not in failed_ids:
            lb_groups[r.source].append(r.target)
    for targets in lb_groups.values():
        if len(targets) >= 2:
            for t in targets:
                for peer in targets:
                    if peer != t:
                        redundancy_peers[t].add(peer)

    # Failure domain co-location exposes illusory redundancy via existing build_failure_domain_index
    world, uid_map = world_and_uid_map_from_domain_model(model)
    rev_uid = {u: nid for nid, u in uid_map.items()}
    domain_idx = build_failure_domain_index(world)

    spof_scores: dict[str, float] = {}
    blast_scores: dict[str, float] = {}

    for comp in model.components:
        cid = comp.id
        # Blast radius: BFS over dependents (and shared failure domain members)
        visited: set[str] = {cid}
        q: deque[str] = deque([cid])
        # Expand common-cause failure domain members
        uid = uid_map.get(cid)
        if uid:
            for dom in domain_idx.domains_by_uid.get(uid, ()):
                for m_uid in dom.member_component_uids:
                    m_cid = rev_uid.get(m_uid)
                    if m_cid and m_cid not in visited:
                        visited.add(m_cid)
                        q.append(m_cid)
        while q:
            cur = q.popleft()
            for dep in sorted(dependents.get(cur, ())):
                if dep not in visited:
                    # Only cascades if dep has no healthy alternative provider outside visited
                    healthy_alts = [
                        p for p in providers_by_consumer.get(dep, ())
                        if p not in visited and p not in failed_ids
                    ]
                    if not healthy_alts:
                        visited.add(dep)
                        q.append(dep)

        blast_pct = round((len(visited) / float(n_comps)) * 100.0, 2)
        blast_scores[cid] = blast_pct

        # SPOF: has healthy redundancy peer in a different failure domain?
        healthy_peers = [p for p in redundancy_peers.get(cid, ()) if p not in failed_ids and p != cid]
        has_real_redundancy = False
        for peer in healthy_peers:
            p_uid = uid_map.get(peer)
            if uid and p_uid and not domain_idx.find_shared((uid, p_uid)):
                has_real_redundancy = True
                break

        if cid in failed_ids:
            spof_scores[cid] = 100.0
        elif not has_real_redundancy and (len(visited) > 1 or comp.properties.get("exposed_public") or comp.type_key in ("load_balancer", "postgresql", "mysql", "database")):
            spof_scores[cid] = 100.0
        elif not has_real_redundancy:
            spof_scores[cid] = 50.0
        else:
            spof_scores[cid] = 0.0

    return spof_scores, blast_scores


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return s[idx]


def run_playground_simulation(
    req: PlaygroundSimulationRequest,
    *,
    cancel_token: CancellationToken | None = None,
) -> PlaygroundSimulationResult:
    """Run a deterministic discrete-time Playground simulation over an immutable Model."""
    t_wall_start = time.perf_counter()
    deadline = time.monotonic() + (req.max_wall_time_ms / 1000.0)

    # 1. Verify base model immutability signature & compile non-destructive Modifier Stack
    base_sig = compute_model_domain_signature(req.model)
    delta = compile_modifier_stack(
        req.model,
        req.modifiers,
        default_conflict_policy=req.conflict_policy,
    )

    # 2. Load chronological events into existing DeterministicEventQueue + SimulationClock!
    event_queue = DeterministicEventQueue(delta.scheduled_events)
    clock = SimulationClock(Decimal("0"))

    # 3. Resolve effective actors
    effective_actors: list[ActorProfile] = list(req.actors) + list(delta.actor_profile_overrides)
    if not effective_actors:
        effective_actors = [
            ActorProfile(
                id="default_users",
                name="Default End Users",
                role=ActorRoleKind.END_USER,
                population_size=1000,
                base_request_rate_rps=100.0,
            )
        ]

    runtimes = [CohortActorRuntime(profile, req.seed, req.dt_sec) for profile in effective_actors]

    # 4. Initialize isolated component runtime state (NEVER mutating req.model!)
    nodes_by_id = {c.id: c for c in req.model.components}
    comp_ids = sorted(nodes_by_id.keys())

    # Active dynamic scenario state
    failed_ids: set[str] = set(delta.initial_failed_component_ids)
    deactivated_rel_ids: set[str] = set(delta.deactivated_relationship_ids)
    cap_mult: dict[str, float] = {cid: delta.component_capacity_multipliers.get(cid, 1.0) for cid in comp_ids}
    lat_add: dict[str, float] = {cid: delta.component_latency_add_ms.get(cid, 0.0) for cid in comp_ids}
    err_bias: dict[str, float] = {cid: delta.component_error_bias.get(cid, 0.0) for cid in comp_ids}
    active_comp_noise: dict[str, tuple[NoiseGeneratorSpec, float | None]] = {
        cid: (ns, None) for cid, ns in delta.component_noise.items()
    }
    active_traffic_mult = delta.traffic_multiplier
    active_traffic_noise: list[tuple[NoiseGeneratorSpec, float | None]] = (
        [(delta.traffic_noise, None)] if delta.traffic_noise is not None else []
    )

    # Per-component FIFO request queues storing (attempt_index, enqueue_tick, actor_idx)
    # Using bucketed counts per (attempt_index, enqueue_tick, actor_idx) for O(1) memory even at 100k actors!
    comp_queues: dict[str, deque[list[int]]] = {cid: deque() for cid in comp_ids}
    comp_queue_len: dict[str, int] = {cid: 0 for cid in comp_ids}

    # Precompute static component specs
    base_cap_rps: dict[str, float] = {}
    queue_limits: dict[str, int] = {}
    timeout_secs: dict[str, float] = {}
    base_lat_ms: dict[str, float] = {}
    for cid, node in nodes_by_id.items():
        props = node.properties or {}
        is_lb = node.type_key in ("load_balancer", "nginx", "haproxy", "api_gateway")
        is_db = node.type_key in ("postgresql", "mysql", "mongodb", "redis", "database")
        default_cap = 500.0 if is_lb else (260.0 if is_db else 75.0)
        base_cap_rps[cid] = max(1.0, float(props.get("max_rps", default_cap)))
        queue_limits[cid] = max(1, int(props.get("queue_limit", 150)))
        timeout_secs[cid] = max(0.1, float(props.get("timeout_sec", 2.0)))
        base_lat_ms[cid] = max(1.0, float(props.get("base_latency_ms", 4.0 if is_lb else (12.0 if is_db else 22.0))))

    # Track nodes that are routers/load-balancers in the BASE topology (even if all outgoing routes are later cut!)
    base_router_ids: set[str] = {
        e.source for e in req.model.relationships if e.type_key == "ROUTES_TO"
    } | {
        cid for cid, n in nodes_by_id.items() if n.type_key in ("load_balancer", "nginx", "haproxy", "api_gateway")
    }

    # Identify topology tiers (ingress -> app/service -> downstream db/storage)
    def _build_routing() -> tuple[list[str], dict[str, list[Edge]], dict[str, list[Edge]]]:
        active_edges = [e for e in req.model.relationships if e.id not in deactivated_rel_ids]
        route_edges: dict[str, list[Edge]] = defaultdict(list)
        downstream_edges: dict[str, list[Edge]] = defaultdict(list)
        targets_set: set[str] = set()
        for e in active_edges:
            if e.type_key == "ROUTES_TO":
                route_edges[e.source].append(e)
                targets_set.add(e.target)
            elif e.type_key in ("READS_WRITES", "READS_FROM", "WRITES_TO", "CALLS_API", "CONNECTS_TO", "REQUIRES"):
                downstream_edges[e.source].append(e)
                targets_set.add(e.target)
        for d in (route_edges, downstream_edges):
            for k in d:
                d[k].sort(key=lambda edge: (edge.target, edge.id))
        ingress = [
            cid for cid in comp_ids
            if cid in base_router_ids or cid in route_edges or nodes_by_id[cid].properties.get("exposed_public")
        ]
        if not ingress:
            ingress = [cid for cid in comp_ids if cid not in targets_set] or comp_ids[:1]
        return sorted(set(ingress)), route_edges, downstream_edges

    # Simulation accumulators
    n_ticks = int(math.ceil(req.duration_sec / req.dt_sec))
    frames: list[SimulationTickFrame] = []
    events_processed = 0
    status: Literal["COMPLETED", "CANCELLED", "PARTIAL_LIMIT_EXCEEDED"] = "COMPLETED"
    limit_reason: str | None = None

    cum_original = 0
    cum_retries = 0
    cum_completed = 0
    cum_failed_attempts = 0
    cum_abandoned = 0

    peak_queue = 0
    peak_retry_rps = 0.0
    peak_err_pct = 0.0
    peak_util_pct = 0.0
    peak_affected_actors = 0
    tick_latencies: list[float] = []
    tick_p95s: list[float] = []
    tick_throughputs: list[float] = []

    last_failure_end_sec: float | None = None
    recovered_at_sec: float | None = None
    last_error_rate = 0.0
    prev_comp_metrics: dict[str, dict[str, Any]] = {}

    # Cached structural metrics recomputed only when failure/cut topology changes
    topo_sig_cache: tuple[frozenset[str], frozenset[str]] | None = None
    spof_map: dict[str, float] = {}
    blast_map: dict[str, float] = {}

    for tick in range(n_ticks):
        if cancel_token is not None and cancel_token.is_cancelled():
            status = "CANCELLED"
            limit_reason = cancel_token.reason or "cancelled"
            break
        if time.monotonic() >= deadline:
            status = "PARTIAL_LIMIT_EXCEEDED"
            limit_reason = f"max_wall_time_ms ({req.max_wall_time_ms}ms) exceeded at tick {tick}"
            break

        sim_time_sec = round(tick * req.dt_sec, 4)
        sim_time_ms = Decimal(str(round(sim_time_sec * 1000.0, 3)))
        clock.advance_to(sim_time_ms)

        # Expire finite-window traffic noise / component noise
        active_traffic_noise = [(ns, end_t) for ns, end_t in active_traffic_noise if end_t is None or sim_time_sec < end_t]
        for cid_k in list(active_comp_noise.keys()):
            _, end_t = active_comp_noise[cid_k]
            if end_t is not None and sim_time_sec >= end_t:
                active_comp_noise.pop(cid_k, None)

        # Process all scheduled events due at or before sim_time_ms from DeterministicEventQueue
        tick_events: list[str] = []
        while not event_queue.is_empty():
            peek = event_queue.peek()
            if peek is None or peek.occurred_at_ms > sim_time_ms:
                break
            _, _, batch = event_queue.pop_next_phase()
            if events_processed + len(batch) > req.max_events:
                status = "PARTIAL_LIMIT_EXCEEDED"
                limit_reason = f"max_events ({req.max_events}) exceeded"
                break
            for evt in batch:
                events_processed += 1
                tick_events.append(f"{evt.event_type}:{evt.target_component_uid}")
                et = evt.event_type
                tgt = evt.target_component_uid
                if et == "playground.component_failure" and tgt in nodes_by_id:
                    failed_ids.add(tgt)
                elif et == "playground.component_recovery" and tgt in nodes_by_id:
                    if tgt in failed_ids:
                        last_failure_end_sec = sim_time_sec
                        recovered_at_sec = None
                    failed_ids.discard(tgt)
                    if evt.payload.get("reset_degradation"):
                        cap_mult[tgt] = 1.0
                        lat_add[tgt] = 0.0
                        err_bias[tgt] = 0.0
                elif et == "playground.relationship_cut":
                    deactivated_rel_ids.add(tgt)
                elif et == "playground.traffic_scale":
                    active_traffic_mult = float(evt.payload.get("traffic_multiplier", 1.0))
                elif et == "playground.traffic_noise":
                    ns = NoiseGeneratorSpec.model_validate(evt.payload["noise"])
                    active_traffic_noise.append((ns, evt.payload.get("end_sec")))
                elif et == "playground.noise_inject" and tgt in nodes_by_id:
                    ns = NoiseGeneratorSpec.model_validate(evt.payload["noise"])
                    active_comp_noise[tgt] = (ns, evt.payload.get("end_sec"))
                elif et == "playground.degrade":
                    targets_d = comp_ids if tgt == "__global__" else ([tgt] if tgt in nodes_by_id else [])
                    for cid_d in targets_d:
                        cap_mult[cid_d] = round(cap_mult[cid_d] * float(evt.payload.get("capacity_multiplier", 0.7)), 4)
                        lat_add[cid_d] = round(lat_add[cid_d] + float(evt.payload.get("latency_add_ms", 40.0)), 2)
                        err_bias[cid_d] = round(min(1.0, err_bias[cid_d] + float(evt.payload.get("error_bias", 0.05))), 4)

        if status != "COMPLETED":
            break

        # Update cached structural SPOF / Blast Radius when topology status changes
        cur_topo_sig = (frozenset(failed_ids), frozenset(deactivated_rel_ids))
        if cur_topo_sig != topo_sig_cache:
            spof_map, blast_map = _compute_structural_spof_and_blast(req.model, failed_ids, deactivated_rel_ids)
            topo_sig_cache = cur_topo_sig

        # Compute external global traffic noise delta at this tick
        ext_noise_delta = 0.0
        for ns, _ in active_traffic_noise:
            ext_noise_delta += sample_noise_value(ns, sim_time_sec, entity_key="global_traffic")

        # 5. Generate original requests & pop due retry attempts per actor cohort
        tick_original = 0
        tick_retries = 0
        # Incoming attempts list: (actor_idx, attempt_num, count)
        incoming_batches: list[tuple[int, int, int]] = []
        for a_idx, rt in enumerate(runtimes):
            orig_n = rt.sample_original_requests(
                tick,
                sim_time_sec,
                traffic_multiplier=active_traffic_mult,
                component_states=prev_comp_metrics,
                external_noise_delta=ext_noise_delta if a_idx == 0 else 0.0,
            )
            if orig_n > 0:
                tick_original += orig_n
                incoming_batches.append((a_idx, 0, orig_n))
            due_retries = rt.pop_due_retries(tick)
            for attempt_num, r_cnt in sorted(due_retries.items()):
                if r_cnt > 0:
                    tick_retries += r_cnt
                    incoming_batches.append((a_idx, attempt_num, r_cnt))

        cum_original += tick_original
        cum_retries += tick_retries

        # 6. Route arrivals through topology (Ingress LB -> Service/App Tier -> Downstream DB Tier)
        ingress_ids, route_edges, downstream_edges = _build_routing()

        # Track per-component tick stats & per-actor failures for exact conservation
        comp_in: dict[str, int] = {cid: 0 for cid in comp_ids}
        comp_done: dict[str, int] = {cid: 0 for cid in comp_ids}
        comp_fail: dict[str, int] = {cid: 0 for cid in comp_ids}
        comp_lat: dict[str, float] = {cid: base_lat_ms[cid] + lat_add[cid] for cid in comp_ids}
        comp_p95: dict[str, float] = {cid: comp_lat[cid] * 1.15 for cid in comp_ids}
        comp_eff_cap: dict[str, float] = {}
        for cid in comp_ids:
            noise_cap_delta = 0.0
            if cid in active_comp_noise:
                noise_cap_delta = sample_noise_value(active_comp_noise[cid][0], sim_time_sec, entity_key=cid)
            if cid in failed_ids:
                comp_eff_cap[cid] = 0.0
            else:
                comp_eff_cap[cid] = max(1.0, (base_cap_rps[cid] * cap_mult[cid]) + noise_cap_delta)

        failed_by_actor_attempt: dict[int, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        tick_completed = 0
        tick_failed = 0
        edge_flows: list[EdgeFlowDescriptor] = []

        # Helper to fail a batch cleanly
        def _record_failure(
            actor_idx: int,
            attempt_num: int,
            count: int,
            cid: str,
            _comp_fail: dict[str, int] = comp_fail,
            _failed_by_actor_attempt: dict[int, dict[int, int]] = failed_by_actor_attempt,
        ) -> None:
            nonlocal tick_failed
            if count <= 0:
                return
            _comp_fail[cid] += count
            tick_failed += count
            _failed_by_actor_attempt[actor_idx][attempt_num] += count

        # Step 6a: Ingress distribution (e.g. Load Balancer -> App Instances)
        # First, any component that has ALREADY failed drops any previously queued requests immediately!
        for cid in comp_ids:
            if cid in failed_ids and comp_queue_len[cid] > 0:
                while comp_queues[cid]:
                    b_actor, b_attempt, b_enq, b_cnt = comp_queues[cid].popleft()
                    comp_queue_len[cid] -= b_cnt
                    _record_failure(b_actor, b_attempt, b_cnt, cid)

        # Determine service-tier targets receiving arrivals from ingress
        # Support both LB->App->DB topologies and general single/multi-tier topologies
        service_targets_by_ingress: dict[str, list[Edge]] = {}
        for ing_id in ingress_ids:
            service_targets_by_ingress[ing_id] = route_edges.get(ing_id, [])

        # Distribute incoming_batches across ingress nodes
        lb_out_counts: dict[str, int] = defaultdict(int)  # rel_id -> count
        lb_retry_counts: dict[str, int] = defaultdict(int)
        lb_err_counts: dict[str, int] = defaultdict(int)

        if ingress_ids and incoming_batches:
            # Split across ingress nodes deterministically
            n_ing = len(ingress_ids)
            for a_idx, attempt_num, cnt in incoming_batches:
                base_share = cnt // n_ing
                rem = cnt % n_ing
                for idx_i, ing_id in enumerate(ingress_ids):
                    part = base_share + (1 if idx_i < rem else 0)
                    if part <= 0:
                        continue
                    comp_in[ing_id] += part
                    if ing_id in failed_ids:
                        _record_failure(a_idx, attempt_num, part, ing_id)
                        continue
                    # Enforce ingress capacity
                    ing_cap_tick = max(1, int(round(comp_eff_cap[ing_id] * req.dt_sec)))
                    avail_ing = max(0, ing_cap_tick - comp_done[ing_id])
                    admitted = min(part, avail_ing)
                    dropped = part - admitted
                    if dropped > 0:
                        _record_failure(a_idx, attempt_num, dropped, ing_id)
                    if admitted <= 0:
                        continue

                    routed_edges = service_targets_by_ingress.get(ing_id, [])
                    if not routed_edges:
                        if ing_id in base_router_ids:
                            # All outgoing routes were cut -> 502/503 failure at load balancer/router!
                            _record_failure(a_idx, attempt_num, admitted, ing_id)
                            continue
                        # Direct-service ingress (no LB fanout): queue directly on ing_id
                        comp_queues[ing_id].append([a_idx, attempt_num, tick, admitted])
                        comp_queue_len[ing_id] += admitted
                        continue

                    # Load balancer health-checks downstream app instances: routes across healthy targets
                    # weighted by their nominal capacity!
                    healthy_edges = [e for e in routed_edges if e.target not in failed_ids]
                    if not healthy_edges:
                        # All backend targets failed -> 503 immediately at LB
                        _record_failure(a_idx, attempt_num, admitted, ing_id)
                        for e in routed_edges:
                            lb_err_counts[e.id] += max(1, admitted // len(routed_edges))
                        continue

                    comp_done[ing_id] += admitted
                    total_w = sum(comp_eff_cap[e.target] for e in healthy_edges)
                    assigned_acc = 0
                    for e_idx, e in enumerate(healthy_edges):
                        if e_idx == len(healthy_edges) - 1:
                            share = admitted - assigned_acc
                        else:
                            share = int(round(admitted * (comp_eff_cap[e.target] / max(1e-6, total_w))))
                            share = min(share, admitted - assigned_acc)
                        assigned_acc += share
                        if share <= 0:
                            continue
                        comp_in[e.target] += share
                        if attempt_num == 0:
                            lb_out_counts[e.id] += share
                        else:
                            lb_retry_counts[e.id] += share
                        # Enqueue onto target service queue (enforcing queue_limit overflow rejection!)
                        q_space = max(0, queue_limits[e.target] - comp_queue_len[e.target])
                        enqueued = min(share, q_space)
                        overflow = share - enqueued
                        if enqueued > 0:
                            comp_queues[e.target].append([a_idx, attempt_num, tick, enqueued])
                            comp_queue_len[e.target] += enqueued
                        if overflow > 0:
                            _record_failure(a_idx, attempt_num, overflow, e.target)
                            lb_err_counts[e.id] += overflow

        # Step 6b: Process queued requests at service tier (timeouts + capacity throughput + downstream DB tier)
        db_edge_counts: dict[str, int] = defaultdict(int)
        db_edge_errs: dict[str, int] = defaultdict(int)
        db_tier_ids: set[str] = set()
        for cid in comp_ids:
            for e in downstream_edges.get(cid, ()):
                db_tier_ids.add(e.target)

        service_comp_ids = [
            cid for cid in comp_ids
            if cid not in db_tier_ids and (cid not in ingress_ids or not service_targets_by_ingress.get(cid))
        ]

        # Service-tier processing -> forward served requests to downstream DB if present, else complete!
        for cid in service_comp_ids:
            if cid in failed_ids:
                continue
            cap_tick = max(1, int(round(comp_eff_cap[cid] * req.dt_sec)))
            timeout_ticks = max(1, int(math.ceil(timeout_secs[cid] / req.dt_sec)))

            # 1) Evict requests that have waited longer than timeout_sec in queue
            still_valid: deque[list[int]] = deque()
            while comp_queues[cid]:
                entry = comp_queues[cid].popleft()
                wait_ticks = tick - entry[2]
                if wait_ticks >= timeout_ticks:
                    comp_queue_len[cid] -= entry[3]
                    _record_failure(entry[0], entry[1], entry[3], cid)
                else:
                    still_valid.append(entry)
            comp_queues[cid] = still_valid

            # 2) Serve up to cap_tick requests FIFO
            served_remaining = cap_tick
            served_batches: list[tuple[int, int, int, int]] = []  # (actor, attempt, wait_ticks, count)
            while served_remaining > 0 and comp_queues[cid]:
                front = comp_queues[cid][0]
                take = min(served_remaining, front[3])
                wait_t = tick - front[2]
                served_batches.append((front[0], front[1], wait_t, take))
                front[3] -= take
                comp_queue_len[cid] -= take
                served_remaining -= take
                if front[3] <= 0:
                    comp_queues[cid].popleft()

            # Compute service latency (base + queueing delay + degradation)
            q_after = comp_queue_len[cid]
            queue_delay_ms = (q_after / max(1.0, comp_eff_cap[cid])) * 1000.0
            svc_lat = base_lat_ms[cid] + lat_add[cid] + queue_delay_ms
            # Requests exceeding timeout_sec during service also time out!
            comp_lat[cid] = round(svc_lat, 2)
            comp_p95[cid] = round(svc_lat * (1.25 + 0.65 * min(1.0, q_after / max(1.0, float(queue_limits[cid])))), 2)

            ds_edges = downstream_edges.get(cid, [])
            svc_err_p = err_bias[cid]
            if svc_lat > timeout_secs[cid] * 1000.0:
                # Fraction of requests whose total service+queue latency breaches timeout_sec
                overage = min(0.85, (svc_lat - timeout_secs[cid] * 1000.0) / max(200.0, timeout_secs[cid] * 1000.0))
                svc_err_p = min(0.95, max(svc_err_p, overage))

            for a_idx, attempt_num, _wt, cnt in served_batches:
                n_err = int(round(cnt * svc_err_p)) if svc_err_p > 0.0 else 0
                n_ok = cnt - n_err
                if n_err > 0:
                    _record_failure(a_idx, attempt_num, n_err, cid)
                if n_ok <= 0:
                    continue
                comp_done[cid] += n_ok
                if not ds_edges:
                    tick_completed += n_ok
                else:
                    # Forward to downstream DB/storage tier
                    healthy_ds = [e for e in ds_edges if e.target not in failed_ids]
                    if not healthy_ds:
                        _record_failure(a_idx, attempt_num, n_ok, cid)
                        for e in ds_edges:
                            db_edge_errs[e.id] += max(1, n_ok // len(ds_edges))
                    else:
                        target_e = healthy_ds[0]
                        db_id = target_e.target
                        comp_in[db_id] += n_ok
                        db_edge_counts[target_e.id] += n_ok
                        q_space = max(0, queue_limits[db_id] - comp_queue_len[db_id])
                        enq = min(n_ok, q_space)
                        ovf = n_ok - enq
                        if enq > 0:
                            comp_queues[db_id].append([a_idx, attempt_num, tick, enq])
                            comp_queue_len[db_id] += enq
                        if ovf > 0:
                            _record_failure(a_idx, attempt_num, ovf, db_id)
                            db_edge_errs[target_e.id] += ovf

        # Step 6c: Process downstream DB/storage tier
        for db_id in sorted(db_tier_ids):
            if db_id in failed_ids:
                continue
            cap_tick = max(1, int(round(comp_eff_cap[db_id] * req.dt_sec)))
            timeout_ticks = max(1, int(math.ceil(timeout_secs[db_id] / req.dt_sec)))

            still_valid = deque()
            while comp_queues[db_id]:
                entry = comp_queues[db_id].popleft()
                if (tick - entry[2]) >= timeout_ticks:
                    comp_queue_len[db_id] -= entry[3]
                    _record_failure(entry[0], entry[1], entry[3], db_id)
                else:
                    still_valid.append(entry)
            comp_queues[db_id] = still_valid

            served_rem = cap_tick
            while served_rem > 0 and comp_queues[db_id]:
                front = comp_queues[db_id][0]
                take = min(served_rem, front[3])
                front[3] -= take
                comp_queue_len[db_id] -= take
                served_rem -= take
                if front[3] <= 0:
                    comp_queues[db_id].popleft()
                err_n = int(round(take * err_bias[db_id])) if err_bias[db_id] > 0.0 else 0
                ok_n = take - err_n
                if err_n > 0:
                    _record_failure(front[0], front[1], err_n, db_id)
                if ok_n > 0:
                    comp_done[db_id] += ok_n
                    tick_completed += ok_n

            q_db = comp_queue_len[db_id]
            db_lat = base_lat_ms[db_id] + lat_add[db_id] + (q_db / max(1.0, comp_eff_cap[db_id])) * 1000.0
            comp_lat[db_id] = round(db_lat, 2)
            comp_p95[db_id] = round(db_lat * (1.2 + 0.5 * min(1.0, q_db / max(1.0, float(queue_limits[db_id])))), 2)

        # 7. Feed failed attempts back to Actor Cohort Runtimes -> schedule retries / waiting / abandon
        tick_abandoned = 0
        total_pending_retries = 0
        tick_affected_actors = 0
        cur_attempt_total = max(1, tick_completed + tick_failed)
        last_error_rate = tick_failed / float(cur_attempt_total)

        for a_idx, rt in enumerate(runtimes):
            f_map = failed_by_actor_attempt.get(a_idx, {})
            _, _, ab_n = rt.schedule_reactions_to_failures(
                tick,
                f_map,
                override_retry_policy=delta.retry_policy_override,
                current_error_rate=last_error_rate,
            )
            tick_abandoned += ab_n
            p_ret = rt.pending_retry_count()
            total_pending_retries += p_ret
            tick_affected_actors += rt.estimate_affected_actors(sum(f_map.values()), p_ret)

        cum_completed += tick_completed
        cum_failed_attempts += tick_failed
        cum_abandoned += tick_abandoned

        total_q_len = sum(comp_queue_len.values())
        total_pending = total_q_len + total_pending_retries

        # Aggregate end-to-end latency & utilization across active service/db path
        active_svc_lats = [comp_lat[cid] for cid in service_comp_ids if cid not in failed_ids]
        active_svc_p95 = [comp_p95[cid] for cid in service_comp_ids if cid not in failed_ids]
        active_db_lats = [comp_lat[cid] for cid in db_tier_ids if cid not in failed_ids]
        lb_lat = max((comp_lat[cid] for cid in ingress_ids if cid not in failed_ids and service_targets_by_ingress.get(cid)), default=0.0)
        e2e_lat = round(
            lb_lat
            + (sum(active_svc_lats) / len(active_svc_lats) if active_svc_lats else timeout_secs.get(comp_ids[0], 2.0) * 1000.0)
            + (sum(active_db_lats) / len(active_db_lats) if active_db_lats else 0.0),
            2,
        )
        e2e_p95 = round(
            lb_lat
            + (max(active_svc_p95) if active_svc_p95 else timeout_secs.get(comp_ids[0], 2.0) * 1000.0)
            + (max((comp_p95[cid] for cid in db_tier_ids if cid not in failed_ids), default=0.0)),
            2,
        )

        # Build per-component snapshots & 12 typed heatmap metrics
        comp_snaps: dict[str, ComponentTickSnapshot] = {}
        svc_utils: list[float] = []
        next_prev_metrics: dict[str, dict[str, Any]] = {}

        for cid in comp_ids:
            node = nodes_by_id[cid]
            is_failed = cid in failed_ids
            eff_c = max(1.0, comp_eff_cap[cid])
            in_rps = round(comp_in[cid] / req.dt_sec, 2)
            done_rps = round(comp_done[cid] / req.dt_sec, 2)
            fail_rps = round(comp_fail[cid] / req.dt_sec, 2)
            denom = max(1, comp_done[cid] + comp_fail[cid])
            err_pct = round((comp_fail[cid] / float(denom)) * 100.0, 2) if (comp_done[cid] + comp_fail[cid]) > 0 else (100.0 if is_failed else 0.0)

            if is_failed:
                cpu_pct = 0.0
                mem_pct = 0.0
                net_pct = 0.0
                avail_str: Literal["operational", "degraded", "unavailable", "recovering"] = "unavailable"
            else:
                load_ratio = min(1.0, (comp_done[cid] + comp_queue_len[cid] * 0.5) / max(1.0, eff_c * req.dt_sec))
                cpu_pct = round(min(100.0, 10.0 + 90.0 * load_ratio), 2)
                mem_pct = round(min(100.0, 22.0 + 48.0 * load_ratio + 30.0 * min(1.0, comp_queue_len[cid] / max(1.0, float(queue_limits[cid])))), 2)
                net_pct = round(min(100.0, (in_rps / max(1.0, eff_c * 1.2)) * 100.0), 2)
                if err_pct >= 10.0 or cpu_pct >= 92.0 or cap_mult[cid] < 0.9:
                    avail_str = "degraded"
                elif last_failure_end_sec is not None and (sim_time_sec - last_failure_end_sec) <= 5.0:
                    avail_str = "recovering"
                else:
                    avail_str = "operational"
                if cid in service_comp_ids:
                    svc_utils.append(cpu_pct)

            # Failure propagation score (100 if directly failed, proportional to error/degradation if cascading)
            fail_prop = 100.0 if is_failed else round(min(100.0, err_pct * 1.2 + (25.0 if avail_str == "degraded" else 0.0)), 2)

            # Attack exposure: explicit DataPresenceState (NOT_APPLICABLE if no security attributes or attackers)
            has_attacker = any(a.role == ActorRoleKind.ATTACKER and a.enabled for a in effective_actors)
            is_exposed = node.properties.get("exposed_public")
            if is_exposed is True:
                att_exp_metric = HeatmapMetricValue.present(85.0 if has_attacker else 45.0, "%")
                att_exp_num = att_exp_metric.value or 0.0
            elif is_exposed is False:
                att_exp_metric = HeatmapMetricValue.present(25.0 if has_attacker else 5.0, "%")
                att_exp_num = att_exp_metric.value or 0.0
            else:
                att_exp_metric = HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "%")
                att_exp_num = 0.0

            spof_val = spof_map.get(cid, 0.0)
            blast_val = blast_map.get(cid, 0.0)
            risk_val = round(min(100.0, 0.35 * spof_val + 0.30 * fail_prop + 0.20 * blast_val + 0.15 * att_exp_num), 2)

            if avail_str == "unavailable":
                rec_metric = HeatmapMetricValue.present(100.0, "score")
            elif avail_str == "recovering":
                rec_metric = HeatmapMetricValue.present(55.0, "score")
            elif avail_str == "degraded":
                rec_metric = HeatmapMetricValue.present(35.0, "score")
            else:
                rec_metric = HeatmapMetricValue.present(0.0, "score")

            metrics_map: dict[str, HeatmapMetricValue] = {
                "cpu_utilization": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "%")
                if is_failed
                else HeatmapMetricValue.present(cpu_pct, "%"),
                "memory_utilization": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "%")
                if is_failed
                else HeatmapMetricValue.present(mem_pct, "%"),
                "network_utilization": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "%")
                if is_failed
                else HeatmapMetricValue.present(net_pct, "%"),
                "request_density": HeatmapMetricValue.present(in_rps, "rps"),
                "latency_ms": HeatmapMetricValue.absent(DataPresenceState.NOT_APPLICABLE, "ms")
                if is_failed
                else HeatmapMetricValue.present(comp_lat[cid], "ms"),
                "error_rate": HeatmapMetricValue.present(err_pct, "%"),
                "failure_propagation": HeatmapMetricValue.present(fail_prop, "%"),
                "blast_radius": HeatmapMetricValue.present(blast_val, "%"),
                "spof": HeatmapMetricValue.present(spof_val, "score"),
                "attack_exposure": att_exp_metric,
                "risk": HeatmapMetricValue.present(risk_val, "%"),
                "recovery_status": rec_metric,
            }

            comp_snaps[cid] = ComponentTickSnapshot(
                component_id=cid,
                availability=avail_str,
                capacity_rps=round(comp_eff_cap[cid], 2),
                incoming_rps=in_rps,
                completed_rps=done_rps,
                failed_rps=fail_rps,
                queue_length=comp_queue_len[cid],
                latency_ms=comp_lat[cid],
                p95_latency_ms=comp_p95[cid],
                error_rate_pct=err_pct,
                cpu_utilization_pct=cpu_pct,
                memory_utilization_pct=mem_pct,
                network_utilization_pct=net_pct,
                metrics=metrics_map,
            )
            next_prev_metrics[cid] = {
                "availability": avail_str,
                "request_rate_rps": in_rps,
                "cpu_utilization": cpu_pct,
                "memory_utilization": mem_pct,
                "network_utilization": net_pct,
                "latency_ms": comp_lat[cid],
                "error_rate": err_pct / 100.0,
                "failure_probability": 1.0 if is_failed else err_bias[cid],
            }

        prev_comp_metrics = next_prev_metrics

        # Emit aggregated edge flow descriptors for particle visualization (strictly downstream!)
        for e in req.model.relationships:
            is_active = e.id not in deactivated_rel_ids
            if not is_active:
                continue
            ok_rate = round(lb_out_counts.get(e.id, 0) / req.dt_sec, 2)
            ret_rate = round(lb_retry_counts.get(e.id, 0) / req.dt_sec, 2)
            err_rate_e = round((lb_err_counts.get(e.id, 0) + db_edge_errs.get(e.id, 0)) / req.dt_sec, 2)
            db_rate = round(db_edge_counts.get(e.id, 0) / req.dt_sec, 2)
            lat_e = comp_lat.get(e.target, 15.0)
            if ok_rate > 0:
                edge_flows.append(
                    EdgeFlowDescriptor(
                        relationship_id=e.id,
                        source_id=e.source,
                        target_id=e.target,
                        flow_kind="http_request",
                        rate_rps=ok_rate,
                        latency_ms=lat_e,
                    )
                )
            if db_rate > 0:
                edge_flows.append(
                    EdgeFlowDescriptor(
                        relationship_id=e.id,
                        source_id=e.source,
                        target_id=e.target,
                        flow_kind="service_comm",
                        rate_rps=db_rate,
                        latency_ms=lat_e,
                    )
                )
            if ret_rate > 0:
                edge_flows.append(
                    EdgeFlowDescriptor(
                        relationship_id=e.id,
                        source_id=e.source,
                        target_id=e.target,
                        flow_kind="retry",
                        rate_rps=ret_rate,
                        latency_ms=lat_e,
                    )
                )
            if err_rate_e > 0:
                edge_flows.append(
                    EdgeFlowDescriptor(
                        relationship_id=e.id,
                        source_id=e.source,
                        target_id=e.target,
                        flow_kind="error",
                        rate_rps=err_rate_e,
                        latency_ms=lat_e,
                    )
                )
            if any(ev.startswith("playground.component_recovery:") and ev.endswith(e.target) for ev in tick_events):
                edge_flows.append(
                    EdgeFlowDescriptor(
                        relationship_id=e.id,
                        source_id=e.source,
                        target_id=e.target,
                        flow_kind="recovery",
                        rate_rps=15.0,
                        latency_ms=10.0,
                    )
                )
            if tick_abandoned > 0 and e.type_key == "ROUTES_TO" and e.target not in failed_ids:
                edge_flows.append(
                    EdgeFlowDescriptor(
                        relationship_id=e.id,
                        source_id=e.source,
                        target_id=e.target,
                        flow_kind="abandoned",
                        rate_rps=round(tick_abandoned / req.dt_sec, 2),
                        latency_ms=lat_e,
                    )
                )

        throughput_rps = round(tick_completed / req.dt_sec, 2)
        err_rate_pct = round((tick_failed / float(max(1, tick_completed + tick_failed))) * 100.0, 2)
        avg_util = round(sum(svc_utils) / len(svc_utils), 2) if svc_utils else 0.0

        # Track recovery time after the failure ends (first tick where error_rate < 5% and queue < 15)
        if last_failure_end_sec is not None and recovered_at_sec is None and sim_time_sec >= last_failure_end_sec:
            if err_rate_pct < 5.0 and total_q_len <= 15:
                recovered_at_sec = round(sim_time_sec - last_failure_end_sec, 2)

        peak_queue = max(peak_queue, total_q_len)
        peak_retry_rps = max(peak_retry_rps, round(tick_retries / req.dt_sec, 2))
        peak_err_pct = max(peak_err_pct, err_rate_pct)
        peak_util_pct = max(peak_util_pct, avg_util)
        peak_affected_actors = max(peak_affected_actors, tick_affected_actors)
        tick_latencies.append(e2e_lat)
        tick_p95s.append(e2e_p95)
        tick_throughputs.append(throughput_rps)

        frames.append(
            SimulationTickFrame(
                tick=tick,
                time_sec=sim_time_sec,
                original_requests=tick_original,
                retry_requests=tick_retries,
                completed_requests=tick_completed,
                failed_requests=tick_failed,
                abandoned_requests=tick_abandoned,
                pending_requests=total_pending,
                queue_length=total_q_len,
                throughput_rps=throughput_rps,
                latency_ms=e2e_lat,
                p95_latency_ms=e2e_p95,
                error_rate_pct=err_rate_pct,
                resource_utilization_pct=avg_util,
                affected_actors=tick_affected_actors,
                active_events=tuple(tick_events),
                components=comp_snaps,
                edge_flows=tuple(edge_flows),
            )
        )

    # 8. Exact conservation verification
    final_q_len = sum(comp_queue_len.values())
    final_pending_retries = sum(rt.pending_retry_count() for rt in runtimes)
    final_pending_total = final_q_len + final_pending_retries
    total_attempts = cum_original + cum_retries

    attempt_conservation_ok = total_attempts == (cum_completed + cum_failed_attempts + final_q_len)
    request_conservation_ok = cum_original == (cum_completed + cum_abandoned + final_pending_total)

    # Recovery time: if failure happened and system never recovered before duration end, report None (unrecovered)
    recovery_time_sec: float | None = recovered_at_sec
    if last_failure_end_sec is None:
        recovery_time_sec = 0.0

    wall_ms = round((time.perf_counter() - t_wall_start) * 1000.0, 3)

    summary = SimulationSummaryMetrics(
        total_original_requests=cum_original,
        total_retry_requests=cum_retries,
        total_attempts=total_attempts,
        total_completed_requests=cum_completed,
        total_failed_attempts=cum_failed_attempts,
        total_abandoned_requests=cum_abandoned,
        final_pending_requests=final_pending_total,
        final_queue_length=final_q_len,
        peak_queue_length=peak_queue,
        peak_retry_rps=peak_retry_rps,
        peak_error_rate_pct=peak_err_pct,
        avg_throughput_rps=round(sum(tick_throughputs) / max(1, len(tick_throughputs)), 2),
        avg_latency_ms=round(sum(tick_latencies) / max(1, len(tick_latencies)), 2),
        p95_latency_ms=round(_percentile(tick_p95s, 95.0), 2),
        peak_utilization_pct=peak_util_pct,
        recovery_time_sec=recovery_time_sec,
        peak_affected_actors=peak_affected_actors,
        request_conservation_ok=request_conservation_ok,
        attempt_conservation_ok=attempt_conservation_ok,
        execution_wall_ms=wall_ms,
        events_processed=events_processed,
    )

    vis_out = _build_visualization_output(req.model, req.scenario_id, base_sig, frames, delta)

    return PlaygroundSimulationResult(
        scenario_id=req.scenario_id,
        scenario_name=req.scenario_name,
        status=status,
        limit_reason=limit_reason,
        seed=req.seed,
        duration_sec=req.duration_sec,
        dt_sec=req.dt_sec,
        base_domain_signature=base_sig,
        delta=delta,
        frames=tuple(frames),
        summary=summary,
        visualization_output=vis_out,
    )


def _build_visualization_output(
    model: Model,
    scenario_id: str,
    base_sig: str,
    frames: list[SimulationTickFrame],
    delta: ScenarioGraphDelta,
) -> SimulationVisualizationOutput:
    """Adapt Playground simulation results to InfraTwin's canonical SimulationVisualizationOutput contract."""
    last_frame = frames[-1] if frames else None
    comp_map: dict[str, SimulationComponentState] = {}
    affected_ids: list[str] = []
    root_cause_ids: set[str] = set(delta.initial_failed_component_ids)
    for ev in delta.scheduled_events:
        if ev.event_type == "playground.component_failure":
            root_cause_ids.add(ev.target_component_uid)

    for comp in model.components:
        cid = comp.id
        snap = last_frame.components.get(cid) if last_frame else None
        is_root = cid in root_cause_ids
        if snap is None:
            dims = SimulationDimensions()
            eff_kind: Literal["root_cause", "direct", "secondary", "mitigated", "unaffected"] = "unaffected"
        else:
            avail_map: dict[str, Literal["operational", "degraded", "failed", "unknown"]] = {
                "operational": "operational",
                "degraded": "degraded",
                "recovering": "degraded",
                "unavailable": "failed",
            }
            perf_val: Literal["normal", "degraded", "saturated", "unknown"] = (
                "saturated"
                if snap.cpu_utilization_pct >= 90.0 or snap.error_rate_pct >= 20.0
                else ("degraded" if snap.cpu_utilization_pct >= 70.0 or snap.error_rate_pct >= 5.0 else "normal")
            )
            dims = SimulationDimensions(
                availability=avail_map[snap.availability],
                performance=perf_val,
                reachability="isolated" if snap.availability == "unavailable" else "reachable",
                recoverability="recoverable",
            )
            if is_root:
                eff_kind = "root_cause"
                affected_ids.append(cid)
            elif snap.availability != "operational" or perf_val != "normal":
                eff_kind = "secondary"
                affected_ids.append(cid)
            else:
                eff_kind = "unaffected"
        comp_map[cid] = SimulationComponentState(
            component_id=cid,
            component_uid=comp.component_uid,
            name=comp.name,
            effect_kind=eff_kind,
            dimensions=dims,
        )

    rel_traces: list[SimulationRelationshipTrace] = []
    for rel in model.relationships:
        role: Literal["attack_step", "failure_propagation", "blocked_path", "recovery_link", "blast_radius"] = (
            "blocked_path" if rel.id in delta.deactivated_relationship_ids else "failure_propagation"
        )
        rel_traces.append(
            SimulationRelationshipTrace(
                relationship_id=rel.id,
                relationship_uid=rel.relationship_uid,
                source_id=rel.source,
                target_id=rel.target,
                type_key=rel.type_key,
                role=role,
                rule_label=f"playground:{rel.type_key}",
            )
        )

    trace_steps: list[SimulationTraceStep] = []
    step_idx = 0
    for fr in frames:
        for ev in fr.active_events:
            step_idx += 1
            ev_kind, _, ev_target = ev.partition(":")
            trace_steps.append(
                SimulationTraceStep(
                    step_index=step_idx,
                    target_id=ev_target or "__global__",
                    transition_rule=ev_kind,
                    outcome=f"t={fr.time_sec}s err={fr.error_rate_pct}% q={fr.queue_length}",
                    effect_kind="root_cause" if "failure" in ev_kind else "secondary",
                    dimension_changes={"availability": "failed" if "failure" in ev_kind else "operational"},
                )
            )

    return SimulationVisualizationOutput(
        simulation_kind="custom",
        twin_id=scenario_id,
        model_revision=0,
        domain_signature=base_sig,
        root_cause_ids=sorted(root_cause_ids),
        affected_ids=sorted(set(affected_ids)),
        components=comp_map,
        relationships=rel_traces,
        trace=trace_steps,
        assumptions=[
            "synthetic_experiment=true",
            f"modifiers_applied={len(delta.stack_execution_order)}",
        ],
    )


def build_retry_storm_scenarios(params: RetryStormParams | None = None) -> tuple[
    Model,
    PlaygroundSimulationRequest,
    PlaygroundSimulationRequest,
    PlaygroundSimulationRequest,
]:
    """Construct the three comparable Retry Storm scenarios (A, B, C) sharing identical base model and seed."""
    p = params or RetryStormParams()
    base_model = build_retry_storm_model(p)

    # Shared disturbance noise modifier starting at T=15 (identical across A, B, C!)
    disturbance_mod = ModifierStackItem(
        id="mod_disturbance_t15",
        order=10,
        enabled=True,
        name=f"Traffic Disturbance (Gaussian+Burst @ T={p.disturbance_start_sec}s)",
        modifier_type=ModifierType.NOISE_INJECTION,
        params={
            "noise": NoiseGeneratorSpec(
                kind=NoiseKind.BURST,
                mode=NoiseMode.TEMPORAL,
                amplitude=p.disturbance_amplitude_rps,
                frequency=0.18,
                persistence=0.65,
                seed=p.seed,
                bias=0.0,
                stream_key="retry_storm_disturbance",
            ).model_dump(mode="json")
        },
        time_window=TimeWindowSpec(start_sec=float(p.disturbance_start_sec), end_sec=float(p.duration_sec)),
        priority=110,
    )

    failure_mod = ModifierStackItem(
        id="mod_app2_failure_t30_t75",
        order=20,
        enabled=True,
        name=f"App Instance 2 Failure (T={p.failure_start_sec}s..{p.recovery_sec}s)",
        modifier_type=ModifierType.COMPONENT_FAILURE,
        scope=ModifierScope(component_ids=("app_2",)),
        time_window=TimeWindowSpec(start_sec=float(p.failure_start_sec), end_sec=float(p.recovery_sec)),
        priority=200,
    )

    def _actor(strategy: RetryStrategyKind, delay: float, max_delay: float, jitter: float, max_retries: int) -> ActorProfile:
        return ActorProfile(
            id="end_users_1000",
            name=f"End Users ({p.population_size})",
            role=ActorRoleKind.END_USER,
            granularity=p.granularity,
            population_size=p.population_size,
            base_request_rate_rps=p.base_rps,
            activity_distribution="poisson",
            patience_sec=15.0,
            retry_probability=p.retry_probability,
            wait_probability=p.wait_probability,
            abandon_probability=p.abandon_probability,
            interaction_mechanism=InteractionMechanism.HTTP_RETRY,
            retry_policy=RetryPolicySpec(
                strategy=strategy,
                base_delay_sec=delay,
                max_delay_sec=max_delay,
                jitter_ratio=jitter,
                max_retries=max_retries,
                timeout_sec=p.timeout_sec,
            ),
        )

    req_a = PlaygroundSimulationRequest(
        scenario_id="retry_storm_a_normal",
        scenario_name="A. Normal Operation (No Failure)",
        model=base_model,
        duration_sec=p.duration_sec,
        dt_sec=1.0,
        seed=p.seed,
        actors=(_actor(RetryStrategyKind.FIXED_INTERVAL, p.fixed_retry_delay_sec, 10.0, 0.0, p.fixed_max_retries),),
        modifiers=(disturbance_mod,),
    )

    req_b = PlaygroundSimulationRequest(
        scenario_id="retry_storm_b_fixed_retry",
        scenario_name="B. Failure + Fixed Interval Retry",
        model=base_model,
        duration_sec=p.duration_sec,
        dt_sec=1.0,
        seed=p.seed,
        actors=(_actor(RetryStrategyKind.FIXED_INTERVAL, p.fixed_retry_delay_sec, 10.0, 0.0, p.fixed_max_retries),),
        modifiers=(disturbance_mod, failure_mod),
    )

    req_c = PlaygroundSimulationRequest(
        scenario_id="retry_storm_c_exp_backoff_jitter",
        scenario_name="C. Failure + Exponential Backoff + Jitter + Retry Limit",
        model=base_model,
        duration_sec=p.duration_sec,
        dt_sec=1.0,
        seed=p.seed,
        actors=(
            _actor(
                RetryStrategyKind.EXPONENTIAL_BACKOFF,
                p.backoff_base_delay_sec,
                p.backoff_max_delay_sec,
                p.backoff_jitter_ratio,
                p.backoff_max_retries,
            ),
        ),
        modifiers=(disturbance_mod, failure_mod),
    )

    return base_model, req_a, req_b, req_c


def run_retry_storm_experiment(
    params: RetryStormParams | None = None,
    *,
    cancel_token: CancellationToken | None = None,
) -> RetryStormComparisonResult:
    """Execute the deterministic 3-scenario Retry Storm reference experiment."""
    p = params or RetryStormParams()
    base_model, req_a, req_b, req_c = build_retry_storm_scenarios(p)
    res_a = run_playground_simulation(req_a, cancel_token=cancel_token)
    res_b = run_playground_simulation(req_b, cancel_token=cancel_token)
    res_c = run_playground_simulation(req_c, cancel_token=cancel_token)
    return RetryStormComparisonResult(
        params=p,
        base_model=base_model,
        scenario_a_normal=res_a,
        scenario_b_fixed_retry=res_b,
        scenario_c_exp_backoff_jitter=res_c,
    )
