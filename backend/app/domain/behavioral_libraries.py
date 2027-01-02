"""ADR-016: Behavioral Actor Simulation (BAS) persistent libraries domain schemas, built-in catalog, and CRUD services.

Separates reusable libraries from transient simulation scenarios:
- Signals (`signal_definitions`): stochastic noise, curves, safe AST expressions, probability distributions
- Behavior Flows (`behavior_flows`): block-based bot workflows, AI agent policies, business processes, modifiers, subgraphs
- Actors (`actor_definitions`): 3 strictly-typed archetypes (`human`, `bot`, `ai_agent`) without exposing cohorts in definitions
- Behavioral Scenarios (`behavioral_scenarios`): persisted BAS scenario configurations referencing the libraries
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import Field, ValidationError, model_validator
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.core.auth import Actor
from app.domain.base_schemas import StrictModel
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.playground.functions import (
    _ALLOWED_SIM_VARS,
    BlueprintGraphSpec,
    CurveSpec,
    CustomExpressionSpec,
    _SafeExprParser,
    validate_blueprint_graph,
)
from app.domain.sim_engine.playground.prng import NoiseGeneratorSpec
from app.persistence.models import (
    ActorDefinition,
    BehavioralScenario,
    BehaviorFlow,
    SignalDefinition,
    Twin,
    utcnow,
)

PersistedScope = Literal["private", "project", "org"]
LibraryScope = Literal["builtin", "private", "project", "org"]
ValidationStatus = Literal["draft", "valid", "deprecated"]

SignalKind = Literal["noise", "curve", "expression", "distribution"]
SignalSharingMode = Literal["shared_signal", "independent_stream"]

BehaviorFlowKind = Literal[
    "bot_workflow",
    "ai_agent_policy",
    "business_process",
    "decision_modifier",
    "subgraph",
    "event_flow",
]

ActorArchetype = Literal["human", "bot", "ai_agent"]

KEY_PATTERN = r"^[a-z0-9][a-z0-9_-]{1,79}$"
_MAX_SEED = 2**62
_BUILTIN_TIMESTAMP = datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


class BehavioralLibraryError(ValueError):
    """Domain validation error for BAS library records (maps to HTTP 422)."""


class BehavioralConflictError(Exception):
    """Uniqueness or version conflict in BAS library records (maps to HTTP 409)."""


# ---------------------------------------------------------------------------
# Signal schemas & validation
# ---------------------------------------------------------------------------


class SignalDistributionSpec(StrictModel):
    """Bounded probability distribution specification for `kind='distribution'`."""

    dist_kind: Literal["normal", "uniform", "lognormal", "bernoulli", "poisson", "exponential"] = "poisson"
    param_a: float = Field(default=10.0, ge=-1e9, le=1e9)
    param_b: float = Field(default=1.0, ge=0.0, le=1e9)
    min_value: float | None = Field(default=None, ge=-1e9, le=1e9)
    max_value: float | None = Field(default=None, ge=-1e9, le=1e9)
    seed: int = Field(default=42, ge=0, le=_MAX_SEED)

    @model_validator(mode="after")
    def validate_bounds(self) -> "SignalDistributionSpec":
        if self.min_value is not None and self.max_value is not None and self.max_value < self.min_value:
            raise ValueError("max_value cannot be smaller than min_value")
        if self.dist_kind in {"poisson", "exponential"} and self.param_a < 0.0:
            raise ValueError(f"{self.dist_kind} requires param_a >= 0")
        if self.dist_kind == "bernoulli" and not (0.0 <= self.param_a <= 1.0):
            raise ValueError("bernoulli requires param_a in [0, 1]")
        return self


def validate_signal_spec(kind: SignalKind, spec: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize signal `spec` strictly per `kind` (zero eval)."""
    if not isinstance(spec, dict):
        raise BehavioralLibraryError("Signal spec must be a JSON object")
    try:
        if kind == "noise":
            validated = NoiseGeneratorSpec.model_validate(spec)
            return validated.model_dump(mode="json")
        if kind == "curve":
            validated_curve = CurveSpec.model_validate(spec)
            return validated_curve.model_dump(mode="json")
        if kind == "expression":
            validated_expr = CustomExpressionSpec.model_validate(spec)
            arg_names = frozenset(_ALLOWED_SIM_VARS | {a.name for a in validated_expr.arguments})
            _SafeExprParser(validated_expr.expression, arg_names).parse()
            return validated_expr.model_dump(mode="json")
        if kind == "distribution":
            validated_dist = SignalDistributionSpec.model_validate(spec)
            return validated_dist.model_dump(mode="json")
    except (ValidationError, AstValidationError, ValueError) as exc:
        raise BehavioralLibraryError(f"Invalid spec for signal kind '{kind}': {exc}") from exc
    raise BehavioralLibraryError(f"Unsupported signal kind '{kind}'")


class SignalCreate(StrictModel):
    key: str = Field(min_length=2, max_length=80, pattern=KEY_PATTERN)
    name: str = Field(min_length=1, max_length=120)
    name_pl: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1000)
    kind: SignalKind = "noise"
    sharing_mode: SignalSharingMode = "shared_signal"
    unit: str = Field(default="ratio", min_length=1, max_length=24)
    scope: PersistedScope = "project"
    spec: dict[str, Any] = Field(default_factory=dict)
    validation_status: ValidationStatus = "valid"


class SignalUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    name_pl: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    kind: SignalKind | None = None
    sharing_mode: SignalSharingMode | None = None
    unit: str | None = Field(default=None, min_length=1, max_length=24)
    scope: PersistedScope | None = None
    spec: dict[str, Any] | None = None
    validation_status: ValidationStatus | None = None


# ---------------------------------------------------------------------------
# Behavior Flow schemas & validation (bot workflows, AI policies, business processes)
# ---------------------------------------------------------------------------


class BlockFlowNodeSpec(StrictModel):
    """Structured block node for bot workflows, AI agent policies, and business processes."""

    id: str = Field(min_length=1, max_length=64)
    block_type: str = Field(min_length=1, max_length=48)
    label: str = Field(min_length=1, max_length=120)
    label_pl: str = Field(default="", max_length=120)
    component_uid: str | None = Field(default=None, max_length=64)
    actor_role_tag: str | None = Field(default=None, max_length=48)
    params: dict[str, Any] = Field(default_factory=dict)
    x: float = Field(default=0.0, ge=-100_000.0, le=100_000.0)
    y: float = Field(default=0.0, ge=-100_000.0, le=100_000.0)


class BlockFlowEdgeSpec(StrictModel):
    id: str = Field(min_length=1, max_length=64)
    source: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=64)
    source_port: str | None = Field(default=None, max_length=48)
    target_port: str | None = Field(default=None, max_length=48)
    edge_kind: Literal["exec", "data"] = "exec"
    condition: str = Field(default="always", max_length=120)
    label: str = Field(default="", max_length=80)


class BlockFlowGraphSpec(StrictModel):
    """Validated Unreal Blueprints-style block flow graph for bot_workflow, ai_agent_policy, and business_process."""

    schema_version: Literal["block_flow_v1"] = "block_flow_v1"
    entry_node_id: str | None = Field(default=None, max_length=64)
    owner_component_uid: str | None = Field(default=None, max_length=64)
    nodes: list[BlockFlowNodeSpec] = Field(default_factory=list, max_length=256)
    edges: list[BlockFlowEdgeSpec] = Field(default_factory=list, max_length=512)
    target_component_uids: list[str] = Field(default_factory=list, max_length=64)
    actor_role_tags: list[str] = Field(default_factory=list, max_length=32)
    sla_target_ms: float | None = Field(default=None, gt=0.0, le=86_400_000.0)

    @model_validator(mode="after")
    def validate_graph(self) -> "BlockFlowGraphSpec":
        node_ids: set[str] = set()
        for node in self.nodes:
            if node.id in node_ids:
                raise ValueError(f"Duplicate flow node id '{node.id}'")
            node_ids.add(node.id)
            for k, v in node.params.items():
                if isinstance(v, float) and not math.isfinite(v):
                    raise ValueError(f"Non-finite parameter '{k}' on node '{node.id}'")
        if self.entry_node_id is not None and self.nodes and self.entry_node_id not in node_ids:
            raise ValueError(f"entry_node_id '{self.entry_node_id}' does not match any node")
        edge_ids: set[str] = set()
        for edge in self.edges:
            if edge.id in edge_ids:
                raise ValueError(f"Duplicate flow edge id '{edge.id}'")
            edge_ids.add(edge.id)
            if edge.source not in node_ids:
                raise ValueError(f"Edge '{edge.id}' references unknown source node '{edge.source}'")
            if edge.target not in node_ids:
                raise ValueError(f"Edge '{edge.id}' references unknown target node '{edge.target}'")
        return self


def compute_canonical_digest(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_behavior_flow_graph(flow_kind: BehaviorFlowKind, graph: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Validate behavior flow graph (`blueprint_v2` or `block_flow_v1`) and compute deterministic digest."""
    if not isinstance(graph, dict):
        raise BehavioralLibraryError("Behavior flow graph must be a JSON object")

    try:
        if graph.get("schema_version") == "blueprint_v2" or (
            "nodes" in graph
            and isinstance(graph.get("nodes"), list)
            and graph["nodes"]
            and isinstance(graph["nodes"][0], dict)
            and "op_type" in graph["nodes"][0]
        ):
            cleaned = {k: v for k, v in graph.items() if k != "schema_version"}
            bp_spec = BlueprintGraphSpec.model_validate(cleaned)
            result = validate_blueprint_graph(bp_spec)
            if not result.valid:
                first_err = next((iss.message for iss in result.issues if iss.severity == "error"), "Invalid flow graph")
                raise BehavioralLibraryError(first_err)
            normalized = {"schema_version": "blueprint_v2", **bp_spec.model_dump(mode="json")}
            return normalized, compute_canonical_digest({"flow_kind": flow_kind, "graph": normalized})

        block_spec = BlockFlowGraphSpec.model_validate(graph)
        normalized = block_spec.model_dump(mode="json")
        return normalized, compute_canonical_digest({"flow_kind": flow_kind, "graph": normalized})
    except BehavioralLibraryError:
        raise
    except (ValidationError, AstValidationError, ValueError) as exc:
        raise BehavioralLibraryError(f"Invalid graph for behavior flow kind '{flow_kind}': {exc}") from exc


class BehaviorFlowCreate(StrictModel):
    key: str = Field(min_length=2, max_length=80, pattern=KEY_PATTERN)
    name: str = Field(min_length=1, max_length=120)
    name_pl: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1000)
    flow_kind: BehaviorFlowKind = "bot_workflow"
    scope: PersistedScope = "project"
    graph: dict[str, Any] = Field(default_factory=lambda: {"schema_version": "block_flow_v1", "nodes": [], "edges": []})
    validation_status: ValidationStatus = "valid"


class BehaviorFlowUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    name_pl: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    flow_kind: BehaviorFlowKind | None = None
    scope: PersistedScope | None = None
    graph: dict[str, Any] | None = None
    validation_status: ValidationStatus | None = None


# ---------------------------------------------------------------------------
# Actor schemas & 3-archetype validation (zero cohorts exposed!)
# ---------------------------------------------------------------------------


class ActorCapabilitiesSpec(StrictModel):
    """Hard limits & permissions — NEVER escalated by behavioral dimensions, flows, or pheromones."""

    allowed_actions: list[str] = Field(default_factory=lambda: ["http_get", "http_post"], max_length=64)
    allowed_protocols: list[str] = Field(default_factory=lambda: ["https"], max_length=32)
    can_switch_target: bool = True
    can_use_backoff: bool = True
    max_requests_per_sec_cap: float = Field(default=5000.0, ge=0.0, le=1_000_000.0)
    max_tokens_per_task: int | None = Field(default=None, ge=64, le=2_000_000)


class HumanArchetypeSpec(StrictModel):
    """Continuous radar-driven profile for human actors."""

    base_request_rate_rps: float = Field(default=50.0, ge=0.0, le=500_000.0)
    demand_signal_key: str | None = Field(default=None, max_length=80)
    dimensions: dict[str, float] = Field(
        default_factory=lambda: {
            "patience": 0.65,
            "frustration_accumulation": 0.35,
            "persistence": 0.60,
            "reaction_time": 0.40,
            "retry_tendency": 0.55,
            "abandonment_tendency": 0.25,
            "adaptability": 0.50,
            "technical_skill": 0.50,
            "error_probability": 0.08,
            "risk_tolerance": 0.35,
        }
    )
    behavioral_variability: float = Field(default=0.20, ge=0.0, le=1.0)
    manual_refresh_burst_multiplier: float = Field(default=1.8, ge=1.0, le=10.0)
    optional_decision_flow_key: str | None = Field(default=None, max_length=80)

    @model_validator(mode="after")
    def validate_dimensions(self) -> "HumanArchetypeSpec":
        for dim_key, dim_val in self.dimensions.items():
            if not (0.0 <= dim_val <= 1.0):
                raise ValueError(f"Human dimension '{dim_key}' must be within [0.0, 1.0], got {dim_val}")
        return self


class BotArchetypeSpec(StrictModel):
    """Deterministic block-flow + protocol policy profile for bots (zero frustration/patience)."""

    trigger_kind: Literal["fixed_interval", "cron_burst", "continuous_rate", "event_driven", "queue_poll"] = (
        "fixed_interval"
    )
    interval_sec: float = Field(default=5.0, ge=0.25, le=3600.0)
    rate_rps: float = Field(default=20.0, ge=0.0, le=500_000.0)
    jitter_signal_key: str | None = Field(default=None, max_length=80)
    workflow_flow_key: str | None = Field(default="builtin_exp_backoff_cb_bot", max_length=80)
    retry_strategy: Literal["none", "fixed_interval", "linear_backoff", "exponential_backoff"] = "exponential_backoff"
    max_retries: int = Field(default=3, ge=0, le=50)
    timeout_sec: float = Field(default=2.0, ge=0.05, le=120.0)
    concurrency_limit: int = Field(default=32, ge=1, le=100_000)
    circuit_breaker_enabled: bool = True
    circuit_breaker_failure_threshold_pct: float = Field(default=50.0, ge=1.0, le=100.0)
    circuit_breaker_open_duration_sec: float = Field(default=15.0, ge=1.0, le=600.0)
    circuit_breaker_half_open_probes: int = Field(default=3, ge=1, le=50)
    respect_retry_after: bool = True
    fallback_target_uids: list[str] = Field(default_factory=list, max_length=32)


class AiAgentArchetypeSpec(StrictModel):
    """Cognitive-tool loop + 5 optional MAS mechanisms for AI agents."""

    agent_role: Literal["coordinator", "planner", "worker", "evaluator", "monitor", "tool_runner"] = "worker"
    policy_flow_key: str | None = Field(default="builtin_ai_coordinator_loop", max_length=80)
    max_turns_per_task: int = Field(default=12, ge=1, le=100)
    max_delegation_depth: int = Field(default=3, ge=0, le=8)
    avg_prompt_tokens: int = Field(default=1800, ge=50, le=200_000)
    avg_completion_tokens: int = Field(default=450, ge=16, le=64_000)
    context_growth_tokens_per_turn: int = Field(default=350, ge=0, le=32_000)
    max_total_tokens_per_task: int = Field(default=64_000, ge=256, le=2_000_000)
    llm_base_latency_ms: float = Field(default=850.0, ge=10.0, le=60_000.0)
    llm_latency_signal_key: str | None = Field(default=None, max_length=80)
    llm_gateway_component_uid: str | None = Field(default=None, max_length=64)
    tool_target_uids: list[str] = Field(default_factory=list, max_length=32)
    replan_probability_on_tool_error: float = Field(default=0.65, ge=0.0, le=1.0)
    # 5 explicit, independently toggleable MAS hooks
    blackboard_id: str | None = Field(default=None, max_length=64)
    shared_memory_id: str | None = Field(default=None, max_length=64)
    pheromone_channels_read: list[str] = Field(default_factory=list, max_length=8)
    pheromone_channels_write: list[str] = Field(default_factory=list, max_length=8)
    a2a_outbound_channel_ids: list[str] = Field(default_factory=list, max_length=16)
    supervisor_actor_key: str | None = Field(default=None, max_length=80)


class ActorPreferencesSpec(StrictModel):
    target_weights: dict[str, float] = Field(default_factory=dict)
    action_weights: dict[str, float] = Field(default_factory=dict)
    protocol_weights: dict[str, float] = Field(default_factory=dict)


def validate_actor_archetype_spec(archetype: ActorArchetype, spec: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise BehavioralLibraryError("archetype_spec must be a JSON object")
    try:
        if archetype == "human":
            return HumanArchetypeSpec.model_validate(spec).model_dump(mode="json")
        if archetype == "bot":
            return BotArchetypeSpec.model_validate(spec).model_dump(mode="json")
        if archetype == "ai_agent":
            return AiAgentArchetypeSpec.model_validate(spec).model_dump(mode="json")
    except (ValidationError, ValueError) as exc:
        raise BehavioralLibraryError(f"Invalid archetype_spec for archetype '{archetype}': {exc}") from exc
    raise BehavioralLibraryError(f"Unsupported actor archetype '{archetype}'")


class ActorCreate(StrictModel):
    key: str = Field(min_length=2, max_length=80, pattern=KEY_PATTERN)
    name: str = Field(min_length=1, max_length=120)
    name_pl: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1000)
    archetype: ActorArchetype = "human"
    role_tag: str = Field(default="end_user", min_length=1, max_length=48)
    default_instance_count: int = Field(default=10, ge=1, le=100_000)
    scope: PersistedScope = "project"
    capabilities: ActorCapabilitiesSpec = Field(default_factory=ActorCapabilitiesSpec)
    archetype_spec: dict[str, Any] = Field(default_factory=dict)
    preferences: ActorPreferencesSpec = Field(default_factory=ActorPreferencesSpec)
    validation_status: ValidationStatus = "valid"


class ActorUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    name_pl: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    archetype: ActorArchetype | None = None
    role_tag: str | None = Field(default=None, min_length=1, max_length=48)
    default_instance_count: int | None = Field(default=None, ge=1, le=100_000)
    scope: PersistedScope | None = None
    capabilities: ActorCapabilitiesSpec | None = None
    archetype_spec: dict[str, Any] | None = None
    preferences: ActorPreferencesSpec | None = None
    validation_status: ValidationStatus | None = None


class LibraryCloneRequest(StrictModel):
    """Clone a built-in or shared Signal / Behavior Flow / Actor into private, project, or org scope."""

    key: str | None = Field(default=None, min_length=2, max_length=80, pattern=KEY_PATTERN)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    name_pl: str | None = Field(default=None, max_length=120)
    scope: PersistedScope = "project"


# ---------------------------------------------------------------------------
# Behavioral Scenario schemas
# ---------------------------------------------------------------------------


class ScenarioActorBinding(StrictModel):
    actor_id: str = Field(min_length=1, max_length=80)
    actor_version: int | None = Field(default=None, ge=1, le=10_000)
    instance_count: int = Field(default=10, ge=1, le=100_000)
    target_component_uids: list[str] = Field(default_factory=list, max_length=64)
    business_flow_id: str | None = Field(default=None, max_length=80)
    enabled: bool = True


class BehavioralScenarioCreate(StrictModel):
    key: str = Field(min_length=2, max_length=80, pattern=KEY_PATTERN)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    twin_id: str | None = Field(default=None, max_length=36)
    scope: PersistedScope = "project"
    duration_sec: int = Field(default=120, ge=5, le=3600)
    dt_sec: float = Field(default=1.0, ge=0.25, le=5.0)
    seed: int = Field(default=42, ge=0, le=_MAX_SEED)
    actor_bindings: list[ScenarioActorBinding] = Field(default_factory=list, max_length=128)
    mas_topology: dict[str, Any] = Field(default_factory=dict)
    timeline: list[dict[str, Any]] = Field(default_factory=list, max_length=256)


class BehavioralScenarioUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    twin_id: str | None = Field(default=None, max_length=36)
    scope: PersistedScope | None = None
    duration_sec: int | None = Field(default=None, ge=5, le=3600)
    dt_sec: float | None = Field(default=None, ge=0.25, le=5.0)
    seed: int | None = Field(default=None, ge=0, le=_MAX_SEED)
    actor_bindings: list[ScenarioActorBinding] | None = Field(default=None, max_length=128)
    mas_topology: dict[str, Any] | None = None
    timeline: list[dict[str, Any]] | None = Field(default=None, max_length=256)


# ---------------------------------------------------------------------------
# Immutable Built-in Catalogs (scope="builtin", is_builtin=True)
# ---------------------------------------------------------------------------


def _build_builtin_signals() -> dict[str, dict[str, Any]]:
    raw_items: list[dict[str, Any]] = [
        {
            "key": "builtin_diurnal_web_curve",
            "name": "Diurnal Web Traffic Curve",
            "name_pl": "Krzywa dobowa ruchu WWW",
            "description": "Smooth daily demand curve peaking during business hours (0.35x night to 1.65x peak).",
            "kind": "curve",
            "sharing_mode": "shared_signal",
            "unit": "ratio",
            "spec": {
                "id": "builtin_diurnal_web_curve",
                "name": "Diurnal Web Traffic Curve",
                "input_unit": "s",
                "output_unit": "ratio",
                "repeat_mode": "loop",
                "points": [
                    {"t": 0.0, "value": 0.35, "interpolation": "smooth"},
                    {"t": 30.0, "value": 0.85, "interpolation": "smooth"},
                    {"t": 60.0, "value": 1.65, "interpolation": "smooth"},
                    {"t": 90.0, "value": 1.20, "interpolation": "smooth"},
                    {"t": 120.0, "value": 0.35, "interpolation": "smooth"},
                ],
                "min_value": 0.1,
                "max_value": 2.5,
            },
        },
        {
            "key": "builtin_gaussian_jitter",
            "name": "Gaussian Latency Jitter",
            "name_pl": "Szum Gaussa (jitter opóźnień)",
            "description": "Independent zero-mean Gaussian jitter stream for network, retry, and LLM latency modulation.",
            "kind": "noise",
            "sharing_mode": "independent_stream",
            "unit": "ms",
            "spec": {
                "kind": "gaussian",
                "mode": "independent",
                "amplitude": 0.25,
                "frequency": 0.2,
                "seed": 101,
                "bias": 0.0,
                "scale": 1.0,
                "minimum": -0.5,
                "maximum": 0.5,
                "stream_key": "builtin_gaussian_jitter",
            },
        },
        {
            "key": "builtin_poisson_traffic_burst",
            "name": "Poisson Arrival Burst",
            "name_pl": "Rozkład Poissona (skoki przybyć)",
            "description": "Stochastic Poisson arrival distribution for sudden user or webhook request bursts.",
            "kind": "distribution",
            "sharing_mode": "independent_stream",
            "unit": "rps",
            "spec": {
                "dist_kind": "poisson",
                "param_a": 25.0,
                "param_b": 1.0,
                "min_value": 0.0,
                "max_value": 250.0,
                "seed": 202,
            },
        },
        {
            "key": "builtin_periodic_cron_spike",
            "name": "Periodic Cron Spike Expression",
            "name_pl": "Okresowy impuls Cron (AST)",
            "description": "Safe AST expression emitting synchronized 1.8x load pulses every ~31 seconds.",
            "kind": "expression",
            "sharing_mode": "shared_signal",
            "unit": "ratio",
            "spec": {
                "id": "builtin_periodic_cron_spike",
                "name": "Periodic Cron Spike Expression",
                "expression": "1.0 + 0.8 * step(0.85, sin(t * 0.2))",
                "return_type": "float",
                "return_unit": "ratio",
                "min_output": 0.5,
                "max_output": 3.0,
            },
        },
        {
            "key": "builtin_power_outage_duration_lognormal",
            "name": "Utility Power Outage Duration (Lognormal)",
            "name_pl": "Czas trwania braku prądu (rozkład log-normalny)",
            "description": "Stochastic lognormal distribution for utility power outage duration in minutes (median ~30 min, heavy tail up to 8 h).",
            "kind": "distribution",
            "sharing_mode": "independent_stream",
            "unit": "min",
            "spec": {
                "dist_kind": "lognormal",
                "param_a": 3.4,
                "param_b": 0.85,
                "min_value": 2.0,
                "max_value": 480.0,
                "seed": 303,
            },
        },
        {
            "key": "builtin_ats_generator_fail_bernoulli",
            "name": "ATS / Backup Generator Failure Rate (Bernoulli)",
            "name_pl": "Prawdopodobieństwo zawiedzenia ATS / generatora (5%)",
            "description": "Bernoulli trial (p=0.05) modeling automatic transfer switch or backup generator startup failure during utility loss.",
            "kind": "distribution",
            "sharing_mode": "independent_stream",
            "unit": "prob",
            "spec": {
                "dist_kind": "bernoulli",
                "param_a": 0.05,
                "param_b": 0.0,
                "min_value": 0.0,
                "max_value": 1.0,
                "seed": 404,
            },
        },
        {
            "key": "builtin_thermal_ramp_curve",
            "name": "HVAC Failure Thermal Ramp Curve",
            "name_pl": "Krzywa narastania temperatury po awarii HVAC",
            "description": "Progressive thermal load curve rising from 0.1 to 1.0 over 120 seconds normalized during cooling loss.",
            "kind": "curve",
            "sharing_mode": "shared_signal",
            "unit": "ratio",
            "spec": {
                "id": "builtin_thermal_ramp_curve",
                "name": "HVAC Failure Thermal Ramp Curve",
                "input_unit": "s",
                "output_unit": "ratio",
                "repeat_mode": "none",
                "points": [
                    {"t": 0.0, "value": 0.10, "interpolation": "smooth"},
                    {"t": 30.0, "value": 0.35, "interpolation": "smooth"},
                    {"t": 60.0, "value": 0.72, "interpolation": "smooth"},
                    {"t": 120.0, "value": 1.00, "interpolation": "smooth"},
                ],
                "min_value": 0.0,
                "max_value": 1.0,
            },
        },
        {
            "key": "builtin_network_packet_loss_burst",
            "name": "Network Packet Loss Burst (Exponential)",
            "name_pl": "Impulsy utraty pakietów sieciowych (rozkład wykładniczy)",
            "description": "Stochastic packet loss percentage bursts (exponential distribution capped at 40%) for congestion overlays.",
            "kind": "distribution",
            "sharing_mode": "independent_stream",
            "unit": "%",
            "spec": {
                "dist_kind": "exponential",
                "param_a": 0.25,
                "param_b": 0.0,
                "min_value": 0.0,
                "max_value": 40.0,
                "seed": 505,
            },
        },
    ]
    out: dict[str, dict[str, Any]] = {}
    for item in raw_items:
        spec = validate_signal_spec(item["kind"], item["spec"])
        key = item["key"]
        out[key] = {
            "id": key,
            "project_id": None,
            "key": key,
            "name": item["name"],
            "name_pl": item["name_pl"],
            "description": item["description"],
            "kind": item["kind"],
            "sharing_mode": item["sharing_mode"],
            "unit": item["unit"],
            "scope": "builtin",
            "owner_user_id": "system",
            "spec": spec,
            "validation_status": "valid",
            "version": 1,
            "is_builtin": True,
            "created_at": _BUILTIN_TIMESTAMP,
            "updated_at": _BUILTIN_TIMESTAMP,
        }
    return out


def _build_builtin_behavior_flows() -> dict[str, dict[str, Any]]:
    raw_items: list[dict[str, Any]] = [
        {
            "key": "builtin_exp_backoff_cb_bot",
            "name": "Exponential Backoff + Circuit Breaker",
            "name_pl": "Bot: Exponential Backoff + Circuit Breaker",
            "description": "Deterministic API bot workflow with HTTP call, 429/5xx status branch, exponential backoff, and circuit breaker gate.",
            "flow_kind": "bot_workflow",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "trigger",
                "actor_role_tags": ["api_client", "bot"],
                "nodes": [
                    {"id": "trigger", "block_type": "trigger", "label": "Interval Trigger", "label_pl": "Wyzwalacz interwałowy", "x": 0, "y": 80},
                    {"id": "cb_gate", "block_type": "circuit_breaker_gate", "label": "Circuit Breaker Gate", "label_pl": "Bramka Circuit Breaker", "params": {"failure_threshold_pct": 50.0, "open_sec": 15.0}, "x": 200, "y": 80},
                    {"id": "http_call", "block_type": "http_call", "label": "HTTP API Call", "label_pl": "Wywołanie HTTP API", "params": {"timeout_sec": 2.0}, "x": 420, "y": 80},
                    {"id": "branch", "block_type": "status_branch", "label": "Status Branch (2xx/429/5xx)", "label_pl": "Rozgałęzienie statusu", "x": 640, "y": 80},
                    {"id": "backoff", "block_type": "backoff_delay", "label": "Exponential Backoff", "label_pl": "Opóźnienie wykładnicze", "params": {"base_sec": 1.0, "max_sec": 16.0, "max_retries": 3}, "x": 860, "y": 150},
                    {"id": "done", "block_type": "complete", "label": "Complete", "label_pl": "Zakończono", "x": 860, "y": 20},
                ],
                "edges": [
                    {"id": "e1", "source": "trigger", "target": "cb_gate", "condition": "always"},
                    {"id": "e2", "source": "cb_gate", "target": "http_call", "condition": "closed_or_half_open"},
                    {"id": "e3", "source": "http_call", "target": "branch", "condition": "always"},
                    {"id": "e4", "source": "branch", "target": "done", "condition": "status_2xx"},
                    {"id": "e5", "source": "branch", "target": "backoff", "condition": "status_429_or_5xx_or_timeout"},
                ],
            },
        },
        {
            "key": "builtin_health_probe_bot",
            "name": "Constant Health Probe Workflow",
            "name_pl": "Bot: Stała sonda zdrowia (Health Probe)",
            "description": "Non-retrying periodic liveness probe that isolates infrastructure health checks without amplifying retry storms.",
            "flow_kind": "bot_workflow",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "tick",
                "actor_role_tags": ["monitoring_probe"],
                "nodes": [
                    {"id": "tick", "block_type": "trigger", "label": "Probe Tick (5s)", "label_pl": "Takt sondy (5s)", "params": {"interval_sec": 5.0}, "x": 0, "y": 60},
                    {"id": "probe", "block_type": "health_probe", "label": "Health Check", "label_pl": "Sprawdzenie dostępności", "params": {"timeout_sec": 1.0}, "x": 220, "y": 60},
                    {"id": "emit_metric", "block_type": "emit_signal", "label": "Record Status", "label_pl": "Zapisz status", "x": 440, "y": 60},
                ],
                "edges": [
                    {"id": "e1", "source": "tick", "target": "probe", "condition": "always"},
                    {"id": "e2", "source": "probe", "target": "emit_metric", "condition": "always"},
                ],
            },
        },
        {
            "key": "builtin_ai_coordinator_loop",
            "name": "AI Agent MAS Coordinator Loop",
            "name_pl": "Agent AI: Pętla Koordynatora MAS",
            "description": "Cognitive-tool orchestration policy: Observe -> Shared Memory -> LLM Plan -> Delegate / Blackboard -> Pheromone Deposit.",
            "flow_kind": "ai_agent_policy",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "observe",
                "actor_role_tags": ["coordinator", "worker"],
                "nodes": [
                    {"id": "observe", "block_type": "mas_observe", "label": "Sense Pheromones & Queue", "label_pl": "Odczyt feromonów i kolejki", "x": 0, "y": 80},
                    {"id": "memory", "block_type": "shared_memory_read", "label": "Shared Memory Lookup", "label_pl": "Odczyt wspólnej pamięci", "x": 210, "y": 80},
                    {"id": "llm", "block_type": "llm_plan", "label": "LLM Reasoning Turn", "label_pl": "Tura planowania LLM", "x": 420, "y": 80},
                    {"id": "delegate", "block_type": "a2a_or_blackboard", "label": "Delegate / Post Blackboard", "label_pl": "Delegacja A2A / Tablica", "x": 630, "y": 80},
                    {"id": "pheromone", "block_type": "pheromone_deposit", "label": "Deposit Pheromone", "label_pl": "Depozyt feromonu", "x": 840, "y": 80},
                ],
                "edges": [
                    {"id": "e1", "source": "observe", "target": "memory", "condition": "always"},
                    {"id": "e2", "source": "memory", "target": "llm", "condition": "always"},
                    {"id": "e3", "source": "llm", "target": "delegate", "condition": "needs_tool_or_worker"},
                    {"id": "e4", "source": "delegate", "target": "pheromone", "condition": "always"},
                ],
            },
        },
        {
            "key": "builtin_checkout_order_process",
            "name": "E-Commerce Checkout Business Process",
            "name_pl": "Proces biznesowy: Realizacja zamówienia (Checkout)",
            "description": "Block-based business process mapping customer checkout steps (Cart -> Payment -> Inventory -> Confirmation) onto infrastructure components with a 2500 ms SLA target.",
            "flow_kind": "business_process",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "start_checkout",
                "actor_role_tags": ["end_user", "power_user"],
                "sla_target_ms": 2500.0,
                "nodes": [
                    {"id": "start_checkout", "block_type": "business_trigger", "label": "Submit Cart", "label_pl": "Złożenie koszyka", "actor_role_tag": "end_user", "x": 0, "y": 80},
                    {"id": "validate_inventory", "block_type": "component_call", "label": "Reserve Inventory", "label_pl": "Rezerwacja stanów magazynowych", "params": {"expected_latency_ms": 180.0}, "x": 220, "y": 80},
                    {"id": "authorize_payment", "block_type": "component_call", "label": "Authorize Payment", "label_pl": "Autoryzacja płatności", "params": {"expected_latency_ms": 650.0, "critical": True}, "x": 460, "y": 80},
                    {"id": "payment_gate", "block_type": "decision_gate", "label": "Payment Approved?", "label_pl": "Płatność zaakceptowana?", "x": 700, "y": 80},
                    {"id": "confirm_order", "block_type": "business_complete", "label": "Confirm & Dispatch", "label_pl": "Potwierdzenie i wysyłka", "x": 940, "y": 30},
                    {"id": "compensate_stock", "block_type": "business_compensate", "label": "Release Stock", "label_pl": "Zwolnienie rezerwacji", "x": 940, "y": 140},
                ],
                "edges": [
                    {"id": "e1", "source": "start_checkout", "target": "validate_inventory", "condition": "always"},
                    {"id": "e2", "source": "validate_inventory", "target": "authorize_payment", "condition": "in_stock"},
                    {"id": "e3", "source": "authorize_payment", "target": "payment_gate", "condition": "always"},
                    {"id": "e4", "source": "payment_gate", "target": "confirm_order", "condition": "approved"},
                    {"id": "e5", "source": "payment_gate", "target": "compensate_stock", "condition": "declined_or_timeout"},
                ],
            },
        },
        {
            "key": "builtin_incident_triage_process",
            "name": "Incident Triage & Escalation Process",
            "name_pl": "Proces biznesowy: Obsługa i eskalacja incydentu",
            "description": "Operational business process connecting monitoring probes, AI triage agents, and human SRE operators with SLA timers.",
            "flow_kind": "business_process",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "alert_in",
                "actor_role_tags": ["monitoring_probe", "coordinator", "administrator"],
                "sla_target_ms": 60_000.0,
                "nodes": [
                    {"id": "alert_in", "block_type": "business_trigger", "label": "Alert Received", "label_pl": "Otrzymano alert", "actor_role_tag": "monitoring_probe", "x": 0, "y": 80},
                    {"id": "ai_triage", "block_type": "business_step", "label": "Automated AI Triage", "label_pl": "Automatyczna klasyfikacja AI", "actor_role_tag": "coordinator", "x": 240, "y": 80},
                    {"id": "severity_gate", "block_type": "decision_gate", "label": "P1 Critical?", "label_pl": "Incydent P1 krytyczny?", "x": 480, "y": 80},
                    {"id": "auto_remediate", "block_type": "component_call", "label": "Runbook Auto-Remediation", "label_pl": "Automatyczny Runbook", "x": 720, "y": 30},
                    {"id": "human_escalate", "block_type": "business_step", "label": "Escalate to On-Call SRE", "label_pl": "Eskalacja do operatora SRE", "actor_role_tag": "administrator", "x": 720, "y": 140},
                ],
                "edges": [
                    {"id": "e1", "source": "alert_in", "target": "ai_triage", "condition": "always"},
                    {"id": "e2", "source": "ai_triage", "target": "severity_gate", "condition": "always"},
                    {"id": "e3", "source": "severity_gate", "target": "auto_remediate", "condition": "p2_or_lower"},
                    {"id": "e4", "source": "severity_gate", "target": "human_escalate", "condition": "p1_critical"},
                ],
            },
        },
        {
            "key": "builtin_power_outage_ups_ats_flow",
            "name": "Power Outage: ATS Generator -> UPS Battery -> Reversible Cut",
            "name_pl": "Zdarzenie: Brak prądu -> ATS/Generator -> Bateria UPS -> Odcięcie",
            "description": "Modular event blueprint evaluating ATS generator transfer (with stochastic failure signal) and UPS battery_runtime_minutes before cutting power without hardware destruction.",
            "flow_kind": "event_flow",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "evt_start",
                "nodes": [
                    {"id": "evt_start", "block_type": "event_trigger", "label": "Utility Power Lost", "label_pl": "Zanik zasilania sieciowego", "params": {"duration_min": 45.0, "severity": 4.0}, "x": 0, "y": 140},
                    {"id": "check_ats", "block_type": "check_control", "label": "ATS + Generator Present?", "label_pl": "Czy jest ATS + Generator?", "params": {"control_key": "auto_transfer_switch"}, "x": 240, "y": 140},
                    {"id": "gen_fail_sig", "block_type": "signal_sample", "label": "Sample Gen Failure (5%)", "label_pl": "Próbkuj awarię generatora (5%)", "params": {"signal_key": "builtin_ats_generator_fail_bernoulli", "signal_role": "mitigation_failure", "scale": 1.0, "offset": 0.0}, "x": 240, "y": 0},
                    {"id": "gen_failed_cmp", "block_type": "compare_op", "label": "Generator Failed?", "label_pl": "Generator zawiódł?", "params": {"op": "gte", "b": 0.5}, "x": 470, "y": 0},
                    {"id": "ats_branch", "block_type": "branch_if", "label": "Did Generator Fail?", "label_pl": "Czy generator nie zastartował?", "params": {"default_cond": False}, "x": 500, "y": 100},
                    {"id": "absorbed_ats", "block_type": "absorb_event", "label": "Absorbed by Generator (ATS)", "label_pl": "Przełączono na generator (ATS)", "params": {"reason": "ATS transferred load to backup generator", "degrade_redundancy": True}, "x": 760, "y": 20},
                    {"id": "read_ups", "block_type": "read_component_prop", "label": "Read UPS Runtime (min)", "label_pl": "Odczytaj czas UPS (min)", "params": {"property_key": "battery_runtime_minutes", "fallback_value": 0.0}, "x": 500, "y": 300},
                    {"id": "ups_holds_cmp", "block_type": "compare_op", "label": "UPS >= Outage Duration?", "label_pl": "UPS >= Czas przerwy?", "params": {"op": "gte"}, "x": 740, "y": 280},
                    {"id": "ups_branch", "block_type": "branch_if", "label": "UPS Battery Sufficient?", "label_pl": "Czy bateria UPS wystarczy?", "params": {"default_cond": False}, "x": 760, "y": 160},
                    {"id": "absorbed_ups", "block_type": "absorb_event", "label": "Held by UPS Battery", "label_pl": "Podtrzymano na baterii UPS", "params": {"reason": "UPS battery runtime exceeded utility outage duration", "degrade_redundancy": True}, "x": 1020, "y": 90},
                    {"id": "ups_to_sec", "block_type": "math_op", "label": "UPS min -> sec", "label_pl": "UPS min -> sek", "params": {"op": "mul", "b": 60.0}, "x": 760, "y": 380},
                    {"id": "wait_ups", "block_type": "delay_wait", "label": "Wait UPS Exhaustion", "label_pl": "Czekaj na wyczerpanie UPS", "params": {"seconds": 0.0}, "x": 1020, "y": 220},
                    {"id": "cut_power", "block_type": "emit_state_effect", "label": "Cut Power (Reversible)", "label_pl": "Odcięcie zasilania (odwracalne)", "params": {"failure_mode": "power_outage", "availability": "unavailable", "execution": "stopped", "reversible": True, "replace_mult": 0.0, "degrade_only": False}, "x": 1260, "y": 220},
                    {"id": "power_restored", "block_type": "emit_secondary_event", "label": "Schedule Power Restored", "label_pl": "Zaplanuj powrót zasilania", "params": {"event_type": "evt.power_restored", "delay_min": 0.0, "reversible": True}, "x": 1500, "y": 220},
                ],
                "edges": [
                    {"id": "e1", "source": "evt_start", "target": "check_ats", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e2", "source": "check_ats", "target": "ats_branch", "source_port": "active", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e3", "source": "check_ats", "target": "ups_branch", "source_port": "inactive", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e4", "source": "check_ats", "target": "ups_branch", "source_port": "unknown", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d1", "source": "gen_fail_sig", "target": "gen_failed_cmp", "source_port": "value", "target_port": "a", "edge_kind": "data"},
                    {"id": "d2", "source": "gen_failed_cmp", "target": "ats_branch", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
                    {"id": "e5", "source": "ats_branch", "target": "absorbed_ats", "source_port": "false", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e6", "source": "ats_branch", "target": "ups_branch", "source_port": "true", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d3", "source": "read_ups", "target": "ups_holds_cmp", "source_port": "value", "target_port": "a", "edge_kind": "data"},
                    {"id": "d4", "source": "evt_start", "target": "ups_holds_cmp", "source_port": "duration_min", "target_port": "b", "edge_kind": "data"},
                    {"id": "d5", "source": "ups_holds_cmp", "target": "ups_branch", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
                    {"id": "e7", "source": "ups_branch", "target": "absorbed_ups", "source_port": "true", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e8", "source": "ups_branch", "target": "wait_ups", "source_port": "false", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d6", "source": "read_ups", "target": "ups_to_sec", "source_port": "value", "target_port": "a", "edge_kind": "data"},
                    {"id": "d7", "source": "ups_to_sec", "target": "wait_ups", "source_port": "result", "target_port": "seconds", "edge_kind": "data"},
                    {"id": "e9", "source": "wait_ups", "target": "cut_power", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e10", "source": "cut_power", "target": "power_restored", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d8", "source": "evt_start", "target": "power_restored", "source_port": "duration_min", "target_port": "delay_min", "edge_kind": "data"},
                ],
            },
        },
        {
            "key": "builtin_cooling_thermal_ramp_flow",
            "name": "HVAC Cooling Failure: Thermal Buffer -> Thermal Shutdown",
            "name_pl": "Zdarzenie: Awaria HVAC -> Bufor termiczny -> Thermal Shutdown",
            "description": "Evaluates datacenter thermal_buffer_minutes against outage duration before triggering protective thermal shutdown.",
            "flow_kind": "event_flow",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "evt_start",
                "nodes": [
                    {"id": "evt_start", "block_type": "event_trigger", "label": "HVAC Cooling Lost", "label_pl": "Utrata chłodzenia HVAC", "params": {"duration_min": 90.0, "severity": 3.0}, "x": 0, "y": 100},
                    {"id": "read_buf", "block_type": "read_component_prop", "label": "Read Thermal Buffer (min)", "label_pl": "Odczytaj bufor termiczny (min)", "params": {"property_key": "thermal_buffer_minutes", "fallback_value": 0.0}, "x": 200, "y": 240},
                    {"id": "buf_cmp", "block_type": "compare_op", "label": "Buffer >= Outage?", "label_pl": "Bufor >= Czas awarii?", "params": {"op": "gte"}, "x": 460, "y": 220},
                    {"id": "buf_branch", "block_type": "branch_if", "label": "Within Thermal Envelope?", "label_pl": "W bezpiecznym zakresie temp.?", "params": {"default_cond": False}, "x": 480, "y": 100},
                    {"id": "absorb_cool", "block_type": "absorb_event", "label": "Contained Within Thermal Buffer", "label_pl": "Pochłonięte przez bufor termiczny", "params": {"reason": "HVAC restored before critical inlet temperature threshold"}, "x": 760, "y": 30},
                    {"id": "shutdown", "block_type": "emit_state_effect", "label": "Thermal Protection Shutdown", "label_pl": "Wyłączenie termiczne (odwracalne)", "params": {"failure_mode": "power_outage", "availability": "unavailable", "execution": "stopped", "reversible": True, "replace_mult": 0.0}, "x": 760, "y": 160},
                    {"id": "cool_restored", "block_type": "emit_secondary_event", "label": "Schedule Cooling Restored", "label_pl": "Zaplanuj powrót chłodzenia", "params": {"event_type": "evt.cooling_restored", "delay_min": 0.0, "reversible": True}, "x": 1020, "y": 160},
                ],
                "edges": [
                    {"id": "e1", "source": "evt_start", "target": "buf_branch", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d1", "source": "read_buf", "target": "buf_cmp", "source_port": "value", "target_port": "a", "edge_kind": "data"},
                    {"id": "d2", "source": "evt_start", "target": "buf_cmp", "source_port": "duration_min", "target_port": "b", "edge_kind": "data"},
                    {"id": "d3", "source": "buf_cmp", "target": "buf_branch", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
                    {"id": "e2", "source": "buf_branch", "target": "absorb_cool", "source_port": "true", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e3", "source": "buf_branch", "target": "shutdown", "source_port": "false", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e4", "source": "shutdown", "target": "cool_restored", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d4", "source": "evt_start", "target": "cool_restored", "source_port": "duration_min", "target_port": "delay_min", "edge_kind": "data"},
                ],
            },
        },
        {
            "key": "builtin_dns_ttl_grace_flow",
            "name": "DNS Outage: Cache TTL Grace -> Unreachable",
            "name_pl": "Zdarzenie: Awaria DNS -> Bufor TTL -> Brak rozwiązywania nazw",
            "description": "Checks whether outage duration exceeds cached dns_ttl_seconds before emitting DNS resolution failure.",
            "flow_kind": "event_flow",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "evt_start",
                "nodes": [
                    {"id": "evt_start", "block_type": "event_trigger", "label": "Authoritative DNS Down", "label_pl": "Niedostępność autorytatywnego DNS", "params": {"duration_min": 60.0, "severity": 4.0}, "x": 0, "y": 100},
                    {"id": "dur_sec", "block_type": "math_op", "label": "Duration min -> sec", "label_pl": "Czas min -> sek", "params": {"op": "mul", "b": 60.0}, "x": 220, "y": 230},
                    {"id": "read_ttl", "block_type": "read_component_prop", "label": "Read DNS TTL (sec)", "label_pl": "Odczytaj DNS TTL (sek)", "params": {"property_key": "dns_ttl_seconds", "fallback_value": 0.0}, "x": 220, "y": 330},
                    {"id": "ttl_cmp", "block_type": "compare_op", "label": "TTL >= Outage (sec)?", "label_pl": "TTL >= Czas awarii (sek)?", "params": {"op": "gte"}, "x": 470, "y": 260},
                    {"id": "ttl_branch", "block_type": "branch_if", "label": "Shielded by DNS Cache?", "label_pl": "Chronione przez cache DNS?", "params": {"default_cond": False}, "x": 500, "y": 100},
                    {"id": "absorb_ttl", "block_type": "absorb_event", "label": "Shielded by DNS TTL Cache", "label_pl": "Zbuforowane przez cache DNS (TTL)", "params": {"reason": "DNS recovered before cached TTL records expired"}, "x": 770, "y": 30},
                    {"id": "wait_ttl", "block_type": "delay_wait", "label": "Wait TTL Expiry", "label_pl": "Czekaj na wygaśnięcie TTL", "params": {"seconds": 0.0}, "x": 770, "y": 160},
                    {"id": "emit_dns", "block_type": "emit_state_effect", "label": "DNS Resolution Outage", "label_pl": "Utrata rozwiązywania nazw DNS", "params": {"failure_mode": "dns_failure", "availability": "unavailable", "connectivity": "unreachable", "reversible": True, "replace_mult": 0.0}, "x": 1030, "y": 160},
                ],
                "edges": [
                    {"id": "e1", "source": "evt_start", "target": "ttl_branch", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d1", "source": "evt_start", "target": "dur_sec", "source_port": "duration_min", "target_port": "a", "edge_kind": "data"},
                    {"id": "d2", "source": "read_ttl", "target": "ttl_cmp", "source_port": "value", "target_port": "a", "edge_kind": "data"},
                    {"id": "d3", "source": "dur_sec", "target": "ttl_cmp", "source_port": "result", "target_port": "b", "edge_kind": "data"},
                    {"id": "d4", "source": "ttl_cmp", "target": "ttl_branch", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
                    {"id": "e2", "source": "ttl_branch", "target": "absorb_ttl", "source_port": "true", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e3", "source": "ttl_branch", "target": "wait_ttl", "source_port": "false", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d5", "source": "read_ttl", "target": "wait_ttl", "source_port": "value", "target_port": "seconds", "edge_kind": "data"},
                    {"id": "e4", "source": "wait_ttl", "target": "emit_dns", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                ],
            },
        },
        {
            "key": "builtin_wan_partition_quorum_flow",
            "name": "Transient WAN Partition: Timeout Threshold -> Partition",
            "name_pl": "Zdarzenie: Krótkotrwała partycja WAN -> Próg failoveru",
            "description": "Compares transient WAN split duration against failover_timeout_sec (e.g. GitHub 2018 43s partition).",
            "flow_kind": "event_flow",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "evt_start",
                "nodes": [
                    {"id": "evt_start", "block_type": "event_trigger", "label": "WAN Link Partitioned", "label_pl": "Partycja łącza WAN", "params": {"duration_min": 2.0, "severity": 3.0}, "x": 0, "y": 100},
                    {"id": "dur_sec", "block_type": "math_op", "label": "Duration min -> sec", "label_pl": "Czas min -> sek", "params": {"op": "mul", "b": 60.0}, "x": 220, "y": 230},
                    {"id": "read_to", "block_type": "read_component_prop", "label": "Failover Timeout (sec)", "label_pl": "Timeout failoveru (sek)", "params": {"property_key": "failover_timeout_sec", "fallback_value": 0.0}, "x": 220, "y": 330},
                    {"id": "cmp_to", "block_type": "compare_op", "label": "Duration < Timeout?", "label_pl": "Czas < Timeout?", "params": {"op": "lt"}, "x": 470, "y": 260},
                    {"id": "branch_to", "block_type": "branch_if", "label": "Below Failover Timeout?", "label_pl": "Poniżej progu failoveru?", "params": {"default_cond": False}, "x": 500, "y": 100},
                    {"id": "absorb_wan", "block_type": "absorb_event", "label": "Transient Blip Absorbed", "label_pl": "Krótki zanik pochłonięty", "params": {"reason": "WAN link healed before failover/election timeout"}, "x": 770, "y": 30},
                    {"id": "emit_part", "block_type": "emit_state_effect", "label": "Emit Network Partition", "label_pl": "Emituj partycję sieciową", "params": {"failure_mode": "network_partition", "availability": "degraded", "connectivity": "partitioned", "reversible": True, "replace_mult": 0.0}, "x": 770, "y": 160},
                ],
                "edges": [
                    {"id": "e1", "source": "evt_start", "target": "branch_to", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "d1", "source": "evt_start", "target": "dur_sec", "source_port": "duration_min", "target_port": "a", "edge_kind": "data"},
                    {"id": "d2", "source": "dur_sec", "target": "cmp_to", "source_port": "result", "target_port": "a", "edge_kind": "data"},
                    {"id": "d3", "source": "read_to", "target": "cmp_to", "source_port": "value", "target_port": "b", "edge_kind": "data"},
                    {"id": "d4", "source": "cmp_to", "target": "branch_to", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
                    {"id": "e2", "source": "branch_to", "target": "absorb_wan", "source_port": "true", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e3", "source": "branch_to", "target": "emit_part", "source_port": "false", "target_port": "exec_in", "edge_kind": "exec"},
                ],
            },
        },
    ]
    out: dict[str, dict[str, Any]] = {}
    for item in raw_items:
        graph, digest = validate_behavior_flow_graph(item["flow_kind"], item["graph"])
        key = item["key"]
        out[key] = {
            "id": key,
            "project_id": None,
            "key": key,
            "name": item["name"],
            "name_pl": item["name_pl"],
            "description": item["description"],
            "flow_kind": item["flow_kind"],
            "scope": "builtin",
            "owner_user_id": "system",
            "graph": graph,
            "compiled_digest": digest,
            "validation_status": "valid",
            "version": 1,
            "is_builtin": True,
            "created_at": _BUILTIN_TIMESTAMP,
            "updated_at": _BUILTIN_TIMESTAMP,
        }
    return out


def _build_builtin_actors() -> dict[str, dict[str, Any]]:
    raw_items: list[dict[str, Any]] = [
        {
            "key": "builtin_standard_web_user",
            "name": "Standard Web User",
            "name_pl": "Standardowy użytkownik WWW",
            "description": "Human end-user population driven by diurnal traffic curve, finite patience, and manual reload bursts on slow responses.",
            "archetype": "human",
            "role_tag": "end_user",
            "default_instance_count": 200,
            "capabilities": {
                "allowed_actions": ["http_get", "http_post"],
                "allowed_protocols": ["https"],
                "can_switch_target": False,
                "can_use_backoff": False,
                "max_requests_per_sec_cap": 2000.0,
            },
            "archetype_spec": {
                "base_request_rate_rps": 80.0,
                "demand_signal_key": "builtin_diurnal_web_curve",
                "dimensions": {
                    "patience": 0.55,
                    "frustration_accumulation": 0.45,
                    "persistence": 0.50,
                    "reaction_time": 0.45,
                    "retry_tendency": 0.65,
                    "abandonment_tendency": 0.35,
                    "adaptability": 0.25,
                    "technical_skill": 0.40,
                    "error_probability": 0.10,
                    "risk_tolerance": 0.25,
                },
                "behavioral_variability": 0.25,
                "manual_refresh_burst_multiplier": 2.1,
            },
        },
        {
            "key": "builtin_power_user",
            "name": "Power User / Operator",
            "name_pl": "Zaawansowany użytkownik / Operator",
            "description": "Higher-patience, adaptable human operator capable of switching endpoints and diagnosing errors calmly.",
            "archetype": "human",
            "role_tag": "power_user",
            "default_instance_count": 40,
            "capabilities": {
                "allowed_actions": ["http_get", "http_post", "admin_console"],
                "allowed_protocols": ["https"],
                "can_switch_target": True,
                "can_use_backoff": True,
                "max_requests_per_sec_cap": 500.0,
            },
            "archetype_spec": {
                "base_request_rate_rps": 25.0,
                "demand_signal_key": "builtin_diurnal_web_curve",
                "dimensions": {
                    "patience": 0.80,
                    "frustration_accumulation": 0.20,
                    "persistence": 0.78,
                    "reaction_time": 0.25,
                    "retry_tendency": 0.50,
                    "abandonment_tendency": 0.12,
                    "adaptability": 0.82,
                    "technical_skill": 0.88,
                    "error_probability": 0.03,
                    "risk_tolerance": 0.45,
                },
                "behavioral_variability": 0.15,
                "manual_refresh_burst_multiplier": 1.3,
            },
        },
        {
            "key": "builtin_retry_api_bot",
            "name": "API Integration Bot (Exp Backoff + CB)",
            "name_pl": "Bot API (Exponential Backoff + CB)",
            "description": "Block-flow driven automated API client with exponential backoff, jitter, and circuit breaker protection (no human radar).",
            "archetype": "bot",
            "role_tag": "api_client",
            "default_instance_count": 25,
            "capabilities": {
                "allowed_actions": ["api_call", "batch_sync"],
                "allowed_protocols": ["https", "grpc"],
                "can_switch_target": True,
                "can_use_backoff": True,
                "max_requests_per_sec_cap": 5000.0,
            },
            "archetype_spec": {
                "trigger_kind": "continuous_rate",
                "interval_sec": 1.0,
                "rate_rps": 120.0,
                "jitter_signal_key": "builtin_gaussian_jitter",
                "workflow_flow_key": "builtin_exp_backoff_cb_bot",
                "retry_strategy": "exponential_backoff",
                "max_retries": 3,
                "timeout_sec": 2.0,
                "concurrency_limit": 64,
                "circuit_breaker_enabled": True,
                "circuit_breaker_failure_threshold_pct": 50.0,
                "respect_retry_after": True,
            },
        },
        {
            "key": "builtin_health_probe_bot",
            "name": "Health Monitoring Probe Bot",
            "name_pl": "Bot monitoringu (Health Probe)",
            "description": "Deterministic periodic monitoring probe running fixed 5-second checks with zero retry amplification.",
            "archetype": "bot",
            "role_tag": "monitoring_probe",
            "default_instance_count": 10,
            "capabilities": {
                "allowed_actions": ["health_probe", "icmp_ping"],
                "allowed_protocols": ["https", "icmp"],
                "can_switch_target": False,
                "can_use_backoff": False,
                "max_requests_per_sec_cap": 200.0,
            },
            "archetype_spec": {
                "trigger_kind": "fixed_interval",
                "interval_sec": 5.0,
                "rate_rps": 2.0,
                "workflow_flow_key": "builtin_health_probe_bot",
                "retry_strategy": "none",
                "max_retries": 0,
                "timeout_sec": 1.0,
                "concurrency_limit": 10,
                "circuit_breaker_enabled": False,
                "respect_retry_after": False,
            },
        },
        {
            "key": "builtin_ai_coordinator",
            "name": "AI Coordinator Agent (MAS)",
            "name_pl": "Agent AI: Koordynator (MAS)",
            "description": "Hierarchical orchestrator agent delegating sub-tasks via Blackboard/A2A, reading Shared Memory, and sensing digital pheromones.",
            "archetype": "ai_agent",
            "role_tag": "coordinator",
            "default_instance_count": 1,
            "capabilities": {
                "allowed_actions": ["llm_call", "a2a_send", "blackboard_post", "memory_read"],
                "allowed_protocols": ["https", "mcp"],
                "can_switch_target": True,
                "can_use_backoff": True,
                "max_requests_per_sec_cap": 100.0,
                "max_tokens_per_task": 96_000,
            },
            "archetype_spec": {
                "agent_role": "coordinator",
                "policy_flow_key": "builtin_ai_coordinator_loop",
                "max_turns_per_task": 16,
                "max_delegation_depth": 3,
                "avg_prompt_tokens": 2400,
                "avg_completion_tokens": 600,
                "context_growth_tokens_per_turn": 400,
                "max_total_tokens_per_task": 96_000,
                "llm_base_latency_ms": 950.0,
                "llm_latency_signal_key": "builtin_gaussian_jitter",
                "replan_probability_on_tool_error": 0.70,
                "blackboard_id": "default_blackboard",
                "shared_memory_id": "default_shared_memory",
                "pheromone_channels_read": ["congestion_avoid", "rate_limit_429"],
                "pheromone_channels_write": ["priority_route"],
            },
        },
        {
            "key": "builtin_ai_worker",
            "name": "AI Tool Worker Agent (MAS)",
            "name_pl": "Agent AI: Worker narzędziowy (MAS)",
            "description": "Autonomous AI worker claiming tasks from Blackboard, querying Shared Memory/RAG, executing tool calls, and depositing congestion pheromones.",
            "archetype": "ai_agent",
            "role_tag": "worker",
            "default_instance_count": 8,
            "capabilities": {
                "allowed_actions": ["llm_call", "tool_call", "blackboard_claim", "memory_read", "memory_write"],
                "allowed_protocols": ["https", "mcp"],
                "can_switch_target": True,
                "can_use_backoff": True,
                "max_requests_per_sec_cap": 250.0,
                "max_tokens_per_task": 64_000,
            },
            "archetype_spec": {
                "agent_role": "worker",
                "policy_flow_key": "builtin_ai_coordinator_loop",
                "max_turns_per_task": 12,
                "max_delegation_depth": 1,
                "avg_prompt_tokens": 1800,
                "avg_completion_tokens": 450,
                "context_growth_tokens_per_turn": 350,
                "max_total_tokens_per_task": 64_000,
                "llm_base_latency_ms": 800.0,
                "llm_latency_signal_key": "builtin_gaussian_jitter",
                "replan_probability_on_tool_error": 0.60,
                "blackboard_id": "default_blackboard",
                "shared_memory_id": "default_shared_memory",
                "pheromone_channels_read": ["congestion_avoid", "priority_route"],
                "pheromone_channels_write": ["congestion_avoid", "rate_limit_429"],
                "supervisor_actor_key": "builtin_ai_coordinator",
            },
        },
    ]
    out: dict[str, dict[str, Any]] = {}
    for item in raw_items:
        caps = ActorCapabilitiesSpec.model_validate(item["capabilities"]).model_dump(mode="json")
        arch_spec = validate_actor_archetype_spec(item["archetype"], item["archetype_spec"])
        prefs = ActorPreferencesSpec().model_dump(mode="json")
        key = item["key"]
        out[key] = {
            "id": key,
            "project_id": None,
            "key": key,
            "name": item["name"],
            "name_pl": item["name_pl"],
            "description": item["description"],
            "archetype": item["archetype"],
            "role_tag": item["role_tag"],
            "default_instance_count": item["default_instance_count"],
            "scope": "builtin",
            "owner_user_id": "system",
            "capabilities": caps,
            "archetype_spec": arch_spec,
            "preferences": prefs,
            "validation_status": "valid",
            "version": 1,
            "is_builtin": True,
            "created_at": _BUILTIN_TIMESTAMP,
            "updated_at": _BUILTIN_TIMESTAMP,
        }
    return out


BUILTIN_SIGNALS: dict[str, dict[str, Any]] = _build_builtin_signals()
BUILTIN_BEHAVIOR_FLOWS: dict[str, dict[str, Any]] = _build_builtin_behavior_flows()
BUILTIN_ACTORS: dict[str, dict[str, Any]] = _build_builtin_actors()


def get_builtin_signal(signal_id_or_key: str) -> dict[str, Any] | None:
    return BUILTIN_SIGNALS.get(signal_id_or_key)


def get_builtin_behavior_flow(flow_id_or_key: str) -> dict[str, Any] | None:
    return BUILTIN_BEHAVIOR_FLOWS.get(flow_id_or_key)


def get_builtin_actor(actor_id_or_key: str) -> dict[str, Any] | None:
    return BUILTIN_ACTORS.get(actor_id_or_key)


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def serialize_signal(row: SignalDefinition) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "name_pl": row.name_pl or row.name,
        "description": row.description,
        "kind": row.kind,
        "sharing_mode": row.sharing_mode,
        "unit": row.unit,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "spec": row.spec_json or {},
        "validation_status": row.validation_status,
        "version": row.version,
        "is_builtin": bool(row.is_builtin),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_behavior_flow(row: BehaviorFlow) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "name_pl": row.name_pl or row.name,
        "description": row.description,
        "flow_kind": row.flow_kind,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "graph": row.graph_json or {},
        "compiled_digest": row.compiled_digest,
        "validation_status": row.validation_status,
        "version": row.version,
        "is_builtin": bool(row.is_builtin),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_actor(row: ActorDefinition) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "name_pl": row.name_pl or row.name,
        "description": row.description,
        "archetype": row.archetype,
        "role_tag": row.role_tag,
        "default_instance_count": row.default_instance_count,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "capabilities": row.capabilities_json or {},
        "archetype_spec": row.archetype_spec_json or {},
        "preferences": row.preferences_json or {},
        "validation_status": row.validation_status,
        "version": row.version,
        "is_builtin": bool(row.is_builtin),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_behavioral_scenario(row: BehavioralScenario) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "twin_id": row.twin_id,
        "key": row.key,
        "name": row.name,
        "description": row.description,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "duration_sec": row.duration_sec,
        "dt_sec": row.dt_sec,
        "seed": row.seed,
        "actor_bindings": row.actor_bindings_json or [],
        "mas_topology": row.mas_topology_json or {},
        "timeline": row.timeline_json or [],
        "version": row.version,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


# ---------------------------------------------------------------------------
# Visibility, uniqueness & slug helpers
# ---------------------------------------------------------------------------


def _matches_search(item: dict[str, Any], q: str | None) -> bool:
    if not q or not q.strip():
        return True
    needle = q.strip().lower()
    haystack = " ".join(
        str(item.get(field) or "") for field in ("key", "name", "name_pl", "description", "role_tag")
    ).lower()
    return needle in haystack


def _library_visibility_clause(model_cls, project_id: str, actor: Actor):
    return or_(
        model_cls.scope == "org",
        and_(model_cls.scope == "project", model_cls.project_id == project_id),
        and_(
            model_cls.scope == "private",
            model_cls.project_id == project_id,
            model_cls.owner_user_id == actor.id,
        ),
    )


def _check_library_key_unique(
    db: Session,
    model_cls,
    *,
    scope: PersistedScope,
    project_id: str | None,
    owner_user_id: str,
    key: str,
    exclude_id: str | None = None,
) -> None:
    if scope == "org":
        stmt = select(model_cls.id).where(model_cls.scope == "org", model_cls.key == key)
    elif scope == "project":
        stmt = select(model_cls.id).where(
            model_cls.scope == "project",
            model_cls.project_id == project_id,
            model_cls.key == key,
        )
    else:
        stmt = select(model_cls.id).where(
            model_cls.scope == "private",
            model_cls.project_id == project_id,
            model_cls.owner_user_id == owner_user_id,
            model_cls.key == key,
        )
    if exclude_id is not None:
        stmt = stmt.where(model_cls.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise BehavioralConflictError(f"Key '{key}' already exists in scope '{scope}'")


def _slug_clone_key(base_key: str, db: Session, model_cls, *, scope: PersistedScope, project_id: str | None, owner_user_id: str) -> str:
    clean = re.sub(r"[^a-z0-9_-]+", "_", base_key.lower()).strip("_-")
    if not clean or not clean[0].isalnum():
        clean = f"item_{clean}"
    base = f"{clean[:68]}_copy"
    candidate = base
    idx = 2
    while True:
        try:
            _check_library_key_unique(
                db,
                model_cls,
                scope=scope,
                project_id=project_id,
                owner_user_id=owner_user_id,
                key=candidate,
            )
            return candidate
        except BehavioralConflictError:
            suffix = f"_{idx}"
            candidate = f"{base[: 80 - len(suffix)]}{suffix}"
            idx += 1


# ---------------------------------------------------------------------------
# Signals service
# ---------------------------------------------------------------------------


def list_signals(
    db: Session,
    project_id: str,
    actor: Actor,
    *,
    scope: LibraryScope | None = None,
    kind: SignalKind | None = None,
    q: str | None = None,
    include_builtin: bool = True,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if include_builtin and (scope is None or scope == "builtin"):
        for b in BUILTIN_SIGNALS.values():
            if kind is not None and b["kind"] != kind:
                continue
            if _matches_search(b, q):
                items.append(b)
    if scope != "builtin":
        stmt = select(SignalDefinition).where(_library_visibility_clause(SignalDefinition, project_id, actor))
        if scope is not None:
            stmt = stmt.where(SignalDefinition.scope == scope)
        if kind is not None:
            stmt = stmt.where(SignalDefinition.kind == kind)
        stmt = stmt.order_by(SignalDefinition.updated_at.desc(), SignalDefinition.key.asc())
        for row in db.scalars(stmt).all():
            serialized = serialize_signal(row)
            if _matches_search(serialized, q):
                items.append(serialized)
    return items


def create_signal(
    db: Session,
    project_id: str,
    actor: Actor,
    payload: SignalCreate,
) -> SignalDefinition:
    spec = validate_signal_spec(payload.kind, payload.spec)
    row_project_id = None if payload.scope == "org" else project_id
    _check_library_key_unique(
        db,
        SignalDefinition,
        scope=payload.scope,
        project_id=row_project_id,
        owner_user_id=actor.id,
        key=payload.key,
    )
    row = SignalDefinition(
        project_id=row_project_id,
        key=payload.key,
        name=payload.name.strip(),
        name_pl=(payload.name_pl or payload.name).strip(),
        description=payload.description.strip(),
        kind=payload.kind,
        sharing_mode=payload.sharing_mode,
        unit=payload.unit.strip(),
        scope=payload.scope,
        owner_user_id=actor.id,
        spec_json=spec,
        validation_status=payload.validation_status,
        version=1,
        is_builtin=False,
    )
    db.add(row)
    db.flush()
    return row


def update_signal(
    db: Session,
    row: SignalDefinition,
    project_id: str,
    payload: SignalUpdate,
) -> SignalDefinition:
    next_kind: SignalKind = payload.kind or row.kind  # type: ignore[assignment]
    next_spec_raw = payload.spec if payload.spec is not None else (row.spec_json or {})
    validated_spec = validate_signal_spec(next_kind, next_spec_raw)

    next_scope: PersistedScope = payload.scope or row.scope  # type: ignore[assignment]
    next_project_id = None if next_scope == "org" else (row.project_id or project_id)
    if next_scope != row.scope:
        _check_library_key_unique(
            db,
            SignalDefinition,
            scope=next_scope,
            project_id=next_project_id,
            owner_user_id=row.owner_user_id,
            key=row.key,
            exclude_id=row.id,
        )

    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.name_pl is not None:
        row.name_pl = payload.name_pl.strip()
    if payload.description is not None:
        row.description = payload.description.strip()
    row.kind = next_kind
    if payload.sharing_mode is not None:
        row.sharing_mode = payload.sharing_mode
    if payload.unit is not None:
        row.unit = payload.unit.strip()
    row.scope = next_scope
    row.project_id = next_project_id
    row.spec_json = validated_spec
    if payload.validation_status is not None:
        row.validation_status = payload.validation_status
    row.version += 1
    row.updated_at = utcnow()
    db.flush()
    return row


def clone_signal_source(
    db: Session,
    project_id: str,
    actor: Actor,
    source: dict[str, Any],
    req: LibraryCloneRequest,
) -> SignalDefinition:
    row_project_id = None if req.scope == "org" else project_id
    key = req.key or _slug_clone_key(
        str(source["key"]),
        db,
        SignalDefinition,
        scope=req.scope,
        project_id=row_project_id,
        owner_user_id=actor.id,
    )
    payload = SignalCreate(
        key=key,
        name=(req.name or f"{source['name']} (Copy)")[:120],
        name_pl=(req.name_pl or f"{source.get('name_pl') or source['name']} (Kopia)")[:120],
        description=str(source.get("description") or ""),
        kind=source["kind"],
        sharing_mode=source["sharing_mode"],
        unit=str(source.get("unit") or "ratio"),
        scope=req.scope,
        spec=dict(source.get("spec") or {}),
        validation_status="valid",
    )
    return create_signal(db, project_id, actor, payload)


# ---------------------------------------------------------------------------
# Behavior Flows service
# ---------------------------------------------------------------------------


def list_behavior_flows(
    db: Session,
    project_id: str,
    actor: Actor,
    *,
    scope: LibraryScope | None = None,
    flow_kind: BehaviorFlowKind | None = None,
    q: str | None = None,
    include_builtin: bool = True,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if include_builtin and (scope is None or scope == "builtin"):
        for b in BUILTIN_BEHAVIOR_FLOWS.values():
            if flow_kind is not None and b["flow_kind"] != flow_kind:
                continue
            if _matches_search(b, q):
                items.append(b)
    if scope != "builtin":
        stmt = select(BehaviorFlow).where(_library_visibility_clause(BehaviorFlow, project_id, actor))
        if scope is not None:
            stmt = stmt.where(BehaviorFlow.scope == scope)
        if flow_kind is not None:
            stmt = stmt.where(BehaviorFlow.flow_kind == flow_kind)
        stmt = stmt.order_by(BehaviorFlow.updated_at.desc(), BehaviorFlow.key.asc())
        for row in db.scalars(stmt).all():
            serialized = serialize_behavior_flow(row)
            if _matches_search(serialized, q):
                items.append(serialized)
    return items


def create_behavior_flow(
    db: Session,
    project_id: str,
    actor: Actor,
    payload: BehaviorFlowCreate,
) -> BehaviorFlow:
    graph, digest = validate_behavior_flow_graph(payload.flow_kind, payload.graph)
    row_project_id = None if payload.scope == "org" else project_id
    _check_library_key_unique(
        db,
        BehaviorFlow,
        scope=payload.scope,
        project_id=row_project_id,
        owner_user_id=actor.id,
        key=payload.key,
    )
    row = BehaviorFlow(
        project_id=row_project_id,
        key=payload.key,
        name=payload.name.strip(),
        name_pl=(payload.name_pl or payload.name).strip(),
        description=payload.description.strip(),
        flow_kind=payload.flow_kind,
        scope=payload.scope,
        owner_user_id=actor.id,
        graph_json=graph,
        compiled_digest=digest,
        validation_status=payload.validation_status,
        version=1,
        is_builtin=False,
    )
    db.add(row)
    db.flush()
    return row


def update_behavior_flow(
    db: Session,
    row: BehaviorFlow,
    project_id: str,
    payload: BehaviorFlowUpdate,
) -> BehaviorFlow:
    next_kind: BehaviorFlowKind = payload.flow_kind or row.flow_kind  # type: ignore[assignment]
    next_graph_raw = payload.graph if payload.graph is not None else (row.graph_json or {})
    graph, digest = validate_behavior_flow_graph(next_kind, next_graph_raw)

    next_scope: PersistedScope = payload.scope or row.scope  # type: ignore[assignment]
    next_project_id = None if next_scope == "org" else (row.project_id or project_id)
    if next_scope != row.scope:
        _check_library_key_unique(
            db,
            BehaviorFlow,
            scope=next_scope,
            project_id=next_project_id,
            owner_user_id=row.owner_user_id,
            key=row.key,
            exclude_id=row.id,
        )

    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.name_pl is not None:
        row.name_pl = payload.name_pl.strip()
    if payload.description is not None:
        row.description = payload.description.strip()
    row.flow_kind = next_kind
    row.scope = next_scope
    row.project_id = next_project_id
    row.graph_json = graph
    row.compiled_digest = digest
    if payload.validation_status is not None:
        row.validation_status = payload.validation_status
    row.version += 1
    row.updated_at = utcnow()
    db.flush()
    return row


def clone_behavior_flow_source(
    db: Session,
    project_id: str,
    actor: Actor,
    source: dict[str, Any],
    req: LibraryCloneRequest,
) -> BehaviorFlow:
    row_project_id = None if req.scope == "org" else project_id
    key = req.key or _slug_clone_key(
        str(source["key"]),
        db,
        BehaviorFlow,
        scope=req.scope,
        project_id=row_project_id,
        owner_user_id=actor.id,
    )
    payload = BehaviorFlowCreate(
        key=key,
        name=(req.name or f"{source['name']} (Copy)")[:120],
        name_pl=(req.name_pl or f"{source.get('name_pl') or source['name']} (Kopia)")[:120],
        description=str(source.get("description") or ""),
        flow_kind=source["flow_kind"],
        scope=req.scope,
        graph=dict(source.get("graph") or {}),
        validation_status="valid",
    )
    return create_behavior_flow(db, project_id, actor, payload)


# ---------------------------------------------------------------------------
# Actors service
# ---------------------------------------------------------------------------


def list_actors(
    db: Session,
    project_id: str,
    actor: Actor,
    *,
    scope: LibraryScope | None = None,
    archetype: ActorArchetype | None = None,
    q: str | None = None,
    include_builtin: bool = True,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if include_builtin and (scope is None or scope == "builtin"):
        for b in BUILTIN_ACTORS.values():
            if archetype is not None and b["archetype"] != archetype:
                continue
            if _matches_search(b, q):
                items.append(b)
    if scope != "builtin":
        stmt = select(ActorDefinition).where(_library_visibility_clause(ActorDefinition, project_id, actor))
        if scope is not None:
            stmt = stmt.where(ActorDefinition.scope == scope)
        if archetype is not None:
            stmt = stmt.where(ActorDefinition.archetype == archetype)
        stmt = stmt.order_by(ActorDefinition.updated_at.desc(), ActorDefinition.key.asc())
        for row in db.scalars(stmt).all():
            serialized = serialize_actor(row)
            if _matches_search(serialized, q):
                items.append(serialized)
    return items


def create_actor(
    db: Session,
    project_id: str,
    actor: Actor,
    payload: ActorCreate,
) -> ActorDefinition:
    arch_spec = validate_actor_archetype_spec(payload.archetype, payload.archetype_spec)
    row_project_id = None if payload.scope == "org" else project_id
    _check_library_key_unique(
        db,
        ActorDefinition,
        scope=payload.scope,
        project_id=row_project_id,
        owner_user_id=actor.id,
        key=payload.key,
    )
    row = ActorDefinition(
        project_id=row_project_id,
        key=payload.key,
        name=payload.name.strip(),
        name_pl=(payload.name_pl or payload.name).strip(),
        description=payload.description.strip(),
        archetype=payload.archetype,
        role_tag=payload.role_tag.strip(),
        default_instance_count=payload.default_instance_count,
        scope=payload.scope,
        owner_user_id=actor.id,
        capabilities_json=payload.capabilities.model_dump(mode="json"),
        archetype_spec_json=arch_spec,
        preferences_json=payload.preferences.model_dump(mode="json"),
        validation_status=payload.validation_status,
        version=1,
        is_builtin=False,
    )
    db.add(row)
    db.flush()
    return row


def update_actor(
    db: Session,
    row: ActorDefinition,
    project_id: str,
    payload: ActorUpdate,
) -> ActorDefinition:
    next_archetype: ActorArchetype = payload.archetype or row.archetype  # type: ignore[assignment]
    if payload.archetype_spec is not None:
        raw_spec = payload.archetype_spec
    elif payload.archetype is not None and payload.archetype != row.archetype:
        raw_spec = {}
    else:
        raw_spec = row.archetype_spec_json or {}
    arch_spec = validate_actor_archetype_spec(next_archetype, raw_spec)

    next_scope: PersistedScope = payload.scope or row.scope  # type: ignore[assignment]
    next_project_id = None if next_scope == "org" else (row.project_id or project_id)
    if next_scope != row.scope:
        _check_library_key_unique(
            db,
            ActorDefinition,
            scope=next_scope,
            project_id=next_project_id,
            owner_user_id=row.owner_user_id,
            key=row.key,
            exclude_id=row.id,
        )

    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.name_pl is not None:
        row.name_pl = payload.name_pl.strip()
    if payload.description is not None:
        row.description = payload.description.strip()
    row.archetype = next_archetype
    if payload.role_tag is not None:
        row.role_tag = payload.role_tag.strip()
    if payload.default_instance_count is not None:
        row.default_instance_count = payload.default_instance_count
    row.scope = next_scope
    row.project_id = next_project_id
    if payload.capabilities is not None:
        row.capabilities_json = payload.capabilities.model_dump(mode="json")
    row.archetype_spec_json = arch_spec
    if payload.preferences is not None:
        row.preferences_json = payload.preferences.model_dump(mode="json")
    if payload.validation_status is not None:
        row.validation_status = payload.validation_status
    row.version += 1
    row.updated_at = utcnow()
    db.flush()
    return row


def clone_actor_source(
    db: Session,
    project_id: str,
    actor: Actor,
    source: dict[str, Any],
    req: LibraryCloneRequest,
) -> ActorDefinition:
    row_project_id = None if req.scope == "org" else project_id
    key = req.key or _slug_clone_key(
        str(source["key"]),
        db,
        ActorDefinition,
        scope=req.scope,
        project_id=row_project_id,
        owner_user_id=actor.id,
    )
    payload = ActorCreate(
        key=key,
        name=(req.name or f"{source['name']} (Copy)")[:120],
        name_pl=(req.name_pl or f"{source.get('name_pl') or source['name']} (Kopia)")[:120],
        description=str(source.get("description") or ""),
        archetype=source["archetype"],
        role_tag=str(source.get("role_tag") or "end_user"),
        default_instance_count=int(source.get("default_instance_count") or 10),
        scope=req.scope,
        capabilities=ActorCapabilitiesSpec.model_validate(source.get("capabilities") or {}),
        archetype_spec=dict(source.get("archetype_spec") or {}),
        preferences=ActorPreferencesSpec.model_validate(source.get("preferences") or {}),
        validation_status="valid",
    )
    return create_actor(db, project_id, actor, payload)


# ---------------------------------------------------------------------------
# Behavioral Scenarios service
# ---------------------------------------------------------------------------


def _validate_scenario_twin(
    db: Session,
    project_id: str | None,
    twin_id: str | None,
    *,
    scope: PersistedScope = "project",
) -> None:
    if twin_id is None:
        return
    if scope == "org" or project_id is None:
        raise BehavioralLibraryError("Organization-scoped scenarios cannot pin a project-specific twin_id")
    twin = db.get(Twin, twin_id)
    if twin is None or twin.project_id != project_id:
        raise BehavioralLibraryError("Referenced twin_id does not exist in this project")


def _check_scenario_key_unique(
    db: Session,
    project_id: str | None,
    scope: PersistedScope,
    owner_user_id: str,
    key: str,
    exclude_id: str | None = None,
) -> None:
    if scope == "org":
        stmt = select(BehavioralScenario.id).where(
            BehavioralScenario.scope == "org",
            BehavioralScenario.key == key,
        )
    elif scope == "private":
        stmt = select(BehavioralScenario.id).where(
            BehavioralScenario.project_id == project_id,
            BehavioralScenario.scope == "private",
            BehavioralScenario.owner_user_id == owner_user_id,
            BehavioralScenario.key == key,
        )
    else:
        stmt = select(BehavioralScenario.id).where(
            BehavioralScenario.project_id == project_id,
            BehavioralScenario.scope == "project",
            BehavioralScenario.key == key,
        )
    if exclude_id is not None:
        stmt = stmt.where(BehavioralScenario.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise BehavioralConflictError(f"Scenario key '{key}' already exists in scope '{scope}'")


def _validate_scenario_mas_topology(mas_topology: dict[str, Any]) -> dict[str, Any]:
    """Validate optional scenario `mas_topology` eagerly against `MasTopologySpec` (including DAG cycle checks)."""
    if not mas_topology:
        return {}
    from app.domain.sim_engine.behavioral.mas import MasTopologySpec

    try:
        parsed = MasTopologySpec.model_validate(mas_topology)
    except (ValidationError, ValueError) as exc:
        raise BehavioralLibraryError(f"Invalid mas_topology: {exc}") from exc
    return parsed.model_dump(mode="json")


def list_behavioral_scenarios(
    db: Session,
    project_id: str,
    actor: Actor,
    *,
    scope: PersistedScope | None = None,
    q: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(BehavioralScenario).where(
        or_(
            BehavioralScenario.scope == "org",
            and_(
                BehavioralScenario.project_id == project_id,
                or_(
                    BehavioralScenario.scope != "private",
                    BehavioralScenario.owner_user_id == actor.id,
                ),
            ),
        )
    )
    if scope is not None:
        stmt = stmt.where(BehavioralScenario.scope == scope)
    stmt = stmt.order_by(BehavioralScenario.updated_at.desc(), BehavioralScenario.key.asc())
    items: list[dict[str, Any]] = []
    for row in db.scalars(stmt).all():
        serialized = serialize_behavioral_scenario(row)
        if _matches_search(serialized, q):
            items.append(serialized)
    return items


def create_behavioral_scenario(
    db: Session,
    project_id: str,
    actor: Actor,
    payload: BehavioralScenarioCreate,
) -> BehavioralScenario:
    row_project_id = None if payload.scope == "org" else project_id
    _validate_scenario_twin(db, row_project_id, payload.twin_id, scope=payload.scope)
    _check_scenario_key_unique(db, row_project_id, payload.scope, actor.id, payload.key)
    validated_mas = _validate_scenario_mas_topology(payload.mas_topology)
    row = BehavioralScenario(
        project_id=row_project_id,
        twin_id=None if payload.scope == "org" else payload.twin_id,
        key=payload.key,
        name=payload.name.strip(),
        description=payload.description.strip(),
        scope=payload.scope,
        owner_user_id=actor.id,
        duration_sec=payload.duration_sec,
        dt_sec=payload.dt_sec,
        seed=payload.seed,
        actor_bindings_json=[b.model_dump(mode="json") for b in payload.actor_bindings],
        mas_topology_json=validated_mas,
        timeline_json=payload.timeline,
        version=1,
    )
    db.add(row)
    db.flush()
    return row


def update_behavioral_scenario(
    db: Session,
    row: BehavioralScenario,
    project_id: str,
    payload: BehavioralScenarioUpdate,
) -> BehavioralScenario:
    next_scope: PersistedScope = payload.scope or row.scope  # type: ignore[assignment]
    next_project_id = None if next_scope == "org" else (row.project_id or project_id)
    if payload.twin_id is not None:
        _validate_scenario_twin(db, next_project_id, payload.twin_id, scope=next_scope)
    if next_scope != row.scope:
        _check_scenario_key_unique(db, next_project_id, next_scope, row.owner_user_id, row.key, exclude_id=row.id)
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.description is not None:
        row.description = payload.description.strip()
    row.scope = next_scope
    row.project_id = next_project_id
    if next_scope == "org":
        row.twin_id = None
    elif payload.twin_id is not None:
        row.twin_id = payload.twin_id
    if payload.duration_sec is not None:
        row.duration_sec = payload.duration_sec
    if payload.dt_sec is not None:
        row.dt_sec = payload.dt_sec
    if payload.seed is not None:
        row.seed = payload.seed
    if payload.actor_bindings is not None:
        row.actor_bindings_json = [b.model_dump(mode="json") for b in payload.actor_bindings]
    if payload.mas_topology is not None:
        row.mas_topology_json = _validate_scenario_mas_topology(payload.mas_topology)
    if payload.timeline is not None:
        row.timeline_json = payload.timeline
    row.version += 1
    row.updated_at = utcnow()
    db.flush()
    return row


# ---------------------------------------------------------------------------
# ADR-016 Phase 4: Read-only component behavioral / MAS binding resolution
# & cross-module library lookup helpers (zero InfraModel / Twin mutation)
# ---------------------------------------------------------------------------


def resolve_accessible_signal_for_project(
    db: Session,
    project_id: str | None,
    actor: Actor,
    signal_id_or_key: str,
) -> dict[str, Any] | None:
    """Resolve a builtin, org-scoped, or project-visible SignalDefinition for `actor`."""
    builtin = get_builtin_signal(signal_id_or_key)
    if builtin is not None:
        return builtin
    if not project_id:
        row = db.scalar(
            select(SignalDefinition).where(
                SignalDefinition.scope == "org",
                or_(SignalDefinition.id == signal_id_or_key, SignalDefinition.key == signal_id_or_key),
            )
        )
        return serialize_signal(row) if row is not None else None
    for item in list_signals(db, project_id, actor, include_builtin=False):
        if item["id"] == signal_id_or_key or item["key"] == signal_id_or_key:
            return item
    return None


def resolve_accessible_actor_for_project(
    db: Session,
    project_id: str | None,
    actor: Actor,
    actor_id_or_key: str,
) -> dict[str, Any] | None:
    """Resolve a builtin, org-scoped, or project-visible ActorDefinition for `actor`."""
    builtin = get_builtin_actor(actor_id_or_key)
    if builtin is not None:
        return builtin
    if not project_id:
        row = db.scalar(
            select(ActorDefinition).where(
                ActorDefinition.scope == "org",
                or_(ActorDefinition.id == actor_id_or_key, ActorDefinition.key == actor_id_or_key),
            )
        )
        return serialize_actor(row) if row is not None else None
    for item in list_actors(db, project_id, actor, include_builtin=False):
        if item["id"] == actor_id_or_key or item["key"] == actor_id_or_key:
            return item
    return None


def get_component_behavioral_bindings(
    db: Session,
    project_id: str,
    actor: Actor,
    component_ref: str,
    *,
    component_uid: str | None = None,
) -> dict[str, Any]:
    """Read-only lookup of all BAS actors, behavior flows, scenarios, and MAS roles bound to a component.

    Matches against both `component_ref` (typically `component.id`) and optional durable `component_uid`.
    Strictly read-only — never modifies `InfraModel`, `Twin.revision`, or any library record.
    """
    match_refs = {ref.strip() for ref in (component_ref, component_uid) if ref and ref.strip()}
    all_actors = list_actors(db, project_id, actor, include_builtin=True)
    all_flows = list_behavior_flows(db, project_id, actor, include_builtin=True)
    all_scenarios = list_behavioral_scenarios(db, project_id, actor)

    actors_by_ref: dict[str, dict[str, Any]] = {}
    for item in all_actors:
        actors_by_ref[item["id"]] = item
        actors_by_ref[item["key"]] = item

    flows_by_ref: dict[str, dict[str, Any]] = {}
    for item in all_flows:
        flows_by_ref[item["id"]] = item
        flows_by_ref[item["key"]] = item

    mas_roles: list[dict[str, Any]] = []
    seen_mas_roles: set[tuple[str, str, str]] = set()
    bound_actors: list[dict[str, Any]] = []
    seen_actors: set[tuple[str, str]] = set()
    bound_flows: list[dict[str, Any]] = []
    seen_flows: set[str] = set()
    bound_scenarios: list[dict[str, Any]] = []
    seen_scenarios: set[str] = set()

    def _add_mas_role(role: str, source_kind: str, source_id: str, source_name: str) -> None:
        key = (role, source_kind, source_id)
        if key in seen_mas_roles:
            return
        seen_mas_roles.add(key)
        mas_roles.append(
            {
                "role": role,
                "source_kind": source_kind,
                "source_id": source_id,
                "source_name": source_name,
            }
        )

    def _add_actor(item: dict[str, Any], binding_kind: str, scenario_name: str | None = None) -> None:
        key = (str(item["id"]), binding_kind)
        if key in seen_actors:
            return
        seen_actors.add(key)
        bound_actors.append(
            {
                "id": item["id"],
                "key": item["key"],
                "name": item["name"],
                "name_pl": item.get("name_pl") or item["name"],
                "archetype": item["archetype"],
                "role_tag": item.get("role_tag", ""),
                "scope": item["scope"],
                "binding_kind": binding_kind,
                "scenario_name": scenario_name,
            }
        )

    def _add_flow(item: dict[str, Any], block_ids: list[str], block_labels: list[str]) -> None:
        fid = str(item["id"])
        if fid in seen_flows:
            return
        seen_flows.add(fid)
        graph = item.get("graph") if isinstance(item.get("graph"), dict) else {}
        bound_flows.append(
            {
                "id": item["id"],
                "key": item["key"],
                "name": item["name"],
                "name_pl": item.get("name_pl") or item["name"],
                "flow_kind": item["flow_kind"],
                "scope": item["scope"],
                "sla_target_ms": graph.get("sla_target_ms"),
                "block_ids": block_ids,
                "block_labels": block_labels,
            }
        )

    def _str_matches(val: Any) -> bool:
        return isinstance(val, str) and val.strip() in match_refs

    def _list_matches(vals: Any) -> bool:
        return isinstance(vals, list) and any(_str_matches(v) for v in vals)

    # 1. Scan ActorDefinitions (archetype_spec & MAS hooks)
    for item in all_actors:
        spec = item.get("archetype_spec") if isinstance(item.get("archetype_spec"), dict) else {}
        if not spec and isinstance(item.get("spec"), dict):
            spec = item["spec"]
        archetype = item.get("archetype")
        if archetype == "ai_agent":
            mas_hooks = spec.get("mas_hooks") if isinstance(spec.get("mas_hooks"), dict) else {}
            role_checks = [
                ("llm_gateway", [spec.get("llm_gateway_component_uid"), mas_hooks.get("llm_gateway_component_uid")]),
                (
                    "blackboard",
                    [
                        spec.get("blackboard_id"),
                        spec.get("blackboard_component_uid"),
                        mas_hooks.get("blackboard_component_uid"),
                    ],
                ),
                (
                    "shared_memory",
                    [
                        spec.get("shared_memory_id"),
                        spec.get("shared_memory_component_uid"),
                        mas_hooks.get("shared_memory_component_uid"),
                    ],
                ),
                (
                    "a2a_broker",
                    [
                        spec.get("a2a_broker_component_uid"),
                        mas_hooks.get("a2a_broker_component_uid"),
                    ],
                ),
            ]
            for role, vals in role_checks:
                if any(_str_matches(v) for v in vals):
                    _add_mas_role(role, "actor", str(item["id"]), str(item["name"]))
                    _add_actor(item, role)
            for list_key in ("tool_target_uids", "tool_component_uids", "allowed_tool_uids"):
                if _list_matches(spec.get(list_key)) or _list_matches(mas_hooks.get(list_key)):
                    _add_mas_role("tool_endpoint", "actor", str(item["id"]), str(item["name"]))
                    _add_actor(item, "tool_endpoint")
        elif archetype == "bot":
            cb = spec.get("circuit_breaker") if isinstance(spec.get("circuit_breaker"), dict) else {}
            if (
                _list_matches(spec.get("fallback_target_uids"))
                or _str_matches(spec.get("fallback_target_uid"))
                or _str_matches(cb.get("fallback_target_uid"))
            ):
                _add_actor(item, "fallback_target")
            if _str_matches(spec.get("target_component_uid")) or _list_matches(spec.get("target_component_uids")):
                _add_actor(item, "bot_target")
        elif archetype == "human":
            if _str_matches(spec.get("target_component_uid")) or _str_matches(spec.get("entry_component_uid")):
                _add_actor(item, "entry_target")

    # 2. Scan BehaviorFlows (including business_process, bot_workflow, ai_agent_policy)
    for flow in all_flows:
        graph = flow.get("graph") if isinstance(flow.get("graph"), dict) else {}
        matched_blocks: list[str] = []
        matched_labels: list[str] = []
        for node in graph.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            params = node.get("params") if isinstance(node.get("params"), dict) else {}
            if (
                _str_matches(node.get("component_uid"))
                or _str_matches(params.get("component_uid"))
                or _str_matches(params.get("target_component_uid"))
            ):
                matched_blocks.append(str(node.get("id") or ""))
                matched_labels.append(str(node.get("label_pl") or node.get("label") or node.get("id") or ""))
        if (
            matched_blocks
            or _list_matches(graph.get("target_component_uids"))
            or _str_matches(graph.get("owner_component_uid"))
        ):
            _add_flow(flow, matched_blocks, matched_labels)

    # 3. Scan BehavioralScenarios (actor_bindings + mas_topology)
    for scen in all_scenarios:
        scen_matched = False
        scen_id = str(scen["id"])
        scen_name = str(scen["name"])

        for binding in scen.get("actor_bindings") or []:
            if not isinstance(binding, dict):
                continue
            targets = binding.get("target_component_uids") or binding.get("target_component_ids") or []
            if _list_matches(targets):
                scen_matched = True
                actor_ref = str(binding.get("actor_id") or "")
                actor_item = actors_by_ref.get(actor_ref)
                if actor_item is not None:
                    _add_actor(actor_item, "scenario_target", scenario_name=scen_name)
                flow_ref = str(binding.get("business_flow_id") or "")
                flow_item = flows_by_ref.get(flow_ref)
                if flow_item is not None:
                    _add_flow(flow_item, [], [])

        mas_topo = scen.get("mas_topology") if isinstance(scen.get("mas_topology"), dict) else {}
        if mas_topo:
            for bb in mas_topo.get("blackboards") or []:
                if isinstance(bb, dict) and (
                    _str_matches(bb.get("backing_component_uid")) or _str_matches(bb.get("component_uid"))
                ):
                    scen_matched = True
                    _add_mas_role("blackboard", "scenario", scen_id, scen_name)
            if isinstance(mas_topo.get("blackboard"), dict) and (
                _str_matches(mas_topo["blackboard"].get("backing_component_uid"))
                or _str_matches(mas_topo["blackboard"].get("component_uid"))
            ):
                scen_matched = True
                _add_mas_role("blackboard", "scenario", scen_id, scen_name)

            for sm in (mas_topo.get("memories") or []) + (mas_topo.get("shared_memories") or []):
                if isinstance(sm, dict) and (
                    _str_matches(sm.get("backing_component_uid")) or _str_matches(sm.get("component_uid"))
                ):
                    scen_matched = True
                    _add_mas_role("shared_memory", "scenario", scen_id, scen_name)
            if isinstance(mas_topo.get("shared_memory"), dict) and (
                _str_matches(mas_topo["shared_memory"].get("backing_component_uid"))
                or _str_matches(mas_topo["shared_memory"].get("component_uid"))
            ):
                scen_matched = True
                _add_mas_role("shared_memory", "scenario", scen_id, scen_name)

            for ch in mas_topo.get("a2a_channels") or []:
                if isinstance(ch, dict) and _str_matches(ch.get("broker_component_uid")):
                    scen_matched = True
                    _add_mas_role("a2a_broker", "scenario", scen_id, scen_name)

            hier = mas_topo.get("hierarchy") if isinstance(mas_topo.get("hierarchy"), dict) else {}
            if hier:
                if _str_matches(hier.get("llm_gateway_component_uid")):
                    scen_matched = True
                    _add_mas_role("llm_gateway", "scenario", scen_id, scen_name)
                if _list_matches(hier.get("tool_component_ids")):
                    scen_matched = True
                    _add_mas_role("tool_endpoint", "scenario", scen_id, scen_name)

            pf = mas_topo.get("pheromone_field") if isinstance(mas_topo.get("pheromone_field"), dict) else {}
            for ch in pf.get("channels") or []:
                if isinstance(ch, dict) and _list_matches(ch.get("target_component_uids")):
                    scen_matched = True
                    _add_mas_role("tool_endpoint", "scenario", scen_id, scen_name)

        if scen_matched and scen_id not in seen_scenarios:
            seen_scenarios.add(scen_id)
            bound_scenarios.append(
                {
                    "id": scen_id,
                    "key": scen["key"],
                    "name": scen_name,
                    "scope": scen["scope"],
                }
            )

    return {
        "project_id": project_id,
        "component_ref": component_ref,
        "component_uid": component_uid,
        "read_only": True,
        "mas_roles": mas_roles,
        "bound_actors": bound_actors,
        "bound_flows": bound_flows,
        "bound_scenarios": bound_scenarios,
        "total_bindings": len(mas_roles) + len(bound_actors) + len(bound_flows) + len(bound_scenarios),
    }
