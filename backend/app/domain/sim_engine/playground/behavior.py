"""Multi-Dimensional Actor Behavior Model, Dynamic Parameter Sources, Radar Spectrum
(with P10-P90 population bands), Heterogeneity, and Extensible State Machine (Sections 4-8).

Architectural guarantees:
- Distinct semantic separation without redundant entities:
    ActorCapabilities & ActorPolicy (permissions/limits — never escalated by behavior!)
    vs BehaviorDimensionSpec (typed, unit-aware behavioral spectrum)
    vs ActorPreferences (weighted target/action/protocol/resource/time maps)
    vs ActorStateMachine (single cohesive state machine with weighted action choice & Blueprint hooks)
    vs ActorPopulationV2 (multiple simultaneous heterogeneous populations: cohort default, aggregate, capped agent_based).
- Every active behavioral dimension genuinely drives simulation decisions (e.g. changing
  `persistence` changes continuation/retry depth; `adaptability` drives `switching_target`;
  `patience` & `frustration_accumulation` govern frustration & abandonment; `reaction_time`
  governs evaluation delay; `technical_skill` & `error_probability` govern client error rate).
- Dimensions not yet wired to runtime are explicitly marked `implemented=False`.
- Dynamic value sources distinguish sampling cadence (`init_actor`, `cohort_distribution`,
  `time_varying`, `on_event`, `env_reactive`) and NEVER resample on UI render frames.
"""
from __future__ import annotations

import math
import time
from enum import Enum
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.playground.actors import (
    MAX_ACTOR_POPULATION,
    MAX_AGENT_BASED_POPULATION,
    ActorRoleKind,
    InteractionMechanism,
    RetryPolicySpec,
    RetryStrategyKind,
    SimulationGranularity,
)
from app.domain.sim_engine.playground.functions import (
    BlueprintEvalContext,
    BlueprintGraphSpec,
    CompiledFunctionPlan,
    CurveSpec,
    CustomExpressionSpec,
    FunctionDefinition,
    NamedNoiseSource,
    compile_function_definition,
    evaluate_blueprint_plan,
    evaluate_compiled_expression,
    evaluate_curve,
    sample_named_noise,
)
from app.domain.sim_engine.playground.prng import DeterministicPRNG, derive_seed

# ---------------------------------------------------------------------------
# 1. Dynamic Parameter Value Sources (Section 6)
# ---------------------------------------------------------------------------

ParameterSourceKind = Literal[
    "constant",
    "time_function",
    "custom_expression",
    "curve",
    "probability_distribution",
    "noise_source",
    "blueprint_output",
    "timeline_signal",
    "environment_state",
    "actor_state",
    "external_metric",
]

SamplingCadence = Literal[
    "init_actor",
    "cohort_distribution",
    "time_varying",
    "on_event",
    "env_reactive",
]

BehaviorGroup = Literal[
    "activity",
    "predictability",
    "problem_reaction",
    "competence",
    "preferences",
    "custom",
]


class ParameterValueSource(FrozenStrictModel):
    """Binds a behavioral dimension to a constant, expression, curve, noise, blueprint, or runtime signal."""

    source_kind: ParameterSourceKind = "constant"
    cadence: SamplingCadence = "time_varying"
    constant_value: float = 0.5
    # Expression / Time Function
    expression: str | None = Field(default=None, max_length=512)
    function_id: str | None = Field(default=None, max_length=64)
    # Curve / Noise / Blueprint / Timeline / Metric references
    curve_id: str | None = Field(default=None, max_length=64)
    noise_id: str | None = Field(default=None, max_length=64)
    blueprint_id: str | None = Field(default=None, max_length=64)
    timeline_signal_key: str | None = Field(default=None, max_length=64)
    metric_component_id: str | None = Field(default=None, max_length=64)
    metric_key: str | None = Field(default=None, max_length=64)
    actor_state_field: str | None = Field(default=None, max_length=64)
    # Distribution parameters (used when source_kind == 'probability_distribution')
    dist_kind: Literal["normal", "uniform", "lognormal", "bernoulli", "poisson"] = "normal"
    dist_param_a: float = 0.5
    dist_param_b: float = 0.1
    # Modulation gain/bias (for noise/signal scaling)
    scale: float = 1.0
    offset: float = 0.0
    seed_offset: int = 0


class BehaviorDimensionSpec(FrozenStrictModel):
    """Typed, unit-aware behavioral dimension with explicit runtime usage semantics (Section 4.2)."""

    id: str = Field(min_length=1, max_length=48, pattern=r"^[a-z][a-z0-9_]{0,47}$")
    name: str = Field(min_length=1, max_length=80)
    name_pl: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=280)
    group: BehaviorGroup = "activity"
    value_type: Literal["float", "probability", "rate", "duration", "integer", "ratio"] = "ratio"
    unit: str = Field(default="ratio", max_length=24)
    min_value: float = 0.0
    max_value: float = 1.0
    default_value: float = 0.5
    # False for e.g. reaction_time where lower time = faster reaction (radar axis shows reaction speed!)
    radar_invert: bool = False
    radar_label: str | None = None
    value_source: ParameterValueSource = Field(default_factory=ParameterValueSource)
    runtime_usage: str = Field(default="", max_length=240)
    implemented: bool = True
    active_on_radar: bool = True

    @model_validator(mode="after")
    def validate_bounds(self) -> "BehaviorDimensionSpec":
        if self.max_value <= self.min_value:
            raise AstValidationError(f"BehaviorDimensionSpec '{self.id}': max_value must exceed min_value.")
        return self


def default_behavior_dimensions() -> tuple[BehaviorDimensionSpec, ...]:
    """Canonical multi-dimensional behavioral catalog covering all 4 scalar groups (Section 4.1)."""
    def _dim(
        dim_id: str,
        name: str,
        name_pl: str,
        group: BehaviorGroup,
        vtype: Literal["float", "probability", "rate", "duration", "integer", "ratio"],
        unit: str,
        lo: float,
        hi: float,
        default: float,
        usage: str,
        *,
        radar_invert: bool = False,
        radar_label: str | None = None,
        active_on_radar: bool = True,
        implemented: bool = True,
    ) -> BehaviorDimensionSpec:
        return BehaviorDimensionSpec(
            id=dim_id,
            name=name,
            name_pl=name_pl,
            description=usage,
            group=group,
            value_type=vtype,
            unit=unit,
            min_value=lo,
            max_value=hi,
            default_value=default,
            radar_invert=radar_invert,
            radar_label=radar_label,
            value_source=ParameterValueSource(source_kind="constant", constant_value=default),
            runtime_usage=usage,
            implemented=implemented,
            active_on_radar=active_on_radar,
        )

    return (
        # Activity
        _dim("activity", "Activity", "Aktywność", "activity", "ratio", "ratio", 0.0, 1.0, 0.65, "Modulates fraction of active population generating demand each tick."),
        _dim("frequency", "Frequency", "Częstotliwość", "activity", "rate", "ops/s", 0.01, 5.0, 0.15, "Scales per-actor operation demand rate relative to baseline frequency."),
        _dim("session_duration", "Session Duration", "Czas sesji", "activity", "duration", "s", 5.0, 600.0, 90.0, "Planned P4 session-level duration parameter (not active in cohort tick runtime).", active_on_radar=False, implemented=False),
        _dim("concurrency", "Concurrency", "Współbieżność", "activity", "integer", "req", 1.0, 16.0, 2.0, "Planned P4 per-actor concurrency cap (not active in cohort tick runtime).", active_on_radar=False, implemented=False),
        _dim("burstiness", "Burstiness", "Impulsowość", "activity", "ratio", "ratio", 0.0, 1.0, 0.25, "Amplifies clustered arrival spikes on top of base frequency."),
        _dim("idle_time", "Idle Time", "Czas bezczynności", "activity", "duration", "s", 0.0, 120.0, 10.0, "Planned P4 inter-session pause parameter (not active in cohort tick runtime).", active_on_radar=False, implemented=False),
        # Predictability
        _dim("predictability", "Predictability", "Przewidywalność", "predictability", "ratio", "ratio", 0.0, 1.0, 0.65, "Controls inverse dispersion of arrival rates and retry jitter."),
        _dim("consistency", "Consistency", "Spójność", "predictability", "ratio", "ratio", 0.0, 1.0, 0.70, "Dampens stochastic burst variance across consecutive ticks.", active_on_radar=False),
        _dim("noise_level", "Noise Sensitivity", "Podatność na szum", "predictability", "ratio", "ratio", 0.0, 1.0, 0.20, "Coupling amplitude of procedural noise/stochastic disturbances into actor demand."),
        _dim("temporal_correlation", "Temporal Correlation", "Korelacja czasowa", "predictability", "ratio", "ratio", 0.0, 1.0, 0.45, "AR(1) temporal carry-over of effective actor activity from the previous tick.", active_on_radar=False),
        _dim("behavioral_variability", "Behavioral Variability", "Zmienność populacji", "predictability", "ratio", "ratio", 0.0, 1.0, 0.20, "Drives P10-P90 population spread on Radar Chart and cohort demand dispersion.", active_on_radar=False),
        # Problem Reaction
        _dim("persistence", "Persistence", "Wytrwałość", "problem_reaction", "ratio", "ratio", 0.0, 1.0, 0.60, "Scales effective retry ceiling and willingness to continue after errors."),
        _dim("patience", "Patience", "Cierpliwość", "problem_reaction", "duration", "s", 1.0, 120.0, 18.0, "Tolerable latency/wait duration before frustration spikes and abandonment triggers."),
        _dim("reaction_time", "Reaction Time", "Czas reakcji", "problem_reaction", "duration", "s", 0.1, 15.0, 1.5, "Delay before evaluating failure and issuing retry or target switch.", radar_invert=True, radar_label="Reaction Speed (1/s)"),
        _dim("retry_tendency", "Retry Tendency", "Skłonność do Retry", "problem_reaction", "probability", "prob", 0.0, 1.0, 0.60, "Base probability of entering Retrying/Backoff on failed attempt."),
        _dim("abandonment_tendency", "Abandonment Tendency", "Skłonność do rezygnacji", "problem_reaction", "probability", "prob", 0.0, 1.0, 0.15, "Base probability of abandoning workflow upon error or high frustration."),
        _dim("adaptability", "Adaptability", "Adaptacyjność", "problem_reaction", "ratio", "ratio", 0.0, 1.0, 0.35, "Probability of Switching Target / applying backoff adaptation under outage."),
        _dim("frustration_accumulation", "Frustration Accumulation", "Narastanie frustracji", "problem_reaction", "rate", "1/err", 0.0, 1.0, 0.25, "Rate at which consecutive errors/timeouts elevate actor frustration state."),
        # Competence & Decisions
        _dim("technical_skill", "Technical Skill", "Kompetencje techniczne", "competence", "ratio", "ratio", 0.0, 1.0, 0.50, "Improves target failover selection quality and reduces invalid requests."),
        _dim("error_probability", "Client Error Probability", "Prawd. błędu aktora", "competence", "probability", "prob", 0.0, 0.5, 0.02, "Baseline probability of malformed/erroneous client request.", active_on_radar=False),
        _dim("risk_tolerance", "Risk Tolerance", "Tolerancja ryzyka", "competence", "ratio", "ratio", 0.0, 1.0, 0.40, "Willingness to keep sending traffic into degraded components (independent of skill!).", active_on_radar=False),
        _dim("security_awareness", "Security Awareness", "Świadomość bezp.", "competence", "ratio", "ratio", 0.0, 1.0, 0.60, "Planned P4 security-incident reaction modifier (explicitly non-active in P0-P3).", implemented=False, active_on_radar=False),
        _dim("decision_accuracy", "Decision Accuracy", "Trafność decyzji", "competence", "ratio", "ratio", 0.0, 1.0, 0.75, "Accuracy of selecting healthy fallback targets during target switch.", active_on_radar=False),
        _dim("learning_rate", "Learning Rate", "Tempo uczenia", "competence", "ratio", "ratio", 0.0, 1.0, 0.15, "Rate at which actors adapt away from degraded components over ticks.", active_on_radar=False),
    )


# ---------------------------------------------------------------------------
# 2. Capabilities, Policy & Weighted Preferences (Section 4 & 7)
# ---------------------------------------------------------------------------

class ActorCapabilities(FrozenStrictModel):
    """Explicit capabilities & permissions — NEVER escalated by behavioral profile edits."""

    allowed_actions: tuple[str, ...] = ("http_get", "http_post")
    allowed_protocols: tuple[str, ...] = ("https", "http")
    can_switch_target: bool = True
    can_use_backoff: bool = True
    max_requests_per_sec_cap: float = Field(default=5000.0, ge=0.0, le=1_000_000.0)


class ActorPolicy(FrozenStrictModel):
    """Operational guardrails & retry limits independent from behavioral traits."""

    interaction_mechanism: InteractionMechanism = InteractionMechanism.HTTP_RETRY
    retry_policy: RetryPolicySpec = Field(default_factory=RetryPolicySpec)
    respect_circuit_breaker: bool = False
    allow_fallback_targets: bool = True


class ActorPreferences(FrozenStrictModel):
    """Weighted multi-dimensional preference distributions (separate from scalar Radar axes!)."""

    target_weights: dict[str, float] = Field(default_factory=lambda: {"lb_1": 1.0})
    action_weights: dict[str, float] = Field(default_factory=lambda: {"read": 0.7, "write": 0.3})
    protocol_weights: dict[str, float] = Field(default_factory=lambda: {"https": 0.9, "http": 0.1})
    resource_weights: dict[str, float] = Field(default_factory=lambda: {"compute": 0.6, "database": 0.4})
    time_preference_curve_id: str | None = None


# ---------------------------------------------------------------------------
# 3. Extensible Actor State Machine (Section 7)
# ---------------------------------------------------------------------------

class ActorStateKind(str, Enum):
    IDLE = "idle"
    ACTIVE = "active"
    WAITING = "waiting"
    EXECUTING = "executing"
    EVALUATING = "evaluating"
    RETRYING = "retrying"
    BACKOFF = "backoff"
    FRUSTRATED = "frustrated"
    SWITCHING_TARGET = "switching_target"
    ABANDONED = "abandoned"
    COMPLETED = "completed"


ALL_BUILTIN_ACTOR_STATES: tuple[str, ...] = tuple(s.value for s in ActorStateKind)


class StateTransitionRule(FrozenStrictModel):
    """Declarative state transition with guard condition, weight, and optional Blueprint override."""

    id: str = Field(min_length=1, max_length=64)
    from_state: str = Field(min_length=1, max_length=48)
    to_state: str = Field(min_length=1, max_length=48)
    trigger: Literal[
        "tick",
        "demand",
        "response_ok",
        "error",
        "timeout",
        "high_latency",
        "high_frustration",
        "target_unavailable",
        "retry_exhausted",
        "blueprint",
    ] = "error"
    condition_expression: str | None = Field(default=None, max_length=256)
    blueprint_id: str | None = Field(default=None, max_length=64)
    base_weight: float = Field(default=1.0, ge=0.0, le=100.0)
    priority: int = Field(default=10, ge=0, le=1000)
    enabled: bool = True


class ActorStateMachineSpec(FrozenStrictModel):
    """Single cohesive state machine driving actor lifecycle & problem reactions."""

    initial_state: str = ActorStateKind.ACTIVE.value
    states: tuple[str, ...] = ALL_BUILTIN_ACTOR_STATES
    transitions: tuple[StateTransitionRule, ...] = ()
    behavior_blueprint_id: str | None = None


def default_actor_state_machine(behavior_blueprint_id: str | None = None) -> ActorStateMachineSpec:
    return ActorStateMachineSpec(
        initial_state=ActorStateKind.ACTIVE.value,
        states=ALL_BUILTIN_ACTOR_STATES,
        behavior_blueprint_id=behavior_blueprint_id,
        transitions=(
            StateTransitionRule(id="tr_idle_active", from_state="idle", to_state="active", trigger="demand", base_weight=1.0, priority=10),
            StateTransitionRule(id="tr_active_exec", from_state="active", to_state="executing", trigger="demand", base_weight=1.0, priority=10),
            StateTransitionRule(id="tr_exec_wait", from_state="executing", to_state="waiting", trigger="tick", base_weight=1.0, priority=10),
            StateTransitionRule(id="tr_wait_complete", from_state="waiting", to_state="completed", trigger="response_ok", base_weight=1.0, priority=20),
            StateTransitionRule(id="tr_wait_eval_err", from_state="waiting", to_state="evaluating", trigger="error", base_weight=1.0, priority=20),
            StateTransitionRule(id="tr_wait_eval_to", from_state="waiting", to_state="evaluating", trigger="timeout", base_weight=1.0, priority=25),
            StateTransitionRule(id="tr_eval_retry", from_state="evaluating", to_state="retrying", trigger="error", condition_expression="retry_tendency * persistence > 0.25", base_weight=0.60, priority=15),
            StateTransitionRule(id="tr_eval_backoff", from_state="evaluating", to_state="backoff", trigger="high_latency", condition_expression="adaptability >= 0.45", base_weight=0.45, priority=18),
            StateTransitionRule(id="tr_eval_switch", from_state="evaluating", to_state="switching_target", trigger="target_unavailable", condition_expression="adaptability >= 0.50", base_weight=0.40, priority=22),
            StateTransitionRule(id="tr_eval_frust", from_state="evaluating", to_state="frustrated", trigger="high_frustration", condition_expression="frustration >= 0.65", base_weight=0.55, priority=24),
            StateTransitionRule(id="tr_frust_abandon", from_state="frustrated", to_state="abandoned", trigger="high_frustration", condition_expression="abandonment_tendency + frustration * 0.5 >= 0.55", base_weight=0.70, priority=30),
            StateTransitionRule(id="tr_eval_abandon", from_state="evaluating", to_state="abandoned", trigger="retry_exhausted", base_weight=1.0, priority=40),
        ),
    )


# ---------------------------------------------------------------------------
# 4. Heterogeneity, Correlations & Multi-Population Definition (Section 8)
# ---------------------------------------------------------------------------

class DimensionHeterogeneity(FrozenStrictModel):
    dimension_id: str = Field(min_length=1, max_length=48)
    dist_kind: Literal["none", "normal", "uniform", "lognormal"] = "normal"
    spread: float = Field(default=0.12, ge=0.0, le=2.0)  # std dev or half-width in normalized [0..1] space


class FeatureCorrelationSpec(FrozenStrictModel):
    """Explicit opt-in correlation between two behavioral dimensions (-0.95..+0.95). Never hardcoded!"""

    dim_a: str = Field(min_length=1, max_length=48)
    dim_b: str = Field(min_length=1, max_length=48)
    coefficient: float = Field(default=0.0, ge=-0.95, le=0.95)


class ActorPopulationV2(FrozenStrictModel):
    """Complete multi-dimensional actor population (supports multiple simultaneous populations)."""

    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    role: ActorRoleKind = ActorRoleKind.END_USER
    color: str = Field(default="#38bdf8", max_length=32)
    enabled: bool = True
    granularity: SimulationGranularity = SimulationGranularity.COHORT
    population_size: int = Field(default=500, ge=1, le=MAX_ACTOR_POPULATION)
    base_request_rate_rps: float = Field(default=50.0, ge=0.0, le=1_000_000.0)
    dimensions: tuple[BehaviorDimensionSpec, ...] = Field(default_factory=default_behavior_dimensions)
    capabilities: ActorCapabilities = Field(default_factory=ActorCapabilities)
    policy: ActorPolicy = Field(default_factory=ActorPolicy)
    preferences: ActorPreferences = Field(default_factory=ActorPreferences)
    state_machine: ActorStateMachineSpec = Field(default_factory=default_actor_state_machine)
    heterogeneity: tuple[DimensionHeterogeneity, ...] = ()
    correlations: tuple[FeatureCorrelationSpec, ...] = ()
    # Optional custom retry delay function ID (e.g. 'retry_delay' tile!)
    retry_delay_function_id: str | None = None
    fallback_target_ids: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_population(self) -> "ActorPopulationV2":
        if self.granularity == SimulationGranularity.AGENT_BASED and self.population_size > MAX_AGENT_BASED_POPULATION:
            raise AstValidationError(
                f"Population '{self.id}': Agent-Based granularity is capped at {MAX_AGENT_BASED_POPULATION} actors "
                f"(requested {self.population_size}). Switch to 'cohort' or reduce population size; "
                "granularity is never downgraded silently."
            )
        return self

    def dimension_map(self) -> dict[str, BehaviorDimensionSpec]:
        return {d.id: d for d in self.dimensions}


# ---------------------------------------------------------------------------
# 5. Dynamic Parameter Resolution & Radar Chart Projection (Sections 5 & 6)
# ---------------------------------------------------------------------------

def normalize_dimension_value(dim: BehaviorDimensionSpec, physical_value: float) -> float:
    span = max(1e-9, dim.max_value - dim.min_value)
    n = max(0.0, min(1.0, (physical_value - dim.min_value) / span))
    return round(1.0 - n if dim.radar_invert else n, 4)


def denormalize_dimension_value(dim: BehaviorDimensionSpec, radar_norm: float) -> float:
    n = max(0.0, min(1.0, radar_norm))
    if dim.radar_invert:
        n = 1.0 - n
    return round(dim.min_value + n * (dim.max_value - dim.min_value), 6)


def resolve_dimension_value(
    dim: BehaviorDimensionSpec,
    *,
    time_sec: float,
    dt_sec: float = 1.0,
    seed: int = 42,
    population_id: str = "pop",
    tick: int = 0,
    actor_vars: dict[str, float] | None = None,
    component_metrics: dict[str, dict[str, Any]] | None = None,
    timeline_signals: dict[str, float] | None = None,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    compiled_functions: dict[str, CompiledFunctionPlan] | None = None,
    blueprints: dict[str, BlueprintGraphSpec] | None = None,
    compiled_blueprints: dict[str, CompiledFunctionPlan] | None = None,
    inline_expr_cache: dict[str, CompiledFunctionPlan] | None = None,
    tick_bp_cache: dict[tuple[str, str], dict[str, Any]] | None = None,
    bp_eval_ms_box: list[float] | None = None,
    blueprint_memory: dict[str, Any] | None = None,
    init_cache: dict[str, float] | None = None,
) -> float:
    """Resolve a BehaviorDimensionSpec using its declared ParameterValueSource & cadence."""
    src = dim.value_source
    cache_key = f"{population_id}::{dim.id}"
    if src.cadence == "init_actor" and init_cache is not None and cache_key in init_cache:
        return init_cache[cache_key]

    av = actor_vars or {}
    cm = component_metrics or {}
    tsig = timeline_signals or {}
    raw = float(src.constant_value)

    if src.source_kind == "constant":
        raw = float(src.constant_value)
    elif src.source_kind in ("time_function", "custom_expression"):
        expr_text = src.expression
        fspec = (custom_functions or {}).get(src.function_id or "") if src.function_id else None
        if src.function_id and (compiled_functions and src.function_id in compiled_functions or fspec is not None):
            plan = (compiled_functions or {}).get(src.function_id)
            if plan is None and fspec is not None:
                plan = compile_function_definition(
                    FunctionDefinition(id=fspec.id, name=fspec.name, version=fspec.version, kind="expression", expression_spec=fspec)
                )
            if plan is not None:
                env = {"t": time_sec, "dt": dt_sec, "sim.t": time_sec, "sim.dt": dt_sec, **av}
                raw = evaluate_compiled_expression(
                    plan,
                    env,
                    noise_library=noise_library,
                    curve_library=curve_library,
                    consumer_id=cache_key,
                    seed=seed,
                )
        elif expr_text:
            inline_key = f"{dim.id}::{expr_text}"
            plan = (inline_expr_cache or {}).get(inline_key)
            if plan is None:
                tmp_spec = CustomExpressionSpec(
                    id=f"inline_{dim.id}",
                    name=dim.name,
                    expression=expr_text,
                )
                plan = compile_function_definition(
                    FunctionDefinition(id=tmp_spec.id, name=tmp_spec.name, kind="expression", expression_spec=tmp_spec)
                )
                if inline_expr_cache is not None:
                    inline_expr_cache[inline_key] = plan
            env = {"t": time_sec, "dt": dt_sec, "sim.t": time_sec, "sim.dt": dt_sec, **av}
            raw = evaluate_compiled_expression(
                plan,
                env,
                noise_library=noise_library,
                curve_library=curve_library,
                consumer_id=cache_key,
                seed=seed,
            )
    elif src.source_kind == "curve":
        cspec = (curve_library or {}).get(src.curve_id or "")
        if cspec is not None:
            raw = evaluate_curve(cspec, time_sec) * src.scale + src.offset
    elif src.source_kind == "noise_source":
        nsrc = (noise_library or {}).get(src.noise_id or "")
        if nsrc is not None:
            raw = src.constant_value + sample_named_noise(nsrc, time_sec=time_sec, consumer_id=cache_key, step_index=tick) * src.scale + src.offset
    elif src.source_kind == "probability_distribution":
        rng = DeterministicPRNG(derive_seed(seed, population_id, dim.id, src.seed_offset, 0 if src.cadence == "init_actor" else tick))
        if src.dist_kind == "uniform":
            lo = min(src.dist_param_a, src.dist_param_b)
            hi = max(src.dist_param_a, src.dist_param_b)
            raw = rng.uniform(lo, hi)
        elif src.dist_kind == "lognormal":
            g = rng.normal(src.dist_param_a, max(0.0, src.dist_param_b))
            raw = math.exp(max(-15.0, min(15.0, g)))
        elif src.dist_kind == "bernoulli":
            raw = 1.0 if rng.bernoulli(max(0.0, min(1.0, src.dist_param_a))) else 0.0
        elif src.dist_kind == "poisson":
            raw = float(rng.poisson(max(0.0, src.dist_param_a)))
        else:
            raw = rng.normal(src.dist_param_a, max(0.0, src.dist_param_b))
    elif src.source_kind == "blueprint_output":
        bp_id = src.blueprint_id or ""
        bp = (blueprints or {}).get(bp_id)
        plan = (compiled_blueprints or {}).get(bp_id)
        if plan is None and bp is not None:
            plan = compile_function_definition(
                FunctionDefinition(id=bp.id, name=bp.name, version=bp.version, kind="blueprint", blueprint_spec=bp),
                custom_functions=custom_functions,
                subgraphs=blueprints,
            )
        if plan is not None:
            bp_tick_key = (population_id, bp_id)
            res = (tick_bp_cache or {}).get(bp_tick_key)
            if res is None:
                t_bp = time.perf_counter()
                res = evaluate_blueprint_plan(
                    plan,
                    BlueprintEvalContext(
                        time_sec=time_sec,
                        dt_sec=dt_sec,
                        seed=derive_seed(seed, population_id),
                        actor_vars=av,
                        component_metrics=cm,
                        consumer_id=population_id,
                    ),
                    state_memory=blueprint_memory,
                    noise_library=noise_library,
                    curve_library=curve_library,
                    custom_functions=custom_functions,
                    subgraphs=blueprints,
                )
                if bp_eval_ms_box is not None:
                    bp_eval_ms_box[0] += (time.perf_counter() - t_bp) * 1000.0
                if tick_bp_cache is not None:
                    tick_bp_cache[bp_tick_key] = res
            if isinstance(res["output_value"], (int, float)) and not isinstance(res["output_value"], bool):
                raw = float(res["output_value"]) * src.scale + src.offset
            elif isinstance(res["output_value"], bool):
                raw = 1.0 if res["output_value"] else 0.0
    elif src.source_kind == "timeline_signal":
        key = src.timeline_signal_key or dim.id
        raw = float(tsig.get(key, src.constant_value)) * src.scale + src.offset
    elif src.source_kind in ("environment_state", "external_metric"):
        cid = src.metric_component_id or next(iter(cm.keys()), "lb_1")
        mkey = src.metric_key or "error_rate_pct"
        raw = float(cm.get(cid, {}).get(mkey, src.constant_value)) * src.scale + src.offset
    elif src.source_kind == "actor_state":
        fld = src.actor_state_field or "frustration"
        raw = float(av.get(fld, src.constant_value)) * src.scale + src.offset

    clamped = max(dim.min_value, min(dim.max_value, float(raw)))
    if not math.isfinite(clamped):
        clamped = dim.default_value
    clamped = round(clamped, 6)
    if src.cadence == "init_actor" and init_cache is not None:
        init_cache[cache_key] = clamped
    return clamped


def compute_radar_spectrum(
    population: ActorPopulationV2,
    *,
    current_values: dict[str, float] | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Compute Radar Chart vertices distinguishing base profile, current/expected behavior & P10-P90 bands."""
    het_by_dim = {h.dimension_id: h for h in population.heterogeneity}
    dmap = population.dimension_map()
    var_dim = dmap.get("behavioral_variability")
    default_spread = float(var_dim.value_source.constant_value) * 0.45 if var_dim else 0.08

    # Apply explicit opt-in correlations across cohort samples (deterministic 64-sample quantile estimator)
    axes: list[dict[str, Any]] = []
    sample_count = 64
    base_z: dict[str, list[float]] = {}
    for dim in population.dimensions:
        rng = DeterministicPRNG(derive_seed(seed, population.id, dim.id, "radar_band"))
        base_z[dim.id] = [rng.normal(0.0, 1.0) for _ in range(sample_count)]

    # Mix correlated dimensions explicitly (never hardcoding skill vs risk!)
    corr_z = {k: list(v) for k, v in base_z.items()}
    for corr in population.correlations:
        if corr.dim_a in corr_z and corr.dim_b in corr_z and corr.dim_a != corr.dim_b:
            r = corr.coefficient
            comp = math.sqrt(max(0.0, 1.0 - r * r))
            corr_z[corr.dim_b] = [
                r * base_z[corr.dim_a][i] + comp * base_z[corr.dim_b][i] for i in range(sample_count)
            ]

    for dim in population.dimensions:
        base_phys = float(dim.value_source.constant_value)
        cur_phys = float(current_values.get(dim.id, base_phys)) if current_values else base_phys
        base_norm = normalize_dimension_value(dim, base_phys)
        cur_norm = normalize_dimension_value(dim, cur_phys)

        het = het_by_dim.get(dim.id)
        spread = het.spread if het else default_spread
        if het and het.dist_kind == "none":
            spread = 0.0

        samples_norm = sorted(max(0.0, min(1.0, cur_norm + z * spread)) for z in corr_z[dim.id])
        p10_norm = round(samples_norm[int(0.10 * (sample_count - 1))], 4)
        p90_norm = round(samples_norm[int(0.90 * (sample_count - 1))], 4)
        expected_norm = round(sum(samples_norm) / sample_count, 4)

        axes.append(
            {
                "id": dim.id,
                "name": dim.name,
                "name_pl": dim.name_pl,
                "radar_label": dim.radar_label or dim.name,
                "group": dim.group,
                "unit": dim.unit,
                "min_value": dim.min_value,
                "max_value": dim.max_value,
                "radar_invert": dim.radar_invert,
                "active_on_radar": dim.active_on_radar,
                "implemented": dim.implemented,
                "source_kind": dim.value_source.source_kind,
                "base_physical": round(base_phys, 4),
                "current_physical": round(cur_phys, 4),
                "base_norm": base_norm,
                "current_norm": cur_norm,
                "expected_norm": expected_norm,
                "p10_norm": p10_norm,
                "p90_norm": p90_norm,
                "p10_physical": round(denormalize_dimension_value(dim, p10_norm), 4),
                "p90_physical": round(denormalize_dimension_value(dim, p90_norm), 4),
                "runtime_usage": dim.runtime_usage,
            }
        )

    return {
        "population_id": population.id,
        "population_name": population.name,
        "role": population.role.value,
        "population_size": population.population_size,
        "granularity": population.granularity.value,
        "axes": axes,
    }


# ---------------------------------------------------------------------------
# 6. Curated V2 Actor Population Presets (Experiment A: Standard, Power, API)
# ---------------------------------------------------------------------------

def _override_dims(
    overrides: dict[str, dict[str, Any]],
) -> tuple[BehaviorDimensionSpec, ...]:
    out: list[BehaviorDimensionSpec] = []
    for dim in default_behavior_dimensions():
        ov = overrides.get(dim.id)
        if not ov:
            out.append(dim)
            continue
        src_data = dim.value_source.model_dump()
        if "constant_value" in ov:
            src_data["constant_value"] = ov["constant_value"]
        if "value_source" in ov and isinstance(ov["value_source"], dict):
            src_data.update(ov["value_source"])
        out.append(
            dim.model_copy(
                update={
                    "default_value": float(ov.get("constant_value", dim.default_value)),
                    "value_source": ParameterValueSource.model_validate(src_data),
                }
            )
        )
    return tuple(out)


def build_adaptive_actor_presets() -> tuple[ActorPopulationV2, ActorPopulationV2, ActorPopulationV2]:
    """Three contrasting actor populations for Reference Experiment A (Section 21)."""
    standard_user = ActorPopulationV2(
        id="pop_standard_users",
        name="Standard Users",
        role=ActorRoleKind.END_USER,
        color="#38bdf8",
        granularity=SimulationGranularity.COHORT,
        population_size=600,
        base_request_rate_rps=55.0,
        dimensions=_override_dims(
            {
                "activity": {
                    "constant_value": 0.62,
                    "value_source": {
                        "source_kind": "time_function",
                        "cadence": "time_varying",
                        "constant_value": 0.62,
                        "expression": "clamp(0.55 + 0.25 * sin(t / 18) + noise('activity_wave', t), 0.15, 1.0)",
                    },
                },
                "frequency": {"constant_value": 0.10},
                "burstiness": {"constant_value": 0.30},
                "predictability": {"constant_value": 0.50},
                "noise_level": {"constant_value": 0.30},
                "persistence": {"constant_value": 0.52},
                "patience": {"constant_value": 12.0},
                "reaction_time": {"constant_value": 1.6},
                "retry_tendency": {"constant_value": 0.62},
                "abandonment_tendency": {"constant_value": 0.24},
                "adaptability": {"constant_value": 0.20},
                "frustration_accumulation": {"constant_value": 0.35},
                "technical_skill": {"constant_value": 0.35},
                "behavioral_variability": {"constant_value": 0.28},
            }
        ),
        capabilities=ActorCapabilities(
            allowed_actions=("http_get", "http_post"),
            can_switch_target=False,
            can_use_backoff=False,
        ),
        policy=ActorPolicy(
            interaction_mechanism=InteractionMechanism.MANUAL_REFRESH,
            retry_policy=RetryPolicySpec(
                strategy=RetryStrategyKind.FIXED_INTERVAL,
                base_delay_sec=1.0,
                max_delay_sec=8.0,
                jitter_ratio=0.1,
                max_retries=5,
                timeout_sec=2.0,
            ),
            allow_fallback_targets=False,
        ),
        preferences=ActorPreferences(
            target_weights={"lb_1": 1.0},
            action_weights={"browse": 0.65, "submit": 0.35},
            protocol_weights={"https": 1.0},
        ),
        heterogeneity=(
            DimensionHeterogeneity(dimension_id="patience", dist_kind="normal", spread=0.18),
            DimensionHeterogeneity(dimension_id="persistence", dist_kind="normal", spread=0.15),
            DimensionHeterogeneity(dimension_id="technical_skill", dist_kind="normal", spread=0.16),
        ),
    )

    power_user = ActorPopulationV2(
        id="pop_power_users",
        name="Power Users",
        role=ActorRoleKind.POWER_USER,
        color="#a855f7",
        granularity=SimulationGranularity.COHORT,
        population_size=200,
        base_request_rate_rps=28.0,
        dimensions=_override_dims(
            {
                "activity": {
                    "constant_value": 0.80,
                    "value_source": {
                        "source_kind": "curve",
                        "cadence": "time_varying",
                        "constant_value": 0.80,
                        "curve_id": "power_user_activity",
                    },
                },
                "frequency": {"constant_value": 0.22},
                "burstiness": {"constant_value": 0.42},
                "predictability": {"constant_value": 0.62},
                "noise_level": {"constant_value": 0.18},
                "persistence": {"constant_value": 0.84},
                "patience": {"constant_value": 28.0},
                "reaction_time": {"constant_value": 0.9},
                "retry_tendency": {
                    "constant_value": 0.72,
                    "value_source": {
                        "source_kind": "blueprint_output",
                        "cadence": "env_reactive",
                        "constant_value": 0.72,
                        "blueprint_id": "bp_adaptive_power_user",
                    },
                },
                "abandonment_tendency": {"constant_value": 0.08},
                "adaptability": {"constant_value": 0.82},
                "frustration_accumulation": {"constant_value": 0.16},
                "technical_skill": {"constant_value": 0.85},
                "decision_accuracy": {"constant_value": 0.88},
                "behavioral_variability": {"constant_value": 0.16},
            }
        ),
        capabilities=ActorCapabilities(
            allowed_actions=("http_get", "http_post", "switch_endpoint"),
            can_switch_target=True,
            can_use_backoff=True,
        ),
        policy=ActorPolicy(
            interaction_mechanism=InteractionMechanism.HTTP_RETRY,
            retry_policy=RetryPolicySpec(
                strategy=RetryStrategyKind.EXPONENTIAL_BACKOFF,
                base_delay_sec=1.0,
                max_delay_sec=12.0,
                jitter_ratio=0.25,
                max_retries=4,
                timeout_sec=2.5,
            ),
            allow_fallback_targets=True,
        ),
        preferences=ActorPreferences(
            target_weights={"lb_1": 0.75, "app_1": 0.25},
            action_weights={"query": 0.55, "mutate": 0.35, "fallback": 0.10},
            protocol_weights={"https": 0.85, "grpc": 0.15},
        ),
        state_machine=default_actor_state_machine(behavior_blueprint_id="bp_adaptive_power_user"),
        retry_delay_function_id="retry_delay",
        fallback_target_ids=("app_1",),
        heterogeneity=(
            DimensionHeterogeneity(dimension_id="adaptability", dist_kind="normal", spread=0.10),
            DimensionHeterogeneity(dimension_id="technical_skill", dist_kind="normal", spread=0.10),
        ),
    )

    api_client = ActorPopulationV2(
        id="pop_api_clients",
        name="API Clients",
        role=ActorRoleKind.API_CLIENT,
        color="#22c55e",
        granularity=SimulationGranularity.COHORT,
        population_size=200,
        base_request_rate_rps=32.0,
        dimensions=_override_dims(
            {
                "activity": {"constant_value": 0.78},
                "frequency": {"constant_value": 0.20},
                "burstiness": {"constant_value": 0.12},
                "predictability": {"constant_value": 0.92},
                "noise_level": {"constant_value": 0.08},
                "persistence": {"constant_value": 0.70},
                "patience": {"constant_value": 20.0},
                "reaction_time": {"constant_value": 0.4},
                "retry_tendency": {"constant_value": 0.80},
                "abandonment_tendency": {"constant_value": 0.10},
                "adaptability": {"constant_value": 0.65},
                "frustration_accumulation": {"constant_value": 0.05},
                "technical_skill": {"constant_value": 0.95},
                "error_probability": {"constant_value": 0.005},
                "behavioral_variability": {"constant_value": 0.06},
            }
        ),
        capabilities=ActorCapabilities(
            allowed_actions=("api_call", "backoff_retry"),
            allowed_protocols=("https", "grpc"),
            can_switch_target=True,
            can_use_backoff=True,
        ),
        policy=ActorPolicy(
            interaction_mechanism=InteractionMechanism.POLLING,
            retry_policy=RetryPolicySpec(
                strategy=RetryStrategyKind.EXPONENTIAL_BACKOFF,
                base_delay_sec=1.0,
                max_delay_sec=16.0,
                jitter_ratio=0.35,
                max_retries=3,
                timeout_sec=2.0,
            ),
            respect_circuit_breaker=True,
            allow_fallback_targets=True,
        ),
        preferences=ActorPreferences(
            target_weights={"lb_1": 0.9, "app_1": 0.1},
            action_weights={"api_read": 0.6, "api_write": 0.4},
            protocol_weights={"grpc": 0.55, "https": 0.45},
        ),
        retry_delay_function_id="retry_delay",
        fallback_target_ids=("app_1",),
        heterogeneity=(
            DimensionHeterogeneity(dimension_id="predictability", dist_kind="normal", spread=0.04),
        ),
    )
    return standard_user, power_user, api_client
