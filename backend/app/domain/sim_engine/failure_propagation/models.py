"""Shared contracts, parameter schemas, and explainability models for Failure Propagation strategies.

This package implements the extensible Strategy Pattern for InfraTwin Studio's Failure Simulation
Module inside the unified Simulation Engine:
- `deterministic_bfs`: Deterministic Cascade (BFS) — default backward-compatible model.
- `weighted_cascade`: Weighted Dependency Cascade — continuous partial degradation [0, 1].
- `linear_threshold`: Linear Threshold Cascade — classical LTM & extended infrastructure variant.

Future propagation models (e.g. Load Redistribution / Motter–Lai, Independent Cascade, Hybrid
Cascade) plug into `FailurePropagationStrategy` / `PropagationModelRegistry`, whereas execution
strategies (Monte Carlo, Discrete Event Simulation) are intended to wrap any propagation strategy
as outer execution drivers rather than competing propagation models.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from app.domain.failure_propagation_schemas import (
    AggregationMethod as AggregationMethod,
    CompatibilityMode as CompatibilityMode,
    ComponentThresholdOverride as ComponentThresholdOverride,
    DependencyGroupOperator as DependencyGroupOperator,
    DependencyGroupRuleInput as DependencyGroupRuleInput,
    FailurePropagationParamsInput as FailurePropagationParamsInput,
    LinearThresholdVariant as LinearThresholdVariant,
    PropagationModelId as PropagationModelId,
    WeightNormalizationPolicy as WeightNormalizationPolicy,
    _check_finite_unit_float,
)

ConfigValueOrigin = Literal[
    "explicit_property",
    "scenario_override",
    "type_default",
    "relation_type_default",
    "global_default",
]
FailureNodeStatus = Literal[
    "failed_direct",
    "failed_cascade",
    "degraded",
    "protected_failover",
    "healthy",
    "indeterminate",
]
ConvergenceTerminationStatus = Literal[
    "CONVERGED",
    "FIXED_POINT",
    "MAX_ITERATIONS_REACHED",
    "OSCILLATION_DETECTED",
]

# Default weights per relationship type reflecting InfraTwin Studio RelationshipContract semantics.
# Structural/hard dependencies default to 1.0; synchronous API/routing to 0.8; soft/optional to 0.3;
# redundancy/backup/management/membership edges do NOT propagate service unavailability (0.0).
DEFAULT_RELATION_TYPE_WEIGHTS: dict[str, float] = {
    # Structural & physical hosting/utility dependencies
    "HOSTED_ON": 1.0,
    "CONTAINS": 1.0,
    "PART_OF": 1.0,
    "POWERED_BY": 1.0,
    "COOLED_BY": 1.0,
    # Hard functional & write data dependencies
    "REQUIRES": 1.0,
    "READS_WRITES": 1.0,
    "WRITES_TO": 1.0,
    "DEPLOYED_ON": 1.0,
    # Authentication (refined dynamically by fail_closed attribute when weight is not explicit)
    "AUTHENTICATES_VIA": 0.85,
    # Communication, routing, reads & messaging
    "CALLS_API": 0.8,
    "ROUTES_TO": 0.8,
    "READS_FROM": 0.75,
    "PUBLISHES_TO": 0.75,
    "CONSUMES_FROM": 0.75,
    "CONNECTS_TO": 0.7,
    # Soft / optional / resource sharing
    "OPTIONAL": 0.3,
    "USES": 0.3,
    "SHARES_RESOURCE_WITH": 0.25,
    # Redundancy, backup, security controls, observability, management & membership (non-propagating)
    "FAILOVER_TO": 0.0,
    "REPLICATES_TO": 0.0,
    "BACKED_UP_BY": 0.0,
    "PROTECTED_BY": 0.0,
    "MONITORED_BY": 0.0,
    "MANAGED_BY": 0.0,
    "LOCATED_IN": 0.0,
    "BELONGS_TO_ZONE": 0.0,
    "INSTANCE_OF": 0.0,
    "PROVIDES": 0.0,
    "BASED_ON": 0.0,
    "STARTS_AFTER": 0.0,
}

STRUCTURAL_HARD_REL_TYPES: frozenset[str] = frozenset(
    {"HOSTED_ON", "CONTAINS", "PART_OF", "POWERED_BY", "COOLED_BY"}
)
NON_AVAILABILITY_PROPAGATING_REL_TYPES: frozenset[str] = frozenset(
    {
        "FAILOVER_TO",
        "REPLICATES_TO",
        "BACKED_UP_BY",
        "PROTECTED_BY",
        "MONITORED_BY",
        "MANAGED_BY",
        "LOCATED_IN",
        "BELONGS_TO_ZONE",
        "INSTANCE_OF",
        "PROVIDES",
        "BASED_ON",
        "STARTS_AFTER",
    }
)
ALLOWED_DEPENDENCY_OPERATORS: frozenset[str] = frozenset(
    {"AND", "OR", "K_OF_N", "QUORUM", "ACTIVE_STANDBY"}
)


@dataclass(frozen=True, slots=True)
class ResolvedPropagationParams:
    """Concrete validated runtime parameters resolved for a specific propagation model."""

    model_id: PropagationModelId
    max_iterations: int
    compatibility_mode: CompatibilityMode
    source_degradation: float | None
    default_dependency_weight: float
    has_explicit_default_weight: bool
    relation_type_weights: dict[str, float]
    edge_weight_overrides: dict[str, float]
    failure_threshold: float
    min_degradation_threshold: float
    degradation_threshold: float
    aggregation_method: AggregationMethod
    convergence_epsilon: float
    component_thresholds: dict[str, tuple[float | None, float | None]]
    weight_normalization: WeightNormalizationPolicy
    ltm_variant: LinearThresholdVariant

    def to_dict(self) -> dict[str, Any]:
        if self.model_id == "deterministic_bfs":
            return {
                "compatibility_mode": self.compatibility_mode,
                "max_iterations": self.max_iterations,
                "source_degradation": self.source_degradation,
            }
        if self.model_id == "weighted_cascade":
            return {
                "default_dependency_weight": self.default_dependency_weight,
                "relation_type_weights": dict(sorted(self.relation_type_weights.items())),
                "edge_weight_overrides": dict(sorted(self.edge_weight_overrides.items())),
                "failure_threshold": self.failure_threshold,
                "min_degradation_threshold": self.min_degradation_threshold,
                "aggregation_method": self.aggregation_method,
                "convergence_epsilon": self.convergence_epsilon,
                "max_iterations": self.max_iterations,
                "source_degradation": self.source_degradation,
            }
        return {
            "ltm_variant": self.ltm_variant,
            "degradation_threshold": self.degradation_threshold,
            "failure_threshold": self.failure_threshold,
            "default_dependency_weight": self.default_dependency_weight,
            "relation_type_weights": dict(sorted(self.relation_type_weights.items())),
            "edge_weight_overrides": dict(sorted(self.edge_weight_overrides.items())),
            "component_thresholds": {
                cid: {"degradation_threshold": d, "failure_threshold": f}
                for cid, (d, f) in sorted(self.component_thresholds.items())
            },
            "weight_normalization": self.weight_normalization,
            "max_iterations": self.max_iterations,
            "source_degradation": self.source_degradation,
        }


def resolve_propagation_params(
    model_id: PropagationModelId,
    raw: FailurePropagationParamsInput | None,
    *,
    source_degradation_override: float | None = None,
    compatibility_mode_override: CompatibilityMode | None = None,
) -> ResolvedPropagationParams:
    """Resolve model-specific defaults and validate invariants."""
    inp = raw or FailurePropagationParamsInput()
    src_deg = source_degradation_override if source_degradation_override is not None else inp.source_degradation
    if src_deg is not None:
        src_deg = _check_finite_unit_float(src_deg, "source_degradation", allow_zero=False)

    compat = compatibility_mode_override if compatibility_mode_override is not None else inp.compatibility_mode

    if model_id == "weighted_cascade":
        default_w = 0.8 if inp.default_dependency_weight is None else inp.default_dependency_weight
        fail_thr = 0.85 if inp.failure_threshold is None else inp.failure_threshold
        min_deg = 0.05 if inp.min_degradation_threshold is None else inp.min_degradation_threshold
        deg_thr = min_deg if inp.degradation_threshold is None else inp.degradation_threshold
        if min_deg > fail_thr:
            raise ValueError(
                f"min_degradation_threshold ({min_deg}) cannot exceed failure_threshold ({fail_thr})."
            )
    elif model_id == "linear_threshold":
        default_w = 0.5 if inp.default_dependency_weight is None else inp.default_dependency_weight
        fail_thr = 0.60 if inp.failure_threshold is None else inp.failure_threshold
        deg_thr = 0.25 if inp.degradation_threshold is None else inp.degradation_threshold
        min_deg = deg_thr if inp.min_degradation_threshold is None else inp.min_degradation_threshold
        if deg_thr > fail_thr:
            raise ValueError(
                f"degradation_threshold ({deg_thr}) cannot exceed failure_threshold ({fail_thr})."
            )
    else:
        default_w = 1.0 if inp.default_dependency_weight is None else inp.default_dependency_weight
        fail_thr = 1.0 if inp.failure_threshold is None else inp.failure_threshold
        deg_thr = 0.5 if inp.degradation_threshold is None else inp.degradation_threshold
        min_deg = 0.05 if inp.min_degradation_threshold is None else inp.min_degradation_threshold

    comp_thrs: dict[str, tuple[float | None, float | None]] = {}
    for cid, ov in inp.component_thresholds.items():
        eff_d = ov.degradation_threshold
        eff_f = ov.failure_threshold
        if eff_d is not None and eff_f is not None and eff_d > eff_f:
            raise ValueError(
                f"Component '{cid}' degradation_threshold ({eff_d}) cannot exceed failure_threshold ({eff_f})."
            )
        comp_thrs[cid] = (eff_d, eff_f)

    return ResolvedPropagationParams(
        model_id=model_id,
        max_iterations=inp.max_iterations,
        compatibility_mode=compat,
        source_degradation=src_deg,
        default_dependency_weight=default_w,
        has_explicit_default_weight=inp.default_dependency_weight is not None,
        relation_type_weights=dict(inp.relation_type_weights),
        edge_weight_overrides=dict(inp.edge_weight_overrides),
        failure_threshold=fail_thr,
        min_degradation_threshold=min_deg,
        degradation_threshold=deg_thr,
        aggregation_method=inp.aggregation_method,
        convergence_epsilon=inp.convergence_epsilon,
        component_thresholds=comp_thrs,
        weight_normalization=inp.weight_normalization,
        ltm_variant=inp.ltm_variant,
    )


@dataclass(slots=True)
class ContributingDependency:
    """Single causal contribution explaining why a component changed state."""

    component_id: str
    component_name: str
    edge_id: str | None
    relation_type: str
    source_status: str
    source_degradation: float
    raw_weight: float
    effective_weight: float
    weight_origin: ConfigValueOrigin
    contribution: float
    role: str = "direct_dependency"
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "component_name": self.component_name,
            "edge_id": self.edge_id,
            "relation_type": self.relation_type,
            "source_status": self.source_status,
            "source_degradation": round(self.source_degradation, 6),
            "raw_weight": round(self.raw_weight, 6),
            "effective_weight": round(self.effective_weight, 6),
            "weight_origin": self.weight_origin,
            "contribution": round(self.contribution, 6),
            "role": self.role,
            "note": self.note,
        }


@dataclass(slots=True)
class DependencyGroupOutcome:
    """Explainability record for a single evaluated boolean dependency group."""

    group_id: str
    operator: str
    required: bool
    satisfied: bool
    degraded_only: bool
    usable_count: int
    healthy_count: int
    degraded_count: int
    failed_count: int
    required_count: int
    total_count: int
    member_ids: tuple[str, ...]
    surviving_member_ids: tuple[str, ...]
    failed_member_ids: tuple[str, ...]
    shared_failure_domains: tuple[str, ...] = ()
    impact_contribution: float = 0.0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "operator": self.operator,
            "required": self.required,
            "satisfied": self.satisfied,
            "degraded_only": self.degraded_only,
            "usable_count": self.usable_count,
            "healthy_count": self.healthy_count,
            "degraded_count": self.degraded_count,
            "failed_count": self.failed_count,
            "required_count": self.required_count,
            "total_count": self.total_count,
            "member_ids": list(self.member_ids),
            "surviving_member_ids": list(self.surviving_member_ids),
            "failed_member_ids": list(self.failed_member_ids),
            "shared_failure_domains": list(self.shared_failure_domains),
            "impact_contribution": round(self.impact_contribution, 6),
            "reason": self.reason,
        }


@dataclass(slots=True)
class ResilienceEvaluationDetail:
    """Structured evaluation of HA, Failover, Replication, Quorum, and Failure Domains for a provider."""

    protected: bool
    mechanism: Literal["ha", "failover", "replication", "none"] = "none"
    degraded_failover: bool = False
    residual_degradation: float = 0.0
    standby_or_replica_ids: tuple[str, ...] = ()
    available_replica_count: int = 0
    required_quorum: int | None = None
    quorum_satisfied: bool | None = None
    shared_failure_domains: tuple[str, ...] = ()
    blocking_reasons: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "protected": self.protected,
            "mechanism": self.mechanism,
            "degraded_failover": self.degraded_failover,
            "residual_degradation": round(self.residual_degradation, 6),
            "standby_or_replica_ids": list(self.standby_or_replica_ids),
            "available_replica_count": self.available_replica_count,
            "required_quorum": self.required_quorum,
            "quorum_satisfied": self.quorum_satisfied,
            "shared_failure_domains": list(self.shared_failure_domains),
            "blocking_reasons": list(self.blocking_reasons),
            "assumptions": list(self.assumptions),
            "summary": self.summary,
        }


@dataclass(slots=True)
class ThresholdEvaluationDetail:
    """Threshold crossing details for Linear Threshold or Weighted Cascade."""

    variant: str
    degradation_threshold: float
    degradation_threshold_origin: ConfigValueOrigin
    failure_threshold: float
    failure_threshold_origin: ConfigValueOrigin
    total_dependency_impact: float
    threshold_crossed: Literal["failure", "degradation"] | None = None
    weight_normalization: WeightNormalizationPolicy = "none"
    aggregation_method: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "variant": self.variant,
            "degradation_threshold": round(self.degradation_threshold, 6),
            "degradation_threshold_origin": self.degradation_threshold_origin,
            "failure_threshold": round(self.failure_threshold, 6),
            "failure_threshold_origin": self.failure_threshold_origin,
            "total_dependency_impact": round(self.total_dependency_impact, 6),
            "threshold_crossed": self.threshold_crossed,
            "weight_normalization": self.weight_normalization,
            "aggregation_method": self.aggregation_method,
        }


@dataclass(slots=True)
class CausalEdgeRecord:
    """Directed causal propagation edge for explainability and graph visualization."""

    edge_id: str
    source_id: str
    target_id: str
    cause_id: str
    victim_id: str
    relation_type: str
    iteration: int
    weight: float
    weight_origin: ConfigValueOrigin
    impact: float
    role: Literal["failure_propagation", "degradation_propagation", "resilience_shielded", "corruption_propagation"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "cause_id": self.cause_id,
            "victim_id": self.victim_id,
            "relation_type": self.relation_type,
            "iteration": self.iteration,
            "weight": round(self.weight, 6),
            "weight_origin": self.weight_origin,
            "impact": round(self.impact, 6),
            "role": self.role,
        }


@dataclass(slots=True)
class IterationSnapshot:
    """Discrete propagation iteration state change summary (abstract step, NOT wall/simulated time)."""

    iteration: int
    changed_component_ids: list[str] = field(default_factory=list)
    max_degradation_delta: float = 0.0
    active_edge_ids: list[str] = field(default_factory=list)
    transitions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "iteration": self.iteration,
            "changed_component_ids": list(self.changed_component_ids),
            "max_degradation_delta": round(self.max_degradation_delta, 6),
            "active_edge_ids": list(self.active_edge_ids),
            "transitions": list(self.transitions),
        }


@dataclass(slots=True)
class ConvergenceReport:
    """Explicit convergence and stability status for iterative propagation models."""

    converged: bool
    termination_status: ConvergenceTerminationStatus
    iterations_executed: int
    max_iterations: int
    final_max_delta: float = 0.0
    epsilon: float = 0.0
    unconverged_component_ids: list[str] = field(default_factory=list)
    warning: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "converged": self.converged,
            "termination_status": self.termination_status,
            "iterations_executed": self.iterations_executed,
            "max_iterations": self.max_iterations,
            "final_max_delta": round(self.final_max_delta, 6),
            "epsilon": self.epsilon,
            "unconverged_component_ids": list(self.unconverged_component_ids),
            "warning": self.warning,
        }


@dataclass(slots=True)
class ComponentPropagationDetail:
    """Complete per-component multidimensional outcome and causal explanation."""

    component_id: str
    component_name: str
    status: FailureNodeStatus
    degradation: float
    initial_dimensions: dict[str, str]
    final_dimensions: dict[str, str]
    protection_kind: str = ""
    state_changed_iteration: int | None = None
    primary_reason: str = ""
    causes: list[str] = field(default_factory=list)
    contributing_dependencies: list[ContributingDependency] = field(default_factory=list)
    dependency_groups: list[DependencyGroupOutcome] = field(default_factory=list)
    threshold_evaluation: ThresholdEvaluationDetail | None = None
    resilience_evaluation: ResilienceEvaluationDetail | None = None
    in_cycle: bool = False
    config_provenance: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "component_name": self.component_name,
            "status": self.status,
            "degradation": round(self.degradation, 6),
            "initial_dimensions": dict(self.initial_dimensions),
            "final_dimensions": dict(self.final_dimensions),
            "protection_kind": self.protection_kind or None,
            "state_changed_iteration": self.state_changed_iteration,
            "primary_reason": self.primary_reason,
            "causes": list(self.causes),
            "contributing_dependencies": [c.to_dict() for c in self.contributing_dependencies],
            "dependency_groups": [g.to_dict() for g in self.dependency_groups],
            "threshold_evaluation": self.threshold_evaluation.to_dict() if self.threshold_evaluation else None,
            "resilience_evaluation": self.resilience_evaluation.to_dict() if self.resilience_evaluation else None,
            "in_cycle": self.in_cycle,
            "config_provenance": dict(self.config_provenance),
        }


@dataclass(frozen=True, slots=True)
class PropagationModelDescriptor:
    """Declarative metadata for a registered propagation strategy (returned by API & UI)."""

    id: PropagationModelId
    name: str
    version: str
    category: Literal["deterministic_propagation"] = "deterministic_propagation"
    short_description: str = ""
    applicability: str = ""
    classical_basis: str = ""
    infratwin_adaptation: str = ""
    limitations: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    default_parameters: dict[str, Any] = field(default_factory=dict)
    parameter_schema: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "short_description": self.short_description,
            "applicability": self.applicability,
            "classical_basis": self.classical_basis,
            "infratwin_adaptation": self.infratwin_adaptation,
            "limitations": list(self.limitations),
            "assumptions": list(self.assumptions),
            "default_parameters": dict(self.default_parameters),
            "parameter_schema": list(self.parameter_schema),
        }


@dataclass(slots=True)
class StrategyExecutionOutput:
    """Unified output produced by every FailurePropagationStrategy."""

    model_descriptor: PropagationModelDescriptor
    params: ResolvedPropagationParams
    initial_state_id: str
    direct_failure_ids: tuple[str, ...]
    state: dict[str, FailureNodeStatus]
    degradation: dict[str, float]
    reason: dict[str, str]
    protection_kind: dict[str, str]
    cascade_edges: set[str]
    edge_weights_used: dict[str, float]
    component_details: dict[str, ComponentPropagationDetail]
    causal_edges: list[CausalEdgeRecord]
    iterations: list[IterationSnapshot]
    convergence: ConvergenceReport
    indeterminate_checks: list[dict[str, Any]]
    warnings: list[dict[str, Any]]
    config_provenance: dict[str, Any]
    computation_time_ms: float
    evaluated_edges_count: int
    model_variant: str | None = None
