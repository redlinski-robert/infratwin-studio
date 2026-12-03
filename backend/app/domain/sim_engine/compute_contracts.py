"""Canonical 7-layer compute contracts, 8 data-presence states, determinism spec & JSON Schema export (INFRA-378).

Preserves 100% of InfraTwin Studio's canonical 9-dimensional ComponentState (ADR-006) while providing
the language-independent envelope, 12-field versioning manifest, exact Decimal encoding, and
boundary-vs-hot-loop separation required by Decision B (Optimized Python Architecture) and future
conditional adapters (INFRA-382).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import Any, Literal

from pydantic import ConfigDict, Field, model_validator

from app.core.config import APP_VERSION
from app.domain.semantics.component_state import ComponentState
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.units import to_finite_decimal
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.effects import SimulationWorldState
from app.domain.sim_engine.events import SimulationEvent, SimulationMode, event_sort_key
from app.domain.sim_engine.propagation import TerminationStatus
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailureDomainSpec,
)
from app.domain.sim_engine.rule_ir import (
    PreparedRuleSet,
    _append_canonical_typed,
    prepare_rule_set,
)
from app.domain.sim_engine.rules import TransitionRule
from app.domain.sim_engine.world_index import (
    FailureDomainIndex,
    PreparedWorldIndex,
    build_failure_domain_index,
)

COMPUTE_CONTRACT_VERSION = "1.0.0"
EXECUTION_IMPLEMENTATION_ID = "python_optimized_v1"
COMPUTE_ENGINE_VERSION = APP_VERSION


class DataPresenceState(str, Enum):
    """Formal disjoint data-presence states (INFRA-378 Section 12 / INFRA-110 Section 57)."""

    VALUE = "value"
    ZERO = "zero"
    NULL = "null"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"
    NOT_CALCULATED = "not_calculated"
    DISABLED = "disabled"
    INCOMPLETE = "incomplete"
    LIMIT_REACHED = "limit_reached"


class TypedMetricEnvelope(SemanticStrictModel):
    """Lossless exact-Decimal metric wrapper preserving explicit presence semantics across JSON boundaries."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    presence: DataPresenceState
    value: Decimal | None = None
    unit: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=300)

    @model_validator(mode="before")
    @classmethod
    def coerce_decimal_value(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("value") is not None:
            data = dict(data)
            data["value"] = to_finite_decimal(data["value"])
        return data

    @model_validator(mode="after")
    def validate_presence_value_consistency(self) -> "TypedMetricEnvelope":
        if self.presence == DataPresenceState.ZERO:
            if self.value is None:
                object.__setattr__(self, "value", Decimal("0"))
            elif self.value != 0:
                raise ValueError(f"DataPresenceState.ZERO requires value == 0, got {self.value}.")
        elif self.presence == DataPresenceState.VALUE:
            if self.value is None:
                raise ValueError("DataPresenceState.VALUE requires a non-null finite Decimal value.")
            if self.value == 0:
                raise ValueError("Use DataPresenceState.ZERO instead of DataPresenceState.VALUE when value == 0.")
        elif self.presence in (
            DataPresenceState.NULL,
            DataPresenceState.UNKNOWN,
            DataPresenceState.NOT_APPLICABLE,
            DataPresenceState.NOT_CALCULATED,
            DataPresenceState.DISABLED,
        ):
            if self.value is not None:
                raise ValueError(
                    f"DataPresenceState.{self.presence.name} requires value=None, got {self.value}."
                )
        return self

    @classmethod
    def from_decimal(cls, value: Decimal | int | str, *, unit: str | None = None) -> "TypedMetricEnvelope":
        dec = to_finite_decimal(value)
        presence = DataPresenceState.ZERO if dec == 0 else DataPresenceState.VALUE
        return cls(presence=presence, value=dec, unit=unit)

    @classmethod
    def absent(
        cls,
        presence: DataPresenceState,
        *,
        unit: str | None = None,
        reason: str | None = None,
    ) -> "TypedMetricEnvelope":
        return cls(presence=presence, value=None, unit=unit, reason=reason)


class DeterminismSpec(SemanticStrictModel):
    """Formal cross-implementation determinism, tolerance, and PRNG contract (INFRA-378 Section 13)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    contract_version: str = COMPUTE_CONTRACT_VERSION
    event_ordering_rule: str = (
        "(occurred_at_ms, -priority, internal_kind_rank, target_component_uid, "
        "rule_id, event_type, source_component_uid, event_id)"
    )
    rule_ordering_rule: str = "(-priority, rule_id, version)"
    decimal_rounding_mode: str = "ROUND_HALF_EVEN"
    exact_match_fields: tuple[str, ...] = (
        "final_component_states",
        "affected_component_uids",
        "termination_status",
        "completeness_status",
        "steps_executed",
        "events_processed",
        "decimal_metrics",
        "trace_event_ids",
    )
    float_abs_tolerance: float = 1e-9
    float_rel_tolerance: float = 1e-6
    prng_algorithm: Literal["none_deterministic", "pcg64", "philox4x64"] = "none_deterministic"
    prng_stream_seed: int | None = None


class ResourceLimits(SemanticStrictModel):
    """Hard resource and DoS protection limits enforced cooperatively by SimulationRuntime (INFRA-110)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    max_wall_time_ms: int = Field(default=30_000, ge=1, le=3_600_000)
    max_memory_mb: int = Field(default=512, ge=16, le=16_384)
    max_events: int = Field(default=50_000, ge=1, le=250_000)
    max_steps: int = Field(default=500, ge=1, le=100_000)
    max_graph_nodes: int = Field(default=10_000, ge=1, le=100_000)
    max_ast_nodes: int = Field(default=512, ge=1, le=10_000)
    max_waves_per_timestamp: int = Field(default=100, ge=1, le=10_000)


CompletenessStatus = Literal["COMPLETE", "PARTIAL_LIMIT_EXCEEDED", "CANCELLED", "ERROR"]
ExecutionStatus = Literal["COMPLETED", "PARTIAL_LIMIT_EXCEEDED", "CANCELLED", "ERROR"]
ComputationMethod = Literal[
    "deterministic_propagation",
    "deterministic_discrete_events",
    "legacy_failure",
    "legacy_attack",
]


class ExecutionVersionManifest(SemanticStrictModel):
    """Mandatory 12-attribute reproducibility & cache versioning manifest (INFRA-378 Sec. 14 / INFRA-110)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    engine_version: str = COMPUTE_ENGINE_VERSION
    execution_implementation_id: str = EXECUTION_IMPLEMENTATION_ID
    contract_version: str = COMPUTE_CONTRACT_VERSION
    model_version: int = 0
    input_snapshot_id: str | None = None
    input_digest: str = ""
    rules_version: str = ""
    parameters_digest: str = ""
    computation_method: ComputationMethod = "deterministic_propagation"
    limits: ResourceLimits = Field(default_factory=ResourceLimits)
    probabilistic_config: dict[str, Any] | None = None
    completeness_status: CompletenessStatus = "COMPLETE"
    validation_info: dict[str, Any] = Field(default_factory=dict)
    catalog_digest: str | None = None
    project_id: str | None = None
    twin_id: str | None = None

    def cache_key(self) -> str:
        """Deterministic SHA-256 cache key integrating all versioning, input/world, snapshot, rule, and limit attributes."""
        payload = {
            "engine_version": self.engine_version,
            "execution_implementation_id": self.execution_implementation_id,
            "contract_version": self.contract_version,
            "project_id": self.project_id,
            "twin_id": self.twin_id,
            "model_version": self.model_version,
            "input_snapshot_id": self.input_snapshot_id,
            "input_digest": self.input_digest,
            "rules_version": self.rules_version,
            "parameters_digest": self.parameters_digest,
            "computation_method": self.computation_method,
            "limits": self.limits.model_dump(mode="json"),
            "probabilistic_config": self.probabilistic_config,
            "catalog_digest": self.catalog_digest,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ComputeExecutionRequest(SemanticStrictModel):
    """Layer 1 API-boundary declarative compute request built strictly on canonical 9-dim ComponentState."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    contract_version: str = COMPUTE_CONTRACT_VERSION
    mode: Literal["propagation", "discrete_events"] = "propagation"
    world: SimulationWorldState

    # Propagation mode inputs
    event_class: EventClass = EventClass.AVAILABILITY_LOSS
    initial_trigger_uids: tuple[str, ...] = ()
    dependency_groups: tuple[DependencyGroupSpec, ...] = ()
    failover_contracts: tuple[FailoverContract, ...] = ()
    explicit_domains: tuple[FailureDomainSpec, ...] = ()
    failed_domain_ids: tuple[str, ...] = ()
    rule_trigger_event_type: str | None = None

    # Discrete-event mode inputs
    simulation_mode: SimulationMode = SimulationMode.DISCRETE_TIME
    transition_rules: tuple[TransitionRule, ...] = ()
    initial_events: tuple[SimulationEvent, ...] = ()

    # Policies & limits
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    conflict_policy: ConflictPolicy = ConflictPolicy.MOST_SEVERE_WINS
    limits: ResourceLimits = Field(default_factory=ResourceLimits)
    determinism: DeterminismSpec = Field(default_factory=DeterminismSpec)

    # Optional traceability metadata
    project_id: str | None = None
    twin_id: str | None = None
    snapshot_id: str | None = None
    model_revision: int = 0
    catalog_digest: str | None = None


@dataclass(slots=True, frozen=True)
class PreparedExecutionPlan:
    """Layers 4-5 immutable in-memory execution plan with precomputed indices and compiled IR (zero Pydantic in loop)."""

    request: ComputeExecutionRequest
    world_index: PreparedWorldIndex
    domain_index: FailureDomainIndex | None
    prepared_rules: PreparedRuleSet
    parameters_digest: str
    input_digest: str


def _canonical_sorted_tokens(items: tuple[Any, ...]) -> tuple[str, ...]:
    if not items:
        return ()
    tokens: list[str] = []
    for item in items:
        sub: list[str] = []
        _append_canonical_typed(sub.append, item)
        tokens.append("".join(sub))
    if len(tokens) > 1:
        tokens.sort()
    return tuple(tokens)


def _append_canonical_world(append: Any, world: SimulationWorldState) -> None:
    """Lossless, type-preserving single-pass encoding of SimulationWorldState (no Pydantic model_dump)."""
    append(f"W2:{world.unit_convention.value}|")
    _append_canonical_typed(append, world.actor)
    _append_canonical_typed(append, world.context)

    comps = world.components
    append(f"CM{len(comps)}:")
    for uid in sorted(comps.keys()):
        snap = comps[uid]
        st = snap.state
        caps = st.capabilities.statuses
        if caps:
            cap_str = ",".join(f"{len(ck)}:{ck}={caps[ck].value}" for ck in sorted(caps))
        else:
            cap_str = ""
        append(
            f"{len(uid)}:{uid}|{len(st.type_key)}:{st.type_key}|"
            f"{st.availability.value}|{st.confidentiality.value}|{st.integrity.value}|"
            f"{st.execution.value}|{st.security.value}|{st.connectivity.value}|"
            f"{st.data.value}|{st.replication.value}|{st.recovery.value}|"
            f"{len(cap_str)}:{cap_str}|{len(snap.category)}:{snap.category}|"
        )
        _append_canonical_typed(append, snap.tags)
        _append_canonical_typed(append, snap.properties)
        _append_canonical_typed(append, snap.quantities)
        _append_canonical_typed(append, snap.controls)
        append(";")
    append(";")

    rels = world.relationships
    append(f"RL{len(rels)}:")
    for rel in rels:
        append(
            f"{len(rel.relationship_id)}:{rel.relationship_id}|"
            f"{len(rel.source_uid)}:{rel.source_uid}|"
            f"{len(rel.target_uid)}:{rel.target_uid}|"
            f"{len(rel.type_key)}:{rel.type_key}|"
        )
        _append_canonical_typed(append, rel.properties)
        append(";")
    append(";")


def compute_request_parameters_digest(request: ComputeExecutionRequest) -> str:
    """Compute canonical, order-independent, type-preserving SHA-256 digest of execution parameters."""
    parts: list[str] = []
    append = parts.append
    _append_canonical_typed(
        append,
        (
            "params_digest_v2",
            request.mode,
            request.event_class.value,
            tuple(sorted(set(request.initial_trigger_uids))),
            _canonical_sorted_tokens(request.dependency_groups),
            _canonical_sorted_tokens(request.failover_contracts),
            _canonical_sorted_tokens(request.explicit_domains),
            tuple(sorted(set(request.failed_domain_ids))),
            request.rule_trigger_event_type,
            request.simulation_mode.value,
            request.unknown_data_policy.value,
            request.conflict_policy.value,
            request.determinism,
            tuple(sorted(request.initial_events, key=event_sort_key)),
        ),
    )
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


def prepare_execution_plan(request: ComputeExecutionRequest) -> PreparedExecutionPlan:
    """Compile and index a validated ComputeExecutionRequest into a slotted PreparedExecutionPlan."""
    world_idx = request.world.get_index()
    prepared_rules = prepare_rule_set(request.transition_rules)

    need_domains = request.mode == "propagation" and (
        bool(request.dependency_groups)
        or bool(request.failover_contracts)
        or (
            request.event_class == EventClass.AVAILABILITY_LOSS
            and bool(request.initial_trigger_uids or request.failed_domain_ids)
        )
    )
    domain_idx = (
        build_failure_domain_index(request.world, request.explicit_domains)
        if need_domains
        else None
    )

    params_digest = compute_request_parameters_digest(request)

    parts: list[str] = ["input_digest_v2:"]
    append = parts.append
    _append_canonical_world(append, request.world)
    append(f"|P{len(params_digest)}:{params_digest}|R{len(prepared_rules.ruleset_fingerprint)}:{prepared_rules.ruleset_fingerprint};")
    input_digest = hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()

    return PreparedExecutionPlan(
        request=request,
        world_index=world_idx,
        domain_index=domain_idx,
        prepared_rules=prepared_rules,
        parameters_digest=params_digest,
        input_digest=input_digest,
    )


class ComputeExecutionResult(SemanticStrictModel):
    """Layer 7 canonical versioned simulation result envelope (INFRA-378 / INFRA-110)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    execution_id: str
    status: ExecutionStatus
    termination_status: TerminationStatus | None = None
    completeness_status: CompletenessStatus = "COMPLETE"
    limit_reason: str | None = None
    error_detail: str | None = None
    manifest: ExecutionVersionManifest
    input_digest: str
    result_digest: str
    steps_executed: int = 0
    events_processed: int = 0
    deltas_count: int = 0
    conflicts_count: int = 0
    affected_component_uids: tuple[str, ...] = ()
    final_component_states: dict[str, ComponentState] = Field(default_factory=dict)
    metrics: dict[str, TypedMetricEnvelope] = Field(default_factory=dict)
    wall_time_ms: float = 0.0
    peak_tracemalloc_kib: float | None = None


def export_canonical_json_schemas() -> dict[str, dict[str, Any]]:
    """Export canonical Draft 2020-12 JSON Schemas for language-independent contract verification (INFRA-378)."""
    models = {
        "ComponentState": ComponentState,
        "SimulationWorldState": SimulationWorldState,
        "TransitionRule": TransitionRule,
        "SimulationEvent": SimulationEvent,
        "TypedMetricEnvelope": TypedMetricEnvelope,
        "DeterminismSpec": DeterminismSpec,
        "ResourceLimits": ResourceLimits,
        "ExecutionVersionManifest": ExecutionVersionManifest,
        "ComputeExecutionRequest": ComputeExecutionRequest,
        "ComputeExecutionResult": ComputeExecutionResult,
    }
    schemas: dict[str, dict[str, Any]] = {}
    for name, model_cls in models.items():
        schema = model_cls.model_json_schema()
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        schema["$id"] = f"https://infratwin.local/schemas/compute/{COMPUTE_CONTRACT_VERSION}/{name}.schema.json"
        schema["x-contract-version"] = COMPUTE_CONTRACT_VERSION
        schemas[name] = schema
    return schemas


__all__ = [
    "COMPUTE_CONTRACT_VERSION",
    "COMPUTE_ENGINE_VERSION",
    "CompletenessStatus",
    "ComputationMethod",
    "ComputeExecutionRequest",
    "ComputeExecutionResult",
    "DataPresenceState",
    "DeterminismSpec",
    "EXECUTION_IMPLEMENTATION_ID",
    "ExecutionStatus",
    "ExecutionVersionManifest",
    "PreparedExecutionPlan",
    "ResourceLimits",
    "TypedMetricEnvelope",
    "compute_request_parameters_digest",
    "export_canonical_json_schemas",
    "prepare_execution_plan",
]
