"""Formal dependency operators, quorum, failover (A = P OR (R AND F AND E)), failure domains, and partial degradation (INFRA-105 / SIM-FAIL-12..17).

Hard invariants:
- Supports all 13 dependency operators under Kleene 3VL:
  AND, OR, NOT, ALL, ANY, NONE, K_OF_N, MIN_AVAILABLE, MAX_UNAVAILABLE, THRESHOLD, RANGE, CAPACITY, QUORUM.
- Formal directional failover model: A = P OR (R AND F AND E) incorporating failover_mode, switchover_time/RTO,
  fencing_enabled, replication_lag/RPO, data integrity, network reachability, quorum, and remaining capacity.
- Explicit FailureDomain model strictly separated from organizational ResourceGroup / security zone membership.
- Common-cause failures on shared physical/runtime domains (same host, PDU, cooling, rack, storage array, or explicit
  failure_domain) simultaneously fail all members sharing that domain, exposing illusory redundancy.
- Missing capacity or eligibility parameters return explicit INDETERMINATE (TriState.UNKNOWN) with missing_inputs
  rather than silently assuming infinite capacity or working failover.
"""
from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
from enum import Enum
from typing import Iterable, Literal

from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilityStatus,
    ConnectivityState,
    DataState,
    IntegrityState,
    ReplicationState,
)
from app.domain.semantics.domain_model import SemanticId, SemanticStrictModel
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.units import (
    IncompatibleUnitError,
    PhysicalDimension,
    are_units_compatible,
    convert_value,
    to_finite_decimal,
)
from app.domain.semantics.unknown_logic import (
    TriState,
    UnknownDataPolicy,
    tri_and,
    tri_from_optional,
    tri_not,
    tri_or,
)
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.effects import ComponentSnapshot, SimulationWorldState
from app.domain.sim_engine.world_index import FailureDomainIndex, build_failure_domain_index


class DependencyOperator(str, Enum):
    """All 13 formal logical and quantitative dependency operators (SIM-FAIL-12)."""

    AND = "AND"
    OR = "OR"
    NOT = "NOT"
    ALL = "ALL"
    ANY = "ANY"
    NONE = "NONE"
    K_OF_N = "K_OF_N"
    MIN_AVAILABLE = "MIN_AVAILABLE"
    MAX_UNAVAILABLE = "MAX_UNAVAILABLE"
    THRESHOLD = "THRESHOLD"
    RANGE = "RANGE"
    CAPACITY = "CAPACITY"
    QUORUM = "QUORUM"


class ResiliencePattern(str, Enum):
    """Canonical architectural resilience patterns (SIM-FAIL-15)."""

    ACTIVE_PASSIVE = "active_passive"
    ACTIVE_ACTIVE = "active_active"
    N_PLUS_1 = "n_plus_1"
    N_PLUS_M = "n_plus_m"
    QUORUM_BASED = "quorum_based"
    DISTRIBUTED_REPLICAS = "distributed_replicas"
    SHARED_DEPENDENCY = "shared_dependency"


class FailureDomainKind(str, Enum):
    """Physical, infrastructure, and shared-fate failure domain types (separated from ResourceGroup)."""

    POWER_FEED = "power_feed"
    PDU_UPS = "pdu_ups"
    COOLING = "cooling"
    RACK = "rack"
    HOST = "host"
    STORAGE_ARRAY = "storage_array"
    NETWORK_SWITCH = "network_switch"
    AVAILABILITY_ZONE = "availability_zone"
    REGION = "region"
    CLOUD_ACCOUNT = "cloud_account"
    SHARED_DEPENDENCY = "shared_dependency"
    CUSTOM = "custom"


class FailureDomainSpec(SemanticStrictModel):
    """Explicit failure domain grouping components sharing a common cause of failure."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    domain_id: SemanticId
    name: str = Field(min_length=1, max_length=120)
    kind: FailureDomainKind
    member_component_uids: tuple[str, ...] = ()

    @model_validator(mode="after")
    def canonicalize_members(self) -> "FailureDomainSpec":
        object.__setattr__(self, "member_component_uids", tuple(sorted(set(self.member_component_uids))))
        return self


class CommonCauseExpansionResult(SemanticStrictModel):
    """Result of expanding direct failures across shared FailureDomains."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    direct_failed_uids: tuple[str, ...]
    expanded_failed_uids: tuple[str, ...]
    triggered_domains: tuple[FailureDomainSpec, ...] = ()
    affected_by_domain: dict[str, tuple[str, ...]] = Field(default_factory=dict)


class FailoverContract(SemanticStrictModel):
    """Formal directional failover specification for A = P OR (R AND F AND E) (SIM-FAIL-13)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    primary_uid: str = Field(min_length=1, max_length=80)
    standby_uid: str = Field(min_length=1, max_length=80)
    failover_mode: Literal["automatic", "manual"] | None = None
    allow_manual_failover: bool = False
    failover_mechanism_works: bool | None = True

    switchover_time: QuantityValue | None = None
    max_rto: QuantityValue | None = None

    fencing_required: bool = False
    fencing_enabled: bool | None = None

    replication_mode: Literal["sync", "async", "none"] | None = None
    replication_lag: QuantityValue | None = None
    max_rpo: QuantityValue | None = None

    quorum_required: bool = False
    quorum_satisfied: TriState = TriState.TRUE

    data_corruption_active: bool = False
    network_reachable: TriState | None = None

    capacity_metric: str | None = None
    required_demand: QuantityValue | None = None
    degrade_on_capacity_shortfall: bool = True

    @model_validator(mode="after")
    def validate_time_quantities(self) -> "FailoverContract":
        for fname, q in (
            ("switchover_time", self.switchover_time),
            ("max_rto", self.max_rto),
            ("replication_lag", self.replication_lag),
            ("max_rpo", self.max_rpo),
        ):
            if q is not None and q.dimension != PhysicalDimension.TIME:
                raise AstValidationError(f"{fname} must use a TIME unit, got '{q.unit}'.")
        return self


class FailoverOutcome(str, Enum):
    PRIMARY_HEALTHY = "primary_healthy"
    FAILOVER_ABSORBED = "failover_absorbed"
    FAILOVER_DEGRADED = "failover_degraded"
    FAILOVER_FAILED = "failover_failed"
    INDETERMINATE = "indeterminate"


class FailoverEvaluationResult(SemanticStrictModel):
    """Structured result of evaluating A = P OR (R AND F AND E) under Kleene 3VL."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    primary_uid: str
    standby_uid: str
    p_primary_healthy: TriState
    r_replica_available: TriState
    f_failover_ready: TriState
    e_promotion_eligible: TriState
    a_available: TriState
    outcome: FailoverOutcome
    resulting_availability: AvailabilityState
    shared_failure_domains: tuple[str, ...] = ()
    blocking_factors: tuple[str, ...] = ()
    missing_inputs: tuple[str, ...] = ()
    switchover_time_ms: Decimal | None = None
    rationale: str = ""


class DependencyGroupSpec(SemanticStrictModel):
    """Formal specification of a component's dependency/redundancy group (SIM-FAIL-12,15,17)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    group_id: SemanticId
    consumer_uid: str = Field(min_length=1, max_length=80)
    operator: DependencyOperator
    member_uids: tuple[str, ...] = Field(min_length=1)
    pattern: ResiliencePattern | None = None
    required_capability: str | None = Field(default=None, min_length=1, max_length=64)
    allow_degraded_member: bool = True

    # Count-based operator parameters
    k: int | None = Field(default=None, ge=1)
    min_available: int | None = Field(default=None, ge=0)
    max_unavailable: int | None = Field(default=None, ge=0)
    quorum_size: int | None = Field(default=None, ge=1)
    allow_read_only_without_quorum: bool = False

    # Quantitative THRESHOLD / RANGE / CAPACITY parameters
    metric_key: str | None = Field(default=None, min_length=1, max_length=64)
    aggregation: Literal["sum", "min", "max", "available_ratio"] = "sum"
    threshold_op: Literal[">=", ">", "<=", "<", "==", "!="] = ">="
    threshold_value: QuantityValue | Decimal | None = None
    range_min: QuantityValue | Decimal | None = None
    range_max: QuantityValue | Decimal | None = None
    required_demand: QuantityValue | None = None
    degrade_on_overload: bool = True

    @model_validator(mode="after")
    def validate_operator_parameters(self) -> "DependencyGroupSpec":
        unique_members = tuple(sorted(set(self.member_uids)))
        object.__setattr__(self, "member_uids", unique_members)
        n = len(unique_members)

        if self.operator == DependencyOperator.NOT and n != 1:
            raise AstValidationError("NOT dependency operator requires exactly 1 member.")
        if self.operator == DependencyOperator.K_OF_N:
            if self.k is None or self.k > n:
                raise AstValidationError(f"K_OF_N requires 1 <= k <= {n}, got {self.k}.")
        if self.operator == DependencyOperator.MIN_AVAILABLE:
            if self.min_available is None or self.min_available > n:
                raise AstValidationError(
                    f"MIN_AVAILABLE requires 0 <= min_available <= {n}, got {self.min_available}."
                )
        if self.operator == DependencyOperator.MAX_UNAVAILABLE:
            if self.max_unavailable is None or self.max_unavailable > n:
                raise AstValidationError(
                    f"MAX_UNAVAILABLE requires 0 <= max_unavailable <= {n}, got {self.max_unavailable}."
                )
        if self.operator == DependencyOperator.QUORUM:
            if self.quorum_size is not None and self.quorum_size > n:
                raise AstValidationError(f"quorum_size ({self.quorum_size}) cannot exceed member count ({n}).")
        if self.operator == DependencyOperator.THRESHOLD:
            if self.threshold_value is None:
                raise AstValidationError("THRESHOLD operator requires threshold_value.")
            if self.aggregation != "available_ratio" and not self.metric_key:
                raise AstValidationError("THRESHOLD operator requires metric_key unless aggregation='available_ratio'.")
        if self.operator == DependencyOperator.RANGE:
            if self.range_min is None or self.range_max is None:
                raise AstValidationError("RANGE operator requires both range_min and range_max.")
            if self.aggregation != "available_ratio" and not self.metric_key:
                raise AstValidationError("RANGE operator requires metric_key unless aggregation='available_ratio'.")
        if self.operator == DependencyOperator.CAPACITY:
            if not self.metric_key:
                raise AstValidationError("CAPACITY operator requires metric_key.")
            if self.required_demand is None:
                raise AstValidationError("CAPACITY operator requires required_demand QuantityValue.")
        return self


class DependencyGroupEvaluation(SemanticStrictModel):
    """Structured 3VL evaluation result of a DependencyGroupSpec."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    group_id: str
    consumer_uid: str
    operator: DependencyOperator
    satisfied: TriState
    resulting_availability: AvailabilityState
    resulting_capabilities: dict[str, CapabilityStatus] = Field(default_factory=dict)
    healthy_members: tuple[str, ...] = ()
    degraded_members: tuple[str, ...] = ()
    failed_members: tuple[str, ...] = ()
    unknown_members: tuple[str, ...] = ()
    shared_failure_domains: tuple[str, ...] = ()
    surviving_capacity: QuantityValue | None = None
    missing_inputs: tuple[str, ...] = ()
    rationale: str = ""


class SpofFinding(SemanticStrictModel):
    """Single Point of Failure finding covering both 1-to-1 chains and common-cause failure domains."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    component_uid: str
    kind: Literal["single_dependency", "shared_fan_in", "common_cause_domain"]
    dependent_uids: tuple[str, ...] = ()
    shared_domain_id: str | None = None
    rationale: str = ""


# ---------------------------------------------------------------------------
# Failure domain derivation & common-cause expansion (SIM-FAIL-14,15)
# ---------------------------------------------------------------------------


_DOMAIN_EDGE_KINDS: dict[str, FailureDomainKind] = {
    "HOSTED_ON": FailureDomainKind.HOST,
    "POWERED_BY": FailureDomainKind.PDU_UPS,
    "COOLED_BY": FailureDomainKind.COOLING,
    "CONTAINS": FailureDomainKind.RACK,
}


def derive_failure_domains(
    world: SimulationWorldState,
    explicit_domains: Iterable[FailureDomainSpec] = (),
) -> tuple[FailureDomainSpec, ...]:
    """Build canonical FailureDomains from explicit specs, component properties, and runtime/physical edges.

    Explicitly excludes organizational membership edges (BELONGS_TO_ZONE, LOCATED_IN, INSTANCE_OF)
    and ResourceGroup properties so organizational grouping never creates false common-cause failures.
    """
    members_by_key: dict[tuple[str, FailureDomainKind, str], set[str]] = defaultdict(set)

    # 1. Explicit FailureDomainSpec entries
    for dom in explicit_domains:
        key = (dom.domain_id, dom.kind, dom.name)
        for uid in dom.member_component_uids:
            if uid in world.components:
                members_by_key[key].add(uid)

    # 2. Component properties: failure_domain / failure_domains (NEVER resource_group)
    for uid, comp in world.components.items():
        raw_single = comp.properties.get("failure_domain")
        if isinstance(raw_single, str) and raw_single.strip():
            dom_id = f"fd.{raw_single.strip()}"
            members_by_key[(dom_id, FailureDomainKind.CUSTOM, raw_single.strip())].add(uid)
        raw_multi = comp.properties.get("failure_domains")
        if isinstance(raw_multi, (list, tuple)):
            for item in raw_multi:
                if isinstance(item, str) and item.strip():
                    dom_id = f"fd.{item.strip()}"
                    members_by_key[(dom_id, FailureDomainKind.CUSTOM, item.strip())].add(uid)

    # 3. Physical/runtime shared-fate relationships (HOSTED_ON, POWERED_BY, COOLED_BY, CONTAINS)
    for rel in world.relationships:
        if rel.type_key not in _DOMAIN_EDGE_KINDS:
            continue
        kind = _DOMAIN_EDGE_KINDS[rel.type_key]
        if rel.type_key == "CONTAINS":
            # parent container -> child
            provider_uid, member_uid = rel.source_uid, rel.target_uid
        else:
            # member -> provider (HOSTED_ON / POWERED_BY / COOLED_BY)
            member_uid, provider_uid = rel.source_uid, rel.target_uid
        if provider_uid in world.components and member_uid in world.components:
            dom_id = f"fd.{kind.value}.{provider_uid}"
            members_by_key[(dom_id, kind, f"{kind.value}:{provider_uid}")].add(provider_uid)
            members_by_key[(dom_id, kind, f"{kind.value}:{provider_uid}")].add(member_uid)

    result: list[FailureDomainSpec] = []
    for (dom_id, kind, name) in sorted(members_by_key.keys(), key=lambda x: (x[0], x[1].value)):
        members = members_by_key[(dom_id, kind, name)]
        if members:
            result.append(
                FailureDomainSpec(
                    domain_id=dom_id,
                    name=name,
                    kind=kind,
                    member_component_uids=tuple(sorted(members)),
                )
            )
    return tuple(result)


def find_shared_failure_domains(
    component_uids: Iterable[str],
    world: SimulationWorldState,
    explicit_domains: Iterable[FailureDomainSpec] = (),
    *,
    precomputed_domains: FailureDomainIndex | tuple[FailureDomainSpec, ...] | None = None,
) -> tuple[FailureDomainSpec, ...]:
    """Return all FailureDomains containing 2 or more of the specified components (common-cause risk)."""
    if isinstance(precomputed_domains, FailureDomainIndex):
        return precomputed_domains.find_shared(component_uids)
    target_set = set(component_uids)
    if len(target_set) < 2:
        return ()
    domains = (
        precomputed_domains
        if precomputed_domains is not None
        else derive_failure_domains(world, explicit_domains)
    )
    shared = [dom for dom in domains if len(target_set.intersection(dom.member_component_uids)) >= 2]
    return tuple(shared)


def expand_common_cause_failures(
    failed_uids: Iterable[str],
    world: SimulationWorldState,
    *,
    explicit_domains: Iterable[FailureDomainSpec] = (),
    failed_domain_ids: Iterable[str] = (),
    precomputed_domains: FailureDomainIndex | tuple[FailureDomainSpec, ...] | None = None,
) -> CommonCauseExpansionResult:
    """Expand direct component or domain failures across shared FailureDomains (O(V + D) indexed BFS)."""
    direct = tuple(sorted(set(u for u in failed_uids if u in world.components)))
    failed_set: set[str] = set(direct)
    explicit_failed_doms = set(failed_domain_ids)

    if isinstance(precomputed_domains, FailureDomainIndex):
        domain_idx = precomputed_domains
    elif precomputed_domains is not None:
        domain_idx = FailureDomainIndex.from_domains(precomputed_domains, world.components)
    else:
        domain_idx = build_failure_domain_index(world, explicit_domains)

    triggered: dict[str, FailureDomainSpec] = {}
    affected_map: dict[str, set[str]] = defaultdict(set)
    visited_dom_keys: set[tuple[str, str]] = set()

    # Collect initial candidate domains from explicit failed_domain_ids and direct failed provider roots
    pending_doms: dict[tuple[str, str], FailureDomainSpec] = {}
    if explicit_failed_doms:
        for dom in domain_idx.domains:
            if dom.domain_id in explicit_failed_doms:
                pending_doms[(dom.domain_id, dom.kind.value)] = dom
    for uid in direct:
        for dom in domain_idx.domains_by_provider_uid.get(uid, ()):
            pending_doms[(dom.domain_id, dom.kind.value)] = dom

    # Wave-based BFS processing triggered domains in canonical rank order; each domain expands at most once.
    # Note (REV-19): Wave-BFS preserves identical expanded_failed_uids and triggered_domains as fixed-point
    # iteration while attributing affected_by_domain by shortest hop distance (all direct provider domains at
    # hop 1 expand before 2-hop transitive provider domains).
    while pending_doms:
        wave_keys = sorted(
            pending_doms.keys(),
            key=lambda k: domain_idx.domain_order_rank.get(k, 0),
        )
        next_pending: dict[tuple[str, str], FailureDomainSpec] = {}
        for dom_key in wave_keys:
            if dom_key in visited_dom_keys:
                continue
            visited_dom_keys.add(dom_key)
            dom = pending_doms[dom_key]
            triggered[dom.domain_id] = dom
            for member in dom.member_component_uids:
                if member not in failed_set:
                    failed_set.add(member)
                    affected_map[dom.domain_id].add(member)
                    for child_dom in domain_idx.domains_by_provider_uid.get(member, ()):
                        child_key = (child_dom.domain_id, child_dom.kind.value)
                        if child_key not in visited_dom_keys:
                            next_pending[child_key] = child_dom
        pending_doms = next_pending

    return CommonCauseExpansionResult(
        direct_failed_uids=direct,
        expanded_failed_uids=tuple(sorted(failed_set)),
        triggered_domains=tuple(triggered[k] for k in sorted(triggered.keys())),
        affected_by_domain={k: tuple(sorted(v)) for k, v in sorted(affected_map.items())},
    )


# ---------------------------------------------------------------------------
# Member health & capability classification under 3VL
# ---------------------------------------------------------------------------


def _member_truth(
    comp: ComponentSnapshot,
    *,
    required_capability: str | None = None,
    allow_degraded: bool = True,
) -> tuple[TriState, Literal["healthy", "degraded", "failed", "unknown"], str | None]:
    """Classify a single member component under Kleene 3VL honoring partial capability degradation."""
    avail = comp.state.availability
    if avail == AvailabilityState.UNKNOWN:
        return TriState.UNKNOWN, "unknown", f"{comp.component_uid}.state.availability"
    if avail == AvailabilityState.UNAVAILABLE:
        return TriState.FALSE, "failed", None
    if comp.state.connectivity == ConnectivityState.UNREACHABLE:
        return TriState.FALSE, "failed", None

    if required_capability is not None:
        cap_st = comp.state.capabilities.get(required_capability)
        if cap_st == CapabilityStatus.UNKNOWN:
            return TriState.UNKNOWN, "unknown", f"{comp.component_uid}.capabilities.{required_capability}"
        if cap_st == CapabilityStatus.UNAVAILABLE:
            return TriState.FALSE, "failed", None
        if cap_st == CapabilityStatus.DEGRADED:
            if allow_degraded:
                return TriState.TRUE, "degraded", None
            return TriState.FALSE, "failed", None
        if cap_st == CapabilityStatus.AVAILABLE:
            bucket: Literal["healthy", "degraded"] = (
                "degraded" if avail in (AvailabilityState.DEGRADED, AvailabilityState.RECOVERING) else "healthy"
            )
            return TriState.TRUE, bucket, None
        # NOT_APPLICABLE capability when explicitly required -> cannot satisfy requirement
        return TriState.FALSE, "failed", None

    if avail in (AvailabilityState.DEGRADED, AvailabilityState.RECOVERING):
        if allow_degraded:
            return TriState.TRUE, "degraded", None
        return TriState.FALSE, "failed", None

    if avail in (AvailabilityState.OPERATIONAL, AvailabilityState.NOT_APPLICABLE):
        return TriState.TRUE, "healthy", None

    return TriState.UNKNOWN, "unknown", f"{comp.component_uid}.state.availability"


def _extract_member_quantity(comp: ComponentSnapshot, metric_key: str) -> QuantityValue | None:
    if metric_key in comp.quantities:
        return comp.quantities[metric_key]
    return None


def _compare_numeric_or_quantity(
    actual: QuantityValue | Decimal,
    op: Literal[">=", ">", "<=", "<", "==", "!="],
    target: QuantityValue | Decimal,
) -> TriState:
    if isinstance(actual, QuantityValue) and isinstance(target, QuantityValue):
        return actual.compare(target, op)
    if isinstance(actual, QuantityValue) != isinstance(target, QuantityValue):
        raise IncompatibleUnitError("Cannot compare QuantityValue against unitless Decimal threshold.")
    a = to_finite_decimal(actual)
    b = to_finite_decimal(target)
    if op == "==":
        return TriState.TRUE if a == b else TriState.FALSE
    if op == "!=":
        return TriState.TRUE if a != b else TriState.FALSE
    if op == "<":
        return TriState.TRUE if a < b else TriState.FALSE
    if op == "<=":
        return TriState.TRUE if a <= b else TriState.FALSE
    if op == ">":
        return TriState.TRUE if a > b else TriState.FALSE
    return TriState.TRUE if a >= b else TriState.FALSE


# ---------------------------------------------------------------------------
# Dependency group evaluator covering all 13 operators (SIM-FAIL-12,15,17)
# ---------------------------------------------------------------------------


def evaluate_dependency_group(
    group: DependencyGroupSpec,
    world: SimulationWorldState,
    *,
    explicit_domains: Iterable[FailureDomainSpec] = (),
    policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
    precomputed_domains: FailureDomainIndex | tuple[FailureDomainSpec, ...] | None = None,
) -> DependencyGroupEvaluation:
    """Deterministically evaluate a DependencyGroupSpec across all 13 operators under Kleene 3VL."""
    healthy: list[str] = []
    degraded: list[str] = []
    failed: list[str] = []
    unknown: list[str] = []
    truths: list[TriState] = []
    missing_inputs: list[str] = []

    for uid in group.member_uids:
        if uid not in world.components:
            truths.append(TriState.UNKNOWN)
            unknown.append(uid)
            missing_inputs.append(f"component.{uid}")
            continue
        comp = world.components[uid]
        t_val, bucket, miss = _member_truth(
            comp,
            required_capability=group.required_capability,
            allow_degraded=group.allow_degraded_member,
        )
        truths.append(t_val)
        if miss:
            missing_inputs.append(miss)
        if bucket == "healthy":
            healthy.append(uid)
        elif bucket == "degraded":
            degraded.append(uid)
        elif bucket == "failed":
            failed.append(uid)
        else:
            unknown.append(uid)

    shared_domains = find_shared_failure_domains(
        group.member_uids,
        world,
        explicit_domains,
        precomputed_domains=precomputed_domains,
    )
    shared_dom_ids = tuple(d.domain_id for d in shared_domains)

    n_total = len(group.member_uids)
    n_true = sum(1 for t in truths if t == TriState.TRUE)
    n_false = sum(1 for t in truths if t == TriState.FALSE)
    n_unknown = sum(1 for t in truths if t == TriState.UNKNOWN)

    op = group.operator
    satisfied: TriState
    surviving_capacity: QuantityValue | None = None
    resulting_caps: dict[str, CapabilityStatus] = {}
    rationale = ""

    if op in (DependencyOperator.AND, DependencyOperator.ALL):
        satisfied = tri_and(*truths)
        rationale = f"{op.value}: {n_true}/{n_total} available ({n_unknown} unknown)."

    elif op in (DependencyOperator.OR, DependencyOperator.ANY):
        satisfied = tri_or(*truths)
        rationale = f"{op.value}: {n_true}/{n_total} available ({n_unknown} unknown)."

    elif op == DependencyOperator.NOT:
        satisfied = tri_not(truths[0])
        rationale = f"NOT({group.member_uids[0]}) -> {satisfied.value}."

    elif op == DependencyOperator.NONE:
        satisfied = tri_not(tri_or(*truths))
        rationale = f"NONE: {n_false}/{n_total} unavailable ({n_unknown} unknown)."

    elif op in (DependencyOperator.K_OF_N, DependencyOperator.MIN_AVAILABLE):
        req_k = group.k if op == DependencyOperator.K_OF_N else group.min_available
        if req_k is None:
            raise AstValidationError(f"{op.value} requires a non-null threshold count.")
        if n_true >= req_k:
            satisfied = TriState.TRUE
        elif n_true + n_unknown < req_k:
            satisfied = TriState.FALSE
        else:
            satisfied = TriState.UNKNOWN
        rationale = f"{op.value}({req_k}/{n_total}): {n_true} available, {n_unknown} unknown."

    elif op == DependencyOperator.MAX_UNAVAILABLE:
        max_bad = group.max_unavailable
        if max_bad is None:
            raise AstValidationError("MAX_UNAVAILABLE requires a non-null max_unavailable count.")
        if n_false > max_bad:
            satisfied = TriState.FALSE
        elif n_false + n_unknown <= max_bad:
            satisfied = TriState.TRUE
        else:
            satisfied = TriState.UNKNOWN
        rationale = f"MAX_UNAVAILABLE(<= {max_bad}): {n_false} failed, {n_unknown} unknown."

    elif op == DependencyOperator.QUORUM:
        q_needed = group.quorum_size if group.quorum_size is not None else (n_total // 2) + 1
        if n_true >= q_needed:
            satisfied = TriState.TRUE
            resulting_caps["read"] = CapabilityStatus.AVAILABLE
            resulting_caps["write"] = CapabilityStatus.AVAILABLE
            rationale = f"QUORUM({q_needed}/{n_total}) satisfied with {n_true} healthy/usable members."
        elif n_true + n_unknown < q_needed:
            satisfied = TriState.FALSE
            if group.allow_read_only_without_quorum and n_true >= 1:
                resulting_caps["read"] = CapabilityStatus.AVAILABLE
                resulting_caps["write"] = CapabilityStatus.UNAVAILABLE
                rationale = (
                    f"QUORUM({q_needed}/{n_total}) lost ({n_true} surviving); degraded to read-only (write unavailable)."
                )
            else:
                resulting_caps["read"] = CapabilityStatus.UNAVAILABLE
                resulting_caps["write"] = CapabilityStatus.UNAVAILABLE
                rationale = f"QUORUM({q_needed}/{n_total}) lost ({n_true} surviving); service unavailable."
        else:
            satisfied = TriState.UNKNOWN
            resulting_caps["write"] = CapabilityStatus.UNKNOWN
            rationale = f"QUORUM({q_needed}/{n_total}) indeterminate ({n_true} available, {n_unknown} unknown)."

    elif op == DependencyOperator.CAPACITY:
        if group.metric_key is None or group.required_demand is None:
            raise AstValidationError("CAPACITY operator requires metric_key and required_demand.")
        demand = group.required_demand
        if demand.is_unknown:
            satisfied = TriState.UNKNOWN
            missing_inputs.append(f"group.{group.group_id}.required_demand")
            rationale = "CAPACITY evaluation indeterminate because required_demand is unknown."
        else:
            usable_uids = [*healthy, *degraded]
            total_cap = QuantityValue.known(0, demand.unit, convention=demand.convention)
            missing_cap_on_usable = False
            for uid in usable_uids:
                q_val = _extract_member_quantity(world.components[uid], group.metric_key)
                if q_val is None or q_val.is_unknown:
                    missing_cap_on_usable = True
                    missing_inputs.append(f"{uid}.quantities.{group.metric_key}")
                    continue
                if not are_units_compatible(q_val.unit, demand.unit, convention=demand.convention):
                    raise IncompatibleUnitError(
                        f"Capacity unit '{q_val.unit}' on '{uid}' incompatible with demand unit '{demand.unit}'."
                    )
                total_cap = total_cap.add(q_val)

            if not usable_uids and not unknown:
                surviving_capacity = total_cap
                satisfied = TriState.FALSE
                rationale = f"CAPACITY failed: 0 surviving members (0 {demand.unit} < {demand.value} {demand.unit})."
            elif missing_cap_on_usable or unknown:
                # Even if already >= demand from known surviving members, capacity is satisfied!
                if not unknown and total_cap.compare(demand, ">=") == TriState.TRUE:
                    surviving_capacity = total_cap
                    satisfied = TriState.TRUE
                    rationale = f"CAPACITY satisfied by known surviving members ({total_cap.value} {total_cap.unit} >= {demand.value} {demand.unit})."
                else:
                    surviving_capacity = QuantityValue.unknown(demand.unit, convention=demand.convention)
                    satisfied = TriState.UNKNOWN
                    rationale = "CAPACITY indeterminate due to missing capacity quantity or unknown member state."
            else:
                surviving_capacity = total_cap
                cmp_res = total_cap.compare(demand, ">=")
                satisfied = cmp_res
                if cmp_res == TriState.TRUE:
                    rationale = f"CAPACITY satisfied ({total_cap.value} {total_cap.unit} >= {demand.value} {demand.unit})."
                else:
                    rationale = f"CAPACITY shortfall ({total_cap.value} {total_cap.unit} < {demand.value} {demand.unit})."

    elif op in (DependencyOperator.THRESHOLD, DependencyOperator.RANGE):
        agg_value: QuantityValue | Decimal | None = None
        if group.aggregation == "available_ratio":
            if n_unknown > 0:
                agg_value = None
                missing_inputs.extend(f"{u}.state.availability" for u in unknown)
            else:
                agg_value = Decimal(n_true) / Decimal(n_total)
        else:
            if group.metric_key is None:
                raise AstValidationError(f"{op.value} operator requires metric_key.")
            usable_uids = [*healthy, *degraded]
            collected: list[QuantityValue] = []
            missing_metric = False
            for uid in usable_uids:
                q_val = _extract_member_quantity(world.components[uid], group.metric_key)
                if q_val is None or q_val.is_unknown:
                    missing_metric = True
                    missing_inputs.append(f"{uid}.quantities.{group.metric_key}")
                else:
                    collected.append(q_val)
            if missing_metric or unknown or not collected:
                if not usable_uids and not unknown:
                    ref_unit = (
                        group.threshold_value.unit
                        if isinstance(group.threshold_value, QuantityValue)
                        else (group.range_min.unit if isinstance(group.range_min, QuantityValue) else None)
                    )
                    agg_value = QuantityValue.known(0, ref_unit) if ref_unit else Decimal("0")
                else:
                    agg_value = None
            else:
                if group.aggregation == "sum":
                    acc = collected[0]
                    for item in collected[1:]:
                        acc = acc.add(item)
                    agg_value = acc
                elif group.aggregation == "min":
                    acc = collected[0]
                    for item in collected[1:]:
                        if item.compare(acc, "<") == TriState.TRUE:
                            acc = item
                    agg_value = acc
                else:  # max
                    acc = collected[0]
                    for item in collected[1:]:
                        if item.compare(acc, ">") == TriState.TRUE:
                            acc = item
                    agg_value = acc

        if agg_value is None:
            satisfied = TriState.UNKNOWN
            rationale = f"{op.value} indeterminate due to missing metric or unknown member state."
        elif op == DependencyOperator.THRESHOLD:
            if group.threshold_value is None:
                raise AstValidationError("THRESHOLD operator requires threshold_value.")
            satisfied = _compare_numeric_or_quantity(agg_value, group.threshold_op, group.threshold_value)
            rationale = f"THRESHOLD({group.aggregation} {group.threshold_op} {group.threshold_value}) -> {satisfied.value}."
        else:
            if group.range_min is None or group.range_max is None:
                raise AstValidationError("RANGE operator requires range_min and range_max.")
            low_ok = _compare_numeric_or_quantity(agg_value, ">=", group.range_min)
            high_ok = _compare_numeric_or_quantity(agg_value, "<=", group.range_max)
            satisfied = tri_and(low_ok, high_ok)
            rationale = f"RANGE([{group.range_min}, {group.range_max}]) -> {satisfied.value}."

    else:
        raise AstValidationError(f"Unsupported dependency operator: {op!r}")

    # Apply unknown_data_policy when satisfied == UNKNOWN
    effective_satisfied = satisfied
    if satisfied == TriState.UNKNOWN:
        if policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED:
            effective_satisfied = TriState.FALSE
        elif policy == UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE:
            effective_satisfied = TriState.TRUE

    # Derive resulting AvailabilityState (including partial degradation for CAPACITY shortfall & read-only QUORUM)
    if effective_satisfied == TriState.UNKNOWN:
        res_avail = AvailabilityState.UNKNOWN
    elif effective_satisfied == TriState.TRUE:
        if degraded and not healthy:
            res_avail = AvailabilityState.DEGRADED
        elif degraded and op in (DependencyOperator.AND, DependencyOperator.ALL):
            res_avail = AvailabilityState.DEGRADED
        else:
            res_avail = AvailabilityState.OPERATIONAL
    else:
        if op == DependencyOperator.QUORUM and group.allow_read_only_without_quorum and (healthy or degraded):
            res_avail = AvailabilityState.DEGRADED
        elif op == DependencyOperator.CAPACITY and group.degrade_on_overload and (healthy or degraded):
            res_avail = AvailabilityState.DEGRADED
            resulting_caps["request_handling"] = CapabilityStatus.DEGRADED
        else:
            res_avail = AvailabilityState.UNAVAILABLE

    return DependencyGroupEvaluation(
        group_id=group.group_id,
        consumer_uid=group.consumer_uid,
        operator=op,
        satisfied=satisfied,
        resulting_availability=res_avail,
        resulting_capabilities=resulting_caps,
        healthy_members=tuple(healthy),
        degraded_members=tuple(degraded),
        failed_members=tuple(failed),
        unknown_members=tuple(unknown),
        shared_failure_domains=shared_dom_ids,
        surviving_capacity=surviving_capacity,
        missing_inputs=tuple(dict.fromkeys(missing_inputs)) if satisfied == TriState.UNKNOWN else (),
        rationale=rationale,
    )


# ---------------------------------------------------------------------------
# Formal failover evaluator: A = P OR (R AND F AND E) (SIM-FAIL-13)
# ---------------------------------------------------------------------------


def evaluate_failover(
    contract: FailoverContract,
    world: SimulationWorldState,
    *,
    explicit_domains: Iterable[FailureDomainSpec] = (),
    policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
    precomputed_domains: FailureDomainIndex | tuple[FailureDomainSpec, ...] | None = None,
) -> FailoverEvaluationResult:
    """Evaluate directional failover A = P OR (R AND F AND E) under Kleene 3VL."""
    primary = world.get_component(contract.primary_uid)
    standby = world.get_component(contract.standby_uid)

    missing: list[str] = []
    blockers: list[str] = []

    # 1. P: primary availability
    p_truth, p_bucket, p_miss = _member_truth(primary, allow_degraded=False)
    if p_miss:
        missing.append(p_miss)

    # Check shared failure domains between primary and standby
    shared_doms = find_shared_failure_domains(
        (contract.primary_uid, contract.standby_uid),
        world,
        explicit_domains,
        precomputed_domains=precomputed_domains,
    )
    shared_dom_ids = tuple(d.domain_id for d in shared_doms)

    # 2. R: standby replica availability (must be healthy and reachable)
    r_truth, _, r_miss = _member_truth(standby, allow_degraded=True)
    if r_miss:
        missing.append(r_miss)
    if standby.state.connectivity in (ConnectivityState.UNREACHABLE, ConnectivityState.PARTITIONED):
        r_truth = TriState.FALSE
        blockers.append("standby_network_unreachable")
    if contract.network_reachable == TriState.FALSE:
        r_truth = TriState.FALSE
        blockers.append("failover_network_unreachable")
    elif contract.network_reachable == TriState.UNKNOWN and r_truth == TriState.TRUE:
        r_truth = TriState.UNKNOWN
        missing.append(f"failover.{contract.primary_uid}->{contract.standby_uid}.network_reachable")
    if p_truth == TriState.FALSE and r_truth == TriState.FALSE:
        blockers.append("standby_unavailable")

    # 3. F: failover mechanism readiness (failover_mechanism_works + mode + switchover_time <= max_rto)
    f_parts: list[TriState] = []
    if contract.failover_mechanism_works is False:
        f_parts.append(TriState.FALSE)
        blockers.append("failover_mechanism_disabled_or_broken")
    elif contract.failover_mechanism_works is None:
        f_parts.append(TriState.UNKNOWN)
        missing.append(f"failover.{contract.primary_uid}.failover_mechanism_works")
    else:
        f_parts.append(TriState.TRUE)

    if contract.failover_mode == "manual" and not contract.allow_manual_failover:
        f_parts.append(TriState.FALSE)
        blockers.append("manual_failover_requires_operator_intervention")
    elif contract.failover_mode is None:
        f_parts.append(TriState.UNKNOWN)
        missing.append(f"failover.{contract.primary_uid}.failover_mode")
    else:
        f_parts.append(TriState.TRUE)

    switchover_ms: Decimal | None = None
    if contract.switchover_time is not None and contract.switchover_time.value is not None:
        switchover_ms = convert_value(
            contract.switchover_time.value,
            contract.switchover_time.unit,
            "ms",
            convention=contract.switchover_time.convention,
        )
    if contract.max_rto is not None:
        if contract.switchover_time is None or contract.switchover_time.is_unknown or contract.max_rto.is_unknown:
            f_parts.append(TriState.UNKNOWN)
            missing.append(f"failover.{contract.primary_uid}.switchover_time")
        else:
            rto_ok = contract.switchover_time.compare(contract.max_rto, "<=")
            f_parts.append(rto_ok)
            if rto_ok == TriState.FALSE:
                blockers.append("switchover_time_exceeds_max_rto")

    f_truth = tri_and(*f_parts)

    # 4. E: promotion eligibility (fencing, replication lag/RPO, quorum, data integrity, standby capacity)
    e_parts: list[TriState] = []
    capacity_shortfall_degraded = False

    if contract.fencing_required:
        fenc_t = tri_from_optional(contract.fencing_enabled)
        e_parts.append(fenc_t)
        if fenc_t == TriState.FALSE:
            blockers.append("fencing_disabled_split_brain_risk")
        elif fenc_t == TriState.UNKNOWN:
            missing.append(f"failover.{contract.primary_uid}.fencing_enabled")

    if contract.max_rpo is not None:
        if contract.replication_lag is None or contract.replication_lag.is_unknown or contract.max_rpo.is_unknown:
            e_parts.append(TriState.UNKNOWN)
            missing.append(f"failover.{contract.standby_uid}.replication_lag")
        else:
            rpo_ok = contract.replication_lag.compare(contract.max_rpo, "<=")
            e_parts.append(rpo_ok)
            if rpo_ok == TriState.FALSE:
                blockers.append("replication_lag_exceeds_max_rpo")

    if standby.state.replication in (ReplicationState.BROKEN, ReplicationState.SPLIT_BRAIN):
        e_parts.append(TriState.FALSE)
        blockers.append(f"standby_replication_{standby.state.replication.value}")

    if contract.quorum_required:
        e_parts.append(contract.quorum_satisfied)
        if contract.quorum_satisfied == TriState.FALSE:
            blockers.append("promotion_quorum_not_met")
        elif contract.quorum_satisfied == TriState.UNKNOWN:
            missing.append(f"failover.{contract.standby_uid}.quorum_satisfied")

    if contract.data_corruption_active and contract.replication_mode in ("sync", "async"):
        e_parts.append(TriState.FALSE)
        blockers.append("logical_corruption_replicated_to_standby")
    if standby.state.data in (DataState.CORRUPTED, DataState.LOST) or standby.state.integrity == IntegrityState.CORRUPTED:
        e_parts.append(TriState.FALSE)
        blockers.append("standby_data_corrupted_or_lost")

    if contract.capacity_metric is not None and contract.required_demand is not None:
        standby_cap = _extract_member_quantity(standby, contract.capacity_metric)
        if standby_cap is None or standby_cap.is_unknown or contract.required_demand.is_unknown:
            e_parts.append(TriState.UNKNOWN)
            missing.append(f"{contract.standby_uid}.quantities.{contract.capacity_metric}")
        else:
            cap_ok = standby_cap.compare(contract.required_demand, ">=")
            if cap_ok == TriState.FALSE:
                if contract.degrade_on_capacity_shortfall:
                    capacity_shortfall_degraded = True
                    e_parts.append(TriState.TRUE)
                    blockers.append("standby_capacity_shortfall_degraded")
                else:
                    e_parts.append(TriState.FALSE)
                    blockers.append("standby_insufficient_capacity")
            else:
                e_parts.append(cap_ok)

    e_truth = tri_and(*e_parts) if e_parts else TriState.TRUE

    # Core formula: A = P OR (R AND F AND E)
    backup_path = tri_and(r_truth, f_truth, e_truth)
    a_truth = tri_or(p_truth, backup_path)

    effective_a = a_truth
    if a_truth == TriState.UNKNOWN:
        if policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED:
            effective_a = TriState.FALSE
        elif policy == UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE:
            effective_a = TriState.TRUE

    if p_truth == TriState.TRUE:
        outcome = FailoverOutcome.PRIMARY_HEALTHY
        res_avail = AvailabilityState.OPERATIONAL
        rationale = f"Primary '{contract.primary_uid}' is healthy (P=true)."
    elif effective_a == TriState.TRUE:
        if capacity_shortfall_degraded or standby.state.availability == AvailabilityState.DEGRADED:
            outcome = FailoverOutcome.FAILOVER_DEGRADED
            res_avail = AvailabilityState.DEGRADED
            rationale = (
                f"Failover to '{contract.standby_uid}' succeeded with degraded capacity/posture "
                f"(P={p_truth.value}, R={r_truth.value}, F={f_truth.value}, E={e_truth.value})."
            )
        else:
            outcome = FailoverOutcome.FAILOVER_ABSORBED
            res_avail = AvailabilityState.OPERATIONAL
            rationale = (
                f"Failover to '{contract.standby_uid}' absorbed primary failure "
                f"(R=true, F=true, E=true)."
            )
    elif effective_a == TriState.UNKNOWN:
        outcome = FailoverOutcome.INDETERMINATE
        res_avail = AvailabilityState.UNKNOWN
        rationale = (
            f"Failover outcome indeterminate due to missing inputs "
            f"(P={p_truth.value}, R={r_truth.value}, F={f_truth.value}, E={e_truth.value})."
        )
    else:
        outcome = FailoverOutcome.FAILOVER_FAILED
        res_avail = AvailabilityState.UNAVAILABLE
        reason_detail = ", ".join(blockers) if blockers else "standby or eligibility failed"
        rationale = (
            f"Failover to '{contract.standby_uid}' failed ({reason_detail}; "
            f"P={p_truth.value}, R={r_truth.value}, F={f_truth.value}, E={e_truth.value})."
        )

    return FailoverEvaluationResult(
        primary_uid=contract.primary_uid,
        standby_uid=contract.standby_uid,
        p_primary_healthy=p_truth,
        r_replica_available=r_truth,
        f_failover_ready=f_truth,
        e_promotion_eligible=e_truth,
        a_available=a_truth,
        outcome=outcome,
        resulting_availability=res_avail,
        shared_failure_domains=shared_dom_ids,
        blocking_factors=tuple(dict.fromkeys(blockers)),
        missing_inputs=tuple(dict.fromkeys(missing)) if a_truth == TriState.UNKNOWN else (),
        switchover_time_ms=switchover_ms,
        rationale=rationale,
    )


# ---------------------------------------------------------------------------
# SPOF detection covering 1-to-1 chains and common-cause failure domains
# ---------------------------------------------------------------------------


_CRITICAL_SPOF_EDGES: frozenset[str] = frozenset(
    {
        "REQUIRES",
        "HOSTED_ON",
        "ROUTES_TO",
        "WRITES_TO",
        "READS_FROM",
        "READS_WRITES",
        "CALLS_API",
        "CONNECTS_TO",
        "POWERED_BY",
        "COOLED_BY",
    }
)


def detect_spof_findings(
    world: SimulationWorldState,
    *,
    explicit_domains: Iterable[FailureDomainSpec] = (),
) -> tuple[SpofFinding, ...]:
    """Detect SPOFs including 1-to-1 critical chains and common-cause failure domains (SIM-FAIL-14,15)."""
    incoming_critical: dict[str, set[str]] = defaultdict(set)
    outgoing_by_src_type: dict[tuple[str, str], set[str]] = defaultdict(set)
    failover_targets: dict[str, set[str]] = defaultdict(set)
    replication_targets: dict[str, set[str]] = defaultdict(set)

    for rel in world.relationships:
        if rel.type_key == "FAILOVER_TO":
            failover_targets[rel.source_uid].add(rel.target_uid)
        elif rel.type_key == "REPLICATES_TO":
            replication_targets[rel.source_uid].add(rel.target_uid)
        elif rel.type_key in _CRITICAL_SPOF_EDGES or (
            rel.type_key == "AUTHENTICATES_VIA" and rel.properties.get("fail_closed") is not False
        ):
            incoming_critical[rel.target_uid].add(rel.source_uid)
            outgoing_by_src_type[(rel.source_uid, rel.type_key)].add(rel.target_uid)

    domain_idx: FailureDomainIndex | None = None
    findings: list[SpofFinding] = []

    for uid in sorted(incoming_critical.keys()):
        comp = world.components.get(uid)
        if comp is None:
            continue
        dependents = sorted(incoming_critical[uid])

        # Filter dependents that actually have alternative multi-target ROUTES_TO siblings
        unprotected_dependents: list[str] = []
        for dep_uid in dependents:
            routes_siblings = outgoing_by_src_type.get((dep_uid, "ROUTES_TO"), set())
            if len(routes_siblings) >= 2 and uid in routes_siblings:
                # Only protected if siblings do NOT all share a common failure domain
                if domain_idx is None:
                    domain_idx = build_failure_domain_index(world, explicit_domains)
                shared = domain_idx.find_shared(routes_siblings)
                if not shared:
                    continue
            unprotected_dependents.append(dep_uid)

        if not unprotected_dependents:
            continue

        replicas = comp.properties.get("replica_count", 1)
        has_multi_replica = isinstance(replicas, (int, float)) and not isinstance(replicas, bool) and replicas >= 2
        directed_backups = failover_targets.get(uid, set()) | replication_targets.get(uid, set())

        # Check if primary + ALL its failover/replication targets share a common failure domain!
        if directed_backups:
            if domain_idx is None:
                domain_idx = build_failure_domain_index(world, explicit_domains)
            independent_backup = False
            shared_dom_id: str | None = None
            for peer_uid in sorted(directed_backups):
                shared = domain_idx.find_shared((uid, peer_uid))
                if not shared:
                    independent_backup = True
                    break
                shared_dom_id = shared[0].domain_id
            if independent_backup:
                continue
            findings.append(
                SpofFinding(
                    component_uid=uid,
                    kind="common_cause_domain",
                    dependent_uids=tuple(unprotected_dependents),
                    shared_domain_id=shared_dom_id,
                    rationale=(
                        f"Component '{uid}' shares failure domain '{shared_dom_id}' with all failover/replication peers."
                    ),
                )
            )
            continue

        if has_multi_replica:
            # Multi-replica service hosted on a single host is still exposed to host failure domain!
            hosted_on = [r.target_uid for r in world.outgoing_relationships(uid) if r.type_key == "HOSTED_ON"]
            if not hosted_on:
                continue
            findings.append(
                SpofFinding(
                    component_uid=uid,
                    kind="common_cause_domain",
                    dependent_uids=tuple(unprotected_dependents),
                    shared_domain_id=f"fd.host.{hosted_on[0]}",
                    rationale=(
                        f"Multi-replica component '{uid}' is hosted on a single host '{hosted_on[0]}' (common-cause SPOF)."
                    ),
                )
            )
            continue

        kind: Literal["single_dependency", "shared_fan_in"] = (
            "shared_fan_in" if len(unprotected_dependents) >= 2 else "single_dependency"
        )
        findings.append(
            SpofFinding(
                component_uid=uid,
                kind=kind,
                dependent_uids=tuple(unprotected_dependents),
                rationale=(
                    f"Component '{uid}' is a critical single point of failure for {len(unprotected_dependents)} dependent(s)."
                ),
            )
        )

    return tuple(findings)


__all__ = [
    "CommonCauseExpansionResult",
    "DependencyGroupEvaluation",
    "DependencyGroupSpec",
    "DependencyOperator",
    "FailoverContract",
    "FailoverEvaluationResult",
    "FailoverOutcome",
    "FailureDomainKind",
    "FailureDomainSpec",
    "ResiliencePattern",
    "SpofFinding",
    "derive_failure_domains",
    "detect_spof_findings",
    "evaluate_dependency_group",
    "evaluate_failover",
    "expand_common_cause_failures",
    "find_shared_failure_domains",
]
