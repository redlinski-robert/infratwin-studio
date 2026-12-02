"""Formal deterministic conflict resolution for simultaneous simulation effects (INFRA-108 / SIM-ENG-10).

Hard invariants:
- Simultaneous conflicting effects targeting the same (component_uid, target_kind, target_name)
  are NEVER silently overwritten by list or insertion order.
- Equal-value idempotent writes (including unit-equivalent quantities like 1000 ms and 1 s)
  merge cleanly without raising a false conflict.
- Every detected conflict is explicitly resolved under a declared ConflictPolicy and recorded
  in an immutable EffectConflictRecord.
"""
from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
from enum import Enum
from typing import Any, Literal

from pydantic import ConfigDict, Field

from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilityStatus,
    ConfidentialityState,
    ConnectivityState,
    DataState,
    ExecutionState,
    IntegrityState,
    RecoveryState,
    ReplicationState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.unknown_logic import TriState
from app.domain.sim_engine.ast_dsl import SimEngineError


class ConflictPolicy(str, Enum):
    """Explicit policy for resolving simultaneous conflicting effects on the same state slot."""

    ERROR_ON_CONFLICT = "error_on_conflict"
    MARK_INDETERMINATE = "mark_indeterminate"
    PRIORITY_WINS = "priority_wins"
    MOST_SEVERE_WINS = "most_severe_wins"


# Total strict severity ordering for every StateDimension enum (higher integer = more severe).
# Every enum member has a unique rank so MOST_SEVERE_WINS is 100% order-independent with no ties.
DIMENSION_SEVERITY_RANK: dict[StateDimension, dict[str, int]] = {
    StateDimension.AVAILABILITY: {
        AvailabilityState.NOT_APPLICABLE.value: 0,
        AvailabilityState.OPERATIONAL.value: 1,
        AvailabilityState.UNKNOWN.value: 2,
        AvailabilityState.DEGRADED.value: 3,
        AvailabilityState.RECOVERING.value: 4,
        AvailabilityState.UNAVAILABLE.value: 5,
    },
    StateDimension.CONFIDENTIALITY: {
        ConfidentialityState.NOT_APPLICABLE.value: 0,
        ConfidentialityState.INTACT.value: 1,
        ConfidentialityState.UNKNOWN.value: 2,
        ConfidentialityState.AT_RISK.value: 3,
        ConfidentialityState.BREACHED.value: 4,
    },
    StateDimension.INTEGRITY: {
        IntegrityState.NOT_APPLICABLE.value: 0,
        IntegrityState.INTACT.value: 1,
        IntegrityState.UNKNOWN.value: 2,
        IntegrityState.TAMPERED.value: 3,
        IntegrityState.CORRUPTED.value: 4,
    },
    StateDimension.EXECUTION: {
        ExecutionState.NOT_APPLICABLE.value: 0,
        ExecutionState.RUNNING.value: 1,
        ExecutionState.UNKNOWN.value: 2,
        ExecutionState.THROTTLED.value: 3,
        ExecutionState.DEGRADED.value: 4,
        ExecutionState.STOPPED.value: 5,
        ExecutionState.CRASHED.value: 6,
    },
    StateDimension.SECURITY: {
        SecurityState.NOT_APPLICABLE.value: 0,
        SecurityState.TRUSTED.value: 1,
        SecurityState.UNKNOWN.value: 2,
        SecurityState.POTENTIALLY_COMPROMISED.value: 3,
        SecurityState.ISOLATED.value: 4,
        SecurityState.COMPROMISED.value: 5,
    },
    StateDimension.CONNECTIVITY: {
        ConnectivityState.NOT_APPLICABLE.value: 0,
        ConnectivityState.REACHABLE.value: 1,
        ConnectivityState.UNKNOWN.value: 2,
        ConnectivityState.DEGRADED.value: 3,
        ConnectivityState.PARTITIONED.value: 4,
        ConnectivityState.UNREACHABLE.value: 5,
    },
    StateDimension.DATA: {
        DataState.NOT_APPLICABLE.value: 0,
        DataState.CONSISTENT.value: 1,
        DataState.UNKNOWN.value: 2,
        DataState.STALE.value: 3,
        DataState.READ_ONLY.value: 4,
        DataState.CORRUPTED.value: 5,
        DataState.LOST.value: 6,
    },
    StateDimension.REPLICATION: {
        ReplicationState.NOT_APPLICABLE.value: 0,
        ReplicationState.IN_SYNC.value: 1,
        ReplicationState.UNKNOWN.value: 2,
        ReplicationState.LAGGING.value: 3,
        ReplicationState.SPLIT_BRAIN.value: 4,
        ReplicationState.BROKEN.value: 5,
    },
    StateDimension.RECOVERY: {
        RecoveryState.NOT_APPLICABLE.value: 0,
        RecoveryState.READY.value: 1,
        RecoveryState.UNKNOWN.value: 2,
        RecoveryState.IN_PROGRESS.value: 3,
        RecoveryState.DEGRADED.value: 4,
        RecoveryState.UNAVAILABLE.value: 5,
    },
}

CAPABILITY_SEVERITY_RANK: dict[str, int] = {
    CapabilityStatus.NOT_APPLICABLE.value: 0,
    CapabilityStatus.AVAILABLE.value: 1,
    CapabilityStatus.UNKNOWN.value: 2,
    CapabilityStatus.DEGRADED.value: 3,
    CapabilityStatus.UNAVAILABLE.value: 4,
}


EffectTargetKind = Literal["dimension", "capability", "quantity", "property"]


class ProposedSlotWrite(SemanticStrictModel):
    """A single evaluated candidate write to a specific component state slot at a logical timestamp."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True, arbitrary_types_allowed=True)

    component_uid: str = Field(min_length=1, max_length=64)
    target_kind: EffectTargetKind
    target_name: str = Field(min_length=1, max_length=100)
    new_value: Any
    priority: int = Field(default=100, ge=0, le=10_000)
    rule_id: str | None = None
    event_id: str = Field(min_length=1, max_length=128)
    occurred_at_ms: Decimal = Decimal("0")
    reversible: bool = False
    duration_ms: Decimal | None = None
    policy_hint: ConflictPolicy | None = None
    remove_if_absent: bool = False

    def slot_key(self) -> tuple[str, str, str]:
        return (self.component_uid, self.target_kind, self.target_name)


class EffectConflictRecord(SemanticStrictModel):
    """Structured audit record for every detected simultaneous effect conflict."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True, arbitrary_types_allowed=True)

    occurred_at_ms: Decimal
    component_uid: str
    target_kind: EffectTargetKind
    target_name: str
    policy: ConflictPolicy
    resolution: Literal["priority_wins", "most_severe_wins", "marked_indeterminate", "error"]
    winning_value: Any = None
    competing_rule_ids: tuple[str, ...] = ()
    competing_event_ids: tuple[str, ...] = ()
    competing_priorities: tuple[int, ...] = ()
    competing_values: tuple[Any, ...] = ()
    rationale: str = Field(default="", max_length=1000)


class SemanticConflictError(SimEngineError):
    """Raised when simultaneous conflicting effects cannot be resolved under ConflictPolicy."""

    def __init__(self, conflict: EffectConflictRecord) -> None:
        self.conflict = conflict
        super().__init__(
            f"Simultaneous effect conflict on {conflict.component_uid}.{conflict.target_kind}.{conflict.target_name} "
            f"at t={conflict.occurred_at_ms}ms (policy={conflict.policy.value}): {conflict.rationale}"
        )


def _canonical_value_repr(value: Any) -> str:
    if isinstance(value, QuantityValue):
        if value.is_unknown:
            return f"quantity:unknown:{value.unit}"
        return f"quantity:{value.value}:{value.unit}"
    if isinstance(value, Enum):
        return f"enum:{value.value}"
    if isinstance(value, bool):
        return f"bool:{value}"
    return f"{type(value).__name__}:{value!r}"


def _values_equivalent(lhs: Any, rhs: Any) -> bool:
    if isinstance(lhs, QuantityValue) and isinstance(rhs, QuantityValue):
        if lhs.is_unknown and rhs.is_unknown:
            return lhs.unit == rhs.unit and lhs.convention == rhs.convention
        if lhs.is_unknown or rhs.is_unknown:
            return False
        try:
            return lhs.compare(rhs, "==") == TriState.TRUE
        except Exception:
            return False
    if isinstance(lhs, Enum):
        lhs = lhs.value
    if isinstance(rhs, Enum):
        rhs = rhs.value
    if isinstance(lhs, bool) != isinstance(rhs, bool):
        return False
    return lhs == rhs


def _all_values_equivalent(values: list[Any]) -> bool:
    if len(values) <= 1:
        return True
    first = values[0]
    return all(_values_equivalent(first, other) for other in values[1:])


def _indeterminate_value_for(slot: ProposedSlotWrite) -> Any:
    if slot.target_kind == "dimension":
        return "unknown"
    if slot.target_kind == "capability":
        return CapabilityStatus.UNKNOWN
    if slot.target_kind == "quantity":
        if isinstance(slot.new_value, QuantityValue):
            return QuantityValue.unknown(slot.new_value.unit, convention=slot.new_value.convention)
        return None
    return None


def _severity_rank(slot: ProposedSlotWrite) -> int | None:
    if slot.target_kind == "dimension":
        dim = StateDimension(slot.target_name)
        val_str = slot.new_value.value if isinstance(slot.new_value, Enum) else str(slot.new_value)
        return DIMENSION_SEVERITY_RANK[dim].get(val_str)
    if slot.target_kind == "capability":
        val_str = slot.new_value.value if isinstance(slot.new_value, Enum) else str(slot.new_value)
        return CAPABILITY_SEVERITY_RANK.get(val_str)
    return None


def _proposal_sort_key(item: ProposedSlotWrite) -> tuple[int, str, str, str]:
    return (
        -item.priority,
        item.rule_id or "",
        item.event_id,
        _canonical_value_repr(item.new_value),
    )


def resolve_simultaneous_effects(
    proposals: list[ProposedSlotWrite],
    *,
    default_policy: ConflictPolicy = ConflictPolicy.PRIORITY_WINS,
    tie_breaker_policy: Literal[
        ConflictPolicy.ERROR_ON_CONFLICT,
        ConflictPolicy.MARK_INDETERMINATE,
        ConflictPolicy.MOST_SEVERE_WINS,
    ] = ConflictPolicy.ERROR_ON_CONFLICT,
    per_dimension_policy: dict[StateDimension, ConflictPolicy] | None = None,
) -> tuple[list[ProposedSlotWrite], list[EffectConflictRecord]]:
    """Deterministically resolve all simultaneous effect proposals grouped by state slot.

    Returns (winning_writes, conflict_records) sorted canonically by slot key.
    Raises SemanticConflictError when policy resolves to ERROR_ON_CONFLICT.
    """
    grouped: dict[tuple[str, str, str], list[ProposedSlotWrite]] = defaultdict(list)
    for proposal in proposals:
        grouped[proposal.slot_key()].append(proposal)

    winners: list[ProposedSlotWrite] = []
    conflicts: list[EffectConflictRecord] = []

    for slot_key in sorted(grouped.keys()):
        group = sorted(grouped[slot_key], key=_proposal_sort_key)
        sample = group[0]

        if len(group) == 1 or _all_values_equivalent([p.new_value for p in group]):
            # Uncontested or idempotent agreement across all concurrent proposals.
            winners.append(sample)
            continue

        # Determine effective conflict policy for this slot (dimension override > uniform rule hint > default)
        effective_policy = default_policy
        if sample.target_kind == "dimension" and per_dimension_policy:
            dim = StateDimension(sample.target_name)
            if dim in per_dimension_policy:
                effective_policy = per_dimension_policy[dim]
        elif all(p.policy_hint is not None for p in group):
            distinct_hints = {p.policy_hint for p in group}
            if len(distinct_hints) == 1:
                hint = next(iter(distinct_hints))
                if hint is not None:
                    effective_policy = hint

        competing_rules = tuple(p.rule_id or "" for p in group)
        competing_events = tuple(p.event_id for p in group)
        competing_priorities = tuple(p.priority for p in group)
        competing_values = tuple(p.new_value for p in group)

        if effective_policy == ConflictPolicy.ERROR_ON_CONFLICT:
            conflict = EffectConflictRecord(
                occurred_at_ms=sample.occurred_at_ms,
                component_uid=sample.component_uid,
                target_kind=sample.target_kind,
                target_name=sample.target_name,
                policy=effective_policy,
                resolution="error",
                competing_rule_ids=competing_rules,
                competing_event_ids=competing_events,
                competing_priorities=competing_priorities,
                competing_values=competing_values,
                rationale="Conflicting simultaneous effects rejected under error_on_conflict policy.",
            )
            raise SemanticConflictError(conflict)

        if effective_policy == ConflictPolicy.MARK_INDETERMINATE:
            indet_val = _indeterminate_value_for(sample)
            conflict = EffectConflictRecord(
                occurred_at_ms=sample.occurred_at_ms,
                component_uid=sample.component_uid,
                target_kind=sample.target_kind,
                target_name=sample.target_name,
                policy=effective_policy,
                resolution="marked_indeterminate",
                winning_value=indet_val,
                competing_rule_ids=competing_rules,
                competing_event_ids=competing_events,
                competing_priorities=competing_priorities,
                competing_values=competing_values,
                rationale="Conflicting simultaneous effects marked indeterminate (unknown).",
            )
            conflicts.append(conflict)
            winners.append(sample.model_copy(update={"new_value": indet_val}))
            continue

        if effective_policy == ConflictPolicy.PRIORITY_WINS:
            top_priority = max(p.priority for p in group)
            top_group = [p for p in group if p.priority == top_priority]
            if _all_values_equivalent([p.new_value for p in top_group]):
                winner = top_group[0]
                conflict = EffectConflictRecord(
                    occurred_at_ms=sample.occurred_at_ms,
                    component_uid=sample.component_uid,
                    target_kind=sample.target_kind,
                    target_name=sample.target_name,
                    policy=effective_policy,
                    resolution="priority_wins",
                    winning_value=winner.new_value,
                    competing_rule_ids=competing_rules,
                    competing_event_ids=competing_events,
                    competing_priorities=competing_priorities,
                    competing_values=competing_values,
                    rationale=f"Strictly higher priority ({top_priority}) resolved simultaneous conflict.",
                )
                conflicts.append(conflict)
                winners.append(winner)
                continue

            # Equal top priority with disagreeing values: NEVER silently pick by order!
            if tie_breaker_policy == ConflictPolicy.MARK_INDETERMINATE:
                indet_val = _indeterminate_value_for(sample)
                conflict = EffectConflictRecord(
                    occurred_at_ms=sample.occurred_at_ms,
                    component_uid=sample.component_uid,
                    target_kind=sample.target_kind,
                    target_name=sample.target_name,
                    policy=effective_policy,
                    resolution="marked_indeterminate",
                    winning_value=indet_val,
                    competing_rule_ids=competing_rules,
                    competing_event_ids=competing_events,
                    competing_priorities=competing_priorities,
                    competing_values=competing_values,
                    rationale=(
                        f"Equal top priority ({top_priority}) conflict resolved via tie-breaker to indeterminate."
                    ),
                )
                conflicts.append(conflict)
                winners.append(sample.model_copy(update={"new_value": indet_val}))
                continue

            if tie_breaker_policy == ConflictPolicy.MOST_SEVERE_WINS:
                ranked = [(_severity_rank(p), p) for p in top_group]
                if all(r is not None for r, _ in ranked):
                    max_rank = max(r for r, _ in ranked if r is not None)
                    best = [p for r, p in ranked if r == max_rank][0]
                    conflict = EffectConflictRecord(
                        occurred_at_ms=sample.occurred_at_ms,
                        component_uid=sample.component_uid,
                        target_kind=sample.target_kind,
                        target_name=sample.target_name,
                        policy=effective_policy,
                        resolution="most_severe_wins",
                        winning_value=best.new_value,
                        competing_rule_ids=competing_rules,
                        competing_event_ids=competing_events,
                        competing_priorities=competing_priorities,
                        competing_values=competing_values,
                        rationale=(
                            f"Equal top priority ({top_priority}) conflict resolved via severity lattice."
                        ),
                    )
                    conflicts.append(conflict)
                    winners.append(best)
                    continue

            conflict = EffectConflictRecord(
                occurred_at_ms=sample.occurred_at_ms,
                component_uid=sample.component_uid,
                target_kind=sample.target_kind,
                target_name=sample.target_name,
                policy=effective_policy,
                resolution="error",
                competing_rule_ids=competing_rules,
                competing_event_ids=competing_events,
                competing_priorities=competing_priorities,
                competing_values=competing_values,
                rationale=(
                    f"Equal top priority ({top_priority}) simultaneous conflict cannot be silently resolved."
                ),
            )
            raise SemanticConflictError(conflict)

        if effective_policy == ConflictPolicy.MOST_SEVERE_WINS:
            ranked = [(_severity_rank(p), p) for p in group]
            if all(r is not None for r, _ in ranked):
                max_rank = max(r for r, _ in ranked if r is not None)
                best = [p for r, p in ranked if r == max_rank][0]
                conflict = EffectConflictRecord(
                    occurred_at_ms=sample.occurred_at_ms,
                    component_uid=sample.component_uid,
                    target_kind=sample.target_kind,
                    target_name=sample.target_name,
                    policy=effective_policy,
                    resolution="most_severe_wins",
                    winning_value=best.new_value,
                    competing_rule_ids=competing_rules,
                    competing_event_ids=competing_events,
                    competing_priorities=competing_priorities,
                    competing_values=competing_values,
                    rationale="Simultaneous conflict resolved deterministically via domain severity lattice.",
                )
                conflicts.append(conflict)
                winners.append(best)
                continue

            if tie_breaker_policy == ConflictPolicy.MARK_INDETERMINATE:
                indet_val = _indeterminate_value_for(sample)
                conflict = EffectConflictRecord(
                    occurred_at_ms=sample.occurred_at_ms,
                    component_uid=sample.component_uid,
                    target_kind=sample.target_kind,
                    target_name=sample.target_name,
                    policy=effective_policy,
                    resolution="marked_indeterminate",
                    winning_value=indet_val,
                    competing_rule_ids=competing_rules,
                    competing_event_ids=competing_events,
                    competing_priorities=competing_priorities,
                    competing_values=competing_values,
                    rationale="No fixed severity lattice for slot kind; conflict marked indeterminate.",
                )
                conflicts.append(conflict)
                winners.append(sample.model_copy(update={"new_value": indet_val}))
                continue

            conflict = EffectConflictRecord(
                occurred_at_ms=sample.occurred_at_ms,
                component_uid=sample.component_uid,
                target_kind=sample.target_kind,
                target_name=sample.target_name,
                policy=effective_policy,
                resolution="error",
                competing_rule_ids=competing_rules,
                competing_event_ids=competing_events,
                competing_priorities=competing_priorities,
                competing_values=competing_values,
                rationale="No fixed severity lattice defined for this slot kind; conflict rejected.",
            )
            raise SemanticConflictError(conflict)

    return winners, conflicts
