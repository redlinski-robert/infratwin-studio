"""Three-valued logic (Kleene 3VL), unknown_data_policy, and 4-status rule evaluation (INFRA-97 / SIM-SEM-14)."""
from __future__ import annotations

from enum import Enum
from functools import lru_cache
from typing import Any, Collection

from pydantic import ConfigDict, Field

from app.domain.semantics.domain_model import SemanticStrictModel


class TriState(str, Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class RuleEvaluationStatus(str, Enum):
    """Four explicit rule evaluation outcomes separating applicability, reachability, blocking, and indeterminacy."""

    REACHABLE = "REACHABLE"
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class UnknownDataPolicy(str, Enum):
    """Explicit policy controlling how UNKNOWN inputs affect reachability evaluation."""

    CONSERVATIVE_INDETERMINATE = "conservative_indeterminate"
    PESSIMISTIC_ASSUME_EXPOSED = "pessimistic_assume_exposed"
    OPTIMISTIC_ASSUME_SAFE = "optimistic_assume_safe"


def tri_from_optional(value: bool | None) -> TriState:
    if value is None:
        return TriState.UNKNOWN
    return TriState.TRUE if value else TriState.FALSE


def tri_not(value: TriState) -> TriState:
    if value == TriState.TRUE:
        return TriState.FALSE
    if value == TriState.FALSE:
        return TriState.TRUE
    return TriState.UNKNOWN


def tri_and(*values: TriState) -> TriState:
    if not values:
        return TriState.TRUE
    if any(v == TriState.FALSE for v in values):
        return TriState.FALSE
    if all(v == TriState.TRUE for v in values):
        return TriState.TRUE
    return TriState.UNKNOWN


def tri_or(*values: TriState) -> TriState:
    if not values:
        return TriState.FALSE
    if any(v == TriState.TRUE for v in values):
        return TriState.TRUE
    if all(v == TriState.FALSE for v in values):
        return TriState.FALSE
    return TriState.UNKNOWN


def tri_equals(actual: Any, expected: Any) -> TriState:
    if actual is None:
        return TriState.UNKNOWN
    return TriState.TRUE if actual == expected else TriState.FALSE


def tri_in(actual: Any, allowed: Collection[Any]) -> TriState:
    if actual is None:
        return TriState.UNKNOWN
    return TriState.TRUE if actual in allowed else TriState.FALSE


class RuleEvaluationOutcome(SemanticStrictModel):
    """Result of evaluating rule applicability and transition preconditions (without executing an event)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    status: RuleEvaluationStatus
    applicable: bool
    precondition_truth: TriState
    blocking_control_truth: TriState
    policy: UnknownDataPolicy
    can_execute_event: bool
    assumption_applied: bool = False
    missing_inputs: tuple[str, ...] = ()
    rationale: str = Field(default="", max_length=1000)


class EventExecutionDecision(SemanticStrictModel):
    """Explicit execution decision decoupled from rule reachability evaluation."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    should_execute: bool
    evaluation_status: RuleEvaluationStatus
    reason: str = Field(default="", max_length=1000)
    assumption_applied: bool = False
    missing_inputs: tuple[str, ...] = ()


@lru_cache(maxsize=128)
def _cached_rule_transition_empty_missing(
    applicable: bool,
    precondition: TriState,
    blocked_by_control: TriState,
    policy: UnknownDataPolicy,
) -> RuleEvaluationOutcome:
    return _build_rule_transition(
        applicable=applicable,
        precondition=precondition,
        blocked_by_control=blocked_by_control,
        policy=policy,
        missing_tuple=(),
    )


def _build_rule_transition(
    *,
    applicable: bool,
    precondition: TriState,
    blocked_by_control: TriState,
    policy: UnknownDataPolicy,
    missing_tuple: tuple[str, ...],
) -> RuleEvaluationOutcome:
    if not applicable:
        return RuleEvaluationOutcome(
            status=RuleEvaluationStatus.NOT_APPLICABLE,
            applicable=False,
            precondition_truth=precondition,
            blocking_control_truth=blocked_by_control,
            policy=policy,
            can_execute_event=False,
            assumption_applied=False,
            missing_inputs=missing_tuple,
            rationale="Target does not match rule applicability selector.",
        )

    if blocked_by_control == TriState.TRUE:
        return RuleEvaluationOutcome(
            status=RuleEvaluationStatus.BLOCKED,
            applicable=True,
            precondition_truth=precondition,
            blocking_control_truth=blocked_by_control,
            policy=policy,
            can_execute_event=False,
            assumption_applied=False,
            missing_inputs=missing_tuple,
            rationale="Transition is explicitly blocked by an active control.",
        )

    if precondition == TriState.FALSE:
        return RuleEvaluationOutcome(
            status=RuleEvaluationStatus.BLOCKED,
            applicable=True,
            precondition_truth=precondition,
            blocking_control_truth=blocked_by_control,
            policy=policy,
            can_execute_event=False,
            assumption_applied=False,
            missing_inputs=missing_tuple,
            rationale="Transition preconditions evaluate to false.",
        )

    if precondition == TriState.TRUE and blocked_by_control == TriState.FALSE:
        return RuleEvaluationOutcome(
            status=RuleEvaluationStatus.REACHABLE,
            applicable=True,
            precondition_truth=precondition,
            blocking_control_truth=blocked_by_control,
            policy=policy,
            can_execute_event=True,
            assumption_applied=False,
            missing_inputs=missing_tuple,
            rationale="Transition preconditions satisfied and no active blocking control applies.",
        )

    # At least one relevant truth value is UNKNOWN
    if policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED:
        return RuleEvaluationOutcome(
            status=RuleEvaluationStatus.REACHABLE,
            applicable=True,
            precondition_truth=precondition,
            blocking_control_truth=blocked_by_control,
            policy=policy,
            can_execute_event=True,
            assumption_applied=True,
            missing_inputs=missing_tuple,
            rationale="Unknown inputs treated as reachable under explicit pessimistic policy.",
        )
    if policy == UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE:
        return RuleEvaluationOutcome(
            status=RuleEvaluationStatus.BLOCKED,
            applicable=True,
            precondition_truth=precondition,
            blocking_control_truth=blocked_by_control,
            policy=policy,
            can_execute_event=False,
            assumption_applied=True,
            missing_inputs=missing_tuple,
            rationale="Unknown inputs treated as blocked under explicit optimistic policy.",
        )

    return RuleEvaluationOutcome(
        status=RuleEvaluationStatus.INDETERMINATE,
        applicable=True,
        precondition_truth=precondition,
        blocking_control_truth=blocked_by_control,
        policy=policy,
        can_execute_event=False,
        assumption_applied=False,
        missing_inputs=missing_tuple,
        rationale="Required inputs are unknown; transition outcome is indeterminate.",
    )


def evaluate_rule_transition(
    *,
    applicable: bool,
    precondition: TriState,
    blocked_by_control: TriState = TriState.FALSE,
    policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
    missing_inputs: tuple[str, ...] | list[str] = (),
) -> RuleEvaluationOutcome:
    """Evaluate rule reachability under Kleene 3VL without mutating state or executing events."""
    if not missing_inputs:
        return _cached_rule_transition_empty_missing(
            applicable, precondition, blocked_by_control, policy
        )
    missing_tuple = tuple(dict.fromkeys(str(m) for m in missing_inputs if str(m)))
    if not missing_tuple:
        return _cached_rule_transition_empty_missing(
            applicable, precondition, blocked_by_control, policy
        )
    return _build_rule_transition(
        applicable=applicable,
        precondition=precondition,
        blocked_by_control=blocked_by_control,
        policy=policy,
        missing_tuple=missing_tuple,
    )


@lru_cache(maxsize=64)
def _cached_event_decision_empty_missing(
    status: RuleEvaluationStatus,
    can_execute_event: bool,
    assumption_applied: bool,
    event_present: bool,
    simulation_supported: bool,
) -> EventExecutionDecision:
    if not simulation_supported:
        return EventExecutionDecision(
            should_execute=False,
            evaluation_status=status,
            reason="Definition is marked detection-only or unsupported for simulation execution.",
            assumption_applied=assumption_applied,
            missing_inputs=(),
        )
    if not event_present:
        return EventExecutionDecision(
            should_execute=False,
            evaluation_status=status,
            reason="Reachability evaluated without a triggering simulation event; no state transition executed.",
            assumption_applied=assumption_applied,
            missing_inputs=(),
        )
    if not can_execute_event:
        return EventExecutionDecision(
            should_execute=False,
            evaluation_status=status,
            reason=f"Execution prevented because evaluation status is {status.value}.",
            assumption_applied=assumption_applied,
            missing_inputs=(),
        )
    return EventExecutionDecision(
        should_execute=True,
        evaluation_status=status,
        reason="Triggering event present and rule evaluation permits transition execution.",
        assumption_applied=assumption_applied,
        missing_inputs=(),
    )


def decide_event_execution(
    evaluation: RuleEvaluationOutcome,
    *,
    event_present: bool,
    simulation_supported: bool = True,
) -> EventExecutionDecision:
    """Separate transition reachability evaluation from actual simulation event execution."""
    if not evaluation.missing_inputs:
        return _cached_event_decision_empty_missing(
            evaluation.status,
            evaluation.can_execute_event,
            evaluation.assumption_applied,
            event_present,
            simulation_supported,
        )
    if not simulation_supported:
        return EventExecutionDecision(
            should_execute=False,
            evaluation_status=evaluation.status,
            reason="Definition is marked detection-only or unsupported for simulation execution.",
            assumption_applied=evaluation.assumption_applied,
            missing_inputs=evaluation.missing_inputs,
        )
    if not event_present:
        return EventExecutionDecision(
            should_execute=False,
            evaluation_status=evaluation.status,
            reason="Reachability evaluated without a triggering simulation event; no state transition executed.",
            assumption_applied=evaluation.assumption_applied,
            missing_inputs=evaluation.missing_inputs,
        )
    if not evaluation.can_execute_event:
        return EventExecutionDecision(
            should_execute=False,
            evaluation_status=evaluation.status,
            reason=f"Execution prevented because evaluation status is {evaluation.status.value}.",
            assumption_applied=evaluation.assumption_applied,
            missing_inputs=evaluation.missing_inputs,
        )
    return EventExecutionDecision(
        should_execute=True,
        evaluation_status=evaluation.status,
        reason="Triggering event present and rule evaluation permits transition execution.",
        assumption_applied=evaluation.assumption_applied,
        missing_inputs=evaluation.missing_inputs,
    )
