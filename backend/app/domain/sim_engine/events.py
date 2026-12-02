"""Formal SimulationEvent, deterministic priority event queue, logical clock, and engine (INFRA-108 / SIM-ENG-06..10).

Hard invariants:
- Canonical deterministic event ordering keyed strictly on
  (occurred_at_ms, -priority, kind_rank, target_component_uid, rule_id, event_type, source_component_uid, event_id).
  Zero dependency on input list order, dict order, set iteration, wall-clock time, threads, or UI layout.
- Clear mode separation between STATIC (single timestamp t=0) and DISCRETE_TIME (monotonic logical clock).
- Simultaneous effects at the same logical timestamp are batched and resolved formally via ConflictPolicy
  (never silently overwritten by input or rule order).
- Full support for delayed effects, finite-duration reversible effects (automatic revert), bounded
  recurring events, and follow-up secondary events with hard safety caps against infinite loops.
"""
from __future__ import annotations

import copy
import hashlib
import heapq
import json
import time
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import Any, Callable, Iterable, Literal

from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.component_state import StateDimension
from app.domain.semantics.domain_model import SemanticId, SemanticStrictModel
from app.domain.semantics.pre_run_validator import MAX_SAFE_EVENTS
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.units import (
    MAX_FINITE_MAGNITUDE,
    PhysicalDimension,
    convert_value,
    to_finite_decimal,
)
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import (
    AstValidationError,
    EvaluationContext,
    SimEngineError,
    assert_finite_nested,
)
from app.domain.sim_engine.conflicts import (
    ConflictPolicy,
    EffectConflictRecord,
    ProposedSlotWrite,
    resolve_simultaneous_effects,
)
from app.domain.sim_engine.effects import (
    AppliedEffectDelta,
    SimulationWorldState,
    commit_slot_writes,
    deltas_to_revert_writes,
)
from app.domain.sim_engine.rule_ir import (
    PreparedRuleSet,
    evaluate_prepared_rule,
    prepare_rule_set,
)
from app.domain.sim_engine.rules import (
    RuleEvaluationReport,
    TransitionRule,
)

DEFAULT_MAX_EVENTS = 10_000
DEFAULT_MAX_WAVES_PER_TIMESTAMP = 100
DEFAULT_MAX_SIM_TIME_MS = Decimal("86400000")  # 24 hours in ms


class SimulationClockError(SimEngineError):
    """Raised when simulation logical time attempts a non-monotonic or invalid jump."""


class SimulationModeError(SimEngineError):
    """Raised when a temporal construct is disallowed in strict STATIC simulation mode."""


class SimulationLimitError(SimEngineError):
    """Raised when a simulation exceeds max_events, max_waves_per_timestamp, wall-time, or memory safety guards."""

    def __init__(
        self,
        message: str,
        *,
        steps_executed: int = 0,
        events_processed: int = 0,
        final_world: SimulationWorldState | None = None,
        final_sim_time_ms: Decimal = Decimal("0"),
        all_deltas: tuple[AppliedEffectDelta, ...] = (),
        all_conflicts: tuple[EffectConflictRecord, ...] = (),
    ) -> None:
        super().__init__(message)
        self.steps_executed = steps_executed
        self.events_processed = events_processed
        self.final_world = final_world
        self.final_sim_time_ms = final_sim_time_ms
        self.all_deltas = all_deltas
        self.all_conflicts = all_conflicts


class SimulationWaveLimitError(SimulationLimitError):
    """Raised when a simulation exceeds max_waves_per_timestamp (zero-delay loop protection)."""


class SimulationWallTimeError(SimulationLimitError):
    """Raised when a simulation exceeds its configured wall-clock time budget (INFRA-110)."""


class SimulationMemoryLimitError(SimulationLimitError):
    """Raised when a simulation exceeds its configured max_memory_mb memory budget (REV-06)."""


class SimulationCancelledError(SimEngineError):
    """Raised when cooperative cancellation terminates a simulation cleanly (INFRA-110)."""

    def __init__(
        self,
        message: str,
        *,
        steps_executed: int = 0,
        events_processed: int = 0,
        final_world: SimulationWorldState | None = None,
        final_sim_time_ms: Decimal = Decimal("0"),
        all_deltas: tuple[AppliedEffectDelta, ...] = (),
        all_conflicts: tuple[EffectConflictRecord, ...] = (),
    ) -> None:
        super().__init__(message)
        self.steps_executed = steps_executed
        self.events_processed = events_processed
        self.final_world = final_world
        self.final_sim_time_ms = final_sim_time_ms
        self.all_deltas = all_deltas
        self.all_conflicts = all_conflicts


class SimulationMode(str, Enum):
    STATIC = "static"
    DISCRETE_TIME = "discrete_time"


EventInternalKind = Literal["domain", "apply_delayed_effects", "revert_effects"]

_INTERNAL_KIND_RANK: dict[EventInternalKind, int] = {
    "revert_effects": 0,
    "apply_delayed_effects": 1,
    "domain": 2,
}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))


def deterministic_event_id(
    *,
    internal_kind: EventInternalKind,
    event_type: str,
    target_component_uid: str,
    source_component_uid: str | None,
    rule_id: str | None,
    occurred_at_ms: Decimal,
    delay_ms: Decimal,
    duration_ms: Decimal | None,
    occurrence_index: int,
    parent_event_id: str | None,
    payload: dict[str, Any],
) -> str:
    """Compute a deterministic canonical event identifier independent of runtime or RNG state."""
    material = _canonical_json(
        {
            "internal_kind": internal_kind,
            "event_type": event_type,
            "target_component_uid": target_component_uid,
            "source_component_uid": source_component_uid,
            "rule_id": rule_id,
            "occurred_at_ms": str(occurred_at_ms),
            "delay_ms": str(delay_ms),
            "duration_ms": str(duration_ms) if duration_ms is not None else None,
            "occurrence_index": occurrence_index,
            "parent_event_id": parent_event_id,
            "payload": payload,
        }
    )
    return "evt_" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class SimulationEvent(SemanticStrictModel):
    """Formal immutable discrete simulation event (SIM-ENG-06)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    event_id: str = Field(default="", max_length=128)
    event_type: SemanticId
    target_component_uid: str = Field(min_length=1, max_length=80)
    source_component_uid: str | None = Field(default=None, min_length=1, max_length=80)
    rule_id: str | None = Field(default=None, min_length=1, max_length=100)

    occurred_at_ms: Decimal = Decimal("0")
    delay_ms: Decimal = Decimal("0")
    duration_ms: Decimal | None = None
    recurrence_interval_ms: Decimal | None = None
    max_occurrences: int | None = Field(default=None, ge=1, le=MAX_SAFE_EVENTS)
    occurrence_index: int = Field(default=1, ge=1, le=MAX_SAFE_EVENTS)

    parent_event_id: str | None = Field(default=None, max_length=128)
    priority: int = Field(default=100, ge=0, le=10_000)
    reversible: bool = False
    assumptions: tuple[str, ...] = ()
    payload: dict[str, Any] = Field(default_factory=dict)

    internal_kind: EventInternalKind = "domain"
    deferred_writes: tuple[ProposedSlotWrite, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def coerce_time_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            for field_name in ("occurred_at_ms", "delay_ms", "duration_ms", "recurrence_interval_ms"):
                if data.get(field_name) is not None:
                    data[field_name] = to_finite_decimal(data[field_name])
        return data

    @model_validator(mode="after")
    def validate_and_canonicalize(self) -> "SimulationEvent":
        if self.occurred_at_ms < 0:
            raise AstValidationError(f"occurred_at_ms cannot be negative: {self.occurred_at_ms}.")
        if self.delay_ms < 0:
            raise AstValidationError(f"delay_ms cannot be negative: {self.delay_ms}.")
        if self.duration_ms is not None and self.duration_ms <= 0:
            raise AstValidationError(f"duration_ms must be strictly positive: {self.duration_ms}.")
        if self.recurrence_interval_ms is not None and self.recurrence_interval_ms <= 0:
            raise AstValidationError(
                f"recurrence_interval_ms must be strictly positive: {self.recurrence_interval_ms}."
            )
        if self.reversible and self.internal_kind == "domain" and self.duration_ms is None:
            raise AstValidationError(
                "Domain SimulationEvent with reversible=True requires a positive duration_ms."
            )

        if self.payload:
            assert_finite_nested(self.payload, field_name="event.payload")
            canonical_payload = {
                k: copy.deepcopy(self.payload[k]) for k in sorted(self.payload.keys())
            }
        else:
            canonical_payload = {}
        object.__setattr__(self, "payload", canonical_payload)
        object.__setattr__(self, "assumptions", tuple(dict.fromkeys(self.assumptions)))

        if not self.event_id:
            computed_id = deterministic_event_id(
                internal_kind=self.internal_kind,
                event_type=self.event_type,
                target_component_uid=self.target_component_uid,
                source_component_uid=self.source_component_uid,
                rule_id=self.rule_id,
                occurred_at_ms=self.occurred_at_ms,
                delay_ms=self.delay_ms,
                duration_ms=self.duration_ms,
                occurrence_index=self.occurrence_index,
                parent_event_id=self.parent_event_id,
                payload=canonical_payload,
            )
            object.__setattr__(self, "event_id", computed_id)
        return self

    @classmethod
    def from_time_quantities(
        cls,
        *,
        event_type: str,
        target_component_uid: str,
        occurred_at: QuantityValue | None = None,
        delay: QuantityValue | None = None,
        duration: QuantityValue | None = None,
        recurrence_interval: QuantityValue | None = None,
        **kwargs: Any,
    ) -> "SimulationEvent":
        """Build a SimulationEvent converting TIME QuantityValues deterministically to ms."""

        def _to_ms(q: QuantityValue | None, name: str) -> Decimal | None:
            if q is None:
                return None
            if q.dimension != PhysicalDimension.TIME or q.value is None:
                raise AstValidationError(f"{name} must be a known TIME QuantityValue.")
            return convert_value(q.value, q.unit, "ms", convention=q.convention)

        return cls(
            event_type=event_type,
            target_component_uid=target_component_uid,
            occurred_at_ms=_to_ms(occurred_at, "occurred_at") or Decimal("0"),
            delay_ms=_to_ms(delay, "delay") or Decimal("0"),
            duration_ms=_to_ms(duration, "duration"),
            recurrence_interval_ms=_to_ms(recurrence_interval, "recurrence_interval"),
            **kwargs,
        )


def event_sort_key(
    event: SimulationEvent,
) -> tuple[Decimal, int, int, str, str, str, str, str]:
    """Canonical deterministic ordering key completely independent of insertion order (SIM-ENG-09)."""
    return (
        event.occurred_at_ms,
        -event.priority,
        _INTERNAL_KIND_RANK[event.internal_kind],
        event.target_component_uid,
        event.rule_id or "",
        event.event_type,
        event.source_component_uid or "",
        event.event_id,
    )


@dataclass(slots=True)
class _QueueEntry:
    sort_key: tuple[Decimal, int, int, str, str, str, str, str]
    event: SimulationEvent

    def __lt__(self, other: "_QueueEntry") -> bool:
        return self.sort_key < other.sort_key

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _QueueEntry):
            return NotImplemented
        return self.sort_key == other.sort_key


class DeterministicEventQueue:
    """Priority event queue strictly ordered by canonical event_sort_key without insertion ties."""

    def __init__(self, initial_events: Iterable[SimulationEvent] = ()) -> None:
        self._heap: list[_QueueEntry] = []
        for evt in initial_events:
            self.push(evt)

    def push(self, event: SimulationEvent) -> None:
        heapq.heappush(self._heap, _QueueEntry(sort_key=event_sort_key(event), event=event))

    def peek(self) -> SimulationEvent | None:
        return self._heap[0].event if self._heap else None

    def pop(self) -> SimulationEvent:
        return heapq.heappop(self._heap).event

    def __len__(self) -> int:
        return len(self._heap)

    def is_empty(self) -> bool:
        return not self._heap

    def pop_next_phase(
        self,
    ) -> tuple[Decimal, Literal["revert", "wave"], list[SimulationEvent]]:
        """Pop the next simultaneous batch at the earliest logical timestamp.

        If revert_effects events exist at t_min, pop them first as phase='revert' so expired
        finite-duration states restore cleanly before domain triggers or delayed effects at t_min.
        Otherwise pop all apply_delayed_effects and domain events at t_min together as one
        simultaneous wave for formal conflict resolution.
        """
        if not self._heap:
            raise IndexError("Cannot pop from empty DeterministicEventQueue.")

        t_min = self._heap[0].event.occurred_at_ms
        all_at_t: list[SimulationEvent] = []
        while self._heap and self._heap[0].event.occurred_at_ms == t_min:
            all_at_t.append(heapq.heappop(self._heap).event)

        reverts = [e for e in all_at_t if e.internal_kind == "revert_effects"]
        others = [e for e in all_at_t if e.internal_kind != "revert_effects"]

        if reverts:
            for e in others:
                self.push(e)
            reverts.sort(key=event_sort_key)
            return t_min, "revert", reverts

        others.sort(key=event_sort_key)
        return t_min, "wave", others


class SimulationClock:
    """Monotonic logical simulation clock decoupled from wall-clock time (SIM-ENG-08)."""

    def __init__(self, start_ms: Decimal = Decimal("0")) -> None:
        dec_start = to_finite_decimal(start_ms)
        if dec_start < 0:
            raise SimulationClockError(f"Initial simulation time cannot be negative: {dec_start}.")
        self._current_ms: Decimal = dec_start
        self._ticks_advanced: int = 0

    @property
    def current_time_ms(self) -> Decimal:
        return self._current_ms

    @property
    def ticks_advanced(self) -> int:
        return self._ticks_advanced

    def advance_to(self, target_ms: Decimal) -> Decimal:
        dec_target = to_finite_decimal(target_ms)
        if dec_target < self._current_ms:
            raise SimulationClockError(
                f"Non-monotonic clock jump attempted: {self._current_ms} ms -> {dec_target} ms."
            )
        if dec_target > self._current_ms:
            self._current_ms = dec_target
            self._ticks_advanced += 1
        return self._current_ms


class SimulationStepTrace(SemanticStrictModel):
    """Immutable deterministic trace entry for one simultaneous simulation wave."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    step_index: int
    sim_time_ms: Decimal
    phase: Literal["revert", "wave"]
    wave_index: int
    events: tuple[SimulationEvent, ...] = ()
    rule_reports: tuple[RuleEvaluationReport, ...] = ()
    conflicts: tuple[EffectConflictRecord, ...] = ()
    applied_deltas: tuple[AppliedEffectDelta, ...] = ()
    scheduled_followup_event_ids: tuple[str, ...] = ()


class SimulationRunResult(SemanticStrictModel):
    """Complete deterministic output of a SimulationEngine run."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    mode: SimulationMode
    initial_world: SimulationWorldState
    final_world: SimulationWorldState
    final_sim_time_ms: Decimal
    processed_event_count: int
    trace: tuple[SimulationStepTrace, ...] = ()
    all_deltas: tuple[AppliedEffectDelta, ...] = ()
    all_conflicts: tuple[EffectConflictRecord, ...] = ()
    deferred_future_events: tuple[SimulationEvent, ...] = ()

    def canonical_digest(self) -> str:
        """SHA-256 digest of final world state, deltas, conflicts, and trace event order."""
        payload = {
            "mode": self.mode.value,
            "final_sim_time_ms": str(self.final_sim_time_ms),
            "processed_event_count": self.processed_event_count,
            "final_world": self.final_world.model_dump(mode="json"),
            "trace_events": [
                {
                    "step": step.step_index,
                    "t": str(step.sim_time_ms),
                    "phase": step.phase,
                    "wave": step.wave_index,
                    "event_ids": [e.event_id for e in step.events],
                    "deltas": [
                        (d.component_uid, d.target_kind, d.target_name, str(d.after_value))
                        for d in step.applied_deltas
                    ],
                    "conflicts": [
                        (c.component_uid, c.target_kind, c.target_name, c.resolution, str(c.winning_value))
                        for c in step.conflicts
                    ],
                }
                for step in self.trace
            ],
            "deferred_future_event_ids": [e.event_id for e in self.deferred_future_events],
        }
        return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


class SimulationEngine:
    """Deterministic event-driven simulation core integrating TransitionRules, 3VL, clock, and conflicts."""

    def __init__(
        self,
        *,
        conflict_policy: ConflictPolicy = ConflictPolicy.PRIORITY_WINS,
        conflict_tie_breaker: Literal[
            ConflictPolicy.ERROR_ON_CONFLICT,
            ConflictPolicy.MARK_INDETERMINATE,
            ConflictPolicy.MOST_SEVERE_WINS,
        ] = ConflictPolicy.ERROR_ON_CONFLICT,
        per_dimension_conflict_policy: dict[StateDimension, ConflictPolicy] | None = None,
        unknown_data_policy_override: UnknownDataPolicy | None = None,
        max_events: int = DEFAULT_MAX_EVENTS,
        max_waves_per_timestamp: int = DEFAULT_MAX_WAVES_PER_TIMESTAMP,
        max_sim_time_ms: Decimal | int | str = DEFAULT_MAX_SIM_TIME_MS,
        reject_temporal_in_static: bool = False,
    ) -> None:
        if max_events <= 0 or max_events > MAX_SAFE_EVENTS:
            raise AstValidationError(f"max_events must be within 1..{MAX_SAFE_EVENTS}.")
        if max_waves_per_timestamp <= 0 or max_waves_per_timestamp > 10_000:
            raise AstValidationError("max_waves_per_timestamp must be within 1..10000.")
        dec_max_t = to_finite_decimal(max_sim_time_ms)
        if dec_max_t < 0 or dec_max_t > MAX_FINITE_MAGNITUDE:
            raise AstValidationError(f"max_sim_time_ms out of bounds: {dec_max_t}.")

        self.conflict_policy = conflict_policy
        self.conflict_tie_breaker = conflict_tie_breaker
        self.per_dimension_conflict_policy = dict(per_dimension_conflict_policy or {})
        self.unknown_data_policy_override = unknown_data_policy_override
        self.max_events = max_events
        self.max_waves_per_timestamp = max_waves_per_timestamp
        self.max_sim_time_ms = dec_max_t
        self.reject_temporal_in_static = reject_temporal_in_static

    def run(
        self,
        world: SimulationWorldState,
        rules: Iterable[TransitionRule] | PreparedRuleSet,
        initial_events: Iterable[SimulationEvent],
        *,
        mode: SimulationMode = SimulationMode.DISCRETE_TIME,
        cancel_check: Callable[[], bool] | None = None,
        deadline_monotonic: float | None = None,
        memory_check: Callable[[int], bool] | None = None,
    ) -> SimulationRunResult:
        """Execute a deterministic simulation without mutating input world, rules, or events."""
        # Compile (or reuse cached) PreparedRuleSet preserving canonical sort_key order (INFRA-384).
        prepared_rules = rules if isinstance(rules, PreparedRuleSet) else prepare_rule_set(rules)

        clock = SimulationClock(Decimal("0"))
        queue = DeterministicEventQueue()
        deferred_future: list[SimulationEvent] = []

        def _enqueue_or_defer(evt: SimulationEvent) -> bool:
            if mode == SimulationMode.STATIC:
                if (
                    evt.occurred_at_ms > 0
                    or evt.internal_kind in ("apply_delayed_effects", "revert_effects")
                ):
                    if self.reject_temporal_in_static:
                        raise SimulationModeError(
                            f"Temporal event '{evt.event_type}' at t={evt.occurred_at_ms}ms "
                            f"is disallowed in strict STATIC mode."
                        )
                    deferred_future.append(evt)
                    return False
                if self.reject_temporal_in_static and (
                    evt.recurrence_interval_ms is not None or evt.duration_ms is not None
                ):
                    raise SimulationModeError(
                        f"Event '{evt.event_type}' declares duration/recurrence in strict STATIC mode."
                    )
                queue.push(evt)
                return True

            if evt.occurred_at_ms > self.max_sim_time_ms:
                deferred_future.append(evt)
                return False
            queue.push(evt)
            return True

        for evt in sorted(initial_events, key=event_sort_key):
            _enqueue_or_defer(evt)

        current_world = world
        trace: list[SimulationStepTrace] = []
        all_deltas: list[AppliedEffectDelta] = []
        all_conflicts: list[EffectConflictRecord] = []

        processed_events = 0
        last_wave_time: Decimal | None = None
        wave_counter_at_t = 0
        step_index = 0

        while not queue.is_empty():
            if cancel_check is not None and cancel_check():
                raise SimulationCancelledError(
                    "Simulation cancelled cooperatively by CancellationToken.",
                    steps_executed=len(trace),
                    events_processed=processed_events,
                    final_world=current_world,
                    final_sim_time_ms=clock.current_time_ms,
                    all_deltas=tuple(all_deltas),
                    all_conflicts=tuple(all_conflicts),
                )
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                raise SimulationWallTimeError(
                    "Exceeded max_wall_time_ms wall-clock budget.",
                    steps_executed=len(trace),
                    events_processed=processed_events,
                    final_world=current_world,
                    final_sim_time_ms=clock.current_time_ms,
                    all_deltas=tuple(all_deltas),
                    all_conflicts=tuple(all_conflicts),
                )
            if memory_check is not None:
                est_bytes = (
                    len(world.components) * 2048
                    + len(world.relationships) * 512
                    + len(trace) * 1024
                    + len(all_deltas) * 512
                    + len(all_conflicts) * 512
                    + len(queue) * 512
                )
                if memory_check(est_bytes):
                    raise SimulationMemoryLimitError(
                        "Exceeded max_memory_mb memory budget.",
                        steps_executed=len(trace),
                        events_processed=processed_events,
                        final_world=current_world,
                        final_sim_time_ms=clock.current_time_ms,
                        all_deltas=tuple(all_deltas),
                        all_conflicts=tuple(all_conflicts),
                    )

            t_next, phase, batch = queue.pop_next_phase()

            if mode == SimulationMode.STATIC and t_next > 0:
                deferred_future.extend(batch)
                continue

            clock.advance_to(t_next)

            if last_wave_time == t_next:
                wave_counter_at_t += 1
            else:
                last_wave_time = t_next
                wave_counter_at_t = 0

            if wave_counter_at_t >= self.max_waves_per_timestamp:
                raise SimulationWaveLimitError(
                    f"Exceeded max_waves_per_timestamp ({self.max_waves_per_timestamp}) at t={t_next}ms; "
                    "possible zero-delay causal loop.",
                    steps_executed=len(trace),
                    events_processed=processed_events,
                    final_world=current_world,
                    final_sim_time_ms=clock.current_time_ms,
                    all_deltas=tuple(all_deltas),
                    all_conflicts=tuple(all_conflicts),
                )

            if processed_events + len(batch) > self.max_events:
                raise SimulationLimitError(
                    f"Exceeded max_events safety limit ({self.max_events}) at t={t_next}ms.",
                    steps_executed=len(trace),
                    events_processed=processed_events,
                    final_world=current_world,
                    final_sim_time_ms=clock.current_time_ms,
                    all_deltas=tuple(all_deltas),
                    all_conflicts=tuple(all_conflicts),
                )
            processed_events += len(batch)

            # Evaluate all events in this simultaneous phase against the exact same pre-wave snapshot.
            wave_proposals: list[ProposedSlotWrite] = []
            wave_reports: list[RuleEvaluationReport] = []
            scheduled_followups: list[str] = []

            for evt in batch:
                if evt.internal_kind in ("apply_delayed_effects", "revert_effects"):
                    wave_proposals.extend(evt.deferred_writes)
                    continue

                # Domain event: schedule next recurrence if configured.
                if evt.recurrence_interval_ms is not None:
                    next_occ = evt.occurrence_index + 1
                    if evt.max_occurrences is None or next_occ <= evt.max_occurrences:
                        next_evt = SimulationEvent(
                            event_type=evt.event_type,
                            target_component_uid=evt.target_component_uid,
                            source_component_uid=evt.source_component_uid,
                            rule_id=evt.rule_id,
                            occurred_at_ms=t_next + evt.recurrence_interval_ms,
                            delay_ms=evt.recurrence_interval_ms,
                            duration_ms=evt.duration_ms,
                            recurrence_interval_ms=evt.recurrence_interval_ms,
                            max_occurrences=evt.max_occurrences,
                            occurrence_index=next_occ,
                            parent_event_id=evt.event_id,
                            priority=evt.priority,
                            reversible=evt.reversible,
                            assumptions=evt.assumptions,
                            payload=evt.payload,
                        )
                        if _enqueue_or_defer(next_evt):
                            scheduled_followups.append(next_evt.event_id)

                if evt.target_component_uid not in current_world.components:
                    continue

                candidate_rules = prepared_rules.rules_for_event_type(evt.event_type)
                if not candidate_rules:
                    continue

                comp_snap = current_world.components[evt.target_component_uid]
                shared_evt_ctx: EvaluationContext | None = None
                shared_ctx_has_rels = False
                for compiled_rule in candidate_rules:
                    rule = compiled_rule.rule
                    rule_applicable = rule.enabled and compiled_rule.matches_component(
                        component_uid=comp_snap.component_uid,
                        type_key=comp_snap.type_key,
                        category=comp_snap.category,
                        tags=comp_snap.tags,
                    )
                    if rule_applicable:
                        needs_rels = compiled_rule.dependencies.reads_relationships
                        if shared_evt_ctx is None or (needs_rels and not shared_ctx_has_rels):
                            if needs_rels:
                                shared_evt_ctx = current_world.build_eval_context(
                                    evt.target_component_uid,
                                    event_id=evt.event_id,
                                    event_type=evt.event_type,
                                    event_occurred_at_ms=t_next,
                                    event_priority=evt.priority,
                                    event_source_uid=evt.source_component_uid,
                                    event_target_uid=evt.target_component_uid,
                                    event_payload=evt.payload,
                                )
                                shared_ctx_has_rels = True
                            else:
                                shared_evt_ctx = EvaluationContext.model_construct(
                                    component_state=comp_snap.state,
                                    component_category=comp_snap.category,
                                    component_tags=comp_snap.tags,
                                    component_properties=comp_snap.properties,
                                    component_quantities=comp_snap.quantities,
                                    controls=comp_snap.controls,
                                    actor_role=current_world.actor.role,
                                    actor_capabilities=current_world.actor.capabilities,
                                    actor_properties=current_world.actor.properties,
                                    event_id=evt.event_id,
                                    event_type=evt.event_type,
                                    event_occurred_at_ms=t_next,
                                    event_priority=evt.priority,
                                    event_source_uid=evt.source_component_uid,
                                    event_target_uid=evt.target_component_uid,
                                    event_payload=copy.deepcopy(evt.payload) if evt.payload else {},
                                    active_relationship=None,
                                    outgoing_relationships=(),
                                    incoming_relationships=(),
                                    component_type_by_uid=current_world.get_index().component_type_by_uid,
                                    context=current_world.context,
                                )
                    report = evaluate_prepared_rule(
                        compiled_rule,
                        current_world,
                        evt.target_component_uid,
                        event_id=evt.event_id,
                        event_type=evt.event_type,
                        event_occurred_at_ms=t_next,
                        event_priority=evt.priority,
                        event_source_uid=evt.source_component_uid,
                        event_target_uid=evt.target_component_uid,
                        event_payload=evt.payload,
                        event_duration_ms=evt.duration_ms,
                        event_reversible=evt.reversible,
                        policy_override=self.unknown_data_policy_override,
                        prepared_ctx=shared_evt_ctx if rule_applicable else None,
                    )
                    wave_reports.append(report)

                    if report.proposed_writes:
                        if report.effect_delay_ms > 0:
                            delayed_evt = SimulationEvent(
                                event_type="effect.delayed_apply",
                                target_component_uid=evt.target_component_uid,
                                source_component_uid=evt.source_component_uid,
                                rule_id=rule.rule_id,
                                occurred_at_ms=t_next + report.effect_delay_ms,
                                delay_ms=report.effect_delay_ms,
                                duration_ms=report.effect_duration_ms,
                                parent_event_id=evt.event_id,
                                priority=rule.priority,
                                reversible=report.reversible,
                                internal_kind="apply_delayed_effects",
                                deferred_writes=report.proposed_writes,
                                payload={"source_event_type": evt.event_type},
                            )
                            if _enqueue_or_defer(delayed_evt):
                                scheduled_followups.append(delayed_evt.event_id)
                        else:
                            wave_proposals.extend(report.proposed_writes)

                    for emission in report.emitted_events:
                        sec_evt = SimulationEvent(
                            event_type=emission.event_type,
                            target_component_uid=emission.target_component_uid,
                            source_component_uid=emission.source_component_uid,
                            rule_id=emission.rule_id,
                            occurred_at_ms=t_next + emission.delay_ms,
                            delay_ms=emission.delay_ms,
                            duration_ms=emission.duration_ms,
                            parent_event_id=evt.event_id,
                            priority=emission.priority,
                            reversible=emission.reversible,
                            payload=emission.payload,
                        )
                        if _enqueue_or_defer(sec_evt):
                            scheduled_followups.append(sec_evt.event_id)

            # Resolve simultaneous conflicts deterministically before committing state writes.
            winners, wave_conflicts = resolve_simultaneous_effects(
                wave_proposals,
                default_policy=self.conflict_policy,
                tie_breaker_policy=self.conflict_tie_breaker,
                per_dimension_policy=self.per_dimension_conflict_policy,
            )

            next_world, wave_deltas = commit_slot_writes(current_world, winners)
            current_world = next_world

            # Schedule atomic revert events for committed reversible deltas with positive duration.
            revert_groups: dict[tuple[str, str | None, Decimal], list[AppliedEffectDelta]] = defaultdict(list)
            for delta in wave_deltas:
                if delta.reversible and delta.was_changed and delta.duration_ms is not None:
                    revert_groups[(delta.event_id, delta.rule_id, delta.duration_ms)].append(delta)

            for (src_evt_id, src_rule_id, dur_ms) in sorted(
                revert_groups.keys(), key=lambda k: (k[2], k[0], k[1] or "")
            ):
                grp_deltas = revert_groups[(src_evt_id, src_rule_id, dur_ms)]
                revert_at = t_next + dur_ms
                primary_target = min(d.component_uid for d in grp_deltas)
                prelim_id = deterministic_event_id(
                    internal_kind="revert_effects",
                    event_type="effect.revert",
                    target_component_uid=primary_target,
                    source_component_uid=None,
                    rule_id=src_rule_id,
                    occurred_at_ms=revert_at,
                    delay_ms=dur_ms,
                    duration_ms=None,
                    occurrence_index=1,
                    parent_event_id=src_evt_id,
                    payload={"reverted_deltas": [d.delta_id for d in grp_deltas]},
                )
                revert_writes = deltas_to_revert_writes(
                    grp_deltas,
                    revert_event_id=prelim_id,
                    revert_at_ms=revert_at,
                )
                if revert_writes:
                    revert_evt = SimulationEvent(
                        event_id=prelim_id,
                        event_type="effect.revert",
                        target_component_uid=primary_target,
                        rule_id=src_rule_id,
                        occurred_at_ms=revert_at,
                        delay_ms=dur_ms,
                        parent_event_id=src_evt_id,
                        priority=100,
                        reversible=False,
                        internal_kind="revert_effects",
                        deferred_writes=tuple(revert_writes),
                        payload={"reverted_deltas": [d.delta_id for d in grp_deltas]},
                    )
                    if _enqueue_or_defer(revert_evt):
                        scheduled_followups.append(revert_evt.event_id)

            all_deltas.extend(wave_deltas)
            all_conflicts.extend(wave_conflicts)
            trace.append(
                SimulationStepTrace(
                    step_index=step_index,
                    sim_time_ms=t_next,
                    phase=phase,
                    wave_index=wave_counter_at_t,
                    events=tuple(batch),
                    rule_reports=tuple(wave_reports),
                    conflicts=tuple(wave_conflicts),
                    applied_deltas=wave_deltas,
                    scheduled_followup_event_ids=tuple(sorted(scheduled_followups)),
                )
            )
            step_index += 1

        deferred_sorted = tuple(sorted(deferred_future, key=event_sort_key))
        return SimulationRunResult(
            mode=mode,
            initial_world=world,
            final_world=current_world,
            final_sim_time_ms=clock.current_time_ms,
            processed_event_count=processed_events,
            trace=tuple(trace),
            all_deltas=tuple(all_deltas),
            all_conflicts=tuple(all_conflicts),
            deferred_future_events=deferred_sorted,
        )


__all__ = [
    "DEFAULT_MAX_EVENTS",
    "DEFAULT_MAX_SIM_TIME_MS",
    "DEFAULT_MAX_WAVES_PER_TIMESTAMP",
    "DeterministicEventQueue",
    "EventInternalKind",
    "SimulationCancelledError",
    "SimulationClock",
    "SimulationClockError",
    "SimulationEngine",
    "SimulationEvent",
    "SimulationLimitError",
    "SimulationMemoryLimitError",
    "SimulationMode",
    "SimulationModeError",
    "SimulationRunResult",
    "SimulationStepTrace",
    "SimulationWallTimeError",
    "SimulationWaveLimitError",
    "deterministic_event_id",
    "event_sort_key",
]
