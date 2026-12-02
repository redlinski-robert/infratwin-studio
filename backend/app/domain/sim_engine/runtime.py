"""Isolated, versioned, cancellable in-memory SimulationRuntime (INFRA-110 / INFRA-378).

Hard architectural invariants:
- ZERO database queries or network I/O inside `SimulationRuntime.execute()`.
- ZERO mutation of baseline domain `Model`, `SimulationWorldState`, or `PreparedExecutionPlan`.
- Thread-safe concurrent execution: multiple threads may execute simultaneously against the
  same immutable `SimulationWorldState` and `PreparedRuleSet` with bit-identical digests and
  zero cross-run state leakage.
- Hard resource limits (`max_wall_time_ms`, `max_events`, `max_steps`, `max_graph_nodes`,
  `max_ast_nodes`, `max_waves_per_timestamp`) and cooperative cancellation (`CancellationToken`)
  ALWAYS emit explicit `PARTIAL_LIMIT_EXCEEDED` / `CANCELLED` envelopes and NEVER claim `COMPLETE`.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import tracemalloc
from decimal import Decimal, ROUND_HALF_EVEN
from typing import Any
from uuid import uuid4

from app.domain.schemas import Model
from app.domain.semantics.component_contracts import (
    build_initial_component_state,
    resolve_component_contract,
)
from app.domain.semantics.component_state import ComponentState
from app.domain.sim_engine.compute_contracts import (
    COMPUTE_CONTRACT_VERSION,
    COMPUTE_ENGINE_VERSION,
    EXECUTION_IMPLEMENTATION_ID,
    CompletenessStatus,
    ComputationMethod,
    ComputeExecutionRequest,
    ComputeExecutionResult,
    DataPresenceState,
    ExecutionStatus,
    ExecutionVersionManifest,
    PreparedExecutionPlan,
    TypedMetricEnvelope,
    prepare_execution_plan,
)
from app.domain.sim_engine.effects import (
    ActorContext,
    ComponentSnapshot,
    RelationshipSnapshot,
    SimulationWorldState,
)
from app.domain.sim_engine.events import (
    SimulationCancelledError,
    SimulationEngine,
    SimulationLimitError,
    SimulationWallTimeError,
)
from app.domain.sim_engine.propagation import (
    PropagationEngine,
    TerminationStatus,
)
from app.domain.sim_engine.rules import TransitionRule

_HUNDRED = Decimal("100")
_PCT_QUANT = Decimal("0.01")


class CancellationToken:
    """Thread-safe cooperative cancellation signal passed into SimulationRuntime.execute()."""

    __slots__ = ("_event", "_lock", "_reason")

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None

    def cancel(self, reason: str = "cancelled_by_caller") -> None:
        with self._lock:
            if self._reason is None:
                self._reason = reason
            self._event.set()

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        with self._lock:
            return self._reason

    def reset(self) -> None:
        with self._lock:
            self._reason = None
            self._event.clear()


def _resolve_node_uid(node_id: str, component_uid: str | None) -> str:
    if len(node_id) <= 36:
        return node_id
    if component_uid and len(component_uid) <= 36:
        return component_uid
    return hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:36]


def world_from_domain_model(
    model: Model,
    types: dict[tuple[str, int], Any] | None = None,
    *,
    actor: ActorContext | None = None,
    context: dict[str, Any] | None = None,
) -> SimulationWorldState:
    """Materialize a canonical 9-dim immutable SimulationWorldState from a persistent Model without mutating it."""
    type_lookup = types or {}
    uid_by_node_id: dict[str, str] = {}
    snapshots: list[ComponentSnapshot] = []

    for node in sorted(model.components, key=lambda c: c.id):
        resolved_uid = _resolve_node_uid(node.id, node.component_uid)
        uid_by_node_id[node.id] = resolved_uid

        ctype = type_lookup.get((node.type_key, node.type_version))
        category = str(getattr(ctype, "category", None) or "Application")
        resource_role = str(getattr(ctype, "resource_role", None) or "consumer")
        if resource_role not in ("provider", "consumer", "logical"):
            resource_role = "consumer"
        presentation_scope = str(getattr(ctype, "presentation_scope", None) or "main_graph")
        schema = getattr(ctype, "schema", None)

        contract = resolve_component_contract(
            node.type_key,
            category,
            resource_role=resource_role,  # type: ignore[arg-type]
            presentation_scope=presentation_scope,
            schema=schema if isinstance(schema, dict) else None,
        )
        state = build_initial_component_state(resolved_uid, contract)
        props = dict(node.properties) if isinstance(node.properties, dict) else {}
        if node.name and "name" not in props:
            props["name"] = node.name
        snapshots.append(
            ComponentSnapshot(
                state=state,
                category=category,
                properties=props,
            )
        )

    rel_snapshots: list[RelationshipSnapshot] = []
    for edge in sorted(model.relationships, key=lambda r: r.id):
        src_uid = uid_by_node_id.get(edge.source)
        tgt_uid = uid_by_node_id.get(edge.target)
        if src_uid is None or tgt_uid is None:
            continue
        rel_props = dict(edge.properties) if isinstance(edge.properties, dict) else {}
        rel_snapshots.append(
            RelationshipSnapshot(
                relationship_id=edge.id,
                source_uid=src_uid,
                target_uid=tgt_uid,
                type_key=edge.type_key,
                properties=rel_props,
            )
        )

    return SimulationWorldState.from_components(
        snapshots,
        relationships=rel_snapshots,
        actor=actor or ActorContext(),
        context=dict(context or {}),
    )


def _count_ast_nodes(expr: Any) -> int:
    if expr is None:
        return 0
    total = 1
    for list_attr in ("children", "values"):
        seq = getattr(expr, list_attr, None)
        if seq is not None:
            for item in seq:
                total += _count_ast_nodes(item)
    for attr in ("child", "left", "right", "target", "value", "min_value", "max_value"):
        child = getattr(expr, attr, None)
        if child is not None and (hasattr(child, "kind") or hasattr(child, "op")):
            total += _count_ast_nodes(child)
    return total


def _count_rules_ast_nodes(rules: tuple[TransitionRule, ...]) -> int:
    total = 0
    for rule in rules:
        total += _count_ast_nodes(rule.preconditions)
        total += _count_ast_nodes(rule.blocking_conditions)
        total += _count_ast_nodes(rule.termination_conditions)
        for rc in rule.relationship_conditions:
            total += _count_ast_nodes(rc)
        for eff in rule.direct_effects:
            val_expr = getattr(eff, "expression", None) or getattr(eff, "operand", None)
            if val_expr is not None:
                total += _count_ast_nodes(val_expr)
        for ce in rule.conditional_effects:
            total += _count_ast_nodes(ce.condition)
            for eff in ce.effects:
                val_expr = getattr(eff, "expression", None) or getattr(eff, "operand", None)
                if val_expr is not None:
                    total += _count_ast_nodes(val_expr)
        for sec in rule.secondary_events:
            total += _count_ast_nodes(sec.condition)
    return total


def compute_result_digest(
    *,
    mode: str,
    status: ExecutionStatus,
    termination_status: TerminationStatus | None,
    completeness_status: CompletenessStatus,
    steps_executed: int,
    events_processed: int,
    affected_component_uids: tuple[str, ...],
    final_component_states: dict[str, ComponentState],
    metrics: dict[str, TypedMetricEnvelope],
) -> str:
    """Compute a deterministic SHA-256 digest over canonical simulation outcomes (excluding wall_time & execution_id)."""
    payload = {
        "mode": mode,
        "status": status,
        "termination_status": termination_status.value if termination_status is not None else None,
        "completeness_status": completeness_status,
        "steps_executed": steps_executed,
        "events_processed": events_processed,
        "affected_component_uids": list(affected_component_uids),
        "final_component_states": {
            uid: final_component_states[uid].model_dump(mode="json")
            for uid in sorted(final_component_states.keys())
        },
        "metrics": {
            k: {
                "presence": metrics[k].presence.value,
                "value": str(metrics[k].value) if metrics[k].value is not None else None,
                "unit": metrics[k].unit,
            }
            for k in sorted(metrics.keys())
        },
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _build_metrics(
    *,
    total_components: int,
    affected_count: int,
    steps_executed: int,
    events_processed: int,
    deltas_count: int,
    conflicts_count: int,
    completeness_status: CompletenessStatus,
    limit_reason: str | None,
) -> dict[str, TypedMetricEnvelope]:
    if total_components == 0:
        ratio_env = TypedMetricEnvelope.absent(
            DataPresenceState.NOT_APPLICABLE,
            unit="%",
            reason="no_components_in_world",
        )
    else:
        ratio = (Decimal(affected_count) * _HUNDRED / Decimal(total_components)).quantize(
            _PCT_QUANT, rounding=ROUND_HALF_EVEN
        )
        ratio_env = TypedMetricEnvelope.from_decimal(ratio, unit="%")

    metrics: dict[str, TypedMetricEnvelope] = {
        "total_components": TypedMetricEnvelope.from_decimal(total_components, unit="count"),
        "affected_components": TypedMetricEnvelope.from_decimal(affected_count, unit="count"),
        "affected_ratio_pct": ratio_env,
        "steps_executed": TypedMetricEnvelope.from_decimal(steps_executed, unit="count"),
        "events_processed": TypedMetricEnvelope.from_decimal(events_processed, unit="count"),
        "deltas_count": TypedMetricEnvelope.from_decimal(deltas_count, unit="count"),
        "conflicts_count": TypedMetricEnvelope.from_decimal(conflicts_count, unit="count"),
    }
    if completeness_status == "PARTIAL_LIMIT_EXCEEDED":
        metrics["completeness_gap"] = TypedMetricEnvelope.absent(
            DataPresenceState.LIMIT_REACHED,
            reason=limit_reason or "resource_limit_exceeded",
        )
    elif completeness_status == "CANCELLED":
        metrics["completeness_gap"] = TypedMetricEnvelope.absent(
            DataPresenceState.INCOMPLETE,
            reason=limit_reason or "cancelled",
        )
    return metrics


class SimulationRuntime:
    """Stateless, thread-safe, versioned in-memory simulation runtime (INFRA-110)."""

    __slots__ = ()

    def prepare(self, request: ComputeExecutionRequest) -> PreparedExecutionPlan:
        """Pre-compile rules and build O(1) topology/domain indices before execution."""
        return prepare_execution_plan(request)

    def execute(
        self,
        request_or_plan: ComputeExecutionRequest | PreparedExecutionPlan,
        *,
        cancel_token: CancellationToken | None = None,
        execution_id: str | None = None,
        trace_memory: bool = False,
    ) -> ComputeExecutionResult:
        """Execute a simulation purely in memory with zero DB I/O and hard resource/cancellation guards."""
        exec_id = execution_id or str(uuid4())
        t0 = time.perf_counter()

        started_tracemalloc = False
        if trace_memory and not tracemalloc.is_tracing():
            tracemalloc.start()
            started_tracemalloc = True
        elif trace_memory:
            tracemalloc.reset_peak()

        try:
            plan = (
                request_or_plan
                if isinstance(request_or_plan, PreparedExecutionPlan)
                else prepare_execution_plan(request_or_plan)
            )
            req = plan.request
            limits = req.limits
            world = req.world
            method: ComputationMethod = (
                "deterministic_propagation"
                if req.mode == "propagation"
                else "deterministic_discrete_events"
            )
            total_ast_nodes = _count_rules_ast_nodes(req.transition_rules)

            # 1. Pre-flight cooperative cancellation check
            if cancel_token is not None and cancel_token.is_cancelled():
                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status="CANCELLED",
                    termination_status=TerminationStatus.CANCELLED,
                    completeness_status="CANCELLED",
                    limit_reason=cancel_token.reason or "cancelled_before_start",
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas_count=0,
                    conflicts_count=0,
                    initial_world=world,
                    final_world=world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            # 2. Pre-flight hard graph size and AST budget checks
            if len(world.components) > limits.max_graph_nodes:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.STEP_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=(
                        f"max_graph_nodes exceeded ({len(world.components)} > {limits.max_graph_nodes})"
                    ),
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas_count=0,
                    conflicts_count=0,
                    initial_world=world,
                    final_world=world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            if total_ast_nodes > limits.max_ast_nodes:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.STEP_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=(
                        f"max_ast_nodes exceeded ({total_ast_nodes} > {limits.max_ast_nodes})"
                    ),
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas_count=0,
                    conflicts_count=0,
                    initial_world=world,
                    final_world=world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            deadline = time.monotonic() + (limits.max_wall_time_ms / 1000.0)
            cancel_check = cancel_token.is_cancelled if cancel_token is not None else None

            # 3. Pure in-memory compute phase
            if req.mode == "propagation":
                engine = PropagationEngine(
                    max_steps=limits.max_steps,
                    max_events=limits.max_events,
                    conflict_policy=req.conflict_policy,
                    unknown_data_policy=req.unknown_data_policy,
                )
                prop = engine.propagate(
                    world,
                    event_class=req.event_class,
                    initial_trigger_uids=req.initial_trigger_uids,
                    dependency_groups=req.dependency_groups,
                    failover_contracts=req.failover_contracts,
                    explicit_domains=req.explicit_domains,
                    failed_domain_ids=req.failed_domain_ids,
                    transition_rules=plan.prepared_rules,
                    rule_trigger_event_type=req.rule_trigger_event_type,
                    precomputed_domains=plan.domain_index,
                    cancel_check=cancel_check,
                    deadline_monotonic=deadline,
                )
                term = prop.termination_status
                if term in (TerminationStatus.FIXED_POINT, TerminationStatus.QUEUE_EMPTY):
                    status: ExecutionStatus = "COMPLETED"
                    completeness: CompletenessStatus = "COMPLETE"
                    limit_reason: str | None = None
                elif term == TerminationStatus.OSCILLATION_DETECTED:
                    status = "COMPLETED"
                    completeness = "COMPLETE"
                    limit_reason = "oscillation_detected"
                elif term == TerminationStatus.CANCELLED:
                    status = "CANCELLED"
                    completeness = "CANCELLED"
                    limit_reason = (
                        cancel_token.reason
                        if cancel_token is not None and cancel_token.reason
                        else "cancelled"
                    )
                else:
                    status = "PARTIAL_LIMIT_EXCEEDED"
                    completeness = "PARTIAL_LIMIT_EXCEEDED"
                    limit_reason = term.value.lower()

                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status=status,
                    termination_status=term,
                    completeness_status=completeness,
                    limit_reason=limit_reason,
                    error_detail=None,
                    steps_executed=prop.steps_executed,
                    events_processed=prop.events_processed,
                    deltas_count=len(prop.deltas),
                    conflicts_count=len(prop.conflicts),
                    initial_world=world,
                    final_world=prop.final_world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            # Discrete-events mode
            sim_engine = SimulationEngine(
                max_events=limits.max_events,
                max_waves_per_timestamp=limits.max_waves_per_timestamp,
                conflict_policy=req.conflict_policy,
                unknown_data_policy_override=req.unknown_data_policy,
            )
            try:
                run_res = sim_engine.run(
                    world,
                    mode=req.simulation_mode,
                    initial_events=req.initial_events,
                    rules=plan.prepared_rules,
                    cancel_check=cancel_check,
                    deadline_monotonic=deadline,
                )
            except SimulationCancelledError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status="CANCELLED",
                    termination_status=TerminationStatus.CANCELLED,
                    completeness_status="CANCELLED",
                    limit_reason=(
                        cancel_token.reason
                        if cancel_token is not None and cancel_token.reason
                        else str(exc)
                    ),
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas_count=0,
                    conflicts_count=0,
                    initial_world=world,
                    final_world=world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except SimulationWallTimeError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.WALL_TIME_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=str(exc),
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas_count=0,
                    conflicts_count=0,
                    initial_world=world,
                    final_world=world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except SimulationLimitError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.EVENT_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=str(exc),
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas_count=0,
                    conflicts_count=0,
                    initial_world=world,
                    final_world=world,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            return self._finalize_envelope(
                exec_id=exec_id,
                plan=plan,
                method=method,
                status="COMPLETED",
                termination_status=TerminationStatus.QUEUE_EMPTY,
                completeness_status="COMPLETE",
                limit_reason=None,
                error_detail=None,
                steps_executed=len(run_res.trace),
                events_processed=run_res.processed_event_count,
                deltas_count=len(run_res.all_deltas),
                conflicts_count=len(run_res.all_conflicts),
                initial_world=world,
                final_world=run_res.final_world,
                total_ast_nodes=total_ast_nodes,
                t0=t0,
                trace_memory=trace_memory,
            )
        finally:
            if started_tracemalloc:
                tracemalloc.stop()

    def _finalize_envelope(
        self,
        *,
        exec_id: str,
        plan: PreparedExecutionPlan,
        method: ComputationMethod,
        status: ExecutionStatus,
        termination_status: TerminationStatus | None,
        completeness_status: CompletenessStatus,
        limit_reason: str | None,
        error_detail: str | None,
        steps_executed: int,
        events_processed: int,
        deltas_count: int,
        conflicts_count: int,
        initial_world: SimulationWorldState,
        final_world: SimulationWorldState,
        total_ast_nodes: int,
        t0: float,
        trace_memory: bool,
    ) -> ComputeExecutionResult:
        req = plan.request
        final_states: dict[str, ComponentState] = {
            uid: final_world.components[uid].state for uid in sorted(final_world.components.keys())
        }
        affected = tuple(
            uid
            for uid in sorted(final_states.keys())
            if uid in initial_world.components
            and final_states[uid] != initial_world.components[uid].state
        )

        metrics = _build_metrics(
            total_components=len(final_states),
            affected_count=len(affected),
            steps_executed=steps_executed,
            events_processed=events_processed,
            deltas_count=deltas_count,
            conflicts_count=conflicts_count,
            completeness_status=completeness_status,
            limit_reason=limit_reason,
        )

        manifest = ExecutionVersionManifest(
            engine_version=COMPUTE_ENGINE_VERSION,
            execution_implementation_id=EXECUTION_IMPLEMENTATION_ID,
            contract_version=COMPUTE_CONTRACT_VERSION,
            model_version=req.model_revision,
            input_snapshot_id=req.snapshot_id,
            rules_version=plan.prepared_rules.ruleset_fingerprint,
            parameters_digest=plan.parameters_digest,
            computation_method=method,
            limits=req.limits,
            probabilistic_config=None,
            completeness_status=completeness_status,
            validation_info={
                "contract_valid": True,
                "graph_nodes": len(initial_world.components),
                "ast_nodes_checked": total_ast_nodes,
                "rules_compiled": len(plan.prepared_rules.rules),
            },
            catalog_digest=req.catalog_digest,
            project_id=req.project_id,
            twin_id=req.twin_id,
        )

        result_digest = compute_result_digest(
            mode=req.mode,
            status=status,
            termination_status=termination_status,
            completeness_status=completeness_status,
            steps_executed=steps_executed,
            events_processed=events_processed,
            affected_component_uids=affected,
            final_component_states=final_states,
            metrics=metrics,
        )

        wall_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        peak_kib: float | None = None
        if trace_memory and tracemalloc.is_tracing():
            _cur, peak = tracemalloc.get_traced_memory()
            peak_kib = round(peak / 1024.0, 2)

        return ComputeExecutionResult(
            execution_id=exec_id,
            status=status,
            termination_status=termination_status,
            completeness_status=completeness_status,
            limit_reason=limit_reason,
            error_detail=error_detail,
            manifest=manifest,
            input_digest=plan.input_digest,
            result_digest=result_digest,
            steps_executed=steps_executed,
            events_processed=events_processed,
            deltas_count=deltas_count,
            conflicts_count=conflicts_count,
            affected_component_uids=affected,
            final_component_states=final_states,
            metrics=metrics,
            wall_time_ms=wall_ms,
            peak_tracemalloc_kib=peak_kib,
        )


__all__ = [
    "CancellationToken",
    "SimulationRuntime",
    "compute_result_digest",
    "world_from_domain_model",
]
