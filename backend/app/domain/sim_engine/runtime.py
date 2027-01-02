"""Isolated, versioned, cancellable in-memory SimulationRuntime (INFRA-110 / INFRA-378).

Hard architectural invariants:
- ZERO database queries or network I/O inside `SimulationRuntime.execute()`.
- ZERO mutation of baseline domain `Model`, `SimulationWorldState`, or `PreparedExecutionPlan`.
- Thread-safe concurrent execution: multiple threads may execute simultaneously against the
  same immutable `SimulationWorldState` and `PreparedRuleSet` with bit-identical digests and
  zero cross-run state leakage.
- Hard resource limits (`max_wall_time_ms`, `max_memory_mb`, `max_events`, `max_steps`,
  `max_graph_nodes`, `max_ast_nodes`, `max_waves_per_timestamp`) and cooperative cancellation
  (`CancellationToken`) ALWAYS emit explicit `PARTIAL_LIMIT_EXCEEDED` / `CANCELLED` envelopes
  and NEVER claim `COMPLETE`.
- Engine/contract errors (`SimEngineError`, `QuantitySemanticError`, `RelationshipContractError`)
  are captured into controlled `status="ERROR"` envelopes instead of unhandled crashes.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import sys
import threading
import time
import tracemalloc
from decimal import Decimal, ROUND_HALF_EVEN
from typing import Any, Callable
from uuid import uuid4

from pydantic import ValidationError

from app.domain.schemas import Model
from app.domain.semantics.component_contracts import (
    build_initial_component_state,
    resolve_component_contract,
)
from app.domain.semantics.component_state import ComponentState
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import RelationshipContractError
from app.domain.semantics.units import QuantitySemanticError
from app.domain.sim_engine.ast_dsl import ControlRecord, SimEngineError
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
    compute_request_parameters_digest,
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
    SimulationMemoryLimitError,
    SimulationWallTimeError,
    SimulationWaveLimitError,
)
from app.domain.sim_engine.propagation import (
    PropagationEngine,
    TerminationStatus,
)
from app.domain.sim_engine.rule_ir import _append_canonical_typed
from app.domain.sim_engine.rules import TransitionRule

_HUNDRED = Decimal("100")
_PCT_QUANT = Decimal("0.01")

# Thread-safe reference-counted tracemalloc coordination for diagnostic Python callers (REV-05).
_TRACEMALLOC_LOCK = threading.Lock()
_TRACEMALLOC_ACTIVE_REFS = 0
_TRACEMALLOC_STARTED_BY_RUNTIME = False


if sys.platform == "win32":
    from ctypes import wintypes as _wintypes

    class _WinProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", _wintypes.DWORD),
            ("PageFaultCount", _wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    _win_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _win_get_current_process = _win_kernel32.GetCurrentProcess
    _win_get_current_process.argtypes = []
    _win_get_current_process.restype = _wintypes.HANDLE

    _win_psapi = ctypes.WinDLL("psapi", use_last_error=True)
    _win_get_process_memory_info = _win_psapi.GetProcessMemoryInfo
    _win_get_process_memory_info.argtypes = [
        _wintypes.HANDLE,
        ctypes.POINTER(_WinProcessMemoryCounters),
        _wintypes.DWORD,
    ]
    _win_get_process_memory_info.restype = _wintypes.BOOL


def _get_process_rss_bytes() -> int | None:
    """Read current process resident memory (RSS / WorkingSetSize) in bytes without global side effects."""
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/self/statm", encoding="ascii") as fh:
                parts = fh.read().split()
                if len(parts) >= 2:
                    return int(parts[1]) * int(os.sysconf("SC_PAGE_SIZE"))
        elif sys.platform == "win32":
            counters = _WinProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            handle = _win_get_current_process()
            if _win_get_process_memory_info(handle, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
    except Exception:
        return None
    return None


def _make_memory_check(max_memory_mb: int) -> Callable[[int], bool]:
    """Build a cooperative per-run memory limit guard combining deterministic allocation budget + live RSS delta."""
    max_bytes = int(max_memory_mb) * 1024 * 1024
    start_rss = _get_process_rss_bytes()
    checks = 0

    def _exceeded(estimated_run_bytes: int) -> bool:
        nonlocal checks
        if estimated_run_bytes > max_bytes:
            return True
        checks += 1
        if start_rss is not None and (checks == 1 or checks % 16 == 0):
            cur_rss = _get_process_rss_bytes()
            if cur_rss is not None and (cur_rss - start_rss) > max_bytes:
                return True
        return False

    return _exceeded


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


def _extract_tags_from_props(props: dict[str, Any]) -> tuple[str, ...]:
    raw = props.get("tags")
    if isinstance(raw, (list, tuple, set, frozenset)):
        return tuple(sorted({str(t).strip() for t in raw if isinstance(t, str) and t.strip()}))
    return ()


def _extract_quantities_from_props(props: dict[str, Any]) -> dict[str, QuantityValue]:
    raw = props.get("quantities")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, QuantityValue] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k:
            continue
        if isinstance(v, QuantityValue):
            out[k] = v
        elif isinstance(v, dict) and "unit" in v:
            try:
                out[k] = QuantityValue.model_validate(v)
            except (ValidationError, ValueError, QuantitySemanticError):
                continue
    return out


def _extract_controls_from_props(props: dict[str, Any]) -> dict[str, ControlRecord]:
    raw = props.get("controls")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, ControlRecord] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k:
            continue
        if isinstance(v, ControlRecord):
            out[k] = v
        elif isinstance(v, dict):
            try:
                payload = dict(v)
                payload.setdefault("control_id", k)
                out[k] = ControlRecord.model_validate(payload)
            except (ValidationError, ValueError):
                continue
    return out


def world_and_uid_map_from_domain_model(
    model: Model,
    types: dict[tuple[str, int], Any] | None = None,
    *,
    actor: ActorContext | None = None,
    context: dict[str, Any] | None = None,
) -> tuple[SimulationWorldState, dict[str, str]]:
    """Materialize an immutable SimulationWorldState + node_id->component_uid map from a domain Model (REV-07).

    Preserves parent_id containment hierarchy via synthetic CONTAINS relationships (when no explicit
    CONTAINS edge already links parent -> child) and extracts tags, quantities, and controls from properties.
    """
    type_lookup = types or {}
    uid_by_node_id: dict[str, str] = {}
    snapshots: list[ComponentSnapshot] = []

    sorted_nodes = sorted(model.components, key=lambda c: c.id)
    for node in sorted_nodes:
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
                tags=_extract_tags_from_props(props),
                properties=props,
                quantities=_extract_quantities_from_props(props),
                controls=_extract_controls_from_props(props),
            )
        )

    rel_snapshots: list[RelationshipSnapshot] = []
    explicit_contains_pairs: set[tuple[str, str]] = set()
    used_rel_ids: set[str] = set()
    for edge in sorted(model.relationships, key=lambda r: r.id):
        src_uid = uid_by_node_id.get(edge.source)
        tgt_uid = uid_by_node_id.get(edge.target)
        if src_uid is None or tgt_uid is None:
            continue
        rel_props = dict(edge.properties) if isinstance(edge.properties, dict) else {}
        rel_snap = RelationshipSnapshot(
            relationship_id=edge.id,
            source_uid=src_uid,
            target_uid=tgt_uid,
            type_key=edge.type_key,
            properties=rel_props,
        )
        rel_snapshots.append(rel_snap)
        used_rel_ids.add(rel_snap.relationship_id)
        if rel_snap.type_key == "CONTAINS":
            explicit_contains_pairs.add((rel_snap.source_uid, rel_snap.target_uid))

    # Materialize implicit parent_id hierarchy as canonical CONTAINS relationships (consistent with failure_sim & graph_engine)
    for node in sorted_nodes:
        if not node.parent_id:
            continue
        parent_uid = uid_by_node_id.get(node.parent_id)
        child_uid = uid_by_node_id[node.id]
        if parent_uid is None or parent_uid == child_uid:
            continue
        if (parent_uid, child_uid) in explicit_contains_pairs:
            continue
        syn_id = f"contains__{parent_uid}__{child_uid}"
        if len(syn_id) > 100 or syn_id in used_rel_ids:
            h = hashlib.sha256(f"{parent_uid}:{child_uid}".encode("utf-8")).hexdigest()[:24]
            syn_id = f"contains__{h}"
        used_rel_ids.add(syn_id)
        explicit_contains_pairs.add((parent_uid, child_uid))
        rel_snapshots.append(
            RelationshipSnapshot(
                relationship_id=syn_id,
                source_uid=parent_uid,
                target_uid=child_uid,
                type_key="CONTAINS",
                properties={"implicit": True},
            )
        )

    world = SimulationWorldState.from_components(
        snapshots,
        relationships=rel_snapshots,
        actor=actor or ActorContext(),
        context=dict(context or {}),
    )
    return world, uid_by_node_id


def world_from_domain_model(
    model: Model,
    types: dict[tuple[str, int], Any] | None = None,
    *,
    actor: ActorContext | None = None,
    context: dict[str, Any] | None = None,
) -> SimulationWorldState:
    """Materialize a canonical 9-dim immutable SimulationWorldState from a persistent Model without mutating it."""
    world, _uid_map = world_and_uid_map_from_domain_model(
        model,
        types,
        actor=actor,
        context=context,
    )
    return world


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
    final_component_properties: dict[str, dict[str, Any]] | None = None,
    final_component_quantities: dict[str, dict[str, Any]] | None = None,
    deltas: tuple[Any, ...] = (),
    conflicts: tuple[Any, ...] = (),
    limit_reason: str | None = None,
    error_detail: str | None = None,
    final_sim_time_ms: Decimal | None = None,
) -> str:
    """Compute a deterministic, type-preserving SHA-256 digest over complete simulation outcomes (REV-09/NEW-05)."""
    parts: list[str] = []
    append = parts.append

    term_val = termination_status.value if termination_status is not None else None
    sim_time_s = str(final_sim_time_ms) if final_sim_time_ms is not None else None
    _append_canonical_typed(
        append,
        (
            "result_digest_v2",
            mode,
            status,
            term_val,
            completeness_status,
            limit_reason,
            error_detail,
            steps_executed,
            events_processed,
            sim_time_s,
            tuple(affected_component_uids),
        ),
    )

    # Fast specialized encoding for 9-dim ComponentState (avoids model_dump and per-field reflection)
    append(f"CS{len(final_component_states)}:")
    for uid in sorted(final_component_states.keys()):
        st = final_component_states[uid]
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
            f"{len(cap_str)}:{cap_str};"
        )
    append(";")

    if final_component_properties is None:
        append("CPN;")
    else:
        append(f"CP{len(final_component_properties)}:")
        for uid in sorted(final_component_properties.keys()):
            props = final_component_properties[uid]
            if not props:
                append(f"{len(uid)}:{uid}=M0;")
                continue
            append(f"{len(uid)}:{uid}=")
            _append_canonical_typed(append, props)
        append(";")

    if final_component_quantities is None:
        append("CQN;")
    else:
        append(f"CQ{len(final_component_quantities)}:")
        for uid in sorted(final_component_quantities.keys()):
            qtys = final_component_quantities[uid]
            if not qtys:
                append(f"{len(uid)}:{uid}=M0;")
                continue
            append(f"{len(uid)}:{uid}=")
            _append_canonical_typed(append, qtys)
        append(";")

    append(f"DL{len(deltas)}:")
    for d in deltas:
        d_uid = getattr(d, "component_uid", None)
        d_kind = getattr(d, "target_kind", None)
        d_name = getattr(d, "target_name", None)
        d_rule = getattr(d, "rule_id", None)
        d_ams = getattr(d, "applied_at_ms", None)
        d_wc = getattr(d, "was_changed", None)
        ams_tok = "N" if d_ams is None else f"D{len(str(d_ams))}:{d_ams}"
        wc_tok = "1" if d_wc is True else ("0" if d_wc is False else "N")
        uid_tok = "N" if d_uid is None else f"{len(d_uid)}:{d_uid}"
        name_tok = "N" if d_name is None else f"{len(d_name)}:{d_name}"
        rule_tok = "N" if d_rule is None else f"{len(d_rule)}:{d_rule}"
        append(f"{uid_tok}|{d_kind}|{name_tok}|{wc_tok}|{rule_tok}|{ams_tok}|")
        _append_canonical_typed(append, getattr(d, "before_value", None))
        _append_canonical_typed(append, getattr(d, "after_value", None))
        append(";")
    append(";")

    if not conflicts:
        append("CF0;")
    else:
        append(f"CF{len(conflicts)}:")
        for c in conflicts:
            _append_canonical_typed(append, c)
        append(";")

    append(f"MT{len(metrics)}:")
    for k in sorted(metrics.keys()):
        env = metrics[k]
        val_s = "N" if env.value is None else f"{len(str(env.value))}:{env.value}"
        unit_s = "N" if env.unit is None else f"{len(env.unit)}:{env.unit}"
        append(f"{len(k)}:{k}|{env.presence.value}|{val_s}|{unit_s};")
    append(";")
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


def _strict_values_equal(a: Any, b: Any) -> bool:
    """Type-strict structural equality for component properties (distinguishes bool vs int, e.g. True != 1)."""
    if a is b:
        return True
    ta = type(a)
    if ta is not type(b):
        return False
    if ta is dict:
        if len(a) != len(b):
            return False
        for k, va in a.items():
            if k not in b:
                return False
            vb = b[k]
            if va is not vb and not _strict_values_equal(va, vb):
                return False
        return True
    if ta is list or ta is tuple:
        if len(a) != len(b):
            return False
        for xa, xb in zip(a, b, strict=True):
            if xa is not xb and not _strict_values_equal(xa, xb):
                return False
        return True
    return bool(a == b)


def _truncate_reason(text: str | None, max_len: int = 300) -> str | None:
    if text is None:
        return None
    return text if len(text) <= max_len else text[: max_len - 3] + "..."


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
    error_detail: str | None = None,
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
            reason=_truncate_reason(limit_reason or "resource_limit_exceeded", 300),
        )
    elif completeness_status == "CANCELLED":
        metrics["completeness_gap"] = TypedMetricEnvelope.absent(
            DataPresenceState.INCOMPLETE,
            reason=_truncate_reason(limit_reason or "cancelled", 300),
        )
    elif completeness_status == "ERROR":
        metrics["completeness_gap"] = TypedMetricEnvelope.absent(
            DataPresenceState.INCOMPLETE,
            reason=_truncate_reason(error_detail or "simulation_error", 300),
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
        global _TRACEMALLOC_ACTIVE_REFS, _TRACEMALLOC_STARTED_BY_RUNTIME

        exec_id = execution_id or str(uuid4())
        t0 = time.perf_counter()

        acquired_tracemalloc = False
        if trace_memory:
            with _TRACEMALLOC_LOCK:
                _TRACEMALLOC_ACTIVE_REFS += 1
                acquired_tracemalloc = True
                if _TRACEMALLOC_ACTIVE_REFS == 1:
                    if not tracemalloc.is_tracing():
                        tracemalloc.start()
                        _TRACEMALLOC_STARTED_BY_RUNTIME = True
                    else:
                        tracemalloc.reset_peak()

        try:
            plan_in = request_or_plan if isinstance(request_or_plan, PreparedExecutionPlan) else None
            req = plan_in.request if plan_in is not None else request_or_plan
            limits = req.limits
            world = req.world
            method: ComputationMethod = (
                "deterministic_propagation"
                if req.mode == "propagation"
                else "deterministic_discrete_events"
            )
            total_ast_nodes = _count_rules_ast_nodes(req.transition_rules)

            # 1. Pre-flight cooperative cancellation check BEFORE heavy compilation/indexing (REV-06)
            if cancel_token is not None and cancel_token.is_cancelled():
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan_in,
                    method=method,
                    status="CANCELLED",
                    termination_status=TerminationStatus.CANCELLED,
                    completeness_status="CANCELLED",
                    limit_reason=cancel_token.reason or "cancelled_before_start",
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas=(),
                    conflicts=(),
                    initial_world=world,
                    final_world=world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            # 2. Pre-flight hard graph size, AST budget, and baseline memory checks BEFORE prepare_execution_plan()
            if len(world.components) > limits.max_graph_nodes:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan_in,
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
                    deltas=(),
                    conflicts=(),
                    initial_world=world,
                    final_world=world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            if total_ast_nodes > limits.max_ast_nodes:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan_in,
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
                    deltas=(),
                    conflicts=(),
                    initial_world=world,
                    final_world=world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            baseline_est_bytes = len(world.components) * 2048 + len(world.relationships) * 512
            if baseline_est_bytes > limits.max_memory_mb * 1024 * 1024:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan_in,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.MEMORY_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=(
                        f"max_memory_mb exceeded before start (~{round(baseline_est_bytes / (1024 * 1024), 2)} MB "
                        f"> {limits.max_memory_mb} MB)"
                    ),
                    error_detail=None,
                    steps_executed=0,
                    events_processed=0,
                    deltas=(),
                    conflicts=(),
                    initial_world=world,
                    final_world=world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            # 3. Compile rules and prepare indices only AFTER pre-flight passes
            try:
                plan = plan_in if plan_in is not None else prepare_execution_plan(req)
            except (SimEngineError, QuantitySemanticError, RelationshipContractError) as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan_in,
                    method=method,
                    status="ERROR",
                    termination_status=None,
                    completeness_status="ERROR",
                    limit_reason=None,
                    error_detail=f"{type(exc).__name__}: {exc}",
                    steps_executed=0,
                    events_processed=0,
                    deltas=(),
                    conflicts=(),
                    initial_world=world,
                    final_world=world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            deadline = time.monotonic() + (limits.max_wall_time_ms / 1000.0)
            cancel_check = cancel_token.is_cancelled if cancel_token is not None else None
            memory_check = _make_memory_check(limits.max_memory_mb)

            # 4. Pure in-memory compute phase
            if req.mode == "propagation":
                try:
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
                        memory_check=memory_check,
                    )
                except (SimEngineError, QuantitySemanticError, RelationshipContractError) as exc:
                    return self._finalize_envelope(
                        exec_id=exec_id,
                        req=req,
                        plan=plan,
                        method=method,
                        status="ERROR",
                        termination_status=None,
                        completeness_status="ERROR",
                        limit_reason=None,
                        error_detail=f"{type(exc).__name__}: {exc}",
                        steps_executed=0,
                        events_processed=0,
                        deltas=(),
                        conflicts=(),
                        initial_world=world,
                        final_world=world,
                        final_sim_time_ms=Decimal("0"),
                        total_ast_nodes=total_ast_nodes,
                        t0=t0,
                        trace_memory=trace_memory,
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
                elif term == TerminationStatus.MEMORY_LIMIT_REACHED:
                    status = "PARTIAL_LIMIT_EXCEEDED"
                    completeness = "PARTIAL_LIMIT_EXCEEDED"
                    limit_reason = f"max_memory_mb exceeded ({limits.max_memory_mb} MB)"
                else:
                    status = "PARTIAL_LIMIT_EXCEEDED"
                    completeness = "PARTIAL_LIMIT_EXCEEDED"
                    limit_reason = term.value.lower()

                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan,
                    method=method,
                    status=status,
                    termination_status=term,
                    completeness_status=completeness,
                    limit_reason=limit_reason,
                    error_detail=None,
                    steps_executed=prop.steps_executed,
                    events_processed=prop.events_processed,
                    deltas=prop.deltas,
                    conflicts=prop.conflicts,
                    initial_world=world,
                    final_world=prop.final_world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            # Discrete-events mode
            try:
                sim_engine = SimulationEngine(
                    max_events=limits.max_events,
                    max_waves_per_timestamp=limits.max_waves_per_timestamp,
                    max_sim_time_ms=limits.max_sim_time_ms,
                    conflict_policy=req.conflict_policy,
                    unknown_data_policy_override=req.unknown_data_policy,
                )
                run_res = sim_engine.run(
                    world,
                    mode=req.simulation_mode,
                    initial_events=req.initial_events,
                    rules=plan.prepared_rules,
                    cancel_check=cancel_check,
                    deadline_monotonic=deadline,
                    memory_check=memory_check,
                )
            except SimulationCancelledError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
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
                    steps_executed=exc.steps_executed,
                    events_processed=exc.events_processed,
                    deltas=exc.all_deltas,
                    conflicts=exc.all_conflicts,
                    initial_world=world,
                    final_world=exc.final_world or world,
                    final_sim_time_ms=exc.final_sim_time_ms,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except SimulationWallTimeError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.WALL_TIME_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=str(exc),
                    error_detail=None,
                    steps_executed=exc.steps_executed,
                    events_processed=exc.events_processed,
                    deltas=exc.all_deltas,
                    conflicts=exc.all_conflicts,
                    initial_world=world,
                    final_world=exc.final_world or world,
                    final_sim_time_ms=exc.final_sim_time_ms,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except SimulationMemoryLimitError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.MEMORY_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=str(exc),
                    error_detail=None,
                    steps_executed=exc.steps_executed,
                    events_processed=exc.events_processed,
                    deltas=exc.all_deltas,
                    conflicts=exc.all_conflicts,
                    initial_world=world,
                    final_world=exc.final_world or world,
                    final_sim_time_ms=exc.final_sim_time_ms,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except SimulationWaveLimitError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.WAVE_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=str(exc),
                    error_detail=None,
                    steps_executed=exc.steps_executed,
                    events_processed=exc.events_processed,
                    deltas=exc.all_deltas,
                    conflicts=exc.all_conflicts,
                    initial_world=world,
                    final_world=exc.final_world or world,
                    final_sim_time_ms=exc.final_sim_time_ms,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except SimulationLimitError as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan,
                    method=method,
                    status="PARTIAL_LIMIT_EXCEEDED",
                    termination_status=TerminationStatus.EVENT_LIMIT_REACHED,
                    completeness_status="PARTIAL_LIMIT_EXCEEDED",
                    limit_reason=str(exc),
                    error_detail=None,
                    steps_executed=exc.steps_executed,
                    events_processed=exc.events_processed,
                    deltas=exc.all_deltas,
                    conflicts=exc.all_conflicts,
                    initial_world=world,
                    final_world=exc.final_world or world,
                    final_sim_time_ms=exc.final_sim_time_ms,
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )
            except (SimEngineError, QuantitySemanticError, RelationshipContractError) as exc:
                return self._finalize_envelope(
                    exec_id=exec_id,
                    req=req,
                    plan=plan,
                    method=method,
                    status="ERROR",
                    termination_status=None,
                    completeness_status="ERROR",
                    limit_reason=None,
                    error_detail=f"{type(exc).__name__}: {exc}",
                    steps_executed=0,
                    events_processed=0,
                    deltas=(),
                    conflicts=(),
                    initial_world=world,
                    final_world=world,
                    final_sim_time_ms=Decimal("0"),
                    total_ast_nodes=total_ast_nodes,
                    t0=t0,
                    trace_memory=trace_memory,
                )

            return self._finalize_envelope(
                exec_id=exec_id,
                req=req,
                plan=plan,
                method=method,
                status="COMPLETED",
                termination_status=TerminationStatus.QUEUE_EMPTY,
                completeness_status="COMPLETE",
                limit_reason=None,
                error_detail=None,
                steps_executed=len(run_res.trace),
                events_processed=run_res.processed_event_count,
                deltas=run_res.all_deltas,
                conflicts=run_res.all_conflicts,
                initial_world=world,
                final_world=run_res.final_world,
                final_sim_time_ms=run_res.final_sim_time_ms,
                total_ast_nodes=total_ast_nodes,
                t0=t0,
                trace_memory=trace_memory,
            )
        finally:
            if acquired_tracemalloc:
                with _TRACEMALLOC_LOCK:
                    _TRACEMALLOC_ACTIVE_REFS = max(0, _TRACEMALLOC_ACTIVE_REFS - 1)
                    if _TRACEMALLOC_ACTIVE_REFS == 0 and _TRACEMALLOC_STARTED_BY_RUNTIME:
                        tracemalloc.stop()
                        _TRACEMALLOC_STARTED_BY_RUNTIME = False

    def _finalize_envelope(
        self,
        *,
        exec_id: str,
        req: ComputeExecutionRequest,
        plan: PreparedExecutionPlan | None,
        method: ComputationMethod,
        status: ExecutionStatus,
        termination_status: TerminationStatus | None,
        completeness_status: CompletenessStatus,
        limit_reason: str | None,
        error_detail: str | None,
        steps_executed: int,
        events_processed: int,
        deltas: tuple[Any, ...],
        conflicts: tuple[Any, ...],
        initial_world: SimulationWorldState,
        final_world: SimulationWorldState,
        final_sim_time_ms: Decimal,
        total_ast_nodes: int,
        t0: float,
        trace_memory: bool,
    ) -> ComputeExecutionResult:
        bounded_limit_reason = _truncate_reason(limit_reason, 300)
        bounded_error_detail = _truncate_reason(error_detail, 1000)

        sorted_uids = sorted(final_world.components.keys())
        final_states: dict[str, ComponentState] = {
            uid: final_world.components[uid].state for uid in sorted_uids
        }
        final_props: dict[str, dict[str, Any]] = {
            uid: final_world.components[uid].properties for uid in sorted_uids
        }
        final_qtys: dict[str, dict[str, Any]] = {
            uid: final_world.components[uid].quantities for uid in sorted_uids
        }
        affected_list: list[str] = []
        for uid in sorted_uids:
            init_comp = initial_world.components.get(uid)
            if init_comp is None:
                continue
            fin_comp = final_world.components[uid]
            if (
                fin_comp.state != init_comp.state
                or (
                    fin_comp.properties is not init_comp.properties
                    and not _strict_values_equal(fin_comp.properties, init_comp.properties)
                )
                or (fin_comp.quantities is not init_comp.quantities and fin_comp.quantities != init_comp.quantities)
                or (fin_comp.controls is not init_comp.controls and fin_comp.controls != init_comp.controls)
            ):
                affected_list.append(uid)
        affected = tuple(affected_list)

        deltas_count = len(deltas)
        conflicts_count = len(conflicts)
        metrics = _build_metrics(
            total_components=len(final_states),
            affected_count=len(affected),
            steps_executed=steps_executed,
            events_processed=events_processed,
            deltas_count=deltas_count,
            conflicts_count=conflicts_count,
            completeness_status=completeness_status,
            limit_reason=bounded_limit_reason,
            error_detail=bounded_error_detail,
        )

        if plan is not None:
            rules_version = plan.prepared_rules.ruleset_fingerprint
            parameters_digest = plan.parameters_digest
            input_digest = plan.input_digest
            rules_compiled = len(plan.prepared_rules.rules)
        else:
            parameters_digest = compute_request_parameters_digest(req)
            rules_version = "preflight_uncompiled"
            input_digest = hashlib.sha256(
                f"preflight:{req.mode}:{len(initial_world.components)}:{len(initial_world.relationships)}:{parameters_digest}".encode(
                    "utf-8"
                )
            ).hexdigest()
            rules_compiled = 0

        prob_cfg: dict[str, Any] | None = (
            {
                "prng_algorithm": req.determinism.prng_algorithm,
                "prng_stream_seed": req.determinism.prng_stream_seed,
                "float_abs_tolerance": req.determinism.float_abs_tolerance,
                "float_rel_tolerance": req.determinism.float_rel_tolerance,
            }
            if (
                req.determinism.prng_algorithm != "none_deterministic"
                or req.determinism.prng_stream_seed is not None
            )
            else None
        )

        manifest = ExecutionVersionManifest(
            engine_version=COMPUTE_ENGINE_VERSION,
            execution_implementation_id=EXECUTION_IMPLEMENTATION_ID,
            contract_version=COMPUTE_CONTRACT_VERSION,
            model_version=req.model_revision,
            input_snapshot_id=req.snapshot_id,
            input_digest=input_digest,
            rules_version=rules_version,
            parameters_digest=parameters_digest,
            computation_method=method,
            limits=req.limits,
            probabilistic_config=prob_cfg,
            completeness_status=completeness_status,
            validation_info={
                "contract_valid": status != "ERROR",
                "graph_nodes": len(initial_world.components),
                "ast_nodes_checked": total_ast_nodes,
                "rules_compiled": rules_compiled,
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
            final_component_properties=final_props,
            final_component_quantities=final_qtys,
            deltas=deltas,
            conflicts=conflicts,
            limit_reason=bounded_limit_reason,
            error_detail=bounded_error_detail,
            final_sim_time_ms=final_sim_time_ms,
        )

        wall_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        peak_kib: float | None = None
        if trace_memory:
            with _TRACEMALLOC_LOCK:
                if tracemalloc.is_tracing():
                    _cur, peak = tracemalloc.get_traced_memory()
                    peak_kib = round(peak / 1024.0, 2)

        return ComputeExecutionResult(
            execution_id=exec_id,
            status=status,
            termination_status=termination_status,
            completeness_status=completeness_status,
            limit_reason=bounded_limit_reason,
            error_detail=bounded_error_detail,
            manifest=manifest,
            input_digest=input_digest,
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
    "world_and_uid_map_from_domain_model",
    "world_from_domain_model",
]
