"""Structured SimulationTrace, causal path analysis, and uncertainty variant analysis (INFRA-111 / SIM-ENG-22..24).

Hard invariants:
- Every changed component state can be traced back via a complete causal chain to its originating
  trigger event, including rule_id, rule_version, stable transition_id (PORT-07 / PROB-13),
  required profile capabilities, evaluated conditions, controls, and before/after multidimensional state.
- Uncertainty variants (optimistic, pessimistic, explicitly_assumed, user_defined) ALWAYS set
  is_hypothetical_variant=True and carry an explicit assumptions_ledger so they are NEVER mistaken
  for confirmed infrastructure state.
- Large traces are bounded cleanly by max_trace_entries with explicit truncated flag.
"""
from __future__ import annotations

import copy
import hashlib
import json
from collections import defaultdict, deque
from decimal import Decimal
from enum import Enum
from typing import Any, Iterable, Literal

from pydantic import ConfigDict, Field

from app.domain.semantics.domain_model import SafeShortStr, SemanticStrictModel
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import ControlRecord, assert_finite_nested
from app.domain.sim_engine.effects import (
    ComponentSnapshot,
    RelationshipSnapshot,
    SimulationWorldState,
)
from app.domain.sim_engine.events import SimulationRunResult
from app.domain.sim_engine.propagation import (
    PropagationEngine,
    PropagationResult,
    TerminationStatus,
)
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailureDomainSpec,
)
from app.domain.sim_engine.rules import TransitionRule

TRACE_SCHEMA_VERSION = "1.0.0"
DEFAULT_MAX_TRACE_ENTRIES = 5000


class TraceEntryStatus(str, Enum):
    EXECUTED = "EXECUTED"
    DEGRADED = "DEGRADED"
    ABSORBED_BY_RESILIENCE = "ABSORBED_BY_RESILIENCE"
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class UncertaintyVariantKind(str, Enum):
    CONFIRMED_CONSERVATIVE = "confirmed_conservative"
    OPTIMISTIC = "optimistic"
    PESSIMISTIC = "pessimistic"
    EXPLICITLY_ASSUMED = "explicitly_assumed"
    USER_DEFINED = "user_defined"


def compute_transition_id(
    *,
    rule_id: str | None,
    rule_version: str | None,
    source_component_uid: str | None,
    target_component_uid: str,
    relationship_type: str | None,
    trigger_event_type: str,
    affected_dimension: str | None,
) -> str:
    """Stable deterministic transition identifier for shared-transition deduplication (PORT-07, PROB-13)."""
    material = json.dumps(
        {
            "rule_id": rule_id or "",
            "rule_version": rule_version or "",
            "source": source_component_uid or "",
            "target": target_component_uid,
            "rel_type": relationship_type or "",
            "event_type": trigger_event_type,
            "dim": affected_dimension or "",
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "tr_" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class TraceStepEntry(SemanticStrictModel):
    """Formal explainability record for one transition, propagation hop, or blocked/indeterminate check (SIM-ENG-22)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    step_index: int
    transition_id: str
    trigger_event_id: str
    trigger_event_type: str
    parent_event_id: str | None = None
    secondary_event_ids: tuple[str, ...] = ()
    sim_time_ms: Decimal = Decimal("0")

    rule_id: str | None = None
    rule_version: str | None = None
    required_profile_capabilities: tuple[str, ...] = ()

    source_component_uid: str | None = None
    target_component_uid: str
    relationship_id: str | None = None
    relationship_type: str | None = None
    relationship_contract: str | None = None

    before_state: dict[str, str] = Field(default_factory=dict)
    after_state: dict[str, str] = Field(default_factory=dict)
    before_capabilities: dict[str, str] = Field(default_factory=dict)
    after_capabilities: dict[str, str] = Field(default_factory=dict)

    conditions_satisfied: tuple[str, ...] = ()
    conditions_unsatisfied: tuple[str, ...] = ()
    conditions_unknown: tuple[str, ...] = ()

    applied_controls: tuple[str, ...] = ()
    assumptions_applied: tuple[str, ...] = ()
    missing_inputs: tuple[str, ...] = ()
    execution_status: TraceEntryStatus
    rationale: str = ""


class SimulationTrace(SemanticStrictModel):
    """Complete serializable SimulationTrace contract (SIM-ENG-22, PORT-07, PROB-13)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    schema_version: str = TRACE_SCHEMA_VERSION
    trace_id: str
    variant_kind: UncertaintyVariantKind = UncertaintyVariantKind.CONFIRMED_CONSERVATIVE
    is_hypothetical_variant: bool = False
    termination_status: TerminationStatus = TerminationStatus.FIXED_POINT
    max_trace_entries: int = DEFAULT_MAX_TRACE_ENTRIES
    truncated: bool = False

    entries: tuple[TraceStepEntry, ...] = ()
    assumptions_ledger: tuple[str, ...] = ()
    missing_inputs_summary: tuple[str, ...] = ()
    unique_transition_ids: tuple[str, ...] = ()

    def causal_chain_for_component(self, component_uid: str) -> tuple[TraceStepEntry, ...]:
        """Reconstruct the full causal chain leading to all executed/degraded changes on component_uid."""
        executed_entries = [
            e
            for e in self.entries
            if e.execution_status in (TraceEntryStatus.EXECUTED, TraceEntryStatus.DEGRADED)
        ]
        by_target: dict[str, list[TraceStepEntry]] = defaultdict(list)
        for entry in executed_entries:
            by_target[entry.target_component_uid].append(entry)

        if component_uid not in by_target:
            return ()

        chain_set: dict[tuple[int, str, str], TraceStepEntry] = {}
        queue: deque[str] = deque([component_uid])
        visited_targets: set[str] = set()

        while queue:
            cur = queue.popleft()
            if cur in visited_targets:
                continue
            visited_targets.add(cur)
            for entry in by_target.get(cur, ()):
                chain_set[(entry.step_index, entry.transition_id, entry.target_component_uid)] = entry
                if (
                    entry.source_component_uid
                    and entry.source_component_uid != cur
                    and entry.source_component_uid not in visited_targets
                ):
                    queue.append(entry.source_component_uid)

        return tuple(chain_set[k] for k in sorted(chain_set.keys()))

    def to_json(self) -> str:
        return self.model_dump_json()

    @classmethod
    def from_json(cls, raw: str) -> "SimulationTrace":
        return cls.model_validate_json(raw)


def _compute_trace_id(entries: list[TraceStepEntry], variant_kind: UncertaintyVariantKind) -> str:
    payload = [
        (e.step_index, e.transition_id, e.target_component_uid, e.execution_status.value)
        for e in entries
    ]
    raw = json.dumps({"variant": variant_kind.value, "steps": payload}, separators=(",", ":"))
    return "trace_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def build_trace_from_propagation(
    result: PropagationResult,
    *,
    variant_kind: UncertaintyVariantKind = UncertaintyVariantKind.CONFIRMED_CONSERVATIVE,
    extra_assumptions: Iterable[str] = (),
    max_trace_entries: int = DEFAULT_MAX_TRACE_ENTRIES,
) -> SimulationTrace:
    """Convert a PropagationResult into a full SimulationTrace with stable transition_ids."""
    is_hyp = variant_kind != UncertaintyVariantKind.CONFIRMED_CONSERVATIVE
    status_map: dict[str, TraceEntryStatus] = {
        "PROPAGATED": TraceEntryStatus.EXECUTED,
        "RULE_EXECUTED": TraceEntryStatus.EXECUTED,
        "DEGRADED": TraceEntryStatus.DEGRADED,
        "ABSORBED_BY_RESILIENCE": TraceEntryStatus.ABSORBED_BY_RESILIENCE,
        "BLOCKED": TraceEntryStatus.BLOCKED,
        "INDETERMINATE": TraceEntryStatus.INDETERMINATE,
        "DOES_NOT_PROPAGATE": TraceEntryStatus.NOT_APPLICABLE,
    }

    entries: list[TraceStepEntry] = []
    assumptions: list[str] = list(extra_assumptions)
    missing_all: list[str] = []
    truncated = False

    for idx, rec in enumerate(result.records):
        if len(entries) >= max_trace_entries:
            truncated = True
            break
        exec_status = status_map[rec.outcome]
        tr_id = compute_transition_id(
            rule_id=rec.rule_id or (f"contract.{rec.relationship_type}" if rec.relationship_type else "propagation"),
            rule_version=rec.rule_version or "1.0.0",
            source_component_uid=rec.source_component_uid,
            target_component_uid=rec.target_component_uid,
            relationship_type=rec.relationship_type,
            trigger_event_type=rec.event_class.value,
            affected_dimension=rec.affected_dimension,
        )
        before_st = {rec.affected_dimension: rec.before_value} if (rec.affected_dimension and rec.before_value) else {}
        after_st = {rec.affected_dimension: rec.after_value} if (rec.affected_dimension and rec.after_value) else {}

        cond_sat: list[str] = []
        cond_unsat: list[str] = []
        cond_unk: list[str] = []
        if exec_status in (TraceEntryStatus.EXECUTED, TraceEntryStatus.DEGRADED):
            cond_sat.append(rec.contract_summary or rec.rationale or "preconditions_satisfied")
        elif exec_status == TraceEntryStatus.BLOCKED:
            cond_unsat.append(rec.rationale or "blocked_by_control_or_precondition")
        elif exec_status == TraceEntryStatus.INDETERMINATE:
            cond_unk.extend(rec.missing_inputs or ("unknown_condition",))

        assumptions.extend(rec.assumptions_applied)
        missing_all.extend(rec.missing_inputs)

        entries.append(
            TraceStepEntry(
                step_index=rec.step_index,
                transition_id=tr_id,
                trigger_event_id=f"evt_prop_{rec.step_index}_{idx}",
                trigger_event_type=rec.event_class.value,
                sim_time_ms=rec.sim_time_ms,
                rule_id=rec.rule_id or (f"contract.{rec.relationship_type}" if rec.relationship_type else None),
                rule_version=rec.rule_version or "1.0.0",
                required_profile_capabilities=rec.required_capabilities,
                source_component_uid=rec.source_component_uid,
                target_component_uid=rec.target_component_uid,
                relationship_id=rec.relationship_id,
                relationship_type=rec.relationship_type,
                relationship_contract=rec.contract_summary,
                before_state=before_st,
                after_state=after_st,
                conditions_satisfied=tuple(cond_sat),
                conditions_unsatisfied=tuple(cond_unsat),
                conditions_unknown=tuple(cond_unk),
                applied_controls=rec.applied_controls,
                assumptions_applied=rec.assumptions_applied,
                missing_inputs=rec.missing_inputs,
                execution_status=exec_status,
                rationale=rec.rationale,
            )
        )

    unique_tr = tuple(dict.fromkeys(e.transition_id for e in entries))
    return SimulationTrace(
        trace_id=_compute_trace_id(entries, variant_kind),
        variant_kind=variant_kind,
        is_hypothetical_variant=is_hyp,
        termination_status=result.termination_status,
        max_trace_entries=max_trace_entries,
        truncated=truncated,
        entries=tuple(entries),
        assumptions_ledger=tuple(dict.fromkeys(assumptions)),
        missing_inputs_summary=tuple(dict.fromkeys(missing_all)),
        unique_transition_ids=unique_tr,
    )


def build_trace_from_engine_run(
    result: SimulationRunResult,
    *,
    rules_by_id: dict[str, TransitionRule] | None = None,
    variant_kind: UncertaintyVariantKind = UncertaintyVariantKind.CONFIRMED_CONSERVATIVE,
    extra_assumptions: Iterable[str] = (),
    max_trace_entries: int = DEFAULT_MAX_TRACE_ENTRIES,
) -> SimulationTrace:
    """Convert a SimulationEngine SimulationRunResult into a full structured SimulationTrace."""
    is_hyp = variant_kind != UncertaintyVariantKind.CONFIRMED_CONSERVATIVE
    rule_lookup = rules_by_id or {}

    entries: list[TraceStepEntry] = []
    assumptions: list[str] = list(extra_assumptions)
    missing_all: list[str] = []
    truncated = False

    for step in result.trace:
        event_by_id = {e.event_id: e for e in step.events}
        deltas_by_rule_comp: dict[tuple[str | None, str], list[Any]] = defaultdict(list)
        for delta in step.applied_deltas:
            deltas_by_rule_comp[(delta.rule_id, delta.component_uid)].append(delta)

        for rep in step.rule_reports:
            if len(entries) >= max_trace_entries:
                truncated = True
                break
            if rep.evaluation.status.value == "NOT_APPLICABLE":
                continue

            matched_evt = next(
                (e for e in step.events if e.target_component_uid == rep.component_uid),
                step.events[0] if step.events else None,
            )
            evt_id = matched_evt.event_id if matched_evt else f"step_{step.step_index}"
            evt_type = matched_evt.event_type if matched_evt else "unknown"
            parent_evt_id = matched_evt.parent_event_id if matched_evt else None
            src_uid = matched_evt.source_component_uid if matched_evt else rep.component_uid

            step_deltas = deltas_by_rule_comp.get((rep.rule_id, rep.component_uid), [])
            before_st: dict[str, str] = {}
            after_st: dict[str, str] = {}
            before_caps: dict[str, str] = {}
            after_caps: dict[str, str] = {}
            for d in step_deltas:
                if d.target_kind == "dimension":
                    before_st[d.target_name] = str(d.before_value)
                    after_st[d.target_name] = str(d.after_value)
                elif d.target_kind == "capability":
                    before_caps[d.target_name] = str(d.before_value)
                    after_caps[d.target_name] = str(d.after_value)

            if rep.decision.should_execute:
                exec_status = TraceEntryStatus.EXECUTED
            elif rep.evaluation.status.value == "BLOCKED":
                exec_status = TraceEntryStatus.BLOCKED
            elif rep.evaluation.status.value == "INDETERMINATE":
                exec_status = TraceEntryStatus.INDETERMINATE
            else:
                exec_status = TraceEntryStatus.NOT_APPLICABLE

            rule_obj = rule_lookup.get(rep.rule_id)
            req_caps = rule_obj.required_actor_capabilities if rule_obj else ()
            tr_id = compute_transition_id(
                rule_id=rep.rule_id,
                rule_version=rep.rule_version,
                source_component_uid=src_uid,
                target_component_uid=rep.component_uid,
                relationship_type=None,
                trigger_event_type=evt_type,
                affected_dimension=sorted(after_st.keys())[0] if after_st else None,
            )
            step_assumptions: list[str] = []
            if rep.evaluation.assumption_applied:
                step_assumptions.append(
                    f"policy={rep.evaluation.policy.value} on {rep.rule_id} ({', '.join(rep.evaluation.missing_inputs)})"
                )
            assumptions.extend(step_assumptions)
            missing_all.extend(rep.evaluation.missing_inputs)

            entries.append(
                TraceStepEntry(
                    step_index=step.step_index,
                    transition_id=tr_id,
                    trigger_event_id=evt_id,
                    trigger_event_type=evt_type,
                    parent_event_id=parent_evt_id,
                    secondary_event_ids=step.scheduled_followup_event_ids,
                    sim_time_ms=step.sim_time_ms,
                    rule_id=rep.rule_id,
                    rule_version=rep.rule_version,
                    required_profile_capabilities=req_caps,
                    source_component_uid=src_uid,
                    target_component_uid=rep.component_uid,
                    before_state=before_st,
                    after_state=after_st,
                    before_capabilities=before_caps,
                    after_capabilities=after_caps,
                    conditions_satisfied=(rep.evaluation.rationale,) if exec_status == TraceEntryStatus.EXECUTED else (),
                    conditions_unsatisfied=(rep.evaluation.rationale,) if exec_status == TraceEntryStatus.BLOCKED else (),
                    conditions_unknown=rep.evaluation.missing_inputs if exec_status == TraceEntryStatus.INDETERMINATE else (),
                    assumptions_applied=tuple(step_assumptions),
                    missing_inputs=rep.evaluation.missing_inputs,
                    execution_status=exec_status,
                    rationale=rep.decision.reason or rep.evaluation.rationale,
                )
            )
        # Also ensure event_by_id referenced cleanly for delayed/revert steps without rule_reports
        if not step.rule_reports and step.applied_deltas and not truncated:
            for d in step.applied_deltas:
                if len(entries) >= max_trace_entries:
                    truncated = True
                    break
                ev = event_by_id.get(d.event_id)
                ev_type = ev.event_type if ev else step.phase
                tr_id = compute_transition_id(
                    rule_id=d.rule_id or step.phase,
                    rule_version="1.0.0",
                    source_component_uid=ev.source_component_uid if ev else d.component_uid,
                    target_component_uid=d.component_uid,
                    relationship_type=None,
                    trigger_event_type=ev_type,
                    affected_dimension=d.target_name if d.target_kind == "dimension" else None,
                )
                entries.append(
                    TraceStepEntry(
                        step_index=step.step_index,
                        transition_id=tr_id,
                        trigger_event_id=d.event_id,
                        trigger_event_type=ev_type,
                        parent_event_id=ev.parent_event_id if ev else None,
                        sim_time_ms=step.sim_time_ms,
                        rule_id=d.rule_id,
                        rule_version="1.0.0",
                        source_component_uid=ev.source_component_uid if ev else d.component_uid,
                        target_component_uid=d.component_uid,
                        before_state={d.target_name: str(d.before_value)} if d.target_kind == "dimension" else {},
                        after_state={d.target_name: str(d.after_value)} if d.target_kind == "dimension" else {},
                        before_capabilities={d.target_name: str(d.before_value)} if d.target_kind == "capability" else {},
                        after_capabilities={d.target_name: str(d.after_value)} if d.target_kind == "capability" else {},
                        execution_status=TraceEntryStatus.EXECUTED,
                        rationale=f"Committed {step.phase} delta on {d.component_uid}.{d.target_name}.",
                    )
                )

    unique_tr = tuple(dict.fromkeys(e.transition_id for e in entries))
    return SimulationTrace(
        trace_id=_compute_trace_id(entries, variant_kind),
        variant_kind=variant_kind,
        is_hypothetical_variant=is_hyp,
        termination_status=TerminationStatus.QUEUE_EMPTY,
        max_trace_entries=max_trace_entries,
        truncated=truncated,
        entries=tuple(entries),
        assumptions_ledger=tuple(dict.fromkeys(assumptions)),
        missing_inputs_summary=tuple(dict.fromkeys(missing_all)),
        unique_transition_ids=unique_tr,
    )


# ---------------------------------------------------------------------------
# Causal path analysis (SIM-ENG-23)
# ---------------------------------------------------------------------------


class CausalPath(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    path_id: str
    root_component_uid: str
    target_component_uid: str
    component_uids: tuple[str, ...]
    transition_ids: tuple[str, ...]
    relationship_types: tuple[str, ...]


class CausalPathAnalysis(SemanticStrictModel):
    """Structured propagation graph, alternative paths, cut vertices, controls, and missing-data blockers."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    root_components: tuple[str, ...] = ()
    impacted_components: tuple[str, ...] = ()
    paths: tuple[CausalPath, ...] = ()
    alternative_paths_by_target: dict[str, tuple[CausalPath, ...]] = Field(default_factory=dict)
    critical_cut_vertices: tuple[str, ...] = ()
    bottleneck_controls: tuple[str, ...] = ()
    blocking_conditions: tuple[str, ...] = ()
    missing_data_blockers: tuple[str, ...] = ()
    shared_transition_ids: tuple[str, ...] = ()


def analyze_causal_paths(
    trace: SimulationTrace,
    *,
    max_depth: int = 8,
    max_paths_per_target: int = 10,
    max_expansions: int = 2000,
) -> CausalPathAnalysis:
    """Analyze a SimulationTrace to extract causal paths, alternative paths, cut vertices, controls, and gaps."""
    adj: dict[str, list[TraceStepEntry]] = defaultdict(list)
    targets_hit: set[str] = set()
    sources_seen: set[str] = set()
    blocking_controls: set[str] = set()
    blocking_reasons: list[str] = []
    missing_blockers: list[str] = []

    for entry in trace.entries:
        if entry.execution_status in (TraceEntryStatus.EXECUTED, TraceEntryStatus.DEGRADED):
            targets_hit.add(entry.target_component_uid)
            if entry.source_component_uid and entry.source_component_uid != entry.target_component_uid:
                sources_seen.add(entry.source_component_uid)
                adj[entry.source_component_uid].append(entry)
        elif entry.execution_status == TraceEntryStatus.BLOCKED:
            blocking_controls.update(entry.applied_controls)
            if entry.rationale:
                blocking_reasons.append(f"{entry.target_component_uid}: {entry.rationale}")
        elif entry.execution_status == TraceEntryStatus.INDETERMINATE:
            missing_blockers.extend(entry.missing_inputs)

    for src in adj:
        adj[src].sort(key=lambda e: (e.target_component_uid, e.step_index, e.transition_id))

    roots = sorted(sources_seen - targets_hit) or sorted(sources_seen)
    all_paths: list[CausalPath] = []
    paths_by_target: dict[str, list[CausalPath]] = defaultdict(list)
    seen_path_sigs: set[tuple[str, ...]] = set()
    expansions = 0

    for root in roots:
        queue: deque[tuple[str, list[str], list[str], list[str]]] = deque([(root, [root], [], [])])
        while queue and expansions < max_expansions:
            cur, node_path, tr_path, rel_path = queue.popleft()
            expansions += 1
            if len(node_path) > 1 and cur in targets_hit:
                sig = tuple(node_path)
                if sig not in seen_path_sigs and len(paths_by_target[cur]) < max_paths_per_target:
                    seen_path_sigs.add(sig)
                    cp = CausalPath(
                        path_id=f"cp_{len(all_paths) + 1:03d}",
                        root_component_uid=root,
                        target_component_uid=cur,
                        component_uids=sig,
                        transition_ids=tuple(tr_path),
                        relationship_types=tuple(rel_path),
                    )
                    all_paths.append(cp)
                    paths_by_target[cur].append(cp)
            if len(node_path) - 1 >= max_depth:
                continue
            for edge_entry in adj.get(cur, ()):
                nxt = edge_entry.target_component_uid
                if nxt in node_path:
                    continue
                queue.append(
                    (
                        nxt,
                        [*node_path, nxt],
                        [*tr_path, edge_entry.transition_id],
                        [*rel_path, edge_entry.relationship_type or edge_entry.trigger_event_type],
                    )
                )

    # Identify cut vertices (intermediate/root nodes present on EVERY causal path to a given impacted target)
    cut_vertices: set[str] = set()
    for t_paths in paths_by_target.values():
        if not t_paths:
            continue
        common_nodes = set(t_paths[0].component_uids[:-1])
        for p in t_paths[1:]:
            common_nodes &= set(p.component_uids[:-1])
        # Cut vertices are chokepoints strictly upstream of target
        cut_vertices.update(common_nodes)

    transition_usage: dict[str, int] = defaultdict(int)
    for cp in all_paths:
        for tid in set(cp.transition_ids):
            transition_usage[tid] += 1
    shared_transitions = tuple(sorted(tid for tid, cnt in transition_usage.items() if cnt >= 2))

    return CausalPathAnalysis(
        root_components=tuple(roots),
        impacted_components=tuple(sorted(targets_hit)),
        paths=tuple(all_paths),
        alternative_paths_by_target={k: tuple(v) for k, v in sorted(paths_by_target.items())},
        critical_cut_vertices=tuple(sorted(cut_vertices)),
        bottleneck_controls=tuple(sorted(blocking_controls)),
        blocking_conditions=tuple(dict.fromkeys(blocking_reasons)),
        missing_data_blockers=tuple(dict.fromkeys(missing_blockers)),
        shared_transition_ids=shared_transitions,
    )


# ---------------------------------------------------------------------------
# Uncertainty variant analysis: optimistic, pessimistic, explicitly_assumed, user_defined (SIM-ENG-24)
# ---------------------------------------------------------------------------


class AssumptionOverride(SemanticStrictModel):
    """Explicit user/analyst assumption applied ONLY on an isolated hypothetical variant world."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True, arbitrary_types_allowed=True)

    target_kind: Literal["component_property", "component_quantity", "control", "relationship_property"]
    component_uid: str | None = Field(default=None, min_length=1, max_length=64)
    relationship_id: str | None = Field(default=None, min_length=1, max_length=100)
    key: str = Field(min_length=1, max_length=64)
    assumed_value: Any
    justification: SafeShortStr


class VariantRunOutcome(SemanticStrictModel):
    """Result of one uncertainty variant carrying explicit hypothetical flag and assumption ledger."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    variant_kind: UncertaintyVariantKind
    variant_label: str
    is_hypothetical_variant: bool
    policy_used: UnknownDataPolicy
    assumptions_ledger: tuple[str, ...] = ()
    impacted_component_uids: tuple[str, ...] = ()
    final_world: SimulationWorldState
    trace: SimulationTrace
    causal_analysis: CausalPathAnalysis


class UncertaintyVariantReport(SemanticStrictModel):
    """Side-by-side comparison of confirmed conservative state vs hypothetical uncertainty variants."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    confirmed: VariantRunOutcome
    optimistic: VariantRunOutcome
    pessimistic: VariantRunOutcome
    additional_variants: tuple[VariantRunOutcome, ...] = ()
    uncertainty_delta_components: tuple[str, ...] = ()
    summary_rationale: str = ""


def _apply_assumption_overrides(
    world: SimulationWorldState,
    overrides: Iterable[AssumptionOverride],
) -> tuple[SimulationWorldState, tuple[str, ...]]:
    """Return a NEW isolated SimulationWorldState with explicit assumptions applied (never mutates baseline)."""
    comp_map = dict(world.components)
    rel_list = list(world.relationships)
    ledger: list[str] = []

    for ov in overrides:
        assert_finite_nested(ov.assumed_value, field_name=f"assumption.{ov.key}")
        if ov.target_kind == "component_property" and ov.component_uid in comp_map:
            c = comp_map[ov.component_uid]
            new_props = copy.deepcopy(c.properties)
            new_props[ov.key] = copy.deepcopy(ov.assumed_value)
            comp_map[ov.component_uid] = ComponentSnapshot(
                state=c.state,
                category=c.category,
                tags=c.tags,
                properties=new_props,
                quantities=c.quantities,
                controls=c.controls,
            )
            ledger.append(
                f"Assumed {ov.component_uid}.properties.{ov.key}={ov.assumed_value!r} ({ov.justification})"
            )
        elif ov.target_kind == "component_quantity" and ov.component_uid in comp_map:
            c = comp_map[ov.component_uid]
            if isinstance(ov.assumed_value, QuantityValue):
                new_qs = dict(c.quantities)
                new_qs[ov.key] = ov.assumed_value
                comp_map[ov.component_uid] = ComponentSnapshot(
                    state=c.state,
                    category=c.category,
                    tags=c.tags,
                    properties=c.properties,
                    quantities=new_qs,
                    controls=c.controls,
                )
                ledger.append(
                    f"Assumed {ov.component_uid}.quantities.{ov.key}={ov.assumed_value.value} {ov.assumed_value.unit} ({ov.justification})"
                )
        elif ov.target_kind == "control" and ov.component_uid in comp_map:
            c = comp_map[ov.component_uid]
            if isinstance(ov.assumed_value, ControlRecord):
                new_ctrls = dict(c.controls)
                new_ctrls[ov.key] = ov.assumed_value
                comp_map[ov.component_uid] = ComponentSnapshot(
                    state=c.state,
                    category=c.category,
                    tags=c.tags,
                    properties=c.properties,
                    quantities=c.quantities,
                    controls=new_ctrls,
                )
                ledger.append(
                    f"Assumed {ov.component_uid}.controls.{ov.key}={ov.assumed_value.active.value} ({ov.justification})"
                )
        elif ov.target_kind == "relationship_property" and ov.relationship_id:
            for idx, rel in enumerate(rel_list):
                if rel.relationship_id == ov.relationship_id:
                    new_props = copy.deepcopy(rel.properties)
                    new_props[ov.key] = copy.deepcopy(ov.assumed_value)
                    rel_list[idx] = RelationshipSnapshot(
                        relationship_id=rel.relationship_id,
                        source_uid=rel.source_uid,
                        target_uid=rel.target_uid,
                        type_key=rel.type_key,
                        properties=new_props,
                    )
                    ledger.append(
                        f"Assumed relationship.{ov.relationship_id}.{ov.key}={ov.assumed_value!r} ({ov.justification})"
                    )
                    break

    next_world = SimulationWorldState(
        components=comp_map,
        relationships=tuple(rel_list),
        actor=world.actor,
        context=world.context,
        unit_convention=world.unit_convention,
    )
    return next_world, tuple(ledger)


def _impacted_uids(initial_world: SimulationWorldState, final_world: SimulationWorldState) -> tuple[str, ...]:
    impacted: list[str] = []
    for uid in sorted(final_world.components.keys()):
        if uid not in initial_world.components:
            continue
        if final_world.components[uid].state != initial_world.components[uid].state:
            impacted.append(uid)
    return tuple(impacted)


def run_uncertainty_variants(
    world: SimulationWorldState,
    *,
    initial_trigger_uids: Iterable[str],
    event_class: EventClass = EventClass.AVAILABILITY_LOSS,
    dependency_groups: Iterable[DependencyGroupSpec] = (),
    failover_contracts: Iterable[FailoverContract] = (),
    explicit_domains: Iterable[FailureDomainSpec] = (),
    explicit_assumptions: Iterable[AssumptionOverride] = (),
    user_defined_variants: Iterable[tuple[str, UnknownDataPolicy, tuple[AssumptionOverride, ...]]] = (),
) -> UncertaintyVariantReport:
    """Execute confirmed conservative baseline alongside optimistic, pessimistic, and explicit/user variants."""
    triggers = tuple(initial_trigger_uids)
    groups = tuple(dependency_groups)
    failovers = tuple(failover_contracts)
    domains = tuple(explicit_domains)

    def _run_one(
        v_kind: UncertaintyVariantKind,
        label: str,
        policy: UnknownDataPolicy,
        v_world: SimulationWorldState,
        extra_assumptions: tuple[str, ...] = (),
    ) -> VariantRunOutcome:
        eng = PropagationEngine(unknown_data_policy=policy)
        prop_res = eng.propagate(
            v_world,
            initial_trigger_uids=triggers,
            event_class=event_class,
            dependency_groups=groups,
            failover_contracts=failovers,
            explicit_domains=domains,
        )
        trace = build_trace_from_propagation(
            prop_res,
            variant_kind=v_kind,
            extra_assumptions=extra_assumptions,
        )
        causal = analyze_causal_paths(trace)
        return VariantRunOutcome(
            variant_kind=v_kind,
            variant_label=label,
            is_hypothetical_variant=(v_kind != UncertaintyVariantKind.CONFIRMED_CONSERVATIVE),
            policy_used=policy,
            assumptions_ledger=trace.assumptions_ledger,
            impacted_component_uids=_impacted_uids(v_world, prop_res.final_world),
            final_world=prop_res.final_world,
            trace=trace,
            causal_analysis=causal,
        )

    confirmed = _run_one(
        UncertaintyVariantKind.CONFIRMED_CONSERVATIVE,
        "Confirmed (Conservative / Indeterminate)",
        UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
        world,
    )
    optimistic = _run_one(
        UncertaintyVariantKind.OPTIMISTIC,
        "Optimistic Hypothetical Variant",
        UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE,
        world,
        extra_assumptions=("variant_policy=optimistic_assume_safe (unknown inputs treated as non-propagating)",),
    )
    pessimistic = _run_one(
        UncertaintyVariantKind.PESSIMISTIC,
        "Pessimistic Hypothetical Variant",
        UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED,
        world,
        extra_assumptions=("variant_policy=pessimistic_assume_exposed (unknown inputs treated as propagating)",),
    )

    extra_outcomes: list[VariantRunOutcome] = []
    explicit_list = list(explicit_assumptions)
    if explicit_list:
        assumed_world, ov_ledger = _apply_assumption_overrides(world, explicit_list)
        extra_outcomes.append(
            _run_one(
                UncertaintyVariantKind.EXPLICITLY_ASSUMED,
                "Explicitly Assumed Hypothetical Variant",
                UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
                assumed_world,
                extra_assumptions=ov_ledger,
            )
        )

    for label, u_policy, u_overrides in user_defined_variants:
        u_world, u_ledger = _apply_assumption_overrides(world, u_overrides)
        extra_outcomes.append(
            _run_one(
                UncertaintyVariantKind.USER_DEFINED,
                label,
                u_policy,
                u_world,
                extra_assumptions=(f"user_defined_policy={u_policy.value}", *u_ledger),
            )
        )

    delta_comps = sorted(
        (set(pessimistic.impacted_component_uids) ^ set(optimistic.impacted_component_uids))
        | (set(pessimistic.impacted_component_uids) ^ set(confirmed.impacted_component_uids))
    )
    rationale = (
        f"Confirmed impacted={len(confirmed.impacted_component_uids)}, "
        f"optimistic={len(optimistic.impacted_component_uids)}, "
        f"pessimistic={len(pessimistic.impacted_component_uids)}, "
        f"uncertainty-sensitive components={len(delta_comps)}."
    )
    return UncertaintyVariantReport(
        confirmed=confirmed,
        optimistic=optimistic,
        pessimistic=pessimistic,
        additional_variants=tuple(extra_outcomes),
        uncertainty_delta_components=tuple(delta_comps),
        summary_rationale=rationale,
    )


__all__ = [
    "DEFAULT_MAX_TRACE_ENTRIES",
    "TRACE_SCHEMA_VERSION",
    "AssumptionOverride",
    "CausalPath",
    "CausalPathAnalysis",
    "SimulationTrace",
    "TraceEntryStatus",
    "TraceStepEntry",
    "UncertaintyVariantKind",
    "UncertaintyVariantReport",
    "VariantRunOutcome",
    "analyze_causal_paths",
    "build_trace_from_engine_run",
    "build_trace_from_propagation",
    "compute_transition_id",
    "run_uncertainty_variants",
]
