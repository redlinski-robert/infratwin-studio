"""Failure Propagation Strategy Pattern, Model Registry, and 3 concrete propagation models:

1. `deterministic_bfs`: Deterministic Cascade (BFS) — default backward-compatible propagation model.
2. `weighted_cascade`: Weighted Dependency Cascade — continuous partial degradation [0, 1] with
   Maximum / Capped Sum / Multiplicative Complement aggregation and cycle-safe fixed-point iteration.
3. `linear_threshold`: Linear Threshold Cascade — classical LTM and extended infrastructure variant
   with cumulative weighted impacts, degradation/failure thresholds, optional non-hard normalization,
   and full explainability.

Architecture note for Stage 2 extensibility (Section 18):
- New propagation algorithms (e.g. Motter–Lai Load Redistribution, Independent Cascade, Hybrid
  Cascade) subclass `FailurePropagationStrategy` and register in `PropagationModelRegistry`.
- Simulation execution modes (Monte Carlo, Discrete Event Simulation) should be implemented as
  outer execution drivers wrapping any `FailurePropagationStrategy`, not as competing strategies.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
import hashlib
import heapq
import time
from typing import Any

from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
)
from app.domain.sim_engine.failure_modes import FailureDomain
from app.domain.sim_engine.failure_propagation.dimensions import (
    derive_final_component_dimensions,
    initial_component_dimensions,
)
from app.domain.sim_engine.failure_propagation.models import (
    DEFAULT_RELATION_TYPE_WEIGHTS,
    STRUCTURAL_HARD_REL_TYPES,
    AggregationMethod,
    CausalEdgeRecord,
    ComponentPropagationDetail,
    ConfigValueOrigin,
    ContributingDependency,
    ConvergenceReport,
    DependencyGroupOutcome,
    FailureNodeStatus,
    IterationSnapshot,
    PropagationModelDescriptor,
    ResilienceEvaluationDetail,
    StrategyExecutionOutput,
    ThresholdEvaluationDetail,
)
from app.domain.sim_engine.failure_propagation.resilience_rules import (
    evaluate_consumer_dependency_groups,
    evaluate_provider_resilience,
)
from app.domain.sim_engine.failure_propagation.topology import (
    IndexedCausalEdge,
    PropagationRunContext,
    SharedFailureTopology,
    resolve_component_thresholds,
    resolve_edge_weight,
)

_EPS = 1e-12
_FAILED_STATES = frozenset({"failed_direct", "failed_cascade"})
_PROPAGATING_STATES = frozenset({"failed_direct", "failed_cascade", "degraded"})


def _node_state_token(cid: str, st: str, deg: float) -> int:
    """128-bit commutative Zobrist token for O(1) incremental oscillation detection."""
    if st == "healthy" and deg <= 0.0:
        return 0
    return int.from_bytes(
        hashlib.blake2b(f"{cid}|{st}|{round(deg, 6)}".encode("utf-8"), digest_size=16).digest(),
        "little",
    )


def _aggregate_impacts(impacts: list[float], method: AggregationMethod) -> float:
    """Aggregate current dependency impacts in [0, 1] without historical double-counting."""
    if not impacts:
        return 0.0
    if method == "maximum":
        return max(impacts)
    if method == "capped_sum":
        return min(1.0, sum(impacts))
    # Multiplicative complement: algebraic diminishing-returns operator (NOT true failure probability).
    surv = 1.0
    for val in impacts:
        clamped = max(0.0, min(1.0, val))
        surv *= 1.0 - clamped
    return max(0.0, min(1.0, 1.0 - surv))


def _direct_extra_notes(node, failure_mode_code: str) -> list[str]:
    notes: list[str] = []
    rstack = node.properties.get("runtime_stack")
    if failure_mode_code == "network_partition" and isinstance(rstack, list):
        if any(isinstance(i, dict) and i.get("key") == "mnesia" and i.get("enabled", True) for i in rstack):
            notes.append("ryzyko split-brain bazy metadanych Mnesia")
    bp = node.properties.get("logical_blueprint")
    if failure_mode_code in ("crash_outage", "hardware_destruction") and isinstance(bp, dict):
        bp_nodes = bp.get("nodes") if isinstance(bp.get("nodes"), list) else []
        classic_q = sum(
            1
            for bn in bp_nodes
            if isinstance(bn, dict)
            and bn.get("kind") == "queue"
            and isinstance(bn.get("config"), dict)
            and bn["config"].get("queue_type") == "classic"
        )
        if classic_q > 0:
            notes.append(f"{classic_q} kol. classic narażonych na utratę wiadomości w locie")
    return notes


def _collect_direct_required_property_checks(
    topology: SharedFailureTopology,
    ctx: PropagationRunContext,
    record_indeterminate,
) -> None:
    mode_def = ctx.failure_mode_def
    for cid in ctx.direct_failure_ids:
        for req_prop in mode_def.required_properties:
            if topology.nodes[cid].properties.get(req_prop) is None:
                record_indeterminate(
                    cid,
                    f"failure_mode.{mode_def.legacy_key}.required_property",
                    req_prop,
                    f"Missing required property '{req_prop}' on '{topology.nodes[cid].name}' for mode '{mode_def.legacy_key}'.",
                )


def _compute_non_availability_side_effects(
    topology: SharedFailureTopology,
    ctx: PropagationRunContext,
    state: dict[str, FailureNodeStatus],
) -> tuple[set[str], set[str], set[str]]:
    """Track secondary dimension impacts: corruption replication, lost standby/replica, lost backup."""
    corruption_impacted: set[str] = set()
    replica_or_standby_lost: set[str] = set()
    backup_lost: set[str] = set()

    if ctx.failure_mode_def.legacy_key == "data_corruption":
        # Direct sources + replicas connected via REPLICATES_TO + data-flow dependents
        q: deque[str] = deque(ctx.direct_failure_ids)
        corruption_impacted.update(ctx.direct_failure_ids)
        while q:
            cur = q.popleft()
            for re_edge in topology.replication_edges.get(cur, ()):
                if re_edge.target not in corruption_impacted:
                    corruption_impacted.add(re_edge.target)
                    q.append(re_edge.target)
            for dep_e in topology.incoming_deps.get(cur, ()):
                if dep_e.type_key in ("READS_WRITES", "READS_FROM", "WRITES_TO", "PUBLISHES_TO", "CONSUMES_FROM"):
                    if state.get(dep_e.victim_id) in _PROPAGATING_STATES and dep_e.victim_id not in corruption_impacted:
                        corruption_impacted.add(dep_e.victim_id)

    for prim_id, edges in topology.failover_edges.items():
        if any(state.get(e.target) in _FAILED_STATES for e in edges):
            replica_or_standby_lost.add(prim_id)
    for prim_id, edges in topology.replication_edges.items():
        if any(state.get(e.target) in _FAILED_STATES for e in edges):
            replica_or_standby_lost.add(prim_id)
    for src_id, targets in topology.backup_targets.items():
        if targets and all(state.get(b) in _FAILED_STATES for b in targets):
            backup_lost.add(src_id)

    return corruption_impacted, replica_or_standby_lost, backup_lost


def _build_config_provenance_summary(
    topology: SharedFailureTopology,
    ctx: PropagationRunContext,
    weight_origins: dict[str, ConfigValueOrigin],
    threshold_origins: dict[str, tuple[ConfigValueOrigin, ConfigValueOrigin]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Summarize explicit vs default configuration values and missing infrastructure warnings."""
    explicit_weights = sum(1 for o in weight_origins.values() if o == "explicit_property")
    scenario_weights = sum(1 for o in weight_origins.values() if o == "scenario_override")
    default_weights = sum(1 for o in weight_origins.values() if o in ("relation_type_default", "global_default"))

    explicit_thresholds = sum(
        1 for d_o, f_o in threshold_origins.values() if d_o == "explicit_property" or f_o == "explicit_property"
    )
    scenario_thresholds = sum(
        1 for d_o, f_o in threshold_origins.values() if d_o == "scenario_override" or f_o == "scenario_override"
    )
    default_thresholds = sum(
        1
        for d_o, f_o in threshold_origins.values()
        if d_o in ("type_default", "global_default") and f_o in ("type_default", "global_default")
    )

    warnings: list[dict[str, Any]] = []
    model_id = ctx.params.model_id
    if model_id in ("weighted_cascade", "linear_threshold") and default_weights > 0 and explicit_weights == 0:
        warnings.append(
            {
                "code": "DEFAULT_DEPENDENCY_WEIGHTS_USED",
                "severity": "info",
                "message": (
                    f"Infrastruktura nie posiada jawnych wag zależności (dependency_weight); "
                    f"dla {default_weights} relacji zastosowano domyślne wagi modelu/typów relacji."
                ),
            }
        )
    if model_id == "linear_threshold" and default_thresholds > 0 and explicit_thresholds == 0:
        warnings.append(
            {
                "code": "DEFAULT_COMPONENT_THRESHOLDS_USED",
                "severity": "info",
                "message": (
                    f"Komponenty nie posiadają indywidualnych progów (degradation_threshold / failure_threshold); "
                    f"użyto progów domyślnych scenariusza ({ctx.params.degradation_threshold:.2f} / {ctx.params.failure_threshold:.2f})."
                ),
            }
        )

    provenance = {
        "hierarchy": [
            "explicit_property",
            "scenario_override",
            "type_default",
            "relation_type_default",
            "global_default",
        ],
        "weights": {
            "explicit_property_count": explicit_weights,
            "scenario_override_count": scenario_weights,
            "default_count": default_weights,
        },
        "thresholds": {
            "explicit_property_count": explicit_thresholds,
            "scenario_override_count": scenario_thresholds,
            "default_count": default_thresholds,
        },
        "dependency_groups_count": sum(len(gs) for gs in ctx.effective_dependency_groups.values()),
    }
    return provenance, warnings


class FailurePropagationStrategy(ABC):
    """Strategy Pattern base class for all failure propagation algorithms."""

    @abstractmethod
    def descriptor(self) -> PropagationModelDescriptor:
        """Return immutable metadata and parameter schema for API & UI."""

    @abstractmethod
    def propagate(
        self,
        topology: SharedFailureTopology,
        ctx: PropagationRunContext,
    ) -> StrategyExecutionOutput:
        """Execute deterministic propagation on `topology` using isolated `ctx` without mutating inputs."""


# ===========================================================================
# Strategy 1: Deterministic Cascade (BFS) — default backward-compatible model
# ===========================================================================


class DeterministicBfsStrategy(FailurePropagationStrategy):
    """Deterministic BFS cascade preserving 100% legacy compatibility while supporting shared rules."""

    _DESCRIPTOR = PropagationModelDescriptor(
        id="deterministic_bfs",
        name="Deterministic Cascade (BFS)",
        version="1.1.0",
        short_description=(
            "Domyślny deterministyczny model kaskadowy oparty na przeszukiwaniu wszerz (BFS) z pełną obsługą "
            "reguł zależności (AND/OR/K-of-N) oraz mechanizmów HA, Failover i replikacji."
        ),
        applicability=(
            "Szybka analiza zasięgu rażenia (blast radius), weryfikacja SPOF oraz scenariuszy binarnych "
            "(awaria / degradacja / ochrona HA) bez konieczności kalibracji wag każdej relacji."
        ),
        classical_basis="Klasyczne przeszukiwanie wszerz grafu zależności (Breadth-First Search / osiągalność kaskadowa).",
        infratwin_adaptation=(
            "Rozszerzone o semantykę kierunków relacji InfraTwin (HOSTED_ON, REQUIRES, ROUTES_TO, AUTHENTICATES_VIA), "
            "domeny awarii (common-cause), reguły logiczne AND/OR/K-of-N/Active-Standby oraz wielowymiarowy stan komponentów."
        ),
        limitations=(
            "Nie agreguje skumulowanego wpływu wielu częściowo zdegradowanych zależności (brak progów skumulowanych LTM).",
            "Nie propaguje ciągłego stopnia degradacji w skali [0, 1] zależnego od siły poszczególnych relacji.",
            "Iteracja propagacji oznacza krok topologiczny (falę), a nie czas rzeczywisty w sekundach.",
        ),
        assumptions=(
            "Domyślna relacja twarda bez redundancji propaguje pełną niedostępność przy awarii zależności.",
            "Mechanizm BACKED_UP_BY chroni wyłącznie przed trwałą utratą danych (RPO), nie zatrzymuje propagacji awarii usługi.",
        ),
        default_parameters={"compatibility_mode": "standard", "max_iterations": 500},
        parameter_schema=[
            {
                "key": "compatibility_mode",
                "label": "Tryb zgodności BFS",
                "type": "enum",
                "options": ["standard", "legacy_v1"],
                "default": "standard",
                "advanced": True,
                "description": "standard = obsługuje jawne reguły AND/OR/K-of-N i rozszerzone testy odporności; legacy_v1 = czysta zgodność wsteczna.",
            }
        ],
    )

    def descriptor(self) -> PropagationModelDescriptor:
        return self._DESCRIPTOR

    def propagate(
        self,
        topology: SharedFailureTopology,
        ctx: PropagationRunContext,
    ) -> StrategyExecutionOutput:
        t0 = time.perf_counter()
        mode_def = ctx.failure_mode_def
        mode_info = mode_def.to_legacy_meta()
        failure_mode_code = mode_def.legacy_key
        is_legacy_v1 = ctx.params.compatibility_mode == "legacy_v1"

        state: dict[str, FailureNodeStatus] = {cid: "healthy" for cid in topology.node_ids}
        degradation: dict[str, float] = {cid: 0.0 for cid in topology.node_ids}
        reason: dict[str, str] = {}
        causes_by_node: dict[str, list[str]] = defaultdict(list)
        contrib_by_node: dict[str, list[ContributingDependency]] = defaultdict(list)
        groups_by_node: dict[str, list[DependencyGroupOutcome]] = {}
        resilience_by_node: dict[str, ResilienceEvaluationDetail] = {}
        protection_kind: dict[str, str] = {}
        cascade_edges: set[str] = set()
        causal_edges: list[CausalEdgeRecord] = []
        seen_causal_keys: set[tuple[str, str, str]] = set()
        edge_weights_used: dict[str, float] = {}
        weight_origins: dict[str, ConfigValueOrigin] = {}
        changed_iter: dict[str, int] = {}
        indeterminate_checks: list[dict[str, Any]] = []
        seen_indet: set[tuple[str, str, str]] = set()
        warnings: list[dict[str, Any]] = []
        seen_warnings: set[tuple[str, str]] = set()
        evaluated_edges_count = 0

        def _record_indeterminate(comp_id: str, check: str, missing_input: str, detail: str) -> None:
            key = (comp_id, check, missing_input)
            if key in seen_indet:
                return
            seen_indet.add(key)
            indeterminate_checks.append(
                {
                    "component_id": comp_id,
                    "check": check,
                    "missing_input": missing_input,
                    "status": "INDETERMINATE",
                    "detail": detail,
                }
            )

        def _add_warning(code: str, msg: str, severity: str = "warning") -> None:
            key = (code, msg)
            if key not in seen_warnings:
                seen_warnings.add(key)
                warnings.append({"code": code, "severity": severity, "message": msg})

        def _add_cause(cid: str, text: str) -> None:
            if text and text not in causes_by_node[cid]:
                causes_by_node[cid].append(text)

        def _add_causal_edge(
            edge_id: str | None,
            source_id: str,
            target_id: str,
            cause_id: str,
            victim_id: str,
            rel_type: str,
            iteration: int,
            impact: float,
            role: str,
        ) -> None:
            if not edge_id or edge_id.startswith("stack-ref:"):
                return
            k = (edge_id, cause_id, victim_id)
            if k in seen_causal_keys:
                return
            seen_causal_keys.add(k)
            causal_edges.append(
                CausalEdgeRecord(
                    edge_id=edge_id,
                    source_id=source_id,
                    target_id=target_id,
                    cause_id=cause_id,
                    victim_id=victim_id,
                    relation_type=rel_type,
                    iteration=iteration,
                    weight=1.0,
                    weight_origin="relation_type_default",
                    impact=impact,
                    role=role,  # type: ignore[arg-type]
                )
            )
            edge_weights_used[edge_id] = 1.0
            weight_origins[edge_id] = "relation_type_default"

        _collect_direct_required_property_checks(topology, ctx, _record_indeterminate)

        # Iteration 0: Direct failure sources
        deg_default = ctx.degraded_impact_pct / 100.0
        iter0_changed: list[str] = []
        iter0_transitions: list[dict[str, Any]] = []
        for cid in ctx.direct_failure_ids:
            extra_notes = _direct_extra_notes(topology.nodes[cid], failure_mode_code)
            suffix = f" [{'; '.join(extra_notes)}]" if extra_notes else ""
            if mode_info["degrade_only"] or (
                ctx.params.source_degradation is not None and ctx.params.source_degradation < 1.0
            ):
                state[cid] = "degraded"
                degradation[cid] = (
                    ctx.params.source_degradation
                    if ctx.params.source_degradation is not None
                    else (0.5 if failure_mode_code == "degradation_50pct" else deg_default)
                )
                msg = f"Bezpośrednia degradacja ({mode_info['label']}){suffix}"
            else:
                state[cid] = "failed_direct"
                degradation[cid] = 1.0
                msg = f"Bezpośrednie uszkodzenie ({mode_info['label']}){suffix}"
            reason[cid] = msg
            _add_cause(cid, msg)
            changed_iter[cid] = 0
            iter0_changed.append(cid)
            iter0_transitions.append(
                {
                    "component_id": cid,
                    "from_status": "healthy",
                    "to_status": state[cid],
                    "degradation": round(degradation[cid], 4),
                    "reason": msg,
                }
            )

        iterations: list[IterationSnapshot] = [
            IterationSnapshot(
                iteration=0,
                changed_component_ids=iter0_changed,
                max_degradation_delta=max((degradation[c] for c in iter0_changed), default=0.0),
                active_edge_ids=[],
                transitions=iter0_transitions,
            )
        ]

        # Wave-based structural / physical / common-cause BFS cascade (preserves exact legacy behavior + records waves)
        wave_num = 0
        q_wave = list(ctx.direct_failure_ids)
        while q_wave:
            next_q: list[str] = []
            wave_changed: list[str] = []
            wave_edges: list[str] = []
            wave_trans: list[dict[str, Any]] = []
            wave_max_delta = 0.0
            next_wave_idx = wave_num + 1

            for cur in q_wave:
                cur_is_degraded = state[cur] == "degraded"
                target_child_state: FailureNodeStatus = "degraded" if cur_is_degraded else "failed_cascade"
                target_child_deg = degradation[cur] if cur_is_degraded else 1.0

                for child in topology.hosted_children.get(cur, ()):
                    evaluated_edges_count += 1
                    if cur_is_degraded and not mode_def.propagates_hosted_degradation:
                        continue
                    rel_id = topology.hosted_edge_id.get((child, cur))
                    msg = (
                        f"Degradacja hosta nadrzędnego ({topology.nodes[cur].name})"
                        if cur_is_degraded
                        else f"Awaria hosta nadrzędnego ({topology.nodes[cur].name})"
                    )
                    _add_cause(child, msg)
                    contrib_by_node[child].append(
                        ContributingDependency(
                            component_id=cur,
                            component_name=topology.nodes[cur].name,
                            edge_id=rel_id,
                            relation_type="HOSTED_ON",
                            source_status=state[cur],
                            source_degradation=degradation[cur],
                            raw_weight=1.0,
                            effective_weight=1.0,
                            weight_origin="relation_type_default",
                            contribution=target_child_deg,
                            role="structural_host",
                            note=msg,
                        )
                    )
                    if state[child] == "healthy":
                        state[child] = target_child_state
                        degradation[child] = target_child_deg
                        reason[child] = msg
                        changed_iter[child] = next_wave_idx
                        wave_changed.append(child)
                        wave_max_delta = max(wave_max_delta, target_child_deg)
                        wave_trans.append(
                            {
                                "component_id": child,
                                "from_status": "healthy",
                                "to_status": target_child_state,
                                "degradation": round(target_child_deg, 4),
                                "reason": msg,
                            }
                        )
                        if rel_id:
                            cascade_edges.add(rel_id)
                            wave_edges.append(rel_id)
                            _add_causal_edge(
                                rel_id,
                                child,
                                cur,
                                cur,
                                child,
                                "HOSTED_ON",
                                next_wave_idx,
                                target_child_deg,
                                "degradation_propagation" if cur_is_degraded else "failure_propagation",
                            )
                        next_q.append(child)

                for child, rel_id, rel_kind in topology.physical_dep_children.get(cur, ()):
                    evaluated_edges_count += 1
                    msg = (
                        f"Degradacja domeny fizycznej {rel_kind} ({topology.nodes[cur].name})"
                        if cur_is_degraded
                        else f"Wspólna awaria domeny fizycznej {rel_kind} ({topology.nodes[cur].name})"
                    )
                    _add_cause(child, msg)
                    contrib_by_node[child].append(
                        ContributingDependency(
                            component_id=cur,
                            component_name=topology.nodes[cur].name,
                            edge_id=rel_id,
                            relation_type=rel_kind,
                            source_status=state[cur],
                            source_degradation=degradation[cur],
                            raw_weight=1.0,
                            effective_weight=1.0,
                            weight_origin="relation_type_default",
                            contribution=target_child_deg,
                            role="physical_domain",
                            note=msg,
                        )
                    )
                    if state[child] == "healthy":
                        state[child] = target_child_state
                        degradation[child] = target_child_deg
                        reason[child] = msg
                        changed_iter[child] = next_wave_idx
                        wave_changed.append(child)
                        wave_max_delta = max(wave_max_delta, target_child_deg)
                        wave_trans.append(
                            {
                                "component_id": child,
                                "from_status": "healthy",
                                "to_status": target_child_state,
                                "degradation": round(target_child_deg, 4),
                                "reason": msg,
                            }
                        )
                        cascade_edges.add(rel_id)
                        wave_edges.append(rel_id)
                        orig_e = topology.edges_by_id.get(rel_id)
                        _add_causal_edge(
                            rel_id,
                            orig_e.source if orig_e else child,
                            orig_e.target if orig_e else cur,
                            cur,
                            child,
                            rel_kind,
                            next_wave_idx,
                            target_child_deg,
                            "degradation_propagation" if cur_is_degraded else "failure_propagation",
                        )
                        next_q.append(child)

                for child in topology.parent_children.get(cur, ()):
                    msg = (
                        f"Degradacja komponentu nadrzędnego ({topology.nodes[cur].name})"
                        if cur_is_degraded
                        else f"Awaria komponentu nadrzędnego ({topology.nodes[cur].name})"
                    )
                    _add_cause(child, msg)
                    if state[child] == "healthy":
                        state[child] = target_child_state
                        degradation[child] = target_child_deg
                        reason[child] = msg
                        changed_iter[child] = next_wave_idx
                        wave_changed.append(child)
                        wave_max_delta = max(wave_max_delta, target_child_deg)
                        wave_trans.append(
                            {
                                "component_id": child,
                                "from_status": "healthy",
                                "to_status": target_child_state,
                                "degradation": round(target_child_deg, 4),
                                "reason": msg,
                            }
                        )
                        next_q.append(child)

                # Common-cause expansion for physical failures across explicit failure_domain
                if not cur_is_degraded and mode_def.failure_domain == FailureDomain.PHYSICAL:
                    cur_fds: list[str] = []
                    raw_fd = topology.nodes[cur].properties.get("failure_domain")
                    if isinstance(raw_fd, str) and raw_fd.strip():
                        cur_fds.append(raw_fd.strip())
                    raw_fds = topology.nodes[cur].properties.get("failure_domains")
                    if isinstance(raw_fds, list):
                        cur_fds.extend(str(item).strip() for item in raw_fds if isinstance(item, str) and item.strip())
                    for fd_name in sorted(set(cur_fds)):
                        for peer in topology.explicit_failure_domains.get(fd_name, ()):
                            if state[peer] == "healthy":
                                msg = f"Wspólna domena awarii '{fd_name}' z {topology.nodes[cur].name} (common-cause)"
                                state[peer] = "failed_cascade"
                                degradation[peer] = 1.0
                                reason[peer] = msg
                                _add_cause(peer, msg)
                                changed_iter[peer] = next_wave_idx
                                wave_changed.append(peer)
                                wave_max_delta = 1.0
                                wave_trans.append(
                                    {
                                        "component_id": peer,
                                        "from_status": "healthy",
                                        "to_status": "failed_cascade",
                                        "degradation": 1.0,
                                        "reason": msg,
                                    }
                                )
                                next_q.append(peer)

            if wave_changed:
                wave_num = next_wave_idx
                iterations.append(
                    IterationSnapshot(
                        iteration=wave_num,
                        changed_component_ids=sorted(set(wave_changed)),
                        max_degradation_delta=wave_max_delta,
                        active_edge_ids=sorted(set(wave_edges)),
                        transitions=wave_trans,
                    )
                )
            q_wave = next_q

        # Helper for resilience evaluation (with legacy_v1 fallback if explicitly requested)
        def _eval_resilience(cid: str) -> ResilienceEvaluationDetail:
            if is_legacy_v1:
                if ctx.ha_works:
                    replicas = topology.nodes[cid].properties.get("replica_count", 1)
                    parent = topology.host_of.get(cid) or topology.nodes[cid].parent_id
                    host_failed = parent is not None and state.get(parent) in _FAILED_STATES
                    if (
                        isinstance(replicas, (int, float))
                        and not isinstance(replicas, bool)
                        and replicas >= 2
                        and not host_failed
                        and failure_mode_code in ("crash_outage", "degradation_50pct")
                    ):
                        return ResilienceEvaluationDetail(
                            protected=True,
                            mechanism="ha",
                            available_replica_count=max(1, int(replicas) - 1),
                            summary=f"Klaster HA (Active-Active ×{int(replicas)}) przejął ruch",
                        )
                if ctx.failover_works:
                    for fe in topology.failover_edges.get(cid, ()):
                        if state.get(fe.target) != "healthy":
                            continue
                        eprops = fe.properties or {}
                        if eprops.get("failover_mode") == "manual" or eprops.get("fencing_enabled") is False:
                            continue
                        lag_ms, max_rpo = eprops.get("replication_lag_ms"), eprops.get("max_rpo_ms")
                        if isinstance(lag_ms, (int, float)) and isinstance(max_rpo, (int, float)) and float(lag_ms) > float(max_rpo):
                            continue
                        return ResilienceEvaluationDetail(
                            protected=True,
                            mechanism="failover",
                            standby_or_replica_ids=(fe.target,),
                            available_replica_count=1,
                            summary=f"Failover na węzeł zapasowy ({topology.nodes[fe.target].name})",
                        )
                if ctx.replication_works and failure_mode_code != "data_corruption":
                    for re_e in topology.replication_edges.get(cid, ()):
                        if state.get(re_e.target) != "healthy":
                            continue
                        eprops = re_e.properties or {}
                        if eprops.get("failover_mode") == "manual" or eprops.get("fencing_enabled") is False:
                            continue
                        lag_ms, max_rpo = eprops.get("replication_lag_ms"), eprops.get("max_rpo_ms")
                        if isinstance(lag_ms, (int, float)) and isinstance(max_rpo, (int, float)) and float(lag_ms) > float(max_rpo):
                            continue
                        return ResilienceEvaluationDetail(
                            protected=True,
                            mechanism="replication",
                            standby_or_replica_ids=(re_e.target,),
                            available_replica_count=1,
                            summary=f"Promocja zdrowej repliki ({topology.nodes[re_e.target].name})",
                        )
                return ResilienceEvaluationDetail(protected=False, mechanism="none")

            detail = evaluate_provider_resilience(cid, topology, ctx, state, degradation)
            resilience_by_node[cid] = detail
            for assum in detail.assumptions:
                _add_warning("RESILIENCE_ASSUMPTION", assum, severity="info")
            return detail

        # Dependency & upward hierarchy propagation (deterministic frontier worklist)
        rank = {
            "healthy": 0,
            "protected_failover": 1,
            "degraded": 2,
            "failed_cascade": 3,
            "failed_direct": 4,
            "indeterminate": 5,
        }
        dirty_upward: set[str] = {cid for cid, st in state.items() if st in _PROPAGATING_STATES}
        dirty_deps: set[str] = {
            cid for cid in dirty_upward if cid in topology.incoming_deps or cid in topology.reverse_resilience_dependents
        }
        # Also include consumers that have explicit dependency groups mentioning any failed/degraded node
        group_consumers_by_member: dict[str, set[str]] = defaultdict(set)
        if not is_legacy_v1:
            for consumer_id, grp_list in ctx.effective_dependency_groups.items():
                for grp in grp_list:
                    for mid in grp.member_ids:
                        group_consumers_by_member[mid].add(consumer_id)
                    for sid in grp.standby_ids:
                        group_consumers_by_member[sid].add(consumer_id)

        dirty_group_consumers: set[str] = set()
        for cid in dirty_upward:
            dirty_group_consumers.update(group_consumers_by_member.get(cid, ()))

        def _enqueue_dep_change(
            changed_uid: str,
            cur_tgt: str,
            deps_heap: list[str],
            in_dep_heap: set[str],
            next_upward: set[str],
            next_deps: set[str],
            next_group_consumers: set[str],
        ) -> None:
            if state[changed_uid] in _PROPAGATING_STATES:
                next_upward.add(changed_uid)
                next_group_consumers.update(group_consumers_by_member.get(changed_uid, ()))
                if changed_uid in topology.incoming_deps:
                    if changed_uid > cur_tgt:
                        if changed_uid not in in_dep_heap:
                            heapq.heappush(deps_heap, changed_uid)
                            in_dep_heap.add(changed_uid)
                    else:
                        next_deps.add(changed_uid)
            for prim_id in topology.reverse_resilience_dependents.get(changed_uid, ()):
                next_group_consumers.update(group_consumers_by_member.get(prim_id, ()))
                if prim_id in topology.incoming_deps and state[prim_id] in _PROPAGATING_STATES:
                    if prim_id > cur_tgt:
                        if prim_id not in in_dep_heap:
                            heapq.heappush(deps_heap, prim_id)
                            in_dep_heap.add(prim_id)
                    else:
                        next_deps.add(prim_id)

        converged = True
        termination_status = "FIXED_POINT"
        round_counter = 0

        while dirty_upward or dirty_deps or dirty_group_consumers:
            if round_counter >= ctx.params.max_iterations:
                converged = False
                termination_status = "MAX_ITERATIONS_REACHED"
                _add_warning(
                    "MAX_ITERATIONS_REACHED",
                    f"BFS propagation reached max_iterations={ctx.params.max_iterations} before stabilizing.",
                    severity="warning",
                )
                break
            round_counter += 1
            next_wave_idx = wave_num + 1
            wave_changed: list[str] = []
            wave_edges: list[str] = []
            wave_trans: list[dict[str, Any]] = []
            wave_max_delta = 0.0

            next_upward: set[str] = set()
            next_deps: set[str] = set()
            next_group_consumers: set[str] = set()

            # 3a. Upward propagation from internal resources to parent component
            upward_heap = sorted(dirty_upward)
            dirty_upward.clear()
            in_up_heap = set(upward_heap)
            while upward_heap:
                cid = heapq.heappop(upward_heap)
                in_up_heap.discard(cid)
                st = state[cid]
                if st not in _PROPAGATING_STATES:
                    continue
                par_id = topology.parent_of.get(cid)
                if not par_id:
                    continue
                if state[par_id] in _FAILED_STATES:
                    continue
                prop_mode = topology.propagate_to_parent_mode.get(cid, "degraded")
                if prop_mode == "none":
                    continue
                new_par_st: FailureNodeStatus = (
                    "failed_cascade" if (prop_mode == "failed" and st != "degraded") else "degraded"
                )
                msg = f"Propagacja awarii z zasobu wewnętrznego: {topology.nodes[cid].name} ({st})"
                _add_cause(par_id, msg)
                if rank[new_par_st] > rank[state[par_id]]:
                    prev_st = state[par_id]
                    prev_deg = degradation[par_id]
                    state[par_id] = new_par_st
                    degradation[par_id] = 1.0 if new_par_st == "failed_cascade" else max(degradation[cid], deg_default)
                    reason[par_id] = msg
                    changed_iter[par_id] = next_wave_idx
                    wave_changed.append(par_id)
                    wave_max_delta = max(wave_max_delta, abs(degradation[par_id] - prev_deg))
                    wave_trans.append(
                        {
                            "component_id": par_id,
                            "from_status": prev_st,
                            "to_status": new_par_st,
                            "degradation": round(degradation[par_id], 4),
                            "reason": msg,
                        }
                    )
                    if par_id > cid:
                        if par_id not in in_up_heap:
                            heapq.heappush(upward_heap, par_id)
                            in_up_heap.add(par_id)
                    else:
                        next_upward.add(par_id)
                    if par_id in topology.incoming_deps:
                        dirty_deps.add(par_id)
                    dirty_group_consumers.update(group_consumers_by_member.get(par_id, ()))
                    for prim_id in topology.reverse_resilience_dependents.get(par_id, ()):
                        if prim_id in topology.incoming_deps and state[prim_id] in _PROPAGATING_STATES:
                            dirty_deps.add(prim_id)

            # 3b. Explicit boolean dependency groups (standard mode)
            res_cache_round: dict[str, ResilienceEvaluationDetail] = {}

            def _cached_res(
                pid: str,
                _cache: dict[str, ResilienceEvaluationDetail] = res_cache_round,
            ) -> ResilienceEvaluationDetail:
                if pid not in _cache:
                    _cache[pid] = _eval_resilience(pid)
                return _cache[pid]

            if not is_legacy_v1 and dirty_group_consumers:
                for consumer_id in sorted(dirty_group_consumers):
                    if state[consumer_id] in _FAILED_STATES:
                        continue
                    eval_g = evaluate_consumer_dependency_groups(
                        consumer_id,
                        topology,
                        ctx,
                        state,
                        degradation,
                        _cached_res,
                        record_indeterminate=_record_indeterminate,
                    )
                    groups_by_node[consumer_id] = eval_g.all_outcomes
                    new_st: FailureNodeStatus | None = None
                    new_deg = degradation[consumer_id]
                    new_reason = ""
                    if eval_g.hard_failure_outcomes:
                        new_st = "failed_cascade"
                        new_deg = 1.0
                        new_reason = eval_g.hard_failure_outcomes[0].reason
                        for ho in eval_g.hard_failure_outcomes:
                            _add_cause(consumer_id, ho.reason)
                    elif eval_g.degraded_outcomes:
                        new_st = "degraded"
                        new_deg = max(o.impact_contribution for o in eval_g.degraded_outcomes)
                        new_reason = eval_g.degraded_outcomes[0].reason
                        for do in eval_g.degraded_outcomes:
                            _add_cause(consumer_id, do.reason)
                    elif eval_g.protected_outcomes:
                        new_st = "protected_failover"
                        new_deg = 0.0
                        new_reason = eval_g.protected_outcomes[0].reason
                        for po in eval_g.protected_outcomes:
                            _add_cause(consumer_id, po.reason)

                    if new_st is not None and rank[new_st] > rank[state[consumer_id]]:
                        prev_st = state[consumer_id]
                        prev_deg = degradation[consumer_id]
                        state[consumer_id] = new_st
                        degradation[consumer_id] = new_deg
                        reason[consumer_id] = new_reason
                        changed_iter[consumer_id] = next_wave_idx
                        if new_st == "protected_failover":
                            protection_kind[consumer_id] = "ha"
                        else:
                            protection_kind.pop(consumer_id, None)
                        wave_changed.append(consumer_id)
                        wave_max_delta = max(wave_max_delta, abs(new_deg - prev_deg))
                        wave_trans.append(
                            {
                                "component_id": consumer_id,
                                "from_status": prev_st,
                                "to_status": new_st,
                                "degradation": round(new_deg, 4),
                                "reason": new_reason,
                            }
                        )
                        for eid in sorted(eval_g.covered_edge_ids):
                            orig = topology.edges_by_id.get(eid)
                            if orig is not None and state.get(orig.target) in _PROPAGATING_STATES:
                                cascade_edges.add(eid)
                                wave_edges.append(eid)
                                _add_causal_edge(
                                    eid,
                                    orig.source,
                                    orig.target,
                                    orig.target,
                                    orig.source,
                                    orig.type_key,
                                    next_wave_idx,
                                    new_deg if new_st != "protected_failover" else 0.0,
                                    "resilience_shielded"
                                    if new_st == "protected_failover"
                                    else ("degradation_propagation" if new_st == "degraded" else "failure_propagation"),
                                )
                        if new_st in _PROPAGATING_STATES:
                            next_upward.add(consumer_id)
                            dirty_deps.add(consumer_id)
                            next_group_consumers.update(group_consumers_by_member.get(consumer_id, ()))
                dirty_group_consumers.clear()

            # 3c. Explicit dependency cascade propagation (canonical deterministic worklist order)
            deps_heap = sorted(dirty_deps)
            dirty_deps.clear()
            in_dep_heap = set(deps_heap)

            while deps_heap:
                tgt_id = heapq.heappop(deps_heap)
                in_dep_heap.discard(tgt_id)
                edges = topology.incoming_deps.get(tgt_id, ())
                tgt_state = state[tgt_id]
                if tgt_state not in _PROPAGATING_STATES:
                    continue

                res_detail = _eval_resilience(tgt_id)
                ha_ok = res_detail.protected and not res_detail.degraded_failover
                mech_kind = res_detail.mechanism
                ha_note = res_detail.summary

                for ce in edges:
                    if not ce.is_legacy_bfs_edge:
                        continue
                    evaluated_edges_count += 1
                    src_id = ce.victim_id

                    # If covered by an explicit boolean dependency group on src_id (in standard mode), defer to group!
                    if not is_legacy_v1 and src_id in ctx.effective_dependency_groups:
                        covered_by_explicit = any(
                            tgt_id in g.member_ids or tgt_id in g.standby_ids
                            for g in ctx.effective_dependency_groups[src_id]
                        )
                        if covered_by_explicit:
                            next_group_consumers.add(src_id)
                            continue

                    impact_prop = ce.properties.get("failure_impact")
                    if impact_prop == "none":
                        continue

                    dep_mode = ce.properties.get("dependency_mode")

                    # Multi-backend ROUTES_TO redundancy group (OR / K_OF_N + CAPACITY, INFRA-105)
                    if (
                        ce.type_key == "ROUTES_TO"
                        and len(topology.outgoing_routes.get(src_id, ())) >= 2
                        and dep_mode != "and"
                    ):
                        eval_routes = evaluate_consumer_dependency_groups(
                            src_id,
                            topology,
                            ctx,
                            state,
                            degradation,
                            lambda pid: _eval_resilience(pid),
                            record_indeterminate=_record_indeterminate,
                        )
                        route_out = next(
                            (o for o in eval_routes.all_outcomes if o.group_id == "__implicit_routes_to__"),
                            None,
                        )
                        if route_out is not None:
                            groups_by_node[src_id] = eval_routes.all_outcomes
                            if not route_out.satisfied:
                                new_st_r: FailureNodeStatus = "failed_cascade"
                                new_deg_r = 1.0
                            elif route_out.degraded_only:
                                new_st_r = "degraded"
                                new_deg_r = max(route_out.impact_contribution, deg_default)
                            else:
                                new_st_r = "protected_failover"
                                new_deg_r = 0.0
                            new_reason_r = route_out.reason
                            _add_cause(src_id, new_reason_r)
                            if state[src_id] not in _FAILED_STATES and rank[new_st_r] > rank[state[src_id]]:
                                prev_st = state[src_id]
                                prev_deg = degradation[src_id]
                                state[src_id] = new_st_r
                                degradation[src_id] = new_deg_r
                                reason[src_id] = new_reason_r
                                changed_iter[src_id] = next_wave_idx
                                if new_st_r == "protected_failover":
                                    protection_kind[src_id] = "ha"
                                else:
                                    protection_kind.pop(src_id, None)
                                cascade_edges.add(ce.edge_id)
                                wave_edges.append(ce.edge_id)
                                wave_changed.append(src_id)
                                wave_max_delta = max(wave_max_delta, abs(new_deg_r - prev_deg))
                                wave_trans.append(
                                    {
                                        "component_id": src_id,
                                        "from_status": prev_st,
                                        "to_status": new_st_r,
                                        "degradation": round(new_deg_r, 4),
                                        "reason": new_reason_r,
                                    }
                                )
                                _add_causal_edge(
                                    ce.edge_id,
                                    ce.source_id,
                                    ce.target_id,
                                    tgt_id,
                                    src_id,
                                    ce.type_key,
                                    next_wave_idx,
                                    new_deg_r,
                                    "resilience_shielded"
                                    if new_st_r == "protected_failover"
                                    else ("degradation_propagation" if new_st_r == "degraded" else "failure_propagation"),
                                )
                                _enqueue_dep_change(
                                    src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps, next_group_consumers
                                )
                        continue

                    # AUTHENTICATES_VIA honors fail_closed contract (INFRA-105 / INFRA-61)
                    if ce.type_key == "AUTHENTICATES_VIA":
                        auth_dec = evaluate_edge_propagation(
                            "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, ce.properties
                        )
                        if auth_dec.outcome == PropagationOutcome.INDETERMINATE:
                            _record_indeterminate(
                                src_id,
                                "authenticates_via.fail_closed",
                                "fail_closed",
                                auth_dec.rationale,
                            )
                        if ha_ok and tgt_state != "degraded":
                            new_st_a: FailureNodeStatus = "protected_failover"
                            new_deg_a = 0.0
                            new_reason_a = f"{ha_note} (AUTHENTICATES_VIA -> {topology.nodes[tgt_id].name})"
                        elif auth_dec.outcome == PropagationOutcome.DEGRADES_ONLY or tgt_state == "degraded" or res_detail.degraded_failover:
                            new_st_a = "degraded"
                            new_deg_a = deg_default
                            new_reason_a = f"Degradacja uwierzytelniania (fail_closed=false -> {topology.nodes[tgt_id].name})"
                        else:
                            new_st_a = "failed_cascade"
                            new_deg_a = 1.0
                            new_reason_a = f"Blokada uwierzytelniania (fail_closed -> {topology.nodes[tgt_id].name})"

                        _add_cause(src_id, new_reason_a)
                        contrib_by_node[src_id].append(
                            ContributingDependency(
                                component_id=tgt_id,
                                component_name=topology.nodes[tgt_id].name,
                                edge_id=ce.edge_id,
                                relation_type=ce.type_key,
                                source_status=tgt_state,
                                source_degradation=degradation[tgt_id],
                                raw_weight=1.0,
                                effective_weight=1.0,
                                weight_origin="relation_type_default",
                                contribution=new_deg_a,
                                note=new_reason_a,
                            )
                        )
                        if state[src_id] not in _FAILED_STATES and rank[new_st_a] > rank[state[src_id]]:
                            prev_st = state[src_id]
                            prev_deg = degradation[src_id]
                            state[src_id] = new_st_a
                            degradation[src_id] = new_deg_a
                            reason[src_id] = new_reason_a
                            changed_iter[src_id] = next_wave_idx
                            if new_st_a == "protected_failover":
                                protection_kind[src_id] = mech_kind
                            else:
                                protection_kind.pop(src_id, None)
                            cascade_edges.add(ce.edge_id)
                            wave_edges.append(ce.edge_id)
                            wave_changed.append(src_id)
                            wave_max_delta = max(wave_max_delta, abs(new_deg_a - prev_deg))
                            wave_trans.append(
                                {
                                    "component_id": src_id,
                                    "from_status": prev_st,
                                    "to_status": new_st_a,
                                    "degradation": round(new_deg_a, 4),
                                    "reason": new_reason_a,
                                }
                            )
                            _add_causal_edge(
                                ce.edge_id,
                                ce.source_id,
                                ce.target_id,
                                tgt_id,
                                src_id,
                                ce.type_key,
                                next_wave_idx,
                                new_deg_a,
                                "resilience_shielded"
                                if new_st_a == "protected_failover"
                                else ("degradation_propagation" if new_st_a == "degraded" else "failure_propagation"),
                            )
                            _enqueue_dep_change(
                                src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps, next_group_consumers
                            )
                        continue

                    # Disk exhaustion read-only partial degradation: WRITES_TO/READS_WRITES fail, READS_FROM degrades
                    if (
                        failure_mode_code == "disk_exhaustion"
                        and tgt_id in ctx.direct_failure_ids
                        and ce.type_key in ("WRITES_TO", "READS_WRITES")
                    ):
                        new_st_d: FailureNodeStatus = "protected_failover" if ha_ok else "failed_cascade"
                        new_deg_d = 0.0 if ha_ok else 1.0
                        new_reason_d = (
                            f"{ha_note} (blokada zapisu na {topology.nodes[tgt_id].name})"
                            if ha_ok
                            else f"Utrata zapisu ({ce.type_key} -> {topology.nodes[tgt_id].name}: dysk w trybie read-only)"
                        )
                        _add_cause(src_id, new_reason_d)
                        contrib_by_node[src_id].append(
                            ContributingDependency(
                                component_id=tgt_id,
                                component_name=topology.nodes[tgt_id].name,
                                edge_id=ce.edge_id,
                                relation_type=ce.type_key,
                                source_status=tgt_state,
                                source_degradation=degradation[tgt_id],
                                raw_weight=1.0,
                                effective_weight=1.0,
                                weight_origin="relation_type_default",
                                contribution=new_deg_d,
                                note=new_reason_d,
                            )
                        )
                        if state[src_id] not in _FAILED_STATES and rank[new_st_d] > rank[state[src_id]]:
                            prev_st = state[src_id]
                            prev_deg = degradation[src_id]
                            state[src_id] = new_st_d
                            degradation[src_id] = new_deg_d
                            reason[src_id] = new_reason_d
                            changed_iter[src_id] = next_wave_idx
                            if new_st_d == "protected_failover":
                                protection_kind[src_id] = mech_kind
                            else:
                                protection_kind.pop(src_id, None)
                            cascade_edges.add(ce.edge_id)
                            wave_edges.append(ce.edge_id)
                            wave_changed.append(src_id)
                            wave_max_delta = max(wave_max_delta, abs(new_deg_d - prev_deg))
                            wave_trans.append(
                                {
                                    "component_id": src_id,
                                    "from_status": prev_st,
                                    "to_status": new_st_d,
                                    "degradation": round(new_deg_d, 4),
                                    "reason": new_reason_d,
                                }
                            )
                            _add_causal_edge(
                                ce.edge_id,
                                ce.source_id,
                                ce.target_id,
                                tgt_id,
                                src_id,
                                ce.type_key,
                                next_wave_idx,
                                new_deg_d,
                                "resilience_shielded" if new_st_d == "protected_failover" else "failure_propagation",
                            )
                            _enqueue_dep_change(
                                src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps, next_group_consumers
                            )
                        continue

                    # Standard BFS dependency transition
                    is_stack_ref = ce.is_stack_ref
                    stack_rel_label = str(ce.properties.get("_stack_relation_kind") or "requires")
                    resilience_fn_names = ce.resilience_fn_names

                    if ha_ok and tgt_state != "degraded":
                        new_st_s: FailureNodeStatus = "protected_failover"
                        new_deg_s = 0.0
                        new_reason_s = (
                            f"{ha_note} (referencja stosu {stack_rel_label} → {topology.nodes[tgt_id].name})"
                            if is_stack_ref
                            else f"{ha_note} (zależność {ce.type_key} → {topology.nodes[tgt_id].name})"
                        )
                    elif res_detail.protected and res_detail.degraded_failover and tgt_state != "degraded":
                        new_st_s = "degraded"
                        new_deg_s = max(res_detail.residual_degradation, deg_default)
                        new_reason_s = f"{ha_note} (zależność {ce.type_key} → {topology.nodes[tgt_id].name})"
                    elif (
                        ce.type_key == "OPTIONAL"
                        or impact_prop == "degraded"
                        or dep_mode in ("soft", "async_buffered")
                        or bool(resilience_fn_names)
                        or tgt_state == "degraded"
                    ):
                        new_st_s = "degraded"
                        new_deg_s = deg_default
                        guard_note = (
                            f" (ochrona: {', '.join(resilience_fn_names)})"
                            if resilience_fn_names
                            else (f" (tryb zależności: {dep_mode})" if dep_mode in ("soft", "async_buffered") else "")
                        )
                        new_reason_s = (
                            f"Degradacja referencji stosu ({stack_rel_label}) → {topology.nodes[tgt_id].name}{guard_note}"
                            if is_stack_ref
                            else f"Degradacja wskutek {ce.type_key} → {topology.nodes[tgt_id].name}{guard_note}"
                        )
                    else:
                        new_st_s = "failed_cascade"
                        new_deg_s = 1.0
                        new_reason_s = (
                            f"Kaskadowa awaria referencji stosu ({stack_rel_label}) → {topology.nodes[tgt_id].name}"
                            if is_stack_ref
                            else f"Kaskadowa awaria zależności {ce.type_key} → {topology.nodes[tgt_id].name}"
                        )

                    _add_cause(src_id, new_reason_s)
                    contrib_by_node[src_id].append(
                        ContributingDependency(
                            component_id=tgt_id,
                            component_name=topology.nodes[tgt_id].name,
                            edge_id=None if is_stack_ref else ce.edge_id,
                            relation_type=ce.type_key,
                            source_status=tgt_state,
                            source_degradation=degradation[tgt_id],
                            raw_weight=1.0,
                            effective_weight=1.0,
                            weight_origin="relation_type_default",
                            contribution=new_deg_s,
                            note=new_reason_s,
                        )
                    )

                    if state[src_id] not in _FAILED_STATES and rank[new_st_s] > rank[state[src_id]]:
                        prev_st = state[src_id]
                        prev_deg = degradation[src_id]
                        state[src_id] = new_st_s
                        degradation[src_id] = new_deg_s
                        reason[src_id] = new_reason_s
                        changed_iter[src_id] = next_wave_idx
                        if new_st_s == "protected_failover":
                            protection_kind[src_id] = mech_kind
                        else:
                            protection_kind.pop(src_id, None)
                        if not is_stack_ref:
                            cascade_edges.add(ce.edge_id)
                            wave_edges.append(ce.edge_id)
                            _add_causal_edge(
                                ce.edge_id,
                                ce.source_id,
                                ce.target_id,
                                tgt_id,
                                src_id,
                                ce.type_key,
                                next_wave_idx,
                                new_deg_s,
                                "resilience_shielded"
                                if new_st_s == "protected_failover"
                                else ("degradation_propagation" if new_st_s == "degraded" else "failure_propagation"),
                            )
                        wave_changed.append(src_id)
                        wave_max_delta = max(wave_max_delta, abs(new_deg_s - prev_deg))
                        wave_trans.append(
                            {
                                "component_id": src_id,
                                "from_status": prev_st,
                                "to_status": new_st_s,
                                "degradation": round(new_deg_s, 4),
                                "reason": new_reason_s,
                            }
                        )
                        _enqueue_dep_change(
                            src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps, next_group_consumers
                        )

            if wave_changed:
                wave_num = next_wave_idx
                iterations.append(
                    IterationSnapshot(
                        iteration=wave_num,
                        changed_component_ids=sorted(set(wave_changed)),
                        max_degradation_delta=wave_max_delta,
                        active_edge_ids=sorted(set(wave_edges)),
                        transitions=wave_trans,
                    )
                )

            dirty_upward = next_upward
            dirty_deps = next_deps
            dirty_group_consumers = next_group_consumers

        corruption_impacted, rep_lost, backup_lost = _compute_non_availability_side_effects(topology, ctx, state)
        direct_set = set(ctx.direct_failure_ids)
        component_details: dict[str, ComponentPropagationDetail] = {}
        for cid in topology.node_ids:
            st = state[cid]
            deg = degradation[cid]
            init_dims = initial_component_dimensions(cid, topology)
            fin_dims = derive_final_component_dimensions(
                cid,
                status=st,
                degradation=deg,
                mode_def=mode_def,
                topology=topology,
                is_direct=cid in direct_set,
                corruption_impacted=cid in corruption_impacted,
                replica_or_standby_lost=cid in rep_lost,
                backup_lost=cid in backup_lost,
            )
            # Deduplicate contributing dependencies by (component_id, edge_id)
            dedup_contrib: list[ContributingDependency] = []
            seen_c: set[tuple[str, str | None]] = set()
            for cd in contrib_by_node.get(cid, ()):
                ck = (cd.component_id, cd.edge_id)
                if ck not in seen_c:
                    seen_c.add(ck)
                    dedup_contrib.append(cd)
            component_details[cid] = ComponentPropagationDetail(
                component_id=cid,
                component_name=topology.nodes[cid].name,
                status=st,
                degradation=deg,
                initial_dimensions=init_dims,
                final_dimensions=fin_dims,
                protection_kind=protection_kind.get(cid, ""),
                state_changed_iteration=changed_iter.get(cid),
                primary_reason=reason.get(cid, ""),
                causes=list(causes_by_node.get(cid, ())),
                contributing_dependencies=dedup_contrib,
                dependency_groups=list(groups_by_node.get(cid, ())),
                resilience_evaluation=resilience_by_node.get(cid),
                in_cycle=cid in topology.cyclic_node_ids,
            )

        provenance, prov_warnings = _build_config_provenance_summary(topology, ctx, weight_origins, {})
        warnings.extend(prov_warnings)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return StrategyExecutionOutput(
            model_descriptor=self._DESCRIPTOR,
            params=ctx.params,
            initial_state_id=topology.initial_state_id,
            direct_failure_ids=ctx.direct_failure_ids,
            state=state,
            degradation=degradation,
            reason=reason,
            protection_kind=protection_kind,
            cascade_edges=cascade_edges,
            edge_weights_used=edge_weights_used,
            component_details=component_details,
            causal_edges=causal_edges,
            iterations=iterations,
            convergence=ConvergenceReport(
                converged=converged,
                termination_status=termination_status,  # type: ignore[arg-type]
                iterations_executed=wave_num,
                max_iterations=ctx.params.max_iterations,
                final_max_delta=0.0 if converged else 1.0,
                epsilon=0.0,
            ),
            indeterminate_checks=indeterminate_checks,
            warnings=warnings,
            config_provenance=provenance,
            computation_time_ms=elapsed_ms,
            evaluated_edges_count=evaluated_edges_count,
            model_variant=ctx.params.compatibility_mode,
        )


# ===========================================================================
# Strategy 2: Weighted Dependency Cascade — continuous partial degradation
# ===========================================================================


class WeightedCascadeStrategy(FailurePropagationStrategy):
    """Deterministic weighted dependency cascade with continuous partial degradation in [0, 1]."""

    _DESCRIPTOR = PropagationModelDescriptor(
        id="weighted_cascade",
        name="Weighted Dependency Cascade",
        version="1.0.0",
        short_description=(
            "Deterministyczny model propagacji ważonej: propaguje ciągły stopień degradacji [0..1] "
            "według siły wpływu zależności impact(i,j) = degradation(i) × weight(i,j) aż do osiągnięcia punktu stałego."
        ),
        applicability=(
            "Analiza częściowej degradacji (np. spowolnienie bazy danych lub utrata drugorzędnej usługi), "
            "różnicowanie krytycznych i słabszych zależności (Reporting vs Backend vs Analytics) oraz topologie cykliczne."
        ),
        classical_basis=(
            "Deterministyczna iteracja punktu stałego (Jacobi fixed-point) na grafie ważonym z operatorem agregacji "
            "(Maximum / Capped Sum / Multiplicative Complement)."
        ),
        infratwin_adaptation=(
            "Rozszerzone o semantykę relacji InfraTwin, hierarchię wag (jawna > scenariusz > typ relacji > globalna), "
            "twarde reguły AND/OR/K-of-N/Active-Standby (niemaskingowalne niską wagą) oraz wykrywanie braku zbieżności."
        ),
        limitations=(
            "Wariant Multiplicative Complement (1 - ∏(1 - di)) jest deterministycznym operatorem agregacji malejących przyrostów, "
            "NIE rzeczywistym prawdopodobieństwem awarii niezależnych zdarzeń.",
            "Wymaga kalibracji wag zależności (dependency_weight); przy ich braku używane są domyślne wagi typów relacji.",
            "Iteracja propagacji jest abstrakcyjnym krokiem obliczeniowym punktu stałego, nie reprezentuje czasu rzeczywistego.",
        ),
        assumptions=(
            "Domyślną metodą agregacji jest Maximum (konserwatywna, zapobiega sztucznej kumulacji wpływów).",
            "Zależności strukturalne (HOSTED_ON, POWERED_BY, COOLED_BY, CONTAINS, PART_OF) oraz twarde grupy logiczne "
            "nie mogą zostać zamaskowane niską wagą relacji.",
        ),
        default_parameters={
            "default_dependency_weight": 0.8,
            "failure_threshold": 0.85,
            "min_degradation_threshold": 0.05,
            "aggregation_method": "maximum",
            "convergence_epsilon": 1e-4,
            "max_iterations": 100,
        },
        parameter_schema=[
            {
                "key": "aggregation_method",
                "label": "Metoda agregacji wpływów",
                "type": "enum",
                "options": ["maximum", "capped_sum", "multiplicative_complement"],
                "default": "maximum",
                "advanced": False,
                "description": "Maximum = max(di) [domyślna, konserwatywna]; Capped Sum = min(1, Σdi); Multiplicative Complement = 1 - ∏(1-di) (operator deterministyczny, nie prawdopodobieństwo).",
            },
            {
                "key": "default_dependency_weight",
                "label": "Domyślna waga zależności",
                "type": "number",
                "min": 0.0,
                "max": 1.0,
                "step": 0.05,
                "default": 0.8,
                "advanced": False,
                "description": "Waga stosowana, gdy relacja nie ma jawnej wagi ani mapowania typu relacji.",
            },
            {
                "key": "failure_threshold",
                "label": "Próg pełnej awarii",
                "type": "number",
                "min": 0.05,
                "max": 1.0,
                "step": 0.05,
                "default": 0.85,
                "advanced": False,
                "description": "Poziom degradacji ≥ próg klasyfikuje komponent jako w pełni niedostępny (FAILED).",
            },
            {
                "key": "min_degradation_threshold",
                "label": "Minimalny istotny próg degradacji",
                "type": "number",
                "min": 0.0,
                "max": 1.0,
                "step": 0.01,
                "default": 0.05,
                "advanced": False,
                "description": "Wpływy poniżej tego progu są uznawane za nieistotne operacyjnie.",
            },
            {
                "key": "source_degradation",
                "label": "Stopień degradacji źródła (opcjonalnie)",
                "type": "number",
                "min": 0.05,
                "max": 1.0,
                "step": 0.05,
                "default": None,
                "advanced": True,
                "description": "Pozwala zasymulować częściową degradację komponentu źródłowego (np. 0.50).",
            },
            {
                "key": "convergence_epsilon",
                "label": "Tolerancja zbieżności (epsilon)",
                "type": "number",
                "min": 1e-6,
                "max": 0.1,
                "step": 0.0001,
                "default": 0.0001,
                "advanced": True,
                "description": "Próg zatrzymania iteracji punktu stałego (max |Δdegradation| ≤ epsilon).",
            },
            {
                "key": "max_iterations",
                "label": "Maksymalna liczba iteracji",
                "type": "integer",
                "min": 1,
                "max": 5000,
                "default": 100,
                "advanced": True,
                "description": "Limit kroków iteracji; przekroczenie zwraca ostrzeżenie o braku zbieżności.",
            },
        ],
    )

    def descriptor(self) -> PropagationModelDescriptor:
        return self._DESCRIPTOR

    def propagate(
        self,
        topology: SharedFailureTopology,
        ctx: PropagationRunContext,
    ) -> StrategyExecutionOutput:
        t0 = time.perf_counter()
        params = ctx.params
        mode_def = ctx.failure_mode_def
        mode_info = mode_def.to_legacy_meta()
        failure_mode_code = mode_def.legacy_key
        direct_set = set(ctx.direct_failure_ids)

        state: dict[str, FailureNodeStatus] = {cid: "healthy" for cid in topology.node_ids}
        degradation: dict[str, float] = {cid: 0.0 for cid in topology.node_ids}
        initial_source_deg: dict[str, float] = {}
        reason: dict[str, str] = {}
        causes_by_node: dict[str, list[str]] = {cid: [] for cid in topology.node_ids}
        contrib_by_node: dict[str, list[ContributingDependency]] = {cid: [] for cid in topology.node_ids}
        groups_by_node: dict[str, list[DependencyGroupOutcome]] = {}
        resilience_by_node: dict[str, ResilienceEvaluationDetail] = {}
        threshold_eval_by_node: dict[str, ThresholdEvaluationDetail] = {}
        protection_kind: dict[str, str] = {}
        changed_iter: dict[str, int] = {}
        edge_weights_used: dict[str, float] = {}
        weight_origins: dict[str, ConfigValueOrigin] = {}
        threshold_origins: dict[str, tuple[ConfigValueOrigin, ConfigValueOrigin]] = {}
        indeterminate_checks: list[dict[str, Any]] = []
        seen_indet: set[tuple[str, str, str]] = set()
        warnings: list[dict[str, Any]] = []
        seen_warnings: set[tuple[str, str]] = set()
        evaluated_edges_count = 0

        def _record_indeterminate(comp_id: str, check: str, missing_input: str, detail: str) -> None:
            key = (comp_id, check, missing_input)
            if key in seen_indet:
                return
            seen_indet.add(key)
            indeterminate_checks.append(
                {
                    "component_id": comp_id,
                    "check": check,
                    "missing_input": missing_input,
                    "status": "INDETERMINATE",
                    "detail": detail,
                }
            )

        def _add_warning(code: str, msg: str, severity: str = "warning") -> None:
            key = (code, msg)
            if key not in seen_warnings:
                seen_warnings.add(key)
                warnings.append({"code": code, "severity": severity, "message": msg})

        _collect_direct_required_property_checks(topology, ctx, _record_indeterminate)

        # Precompute per-component resolved thresholds once (validating deg <= fail!)
        comp_thresholds: dict[str, tuple[float, ConfigValueOrigin, float, ConfigValueOrigin]] = {}
        for cid in topology.node_ids:
            min_d, min_d_orig, fail_t, fail_t_orig = resolve_component_thresholds(cid, topology, params)
            comp_thresholds[cid] = (min_d, min_d_orig, fail_t, fail_t_orig)
            threshold_origins[cid] = (min_d_orig, fail_t_orig)

        # Build fast wakeup index: provider -> sorted dependents (structural + functional + parent + groups + resilience + physical domains)
        dependents_wakeup: dict[str, set[str]] = defaultdict(set)
        for prov_id, children in topology.hosted_children.items():
            dependents_wakeup[prov_id].update(children)
        for prov_id, phys_list in topology.physical_dep_children.items():
            for ch_id, _, _ in phys_list:
                dependents_wakeup[prov_id].add(ch_id)
        for par_id, children in topology.parent_children.items():
            dependents_wakeup[par_id].update(children)
        for ch_id, par_id in topology.parent_of.items():
            if topology.propagate_to_parent_mode.get(ch_id, "degraded") != "none":
                dependents_wakeup[ch_id].add(par_id)
        for prov_id, edge_list in topology.incoming_deps.items():
            for ce in edge_list:
                dependents_wakeup[prov_id].add(ce.victim_id)
        for consumer_id, grp_list in ctx.effective_dependency_groups.items():
            for grp in grp_list:
                for mid in grp.member_ids:
                    dependents_wakeup[mid].add(consumer_id)
                for sid in grp.standby_ids:
                    dependents_wakeup[sid].add(consumer_id)
        for peer_id, prims in topology.reverse_resilience_dependents.items():
            for prim_id in prims:
                dependents_wakeup[peer_id].add(prim_id)
                for ce in topology.incoming_deps.get(prim_id, ()):
                    dependents_wakeup[peer_id].add(ce.victim_id)
        if mode_def.failure_domain == FailureDomain.PHYSICAL:
            for fd_members in topology.explicit_failure_domains.values():
                if len(fd_members) >= 2:
                    for m in fd_members:
                        dependents_wakeup[m].update(fd_members)
                        dependents_wakeup[m].discard(m)

        # Iteration 0: Initialize direct failure sources
        iter0_changed: list[str] = []
        iter0_transitions: list[dict[str, Any]] = []
        for cid in ctx.direct_failure_ids:
            extra_notes = _direct_extra_notes(topology.nodes[cid], failure_mode_code)
            suffix = f" [{'; '.join(extra_notes)}]" if extra_notes else ""
            _min_d, _min_orig, fail_t, _fail_orig = comp_thresholds[cid]
            if params.source_degradation is not None:
                d0 = params.source_degradation
            elif mode_info["degrade_only"]:
                d0 = 0.5
            else:
                d0 = 1.0
            initial_source_deg[cid] = d0
            degradation[cid] = d0
            if d0 + _EPS >= fail_t and not (mode_info["degrade_only"] and params.source_degradation is None):
                state[cid] = "failed_direct"
                msg = f"Bezpośrednie uszkodzenie ({mode_info['label']}, degradacja {int(round(d0 * 100))}%){suffix}"
            else:
                state[cid] = "degraded"
                msg = f"Bezpośrednia degradacja ({mode_info['label']}, degradacja {int(round(d0 * 100))}%){suffix}"
            reason[cid] = msg
            causes_by_node[cid] = [msg]
            changed_iter[cid] = 0
            iter0_changed.append(cid)
            iter0_transitions.append(
                {
                    "component_id": cid,
                    "from_status": "healthy",
                    "to_status": state[cid],
                    "degradation": round(d0, 4),
                    "reason": msg,
                }
            )

        iterations: list[IterationSnapshot] = [
            IterationSnapshot(
                iteration=0,
                changed_component_ids=iter0_changed,
                max_degradation_delta=max((degradation[c] for c in iter0_changed), default=0.0),
                active_edge_ids=[],
                transitions=iter0_transitions,
            )
        ]

        # Synchronous Jacobi fixed-point iteration using dirty-frontier scheduling
        dirty: set[str] = set()
        for cid in ctx.direct_failure_ids:
            dirty.update(dependents_wakeup.get(cid, ()))

        converged = True
        termination_status = "CONVERGED"
        final_max_delta = 0.0
        iterations_executed = 0
        unconverged_nodes: list[str] = []
        state_xor_hash = 0
        for cid in ctx.direct_failure_ids:
            state_xor_hash ^= _node_state_token(cid, state[cid], degradation[cid])
        seen_state_hashes: set[int] = {state_xor_hash}
        last_causal_by_victim: dict[str, list[CausalEdgeRecord]] = {}

        for it in range(1, params.max_iterations + 1):
            if not dirty:
                converged = True
                termination_status = "CONVERGED"
                final_max_delta = 0.0
                break

            iterations_executed = it
            candidates = sorted(dirty)
            # Zero-copy synchronous Jacobi view: `state`/`degradation` stay frozen during evaluation
            # and `pending_updates` commit atomically at the end of the iteration (O(|V_dirty|)).
            prev_state = state
            prev_deg = degradation
            pending_updates: list[tuple[str, FailureNodeStatus, float]] = []

            res_cache_iter: dict[str, ResilienceEvaluationDetail] = {}

            def _res_for(
                pid: str,
                _cache: dict[str, ResilienceEvaluationDetail] = res_cache_iter,
                _state: dict[str, FailureNodeStatus] = prev_state,
                _deg: dict[str, float] = prev_deg,
            ) -> ResilienceEvaluationDetail:
                if pid not in _cache:
                    res_detail = evaluate_provider_resilience(pid, topology, ctx, _state, _deg)
                    _cache[pid] = res_detail
                    resilience_by_node[pid] = res_detail
                    for assum in res_detail.assumptions:
                        _add_warning("RESILIENCE_ASSUMPTION", assum, severity="info")
                return _cache[pid]

            next_dirty: set[str] = set()
            iter_changed: list[str] = []
            iter_edges: set[str] = set()
            iter_transitions: list[dict[str, Any]] = []
            iter_max_delta = 0.0
            still_changing: list[str] = []

            for vid in candidates:
                min_deg_thr, min_deg_orig, fail_thr, fail_thr_orig = comp_thresholds[vid]
                impacts: list[float] = []
                node_contribs: list[ContributingDependency] = []
                node_causes: list[str] = []
                node_causal_edges: list[CausalEdgeRecord] = []
                hard_failed = False
                protected_mechs: list[tuple[str, str]] = []

                if vid in direct_set:
                    node_causes.append(reason[vid])

                # 1. Structural & physical providers (HOSTED_ON, POWERED_BY, COOLED_BY, CONTAINS, PART_OF, parent_id)
                for prov_id, eid, rel_kind in topology.structural_providers_of.get(vid, ()):
                    evaluated_edges_count += 1
                    p_deg = prev_deg[prov_id]
                    p_st = prev_state[prov_id]
                    if p_deg <= 0.0 and p_st not in _PROPAGATING_STATES:
                        continue
                    if rel_kind == "HOSTED_ON" and p_st == "degraded" and not mode_def.propagates_hosted_degradation:
                        continue
                    e_props = topology.edges_by_id[eid].properties if (eid and eid in topology.edges_by_id) else {}
                    w_val, w_orig = resolve_edge_weight(eid, rel_kind, e_props, params, is_structural=True)
                    imp = max(0.0, min(1.0, p_deg * w_val))
                    if eid:
                        edge_weights_used[eid] = w_val
                        weight_origins[eid] = w_orig
                    if p_st in _FAILED_STATES and w_val > 0.0:
                        hard_failed = True
                        imp = max(imp, 1.0)
                    if imp > 0.0:
                        impacts.append(imp)
                        note = (
                            f"Awaria strukturalna {rel_kind} ({topology.nodes[prov_id].name})"
                            if p_st in _FAILED_STATES
                            else f"Degradacja strukturalna {rel_kind} ({topology.nodes[prov_id].name}, {int(round(imp * 100))}%)"
                        )
                        node_causes.append(note)
                        node_contribs.append(
                            ContributingDependency(
                                component_id=prov_id,
                                component_name=topology.nodes[prov_id].name,
                                edge_id=eid,
                                relation_type=rel_kind,
                                source_status=p_st,
                                source_degradation=p_deg,
                                raw_weight=w_val,
                                effective_weight=w_val,
                                weight_origin=w_orig,
                                contribution=imp,
                                role="structural_host" if rel_kind == "HOSTED_ON" else "physical_domain",
                                note=note,
                            )
                        )
                        if eid and eid in topology.edges_by_id:
                            orig_e = topology.edges_by_id[eid]
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=eid,
                                    source_id=orig_e.source,
                                    target_id=orig_e.target,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=rel_kind,
                                    iteration=it,
                                    weight=w_val,
                                    weight_origin=w_orig,
                                    impact=imp,
                                    role="failure_propagation" if imp >= fail_thr else "degradation_propagation",
                                )
                            )

                # 1b. Physical common-cause explicit failure_domain expansion
                if mode_def.failure_domain == FailureDomain.PHYSICAL:
                    raw_fd = topology.nodes[vid].properties.get("failure_domain")
                    fds: list[str] = [raw_fd.strip()] if isinstance(raw_fd, str) and raw_fd.strip() else []
                    raw_fds = topology.nodes[vid].properties.get("failure_domains")
                    if isinstance(raw_fds, list):
                        fds.extend(str(x).strip() for x in raw_fds if isinstance(x, str) and x.strip())
                    for fd_name in sorted(set(fds)):
                        for peer_id in topology.explicit_failure_domains.get(fd_name, ()):
                            if peer_id != vid and prev_state[peer_id] in _FAILED_STATES:
                                hard_failed = True
                                impacts.append(1.0)
                                note = f"Wspólna domena awarii '{fd_name}' z {topology.nodes[peer_id].name} (common-cause)"
                                node_causes.append(note)
                                break

                # 1c. Upward internal child propagation
                for ch_id in topology.parent_children.get(vid, ()):
                    ch_st = prev_state[ch_id]
                    ch_deg = prev_deg[ch_id]
                    if ch_st not in _PROPAGATING_STATES or ch_deg <= 0.0:
                        continue
                    pmode = topology.propagate_to_parent_mode.get(ch_id, "degraded")
                    if pmode == "none":
                        continue
                    if pmode == "failed" and ch_st in _FAILED_STATES:
                        hard_failed = True
                        impacts.append(1.0)
                        node_causes.append(f"Awaria zasobu wewnętrznego: {topology.nodes[ch_id].name}")
                    else:
                        c_imp = min(ch_deg, max(min_deg_thr, fail_thr - 0.05))
                        impacts.append(c_imp)
                        node_causes.append(f"Degradacja zasobu wewnętrznego: {topology.nodes[ch_id].name} ({int(round(c_imp * 100))}%)")

                # 2. Shared Boolean Dependency Groups (AND, OR, K_OF_N, QUORUM, ACTIVE_STANDBY, implicit ROUTES_TO)
                eval_g = evaluate_consumer_dependency_groups(
                    vid,
                    topology,
                    ctx,
                    prev_state,
                    prev_deg,
                    _res_for,
                    record_indeterminate=_record_indeterminate,
                )
                groups_by_node[vid] = eval_g.all_outcomes
                if eval_g.hard_failure_outcomes:
                    hard_failed = True
                    for ho in eval_g.hard_failure_outcomes:
                        impacts.append(1.0)
                        node_causes.append(ho.reason)
                for do in eval_g.degraded_outcomes:
                    if do.impact_contribution > 0.0:
                        impacts.append(do.impact_contribution)
                        node_causes.append(do.reason)
                for po in eval_g.protected_outcomes:
                    protected_mechs.append(("ha", po.reason))

                # Record causal edges for failed/degraded group members
                for eid in sorted(eval_g.covered_edge_ids):
                    orig_e = topology.edges_by_id.get(eid)
                    if orig_e is None:
                        continue
                    prov_id = orig_e.target
                    if prev_state[prov_id] in _PROPAGATING_STATES:
                        w_val, w_orig = resolve_edge_weight(eid, orig_e.type_key, orig_e.properties, params)
                        edge_weights_used[eid] = w_val
                        weight_origins[eid] = w_orig
                        grp_imp = 1.0 if eval_g.hard_failure_outcomes else (
                            max((d.impact_contribution for d in eval_g.degraded_outcomes), default=0.0)
                        )
                        node_causal_edges.append(
                            CausalEdgeRecord(
                                edge_id=eid,
                                source_id=orig_e.source,
                                target_id=orig_e.target,
                                cause_id=prov_id,
                                victim_id=vid,
                                relation_type=orig_e.type_key,
                                iteration=it,
                                weight=w_val,
                                weight_origin=w_orig,
                                impact=grp_imp,
                                role="resilience_shielded"
                                if (not eval_g.hard_failure_outcomes and not eval_g.degraded_outcomes)
                                else ("failure_propagation" if eval_g.hard_failure_outcomes else "degradation_propagation"),
                            )
                        )

                # 3. Ungrouped functional & communication dependencies (recomputed freshly from prev_deg!)
                for ce in topology.outgoing_deps_by_victim.get(vid, ()):
                    if ce.edge_id in eval_g.covered_edge_ids or ce.cause_id in eval_g.covered_member_ids:
                        continue
                    evaluated_edges_count += 1
                    prov_id = ce.cause_id
                    if ce.properties.get("failure_impact") == "none":
                        continue

                    w_val, w_orig = resolve_edge_weight(
                        None if ce.is_stack_ref else ce.edge_id,
                        ce.type_key,
                        ce.properties,
                        params,
                    )
                    if not ce.is_stack_ref:
                        edge_weights_used[ce.edge_id] = w_val
                        weight_origins[ce.edge_id] = w_orig

                    p_st = prev_state[prov_id]
                    p_deg = prev_deg[prov_id]
                    if p_st not in _PROPAGATING_STATES and p_deg <= 0.0:
                        continue

                    # AUTHENTICATES_VIA indeterminate check
                    if ce.type_key == "AUTHENTICATES_VIA":
                        auth_dec = evaluate_edge_propagation(
                            "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, ce.properties
                        )
                        if auth_dec.outcome == PropagationOutcome.INDETERMINATE:
                            _record_indeterminate(vid, "authenticates_via.fail_closed", "fail_closed", auth_dec.rationale)

                    # Evaluate provider resilience (HA / Failover / Replication)
                    res_detail = _res_for(prov_id)
                    if res_detail.protected and not res_detail.degraded_failover and p_st != "degraded":
                        protected_mechs.append((res_detail.mechanism, f"{res_detail.summary} ({ce.type_key} → {topology.nodes[prov_id].name})"))
                        if not ce.is_stack_ref:
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=ce.edge_id,
                                    source_id=ce.source_id,
                                    target_id=ce.target_id,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=ce.type_key,
                                    iteration=it,
                                    weight=w_val,
                                    weight_origin=w_orig,
                                    impact=0.0,
                                    role="resilience_shielded",
                                )
                            )
                        continue

                    eff_src_deg = (
                        res_detail.residual_degradation
                        if (res_detail.protected and res_detail.degraded_failover and p_st != "degraded")
                        else p_deg
                    )

                    # Hard dependency explicitly declared via dependency_mode="hard" (cannot be masked by low weight)
                    if ce.properties.get("dependency_mode") == "hard" and p_st in _FAILED_STATES and not res_detail.protected:
                        hard_failed = True
                        imp = 1.0
                        note = f"Twarda zależność {ce.type_key} → {topology.nodes[prov_id].name} niespełniona (niezależnie od wagi {w_val:.2f})"
                        impacts.append(imp)
                        node_causes.append(note)
                        node_contribs.append(
                            ContributingDependency(
                                component_id=prov_id,
                                component_name=topology.nodes[prov_id].name,
                                edge_id=None if ce.is_stack_ref else ce.edge_id,
                                relation_type=ce.type_key,
                                source_status=p_st,
                                source_degradation=eff_src_deg,
                                raw_weight=w_val,
                                effective_weight=1.0,
                                weight_origin=w_orig,
                                contribution=1.0,
                                role="hard_dependency",
                                note=note,
                            )
                        )
                        if not ce.is_stack_ref:
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=ce.edge_id,
                                    source_id=ce.source_id,
                                    target_id=ce.target_id,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=ce.type_key,
                                    iteration=it,
                                    weight=w_val,
                                    weight_origin=w_orig,
                                    impact=1.0,
                                    role="failure_propagation",
                                )
                            )
                        continue

                    # Disk exhaustion write block on direct source
                    if (
                        failure_mode_code == "disk_exhaustion"
                        and prov_id in direct_set
                        and ce.type_key in ("WRITES_TO", "READS_WRITES")
                        and not res_detail.protected
                    ):
                        eff_src_deg = 1.0

                    # Resilience functions on edge (e.g. circuit_breaker) dampen default weight if weight wasn't explicit
                    eff_w = w_val
                    if ce.resilience_fn_names and w_orig not in ("explicit_property", "scenario_override"):
                        eff_w = min(eff_w, 0.45)

                    imp = max(0.0, min(1.0, eff_src_deg * eff_w))
                    # OPTIONAL contract without explicit weight override stays non-fatal degradation
                    if ce.type_key == "OPTIONAL" and w_orig not in ("explicit_property", "scenario_override"):
                        imp = min(imp, max(0.0, fail_thr - 0.01))

                    if imp <= 0.0:
                        continue

                    impacts.append(imp)
                    note = (
                        f"{ce.type_key} → {topology.nodes[prov_id].name}: "
                        f"degradacja {eff_src_deg:.2f} × waga {eff_w:.2f} = {imp:.2f}"
                    )
                    node_causes.append(note)
                    node_contribs.append(
                        ContributingDependency(
                            component_id=prov_id,
                            component_name=topology.nodes[prov_id].name,
                            edge_id=None if ce.is_stack_ref else ce.edge_id,
                            relation_type=ce.type_key,
                            source_status=p_st,
                            source_degradation=eff_src_deg,
                            raw_weight=w_val,
                            effective_weight=eff_w,
                            weight_origin=w_orig,
                            contribution=imp,
                            role="direct_dependency",
                            note=note,
                        )
                    )
                    if not ce.is_stack_ref:
                        node_causal_edges.append(
                            CausalEdgeRecord(
                                edge_id=ce.edge_id,
                                source_id=ce.source_id,
                                target_id=ce.target_id,
                                cause_id=prov_id,
                                victim_id=vid,
                                relation_type=ce.type_key,
                                iteration=it,
                                weight=eff_w,
                                weight_origin=w_orig,
                                impact=imp,
                                role="failure_propagation" if imp >= fail_thr else "degradation_propagation",
                            )
                        )

                # 4. Aggregate current impacts cleanly (freshly computed for iteration t)
                agg_deg = _aggregate_impacts(impacts, params.aggregation_method)
                if hard_failed:
                    agg_deg = 1.0
                if vid in direct_set:
                    agg_deg = max(initial_source_deg[vid], agg_deg)

                # Classify node status
                crossed: str | None = None
                if vid in direct_set:
                    new_st = prev_state[vid]
                    if agg_deg + _EPS >= fail_thr and not (mode_info["degrade_only"] and params.source_degradation is None):
                        new_st = "failed_direct"
                        crossed = "failure"
                    else:
                        new_st = "degraded"
                        crossed = "degradation"
                    new_deg = agg_deg
                elif hard_failed or agg_deg + _EPS >= fail_thr:
                    new_st = "failed_cascade"
                    new_deg = agg_deg if hard_failed else min(1.0, agg_deg)
                    crossed = "failure"
                elif agg_deg + _EPS >= min_deg_thr and agg_deg > _EPS:
                    new_st = "degraded"
                    new_deg = agg_deg
                    crossed = "degradation"
                elif protected_mechs:
                    new_st = "protected_failover"
                    new_deg = 0.0
                else:
                    new_st = "healthy"
                    new_deg = 0.0

                delta = abs(new_deg - prev_deg[vid])
                status_changed = new_st != prev_state[vid]

                # Queue synchronous state update (committed atomically after candidate loop)
                if new_st != prev_state[vid] or new_deg != prev_deg[vid]:
                    pending_updates.append((vid, new_st, new_deg))
                contrib_by_node[vid] = node_contribs
                last_causal_by_victim[vid] = node_causal_edges
                threshold_eval_by_node[vid] = ThresholdEvaluationDetail(
                    variant=f"weighted_{params.aggregation_method}",
                    degradation_threshold=min_deg_thr,
                    degradation_threshold_origin=min_deg_orig,
                    failure_threshold=fail_thr,
                    failure_threshold_origin=fail_thr_orig,
                    total_dependency_impact=agg_deg,
                    threshold_crossed=crossed,  # type: ignore[arg-type]
                    aggregation_method=params.aggregation_method,
                )

                if new_st == "protected_failover" and protected_mechs:
                    protection_kind[vid] = protected_mechs[0][0]
                    reason[vid] = protected_mechs[0][1]
                    causes_by_node[vid] = [p[1] for p in protected_mechs]
                elif new_st == "healthy":
                    protection_kind.pop(vid, None)
                    reason.pop(vid, None)
                    causes_by_node[vid] = []
                else:
                    protection_kind.pop(vid, None)
                    dedup_causes = list(dict.fromkeys(node_causes))
                    causes_by_node[vid] = dedup_causes
                    if vid not in direct_set:
                        if hard_failed:
                            reason[vid] = dedup_causes[0] if dedup_causes else "Twarda awaria zależności"
                        elif new_st == "failed_cascade":
                            reason[vid] = (
                                f"Zagregowana degradacja {int(round(new_deg * 100))}% ≥ próg awarii "
                                f"{int(round(fail_thr * 100))}% ({params.aggregation_method})"
                            )
                        else:
                            reason[vid] = (
                                f"Częściowa degradacja {int(round(new_deg * 100))}% "
                                f"({params.aggregation_method}; {len(node_contribs)} zależności)"
                            )

                if delta > params.convergence_epsilon or status_changed:
                    iter_max_delta = max(iter_max_delta, delta)
                    iter_changed.append(vid)
                    still_changing.append(vid)
                    if status_changed or vid not in changed_iter:
                        changed_iter[vid] = it
                    for ce_rec in node_causal_edges:
                        iter_edges.add(ce_rec.edge_id)
                    iter_transitions.append(
                        {
                            "component_id": vid,
                            "from_status": prev_state[vid],
                            "to_status": new_st,
                            "degradation": round(new_deg, 4),
                            "delta": round(delta, 5),
                            "reason": reason.get(vid, ""),
                        }
                    )
                    next_dirty.update(dependents_wakeup.get(vid, ()))

            for u_vid, u_st, u_deg in pending_updates:
                state_xor_hash ^= _node_state_token(u_vid, state[u_vid], degradation[u_vid]) ^ _node_state_token(
                    u_vid, u_st, u_deg
                )
                state[u_vid] = u_st
                degradation[u_vid] = u_deg

            final_max_delta = iter_max_delta
            if iter_changed:
                iterations.append(
                    IterationSnapshot(
                        iteration=it,
                        changed_component_ids=sorted(set(iter_changed)),
                        max_degradation_delta=iter_max_delta,
                        active_edge_ids=sorted(iter_edges),
                        transitions=iter_transitions,
                    )
                )

            if not next_dirty:
                converged = True
                termination_status = "CONVERGED"
                break

            # Oscillation check on non-monotonic transitions (O(1) incremental Zobrist hash)
            if state_xor_hash in seen_state_hashes:
                converged = False
                termination_status = "OSCILLATION_DETECTED"
                unconverged_nodes = sorted(set(still_changing))
                _add_warning(
                    "OSCILLATION_DETECTED",
                    f"Wykryto oscylację stanu w iteracji {it}; przerwano propagację. "
                    f"Niestabilne komponenty: {', '.join(unconverged_nodes[:10])}.",
                    severity="warning",
                )
                break
            seen_state_hashes.add(state_xor_hash)
            dirty = next_dirty
        else:
            # Exhausted max_iterations with pending dirty updates!
            if dirty:
                converged = False
                termination_status = "MAX_ITERATIONS_REACHED"
                unconverged_nodes = sorted(
                    cid
                    for cid in (dirty | (set(still_changing) & topology.cyclic_node_ids))
                    if cid not in direct_set
                )
                warn_msg = (
                    f"Model Weighted Cascade nie osiągnął zbieżności przed limitem max_iterations={params.max_iterations} "
                    f"(ostatnia zmiana Δ={final_max_delta:.5f} > ε={params.convergence_epsilon}). "
                    f"Wynik jest niekompletny ({len(unconverged_nodes)} nieustalonych komponentów)."
                )
                _add_warning("NON_CONVERGENCE", warn_msg, severity="warning")
                for uid in unconverged_nodes:
                    state[uid] = "indeterminate"
                    reason[uid] = (
                        f"Wynik nieustalony (brak zbieżności po {params.max_iterations} iteracjach; "
                        f"ostatnia degradacja {int(round(degradation[uid] * 100))}%)"
                    )
                    causes_by_node[uid].append(reason[uid])

        # Consolidate final causal edges from surviving states
        cascade_edges: set[str] = set()
        causal_edges: list[CausalEdgeRecord] = []
        seen_ce: set[tuple[str, str, str]] = set()
        for vid in topology.node_ids:
            for rec in last_causal_by_victim.get(vid, ()):
                k = (rec.edge_id, rec.cause_id, rec.victim_id)
                if k not in seen_ce:
                    seen_ce.add(k)
                    causal_edges.append(rec)
                    if rec.impact > 0.0 or rec.role == "resilience_shielded":
                        cascade_edges.add(rec.edge_id)

        corruption_impacted, rep_lost, backup_lost = _compute_non_availability_side_effects(topology, ctx, state)
        component_details: dict[str, ComponentPropagationDetail] = {}
        for cid in topology.node_ids:
            st = state[cid]
            deg = degradation[cid]
            min_d, min_d_orig, fail_t, fail_t_orig = comp_thresholds[cid]
            component_details[cid] = ComponentPropagationDetail(
                component_id=cid,
                component_name=topology.nodes[cid].name,
                status=st,
                degradation=deg,
                initial_dimensions=initial_component_dimensions(cid, topology),
                final_dimensions=derive_final_component_dimensions(
                    cid,
                    status=st,
                    degradation=deg,
                    mode_def=mode_def,
                    topology=topology,
                    is_direct=cid in direct_set,
                    corruption_impacted=cid in corruption_impacted,
                    replica_or_standby_lost=cid in rep_lost,
                    backup_lost=cid in backup_lost,
                ),
                protection_kind=protection_kind.get(cid, ""),
                state_changed_iteration=changed_iter.get(cid),
                primary_reason=reason.get(cid, ""),
                causes=list(causes_by_node.get(cid, ())),
                contributing_dependencies=list(contrib_by_node.get(cid, ())),
                dependency_groups=list(groups_by_node.get(cid, ())),
                threshold_evaluation=threshold_eval_by_node.get(cid),
                resilience_evaluation=resilience_by_node.get(cid),
                in_cycle=cid in topology.cyclic_node_ids,
                config_provenance={
                    "min_degradation_threshold_origin": min_d_orig,
                    "failure_threshold_origin": fail_t_orig,
                },
            )

        provenance, prov_warnings = _build_config_provenance_summary(
            topology, ctx, weight_origins, threshold_origins
        )
        warnings.extend(prov_warnings)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        conv_warning = None
        if not converged:
            conv_warning = (
                f"Brak zbieżności przed limitem {params.max_iterations} iteracji "
                f"(status: {termination_status}, ostatnia Δ={final_max_delta:.5f})."
            )

        return StrategyExecutionOutput(
            model_descriptor=self._DESCRIPTOR,
            params=params,
            initial_state_id=topology.initial_state_id,
            direct_failure_ids=ctx.direct_failure_ids,
            state=state,
            degradation=degradation,
            reason=reason,
            protection_kind=protection_kind,
            cascade_edges=cascade_edges,
            edge_weights_used=edge_weights_used,
            component_details=component_details,
            causal_edges=causal_edges,
            iterations=iterations,
            convergence=ConvergenceReport(
                converged=converged,
                termination_status=termination_status,  # type: ignore[arg-type]
                iterations_executed=iterations_executed,
                max_iterations=params.max_iterations,
                final_max_delta=final_max_delta,
                epsilon=params.convergence_epsilon,
                unconverged_component_ids=unconverged_nodes,
                warning=conv_warning,
            ),
            indeterminate_checks=indeterminate_checks,
            warnings=warnings,
            config_provenance=provenance,
            computation_time_ms=elapsed_ms,
            evaluated_edges_count=evaluated_edges_count,
            model_variant=params.aggregation_method,
        )


# ===========================================================================
# Strategy 3: Linear Threshold Cascade — Classic LTM & Extended Infrastructure
# ===========================================================================


class LinearThresholdStrategy(FailurePropagationStrategy):
    """Linear Threshold Model (classic LTM + extended partial-degradation IT infrastructure variant)."""

    _DESCRIPTOR = PropagationModelDescriptor(
        id="linear_threshold",
        name="Linear Threshold Cascade",
        version="1.0.0",
        short_description=(
            "Model propagacji progowej (Linear Threshold Model): komponent ulega degradacji lub pełnej awarii, "
            "gdy skumulowany ważony wpływ niesprawnych zależności przekroczy skonfigurowany próg."
        ),
        applicability=(
            "Modelowanie usług odpornych na utratę pojedynczej słabszej zależności, które zawodzą dopiero przy "
            "skumulowanej awarii kilku zależności (np. baza + cache) lub po przekroczeniu progu krytycznego."
        ),
        classical_basis=(
            "Klasyczny Linear Threshold Model (Granovetter / Kempe–Kleinberg–Tardos): "
            "∑ w(j, i) dla uszkodzonych zależności j ≥ threshold(i) (wariant classic_ltm)."
        ),
        infratwin_adaptation=(
            "Rozszerzenie infrastrukturalne (extended_infrastructure): impact(i) = ∑ w(j, i) × degradation(j), "
            "dwa progi (degradation_threshold ≤ failure_threshold), opcjonalna normalizacja wag wyłącznie dla zależności "
            "ważonych (bez osłabiania twardych reguł strukturalnych i logicznych AND/OR/K-of-N)."
        ),
        limitations=(
            "Wymaga sensownego doboru wag i progów komponentów; domyślne wartości dają wynik orientacyjny.",
            "W wariancie classic_ltm zależności jedynie zdegradowane nie zwiększają sumy wpływu (wyłącznie pełne awarie).",
            "Iteracja propagacji oznacza dyskretny krok przeliczania progów, a nie czas rzeczywisty.",
        ),
        assumptions=(
            "Osiągnięcie wartości równej progowi (impact ≥ threshold) powoduje zmianę stanu komponentu.",
            "Twarde zależności strukturalne (HOSTED_ON, POWERED_BY, COOLED_BY, CONTAINS, PART_OF) oraz niespełnione "
            "wymagane reguły logiczne (AND/OR/K-of-N/Active-Standby) nie podlegają normalizacji ani maskowaniu progami.",
        ),
        default_parameters={
            "ltm_variant": "extended_infrastructure",
            "degradation_threshold": 0.25,
            "failure_threshold": 0.60,
            "default_dependency_weight": 0.50,
            "weight_normalization": "none",
            "max_iterations": 100,
        },
        parameter_schema=[
            {
                "key": "ltm_variant",
                "label": "Wariant modelu LTM",
                "type": "enum",
                "options": ["extended_infrastructure", "classic_ltm"],
                "default": "extended_infrastructure",
                "advanced": False,
                "description": "extended_infrastructure = uwzględnia częściową degradację ∑ w(j,i)·d(j); classic_ltm = klasyczny LTM sumujący wyłącznie w pełni uszkodzone zależności.",
            },
            {
                "key": "degradation_threshold",
                "label": "Domyślny próg degradacji",
                "type": "number",
                "min": 0.0,
                "max": 1.0,
                "step": 0.05,
                "default": 0.25,
                "advanced": False,
                "description": "Łączny wpływ ≥ próg degradacji przełącza komponent w stan DEGRADED (musi być ≤ próg awarii).",
            },
            {
                "key": "failure_threshold",
                "label": "Domyślny próg pełnej awarii",
                "type": "number",
                "min": 0.05,
                "max": 1.0,
                "step": 0.05,
                "default": 0.60,
                "advanced": False,
                "description": "Łączny wpływ ≥ próg awarii przełącza komponent w stan FAILED.",
            },
            {
                "key": "weight_normalization",
                "label": "Polityka normalizacji wag",
                "type": "enum",
                "options": ["none", "per_component", "per_group"],
                "default": "none",
                "advanced": False,
                "description": "Opcjonalna normalizacja wag do sumy 1.0 (nie normalizuje twardych zależności strukturalnych ani reguł logicznych).",
            },
            {
                "key": "default_dependency_weight",
                "label": "Domyślna waga zależności",
                "type": "number",
                "min": 0.0,
                "max": 1.0,
                "step": 0.05,
                "default": 0.50,
                "advanced": True,
                "description": "Domyślna waga przypisywana relacjom bez jawnej właściwości dependency_weight.",
            },
            {
                "key": "source_degradation",
                "label": "Stopień degradacji źródła (opcjonalnie)",
                "type": "number",
                "min": 0.05,
                "max": 1.0,
                "step": 0.05,
                "default": None,
                "advanced": True,
                "description": "Częściowa degradacja komponentu źródłowego (istotna w wariancie extended_infrastructure).",
            },
            {
                "key": "max_iterations",
                "label": "Maksymalna liczba iteracji",
                "type": "integer",
                "min": 1,
                "max": 5000,
                "default": 100,
                "advanced": True,
                "description": "Maksymalna liczba iteracji przeliczania progów.",
            },
        ],
    )

    def descriptor(self) -> PropagationModelDescriptor:
        return self._DESCRIPTOR

    def propagate(
        self,
        topology: SharedFailureTopology,
        ctx: PropagationRunContext,
    ) -> StrategyExecutionOutput:
        t0 = time.perf_counter()
        params = ctx.params
        mode_def = ctx.failure_mode_def
        mode_info = mode_def.to_legacy_meta()
        failure_mode_code = mode_def.legacy_key
        direct_set = set(ctx.direct_failure_ids)
        is_classic = params.ltm_variant == "classic_ltm"

        state: dict[str, FailureNodeStatus] = {cid: "healthy" for cid in topology.node_ids}
        degradation: dict[str, float] = {cid: 0.0 for cid in topology.node_ids}
        initial_source_deg: dict[str, float] = {}
        reason: dict[str, str] = {}
        causes_by_node: dict[str, list[str]] = {cid: [] for cid in topology.node_ids}
        contrib_by_node: dict[str, list[ContributingDependency]] = {cid: [] for cid in topology.node_ids}
        groups_by_node: dict[str, list[DependencyGroupOutcome]] = {}
        resilience_by_node: dict[str, ResilienceEvaluationDetail] = {}
        threshold_eval_by_node: dict[str, ThresholdEvaluationDetail] = {}
        protection_kind: dict[str, str] = {}
        changed_iter: dict[str, int] = {}
        edge_weights_used: dict[str, float] = {}
        weight_origins: dict[str, ConfigValueOrigin] = {}
        threshold_origins: dict[str, tuple[ConfigValueOrigin, ConfigValueOrigin]] = {}
        indeterminate_checks: list[dict[str, Any]] = []
        seen_indet: set[tuple[str, str, str]] = set()
        warnings: list[dict[str, Any]] = []
        seen_warnings: set[tuple[str, str]] = set()
        evaluated_edges_count = 0

        def _record_indeterminate(comp_id: str, check: str, missing_input: str, detail: str) -> None:
            key = (comp_id, check, missing_input)
            if key in seen_indet:
                return
            seen_indet.add(key)
            indeterminate_checks.append(
                {
                    "component_id": comp_id,
                    "check": check,
                    "missing_input": missing_input,
                    "status": "INDETERMINATE",
                    "detail": detail,
                }
            )

        def _add_warning(code: str, msg: str, severity: str = "warning") -> None:
            key = (code, msg)
            if key not in seen_warnings:
                seen_warnings.add(key)
                warnings.append({"code": code, "severity": severity, "message": msg})

        _collect_direct_required_property_checks(topology, ctx, _record_indeterminate)

        comp_thresholds: dict[str, tuple[float, ConfigValueOrigin, float, ConfigValueOrigin]] = {}
        for cid in topology.node_ids:
            deg_t, deg_orig, fail_t, fail_orig = resolve_component_thresholds(cid, topology, params)
            comp_thresholds[cid] = (deg_t, deg_orig, fail_t, fail_orig)
            threshold_origins[cid] = (deg_orig, fail_orig)

        # Build canonical wakeup map
        dependents_wakeup: dict[str, set[str]] = defaultdict(set)
        for prov_id, children in topology.hosted_children.items():
            dependents_wakeup[prov_id].update(children)
        for prov_id, phys_list in topology.physical_dep_children.items():
            for ch_id, _, _ in phys_list:
                dependents_wakeup[prov_id].add(ch_id)
        for par_id, children in topology.parent_children.items():
            dependents_wakeup[par_id].update(children)
        for ch_id, par_id in topology.parent_of.items():
            if topology.propagate_to_parent_mode.get(ch_id, "degraded") != "none":
                dependents_wakeup[ch_id].add(par_id)
        for prov_id, edge_list in topology.incoming_deps.items():
            for ce in edge_list:
                dependents_wakeup[prov_id].add(ce.victim_id)
        for consumer_id, grp_list in ctx.effective_dependency_groups.items():
            for grp in grp_list:
                for mid in grp.member_ids:
                    dependents_wakeup[mid].add(consumer_id)
                for sid in grp.standby_ids:
                    dependents_wakeup[sid].add(consumer_id)
        for peer_id, prims in topology.reverse_resilience_dependents.items():
            for prim_id in prims:
                dependents_wakeup[peer_id].add(prim_id)
                for ce in topology.incoming_deps.get(prim_id, ()):
                    dependents_wakeup[peer_id].add(ce.victim_id)
        if mode_def.failure_domain == FailureDomain.PHYSICAL:
            for fd_members in topology.explicit_failure_domains.values():
                if len(fd_members) >= 2:
                    for m in fd_members:
                        dependents_wakeup[m].update(fd_members)
                        dependents_wakeup[m].discard(m)

        # Iteration 0: Direct sources
        iter0_changed: list[str] = []
        iter0_transitions: list[dict[str, Any]] = []
        for cid in ctx.direct_failure_ids:
            extra_notes = _direct_extra_notes(topology.nodes[cid], failure_mode_code)
            suffix = f" [{'; '.join(extra_notes)}]" if extra_notes else ""
            _dt, _do, ft, _fo = comp_thresholds[cid]
            if params.source_degradation is not None:
                d0 = params.source_degradation
            elif mode_info["degrade_only"]:
                d0 = 0.5
            else:
                d0 = 1.0
            initial_source_deg[cid] = d0
            degradation[cid] = d0
            if d0 + _EPS >= ft and not (mode_info["degrade_only"] and params.source_degradation is None):
                state[cid] = "failed_direct"
                msg = f"Bezpośrednie uszkodzenie ({mode_info['label']}){suffix}"
            else:
                state[cid] = "degraded"
                msg = f"Bezpośrednia degradacja ({mode_info['label']}, {int(round(d0 * 100))}%){suffix}"
            reason[cid] = msg
            causes_by_node[cid] = [msg]
            changed_iter[cid] = 0
            iter0_changed.append(cid)
            iter0_transitions.append(
                {
                    "component_id": cid,
                    "from_status": "healthy",
                    "to_status": state[cid],
                    "degradation": round(d0, 4),
                    "reason": msg,
                }
            )

        iterations: list[IterationSnapshot] = [
            IterationSnapshot(
                iteration=0,
                changed_component_ids=iter0_changed,
                max_degradation_delta=max((degradation[c] for c in iter0_changed), default=0.0),
                active_edge_ids=[],
                transitions=iter0_transitions,
            )
        ]

        dirty: set[str] = set()
        for cid in ctx.direct_failure_ids:
            dirty.update(dependents_wakeup.get(cid, ()))

        converged = True
        termination_status = "FIXED_POINT"
        final_max_delta = 0.0
        iterations_executed = 0
        unconverged_nodes: list[str] = []
        last_causal_by_victim: dict[str, list[CausalEdgeRecord]] = {}
        state_xor_hash = 0
        for cid in ctx.direct_failure_ids:
            state_xor_hash ^= _node_state_token(cid, state[cid], degradation[cid])
        seen_state_hashes: set[int] = {state_xor_hash}

        for it in range(1, params.max_iterations + 1):
            if not dirty:
                converged = True
                termination_status = "FIXED_POINT"
                final_max_delta = 0.0
                break

            iterations_executed = it
            candidates = sorted(dirty)
            prev_state = state
            prev_deg = degradation
            pending_updates: list[tuple[str, FailureNodeStatus, float]] = []

            res_cache_iter: dict[str, ResilienceEvaluationDetail] = {}

            def _res_for(
                pid: str,
                _cache: dict[str, ResilienceEvaluationDetail] = res_cache_iter,
                _state: dict[str, FailureNodeStatus] = prev_state,
                _deg: dict[str, float] = prev_deg,
            ) -> ResilienceEvaluationDetail:
                if pid not in _cache:
                    res_detail = evaluate_provider_resilience(pid, topology, ctx, _state, _deg)
                    _cache[pid] = res_detail
                    resilience_by_node[pid] = res_detail
                    for assum in res_detail.assumptions:
                        _add_warning("RESILIENCE_ASSUMPTION", assum, severity="info")
                return _cache[pid]

            next_dirty: set[str] = set()
            iter_changed: list[str] = []
            iter_edges: set[str] = set()
            iter_transitions: list[dict[str, Any]] = []
            iter_max_delta = 0.0
            still_changing: list[str] = []

            for vid in candidates:
                deg_thr, deg_thr_orig, fail_thr, fail_thr_orig = comp_thresholds[vid]
                node_contribs: list[ContributingDependency] = []
                node_causes: list[str] = []
                node_causal_edges: list[CausalEdgeRecord] = []
                hard_failed = False
                protected_mechs: list[tuple[str, str]] = []
                total_impact = 0.0

                if vid in direct_set:
                    node_causes.append(reason[vid])

                # 1. Hard structural dependencies (NEVER normalized away or masked by threshold!)
                for prov_id, eid, rel_kind in topology.structural_providers_of.get(vid, ()):
                    evaluated_edges_count += 1
                    p_st = prev_state[prov_id]
                    p_deg = prev_deg[prov_id]
                    if p_st not in _PROPAGATING_STATES and p_deg <= 0.0:
                        continue
                    if rel_kind == "HOSTED_ON" and p_st == "degraded" and not mode_def.propagates_hosted_degradation:
                        continue
                    if p_st in _FAILED_STATES:
                        hard_failed = True
                        imp = 1.0
                        total_impact += imp
                        note = f"Twarda awaria strukturalna {rel_kind} ({topology.nodes[prov_id].name})"
                        node_causes.append(note)
                        node_contribs.append(
                            ContributingDependency(
                                component_id=prov_id,
                                component_name=topology.nodes[prov_id].name,
                                edge_id=eid,
                                relation_type=rel_kind,
                                source_status=p_st,
                                source_degradation=1.0,
                                raw_weight=1.0,
                                effective_weight=1.0,
                                weight_origin="relation_type_default",
                                contribution=1.0,
                                role="structural_host" if rel_kind == "HOSTED_ON" else "physical_domain",
                                note=note,
                            )
                        )
                        if eid and eid in topology.edges_by_id:
                            orig_e = topology.edges_by_id[eid]
                            edge_weights_used[eid] = 1.0
                            weight_origins[eid] = "relation_type_default"
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=eid,
                                    source_id=orig_e.source,
                                    target_id=orig_e.target,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=rel_kind,
                                    iteration=it,
                                    weight=1.0,
                                    weight_origin="relation_type_default",
                                    impact=1.0,
                                    role="failure_propagation",
                                )
                            )
                    elif p_st == "degraded" and not is_classic:
                        imp = p_deg
                        total_impact += imp
                        note = f"Degradacja strukturalna {rel_kind} ({topology.nodes[prov_id].name}, +{imp:.2f})"
                        node_causes.append(note)
                        node_contribs.append(
                            ContributingDependency(
                                component_id=prov_id,
                                component_name=topology.nodes[prov_id].name,
                                edge_id=eid,
                                relation_type=rel_kind,
                                source_status=p_st,
                                source_degradation=p_deg,
                                raw_weight=1.0,
                                effective_weight=1.0,
                                weight_origin="relation_type_default",
                                contribution=imp,
                                role="structural_host" if rel_kind == "HOSTED_ON" else "physical_domain",
                                note=note,
                            )
                        )
                        if eid and eid in topology.edges_by_id:
                            orig_e = topology.edges_by_id[eid]
                            edge_weights_used[eid] = 1.0
                            weight_origins[eid] = "relation_type_default"
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=eid,
                                    source_id=orig_e.source,
                                    target_id=orig_e.target,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=rel_kind,
                                    iteration=it,
                                    weight=1.0,
                                    weight_origin="relation_type_default",
                                    impact=imp,
                                    role="degradation_propagation",
                                )
                            )

                # 1b. Physical common-cause failure_domain expansion
                if mode_def.failure_domain == FailureDomain.PHYSICAL:
                    raw_fd = topology.nodes[vid].properties.get("failure_domain")
                    fds: list[str] = [raw_fd.strip()] if isinstance(raw_fd, str) and raw_fd.strip() else []
                    raw_fds = topology.nodes[vid].properties.get("failure_domains")
                    if isinstance(raw_fds, list):
                        fds.extend(str(x).strip() for x in raw_fds if isinstance(x, str) and x.strip())
                    for fd_name in sorted(set(fds)):
                        for peer_id in topology.explicit_failure_domains.get(fd_name, ()):
                            if peer_id != vid and prev_state[peer_id] in _FAILED_STATES:
                                hard_failed = True
                                total_impact = max(total_impact, 1.0)
                                node_causes.append(
                                    f"Wspólna domena awarii '{fd_name}' z {topology.nodes[peer_id].name} (common-cause)"
                                )
                                break

                # 1c. Upward internal child propagation
                for ch_id in topology.parent_children.get(vid, ()):
                    ch_st = prev_state[ch_id]
                    ch_deg = prev_deg[ch_id]
                    if ch_st not in _PROPAGATING_STATES:
                        continue
                    pmode = topology.propagate_to_parent_mode.get(ch_id, "degraded")
                    if pmode == "none":
                        continue
                    if pmode == "failed" and ch_st in _FAILED_STATES:
                        hard_failed = True
                        total_impact += 1.0
                        node_causes.append(f"Awaria zasobu wewnętrznego: {topology.nodes[ch_id].name}")
                    elif not is_classic or ch_st in _FAILED_STATES:
                        c_imp = deg_thr if ch_st == "degraded" else max(deg_thr, min(ch_deg, fail_thr - 0.05))
                        total_impact += c_imp
                        node_causes.append(f"Degradacja zasobu wewnętrznego: {topology.nodes[ch_id].name}")

                # 2. Shared Boolean Dependency Groups (AND, OR, K_OF_N, QUORUM, ACTIVE_STANDBY, ROUTES_TO)
                eval_g = evaluate_consumer_dependency_groups(
                    vid,
                    topology,
                    ctx,
                    prev_state,
                    prev_deg,
                    _res_for,
                    record_indeterminate=_record_indeterminate,
                )
                groups_by_node[vid] = eval_g.all_outcomes
                if eval_g.hard_failure_outcomes:
                    hard_failed = True
                    for ho in eval_g.hard_failure_outcomes:
                        total_impact += 1.0
                        node_causes.append(ho.reason)
                for do in eval_g.degraded_outcomes:
                    if do.impact_contribution > 0.0:
                        total_impact += do.impact_contribution
                        node_causes.append(do.reason)
                for po in eval_g.protected_outcomes:
                    protected_mechs.append(("ha", po.reason))

                for eid in sorted(eval_g.covered_edge_ids):
                    orig_e = topology.edges_by_id.get(eid)
                    if orig_e is None:
                        continue
                    prov_id = orig_e.target
                    if prev_state[prov_id] in _PROPAGATING_STATES:
                        w_val, w_orig = resolve_edge_weight(eid, orig_e.type_key, orig_e.properties, params)
                        edge_weights_used[eid] = w_val
                        weight_origins[eid] = w_orig
                        grp_imp = 1.0 if eval_g.hard_failure_outcomes else (
                            max((d.impact_contribution for d in eval_g.degraded_outcomes), default=0.0)
                        )
                        node_causal_edges.append(
                            CausalEdgeRecord(
                                edge_id=eid,
                                source_id=orig_e.source,
                                target_id=orig_e.target,
                                cause_id=prov_id,
                                victim_id=vid,
                                relation_type=orig_e.type_key,
                                iteration=it,
                                weight=w_val,
                                weight_origin=w_orig,
                                impact=grp_imp,
                                role="resilience_shielded"
                                if (not eval_g.hard_failure_outcomes and not eval_g.degraded_outcomes)
                                else ("failure_propagation" if eval_g.hard_failure_outcomes else "degradation_propagation"),
                            )
                        )

                # 3. Resolve ungrouped weighted edges & apply optional weight normalization (NEVER on hard edges!)
                ungrouped_edges: list[tuple[IndexedCausalEdge, float, ConfigValueOrigin, bool]] = []
                for ce in topology.outgoing_deps_by_victim.get(vid, ()):
                    if ce.edge_id in eval_g.covered_edge_ids or ce.cause_id in eval_g.covered_member_ids:
                        continue
                    if ce.properties.get("failure_impact") == "none":
                        continue
                    w_raw, w_orig = resolve_edge_weight(
                        None if ce.is_stack_ref else ce.edge_id,
                        ce.type_key,
                        ce.properties,
                        params,
                    )
                    is_hard_edge = ce.properties.get("dependency_mode") == "hard"
                    ungrouped_edges.append((ce, w_raw, w_orig, is_hard_edge))

                # Normalization denominator computed strictly over soft/weighted edges (hard deps stay un-normalized!)
                soft_weight_sum = sum(w for (_ce, w, _o, is_h) in ungrouped_edges if not is_h)
                group_weight_sums: dict[str, float] = defaultdict(float)
                if params.weight_normalization == "per_group":
                    for ce, w, _o, is_h in ungrouped_edges:
                        if not is_h:
                            gkey = str(ce.properties.get("weight_group") or ce.type_key)
                            group_weight_sums[gkey] += w

                for ce, w_raw, w_orig, is_hard_edge in ungrouped_edges:
                    evaluated_edges_count += 1
                    prov_id = ce.cause_id

                    if is_hard_edge:
                        w_eff = w_raw
                    elif params.weight_normalization == "per_component" and soft_weight_sum > _EPS:
                        w_eff = w_raw / soft_weight_sum
                    elif params.weight_normalization == "per_group":
                        gkey = str(ce.properties.get("weight_group") or ce.type_key)
                        gsum = group_weight_sums.get(gkey, 0.0)
                        w_eff = (w_raw / gsum) if gsum > _EPS else w_raw
                    else:
                        w_eff = w_raw

                    if not ce.is_stack_ref:
                        edge_weights_used[ce.edge_id] = w_eff
                        weight_origins[ce.edge_id] = w_orig

                    p_st = prev_state[prov_id]
                    p_deg = prev_deg[prov_id]
                    if p_st not in _PROPAGATING_STATES and p_deg <= 0.0:
                        continue

                    if ce.type_key == "AUTHENTICATES_VIA":
                        auth_dec = evaluate_edge_propagation(
                            "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, ce.properties
                        )
                        if auth_dec.outcome == PropagationOutcome.INDETERMINATE:
                            _record_indeterminate(vid, "authenticates_via.fail_closed", "fail_closed", auth_dec.rationale)

                    res_detail = _res_for(prov_id)
                    if res_detail.protected and not res_detail.degraded_failover and p_st != "degraded":
                        protected_mechs.append(
                            (res_detail.mechanism, f"{res_detail.summary} ({ce.type_key} → {topology.nodes[prov_id].name})")
                        )
                        if not ce.is_stack_ref:
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=ce.edge_id,
                                    source_id=ce.source_id,
                                    target_id=ce.target_id,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=ce.type_key,
                                    iteration=it,
                                    weight=w_eff,
                                    weight_origin=w_orig,
                                    impact=0.0,
                                    role="resilience_shielded",
                                )
                            )
                        continue

                    # Hard dependency cannot be masked by low weight or high failure threshold
                    if is_hard_edge and p_st in _FAILED_STATES and not res_detail.protected:
                        hard_failed = True
                        total_impact += max(w_eff, 1.0)
                        note = (
                            f"Twarda zależność {ce.type_key} → {topology.nodes[prov_id].name} niespełniona "
                            f"(niezależnie od progu {fail_thr:.2f} i wagi {w_eff:.2f})"
                        )
                        node_causes.append(note)
                        node_contribs.append(
                            ContributingDependency(
                                component_id=prov_id,
                                component_name=topology.nodes[prov_id].name,
                                edge_id=None if ce.is_stack_ref else ce.edge_id,
                                relation_type=ce.type_key,
                                source_status=p_st,
                                source_degradation=1.0,
                                raw_weight=w_raw,
                                effective_weight=w_eff,
                                weight_origin=w_orig,
                                contribution=1.0,
                                role="hard_dependency",
                                note=note,
                            )
                        )
                        if not ce.is_stack_ref:
                            node_causal_edges.append(
                                CausalEdgeRecord(
                                    edge_id=ce.edge_id,
                                    source_id=ce.source_id,
                                    target_id=ce.target_id,
                                    cause_id=prov_id,
                                    victim_id=vid,
                                    relation_type=ce.type_key,
                                    iteration=it,
                                    weight=w_eff,
                                    weight_origin=w_orig,
                                    impact=1.0,
                                    role="failure_propagation",
                                )
                            )
                        continue

                    # Classic LTM vs Extended Infrastructure source factor
                    if is_classic:
                        src_factor = 1.0 if p_st in _FAILED_STATES else 0.0
                    else:
                        if res_detail.protected and res_detail.degraded_failover and p_st != "degraded":
                            src_factor = res_detail.residual_degradation
                        elif (
                            failure_mode_code == "disk_exhaustion"
                            and prov_id in direct_set
                            and ce.type_key in ("WRITES_TO", "READS_WRITES")
                        ):
                            src_factor = 1.0
                        else:
                            src_factor = 1.0 if p_st in _FAILED_STATES else p_deg

                    contrib = w_eff * src_factor
                    if contrib <= _EPS:
                        continue

                    total_impact += contrib
                    note = (
                        f"{ce.type_key} → {topology.nodes[prov_id].name}: "
                        f"wkład {contrib:.2f} (waga {w_eff:.2f} × stan {src_factor:.2f})"
                    )
                    node_causes.append(note)
                    node_contribs.append(
                        ContributingDependency(
                            component_id=prov_id,
                            component_name=topology.nodes[prov_id].name,
                            edge_id=None if ce.is_stack_ref else ce.edge_id,
                            relation_type=ce.type_key,
                            source_status=p_st,
                            source_degradation=src_factor,
                            raw_weight=w_raw,
                            effective_weight=w_eff,
                            weight_origin=w_orig,
                            contribution=contrib,
                            role="direct_dependency",
                            note=note,
                        )
                    )
                    if not ce.is_stack_ref:
                        node_causal_edges.append(
                            CausalEdgeRecord(
                                edge_id=ce.edge_id,
                                source_id=ce.source_id,
                                target_id=ce.target_id,
                                cause_id=prov_id,
                                victim_id=vid,
                                relation_type=ce.type_key,
                                iteration=it,
                                weight=w_eff,
                                weight_origin=w_orig,
                                impact=contrib,
                                role="failure_propagation" if total_impact + _EPS >= fail_thr else "degradation_propagation",
                            )
                        )

                # 4. Evaluate thresholds (exact boundary `>=` with IEEE-754 float tolerance `_EPS`)
                crossed: str | None = None
                if vid in direct_set:
                    new_st = prev_state[vid]
                    new_deg = max(initial_source_deg[vid], min(1.0, total_impact))
                    if hard_failed or new_deg + _EPS >= fail_thr and not (
                        mode_info["degrade_only"] and params.source_degradation is None
                    ):
                        new_st = "failed_direct"
                        crossed = "failure"
                    else:
                        new_st = "degraded"
                        crossed = "degradation"
                elif hard_failed or total_impact + _EPS >= fail_thr:
                    new_st = "failed_cascade"
                    new_deg = 1.0
                    crossed = "failure"
                elif total_impact + _EPS >= deg_thr and total_impact > _EPS:
                    new_st = "degraded"
                    # Proportionate continuous degradation below 1.0 (capped cleanly at 0.99 so degraded < failed)
                    new_deg = min(0.99, max(total_impact, deg_thr))
                    crossed = "degradation"
                elif protected_mechs:
                    new_st = "protected_failover"
                    new_deg = 0.0
                else:
                    new_st = "healthy"
                    new_deg = 0.0

                delta = abs(new_deg - prev_deg[vid])
                status_changed = new_st != prev_state[vid]

                if new_st != prev_state[vid] or new_deg != prev_deg[vid]:
                    pending_updates.append((vid, new_st, new_deg))
                contrib_by_node[vid] = node_contribs
                last_causal_by_victim[vid] = node_causal_edges
                threshold_eval_by_node[vid] = ThresholdEvaluationDetail(
                    variant=params.ltm_variant,
                    degradation_threshold=deg_thr,
                    degradation_threshold_origin=deg_thr_orig,
                    failure_threshold=fail_thr,
                    failure_threshold_origin=fail_thr_orig,
                    total_dependency_impact=total_impact,
                    threshold_crossed=crossed,  # type: ignore[arg-type]
                    weight_normalization=params.weight_normalization,
                )

                if new_st == "protected_failover" and protected_mechs:
                    protection_kind[vid] = protected_mechs[0][0]
                    reason[vid] = protected_mechs[0][1]
                    causes_by_node[vid] = [p[1] for p in protected_mechs]
                elif new_st == "healthy":
                    protection_kind.pop(vid, None)
                    reason.pop(vid, None)
                    causes_by_node[vid] = []
                else:
                    protection_kind.pop(vid, None)
                    dedup_causes = list(dict.fromkeys(node_causes))
                    causes_by_node[vid] = dedup_causes
                    if vid not in direct_set:
                        if hard_failed:
                            reason[vid] = dedup_causes[0] if dedup_causes else "Twarda awaria zależności"
                        elif new_st == "failed_cascade":
                            reason[vid] = (
                                f"Skumulowany wpływ zależności ({total_impact:.2f}) osiągnął/przekroczył "
                                f"próg pełnej awarii ({fail_thr:.2f}) w iteracji {it}"
                            )
                        else:
                            reason[vid] = (
                                f"Skumulowany wpływ zależności ({total_impact:.2f}) osiągnął/przekroczył "
                                f"próg degradacji ({deg_thr:.2f} < próg awarii {fail_thr:.2f}) w iteracji {it}"
                            )

                if delta > 1e-6 or status_changed:
                    iter_max_delta = max(iter_max_delta, delta)
                    iter_changed.append(vid)
                    still_changing.append(vid)
                    if status_changed or vid not in changed_iter:
                        changed_iter[vid] = it
                    for ce_rec in node_causal_edges:
                        iter_edges.add(ce_rec.edge_id)
                    iter_transitions.append(
                        {
                            "component_id": vid,
                            "from_status": prev_state[vid],
                            "to_status": new_st,
                            "total_impact": round(total_impact, 4),
                            "degradation": round(new_deg, 4),
                            "threshold_crossed": crossed,
                            "reason": reason.get(vid, ""),
                        }
                    )
                    next_dirty.update(dependents_wakeup.get(vid, ()))

            for u_vid, u_st, u_deg in pending_updates:
                state_xor_hash ^= _node_state_token(u_vid, state[u_vid], degradation[u_vid]) ^ _node_state_token(
                    u_vid, u_st, u_deg
                )
                state[u_vid] = u_st
                degradation[u_vid] = u_deg

            final_max_delta = iter_max_delta
            if iter_changed:
                iterations.append(
                    IterationSnapshot(
                        iteration=it,
                        changed_component_ids=sorted(set(iter_changed)),
                        max_degradation_delta=iter_max_delta,
                        active_edge_ids=sorted(iter_edges),
                        transitions=iter_transitions,
                    )
                )

            if not next_dirty:
                converged = True
                termination_status = "FIXED_POINT"
                break

            if state_xor_hash in seen_state_hashes:
                converged = False
                termination_status = "OSCILLATION_DETECTED"
                unconverged_nodes = sorted(set(still_changing))
                _add_warning(
                    "OSCILLATION_DETECTED",
                    f"Wykryto oscylację progową w iteracji {it}. Niestabilne komponenty: {', '.join(unconverged_nodes[:10])}.",
                    severity="warning",
                )
                break
            seen_state_hashes.add(state_xor_hash)
            dirty = next_dirty
        else:
            if dirty:
                converged = False
                termination_status = "MAX_ITERATIONS_REACHED"
                unconverged_nodes = sorted(
                    cid
                    for cid in (dirty | (set(still_changing) & topology.cyclic_node_ids))
                    if cid not in direct_set
                )
                _add_warning(
                    "NON_CONVERGENCE",
                    f"Model Linear Threshold osiągnął limit max_iterations={params.max_iterations} "
                    f"z {len(unconverged_nodes)} nieustalonymi komponentami.",
                    severity="warning",
                )
                for uid in unconverged_nodes:
                    state[uid] = "indeterminate"
                    reason[uid] = f"Wynik nieustalony (limit iteracji {params.max_iterations} przed zbieżnością)"
                    causes_by_node[uid].append(reason[uid])

        cascade_edges: set[str] = set()
        causal_edges: list[CausalEdgeRecord] = []
        seen_ce: set[tuple[str, str, str]] = set()
        for vid in topology.node_ids:
            for rec in last_causal_by_victim.get(vid, ()):
                k = (rec.edge_id, rec.cause_id, rec.victim_id)
                if k not in seen_ce:
                    seen_ce.add(k)
                    causal_edges.append(rec)
                    if rec.impact > 0.0 or rec.role == "resilience_shielded":
                        cascade_edges.add(rec.edge_id)

        corruption_impacted, rep_lost, backup_lost = _compute_non_availability_side_effects(topology, ctx, state)
        component_details: dict[str, ComponentPropagationDetail] = {}
        for cid in topology.node_ids:
            st = state[cid]
            deg = degradation[cid]
            _dt, dt_orig, _ft, ft_orig = comp_thresholds[cid]
            component_details[cid] = ComponentPropagationDetail(
                component_id=cid,
                component_name=topology.nodes[cid].name,
                status=st,
                degradation=deg,
                initial_dimensions=initial_component_dimensions(cid, topology),
                final_dimensions=derive_final_component_dimensions(
                    cid,
                    status=st,
                    degradation=deg,
                    mode_def=mode_def,
                    topology=topology,
                    is_direct=cid in direct_set,
                    corruption_impacted=cid in corruption_impacted,
                    replica_or_standby_lost=cid in rep_lost,
                    backup_lost=cid in backup_lost,
                ),
                protection_kind=protection_kind.get(cid, ""),
                state_changed_iteration=changed_iter.get(cid),
                primary_reason=reason.get(cid, ""),
                causes=list(causes_by_node.get(cid, ())),
                contributing_dependencies=list(contrib_by_node.get(cid, ())),
                dependency_groups=list(groups_by_node.get(cid, ())),
                threshold_evaluation=threshold_eval_by_node.get(cid),
                resilience_evaluation=resilience_by_node.get(cid),
                in_cycle=cid in topology.cyclic_node_ids,
                config_provenance={
                    "degradation_threshold_origin": dt_orig,
                    "failure_threshold_origin": ft_orig,
                    "ltm_variant": params.ltm_variant,
                    "weight_normalization": params.weight_normalization,
                },
            )

        provenance, prov_warnings = _build_config_provenance_summary(
            topology, ctx, weight_origins, threshold_origins
        )
        warnings.extend(prov_warnings)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        conv_warning = None
        if not converged:
            conv_warning = (
                f"Brak zbieżności przed limitem {params.max_iterations} iteracji "
                f"(status: {termination_status})."
            )

        return StrategyExecutionOutput(
            model_descriptor=self._DESCRIPTOR,
            params=params,
            initial_state_id=topology.initial_state_id,
            direct_failure_ids=ctx.direct_failure_ids,
            state=state,
            degradation=degradation,
            reason=reason,
            protection_kind=protection_kind,
            cascade_edges=cascade_edges,
            edge_weights_used=edge_weights_used,
            component_details=component_details,
            causal_edges=causal_edges,
            iterations=iterations,
            convergence=ConvergenceReport(
                converged=converged,
                termination_status=termination_status,  # type: ignore[arg-type]
                iterations_executed=iterations_executed,
                max_iterations=params.max_iterations,
                final_max_delta=final_max_delta,
                epsilon=1e-6,
                unconverged_component_ids=unconverged_nodes,
                warning=conv_warning,
            ),
            indeterminate_checks=indeterminate_checks,
            warnings=warnings,
            config_provenance=provenance,
            computation_time_ms=elapsed_ms,
            evaluated_edges_count=evaluated_edges_count,
            model_variant=params.ltm_variant,
        )


# ===========================================================================
# Extensible Strategy Registry
# ===========================================================================


class UnknownPropagationModelError(KeyError):
    """Raised when a requested propagation model ID is not registered."""


class PropagationModelRegistry:
    """Registry of available failure propagation strategies."""

    def __init__(self) -> None:
        self._strategies: dict[str, FailurePropagationStrategy] = {}
        self._order: list[str] = []

    def register(self, strategy: FailurePropagationStrategy) -> None:
        desc = strategy.descriptor()
        if desc.id not in self._strategies:
            self._order.append(desc.id)
        self._strategies[desc.id] = strategy

    def get(self, model_id: str) -> FailurePropagationStrategy:
        strat = self._strategies.get(model_id)
        if strat is None:
            raise UnknownPropagationModelError(
                f"Unknown failure propagation model: {model_id!r}. "
                f"Available models: {', '.join(self._order)}."
            )
        return strat

    def list_ids(self) -> tuple[str, ...]:
        return tuple(self._order)

    def describe_all(self) -> list[dict[str, Any]]:
        return [self._strategies[mid].descriptor().to_dict() for mid in self._order]


DEFAULT_FAILURE_PROPAGATION_REGISTRY = PropagationModelRegistry()
DEFAULT_FAILURE_PROPAGATION_REGISTRY.register(DeterministicBfsStrategy())
DEFAULT_FAILURE_PROPAGATION_REGISTRY.register(WeightedCascadeStrategy())
DEFAULT_FAILURE_PROPAGATION_REGISTRY.register(LinearThresholdStrategy())

__all__ = [
    "DEFAULT_FAILURE_PROPAGATION_REGISTRY",
    "DEFAULT_RELATION_TYPE_WEIGHTS",
    "STRUCTURAL_HARD_REL_TYPES",
    "DeterministicBfsStrategy",
    "FailurePropagationStrategy",
    "LinearThresholdStrategy",
    "PropagationModelRegistry",
    "UnknownPropagationModelError",
    "WeightedCascadeStrategy",
]
