"""Shared Boolean Dependency Rules (AND, OR, K-of-N, Quorum, Active/Standby) and Enhanced Resilience Evaluator.

Used identically by ALL propagation strategies (Deterministic BFS, Weighted Dependency Cascade,
and Linear Threshold Cascade) so dependency semantics and HA/failover/replication checks remain
consistent across models without double-counting or illusory redundancy.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from app.domain.sim_engine.failure_modes import FailureDomain
from app.domain.sim_engine.failure_propagation.models import (
    DependencyGroupOutcome,
    FailureNodeStatus,
    ResilienceEvaluationDetail,
)
from app.domain.sim_engine.failure_propagation.topology import (
    PropagationRunContext,
    ResolvedDependencyGroupSpec,
    SharedFailureTopology,
)

_FAILED_STATES = frozenset({"failed_direct", "failed_cascade"})
_USABLE_HEALTHY_STATES = frozenset({"healthy", "protected_failover"})


def _edge_blocks_failover(edge_obj, failure_mode_code: str) -> tuple[bool, list[str], list[str]]:
    """Inspect FAILOVER_TO / REPLICATES_TO contract properties for promotion eligibility."""
    eprops = edge_obj.properties or {}
    blockers: list[str] = []
    assumptions: list[str] = []

    fo_mode = eprops.get("failover_mode")
    if fo_mode == "manual":
        blockers.append("failover_mode=manual")
    elif fo_mode is None:
        assumptions.append(
            f"Edge '{edge_obj.id}' ({edge_obj.type_key}) omits failover_mode; assuming automatic promotion."
        )

    fencing = eprops.get("fencing_enabled")
    if fencing is False:
        blockers.append("fencing_enabled=false (split-brain risk)")
    elif fencing is None and failure_mode_code == "network_partition":
        assumptions.append(
            f"Edge '{edge_obj.id}' omits fencing_enabled during network_partition; verify STONITH/quorum fencing."
        )

    lag_ms = eprops.get("replication_lag_ms")
    max_rpo_ms = eprops.get("max_rpo_ms")
    if (
        isinstance(lag_ms, (int, float))
        and not isinstance(lag_ms, bool)
        and isinstance(max_rpo_ms, (int, float))
        and not isinstance(max_rpo_ms, bool)
        and float(lag_ms) > float(max_rpo_ms)
    ):
        blockers.append(f"replication_lag_ms ({lag_ms}) > max_rpo_ms ({max_rpo_ms})")

    if eprops.get("replication_state") in ("broken", "split_brain"):
        blockers.append(f"replication_state={eprops.get('replication_state')}")

    return bool(blockers), blockers, assumptions


def _has_failed_structural_or_hard_dependency(
    cid: str,
    topology: SharedFailureTopology,
    state: dict[str, FailureNodeStatus],
) -> tuple[bool, list[str]]:
    """Check whether a standby/replica node's own host, storage, network, or hard deps are failed."""
    reasons: list[str] = []

    # Transitive hosts & structural providers
    for prov_id, _edge_id, rel_kind in topology.structural_providers_of.get(cid, ()):
        if state.get(prov_id) in _FAILED_STATES:
            reasons.append(f"standby_dependency_failed:{rel_kind}:{prov_id}")

    # Shared storage dependencies
    for st_id in topology.storage_deps_of.get(cid, ()):
        if state.get(st_id) in _FAILED_STATES:
            reasons.append(f"standby_shared_storage_failed:{st_id}")

    # Shared network dependencies
    for net_id in topology.network_deps_of.get(cid, ()):
        if state.get(net_id) in _FAILED_STATES:
            reasons.append(f"standby_shared_network_failed:{net_id}")

    # Direct hard functional dependencies (non-grouped REQUIRES / READS_WRITES / WRITES_TO)
    for dep_edge in topology.outgoing_deps_by_victim.get(cid, ()):
        if dep_edge.type_key in ("REQUIRES", "READS_WRITES", "WRITES_TO"):
            if dep_edge.properties.get("failure_impact") == "none":
                continue
            if dep_edge.properties.get("dependency_mode") in ("soft", "async_buffered"):
                continue
            if state.get(dep_edge.cause_id) in _FAILED_STATES:
                reasons.append(f"standby_hard_dependency_failed:{dep_edge.type_key}:{dep_edge.cause_id}")

    return bool(reasons), reasons


def _shared_domains_between(
    a_id: str,
    b_id: str,
    topology: SharedFailureTopology,
) -> tuple[str, ...]:
    dom_a = topology.failure_domains_of.get(a_id, frozenset())
    dom_b = topology.failure_domains_of.get(b_id, frozenset())
    shared = dom_a & dom_b
    return tuple(sorted(shared))


def _failed_shared_domains(
    shared_domains: tuple[str, ...],
    topology: SharedFailureTopology,
    state: dict[str, FailureNodeStatus],
    failure_mode_domain: FailureDomain,
) -> tuple[str, ...]:
    """Identify which shared failure domains are currently compromised."""
    compromised: list[str] = []
    for dom in shared_domains:
        if dom.startswith("host:"):
            host_id = dom[5:]
            if state.get(host_id) in _FAILED_STATES:
                compromised.append(dom)
        elif dom.startswith("storage:"):
            st_id = dom[8:]
            if state.get(st_id) in _FAILED_STATES:
                compromised.append(dom)
        elif dom.startswith("net:"):
            net_id = dom[4:]
            if state.get(net_id) in _FAILED_STATES:
                compromised.append(dom)
        elif dom.startswith("phys:"):
            parts = dom.split(":", 2)
            if len(parts) == 3 and state.get(parts[2]) in _FAILED_STATES:
                compromised.append(dom)
        elif dom.startswith("fd:") and failure_mode_domain == FailureDomain.PHYSICAL:
            fd_name = dom[3:]
            if any(state.get(m) in _FAILED_STATES for m in topology.explicit_failure_domains.get(fd_name, ())):
                compromised.append(dom)
    return tuple(compromised)


def evaluate_provider_resilience(
    provider_id: str,
    topology: SharedFailureTopology,
    ctx: PropagationRunContext,
    state: dict[str, FailureNodeStatus],
    degradation: dict[str, float],
) -> ResilienceEvaluationDetail:
    """Evaluate HA, Active/Standby Failover, and Data Replication for a failed/degraded provider.

    Enforces Section 8 invariants:
    - Never blindly relies on `replica_count >= 2` when host, storage, network, or failure domain failed.
    - Separates HA service redundancy, Active/Standby failover, data replication, and backup (BACKED_UP_BY
      NEVER absorbs service availability outages).
    - Checks real availability of standby/replica nodes, their required dependencies, quorum, fencing,
      failover mode, replication lag, and shared failure domains.
    - Emits explicit warnings/assumptions when required resilience metadata is missing.
    """
    node = topology.nodes[provider_id]
    props = node.properties
    mode_code = ctx.failure_mode_def.legacy_key
    mode_domain = ctx.failure_mode_def.failure_domain
    blocking_reasons: list[str] = []
    assumptions: list[str] = []
    shared_domains_all: set[str] = set()

    # Check whether provider's own host, physical utility, storage, or network failed
    host_failed = False
    for prov_id, _eid, rel_kind in topology.structural_providers_of.get(provider_id, ()):
        if state.get(prov_id) in _FAILED_STATES:
            host_failed = True
            blocking_reasons.append(f"underlying_{rel_kind.lower()}_failed:{prov_id}")
    shared_storage_failed = [
        st_id for st_id in topology.storage_deps_of.get(provider_id, ()) if state.get(st_id) in _FAILED_STATES
    ]
    if shared_storage_failed:
        blocking_reasons.append(f"shared_storage_failed:{','.join(shared_storage_failed)}")
    shared_net_failed = [
        net_id for net_id in topology.network_deps_of.get(provider_id, ()) if state.get(net_id) in _FAILED_STATES
    ]
    if shared_net_failed:
        blocking_reasons.append(f"shared_network_failed:{','.join(shared_net_failed)}")

    # 1) Active-Active HA / Cluster Redundancy
    if ctx.ha_works:
        replicas_raw = props.get("replica_count", 1)
        has_multi_replica = (
            isinstance(replicas_raw, (int, float))
            and not isinstance(replicas_raw, bool)
            and float(replicas_raw) >= 2.0
        )
        replicas_int = int(replicas_raw) if has_multi_replica else 1
        quorum_raw = props.get("quorum_size")
        req_quorum = (
            int(quorum_raw)
            if isinstance(quorum_raw, int) and not isinstance(quorum_raw, bool) and quorum_raw >= 1
            else None
        )

        if has_multi_replica:
            if host_failed:
                blocking_reasons.append("ha_defeated_by_host_or_physical_domain_failure")
            elif shared_storage_failed:
                blocking_reasons.append("ha_defeated_by_shared_storage_failure")
            elif shared_net_failed:
                blocking_reasons.append("ha_defeated_by_shared_network_failure")
            elif mode_code not in ("crash_outage", "degradation_50pct"):
                blocking_reasons.append(f"ha_in_place_cannot_absorb_{mode_code}")
            else:
                # If explicit replica peers exist via REPLICATES_TO, check their real availability & shared hosts!
                rep_edges = topology.replication_edges.get(provider_id, ())
                if rep_edges:
                    surviving_peers: list[str] = []
                    for re_edge in rep_edges:
                        peer_id = re_edge.target
                        sh = _shared_domains_between(provider_id, peer_id, topology)
                        shared_domains_all.update(sh)
                        comp_sh = _failed_shared_domains(sh, topology, state, mode_domain)
                        peer_dep_failed, peer_dep_reasons = _has_failed_structural_or_hard_dependency(
                            peer_id, topology, state
                        )
                        if (
                            state.get(peer_id) in _USABLE_HEALTHY_STATES
                            and not comp_sh
                            and not peer_dep_failed
                        ):
                            surviving_peers.append(peer_id)
                        elif comp_sh:
                            blocking_reasons.append(f"replica_{peer_id}_shares_failed_domain:{','.join(comp_sh)}")
                        elif peer_dep_failed:
                            blocking_reasons.extend(peer_dep_reasons)
                    effective_quorum = req_quorum if req_quorum is not None else 1
                    if len(surviving_peers) >= effective_quorum:
                        if shared_domains_all:
                            assumptions.append(
                                f"HA replicas share failure domain(s) {sorted(shared_domains_all)}; "
                                "vulnerable to common-cause physical failure."
                            )
                        return ResilienceEvaluationDetail(
                            protected=True,
                            mechanism="ha",
                            standby_or_replica_ids=tuple(surviving_peers),
                            available_replica_count=len(surviving_peers),
                            required_quorum=effective_quorum,
                            quorum_satisfied=True,
                            shared_failure_domains=tuple(sorted(shared_domains_all)),
                            assumptions=tuple(assumptions),
                            summary=(
                                f"Klaster HA ({len(surviving_peers)} sprawne repliki >= quorum {effective_quorum}) "
                                "przejął ruch"
                            ),
                        )
                    blocking_reasons.append(
                        f"ha_quorum_not_met:{len(surviving_peers)}/{effective_quorum}"
                    )
                else:
                    # Only declared `replica_count >= 2` without explicit replica nodes
                    surviving_est = max(0, replicas_int - 1)
                    quorum_ok = True if req_quorum is None else (surviving_est >= req_quorum)
                    if quorum_ok:
                        if topology.host_of.get(provider_id) and not props.get("failure_domain"):
                            assumptions.append(
                                f"Component '{node.name}' declares replica_count={replicas_int} on single host "
                                f"'{topology.host_of[provider_id]}' without multi-host placement; protects against "
                                "single-process crash only, NOT host/storage destruction."
                            )
                        else:
                            assumptions.append(
                                f"Component '{node.name}' declares replica_count={replicas_int} without explicit "
                                "replica topology nodes; assuming process-isolated replicas on healthy infrastructure."
                            )
                        return ResilienceEvaluationDetail(
                            protected=True,
                            mechanism="ha",
                            available_replica_count=surviving_est,
                            required_quorum=req_quorum,
                            quorum_satisfied=True if req_quorum is not None else None,
                            assumptions=tuple(assumptions),
                            summary=f"Klaster HA (Active-Active ×{replicas_int}) przejął ruch",
                        )
                    blocking_reasons.append(f"ha_declared_quorum_lost:{surviving_est}<{req_quorum}")

    # 2) Directed Active / Standby Failover (primary --FAILOVER_TO--> standby)
    degraded_failover_candidate: ResilienceEvaluationDetail | None = None
    if ctx.failover_works:
        replicated_targets = {e.target for e in topology.replication_edges.get(provider_id, ())}
        for fe in topology.failover_edges.get(provider_id, ()):
            peer_id = fe.target
            peer_name = topology.nodes[peer_id].name
            peer_state = state.get(peer_id, "healthy")
            sh = _shared_domains_between(provider_id, peer_id, topology)
            shared_domains_all.update(sh)
            comp_sh = _failed_shared_domains(sh, topology, state, mode_domain)

            if comp_sh:
                blocking_reasons.append(
                    f"failover_standby_{peer_id}_shares_failed_domain:{','.join(comp_sh)}"
                )
                continue

            if peer_state in _FAILED_STATES or peer_state == "indeterminate":
                blocking_reasons.append(f"failover_standby_{peer_id}_unavailable:{peer_state}")
                continue

            dep_failed, dep_reasons = _has_failed_structural_or_hard_dependency(peer_id, topology, state)
            if dep_failed:
                blocking_reasons.extend(dep_reasons)
                continue

            # Logical data corruption replicates to synchronized standby
            if mode_code == "data_corruption" and (
                peer_id in replicated_targets
                or fe.properties.get("replication_mode") in ("sync", "semi_sync", "async")
            ):
                blocking_reasons.append(f"logical_corruption_replicated_to_standby:{peer_id}")
                continue

            blocked, edge_blockers, edge_assumptions = _edge_blocks_failover(fe, mode_code)
            assumptions.extend(edge_assumptions)
            if blocked:
                blocking_reasons.extend(edge_blockers)
                continue

            if sh:
                assumptions.append(
                    f"Primary '{node.name}' and standby '{peer_name}' share domain(s) {list(sh)}; "
                    "failover succeeds for software crash but would fail under common-cause outage."
                )

            if peer_state in _USABLE_HEALTHY_STATES:
                return ResilienceEvaluationDetail(
                    protected=True,
                    mechanism="failover",
                    degraded_failover=False,
                    residual_degradation=0.0,
                    standby_or_replica_ids=(peer_id,),
                    available_replica_count=1,
                    shared_failure_domains=sh,
                    assumptions=tuple(dict.fromkeys(assumptions)),
                    summary=f"Failover na węzeł zapasowy ({peer_name})",
                )
            if peer_state == "degraded":
                stby_deg = degradation.get(peer_id, ctx.degraded_impact_pct / 100.0)
                if degraded_failover_candidate is None or stby_deg < degraded_failover_candidate.residual_degradation:
                    degraded_failover_candidate = ResilienceEvaluationDetail(
                        protected=True,
                        mechanism="failover",
                        degraded_failover=True,
                        residual_degradation=stby_deg,
                        standby_or_replica_ids=(peer_id,),
                        available_replica_count=1,
                        shared_failure_domains=sh,
                        assumptions=tuple(dict.fromkeys(assumptions)),
                        summary=f"Failover na zdegradowany węzeł zapasowy ({peer_name}, degradacja {int(round(stby_deg * 100))}%)",
                    )

    if degraded_failover_candidate is not None:
        return degraded_failover_candidate

    # 3) Directed Data Replication promotion (primary --REPLICATES_TO--> replica)
    if ctx.replication_works:
        if mode_code == "data_corruption" and topology.replication_edges.get(provider_id):
            blocking_reasons.append("data_corruption_replicates_to_replicas")
        else:
            for re_edge in topology.replication_edges.get(provider_id, ()):
                peer_id = re_edge.target
                peer_name = topology.nodes[peer_id].name
                peer_state = state.get(peer_id, "healthy")
                sh = _shared_domains_between(provider_id, peer_id, topology)
                shared_domains_all.update(sh)
                comp_sh = _failed_shared_domains(sh, topology, state, mode_domain)
                if comp_sh:
                    blocking_reasons.append(f"replica_{peer_id}_shares_failed_domain:{','.join(comp_sh)}")
                    continue
                if peer_state in _FAILED_STATES or peer_state == "indeterminate":
                    blocking_reasons.append(f"replica_{peer_id}_unavailable:{peer_state}")
                    continue
                dep_failed, dep_reasons = _has_failed_structural_or_hard_dependency(peer_id, topology, state)
                if dep_failed:
                    blocking_reasons.extend(dep_reasons)
                    continue
                blocked, edge_blockers, edge_assumptions = _edge_blocks_failover(re_edge, mode_code)
                assumptions.extend(edge_assumptions)
                if blocked:
                    blocking_reasons.extend(edge_blockers)
                    continue

                if sh:
                    assumptions.append(
                        f"Primary '{node.name}' and replica '{peer_name}' share domain(s) {list(sh)}; "
                        "common-cause failure would defeat replica promotion."
                    )

                if peer_state in _USABLE_HEALTHY_STATES:
                    return ResilienceEvaluationDetail(
                        protected=True,
                        mechanism="replication",
                        degraded_failover=False,
                        residual_degradation=0.0,
                        standby_or_replica_ids=(peer_id,),
                        available_replica_count=1,
                        shared_failure_domains=sh,
                        assumptions=tuple(dict.fromkeys(assumptions)),
                        summary=f"Promocja zdrowej repliki ({peer_name})",
                    )
                if peer_state == "degraded":
                    rep_deg = degradation.get(peer_id, ctx.degraded_impact_pct / 100.0)
                    return ResilienceEvaluationDetail(
                        protected=True,
                        mechanism="replication",
                        degraded_failover=True,
                        residual_degradation=rep_deg,
                        standby_or_replica_ids=(peer_id,),
                        available_replica_count=1,
                        shared_failure_domains=sh,
                        assumptions=tuple(dict.fromkeys(assumptions)),
                        summary=f"Promocja zdegradowanej repliki ({peer_name})",
                    )

    # Note explicitly: BACKED_UP_BY does NOT stop service availability outage propagation.
    if topology.backup_targets.get(provider_id):
        assumptions.append(
            f"Component '{node.name}' has BACKED_UP_BY target(s); backups protect RPO/data recovery only "
            "and do NOT prevent real-time service outage propagation."
        )

    return ResilienceEvaluationDetail(
        protected=False,
        mechanism="none",
        shared_failure_domains=tuple(sorted(shared_domains_all)),
        blocking_reasons=tuple(dict.fromkeys(blocking_reasons)),
        assumptions=tuple(dict.fromkeys(assumptions)),
        summary="Brak skutecznej ochrony HA/Failover" if not blocking_reasons else f"Ochrona nieskuteczna ({'; '.join(dict.fromkeys(blocking_reasons))})",
    )


@dataclass(slots=True)
class EvaluatedConsumerGroups:
    """Consolidated result of evaluating ALL boolean dependency groups for a component."""

    hard_failure_outcomes: list[DependencyGroupOutcome] = field(default_factory=list)
    degraded_outcomes: list[DependencyGroupOutcome] = field(default_factory=list)
    protected_outcomes: list[DependencyGroupOutcome] = field(default_factory=list)
    all_outcomes: list[DependencyGroupOutcome] = field(default_factory=list)
    covered_member_ids: set[str] = field(default_factory=set)
    covered_edge_ids: set[str] = field(default_factory=set)


def evaluate_consumer_dependency_groups(
    consumer_id: str,
    topology: SharedFailureTopology,
    ctx: PropagationRunContext,
    state: dict[str, FailureNodeStatus],
    degradation: dict[str, float],
    resilience_lookup: Callable[[str], ResilienceEvaluationDetail],
    *,
    record_indeterminate: Callable[[str, str, str, str], None] | None = None,
) -> EvaluatedConsumerGroups:
    """Evaluate all explicit AND/OR/K-of-N/Quorum/Active-Standby groups (and implicit ROUTES_TO group) for `consumer_id`.

    Guarantees:
    - Multiple independent groups on the same component combine as logical AND across groups:
      `(PG_Pri OR PG_Rep) AND (DNS1 OR DNS2) AND Auth`.
    - Hard dependency failures are never masked by low edge weights or high thresholds.
    - Covered edges/members are returned so weighted/threshold aggregators never double-count them.
    """
    result = EvaluatedConsumerGroups()
    groups = list(ctx.effective_dependency_groups.get(consumer_id, ()))

    # Add implicit multi-backend ROUTES_TO redundancy group when not already covered by explicit group
    explicit_covered_members: set[str] = set()
    for g in groups:
        explicit_covered_members.update(g.member_ids)
        explicit_covered_members.update(g.standby_ids)

    routes = topology.outgoing_routes.get(consumer_id, ())
    if (
        len(routes) >= 2
        and not any(re_obj.properties.get("dependency_mode") == "and" for re_obj in routes)
        and not any(re_obj.target in explicit_covered_members for re_obj in routes)
    ):
        min_k_raw = topology.nodes[consumer_id].properties.get("min_healthy_targets", 1)
        min_k = int(min_k_raw) if isinstance(min_k_raw, (int, float)) and not isinstance(min_k_raw, bool) and min_k_raw >= 1 else 1
        groups.append(
            ResolvedDependencyGroupSpec(
                group_id="__implicit_routes_to__",
                consumer_id=consumer_id,
                operator="K_OF_N" if min_k > 1 else "OR",
                member_ids=tuple(re_obj.target for re_obj in routes),
                edge_ids=tuple(re_obj.id for re_obj in routes),
                minimum_required=min_k,
                required=True,
                allow_degraded_member=True,
                origin="implicit_routes_to",
            )
        )

    for grp in groups:
        result.covered_member_ids.update(grp.member_ids)
        result.covered_member_ids.update(grp.standby_ids)
        result.covered_edge_ids.update(grp.edge_ids)
        # Also mark any edge from consumer_id to any member of this group as covered (no double counting)
        member_set = set(grp.member_ids) | set(grp.standby_ids)
        for dep_e in topology.outgoing_deps_by_victim.get(consumer_id, ()):
            if dep_e.cause_id in member_set:
                result.covered_edge_ids.add(dep_e.edge_id)

        # Evaluate each member's effective availability (accounting for member's own resilience)
        healthy_m: list[str] = []
        degraded_m: list[str] = []
        failed_m: list[str] = []
        member_eff_deg: dict[str, float] = {}

        for mid in grp.member_ids:
            mst = state.get(mid, "healthy")
            mdeg = degradation.get(mid, 0.0)
            if mst in _USABLE_HEALTHY_STATES:
                healthy_m.append(mid)
                member_eff_deg[mid] = 0.0
            elif mst in _FAILED_STATES:
                res = resilience_lookup(mid)
                if res.protected and not res.degraded_failover:
                    healthy_m.append(mid)
                    member_eff_deg[mid] = 0.0
                elif res.protected and res.degraded_failover:
                    degraded_m.append(mid)
                    member_eff_deg[mid] = res.residual_degradation
                else:
                    failed_m.append(mid)
                    member_eff_deg[mid] = 1.0
            elif mst == "degraded":
                degraded_m.append(mid)
                member_eff_deg[mid] = mdeg if mdeg > 0.0 else (ctx.degraded_impact_pct / 100.0)
            else:
                failed_m.append(mid)
                member_eff_deg[mid] = 1.0

        # Shared failure domain awareness across group members
        shared_doms: set[str] = set()
        if len(grp.member_ids) >= 2:
            dom_counts: dict[str, int] = {}
            for mid in grp.member_ids:
                for d in topology.failure_domains_of.get(mid, ()):
                    dom_counts[d] = dom_counts.get(d, 0) + 1
            for d, cnt in dom_counts.items():
                if cnt >= 2:
                    shared_doms.add(d)

        n_total = len(grp.member_ids)
        n_healthy = len(healthy_m)
        n_degraded = len(degraded_m)
        usable = list(healthy_m) + (list(degraded_m) if grp.allow_degraded_member else [])
        n_usable = len(usable)
        op = grp.operator

        # Special capacity check for implicit ROUTES_TO group (100% INFRA-105 parity)
        if grp.origin == "implicit_routes_to":
            req_k = grp.minimum_required or 1
            if n_usable < req_k:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=False,
                    degraded_only=False,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=len(failed_m),
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=tuple(failed_m),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=1.0,
                    reason=f"Utrata redundancji ROUTES_TO ({n_usable}/{n_total} < min {req_k})",
                )
                result.all_outcomes.append(outcome)
                result.hard_failure_outcomes.append(outcome)
                continue

            # Capacity check when demand is declared on ROUTES_TO edges or consumer node
            edge_demands = [
                float(re_obj.properties["requests_per_second"])
                for re_obj in routes
                if isinstance(re_obj.properties.get("requests_per_second"), (int, float))
                and not isinstance(re_obj.properties.get("requests_per_second"), bool)
                and float(re_obj.properties["requests_per_second"]) > 0
            ]
            cprops = topology.nodes[consumer_id].properties
            demand_raw = (
                sum(edge_demands)
                if edge_demands
                else (
                    cprops.get("requests_per_second")
                    or cprops.get("required_rps")
                    or cprops.get("peak_rps")
                )
            )
            has_any_loss = bool(failed_m) or bool(degraded_m)
            if not has_any_loss:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=False,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=0,
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=(),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=0.0,
                    reason="Wszystkie backendy ROUTES_TO sprawne",
                )
                result.all_outcomes.append(outcome)
                continue

            if isinstance(demand_raw, (int, float)) and not isinstance(demand_raw, bool) and float(demand_raw) > 0:
                caps_present = True
                total_cap = 0.0
                for tid in healthy_m:
                    cap = topology.nodes[tid].properties.get("requests_per_second")
                    if isinstance(cap, (int, float)) and not isinstance(cap, bool) and float(cap) >= 0:
                        total_cap += float(cap)
                    else:
                        caps_present = False
                for tid in degraded_m:
                    cap = topology.nodes[tid].properties.get("requests_per_second")
                    if isinstance(cap, (int, float)) and not isinstance(cap, bool) and float(cap) >= 0:
                        total_cap += float(cap) * max(0.0, 1.0 - member_eff_deg.get(tid, 0.5))
                    else:
                        caps_present = False
                if not caps_present:
                    if record_indeterminate is not None:
                        record_indeterminate(
                            consumer_id,
                            "routes_to.capacity",
                            "requests_per_second",
                            f"Missing requests_per_second on surviving ROUTES_TO targets of '{topology.nodes[consumer_id].name}'.",
                        )
                    deg_only = n_healthy < req_k
                    imp = min((member_eff_deg[m] for m in degraded_m), default=0.5) if deg_only else 0.0
                    reason_str = (
                        f"Ruch przekierowany na sprawne backendy ({n_healthy}/{n_total}; pojemność nieznana)"
                    )
                elif total_cap < float(demand_raw):
                    deg_only = True
                    shortfall_ratio = max(0.1, min(0.95, 1.0 - (total_cap / float(demand_raw))))
                    imp = shortfall_ratio
                    reason_str = (
                        f"Przeciążenie ocalałych backendów ROUTES_TO ({total_cap:.0f} < {float(demand_raw):.0f} req/s)"
                    )
                else:
                    deg_only = False
                    imp = 0.0
                    reason_str = (
                        f"Redundancja ROUTES_TO ({n_healthy}/{n_total} sprawnych, "
                        f"pojemność {total_cap:.0f} >= {float(demand_raw):.0f} req/s)"
                    )
            elif n_healthy >= req_k:
                deg_only = False
                imp = 0.0
                reason_str = f"Redundancja ROUTES_TO ({n_healthy}/{n_total} sprawnych backendów)"
            else:
                deg_only = True
                imp = min((member_eff_deg[m] for m in degraded_m), default=0.5)
                reason_str = f"Wszystkie aktywne backendy ROUTES_TO zdegradowane ({n_degraded}/{n_total})"

            outcome = DependencyGroupOutcome(
                group_id=grp.group_id,
                operator=op,
                required=grp.required,
                satisfied=True,
                degraded_only=deg_only,
                usable_count=n_usable,
                healthy_count=n_healthy,
                degraded_count=n_degraded,
                failed_count=len(failed_m),
                required_count=req_k,
                total_count=n_total,
                member_ids=grp.member_ids,
                surviving_member_ids=tuple(usable),
                failed_member_ids=tuple(failed_m),
                shared_failure_domains=tuple(sorted(shared_doms)),
                impact_contribution=imp,
                reason=reason_str,
            )
            result.all_outcomes.append(outcome)
            if deg_only:
                result.degraded_outcomes.append(outcome)
            else:
                result.protected_outcomes.append(outcome)
            continue

        # Standard explicit Boolean Dependency Groups: AND, OR, K_OF_N, QUORUM, ACTIVE_STANDBY
        if op == "AND":
            req_k = n_total
            satisfied = n_usable == n_total
            if not satisfied:
                failed_names = ", ".join(topology.nodes[m].name for m in failed_m)
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=False,
                    degraded_only=not grp.required,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=len(failed_m),
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=tuple(failed_m),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=1.0 if grp.required else (grp.weight if grp.weight is not None else 0.5),
                    reason=f"Grupa AND '{grp.group_id}' niespełniona: brak wymaganej zależności ({failed_names})",
                )
                result.all_outcomes.append(outcome)
                if grp.required:
                    result.hard_failure_outcomes.append(outcome)
                else:
                    result.degraded_outcomes.append(outcome)
            elif degraded_m:
                worst_deg = max(member_eff_deg[m] for m in degraded_m)
                if grp.weight is not None:
                    worst_deg = min(1.0, worst_deg * grp.weight)
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=True,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=0,
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=(),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=worst_deg,
                    reason=f"Grupa AND '{grp.group_id}' zdegradowana ({n_degraded}/{n_total} elementów zdegradowanych)",
                )
                result.all_outcomes.append(outcome)
                result.degraded_outcomes.append(outcome)
            else:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=False,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=0,
                    failed_count=0,
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=(),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=0.0,
                    reason=f"Grupa AND '{grp.group_id}' spełniona ({n_healthy}/{n_total})",
                )
                result.all_outcomes.append(outcome)

        elif op in ("OR", "K_OF_N", "QUORUM"):
            if op == "OR":
                req_k = 1
            elif op == "K_OF_N":
                req_k = grp.minimum_required if grp.minimum_required is not None else 1
            else:
                req_k = grp.quorum_size if grp.quorum_size is not None else (n_total // 2) + 1

            if n_usable < req_k:
                failed_names = ", ".join(topology.nodes[m].name for m in failed_m)
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=False,
                    degraded_only=not grp.required,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=len(failed_m),
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=tuple(failed_m),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=1.0 if grp.required else (grp.weight if grp.weight is not None else 0.5),
                    reason=(
                        f"Grupa {op} '{grp.group_id}' niespełniona ({n_usable}/{n_total} < wymagane {req_k}; "
                        f"uszkodzone: {failed_names})"
                    ),
                )
                result.all_outcomes.append(outcome)
                if grp.required:
                    result.hard_failure_outcomes.append(outcome)
                else:
                    result.degraded_outcomes.append(outcome)
            elif n_healthy >= req_k:
                had_failure = bool(failed_m) or bool(degraded_m)
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=False,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=len(failed_m),
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=tuple(failed_m),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=0.0,
                    reason=(
                        f"Grupa {op} '{grp.group_id}' zachowała redundancję ({n_healthy}/{n_total} sprawnych >= {req_k})"
                    ),
                )
                result.all_outcomes.append(outcome)
                if had_failure:
                    result.protected_outcomes.append(outcome)
            else:
                # Satisfied only by relying on degraded members -> consolidated group degradation
                needed_from_deg = req_k - n_healthy
                sorted_deg_vals = sorted(member_eff_deg[m] for m in degraded_m)
                grp_imp = sorted_deg_vals[min(len(sorted_deg_vals) - 1, max(0, needed_from_deg - 1))]
                if grp.weight is not None:
                    grp_imp = min(1.0, grp_imp * grp.weight)
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=True,
                    usable_count=n_usable,
                    healthy_count=n_healthy,
                    degraded_count=n_degraded,
                    failed_count=len(failed_m),
                    required_count=req_k,
                    total_count=n_total,
                    member_ids=grp.member_ids,
                    surviving_member_ids=tuple(usable),
                    failed_member_ids=tuple(failed_m),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=grp_imp,
                    reason=(
                        f"Grupa {op} '{grp.group_id}' zdegradowana ({n_healthy} sprawnych + {n_degraded} zdegradowanych >= {req_k})"
                    ),
                )
                result.all_outcomes.append(outcome)
                result.degraded_outcomes.append(outcome)

        elif op == "ACTIVE_STANDBY":
            active_id = grp.member_ids[0]
            standby_candidates = list(grp.standby_ids) if grp.standby_ids else list(grp.member_ids[1:])
            # Also include FAILOVER_TO targets of active_id if no explicit standby list was given
            if not standby_candidates:
                standby_candidates = [fe.target for fe in topology.failover_edges.get(active_id, ())]

            active_st = state.get(active_id, "healthy")
            if active_st in _USABLE_HEALTHY_STATES:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=False,
                    usable_count=1,
                    healthy_count=1,
                    degraded_count=0,
                    failed_count=0,
                    required_count=1,
                    total_count=1 + len(standby_candidates),
                    member_ids=grp.member_ids,
                    surviving_member_ids=(active_id,),
                    failed_member_ids=(),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=0.0,
                    reason=f"Grupa ACTIVE_STANDBY '{grp.group_id}': węzeł aktywny ({topology.nodes[active_id].name}) sprawny",
                )
                result.all_outcomes.append(outcome)
                continue

            # Active failed or degraded -> evaluate failover eligibility on standbys
            res_active = resilience_lookup(active_id)
            if res_active.protected:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=res_active.degraded_failover,
                    usable_count=1,
                    healthy_count=0 if res_active.degraded_failover else 1,
                    degraded_count=1 if res_active.degraded_failover else 0,
                    failed_count=1,
                    required_count=1,
                    total_count=max(1, len(grp.member_ids)),
                    member_ids=grp.member_ids,
                    surviving_member_ids=res_active.standby_or_replica_ids,
                    failed_member_ids=(active_id,),
                    shared_failure_domains=res_active.shared_failure_domains,
                    impact_contribution=res_active.residual_degradation,
                    reason=f"Grupa ACTIVE_STANDBY '{grp.group_id}': {res_active.summary}",
                )
                result.all_outcomes.append(outcome)
                if res_active.degraded_failover:
                    result.degraded_outcomes.append(outcome)
                else:
                    result.protected_outcomes.append(outcome)
                continue

            # Check explicit standby_candidates in the group (when not wired with FAILOVER_TO edge)
            promoted_standby: str | None = None
            promoted_degraded = False
            promoted_deg_val = 0.0
            stby_blockers: list[str] = list(res_active.blocking_reasons)
            if ctx.failover_works:
                for sid in standby_candidates:
                    s_state = state.get(sid, "healthy")
                    sh = _shared_domains_between(active_id, sid, topology)
                    comp_sh = _failed_shared_domains(sh, topology, state, ctx.failure_mode_def.failure_domain)
                    dep_failed, dep_reasons = _has_failed_structural_or_hard_dependency(sid, topology, state)
                    if comp_sh:
                        stby_blockers.append(f"standby_{sid}_shares_failed_domain:{','.join(comp_sh)}")
                        continue
                    if dep_failed:
                        stby_blockers.extend(dep_reasons)
                        continue
                    if s_state in _USABLE_HEALTHY_STATES:
                        promoted_standby = sid
                        promoted_degraded = False
                        break
                    if s_state == "degraded" and grp.allow_degraded_member and promoted_standby is None:
                        promoted_standby = sid
                        promoted_degraded = True
                        promoted_deg_val = degradation.get(sid, ctx.degraded_impact_pct / 100.0)
            else:
                stby_blockers.append("failover_works=false")

            if promoted_standby is not None:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=True,
                    degraded_only=promoted_degraded,
                    usable_count=1,
                    healthy_count=0 if promoted_degraded else 1,
                    degraded_count=1 if promoted_degraded else 0,
                    failed_count=1,
                    required_count=1,
                    total_count=max(1, len(grp.member_ids)),
                    member_ids=grp.member_ids,
                    surviving_member_ids=(promoted_standby,),
                    failed_member_ids=(active_id,),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=promoted_deg_val,
                    reason=(
                        f"Grupa ACTIVE_STANDBY '{grp.group_id}': przełączenie na zapasowy "
                        f"({topology.nodes[promoted_standby].name})"
                    ),
                )
                result.all_outcomes.append(outcome)
                if promoted_degraded:
                    result.degraded_outcomes.append(outcome)
                else:
                    result.protected_outcomes.append(outcome)
            else:
                outcome = DependencyGroupOutcome(
                    group_id=grp.group_id,
                    operator=op,
                    required=grp.required,
                    satisfied=False,
                    degraded_only=not grp.required,
                    usable_count=0,
                    healthy_count=0,
                    degraded_count=0,
                    failed_count=1 + len(standby_candidates),
                    required_count=1,
                    total_count=max(1, len(grp.member_ids)),
                    member_ids=grp.member_ids,
                    surviving_member_ids=(),
                    failed_member_ids=tuple(dict.fromkeys([active_id, *standby_candidates])),
                    shared_failure_domains=tuple(sorted(shared_doms)),
                    impact_contribution=1.0 if grp.required else (grp.weight if grp.weight is not None else 0.5),
                    reason=(
                        f"Grupa ACTIVE_STANDBY '{grp.group_id}' nieudana: brak dostępnego węzła zapasowego "
                        f"({', '.join(dict.fromkeys(stby_blockers)) or 'standby_unavailable'})"
                    ),
                )
                result.all_outcomes.append(outcome)
                if grp.required:
                    result.hard_failure_outcomes.append(outcome)
                else:
                    result.degraded_outcomes.append(outcome)

    return result
