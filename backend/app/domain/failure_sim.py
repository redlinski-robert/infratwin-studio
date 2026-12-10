"""Infrastructure failure & disaster simulation engine (cascade, HA/failover, RPO data loss, financial & legal impact)."""
from __future__ import annotations

import heapq
from collections import defaultdict, deque
from sqlalchemy.orm import Session

from app.domain.cost_models import cost_model_summary, get_cost_model
from app.domain.hierarchy import (
    compute_parent_rollups,
    get_hierarchy_rules,
    is_internal_node,
    resolve_stack_reference_node,
)
from app.domain.risk_calc import (
    estimate_component_data_exposure,
    estimate_legal_penalties,
    get_num,
)
from app.domain.schemas import Edge, FailureSimulationRequest
from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
)
from app.domain.sim_engine.failure_modes import (
    FailureDomain,
    build_legacy_failure_mode_meta,
    get_failure_mode,
)
from app.domain.sim_engine.propagation import AVAILABILITY_PROPAGATION_REL_KINDS
from app.domain.validation import InvalidModel, validate_model

# Declarative compatibility map derived from MVP_FAILURE_MODES (INFRA-103 / SIM-FAIL-01,08..11)
FAILURE_MODE_META = build_legacy_failure_mode_meta()

# Derived from single RelationshipContract registry (INFRA-109 / INFRA-61)
_STRUCTURAL_CASCADE_EDGES = {"HOSTED_ON", "CONTAINS", "PART_OF", "POWERED_BY", "COOLED_BY"}
CRITICAL_DEP_EDGES = AVAILABILITY_PROPAGATION_REL_KINDS - _STRUCTURAL_CASCADE_EDGES
SOFT_DEP_EDGES = {"OPTIONAL"}


def _fmt_hours(hours: float) -> str:
    if hours < 1.0:
        mins = max(1, int(round(hours * 60)))
        return f"{mins} min ({hours:.2f}h)"
    if hours >= 720 and abs(hours % 720) < 1e-6:
        months = int(round(hours / 720))
        return f"{months} mies. ({int(round(hours))}h)"
    if hours >= 168 and abs(hours % 168) < 1e-6:
        weeks = int(round(hours / 168))
        return f"{weeks} tyg. ({int(round(hours))}h)"
    if hours >= 24 and abs(hours % 24) < 1e-6:
        days = int(round(hours / 24))
        return f"{days} dni ({int(round(hours))}h)"
    return f"{int(hours)}h" if abs(hours - round(hours)) < 1e-6 else f"{hours:.2f}h"


def _build_timeline_points(duration_hours: float) -> list[float]:
    if duration_hours < 2.0:
        base = [0.25, 0.5, 1.0, 4.0, 24.0]
    elif duration_hours <= 72.0:
        base = [1.0, 4.0, 12.0, 24.0, 72.0]
    elif duration_hours <= 720.0:
        base = [1.0, 24.0, 72.0, 168.0, 720.0]
    else:
        base = [24.0, 168.0, 720.0, 2160.0, 4320.0, 8760.0]
    cur = round(float(duration_hours), 2)
    if all(abs(cur - p) > max(0.05, p * 0.05) for p in base):
        base.append(cur)
    return sorted(base)


def simulate_failure(db: Session, req: FailureSimulationRequest) -> dict:
    types = validate_model(db, req.model)
    nodes = {n.id: n for n in req.model.components}

    direct_ids = sorted(dict.fromkeys(cid for cid in req.failed_component_ids if cid in nodes))
    if not direct_ids:
        raise InvalidModel("Wybierz co najmniej jeden istniejący komponent do symulacji uszkodzenia.")

    mode_def = get_failure_mode(req.failure_mode)
    mode_info = mode_def.to_legacy_meta()

    # Effective state of the 3 independent resilience mechanisms
    # (Backwards compatible: if ha_works / replication_works are omitted, inherit failover_works)
    ha_works = req.failover_works if req.ha_works is None else req.ha_works
    failover_works = req.failover_works
    replication_works = req.failover_works if req.replication_works is None else req.replication_works

    # Build deterministic topology maps (including directed resilience edges & physical failure domains)
    hosted_children: dict[str, list[str]] = defaultdict(list)
    physical_dep_children: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    parent_children: dict[str, list[str]] = defaultdict(list)
    host_of: dict[str, str] = {}
    incoming_deps: dict[str, list] = defaultdict(list)
    outgoing_routes: dict[str, list] = defaultdict(list)
    failover_edges: dict[str, list] = defaultdict(list)
    replication_edges: dict[str, list] = defaultdict(list)
    backup_targets: dict[str, list[str]] = defaultdict(list)
    explicit_failure_domains: dict[str, list[str]] = defaultdict(list)
    indeterminate_checks: list[dict] = []
    seen_indeterminate: set[tuple[str, str, str]] = set()

    def _record_indeterminate(comp_id: str, check: str, missing_input: str, detail: str) -> None:
        key = (comp_id, check, missing_input)
        if key in seen_indeterminate:
            return
        seen_indeterminate.add(key)
        indeterminate_checks.append(
            {
                "component_id": comp_id,
                "check": check,
                "missing_input": missing_input,
                "status": "INDETERMINATE",
                "detail": detail,
            }
        )

    for n in sorted(req.model.components, key=lambda x: x.id):
        if n.parent_id and n.parent_id in nodes:
            parent_children[n.parent_id].append(n.id)
        raw_fd = n.properties.get("failure_domain")
        if isinstance(raw_fd, str) and raw_fd.strip():
            explicit_failure_domains[raw_fd.strip()].append(n.id)
        raw_fds = n.properties.get("failure_domains")
        if isinstance(raw_fds, list):
            for fd_item in raw_fds:
                if isinstance(fd_item, str) and fd_item.strip():
                    explicit_failure_domains[fd_item.strip()].append(n.id)

    hosted_edge_id: dict[tuple[str, str], str] = {}
    reverse_resilience_dependents: dict[str, set[str]] = defaultdict(set)
    sorted_rels = sorted(req.model.relationships, key=lambda e: (e.source, e.target, e.type_key, e.id))
    for e in sorted_rels:
        if e.type_key == "HOSTED_ON":
            hosted_children[e.target].append(e.source)
            host_of[e.source] = e.target
            hosted_edge_id.setdefault((e.source, e.target), e.id)
            reverse_resilience_dependents[e.target].add(e.source)
        elif e.type_key in ("POWERED_BY", "COOLED_BY"):
            physical_dep_children[e.target].append((e.source, e.id, e.type_key))
        elif e.type_key == "CONTAINS":
            physical_dep_children[e.source].append((e.target, e.id, e.type_key))
        elif e.type_key == "FAILOVER_TO":
            # Directed primary -> standby failover contract (INFRA-105)
            failover_edges[e.source].append(e)
            reverse_resilience_dependents[e.target].add(e.source)
        elif e.type_key == "REPLICATES_TO":
            # Directed primary -> replica contract (INFRA-105)
            replication_edges[e.source].append(e)
            reverse_resilience_dependents[e.target].add(e.source)
        elif e.type_key == "BACKED_UP_BY":
            backup_targets[e.source].append(e.target)
        elif e.type_key in CRITICAL_DEP_EDGES or e.type_key in SOFT_DEP_EDGES:
            incoming_deps[e.target].append(e)
            if e.type_key == "ROUTES_TO":
                outgoing_routes[e.source].append(e)

    # Synthesize virtual in-memory dependencies from enabled, required Technology Stack references
    # (representation == "reference") so failure of a shared component (e.g. Windows Server) cascades
    # to referencing apps while respecting HA/failover and ignoring disabled or optional plugin items.
    nodes_by_uid = {n.component_uid: n for n in req.model.components if n.component_uid}
    for n in sorted(req.model.components, key=lambda x: x.id):
        rstack = n.properties.get("runtime_stack")
        if not isinstance(rstack, list):
            continue
        for idx, item in enumerate(rstack):
            if not isinstance(item, dict) or item.get("enabled") is False:
                continue
            if item.get("representation") != "reference":
                continue
            target_node = resolve_stack_reference_node(item.get("component_ref"), nodes, nodes_by_uid)
            if target_node is None or target_node.id == n.id:
                continue
            ref_id = target_node.id
            rel_kind = str(item.get("relation_kind") or "uses")
            role = str(item.get("role") or "")
            is_required = item.get("required")
            if is_required is False:
                continue
            if role == "plugin" and is_required is not True:
                continue
            if rel_kind in ("runs_on", "requires", "based_on"):
                dep_mode = "hard"
            elif rel_kind == "uses" and is_required is True:
                dep_mode = "soft"
            else:
                continue
            item_id = str(item.get("id") or f"idx-{idx}")
            incoming_deps[ref_id].append(
                Edge(
                    id=f"stack-ref:{n.id}:{item_id}",
                    type_key="REQUIRES",
                    source=n.id,
                    target=ref_id,
                    properties={
                        "dependency_mode": dep_mode,
                        "_from_stack_ref": True,
                        "_stack_relation_kind": rel_kind,
                        "_stack_item_name": str(item.get("name") or item.get("product_key") or item.get("key") or "stack"),
                    },
                )
            )

    # State per node: failed_direct | failed_cascade | degraded | protected_failover | healthy
    state: dict[str, str] = {cid: "healthy" for cid in nodes}
    reason: dict[str, str] = {}
    protection_kind: dict[str, str] = {}
    cascade_edges: set[str] = set()

    # 1. Direct failures & missing required parameter checks (INFRA-103)
    for cid in direct_ids:
        for req_prop in mode_def.required_properties:
            if nodes[cid].properties.get(req_prop) is None:
                _record_indeterminate(
                    cid,
                    f"failure_mode.{mode_def.legacy_key}.required_property",
                    req_prop,
                    f"Missing required property '{req_prop}' on '{nodes[cid].name}' for mode '{mode_def.legacy_key}'.",
                )
        extra_notes: list[str] = []
        rstack = nodes[cid].properties.get("runtime_stack")
        if req.failure_mode == "network_partition" and isinstance(rstack, list):
            if any(isinstance(i, dict) and i.get("key") == "mnesia" and i.get("enabled", True) for i in rstack):
                extra_notes.append("ryzyko split-brain bazy metadanych Mnesia")
        bp = nodes[cid].properties.get("logical_blueprint")
        if req.failure_mode in ("crash_outage", "hardware_destruction") and isinstance(bp, dict):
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
                extra_notes.append(f"{classic_q} kol. classic narażonych na utratę wiadomości w locie")
        suffix = f" [{'; '.join(extra_notes)}]" if extra_notes else ""
        if mode_info["degrade_only"]:
            state[cid] = "degraded"
            reason[cid] = f"Bezpośrednia degradacja ({mode_info['label']}){suffix}"
        else:
            state[cid] = "failed_direct"
            reason[cid] = f"Bezpośrednie uszkodzenie ({mode_info['label']}){suffix}"

    # 2. Host, physical dependency, common-cause & parent cascade (INFRA-103 / INFRA-105)
    # Degradation modes NOW propagate degradation down HOSTED_ON and parent_id instead of skipping them!
    q = deque(direct_ids)
    while q:
        cur = q.popleft()
        cur_is_degraded = state[cur] == "degraded"
        target_child_state = "degraded" if cur_is_degraded else "failed_cascade"

        for child in hosted_children.get(cur, ()):
            if cur_is_degraded and not mode_def.propagates_hosted_degradation:
                continue
            if state[child] == "healthy":
                state[child] = target_child_state
                reason[child] = (
                    f"Degradacja hosta nadrzędnego ({nodes[cur].name})"
                    if cur_is_degraded
                    else f"Awaria hosta nadrzędnego ({nodes[cur].name})"
                )
                rel_id = hosted_edge_id.get((child, cur))
                if rel_id:
                    cascade_edges.add(rel_id)
                q.append(child)

        for child, rel_id, rel_kind in physical_dep_children.get(cur, ()):
            if state[child] == "healthy":
                state[child] = target_child_state
                reason[child] = (
                    f"Degradacja domeny fizycznej {rel_kind} ({nodes[cur].name})"
                    if cur_is_degraded
                    else f"Wspólna awaria domeny fizycznej {rel_kind} ({nodes[cur].name})"
                )
                cascade_edges.add(rel_id)
                q.append(child)

        for child in parent_children.get(cur, ()):
            if state[child] == "healthy":
                state[child] = target_child_state
                reason[child] = (
                    f"Degradacja komponentu nadrzędnego ({nodes[cur].name})"
                    if cur_is_degraded
                    else f"Awaria komponentu nadrzędnego ({nodes[cur].name})"
                )
                q.append(child)

        # Common-cause expansion for physical hardware failures across explicit failure_domain
        if not cur_is_degraded and mode_def.failure_domain == FailureDomain.PHYSICAL:
            cur_fds: list[str] = []
            raw_fd = nodes[cur].properties.get("failure_domain")
            if isinstance(raw_fd, str) and raw_fd.strip():
                cur_fds.append(raw_fd.strip())
            raw_fds = nodes[cur].properties.get("failure_domains")
            if isinstance(raw_fds, list):
                cur_fds.extend(str(item).strip() for item in raw_fds if isinstance(item, str) and item.strip())
            for fd_name in sorted(set(cur_fds)):
                for peer in explicit_failure_domains.get(fd_name, ()):
                    if state[peer] == "healthy":
                        state[peer] = "failed_cascade"
                        reason[peer] = f"Wspólna domena awarii '{fd_name}' z {nodes[cur].name} (common-cause)"
                        q.append(peer)

    def _edge_blocks_failover(edge_obj) -> tuple[bool, str]:
        eprops = edge_obj.properties or {}
        if eprops.get("failover_mode") == "manual":
            return True, "failover_mode=manual"
        if eprops.get("fencing_enabled") is False:
            return True, "fencing_enabled=false"
        lag_ms = eprops.get("replication_lag_ms")
        max_rpo_ms = eprops.get("max_rpo_ms")
        if (
            isinstance(lag_ms, (int, float))
            and isinstance(max_rpo_ms, (int, float))
            and float(lag_ms) > float(max_rpo_ms)
        ):
            return True, "replication_lag_exceeds_rpo"
        return False, ""

    def has_healthy_resilience(cid: str) -> tuple[bool, str, str]:
        """Returns (protected, mechanism_kind, note) honoring directional A = P OR (R AND F AND E)."""
        # 1) Active-Active HA (multi-replica cluster on a healthy host)
        if ha_works:
            replicas = nodes[cid].properties.get("replica_count", 1)
            parent = host_of.get(cid) or nodes[cid].parent_id
            host_failed = parent is not None and state.get(parent) in ("failed_direct", "failed_cascade")
            if (
                isinstance(replicas, (int, float))
                and not isinstance(replicas, bool)
                and replicas >= 2
                and not host_failed
                and req.failure_mode in ("crash_outage", "degradation_50pct")
            ):
                return True, "ha", f"Klaster HA (Active-Active ×{int(replicas)}) przejął ruch"

        # 2) Directed Failover peer (primary --FAILOVER_TO--> standby)
        if failover_works:
            for fe in failover_edges.get(cid, ()):
                peer_id = fe.target
                if state.get(peer_id) != "healthy":
                    continue
                blocked, _why = _edge_blocks_failover(fe)
                if blocked:
                    continue
                return True, "failover", f"Failover na węzeł zapasowy ({nodes[peer_id].name})"

        # 3) Directed Data Replication peer promotion (primary --REPLICATES_TO--> replica)
        if replication_works and req.failure_mode != "data_corruption":
            for re_edge in replication_edges.get(cid, ()):
                peer_id = re_edge.target
                if state.get(peer_id) != "healthy":
                    continue
                blocked, _why = _edge_blocks_failover(re_edge)
                if blocked:
                    continue
                return True, "replication", f"Promocja zdrowej repliki ({nodes[peer_id].name})"

        return False, "", ""

    # 3. Dependency & upward hierarchy propagation (O((V+E) log V) deterministic frontier worklist)
    rank = {"healthy": 0, "protected_failover": 1, "degraded": 2, "failed_cascade": 3, "failed_direct": 4}
    _PROPAGATING_STATES = ("failed_direct", "failed_cascade", "degraded")
    dirty_upward: set[str] = {cid for cid, st in state.items() if st in _PROPAGATING_STATES}
    dirty_deps: set[str] = {cid for cid in dirty_upward if cid in incoming_deps}

    def _enqueue_dep_change(
        changed_uid: str,
        cur_tgt: str,
        deps_heap: list[str],
        in_dep_heap: set[str],
        next_upward: set[str],
        next_deps: set[str],
    ) -> None:
        if state[changed_uid] in _PROPAGATING_STATES:
            next_upward.add(changed_uid)
            if changed_uid in incoming_deps:
                if changed_uid > cur_tgt:
                    if changed_uid not in in_dep_heap:
                        heapq.heappush(deps_heap, changed_uid)
                        in_dep_heap.add(changed_uid)
                else:
                    next_deps.add(changed_uid)
        for prim_id in reverse_resilience_dependents.get(changed_uid, ()):
            if prim_id in incoming_deps and state[prim_id] in _PROPAGATING_STATES:
                if prim_id > cur_tgt:
                    if prim_id not in in_dep_heap:
                        heapq.heappush(deps_heap, prim_id)
                        in_dep_heap.add(prim_id)
                else:
                    next_deps.add(prim_id)

    while dirty_upward or dirty_deps:
        next_upward: set[str] = set()
        next_deps: set[str] = set()

        # 3a. Upward propagation from failed/degraded internal resources to their parent component
        upward_heap = sorted(dirty_upward)
        dirty_upward.clear()
        in_up_heap = set(upward_heap)
        while upward_heap:
            cid = heapq.heappop(upward_heap)
            in_up_heap.discard(cid)
            st = state[cid]
            if st not in _PROPAGATING_STATES:
                continue
            par_id = nodes[cid].parent_id
            if not par_id or par_id not in nodes:
                continue
            if state[par_id] in ("failed_direct", "failed_cascade"):
                continue
            ch_type = types.get((nodes[cid].type_key, nodes[cid].type_version))
            prop_mode = str(get_hierarchy_rules(ch_type).get("propagate_failure_to_parent") or "degraded")
            if prop_mode == "none":
                continue
            new_par_st = "failed_cascade" if (prop_mode == "failed" and st != "degraded") else "degraded"
            if rank[new_par_st] > rank[state[par_id]]:
                state[par_id] = new_par_st
                reason[par_id] = f"Propagacja awarii z zasobu wewnętrznego: {nodes[cid].name} ({st})"
                if par_id > cid:
                    if par_id not in in_up_heap:
                        heapq.heappush(upward_heap, par_id)
                        in_up_heap.add(par_id)
                else:
                    next_upward.add(par_id)
                if par_id in incoming_deps:
                    dirty_deps.add(par_id)
                for prim_id in reverse_resilience_dependents.get(par_id, ()):
                    if prim_id in incoming_deps and state[prim_id] in _PROPAGATING_STATES:
                        dirty_deps.add(prim_id)

        # 3b. Explicit dependency cascade propagation (canonical deterministic worklist order)
        deps_heap = sorted(dirty_deps)
        dirty_deps.clear()
        in_dep_heap = set(deps_heap)

        while deps_heap:
            tgt_id = heapq.heappop(deps_heap)
            in_dep_heap.discard(tgt_id)
            edges = incoming_deps[tgt_id]
            tgt_state = state[tgt_id]
            if tgt_state not in _PROPAGATING_STATES:
                continue

            ha_ok, mech_kind, ha_note = has_healthy_resilience(tgt_id)

            for e in edges:
                src_id = e.source
                if state[src_id] in ("failed_direct", "failed_cascade"):
                    continue

                impact_prop = e.properties.get("failure_impact")
                if impact_prop == "none":
                    continue

                dep_mode = e.properties.get("dependency_mode")

                # Multi-backend ROUTES_TO redundancy group (OR / K_OF_N + CAPACITY, INFRA-105)
                if e.type_key == "ROUTES_TO" and len(outgoing_routes.get(src_id, ())) >= 2 and dep_mode != "and":
                    route_targets = [re_obj.target for re_obj in outgoing_routes[src_id]]
                    healthy_t = [t for t in route_targets if state.get(t) in ("healthy", "protected_failover")]
                    degraded_t = [t for t in route_targets if state.get(t) == "degraded"]
                    min_k_raw = nodes[src_id].properties.get("min_healthy_targets", 1)
                    min_k = int(min_k_raw) if isinstance(min_k_raw, (int, float)) and min_k_raw >= 1 else 1
                    usable_count = len(healthy_t) + len(degraded_t)
                    if usable_count >= min_k:
                        edge_demands = [
                            float(re_obj.properties["requests_per_second"])
                            for re_obj in outgoing_routes[src_id]
                            if isinstance(re_obj.properties.get("requests_per_second"), (int, float))
                            and not isinstance(re_obj.properties.get("requests_per_second"), bool)
                            and float(re_obj.properties["requests_per_second"]) > 0
                        ]
                        demand_raw = (
                            sum(edge_demands)
                            if edge_demands
                            else (
                                nodes[src_id].properties.get("requests_per_second")
                                or nodes[src_id].properties.get("required_rps")
                                or nodes[src_id].properties.get("peak_rps")
                            )
                        )
                        if isinstance(demand_raw, (int, float)) and float(demand_raw) > 0:
                            caps_present = True
                            total_cap = 0.0
                            for tid in healthy_t:
                                cap = nodes[tid].properties.get("requests_per_second")
                                if isinstance(cap, (int, float)) and float(cap) >= 0:
                                    total_cap += float(cap)
                                else:
                                    caps_present = False
                            for tid in degraded_t:
                                cap = nodes[tid].properties.get("requests_per_second")
                                if isinstance(cap, (int, float)) and float(cap) >= 0:
                                    total_cap += float(cap) * 0.5
                                else:
                                    caps_present = False
                            if not caps_present:
                                _record_indeterminate(
                                    src_id,
                                    "routes_to.capacity",
                                    "requests_per_second",
                                    f"Missing requests_per_second on surviving ROUTES_TO targets of '{nodes[src_id].name}'.",
                                )
                                new_st = "protected_failover" if len(healthy_t) >= min_k else "degraded"
                                new_reason = (
                                    f"Ruch przekierowany na sprawne backendy ({len(healthy_t)}/{len(route_targets)}; pojemność nieznana)"
                                )
                            elif total_cap < float(demand_raw):
                                new_st = "degraded"
                                new_reason = (
                                    f"Przeciążenie ocalałych backendów ROUTES_TO ({total_cap:.0f} < {float(demand_raw):.0f} req/s)"
                                )
                            else:
                                new_st = "protected_failover"
                                new_reason = (
                                    f"Redundancja ROUTES_TO ({len(healthy_t)}/{len(route_targets)} sprawnych, "
                                    f"pojemność {total_cap:.0f} >= {float(demand_raw):.0f} req/s)"
                                )
                        elif len(healthy_t) >= min_k:
                            new_st = "protected_failover"
                            new_reason = (
                                f"Redundancja ROUTES_TO ({len(healthy_t)}/{len(route_targets)} sprawnych backendów)"
                            )
                        else:
                            new_st = "degraded"
                            new_reason = f"Wszystkie aktywne backendy ROUTES_TO zdegradowane ({len(degraded_t)}/{len(route_targets)})"
                    else:
                        new_st = "failed_cascade"
                        new_reason = (
                            f"Utrata redundancji ROUTES_TO ({usable_count}/{len(route_targets)} < min {min_k})"
                        )

                    if rank[new_st] > rank[state[src_id]]:
                        state[src_id] = new_st
                        reason[src_id] = new_reason
                        if new_st == "protected_failover":
                            protection_kind[src_id] = "ha"
                        else:
                            protection_kind.pop(src_id, None)
                        cascade_edges.add(e.id)
                        _enqueue_dep_change(src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps)
                    continue

                # AUTHENTICATES_VIA honors fail_closed contract (INFRA-105 / INFRA-61)
                if e.type_key == "AUTHENTICATES_VIA":
                    auth_dec = evaluate_edge_propagation(
                        "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, e.properties
                    )
                    if auth_dec.outcome == PropagationOutcome.INDETERMINATE:
                        _record_indeterminate(
                            src_id,
                            "authenticates_via.fail_closed",
                            "fail_closed",
                            auth_dec.rationale,
                        )
                    if ha_ok and tgt_state != "degraded":
                        new_st = "protected_failover"
                        new_reason = f"{ha_note} (AUTHENTICATES_VIA -> {nodes[tgt_id].name})"
                    elif auth_dec.outcome == PropagationOutcome.DEGRADES_ONLY or tgt_state == "degraded":
                        new_st = "degraded"
                        new_reason = f"Degradacja uwierzytelniania (fail_closed=false -> {nodes[tgt_id].name})"
                    else:
                        new_st = "failed_cascade"
                        new_reason = f"Blokada uwierzytelniania (fail_closed -> {nodes[tgt_id].name})"

                    if rank[new_st] > rank[state[src_id]]:
                        state[src_id] = new_st
                        reason[src_id] = new_reason
                        if new_st == "protected_failover":
                            protection_kind[src_id] = mech_kind
                        else:
                            protection_kind.pop(src_id, None)
                        cascade_edges.add(e.id)
                        _enqueue_dep_change(src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps)
                    continue

                # Disk exhaustion read-only partial degradation: WRITES_TO/READS_WRITES fail, READS_FROM degrades
                if (
                    req.failure_mode == "disk_exhaustion"
                    and tgt_id in direct_ids
                    and e.type_key in ("WRITES_TO", "READS_WRITES")
                ):
                    new_st = "protected_failover" if ha_ok else "failed_cascade"
                    new_reason = (
                        f"{ha_note} (blokada zapisu na {nodes[tgt_id].name})"
                        if ha_ok
                        else f"Utrata zapisu ({e.type_key} -> {nodes[tgt_id].name}: dysk w trybie read-only)"
                    )
                    if rank[new_st] > rank[state[src_id]]:
                        state[src_id] = new_st
                        reason[src_id] = new_reason
                        if new_st == "protected_failover":
                            protection_kind[src_id] = mech_kind
                        else:
                            protection_kind.pop(src_id, None)
                        cascade_edges.add(e.id)
                        _enqueue_dep_change(src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps)
                    continue

                raw_fns = e.properties.get("functions")
                resilience_fn_names: list[str] = []
                if isinstance(raw_fns, list):
                    for fn in raw_fns:
                        if not isinstance(fn, dict) or fn.get("enabled") is False:
                            continue
                        if fn.get("key") in (
                            "circuit_breaker",
                            "graceful_degradation",
                            "response_cache",
                            "read_replica_fallback",
                            "dlx_routing",
                        ):
                            resilience_fn_names.append(str(fn.get("name") or fn.get("key")))

                # Determine new state for dependent src_id
                is_stack_ref = bool(e.properties.get("_from_stack_ref"))
                stack_rel_label = str(e.properties.get("_stack_relation_kind") or "requires")
                if ha_ok and tgt_state != "degraded":
                    new_st = "protected_failover"
                    new_reason = (
                        f"{ha_note} (referencja stosu {stack_rel_label} → {nodes[tgt_id].name})"
                        if is_stack_ref
                        else f"{ha_note} (zależność {e.type_key} → {nodes[tgt_id].name})"
                    )
                elif (
                    e.type_key in SOFT_DEP_EDGES
                    or impact_prop == "degraded"
                    or dep_mode in ("soft", "async_buffered")
                    or bool(resilience_fn_names)
                    or tgt_state == "degraded"
                ):
                    new_st = "degraded"
                    guard_note = f" (ochrona: {', '.join(resilience_fn_names)})" if resilience_fn_names else (
                        f" (tryb zależności: {dep_mode})" if dep_mode in ("soft", "async_buffered") else ""
                    )
                    new_reason = (
                        f"Degradacja referencji stosu ({stack_rel_label}) → {nodes[tgt_id].name}{guard_note}"
                        if is_stack_ref
                        else f"Degradacja wskutek {e.type_key} → {nodes[tgt_id].name}{guard_note}"
                    )
                else:
                    new_st = "failed_cascade"
                    new_reason = (
                        f"Kaskadowa awaria referencji stosu ({stack_rel_label}) → {nodes[tgt_id].name}"
                        if is_stack_ref
                        else f"Kaskadowa awaria zależności {e.type_key} → {nodes[tgt_id].name}"
                    )

                if rank[new_st] > rank[state[src_id]]:
                    state[src_id] = new_st
                    reason[src_id] = new_reason
                    if new_st == "protected_failover":
                        protection_kind[src_id] = mech_kind
                    else:
                        protection_kind.pop(src_id, None)
                    if not is_stack_ref:
                        cascade_edges.add(e.id)
                    _enqueue_dep_change(src_id, tgt_id, deps_heap, in_dep_heap, next_upward, next_deps)

        dirty_upward = next_upward
        dirty_deps = next_deps

    # Determine effective outage duration
    if req.duration_hours is not None:
        duration_hours = float(req.duration_hours)
    else:
        mttrs = [
            get_num(nodes[cid].properties, "mttr_hours", 0.0)
            or (get_num(nodes[cid].properties, "rto_minutes", 0.0) / 60.0)
            for cid in direct_ids
        ]
        duration_hours = round(max((m for m in mttrs if m > 0), default=mode_info["default_mttr"]), 2)

    cm = get_cost_model(req.cost_model)
    cm_tag = f" [model: {cm['short_name']}]" if cm["key"] != "ponemon_ibm" else ""

    # Financial, Data Loss (RPO) & Legal calculation
    def compute_costs_for_duration(hours: float) -> dict:
        downtime_loss = 0.0
        sla_penalty = 0.0
        replacement_cost = 0.0
        ir_cost = 0.0
        data_loss_cost = 0.0
        reputational_loss = 0.0
        lost_records_total = 0
        permanent_data_loss = False
        per_component: list[dict] = []
        data_loss_events: list[dict] = []
        impacted_for_legal: list[tuple] = []
        ledger_raw: list[dict] = []

        def add_ledger(
            category: str,
            category_label: str,
            component_id: str | None,
            component_name: str,
            title: str,
            formula: str,
            source: str,
            amount_pln: float,
            max_amount_pln: float | None = None,
        ):
            amt = round(float(amount_pln), 2)
            if amt <= 0:
                return
            ledger_raw.append(
                {
                    "category": category,
                    "category_label": category_label,
                    "component_id": component_id,
                    "component_name": component_name,
                    "title": title,
                    "formula": formula,
                    "source": source,
                    "amount_pln": amt,
                    "max_amount_pln": round(float(max_amount_pln), 2) if max_amount_pln is not None else None,
                }
            )

        for cid, st in state.items():
            node = nodes[cid]
            ctype = types[(node.type_key, node.type_version)]
            p = node.properties
            if st == "healthy":
                continue

            impacted_for_legal.append((node, ctype.category))
            dt_decl = get_num(p, "downtime_cost_per_hour_pln", 0.0)
            rev_rate = get_num(p, "revenue_per_hour_pln", 0.0) if ctype.category == "Business" else 0.0
            dt_rate = dt_decl if dt_decl > 0 else rev_rate
            sla_rate = get_num(p, "sla_penalty_per_hour_pln", 0.0)
            team_sz = int(get_num(p, "team_size_dependent", 0.0)) if ctype.category == "Business" else 0
            emp_rate = get_num(p, "avg_employee_hourly_cost_pln", 120.0 if team_sz > 0 else 0.0)
            team_idle_rate = team_sz * emp_rate

            degraded_mult = req.degraded_impact_pct / 100.0
            if st in ("failed_direct", "failed_cascade"):
                dt_mult = 1.0
                dt_state_note = "100% niedostępność"
            elif st == "degraded":
                dt_mult = degraded_mult
                dt_state_note = f"{req.degraded_impact_pct}% (degradacja wydajności)"
            else:
                pkind = protection_kind.get(cid, "failover")
                if pkind == "ha":
                    dt_mult = 0.02
                    dt_state_note = "2% (rebalans klastra HA Active-Active)"
                elif pkind == "replication":
                    dt_mult = 0.08
                    dt_state_note = "8% (promocja repliki i przełączenie połączeń)"
                else:
                    dt_mult = 0.05
                    dt_state_note = "5% (krótka przerwa przełączenia Failover)"

            hours_lbl = _fmt_hours(hours)
            c_downtime_base = round(dt_rate * hours * dt_mult * cm["downtime_mult"], 2)
            c_team_idle = round(team_idle_rate * hours * dt_mult * cm["downtime_mult"], 2)
            c_downtime = round(c_downtime_base + c_team_idle, 2)
            c_sla = round(sla_rate * hours * (1.0 if st in ("failed_direct", "failed_cascade") else 0.0) * cm["sla_mult"], 2)
            if c_downtime_base > 0:
                dt_m = f" × {cm['downtime_mult']:.2f}" if abs(cm["downtime_mult"] - 1.0) > 1e-3 else ""
                rate_note = "" if dt_decl > 0 else " (utracony przychód)"
                add_ledger(
                    "downtime",
                    "Przestój operacyjny",
                    cid,
                    node.name,
                    f"Przestój {node.name} ({hours_lbl})",
                    f"{dt_rate:,.0f} PLN/h{rate_note} × {hours_lbl} × {dt_state_note}{dt_m}{cm_tag}".replace(",", " "),
                    "declared",
                    c_downtime_base,
                )
            if c_team_idle > 0:
                dt_m = f" × {cm['downtime_mult']:.2f}" if abs(cm["downtime_mult"] - 1.0) > 1e-3 else ""
                add_ledger(
                    "downtime",
                    "Przestój zespołu (proces biznesowy)",
                    cid,
                    node.name,
                    f"Bezczynność zespołu {node.name} ({team_sz} os. × {hours_lbl})",
                    f"{team_sz} os. × {emp_rate:,.0f} PLN/h × {hours_lbl} × {dt_state_note}{dt_m}{cm_tag}".replace(",", " "),
                    "calculated",
                    c_team_idle,
                )
            if c_sla > 0:
                sla_m = f" × {cm['sla_mult']:.2f}" if abs(cm["sla_mult"] - 1.0) > 1e-3 else ""
                add_ledger(
                    "sla",
                    "Kary umowne SLA",
                    cid,
                    node.name,
                    f"Kary umowne SLA za {node.name} ({hours_lbl})",
                    f"{sla_rate:,.0f} PLN/h (sla_penalty_per_hour_pln) × {hours_lbl}{sla_m}{cm_tag}".replace(",", " "),
                    "declared",
                    c_sla,
                )

            c_replace = 0.0
            if st in ("failed_direct", "failed_cascade") and mode_info["replace_mult"] > 0:
                base_rep = get_num(p, "replacement_cost_pln", 0.0) or get_num(p, "setup_cost_pln", 0.0)
                c_replace = round(base_rep * mode_info["replace_mult"] * cm["replacement_mult"], 2)
                if c_replace > 0:
                    rep_m = f" × {cm['replacement_mult']:.2f}" if abs(cm["replacement_mult"] - 1.0) > 1e-3 else ""
                    add_ledger(
                        "replacement",
                        "Wymiana / Odtworzenie sprzętu",
                        cid,
                        node.name,
                        f"Wymiana lub odbudowa {node.name}",
                        (
                            f"{base_rep:,.0f} PLN ({'replacement_cost_pln' if get_num(p, 'replacement_cost_pln', 0.0) > 0 else 'setup_cost_pln'}) "
                            f"× {int(mode_info['replace_mult'] * 100)}% ({req.failure_mode}){rep_m}{cm_tag}"
                        ).replace(",", " "),
                        "declared" if get_num(p, "replacement_cost_pln", 0.0) > 0 else "calculated",
                        c_replace,
                    )

            c_ir = 0.0
            ir_decl = get_num(p, "incident_response_cost_pln", 0.0)
            if st == "failed_direct":
                c_ir_base = ir_decl or (8_000.0 if ctype.category in ("Compute", "Database", "Storage") else 3_000.0)
                c_ir = round(c_ir_base * cm["ir_mult"], 2)
                if c_ir > 0:
                    ir_m = f" × {cm['ir_mult']:.2f}" if abs(cm["ir_mult"] - 1.0) > 1e-3 else ""
                    add_ledger(
                        "incident_response",
                        "Operacje naprawcze / DR",
                        cid,
                        node.name,
                        f"Akcja naprawcza i przywracanie {node.name}",
                        (
                            f"{c_ir_base:,.0f} PLN (zadeklarowane incident_response_cost_pln){ir_m}{cm_tag}"
                            if ir_decl > 0
                            else f"{c_ir_base:,.0f} PLN (stawka domyślna DR dla kategorii {ctype.category}){ir_m}{cm_tag}"
                        ).replace(",", " "),
                        "declared" if ir_decl > 0 else "estimated",
                        c_ir,
                    )
            elif st == "failed_cascade" and ir_decl > 0:
                c_ir = round(ir_decl * 0.35 * cm["ir_mult"], 2)
                if c_ir > 0:
                    add_ledger(
                        "incident_response",
                        "Operacje naprawcze / DR",
                        cid,
                        node.name,
                        f"Weryfikacja i restart po awarii kaskadowej ({node.name})",
                        f"{ir_decl:,.0f} PLN × 35% (udział kaskadowy){cm_tag}".replace(",", " "),
                        "calculated",
                        c_ir,
                    )

            c_data_loss = 0.0
            comp_lost_records = 0
            backup_status = "n/a"
            if mode_info["data_loss_risk"] and st in ("failed_direct", "failed_cascade") and (
                ctype.category in ("Database", "Storage", "Cache") or get_num(p, "records_count") > 0
            ):
                ext_backups = backup_targets.get(cid, [])
                surviving_ext = [b for b in ext_backups if state.get(b) == "healthy"]
                surviving_replicas = (
                    [r.target for r in replication_edges.get(cid, ()) if state.get(r.target) == "healthy"]
                    if replication_works and req.failure_mode != "data_corruption"
                    else []
                )
                has_backup = (
                    bool(surviving_ext)
                    or bool(surviving_replicas)
                    or (p.get("backup_enabled") is True and not ext_backups and st != "failed_direct")
                )
                if not has_backup and p.get("backup_enabled") is True and req.failure_mode == "data_corruption":
                    has_backup = True

                if has_backup:
                    rpo_min = (
                        min(get_num(p, "rpo_minutes", 5.0), 5.0)
                        if surviving_replicas and not surviving_ext
                        else get_num(p, "rpo_minutes", 60.0)
                    )
                    rpo_ratio = min(0.12, max(0.002, rpo_min / (30.0 * 24.0 * 60.0) * 15.0))
                    exp = estimate_component_data_exposure(node, ctype.category, exposure_ratio=rpo_ratio)
                    comp_lost_records = exp["exposed_records"]
                    c_data_loss = round(max(exp["breach_cost_pln"], rpo_min * 45.0) * cm["data_mult"], 2)
                    backup_status = (
                        f"odtworzenie z repliki {nodes[surviving_replicas[0]].name} (lag ~{int(rpo_min)} min)"
                        if surviving_replicas and not surviving_ext
                        else f"odtworzenie z backupu (RPO {int(rpo_min)} min)"
                    )
                    add_ledger(
                        "data_loss",
                        "Utrata danych (RPO)",
                        cid,
                        node.name,
                        f"Utrata danych z okna RPO ({int(rpo_min)} min) na {node.name}",
                        f"Utracono ~{comp_lost_records:,} rek. z okna RPO {int(rpo_min)} min (koszt odtworzenia / rekordy){cm_tag}".replace(",", " "),
                        "calculated",
                        c_data_loss,
                    )
                else:
                    permanent_data_loss = True
                    exp = estimate_component_data_exposure(node, ctype.category, exposure_ratio=1.0)
                    comp_lost_records = exp["exposed_records"]
                    c_data_loss = round(max(exp["breach_cost_pln"], get_num(p, "data_size_gb", 0.0) * 350.0, 25_000.0) * cm["data_mult"], 2)
                    backup_status = "BRAK sprawnego backupu - trwała utrata danych!"
                    add_ledger(
                        "data_loss",
                        "Utrata danych (trwała)",
                        cid,
                        node.name,
                        f"Trwała utrata danych na {node.name} (brak sprawnego backupu)",
                        f"Brak ocalałej kopii zapasowej → utrata {comp_lost_records:,} rek. / {get_num(p, 'data_size_gb', 0.0)} GB{cm_tag}".replace(",", " "),
                        "calculated",
                        c_data_loss,
                    )

                lost_records_total += comp_lost_records
                data_loss_events.append(
                    {
                        "component_id": cid,
                        "component_name": node.name,
                        "backup_status": backup_status,
                        "permanent_loss": not has_backup,
                        "lost_records": comp_lost_records,
                        "data_loss_cost_pln": c_data_loss,
                    }
                )

            c_rep = 0.0
            rep_base = get_num(p, "reputational_loss_pln", 0.0)
            mtd_h = get_num(p, "max_tolerable_downtime_hours", 0.0) if ctype.category == "Business" else 0.0
            if rep_base > 0 and st in ("failed_direct", "failed_cascade") and cm["reputation_mult"] > 0:
                if permanent_data_loss:
                    c_rep = round(rep_base * cm["reputation_mult"], 2)
                    rep_note = "100% (trwała utrata danych)"
                elif mtd_h > 0 and hours > mtd_h:
                    c_rep = round(rep_base * cm["reputation_mult"], 2)
                    rep_note = f"100% (przekroczono MTD procesu {mtd_h}h)"
                elif hours >= 4:
                    ratio = min(1.0, hours / 48.0)
                    c_rep = round(rep_base * ratio * cm["reputation_mult"], 2)
                    rep_note = f"{int(round(ratio * 100))}% (przestój {hours}h / 48h)"
                else:
                    rep_note = ""
                if c_rep > 0:
                    rep_m = f" × {cm['reputation_mult']:.2f}" if abs(cm["reputation_mult"] - 1.0) > 1e-3 else ""
                    add_ledger(
                        "reputation",
                        "Straty wizerunkowe",
                        cid,
                        node.name,
                        f"Straty wizerunkowe z powodu awarii {node.name}",
                        f"{rep_base:,.0f} PLN (reputational_loss_pln) × {rep_note}{rep_m}{cm_tag}".replace(",", " "),
                        "declared",
                        c_rep,
                    )

            downtime_loss += c_downtime
            sla_penalty += c_sla
            replacement_cost += c_replace
            ir_cost += c_ir
            data_loss_cost += c_data_loss
            reputational_loss += c_rep

            par_node = nodes.get(node.parent_id) if node.parent_id else None
            per_component.append(
                {
                    "component_id": cid,
                    "component_name": node.name,
                    "type_key": node.type_key,
                    "category": ctype.category,
                    "parent_id": node.parent_id,
                    "parent_name": par_node.name if par_node else None,
                    "is_internal": is_internal_node(node, types),
                    "status": st,
                    "reason": reason.get(cid, ""),
                    "rto_minutes": p.get("rto_minutes"),
                    "rpo_minutes": p.get("rpo_minutes"),
                    "mttr_hours": p.get("mttr_hours"),
                    "backup_status": backup_status,
                    "lost_records": comp_lost_records,
                    "downtime_loss_pln": c_downtime,
                    "sla_penalty_pln": c_sla,
                    "replacement_cost_pln": c_replace,
                    "data_loss_cost_pln": c_data_loss,
                    "total_loss_pln": round(c_downtime + c_sla + c_replace + c_ir + c_data_loss + c_rep, 2),
                }
            )

        legal = estimate_legal_penalties(
            affected_nodes=impacted_for_legal,
            incident_kind="availability_outage",
            total_exposed_records=lost_records_total,
            outage_hours=hours,
            unencrypted_breach=False,
            permanent_data_loss=permanent_data_loss,
        )
        adj_legal_expected = 0.0
        for reg in legal["regimes"]:
            if cm["use_max_legal"]:
                reg_amt = round(reg["max_penalty_pln"], 2)
                reg["formula"] = f"{reg['formula']} → Użyto górnego limitu ustawowego{cm_tag}"
            else:
                reg_amt = round(reg["expected_penalty_pln"] * cm["legal_mult"], 2)
                if cm["key"] != "ponemon_ibm":
                    reg["formula"] = f"{reg['formula']} × {cm['legal_mult']:.2f}{cm_tag}"
            reg["expected_penalty_pln"] = reg_amt
            adj_legal_expected = round(adj_legal_expected + reg_amt, 2)
            add_ledger(
                "legal",
                "Kara prawna / regulacyjna",
                None,
                ", ".join(reg["affected_components"]),
                f"Kara regulacyjna: {reg['name']}",
                reg["formula"],
                reg["source"],
                reg_amt,
                max_amount_pln=reg["max_penalty_pln"],
            )
        legal["total_expected_pln"] = adj_legal_expected

        cost_ledger: list[dict] = []
        running = 0.0
        for idx, entry in enumerate(ledger_raw, start=1):
            running = round(running + entry["amount_pln"], 2)
            cost_ledger.append(
                {
                    "id": f"FAIL-{idx:03d}",
                    "order": idx,
                    **entry,
                    "running_total_pln": running,
                }
            )

        total_loss = round(
            downtime_loss
            + sla_penalty
            + replacement_cost
            + ir_cost
            + data_loss_cost
            + reputational_loss
            + legal["total_expected_pln"],
            2,
        )
        return {
            "financial_impact": {
                "downtime_loss_pln": round(downtime_loss, 2),
                "sla_penalty_pln": round(sla_penalty, 2),
                "replacement_cost_pln": round(replacement_cost, 2),
                "incident_response_cost_pln": round(ir_cost, 2),
                "data_loss_cost_pln": round(data_loss_cost, 2),
                "reputational_loss_pln": round(reputational_loss, 2),
                "legal_penalty_expected_pln": legal["total_expected_pln"],
                "legal_penalty_max_pln": legal["total_max_pln"],
                "total_expected_loss_pln": total_loss,
                "total_worst_case_loss_pln": round(total_loss - legal["total_expected_pln"] + legal["total_max_pln"], 2),
            },
            "per_component": per_component,
            "data_loss_events": data_loss_events,
            "legal_penalties": legal,
            "cost_ledger": cost_ledger,
            "lost_records_total": lost_records_total,
            "permanent_data_loss": permanent_data_loss,
        }

    main_res = compute_costs_for_duration(duration_hours)

    # Adaptive time escalation curve tailored to the simulated duration scale
    timeline = []
    for h in _build_timeline_points(duration_hours):
        step = compute_costs_for_duration(float(h))
        timeline.append(
            {
                "hours": h,
                "total_loss_pln": step["financial_impact"]["total_expected_loss_pln"],
                "downtime_and_sla_pln": round(
                    step["financial_impact"]["downtime_loss_pln"] + step["financial_impact"]["sla_penalty_pln"], 2
                ),
                "legal_penalty_pln": step["financial_impact"]["legal_penalty_expected_pln"],
            }
        )

    # Resilience recommendations
    recommendations: list[dict] = []
    failed_cascade_count = sum(1 for s in state.values() if s == "failed_cascade")
    if failed_cascade_count > 0:
        for cid in direct_ids:
            if not failover_edges.get(cid) and not replication_edges.get(cid):
                recommendations.append(
                    {
                        "priority": "HIGH",
                        "component_id": cid,
                        "component_name": nodes[cid].name,
                        "title": f"Wyeliminuj SPOF na {nodes[cid].name} (dodaj FAILOVER_TO / replikację)",
                        "detail": f"Awaria {nodes[cid].name} spowodowała kaskadową niedostępność {failed_cascade_count} powiązanych komponentów.",
                    }
                )
    for ev in main_res["data_loss_events"]:
        if ev["permanent_loss"]:
            recommendations.append(
                {
                    "priority": "CRITICAL",
                    "component_id": ev["component_id"],
                    "component_name": ev["component_name"],
                    "title": f"Skonfiguruj zewnętrzny backup (BACKED_UP_BY) dla {ev['component_name']}",
                    "detail": "Brak sprawnej kopii zapasowej poza uszkodzonym hostem grozi trwałą utratą danych i karami regulacyjnymi.",
                }
            )
    disabled_mechs = [
        lbl
        for ok, lbl in (
            (ha_works, "HA (Active-Active)"),
            (failover_works, "Failover (FAILOVER_TO)"),
            (replication_works, "Replikacja (REPLICATES_TO)"),
        )
        if not ok
    ]
    if disabled_mechs:
        recommendations.append(
            {
                "priority": "MEDIUM",
                "component_id": direct_ids[0],
                "component_name": nodes[direct_ids[0]].name,
                "title": "Przeprowadzaj regularne testy DR / Failover / promocji replik (GameDays)",
                "detail": f"Symulacja zakładała niesprawność mechanizmów: {', '.join(disabled_mechs)} - regularne ćwiczenia DR minimalizują to ryzyko.",
            }
        )

    status_rank = {"failed_direct": 0, "failed_cascade": 1, "degraded": 2, "protected_failover": 3}
    per_comp_sorted = sorted(
        main_res["per_component"],
        key=lambda x: (status_rank.get(x["status"], 9), -x["total_loss_pln"], x["component_name"]),
    )

    parent_rollups = compute_parent_rollups(req.model, types, failure_states=state)
    return {
        "failure_mode": req.failure_mode,
        "failure_mode_label": mode_info["label"],
        "failure_mode_definition": mode_info,
        "duration_hours": duration_hours,
        "cost_model": cost_model_summary(cm),
        "ha_works": ha_works,
        "failover_works": failover_works,
        "replication_works": replication_works,
        "indeterminate_checks": indeterminate_checks,
        "summary": {
            "direct_failed_count": sum(1 for s in state.values() if s == "failed_direct"),
            "cascade_failed_count": failed_cascade_count,
            "degraded_count": sum(1 for s in state.values() if s == "degraded"),
            "protected_failover_count": sum(1 for s in state.values() if s == "protected_failover"),
            "healthy_count": sum(1 for s in state.values() if s == "healthy"),
            "lost_records_total": main_res["lost_records_total"],
            "permanent_data_loss": main_res["permanent_data_loss"],
        },
        "financial_impact": main_res["financial_impact"],
        "affected_components": per_comp_sorted,
        "data_loss_events": main_res["data_loss_events"],
        "legal_penalties": main_res["legal_penalties"],
        "cost_ledger": main_res["cost_ledger"],
        "timeline": timeline,
        "recommendations": recommendations,
        "parent_rollups": parent_rollups,
        "graph_overlay": {
            "failed_direct_ids": [cid for cid, s in state.items() if s == "failed_direct"],
            "failed_cascade_ids": [cid for cid, s in state.items() if s == "failed_cascade"],
            "degraded_ids": [cid for cid, s in state.items() if s == "degraded"],
            "protected_ids": [cid for cid, s in state.items() if s == "protected_failover"],
            "cascade_edge_ids": sorted(cascade_edges),
        },
    }
