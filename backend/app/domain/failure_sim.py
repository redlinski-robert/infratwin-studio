"""Infrastructure failure & disaster simulation engine (cascade, HA/failover, RPO data loss, financial & legal impact)."""
from __future__ import annotations

from collections import defaultdict, deque
from sqlalchemy.orm import Session

from app.domain.cost_models import cost_model_summary, get_cost_model
from app.domain.hierarchy import compute_parent_rollups, get_hierarchy_rules, is_internal_node
from app.domain.risk_calc import (
    estimate_component_data_exposure,
    estimate_legal_penalties,
    get_num,
)
from app.domain.schemas import FailureSimulationRequest
from app.domain.validation import InvalidModel, validate_model

FAILURE_MODE_META = {
    "crash_outage": {
        "label": "Awaria / Crash (niedostępność usługi lub hosta)",
        "replace_mult": 0.0,
        "data_loss_risk": False,
        "degrade_only": False,
        "default_mttr": 4.0,
    },
    "hardware_destruction": {
        "label": "Fizyczne uszkodzenie sprzętu / pożar / zniszczenie dysków",
        "replace_mult": 1.0,
        "data_loss_risk": True,
        "degrade_only": False,
        "default_mttr": 24.0,
    },
    "degradation_50pct": {
        "label": "Silna degradacja wydajności (-50% przepustowości / przeciążenie)",
        "replace_mult": 0.0,
        "data_loss_risk": False,
        "degrade_only": True,
        "default_mttr": 3.0,
    },
    "network_partition": {
        "label": "Partycja sieciowa / utrata łączności (split-brain / izolacja)",
        "replace_mult": 0.0,
        "data_loss_risk": False,
        "degrade_only": False,
        "default_mttr": 2.5,
    },
    "data_corruption": {
        "label": "Uszkodzenie / korupcja danych (błąd migracji, bug, storage corruption)",
        "replace_mult": 0.15,
        "data_loss_risk": True,
        "degrade_only": False,
        "default_mttr": 8.0,
    },
}

CRITICAL_DEP_EDGES = {"REQUIRES", "WRITES_TO", "READS_FROM", "READS_WRITES", "ROUTES_TO", "CALLS_API", "CONNECTS_TO"}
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

    direct_ids = [cid for cid in req.failed_component_ids if cid in nodes]
    if not direct_ids:
        raise InvalidModel("Wybierz co najmniej jeden istniejący komponent do symulacji uszkodzenia.")

    mode_info = FAILURE_MODE_META[req.failure_mode]

    # Effective state of the 3 independent resilience mechanisms
    # (Backwards compatible: if ha_works / replication_works are omitted, inherit failover_works)
    ha_works = req.failover_works if req.ha_works is None else req.ha_works
    failover_works = req.failover_works
    replication_works = req.failover_works if req.replication_works is None else req.replication_works

    # Build topology maps (including parent_id containment hierarchy)
    hosted_children: dict[str, list[str]] = defaultdict(list)
    parent_children: dict[str, list[str]] = defaultdict(list)
    host_of: dict[str, str] = {}
    incoming_deps: dict[str, list] = defaultdict(list)
    failover_peers: dict[str, set[str]] = defaultdict(set)
    replication_peers: dict[str, set[str]] = defaultdict(set)
    backup_targets: dict[str, list[str]] = defaultdict(list)

    for n in req.model.components:
        if n.parent_id and n.parent_id in nodes:
            parent_children[n.parent_id].append(n.id)

    for e in req.model.relationships:
        if e.type_key == "HOSTED_ON":
            hosted_children[e.target].append(e.source)
            host_of[e.source] = e.target
        elif e.type_key == "FAILOVER_TO":
            failover_peers[e.source].add(e.target)
            failover_peers[e.target].add(e.source)
        elif e.type_key == "REPLICATES_TO":
            replication_peers[e.source].add(e.target)
            replication_peers[e.target].add(e.source)
        elif e.type_key == "BACKED_UP_BY":
            backup_targets[e.source].append(e.target)
        elif e.type_key in CRITICAL_DEP_EDGES or e.type_key in SOFT_DEP_EDGES:
            incoming_deps[e.target].append(e)

    # State per node: failed_direct | failed_cascade | degraded | protected_failover | healthy
    state: dict[str, str] = {cid: "healthy" for cid in nodes}
    reason: dict[str, str] = {}
    protection_kind: dict[str, str] = {}
    cascade_edges: set[str] = set()

    # 1. Direct failures
    for cid in direct_ids:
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

    # 2. Host & parent collapse (recursive HOSTED_ON and parent_id cascade)
    if not mode_info["degrade_only"]:
        q = deque(direct_ids)
        while q:
            cur = q.popleft()
            for child in hosted_children.get(cur, ()):
                if state[child] == "healthy":
                    state[child] = "failed_cascade"
                    reason[child] = f"Awaria hosta nadrzędnego ({nodes[cur].name})"
                    rel = next((e for e in req.model.relationships if e.source == child and e.target == cur and e.type_key == "HOSTED_ON"), None)
                    if rel:
                        cascade_edges.add(rel.id)
                    q.append(child)
            for child in parent_children.get(cur, ()):
                if state[child] == "healthy":
                    state[child] = "failed_cascade"
                    reason[child] = f"Awaria komponentu nadrzędnego ({nodes[cur].name})"
                    q.append(child)

    def has_healthy_resilience(cid: str) -> tuple[bool, str, str]:
        """Returns (protected, mechanism_kind, note) checking HA, Failover, and Replication separately."""
        # 1) Active-Active HA (multi-replica cluster on a healthy host)
        if ha_works:
            replicas = nodes[cid].properties.get("replica_count", 1)
            parent = host_of.get(cid)
            host_failed = parent is not None and state.get(parent) in ("failed_direct", "failed_cascade")
            if (
                isinstance(replicas, (int, float))
                and replicas >= 2
                and not host_failed
                and req.failure_mode in ("crash_outage", "degradation_50pct")
            ):
                return True, "ha", f"Klaster HA (Active-Active ×{int(replicas)}) przejął ruch"

        # 2) Explicit Failover peer (FAILOVER_TO)
        if failover_works:
            for peer_id in failover_peers.get(cid, ()):
                if state.get(peer_id) == "healthy":
                    return True, "failover", f"Failover na węzeł zapasowy ({nodes[peer_id].name})"

        # 3) Data Replication peer promotion (REPLICATES_TO)
        # Note: logical data_corruption may replicate to standby, so replication alone does not rescue corruption
        if replication_works and req.failure_mode != "data_corruption":
            for peer_id in replication_peers.get(cid, ()):
                if state.get(peer_id) == "healthy":
                    return True, "replication", f"Promocja zdrowej repliki ({nodes[peer_id].name})"

        return False, "", ""

    # 3. Dependency & upward hierarchy propagation (fixed-point loop)
    rank = {"healthy": 0, "protected_failover": 1, "degraded": 2, "failed_cascade": 3, "failed_direct": 4}
    changed = True
    while changed:
        changed = False
        # 3a. Upward propagation from failed/degraded internal resources to their parent component
        for cid, st in list(state.items()):
            if st not in ("failed_direct", "failed_cascade", "degraded"):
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
                changed = True

        # 3b. Explicit dependency cascade propagation (including cross-blueprint & main↔internal)
        for tgt_id, edges in incoming_deps.items():
            tgt_state = state[tgt_id]
            if tgt_state not in ("failed_direct", "failed_cascade", "degraded"):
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
                if ha_ok and tgt_state != "degraded":
                    new_st = "protected_failover"
                    new_reason = f"{ha_note} (zależność {e.type_key} → {nodes[tgt_id].name})"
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
                    new_reason = f"Degradacja wskutek {e.type_key} → {nodes[tgt_id].name}{guard_note}"
                else:
                    new_st = "failed_cascade"
                    new_reason = f"Kaskadowa awaria zależności {e.type_key} → {nodes[tgt_id].name}"

                if rank[new_st] > rank[state[src_id]]:
                    state[src_id] = new_st
                    reason[src_id] = new_reason
                    if new_st == "protected_failover":
                        protection_kind[src_id] = mech_kind
                    cascade_edges.add(e.id)
                    changed = True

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
                    [r for r in replication_peers.get(cid, ()) if state.get(r) == "healthy"]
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
                    backup_status = "BRAK sprawnego backupu – trwała utrata danych!"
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
            if not failover_peers.get(cid) and not replication_peers.get(cid):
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
                "detail": f"Symulacja zakładała niesprawność mechanizmów: {', '.join(disabled_mechs)} – regularne ćwiczenia DR minimalizują to ryzyko.",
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
        "duration_hours": duration_hours,
        "cost_model": cost_model_summary(cm),
        "ha_works": ha_works,
        "failover_works": failover_works,
        "replication_works": replication_works,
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
