"""Infrastructure failure & disaster simulation engine (unified Failure Simulation Module).

Preserves a single Simulation Engine & Failure Simulation Module with an extensible Strategy Pattern
for propagation models (`deterministic_bfs`, `weighted_cascade`, `linear_threshold`), shared Boolean
Dependency Rules (AND, OR, K-of-N, Quorum, Active/Standby), enhanced resilience evaluation,
multidimensional ComponentState tracking, RPO/RTO/SLA/financial/legal impact analysis, and
side-by-side multi-model comparison on a shared immutable topology.
"""
from __future__ import annotations

import math
import time
from typing import Any

from sqlalchemy.orm import Session

from app.domain.cost_models import cost_model_summary, get_cost_model
from app.domain.hierarchy import compute_parent_rollups, is_internal_node
from app.domain.risk_calc import (
    estimate_component_data_exposure,
    estimate_legal_penalties,
    get_num,
)
from app.domain.schemas import (
    FailureSimulationCompareRequest,
    FailureSimulationRequest,
    Model,
)
from app.domain.sim_engine.compute_contracts import DataPresenceState
from app.domain.sim_engine.failure_modes import (
    build_legacy_failure_mode_meta,
    get_failure_mode,
)
from app.domain.sim_engine.failure_propagation import (
    DEFAULT_FAILURE_PROPAGATION_REGISTRY,
    DEFAULT_RELATION_TYPE_WEIGHTS,
    SharedFailureTopology,
    StrategyExecutionOutput,
    build_run_context,
    build_shared_topology,
    resolve_propagation_params,
    run_models_comparison,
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


def list_failure_propagation_models() -> dict[str, Any]:
    """Return metadata, parameter schemas, and default relation weights for registered propagation models."""
    models = DEFAULT_FAILURE_PROPAGATION_REGISTRY.describe_all()
    return {
        "default_model_id": "deterministic_bfs",
        "count": len(models),
        "models": models,
        "default_relation_type_weights": dict(sorted(DEFAULT_RELATION_TYPE_WEIGHTS.items())),
        "dependency_operators": ["AND", "OR", "K_OF_N", "QUORUM", "ACTIVE_STANDBY"],
    }


def _evaluate_signal_disturbance(
    signal_def: dict[str, Any],
    *,
    steps: int = 60,
    seed: int = 42,
    base_degraded_impact_pct: int = 35,
) -> dict[str, Any]:
    """Deterministically evaluate a BAS SignalDefinition as a failure disturbance overlay (zero eval)."""
    from app.domain.sim_engine.behavioral.signal_eval import preview_signal_definition

    preview = preview_signal_definition(
        signal_def,
        steps=max(2, min(500, steps)),
        dt_sec=1.0,
        seed=seed,
        consumer_id="failure_sim_disturbance",
    )
    stats = preview["stats"]
    span = max(0.0, float(stats["max"]) - float(stats["min"]))
    peak = max(abs(float(stats["p90"])), abs(float(stats["max"])), abs(float(stats["mean"])), 1.0)
    volatility = span / peak
    disturbance_severity = round(
        min(1.0, max(0.05, volatility * 0.65 + (0.20 if float(stats["std"]) > 0.0 else 0.05))),
        4,
    )
    boost_pct = min(30, max(5, int(round(disturbance_severity * 35.0))))
    effective_degraded_impact_pct = min(95, int(base_degraded_impact_pct) + boost_pct)
    return {
        "signal_id": str(signal_def["id"]),
        "signal_key": str(signal_def["key"]),
        "signal_name": str(signal_def["name"]),
        "signal_name_pl": str(signal_def.get("name_pl") or signal_def["name"]),
        "kind": str(signal_def["kind"]),
        "unit": str(signal_def.get("unit") or "ratio"),
        "scope": str(signal_def.get("scope") or "builtin"),
        "seed": int(seed),
        "steps": int(steps),
        "stats": stats,
        "disturbance_severity": disturbance_severity,
        "effective_impact_boost_pct": boost_pct,
        "base_degraded_impact_pct": int(base_degraded_impact_pct),
        "effective_degraded_impact_pct": effective_degraded_impact_pct,
        "advisory_note": (
            f"Sygnał zakłóceń „{signal_def.get('name_pl') or signal_def['name']}” "
            f"(p90={stats['p90']}, max={stats['max']} {signal_def.get('unit') or 'ratio'}) "
            f"zwiększa efektywny wpływ kosztowy stanów zdegradowanych o +{boost_pct} pp "
            f"(z {base_degraded_impact_pct}% do {effective_degraded_impact_pct}%) bez mutacji modelu."
        ),
    }


def _assemble_failure_result(
    *,
    model: Model,
    topology: SharedFailureTopology,
    req: FailureSimulationRequest,
    strat_out: StrategyExecutionOutput,
    ha_works: bool,
    failover_works: bool,
    replication_works: bool,
    mode_info: dict[str, Any],
    signal_disturbance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the unified Simulation Result contract combining propagation output + impact/financial analysis."""
    nodes = topology.nodes
    types = topology.types
    direct_ids = list(strat_out.direct_failure_ids)
    state = strat_out.state
    degradation = strat_out.degradation
    reason = strat_out.reason
    protection_kind = strat_out.protection_kind
    cascade_edges = strat_out.cascade_edges
    model_id = strat_out.model_descriptor.id
    use_continuous_degradation_cost = model_id in ("weighted_cascade", "linear_threshold")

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

    signal_boost_ratio = (
        float(signal_disturbance["effective_impact_boost_pct"]) / 100.0
        if signal_disturbance is not None
        else 0.0
    )
    effective_degraded_impact_pct = (
        int(signal_disturbance["effective_degraded_impact_pct"])
        if signal_disturbance is not None
        else int(req.degraded_impact_pct)
    )

    # Financial, Data Loss (RPO) & Legal calculation
    def compute_costs_for_duration(hours: float) -> dict[str, Any]:
        downtime_loss = 0.0
        sla_penalty = 0.0
        replacement_cost = 0.0
        ir_cost = 0.0
        data_loss_cost = 0.0
        reputational_loss = 0.0
        lost_records_total = 0
        permanent_data_loss = False
        per_component: list[dict[str, Any]] = []
        data_loss_events: list[dict[str, Any]] = []
        impacted_for_legal: list[tuple] = []
        ledger_raw: list[dict[str, Any]] = []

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

        for cid in topology.node_ids:
            st = state[cid]
            node = nodes[cid]
            ctype = types[(node.type_key, node.type_version)]
            p = node.properties
            if st == "healthy":
                continue

            comp_det = strat_out.component_details[cid]
            deg_val = round(float(degradation.get(cid, 0.0)), 4)

            if st == "indeterminate":
                # Do NOT fabricate downtime/SLA/replacement financial losses for unconverged nodes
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
                        "degradation": deg_val,
                        "state_changed_iteration": comp_det.state_changed_iteration,
                        "protection_kind": None,
                        "threshold_crossed": (
                            comp_det.threshold_evaluation.threshold_crossed
                            if comp_det.threshold_evaluation
                            else None
                        ),
                        "total_dependency_impact": (
                            round(comp_det.threshold_evaluation.total_dependency_impact, 4)
                            if comp_det.threshold_evaluation
                            else None
                        ),
                        "dimensions": comp_det.final_dimensions,
                        "reason": reason.get(cid, ""),
                        "causes": comp_det.causes,
                        "rto_minutes": p.get("rto_minutes"),
                        "rpo_minutes": p.get("rpo_minutes"),
                        "mttr_hours": p.get("mttr_hours"),
                        "backup_status": "n/a",
                        "lost_records": 0,
                        "downtime_loss_pln": 0.0,
                        "sla_penalty_pln": 0.0,
                        "replacement_cost_pln": 0.0,
                        "data_loss_cost_pln": 0.0,
                        "total_loss_pln": 0.0,
                    }
                )
                continue

            impacted_for_legal.append((node, ctype.category))
            dt_decl = get_num(p, "downtime_cost_per_hour_pln", 0.0)
            rev_rate = get_num(p, "revenue_per_hour_pln", 0.0) if ctype.category == "Business" else 0.0
            dt_rate = dt_decl if dt_decl > 0 else rev_rate
            sla_rate = get_num(p, "sla_penalty_per_hour_pln", 0.0)
            team_sz = int(get_num(p, "team_size_dependent", 0.0)) if ctype.category == "Business" else 0
            emp_rate = get_num(p, "avg_employee_hourly_cost_pln", 120.0 if team_sz > 0 else 0.0)
            team_idle_rate = team_sz * emp_rate

            degraded_mult = (
                max(0.0, min(1.0, deg_val + signal_boost_ratio))
                if (use_continuous_degradation_cost and deg_val > 0.0)
                else (effective_degraded_impact_pct / 100.0)
            )
            if st in ("failed_direct", "failed_cascade"):
                dt_mult = 1.0
                dt_state_note = "100% niedostępność"
            elif st == "degraded":
                dt_mult = degraded_mult
                pct_lbl = int(round(degraded_mult * 100))
                dt_state_note = f"{pct_lbl}% (degradacja wydajności)"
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
            c_sla = round(
                sla_rate * hours * (1.0 if st in ("failed_direct", "failed_cascade") else 0.0) * cm["sla_mult"], 2
            )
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
                    f"{team_sz} os. × {emp_rate:,.0f} PLN/h × {hours_lbl} × {dt_state_note}{dt_m}{cm_tag}".replace(
                        ",", " "
                    ),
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
            if (
                mode_info["data_loss_risk"]
                and st in ("failed_direct", "failed_cascade")
                and (ctype.category in ("Database", "Storage", "Cache") or get_num(p, "records_count") > 0)
            ):
                ext_backups = topology.backup_targets.get(cid, ())
                surviving_ext = [b for b in ext_backups if state.get(b) == "healthy"]
                surviving_replicas = (
                    [r.target for r in topology.replication_edges.get(cid, ()) if state.get(r.target) == "healthy"]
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
                        f"Utracono ~{comp_lost_records:,} rek. z okna RPO {int(rpo_min)} min (koszt odtworzenia / rekordy){cm_tag}".replace(
                            ",", " "
                        ),
                        "calculated",
                        c_data_loss,
                    )
                else:
                    permanent_data_loss = True
                    exp = estimate_component_data_exposure(node, ctype.category, exposure_ratio=1.0)
                    comp_lost_records = exp["exposed_records"]
                    c_data_loss = round(
                        max(exp["breach_cost_pln"], get_num(p, "data_size_gb", 0.0) * 350.0, 25_000.0) * cm["data_mult"],
                        2,
                    )
                    backup_status = "BRAK sprawnego backupu - trwała utrata danych!"
                    add_ledger(
                        "data_loss",
                        "Utrata danych (trwała)",
                        cid,
                        node.name,
                        f"Trwała utrata danych na {node.name} (brak sprawnego backupu)",
                        f"Brak ocalałej kopii zapasowej → utrata {comp_lost_records:,} rek. / {get_num(p, 'data_size_gb', 0.0)} GB{cm_tag}".replace(
                            ",", " "
                        ),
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
                    "degradation": deg_val,
                    "state_changed_iteration": comp_det.state_changed_iteration,
                    "protection_kind": protection_kind.get(cid) or None,
                    "threshold_crossed": (
                        comp_det.threshold_evaluation.threshold_crossed
                        if comp_det.threshold_evaluation
                        else None
                    ),
                    "total_dependency_impact": (
                        round(comp_det.threshold_evaluation.total_dependency_impact, 4)
                        if comp_det.threshold_evaluation
                        else None
                    ),
                    "dimensions": comp_det.final_dimensions,
                    "reason": reason.get(cid, ""),
                    "causes": comp_det.causes,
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

        cost_ledger: list[dict[str, Any]] = []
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
                "total_worst_case_loss_pln": round(
                    total_loss - legal["total_expected_pln"] + legal["total_max_pln"], 2
                ),
            },
            "per_component": per_component,
            "data_loss_events": data_loss_events,
            "legal_penalties": legal,
            "cost_ledger": cost_ledger,
            "lost_records_total": lost_records_total,
            "permanent_data_loss": permanent_data_loss,
        }

    main_res = compute_costs_for_duration(duration_hours)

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
    recommendations: list[dict[str, Any]] = []
    failed_cascade_count = sum(1 for s in state.values() if s == "failed_cascade")
    if failed_cascade_count > 0:
        for cid in direct_ids:
            if not topology.failover_edges.get(cid) and not topology.replication_edges.get(cid):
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
    if signal_disturbance is not None and float(signal_disturbance["disturbance_severity"]) >= 0.35:
        recommendations.append(
            {
                "priority": "MEDIUM",
                "component_id": direct_ids[0],
                "component_name": nodes[direct_ids[0]].name,
                "title": f"Zabezpiecz krytyczne łącza przed skokami sygnału „{signal_disturbance['signal_name_pl']}”",
                "detail": signal_disturbance["advisory_note"],
            }
        )

    status_rank = {
        "failed_direct": 0,
        "failed_cascade": 1,
        "degraded": 2,
        "indeterminate": 3,
        "protected_failover": 4,
    }
    per_comp_sorted = sorted(
        main_res["per_component"],
        key=lambda x: (status_rank.get(x["status"], 9), -x["total_loss_pln"], x["component_name"]),
    )

    parent_rollups = compute_parent_rollups(model, types, failure_states=state)

    direct_failed_count = sum(1 for s in state.values() if s == "failed_direct")
    degraded_count = sum(1 for s in state.values() if s == "degraded")
    protected_count = sum(1 for s in state.values() if s == "protected_failover")
    healthy_count = sum(1 for s in state.values() if s == "healthy")
    indeterminate_count = sum(1 for s in state.values() if s == "indeterminate")
    total_nodes = len(topology.node_ids)
    blast_radius_count = direct_failed_count + failed_cascade_count + degraded_count
    blast_radius_pct = round((blast_radius_count / total_nodes) * 100.0, 2) if total_nodes > 0 else 0.0

    # Traffic-weighted blast radius (ADR-015): strictly separate from unweighted component count %.
    # Missing `traffic_share_pct` is never replaced with 0 or uniform 1/N weights.
    weighted_nodes: dict[str, float] = {}
    for cid in topology.node_ids:
        raw_share = topology.nodes[cid].properties.get("traffic_share_pct")
        if (
            raw_share is not None
            and not isinstance(raw_share, bool)
            and isinstance(raw_share, (int, float))
            and math.isfinite(float(raw_share))
            and float(raw_share) >= 0.0
        ):
            weighted_nodes[cid] = float(raw_share)

    declared_weight_total = sum(weighted_nodes.values())
    if not weighted_nodes:
        weighted_blast_radius_pct: float | None = None
        degradation_weighted_blast_radius_pct: float | None = None
        weighted_blast_radius_state = DataPresenceState.NOT_APPLICABLE.value
    elif declared_weight_total <= 0.0:
        weighted_blast_radius_pct = None
        degradation_weighted_blast_radius_pct = None
        weighted_blast_radius_state = DataPresenceState.UNKNOWN.value
    else:
        impacted_weight = sum(
            w
            for cid, w in weighted_nodes.items()
            if state[cid] in ("failed_direct", "failed_cascade", "degraded")
        )
        deg_weighted_impact = sum(
            w * (1.0 if state[cid] in ("failed_direct", "failed_cascade") else degradation[cid])
            for cid, w in weighted_nodes.items()
            if state[cid] in ("failed_direct", "failed_cascade", "degraded")
        )
        weighted_blast_radius_pct = round((impacted_weight / declared_weight_total) * 100.0, 2)
        degradation_weighted_blast_radius_pct = round((deg_weighted_impact / declared_weight_total) * 100.0, 2)
        if declared_weight_total < 99.5:
            weighted_blast_radius_state = DataPresenceState.INCOMPLETE.value
        elif weighted_blast_radius_pct == 0.0:
            weighted_blast_radius_state = DataPresenceState.ZERO.value
        else:
            weighted_blast_radius_state = DataPresenceState.VALUE.value

    impacted_degs = [
        degradation[cid]
        for cid in topology.node_ids
        if state[cid] in ("failed_direct", "failed_cascade", "degraded")
    ]
    avg_degradation = round(sum(impacted_degs) / len(impacted_degs), 4) if impacted_degs else 0.0
    max_degradation = round(max(impacted_degs), 4) if impacted_degs else 0.0
    affected_biz_count = sum(
        1
        for cid in topology.node_ids
        if topology.node_categories.get(cid) == "Business"
        and state[cid] in ("failed_direct", "failed_cascade", "degraded")
    )

    result_payload = {
        # Legacy & core fields (100% backward compatible)
        "failure_mode": req.failure_mode,
        "failure_mode_label": mode_info["label"],
        "failure_mode_definition": mode_info,
        "duration_hours": duration_hours,
        "cost_model": cost_model_summary(cm),
        "ha_works": ha_works,
        "failover_works": failover_works,
        "replication_works": replication_works,
        "indeterminate_checks": strat_out.indeterminate_checks,
        "summary": {
            "direct_failed_count": direct_failed_count,
            "cascade_failed_count": failed_cascade_count,
            "degraded_count": degraded_count,
            "protected_failover_count": protected_count,
            "healthy_count": healthy_count,
            "indeterminate_count": indeterminate_count,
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
            "failed_direct_ids": [cid for cid in topology.node_ids if state[cid] == "failed_direct"],
            "failed_cascade_ids": [cid for cid in topology.node_ids if state[cid] == "failed_cascade"],
            "degraded_ids": [cid for cid in topology.node_ids if state[cid] == "degraded"],
            "protected_ids": [cid for cid in topology.node_ids if state[cid] == "protected_failover"],
            "indeterminate_ids": [cid for cid in topology.node_ids if state[cid] == "indeterminate"],
            "cascade_edge_ids": sorted(cascade_edges),
            "degradation_by_id": {
                cid: round(degradation[cid], 4)
                for cid in topology.node_ids
                if degradation[cid] > 0.0 or state[cid] != "healthy"
            },
            "edge_weights_by_id": {eid: round(w, 4) for eid, w in sorted(strat_out.edge_weights_used.items())},
            "iteration_by_id": {
                cid: strat_out.component_details[cid].state_changed_iteration
                for cid in topology.node_ids
                if strat_out.component_details[cid].state_changed_iteration is not None
            },
            "protection_kind_by_id": dict(sorted(protection_kind.items())),
        },
        # Extended unified Simulation Result contract (Sections 10 & 11)
        "propagation_model": {
            "id": strat_out.model_descriptor.id,
            "name": strat_out.model_descriptor.name,
            "version": strat_out.model_descriptor.version,
            "variant": strat_out.model_variant,
            "short_description": strat_out.model_descriptor.short_description,
            "classical_basis": strat_out.model_descriptor.classical_basis,
            "infratwin_adaptation": strat_out.model_descriptor.infratwin_adaptation,
            "parameters": strat_out.params.to_dict(),
            "limitations": list(strat_out.model_descriptor.limitations),
            "assumptions": list(strat_out.model_descriptor.assumptions),
        },
        "initial_state_id": strat_out.initial_state_id,
        "direct_failure_sources": direct_ids,
        "component_states": {
            cid: strat_out.component_details[cid].to_dict() for cid in topology.node_ids
        },
        "causal_graph": {
            "edges": [rec.to_dict() for rec in strat_out.causal_edges],
            "cyclic_component_ids": sorted(topology.cyclic_node_ids),
        },
        "iterations": [snap.to_dict() for snap in strat_out.iterations],
        "convergence": strat_out.convergence.to_dict(),
        "metrics": {
            "computation_time_ms": strat_out.computation_time_ms,
            "evaluated_edges_count": strat_out.evaluated_edges_count,
            "iteration_time_semantics": "abstract_propagation_step_not_real_time",
            "simulated_time_ms": None,
            "estimated_outage_duration_hours": duration_hours,
            "blast_radius_count": blast_radius_count,
            "blast_radius_pct": blast_radius_pct,
            "weighted_blast_radius_pct": weighted_blast_radius_pct,
            "degradation_weighted_blast_radius_pct": degradation_weighted_blast_radius_pct,
            "weighted_blast_radius_state": weighted_blast_radius_state,
            "traffic_weight_declared_total_pct": round(declared_weight_total, 2),
            "traffic_weighted_component_count": len(weighted_nodes),
            "avg_degradation": avg_degradation,
            "max_degradation": max_degradation,
            "affected_business_services_count": affected_biz_count,
            "indeterminate_count": indeterminate_count,
        },
        "config_provenance": strat_out.config_provenance,
        "warnings": strat_out.warnings,
    }
    if signal_disturbance is not None:
        result_payload["behavioral_signal_overlay"] = signal_disturbance
    return result_payload


def simulate_failure_on_topology(
    topology: SharedFailureTopology,
    req: FailureSimulationRequest,
    *,
    signal_disturbance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run a single failure simulation against a pre-built immutable `SharedFailureTopology`."""
    direct_set: set[str] = {cid for cid in req.failed_component_ids if cid in topology.nodes}
    for raw_dom in req.failed_domain_ids:
        dom = raw_dom.strip()
        if not dom:
            continue
        bare = dom[3:] if dom.startswith("fd:") else dom
        if bare in topology.explicit_failure_domains:
            direct_set.update(topology.explicit_failure_domains[bare])
        prefixed = dom if ":" in dom else f"fd:{dom}"
        for cid in topology.node_ids:
            if prefixed in topology.failure_domains_of.get(cid, frozenset()):
                direct_set.add(cid)
    direct_ids = tuple(sorted(direct_set))
    if not direct_ids:
        raise InvalidModel("Wybierz co najmniej jeden istniejący komponent lub domenę awarii do symulacji uszkodzenia.")

    mode_def = get_failure_mode(req.failure_mode)
    mode_info = mode_def.to_legacy_meta()

    ha_works = req.failover_works if req.ha_works is None else req.ha_works
    failover_works = req.failover_works
    replication_works = req.failover_works if req.replication_works is None else req.replication_works

    try:
        resolved_params = resolve_propagation_params(
            req.propagation_model,
            req.propagation_params,
            source_degradation_override=req.source_degradation,
            compatibility_mode_override=req.compatibility_mode,
        )
    except ValueError as exc:
        raise InvalidModel(str(exc)) from exc

    ctx = build_run_context(
        topology,
        direct_failure_ids=direct_ids,
        failure_mode_def=mode_def,
        ha_works=ha_works,
        failover_works=failover_works,
        replication_works=replication_works,
        degraded_impact_pct=req.degraded_impact_pct,
        params=resolved_params,
        scenario_dependency_groups=tuple(req.dependency_groups),
    )

    strategy = DEFAULT_FAILURE_PROPAGATION_REGISTRY.get(req.propagation_model)
    strat_out = strategy.propagate(topology, ctx)

    return _assemble_failure_result(
        model=req.model,
        topology=topology,
        req=req,
        strat_out=strat_out,
        ha_works=ha_works,
        failover_works=failover_works,
        replication_works=replication_works,
        mode_info=mode_info,
        signal_disturbance=signal_disturbance,
    )


def simulate_failure(
    db: Session,
    req: FailureSimulationRequest,
    *,
    signal_def: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate infrastructure model and execute failure simulation with the chosen propagation model."""
    types = validate_model(db, req.model)
    topology = build_shared_topology(req.model, types)
    resolved_signal = signal_def
    if resolved_signal is None and req.disturbance_signal_id:
        from app.domain.behavioral_libraries import get_builtin_signal

        resolved_signal = get_builtin_signal(req.disturbance_signal_id)
    signal_disturbance = (
        _evaluate_signal_disturbance(
            resolved_signal,
            steps=req.disturbance_duration_steps,
            seed=req.disturbance_signal_seed,
            base_degraded_impact_pct=req.degraded_impact_pct,
        )
        if resolved_signal is not None
        else None
    )
    return simulate_failure_on_topology(topology, req, signal_disturbance=signal_disturbance)


def compare_failure_simulations(
    db: Session,
    req: FailureSimulationCompareRequest,
    *,
    signal_def: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run multiple failure propagation models on one shared immutable topology and compare outcomes."""
    types = validate_model(db, req.model)
    t_prep0 = time.perf_counter()
    topology = build_shared_topology(req.model, types)
    prep_ms = (time.perf_counter() - t_prep0) * 1000.0

    resolved_signal = signal_def
    if resolved_signal is None and req.disturbance_signal_id:
        from app.domain.behavioral_libraries import get_builtin_signal

        resolved_signal = get_builtin_signal(req.disturbance_signal_id)
    signal_disturbance = (
        _evaluate_signal_disturbance(
            resolved_signal,
            steps=req.disturbance_duration_steps,
            seed=req.disturbance_signal_seed,
            base_degraded_impact_pct=req.degraded_impact_pct,
        )
        if resolved_signal is not None
        else None
    )

    # Ensure unique model keys even if the user compares two parameter sets of the same model_id
    used_keys: dict[str, int] = {}
    specs = []
    for item in req.models:
        count = used_keys.get(item.model_id, 0) + 1
        used_keys[item.model_id] = count
        model_key = item.model_id if count == 1 else f"{item.model_id}#{count}"
        desc = DEFAULT_FAILURE_PROPAGATION_REGISTRY.get(item.model_id).descriptor()
        label = item.label or (desc.name if count == 1 else f"{desc.name} ({count})")

        single_req = FailureSimulationRequest(
            model=req.model,
            failed_component_ids=list(req.failed_component_ids),
            failed_domain_ids=list(req.failed_domain_ids),
            failure_mode=req.failure_mode,
            duration_hours=req.duration_hours,
            ha_works=req.ha_works,
            failover_works=req.failover_works,
            replication_works=req.replication_works,
            degraded_impact_pct=req.degraded_impact_pct,
            cost_model=req.cost_model,
            propagation_model=item.model_id,
            propagation_params=item.params,
            dependency_groups=list(req.dependency_groups),
            source_degradation=req.source_degradation,
            compatibility_mode=item.compatibility_mode,
            project_id=req.project_id,
            disturbance_signal_id=req.disturbance_signal_id,
            disturbance_signal_seed=req.disturbance_signal_seed,
            disturbance_duration_steps=req.disturbance_duration_steps,
        )

        def _make_runner(bound_req: FailureSimulationRequest):
            return lambda shared_topo: simulate_failure_on_topology(
                shared_topo, bound_req, signal_disturbance=signal_disturbance
            )

        specs.append((model_key, label, _make_runner(single_req)))

    return run_models_comparison(
        topology=topology,
        model_specs=specs,
        topology_prep_time_ms=prep_ms,
    )
