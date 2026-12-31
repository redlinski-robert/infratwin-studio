"""Multi-model Failure Propagation Comparison Engine (Section 14).

Executes multiple propagation models against a SINGLE shared immutable `SharedFailureTopology`
and identical initial scenario parameters, guaranteeing:
- Zero mutation of the original infrastructure model.
- Complete state isolation between consecutive model executions.
- Exact parity between individual `simulate_failure` runs and comparison entries.
- Factual, rule-based explanations of per-component state divergence without asserting that
  higher or lower failure counts are inherently "more correct".
"""
from __future__ import annotations

from typing import Any, Callable

from app.domain.sim_engine.failure_propagation.topology import SharedFailureTopology


def _format_model_state_clause(label: str, comp_state: dict[str, Any]) -> str:
    st = str(comp_state.get("status") or "healthy")
    deg = float(comp_state.get("degradation") or 0.0)
    thr = comp_state.get("threshold_evaluation")
    groups = comp_state.get("dependency_groups") or []
    failed_grps = [g for g in groups if not g.get("satisfied")]

    if st == "failed_direct":
        return f"{label}: FAILED (bezpośrednie źródło awarii)"
    if st == "failed_cascade":
        if failed_grps:
            return f"{label}: FAILED (niespełniona grupa {failed_grps[0]['operator']} '{failed_grps[0]['group_id']}')"
        if isinstance(thr, dict) and thr.get("threshold_crossed") == "failure":
            return (
                f"{label}: FAILED (wpływ {float(thr['total_dependency_impact']):.2f} "
                f"≥ próg awarii {float(thr['failure_threshold']):.2f})"
            )
        return f"{label}: FAILED ({comp_state.get('primary_reason') or 'propagacja kaskadowa'})"
    if st == "degraded":
        pct = int(round(deg * 100))
        if isinstance(thr, dict) and thr.get("threshold_crossed") == "degradation":
            return (
                f"{label}: DEGRADED ({pct}%; wpływ {float(thr['total_dependency_impact']):.2f}, "
                f"próg degradacji {float(thr['degradation_threshold']):.2f}, próg awarii {float(thr['failure_threshold']):.2f})"
            )
        return f"{label}: DEGRADED ({pct}%)"
    if st == "protected_failover":
        return f"{label}: PROTECTED ({comp_state.get('protection_kind') or 'ha/failover'})"
    if st == "indeterminate":
        return f"{label}: INDETERMINATE (brak zbieżności / niepełny wynik)"
    if isinstance(thr, dict):
        return (
            f"{label}: OPERATIONAL (wpływ {float(thr['total_dependency_impact']):.2f} "
            f"< próg degradacji {float(thr['degradation_threshold']):.2f})"
        )
    return f"{label}: OPERATIONAL"


def build_model_comparison(
    *,
    topology: SharedFailureTopology,
    model_runs: list[tuple[str, str, dict[str, Any]]],
    topology_prep_time_ms: float = 0.0,
) -> dict[str, Any]:
    """Assemble structured side-by-side comparison metrics, component diffs, and graph overlay.

    Args:
        topology: Shared immutable topology used by all runs.
        model_runs: List of `(model_key, display_label, full_failure_simulation_result_dict)`.
        topology_prep_time_ms: One-time shared graph indexing cost separated from per-model execution.
    """
    comparison_rows: list[dict[str, Any]] = []
    results_by_key: dict[str, dict[str, Any]] = {}
    label_by_key: dict[str, str] = {}

    for model_key, label, res in model_runs:
        results_by_key[model_key] = res
        label_by_key[model_key] = label
        summary = res.get("summary") or {}
        fin = res.get("financial_impact") or {}
        metrics = res.get("metrics") or {}
        conv = res.get("convergence") or {}
        pm = res.get("propagation_model") or {}

        comparison_rows.append(
            {
                "model_key": model_key,
                "model_id": pm.get("id", model_key),
                "label": label,
                "version": pm.get("version", "1.0.0"),
                "variant": pm.get("variant"),
                "parameters": pm.get("parameters") or {},
                "direct_failed_count": int(summary.get("direct_failed_count", 0)),
                "cascade_failed_count": int(summary.get("cascade_failed_count", 0)),
                "degraded_count": int(summary.get("degraded_count", 0)),
                "protected_failover_count": int(summary.get("protected_failover_count", 0)),
                "healthy_count": int(summary.get("healthy_count", 0)),
                "indeterminate_count": int(metrics.get("indeterminate_count", 0)),
                "avg_degradation": float(metrics.get("avg_degradation", 0.0)),
                "max_degradation": float(metrics.get("max_degradation", 0.0)),
                "affected_business_services_count": int(metrics.get("affected_business_services_count", 0)),
                "blast_radius_count": int(metrics.get("blast_radius_count", 0)),
                "blast_radius_pct": float(metrics.get("blast_radius_pct", 0.0)),
                "total_expected_loss_pln": float(fin.get("total_expected_loss_pln", 0.0)),
                "downtime_and_sla_pln": round(
                    float(fin.get("downtime_loss_pln", 0.0)) + float(fin.get("sla_penalty_pln", 0.0)),
                    2,
                ),
                "iterations_count": int(conv.get("iterations_executed", 0)),
                "computation_time_ms": float(metrics.get("computation_time_ms", 0.0)),
                "evaluated_edges_count": int(metrics.get("evaluated_edges_count", 0)),
                "converged": bool(conv.get("converged", True)),
                "termination_status": str(conv.get("termination_status", "FIXED_POINT")),
            }
        )

    # Per-component divergence analysis
    component_diffs: list[dict[str, Any]] = []
    divergent_ids: list[str] = []
    unanimous_failed_ids: list[str] = []
    unanimous_degraded_ids: list[str] = []
    unanimous_protected_ids: list[str] = []
    unanimous_healthy_ids: list[str] = []
    per_component_summary: dict[str, dict[str, Any]] = {}

    for cid in topology.node_ids:
        node = topology.nodes[cid]
        statuses: list[str] = []
        degs: list[float] = []
        states_by_model: dict[str, dict[str, Any]] = {}
        clauses: list[str] = []

        for model_key, label, res in model_runs:
            cstates = res.get("component_states") or {}
            cs = cstates.get(cid) or {"status": "healthy", "degradation": 0.0, "primary_reason": ""}
            st = str(cs.get("status") or "healthy")
            deg = float(cs.get("degradation") or 0.0)
            statuses.append(st)
            degs.append(deg)
            thr = cs.get("threshold_evaluation")
            states_by_model[model_key] = {
                "label": label,
                "status": st,
                "degradation": round(deg, 4),
                "primary_reason": cs.get("primary_reason") or "",
                "state_changed_iteration": cs.get("state_changed_iteration"),
                "threshold_crossed": thr.get("threshold_crossed") if isinstance(thr, dict) else None,
                "total_dependency_impact": thr.get("total_dependency_impact") if isinstance(thr, dict) else None,
            }
            clauses.append(_format_model_state_clause(label, cs))

        unique_statuses = set(statuses)
        max_deg_spread = (max(degs) - min(degs)) if degs else 0.0
        is_status_div = len(unique_statuses) > 1
        is_deg_div = not is_status_div and max_deg_spread > 0.01

        if is_status_div or is_deg_div:
            div_kind = "status_divergence" if is_status_div else "degradation_divergence"
            divergent_ids.append(cid)
            explanation = " | ".join(clauses)
            component_diffs.append(
                {
                    "component_id": cid,
                    "component_name": node.name,
                    "category": topology.node_categories.get(cid, "Custom"),
                    "divergence_kind": div_kind,
                    "max_degradation_spread": round(max_deg_spread, 4),
                    "states_by_model": states_by_model,
                    "explanation": explanation,
                }
            )
            per_component_summary[cid] = {
                "classification": "divergent",
                "divergence_kind": div_kind,
                "states_by_model": states_by_model,
                "explanation": explanation,
            }
        else:
            sole_status = next(iter(unique_statuses), "healthy")
            if sole_status in ("failed_direct", "failed_cascade"):
                unanimous_failed_ids.append(cid)
                cls = "unanimous_failed"
            elif sole_status == "degraded":
                unanimous_degraded_ids.append(cid)
                cls = "unanimous_degraded"
            elif sole_status == "protected_failover":
                unanimous_protected_ids.append(cid)
                cls = "unanimous_protected"
            else:
                unanimous_healthy_ids.append(cid)
                cls = "unanimous_healthy"
            per_component_summary[cid] = {
                "classification": cls,
                "divergence_kind": None,
                "states_by_model": states_by_model,
                "explanation": " | ".join(clauses),
            }

    # Sort diffs: status divergences first, then highest degradation spread, then component name
    component_diffs.sort(
        key=lambda d: (
            0 if d["divergence_kind"] == "status_divergence" else 1,
            -d["max_degradation_spread"],
            d["component_name"],
        )
    )

    return {
        "initial_state_id": topology.initial_state_id,
        "topology_prep_time_ms": round(topology_prep_time_ms, 3),
        "models_compared": len(model_runs),
        "comparison_table": comparison_rows,
        "component_diffs": component_diffs,
        "divergent_components_count": len(divergent_ids),
        "total_components_count": len(topology.node_ids),
        "interpretation_note": (
            "Różnice między modelami wynikają z odmiennych założeń matematycznych i konfiguracji parametrów "
            "(propagacja binarna BFS vs ciągła degradacja ważona vs progi skumulowane LTM). "
            "Większa lub mniejsza liczba awarii w danym modelu nie oznacza automatycznie jego większej poprawności — "
            "każdy model odpowiada na inne pytanie architektoniczne."
        ),
        "comparison_graph_overlay": {
            "divergent_ids": divergent_ids,
            "unanimous_failed_ids": unanimous_failed_ids,
            "unanimous_degraded_ids": unanimous_degraded_ids,
            "unanimous_protected_ids": unanimous_protected_ids,
            "unanimous_healthy_ids": unanimous_healthy_ids,
            "per_component_summary": per_component_summary,
        },
        "results_by_model": results_by_key,
    }


def run_models_comparison(
    *,
    topology: SharedFailureTopology,
    model_specs: list[tuple[str, str, Callable[[SharedFailureTopology], dict[str, Any]]]],
    topology_prep_time_ms: float = 0.0,
) -> dict[str, Any]:
    """Execute independent model callables against the same immutable `topology` and build comparison."""
    runs: list[tuple[str, str, dict[str, Any]]] = []
    for model_key, label, runner in model_specs:
        res = runner(topology)
        runs.append((model_key, label, res))
    return build_model_comparison(
        topology=topology,
        model_runs=runs,
        topology_prep_time_ms=topology_prep_time_ms,
    )
