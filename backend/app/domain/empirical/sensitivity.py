"""Sensitivity and uncertainty-variant analysis for historical case studies (ADR-015 / Section 10).

Explicitly distinguishes:
- Empirically invariant checks (stable across parameter ranges, topology alternatives, and unknown-data policies)
- Assumption-sensitive checks (outcomes shift when varying ASSUMED parameters or UnknownDataPolicy)

Reuses `app.domain.sim_engine.trace.run_uncertainty_variants` for Track B (`SimulationRuntime`).
"""
from __future__ import annotations

from typing import Any

from pydantic import Field

from app.domain.base_schemas import FrozenStrictModel
from app.domain.empirical.metrics import CheckEvaluationResult, evaluate_validation_check
from app.domain.empirical.runner import (
    CURRENT_ENGINE_CAPABILITIES,
    _remap_id,
    _remap_nested_uids,
    execute_engine_run,
)
from app.domain.empirical.schemas import (
    CaseStudyBundle,
    EmpiricalCheckStatus,
    EngineRunSpec,
    SensitivityScenarioSpec,
)
from app.domain.schemas import Edge, Model
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailureDomainSpec,
)
from app.domain.sim_engine.trace import AssumptionOverride, run_uncertainty_variants
from app.persistence.models import ComponentType


class SensitivityScenarioOutcome(FrozenStrictModel):
    scenario_id: str
    variant_id: str
    run_id: str
    label: str
    kind: str
    rationale: str
    affected_component_count: int
    affected_component_delta: int
    weighted_blast_radius_pct: float | None = None
    status_changes: dict[str, dict[str, str]] = Field(default_factory=dict)
    changed_component_ids: tuple[str, ...] = ()


class UncertaintyPolicySummary(FrozenStrictModel):
    run_id: str
    variant_id: str
    confirmed_impacted_count: int
    optimistic_impacted_count: int
    pessimistic_impacted_count: int
    uncertainty_delta_component_ids: tuple[str, ...] = ()
    summary_rationale: str


class SensitivityAnalysisReport(FrozenStrictModel):
    scenarios: tuple[SensitivityScenarioOutcome, ...] = ()
    uncertainty_policy_summaries: tuple[UncertaintyPolicySummary, ...] = ()
    empirically_invariant_check_ids: tuple[str, ...] = ()
    assumption_sensitive_check_ids: tuple[str, ...] = ()
    methodology_note: str


def _apply_sensitivity_to_model(model: Model, spec: SensitivityScenarioSpec) -> Model:
    """Return a deep-copied Model with scenario property/topology perturbations applied."""
    cloned = model.model_copy(deep=True)
    if spec.component_property_overrides:
        for comp in cloned.components:
            ov = spec.component_property_overrides.get(comp.id)
            if ov:
                comp.properties = {**comp.properties, **ov}
    if spec.relationship_property_overrides:
        for rel in cloned.relationships:
            ov = spec.relationship_property_overrides.get(rel.id)
            if ov:
                rel.properties = {**rel.properties, **ov}
    if spec.removed_relationship_ids:
        removed = set(spec.removed_relationship_ids)
        cloned.relationships = [r for r in cloned.relationships if r.id not in removed]
    if spec.extra_relationships:
        for raw_edge in spec.extra_relationships:
            cloned.relationships.append(Edge.model_validate(raw_edge))
    return cloned


def _apply_sensitivity_to_run_spec(run_spec: EngineRunSpec, spec: SensitivityScenarioSpec) -> EngineRunSpec:
    if run_spec.engine_track == "failure_sim" and run_spec.failure_sim_params is not None:
        fp = run_spec.failure_sim_params
        merged_params = {**fp.propagation_params, **spec.parameter_overrides}
        new_fp = fp.model_copy(update={"propagation_params": merged_params})
        return run_spec.model_copy(update={"failure_sim_params": new_fp})
    if run_spec.engine_track == "simulation_runtime" and run_spec.runtime_params is not None:
        rp = run_spec.runtime_params
        updates: dict[str, Any] = {}
        if spec.unknown_data_policy:
            updates["unknown_data_policy"] = spec.unknown_data_policy
        if spec.parameter_overrides:
            for k, v in spec.parameter_overrides.items():
                if k in ("failover_contracts", "dependency_groups", "failure_domains", "initial_state_overrides"):
                    updates[k] = v
        new_rp = rp.model_copy(update=updates)
        return run_spec.model_copy(update={"runtime_params": new_rp})
    return run_spec


def run_case_sensitivity_analysis(
    *,
    bundle: CaseStudyBundle,
    baseline_checks: list[CheckEvaluationResult],
    baseline_extracted_by_run: dict[str, dict[str, Any]],
    types: dict[tuple[str, int], ComponentType],
    engine_capabilities: frozenset[str] = CURRENT_ENGINE_CAPABILITIES,
) -> SensitivityAnalysisReport:
    """Execute declared sensitivity scenarios plus native SimulationRuntime uncertainty variants."""
    run_map = {r.run_id: r for r in bundle.scenario.engine_runs}
    obs_by_variant = {v.variant_id: v for v in bundle.observed_results.variant_observations}
    baseline_status_by_check = {c.check_id: c.status for c in baseline_checks}

    sensitive_check_ids: set[str] = set()
    scenario_outcomes: list[SensitivityScenarioOutcome] = []

    for spec in bundle.assumptions.sensitivity_scenarios:
        base_run = run_map[spec.run_id]
        base_model = bundle.get_architecture(spec.variant_id)
        mod_model = _apply_sensitivity_to_model(base_model, spec)
        mod_run = _apply_sensitivity_to_run_spec(base_run, spec)

        mod_extracted = execute_engine_run(model=mod_model, run_spec=mod_run, types=types)
        base_ext = baseline_extracted_by_run[spec.run_id]

        base_aff = set(base_ext.get("affected_component_ids", ()))
        mod_aff = set(mod_extracted.get("affected_component_ids", ()))
        changed_comps = sorted(base_aff ^ mod_aff)

        status_changes: dict[str, dict[str, str]] = {}
        all_cids = {c.id for c in mod_model.components}
        for chk in bundle.validation_contract.checks:
            if chk.run_id != spec.run_id or chk.variant_id != spec.variant_id:
                continue
            if chk.metric_type == "before_after_comparison":
                continue
            re_eval = evaluate_validation_check(
                check=chk,
                scenario=bundle.scenario,
                variant_observed=obs_by_variant[chk.variant_id],
                extracted_run=mod_extracted,
                all_model_component_ids=all_cids,
                available_engine_capabilities=engine_capabilities,
                depends_on_assumptions=True,
            )
            base_st = baseline_status_by_check[chk.check_id]
            if re_eval.status != base_st:
                sensitive_check_ids.add(chk.check_id)
                status_changes[chk.check_id] = {
                    "baseline": base_st.value,
                    "perturbed": re_eval.status.value,
                }

        scenario_outcomes.append(
            SensitivityScenarioOutcome(
                scenario_id=spec.id,
                variant_id=spec.variant_id,
                run_id=spec.run_id,
                label=spec.label,
                kind=spec.kind,
                rationale=spec.rationale,
                affected_component_count=len(mod_aff),
                affected_component_delta=len(mod_aff) - len(base_aff),
                weighted_blast_radius_pct=mod_extracted.get("weighted_blast_radius_pct"),
                status_changes=status_changes,
                changed_component_ids=tuple(changed_comps),
            )
        )

    # Native SimulationRuntime 3VL Uncertainty Variants (CONSERVATIVE / OPTIMISTIC / PESSIMISTIC)
    policy_summaries: list[UncertaintyPolicySummary] = []
    for run_spec in bundle.scenario.engine_runs:
        if run_spec.engine_track != "simulation_runtime" or run_spec.runtime_params is None:
            continue
        rp = run_spec.runtime_params
        if rp.mode != "propagation" or not rp.run_uncertainty_variants:
            continue
        base_ext = baseline_extracted_by_run[run_spec.run_id]
        world = base_ext.get("_world_for_sensitivity")
        uid_map = base_ext.get("_uid_map", {})
        inv_uid_map = base_ext.get("_inv_uid_map", {})
        if world is None:
            continue

        explicit_domains = tuple(
            FailureDomainSpec.model_validate(_remap_nested_uids(d, uid_map)) for d in rp.failure_domains
        )
        dep_groups = tuple(
            DependencyGroupSpec.model_validate(_remap_nested_uids(g, uid_map)) for g in rp.dependency_groups
        )
        failover_contracts = tuple(
            FailoverContract.model_validate(_remap_nested_uids(f, uid_map)) for f in rp.failover_contracts
        )
        seed_uids = tuple(_remap_id(cid, uid_map) for cid in rp.seed_component_ids)
        overrides = tuple(
            AssumptionOverride.model_validate(_remap_nested_uids(ov, uid_map))
            for ov in rp.uncertainty_assumption_overrides
        )

        uv_report = run_uncertainty_variants(
            world,
            initial_trigger_uids=seed_uids,
            event_class=EventClass.AVAILABILITY_LOSS,
            dependency_groups=dep_groups,
            failover_contracts=failover_contracts,
            explicit_domains=explicit_domains,
            explicit_assumptions=overrides,
        )
        delta_nids = tuple(sorted(inv_uid_map.get(u, u) for u in uv_report.uncertainty_delta_components))
        policy_summaries.append(
            UncertaintyPolicySummary(
                run_id=run_spec.run_id,
                variant_id=run_spec.variant_id,
                confirmed_impacted_count=len(uv_report.confirmed.impacted_component_uids),
                optimistic_impacted_count=len(uv_report.optimistic.impacted_component_uids),
                pessimistic_impacted_count=len(uv_report.pessimistic.impacted_component_uids),
                uncertainty_delta_component_ids=delta_nids,
                summary_rationale=uv_report.summary_rationale,
            )
        )
        if delta_nids:
            delta_set = set(delta_nids)
            for chk in bundle.validation_contract.checks:
                if chk.run_id == run_spec.run_id and (
                    not chk.target_component_ids or bool(set(chk.target_component_ids) & delta_set)
                ):
                    if baseline_status_by_check[chk.check_id] in (
                        EmpiricalCheckStatus.MATCH,
                        EmpiricalCheckStatus.PARTIAL_MATCH,
                        EmpiricalCheckStatus.MISMATCH,
                    ):
                        sensitive_check_ids.add(chk.check_id)

    evaluated_ids = [
        c.check_id
        for c in baseline_checks
        if c.status in (EmpiricalCheckStatus.MATCH, EmpiricalCheckStatus.PARTIAL_MATCH, EmpiricalCheckStatus.MISMATCH)
    ]
    invariant_ids = tuple(cid for cid in evaluated_ids if cid not in sensitive_check_ids)
    sensitive_ids = tuple(sorted(sensitive_check_ids))

    note = (
        f"Evaluated {len(scenario_outcomes)} assumption/topology sensitivity scenario(s) and "
        f"{len(policy_summaries)} 3VL UnknownDataPolicy sweep(s). "
        f"Empirically invariant checks: {len(invariant_ids)}; assumption-sensitive checks: {len(sensitive_ids)}."
    )
    return SensitivityAnalysisReport(
        scenarios=tuple(scenario_outcomes),
        uncertainty_policy_summaries=tuple(policy_summaries),
        empirically_invariant_check_ids=invariant_ids,
        assumption_sensitive_check_ids=sensitive_ids,
        methodology_note=note,
    )
