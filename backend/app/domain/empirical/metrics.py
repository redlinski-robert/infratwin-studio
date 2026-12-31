"""Empirical validation metrics, formal 6-state evaluator, and methodological guards (ADR-015 / Sections 8-9).

Hard methodological invariants:
- Unobserved or UNKNOWN components NEVER enter True Negatives (TN), FP, FN, or TP.
- Metrics computed on partial ground truth are explicitly flagged with `partial_ground_truth=True`
  and `observation_coverage_pct`.
- Component-count percentage (`component_count_pct`) is programmatically blocked from comparison
  against traffic/request failure percentage (`request_failure_pct` / `traffic_impact_pct`).
- Actual observed recovery times (`recovery_time_actual`) are strictly separated from business RTO
  targets (`rto_business_target`) and cannot be compared across incompatible `comparability_scope`s.
- Scenario inputs, calibration parameters, and imposed end states are programmatically excluded
  as independently predicted outputs (`NOT_EVALUATED` / `TAUTOLOGY_EXCLUDED`).
- No arbitrary single aggregate compliance score hiding partial failures is emitted.
"""
from __future__ import annotations

from decimal import Decimal
import math
from typing import Any, Sequence

from pydantic import Field

from app.domain.base_schemas import FrozenStrictModel
from app.domain.empirical.provenance import EmpiricalProvenanceClass
from app.domain.empirical.schemas import (
    CaseScenarioDocument,
    EmpiricalCheckStatus,
    MetricSemanticKind,
    ObservedComponentOutcome,
    ObservedEventStep,
    ObservedMetricRecord,
    ValidationCheckSpec,
    VariantObservedResults,
)
from app.domain.semantics.units import (
    IncompatibleUnitError,
    UnknownUnitError,
    are_units_compatible,
    convert_value,
)

# Pairs of metric semantic kinds that MUST NEVER be compared directly (Section 8)
_INCOMPATIBLE_SEMANTIC_PAIRS: frozenset[frozenset[str]] = frozenset(
    {
        frozenset({"component_count_pct", "request_failure_pct"}),
        frozenset({"component_count_pct", "traffic_impact_pct"}),
        frozenset({"rto_business_target", "recovery_time_actual"}),
    }
)


class ClassificationMetrics(FrozenStrictModel):
    """Set-classification metrics computed strictly on explicitly observed components."""

    tp: int = Field(ge=0)
    fp: int = Field(ge=0)
    fn: int = Field(ge=0)
    tn: int = Field(ge=0)
    precision: float | None = None
    recall: float | None = None
    f1_score: float | None = None
    jaccard_similarity: float | None = None
    evaluated_observed_count: int = Field(ge=0)
    unobserved_component_ids: tuple[str, ...] = ()
    total_model_components: int = Field(ge=0)
    observation_coverage_pct: float = Field(ge=0.0, le=100.0)
    partial_ground_truth: bool = False
    negative_controls_checked: tuple[str, ...] = ()
    negative_controls_violated: tuple[str, ...] = ()


class QuantitativeErrorMetrics(FrozenStrictModel):
    """Unit-verified quantitative comparison errors."""

    observed_value: float
    predicted_value: float
    comparison_unit: str | None = None
    absolute_error: float = Field(ge=0.0)
    relative_error_pct: float | None = Field(default=None, ge=0.0)
    mae: float = Field(ge=0.0)
    rmse: float = Field(ge=0.0)
    within_tolerance: bool


class CheckEvaluationResult(FrozenStrictModel):
    """Formal result of a single empirical validation check without opaque aggregate scoring."""

    check_id: str
    variant_id: str
    run_id: str
    title: str
    metric_type: str
    status: EmpiricalCheckStatus
    reason_code: str
    rationale: str
    predicted_value: Any = None
    observed_value: Any = None
    unit: str | None = None
    observed_provenance_class: EmpiricalProvenanceClass | None = None
    depends_on_assumptions: bool = False
    comparability_scope: str = "default"
    classification: ClassificationMetrics | None = None
    quantitative_error: QuantitativeErrorMetrics | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    hard_regression_gate: bool = False
    hard_regression_passed: bool | None = None


def are_semantic_kinds_compatible(predicted_kind: MetricSemanticKind, observed_kind: MetricSemanticKind) -> bool:
    """Return False when two metric kinds represent distinct physical/domain quantities."""
    pair = frozenset({predicted_kind, observed_kind})
    return pair not in _INCOMPATIBLE_SEMANTIC_PAIRS


def compute_classification_metrics(
    *,
    predicted_affected: set[str],
    observed_components: Sequence[ObservedComponentOutcome],
    all_model_component_ids: set[str],
    exclude_component_ids: set[str] | None = None,
) -> ClassificationMetrics:
    """Compute Precision, Recall, F1, and Jaccard strictly over observed components.

    Components lacking an observation or having UNKNOWN provenance are placed in
    `unobserved_component_ids` and NEVER counted as True Negatives.
    """
    excluded = exclude_component_ids or set()
    eval_universe = all_model_component_ids - excluded
    obs_by_id = {c.component_id: c for c in observed_components if c.component_id in eval_universe}

    tp = fp = fn = tn = 0
    evaluated_ids: list[str] = []
    unobserved_ids: list[str] = []
    neg_checked: list[str] = []
    neg_violated: list[str] = []

    for cid in sorted(eval_universe):
        obs = obs_by_id.get(cid)
        if (
            obs is None
            or obs.provenance.provenance_class == EmpiricalProvenanceClass.UNKNOWN
            or obs.observed_affected is None
        ):
            unobserved_ids.append(cid)
            continue
        evaluated_ids.append(cid)
        pred_pos = cid in predicted_affected
        obs_pos = bool(obs.observed_affected)
        if obs.is_negative_control:
            neg_checked.append(cid)
            if pred_pos:
                neg_violated.append(cid)
        if pred_pos and obs_pos:
            tp += 1
        elif pred_pos and not obs_pos:
            fp += 1
        elif not pred_pos and obs_pos:
            fn += 1
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2.0 * precision * recall / (precision + recall), 4)
    elif (tp + fp + fn) > 0:
        f1 = 0.0
    else:
        f1 = None
    jaccard = round(tp / (tp + fp + fn), 4) if (tp + fp + fn) > 0 else None

    total = len(eval_universe)
    coverage = round((len(evaluated_ids) / total) * 100.0, 2) if total > 0 else 0.0

    return ClassificationMetrics(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        jaccard_similarity=jaccard,
        evaluated_observed_count=len(evaluated_ids),
        unobserved_component_ids=tuple(unobserved_ids),
        total_model_components=total,
        observation_coverage_pct=coverage,
        partial_ground_truth=len(unobserved_ids) > 0,
        negative_controls_checked=tuple(neg_checked),
        negative_controls_violated=tuple(neg_violated),
    )


def compute_series_errors(observed: Sequence[float], predicted: Sequence[float]) -> tuple[float, float]:
    """Compute exact MAE and RMSE across aligned finite numerical pairs."""
    if len(observed) != len(predicted) or not observed:
        raise ValueError("Series error computation requires non-empty equal-length sequences.")
    diffs = [abs(float(p) - float(o)) for o, p in zip(observed, predicted, strict=True)]
    mae = sum(diffs) / len(diffs)
    rmse = math.sqrt(sum(d * d for d in diffs) / len(diffs))
    return round(mae, 6), round(rmse, 6)


def compute_quantitative_error(
    *,
    observed_value: float,
    predicted_value: float,
    observed_unit: str | None = None,
    predicted_unit: str | None = None,
    absolute_tolerance: float | None = None,
    relative_tolerance_pct: float | None = None,
) -> QuantitativeErrorMetrics:
    """Compare scalar observed vs predicted values with unit conversion via semantics.units."""
    obs_num = float(observed_value)
    pred_num = float(predicted_value)
    unit = observed_unit or predicted_unit

    if observed_unit and predicted_unit and observed_unit != predicted_unit:
        if not are_units_compatible(predicted_unit, observed_unit):
            raise IncompatibleUnitError(
                f"Cannot compare predicted unit '{predicted_unit}' against observed unit '{observed_unit}'."
            )
        pred_dec = convert_value(Decimal(str(pred_num)), predicted_unit, observed_unit)
        pred_num = float(pred_dec)
        unit = observed_unit

    abs_err = round(abs(pred_num - obs_num), 6)
    rel_err_pct: float | None = None
    if abs(obs_num) > 1e-12:
        rel_err_pct = round((abs_err / abs(obs_num)) * 100.0, 4)

    within = True
    if absolute_tolerance is not None and relative_tolerance_pct is not None:
        rel_ok = rel_err_pct is not None and rel_err_pct <= relative_tolerance_pct
        within = (abs_err <= absolute_tolerance) or rel_ok
    elif absolute_tolerance is not None:
        within = abs_err <= absolute_tolerance
    elif relative_tolerance_pct is not None:
        within = rel_err_pct is not None and rel_err_pct <= relative_tolerance_pct
    else:
        within = abs_err <= 1e-9

    mae, rmse = compute_series_errors([obs_num], [pred_num])
    return QuantitativeErrorMetrics(
        observed_value=round(obs_num, 6),
        predicted_value=round(pred_num, 6),
        comparison_unit=unit,
        absolute_error=abs_err,
        relative_error_pct=rel_err_pct,
        mae=mae,
        rmse=rmse,
        within_tolerance=within,
    )


def check_anti_tautology(
    check: ValidationCheckSpec,
    scenario: CaseScenarioDocument,
) -> tuple[bool, str | None]:
    """Detect if a validation check attempts to validate a scenario input, calibration param, or imposed end state."""
    input_keys = {
        p.parameter_key
        for p in scenario.scenario_inputs
        if p.variant_id == check.variant_id
    }
    calib_keys = {c.parameter_key for c in scenario.calibration_parameters}
    imposed_keys = {
        imp.target_key
        for imp in scenario.imposed_end_states
        if imp.variant_id == check.variant_id
    }
    forbidden_keys = input_keys | calib_keys | imposed_keys

    candidate_keys = set(check.input_tautology_keys)
    candidate_keys.add(check.predicted_source)
    if check.observed_metric_id:
        candidate_keys.add(check.observed_metric_id)

    overlap = sorted(candidate_keys & forbidden_keys)
    if overlap:
        return (
            True,
            f"Anti-tautology guard excluded check '{check.check_id}': keys {overlap} are declared as "
            "scenario inputs, calibration parameters, or imposed end states.",
        )

    # Also block validating ONLY direct failure seed components as if they were independently predicted
    if check.target_component_ids and set(check.target_component_ids).issubset(imposed_keys):
        return (
            True,
            f"Anti-tautology guard excluded check '{check.check_id}': all target components "
            f"{list(check.target_component_ids)} are imposed initial triggers/end states.",
        )

    return False, None


def _apply_hard_regression_flag(result: CheckEvaluationResult, check: ValidationCheckSpec) -> CheckEvaluationResult:
    if not check.hard_regression_gate:
        return result
    passed = result.status in check.hard_regression_expected_statuses
    return result.model_copy(
        update={
            "hard_regression_gate": True,
            "hard_regression_passed": passed,
        }
    )


def evaluate_validation_check(
    *,
    check: ValidationCheckSpec,
    scenario: CaseScenarioDocument,
    variant_observed: VariantObservedResults,
    extracted_run: dict[str, Any],
    all_model_component_ids: set[str],
    available_engine_capabilities: frozenset[str],
    depends_on_assumptions: bool = False,
    other_variant_observed: VariantObservedResults | None = None,
    other_extracted_run: dict[str, Any] | None = None,
) -> CheckEvaluationResult:
    """Evaluate a single ValidationCheckSpec into one of 6 formal EmpiricalCheckStatus values."""
    # 1. Engine support / capability gate -> UNSUPPORTED
    missing_caps = sorted(set(check.required_capabilities) - available_engine_capabilities)
    if not check.engine_supported or check.metric_type == "unsupported_capability" or missing_caps:
        reason = check.unsupported_reason or (
            f"Missing required engine capabilities: {missing_caps}."
            if missing_caps
            else "Aspect is not supported by current engine version."
        )
        res = CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.UNSUPPORTED,
            reason_code="ENGINE_UNSUPPORTED",
            rationale=reason,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
            details={"missing_capabilities": missing_caps},
        )
        return _apply_hard_regression_flag(res, check)

    # 2. Anti-tautology gate -> NOT_EVALUATED
    is_tautology, taut_reason = check_anti_tautology(check, scenario)
    if is_tautology:
        res = CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.NOT_EVALUATED,
            reason_code="TAUTOLOGY_EXCLUDED",
            rationale=taut_reason or "Excluded by anti-tautology guard.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )
        return _apply_hard_regression_flag(res, check)

    obs_metrics = {m.metric_id: m for m in variant_observed.observed_metrics}
    obs_metric: ObservedMetricRecord | None = (
        obs_metrics.get(check.observed_metric_id) if check.observed_metric_id else None
    )

    # 3. Semantic comparability guard (e.g., component_count_pct vs request_failure_pct)
    if obs_metric is not None and not are_semantic_kinds_compatible(
        check.predicted_semantic_kind, obs_metric.metric_kind
    ):
        res = CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.NOT_EVALUATED,
            reason_code="INCOMPATIBLE_SEMANTIC_METRICS",
            rationale=(
                f"Prohibited comparison between predicted semantic kind '{check.predicted_semantic_kind}' "
                f"and observed metric kind '{obs_metric.metric_kind}'."
            ),
            observed_provenance_class=obs_metric.provenance.provenance_class,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )
        return _apply_hard_regression_flag(res, check)

    # 4. Dispatch by metric_type
    if check.metric_type in ("component_classification", "propagation_scope"):
        return _apply_hard_regression_flag(
            _eval_classification_or_scope(
                check=check,
                scenario=scenario,
                variant_observed=variant_observed,
                extracted_run=extracted_run,
                all_model_component_ids=all_model_component_ids,
                depends_on_assumptions=depends_on_assumptions,
            ),
            check,
        )

    if check.metric_type == "final_state_agreement":
        return _apply_hard_regression_flag(
            _eval_final_state_agreement(
                check=check,
                variant_observed=variant_observed,
                extracted_run=extracted_run,
                depends_on_assumptions=depends_on_assumptions,
            ),
            check,
        )

    if check.metric_type == "event_order_agreement":
        return _apply_hard_regression_flag(
            _eval_event_order_agreement(
                check=check,
                variant_observed=variant_observed,
                extracted_run=extracted_run,
                depends_on_assumptions=depends_on_assumptions,
            ),
            check,
        )

    if check.metric_type == "before_after_comparison":
        return _apply_hard_regression_flag(
            _eval_before_after(
                check=check,
                variant_observed=variant_observed,
                extracted_run=extracted_run,
                other_variant_observed=other_variant_observed,
                other_extracted_run=other_extracted_run,
                depends_on_assumptions=depends_on_assumptions,
            ),
            check,
        )

    # Scalar / boolean / quantitative metric checks (weighted_blast_radius, rto_rpo,
    # service_availability, failover_effectiveness, quantitative_error, cycle_detection)
    return _apply_hard_regression_flag(
        _eval_scalar_or_boolean_metric(
            check=check,
            obs_metric=obs_metric,
            extracted_run=extracted_run,
            depends_on_assumptions=depends_on_assumptions,
        ),
        check,
    )


def _eval_classification_or_scope(
    *,
    check: ValidationCheckSpec,
    scenario: CaseScenarioDocument,
    variant_observed: VariantObservedResults,
    extracted_run: dict[str, Any],
    all_model_component_ids: set[str],
    depends_on_assumptions: bool,
) -> CheckEvaluationResult:
    imposed_ids = {
        imp.target_key for imp in scenario.imposed_end_states if imp.variant_id == check.variant_id
    }
    predicted_affected = set(extracted_run.get("affected_component_ids", ()))
    if check.target_component_ids:
        universe = set(check.target_component_ids)
        obs_subset = [
            c for c in variant_observed.component_observations if c.component_id in universe
        ]
    else:
        universe = set(all_model_component_ids)
        obs_subset = list(variant_observed.component_observations)

    cls = compute_classification_metrics(
        predicted_affected=predicted_affected,
        observed_components=obs_subset,
        all_model_component_ids=universe,
        exclude_component_ids=imposed_ids if not check.target_component_ids else set(),
    )

    if cls.evaluated_observed_count == 0:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="NO_OBSERVED_COMPONENTS",
            rationale="Zero comparable observed components available (unobserved nodes are excluded from TN).",
            classification=cls,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    if cls.negative_controls_violated:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.MISMATCH,
            reason_code="NEGATIVE_CONTROL_VIOLATED",
            rationale=(
                f"Negative control component(s) documented as unaffected were predicted affected: "
                f"{list(cls.negative_controls_violated)}."
            ),
            predicted_value=sorted(predicted_affected & universe),
            observed_value=sorted(
                c.component_id for c in obs_subset if c.observed_affected is True
            ),
            classification=cls,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    # Pure negative-control check (all observed components are unaffected: tp=fp=fn=0, tn>0)
    if cls.tp == 0 and cls.fp == 0 and cls.fn == 0 and cls.tn > 0:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.MATCH,
            reason_code="NEGATIVE_CONTROLS_PRESERVED",
            rationale=f"All {cls.tn} observed negative-control component(s) remained unaffected.",
            predicted_value=sorted(predicted_affected & universe),
            observed_value=[],
            classification=cls,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    match_thr = check.match_threshold if check.match_threshold is not None else 0.85
    partial_thr = check.partial_threshold if check.partial_threshold is not None else 0.50
    score = cls.f1_score if cls.f1_score is not None else 0.0

    if score >= match_thr:
        status = EmpiricalCheckStatus.MATCH
        code = "CLASSIFICATION_WITHIN_THRESHOLD"
    elif score >= partial_thr:
        status = EmpiricalCheckStatus.PARTIAL_MATCH
        code = "CLASSIFICATION_PARTIAL_AGREEMENT"
    else:
        status = EmpiricalCheckStatus.MISMATCH
        code = "CLASSIFICATION_BELOW_THRESHOLD"

    return CheckEvaluationResult(
        check_id=check.check_id,
        variant_id=check.variant_id,
        run_id=check.run_id,
        title=check.title,
        metric_type=check.metric_type,
        status=status,
        reason_code=code,
        rationale=(
            f"F1={cls.f1_score}, Jaccard={cls.jaccard_similarity}, Precision={cls.precision}, Recall={cls.recall} "
            f"on {cls.evaluated_observed_count}/{cls.total_model_components} observed components "
            f"(partial_ground_truth={cls.partial_ground_truth})."
        ),
        predicted_value=sorted(predicted_affected & universe),
        observed_value=sorted(c.component_id for c in obs_subset if c.observed_affected is True),
        classification=cls,
        comparability_scope=check.comparability_scope,
        depends_on_assumptions=depends_on_assumptions,
    )


def _eval_final_state_agreement(
    *,
    check: ValidationCheckSpec,
    variant_observed: VariantObservedResults,
    extracted_run: dict[str, Any],
    depends_on_assumptions: bool,
) -> CheckEvaluationResult:
    pred_states: dict[str, dict[str, Any]] = extracted_run.get("component_dimensions", {})
    pred_caps: dict[str, dict[str, str]] = extracted_run.get("component_capabilities", {})

    obs_list = [
        c
        for c in variant_observed.component_observations
        if (not check.target_component_ids or c.component_id in check.target_component_ids)
        and c.provenance.provenance_class != EmpiricalProvenanceClass.UNKNOWN
        and (c.observed_dimensions or c.observed_capabilities or c.observed_availability is not None)
    ]
    if not obs_list:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="NO_OBSERVED_STATE_DIMENSIONS",
            rationale="No non-UNKNOWN observed component states or capabilities to compare.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    total_assertions = 0
    matched_assertions = 0
    per_comp_details: dict[str, Any] = {}

    for cobs in obs_list:
        cid = cobs.component_id
        p_dims = pred_states.get(cid, {})
        p_caps = pred_caps.get(cid, {})
        comp_log: dict[str, Any] = {"dimensions": {}, "capabilities": {}}

        expected_dims = dict(cobs.observed_dimensions)
        if cobs.observed_availability is not None and "availability" not in expected_dims:
            expected_dims["availability"] = cobs.observed_availability

        for dim_name, obs_val in sorted(expected_dims.items()):
            total_assertions += 1
            pred_val = p_dims.get(dim_name)
            ok = pred_val == obs_val
            if ok:
                matched_assertions += 1
            comp_log["dimensions"][dim_name] = {
                "observed": obs_val,
                "predicted": pred_val,
                "matched": ok,
            }

        for cap_name, obs_cap in sorted(cobs.observed_capabilities.items()):
            total_assertions += 1
            pred_cap = p_caps.get(cap_name)
            ok = pred_cap == obs_cap
            if ok:
                matched_assertions += 1
            comp_log["capabilities"][cap_name] = {
                "observed": obs_cap,
                "predicted": pred_cap,
                "matched": ok,
            }

        per_comp_details[cid] = comp_log

    ratio = round(matched_assertions / total_assertions, 4) if total_assertions > 0 else 0.0
    match_thr = check.match_threshold if check.match_threshold is not None else 1.0
    partial_thr = check.partial_threshold if check.partial_threshold is not None else 0.5

    if ratio >= match_thr:
        status = EmpiricalCheckStatus.MATCH
        code = "FINAL_STATE_MATCH"
    elif ratio >= partial_thr:
        status = EmpiricalCheckStatus.PARTIAL_MATCH
        code = "FINAL_STATE_PARTIAL_MATCH"
    else:
        status = EmpiricalCheckStatus.MISMATCH
        code = "FINAL_STATE_MISMATCH"

    return CheckEvaluationResult(
        check_id=check.check_id,
        variant_id=check.variant_id,
        run_id=check.run_id,
        title=check.title,
        metric_type=check.metric_type,
        status=status,
        reason_code=code,
        rationale=(
            f"Matched {matched_assertions}/{total_assertions} observed state/capability assertions "
            f"(agreement={ratio})."
        ),
        predicted_value=ratio,
        observed_value=1.0,
        unit="ratio",
        comparability_scope=check.comparability_scope,
        depends_on_assumptions=depends_on_assumptions,
        details={"agreement_ratio": ratio, "components": per_comp_details},
    )


def _eval_event_order_agreement(
    *,
    check: ValidationCheckSpec,
    variant_observed: VariantObservedResults,
    extracted_run: dict[str, Any],
    depends_on_assumptions: bool,
) -> CheckEvaluationResult:
    obs_steps: list[ObservedEventStep] = sorted(
        [
            ev
            for ev in variant_observed.observed_event_sequence
            if ev.provenance.provenance_class != EmpiricalProvenanceClass.UNKNOWN
            and ev.component_id is not None
        ],
        key=lambda x: x.order_index,
    )
    if len(obs_steps) < 2:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="INSUFFICIENT_OBSERVED_EVENTS",
            rationale="At least 2 observed ordered events with component references are required for order concordance.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    sim_order_map: dict[str, float] = extracted_run.get("component_event_order", {})
    present_steps: list[tuple[ObservedEventStep, float]] = []
    missing_step_ids: list[str] = []
    for st in obs_steps:
        key_specific = f"{st.component_id}:{st.expected_dimension}:{st.expected_state}" if (st.expected_dimension and st.expected_state) else None
        if key_specific and key_specific in sim_order_map:
            present_steps.append((st, float(sim_order_map[key_specific])))
        elif st.component_id in sim_order_map:
            present_steps.append((st, float(sim_order_map[st.component_id])))
        else:
            missing_step_ids.append(st.step_id)

    total_pairs = 0
    concordant_pairs = 0
    for i in range(len(obs_steps)):
        for j in range(i + 1, len(obs_steps)):
            if obs_steps[i].order_index == obs_steps[j].order_index:
                continue
            total_pairs += 1

    # Map found positions by step_id
    pos_by_step = {st.step_id: pos for st, pos in present_steps}
    comparable_pairs = 0
    for i in range(len(obs_steps)):
        for j in range(i + 1, len(obs_steps)):
            si, sj = obs_steps[i], obs_steps[j]
            if si.order_index == sj.order_index:
                continue
            if si.step_id in pos_by_step and sj.step_id in pos_by_step:
                comparable_pairs += 1
                if pos_by_step[si.step_id] <= pos_by_step[sj.step_id]:
                    concordant_pairs += 1

    if total_pairs == 0 or comparable_pairs == 0:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.MISMATCH if missing_step_ids else EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="SIMULATED_EVENTS_MISSING" if missing_step_ids else "NO_COMPARABLE_EVENT_PAIRS",
            rationale=f"Simulated trace missing observed steps: {missing_step_ids}.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
            details={"missing_steps": missing_step_ids},
        )

    # Penalize missing observed steps in denominator (total_pairs, never pretending missing steps are concordant!)
    concordance = round(concordant_pairs / total_pairs, 4)
    match_thr = check.match_threshold if check.match_threshold is not None else 0.9
    partial_thr = check.partial_threshold if check.partial_threshold is not None else 0.5

    if concordance >= match_thr and not missing_step_ids:
        status = EmpiricalCheckStatus.MATCH
        code = "EVENT_ORDER_MATCH"
    elif concordance >= partial_thr:
        status = EmpiricalCheckStatus.PARTIAL_MATCH
        code = "EVENT_ORDER_PARTIAL"
    else:
        status = EmpiricalCheckStatus.MISMATCH
        code = "EVENT_ORDER_MISMATCH"

    return CheckEvaluationResult(
        check_id=check.check_id,
        variant_id=check.variant_id,
        run_id=check.run_id,
        title=check.title,
        metric_type=check.metric_type,
        status=status,
        reason_code=code,
        rationale=(
            f"Event order concordance={concordance} ({concordant_pairs}/{total_pairs} ordered pairs; "
            f"missing_steps={len(missing_step_ids)})."
        ),
        predicted_value=concordance,
        observed_value=1.0,
        unit="ratio",
        comparability_scope=check.comparability_scope,
        depends_on_assumptions=depends_on_assumptions,
        details={
            "concordant_pairs": concordant_pairs,
            "comparable_pairs": comparable_pairs,
            "total_pairs": total_pairs,
            "missing_steps": missing_step_ids,
            "simulated_positions": pos_by_step,
        },
    )


def _eval_before_after(
    *,
    check: ValidationCheckSpec,
    variant_observed: VariantObservedResults,
    extracted_run: dict[str, Any],
    other_variant_observed: VariantObservedResults | None,
    other_extracted_run: dict[str, Any] | None,
    depends_on_assumptions: bool,
) -> CheckEvaluationResult:
    if other_variant_observed is None or other_extracted_run is None:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.NOT_EVALUATED,
            reason_code="MISSING_COMPARISON_VARIANT",
            rationale="Comparison variant data not available for before/after evaluation.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    # Hard comparability scope guard (e.g., prohibits comparing 2023 cold-DR recovery time vs 2024 migrated failover time)
    if check.predicted_semantic_kind == "recovery_time_actual":
        if variant_observed.comparability_scope != other_variant_observed.comparability_scope:
            return CheckEvaluationResult(
                check_id=check.check_id,
                variant_id=check.variant_id,
                run_id=check.run_id,
                title=check.title,
                metric_type=check.metric_type,
                status=EmpiricalCheckStatus.NOT_EVALUATED,
                reason_code="INCOMPARABLE_FUNCTIONAL_SCOPE",
                rationale=(
                    f"Direct recovery-time comparison is prohibited across distinct functional scopes: "
                    f"'{variant_observed.comparability_scope}' vs '{other_variant_observed.comparability_scope}'."
                ),
                comparability_scope=check.comparability_scope,
                depends_on_assumptions=depends_on_assumptions,
            )

    val_before = extracted_run.get(check.predicted_source)
    val_after = other_extracted_run.get(check.predicted_source)
    if val_before is None or val_after is None:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="MISSING_BEFORE_AFTER_METRIC",
            rationale=f"Metric '{check.predicted_source}' missing on before ({val_before}) or after ({val_after}) run.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    delta = round(float(val_after) - float(val_before), 4)
    # Modernization resilience improvement: after-modernization impact strictly lower than before-modernization impact
    improved = float(val_after) < float(val_before)
    status = EmpiricalCheckStatus.MATCH if improved else EmpiricalCheckStatus.MISMATCH
    return CheckEvaluationResult(
        check_id=check.check_id,
        variant_id=check.variant_id,
        run_id=check.run_id,
        title=check.title,
        metric_type=check.metric_type,
        status=status,
        reason_code="RESILIENCE_IMPROVEMENT_CONFIRMED" if improved else "NO_RESILIENCE_IMPROVEMENT",
        rationale=(
            f"Comparing '{check.predicted_source}': before={val_before} vs after={val_after} (delta={delta})."
        ),
        predicted_value={"before": val_before, "after": val_after, "delta": delta},
        observed_value={"direction": "reduction_after_modernization"},
        unit=check.expected_unit,
        comparability_scope=check.comparability_scope,
        depends_on_assumptions=depends_on_assumptions,
        details={"before": val_before, "after": val_after, "delta": delta},
    )


def _eval_scalar_or_boolean_metric(
    *,
    check: ValidationCheckSpec,
    obs_metric: ObservedMetricRecord | None,
    extracted_run: dict[str, Any],
    depends_on_assumptions: bool,
) -> CheckEvaluationResult:
    if obs_metric is None:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="MISSING_OBSERVED_METRIC",
            rationale=f"No observed metric '{check.observed_metric_id}' recorded.",
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    if obs_metric.provenance.provenance_class == EmpiricalProvenanceClass.UNKNOWN or obs_metric.value is None:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="OBSERVED_VALUE_UNKNOWN",
            rationale=f"Observed metric '{obs_metric.metric_id}' has provenance=UNKNOWN or null value.",
            observed_provenance_class=obs_metric.provenance.provenance_class,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    predicted_val = extracted_run.get(check.predicted_source)
    predicted_unit = extracted_run.get(f"{check.predicted_source}__unit", check.expected_unit)
    predicted_presence = extracted_run.get(f"{check.predicted_source}__presence")

    if predicted_val is None or predicted_presence in ("unknown", "not_applicable", "not_calculated"):
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.INSUFFICIENT_DATA,
            reason_code="PREDICTED_VALUE_UNAVAILABLE",
            rationale=(
                f"Engine output '{check.predicted_source}' is unavailable (value={predicted_val!r}, "
                f"presence={predicted_presence!r})."
            ),
            observed_value=obs_metric.value,
            unit=obs_metric.unit,
            observed_provenance_class=obs_metric.provenance.provenance_class,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    # Boolean / categorical comparison (e.g., failover_effective, cycle_detected, rpo_data_loss_detected)
    if isinstance(obs_metric.value, bool) or isinstance(obs_metric.value, str):
        matched = predicted_val == obs_metric.value
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.MATCH if matched else EmpiricalCheckStatus.MISMATCH,
            reason_code="EXACT_MATCH" if matched else "VALUE_MISMATCH",
            rationale=f"Predicted={predicted_val!r} vs observed={obs_metric.value!r}.",
            predicted_value=predicted_val,
            observed_value=obs_metric.value,
            unit=obs_metric.unit,
            observed_provenance_class=obs_metric.provenance.provenance_class,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    # Numeric comparison with unit conversion & tolerance
    try:
        qerr = compute_quantitative_error(
            observed_value=float(obs_metric.value),
            predicted_value=float(predicted_val),
            observed_unit=obs_metric.unit,
            predicted_unit=predicted_unit,
            absolute_tolerance=check.absolute_tolerance,
            relative_tolerance_pct=check.relative_tolerance_pct,
        )
    except (IncompatibleUnitError, UnknownUnitError) as exc:
        return CheckEvaluationResult(
            check_id=check.check_id,
            variant_id=check.variant_id,
            run_id=check.run_id,
            title=check.title,
            metric_type=check.metric_type,
            status=EmpiricalCheckStatus.NOT_EVALUATED,
            reason_code="UNIT_INCOMPATIBLE",
            rationale=str(exc),
            observed_provenance_class=obs_metric.provenance.provenance_class,
            comparability_scope=check.comparability_scope,
            depends_on_assumptions=depends_on_assumptions,
        )

    if qerr.within_tolerance:
        status = EmpiricalCheckStatus.MATCH
        code = "WITHIN_TOLERANCE"
    elif (
        check.absolute_tolerance is not None
        and qerr.absolute_error <= check.absolute_tolerance * 2.0
    ) or (
        check.relative_tolerance_pct is not None
        and qerr.relative_error_pct is not None
        and qerr.relative_error_pct <= check.relative_tolerance_pct * 2.0
    ):
        status = EmpiricalCheckStatus.PARTIAL_MATCH
        code = "WITHIN_PARTIAL_TOLERANCE"
    else:
        status = EmpiricalCheckStatus.MISMATCH
        code = "OUTSIDE_TOLERANCE"

    return CheckEvaluationResult(
        check_id=check.check_id,
        variant_id=check.variant_id,
        run_id=check.run_id,
        title=check.title,
        metric_type=check.metric_type,
        status=status,
        reason_code=code,
        rationale=(
            f"Predicted={qerr.predicted_value} vs observed={qerr.observed_value} ({qerr.comparison_unit or '1'}); "
            f"abs_err={qerr.absolute_error}, rel_err_pct={qerr.relative_error_pct}."
        ),
        predicted_value=qerr.predicted_value,
        observed_value=qerr.observed_value,
        unit=qerr.comparison_unit,
        observed_provenance_class=obs_metric.provenance.provenance_class,
        comparability_scope=check.comparability_scope,
        depends_on_assumptions=depends_on_assumptions,
        quantitative_error=qerr,
    )
