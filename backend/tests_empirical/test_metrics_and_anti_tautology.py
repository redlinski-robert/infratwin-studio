"""Hard CI gate tests: empirical validation metrics, missing observations, semantic guards, and anti-tautology (ADR-015)."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.domain.empirical.metrics import (
    are_semantic_kinds_compatible,
    check_anti_tautology,
    compute_classification_metrics,
    compute_quantitative_error,
    compute_series_errors,
    evaluate_validation_check,
)
from app.domain.empirical.provenance import (
    EmpiricalProvenance,
    EmpiricalProvenanceClass,
    ObservationTimeWindow,
)
from app.domain.empirical.schemas import (
    CalibrationParameterRecord,
    CaseScenarioDocument,
    EmpiricalCheckStatus,
    EngineRunSpec,
    FailureSimRunParams,
    ImposedEndStateRef,
    ObservedComponentOutcome,
    ObservedEventStep,
    ObservedMetricRecord,
    ScenarioParameterRecord,
    ValidationCheckSpec,
    VariantObservedResults,
)
from app.domain.semantics.domain_model import UncertaintyLevel
from app.domain.semantics.units import IncompatibleUnitError


def _obs_prov(unit: str | None = None) -> EmpiricalProvenance:
    return EmpiricalProvenance(
        provenance_class=EmpiricalProvenanceClass.OBSERVED,
        source_ids=("src-1",),
        source_locator="Section 2",
        unit=unit,
        confidence_level=UncertaintyLevel.HIGH,
        confidence_rationale="Official postmortem table.",
    )


def _unk_prov() -> EmpiricalProvenance:
    return EmpiricalProvenance(
        provenance_class=EmpiricalProvenanceClass.UNKNOWN,
        confidence_level=UncertaintyLevel.UNKNOWN,
        confidence_rationale="Not disclosed in postmortem.",
    )


def _minimal_scenario() -> CaseScenarioDocument:
    return CaseScenarioDocument(
        case_id="synthetic-metrics-case",
        scenario_inputs=(
            ScenarioParameterRecord(
                parameter_key="duration_hours",
                variant_id="default",
                value=24.0,
                unit="h",
                role="scenario_input_duration",
                provenance=_obs_prov("h"),
            ),
        ),
        calibration_parameters=(
            CalibrationParameterRecord(
                parameter_key="edge_propagation_prob",
                value=0.8,
                independent_domain_rationale="Standard engineering default.",
                provenance=EmpiricalProvenance(
                    provenance_class=EmpiricalProvenanceClass.ASSUMED,
                    justification="Calibration parameter.",
                    confidence_level=UncertaintyLevel.MEDIUM,
                    confidence_rationale="Synthetic calibration value.",
                ),
            ),
        ),
        imposed_end_states=(
            ImposedEndStateRef(
                variant_id="default",
                target_key="seed-node",
                reason="Initial directly triggered fault seed.",
            ),
        ),
        engine_runs=(
            EngineRunSpec(
                run_id="run-1",
                variant_id="default",
                engine_track="failure_sim",
                description="Baseline run",
                failure_sim_params=FailureSimRunParams(failed_components=("seed-node",)),
            ),
        ),
    )


def _minimal_variant_observed(
    *,
    variant_id: str = "default",
    scope: str = "scope-a",
    components: tuple[ObservedComponentOutcome, ...] = (),
    metrics: tuple[ObservedMetricRecord, ...] = (),
    events: tuple[ObservedEventStep, ...] = (),
) -> VariantObservedResults:
    return VariantObservedResults(
        variant_id=variant_id,
        comparability_scope=scope,
        observation_window=ObservationTimeWindow(
            start_utc=datetime(2024, 1, 1, 0, 0, tzinfo=timezone.utc),
            end_utc=datetime(2024, 1, 1, 2, 0, tzinfo=timezone.utc),
        ),
        component_observations=components,
        observed_metrics=metrics,
        observed_event_sequence=events,
    )


def test_classification_never_puts_unobserved_or_unknown_into_true_negatives():
    """Section 8 invariant: unobserved and UNKNOWN components MUST NEVER inflate TN."""
    all_nodes = {"a", "b", "c", "d", "unobserved-1", "unknown-1"}
    obs = (
        ObservedComponentOutcome(component_id="a", observed_affected=True, provenance=_obs_prov()),
        ObservedComponentOutcome(component_id="b", observed_affected=True, provenance=_obs_prov()),
        ObservedComponentOutcome(component_id="c", observed_affected=False, provenance=_obs_prov()),
        ObservedComponentOutcome(
            component_id="d",
            observed_affected=False,
            is_negative_control=True,
            provenance=_obs_prov(),
        ),
        ObservedComponentOutcome(component_id="unknown-1", observed_affected=None, provenance=_unk_prov()),
        # Note: 'unobserved-1' is intentionally absent from observed_components
    )
    # Predicted affects a (TP), c (FP), and misses b (FN); d is TN; unobserved-1 & unknown-1 excluded
    m = compute_classification_metrics(
        predicted_affected={"a", "c"},
        observed_components=obs,
        all_model_component_ids=all_nodes,
    )
    assert (m.tp, m.fp, m.fn, m.tn) == (1, 1, 1, 1)
    assert m.evaluated_observed_count == 4
    assert m.unobserved_component_ids == ("unknown-1", "unobserved-1")
    assert m.partial_ground_truth is True
    assert m.observation_coverage_pct == round(4 / 6 * 100.0, 2)
    assert m.precision == 0.5
    assert m.recall == 0.5
    assert m.f1_score == 0.5
    assert m.jaccard_similarity == round(1 / 3, 4)
    assert m.negative_controls_checked == ("d",)
    assert m.negative_controls_violated == ()


def test_negative_control_violation_forces_mismatch_status():
    """Predicting impact on an explicitly documented unaffected negative control MUST yield MISMATCH."""
    scenario = _minimal_scenario()
    obs = _minimal_variant_observed(
        components=(
            ObservedComponentOutcome(component_id="svc-down", observed_affected=True, provenance=_obs_prov()),
            ObservedComponentOutcome(
                component_id="edge-unaffected",
                observed_affected=False,
                is_negative_control=True,
                provenance=_obs_prov(),
            ),
        )
    )
    chk = ValidationCheckSpec(
        check_id="chk-neg-ctrl",
        variant_id="default",
        run_id="run-1",
        title="Negative control check",
        metric_type="component_classification",
        predicted_source="affected_component_ids",
        predicted_semantic_kind="component_set",
        rationale="Edge must remain isolated.",
    )
    res = evaluate_validation_check(
        check=chk,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"affected_component_ids": ["svc-down", "edge-unaffected"]},
        all_model_component_ids={"seed-node", "svc-down", "edge-unaffected"},
        available_engine_capabilities=frozenset({"failure_cascade_bfs"}),
    )
    assert res.status == EmpiricalCheckStatus.MISMATCH
    assert res.reason_code == "NEGATIVE_CONTROL_VIOLATED"
    assert res.classification is not None
    assert res.classification.negative_controls_violated == ("edge-unaffected",)


def test_quantitative_errors_mae_rmse_and_unit_conversions():
    """Verify MAE, RMSE, unit conversion (min <-> s, h <-> min), and incompatible unit rejection."""
    mae, rmse = compute_series_errors([10.0, 20.0, 30.0], [12.0, 18.0, 36.0])
    assert mae == round((2.0 + 2.0 + 6.0) / 3.0, 6)
    assert rmse == round(((4.0 + 4.0 + 36.0) / 3.0) ** 0.5, 6)

    # 120 seconds == 2 minutes -> exact zero error
    q_ok = compute_quantitative_error(
        observed_value=2.0,
        predicted_value=120.0,
        observed_unit="min",
        predicted_unit="s",
        absolute_tolerance=0.1,
    )
    assert q_ok.comparison_unit == "min"
    assert q_ok.absolute_error == 0.0
    assert q_ok.relative_error_pct == 0.0
    assert q_ok.within_tolerance is True

    # Incompatible units (% vs h) -> raises IncompatibleUnitError
    with pytest.raises(IncompatibleUnitError):
        compute_quantitative_error(
            observed_value=50.0,
            predicted_value=2.0,
            observed_unit="%",
            predicted_unit="h",
        )


def test_semantic_conflation_guard_blocks_prohibited_metric_comparisons():
    """Section 8: never compare component_count_pct vs request_failure_pct/traffic_impact_pct, or business RTO vs actual recovery."""
    assert not are_semantic_kinds_compatible("component_count_pct", "request_failure_pct")
    assert not are_semantic_kinds_compatible("component_count_pct", "traffic_impact_pct")
    assert not are_semantic_kinds_compatible("rto_business_target", "recovery_time_actual")
    assert are_semantic_kinds_compatible("traffic_impact_pct", "traffic_impact_pct")

    scenario = _minimal_scenario()
    obs = _minimal_variant_observed(
        metrics=(
            ObservedMetricRecord(
                metric_id="m-req-err",
                label="Failed HTTP requests %",
                metric_kind="request_failure_pct",
                value=50.0,
                unit="%",
                comparability_scope="edge-traffic",
                provenance=_obs_prov("%"),
            ),
        )
    )
    chk = ValidationCheckSpec(
        check_id="chk-conflation",
        variant_id="default",
        run_id="run-1",
        title="Illegal component-% vs request-% comparison",
        metric_type="quantitative_error",
        observed_metric_id="m-req-err",
        predicted_source="blast_radius_pct",
        predicted_semantic_kind="component_count_pct",
        expected_unit="%",
        rationale="Must be blocked by semantic guard.",
    )
    res = evaluate_validation_check(
        check=chk,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"blast_radius_pct": 50.0, "blast_radius_pct__unit": "%"},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=frozenset({"failure_cascade_bfs"}),
    )
    assert res.status == EmpiricalCheckStatus.NOT_EVALUATED
    assert res.reason_code == "INCOMPATIBLE_SEMANTIC_METRICS"


def test_anti_tautology_excludes_scenario_inputs_calibration_and_imposed_end_states():
    """Section 9: returning an input duration (e.g. 24h) or imposed seed is NEVER a valid prediction."""
    scenario = _minimal_scenario()
    obs = _minimal_variant_observed()

    for key in ("duration_hours", "edge_propagation_prob", "seed-node"):
        chk = ValidationCheckSpec(
            check_id=f"chk-taut-{key}",
            variant_id="default",
            run_id="run-1",
            title=f"Tautology test on {key}",
            metric_type="quantitative_error",
            predicted_source=key,
            predicted_semantic_kind="recovery_time_actual",
            rationale="Must be blocked by anti-tautology guard.",
        )
        is_taut, msg = check_anti_tautology(chk, scenario)
        assert is_taut is True and msg is not None

        res = evaluate_validation_check(
            check=chk,
            scenario=scenario,
            variant_observed=obs,
            extracted_run={key: 24.0},
            all_model_component_ids={"seed-node", "a"},
            available_engine_capabilities=frozenset({"failure_cascade_bfs"}),
        )
        assert res.status == EmpiricalCheckStatus.NOT_EVALUATED
        assert res.reason_code == "TAUTOLOGY_EXCLUDED"


def test_before_after_comparability_scope_guard_blocks_incomparable_recovery_times():
    """Section 3/8: never directly compare recovery times across differing functional scopes (e.g. Cloudflare 2023 vs 2024)."""
    scenario = _minimal_scenario()
    obs_before = _minimal_variant_observed(variant_id="before", scope="cold_dr_full_control_plane_2023")
    obs_after = _minimal_variant_observed(variant_id="after", scope="active_active_migrated_services_2024")
    chk = ValidationCheckSpec(
        check_id="chk-incomparable-rto",
        variant_id="before",
        run_id="run-1",
        title="Prohibited cross-scope recovery time comparison",
        metric_type="before_after_comparison",
        predicted_source="recovery_minutes",
        predicted_semantic_kind="recovery_time_actual",
        compare_with_variant_id="after",
        compare_with_run_id="run-2",
        rationale="Functional recovery scopes differ.",
    )
    res = evaluate_validation_check(
        check=chk,
        scenario=scenario,
        variant_observed=obs_before,
        extracted_run={"recovery_minutes": 2300.0},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=frozenset({"failure_cascade_bfs"}),
        other_variant_observed=obs_after,
        other_extracted_run={"recovery_minutes": 45.0},
    )
    assert res.status == EmpiricalCheckStatus.NOT_EVALUATED
    assert res.reason_code == "INCOMPARABLE_FUNCTIONAL_SCOPE"


def test_all_six_formal_empirical_check_statuses_reachable_with_exact_semantics():
    """Verify formal reachability of MATCH, PARTIAL_MATCH, MISMATCH, INSUFFICIENT_DATA, UNSUPPORTED, NOT_EVALUATED."""
    scenario = _minimal_scenario()
    obs = _minimal_variant_observed(
        metrics=(
            ObservedMetricRecord(
                metric_id="m-traffic",
                label="Traffic impact",
                metric_kind="traffic_impact_pct",
                value=50.0,
                unit="%",
                comparability_scope="global",
                provenance=_obs_prov("%"),
            ),
            ObservedMetricRecord(
                metric_id="m-unknown",
                label="Undisclosed value",
                metric_kind="service_availability_pct",
                value=None,
                unit="%",
                comparability_scope="global",
                provenance=_unk_prov(),
            ),
        )
    )
    caps = frozenset({"weighted_blast_radius"})

    # 1. MATCH (within +/-5% tolerance)
    chk_match = ValidationCheckSpec(
        check_id="c-match",
        variant_id="default",
        run_id="run-1",
        title="Match",
        metric_type="weighted_blast_radius",
        observed_metric_id="m-traffic",
        predicted_source="weighted_blast_radius_pct",
        predicted_semantic_kind="traffic_impact_pct",
        expected_unit="%",
        absolute_tolerance=5.0,
        required_capabilities=("weighted_blast_radius",),
        rationale="Within tolerance.",
    )
    r_match = evaluate_validation_check(
        check=chk_match,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"weighted_blast_radius_pct": 52.0, "weighted_blast_radius_pct__unit": "%"},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=caps,
    )
    assert r_match.status == EmpiricalCheckStatus.MATCH

    # 2. PARTIAL_MATCH (between 1x and 2x tolerance: error=8 <= 10)
    r_partial = evaluate_validation_check(
        check=chk_match,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"weighted_blast_radius_pct": 58.0, "weighted_blast_radius_pct__unit": "%"},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=caps,
    )
    assert r_partial.status == EmpiricalCheckStatus.PARTIAL_MATCH

    # 3. MISMATCH (outside 2x tolerance: error=25 > 10)
    r_mismatch = evaluate_validation_check(
        check=chk_match,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"weighted_blast_radius_pct": 25.0, "weighted_blast_radius_pct__unit": "%"},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=caps,
    )
    assert r_mismatch.status == EmpiricalCheckStatus.MISMATCH

    # 4. INSUFFICIENT_DATA (observed value UNKNOWN)
    chk_insuff = ValidationCheckSpec(
        check_id="c-insuff",
        variant_id="default",
        run_id="run-1",
        title="Insufficient",
        metric_type="service_availability",
        observed_metric_id="m-unknown",
        predicted_source="weighted_blast_radius_pct",
        predicted_semantic_kind="service_availability_pct",
        rationale="Observed value unknown.",
    )
    r_insuff = evaluate_validation_check(
        check=chk_insuff,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"weighted_blast_radius_pct": 50.0},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=caps,
    )
    assert r_insuff.status == EmpiricalCheckStatus.INSUFFICIENT_DATA

    # 5. UNSUPPORTED (missing capability)
    chk_unsup = ValidationCheckSpec(
        check_id="c-unsup",
        variant_id="default",
        run_id="run-1",
        title="Unsupported",
        metric_type="unsupported_capability",
        predicted_source="human_recovery_rto",
        predicted_semantic_kind="recovery_time_actual",
        required_capabilities=("human_incident_response_model",),
        engine_supported=False,
        unsupported_reason="Human restoration dynamics are not modeled.",
        rationale="Out of current engine scope.",
    )
    r_unsup = evaluate_validation_check(
        check=chk_unsup,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=caps,
    )
    assert r_unsup.status == EmpiricalCheckStatus.UNSUPPORTED

    # 6. NOT_EVALUATED (incompatible unit)
    r_not_eval = evaluate_validation_check(
        check=chk_match,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"weighted_blast_radius_pct": 10.0, "weighted_blast_radius_pct__unit": "h"},
        all_model_component_ids={"seed-node", "a"},
        available_engine_capabilities=caps,
    )
    assert r_not_eval.status == EmpiricalCheckStatus.NOT_EVALUATED
    assert r_not_eval.reason_code == "UNIT_INCOMPATIBLE"


def test_event_order_agreement_penalizes_missing_observed_steps():
    """Observed events absent from the simulated trace must reduce concordance, never be silently skipped."""
    scenario = _minimal_scenario()
    obs = _minimal_variant_observed(
        events=(
            ObservedEventStep(step_id="e1", order_index=1, label="Step 1", component_id="n1", provenance=_obs_prov()),
            ObservedEventStep(step_id="e2", order_index=2, label="Step 2", component_id="n2", provenance=_obs_prov()),
            ObservedEventStep(step_id="e3", order_index=3, label="Step 3", component_id="n3", provenance=_obs_prov()),
        )
    )
    chk = ValidationCheckSpec(
        check_id="chk-order",
        variant_id="default",
        run_id="run-1",
        title="Order agreement",
        metric_type="event_order_agreement",
        predicted_source="component_event_order",
        predicted_semantic_kind="event_sequence",
        rationale="Ordered causal sequence.",
    )
    # Full ordered match -> MATCH
    r_ok = evaluate_validation_check(
        check=chk,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"component_event_order": {"n1": 0.0, "n2": 1.0, "n3": 2.0}},
        all_model_component_ids={"n1", "n2", "n3"},
        available_engine_capabilities=frozenset({"discrete_events_timeline"}),
    )
    assert r_ok.status == EmpiricalCheckStatus.MATCH
    assert r_ok.predicted_value == 1.0

    # Missing n3 -> only 1/3 ordered pairs concordant -> MISMATCH (NOT 1.0!)
    r_missing = evaluate_validation_check(
        check=chk,
        scenario=scenario,
        variant_observed=obs,
        extracted_run={"component_event_order": {"n1": 0.0, "n2": 1.0}},
        all_model_component_ids={"n1", "n2", "n3"},
        available_engine_capabilities=frozenset({"discrete_events_timeline"}),
    )
    assert r_missing.status == EmpiricalCheckStatus.MISMATCH
    assert r_missing.predicted_value == round(1 / 3, 4)
