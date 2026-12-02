"""Tests for INFRA-127 (SIM-QA-01..03,34..36): 5-level validation strategy, pre-run semantic validator, coverage matrix, and Quality Gates."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.domain.semantics import (
    SIM_REQUIREMENTS_COVERAGE_MATRIX,
    CorrectnessLevel,
    DefinitionValidationStatus,
    ExperimentalLabEvidence,
    PreRunArithmeticExpr,
    PreRunComponentSpec,
    PreRunCondition,
    PreRunEffect,
    PreRunErrorCode,
    PreRunPortConnection,
    PreRunRelationshipSpec,
    PreRunRuleSpec,
    PreRunSimulationSpec,
    PreRunValidationError,
    QualityGateEvidence,
    ReferenceOracleEvidence,
    SimulationModelPublicationCandidate,
    SimulationResourceLimits,
    SimulationSupportStatus,
    assert_simulation_pre_run_valid,
    evaluate_publication_gate,
    validate_simulation_pre_run,
)
from app.domain.validation import InvalidModel, run_pre_run_semantic_validation

pytestmark = [pytest.mark.contract, pytest.mark.security]


def _valid_spec() -> PreRunSimulationSpec:
    return PreRunSimulationSpec(
        schema_version="1.0.0",
        required_engine_version="1.0.0",
        current_engine_version="1.0.0",
        actor_permissions={"security:simulate"},
        components=[
            PreRunComponentSpec(
                id="host-1",
                type_key="server_basic",
                category="Basic",
                resource_role="provider",
                properties={"cpu_cores": 8, "storage_gb": 500},
                property_units={"storage_gb": "GB"},
                output_ports={"compute_out": "compute_slot"},
            ),
            PreRunComponentSpec(
                id="db-1",
                type_key="postgresql",
                category="Database",
                resource_role="consumer",
                properties={"storage_gb": 200, "data_size_gb": 80, "latency_ms": 12},
                property_units={"storage_gb": "GB", "data_size_gb": "GB", "latency_ms": "ms"},
                available_parameters=("storage_gb", "data_size_gb", "latency_ms"),
                input_ports={"compute_in": "compute_slot"},
            ),
        ],
        relationships=[
            PreRunRelationshipSpec(id="rel-1", source="db-1", target="host-1", type_key="HOSTED_ON"),
        ],
        port_connections=[
            PreRunPortConnection(
                source_component_id="host-1",
                source_port="compute_out",
                target_component_id="db-1",
                target_port="compute_in",
            )
        ],
        rules=[
            PreRunRuleSpec(
                rule_id="TR-DB-DISK-RO",
                trigger_event="storage.exhausted",
                target_component_ids=["db-1"],
                required_parameters=["storage_gb", "data_size_gb"],
                conditions=[
                    PreRunCondition(field="latency_ms", op=">=", value=0, unit="ms"),
                    PreRunCondition(field="latency_ms", op="<=", value=5, unit="s"),
                ],
                expressions=[
                    PreRunArithmeticExpr(
                        target_field="free_gb",
                        op="sub",
                        lhs_value=200,
                        lhs_unit="GB",
                        rhs_value=80,
                        rhs_unit="GB",
                    ),
                    PreRunArithmeticExpr(
                        target_field="utilization",
                        op="div",
                        lhs_value=80,
                        rhs_value=200,
                    ),
                ],
                effects=[
                    PreRunEffect(
                        target_component_id="db-1",
                        target_kind="dimension",
                        target_name="data",
                        new_value="read_only",
                    ),
                    PreRunEffect(
                        target_component_id="db-1",
                        target_kind="capability",
                        target_name="write",
                        new_value="unavailable",
                    ),
                ],
            )
        ],
    )


def test_validation_strategy_and_limitations_document_cover_five_levels():
    repo_root = Path(__file__).resolve().parents[2]
    doc_path = repo_root / "docs" / "SIMULATION_VALIDATION_STRATEGY.md"
    assert doc_path.exists()
    content = doc_path.read_text(encoding="utf-8")

    for level in CorrectnessLevel:
        assert level.value in content, f"Missing correctness level in strategy doc: {level.value}"
    assert "Pydantic" in content
    assert "SIM-QA-34" in content
    assert "SIM-QA-36" in content
    assert "SIM-QA-ORACLES" in content


def test_pre_run_validator_accepts_valid_simulation_spec():
    spec = _valid_spec()
    report = assert_simulation_pre_run_valid(spec)
    assert report.valid is True
    assert report.errors == []
    assert report.checked_components_count == 2
    assert report.checked_relationships_count == 1
    assert report.checked_rules_count == 1
    assert run_pre_run_semantic_validation(spec).valid is True


def test_pre_run_validator_rejects_version_permission_and_limit_errors():
    bad_spec = PreRunSimulationSpec(
        schema_version="2.0.0",
        required_engine_version="3.0.0",
        current_engine_version="1.0.0",
        actor_permissions={"security:read"},
        resource_limits=SimulationResourceLimits(
            max_steps=999_999,
            max_events=0,
            max_runtime_ms=999_999,
            max_depth=128,
        ),
    )
    report = validate_simulation_pre_run(bad_spec)
    assert report.valid is False
    codes = report.error_codes()
    assert PreRunErrorCode.VERSION_INCOMPATIBILITY in codes
    assert PreRunErrorCode.PERMISSION_DENIED in codes
    assert PreRunErrorCode.RESOURCE_LIMIT_EXCEEDED in codes

    with pytest.raises(InvalidModel):
        run_pre_run_semantic_validation(bad_spec)


def test_pre_run_validator_rejects_contradictory_conditions_units_div_zero_and_dangling_refs():
    spec = PreRunSimulationSpec(
        components=[
            PreRunComponentSpec(
                id="db-1",
                type_key="postgresql",
                category="Database",
                properties={"storage_gb": 100, "data_size_gb": 150, "bad_num": float("nan")},
                property_units={"storage_gb": "parsecs"},
                available_parameters=("storage_gb",),
            ),
        ],
        rules=[
            PreRunRuleSpec(
                rule_id="R-BROKEN",
                trigger_event="storage.exhausted",
                target_component_ids=["db-1", "ghost-node"],
                required_parameters=["nonexistent_param"],
                conditions=[
                    PreRunCondition(field="tls_enabled", op="==", value=True),
                    PreRunCondition(field="tls_enabled", op="==", value=False),
                    PreRunCondition(field="latency", op=">", value=100, unit="ms"),
                    PreRunCondition(field="latency", op="<", value=50, unit="ms"),
                    PreRunCondition(field="mixed", op=">", value=10, unit="ms"),
                    PreRunCondition(field="mixed", op="<", value=5, unit="GB"),
                    PreRunCondition(field="dead", op="always_false"),
                ],
                expressions=[
                    PreRunArithmeticExpr(
                        target_field="bad_sum",
                        op="add",
                        lhs_value=10,
                        lhs_unit="ms",
                        rhs_value=2,
                        rhs_unit="GB",
                    ),
                    PreRunArithmeticExpr(
                        target_field="bad_div",
                        op="div",
                        lhs_value=10,
                        rhs_value=0,
                    ),
                    PreRunArithmeticExpr(
                        target_field="bad_overflow",
                        op="mul",
                        lhs_value=1e35,
                        rhs_value=2,
                    ),
                ],
                effects=[
                    PreRunEffect(
                        target_component_id="missing-comp",
                        target_kind="dimension",
                        target_name="availability",
                        new_value="unavailable",
                    ),
                    PreRunEffect(
                        target_component_id="db-1",
                        target_kind="dimension",
                        target_name="availability",
                        new_value="exploded",
                    ),
                    PreRunEffect(
                        target_component_id="db-1",
                        target_kind="capability",
                        target_name="quantum_teleport",
                        new_value="unavailable",
                    ),
                ],
            )
        ],
    )
    report = validate_simulation_pre_run(spec)
    assert report.valid is False
    codes = report.error_codes()
    assert PreRunErrorCode.OUT_OF_RANGE_VALUE in codes
    assert PreRunErrorCode.NON_FINITE_NUMBER in codes
    assert PreRunErrorCode.UNKNOWN_UNIT in codes
    assert PreRunErrorCode.DANGLING_REFERENCE in codes
    assert PreRunErrorCode.MISSING_REQUIRED_PARAMETER in codes
    assert PreRunErrorCode.CONTRADICTORY_CONDITION in codes
    assert PreRunErrorCode.UNREACHABLE_RULE in codes
    assert PreRunErrorCode.INCOMPATIBLE_UNIT in codes
    assert PreRunErrorCode.DIVISION_BY_ZERO in codes
    assert PreRunErrorCode.NUMERIC_OVERFLOW in codes
    assert PreRunErrorCode.CONTRACT_MISMATCH in codes

    with pytest.raises(PreRunValidationError):
        assert_simulation_pre_run_valid(spec)


def test_pre_run_validator_rejects_conflicts_disallowed_cycles_unbounded_loops_and_port_mismatches():
    spec = PreRunSimulationSpec(
        components=[
            PreRunComponentSpec(
                id="a",
                type_key="server_basic",
                category="Basic",
                resource_role="provider",
                output_ports={"net": "tcp_stream"},
            ),
            PreRunComponentSpec(
                id="b",
                type_key="server_basic",
                category="Basic",
                resource_role="provider",
                input_ports={"power": "ac_power"},
            ),
            PreRunComponentSpec(
                id="biz",
                type_key="customer_portal_process",
                category="Business",
                resource_role="logical",
            ),
        ],
        relationships=[
            PreRunRelationshipSpec(id="c1", source="a", target="b", type_key="CONTAINS"),
            PreRunRelationshipSpec(id="c2", source="b", target="a", type_key="CONTAINS"),
        ],
        port_connections=[
            PreRunPortConnection(
                source_component_id="a",
                source_port="net",
                target_component_id="b",
                target_port="power",
            )
        ],
        rules=[
            PreRunRuleSpec(
                rule_id="R-CONFLICT-1",
                priority=50,
                trigger_event="evt.ping",
                effects=[
                    PreRunEffect(
                        target_component_id="a",
                        target_kind="dimension",
                        target_name="availability",
                        new_value="unavailable",
                    ),
                    PreRunEffect(
                        target_component_id="biz",
                        target_kind="dimension",
                        target_name="replication",
                        new_value="broken",
                    ),
                ],
                emits_events=["evt.pong"],
                termination_bounded=False,
            ),
            PreRunRuleSpec(
                rule_id="R-CONFLICT-2",
                priority=50,
                trigger_event="evt.ping",
                effects=[
                    PreRunEffect(
                        target_component_id="a",
                        target_kind="dimension",
                        target_name="availability",
                        new_value="operational",
                    ),
                ],
            ),
            PreRunRuleSpec(
                rule_id="R-LOOP-BACK",
                trigger_event="evt.pong",
                emits_events=["evt.ping"],
                termination_bounded=False,
            ),
        ],
    )
    report = validate_simulation_pre_run(spec)
    assert report.valid is False
    codes = report.error_codes()
    assert PreRunErrorCode.DISALLOWED_CYCLE in codes
    assert PreRunErrorCode.PORT_TYPE_MISMATCH in codes
    assert PreRunErrorCode.CONFLICTING_EFFECTS in codes
    assert PreRunErrorCode.CONTRACT_MISMATCH in codes
    assert PreRunErrorCode.UNBOUNDED_EXECUTION_RISK in codes


def test_publication_quality_gates_block_reference_tested_without_oracles():
    valid_report = assert_simulation_pre_run_valid(_valid_spec())

    # 1. UNVALIDATED -> SCHEMA_VALIDATED succeeds with passing pre-run validation
    candidate = SimulationModelPublicationCandidate(
        model_id="MOD-DET-REACH-01",
        methodology_class="deterministic_reachability",
        current_validation_status=DefinitionValidationStatus.UNVALIDATED,
        reference_case_ids=("REF-REACH-01", "REF-REACH-02"),
        limitations=("Does not model live packet latency or zero-day exploits.",),
    )
    gate_schema = evaluate_publication_gate(
        candidate,
        DefinitionValidationStatus.SCHEMA_VALIDATED,
        QualityGateEvidence(pre_run_report=valid_report),
    )
    assert gate_schema.approved is True
    assert CorrectnessLevel.FORMAL in gate_schema.achieved_correctness_levels

    # 2. SCHEMA_VALIDATED -> REFERENCE_TESTED MUST fail without SIM-QA-ORACLES evidence
    schema_cand = candidate.model_copy(
        update={"current_validation_status": DefinitionValidationStatus.SCHEMA_VALIDATED}
    )
    gate_no_oracle = evaluate_publication_gate(
        schema_cand,
        DefinitionValidationStatus.REFERENCE_TESTED,
        QualityGateEvidence(pre_run_report=valid_report, limitations_reviewed=True),
    )
    assert gate_no_oracle.approved is False
    assert any("SIM-QA-ORACLES" in r for r in gate_no_oracle.blocking_reasons)

    # Partial oracle coverage fails
    gate_partial_oracle = evaluate_publication_gate(
        schema_cand,
        DefinitionValidationStatus.REFERENCE_TESTED,
        QualityGateEvidence(
            pre_run_report=valid_report,
            limitations_reviewed=True,
            reference_oracle_evidence=ReferenceOracleEvidence(
                oracle_suite_id="SIM-QA-ORACLES-REACH",
                passed=True,
                passed_case_count=1,
                reference_case_ids=["REF-REACH-01"],
            ),
        ),
    )
    assert gate_partial_oracle.approved is False
    assert any("REF-REACH-02" in r for r in gate_partial_oracle.blocking_reasons)

    # DETECTION_ONLY model cannot become REFERENCE_TESTED
    det_only_cand = schema_cand.model_copy(
        update={"simulation_support": SimulationSupportStatus.DETECTION_ONLY}
    )
    gate_det_only = evaluate_publication_gate(
        det_only_cand,
        DefinitionValidationStatus.REFERENCE_TESTED,
        QualityGateEvidence(
            pre_run_report=valid_report,
            limitations_reviewed=True,
            reference_oracle_evidence=ReferenceOracleEvidence(
                oracle_suite_id="SIM-QA-ORACLES-REACH",
                passed=True,
                passed_case_count=2,
                reference_case_ids=["REF-REACH-01", "REF-REACH-02"],
            ),
        ),
    )
    assert gate_det_only.approved is False

    # Full oracle evidence + reviewed limitations approves REFERENCE_TESTED
    gate_ref_ok = evaluate_publication_gate(
        schema_cand,
        DefinitionValidationStatus.REFERENCE_TESTED,
        QualityGateEvidence(
            pre_run_report=valid_report,
            limitations_reviewed=True,
            reference_oracle_evidence=ReferenceOracleEvidence(
                oracle_suite_id="SIM-QA-ORACLES-REACH",
                passed=True,
                passed_case_count=2,
                reference_case_ids=["REF-REACH-01", "REF-REACH-02"],
            ),
        ),
    )
    assert gate_ref_ok.approved is True
    assert CorrectnessLevel.ALGORITHM in gate_ref_ok.achieved_correctness_levels

    # 3. REFERENCE_TESTED -> EXPERIMENTALLY_VALIDATED requires lab evidence
    ref_cand = schema_cand.model_copy(
        update={"current_validation_status": DefinitionValidationStatus.REFERENCE_TESTED}
    )
    gate_exp_ok = evaluate_publication_gate(
        ref_cand,
        DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED,
        QualityGateEvidence(
            pre_run_report=valid_report,
            limitations_reviewed=True,
            experimental_lab_evidence=ExperimentalLabEvidence(
                lab_protocol_id="LAB-EXP-01",
                passed=True,
                topologies_verified=5,
                limitations_documented=True,
            ),
        ),
    )
    assert gate_exp_ok.approved is True
    assert CorrectnessLevel.EMPIRICAL in gate_exp_ok.achieved_correctness_levels


def test_living_sim_requirements_coverage_matrix_maps_to_real_tests():
    backend_root = Path(__file__).resolve().parents[1]
    expected_ids = {
        "SIM-SEM-05",
        "SIM-SEM-06",
        "SIM-SEM-07",
        "SIM-SEM-08",
        "SIM-SEM-09",
        "SIM-SEM-10",
        "SIM-SEM-11",
        "SIM-SEM-12",
        "SIM-SEM-13",
        "SIM-SEM-14",
        "SIM-SEM-15",
        "SIM-SEM-16",
        "SIM-QA-01",
        "SIM-QA-02",
        "SIM-QA-03",
        "SIM-QA-34",
        "SIM-QA-35",
        "SIM-QA-36",
    }
    mapped_ids = {entry.requirement_id for entry in SIM_REQUIREMENTS_COVERAGE_MATRIX}
    assert expected_ids.issubset(mapped_ids)

    # Verify via AST that every mapped test file and function actually exists
    parsed_funcs_cache: dict[str, set[str]] = {}
    for entry in SIM_REQUIREMENTS_COVERAGE_MATRIX:
        test_path = backend_root / entry.test_file
        assert test_path.exists(), f"Coverage matrix references missing test file: {entry.test_file}"
        if entry.test_file not in parsed_funcs_cache:
            tree = ast.parse(test_path.read_text(encoding="utf-8"))
            parsed_funcs_cache[entry.test_file] = {
                node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
            }
        defined = parsed_funcs_cache[entry.test_file]
        assert entry.test_functions, f"{entry.requirement_id} must map to at least one test function"
        for fn in entry.test_functions:
            assert fn in defined, f"{entry.requirement_id} references missing test function {fn} in {entry.test_file}"
