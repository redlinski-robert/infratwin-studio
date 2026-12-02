"""Five-level correctness strategy, model publication Quality Gates, and living SIM-* coverage matrix (INFRA-127 / SIM-QA-01,34,35,36)."""
from __future__ import annotations

from enum import Enum

from pydantic import ConfigDict, Field

from app.domain.semantics.catalog_contract import (
    DefinitionValidationStatus,
    ExperimentalLabEvidence,
    ReferenceOracleEvidence,
    SchemaComplianceStatus,
    SimulationSupportStatus,
)
from app.domain.semantics.domain_model import SemanticId, SemanticStrictModel
from app.domain.semantics.pre_run_validator import PreRunValidationReport


class CorrectnessLevel(str, Enum):
    """Five orthogonal correctness levels defined by SIM-QA-01."""

    IMPLEMENTATION = "implementation"
    FORMAL = "formal"
    ALGORITHM = "algorithm"
    METHODOLOGICAL = "methodological"
    EMPIRICAL = "empirical"


class SimulationModelPublicationCandidate(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    model_id: SemanticId
    version: str = Field(default="1.0.0", min_length=1, max_length=40)
    methodology_class: str = Field(min_length=2, max_length=80)
    schema_status: SchemaComplianceStatus = SchemaComplianceStatus.VALID
    simulation_support: SimulationSupportStatus = SimulationSupportStatus.SIMULATION_SUPPORTED
    current_validation_status: DefinitionValidationStatus = DefinitionValidationStatus.UNVALIDATED
    reference_case_ids: tuple[SemanticId, ...] = ()
    limitations: tuple[str, ...] = ()


class QualityGateEvidence(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    pre_run_report: PreRunValidationReport | None = None
    reference_oracle_evidence: ReferenceOracleEvidence | None = None
    experimental_lab_evidence: ExperimentalLabEvidence | None = None
    limitations_reviewed: bool = False


class QualityGateDecision(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    model_id: str
    target_status: DefinitionValidationStatus
    approved: bool
    achieved_correctness_levels: tuple[CorrectnessLevel, ...] = ()
    blocking_reasons: tuple[str, ...] = ()


def evaluate_publication_gate(
    candidate: SimulationModelPublicationCandidate,
    target_status: DefinitionValidationStatus,
    evidence: QualityGateEvidence,
) -> QualityGateDecision:
    """Enforce SIM-QA-36 Quality Gates for simulation model promotion.

    Hard invariants:
    - Pydantic schema validity grants at most SCHEMA_VALIDATED (never REFERENCE_TESTED or EXPERIMENTALLY_VALIDATED).
    - No model can achieve REFERENCE_TESTED without passing SIM-QA-ORACLES evidence covering its reference_case_ids.
    - No model can skip validation stages.
    """
    reasons: list[str] = []
    achieved: list[CorrectnessLevel] = []

    if candidate.schema_status != SchemaComplianceStatus.VALID:
        reasons.append("Model schema_status must be VALID before promotion.")

    if evidence.pre_run_report is None or not evidence.pre_run_report.valid:
        reasons.append("A passing PreRunValidationReport (valid=True) is required.")
    else:
        achieved.extend([CorrectnessLevel.IMPLEMENTATION, CorrectnessLevel.FORMAL])

    if target_status == DefinitionValidationStatus.UNVALIDATED:
        reasons.append("UNVALIDATED is not a valid publication promotion target.")

    elif target_status == DefinitionValidationStatus.SCHEMA_VALIDATED:
        if candidate.current_validation_status not in (
            DefinitionValidationStatus.UNVALIDATED,
            DefinitionValidationStatus.SCHEMA_VALIDATED,
        ):
            reasons.append(
                f"Cannot promote to SCHEMA_VALIDATED from {candidate.current_validation_status.value}."
            )

    elif target_status == DefinitionValidationStatus.REFERENCE_TESTED:
        if candidate.current_validation_status != DefinitionValidationStatus.SCHEMA_VALIDATED:
            reasons.append(
                f"Promotion to REFERENCE_TESTED requires current status SCHEMA_VALIDATED "
                f"(got {candidate.current_validation_status.value})."
            )
        if candidate.simulation_support not in (
            SimulationSupportStatus.SIMULATION_SUPPORTED,
            SimulationSupportStatus.PARTIALLY_SUPPORTED,
        ):
            reasons.append(
                "Models with simulation_support=DETECTION_ONLY or NOT_SUPPORTED cannot be promoted to REFERENCE_TESTED."
            )
        if not candidate.limitations or not evidence.limitations_reviewed:
            reasons.append("Documented and reviewed methodological limitations (SIM-QA-34) are required.")
        if not candidate.reference_case_ids:
            reasons.append("Model must declare at least one reference_case_id for oracle verification.")

        oracle = evidence.reference_oracle_evidence
        if oracle is None or not oracle.passed or oracle.passed_case_count < 1:
            reasons.append(
                "No model can attain REFERENCE_TESTED without passing SIM-QA-ORACLES evidence (passed=True, passed_case_count >= 1)."
            )
        else:
            missing_cases = set(candidate.reference_case_ids) - set(oracle.reference_case_ids)
            if missing_cases:
                reasons.append(
                    f"Reference oracle suite '{oracle.oracle_suite_id}' did not cover declared reference cases: "
                    f"{sorted(missing_cases)}."
                )
            else:
                achieved.extend([CorrectnessLevel.ALGORITHM, CorrectnessLevel.METHODOLOGICAL])

    elif target_status == DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED:
        if candidate.current_validation_status != DefinitionValidationStatus.REFERENCE_TESTED:
            reasons.append(
                f"Promotion to EXPERIMENTALLY_VALIDATED requires current status REFERENCE_TESTED "
                f"(got {candidate.current_validation_status.value})."
            )
        exp = evidence.experimental_lab_evidence
        if (
            exp is None
            or not exp.passed
            or exp.topologies_verified < 1
            or not exp.limitations_documented
        ):
            reasons.append(
                "Promotion to EXPERIMENTALLY_VALIDATED requires passing lab evidence with verified topologies and documented limitations."
            )
        else:
            achieved.extend(
                [
                    CorrectnessLevel.ALGORITHM,
                    CorrectnessLevel.METHODOLOGICAL,
                    CorrectnessLevel.EMPIRICAL,
                ]
            )

    dedup_levels = tuple(dict.fromkeys(achieved))
    return QualityGateDecision(
        model_id=candidate.model_id,
        target_status=target_status,
        approved=len(reasons) == 0,
        achieved_correctness_levels=dedup_levels if len(reasons) == 0 else (),
        blocking_reasons=tuple(reasons),
    )


class RequirementCoverageEntry(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    requirement_id: str
    plane_issue: str
    test_file: str
    test_functions: tuple[str, ...]
    correctness_levels: tuple[CorrectnessLevel, ...]


SIM_REQUIREMENTS_COVERAGE_MATRIX: tuple[RequirementCoverageEntry, ...] = (
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-05",
        plane_issue="INFRA-94",
        test_file="tests/test_sim_sem_domain_model.py",
        test_functions=("test_adr_006_published_and_covers_canonical_glossary",),
        correctness_levels=(CorrectnessLevel.METHODOLOGICAL, CorrectnessLevel.FORMAL),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-06",
        plane_issue="INFRA-94",
        test_file="tests/test_sim_sem_domain_model.py",
        test_functions=(
            "test_observation_requires_all_seven_attributes_and_validates_constraints",
            "test_detection_never_mutates_component_state_in_workspace",
            "test_persistence_enforces_project_isolation_and_preserves_component_state",
        ),
        correctness_levels=(CorrectnessLevel.IMPLEMENTATION, CorrectnessLevel.FORMAL),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-07",
        plane_issue="INFRA-95",
        test_file="tests/test_sim_sem_component_state.py",
        test_functions=(
            "test_operational_availability_and_security_compromise_are_orthogonal",
            "test_unsupported_dimension_and_invalid_value_rejected",
            "test_hypothesis_rejects_arbitrary_invalid_dimension_values",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-08",
        plane_issue="INFRA-96",
        test_file="tests/test_sim_sem_quantities_units.py",
        test_functions=("test_quantitative_property_contract_provenance_and_registry_x_units",),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.METHODOLOGICAL),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-09",
        plane_issue="INFRA-96",
        test_file="tests/test_sim_sem_quantities_units.py",
        test_functions=(
            "test_exact_boundary_conversions_across_dimensions",
            "test_incompatible_units_always_raise_validation_error",
            "test_unknown_never_substitutes_zero_and_arithmetic_guards_catch_nan_inf_div_zero_overflow",
            "test_hypothesis_roundtrip_conversion_is_exact",
            "test_hypothesis_time_boundary_comparisons_are_exact",
            "test_hypothesis_incompatible_dimensions_always_rejected",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-10",
        plane_issue="INFRA-95",
        test_file="tests/test_sim_sem_component_state.py",
        test_functions=(
            "test_all_152_builtin_component_types_resolve_valid_contracts_and_states",
            "test_hypothesis_rejects_active_value_on_any_unsupported_dimension",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-11",
        plane_issue="INFRA-61",
        test_file="tests/test_rel01_relationship_contracts.py",
        test_functions=(
            "test_relationship_matrix_covers_all_9_categories_and_matches_loader",
            "test_legacy_key_and_inverse_normalization_is_lossless",
            "test_endpoints_cardinality_and_multi_platform_vs_direct_hosting",
            "test_per_dimension_propagation_and_edge_property_semantics",
            "test_blast_radius_excludes_non_propagating_edges_and_handles_functional_cycles",
            "test_api_accepts_functional_cycle_blocks_containment_cycle_and_rejects_injected_edge_props",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.ALGORITHM),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-12",
        plane_issue="INFRA-95",
        test_file="tests/test_sim_sem_component_state.py",
        test_functions=(
            "test_database_partial_degradation_read_available_write_unavailable",
            "test_capability_set_transitions_and_validation",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-13",
        plane_issue="INFRA-97",
        test_file="tests/test_sim_sem_catalog_contract.py",
        test_functions=(
            "test_all_five_catalog_definition_categories_validate_with_envelope",
            "test_builtin_security_catalog_yaml_conforms_to_strict_schemas",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-14",
        plane_issue="INFRA-97",
        test_file="tests/test_sim_sem_catalog_contract.py",
        test_functions=("test_three_valued_logic_and_all_four_rule_evaluation_statuses",),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.METHODOLOGICAL),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-15",
        plane_issue="INFRA-97",
        test_file="tests/test_sim_sem_catalog_contract.py",
        test_functions=(
            "test_pydantic_validation_caps_status_at_schema_validated_and_enforces_promotion_gates",
            "test_user_defined_scope_and_builtin_override_protection",
            "test_api_catalog_rejects_invalid_property_signals_and_trigger_conditions_with_422",
        ),
        correctness_levels=(CorrectnessLevel.METHODOLOGICAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-SEM-16",
        plane_issue="INFRA-94",
        test_file="tests/test_sim_sem_domain_model.py",
        test_functions=("test_adr_006_published_and_covers_canonical_glossary",),
        correctness_levels=(CorrectnessLevel.METHODOLOGICAL,),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-QA-01",
        plane_issue="INFRA-127",
        test_file="tests/test_sim_qa_pre_run_and_gates.py",
        test_functions=("test_validation_strategy_and_limitations_document_cover_five_levels",),
        correctness_levels=(CorrectnessLevel.METHODOLOGICAL,),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-QA-02",
        plane_issue="INFRA-127",
        test_file="tests/test_sim_qa_pre_run_and_gates.py",
        test_functions=("test_pre_run_validator_rejects_version_permission_and_limit_errors",),
        correctness_levels=(CorrectnessLevel.IMPLEMENTATION, CorrectnessLevel.FORMAL),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-QA-03",
        plane_issue="INFRA-127",
        test_file="tests/test_sim_qa_pre_run_and_gates.py",
        test_functions=(
            "test_pre_run_validator_accepts_valid_simulation_spec",
            "test_pre_run_validator_rejects_contradictory_conditions_units_div_zero_and_dangling_refs",
            "test_pre_run_validator_rejects_conflicts_disallowed_cycles_unbounded_loops_and_port_mismatches",
        ),
        correctness_levels=(CorrectnessLevel.FORMAL, CorrectnessLevel.IMPLEMENTATION),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-QA-34",
        plane_issue="INFRA-127",
        test_file="tests/test_sim_qa_pre_run_and_gates.py",
        test_functions=("test_validation_strategy_and_limitations_document_cover_five_levels",),
        correctness_levels=(CorrectnessLevel.METHODOLOGICAL,),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-QA-35",
        plane_issue="INFRA-127",
        test_file="tests/test_sim_qa_pre_run_and_gates.py",
        test_functions=("test_living_sim_requirements_coverage_matrix_maps_to_real_tests",),
        correctness_levels=(CorrectnessLevel.IMPLEMENTATION, CorrectnessLevel.METHODOLOGICAL),
    ),
    RequirementCoverageEntry(
        requirement_id="SIM-QA-36",
        plane_issue="INFRA-127",
        test_file="tests/test_sim_qa_pre_run_and_gates.py",
        test_functions=("test_publication_quality_gates_block_reference_tested_without_oracles",),
        correctness_levels=(CorrectnessLevel.METHODOLOGICAL, CorrectnessLevel.ALGORITHM),
    ),
)
