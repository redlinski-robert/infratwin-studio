"""Hard CI gate tests: case study schemas, provenance invariants, source consistency, and backlog (ADR-015)."""
from __future__ import annotations

from datetime import date
from pathlib import Path
import shutil

from pydantic import ValidationError
import pytest

from app.core.config import get_case_studies_dir
from app.domain.empirical.loader import (
    CaseStudyValidationError,
    load_all_case_studies,
    load_backlog_catalog,
    load_case_study_from_dir,
    validate_model_against_canonical_registry,
)
from app.domain.empirical.provenance import (
    EmpiricalProvenance,
    EmpiricalProvenanceClass,
    ObservationTimeWindow,
    UncertaintyRange,
    validate_provenance_value_invariant,
)
from app.domain.empirical.schemas import (
    ArchitectureVariantRef,
    CaseMetadata,
    CompletenessStatus,
    EngineSupportStatus,
    InfrastructureCategory,
    ModelPropertyProvenanceRecord,
    ObservedComponentOutcome,
    ObservedMetricRecord,
    ReconstructionScope,
)
from app.domain.semantics.domain_model import UncertaintyLevel

EXPECTED_P0_CASE_IDS = {
    "gitlab-2017-db-outage",
    "github-2018-mysql-partition",
    "facebook-2021-global-outage",
    "cloudflare-2022-bgp-outage",
    "cloudflare-2023-2024-dc-power",
}

EXPECTED_PROMOTED_P1_P2_CASE_IDS = {
    "aws-2017-s3-outage",
    "cloudflare-2025-workers-kv",
    "crowdstrike-2024-falcon-update",
    "fastly-2021-cdn-outage",
    "google-cloud-2025-service-control",
    "cloudflare-2025-bot-management",
}

EXPECTED_LIVE_CASE_IDS = EXPECTED_P0_CASE_IDS | EXPECTED_PROMOTED_P1_P2_CASE_IDS

EXPECTED_BACKLOG_CASE_IDS = {
    "aws-2021-us-east-1",
    "azure-2024-front-door",
    "knight-capital-2012-deployment",
}


def _valid_observed_prov(source_id: str = "src-1") -> EmpiricalProvenance:
    return EmpiricalProvenance(
        provenance_class=EmpiricalProvenanceClass.OBSERVED,
        source_ids=(source_id,),
        source_locator="Section 1: Timeline",
        confidence_level=UncertaintyLevel.HIGH,
        confidence_rationale="Directly reported in official engineering postmortem.",
    )


def test_all_live_case_studies_load_and_pass_canonical_validate_model():
    """All 11 live case studies (5 P0 + 6 P1/P2) must load cleanly, pass validate_model(), and be non-complete."""
    bundles = load_all_case_studies()
    loaded_ids = {b.metadata.id for b in bundles}
    assert loaded_ids == EXPECTED_LIVE_CASE_IDS

    total_variants = 0
    for bundle in bundles:
        assert len(bundle.bundle_digest) == 64
        assert bundle.sources.sources, f"{bundle.metadata.id} missing sources"
        assert bundle.validation_contract.checks, f"{bundle.metadata.id} missing checks"
        # Every P0 post-mortem reconstruction is partial/abstract and must never claim completeness
        assert bundle.metadata.completeness_status != CompletenessStatus.COMPLETE
        assert bundle.metadata.reconstruction_scope in (
            ReconstructionScope.PARTIAL_RECONSTRUCTION,
            ReconstructionScope.ABSTRACT_RECONSTRUCTION,
        )
        # Every P0 scenario must run native engines without scripted downstream transition_rules
        for run in bundle.scenario.engine_runs:
            if run.runtime_params is not None:
                assert not run.runtime_params.transition_rules, (
                    f"{bundle.metadata.id}/{run.run_id} must not script downstream states via transition_rules"
                )
        # Re-validate every architecture variant via production validate_model() and check clean layout
        for variant in bundle.metadata.architecture_variants:
            total_variants += 1
            model = bundle.get_architecture(variant.variant_id)
            assert model.schema_version == bundle.metadata.model_schema_version
            validate_model_against_canonical_registry(model)
            coords = [(c.layout.x, c.layout.y) for c in model.components]
            assert any(x != 0 or y != 0 for x, y in coords), (
                f"{bundle.metadata.id}/{variant.variant_id} missing explicit layout coordinates"
            )
            assert len(set(coords)) == len(coords), (
                f"{bundle.metadata.id}/{variant.variant_id} has overlapping component layout coordinates"
            )

    # 10 single-variant cases + 1 two-variant (before/after) Cloudflare DC power case = 12 architectures
    assert total_variants == 12
    cf_dc = next(b for b in bundles if b.metadata.id == "cloudflare-2023-2024-dc-power")
    variant_ids = [v.variant_id for v in cf_dc.metadata.architecture_variants]
    assert variant_ids == ["before", "after"]
    scopes = {v.variant_id: v.comparability_scope for v in cf_dc.metadata.architecture_variants}
    assert scopes["before"] != scopes["after"]


def test_backlog_catalog_contains_remaining_p3_unsupported_incidents():
    """Remaining 3 P3 UNSUPPORTED backlog incidents must stay explicitly assessed and disjoint from live cases."""
    backlog = load_backlog_catalog()
    backlog_ids = {c.id for c in backlog.cases}
    assert backlog_ids == EXPECTED_BACKLOG_CASE_IDS
    # Ensure none of the unsupported P3 backlog cases were accidentally placed as live case directories
    live_ids = {b.metadata.id for b in load_all_case_studies()}
    assert live_ids.isdisjoint(backlog_ids)
    for item in backlog.cases:
        assert item.missing_domain_contracts, f"{item.id} must list missing domain contracts"
        assert item.modelable_aspects, f"{item.id} must list modelable aspects"


def test_provenance_enforces_observed_derived_assumed_unknown_invariants():
    """Section 6 hard rules: OBSERVED requires source+locator, UNKNOWN forbids values/zero, ASSUMED forbids certain."""
    # OBSERVED without source_ids -> rejected
    with pytest.raises(ValidationError, match="source_id"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.OBSERVED,
            source_ids=(),
            source_locator="Section 2",
            confidence_level=UncertaintyLevel.HIGH,
            confidence_rationale="Official postmortem.",
        )

    # OBSERVED without source_locator -> rejected
    with pytest.raises(ValidationError, match="source_locator"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.OBSERVED,
            source_ids=("src-1",),
            source_locator="",
            confidence_level=UncertaintyLevel.HIGH,
            confidence_rationale="Official postmortem.",
        )

    # DERIVED without justification -> rejected
    with pytest.raises(ValidationError, match="justification"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.DERIVED,
            source_ids=("src-1",),
            justification="",
            confidence_level=UncertaintyLevel.MEDIUM,
            confidence_rationale="Calculated from timestamps.",
        )

    # ASSUMED claiming certainty -> rejected
    with pytest.raises(ValidationError, match="certain"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.ASSUMED,
            justification="Simplification for topology.",
            confidence_level=UncertaintyLevel.CERTAIN,
            confidence_rationale="Modeled assumption.",
        )

    # UNKNOWN claiming non-unknown confidence -> rejected
    with pytest.raises(ValidationError, match="unknown"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.UNKNOWN,
            confidence_level=UncertaintyLevel.LOW,
            confidence_rationale="Not disclosed in postmortem.",
        )

    # UNKNOWN with substituted zero or concrete value -> rejected
    unknown_prov = EmpiricalProvenance(
        provenance_class=EmpiricalProvenanceClass.UNKNOWN,
        confidence_level=UncertaintyLevel.UNKNOWN,
        confidence_rationale="Not disclosed in postmortem.",
    )
    with pytest.raises(ValueError, match="UNKNOWN provenance forbids concrete values"):
        validate_provenance_value_invariant(0, unknown_prov, context="test.rpo")
    with pytest.raises(ValidationError, match="UNKNOWN provenance forbids concrete values"):
        ObservedMetricRecord(
            metric_id="m-zero-sub",
            label="Zero-substituted missing metric",
            metric_kind="recovery_time_actual",
            value=0,
            unit="min",
            comparability_scope="default",
            provenance=unknown_prov,
        )


def test_provenance_rejects_fabricated_financial_costs_arbitrary_pct_and_unknown_units():
    """Section 6 prohibitions: no fabricated outage costs, no arbitrary % confidence claims, only known units."""
    assumed_prov = EmpiricalProvenance(
        provenance_class=EmpiricalProvenanceClass.ASSUMED,
        justification="Guessing outage cost.",
        confidence_level=UncertaintyLevel.LOW,
        confidence_rationale="Assumed rough estimate.",
    )
    # Fabricated financial cost on ObservedMetricRecord -> rejected
    with pytest.raises(ValidationError, match="Financial outage cost"):
        ObservedMetricRecord(
            metric_id="m-cost",
            label="Fabricated outage cost",
            metric_kind="financial_cost",
            value=500000,
            unit="PLN",
            comparability_scope="default",
            is_financial_cost=True,
            provenance=assumed_prov,
        )

    # Fabricated financial cost on ModelPropertyProvenanceRecord -> rejected
    with pytest.raises(ValidationError, match="Financial outage cost"):
        ModelPropertyProvenanceRecord(
            variant_id="default",
            target_kind="component",
            target_id="db-1",
            property_key="monthly_cost_pln",
            value=12000,
            provenance=assumed_prov,
        )

    # Arbitrary percentage confidence claim -> rejected
    with pytest.raises(ValidationError, match="Arbitrary percentage confidence"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.ASSUMED,
            justification="Reasonable approximation.",
            confidence_level=UncertaintyLevel.MEDIUM,
            confidence_rationale="We are 95% confident this parameter is accurate.",
        )

    # Unknown physical unit -> rejected
    with pytest.raises(ValidationError, match="Unknown provenance unit"):
        EmpiricalProvenance(
            provenance_class=EmpiricalProvenanceClass.ASSUMED,
            justification="Unit test.",
            unit="parsecs",
            confidence_level=UncertaintyLevel.LOW,
            confidence_rationale="Qualitative reconstruction assumption.",
        )

    # Inverted uncertainty bounds / time window -> rejected
    with pytest.raises(ValidationError, match="low bound cannot exceed high bound"):
        UncertaintyRange(low=10.0, high=5.0, unit="min")
    with pytest.raises(ValidationError, match="end_utc must be >= start_utc"):
        ObservationTimeWindow(
            start_utc="2022-06-21T07:00:00Z",  # type: ignore[arg-type]
            end_utc="2022-06-21T06:00:00Z",  # type: ignore[arg-type]
        )


def test_metadata_and_component_observation_enforce_completeness_and_canonical_dimensions():
    """Partial reconstructions cannot claim complete status; component dimensions must follow ADR-006."""
    with pytest.raises(ValidationError, match="completeness_status='complete' is prohibited"):
        CaseMetadata(
            id="fake-complete-case",
            version="1.0.0",
            title="Invalid Complete Case",
            organization="Example",
            incident_date=date(2024, 1, 1),
            infrastructure_category=InfrastructureCategory.DATABASE,
            failure_classification=("database_outage",),
            reconstruction_scope=ReconstructionScope.PARTIAL_RECONSTRUCTION,
            required_engine_capabilities=("failure_cascade_bfs",),
            architecture_variants=(
                ArchitectureVariantRef(
                    variant_id="default",
                    label="Default",
                    file="architecture.json",
                    incident_date=date(2024, 1, 1),
                    comparability_scope="default",
                ),
            ),
            completeness_status=CompletenessStatus.COMPLETE,
            engine_support_status=EngineSupportStatus.PARTIALLY_SUPPORTED,
            engine_support_notes="Notes",
            summary="Summary",
        )

    # Non-canonical dimension rejected
    with pytest.raises(ValidationError, match="non-canonical dimension"):
        ObservedComponentOutcome(
            component_id="comp-1",
            observed_affected=True,
            observed_dimensions={"bogus_dimension": "broken"},
            provenance=_valid_observed_prov(),
        )

    # Negative control with observed_affected=True rejected
    with pytest.raises(ValidationError, match="Negative control"):
        ObservedComponentOutcome(
            component_id="comp-1",
            observed_affected=True,
            is_negative_control=True,
            provenance=_valid_observed_prov(),
        )


def test_loader_rejects_dangling_source_id_and_invalid_model_references(tmp_path: Path):
    """Cross-file validation must fail if a provenance record cites a source_id absent from sources.yaml."""
    src_case = get_case_studies_dir() / "cloudflare-2022-bgp-outage"
    broken_case = tmp_path / "broken-case"
    shutil.copytree(src_case, broken_case)

    assumptions_path = broken_case / "assumptions.yaml"
    original = assumptions_path.read_text(encoding="utf-8")
    # Inject a dangling source ID not present in sources.yaml
    mutated = original.replace("cf-postmortem-2022", "nonexistent-source-999", 1)
    assert mutated != original
    assumptions_path.write_text(mutated, encoding="utf-8")

    with pytest.raises(CaseStudyValidationError, match="unknown source_id 'nonexistent-source-999'"):
        load_case_study_from_dir(broken_case)


def test_loader_anti_scripting_guard_rejects_downstream_transition_rules(tmp_path: Path):
    """Anti-scripting guard must reject scenario.yaml transition_rules that hardcode downstream component states."""
    import yaml

    src_case = get_case_studies_dir() / "facebook-2021-global-outage"
    scripted_case = tmp_path / "scripted-case"
    shutil.copytree(src_case, scripted_case)

    scenario_path = scripted_case / "scenario.yaml"
    scenario_data = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    rt_run = next(r for r in scenario_data["engine_runs"] if r["engine_track"] == "simulation_runtime")
    rt_run["runtime_params"]["mode"] = "discrete_events"
    rt_run["runtime_params"]["transition_rules"] = [
        {
            "rule_id": "fake-downstream-script",
            "trigger_event_type": "fault.network_partition",
            "direct_effects": [
                {
                    "target_component_uid": "fb-dc-services",
                    "dimension": "connectivity",
                    "new_value": "unreachable",
                }
            ],
        }
    ]
    scenario_path.write_text(yaml.safe_dump(scenario_data, sort_keys=False), encoding="utf-8")

    with pytest.raises(CaseStudyValidationError, match="Anti-scripting guard"):
        load_case_study_from_dir(scripted_case)
