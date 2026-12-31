"""Strict Pydantic v2 schemas for versioned historical case studies and backlog assessments (ADR-015)."""
from __future__ import annotations

from datetime import date
from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, Field, StringConstraints, field_validator, model_validator

from app.core.security import validate_safe_http_url, validate_safe_multiline_text, validate_safe_single_line_text
from app.domain.base_schemas import FrozenStrictModel
from app.domain.empirical.provenance import (
    EmpiricalProvenance,
    EmpiricalProvenanceClass,
    ObservationTimeWindow,
    validate_provenance_value_invariant,
)
from app.domain.schemas import Model
from app.domain.semantics.component_state import DIMENSION_ALLOWED_VALUES
from app.domain.semantics.units import is_known_unit

_SAFE_LINE_PATTERN = r"^[^\x00-\x1f\x7f-\x9f]+$"

CaseIdStr = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")]
SemVerStr = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^\d+\.\d+\.\d+$")]
IdentifierStr = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z0-9_.:-]{1,80}$")]
SafeLine300 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeText4000 = Annotated[str, Field(max_length=4000), AfterValidator(validate_safe_multiline_text)]

FINANCIAL_PROPERTY_KEYS: frozenset[str] = frozenset(
    {
        "monthly_cost_pln",
        "setup_cost_pln",
        "downtime_cost_per_hour_pln",
        "incident_cost_pln",
        "incident_cost_usd",
        "financial_loss_usd",
        "financial_loss_pln",
    }
)


class ReconstructionScope(str, Enum):
    FULL_DOCUMENTED = "full_documented"
    PARTIAL_RECONSTRUCTION = "partial_reconstruction"
    ABSTRACT_RECONSTRUCTION = "abstract_reconstruction"


class CompletenessStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    ABSTRACT = "abstract"
    MINIMAL = "minimal"


class EngineSupportStatus(str, Enum):
    FULLY_SUPPORTED = "FULLY_SUPPORTED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"


class EmpiricalCheckStatus(str, Enum):
    """Six formal non-aggregated evaluation outcomes (ADR-015 / Section 8)."""

    MATCH = "MATCH"
    PARTIAL_MATCH = "PARTIAL_MATCH"
    MISMATCH = "MISMATCH"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_EVALUATED = "NOT_EVALUATED"


class InfrastructureCategory(str, Enum):
    DATABASE = "database"
    NETWORK_BACKBONE = "network_backbone"
    CDN_EDGE = "cdn_edge"
    DATACENTER_POWER = "datacenter_power"
    CLOUD_CONTROL_PLANE = "cloud_control_plane"
    DISTRIBUTED_STORAGE = "distributed_storage"
    ENDPOINT_FLEET = "endpoint_fleet"
    TRADING_PLATFORM = "trading_platform"


# ==================== sources.yaml ====================


class CaseSourceRecord(FrozenStrictModel):
    id: IdentifierStr
    title: SafeLine300
    url: str = Field(min_length=8, max_length=500)
    publisher: SafeLine300
    published_at: date
    source_type: Literal[
        "official_postmortem",
        "engineering_blog",
        "architecture_doc",
        "independent_telemetry",
        "regulatory_report",
        "status_incident",
    ]
    accessed_at: date
    document_sections: tuple[SafeLine300, ...] = Field(min_length=1)
    reliability_notes: SafeText4000 = ""

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return validate_safe_http_url(value)


class CaseSourcesDocument(FrozenStrictModel):
    case_id: CaseIdStr
    sources: tuple[CaseSourceRecord, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_unique_source_ids(self) -> "CaseSourcesDocument":
        ids = [s.id for s in self.sources]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate source IDs in sources.yaml.")
        return self


# ==================== metadata.yaml ====================


class ArchitectureVariantRef(FrozenStrictModel):
    variant_id: IdentifierStr
    label: SafeLine300
    file: str = Field(min_length=5, max_length=120, pattern=r"^[a-zA-Z0-9_.-]+\.json$")
    incident_date: date
    comparability_scope: IdentifierStr
    description: SafeText4000 = ""


class CaseMetadata(FrozenStrictModel):
    id: CaseIdStr
    version: SemVerStr
    title: SafeLine300
    organization: SafeLine300
    incident_date: date
    incident_end_date: date | None = None
    infrastructure_category: InfrastructureCategory
    failure_classification: tuple[IdentifierStr, ...] = Field(min_length=1)
    reconstruction_scope: ReconstructionScope
    model_schema_version: str = Field(default="0.1", min_length=1, max_length=16)
    required_engine_capabilities: tuple[IdentifierStr, ...] = Field(min_length=1)
    architecture_variants: tuple[ArchitectureVariantRef, ...] = Field(min_length=1)
    completeness_status: CompletenessStatus
    engine_support_status: EngineSupportStatus
    engine_support_notes: SafeText4000
    summary: SafeText4000
    tags: tuple[IdentifierStr, ...] = ()

    @model_validator(mode="after")
    def validate_completeness_honesty(self) -> "CaseMetadata":
        if self.incident_end_date is not None and self.incident_end_date < self.incident_date:
            raise ValueError("incident_end_date must be >= incident_date.")
        if (
            self.completeness_status == CompletenessStatus.COMPLETE
            and self.reconstruction_scope != ReconstructionScope.FULL_DOCUMENTED
        ):
            raise ValueError(
                "completeness_status='complete' is prohibited for partial or abstract reconstructions."
            )
        variant_ids = [v.variant_id for v in self.architecture_variants]
        if len(variant_ids) != len(set(variant_ids)):
            raise ValueError("Duplicate variant_id in metadata.yaml.")
        return self


# ==================== assumptions.yaml ====================


class TopologySimplification(FrozenStrictModel):
    id: IdentifierStr
    variant_id: IdentifierStr | None = None
    description: SafeText4000
    impact_on_validation: SafeText4000
    provenance: EmpiricalProvenance


class ModelPropertyProvenanceRecord(FrozenStrictModel):
    variant_id: IdentifierStr
    target_kind: Literal["component", "relationship"]
    target_id: IdentifierStr
    property_key: IdentifierStr
    value: Any = None
    provenance: EmpiricalProvenance

    @model_validator(mode="after")
    def validate_value_and_cost_rules(self) -> "ModelPropertyProvenanceRecord":
        is_cost = self.property_key in FINANCIAL_PROPERTY_KEYS or "cost" in self.property_key.lower()
        validate_provenance_value_invariant(
            self.value,
            self.provenance,
            context=f"{self.variant_id}:{self.target_kind}:{self.target_id}.{self.property_key}",
            is_financial_cost=is_cost,
        )
        return self


class UnknownDependencyRecord(FrozenStrictModel):
    id: IdentifierStr
    variant_id: IdentifierStr
    description: SafeText4000
    affected_components: tuple[IdentifierStr, ...] = ()
    provenance: EmpiricalProvenance

    @model_validator(mode="after")
    def validate_unknown_or_assumed(self) -> "UnknownDependencyRecord":
        if self.provenance.provenance_class not in (
            EmpiricalProvenanceClass.UNKNOWN,
            EmpiricalProvenanceClass.ASSUMED,
        ):
            raise ValueError("UnknownDependencyRecord must use UNKNOWN or ASSUMED provenance.")
        return self


class SensitivityScenarioSpec(FrozenStrictModel):
    id: IdentifierStr
    variant_id: IdentifierStr
    run_id: IdentifierStr
    label: SafeLine300
    description: SafeText4000
    kind: Literal[
        "parameter_range",
        "pessimistic_assumption",
        "optimistic_assumption",
        "alternative_topology",
        "unknown_dependency",
        "unknown_data_policy",
    ]
    engine_target: Literal["failure_sim", "simulation_runtime"]
    parameter_overrides: dict[str, Any] = Field(default_factory=dict)
    component_property_overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)
    relationship_property_overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)
    extra_relationships: tuple[dict[str, Any], ...] = ()
    removed_relationship_ids: tuple[IdentifierStr, ...] = ()
    unknown_data_policy: str | None = None
    assumption_overrides: tuple[dict[str, Any], ...] = ()
    rationale: SafeText4000


class CaseAssumptionsDocument(FrozenStrictModel):
    case_id: CaseIdStr
    reconstruction_disclaimer: SafeText4000
    topology_simplifications: tuple[TopologySimplification, ...] = ()
    property_provenance: tuple[ModelPropertyProvenanceRecord, ...] = ()
    unknown_dependencies: tuple[UnknownDependencyRecord, ...] = ()
    sensitivity_scenarios: tuple[SensitivityScenarioSpec, ...] = ()


# ==================== scenario.yaml ====================


class ScenarioParameterRecord(FrozenStrictModel):
    parameter_key: IdentifierStr
    variant_id: IdentifierStr
    value: Any = None
    unit: str | None = Field(default=None, max_length=32)
    role: Literal["scenario_trigger", "scenario_input_duration", "scenario_input_topology", "scenario_input_policy"]
    provenance: EmpiricalProvenance

    @field_validator("unit")
    @classmethod
    def validate_unit(cls, value: str | None) -> str | None:
        if value is not None and not is_known_unit(value):
            raise ValueError(f"Unknown scenario parameter unit: '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_value_invariant(self) -> "ScenarioParameterRecord":
        validate_provenance_value_invariant(
            self.value,
            self.provenance,
            context=f"scenario_input:{self.variant_id}:{self.parameter_key}",
        )
        return self


class CalibrationParameterRecord(FrozenStrictModel):
    parameter_key: IdentifierStr
    value: Any
    unit: str | None = Field(default=None, max_length=32)
    independent_domain_rationale: SafeText4000
    provenance: EmpiricalProvenance

    @field_validator("unit")
    @classmethod
    def validate_unit(cls, value: str | None) -> str | None:
        if value is not None and not is_known_unit(value):
            raise ValueError(f"Unknown calibration parameter unit: '{value}'.")
        return value


class ImposedEndStateRef(FrozenStrictModel):
    variant_id: IdentifierStr
    target_key: IdentifierStr
    reason: SafeText4000


class FailureSimRunParams(FrozenStrictModel):
    failed_components: tuple[IdentifierStr, ...] = ()
    failed_domain_ids: tuple[IdentifierStr, ...] = ()
    propagation_model: Literal["deterministic_bfs", "weighted_cascade", "linear_threshold"] = "deterministic_bfs"
    propagation_params: dict[str, Any] = Field(default_factory=dict)
    dependency_groups: tuple[dict[str, Any], ...] = ()
    compatibility_mode: Literal["standard", "legacy_v1"] = "standard"
    duration_hours: float | None = Field(default=None, gt=0, le=8760)
    scenario_name: str = Field(default="", max_length=200)

    @model_validator(mode="after")
    def require_seed_or_domain(self) -> "FailureSimRunParams":
        if not self.failed_components and not self.failed_domain_ids:
            raise ValueError("FailureSimRunParams requires failed_components or failed_domain_ids.")
        return self


class SimulationRuntimeRunParams(FrozenStrictModel):
    mode: Literal["propagation", "discrete_events"]
    unknown_data_policy: Literal[
        "conservative_indeterminate",
        "pessimistic_assume_exposed",
        "optimistic_assume_safe",
    ] = "conservative_indeterminate"
    max_sim_time_ms: int | None = Field(default=None, ge=1, le=2_592_000_000)
    seed_component_ids: tuple[IdentifierStr, ...] = ()
    seed_failure_mode_id: str | None = Field(default=None, max_length=80)
    failed_domain_ids: tuple[IdentifierStr, ...] = ()
    failure_domains: tuple[dict[str, Any], ...] = ()
    dependency_groups: tuple[dict[str, Any], ...] = ()
    failover_contracts: tuple[dict[str, Any], ...] = ()
    initial_events: tuple[dict[str, Any], ...] = ()
    transition_rules: tuple[dict[str, Any], ...] = ()
    initial_state_overrides: dict[str, dict[str, str]] = Field(default_factory=dict)
    initial_capability_overrides: dict[str, dict[str, str]] = Field(default_factory=dict)
    run_uncertainty_variants: bool = False
    uncertainty_assumption_overrides: tuple[dict[str, Any], ...] = ()


class EngineRunSpec(FrozenStrictModel):
    run_id: IdentifierStr
    variant_id: IdentifierStr
    engine_track: Literal["failure_sim", "simulation_runtime"]
    description: SafeText4000
    deterministic_seed: int = Field(default=42, ge=0, le=2_147_483_647)
    repetitions: int = Field(default=1, ge=1, le=50)
    failure_sim_params: FailureSimRunParams | None = None
    runtime_params: SimulationRuntimeRunParams | None = None

    @model_validator(mode="after")
    def validate_track_payload(self) -> "EngineRunSpec":
        if self.engine_track == "failure_sim" and self.failure_sim_params is None:
            raise ValueError("engine_track='failure_sim' requires failure_sim_params.")
        if self.engine_track == "simulation_runtime" and self.runtime_params is None:
            raise ValueError("engine_track='simulation_runtime' requires runtime_params.")
        return self


class CaseScenarioDocument(FrozenStrictModel):
    case_id: CaseIdStr
    scenario_inputs: tuple[ScenarioParameterRecord, ...] = Field(min_length=1)
    calibration_parameters: tuple[CalibrationParameterRecord, ...] = ()
    imposed_end_states: tuple[ImposedEndStateRef, ...] = ()
    engine_runs: tuple[EngineRunSpec, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_unique_runs(self) -> "CaseScenarioDocument":
        run_ids = [r.run_id for r in self.engine_runs]
        if len(run_ids) != len(set(run_ids)):
            raise ValueError("Duplicate run_id in scenario.yaml.")
        return self


# ==================== observed_results.json ====================


class ObservedComponentOutcome(FrozenStrictModel):
    component_id: IdentifierStr
    observed_affected: bool | None = None
    observed_availability: Literal["operational", "degraded", "unavailable", "unknown"] | None = None
    observed_dimensions: dict[str, str] = Field(default_factory=dict)
    observed_capabilities: dict[str, str] = Field(default_factory=dict)
    is_negative_control: bool = False
    provenance: EmpiricalProvenance

    @model_validator(mode="after")
    def validate_component_observation(self) -> "ObservedComponentOutcome":
        if self.provenance.provenance_class == EmpiricalProvenanceClass.UNKNOWN:
            if self.observed_affected is not None or self.observed_dimensions or self.observed_capabilities:
                raise ValueError(
                    f"Component observation '{self.component_id}' with UNKNOWN provenance cannot carry concrete observed outcomes."
                )
        if self.is_negative_control and self.observed_affected is True:
            raise ValueError(f"Negative control '{self.component_id}' cannot have observed_affected=True.")
        allowed_dims = {dim.value: vals for dim, vals in DIMENSION_ALLOWED_VALUES.items()}
        for dim_name, dim_val in self.observed_dimensions.items():
            if dim_name not in allowed_dims:
                raise ValueError(
                    f"Component '{self.component_id}' uses non-canonical dimension '{dim_name}'; "
                    f"allowed ADR-006 dimensions: {sorted(allowed_dims)}."
                )
            if dim_val not in allowed_dims[dim_name]:
                raise ValueError(
                    f"Component '{self.component_id}' invalid value '{dim_val}' for dimension '{dim_name}'; "
                    f"allowed: {sorted(allowed_dims[dim_name])}."
                )
        return self


MetricSemanticKind = Literal[
    "component_count_pct",
    "request_failure_pct",
    "traffic_impact_pct",
    "recovery_time_actual",
    "rto_business_target",
    "rpo_actual_data_loss",
    "service_availability_pct",
    "failover_effective",
    "cycle_detected",
    "financial_cost",
    "affected_component_count",
    "component_set",
    "component_state_9dim",
    "event_sequence",
    "before_after_delta",
    "unsupported",
    "other",
]


class ObservedMetricRecord(FrozenStrictModel):
    metric_id: IdentifierStr
    label: SafeLine300
    metric_kind: MetricSemanticKind
    value: float | int | bool | str | None = None
    unit: str | None = Field(default=None, max_length=32)
    comparability_scope: IdentifierStr
    is_financial_cost: bool = False
    provenance: EmpiricalProvenance

    @field_validator("unit")
    @classmethod
    def validate_unit(cls, value: str | None) -> str | None:
        if value is not None and not is_known_unit(value):
            raise ValueError(f"Unknown observed metric unit: '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_metric_invariants(self) -> "ObservedMetricRecord":
        is_cost = self.is_financial_cost or self.metric_kind == "financial_cost"
        validate_provenance_value_invariant(
            self.value,
            self.provenance,
            context=f"observed_metric:{self.metric_id}",
            is_financial_cost=is_cost,
        )
        return self


class ObservedEventStep(FrozenStrictModel):
    step_id: IdentifierStr
    order_index: int = Field(ge=1)
    label: SafeLine300
    component_id: IdentifierStr | None = None
    expected_dimension: str | None = None
    expected_state: str | None = None
    offset_seconds: float | None = Field(default=None, ge=0)
    provenance: EmpiricalProvenance


class VariantObservedResults(FrozenStrictModel):
    variant_id: IdentifierStr
    comparability_scope: IdentifierStr
    observation_window: ObservationTimeWindow
    component_observations: tuple[ObservedComponentOutcome, ...] = ()
    observed_metrics: tuple[ObservedMetricRecord, ...] = ()
    observed_event_sequence: tuple[ObservedEventStep, ...] = ()

    @model_validator(mode="after")
    def validate_unique_ids(self) -> "VariantObservedResults":
        comp_ids = [c.component_id for c in self.component_observations]
        if len(comp_ids) != len(set(comp_ids)):
            raise ValueError(f"Duplicate component_id in observed_results for variant '{self.variant_id}'.")
        metric_ids = [m.metric_id for m in self.observed_metrics]
        if len(metric_ids) != len(set(metric_ids)):
            raise ValueError(f"Duplicate metric_id in observed_results for variant '{self.variant_id}'.")
        return self


class ObservedResultsDocument(FrozenStrictModel):
    case_id: CaseIdStr
    variant_observations: tuple[VariantObservedResults, ...] = Field(min_length=1)


# ==================== validation_contract.yaml ====================


class ValidationCheckSpec(FrozenStrictModel):
    check_id: IdentifierStr
    variant_id: IdentifierStr
    run_id: IdentifierStr
    title: SafeLine300
    metric_type: Literal[
        "component_classification",
        "final_state_agreement",
        "event_order_agreement",
        "propagation_scope",
        "weighted_blast_radius",
        "rto_rpo",
        "service_availability",
        "failover_effectiveness",
        "quantitative_error",
        "cycle_detection",
        "before_after_comparison",
        "unsupported_capability",
    ]
    observed_metric_id: IdentifierStr | None = None
    target_component_ids: tuple[IdentifierStr, ...] = ()
    predicted_source: str = Field(min_length=1, max_length=120)
    predicted_semantic_kind: MetricSemanticKind
    expected_unit: str | None = Field(default=None, max_length=32)
    absolute_tolerance: float | None = Field(default=None, ge=0)
    relative_tolerance_pct: float | None = Field(default=None, ge=0, le=1000)
    match_threshold: float | None = Field(default=None, ge=0, le=1)
    partial_threshold: float | None = Field(default=None, ge=0, le=1)
    required_capabilities: tuple[IdentifierStr, ...] = ()
    engine_supported: bool = True
    unsupported_reason: SafeText4000 | None = None
    comparability_scope: IdentifierStr = "default"
    compare_with_variant_id: IdentifierStr | None = None
    compare_with_run_id: IdentifierStr | None = None
    compare_with_metric_id: IdentifierStr | None = None
    input_tautology_keys: tuple[IdentifierStr, ...] = ()
    hard_regression_gate: bool = False
    hard_regression_expected_statuses: tuple[EmpiricalCheckStatus, ...] = (EmpiricalCheckStatus.MATCH,)
    rationale: SafeText4000

    @field_validator("expected_unit")
    @classmethod
    def validate_expected_unit(cls, value: str | None) -> str | None:
        if value is not None and not is_known_unit(value):
            raise ValueError(f"Unknown expected_unit: '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_thresholds(self) -> "ValidationCheckSpec":
        if (
            self.match_threshold is not None
            and self.partial_threshold is not None
            and self.partial_threshold > self.match_threshold
        ):
            raise ValueError("partial_threshold cannot exceed match_threshold.")
        if not self.engine_supported and not self.unsupported_reason:
            raise ValueError("Checks with engine_supported=False must supply unsupported_reason.")
        return self


class ValidationContractDocument(FrozenStrictModel):
    case_id: CaseIdStr
    contract_version: SemVerStr = "1.0.0"
    engine_compatibility_version: str = Field(default=">=0.3.0-rc.1", min_length=1, max_length=64)
    checks: tuple[ValidationCheckSpec, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_unique_checks(self) -> "ValidationContractDocument":
        ids = [c.check_id for c in self.checks]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate check_id in validation_contract.yaml.")
        return self


# ==================== Assembled Case Study Bundle & Backlog ====================


class CaseStudyBundle(FrozenStrictModel):
    """Fully validated, immutable historical case study package loaded from disk."""

    metadata: CaseMetadata
    sources: CaseSourcesDocument
    assumptions: CaseAssumptionsDocument
    scenario: CaseScenarioDocument
    observed_results: ObservedResultsDocument
    validation_contract: ValidationContractDocument
    architectures: dict[str, Model]
    readme_markdown: str = ""
    bundle_digest: str = Field(min_length=64, max_length=64)

    def get_architecture(self, variant_id: str) -> Model:
        if variant_id not in self.architectures:
            raise KeyError(f"Unknown architecture variant '{variant_id}' in case '{self.metadata.id}'.")
        return self.architectures[variant_id]


class BacklogCaseAssessment(FrozenStrictModel):
    id: CaseIdStr
    title: SafeLine300
    organization: SafeLine300
    incident_year: int = Field(ge=1990, le=2035)
    source_url: str = Field(min_length=8, max_length=500)
    priority: Literal["P1", "P2", "P3"]
    feasibility: Literal["high", "medium_high", "medium", "low_medium", "low", "very_low"]
    current_engine_support: Literal["PARTIALLY_SUPPORTED", "UNSUPPORTED"]
    modelable_aspects: tuple[SafeLine300, ...] = Field(min_length=1)
    missing_domain_contracts: tuple[SafeLine300, ...] = Field(min_length=1)
    rationale: SafeText4000

    @field_validator("source_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return validate_safe_http_url(value)


class BacklogCatalogDocument(FrozenStrictModel):
    catalog_version: SemVerStr = "1.0.0"
    cases: tuple[BacklogCaseAssessment, ...] = Field(min_length=1)
