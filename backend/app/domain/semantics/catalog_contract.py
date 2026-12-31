"""Unified CatalogDefinitionEnvelope, 4-dimension status governance, and strict rule/signal schemas (INFRA-97 / SIM-SEM-13,15)."""
from __future__ import annotations

from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.core.security import validate_safe_multiline_text, validate_safe_single_line_text
from app.domain.semantics.domain_model import (
    DefinitionCategory,
    SafeNotes,
    SafeShortStr,
    SemanticId,
    SemanticStrictModel,
    TransitionRuleDescriptor,
)

_SAFE_LINE_PATTERN = r"^[^\x00-\x1f\x7f-\x9f]+$"

SemVerStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$"),
]
PropKeyStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z][a-zA-Z0-9_.:-]{0,79}$"),
]
RelTypeKeyStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[A-Z][A-Z0-9_]{0,59}$"),
]
SafeTitle300 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=3, max_length=300, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeLineItem = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeText2000 = Annotated[
    str,
    Field(max_length=2000),
    AfterValidator(validate_safe_multiline_text),
]


class ValidationStatusPromotionError(ValueError):
    """Raised when an invalid or unverified validation_status promotion is attempted."""


class CatalogOverrideError(ValueError):
    """Raised when a user-defined definition attempts to override a built-in global definition."""


class LifecycleStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    RETIRED = "retired"


class DefinitionScope(str, Enum):
    GLOBAL = "global"
    PROJECT = "project"
    PRIVATE = "private"


class SchemaComplianceStatus(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    DEPRECATED = "DEPRECATED"
    INCOMPATIBLE = "INCOMPATIBLE"


class SimulationSupportStatus(str, Enum):
    NOT_SUPPORTED = "NOT_SUPPORTED"
    DETECTION_ONLY = "DETECTION_ONLY"
    SIMULATION_SUPPORTED = "SIMULATION_SUPPORTED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"


class DefinitionValidationStatus(str, Enum):
    UNVALIDATED = "UNVALIDATED"
    SCHEMA_VALIDATED = "SCHEMA_VALIDATED"
    REFERENCE_TESTED = "REFERENCE_TESTED"
    EXPERIMENTALLY_VALIDATED = "EXPERIMENTALLY_VALIDATED"


class DefinitionSource(str, Enum):
    BUILT_IN = "BUILT_IN"
    USER_DEFINED = "USER_DEFINED"
    IMPORTED = "IMPORTED"
    EXTERNAL_SOURCE = "EXTERNAL_SOURCE"


# ==================== Strict Schemas for Control property_signals & ThreatRule conditions ====================


class ComponentMinPropSignal(SemanticStrictModel):
    field: PropKeyStr
    min_value: int | float


class ComponentEqPropSignal(SemanticStrictModel):
    field: PropKeyStr
    value: str | int | float | bool


class RelationPropInSignal(SemanticStrictModel):
    field: PropKeyStr
    values: list[str | int | float | bool] | None = Field(default=None, min_length=1, max_length=50)
    implemented_values: list[str | int | float | bool] | None = Field(default=None, min_length=1, max_length=50)
    missing_values: list[str | int | float | bool] | None = Field(default=None, min_length=1, max_length=50)

    @model_validator(mode="after")
    def require_value_list(self) -> "RelationPropInSignal":
        if not (self.values or self.implemented_values):
            raise ValueError("relation_prop_in requires 'values' or 'implemented_values'.")
        return self


class ControlPropertySignalsSchema(SemanticStrictModel):
    """Strict Pydantic schema for ControlDefinition.property_signals rejecting invalid keys or types with 422."""

    component_bool_prop: PropKeyStr | None = None
    component_bool_false_prop: PropKeyStr | None = None
    component_min_prop: ComponentMinPropSignal | None = None
    component_eq_prop: ComponentEqPropSignal | None = None
    relation_bool_prop: PropKeyStr | None = None
    relation_eq_prop: ComponentEqPropSignal | None = None
    relation_prop_in: RelationPropInSignal | None = None
    relation_props_in: list[RelationPropInSignal] | None = Field(default=None, min_length=1, max_length=20)
    relation_functions: list[PropKeyStr] | None = Field(default=None, max_length=30)
    neighbor_rel_types: list[RelTypeKeyStr] | None = Field(default=None, max_length=20)
    neighbor_type_keys: list[PropKeyStr] | None = Field(default=None, max_length=50)
    no_active_misconfigs: bool | None = None
    architecture_has_category: list[SafeShortStr] | None = Field(default=None, max_length=30)
    architecture_has_type_keys: list[PropKeyStr] | None = Field(default=None, max_length=50)


_FINDING_STATUSES = Literal[
    "potential",
    "needs_verification",
    "confirmed",
    "mitigated",
    "accepted_risk",
]

_TRIGGER_KINDS = Literal[
    "always_when_selected",
    "arch_missing_backup",
    "arch_missing_category",
    "boundary_dmz_to_data_direct",
    "boundary_missing_firewall",
    "cross_blueprint_flow_check",
    "cve_present",
    "data_flow_boundary_check",
    "misconfig_present",
    "missing_neighbor_rel",
    "numeric_lt",
    "potential_unless_mitigated",
    "property_check",
    "property_in",
    "property_nonempty",
    "rel_auth_check",
    "rel_edge_protection_check",
    "rel_encryption_check",
]

_ALLOWED_FIELDS_BY_TRIGGER_KIND: dict[str, frozenset[str]] = {
    "always_when_selected": frozenset({"kind", "status"}),
    "arch_missing_backup": frozenset({"kind"}),
    "arch_missing_category": frozenset({"kind", "required_categories", "required_type_keys"}),
    "boundary_dmz_to_data_direct": frozenset({"kind"}),
    "boundary_missing_firewall": frozenset({"kind"}),
    "cross_blueprint_flow_check": frozenset({"kind"}),
    "cve_present": frozenset({"kind", "min_cvss"}),
    "data_flow_boundary_check": frozenset({"kind"}),
    "misconfig_present": frozenset({"kind"}),
    "missing_neighbor_rel": frozenset({"kind", "rel_types", "missing_status"}),
    "numeric_lt": frozenset({"kind", "field", "threshold", "missing_status", "safe_status"}),
    "potential_unless_mitigated": frozenset({"kind", "default_status"}),
    "property_check": frozenset({"kind", "field", "unsafe_equals", "missing_status", "safe_status"}),
    "property_in": frozenset({"kind", "field", "unsafe_values", "safe_values", "missing_status"}),
    "property_nonempty": frozenset({"kind", "field", "missing_status", "safe_status"}),
    "rel_auth_check": frozenset({"kind"}),
    "rel_edge_protection_check": frozenset({"kind"}),
    "rel_encryption_check": frozenset({"kind"}),
}


class ThreatRuleTriggerConditionsSchema(SemanticStrictModel):
    """Strict Pydantic schema for ThreatRule.trigger_conditions preventing runtime KeyError/TypeError."""

    kind: _TRIGGER_KINDS
    field: PropKeyStr | None = None
    unsafe_equals: bool | str | int | float | None = None
    unsafe_values: list[str | int | float | bool] | None = Field(default=None, max_length=50)
    safe_values: list[str | int | float | bool] | None = Field(default=None, max_length=50)
    threshold: int | float | None = None
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    rel_types: list[RelTypeKeyStr] | None = Field(default=None, max_length=20)
    required_categories: list[SafeShortStr] | None = Field(default=None, max_length=30)
    required_type_keys: list[PropKeyStr] | None = Field(default=None, max_length=50)
    status: _FINDING_STATUSES | None = None
    default_status: _FINDING_STATUSES | None = None
    missing_status: _FINDING_STATUSES | None = None
    safe_status: _FINDING_STATUSES | None = None

    @model_validator(mode="after")
    def validate_kind_specific_fields(self) -> "ThreatRuleTriggerConditionsSchema":
        allowed = _ALLOWED_FIELDS_BY_TRIGGER_KIND[self.kind]
        provided = set(self.model_fields_set)
        disallowed = provided - allowed
        if disallowed:
            raise ValueError(
                f"Fields {sorted(disallowed)} are not permitted for trigger_conditions kind='{self.kind}'."
            )

        if self.kind == "property_check":
            if not self.field:
                raise ValueError("trigger_conditions kind='property_check' requires 'field'.")
            if self.unsafe_equals is None:
                raise ValueError("trigger_conditions kind='property_check' requires 'unsafe_equals'.")
        elif self.kind == "property_in":
            if not self.field:
                raise ValueError("trigger_conditions kind='property_in' requires 'field'.")
            if not (self.unsafe_values or self.safe_values):
                raise ValueError(
                    "trigger_conditions kind='property_in' requires 'unsafe_values' or 'safe_values'."
                )
        elif self.kind == "property_nonempty":
            if not self.field:
                raise ValueError("trigger_conditions kind='property_nonempty' requires 'field'.")
        elif self.kind == "numeric_lt":
            if not self.field:
                raise ValueError("trigger_conditions kind='numeric_lt' requires 'field'.")
            if self.threshold is None:
                raise ValueError("trigger_conditions kind='numeric_lt' requires numeric 'threshold'.")
        elif self.kind == "missing_neighbor_rel":
            if not self.rel_types:
                raise ValueError("trigger_conditions kind='missing_neighbor_rel' requires non-empty 'rel_types'.")
        elif self.kind == "arch_missing_category":
            if not (self.required_categories or self.required_type_keys):
                raise ValueError(
                    "trigger_conditions kind='arch_missing_category' requires 'required_categories' or 'required_type_keys'."
                )
        return self


class ThreatRuleTargetSelectorSchema(SemanticStrictModel):
    """Strict schema for ThreatRule.target_selector."""

    include_internal: bool | None = None
    only_internal: bool | None = None
    categories: list[SafeShortStr] | None = Field(default=None, max_length=30)
    exclude_categories: list[SafeShortStr] | None = Field(default=None, max_length=30)
    type_keys: list[PropKeyStr] | None = Field(default=None, max_length=60)
    type_keys_extra: list[PropKeyStr] | None = Field(default=None, max_length=60)
    type_keys_if_internal: list[PropKeyStr] | None = Field(default=None, max_length=60)
    exclude_type_keys: list[PropKeyStr] | None = Field(default=None, max_length=60)
    rel_types: list[RelTypeKeyStr] | None = Field(default=None, max_length=20)
    boundary_types: list[SafeShortStr] | None = Field(default=None, max_length=20)
    context_requires: dict[str, bool | str | int | float] | None = None
    cross_blueprint: bool | None = None
    crosses_trust_boundary: bool | None = None
    min_components: int | None = Field(default=None, ge=1, le=2000)
    or_sensitive_data: bool | None = None
    requires_any_category: list[SafeShortStr] | None = Field(default=None, max_length=30)
    requires_public_source: bool | None = None


class ThreatRuleRequiredInputSchema(SemanticStrictModel):
    field: PropKeyStr
    label: SafeLineItem


# ==================== Unified CatalogDefinitionEnvelope (5 categories via composition) ====================


class CatalogApplicability(SemanticStrictModel):
    categories: list[SafeShortStr] = Field(default_factory=list, max_length=40)
    type_keys: list[PropKeyStr] = Field(default_factory=list, max_length=100)
    product_keys: list[PropKeyStr] = Field(default_factory=list, max_length=100)
    scope_kinds: list[Literal["component", "relationship", "data_flow", "trust_boundary", "architecture_fragment"]] = Field(
        default_factory=list
    )
    exclude_type_keys: list[PropKeyStr] = Field(default_factory=list, max_length=100)


class VulnerabilityCatalogSpec(SemanticStrictModel):
    kind: Literal["vulnerability"] = "vulnerability"
    cve_id: SemanticId
    product_key: PropKeyStr
    affected_versions: str = Field(default="*", max_length=255)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    attack_vector: Literal["NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"] = "NETWORK"
    exploit_maturity: Literal["kev_active", "poc_public", "theoretical"] = "poc_public"
    cisa_kev: bool = False
    impact_types: list[str] = Field(default_factory=list, max_length=20)


class MisconfigurationCatalogSpec(SemanticStrictModel):
    kind: Literal["misconfiguration"] = "misconfiguration"
    code: SemanticId
    product_key: PropKeyStr
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    area: SafeShortStr = "Konfiguracja"
    impact_types: list[str] = Field(default_factory=list, max_length=20)
    auto_hint: str | None = Field(default=None, max_length=80)


class ThreatCatalogSpec(SemanticStrictModel):
    kind: Literal["threat"] = "threat"
    stride_category: Literal["S", "T", "R", "I", "D", "E"]
    default_likelihood: int = Field(default=3, ge=1, le=5)
    default_impact: int = Field(default=3, ge=1, le=5)
    scope_kinds: list[Literal["component", "relationship", "data_flow", "trust_boundary", "architecture_fragment"]] = Field(
        default_factory=lambda: ["component"]
    )


class ControlCatalogSpec(SemanticStrictModel):
    kind: Literal["control"] = "control"
    control_class: Literal[
        "preventive",
        "detective",
        "corrective",
        "deterrent",
        "recovery",
        "compensating",
        "containment",
    ] = "preventive"
    layer: Literal["network", "identity", "application", "data", "platform", "ops"] = "application"
    mitigates_threats: list[SemanticId] = Field(default_factory=list)
    property_signals: ControlPropertySignalsSchema = Field(default_factory=ControlPropertySignalsSchema)
    verification_criteria: list[SafeLineItem] = Field(default_factory=list)
    risk_reduction_weight: float = Field(default=0.35, ge=0.0, le=1.0)


class FailureModeCatalogSpec(SemanticStrictModel):
    kind: Literal["failure_mode"] = "failure_mode"
    failure_domain: Literal[
        "physical",
        "os_process",
        "network",
        "data_storage",
        "application",
        "operational",
    ]
    activation_conditions: list[str] = Field(default_factory=list)
    affected_dimensions: list[str] = Field(default_factory=list)
    affected_capabilities: list[str] = Field(default_factory=list)
    recoverable: bool = True


CatalogCategorySpec = Annotated[
    VulnerabilityCatalogSpec
    | MisconfigurationCatalogSpec
    | ThreatCatalogSpec
    | ControlCatalogSpec
    | FailureModeCatalogSpec,
    Field(discriminator="kind"),
]


class CatalogDefinitionEnvelope(FrozenStrictModel):
    """Unified versioned contract for all 5 catalog definition categories (SIM-SEM-13, SIM-SEM-15).

    Pydantic validation can grant at most `validation_status=SCHEMA_VALIDATED`.
    Promotion to `REFERENCE_TESTED` or `EXPERIMENTALLY_VALIDATED` requires explicit verified evidence.
    """

    id: SemanticId
    name: SafeTitle300
    description: SafeNotes = ""
    category: DefinitionCategory
    subcategory: str = Field(default="general", min_length=1, max_length=80)

    schema_version: SemVerStr = "1.0.0"
    definition_version: SemVerStr = "1.0.0"
    lifecycle_status: LifecycleStatus = LifecycleStatus.ACTIVE

    scope: DefinitionScope = DefinitionScope.GLOBAL
    project_id: str | None = Field(default=None, max_length=36)
    owner_id: str | None = Field(default=None, max_length=80)

    # 4 orthogonal governance statuses
    schema_status: SchemaComplianceStatus = SchemaComplianceStatus.VALID
    simulation_support: SimulationSupportStatus = SimulationSupportStatus.DETECTION_ONLY
    validation_status: DefinitionValidationStatus = DefinitionValidationStatus.UNVALIDATED
    source: DefinitionSource = DefinitionSource.BUILT_IN

    sources: list[SafeLineItem] = Field(default_factory=list, max_length=50)
    applicability: CatalogApplicability = Field(default_factory=CatalogApplicability)
    required_properties: list[PropKeyStr] = Field(default_factory=list, max_length=60)
    related_standards: dict[str, list[str]] = Field(default_factory=dict)
    detection_rules: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    preconditions: list[str] = Field(default_factory=list, max_length=50)
    transition_rules: list[TransitionRuleDescriptor] = Field(default_factory=list, max_length=50)
    effects: list[str] = Field(default_factory=list, max_length=50)
    related_controls: list[SemanticId] = Field(default_factory=list, max_length=50)
    recommendations: list[SafeLineItem] = Field(default_factory=list, max_length=50)
    limitations: list[SafeLineItem] = Field(default_factory=list, max_length=50)
    reference_cases: list[SemanticId] = Field(default_factory=list, max_length=50)
    supported_model_types: list[SafeShortStr] = Field(default_factory=list, max_length=30)

    spec: CatalogCategorySpec

    @model_validator(mode="after")
    def validate_envelope_invariants(self) -> "CatalogDefinitionEnvelope":
        if self.spec.kind != self.category.value:
            raise ValueError(
                f"Envelope category '{self.category.value}' does not match spec.kind '{self.spec.kind}'."
            )

        # Scope boundary checks
        if self.scope == DefinitionScope.PROJECT and not self.project_id:
            raise ValueError("Definition with scope='project' requires project_id.")
        if self.scope == DefinitionScope.PRIVATE and not self.owner_id:
            raise ValueError("Definition with scope='private' requires owner_id.")
        if self.scope == DefinitionScope.GLOBAL and (self.project_id or self.owner_id):
            raise ValueError("Definition with scope='global' must not bind project_id or owner_id.")

        # Simulation support consistency: SIMULATION_SUPPORTED requires transition_rules or effects
        if (
            self.simulation_support == SimulationSupportStatus.SIMULATION_SUPPORTED
            and not (self.transition_rules or self.effects)
        ):
            raise ValueError(
                "Definitions marked SIMULATION_SUPPORTED require at least one transition_rule or effect."
            )
        return self


class ReferenceOracleEvidence(SemanticStrictModel):
    oracle_suite_id: SemanticId
    passed: bool
    passed_case_count: int = Field(ge=0)
    reference_case_ids: list[SemanticId] = Field(default_factory=list)


class ExperimentalLabEvidence(SemanticStrictModel):
    lab_protocol_id: SemanticId
    passed: bool
    topologies_verified: int = Field(ge=0)
    limitations_documented: bool = False


class HistoricalEmpiricalEvidence(SemanticStrictModel):
    """Complementary Level 5b empirical evidence derived from documented historical incidents (ADR-015).

    Does not replace ReferenceOracleEvidence (Layer 2) or ExperimentalLabEvidence (Level 5a).
    """

    benchmark_suite_id: SemanticId
    engine_version: str = Field(min_length=1, max_length=64)
    case_study_ids: list[SemanticId] = Field(default_factory=list)
    report_digest: str = Field(min_length=16, max_length=128)
    matched_checks: int = Field(default=0, ge=0)
    partial_match_checks: int = Field(default=0, ge=0)
    mismatched_checks: int = Field(default=0, ge=0)
    unsupported_checks: int = Field(default=0, ge=0)
    limitations_documented: bool = False


def validate_catalog_definition(
    payload: dict[str, Any],
    *,
    is_user_defined: bool = False,
) -> CatalogDefinitionEnvelope:
    """Parse and schema-validate a catalog definition via Pydantic.

    Enforces SIM-SEM-15:
    - Pydantic validation grants at most `SCHEMA_VALIDATED`, never `REFERENCE_TESTED` or `EXPERIMENTALLY_VALIDATED`.
    - User-defined definitions always receive `source=USER_DEFINED` and `validation_status=SCHEMA_VALIDATED`.
    """
    raw = dict(payload)
    requested_val = raw.get("validation_status")
    if requested_val in (
        DefinitionValidationStatus.REFERENCE_TESTED,
        DefinitionValidationStatus.REFERENCE_TESTED.value,
        DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED,
        DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED.value,
    ):
        raise ValidationStatusPromotionError(
            "Pydantic schema validation can grant at most SCHEMA_VALIDATED; "
            "REFERENCE_TESTED and EXPERIMENTALLY_VALIDATED require explicit verified promotion."
        )

    if is_user_defined:
        requested_source = raw.get("source")
        if requested_source not in (None, DefinitionSource.USER_DEFINED, DefinitionSource.USER_DEFINED.value):
            raise ValidationStatusPromotionError(
                "User-defined catalog entries must use source=USER_DEFINED."
            )
        raw["source"] = DefinitionSource.USER_DEFINED

    envelope = CatalogDefinitionEnvelope.model_validate(raw)
    target_val_status = (
        DefinitionValidationStatus.SCHEMA_VALIDATED
        if envelope.schema_status == SchemaComplianceStatus.VALID
        else DefinitionValidationStatus.UNVALIDATED
    )
    if envelope.validation_status == DefinitionValidationStatus.UNVALIDATED and target_val_status == DefinitionValidationStatus.SCHEMA_VALIDATED:
        envelope = envelope.model_copy(update={"validation_status": DefinitionValidationStatus.SCHEMA_VALIDATED})
    return envelope


def promote_validation_status(
    envelope: CatalogDefinitionEnvelope,
    target_status: DefinitionValidationStatus,
    *,
    reference_evidence: ReferenceOracleEvidence | None = None,
    experimental_evidence: ExperimentalLabEvidence | None = None,
) -> CatalogDefinitionEnvelope:
    """Enforce controlled promotion gates: UNVALIDATED -> SCHEMA_VALIDATED -> REFERENCE_TESTED -> EXPERIMENTALLY_VALIDATED."""
    if envelope.schema_status != SchemaComplianceStatus.VALID:
        raise ValidationStatusPromotionError("Cannot promote a definition whose schema_status is not VALID.")

    current = envelope.validation_status
    if target_status == DefinitionValidationStatus.SCHEMA_VALIDATED:
        if current not in (DefinitionValidationStatus.UNVALIDATED, DefinitionValidationStatus.SCHEMA_VALIDATED):
            raise ValidationStatusPromotionError(f"Cannot demote or jump from {current.value} to SCHEMA_VALIDATED.")
        return envelope.model_copy(update={"validation_status": DefinitionValidationStatus.SCHEMA_VALIDATED})

    if target_status == DefinitionValidationStatus.REFERENCE_TESTED:
        if current != DefinitionValidationStatus.SCHEMA_VALIDATED:
            raise ValidationStatusPromotionError(
                f"Promotion to REFERENCE_TESTED requires current status SCHEMA_VALIDATED (got {current.value})."
            )
        if envelope.simulation_support not in (
            SimulationSupportStatus.SIMULATION_SUPPORTED,
            SimulationSupportStatus.PARTIALLY_SUPPORTED,
        ):
            raise ValidationStatusPromotionError(
                "Promotion to REFERENCE_TESTED requires simulation_support to be SIMULATION_SUPPORTED or PARTIALLY_SUPPORTED."
            )
        if reference_evidence is None or not reference_evidence.passed or reference_evidence.passed_case_count < 1:
            raise ValidationStatusPromotionError(
                "Promotion to REFERENCE_TESTED requires passing ReferenceOracleEvidence with passed_case_count >= 1."
            )
        if not envelope.reference_cases:
            raise ValidationStatusPromotionError(
                "Promotion to REFERENCE_TESTED requires at least one declared reference_case on the definition."
            )
        return envelope.model_copy(update={"validation_status": DefinitionValidationStatus.REFERENCE_TESTED})

    if target_status == DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED:
        if current != DefinitionValidationStatus.REFERENCE_TESTED:
            raise ValidationStatusPromotionError(
                f"Promotion to EXPERIMENTALLY_VALIDATED requires current status REFERENCE_TESTED (got {current.value})."
            )
        if (
            experimental_evidence is None
            or not experimental_evidence.passed
            or experimental_evidence.topologies_verified < 1
            or not experimental_evidence.limitations_documented
        ):
            raise ValidationStatusPromotionError(
                "Promotion to EXPERIMENTALLY_VALIDATED requires passing ExperimentalLabEvidence with documented limitations."
            )
        return envelope.model_copy(update={"validation_status": DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED})

    raise ValidationStatusPromotionError(f"Unsupported promotion target: {target_status.value}")


class CatalogRegistryGuard:
    """In-memory scoped catalog guard ensuring user definitions never implicitly modify built-in globals."""

    def __init__(self) -> None:
        self._builtin_global: dict[tuple[DefinitionCategory, str], CatalogDefinitionEnvelope] = {}
        self._scoped: dict[tuple[DefinitionCategory, str, DefinitionScope, str | None, str | None], CatalogDefinitionEnvelope] = {}

    def register_builtin(self, envelope: CatalogDefinitionEnvelope) -> CatalogDefinitionEnvelope:
        if envelope.source != DefinitionSource.BUILT_IN or envelope.scope != DefinitionScope.GLOBAL:
            raise CatalogOverrideError("Built-in registrations require source=BUILT_IN and scope=global.")
        self._builtin_global[(envelope.category, envelope.id)] = envelope
        return envelope

    def register_user_definition(self, payload: dict[str, Any]) -> CatalogDefinitionEnvelope:
        envelope = validate_catalog_definition(payload, is_user_defined=True)
        if (envelope.category, envelope.id) in self._builtin_global:
            raise CatalogOverrideError(
                f"User-defined definition '{envelope.id}' cannot implicitly override built-in global definition."
            )
        key = (envelope.category, envelope.id, envelope.scope, envelope.project_id, envelope.owner_id)
        if key in self._scoped:
            raise CatalogOverrideError(f"Definition '{envelope.id}' already exists in this scope.")
        self._scoped[key] = envelope
        return envelope

    def resolve(
        self,
        category: DefinitionCategory,
        definition_id: str,
        *,
        project_id: str | None = None,
        owner_id: str | None = None,
    ) -> CatalogDefinitionEnvelope | None:
        if owner_id:
            found = self._scoped.get((category, definition_id, DefinitionScope.PRIVATE, None, owner_id))
            if found is not None:
                return found
        if project_id:
            found = self._scoped.get((category, definition_id, DefinitionScope.PROJECT, project_id, None))
            if found is not None:
                return found
        found_global = self._scoped.get((category, definition_id, DefinitionScope.GLOBAL, None, None))
        if found_global is not None:
            return found_global
        return self._builtin_global.get((category, definition_id))
