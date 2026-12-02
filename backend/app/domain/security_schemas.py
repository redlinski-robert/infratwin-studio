"""Pydantic v2 request/response schemas for Security & Threat Modeling."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from app.core.security import (
    reject_control_chars,
    validate_safe_http_url,
    validate_safe_multiline_text,
    validate_safe_single_line_text,
)
from app.domain.semantics.catalog_contract import (
    ControlPropertySignalsSchema,
    ThreatRuleRequiredInputSchema,
    ThreatRuleTargetSelectorSchema,
    ThreatRuleTriggerConditionsSchema,
)

_SAFE_LINE_PATTERN = r"^[^\x00-\x1f\x7f-\x9f]+$"

CatalogId = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,79}$"),
]
ZoneKeyStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$"),
]
SafeTitle300 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=3, max_length=300, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeOptionalTitle300 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeTitle240 = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=2, max_length=240, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeBoundaryName = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=2, max_length=160, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeActorLabel = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=80, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeSourceLabel = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeLineItem = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeText1000 = Annotated[str, Field(max_length=1000), AfterValidator(validate_safe_multiline_text)]
SafeText2000 = Annotated[str, Field(max_length=2000), AfterValidator(validate_safe_multiline_text)]
SafeText4000 = Annotated[str, Field(max_length=4000), AfterValidator(validate_safe_multiline_text)]
SafeText8000 = Annotated[str, Field(max_length=8000), AfterValidator(validate_safe_multiline_text)]

StrideCategory = Literal["S", "T", "R", "I", "D", "E"]
ScopeKind = Literal["component", "relationship", "data_flow", "trust_boundary", "architecture_fragment"]
FindingStatus = Literal["potential", "needs_verification", "confirmed", "mitigated", "accepted_risk"]
ControlStatus = Literal["implemented", "partial", "planned", "missing", "unknown", "not_applicable"]
ControlScopeKind = Literal["component", "relationship", "trust_boundary", "twin"]
BoundaryType = Literal["internet_dmz", "app_internal", "data_restricted", "management", "blueprint_isolation", "custom"]
RecommendationStatus = Literal["open", "in_progress", "verified", "dismissed"]
EvidenceType = Literal["manual_note", "config_extract", "discovery_output", "ticket_ref", "audit_artifact"]
VerificationTestMethod = Literal["config_audit", "automated_scan", "pentest", "architecture_review", "gameday"]
VerificationTestStatus = Literal["not_run", "passed", "failed", "blocked"]
ReportExportFormat = Literal["markdown", "html", "json", "csv"]


class _CatalogScopeGovernanceMixin(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    scope: Literal["global", "project", "private"] = "global"
    project_id: str | None = Field(default=None, max_length=36)
    owner_id: str | None = Field(default=None, max_length=80)
    source: Literal["USER_DEFINED"] = "USER_DEFINED"
    validation_status: Literal["UNVALIDATED", "SCHEMA_VALIDATED"] = "SCHEMA_VALIDATED"

    @model_validator(mode="after")
    def validate_scope_binding(self) -> "_CatalogScopeGovernanceMixin":
        if self.scope == "project" and not self.project_id:
            raise ValueError("Custom catalog definition with scope='project' requires project_id.")
        if self.scope == "private" and not self.owner_id:
            raise ValueError("Custom catalog definition with scope='private' requires owner_id.")
        if self.scope == "global" and (self.project_id or self.owner_id):
            raise ValueError("Catalog definition with scope='global' must not specify project_id or owner_id.")
        return self


class ThreatDefinitionCreate(_CatalogScopeGovernanceMixin):
    id: CatalogId
    stride_category: StrideCategory
    title: SafeTitle300
    description: SafeText4000 = ""
    scope_kinds: list[ScopeKind] = Field(default_factory=lambda: ["component"])
    default_likelihood: int = Field(default=3, ge=1, le=5)
    default_impact: int = Field(default=3, ge=1, le=5)
    mappings: dict[str, list[str]] = Field(default_factory=dict)


class ControlDefinitionCreate(_CatalogScopeGovernanceMixin):
    id: CatalogId
    title: SafeTitle300
    description: SafeText4000 = ""
    control_type: Literal[
        "preventive",
        "detective",
        "corrective",
        "deterrent",
        "recovery",
        "containment",
        "compensating",
    ] = "preventive"
    layer: Literal["network", "identity", "application", "data", "platform", "ops"] = "application"
    mitigates_threats: list[CatalogId] = Field(default_factory=list)
    mappings: dict[str, list[str]] = Field(default_factory=dict)
    property_signals: dict[str, Any] = Field(default_factory=dict)
    verification_criteria: list[SafeLineItem] = Field(default_factory=list)
    effort_level: Literal["low", "medium", "high"] = "medium"
    estimated_cost_pln: float = Field(default=0.0, ge=0.0)
    risk_reduction_weight: float = Field(default=0.35, ge=0.0, le=1.0)

    @field_validator("property_signals")
    @classmethod
    def validate_property_signals_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("property_signals must be an object.")
        if not value:
            return {}
        parsed = ControlPropertySignalsSchema.model_validate(value)
        return parsed.model_dump(exclude_none=True)


class ThreatRuleCreate(_CatalogScopeGovernanceMixin):
    id: CatalogId
    threat_id: CatalogId
    scope_kind: ScopeKind = "component"
    title: SafeTitle300
    description: SafeText4000 = ""
    enabled: bool = True
    target_selector: dict[str, Any] = Field(default_factory=dict)
    required_inputs: list[dict[str, Any]] = Field(default_factory=list)
    trigger_conditions: dict[str, Any] = Field(default_factory=dict)
    mitigating_control_ids: list[CatalogId] = Field(default_factory=list)
    recommendation_template: dict[str, Any] = Field(default_factory=dict)
    likelihood_base: int = Field(default=3, ge=1, le=5)
    impact_base: int = Field(default=3, ge=1, le=5)

    @field_validator("target_selector")
    @classmethod
    def validate_target_selector_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("target_selector must be an object.")
        if not value:
            return {}
        parsed = ThreatRuleTargetSelectorSchema.model_validate(value)
        return parsed.model_dump(exclude_none=True)

    @field_validator("required_inputs")
    @classmethod
    def validate_required_inputs_schema(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not isinstance(value, list):
            raise ValueError("required_inputs must be a list of objects.")
        return [ThreatRuleRequiredInputSchema.model_validate(item).model_dump() for item in value]

    @field_validator("trigger_conditions")
    @classmethod
    def validate_trigger_conditions_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("trigger_conditions must be an object.")
        if not value:
            return {}
        parsed = ThreatRuleTriggerConditionsSchema.model_validate(value)
        return parsed.model_dump(exclude_none=True)


class RunAssessmentRequest(BaseModel):
    snapshot_id: str | None = None
    include_internal_resources: bool = True
    component_ids: list[str] | None = None
    boundary_id: str | None = None
    created_by: SafeActorLabel = "analyst"


class ManualFindingCreate(BaseModel):
    assessment_id: str | None = None
    threat_id: CatalogId
    scope_kind: ScopeKind = "component"
    target_component_id: str | None = Field(default=None, max_length=80)
    target_relationship_id: str | None = Field(default=None, max_length=80)
    target_boundary_id: str | None = Field(default=None, max_length=36)
    affected_component_ids: list[str] = Field(default_factory=list)
    status: FindingStatus = "confirmed"
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=4, ge=1, le=5)
    title: SafeOptionalTitle300 | None = None
    rationale: SafeText4000 = ""
    triage_note: SafeText2000 = ""
    created_by: SafeActorLabel = "analyst"


class FindingTriageUpdate(BaseModel):
    status: FindingStatus
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)
    triage_note: SafeText2000 = ""
    updated_by: SafeActorLabel = "analyst"


class TrustBoundaryCreate(BaseModel):
    name: SafeBoundaryName
    boundary_type: BoundaryType = "custom"
    zone_key: ZoneKeyStr | None = None
    member_component_ids: list[str] = Field(default_factory=list)
    description: SafeText2000 = ""


class TrustBoundaryUpdate(BaseModel):
    name: SafeBoundaryName | None = None
    boundary_type: BoundaryType | None = None
    zone_key: ZoneKeyStr | None = None
    member_component_ids: list[str] | None = None
    description: SafeText2000 | None = None


class ControlInstanceCreate(BaseModel):
    control_id: CatalogId
    scope_kind: ControlScopeKind = "component"
    target_id: str | None = Field(default=None, max_length=120)
    status: ControlStatus = "implemented"
    source: Literal["model_property", "relationship_function", "discovery", "manual"] = "manual"
    source_detail: SafeText1000 = ""
    effectiveness: float = Field(default=0.85, ge=0.0, le=1.0)
    notes: SafeText2000 = ""


class ControlInstanceUpdate(BaseModel):
    status: ControlStatus | None = None
    effectiveness: float | None = Field(default=None, ge=0.0, le=1.0)
    notes: SafeText2000 | None = None
    source_detail: SafeText1000 | None = None


class RecommendationUpdate(BaseModel):
    status: RecommendationStatus
    priority: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None


class EvidenceCreate(BaseModel):
    finding_id: str | None = Field(default=None, max_length=36)
    control_instance_id: str | None = Field(default=None, max_length=36)
    component_id: str | None = Field(default=None, max_length=80)
    evidence_type: EvidenceType = "manual_note"
    title: SafeTitle240
    source: SafeSourceLabel = "manual"
    reference_url: str = Field(default="", max_length=1000)
    content_excerpt: SafeText8000 = ""
    collected_by: SafeActorLabel = "analyst"

    @field_validator("reference_url")
    @classmethod
    def check_reference_url(cls, v: str) -> str:
        s = (v or "").strip()
        if not s:
            return ""
        return validate_safe_http_url(s, field_name="reference_url", max_length=1000)


class VerificationTestCreate(BaseModel):
    recommendation_id: str | None = Field(default=None, max_length=36)
    finding_id: str | None = Field(default=None, max_length=36)
    control_instance_id: str | None = Field(default=None, max_length=36)
    title: SafeTitle240
    test_method: VerificationTestMethod = "config_audit"
    expected_result: SafeText4000 = ""


class VerificationTestUpdate(BaseModel):
    status: VerificationTestStatus
    result_notes: SafeText4000 = ""
    executed_by: SafeActorLabel = "analyst"


class ControlOverrideItem(BaseModel):
    control_id: CatalogId
    scope_kind: ControlScopeKind = "twin"
    target_id: str | None = None
    status: ControlStatus = "implemented"
    effectiveness: float = Field(default=0.9, ge=0.0, le=1.0)


class SimulateControlsRequest(BaseModel):
    overrides: list[ControlOverrideItem] = Field(default_factory=list)


class GenerateReportRequest(BaseModel):
    assessment_id: str | None = None
    title: SafeTitle240 | None = None
    export_format: ReportExportFormat = "markdown"
    sections: list[str] = Field(
        default_factory=lambda: [
            "executive_summary",
            "scope_and_architecture",
            "threat_diagram",
            "findings_register",
            "needs_verification",
            "recommendations",
            "controls_coverage",
            "evidences_and_tests",
            "audit_metadata",
        ]
    )
    include_internal_resources: bool = True
    component_ids: list[str] | None = None
    boundary_id: str | None = None
    stride_filter: list[StrideCategory] | None = None
    status_filter: list[FindingStatus] | None = None
    include_ai_summary: bool = False
    ai_provider: Literal["local", "gemini", "openai", "ollama"] = "local"
    ai_api_key: str | None = None
    ai_base_url: str | None = None
    ai_llm_model: str | None = None


class AiExplainFindingRequest(BaseModel):
    provider: Literal["local", "gemini", "openai", "ollama"] = "local"
    api_key: str | None = None
    base_url: str | None = None
    llm_model: str | None = None

    @field_validator("api_key", "llm_model")
    @classmethod
    def check_no_ctrl(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return reject_control_chars(v, "ai_param")
