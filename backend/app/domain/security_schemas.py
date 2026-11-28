"""Pydantic v2 request/response schemas for Security & Threat Modeling."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.core.security import reject_control_chars, validate_safe_http_url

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


class ThreatDefinitionCreate(BaseModel):
    id: str = Field(min_length=3, max_length=80)
    stride_category: StrideCategory
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(default="", max_length=4000)
    scope_kinds: list[ScopeKind] = Field(default_factory=lambda: ["component"])
    default_likelihood: int = Field(default=3, ge=1, le=5)
    default_impact: int = Field(default=3, ge=1, le=5)
    mappings: dict[str, list[str]] = Field(default_factory=dict)


class ControlDefinitionCreate(BaseModel):
    id: str = Field(min_length=3, max_length=80)
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(default="", max_length=4000)
    control_type: Literal["preventive", "detective", "corrective", "deterrent"] = "preventive"
    layer: Literal["network", "identity", "application", "data", "platform", "ops"] = "application"
    mitigates_threats: list[str] = Field(default_factory=list)
    mappings: dict[str, list[str]] = Field(default_factory=dict)
    property_signals: dict[str, Any] = Field(default_factory=dict)
    verification_criteria: list[str] = Field(default_factory=list)
    effort_level: Literal["low", "medium", "high"] = "medium"
    estimated_cost_pln: float = Field(default=0.0, ge=0.0)
    risk_reduction_weight: float = Field(default=0.35, ge=0.0, le=1.0)


class ThreatRuleCreate(BaseModel):
    id: str = Field(min_length=3, max_length=80)
    threat_id: str = Field(min_length=3, max_length=80)
    scope_kind: ScopeKind = "component"
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(default="", max_length=4000)
    enabled: bool = True
    target_selector: dict[str, Any] = Field(default_factory=dict)
    required_inputs: list[dict[str, Any]] = Field(default_factory=list)
    trigger_conditions: dict[str, Any] = Field(default_factory=dict)
    mitigating_control_ids: list[str] = Field(default_factory=list)
    recommendation_template: dict[str, Any] = Field(default_factory=dict)
    likelihood_base: int = Field(default=3, ge=1, le=5)
    impact_base: int = Field(default=3, ge=1, le=5)


class RunAssessmentRequest(BaseModel):
    snapshot_id: str | None = None
    include_internal_resources: bool = True
    component_ids: list[str] | None = None
    boundary_id: str | None = None
    created_by: str = Field(default="analyst", max_length=80)


class ManualFindingCreate(BaseModel):
    assessment_id: str | None = None
    threat_id: str = Field(min_length=3, max_length=80)
    scope_kind: ScopeKind = "component"
    target_component_id: str | None = Field(default=None, max_length=80)
    target_relationship_id: str | None = Field(default=None, max_length=80)
    target_boundary_id: str | None = Field(default=None, max_length=36)
    affected_component_ids: list[str] = Field(default_factory=list)
    status: FindingStatus = "confirmed"
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=4, ge=1, le=5)
    title: str | None = Field(default=None, max_length=300)
    rationale: str = Field(default="", max_length=4000)
    triage_note: str = Field(default="", max_length=2000)
    created_by: str = Field(default="analyst", max_length=80)


class FindingTriageUpdate(BaseModel):
    status: FindingStatus
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)
    triage_note: str = Field(default="", max_length=2000)
    updated_by: str = Field(default="analyst", max_length=80)


class TrustBoundaryCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    boundary_type: BoundaryType = "custom"
    zone_key: str | None = Field(default=None, max_length=80)
    member_component_ids: list[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=2000)


class TrustBoundaryUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    boundary_type: BoundaryType | None = None
    zone_key: str | None = Field(default=None, max_length=80)
    member_component_ids: list[str] | None = None
    description: str | None = Field(default=None, max_length=2000)


class ControlInstanceCreate(BaseModel):
    control_id: str = Field(min_length=3, max_length=80)
    scope_kind: ControlScopeKind = "component"
    target_id: str | None = Field(default=None, max_length=120)
    status: ControlStatus = "implemented"
    source: Literal["model_property", "relationship_function", "discovery", "manual"] = "manual"
    source_detail: str = Field(default="", max_length=1000)
    effectiveness: float = Field(default=0.85, ge=0.0, le=1.0)
    notes: str = Field(default="", max_length=2000)


class ControlInstanceUpdate(BaseModel):
    status: ControlStatus | None = None
    effectiveness: float | None = Field(default=None, ge=0.0, le=1.0)
    notes: str | None = Field(default=None, max_length=2000)
    source_detail: str | None = Field(default=None, max_length=1000)


class RecommendationUpdate(BaseModel):
    status: RecommendationStatus
    priority: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None


class EvidenceCreate(BaseModel):
    finding_id: str | None = Field(default=None, max_length=36)
    control_instance_id: str | None = Field(default=None, max_length=36)
    component_id: str | None = Field(default=None, max_length=80)
    evidence_type: EvidenceType = "manual_note"
    title: str = Field(min_length=2, max_length=240)
    source: str = Field(default="manual", max_length=120)
    reference_url: str = Field(default="", max_length=1000)
    content_excerpt: str = Field(default="", max_length=8000)
    collected_by: str = Field(default="analyst", max_length=80)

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
    title: str = Field(min_length=2, max_length=240)
    test_method: VerificationTestMethod = "config_audit"
    expected_result: str = Field(default="", max_length=4000)


class VerificationTestUpdate(BaseModel):
    status: VerificationTestStatus
    result_notes: str = Field(default="", max_length=4000)
    executed_by: str = Field(default="analyst", max_length=80)


class ControlOverrideItem(BaseModel):
    control_id: str = Field(min_length=3, max_length=80)
    scope_kind: ControlScopeKind = "twin"
    target_id: str | None = None
    status: ControlStatus = "implemented"
    effectiveness: float = Field(default=0.9, ge=0.0, le=1.0)


class SimulateControlsRequest(BaseModel):
    overrides: list[ControlOverrideItem] = Field(default_factory=list)


class GenerateReportRequest(BaseModel):
    assessment_id: str | None = None
    title: str | None = Field(default=None, max_length=240)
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
