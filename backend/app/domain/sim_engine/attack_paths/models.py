"""Unified AttackPath domain models, search options, completeness metadata, and analysis results."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import Field

from app.domain.base_schemas import FrozenStrictModel
from app.domain.sim_engine.ranking.models import (
    CriterionAvailabilityReport,
    CriterionRankingResult,
    MetricValue,
)

METHODOLOGY_VERSION = "2.0.0"
EVALUATION_VERSION = "2.0.0"


class PathValidationStatus(str, Enum):
    """Distinguishes topological reachability from contract-allowed, conditional, and blocked scenarios."""

    MODEL_ALLOWED = "model_allowed"
    CONDITIONAL = "conditional"
    BLOCKED = "blocked"
    TOPOLOGICAL_ONLY = "topological_only"


class PathEvaluationStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    FAILED = "failed"


class ScenarioContext(FrozenStrictModel):
    """Execution parameters contextualizing an AttackPath evaluation."""

    attack_profile: str = "apt_data_exfiltration"
    attacker_skill: str = "high"
    simulation_mode: Literal["deterministic", "legacy_heuristic"] = "deterministic"
    include_misconfigurations: bool = True
    selected_cve_ids: tuple[str, ...] = ()
    cost_model: str = "ponemon_ibm"
    detection_hours: float | None = None
    outage_hours: float | None = None
    assessment_id: str | None = None

    def identity_payload(self) -> dict[str, Any]:
        """Structural scenario fields affecting path identity (independent of cost model or ranking)."""
        return {
            "attack_profile": self.attack_profile,
            "attacker_skill": self.attacker_skill,
            "simulation_mode": self.simulation_mode,
        }


class PathStepDetail(FrozenStrictModel):
    """Auditable step-by-step evaluation record along one attack path."""

    step_index: int = Field(ge=0)
    source_id: str | None = None
    target_id: str
    edge_id: str | None = None
    edge_type: str
    stage: str
    step_status: Literal["allowed", "conditional", "blocked"] = "allowed"
    step_score: float | None = None
    via_cves: tuple[str, ...] = ()
    via_misconfigs: tuple[str, ...] = ()
    applied_controls: tuple[str, ...] = ()
    blocking_reasons: tuple[str, ...] = ()
    missing_inputs: tuple[str, ...] = ()
    crosses_boundary: bool = False
    rationale: str = ""


class PathConsequenceSummary(FrozenStrictModel):
    """Isolated per-scenario consequence summary separating path nodes from compromised nodes & downstream blast radius."""

    path_node_ids: tuple[str, ...] = ()
    compromised_node_ids: tuple[str, ...] = ()
    conditional_node_ids: tuple[str, ...] = ()
    blocked_node_ids: tuple[str, ...] = ()
    consequence_node_ids: tuple[str, ...] = ()
    disrupted_business_ids: tuple[str, ...] = ()
    data_breach_node_ids: tuple[str, ...] = ()
    dos_only_node_ids: tuple[str, ...] = ()
    protected_by_resilience_ids: tuple[str, ...] = ()
    exposed_records: int | None = None
    estimated_recovery_hours: float | None = None
    scenario_loss_pln: float | None = None
    estimated_scenario_loss_pln: float | None = None
    downtime_cost_pln: float | None = None
    recovery_cost_pln: float | None = None
    data_breach_cost_pln: float | None = None
    reputational_loss_pln: float | None = None
    potential_regulatory_penalty_pln: float | None = None
    potential_regulatory_penalty_max_pln: float | None = None
    cost_model_key: str | None = None
    affected_regimes: tuple[str, ...] = ()
    regulatory_regimes_detail: tuple[dict[str, Any], ...] = ()
    data_breaches_detail: tuple[dict[str, Any], ...] = ()


class AttackPath(FrozenStrictModel):
    """Canonical shared AttackPath entity referenced by ID across all independent criteria rankings."""

    id: str = Field(min_length=1, max_length=80)
    snapshot_id: str | None = None
    entry_component_id: str
    target_component_id: str
    node_ids: tuple[str, ...]
    node_names: tuple[str, ...] = ()
    node_codes: tuple[str, ...] = ()
    edge_ids: tuple[str, ...] = ()
    edge_types: tuple[str, ...] = ()
    hop_count: int = Field(ge=0)
    scenario_context: ScenarioContext
    validation_status: PathValidationStatus = PathValidationStatus.MODEL_ALLOWED
    finding_references: tuple[str, ...] = ()
    control_references: tuple[str, ...] = ()
    metrics: dict[str, MetricValue] = Field(default_factory=dict)
    evaluation_status: PathEvaluationStatus = PathEvaluationStatus.COMPLETE
    evaluation_method: str = "deterministic_contract"
    evaluation_version: str = EVALUATION_VERSION
    evaluation_digest: str = ""
    evidence_references: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    steps: tuple[PathStepDetail, ...] = ()
    consequences: PathConsequenceSummary | None = None


class CandidateSearchOptions(FrozenStrictModel):
    """Validated search & ranking controls for bounded multi-criteria attack path analysis."""

    max_depth: int = Field(default=6, ge=1, le=15)
    max_expansions: int = Field(default=2000, ge=10, le=50_000)
    max_candidates: int = Field(default=200, ge=1, le=2_000)
    max_slack_hops: int = Field(default=2, ge=0, le=6)
    max_visits_per_node: int = Field(default=8, ge=1, le=64)
    max_wall_time_ms: int | None = Field(default=5000, ge=50, le=60_000)
    max_memory_mb: int | None = Field(default=256, ge=16, le=2048)
    include_blocked: bool = False
    include_conditional: bool = True
    diversity_enabled: bool = False
    diversity_max_similarity: float = Field(default=0.70, ge=0.0, le=1.0)


class CandidatePath(FrozenStrictModel):
    """Structural candidate discovered during Stage 1 before metric/impact evaluation."""

    id: str
    entry_component_id: str
    target_component_id: str
    node_ids: tuple[str, ...]
    edge_ids: tuple[str, ...]
    edge_types: tuple[str, ...]
    hop_count: int = Field(ge=0)
    edge_statuses: tuple[Literal["allowed", "conditional", "blocked"], ...] = ()
    edge_missing_inputs: tuple[tuple[str, ...], ...] = ()
    edge_blocking_controls: tuple[tuple[str, ...], ...] = ()
    edge_rationales: tuple[str, ...] = ()


TerminationReason = Literal[
    "exhausted",
    "expansion_budget_exhausted",
    "candidate_limit_reached",
    "time_limit_reached",
    "memory_limit_reached",
    "no_entries",
    "no_targets",
]


class SearchMetadata(FrozenStrictModel):
    """Completeness, budget utilization, performance, and provenance metadata."""

    candidate_count: int = 0
    evaluated_count: int = 0
    allowed_count: int = 0
    conditional_count: int = 0
    blocked_count: int = 0
    expansions: int = 0
    search_complete: bool = False
    ranking_scope: Literal["complete_bounded_search", "evaluated_candidates"] = "evaluated_candidates"
    termination_reason: TerminationReason = "exhausted"
    depth_pruned: bool = False
    slack_pruned: bool = False
    visit_cap_pruned: bool = False
    entry_count: int = 0
    target_count: int = 0
    entry_coverage: dict[str, dict[str, int]] = Field(default_factory=dict)
    wall_time_ms: float = 0.0
    candidate_generation_ms: float = 0.0
    evaluation_ms: float = 0.0
    ranking_ms: float = 0.0
    model_version: str = "0.1"
    methodology_version: str = METHODOLOGY_VERSION
    engine_version: str = ""
    simulation_mode: str = "deterministic"
    evaluated_stages: tuple[str, ...] = ()
    search_options: CandidateSearchOptions = Field(default_factory=CandidateSearchOptions)
    assumptions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


class SinglePathEvaluationResult(FrozenStrictModel):
    """Result of isolated on-demand evaluation of a single Individual Attack Scenario without re-running search."""

    path: AttackPath
    evaluated_stages: tuple[str, ...] = ()
    evaluation_ms: float = 0.0
    snapshot_id: str | None = None
    methodology_version: str = METHODOLOGY_VERSION
    warnings: tuple[str, ...] = ()


class AttackPathAnalysisResult(FrozenStrictModel):
    """Complete multi-criteria attack path analysis payload (shared paths dict + independent rankings)."""

    paths: dict[str, AttackPath] = Field(default_factory=dict)
    rankings: dict[str, CriterionRankingResult] = Field(default_factory=dict)
    criteria_catalog: tuple[CriterionAvailabilityReport, ...] = ()
    custom_weight_summary: dict[str, Any] | None = None
    metadata: SearchMetadata
