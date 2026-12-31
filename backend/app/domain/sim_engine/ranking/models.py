"""Generic multi-criteria ranking models reusable across attack, failure, recovery, migration, cost, and scaling scenarios."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import Field, field_validator

from app.domain.base_schemas import FrozenStrictModel


class OptimizationDirection(str, Enum):
    MINIMIZE = "minimize"
    MAXIMIZE = "maximize"


class CriterionCategory(str, Enum):
    TOPOLOGICAL = "topological"
    SECURITY = "security"
    CONSEQUENCE = "consequence"
    ECONOMIC = "economic"
    COMPOSITE = "composite"
    RESILIENCE = "resilience"
    OPERATIONAL = "operational"


class CriterionAvailabilityStatus(str, Enum):
    AVAILABLE = "available"
    PARTIALLY_AVAILABLE = "partially_available"
    NOT_EVALUATED = "not_evaluated"
    UNAVAILABLE = "unavailable"


class MetricPresence(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"
    NOT_COMPUTED = "not_computed"
    ERROR = "error"


class NormalizationStrategy(str, Enum):
    NONE = "none"
    FIXED_BOUNDS = "fixed_bounds"
    CANDIDATE_MIN_MAX = "candidate_min_max"
    LOG_CANDIDATE_MIN_MAX = "log_candidate_min_max"


class MissingDataPolicy(str, Enum):
    RENORMALIZE_AVAILABLE = "renormalize_available"
    EXCLUDE_INCOMPLETE = "exclude_incomplete"
    PENALIZE_MISSING = "penalize_missing"


EvaluationMethodKind = Literal[
    "exact",
    "deterministic_contract",
    "modelled_score",
    "heuristic_score",
    "conditional_scenario_estimate",
    "composite_weighted",
    "unavailable",
]


class MetricValue(FrozenStrictModel):
    """Single evaluated metric with explicit presence, unit, methodology, and provenance."""

    criterion_id: str = Field(min_length=1, max_length=80)
    value: float | None = None
    presence: MetricPresence = MetricPresence.AVAILABLE
    unit: str = Field(default="score", max_length=40)
    evaluation_method: EvaluationMethodKind = "modelled_score"
    provider_module: str = Field(default="sim_engine", max_length=60)
    provenance: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    unavailable_reason: str | None = None

    @field_validator("value")
    @classmethod
    def _validate_finite(cls, v: float | None) -> float | None:
        if v is not None:
            import math

            if not math.isfinite(v):
                raise ValueError("MetricValue.value must be finite.")
        return v

    @property
    def is_available(self) -> bool:
        return self.presence == MetricPresence.AVAILABLE and self.value is not None

    @classmethod
    def unavailable(
        cls,
        criterion_id: str,
        *,
        unit: str,
        provider_module: str,
        reason: str,
        presence: MetricPresence = MetricPresence.UNAVAILABLE,
        warnings: tuple[str, ...] = (),
    ) -> "MetricValue":
        return cls(
            criterion_id=criterion_id,
            value=None,
            presence=presence,
            unit=unit,
            evaluation_method="unavailable",
            provider_module=provider_module,
            unavailable_reason=reason,
            warnings=warnings,
        )


class CriterionDefinition(FrozenStrictModel):
    """Declarative specification for one ranking criterion in the extensible registry."""

    id: str = Field(min_length=1, max_length=80, pattern=r"^[a-z][a-z0-9_]{1,79}$")
    name: str = Field(min_length=1, max_length=160)
    name_en: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=600)
    description_en: str = Field(min_length=1, max_length=600)
    category: CriterionCategory
    unit: str = Field(min_length=1, max_length=40)
    direction: OptimizationDirection
    supported_domains: tuple[str, ...] = ("attack_path",)
    required_inputs: tuple[str, ...] = ()
    required_eval_stages: tuple[str, ...] = ()
    provider_module: str = Field(min_length=1, max_length=60)
    evaluation_method: EvaluationMethodKind = "modelled_score"
    methodology: str = Field(min_length=1, max_length=1000)
    limitations: tuple[str, ...] = ()
    normalization: NormalizationStrategy = NormalizationStrategy.CANDIDATE_MIN_MAX
    fixed_min: float | None = None
    fixed_max: float | None = None
    is_composite: bool = False
    is_expensive: bool = False
    correlation_group: str | None = None


class CriterionAvailabilityReport(FrozenStrictModel):
    """Availability and methodology metadata returned for every criterion in the registry."""

    criterion_id: str
    name: str
    name_en: str
    description: str
    description_en: str
    category: CriterionCategory
    unit: str
    direction: OptimizationDirection
    status: CriterionAvailabilityStatus
    available_count: int = 0
    total_candidates: int = 0
    reason: str | None = None
    required_inputs: tuple[str, ...] = ()
    provider_module: str
    evaluation_method: EvaluationMethodKind
    methodology: str
    limitations: tuple[str, ...] = ()
    is_composite: bool = False
    correlation_group: str | None = None


class CustomWeightConfig(FrozenStrictModel):
    """User-defined composite weighted scoring specification."""

    name: str = Field(default="Custom Weighted Score", min_length=1, max_length=120)
    weights: dict[str, float] = Field(min_length=1, max_length=30)
    missing_data_policy: MissingDataPolicy = MissingDataPolicy.RENORMALIZE_AVAILABLE
    min_weight_coverage: float = Field(default=0.5, ge=0.0, le=1.0)


class ScoreContribution(FrozenStrictModel):
    """Explainable breakdown of one sub-criterion inside a composite or custom weighted score."""

    criterion_id: str
    raw_value: float | None = None
    unit: str
    direction: OptimizationDirection
    normalized_value: float | None = None
    raw_weight: float
    normalized_weight: float
    effective_weight: float
    weighted_contribution: float | None = None
    normalization_method: str
    snapshot_comparable: bool = True
    missing: bool = False
    missing_reason: str | None = None


class RankableItem(FrozenStrictModel):
    """Domain-agnostic scenario representation consumed by MultiCriteriaRanker."""

    item_id: str = Field(min_length=1, max_length=120)
    metrics: dict[str, MetricValue] = Field(default_factory=dict)
    feature_nodes: tuple[str, ...] = ()
    feature_edges: tuple[str, ...] = ()
    evaluation_status: str = "complete"
    hop_count: int = 0
    secondary_tie_score: float = 0.0
    extra: dict[str, Any] = Field(default_factory=dict)


class RankedEntry(FrozenStrictModel):
    """One ranked scenario entry under a specific criterion."""

    path_id: str
    rank: int = Field(ge=1)
    criterion_id: str
    value: float
    unit: str
    direction: OptimizationDirection
    evaluation_status: str
    evaluation_method: EvaluationMethodKind
    ranking_mode: Literal["strict", "diverse"] = "strict"
    rationale: str = ""
    tie_breaker_used: str | None = None
    diversity_similarity_to_higher: float | None = None
    contributions: tuple[ScoreContribution, ...] = ()


class CriterionRankingResult(FrozenStrictModel):
    """Independent Top-K ranking output for a single selected criterion."""

    criterion_id: str
    criterion_name: str
    criterion_name_en: str
    category: CriterionCategory
    direction: OptimizationDirection
    unit: str
    availability: CriterionAvailabilityStatus
    unavailable_reason: str | None = None
    ranking_mode: Literal["strict", "diverse"] = "strict"
    diversity_max_similarity: float | None = None
    top_k_requested: int = Field(ge=1)
    total_eligible: int = 0
    excluded_missing_count: int = 0
    filtered_by_diversity_count: int = 0
    items: tuple[RankedEntry, ...] = ()
    normalization_notes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    methodology: str = ""
    limitations: tuple[str, ...] = ()


class MultiCriteriaRankingOutput(FrozenStrictModel):
    """Aggregated multi-criteria ranking output referencing scenarios by stable ID."""

    selected_criteria: tuple[str, ...]
    top_k: int = Field(ge=1)
    ranking_mode: Literal["strict", "diverse"] = "strict"
    diversity_max_similarity: float | None = None
    rankings: dict[str, CriterionRankingResult] = Field(default_factory=dict)
    criteria_catalog: tuple[CriterionAvailabilityReport, ...] = ()
    custom_weight_summary: dict[str, Any] | None = None
    warnings: tuple[str, ...] = ()
