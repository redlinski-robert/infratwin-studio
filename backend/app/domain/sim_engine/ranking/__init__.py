"""Generic multi-criteria ranking package for InfraTwin Simulation Engine."""
from app.domain.sim_engine.ranking.criteria import (
    BUILTIN_ATTACK_PATH_CRITERIA,
    DEFAULT_ATTACK_PATH_CRITERIA,
)
from app.domain.sim_engine.ranking.diversity import (
    combined_scenario_similarity,
    jaccard_similarity,
    select_diverse_entries,
)
from app.domain.sim_engine.ranking.models import (
    CriterionAvailabilityReport,
    CriterionAvailabilityStatus,
    CriterionCategory,
    CriterionDefinition,
    CriterionRankingResult,
    CustomWeightConfig,
    EvaluationMethodKind,
    MetricPresence,
    MetricValue,
    MissingDataPolicy,
    MultiCriteriaRankingOutput,
    NormalizationStrategy,
    OptimizationDirection,
    RankableItem,
    RankedEntry,
    ScoreContribution,
)
from app.domain.sim_engine.ranking.normalization import (
    InvalidWeightConfigError,
    NormalizedCriterionScale,
    normalize_criterion_values,
    validate_and_normalize_weights,
)
from app.domain.sim_engine.ranking.ranking import MultiCriteriaRanker, extract_pareto_front
from app.domain.sim_engine.ranking.registry import (
    DEFAULT_CRITERION_REGISTRY,
    CriterionRegistry,
    UnknownCriterionError,
)

__all__ = [
    "BUILTIN_ATTACK_PATH_CRITERIA",
    "DEFAULT_ATTACK_PATH_CRITERIA",
    "DEFAULT_CRITERION_REGISTRY",
    "CriterionAvailabilityReport",
    "CriterionAvailabilityStatus",
    "CriterionCategory",
    "CriterionDefinition",
    "CriterionRankingResult",
    "CriterionRegistry",
    "CustomWeightConfig",
    "EvaluationMethodKind",
    "InvalidWeightConfigError",
    "MetricPresence",
    "MetricValue",
    "MissingDataPolicy",
    "MultiCriteriaRanker",
    "MultiCriteriaRankingOutput",
    "NormalizationStrategy",
    "NormalizedCriterionScale",
    "OptimizationDirection",
    "RankableItem",
    "RankedEntry",
    "ScoreContribution",
    "UnknownCriterionError",
    "combined_scenario_similarity",
    "extract_pareto_front",
    "jaccard_similarity",
    "normalize_criterion_values",
    "select_diverse_entries",
    "validate_and_normalize_weights",
]
