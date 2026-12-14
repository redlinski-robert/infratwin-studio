"""Multi-Criteria Attack Path Analysis package built on InfraTwin Simulation Engine."""
from app.domain.sim_engine.attack_paths.analyzer import (
    analyze_attack_paths,
    build_attack_adjacency,
    evaluate_single_attack_path,
    resolve_entry_component_ids,
    resolve_target_component_ids,
)
from app.domain.sim_engine.attack_paths.constraints import (
    BLOCKING_INSPECTION_MODES,
    DETECT_ONLY_INSPECTION_MODES,
    HTTP_WAF_TARGET_TYPES,
    WAF_PROVIDER_TYPES,
    HopConstraintDecision,
    evaluate_hop_contract,
    evaluate_protection_controls_for_target,
)
from app.domain.sim_engine.attack_paths.evaluation import (
    EXPECTED_FINANCIAL_LOSS_UNAVAILABLE_REASON,
    NO_THREAT_ASSESSMENT_REASON,
    PathEvaluationContext,
    evaluate_candidate_path,
)
from app.domain.sim_engine.attack_paths.identity import (
    compute_attack_path_id,
    compute_evaluation_digest,
)
from app.domain.sim_engine.attack_paths.models import (
    EVALUATION_VERSION,
    METHODOLOGY_VERSION,
    AttackPath,
    AttackPathAnalysisResult,
    CandidatePath,
    CandidateSearchOptions,
    PathConsequenceSummary,
    PathEvaluationStatus,
    PathStepDetail,
    PathValidationStatus,
    ScenarioContext,
    SearchMetadata,
    SinglePathEvaluationResult,
    TerminationReason,
)
from app.domain.sim_engine.attack_paths.search import (
    CandidateSearchResult,
    search_attack_path_candidates,
)

__all__ = [
    "BLOCKING_INSPECTION_MODES",
    "DETECT_ONLY_INSPECTION_MODES",
    "EVALUATION_VERSION",
    "EXPECTED_FINANCIAL_LOSS_UNAVAILABLE_REASON",
    "HTTP_WAF_TARGET_TYPES",
    "METHODOLOGY_VERSION",
    "NO_THREAT_ASSESSMENT_REASON",
    "WAF_PROVIDER_TYPES",
    "AttackPath",
    "AttackPathAnalysisResult",
    "CandidatePath",
    "CandidateSearchOptions",
    "CandidateSearchResult",
    "HopConstraintDecision",
    "PathConsequenceSummary",
    "PathEvaluationContext",
    "PathEvaluationStatus",
    "PathStepDetail",
    "PathValidationStatus",
    "ScenarioContext",
    "SearchMetadata",
    "SinglePathEvaluationResult",
    "TerminationReason",
    "analyze_attack_paths",
    "build_attack_adjacency",
    "compute_attack_path_id",
    "compute_evaluation_digest",
    "evaluate_candidate_path",
    "evaluate_hop_contract",
    "evaluate_protection_controls_for_target",
    "evaluate_single_attack_path",
    "resolve_entry_component_ids",
    "resolve_target_component_ids",
    "search_attack_path_candidates",
]
