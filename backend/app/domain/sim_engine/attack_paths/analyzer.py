"""End-to-end 6-stage Multi-Criteria Attack Path Analysis pipeline orchestrator.

Stages:
1. Candidate Generation (fair round-robin bounded search obeying RelationshipContracts)
2. Path Validation (distinguishing model_allowed, conditional, and blocked scenarios)
3. Path Metrics Evaluation (lazy per selected criteria)
4. Scenario Impact Evaluation (isolated per-path consequences & economics)
5. Multi-Criteria Ranking (independent Top-K, custom weights, strict vs diverse)
6. Result Aggregation (shared paths dictionary keyed by stable ID + completeness metadata)
"""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Any, Iterable, Mapping

from app.core.config import APP_VERSION
from app.domain.hierarchy import get_blueprint_domain
from app.domain.schemas import Model
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.sim_engine.attack_paths.constraints import evaluate_hop_contract
from app.domain.sim_engine.attack_paths.evaluation import (
    EXPECTED_FINANCIAL_LOSS_UNAVAILABLE_REASON,
    NO_THREAT_ASSESSMENT_REASON,
    PathEvaluationContext,
    evaluate_candidate_path,
)
from app.domain.sim_engine.attack_paths.identity import compute_attack_path_id
from app.domain.sim_engine.attack_paths.models import (
    METHODOLOGY_VERSION,
    AttackPath,
    AttackPathAnalysisResult,
    CandidatePath,
    CandidateSearchOptions,
    PathValidationStatus,
    ScenarioContext,
    SearchMetadata,
    SinglePathEvaluationResult,
)
from app.domain.sim_engine.attack_paths.search import search_attack_path_candidates
from app.domain.sim_engine.ranking.criteria import DEFAULT_ATTACK_PATH_CRITERIA
from app.domain.sim_engine.ranking.models import CustomWeightConfig, RankableItem
from app.domain.sim_engine.ranking.ranking import MultiCriteriaRanker
from app.domain.sim_engine.ranking.registry import DEFAULT_CRITERION_REGISTRY, CriterionRegistry

_EDGE_ENTRY_TYPES = frozenset(
    {"caddy", "nginx", "haproxy", "load_balancer", "waf", "firewall", "vpn", "frontend", "react"}
)
_SENSITIVE_DATA_CLASSES = frozenset(
    {"pii_rodo", "financial_pci", "health_phi", "secrets_keys", "confidential", "classified", "restricted"}
)
_SENSITIVE_REGIMES = frozenset({"rodo_gdpr", "rodo_nis2", "nis2", "pci_dss", "dora", "ksc_pl"})
_CROWN_JEWEL_CATEGORIES = frozenset({"Database", "Storage", "Identity & IAM"})
_CROWN_JEWEL_TYPE_KEYS = frozenset({"pg_database", "pg_table", "pg_schema", "hashicorp_vault"})


def resolve_entry_component_ids(
    model: Model,
    types: Mapping[tuple[str, int], Any],
    explicit_entry_ids: Iterable[str] | None = None,
) -> tuple[list[str], str]:
    """Deterministically resolve attack entry points (explicit -> exposed/DMZ -> edge types -> app/network)."""
    nodes_by_id = {c.id: c for c in model.components}
    if explicit_entry_ids:
        selected = sorted(dict.fromkeys(cid for cid in explicit_entry_ids if cid in nodes_by_id))
        return selected, "manual"

    exposed = sorted(
        c.id
        for c in model.components
        if (c.properties or {}).get("exposed_public") is True
        or str((c.properties or {}).get("network_zone") or "").strip().lower() in ("public_dmz", "dmz", "internet")
    )
    if exposed:
        return exposed, "auto_exposed"

    edge_nodes = sorted(c.id for c in model.components if c.type_key in _EDGE_ENTRY_TYPES)
    if edge_nodes:
        return edge_nodes, "auto_edge"

    fallback = sorted(
        c.id
        for c in model.components
        if (ct := types.get((c.type_key, c.type_version))) is not None
        and getattr(ct, "category", "") in ("Network", "Application")
    )[:4]
    if fallback:
        return fallback, "auto_network_app"

    non_biz = sorted(
        c.id
        for c in model.components
        if (ct := types.get((c.type_key, c.type_version))) is None
        or getattr(ct, "category", "") != "Business"
    )[:2]
    return non_biz, "auto_fallback"


def resolve_target_component_ids(
    model: Model,
    types: Mapping[tuple[str, int], Any],
    explicit_target_ids: Iterable[str] | None = None,
    *,
    entry_ids: set[str] | None = None,
) -> tuple[set[str], str]:
    """Deterministically resolve crown jewels / target components."""
    nodes_by_id = {c.id: c for c in model.components}
    if explicit_target_ids:
        return {cid for cid in explicit_target_ids if cid in nodes_by_id}, "manual"

    targets: set[str] = set()
    for c in model.components:
        p = c.properties or {}
        ct = types.get((c.type_key, c.type_version))
        cat = getattr(ct, "category", "") if ct is not None else ""
        if cat == "Business":
            continue
        dc = str(p.get("data_classification") or "").strip().lower()
        reg = str(p.get("regulatory_regime") or "").strip().lower()
        if (
            dc in _SENSITIVE_DATA_CLASSES
            or reg in _SENSITIVE_REGIMES
            or cat in _CROWN_JEWEL_CATEGORIES
            or c.type_key in _CROWN_JEWEL_TYPE_KEYS
            or (isinstance(p.get("records_count"), (int, float)) and p.get("records_count", 0) > 0)
        ):
            targets.add(c.id)

    if targets:
        return targets, "auto_crown_jewels"

    # Fallback when topology has no explicit databases/sensitive data: non-entry non-business components
    entries = entry_ids or set()
    non_entry = {
        c.id
        for c in model.components
        if c.id not in entries
        and ((ct := types.get((c.type_key, c.type_version))) is None or getattr(ct, "category", "") != "Business")
    }
    if non_entry:
        return non_entry, "auto_non_entry_targets"

    return {c.id for c in model.components if c.id in nodes_by_id}, "auto_all_components"


def build_attack_adjacency(
    model: Model,
    types: Mapping[tuple[str, int], Any],
    *,
    attack_profile: str = "apt_data_exfiltration",
    attacker_skill: str = "high",
    include_structural_attack_hops: bool = True,
) -> tuple[
    dict[str, list[tuple[str, str, str, dict[str, Any]]]],
    dict[str, str],
    dict[str, list[tuple[str, str, str, dict[str, Any]]]],
]:
    """Construct full contract-ready adjacency preserving parallel edges and domain hosting/containment hops."""
    nodes_by_id = {c.id: c for c in model.components}
    node_type_keys = {c.id: c.type_key for c in model.components}
    adj: dict[str, list[tuple[str, str, str, dict[str, Any]]]] = defaultdict(list)
    protected_by_map: dict[str, list[tuple[str, str, str, dict[str, Any]]]] = defaultdict(list)

    for r in model.relationships:
        if r.source not in nodes_by_id or r.target not in nodes_by_id:
            continue
        tgt_ct = types.get((nodes_by_id[r.target].type_key, nodes_by_id[r.target].type_version))
        src_ct = types.get((nodes_by_id[r.source].type_key, nodes_by_id[r.source].type_version))
        if r.type_key == "PROTECTED_BY":
            protected_by_map[r.source].append(
                (r.target, nodes_by_id[r.target].type_key, r.id, dict(r.properties or {}))
            )
            continue
        if (tgt_ct is not None and getattr(tgt_ct, "category", "") == "Business") or (
            src_ct is not None and getattr(src_ct, "category", "") == "Business"
        ):
            continue

        # Standard directed relationship edge (parallel edges preserved by distinct r.id!)
        adj[r.source].append((r.target, r.id, r.type_key, dict(r.properties or {})))

        if include_structural_attack_hops:
            # HOSTED_ON: host -> guest takeover in reverse direction (guest -> host already uses r.id with HOSTED_ON)
            if r.type_key == "HOSTED_ON":
                adj[r.target].append((r.source, r.id, "HOST_TAKEOVER", dict(r.properties or {})))

            # Supply-chain / reverse poisoning from artifact repos / queues or insider profile
            tgt_dom = get_blueprint_domain(tgt_ct)
            if (
                (tgt_dom in ("artifactory", "rabbitmq") or attack_profile == "supply_chain_insider")
                and r.type_key in ("REQUIRES", "READS_FROM", "READS_WRITES", "ROUTES_TO")
            ):
                adj[r.target].append(
                    (r.source, r.id, f"SUPPLY_CHAIN_{r.type_key}", dict(r.properties or {}))
                )

    if include_structural_attack_hops:
        for c in model.components:
            if c.parent_id and c.parent_id in nodes_by_id:
                adj[c.parent_id].append((c.id, f"contains-{c.id}", "CONTAINS", {}))
                cp = c.properties or {}
                if (
                    cp.get("privileged") is True
                    or cp.get("superuser") is True
                    or cp.get("host_network") is True
                    or attacker_skill in ("high", "nation_state")
                ):
                    adj[c.id].append((c.parent_id, f"escalate-{c.id}", "ESCALATES_TO_PARENT", {}))

    return adj, node_type_keys, protected_by_map


def analyze_attack_paths(
    *,
    model: Model,
    types: Mapping[tuple[str, int], Any],
    criteria: Iterable[str] | None = None,
    top_k: int = 5,
    search_options: CandidateSearchOptions | None = None,
    scenario: ScenarioContext | None = None,
    custom_weights: CustomWeightConfig | None = None,
    entry_component_ids: Iterable[str] | None = None,
    target_component_ids: Iterable[str] | None = None,
    snapshot_id: str | None = None,
    vuln_scan: dict[str, Any] | None = None,
    has_threat_assessment: bool = False,
    findings_by_comp: Mapping[str, list[dict[str, Any]]] | None = None,
    findings_by_rel: Mapping[str, list[dict[str, Any]]] | None = None,
    controls_by_target: Mapping[str, list[dict[str, Any]]] | None = None,
    comp_codes: Mapping[str, str] | None = None,
    boundary_by_comp: Mapping[str, str] | None = None,
    evidence_refs_by_comp: Mapping[str, list[str]] | None = None,
    registry: CriterionRegistry = DEFAULT_CRITERION_REGISTRY,
    include_structural_attack_hops: bool = True,
) -> AttackPathAnalysisResult:
    """Execute the full 6-stage Multi-Criteria Attack Path Analysis pipeline without mutating input model."""
    t_total_start = time.perf_counter()
    opts = search_options or CandidateSearchOptions()
    scen = scenario or ScenarioContext()

    # Validate criteria & custom weights upfront before doing any search/evaluation work
    req_criteria = list(criteria) if criteria is not None else list(DEFAULT_ATTACK_PATH_CRITERIA)
    if not req_criteria and custom_weights is None:
        req_criteria = list(DEFAULT_ATTACK_PATH_CRITERIA)
    if custom_weights is not None and "custom_weighted_score" not in req_criteria:
        req_criteria.append("custom_weighted_score")
    validated_criteria = registry.validate_ids(req_criteria, domain="attack_path")

    custom_weight_keys = tuple(custom_weights.weights.keys()) if custom_weights is not None else ()
    required_stages = registry.required_eval_stages(validated_criteria, custom_weight_keys=custom_weight_keys)

    # Always run attack_step when vulnerabilities/attack evaluation is requested or when filtering blocked paths cleanly
    # (Skip expensive blast_radius/economic stages unless actually requested by selected criteria!)
    entries, entry_mode = resolve_entry_component_ids(model, types, entry_component_ids)
    targets, target_mode = resolve_target_component_ids(model, types, target_component_ids, entry_ids=set(entries))

    event_class = (
        EventClass.RANSOMWARE_PROPAGATION
        if scen.attack_profile == "ransomware"
        else EventClass.LATERAL_MOVEMENT
    )
    adj, node_type_keys, protected_by_map = build_attack_adjacency(
        model,
        types,
        attack_profile=scen.attack_profile,
        attacker_skill=scen.attacker_skill,
        include_structural_attack_hops=include_structural_attack_hops,
    )

    # Stage 1: Fair bounded candidate generation
    search_res = search_attack_path_candidates(
        entries=entries,
        targets=targets,
        adjacency=adj,
        options=opts,
        event_class=event_class,
        node_type_keys=node_type_keys,
        protected_by_map=protected_by_map,
        attack_profile=scen.attack_profile,
        scenario_identity=scen.identity_payload(),
    )

    # Stages 2, 3, 4: Path validation, lazy metric evaluation, isolated consequence evaluation
    t_eval_start = time.perf_counter()
    eval_ctx = PathEvaluationContext(
        model=model,
        types=types,
        scenario=scen,
        snapshot_id=snapshot_id,
        vuln_scan=vuln_scan,
        has_threat_assessment=has_threat_assessment,
        findings_by_comp=findings_by_comp or {},
        findings_by_rel=findings_by_rel or {},
        controls_by_target=controls_by_target or {},
        comp_codes=comp_codes or {},
        boundary_by_comp=boundary_by_comp or {},
        evidence_refs_by_comp=evidence_refs_by_comp or {},
    )

    selected_set = frozenset(validated_criteria) | frozenset(custom_weight_keys)
    all_evaluated: list[AttackPath] = [
        evaluate_candidate_path(
            eval_ctx,
            cand,
            required_stages=required_stages,
            selected_criteria=selected_set,
        )
        for cand in search_res.candidates
    ]
    eval_ms = round((time.perf_counter() - t_eval_start) * 1000.0, 3)

    allowed_count = sum(
        1
        for p in all_evaluated
        if p.validation_status in (PathValidationStatus.MODEL_ALLOWED, PathValidationStatus.TOPOLOGICAL_ONLY)
    )
    conditional_count = sum(1 for p in all_evaluated if p.validation_status == PathValidationStatus.CONDITIONAL)
    blocked_count = sum(1 for p in all_evaluated if p.validation_status == PathValidationStatus.BLOCKED)

    # Filter evaluated paths for ranking according to include_blocked / include_conditional
    rankable_paths: list[AttackPath] = []
    for p in all_evaluated:
        if p.validation_status == PathValidationStatus.BLOCKED and not opts.include_blocked:
            continue
        if p.validation_status == PathValidationStatus.CONDITIONAL and not opts.include_conditional:
            continue
        rankable_paths.append(p)

    # Stage 5: Independent Multi-Criteria Ranking (strict or diverse).
    # Keep secondary_tie_score=0.0 so tie-breaking NEVER depends on which other criteria were selected!
    t_rank_start = time.perf_counter()
    rankable_items: list[RankableItem] = [
        RankableItem(
            item_id=p.id,
            metrics=p.metrics,
            feature_nodes=p.node_ids,
            feature_edges=p.edge_ids,
            evaluation_status=p.evaluation_status.value,
            hop_count=p.hop_count,
            secondary_tie_score=0.0,
        )
        for p in rankable_paths
    ]

    effective_stages = required_stages | ({"attack_step"} if vuln_scan is not None else frozenset())

    global_unavail: dict[str, str] = {
        "expected_financial_loss": EXPECTED_FINANCIAL_LOSS_UNAVAILABLE_REASON,
    }
    if not has_threat_assessment:
        for cid in ("residual_risk", "inherent_risk", "average_path_risk", "maximum_path_risk"):
            global_unavail[cid] = NO_THREAT_ASSESSMENT_REASON
    if not scen.include_misconfigurations:
        global_unavail["misconfiguration_exposure"] = (
            "Analiza błędów konfiguracji została wyłączona (include_misconfigurations=false)."
        )

    ranker = MultiCriteriaRanker(registry=registry)
    ranking_out = ranker.rank(
        rankable_items,
        selected_criteria=validated_criteria,
        top_k=top_k,
        domain="attack_path",
        custom_weights=custom_weights,
        diversity_enabled=opts.diversity_enabled,
        diversity_max_similarity=opts.diversity_max_similarity,
        global_unavailable_reasons=global_unavail,
        evaluated_stages=effective_stages,
    )
    ranking_ms = round((time.perf_counter() - t_rank_start) * 1000.0, 3)

    # Stage 6: Result Aggregation — keep only referenced paths (or all rankable paths up to clean bound) keyed by stable ID
    referenced_ids: set[str] = set()
    for crit_res in ranking_out.rankings.values():
        for entry in crit_res.items:
            referenced_ids.add(entry.path_id)

    # Store every referenced path in shared dictionary without duplicating objects across rankings
    paths_by_id: dict[str, AttackPath] = {
        p.id: p for p in all_evaluated if p.id in referenced_ids
    }
    # If all rankings returned empty (e.g. only unavailable criteria chosen) but valid rankable paths exist, keep top sample
    if not paths_by_id and rankable_paths:
        for p in rankable_paths[:top_k]:
            paths_by_id[p.id] = p

    meta_warnings = list(search_res.warnings)
    meta_warnings.extend(ranking_out.warnings)
    if blocked_count > 0 and not opts.include_blocked:
        meta_warnings.append(
            f"Wykluczono {blocked_count} zablokowanych ścieżek z rankingów (włącz include_blocked=true, aby je wyświetlić)."
        )
    if not rankable_paths and blocked_count > 0:
        meta_warnings.append(
            "Wszystkie znalezione ścieżki topologiczne zostały zablokowane przez zabezpieczenia modelu — brak aktywnych ścieżek kompromitacji."
        )

    assumptions = [
        f"entry_selection_mode={entry_mode}",
        f"target_selection_mode={target_mode}",
        f"simulation_mode={scen.simulation_mode}",
        f"ranking_mode={ranking_out.ranking_mode}",
    ]
    if scen.simulation_mode == "legacy_heuristic":
        assumptions.append("HEURISTIC / UNVALIDATED legacy CVSS-based scoring mode enabled explicitly.")

    ranking_scope = (
        "complete_bounded_search"
        if search_res.search_complete
        else "evaluated_candidates"
    )
    wall_ms = round((time.perf_counter() - t_total_start) * 1000.0, 3)

    metadata = SearchMetadata(
        candidate_count=len(search_res.candidates),
        evaluated_count=len(all_evaluated),
        allowed_count=allowed_count,
        conditional_count=conditional_count,
        blocked_count=blocked_count,
        expansions=search_res.expansions,
        search_complete=search_res.search_complete,
        ranking_scope=ranking_scope,  # type: ignore[arg-type]
        termination_reason=search_res.termination_reason,
        depth_pruned=search_res.depth_pruned,
        slack_pruned=search_res.slack_pruned,
        visit_cap_pruned=search_res.visit_cap_pruned,
        entry_count=len(entries),
        target_count=len(targets),
        entry_coverage=search_res.entry_coverage,
        wall_time_ms=wall_ms,
        candidate_generation_ms=search_res.wall_time_ms,
        evaluation_ms=eval_ms,
        ranking_ms=ranking_ms,
        model_version=model.schema_version,
        methodology_version=METHODOLOGY_VERSION,
        engine_version=APP_VERSION,
        simulation_mode=scen.simulation_mode,
        evaluated_stages=tuple(sorted(required_stages)),
        search_options=opts,
        assumptions=tuple(assumptions),
        warnings=tuple(dict.fromkeys(meta_warnings)),
    )

    return AttackPathAnalysisResult(
        paths=paths_by_id,
        rankings=ranking_out.rankings,
        criteria_catalog=ranking_out.criteria_catalog,
        custom_weight_summary=ranking_out.custom_weight_summary,
        metadata=metadata,
    )


def resolve_single_path_default_criteria(
    *,
    has_threat_assessment: bool,
    registry: CriterionRegistry = DEFAULT_CRITERION_REGISTRY,
) -> list[str]:
    """Return computable non-composite criteria for single-path enrichment without false PARTIAL status."""
    out: list[str] = []
    for c in registry.list_all(domain="attack_path"):
        if c.is_composite or c.id == "expected_financial_loss":
            continue
        if not has_threat_assessment and "threat_findings" in c.required_eval_stages:
            continue
        out.append(c.id)
    return out


def validate_and_build_single_candidate(
    *,
    model: Model,
    types: Mapping[tuple[str, int], Any],
    node_ids: Iterable[str],
    edge_ids: Iterable[str],
    edge_types: Iterable[str] | None = None,
    expected_path_id: str | None = None,
    scenario: ScenarioContext | None = None,
    include_structural_attack_hops: bool = True,
) -> CandidatePath:
    """Validate single-path topology, RelationshipContracts, and deterministic identity before costly stages."""
    scen = scenario or ScenarioContext()
    node_tuple = tuple(node_ids)
    edge_tuple = tuple(edge_ids)
    edge_type_hint = tuple(edge_types) if edge_types is not None else ()

    if not node_tuple:
        raise ValueError("node_ids must contain at least one component ID.")
    if len(set(node_tuple)) != len(node_tuple):
        raise ValueError("node_ids must represent a simple path without repeated components.")
    if len(edge_tuple) != len(node_tuple) - 1:
        raise ValueError("edge_ids length must equal len(node_ids) - 1.")
    if edge_type_hint and len(edge_type_hint) != len(edge_tuple):
        raise ValueError("edge_types length must match edge_ids length when supplied.")

    nodes_by_id = {c.id: c for c in model.components}
    missing_nodes = [nid for nid in node_tuple if nid not in nodes_by_id]
    if missing_nodes:
        raise ValueError(f"Components not found in current model/snapshot: {', '.join(missing_nodes)}.")

    for nid in node_tuple:
        comp = nodes_by_id[nid]
        ct = types.get((comp.type_key, comp.type_version))
        if ct is not None and getattr(ct, "category", "") == "Business":
            raise ValueError(f"Business component '{nid}' cannot be a technical attack path node.")

    event_class = (
        EventClass.RANSOMWARE_PROPAGATION
        if scen.attack_profile == "ransomware"
        else EventClass.LATERAL_MOVEMENT
    )
    adj, node_type_keys, protected_by_map = build_attack_adjacency(
        model,
        types,
        attack_profile=scen.attack_profile,
        attacker_skill=scen.attacker_skill,
        include_structural_attack_hops=include_structural_attack_hops,
    )

    resolved_edge_types: list[str] = []
    resolved_statuses: list[str] = []
    resolved_missings: list[tuple[str, ...]] = []
    resolved_blockers: list[tuple[str, ...]] = []
    resolved_rationales: list[str] = []

    for hop_idx, eid in enumerate(edge_tuple):
        src = node_tuple[hop_idx]
        tgt = node_tuple[hop_idx + 1]
        hint_type = edge_type_hint[hop_idx] if hop_idx < len(edge_type_hint) else None
        matches = [
            item
            for item in adj.get(src, ())
            if item[0] == tgt and item[1] == eid and (hint_type is None or item[2] == hint_type)
        ]
        if not matches and hint_type is not None:
            matches = [item for item in adj.get(src, ()) if item[0] == tgt and item[1] == eid]
        if not matches:
            raise ValueError(
                f"Hop {hop_idx + 1} ({src} -> {tgt} via edge '{eid}') does not exist in current model/snapshot."
            )
        _tgt, _eid, rtype, eprops = matches[0]
        dec = evaluate_hop_contract(
            edge_id=eid,
            edge_type=rtype,
            edge_properties=eprops,
            event_class=event_class,
            target_id=tgt,
            target_type_key=node_type_keys.get(tgt),
            target_protected_by=protected_by_map.get(tgt),
            attack_profile=scen.attack_profile,
        )
        if dec.status == "non_propagating":
            raise ValueError(
                f"Hop {hop_idx + 1} ({src} -> {tgt} via {rtype} '{eid}') is non-propagating under RelationshipContracts."
            )
        resolved_edge_types.append(rtype)
        resolved_statuses.append(dec.status)
        resolved_missings.append(dec.missing_inputs)
        resolved_blockers.append(dec.blocking_controls)
        resolved_rationales.append(dec.rationale)

    edge_type_tuple = tuple(resolved_edge_types)
    path_id = compute_attack_path_id(
        node_tuple,
        edge_tuple,
        edge_type_tuple,
        scenario_identity=scen.identity_payload(),
    )
    if expected_path_id and expected_path_id != path_id:
        raise ValueError(
            f"Path identity mismatch for current model/scenario: expected '{expected_path_id}', computed '{path_id}'."
        )

    return CandidatePath(
        id=path_id,
        entry_component_id=node_tuple[0],
        target_component_id=node_tuple[-1],
        node_ids=node_tuple,
        edge_ids=edge_tuple,
        edge_types=edge_type_tuple,
        hop_count=len(edge_tuple),
        edge_statuses=tuple(resolved_statuses),  # type: ignore[arg-type]
        edge_missing_inputs=tuple(resolved_missings),
        edge_blocking_controls=tuple(resolved_blockers),
        edge_rationales=tuple(resolved_rationales),
    )


def evaluate_single_attack_path(
    *,
    model: Model,
    types: Mapping[tuple[str, int], Any],
    node_ids: Iterable[str],
    edge_ids: Iterable[str],
    edge_types: Iterable[str] | None = None,
    expected_path_id: str | None = None,
    criteria: Iterable[str] | None = None,
    scenario: ScenarioContext | None = None,
    snapshot_id: str | None = None,
    vuln_scan: dict[str, Any] | None = None,
    has_threat_assessment: bool = False,
    findings_by_comp: Mapping[str, list[dict[str, Any]]] | None = None,
    findings_by_rel: Mapping[str, list[dict[str, Any]]] | None = None,
    controls_by_target: Mapping[str, list[dict[str, Any]]] | None = None,
    comp_codes: Mapping[str, str] | None = None,
    boundary_by_comp: Mapping[str, str] | None = None,
    evidence_refs_by_comp: Mapping[str, list[str]] | None = None,
    registry: CriterionRegistry = DEFAULT_CRITERION_REGISTRY,
    include_structural_attack_hops: bool = True,
    prevalidated_candidate: CandidatePath | None = None,
) -> SinglePathEvaluationResult:
    """Evaluate additional metrics/consequences for ONE specific AttackPath without re-running candidate search."""
    t0 = time.perf_counter()
    scen = scenario or ScenarioContext()

    if prevalidated_candidate is not None:
        computed_id = compute_attack_path_id(
            prevalidated_candidate.node_ids,
            prevalidated_candidate.edge_ids,
            prevalidated_candidate.edge_types,
            scenario_identity=scen.identity_payload(),
        )
        if expected_path_id and expected_path_id != computed_id:
            raise ValueError(
                f"Path identity mismatch for current model/scenario: expected '{expected_path_id}', computed '{computed_id}'."
            )
        cand = (
            prevalidated_candidate
            if prevalidated_candidate.id == computed_id
            else prevalidated_candidate.model_copy(update={"id": computed_id})
        )
    else:
        cand = validate_and_build_single_candidate(
            model=model,
            types=types,
            node_ids=node_ids,
            edge_ids=edge_ids,
            edge_types=edge_types,
            expected_path_id=expected_path_id,
            scenario=scen,
            include_structural_attack_hops=include_structural_attack_hops,
        )

    # Determine criteria & stages to evaluate (default: computable non-composite criteria without false PARTIAL)
    if criteria is not None:
        req_criteria = list(criteria)
    else:
        req_criteria = resolve_single_path_default_criteria(
            has_threat_assessment=has_threat_assessment,
            registry=registry,
        )
    validated_criteria = registry.validate_ids(req_criteria, domain="attack_path")
    required_stages = registry.required_eval_stages(validated_criteria)

    eval_ctx = PathEvaluationContext(
        model=model,
        types=types,
        scenario=scen,
        snapshot_id=snapshot_id,
        vuln_scan=vuln_scan,
        has_threat_assessment=has_threat_assessment,
        findings_by_comp=findings_by_comp or {},
        findings_by_rel=findings_by_rel or {},
        controls_by_target=controls_by_target or {},
        comp_codes=comp_codes or {},
        boundary_by_comp=boundary_by_comp or {},
        evidence_refs_by_comp=evidence_refs_by_comp or {},
    )

    evaluated_path = evaluate_candidate_path(
        eval_ctx,
        cand,
        required_stages=required_stages,
        selected_criteria=frozenset(validated_criteria),
    )
    eval_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return SinglePathEvaluationResult(
        path=evaluated_path,
        evaluated_stages=tuple(sorted(required_stages)),
        evaluation_ms=eval_ms,
        snapshot_id=snapshot_id,
        methodology_version=METHODOLOGY_VERSION,
        warnings=evaluated_path.warnings,
    )
