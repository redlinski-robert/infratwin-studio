"""Comprehensive unit, exhaustive-oracle, methodological, isolation, and API tests for Multi-Criteria Attack Path Analysis."""
from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any

import pytest

from app.domain.schemas import Edge, Model, Node
from app.domain.sim_engine.attack_paths import (
    CandidateSearchOptions,
    PathEvaluationStatus,
    PathValidationStatus,
    ScenarioContext,
    analyze_attack_paths,
    build_attack_adjacency,
    compute_attack_path_id,
    search_attack_path_candidates,
)
from app.domain.sim_engine.ranking import (
    DEFAULT_CRITERION_REGISTRY,
    CriterionAvailabilityStatus,
    CustomWeightConfig,
    InvalidWeightConfigError,
    MissingDataPolicy,
    extract_pareto_front,
    normalize_criterion_values,
    validate_and_normalize_weights,
)
from tests.conftest import create_twin


def _ctype(
    key: str,
    category: str = "Application",
    resource_role: str = "consumer",
    presentation_scope: str = "main_graph",
    blueprint_domain: str | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        key=key,
        version=1,
        label=key,
        category=category,
        resource_role=resource_role,
        presentation_scope=presentation_scope,
        blueprint_domain=blueprint_domain,
    )


def _exhaustive_simple_paths(
    adj: dict[str, list[tuple[str, str, str, dict[str, Any]]]],
    entries: list[str],
    targets: set[str],
    max_depth: int,
) -> set[tuple[tuple[str, ...], tuple[str, ...]]]:
    """Reference brute-force simple-path enumerator on small graphs (respecting RelationshipContracts)."""
    from app.domain.sim_engine.attack_paths.constraints import evaluate_hop_contract

    found: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()

    def dfs(cur: str, nodes: list[str], edges: list[str]) -> None:
        if cur in targets and (len(nodes) > 1 or len(edges) == 0):
            found.add((tuple(nodes), tuple(edges)))
        if len(edges) >= max_depth:
            return
        for tgt, eid, rtype, eprops in adj.get(cur, ()):
            if tgt in nodes:
                continue
            dec = evaluate_hop_contract(edge_id=eid, edge_type=rtype, edge_properties=eprops)
            if dec.status in ("non_propagating", "blocked"):
                continue
            dfs(tgt, [*nodes, tgt], [*edges, eid])

    for s in entries:
        dfs(s, [s], [])
    return found


def _build_rich_reference_model() -> tuple[Model, dict[tuple[str, int], Any], dict[str, list[dict[str, Any]]]]:
    """Reference multi-entry, multi-path topology where different criteria disagree on #1."""
    model = Model(
        components=[
            # Entry 1: Exposed gateway leading to direct fast path AND high-risk path
            Node(
                id="gw-pub",
                name="Public-Gateway",
                type_key="nginx",
                properties={
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                    "auth_required": False,
                    "waf_protected": False,
                    "mttr_hours": 2.0,
                    "downtime_cost_per_hour_pln": 4000.0,
                    "incident_response_cost_pln": 8000.0,
                },
            ),
            # Entry 2: Second exposed entry (portal)
            Node(
                id="portal-pub",
                name="Customer-Portal",
                type_key="fastapi",
                properties={
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": True,
                    "auth_required": False,
                    "mttr_hours": 4.0,
                    "downtime_cost_per_hour_pln": 6000.0,
                    "incident_response_cost_pln": 10000.0,
                },
            ),
            # Mid A: Low-risk quick hop
            Node(
                id="api-fast",
                name="Fast-API",
                type_key="fastapi",
                properties={
                    "network_zone": "app_internal",
                    "tls_enabled": True,
                    "auth_required": True,
                    "mttr_hours": 1.5,
                },
            ),
            # Mid B: High-blast-radius hub with dependents
            Node(
                id="core-hub",
                name="Core-Identity-Hub",
                type_key="fastapi",
                properties={
                    "network_zone": "app_internal",
                    "tls_enabled": False,
                    "auth_required": False,
                    "mttr_hours": 10.0,
                    "downtime_cost_per_hour_pln": 25000.0,
                    "replacement_cost_pln": 90000.0,
                    "incident_response_cost_pln": 30000.0,
                },
            ),
            # Dependents on core-hub (consequence blast radius!)
            Node(id="dep-billing", name="Billing-Worker", type_key="fastapi", properties={"network_zone": "app_internal"}),
            Node(id="dep-notify", name="Notify-Worker", type_key="fastapi", properties={"network_zone": "app_internal"}),
            Node(
                id="biz-checkout",
                name="Checkout-Process",
                type_key="business_service",
                properties={
                    "revenue_per_hour_pln": 45000.0,
                    "sla_penalty_per_hour_pln": 5000.0,
                    "reputational_loss_pln": 120000.0,
                    "max_tolerable_downtime_hours": 4.0,
                },
            ),
            # Target 1: Small internal DB (1 hop from gw-pub via fast path)
            Node(
                id="db-small",
                name="Catalog-DB",
                type_key="postgresql",
                properties={
                    "network_zone": "data_restricted",
                    "data_classification": "internal",
                    "records_count": 500,
                    "tls_enabled": False,
                    "auth_required": False,
                    "mttr_hours": 2.0,
                    "replacement_cost_pln": 15000.0,
                },
            ),
            # Target 2: High-value PII RODO database (3 hops, huge financial & data exposure)
            Node(
                id="db-pii",
                name="Customers-PII-DB",
                type_key="postgresql",
                properties={
                    "network_zone": "data_restricted",
                    "data_classification": "pii_rodo",
                    "regulatory_regime": "rodo_gdpr",
                    "annual_revenue_pln": 50_000_000.0,
                    "records_count": 150_000,
                    "encryption_at_rest": False,
                    "tls_enabled": False,
                    "auth_required": False,
                    "mttr_hours": 16.0,
                    "downtime_cost_per_hour_pln": 30000.0,
                    "replacement_cost_pln": 180000.0,
                    "incident_response_cost_pln": 50000.0,
                },
            ),
            # Non-propagating SIEM & Zone (must NEVER appear on paths!)
            Node(id="siem-1", name="SIEM", type_key="wazuh", properties={"network_zone": "management"}),
            Node(id="zone-dmz", name="DMZ-Zone", type_key="security_zone", properties={}),
        ],
        relationships=[
            # Short 1-hop path to db-small
            Edge(id="e-gw-small", source="gw-pub", target="db-small", type_key="READS_WRITES", properties={"auth_mechanism": "none", "encryption_in_transit": "none"}),
            # Parallel edge between gw-pub and api-fast (distinct relationship type!)
            Edge(id="e-gw-fast-api", source="gw-pub", target="api-fast", type_key="CALLS_API", properties={"auth_mechanism": "none"}),
            Edge(id="e-gw-fast-route", source="gw-pub", target="api-fast", type_key="ROUTES_TO", properties={"auth_mechanism": "none"}),
            Edge(id="e-fast-small", source="api-fast", target="db-small", type_key="READS_FROM", properties={"auth_mechanism": "none", "access_scope": "read_only"}),
            # High-impact path via core-hub to db-pii
            Edge(id="e-gw-hub", source="gw-pub", target="core-hub", type_key="CALLS_API", properties={"auth_mechanism": "none", "encryption_in_transit": "none"}),
            Edge(id="e-portal-hub", source="portal-pub", target="core-hub", type_key="CALLS_API", properties={"auth_mechanism": "none"}),
            Edge(id="e-hub-pii", source="core-hub", target="db-pii", type_key="READS_WRITES", properties={"auth_mechanism": "none", "encryption_in_transit": "none"}),
            Edge(id="e-fast-pii", source="api-fast", target="db-pii", type_key="READS_FROM", properties={"auth_mechanism": "none", "access_scope": "read_only"}),
            # Cycle between api-fast <-> core-hub (must be handled cleanly without infinite loop!)
            # Optional call from core-hub to catalog api-fast does not hard-crash core-hub on catalog outage
            Edge(id="e-hub-fast-cyc", source="core-hub", target="api-fast", type_key="CALLS_API", properties={"auth_mechanism": "none", "failure_impact": "none"}),
            Edge(id="e-fast-hub-cyc", source="api-fast", target="core-hub", type_key="CALLS_API", properties={"auth_mechanism": "none"}),
            # Upstream availability dependents of core-hub (blast radius & business disruption)
            Edge(id="e-bill-hub", source="dep-billing", target="core-hub", type_key="REQUIRES", properties={}),
            Edge(id="e-not-hub", source="dep-notify", target="core-hub", type_key="REQUIRES", properties={}),
            Edge(id="e-biz-bill", source="biz-checkout", target="dep-billing", type_key="REQUIRES", properties={}),
            # Non-propagating organizational/monitoring edges
            Edge(id="e-mon", source="gw-pub", target="siem-1", type_key="MONITORED_BY", properties={}),
            Edge(id="e-zone", source="gw-pub", target="zone-dmz", type_key="BELONGS_TO_ZONE", properties={}),
        ],
    )
    types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
        ("business_service", 1): _ctype("business_service", "Business"),
        ("wazuh", 1): _ctype("wazuh", "Observability"),
        ("security_zone", 1): _ctype("security_zone", "Security"),
    }
    findings_by_comp = {
        "gw-pub": [{"code": "T001", "status": "confirmed", "inherent_risk_score": 16.0, "residual_risk_score": 14.0}],
        "portal-pub": [{"code": "T002", "status": "confirmed", "inherent_risk_score": 12.0, "residual_risk_score": 8.0}],
        "api-fast": [{"code": "T003", "status": "confirmed", "inherent_risk_score": 6.0, "residual_risk_score": 4.0}],
        "core-hub": [{"code": "T004", "status": "confirmed", "inherent_risk_score": 20.0, "residual_risk_score": 18.0}],
        "db-small": [{"code": "T005", "status": "confirmed", "inherent_risk_score": 10.0, "residual_risk_score": 9.0}],
        "db-pii": [{"code": "T006", "status": "confirmed", "inherent_risk_score": 25.0, "residual_risk_score": 24.0}],
    }
    return model, types, findings_by_comp


def test_bounded_search_matches_exhaustive_enumeration_on_small_reference_graph() -> None:
    model, types, _findings = _build_rich_reference_model()
    adj, node_types, prot_map = build_attack_adjacency(model, types, include_structural_attack_hops=False)
    entries = ["gw-pub", "portal-pub"]
    targets = {"db-small", "db-pii"}

    exhaustive = _exhaustive_simple_paths(adj, entries, targets, max_depth=4)
    search_res = search_attack_path_candidates(
        entries=entries,
        targets=targets,
        adjacency=adj,
        options=CandidateSearchOptions(
            max_depth=4,
            max_expansions=5000,
            max_candidates=500,
            max_slack_hops=4,
            max_visits_per_node=64,
        ),
        node_type_keys=node_types,
        protected_by_map=prot_map,
    )

    found_sigs = {(c.node_ids, c.edge_ids) for c in search_res.candidates}
    assert search_res.search_complete is True
    assert search_res.termination_reason == "exhausted"
    assert found_sigs == exhaustive
    # Parallel edges between gw-pub and api-fast MUST produce distinct candidate paths
    parallel_via_api = [c for c in search_res.candidates if "e-gw-fast-api" in c.edge_ids]
    parallel_via_route = [c for c in search_res.candidates if "e-gw-fast-route" in c.edge_ids]
    assert parallel_via_api and parallel_via_route
    assert {c.id for c in parallel_via_api}.isdisjoint({c.id for c in parallel_via_route})
    # Non-propagating edges (MONITORED_BY, BELONGS_TO_ZONE) never traversed
    assert all("siem-1" not in c.node_ids and "zone-dmz" not in c.node_ids for c in search_res.candidates)


def test_independent_multi_criteria_rankings_shared_paths_and_length_calibration() -> None:
    model, types, findings_by_comp = _build_rich_reference_model()
    res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=[
            "shortest_path",
            "residual_risk",
            "blast_radius",
            "worst_case_financial_loss",
            "expected_financial_loss",
            "recovery_cost",
            "downtime_cost",
        ],
        top_k=5,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )

    # All rankings reference shared paths dict by stable ID (zero duplication)
    assert res.paths
    for cid, ranking in res.rankings.items():
        for entry in ranking.items:
            assert entry.path_id in res.paths, f"{cid} references missing path {entry.path_id}"
            assert entry.path_id.startswith("ap_")

    # Independent rankings disagree meaningfully:
    # - shortest_path #1 is the 1-hop path gw-pub -> db-small (value == 1.0)
    sp_top = res.rankings["shortest_path"].items[0]
    assert sp_top.value == 1.0
    sp_path = res.paths[sp_top.path_id]
    assert sp_path.node_ids == ("gw-pub", "db-small")
    # Strict scenario isolation: gw-pub -> db-small MUST NOT leak unrelated db-pii breach records
    assert sp_path.consequences is not None
    assert "db-pii" not in sp_path.consequences.data_breach_node_ids

    # - worst_case_financial_loss #1 targets db-pii via core-hub (NOT the 1-hop catalog DB)
    fin_top = res.rankings["worst_case_financial_loss"].items[0]
    assert res.paths[fin_top.path_id].target_component_id == "db-pii"
    assert fin_top.path_id != sp_top.path_id

    # - blast_radius #1 disrupts business dependents (dep-billing, dep-notify, biz-checkout) and exceeds 1-hop path
    br_top = res.rankings["blast_radius"].items[0]
    br_path = res.paths[br_top.path_id]
    assert br_top.path_id != sp_top.path_id
    assert br_path.consequences is not None
    assert "biz-checkout" in br_path.consequences.consequence_node_ids
    assert "biz-checkout" not in br_path.node_ids  # strict separation between path and consequences!
    assert br_top.value > (sp_path.metrics["blast_radius"].value or 0.0)

    # - expected_financial_loss is HONESTLY unavailable (no calibrated probability model)
    efl = res.rankings["expected_financial_loss"]
    assert efl.availability == CriterionAvailabilityStatus.UNAVAILABLE
    assert efl.items == ()
    assert efl.unavailable_reason and "probabilistycznego" in efl.unavailable_reason

    # - recovery_cost and downtime_cost are separated and distinct
    rc_top = res.rankings["recovery_cost"].items[0]
    dc_top = res.rankings["downtime_cost"].items[0]
    assert rc_top.value > 0
    assert dc_top.value > 0
    assert rc_top.value != dc_top.value

    # - Length calibration check: appending a low-risk intermediate node does NOT inflate residual_risk!
    # Compare gw-pub -> core-hub -> db-pii (peaks: 14, 18, 24) vs gw-pub -> api-fast -> core-hub -> db-pii (peaks: 14, 4, 18, 24)
    p_direct = next(
        p for p in res.paths.values() if p.node_ids == ("gw-pub", "core-hub", "db-pii")
    )
    p_longer = next(
        (p for p in res.paths.values() if p.node_ids == ("gw-pub", "api-fast", "core-hub", "db-pii")),
        None,
    )
    if p_longer is not None:
        assert p_direct.metrics["residual_risk"].value > p_longer.metrics["residual_risk"].value


def test_fair_budget_allocation_prevents_first_entry_starvation() -> None:
    """Entry 1 has a dense fanout trap; Entry 2 has a short 2-hop path to target. Round-robin MUST find Entry 2."""
    comps = [
        Node(id="a_entry_trap", name="Trap-Entry", type_key="nginx", properties={"exposed_public": True}),
        Node(id="z_entry_direct", name="Direct-Entry", type_key="nginx", properties={"exposed_public": True}),
        Node(id="z_mid", name="Direct-Mid", type_key="fastapi", properties={}),
        Node(id="target_db", name="Crown-DB", type_key="postgresql", properties={"data_classification": "pii_rodo"}),
    ]
    rels = [
        Edge(id="e_z1", source="z_entry_direct", target="z_mid", type_key="CALLS_API", properties={}),
        Edge(id="e_z2", source="z_mid", target="target_db", type_key="READS_WRITES", properties={}),
    ]
    # Add 40 trap nodes reachable from a_entry_trap in a dense mesh
    for i in range(40):
        comps.append(Node(id=f"trap_{i:02d}", name=f"Trap-{i}", type_key="fastapi", properties={}))
        rels.append(Edge(id=f"et_0_{i}", source="a_entry_trap", target=f"trap_{i:02d}", type_key="CALLS_API", properties={}))
    for i in range(20):
        for j in range(20, 40):
            rels.append(Edge(id=f"et_{i}_{j}", source=f"trap_{i:02d}", target=f"trap_{j:02d}", type_key="CALLS_API", properties={}))

    model = Model(components=comps, relationships=rels)
    types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
    }

    res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["shortest_path"],
        top_k=5,
        search_options=CandidateSearchOptions(max_depth=4, max_expansions=30, max_candidates=50),
        include_structural_attack_hops=False,
    )
    assert res.metadata.search_complete is False
    assert res.metadata.termination_reason == "expansion_budget_exhausted"
    assert res.metadata.ranking_scope == "evaluated_candidates"
    # Despite tiny expansion budget (30), round-robin gave z_entry_direct fair budget and found its path!
    assert res.metadata.entry_coverage["z_entry_direct"]["candidates"] >= 1
    assert any(p.entry_component_id == "z_entry_direct" and p.target_component_id == "target_db" for p in res.paths.values())


def test_permutation_invariance_stable_identity_and_evaluation_separation() -> None:
    model, types, findings_by_comp = _build_rich_reference_model()
    baseline_snapshot = copy.deepcopy(model.model_dump())

    res1 = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["residual_risk", "shortest_path", "worst_case_financial_loss"],
        top_k=5,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        scenario=ScenarioContext(cost_model="ponemon_ibm"),
    )
    # Reverse all components & relationships
    rev_model = Model(
        components=list(reversed(model.components)),
        relationships=list(reversed(model.relationships)),
    )
    res2 = analyze_attack_paths(
        model=rev_model,
        types=types,
        criteria=["residual_risk", "shortest_path", "worst_case_financial_loss"],
        top_k=5,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        scenario=ScenarioContext(cost_model="ponemon_ibm"),
    )
    # Different cost model -> same path IDs, different evaluation digest when economic metrics change!
    res3 = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["residual_risk", "shortest_path", "worst_case_financial_loss"],
        top_k=5,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        scenario=ScenarioContext(cost_model="conservative_direct"),
    )

    # Zero mutation of base model
    assert model.model_dump() == baseline_snapshot

    # Exact permutation invariance
    assert set(res1.paths.keys()) == set(res2.paths.keys())
    for cid in ("residual_risk", "shortest_path", "worst_case_financial_loss"):
        assert [(e.path_id, e.value, e.rank) for e in res1.rankings[cid].items] == [
            (e.path_id, e.value, e.rank) for e in res2.rankings[cid].items
        ]

    # Identity stability across rankings & cost model re-evaluation
    common_ids = set(res1.paths.keys()) & set(res3.paths.keys())
    assert common_ids
    pid = next(iter(common_ids))
    assert compute_attack_path_id(
        res1.paths[pid].node_ids,
        res1.paths[pid].edge_ids,
        res1.paths[pid].edge_types,
        scenario_identity=res1.paths[pid].scenario_context.identity_payload(),
    ) == pid


def test_missing_data_honesty_never_fabricates_zero() -> None:
    """Minimal topology with NO threat assessment, NO records, NO MTTR, NO financial inputs."""
    model = Model(
        components=[
            Node(id="e1", name="Edge", type_key="nginx", properties={"exposed_public": True}),
            Node(id="d1", name="Plain-Svc", type_key="fastapi", properties={}),
        ],
        relationships=[
            Edge(id="r1", source="e1", target="d1", type_key="CALLS_API", properties={}),
        ],
    )
    types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
    }
    res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=[
            "shortest_path",
            "residual_risk",
            "inherent_risk",
            "data_exposure",
            "recovery_time",
            "business_impact",
            "recovery_cost",
            "downtime_cost",
            "worst_case_financial_loss",
            "expected_financial_loss",
        ],
        has_threat_assessment=False,
    )
    assert res.rankings["shortest_path"].availability == CriterionAvailabilityStatus.AVAILABLE
    assert len(res.rankings["shortest_path"].items) == 1  # < 5 paths -> returns actual count (1)

    for must_be_unavailable in (
        "residual_risk",
        "inherent_risk",
        "data_exposure",
        "recovery_time",
        "business_impact",
        "recovery_cost",
        "downtime_cost",
        "worst_case_financial_loss",
        "expected_financial_loss",
    ):
        r = res.rankings[must_be_unavailable]
        assert r.availability == CriterionAvailabilityStatus.UNAVAILABLE, f"{must_be_unavailable} should be unavailable"
        assert r.items == ()
        assert r.unavailable_reason


def test_conditional_blocked_and_dos_separation_contracts() -> None:
    """Verify blocking PROTECTED_BY, unknown inspection_mode -> conditional, and pure DoS separation."""
    model = Model(
        components=[
            Node(
                id="entry",
                name="Public-Web",
                type_key="nginx",
                properties={"exposed_public": True, "tls_enabled": False, "auth_required": False, "patch_level": "outdated"},
            ),
            Node(
                id="svc-blocked",
                name="WAF-Protected-App",
                type_key="fastapi",
                properties={"tls_enabled": True, "auth_required": True, "patch_level": "up_to_date"},
            ),
            Node(
                id="svc-cond",
                name="Unknown-WAF-App",
                type_key="fastapi",
                properties={"tls_enabled": False, "auth_required": False},
            ),
            Node(id="waf-blk", name="Blocking-WAF", type_key="waf", properties={}),
            Node(id="waf-unk", name="Unconfigured-WAF", type_key="waf", properties={}),
            Node(
                id="db-target",
                name="Target-DB",
                type_key="postgresql",
                properties={"data_classification": "pii_rodo", "records_count": 10000, "tls_enabled": False, "auth_required": False},
            ),
        ],
        relationships=[
            Edge(id="e1", source="entry", target="svc-blocked", type_key="CALLS_API", properties={}),
            Edge(id="p1", source="svc-blocked", target="waf-blk", type_key="PROTECTED_BY", properties={"inspection_mode": "block_prevention"}),
            Edge(id="e2", source="svc-blocked", target="db-target", type_key="READS_WRITES", properties={}),
            Edge(id="e3", source="entry", target="svc-cond", type_key="CALLS_API", properties={}),
            Edge(id="p2", source="svc-cond", target="waf-unk", type_key="PROTECTED_BY", properties={}),
            Edge(id="e4", source="svc-cond", target="db-target", type_key="READS_WRITES", properties={"auth_mechanism": "none"}),
        ],
    )
    types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
        ("waf", 1): _ctype("waf", "Security"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
    }

    cond_vuln_scan = {
        "components": [],
        "misconfigurations": [
            {
                "component_id": "entry",
                "code": "MISCONF-NO-AUTH",
                "severity": "HIGH",
                "exploit_class": "auth_bypass",
                "impact_types": ["auth_bypass", "unauthorized_access"],
            },
            {
                "component_id": "svc-cond",
                "code": "MISCONF-NO-AUTH",
                "severity": "HIGH",
                "exploit_class": "auth_bypass",
                "impact_types": ["auth_bypass", "unauthorized_access"],
            },
        ],
    }

    # Default (include_blocked=False): blocked path excluded, conditional path retained and tagged conditional
    res_def = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["modelled_success_score", "shortest_path"],
        search_options=CandidateSearchOptions(include_blocked=False, include_conditional=True),
        vuln_scan=cond_vuln_scan,
    )
    assert all("svc-blocked" not in p.node_ids for p in res_def.paths.values())
    cond_paths = [p for p in res_def.paths.values() if "svc-cond" in p.node_ids]
    assert cond_paths
    assert cond_paths[0].validation_status == PathValidationStatus.CONDITIONAL

    # With include_blocked=True: blocked path appears explicitly marked BLOCKED
    res_blk = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["modelled_success_score", "shortest_path"],
        search_options=CandidateSearchOptions(include_blocked=True, include_conditional=True),
        vuln_scan=cond_vuln_scan,
    )
    blk_paths = [p for p in res_blk.paths.values() if "svc-blocked" in p.node_ids]
    assert blk_paths
    assert blk_paths[0].validation_status == PathValidationStatus.BLOCKED

    # Pure DoS-only CVE on hardened entry yields 0 confidentiality & 0 data exposure
    dos_model = Model(
        components=[
            Node(
                id="dos-gw",
                name="HTTP2-Gateway",
                type_key="nginx",
                properties={
                    "exposed_public": True,
                    "tls_enabled": True,
                    "auth_required": True,
                    "patch_level": "up_to_date",
                    "data_classification": "pii_rodo",
                    "records_count": 50000,
                },
            ),
        ],
        relationships=[],
    )
    dos_scan = {
        "components": [
            {
                "component_id": "dos-gw",
                "vulnerabilities": [
                    {
                        "cve_id": "CVE-2023-44487",
                        "title": "HTTP/2 Rapid Reset DoS",
                        "cvss_score": 7.5,
                        "attack_vector": "NETWORK",
                        "cisa_kev": True,
                        "ransomware_use": False,
                        "impact_types": ["dos"],
                        "is_dos_only": True,
                    }
                ],
            }
        ],
        "misconfigurations": [],
    }
    dos_res = analyze_attack_paths(
        model=dos_model,
        types={("nginx", 1): _ctype("nginx", "Network")},
        criteria=["modelled_success_score", "confidentiality_impact", "data_exposure", "availability_impact"],
        vuln_scan=dos_scan,
        search_options=CandidateSearchOptions(include_blocked=True),
    )
    assert dos_res.paths
    p_dos = next(iter(dos_res.paths.values()))
    assert p_dos.validation_status == PathValidationStatus.BLOCKED
    assert p_dos.metrics["confidentiality_impact"].value == 0.0
    assert p_dos.metrics["data_exposure"].value == 0.0


def test_custom_weights_validation_normalization_explainability_and_pareto() -> None:
    # 1. Invalid weights rejected cleanly
    with pytest.raises(InvalidWeightConfigError):
        validate_and_normalize_weights({}, DEFAULT_CRITERION_REGISTRY)
    with pytest.raises(InvalidWeightConfigError):
        validate_and_normalize_weights({"nonexistent_metric": 1.0}, DEFAULT_CRITERION_REGISTRY)
    with pytest.raises(InvalidWeightConfigError):
        validate_and_normalize_weights({"residual_risk": -0.5}, DEFAULT_CRITERION_REGISTRY)
    with pytest.raises(InvalidWeightConfigError):
        validate_and_normalize_weights({"residual_risk": float("nan")}, DEFAULT_CRITERION_REGISTRY)
    with pytest.raises(InvalidWeightConfigError):
        validate_and_normalize_weights({"residual_risk": 0.0, "shortest_path": 0.0}, DEFAULT_CRITERION_REGISTRY)
    with pytest.raises(InvalidWeightConfigError):
        validate_and_normalize_weights({"custom_weighted_score": 1.0}, DEFAULT_CRITERION_REGISTRY)

    # 2. Extreme weights normalize to exact 1.0 + correlation warning emitted
    norm_w, corr_warns = validate_and_normalize_weights(
        {"residual_risk": 1000.0, "maximum_path_risk": 1.0, "shortest_path": 500.0},
        DEFAULT_CRITERION_REGISTRY,
    )
    assert abs(sum(norm_w.values()) - 1.0) < 1e-6
    assert any("threat_residual_risk" in w for w in corr_warns)

    # 3. Direction-aware normalization (constant range & min/max inversion)
    sp_def = DEFAULT_CRITERION_REGISTRY.get("shortest_path")
    scale_sp = normalize_criterion_values(sp_def, {"a": 1.0, "b": 5.0})
    assert scale_sp.values["a"] == 1.0 and scale_sp.values["b"] == 0.0
    assert scale_sp.snapshot_comparable is False
    scale_const = normalize_criterion_values(sp_def, {"a": 3.0, "b": 3.0})
    assert scale_const.values == {"a": 0.5, "b": 0.5}

    # 4. End-to-end Custom Weighted Ranking with explainable contributions
    model, types, findings_by_comp = _build_rich_reference_model()
    res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["residual_risk", "shortest_path", "blast_radius"],
        custom_weights=CustomWeightConfig(
            name="Executive Risk Blend",
            weights={"residual_risk": 3.0, "blast_radius": 2.0, "shortest_path": 1.0},
            missing_data_policy=MissingDataPolicy.RENORMALIZE_AVAILABLE,
        ),
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
    )
    cw_rank = res.rankings["custom_weighted_score"]
    assert cw_rank.criterion_name == "Executive Risk Blend"
    assert cw_rank.availability == CriterionAvailabilityStatus.AVAILABLE
    assert len(cw_rank.items) >= 2
    first = cw_rank.items[0]
    assert len(first.contributions) == 3
    assert abs(sum(c.effective_weight for c in first.contributions) - 1.0) < 1e-5
    # Candidate-relative criteria emit explicit cross-snapshot comparability note
    assert any("snapshot" in n.lower() for n in cw_rank.normalization_notes)

    # 5. Pareto front hook works cleanly
    from app.domain.sim_engine.ranking import RankableItem

    rankable = [
        RankableItem(item_id=p.id, metrics=p.metrics, feature_nodes=p.node_ids, feature_edges=p.edge_ids)
        for p in res.paths.values()
    ]
    pareto = extract_pareto_front(rankable, ["shortest_path", "residual_risk"])
    assert len(pareto) >= 1


def test_diversity_ranking_filters_near_duplicate_paths_and_labels_mode() -> None:
    """Graph with 5 nearly identical parallel-edge paths + 1 completely disjoint path."""
    comps = [
        Node(id="e1", name="Entry-1", type_key="nginx", properties={"exposed_public": True}),
        Node(id="m1", name="Mid-1", type_key="fastapi", properties={}),
        Node(id="e2", name="Entry-2", type_key="nginx", properties={"exposed_public": True}),
        Node(id="m2", name="Mid-2", type_key="fastapi", properties={}),
        Node(id="db", name="Target-DB", type_key="postgresql", properties={"data_classification": "pii_rodo"}),
    ]
    rels = [
        Edge(id="r_e1_m1_a", source="e1", target="m1", type_key="CALLS_API", properties={}),
        Edge(id="r_e1_m1_b", source="e1", target="m1", type_key="ROUTES_TO", properties={}),
        Edge(id="r_e1_m1_c", source="e1", target="m1", type_key="REQUIRES", properties={}),
        Edge(id="r_m1_db", source="m1", target="db", type_key="READS_WRITES", properties={}),
        Edge(id="r_e2_m2", source="e2", target="m2", type_key="CALLS_API", properties={}),
        Edge(id="r_m2_db", source="m2", target="db", type_key="READS_WRITES", properties={}),
    ]
    model = Model(components=comps, relationships=rels)
    types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
    }
    findings = {
        "e1": [{"code": "T1", "status": "confirmed", "inherent_risk_score": 20.0, "residual_risk_score": 20.0}],
        "m1": [{"code": "T2", "status": "confirmed", "inherent_risk_score": 20.0, "residual_risk_score": 20.0}],
        "e2": [{"code": "T3", "status": "confirmed", "inherent_risk_score": 12.0, "residual_risk_score": 12.0}],
        "m2": [{"code": "T4", "status": "confirmed", "inherent_risk_score": 12.0, "residual_risk_score": 12.0}],
        "db": [{"code": "T5", "status": "confirmed", "inherent_risk_score": 18.0, "residual_risk_score": 18.0}],
    }

    strict_res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["residual_risk"],
        top_k=3,
        has_threat_assessment=True,
        findings_by_comp=findings,
        search_options=CandidateSearchOptions(diversity_enabled=False),
        include_structural_attack_hops=False,
    )
    diverse_res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["residual_risk"],
        top_k=3,
        has_threat_assessment=True,
        findings_by_comp=findings,
        search_options=CandidateSearchOptions(diversity_enabled=True, diversity_max_similarity=0.55),
        include_structural_attack_hops=False,
    )

    assert strict_res.rankings["residual_risk"].ranking_mode == "strict"
    assert all(strict_res.paths[e.path_id].entry_component_id == "e1" for e in strict_res.rankings["residual_risk"].items)

    div_r = diverse_res.rankings["residual_risk"]
    assert div_r.ranking_mode == "diverse"
    assert div_r.filtered_by_diversity_count >= 1
    # Disjoint path from e2 is surfaced in Diverse Ranking!
    assert any(diverse_res.paths[e.path_id].entry_component_id == "e2" for e in div_r.items)


def test_no_valid_paths_and_ha_failover_isolation() -> None:
    # 1. Disconnected graph -> graceful empty result
    empty_model = Model(
        components=[
            Node(id="e1", name="Web", type_key="nginx", properties={"exposed_public": True}),
            Node(id="db", name="Isolated-DB", type_key="postgresql", properties={"data_classification": "pii_rodo"}),
        ],
        relationships=[],
    )
    types = {("nginx", 1): _ctype("nginx", "Network"), ("postgresql", 1): _ctype("postgresql", "Database")}
    res_none = analyze_attack_paths(model=empty_model, types=types, criteria=["shortest_path", "blast_radius"])
    assert res_none.paths == {}
    assert res_none.metadata.candidate_count == 0
    assert res_none.rankings["shortest_path"].items == ()

    # 2. HA/Failover protects upstream consumer in isolated scenario evaluation
    ha_model = Model(
        components=[
            Node(id="gw", name="GW", type_key="nginx", properties={"exposed_public": True, "tls_enabled": False}),
            Node(id="db-pri", name="DB-Primary", type_key="postgresql", properties={"data_classification": "pii_rodo"}),
            Node(id="db-stby", name="DB-Standby", type_key="postgresql", properties={"data_classification": "pii_rodo"}),
            Node(id="app-ha", name="Consumer-App", type_key="fastapi", properties={}),
        ],
        relationships=[
            Edge(id="r1", source="gw", target="db-pri", type_key="READS_WRITES", properties={"auth_mechanism": "none"}),
            Edge(id="r2", source="app-ha", target="db-pri", type_key="REQUIRES", properties={}),
            Edge(id="r3", source="db-pri", target="db-stby", type_key="FAILOVER_TO", properties={"failover_mode": "automatic"}),
        ],
    )
    ha_types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
    }
    res_ha = analyze_attack_paths(
        model=ha_model,
        types=ha_types,
        criteria=["blast_radius", "availability_impact"],
        include_structural_attack_hops=False,
    )
    p = next(iter(res_ha.paths.values()))
    assert p.consequences is not None
    assert "app-ha" in p.consequences.protected_by_resilience_ids
    assert "app-ha" not in p.consequences.consequence_node_ids


@pytest.mark.integration
def test_api_endpoints_backward_compatibility_and_validation(client) -> None:
    # 1. Criteria catalog endpoint
    cat_res = client.get("/api/v1/simulations/attack-paths/criteria")
    assert cat_res.status_code == 200, cat_res.text
    cat_data = cat_res.json()
    assert cat_data["count"] >= 23
    ids = {c["id"] for c in cat_data["criteria"]}
    for expected in (
        "shortest_path",
        "path_complexity",
        "residual_risk",
        "inherent_risk",
        "average_path_risk",
        "maximum_path_risk",
        "modelled_success_score",
        "vulnerability_severity",
        "misconfiguration_exposure",
        "control_coverage_gap",
        "blast_radius",
        "availability_impact",
        "confidentiality_impact",
        "integrity_impact",
        "data_exposure",
        "business_impact",
        "recovery_time",
        "expected_financial_loss",
        "worst_case_financial_loss",
        "recovery_cost",
        "downtime_cost",
        "overall_risk",
        "custom_weighted_score",
    ):
        assert expected in ids

    # Create a persisted twin & Threat Assessment to test full cross-module API integration
    _p, _e, twin = create_twin(client, "MultiCriteriaAPI")
    model_dict = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-1",
                "name": "Public-NGINX",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                    "waf_protected": False,
                    "mttr_hours": 3.0,
                    "downtime_cost_per_hour_pln": 5000.0,
                },
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "api-1",
                "name": "Orders-API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {
                    "network_zone": "app_internal",
                    "auth_required": False,
                    "tls_enabled": False,
                    "mttr_hours": 4.0,
                    "incident_response_cost_pln": 12000.0,
                },
                "layout": {"x": 300, "y": 100},
            },
            {
                "id": "db-1",
                "name": "Orders-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "network_zone": "data_restricted",
                    "data_classification": "pii_rodo",
                    "records_count": 25000,
                    "encryption_at_rest": False,
                    "auth_required": False,
                    "tls_enabled": False,
                    "mttr_hours": 8.0,
                    "replacement_cost_pln": 50000.0,
                },
                "layout": {"x": 520, "y": 100},
            },
        ],
        "relationships": [
            {"id": "r1", "source": "gw-1", "target": "api-1", "type_key": "CALLS_API", "properties": {"auth_mechanism": "none"}},
            {"id": "r2", "source": "api-1", "target": "db-1", "type_key": "READS_WRITES", "properties": {"auth_mechanism": "none"}},
            {"id": "r3", "source": "gw-1", "target": "db-1", "type_key": "READS_WRITES", "properties": {"auth_mechanism": "none"}},
        ],
    }
    save_r = client.put(f"/api/v1/twins/{twin['id']}/model", json={"expected_revision": 0, **model_dict})
    assert save_r.status_code == 200, save_r.text

    assess_r = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={})
    assert assess_r.status_code == 201, assess_r.text
    aid = assess_r.json()["assessment"]["id"]

    # 2. Backward-compatible /simulations/attack WITHOUT path analysis returns exact legacy structure without attack_path_analysis
    legacy_atk = client.post(
        "/api/v1/simulations/attack",
        json={"model": model_dict, "attack_profile": "apt_data_exfiltration", "attacker_skill": "high"},
    )
    assert legacy_atk.status_code == 200, legacy_atk.text
    assert "attack_path_analysis" not in legacy_atk.json()
    assert "kill_chain" in legacy_atk.json()

    # 3. /simulations/attack WITH include_path_analysis=True returns BOTH aggregate AND multi-criteria analysis
    ext_atk = client.post(
        "/api/v1/simulations/attack",
        json={
            "model": model_dict,
            "twin_id": twin["id"],
            "include_path_analysis": True,
            "criteria": ["residual_risk", "shortest_path", "blast_radius", "expected_financial_loss"],
            "top_k": 5,
        },
    )
    assert ext_atk.status_code == 200, ext_atk.text
    ext_data = ext_atk.json()
    assert ext_data["summary"]["compromised_count"] == legacy_atk.json()["summary"]["compromised_count"]
    apa = ext_data["attack_path_analysis"]
    assert apa["rankings"]["residual_risk"]["availability"] == "available"
    assert apa["rankings"]["expected_financial_loss"]["availability"] == "unavailable"
    assert apa["metadata"]["candidate_count"] >= 2

    # 4. Dedicated POST /api/v1/simulations/attack-paths with custom weights
    ap_res = client.post(
        "/api/v1/simulations/attack-paths",
        json={
            "model": model_dict,
            "twin_id": twin["id"],
            "criteria": ["residual_risk", "shortest_path"],
            "top_k": 5,
            "custom_weights": {
                "name": "API Custom Blend",
                "weights": {"residual_risk": 0.6, "shortest_path": 0.4},
            },
            "search_options": {"max_depth": 6, "max_expansions": 2000, "diversity_enabled": False},
        },
    )
    assert ap_res.status_code == 200, ap_res.text
    ap_json = ap_res.json()
    assert "custom_weighted_score" in ap_json["rankings"]
    assert ap_json["rankings"]["custom_weighted_score"]["items"][0]["contributions"]

    # 5. Threat Modeling diagram & dedicated assessment attack-paths endpoint
    diag_r = client.get(f"/api/v1/twins/{twin['id']}/security/assessments/{aid}/diagram")
    assert diag_r.status_code == 200, diag_r.text
    diag_data = diag_r.json()
    assert len(diag_data["attack_paths"]) >= 2
    assert "attack_path_analysis" in diag_data

    tm_ap = client.post(
        f"/api/v1/twins/{twin['id']}/security/assessments/{aid}/attack-paths",
        json={"criteria": ["residual_risk", "shortest_path", "control_coverage_gap"], "top_k": 3},
    )
    assert tm_ap.status_code == 200, tm_ap.text
    assert tm_ap.json()["rankings"]["shortest_path"]["top_k_requested"] == 3

    # 6. Strict backend validation returns 422 on unknown criterion, bad top_k, and invalid weights
    bad_crit = client.post(
        "/api/v1/simulations/attack-paths",
        json={"model": model_dict, "criteria": ["not_a_real_criterion"]},
    )
    assert bad_crit.status_code == 422

    bad_topk = client.post(
        "/api/v1/simulations/attack-paths",
        json={"model": model_dict, "top_k": 50},
    )
    assert bad_topk.status_code == 422

    bad_weights = client.post(
        "/api/v1/simulations/attack-paths",
        json={
            "model": model_dict,
            "custom_weights": {"name": "Bad", "weights": {"residual_risk": -1.0}},
        },
    )
    assert bad_weights.status_code == 422

    # 7. Independent RBAC & mismatch protection for twin_id + assessment_id (H3: no existence oracle / silent bypass)
    missing_assess = client.post(
        "/api/v1/simulations/attack-paths",
        json={"model": model_dict, "assessment_id": "00000000-0000-0000-0000-000000000000"},
    )
    assert missing_assess.status_code == 404

    twin2 = client.post(f"/api/v1/environments/{_e['id']}/twins", json={"name": "Other-Twin"}).json()
    mismatched_assess = client.post(
        "/api/v1/simulations/attack-paths",
        json={"model": model_dict, "twin_id": twin2["id"], "assessment_id": aid},
    )
    assert mismatched_assess.status_code == 404


def test_review_fixes_lazy_catalog_backup_contracts_complete_status_and_strict_independence() -> None:
    """Regression suite covering C1, H1, H2, H4, M2, M4, M5 technical review fixes."""
    model, types, findings_by_comp = _build_rich_reference_model()

    # C1 & H1 & M2: Lazy query for shortest_path alone -> unselected criteria are NOT_EVALUATED (selectable!),
    # truly unavailable criteria stay UNAVAILABLE, paths without vuln_scan are TOPOLOGICAL_ONLY with Step 0.
    lazy_res = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["shortest_path"],
        has_threat_assessment=False,
        include_structural_attack_hops=False,
    )
    cat_by_id = {c.criterion_id: c for c in lazy_res.criteria_catalog}
    assert cat_by_id["shortest_path"].status == CriterionAvailabilityStatus.AVAILABLE
    assert cat_by_id["blast_radius"].status == CriterionAvailabilityStatus.NOT_EVALUATED
    assert cat_by_id["path_complexity"].status == CriterionAvailabilityStatus.NOT_EVALUATED
    assert cat_by_id["overall_risk"].status == CriterionAvailabilityStatus.NOT_EVALUATED
    assert cat_by_id["expected_financial_loss"].status == CriterionAvailabilityStatus.UNAVAILABLE
    assert cat_by_id["residual_risk"].status == CriterionAvailabilityStatus.UNAVAILABLE

    sample_path = next(iter(lazy_res.paths.values()))
    assert sample_path.validation_status == PathValidationStatus.TOPOLOGICAL_ONLY
    assert sample_path.steps[0].step_index == 0
    assert len(sample_path.steps) == sample_path.hop_count + 1

    # H4 & M5: Selecting economic criteria WITHOUT expected_financial_loss yields COMPLETE status,
    # and worst_case_financial_loss is coherent under worst_case_stress regardless of scenario cost_model.
    econ_pon = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["worst_case_financial_loss", "recovery_cost", "downtime_cost"],
        scenario=ScenarioContext(cost_model="ponemon_ibm"),
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )
    econ_cons = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["worst_case_financial_loss", "recovery_cost", "downtime_cost"],
        scenario=ScenarioContext(cost_model="conservative_direct"),
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )
    top_pon = econ_pon.rankings["worst_case_financial_loss"].items[0]
    top_cons = econ_cons.rankings["worst_case_financial_loss"].items[0]
    assert top_pon.value == top_cons.value
    p_pon = econ_pon.paths[top_pon.path_id]
    assert "expected_financial_loss" not in p_pon.metrics
    assert p_pon.evaluation_status == PathEvaluationStatus.COMPLETE

    # M4: Strict tie-breaker independence — adding residual_risk must NOT alter shortest_path ordering
    sp_only = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["shortest_path"],
        top_k=10,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )
    sp_with_risk = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["shortest_path", "residual_risk"],
        top_k=10,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )
    assert [e.path_id for e in sp_only.rankings["shortest_path"].items] == [
        e.path_id for e in sp_with_risk.rankings["shortest_path"].items
    ]

    # H2: BACKED_UP_BY contract under ransomware — mutable online backup != air-gapped WORM backup
    def _backup_model(air_gapped: bool, immutable: bool) -> Model:
        return Model(
            components=[
                Node(id="gw", name="GW", type_key="nginx", properties={"exposed_public": True, "auth_required": False}),
                Node(
                    id="db",
                    name="DB",
                    type_key="postgresql",
                    properties={
                        "data_classification": "pii_rodo",
                        "mttr_hours": 10.0,
                        "replacement_cost_pln": 100_000.0,
                        "auth_required": False,
                    },
                ),
                Node(id="bkp", name="Backup", type_key="minio", properties={}),
            ],
            relationships=[
                Edge(id="e1", source="gw", target="db", type_key="READS_WRITES", properties={"auth_mechanism": "none"}),
                Edge(
                    id="b1",
                    source="db",
                    target="bkp",
                    type_key="BACKED_UP_BY",
                    properties={"air_gapped": air_gapped, "immutable_worm": immutable},
                ),
            ],
        )

    bkp_types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
        ("minio", 1): _ctype("minio", "Storage"),
    }
    bkp_scan = {
        "components": [],
        "misconfigurations": [
            {"component_id": "gw", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
        ],
    }
    res_unsafe = analyze_attack_paths(
        model=_backup_model(air_gapped=False, immutable=False),
        types=bkp_types,
        criteria=["recovery_cost", "recovery_time"],
        scenario=ScenarioContext(attack_profile="ransomware"),
        vuln_scan=bkp_scan,
        target_component_ids=["db"],
        include_structural_attack_hops=False,
    )
    res_safe = analyze_attack_paths(
        model=_backup_model(air_gapped=True, immutable=True),
        types=bkp_types,
        criteria=["recovery_cost", "recovery_time"],
        scenario=ScenarioContext(attack_profile="ransomware"),
        vuln_scan=bkp_scan,
        target_component_ids=["db"],
        include_structural_attack_hops=False,
    )
    unsafe_cost = res_unsafe.rankings["recovery_cost"].items[0].value
    safe_cost = res_safe.rankings["recovery_cost"].items[0].value
    unsafe_time = res_unsafe.rankings["recovery_time"].items[0].value
    safe_time = res_safe.rankings["recovery_time"].items[0].value
    assert unsafe_cost > safe_cost * 2.5
    assert unsafe_time > safe_time


def test_benchmark_write_json_report_confines_paths(tmp_path, monkeypatch):
    """Benchmark JSON writer must confine paths to cwd and reject traversal/outside paths."""
    import json
    from scripts.benchmark_attack_paths import _write_json_report

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    monkeypatch.chdir(work_dir)

    out1 = _write_json_report("report.json", {"ok": True})
    assert out1 == (work_dir / "report.json").resolve()
    assert json.loads(out1.read_text(encoding="utf-8")) == {"ok": True}

    out2 = _write_json_report("nested/sub/report.json", {"nested": 1})
    assert out2 == (work_dir / "nested" / "sub" / "report.json").resolve()
    assert json.loads(out2.read_text(encoding="utf-8")) == {"nested": 1}

    sibling = tmp_path / "work_evil" / "escape.json"
    for bad in [
        "",
        ".",
        "bad\x00.json",
        "../escape.json",
        "nested/../../escape.json",
        str(sibling),
        str(tmp_path / "outside.json"),
    ]:
        with pytest.raises(ValueError):
            _write_json_report(bad, {"bad": True})


def test_search_metadata_options_blocked_node_separation_and_single_path_evaluation() -> None:
    """Verify real executed search_options in metadata, blocked-step node isolation, and single-path evaluation."""
    from app.domain.sim_engine.attack_paths import evaluate_single_attack_path

    model, types, findings_by_comp = _build_rich_reference_model()
    custom_opts = CandidateSearchOptions(
        max_depth=5,
        max_expansions=777,
        max_candidates=88,
        max_slack_hops=1,
        max_visits_per_node=6,
        max_wall_time_ms=3200,
        max_memory_mb=128,
        include_blocked=True,
        include_conditional=True,
        diversity_enabled=True,
        diversity_max_similarity=0.65,
    )
    lazy = analyze_attack_paths(
        model=model,
        types=types,
        criteria=["shortest_path"],
        search_options=custom_opts,
        has_threat_assessment=False,
        include_structural_attack_hops=False,
    )
    # 1. Real executed search_options preserved in SearchMetadata (not hardcoded defaults)
    assert lazy.metadata.search_options.max_depth == 5
    assert lazy.metadata.search_options.max_expansions == 777
    assert lazy.metadata.search_options.max_candidates == 88
    assert lazy.metadata.search_options.max_wall_time_ms == 3200
    assert lazy.metadata.search_options.max_memory_mb == 128
    assert lazy.metadata.search_options.diversity_enabled is True

    # 2. Single-path additional evaluation fills consequences & economics for ONE path without re-running search
    target_path = next(
        p for p in lazy.paths.values() if p.node_ids == ("gw-pub", "core-hub", "db-pii")
    )
    assert target_path.consequences is None
    assert "worst_case_financial_loss" not in target_path.metrics

    baseline_dump = copy.deepcopy(model.model_dump())
    ref_vuln_scan = {
        "components": [],
        "misconfigurations": [
            {"component_id": "gw-pub", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
            {"component_id": "core-hub", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
            {"component_id": "db-pii", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
        ],
    }
    single_res = evaluate_single_attack_path(
        model=model,
        types=types,
        node_ids=target_path.node_ids,
        edge_ids=target_path.edge_ids,
        edge_types=target_path.edge_types,
        expected_path_id=target_path.id,
        scenario=target_path.scenario_context,
        snapshot_id="snap-test-01",
        vuln_scan=ref_vuln_scan,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )
    assert model.model_dump() == baseline_dump
    enriched = single_res.path
    assert enriched.id == target_path.id
    assert enriched.snapshot_id == "snap-test-01"
    assert enriched.consequences is not None
    assert enriched.consequences.estimated_scenario_loss_pln is not None
    assert enriched.consequences.scenario_loss_pln is not None
    assert enriched.consequences.downtime_cost_pln is not None
    assert enriched.consequences.recovery_cost_pln is not None
    assert enriched.consequences.data_breach_cost_pln is not None
    assert enriched.consequences.potential_regulatory_penalty_max_pln is not None
    assert len(enriched.consequences.data_breaches_detail) >= 1
    assert len(enriched.consequences.regulatory_regimes_detail) >= 1
    # M1: Default single-path enrichment does NOT poison evaluation_status to PARTIAL via expected_financial_loss
    assert enriched.evaluation_status == PathEvaluationStatus.COMPLETE
    assert "expected_financial_loss" not in enriched.metrics

    # Explicit request for expected_financial_loss still reports UNAVAILABLE honestly (never fabricated!)
    efl_res = evaluate_single_attack_path(
        model=model,
        types=types,
        node_ids=target_path.node_ids,
        edge_ids=target_path.edge_ids,
        edge_types=target_path.edge_types,
        expected_path_id=target_path.id,
        criteria=["expected_financial_loss", "worst_case_financial_loss"],
        scenario=target_path.scenario_context,
        vuln_scan=ref_vuln_scan,
        has_threat_assessment=True,
        findings_by_comp=findings_by_comp,
        include_structural_attack_hops=False,
    )
    assert efl_res.path.metrics["expected_financial_loss"].presence.value == "unavailable"
    assert efl_res.path.metrics["expected_financial_loss"].value is None
    assert efl_res.path.evaluation_status == PathEvaluationStatus.PARTIAL

    # 3. Mismatched path ID, cycle, or non-existent edge rejected cleanly
    with pytest.raises(ValueError, match="Path identity mismatch"):
        evaluate_single_attack_path(
            model=model,
            types=types,
            node_ids=target_path.node_ids,
            edge_ids=target_path.edge_ids,
            expected_path_id="ap_wrong_id",
            include_structural_attack_hops=False,
        )
    with pytest.raises(ValueError, match="repeated components"):
        evaluate_single_attack_path(
            model=model,
            types=types,
            node_ids=("gw-pub", "core-hub", "gw-pub"),
            edge_ids=("e-gw-hub", "e-hub-pii"),
        )
    with pytest.raises(ValueError, match="does not exist"):
        evaluate_single_attack_path(
            model=model,
            types=types,
            node_ids=("gw-pub", "db-pii"),
            edge_ids=("nonexistent-edge",),
        )

    # 4. Blocked step strictly separates path_node_ids vs compromised_node_ids vs blocked_node_ids
    blk_model = Model(
        components=[
            Node(id="entry", name="Public-Web", type_key="nginx", properties={"exposed_public": True, "auth_required": False}),
            Node(id="waf-app", name="WAF-App", type_key="fastapi", properties={"tls_enabled": True, "auth_required": True, "patch_level": "up_to_date"}),
            Node(id="waf", name="WAF", type_key="waf", properties={}),
            Node(id="pii-db", name="PII-DB", type_key="postgresql", properties={"data_classification": "pii_rodo", "records_count": 40000}),
        ],
        relationships=[
            Edge(id="e1", source="entry", target="waf-app", type_key="CALLS_API", properties={}),
            Edge(id="p1", source="waf-app", target="waf", type_key="PROTECTED_BY", properties={"inspection_mode": "block_prevention"}),
            Edge(id="e2", source="waf-app", target="pii-db", type_key="READS_WRITES", properties={"auth_mechanism": "none"}),
        ],
    )
    blk_types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("fastapi", 1): _ctype("fastapi", "Application"),
        ("waf", 1): _ctype("waf", "Security"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
    }
    blk_scan = {
        "components": [],
        "misconfigurations": [
            {"component_id": "entry", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
        ],
    }
    blk_eval = evaluate_single_attack_path(
        model=blk_model,
        types=blk_types,
        node_ids=("entry", "waf-app", "pii-db"),
        edge_ids=("e1", "e2"),
        vuln_scan=blk_scan,
        include_structural_attack_hops=False,
    )
    assert blk_eval.path.validation_status == PathValidationStatus.BLOCKED
    assert blk_eval.path.consequences is not None
    assert blk_eval.path.consequences.path_node_ids == ("entry", "waf-app", "pii-db")
    assert blk_eval.path.consequences.compromised_node_ids == ("entry",)
    assert "waf-app" in blk_eval.path.consequences.blocked_node_ids
    assert "pii-db" in blk_eval.path.consequences.blocked_node_ids
    assert "pii-db" not in blk_eval.path.consequences.compromised_node_ids
    assert "pii-db" not in blk_eval.path.consequences.data_breach_node_ids

    # 5. M2: Reject 1-node Business component and non_propagating edges (MONITORED_BY)
    biz_mon_model = Model(
        components=[
            Node(id="gw", name="GW", type_key="nginx", properties={"exposed_public": True}),
            Node(id="siem", name="SIEM", type_key="siem", properties={}),
            Node(id="biz", name="Checkout-Service", type_key="business_service", properties={}),
        ],
        relationships=[
            Edge(id="m1", source="gw", target="siem", type_key="MONITORED_BY", properties={}),
        ],
    )
    biz_mon_types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("siem", 1): _ctype("siem", "Security"),
        ("business_service", 1): _ctype("business_service", "Business"),
    }
    with pytest.raises(ValueError, match="Business component"):
        evaluate_single_attack_path(
            model=biz_mon_model,
            types=biz_mon_types,
            node_ids=("biz",),
            edge_ids=(),
            include_structural_attack_hops=False,
        )
    with pytest.raises(ValueError, match="non-propagating"):
        evaluate_single_attack_path(
            model=biz_mon_model,
            types=biz_mon_types,
            node_ids=("gw", "siem"),
            edge_ids=("m1",),
            include_structural_attack_hops=False,
        )

    # 6. M3: worst_case_stress reputation multiplier invariant (estimated <= worst_case) & fair_ale warning
    rep_model = Model(
        components=[
            Node(
                id="gw",
                name="Public-GW",
                type_key="nginx",
                properties={
                    "exposed_public": True,
                    "auth_required": False,
                    "reputational_loss_pln": 100_000.0,
                    "mttr_hours": 4.0,
                    "downtime_cost_per_hour_pln": 5_000.0,
                },
            ),
            Node(
                id="db",
                name="Core-DB",
                type_key="postgresql",
                properties={
                    "auth_required": False,
                    "reputational_loss_pln": 200_000.0,
                    "mttr_hours": 6.0,
                    "replacement_cost_pln": 50_000.0,
                },
            ),
        ],
        relationships=[
            Edge(id="e1", source="gw", target="db", type_key="READS_WRITES", properties={"auth_mechanism": "none"}),
        ],
    )
    rep_types = {
        ("nginx", 1): _ctype("nginx", "Network"),
        ("postgresql", 1): _ctype("postgresql", "Database"),
    }
    rep_scan = {
        "components": [],
        "misconfigurations": [
            {"component_id": "gw", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
            {"component_id": "db", "code": "MISCONF-NO-AUTH", "severity": "HIGH", "impact_types": ["auth_bypass"]},
        ],
    }
    wc_eval = evaluate_single_attack_path(
        model=rep_model,
        types=rep_types,
        node_ids=("gw", "db"),
        edge_ids=("e1",),
        criteria=["worst_case_financial_loss", "downtime_cost", "recovery_cost"],
        scenario=ScenarioContext(cost_model="worst_case_stress"),
        vuln_scan=rep_scan,
        include_structural_attack_hops=False,
    )
    assert wc_eval.path.consequences is not None
    assert wc_eval.path.consequences.reputational_loss_pln == 450_000.0
    assert wc_eval.path.consequences.estimated_scenario_loss_pln is not None
    assert wc_eval.path.consequences.scenario_loss_pln is not None
    assert wc_eval.path.consequences.estimated_scenario_loss_pln <= wc_eval.path.consequences.scenario_loss_pln
    assert wc_eval.path.consequences.estimated_scenario_loss_pln == wc_eval.path.consequences.scenario_loss_pln

    fair_eval = evaluate_single_attack_path(
        model=rep_model,
        types=rep_types,
        node_ids=("gw", "db"),
        edge_ids=("e1",),
        criteria=["worst_case_financial_loss"],
        scenario=ScenarioContext(cost_model="fair_ale"),
        vuln_scan=rep_scan,
        include_structural_attack_hops=False,
    )
    assert any("fair_ale" in w for w in fair_eval.warnings)


@pytest.mark.integration
def test_api_single_path_evaluate_and_global_methodology_metadata(client) -> None:
    """Verify POST /simulations/attack methodology block and POST /simulations/attack-paths/evaluate endpoint."""
    _p, _e, twin = create_twin(client, "ResultScopeAPI")
    model_dict = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-1",
                "name": "Edge-NGINX",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "network_zone": "public_dmz", "tls_enabled": False, "waf_protected": False, "mttr_hours": 2.0},
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-1",
                "name": "Vault-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "network_zone": "data_restricted",
                    "data_classification": "pii_rodo",
                    "regulatory_regime": "rodo_gdpr",
                    "records_count": 12000,
                    "encryption_at_rest": False,
                    "auth_required": False,
                    "tls_enabled": False,
                    "mttr_hours": 6.0,
                    "downtime_cost_per_hour_pln": 8000.0,
                    "replacement_cost_pln": 40000.0,
                },
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {"id": "r-gw-db", "source": "gw-1", "target": "db-1", "type_key": "READS_WRITES", "properties": {"auth_mechanism": "none"}},
        ],
    }
    client.put(f"/api/v1/twins/{twin['id']}/model", json={"expected_revision": 0, **model_dict})

    # 1. Global simulation returns backward-compatible fields + additive methodology metadata
    sim_r = client.post(
        "/api/v1/simulations/attack",
        json={
            "model": model_dict,
            "twin_id": twin["id"],
            "include_path_analysis": True,
            "criteria": ["shortest_path"],
            "search_options": {"max_depth": 7, "max_expansions": 950, "max_candidates": 60},
        },
    )
    assert sim_r.status_code == 200, sim_r.text
    sim_json = sim_r.json()
    assert sim_json["methodology"]["scope"] == "global_propagation"
    assert sim_json["methodology"]["is_calibrated_probability"] is False
    assert sim_json["attack_path_analysis"]["metadata"]["search_options"]["max_depth"] == 7
    assert sim_json["attack_path_analysis"]["metadata"]["search_options"]["max_expansions"] == 950
    assert sim_json["attack_path_analysis"]["metadata"]["search_options"]["max_candidates"] == 60

    path_item = next(iter(sim_json["attack_path_analysis"]["paths"].values()))
    assert path_item["consequences"] is None

    # 2. Evaluate additional consequences on ONLY that single path
    eval_r = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={
            "model": model_dict,
            "twin_id": twin["id"],
            "node_ids": path_item["node_ids"],
            "edge_ids": path_item["edge_ids"],
            "edge_types": path_item["edge_types"],
            "expected_path_id": path_item["id"],
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
        },
    )
    assert eval_r.status_code == 200, eval_r.text
    eval_json = eval_r.json()
    assert eval_json["path"]["id"] == path_item["id"]
    assert eval_json["path"]["consequences"] is not None
    assert eval_json["path"]["consequences"]["downtime_cost_pln"] > 0
    assert eval_json["path"]["consequences"]["recovery_cost_pln"] > 0
    # Default single-path enrichment keeps COMPLETE when model provides all inputs for computable criteria
    assert eval_json["path"]["evaluation_status"] == "complete"

    # Explicit request for expected_financial_loss still returns UNAVAILABLE honestly
    eval_efl = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={
            "model": model_dict,
            "twin_id": twin["id"],
            "node_ids": path_item["node_ids"],
            "edge_ids": path_item["edge_ids"],
            "edge_types": path_item["edge_types"],
            "expected_path_id": path_item["id"],
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "criteria": ["expected_financial_loss", "worst_case_financial_loss"],
        },
    )
    assert eval_efl.status_code == 200, eval_efl.text
    assert eval_efl.json()["path"]["metrics"]["expected_financial_loss"]["presence"] == "unavailable"
    assert eval_efl.json()["path"]["metrics"]["expected_financial_loss"]["value"] is None

    # 3. Invalid path / mismatched ID returns 422 cleanly
    bad_eval = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={
            "model": model_dict,
            "node_ids": path_item["node_ids"],
            "edge_ids": path_item["edge_ids"],
            "expected_path_id": "ap_tampered",
        },
    )
    assert bad_eval.status_code == 422


@pytest.mark.security
def test_api_single_path_evaluate_rbac_and_snapshot_isolation(client, monkeypatch) -> None:
    """Verify RBAC permission enforcement and cross-project snapshot_id/twin_id isolation on /attack-paths/evaluate."""
    p_a = client.post("/api/v1/projects", json={"name": "EvalRBAC-Alpha"}).json()
    e_a = client.post(f"/api/v1/projects/{p_a['id']}/environments", json={"name": "DEV"}).json()
    twin_a = client.post(f"/api/v1/environments/{e_a['id']}/twins", json={"name": "Alpha-Twin"}).json()

    p_b = client.post("/api/v1/projects", json={"name": "EvalRBAC-Beta"}).json()
    e_b = client.post(f"/api/v1/projects/{p_b['id']}/environments", json={"name": "DEV"}).json()
    twin_b = client.post(f"/api/v1/environments/{e_b['id']}/twins", json={"name": "Beta-Twin"}).json()

    model_dict = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-1",
                "name": "Edge-NGINX",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "auth_required": False},
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-1",
                "name": "Vault-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"data_classification": "pii_rodo", "records_count": 5000, "auth_required": False},
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {"id": "r-gw-db", "source": "gw-1", "target": "db-1", "type_key": "READS_WRITES", "properties": {"auth_mechanism": "none"}},
        ],
    }
    assert client.put(f"/api/v1/twins/{twin_a['id']}/model", json={"expected_revision": 0, **model_dict}).status_code == 200
    assert client.put(f"/api/v1/twins/{twin_b['id']}/model", json={"expected_revision": 0, **model_dict}).status_code == 200

    snap_a = client.post(f"/api/v1/twins/{twin_a['id']}/snapshots", json={"name": "alpha-snap"}).json()
    snap_b = client.post(f"/api/v1/twins/{twin_b['id']}/snapshots", json={"name": "beta-snap"}).json()

    viewer_u = client.post(
        "/api/v1/auth/users",
        json={"username": "eval_viewer", "display_name": "Viewer", "password": "ViewerPassword123!", "global_role": "member"},
    ).json()
    analyst_a = client.post(
        "/api/v1/auth/users",
        json={"username": "eval_analyst_a", "display_name": "Analyst A", "password": "AnalystPassword123!", "global_role": "member"},
    ).json()
    assert client.put(f"/api/v1/projects/{p_a['id']}/members", json={"user_id": viewer_u["id"], "role": "viewer"}).status_code == 200
    assert client.put(f"/api/v1/projects/{p_a['id']}/members", json={"user_id": analyst_a["id"], "role": "security_analyst"}).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "SinglePathEvalRbacTestKey2026!")

    def _hdr(username: str, password: str) -> dict[str, str]:
        tok = client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert tok.status_code == 200, tok.text
        return {"Authorization": f"Bearer {tok.json()['access_token']}"}

    h_viewer = _hdr("eval_viewer", "ViewerPassword123!")
    h_analyst_a = _hdr("eval_analyst_a", "AnalystPassword123!")

    base_payload = {
        "model": model_dict,
        "node_ids": ["gw-1", "db-1"],
        "edge_ids": ["r-gw-db"],
        "edge_types": ["READS_WRITES"],
    }

    # 1. Viewer lacks security:simulate -> 403
    assert client.post("/api/v1/simulations/attack-paths/evaluate", json=base_payload, headers=h_viewer).status_code == 403

    # 2. Analyst A attempting cross-project twin_id or snapshot_id -> 403 (no existence oracle)
    assert client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={**base_payload, "twin_id": twin_b["id"]},
        headers=h_analyst_a,
    ).status_code == 403
    assert client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={**base_payload, "twin_id": twin_a["id"], "snapshot_id": snap_b["id"]},
        headers=h_analyst_a,
    ).status_code == 403

    # 3. Non-existent snapshot_id -> 404
    assert client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={**base_payload, "twin_id": twin_a["id"], "snapshot_id": "nonexistent-snap-id"},
        headers=h_analyst_a,
    ).status_code == 404

    # 4. Authorized analyst with own twin_id + own snapshot_id -> 200
    ok_res = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={**base_payload, "twin_id": twin_a["id"], "snapshot_id": snap_a["id"]},
        headers=h_analyst_a,
    )
    assert ok_res.status_code == 200, ok_res.text
    assert ok_res.json()["path"]["snapshot_id"] == snap_a["id"]


@pytest.mark.regression
def test_api_single_path_evaluate_resolves_twin_assessment_before_path_id_check(client) -> None:
    """H1 regression: /attack-paths/evaluate with twin_id (and omitted assessment_id) MUST resolve the twin's
    latest Threat Assessment BEFORE checking expected_path_id and hashing the returned AttackPath.id."""
    proj = client.post("/api/v1/projects", json={"name": "EvalResolveAssessProj"}).json()
    env = client.post(f"/api/v1/projects/{proj['id']}/environments", json={"name": "PROD"}).json()
    twin = client.post(f"/api/v1/environments/{env['id']}/twins", json={"name": "Main"}).json()
    tid = twin["id"]

    model_dict = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-pub",
                "name": "Public-NGINX",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "auth_required": False},
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-core",
                "name": "Core-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"data_classification": "pii_rodo", "records_count": 10000, "auth_required": False},
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": "e-gw-db",
                "source": "gw-pub",
                "target": "db-core",
                "type_key": "READS_WRITES",
                "properties": {"auth_mechanism": "none"},
            }
        ],
    }
    assert client.put(f"/api/v1/twins/{tid}/model", json={"expected_revision": 0, **model_dict}).status_code == 200

    # Create a Threat Assessment on the twin so twin_id resolves a non-null assessment_id
    assess_res = client.post(f"/api/v1/twins/{tid}/security/assessments", json={"scope": "full"})
    assert assess_res.status_code in (200, 201), assess_res.text
    resolved_aid = assess_res.json()["assessment"]["id"]
    assert resolved_aid

    # 1. Run multi-criteria analysis passing twin_id without explicit assessment_id
    ap_res = client.post(
        "/api/v1/simulations/attack-paths",
        json={
            "model": model_dict,
            "twin_id": tid,
            "criteria": ["shortest_path"],
            "top_k": 5,
        },
    )
    assert ap_res.status_code == 200, ap_res.text
    ap_data = ap_res.json()
    assert ap_data["paths"]
    first_path = next(iter(ap_data["paths"].values()))
    assert first_path["scenario_context"]["assessment_id"] == resolved_aid

    # 2. Enrich the same path passing twin_id + expected_path_id WITHOUT explicit assessment_id -> MUST return 200 & identical path.id
    eval_with_expected = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={
            "model": model_dict,
            "twin_id": tid,
            "node_ids": first_path["node_ids"],
            "edge_ids": first_path["edge_ids"],
            "edge_types": first_path["edge_types"],
            "expected_path_id": first_path["id"],
        },
    )
    assert eval_with_expected.status_code == 200, eval_with_expected.text
    enriched = eval_with_expected.json()["path"]
    assert enriched["id"] == first_path["id"]
    assert enriched["scenario_context"]["assessment_id"] == resolved_aid

    # 3. Without expected_path_id, returned path.id MUST still equal the resolved-assessment deterministic hash
    eval_no_expected = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={
            "model": model_dict,
            "twin_id": tid,
            "node_ids": first_path["node_ids"],
            "edge_ids": first_path["edge_ids"],
            "edge_types": first_path["edge_types"],
        },
    )
    assert eval_no_expected.status_code == 200, eval_no_expected.text
    assert eval_no_expected.json()["path"]["id"] == first_path["id"]

    # 4. Tampered expected_path_id with twin_id MUST still be rejected with 422
    tampered = client.post(
        "/api/v1/simulations/attack-paths/evaluate",
        json={
            "model": model_dict,
            "twin_id": tid,
            "node_ids": first_path["node_ids"],
            "edge_ids": first_path["edge_ids"],
            "edge_types": first_path["edge_types"],
            "expected_path_id": "ap_definitely_wrong",
        },
    )
    assert tampered.status_code == 422
