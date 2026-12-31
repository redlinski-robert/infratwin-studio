"""Comprehensive unit, integration, and regression tests for Failure Propagation Models.

Covers all 34 required scenarios from the specification:
1. Simple chain                          18. Hard dependency failure with low weight
2. Branched graph                        19. Effective failover
3. Cyclic graph                          20. Unavailable standby (+ failed standby dependency)
4. Disconnected graph                    21. Replicas on the same physical host
5. Multiple simultaneous failure sources 22. Shared storage failure
6. Multiple paths to one component       23. Network partition
7. No double-counting of impacts         24. Data corruption (+ backup does NOT stop outage)
8. Edge weight = 0                       25. Missing required parameters & provenance warnings
9. Edge weight = 1                       26. Invalid configuration values (NaN, Inf, ranges, K>N)
10. Partial source degradation           27. Non-convergence before max_iterations
11. All 3 aggregation methods            28. Determinism across repeated runs
12. Crossing degradation threshold       29. Order independence (shuffled nodes & edges)
13. Crossing failure threshold           30. Zero mutation of original Model
14. Exact threshold equality (>=)        31. Independence of compared simulation states
15. Boolean AND                          32. Backward compatibility of BFS (standard & legacy_v1)
16. Boolean OR                           33. JSON serialization & deserialization round-trip
17. Boolean K-of-N & compound groups     34. Exact parity between comparison & single runs
+ REST API endpoints (/simulations/failure/models, /failure, /failure/compare, /visualize)
+ Registry & validate_model() property validation for new propagation fields.
"""
from __future__ import annotations

import copy
import json
import math
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.domain.failure_sim import (
    compare_failure_simulations,
    list_failure_propagation_models,
    simulate_failure,
    simulate_failure_on_topology,
)
from app.domain.schemas import (
    Edge,
    FailureModelCompareSpec,
    FailureSimulationCompareRequest,
    FailureSimulationRequest,
    Model,
    Node,
)
from app.domain.sim_engine.failure_propagation import (
    DEFAULT_FAILURE_PROPAGATION_REGISTRY,
    ComponentThresholdOverride,
    DependencyGroupRuleInput,
    FailurePropagationParamsInput,
    UnknownPropagationModelError,
    build_shared_topology,
)
from app.domain.validation import InvalidModel, validate_model
from app.core.config import REGISTRY_DIR
from app.persistence.db import SessionLocal
from app.registry.loader import _build_default_catalog, _load_yaml_components
from tests.conftest import create_twin

P = "/api/v1"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _node(cid: str, type_key: str, props: dict | None = None, name: str | None = None, parent_id: str | None = None) -> Node:
    return Node(
        id=cid,
        name=name or cid,
        type_key=type_key,
        type_version=1,
        parent_id=parent_id,
        properties=dict(props or {}),
    )


def _edge(eid: str, src: str, tgt: str, type_key: str, props: dict | None = None) -> Edge:
    return Edge(
        id=eid,
        source=src,
        target=tgt,
        type_key=type_key,
        properties=dict(props or {}),
    )


def _catalog_types() -> dict[tuple[str, int], SimpleNamespace]:
    builtins, _ = _build_default_catalog()
    yaml_extras = _load_yaml_components(REGISTRY_DIR)
    out: dict[tuple[str, int], SimpleNamespace] = {}
    for spec in [*builtins, *yaml_extras]:
        out[(spec["key"], int(spec.get("version", 1)))] = SimpleNamespace(
            key=spec["key"],
            version=int(spec.get("version", 1)),
            label=spec.get("label", spec["key"]),
            category=spec.get("category", "Custom"),
            resource_role=spec.get("resource_role", "consumer"),
            presentation_scope=spec.get("presentation_scope", "main_graph"),
            hierarchy_rules=spec.get("hierarchy_rules") or {},
            schema=spec.get("schema") or {},
        )
    return out


_TYPES = _catalog_types()


def _run(
    model: Model,
    failed_ids: list[str],
    *,
    propagation_model: str = "deterministic_bfs",
    propagation_params: FailurePropagationParamsInput | None = None,
    failure_mode: str = "crash_outage",
    ha_works: bool | None = True,
    failover_works: bool = True,
    replication_works: bool | None = True,
    dependency_groups: list[DependencyGroupRuleInput] | None = None,
    source_degradation: float | None = None,
    compatibility_mode: str = "standard",
    duration_hours: float = 4.0,
) -> dict:
    topo = build_shared_topology(model, _TYPES)
    req = FailureSimulationRequest(
        model=model,
        failed_component_ids=failed_ids,
        failure_mode=failure_mode,  # type: ignore[arg-type]
        duration_hours=duration_hours,
        ha_works=ha_works,
        failover_works=failover_works,
        replication_works=replication_works,
        propagation_model=propagation_model,  # type: ignore[arg-type]
        propagation_params=propagation_params,
        dependency_groups=dependency_groups or [],
        source_degradation=source_degradation,
        compatibility_mode=compatibility_mode,  # type: ignore[arg-type]
    )
    return simulate_failure_on_topology(topo, req)


# ---------------------------------------------------------------------------
# 1. Simple dependency chain
# ---------------------------------------------------------------------------

def test_01_simple_dependency_chain_all_models():
    """Chain: Business -> Backend -> PostgreSQL (HOSTED_ON Host)."""
    m = Model(
        components=[
            _node("host", "physical_server", {"cpu_cores": 16, "memory_gb": 64}),
            _node("db", "postgresql", {"downtime_cost_per_hour_pln": 1000}),
            _node("api", "backend", {"downtime_cost_per_hour_pln": 2000}),
            _node("biz", "business_service", {"revenue_per_hour_pln": 5000}),
        ],
        relationships=[
            _edge("e1", "db", "host", "HOSTED_ON"),
            _edge("e2", "api", "db", "READS_WRITES", {"dependency_weight": 0.9}),
            _edge("e3", "biz", "api", "REQUIRES", {"dependency_weight": 0.9}),
        ],
    )
    bfs = _run(m, ["host"], propagation_model="deterministic_bfs")
    assert bfs["component_states"]["host"]["status"] == "failed_direct"
    assert bfs["component_states"]["db"]["status"] == "failed_cascade"
    assert bfs["component_states"]["api"]["status"] == "failed_cascade"
    assert bfs["component_states"]["biz"]["status"] == "failed_cascade"

    # Weighted: host(1.0) -> db(1.0 via HOSTED_ON) -> api(0.9 >= 0.85 failed) -> biz(0.9*0.9=0.81 degraded)
    w = _run(
        m,
        ["host"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(failure_threshold=0.85, min_degradation_threshold=0.05),
    )
    assert w["component_states"]["db"]["status"] == "failed_cascade"
    assert w["component_states"]["api"]["status"] == "failed_cascade"
    assert w["component_states"]["api"]["degradation"] == pytest.approx(0.9, abs=1e-4)
    assert w["component_states"]["biz"]["status"] == "degraded"
    assert w["component_states"]["biz"]["degradation"] == pytest.approx(0.81, abs=1e-4)

    # Linear Threshold: default failure_threshold=0.60 -> all cascade
    ltm = _run(m, ["host"], propagation_model="linear_threshold")
    assert ltm["component_states"]["db"]["status"] == "failed_cascade"
    assert ltm["component_states"]["api"]["status"] == "failed_cascade"
    assert ltm["component_states"]["biz"]["status"] == "failed_cascade"


# ---------------------------------------------------------------------------
# 2. Branched graph (exact PostgreSQL -> Backend / Reporting / Analytics example)
# ---------------------------------------------------------------------------

def test_02_branched_graph_weighted_partial_degradation():
    """PostgreSQL(1.0) -> Backend(1.0), Reporting(0.6), Analytics(0.2)."""
    m = Model(
        components=[
            _node("pg", "postgresql"),
            _node("backend", "backend"),
            _node("reporting", "backend"),
            _node("analytics", "backend"),
        ],
        relationships=[
            _edge("e-b", "backend", "pg", "REQUIRES", {"dependency_weight": 1.0}),
            _edge("e-r", "reporting", "pg", "CALLS_API", {"dependency_weight": 0.6}),
            _edge("e-a", "analytics", "pg", "CALLS_API", {"dependency_weight": 0.2}),
        ],
    )
    res = _run(
        m,
        ["pg"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(failure_threshold=0.85, min_degradation_threshold=0.05),
    )
    assert res["component_states"]["backend"]["status"] == "failed_cascade"
    assert res["component_states"]["backend"]["degradation"] == pytest.approx(1.0, abs=1e-4)
    assert res["component_states"]["reporting"]["status"] == "degraded"
    assert res["component_states"]["reporting"]["degradation"] == pytest.approx(0.6, abs=1e-4)
    assert res["component_states"]["analytics"]["status"] == "degraded"
    assert res["component_states"]["analytics"]["degradation"] == pytest.approx(0.2, abs=1e-4)


# ---------------------------------------------------------------------------
# 3. Cyclic graph (bidirectional & 3-cycle)
# ---------------------------------------------------------------------------

def test_03_cyclic_graph_convergence_and_explainability():
    """Cycle A <-> B <-> C with root S -> A converges cleanly without infinite loop or double counting."""
    m = Model(
        components=[
            _node("root", "postgresql"),
            _node("svc_a", "backend"),
            _node("svc_b", "backend"),
            _node("svc_c", "backend"),
        ],
        relationships=[
            _edge("e0", "svc_a", "root", "CALLS_API", {"dependency_weight": 0.5}),
            _edge("e1", "svc_b", "svc_a", "CALLS_API", {"dependency_weight": 0.8}),
            _edge("e2", "svc_c", "svc_b", "CALLS_API", {"dependency_weight": 0.8}),
            _edge("e3", "svc_a", "svc_c", "CALLS_API", {"dependency_weight": 0.8}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(
            m,
            ["root"],
            propagation_model=mid,
            propagation_params=FailurePropagationParamsInput(
                aggregation_method="maximum",
                max_iterations=50,
                convergence_epsilon=1e-4,
            ),
        )
        assert res["convergence"]["converged"] is True
        assert set(res["causal_graph"]["cyclic_component_ids"]) == {"svc_a", "svc_b", "svc_c"}
        assert res["component_states"]["svc_a"]["in_cycle"] is True

    # Under weighted_cascade(maximum): svc_a=0.5, svc_b=0.4, svc_c=0.32 -> feedback to svc_a is 0.256 <= 0.5 -> fixed point!
    w_max = _run(
        m,
        ["root"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(aggregation_method="maximum", failure_threshold=0.9),
    )
    assert w_max["component_states"]["svc_a"]["degradation"] == pytest.approx(0.5, abs=1e-4)
    assert w_max["component_states"]["svc_b"]["degradation"] == pytest.approx(0.4, abs=1e-4)
    assert w_max["component_states"]["svc_c"]["degradation"] == pytest.approx(0.32, abs=1e-4)


# ---------------------------------------------------------------------------
# 4. Disconnected graph
# ---------------------------------------------------------------------------

def test_04_disconnected_graph_isolation():
    m = Model(
        components=[
            _node("a1", "postgresql"),
            _node("a2", "backend"),
            _node("b1", "postgresql"),
            _node("b2", "backend"),
        ],
        relationships=[
            _edge("ea", "a2", "a1", "REQUIRES", {"dependency_weight": 1.0}),
            _edge("eb", "b2", "b1", "REQUIRES", {"dependency_weight": 1.0}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(m, ["a1"], propagation_model=mid)
        assert res["component_states"]["a2"]["status"] == "failed_cascade"
        assert res["component_states"]["b1"]["status"] == "healthy"
        assert res["component_states"]["b2"]["status"] == "healthy"


# ---------------------------------------------------------------------------
# 5. Multiple simultaneous failure sources
# ---------------------------------------------------------------------------

def test_05_multiple_simultaneous_failure_sources():
    m = Model(
        components=[
            _node("db", "postgresql"),
            _node("cache", "redis"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("e1", "api", "db", "CALLS_API", {"dependency_weight": 0.4}),
            _edge("e2", "api", "cache", "CALLS_API", {"dependency_weight": 0.35}),
        ],
    )
    res = _run(
        m,
        ["db", "cache"],
        propagation_model="linear_threshold",
        propagation_params=FailurePropagationParamsInput(degradation_threshold=0.2, failure_threshold=0.6),
    )
    assert res["summary"]["direct_failed_count"] == 2
    assert res["component_states"]["api"]["status"] == "failed_cascade"
    assert res["component_states"]["api"]["threshold_evaluation"]["total_dependency_impact"] == pytest.approx(0.75, abs=1e-4)
    assert len(res["component_states"]["api"]["contributing_dependencies"]) == 2


# ---------------------------------------------------------------------------
# 6 & 7. Multiple paths to one component & no double-counting
# ---------------------------------------------------------------------------

def test_06_07_multiple_paths_and_no_double_counting():
    """Diamond S -> A (0.5) -> T (0.6) and S -> B (0.5) -> T (0.6):
    Current impacts at T are [0.3, 0.3]. Re-iterating MUST NOT accumulate historical impacts!"""
    m = Model(
        components=[
            _node("s", "postgresql"),
            _node("a", "backend"),
            _node("b", "backend"),
            _node("t", "backend"),
        ],
        relationships=[
            _edge("e1", "a", "s", "CALLS_API", {"dependency_weight": 0.5}),
            _edge("e2", "b", "s", "CALLS_API", {"dependency_weight": 0.5}),
            _edge("e3", "t", "a", "CALLS_API", {"dependency_weight": 0.6}),
            _edge("e4", "t", "b", "CALLS_API", {"dependency_weight": 0.6}),
        ],
    )
    # Capped sum: exact current sum 0.3 + 0.3 = 0.6 (never 0.9 or 1.0 from re-processing!)
    res_sum = _run(
        m,
        ["s"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(aggregation_method="capped_sum", failure_threshold=0.95),
    )
    assert res_sum["component_states"]["t"]["degradation"] == pytest.approx(0.6, abs=1e-4)
    assert len(res_sum["component_states"]["t"]["contributing_dependencies"]) == 2

    # Boolean OR group + weighted edges: edges covered by OR group must NOT be double-counted as standalone weighted edges!
    m_grp = Model(
        components=[
            _node("dns1", "bind_dns"),
            _node("dns2", "bind_dns"),
            _node("app", "backend"),
        ],
        relationships=[
            _edge("ed1", "app", "dns1", "REQUIRES", {"dependency_group": "dns", "dependency_operator": "OR", "dependency_weight": 0.5}),
            _edge("ed2", "app", "dns2", "REQUIRES", {"dependency_group": "dns", "dependency_operator": "OR", "dependency_weight": 0.5}),
        ],
    )
    res_grp = _run(
        m_grp,
        ["dns1"],
        propagation_model="linear_threshold",
        propagation_params=FailurePropagationParamsInput(degradation_threshold=0.2, failure_threshold=0.5),
    )
    # DNS group is satisfied (dns2 healthy) -> app stays operational (protected by OR group redundancy, 0.0 weighted impact — NOT double-counted!)
    assert res_grp["component_states"]["app"]["status"] in ("healthy", "protected_failover")
    assert res_grp["component_states"]["app"]["final_dimensions"]["availability"] == "operational"
    assert res_grp["component_states"]["app"]["threshold_evaluation"]["total_dependency_impact"] == pytest.approx(0.0, abs=1e-4)


# ---------------------------------------------------------------------------
# 8 & 9. Edge weight 0 and Edge weight 1
# ---------------------------------------------------------------------------

def test_08_09_edge_weight_zero_and_one():
    m = Model(
        components=[
            _node("db", "postgresql"),
            _node("zero_dep", "backend"),
            _node("full_dep", "backend"),
        ],
        relationships=[
            _edge("e0", "zero_dep", "db", "CALLS_API", {"dependency_weight": 0.0}),
            _edge("e1", "full_dep", "db", "CALLS_API", {"dependency_weight": 1.0}),
        ],
    )
    for mid in ("weighted_cascade", "linear_threshold"):
        res = _run(m, ["db"], propagation_model=mid)
        assert res["component_states"]["zero_dep"]["status"] == "healthy"
        assert res["component_states"]["zero_dep"]["degradation"] == pytest.approx(0.0, abs=1e-4)
        assert res["component_states"]["full_dep"]["status"] == "failed_cascade"
        assert res["component_states"]["full_dep"]["degradation"] == pytest.approx(1.0, abs=1e-4)


# ---------------------------------------------------------------------------
# 10. Partial degradation of source
# ---------------------------------------------------------------------------

def test_10_partial_source_degradation():
    m = Model(
        components=[
            _node("db", "postgresql"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("e1", "api", "db", "CALLS_API", {"dependency_weight": 0.8}),
        ],
    )
    res = _run(
        m,
        ["db"],
        failure_mode="degradation_50pct",
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(failure_threshold=0.85, min_degradation_threshold=0.05),
    )
    assert res["component_states"]["db"]["degradation"] == pytest.approx(0.5, abs=1e-4)
    assert res["component_states"]["api"]["status"] == "degraded"
    assert res["component_states"]["api"]["degradation"] == pytest.approx(0.4, abs=1e-4)

    # Explicit source_degradation override
    res_ov = _run(
        m,
        ["db"],
        source_degradation=0.3,
        propagation_model="weighted_cascade",
    )
    assert res_ov["component_states"]["db"]["degradation"] == pytest.approx(0.3, abs=1e-4)
    assert res_ov["component_states"]["api"]["degradation"] == pytest.approx(0.24, abs=1e-4)


# ---------------------------------------------------------------------------
# 11. All three aggregation methods (Weighted Cascade)
# ---------------------------------------------------------------------------

def test_11_all_three_aggregation_methods():
    m = Model(
        components=[
            _node("s1", "postgresql"),
            _node("s2", "redis"),
            _node("app", "backend"),
        ],
        relationships=[
            _edge("e1", "app", "s1", "CALLS_API", {"dependency_weight": 0.6}),
            _edge("e2", "app", "s2", "CALLS_API", {"dependency_weight": 0.5}),
        ],
    )
    r_max = _run(
        m,
        ["s1", "s2"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(aggregation_method="maximum", failure_threshold=0.95),
    )
    r_sum = _run(
        m,
        ["s1", "s2"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(aggregation_method="capped_sum", failure_threshold=0.95),
    )
    r_mul = _run(
        m,
        ["s1", "s2"],
        propagation_model="weighted_cascade",
        propagation_params=FailurePropagationParamsInput(
            aggregation_method="multiplicative_complement", failure_threshold=0.95
        ),
    )
    assert r_max["component_states"]["app"]["degradation"] == pytest.approx(0.6, abs=1e-4)
    assert r_max["component_states"]["app"]["status"] == "degraded"
    assert r_sum["component_states"]["app"]["degradation"] == pytest.approx(1.0, abs=1e-4)
    assert r_sum["component_states"]["app"]["status"] == "failed_cascade"
    # 1 - (1 - 0.6) * (1 - 0.5) = 1 - 0.2 = 0.8
    assert r_mul["component_states"]["app"]["degradation"] == pytest.approx(0.8, abs=1e-4)
    assert r_mul["component_states"]["app"]["status"] == "degraded"


# ---------------------------------------------------------------------------
# 12, 13, 14. Linear Threshold: crossing degradation, crossing failure, exact boundary
# ---------------------------------------------------------------------------

def test_12_13_14_linear_threshold_crossing_and_exact_boundaries():
    """Exact specification example: DB=0.40, Cache=0.35, ExtAPI=0.25; deg=0.20, fail=0.60."""
    m = Model(
        components=[
            _node("db", "postgresql"),
            _node("cache", "redis"),
            _node("ext", "backend"),
            _node("backend", "backend", {"degradation_threshold": 0.20, "failure_threshold": 0.60}),
        ],
        relationships=[
            _edge("e1", "backend", "db", "CALLS_API", {"dependency_weight": 0.40}),
            _edge("e2", "backend", "cache", "CALLS_API", {"dependency_weight": 0.35}),
            _edge("e3", "backend", "ext", "CALLS_API", {"dependency_weight": 0.25}),
        ],
    )
    # Scenario 12: DB fails -> total impact 0.40 -> DEGRADED
    s1 = _run(m, ["db"], propagation_model="linear_threshold")
    st1 = s1["component_states"]["backend"]
    assert st1["status"] == "degraded"
    assert st1["threshold_evaluation"]["total_dependency_impact"] == pytest.approx(0.40, abs=1e-4)
    assert st1["threshold_evaluation"]["threshold_crossed"] == "degradation"
    assert st1["state_changed_iteration"] == 1

    # Scenario 13: DB + Cache fail -> total impact 0.75 >= 0.60 -> FAILED
    s2 = _run(m, ["db", "cache"], propagation_model="linear_threshold")
    st2 = s2["component_states"]["backend"]
    assert st2["status"] == "failed_cascade"
    assert st2["threshold_evaluation"]["total_dependency_impact"] == pytest.approx(0.75, abs=1e-4)
    assert st2["threshold_evaluation"]["threshold_crossed"] == "failure"
    assert len(st2["contributing_dependencies"]) == 2

    # Scenario 14: Exact equality with degradation_threshold (0.25 == 0.25) and failure_threshold (0.60 == 0.60)
    m_eq = Model(
        components=[
            _node("d1", "postgresql"),
            _node("d2", "redis"),
            _node("svc", "backend", {"degradation_threshold": 0.25, "failure_threshold": 0.60}),
        ],
        relationships=[
            _edge("e1", "svc", "d1", "CALLS_API", {"dependency_weight": 0.25}),
            _edge("e2", "svc", "d2", "CALLS_API", {"dependency_weight": 0.35}),
        ],
    )
    eq_deg = _run(m_eq, ["d1"], propagation_model="linear_threshold")
    assert eq_deg["component_states"]["svc"]["status"] == "degraded"
    assert eq_deg["component_states"]["svc"]["threshold_evaluation"]["threshold_crossed"] == "degradation"

    eq_fail = _run(m_eq, ["d1", "d2"], propagation_model="linear_threshold")
    assert eq_fail["component_states"]["svc"]["status"] == "failed_cascade"
    assert eq_fail["component_states"]["svc"]["threshold_evaluation"]["threshold_crossed"] == "failure"

    # Also test Classic LTM vs Extended Infrastructure distinction on partial source degradation
    m_var = Model(
        components=[
            _node("d1", "postgresql"),
            _node("svc", "backend", {"degradation_threshold": 0.30, "failure_threshold": 0.50}),
        ],
        relationships=[_edge("e1", "svc", "d1", "CALLS_API", {"dependency_weight": 0.60})],
    )
    # Source degraded 0.5 -> Classic LTM ignores degraded-only (or only failed nodes contribute) -> 0.0 -> healthy;
    # Extended Infrastructure: 0.60 * 0.50 = 0.30 >= 0.30 -> degraded!
    ext_r = _run(
        m_var,
        ["d1"],
        failure_mode="degradation_50pct",
        propagation_model="linear_threshold",
        propagation_params=FailurePropagationParamsInput(ltm_variant="extended_infrastructure"),
    )
    cls_r = _run(
        m_var,
        ["d1"],
        failure_mode="degradation_50pct",
        propagation_model="linear_threshold",
        propagation_params=FailurePropagationParamsInput(ltm_variant="classic_ltm"),
    )
    assert ext_r["propagation_model"]["variant"] == "extended_infrastructure"
    assert cls_r["propagation_model"]["variant"] == "classic_ltm"
    assert ext_r["component_states"]["svc"]["status"] == "degraded"
    assert cls_r["component_states"]["svc"]["status"] == "healthy"


# ---------------------------------------------------------------------------
# 15, 16, 17. Boolean Dependency Rules: AND, OR, K-of-N & compound multi-group
# ---------------------------------------------------------------------------

def test_15_16_17_boolean_and_or_k_of_n_and_compound_groups():
    """Compound group: Backend requires (PG1 OR PG2) AND (DNS1 OR DNS2) AND Auth, plus 2-of-3 Cluster."""
    m = Model(
        components=[
            _node("pg1", "postgresql"),
            _node("pg2", "postgresql"),
            _node("dns1", "bind_dns"),
            _node("dns2", "bind_dns"),
            _node("auth", "keycloak"),
            _node("c1", "worker"),
            _node("c2", "worker"),
            _node("c3", "worker"),
            _node("backend", "backend"),
            _node("cluster_svc", "backend"),
        ],
        relationships=[
            _edge("e-pg1", "backend", "pg1", "REQUIRES", {"dependency_group": "db_pool", "dependency_operator": "OR"}),
            _edge("e-pg2", "backend", "pg2", "REQUIRES", {"dependency_group": "db_pool", "dependency_operator": "OR"}),
            _edge("e-d1", "backend", "dns1", "REQUIRES", {"dependency_group": "dns_pool", "dependency_operator": "OR"}),
            _edge("e-d2", "backend", "dns2", "REQUIRES", {"dependency_group": "dns_pool", "dependency_operator": "OR"}),
            _edge("e-auth", "backend", "auth", "REQUIRES", {"dependency_group": "auth_req", "dependency_operator": "AND"}),
            _edge("e-c1", "cluster_svc", "c1", "REQUIRES", {"dependency_group": "quorum3", "dependency_operator": "K_OF_N", "minimum_required": 2}),
            _edge("e-c2", "cluster_svc", "c2", "REQUIRES", {"dependency_group": "quorum3", "dependency_operator": "K_OF_N", "minimum_required": 2}),
            _edge("e-c3", "cluster_svc", "c3", "REQUIRES", {"dependency_group": "quorum3", "dependency_operator": "K_OF_N", "minimum_required": 2}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        # OR satisfied (pg1 down, pg2 up; dns1 down, dns2 up) -> backend stays operational (protected by OR redundancy)!
        r_or_ok = _run(m, ["pg1", "dns1"], propagation_model=mid)
        assert r_or_ok["component_states"]["backend"]["status"] in ("healthy", "protected_failover"), f"OR failed for {mid}"
        assert r_or_ok["component_states"]["backend"]["final_dimensions"]["availability"] == "operational"

        # OR violated (both pg1 & pg2 down) -> backend fails!
        r_or_fail = _run(m, ["pg1", "pg2"], propagation_model=mid)
        assert r_or_fail["component_states"]["backend"]["status"] == "failed_cascade", f"OR-both failed for {mid}"

        # AND violated (auth down) -> backend fails!
        r_and_fail = _run(m, ["auth"], propagation_model=mid)
        assert r_and_fail["component_states"]["backend"]["status"] == "failed_cascade", f"AND failed for {mid}"

        # K-of-N (2-of-3): losing 1 node (c1) preserves quorum -> cluster_svc stays operational!
        r_k_ok = _run(m, ["c1"], propagation_model=mid)
        assert r_k_ok["component_states"]["cluster_svc"]["status"] in ("healthy", "protected_failover"), f"2-of-3 ok failed for {mid}"
        assert r_k_ok["component_states"]["cluster_svc"]["final_dimensions"]["availability"] == "operational"

        # K-of-N (2-of-3): losing 2 nodes (c1, c2) breaks quorum -> cluster_svc fails!
        r_k_fail = _run(m, ["c1", "c2"], propagation_model=mid)
        assert r_k_fail["component_states"]["cluster_svc"]["status"] == "failed_cascade", f"2-of-3 fail failed for {mid}"


# ---------------------------------------------------------------------------
# 18. Hard dependency failure NOT masked by low weight or high threshold
# ---------------------------------------------------------------------------

def test_18_hard_dependency_not_masked_by_low_weight():
    m = Model(
        components=[
            _node("idp", "keycloak"),
            _node("app", "backend", {"degradation_threshold": 0.5, "failure_threshold": 0.95}),
        ],
        relationships=[
            _edge("e1", "app", "idp", "REQUIRES", {"dependency_mode": "hard", "dependency_weight": 0.1}),
        ],
    )
    for mid in ("weighted_cascade", "linear_threshold"):
        res = _run(
            m,
            ["idp"],
            propagation_model=mid,
            propagation_params=FailurePropagationParamsInput(failure_threshold=0.95, weight_normalization="per_component"),
        )
        assert res["component_states"]["app"]["status"] == "failed_cascade", f"Hard dep masked in {mid}"


# ---------------------------------------------------------------------------
# 19 & 20. Effective failover vs Unavailable standby (+ failed standby dependency)
# ---------------------------------------------------------------------------

def test_19_20_effective_failover_and_unavailable_standby():
    # 19: Effective failover to healthy standby on separate host with healthy storage
    m_ok = Model(
        components=[
            _node("h1", "physical_server", {"failure_domain": "az-1"}),
            _node("h2", "physical_server", {"failure_domain": "az-2"}),
            _node("db1", "postgresql"),
            _node("db2", "postgresql"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("eh1", "db1", "h1", "HOSTED_ON"),
            _edge("eh2", "db2", "h2", "HOSTED_ON"),
            _edge("ef", "db1", "db2", "FAILOVER_TO", {"failover_mode": "automatic", "fencing_enabled": True}),
            _edge("ea", "api", "db1", "READS_WRITES", {"dependency_weight": 1.0}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(m_ok, ["db1"], propagation_model=mid, failover_works=True)
        assert res["component_states"]["api"]["status"] == "protected_failover", f"Failover failed in {mid}"
        assert res["component_states"]["api"]["protection_kind"] == "failover"
        assert "db2" in res["component_states"]["db1"]["resilience_evaluation"]["standby_or_replica_ids"]

    # 20a: Standby itself is failed -> failover fails -> api cascades
    res_stby_down = _run(m_ok, ["db1", "db2"], propagation_model="weighted_cascade", failover_works=True)
    assert res_stby_down["component_states"]["api"]["status"] == "failed_cascade"

    # 20b: Standby's host h2 failed -> standby loses its host dependency -> failover fails -> api cascades
    res_stby_host_down = _run(m_ok, ["db1", "h2"], propagation_model="linear_threshold", failover_works=True)
    assert res_stby_host_down["component_states"]["api"]["status"] == "failed_cascade"

    # 20c: Manual failover_mode blocks automatic failover protection
    m_manual = copy.deepcopy(m_ok)
    m_manual.relationships[2].properties["failover_mode"] = "manual"
    res_manual = _run(m_manual, ["db1"], propagation_model="deterministic_bfs", failover_works=True)
    assert res_manual["component_states"]["api"]["status"] == "failed_cascade"


# ---------------------------------------------------------------------------
# 21. Replicas on the same physical host defeated by host failure
# ---------------------------------------------------------------------------

def test_21_replicas_on_same_host_no_ha_against_host_destruction():
    m = Model(
        components=[
            _node("host_single", "physical_server"),
            _node("pg_primary", "postgresql", {"replica_count": 2}),
            _node("pg_replica", "postgresql"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("eh1", "pg_primary", "host_single", "HOSTED_ON"),
            _edge("eh2", "pg_replica", "host_single", "HOSTED_ON"),
            _edge("er", "pg_primary", "pg_replica", "REPLICATES_TO", {"replication_mode": "sync"}),
            _edge("ea", "api", "pg_primary", "READS_WRITES", {"dependency_weight": 1.0}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(
            m,
            ["host_single"],
            failure_mode="hardware_destruction",
            propagation_model=mid,
            ha_works=True,
            failover_works=True,
            replication_works=True,
        )
        assert res["component_states"]["pg_primary"]["status"] == "failed_cascade"
        assert res["component_states"]["pg_replica"]["status"] == "failed_cascade"
        assert res["component_states"]["api"]["status"] == "failed_cascade", f"Same-host replicas falsely protected in {mid}"


# ---------------------------------------------------------------------------
# 22. Shared storage failure defeats primary + standby
# ---------------------------------------------------------------------------

def test_22_shared_storage_failure_defeats_resilience():
    m = Model(
        components=[
            _node("san", "storage", {"storage_gb": 2000}),
            _node("db1", "postgresql"),
            _node("db2", "postgresql"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("es1", "db1", "san", "READS_WRITES", {"dependency_weight": 1.0}),
            _edge("es2", "db2", "san", "READS_WRITES", {"dependency_weight": 1.0}),
            _edge("ef", "db1", "db2", "FAILOVER_TO", {"failover_mode": "automatic"}),
            _edge("ea", "api", "db1", "READS_WRITES", {"dependency_weight": 1.0}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(m, ["san"], propagation_model=mid, failover_works=True)
        assert res["component_states"]["db1"]["status"] == "failed_cascade"
        assert res["component_states"]["db2"]["status"] == "failed_cascade"
        assert res["component_states"]["api"]["status"] == "failed_cascade"


# ---------------------------------------------------------------------------
# 23. Network partition
# ---------------------------------------------------------------------------

def test_23_network_partition_semantics_and_dimensions():
    m = Model(
        components=[
            _node("sw", "core_switch"),
            _node("db", "postgresql"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("e1", "db", "sw", "CONNECTS_TO", {"dependency_weight": 1.0}),
            _edge("e2", "api", "db", "READS_WRITES", {"dependency_weight": 0.9}),
        ],
    )
    res = _run(m, ["sw"], failure_mode="network_partition", propagation_model="weighted_cascade")
    assert res["component_states"]["sw"]["final_dimensions"]["connectivity"] == "partitioned"
    assert res["component_states"]["sw"]["final_dimensions"]["integrity"] == "intact"
    assert res["component_states"]["db"]["status"] == "failed_cascade"
    assert res["component_states"]["api"]["status"] == "failed_cascade"


# ---------------------------------------------------------------------------
# 24. Data corruption (+ BACKED_UP_BY never stops service unavailability!)
# ---------------------------------------------------------------------------

def test_24_data_corruption_replicates_and_backup_does_not_stop_outage():
    m = Model(
        components=[
            _node("db_primary", "postgresql", {"records_count": 100000, "backup_enabled": True}),
            _node("db_replica", "postgresql"),
            _node("backup_vault", "backup_storage"),
            _node("api", "backend"),
        ],
        relationships=[
            _edge("er", "db_primary", "db_replica", "REPLICATES_TO", {"replication_mode": "sync"}),
            _edge("eb", "db_primary", "backup_vault", "BACKED_UP_BY", {"backup_schedule": "hourly"}),
            _edge("ea", "api", "db_primary", "READS_WRITES", {"dependency_weight": 1.0}),
        ],
    )
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(
            m,
            ["db_primary"],
            failure_mode="data_corruption",
            propagation_model=mid,
            ha_works=True,
            failover_works=True,
            replication_works=True,
        )
        # Integrity corrupted on primary, backup protects permanent data loss,
        # but NEITHER replication NOR backup stops API outage on data_corruption!
        assert res["component_states"]["db_primary"]["final_dimensions"]["integrity"] == "corrupted"
        assert res["component_states"]["api"]["status"] == "failed_cascade", f"Backup/repl falsely stopped corruption outage in {mid}"
        assert res["summary"]["permanent_data_loss"] is False


# ---------------------------------------------------------------------------
# 25. Missing required parameters & provenance warnings
# ---------------------------------------------------------------------------

def test_25_missing_required_parameters_and_default_provenance_warnings():
    m = Model(
        components=[
            _node("db", "postgresql", {}),  # Missing storage_gb for disk_exhaustion, no explicit thresholds
            _node("api", "backend", {}),
        ],
        relationships=[
            _edge("e1", "api", "db", "CALLS_API", {}),  # No explicit dependency_weight
        ],
    )
    res = _run(m, ["db"], failure_mode="disk_exhaustion", propagation_model="weighted_cascade")
    assert any(chk["missing_input"] == "storage_gb" for chk in res["indeterminate_checks"])
    assert res["config_provenance"]["weights"]["explicit_property_count"] == 0
    assert res["config_provenance"]["weights"]["default_count"] >= 1
    assert any(w["code"] == "DEFAULT_DEPENDENCY_WEIGHTS_USED" for w in res["warnings"])

    res_ltm = _run(m, ["db"], propagation_model="linear_threshold")
    assert res_ltm["config_provenance"]["thresholds"]["explicit_property_count"] == 0
    assert any(w["code"] == "DEFAULT_COMPONENT_THRESHOLDS_USED" for w in res_ltm["warnings"])


# ---------------------------------------------------------------------------
# 26. Invalid configuration values (NaN, Inf, out-of-range, deg > fail, K > N)
# ---------------------------------------------------------------------------

def test_26_invalid_configuration_values_rejected():
    # NaN / Infinity rejected by FailurePropagationParamsInput
    with pytest.raises(ValidationError):
        FailurePropagationParamsInput(failure_threshold=math.nan)
    with pytest.raises(ValidationError):
        FailurePropagationParamsInput(convergence_epsilon=math.inf)
    with pytest.raises(ValidationError):
        FailurePropagationParamsInput(edge_weight_overrides={"e1": math.nan})
    with pytest.raises(ValidationError):
        FailurePropagationParamsInput(default_dependency_weight=1.5)
    with pytest.raises(ValidationError):
        FailurePropagationParamsInput(default_dependency_weight=-0.1)
    # degradation_threshold > failure_threshold rejected
    with pytest.raises(ValidationError):
        FailurePropagationParamsInput(degradation_threshold=0.8, failure_threshold=0.5)
    with pytest.raises(ValidationError):
        ComponentThresholdOverride(degradation_threshold=0.7, failure_threshold=0.4)
    # K > N rejected
    with pytest.raises(ValidationError):
        DependencyGroupRuleInput(
            group_id="g1", consumer_id="app", operator="K_OF_N", member_ids=["a", "b"], minimum_required=3
        )
    # Unknown model rejected by registry
    with pytest.raises(UnknownPropagationModelError):
        DEFAULT_FAILURE_PROPAGATION_REGISTRY.get("nonexistent_model")
    # Invalid component threshold ordering in model properties rejected by build_shared_topology & validate_model
    bad_m = Model(
        components=[_node("n1", "backend", {"degradation_threshold": 0.9, "failure_threshold": 0.4})],
        relationships=[],
    )
    with pytest.raises(InvalidModel):
        build_shared_topology(bad_m, _TYPES)


# ---------------------------------------------------------------------------
# 27. Non-convergence before max_iterations
# ---------------------------------------------------------------------------

def test_27_non_convergence_before_max_iterations_marks_indeterminate():
    """Chain of 5 nodes with max_iterations=1 cannot converge -> diagnostic warning & indeterminate nodes."""
    m = Model(
        components=[_node(f"n{i}", "backend", {"downtime_cost_per_hour_pln": 1000}) for i in range(5)],
        relationships=[
            _edge(f"e{i}", f"n{i+1}", f"n{i}", "CALLS_API", {"dependency_weight": 0.9}) for i in range(4)
        ],
    )
    for mid in ("weighted_cascade", "linear_threshold"):
        res = _run(
            m,
            ["n0"],
            propagation_model=mid,
            propagation_params=FailurePropagationParamsInput(max_iterations=1),
        )
        assert res["convergence"]["converged"] is False
        assert res["convergence"]["termination_status"] == "MAX_ITERATIONS_REACHED"
        assert res["convergence"]["warning"] is not None
        assert len(res["convergence"]["unconverged_component_ids"]) >= 1
        assert res["summary"]["indeterminate_count"] >= 1
        # Indeterminate nodes must NOT fabricate financial losses
        for comp_row in res["affected_components"]:
            if comp_row["status"] == "indeterminate":
                assert comp_row["total_loss_pln"] == 0.0


# ---------------------------------------------------------------------------
# 28 & 29. Determinism & Order Independence
# ---------------------------------------------------------------------------

def test_28_29_determinism_and_order_independence():
    comps = [
        _node("db", "postgresql"),
        _node("cache", "redis"),
        _node("api", "backend"),
        _node("rep", "backend"),
        _node("biz", "business_service"),
    ]
    rels = [
        _edge("e1", "api", "db", "CALLS_API", {"dependency_weight": 0.45}),
        _edge("e2", "api", "cache", "CALLS_API", {"dependency_weight": 0.35}),
        _edge("e3", "rep", "api", "CALLS_API", {"dependency_weight": 0.7}),
        _edge("e4", "biz", "rep", "REQUIRES", {"dependency_weight": 0.8}),
        _edge("e5", "api", "rep", "CALLS_API", {"dependency_weight": 0.2}),  # Cycle!
    ]
    m_fwd = Model(components=comps, relationships=rels)
    m_rev = Model(components=list(reversed(comps)), relationships=list(reversed(rels)))

    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        r1 = _run(m_fwd, ["db", "cache"], propagation_model=mid)
        r2 = _run(m_fwd, ["cache", "db"], propagation_model=mid)
        r3 = _run(m_rev, ["cache", "db"], propagation_model=mid)

        assert r1["initial_state_id"] == r2["initial_state_id"] == r3["initial_state_id"]
        assert r1["summary"] == r2["summary"] == r3["summary"]
        assert r1["graph_overlay"] == r2["graph_overlay"] == r3["graph_overlay"]
        assert r1["component_states"] == r2["component_states"] == r3["component_states"]


# ---------------------------------------------------------------------------
# 30. Zero mutation of original Model
# ---------------------------------------------------------------------------

def test_30_zero_mutation_of_original_model():
    m = Model(
        components=[
            _node("h1", "physical_server", {"cpu_cores": 8, "failure_domain": "rack-1"}),
            _node("db", "postgresql", {"degradation_threshold": 0.2, "failure_threshold": 0.6}),
            _node("api", "backend", {"runtime_stack": [{"key": "python", "name": "Python"}]}),
        ],
        relationships=[
            _edge("e1", "db", "h1", "HOSTED_ON"),
            _edge("e2", "api", "db", "READS_WRITES", {"dependency_weight": 0.8}),
        ],
    )
    before = m.model_dump(mode="json")
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        _run(m, ["h1"], propagation_model=mid)
    assert m.model_dump(mode="json") == before


# ---------------------------------------------------------------------------
# 31, 33, 34. Comparison state isolation, JSON round-trip, & exact parity with single runs
# ---------------------------------------------------------------------------

def test_31_33_34_comparison_isolation_serialization_and_exact_parity(client):
    m = Model(
        components=[
            _node("db", "postgresql", {"downtime_cost_per_hour_pln": 500}),
            _node("cache", "redis", {"downtime_cost_per_hour_pln": 200}),
            _node("api", "backend", {"downtime_cost_per_hour_pln": 1000}),
            _node("report", "backend", {"downtime_cost_per_hour_pln": 300}),
        ],
        relationships=[
            _edge("e1", "api", "db", "CALLS_API", {"dependency_weight": 0.45}),
            _edge("e2", "api", "cache", "CALLS_API", {"dependency_weight": 0.35}),
            _edge("e3", "report", "api", "CALLS_API", {"dependency_weight": 0.6}),
        ],
    )
    with SessionLocal() as db:
        cmp_req_a = FailureSimulationCompareRequest(
            model=m,
            failed_component_ids=["db"],
            failure_mode="crash_outage",
            duration_hours=4.0,
            models=[
                FailureModelCompareSpec(model_id="deterministic_bfs"),
                FailureModelCompareSpec(
                    model_id="weighted_cascade",
                    params=FailurePropagationParamsInput(failure_threshold=0.85, min_degradation_threshold=0.05),
                ),
                FailureModelCompareSpec(
                    model_id="linear_threshold",
                    params=FailurePropagationParamsInput(degradation_threshold=0.20, failure_threshold=0.60),
                ),
            ],
        )
        # Reversed order verifies zero state bleed between models (Scenario 31)
        cmp_req_b = cmp_req_a.model_copy(update={"models": list(reversed(cmp_req_a.models))})
        cmp_a = compare_failure_simulations(db, cmp_req_a)
        cmp_b = compare_failure_simulations(db, cmp_req_b)

        # Scenario 33: Strict JSON serialization round-trip (allow_nan=False)
        raw_json = json.dumps(cmp_a, allow_nan=False)
        parsed = json.loads(raw_json)
        assert parsed["models_compared"] == 3
        assert parsed["divergent_components_count"] >= 1
        assert "nie oznacza automatycznie" in parsed["interpretation_note"]

        # Scenario 31: Order of models in comparison does not alter any model's results
        for mkey in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
            assert cmp_a["results_by_model"][mkey]["summary"] == cmp_b["results_by_model"][mkey]["summary"]
            assert cmp_a["results_by_model"][mkey]["graph_overlay"] == cmp_b["results_by_model"][mkey]["graph_overlay"]

        # Scenario 34: Exact parity between comparison entries and standalone simulate_failure() calls
        for spec in cmp_req_a.models:
            single = simulate_failure(
                db,
                FailureSimulationRequest(
                    model=m,
                    failed_component_ids=["db"],
                    failure_mode="crash_outage",
                    duration_hours=4.0,
                    propagation_model=spec.model_id,
                    propagation_params=spec.params,
                ),
            )
            cmp_entry = cmp_a["results_by_model"][spec.model_id]
            assert cmp_entry["summary"] == single["summary"]
            assert cmp_entry["graph_overlay"] == single["graph_overlay"]
            assert cmp_entry["financial_impact"] == single["financial_impact"]
            assert cmp_entry["component_states"] == single["component_states"]


# ---------------------------------------------------------------------------
# 32. Backward compatibility of BFS (standard vs legacy_v1)
# ---------------------------------------------------------------------------

def test_32_bfs_backward_compatibility_standard_and_legacy_v1():
    m = Model(
        components=[
            _node("h1", "physical_server"),
            _node("db", "postgresql", {"replica_count": 2, "downtime_cost_per_hour_pln": 1000}),
            _node("api", "backend", {"downtime_cost_per_hour_pln": 2000}),
            _node("opt_svc", "backend"),
        ],
        relationships=[
            _edge("eh", "db", "h1", "HOSTED_ON"),
            _edge("ea", "api", "db", "READS_WRITES"),
            _edge("eo", "opt_svc", "api", "OPTIONAL"),
        ],
    )
    # Default call omits propagation_model completely -> deterministic_bfs
    res_std = _run(m, ["db"], ha_works=True, compatibility_mode="standard")
    res_leg = _run(m, ["db"], ha_works=True, compatibility_mode="legacy_v1")
    assert res_std["propagation_model"]["id"] == "deterministic_bfs"
    assert res_leg["propagation_model"]["id"] == "deterministic_bfs"
    assert res_std["component_states"]["api"]["status"] == "protected_failover"
    assert res_leg["component_states"]["api"]["status"] == "protected_failover"

    # Without HA, db crash cascades to api (failed_cascade) and opt_svc (degraded)
    res_no_ha_std = _run(m, ["db"], ha_works=False, failover_works=False, replication_works=False, compatibility_mode="standard")
    res_no_ha_leg = _run(m, ["db"], ha_works=False, failover_works=False, replication_works=False, compatibility_mode="legacy_v1")
    assert res_no_ha_std["summary"] == res_no_ha_leg["summary"]
    assert res_no_ha_std["component_states"]["api"]["status"] == "failed_cascade"
    assert res_no_ha_std["component_states"]["opt_svc"]["status"] == "degraded"


# ---------------------------------------------------------------------------
# API Integration & Registry Validation Tests
# ---------------------------------------------------------------------------

def test_api_failure_propagation_models_run_compare_and_visualize(client):
    # 1. GET /api/v1/simulations/failure/models
    r_models = client.get(P + "/simulations/failure/models")
    assert r_models.status_code == 200
    body = r_models.json()
    assert body["default_model_id"] == "deterministic_bfs"
    assert {m["id"] for m in body["models"]} == {"deterministic_bfs", "weighted_cascade", "linear_threshold"}

    # 2. Validate new component & relationship properties via real DB validate_model + PUT /model
    proj, _, twin = create_twin(client)
    pid = proj["id"]
    tid = twin["id"]
    payload_model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "pg",
                "name": "PostgreSQL",
                "type_key": "postgresql",
                "type_version": 1,
                "layout": {"x": 0, "y": 0},
                "properties": {"failure_domain": "az-1", "downtime_cost_per_hour_pln": 1000},
            },
            {
                "id": "cache",
                "name": "Redis",
                "type_key": "redis",
                "type_version": 1,
                "layout": {"x": 0, "y": 150},
                "properties": {"failure_domain": "az-2"},
            },
            {
                "id": "api",
                "name": "Backend API",
                "type_key": "backend",
                "type_version": 1,
                "layout": {"x": 250, "y": 75},
                "properties": {
                    "degradation_threshold": 0.25,
                    "failure_threshold": 0.65,
                    "downtime_cost_per_hour_pln": 3000,
                },
            },
        ],
        "relationships": [
            {
                "id": "r1",
                "source": "api",
                "target": "pg",
                "type_key": "READS_WRITES",
                "properties": {"dependency_weight": 0.45},
            },
            {
                "id": "r2",
                "source": "api",
                "target": "cache",
                "type_key": "CALLS_API",
                "properties": {"dependency_weight": 0.35},
            },
        ],
    }
    r_put = client.put(P + f"/twins/{tid}/model", json={**payload_model, "expected_revision": 0})
    assert r_put.status_code == 200, r_put.text

    # 3. POST /api/v1/simulations/failure with weighted_cascade
    r_w = client.post(
        P + "/simulations/failure",
        json={
            "model": payload_model,
            "failed_component_ids": ["pg"],
            "failure_mode": "crash_outage",
            "propagation_model": "weighted_cascade",
            "propagation_params": {"aggregation_method": "maximum", "failure_threshold": 0.85},
        },
    )
    assert r_w.status_code == 200, r_w.text
    w_data = r_w.json()
    assert w_data["propagation_model"]["id"] == "weighted_cascade"
    assert w_data["component_states"]["api"]["status"] == "degraded"
    assert w_data["component_states"]["api"]["degradation"] == pytest.approx(0.45, abs=1e-4)

    # 4. POST /api/v1/simulations/failure/compare across all 3 models
    r_cmp = client.post(
        P + "/simulations/failure/compare",
        json={
            "model": payload_model,
            "failed_component_ids": ["pg"],
            "failure_mode": "crash_outage",
            "models": [
                {"model_id": "deterministic_bfs"},
                {"model_id": "weighted_cascade"},
                {"model_id": "linear_threshold"},
            ],
        },
    )
    assert r_cmp.status_code == 200, r_cmp.text
    cmp_data = r_cmp.json()
    assert cmp_data["models_compared"] == 3
    # BFS marks api as failed_cascade, while Weighted & LTM mark api as degraded (0.45 < 0.65)
    assert cmp_data["divergent_components_count"] >= 1
    api_diff = next(d for d in cmp_data["component_diffs"] if d["component_id"] == "api")
    assert api_diff["states_by_model"]["deterministic_bfs"]["status"] == "failed_cascade"
    assert api_diff["states_by_model"]["weighted_cascade"]["status"] == "degraded"
    assert api_diff["states_by_model"]["linear_threshold"]["status"] == "degraded"

    # 5. POST /api/v1/simulations/failure rejects invalid threshold ordering with 422
    r_bad = client.post(
        P + "/simulations/failure",
        json={
            "model": payload_model,
            "failed_component_ids": ["pg"],
            "failure_mode": "crash_outage",
            "propagation_model": "linear_threshold",
            "propagation_params": {"degradation_threshold": 0.8, "failure_threshold": 0.4},
        },
    )
    assert r_bad.status_code == 422

    # 6. POST /projects/{pid}/twins/{tid}/simulations/visualize forwards propagation_model
    r_vis = client.post(
        P + f"/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "failure",
            "failed_component_ids": ["pg"],
            "failure_mode": "crash_outage",
            "propagation_model": "weighted_cascade",
        },
    )
    assert r_vis.status_code == 200, r_vis.text
    vis_data = r_vis.json()
    assert "propagation_model=weighted_cascade" in vis_data["simulation"]["assumptions"]
    assert vis_data["simulation"]["components"]["api"]["dimensions"]["availability"] == "degraded"


def test_registry_validates_new_component_and_relationship_properties(client):
    with SessionLocal() as db:
        good = Model(
            components=[
                _node(
                    "db1",
                    "postgresql",
                    {
                        "failure_domain": "rack-a",
                        "failure_domains": ["az-1", "power-a"],
                        "degradation_threshold": 0.2,
                        "failure_threshold": 0.6,
                        "quorum_size": 2,
                    },
                ),
                _node(
                    "app",
                    "backend",
                    {
                        "dependency_groups": [
                            {
                                "group_id": "g1",
                                "operator": "OR",
                                "member_ids": ["db1"],
                                "required": True,
                            }
                        ]
                    },
                ),
            ],
            relationships=[
                _edge(
                    "e1",
                    "app",
                    "db1",
                    "REQUIRES",
                    {
                        "dependency_weight": 0.7,
                        "dependency_group": "g1",
                        "dependency_operator": "OR",
                        "minimum_required": 1,
                    },
                )
            ],
        )
        validate_model(db, good)

        # Invalid degradation_threshold > failure_threshold rejected by validate_model
        bad_thr = copy.deepcopy(good)
        bad_thr.components[0].properties["degradation_threshold"] = 0.9
        with pytest.raises(InvalidModel):
            validate_model(db, bad_thr)

        # Invalid dependency_weight > 1 rejected by validate_model
        bad_w = copy.deepcopy(good)
        bad_w.relationships[0].properties["dependency_weight"] = 1.5
        with pytest.raises(InvalidModel):
            validate_model(db, bad_w)

    # Sanity check registry catalog metadata
    catalog = list_failure_propagation_models()
    assert catalog["count"] == 3


def test_35_visual_editor_ui_payload_roundtrip_and_propagation(client):
    """UI-normalized payloads from DependencyGroupBuilder / PropagationProfileEditor / RelationshipPropagationEditor
    pass `validate_model` and evaluate deterministically across all 3 propagation strategies."""
    ui_model = Model(
        components=[
            _node(
                "app",
                "backend",
                {
                    "degradation_threshold": 0.25,
                    "failure_threshold": 0.65,
                    "failure_domain": "az-eu-1",
                    "failure_domains": ["rack-a", "pdu-1"],
                    "dependency_groups": [
                        {
                            "group_id": "db-pool",
                            "operator": "OR",
                            "member_ids": ["pg1", "pg2"],
                        },
                        {
                            "group_id": "cache-quorum",
                            "operator": "K_OF_N",
                            "member_ids": ["r1", "r2", "r3"],
                            "minimum_required": 2,
                            "weight": 0.5,
                        },
                        {
                            "group_id": "auth-fo",
                            "operator": "ACTIVE_STANDBY",
                            "member_ids": ["idp1"],
                            "standby_ids": ["idp2"],
                        },
                    ],
                },
            ),
            _node("pg1", "postgresql", {"failure_domain": "az-eu-1"}),
            _node("pg2", "postgresql", {"failure_domain": "az-eu-2"}),
            _node("r1", "redis", {"failure_domain": "az-eu-1"}),
            _node("r2", "redis", {"failure_domain": "az-eu-2"}),
            _node("r3", "redis", {"failure_domain": "az-eu-3"}),
            _node("idp1", "backend", {"failure_domain": "az-eu-1"}),
            _node("idp2", "backend", {"failure_domain": "az-eu-2"}),
        ],
        relationships=[
            _edge("e1", "app", "pg1", "READS_WRITES", {"dependency_weight": 0.9}),
            _edge("e2", "app", "pg2", "READS_WRITES", {"dependency_weight": 0.9}),
            _edge("e3", "app", "r1", "CALLS_API", {"dependency_weight": 0.4}),
            _edge("e4", "app", "r2", "CALLS_API", {"dependency_weight": 0.4}),
            _edge("e5", "app", "r3", "CALLS_API", {"dependency_weight": 0.4}),
            _edge("e6", "app", "idp1", "AUTHENTICATES_VIA"),
            _edge(
                "e7",
                "idp1",
                "idp2",
                "FAILOVER_TO",
                {"replication_state": "in_sync", "replication_lag_ms": 50, "max_rpo_ms": 500},
            ),
        ],
    )
    with SessionLocal() as db:
        validate_model(db, ui_model)

    # Single DB primary failure is tolerated by OR(pg1, pg2) across all 3 models
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(ui_model, ["pg1"], propagation_model=mid)
        app_detail = res["component_states"]["app"]
        assert app_detail["status"] in ("healthy", "degraded", "protected_failover")
        db_eval = next(g for g in app_detail["dependency_groups"] if g["group_id"] == "db-pool")
        assert db_eval["satisfied"] is True

    # Failing 2 of 3 Redis nodes breaks K_OF_N(2/3) hard group -> app fails even with weight=0.5
    for mid in ("deterministic_bfs", "weighted_cascade", "linear_threshold"):
        res = _run(ui_model, ["r1", "r2"], propagation_model=mid)
        app_detail = res["component_states"]["app"]
        assert app_detail["status"] == "failed_cascade"
        q_eval = next(g for g in app_detail["dependency_groups"] if g["group_id"] == "cache-quorum")
        assert q_eval["satisfied"] is False

