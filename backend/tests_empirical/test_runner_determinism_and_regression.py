"""Hard CI gate tests: runner determinism, source non-mutation, offline isolation, P0 extensions & sensitivity."""
from __future__ import annotations

import socket
import urllib.request

import pytest

from app.domain.empirical.loader import load_all_case_studies
from app.domain.empirical.reporting import build_suite_report, render_suite_markdown
from app.domain.empirical.runner import (
    CURRENT_ENGINE_CAPABILITIES,
    EmpiricalValidationRunner,
    _load_component_types_map,
    compute_model_sha256,
)
from app.domain.empirical.schemas import EmpiricalCheckStatus
from app.domain.failure_sim import simulate_failure_on_topology
from app.domain.schemas import Edge, FailureSimulationRequest, Model, Node
from app.domain.sim_engine.compute_contracts import DataPresenceState
from app.domain.sim_engine.failure_propagation import build_shared_topology
from app.registry.case_studies import get_case_study


def test_empirical_validation_runs_100_percent_offline_without_network_calls(monkeypatch):
    """Section 12: standard tests and empirical runs must NEVER download post-mortems or open network sockets."""
    def _forbid_network(*args, **kwargs):
        raise AssertionError(f"Network access is strictly forbidden during empirical validation: {args} {kwargs}")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    bundles = load_all_case_studies()
    runner = EmpiricalValidationRunner()
    reports = [runner.run_case(b, include_sensitivity=True, verify_determinism_repeat=False) for b in bundles]
    suite = build_suite_report(reports)

    assert len(suite.cases) == 11
    assert suite.all_source_models_unmutated is True
    assert suite.all_hard_regression_gates_passed is True
    md = render_suite_markdown(suite)
    assert "InfraTwin Studio" in md
    assert "cloudflare-2023-2024-dc-power" in md


def test_runner_determinism_non_mutation_and_regression_gates_across_all_p0_cases():
    """Verify byte-identical reproducibility, zero model mutation, explicit UNSUPPORTED reporting, and regression keys."""
    bundles = load_all_case_studies()
    # Record original fingerprints before any run
    pre_digests: dict[tuple[str, str], str] = {}
    for b in bundles:
        for vid, model in b.architectures.items():
            pre_digests[(b.metadata.id, vid)] = compute_model_sha256(model)

    runner = EmpiricalValidationRunner()
    reports_1 = [runner.run_case(b, include_sensitivity=True, verify_determinism_repeat=True) for b in bundles]
    reports_2 = [runner.run_case(b, include_sensitivity=True, verify_determinism_repeat=False) for b in bundles]
    suite_1 = build_suite_report(reports_1)
    suite_2 = build_suite_report(reports_2)

    assert suite_1.all_source_models_unmutated is True
    assert suite_1.all_deterministic is True
    assert suite_1.all_hard_regression_gates_passed is True
    assert suite_1.suite_digest == suite_2.suite_digest

    # Verify zero in-memory mutation of source models
    for b in bundles:
        for vid, model in b.architectures.items():
            assert compute_model_sha256(model) == pre_digests[(b.metadata.id, vid)]

    reports_by_id = {r.case_id: r for r in suite_1.cases}
    for cid, rep in reports_by_id.items():
        # Every report must record version metadata for regression tracking (case version, engine version, scopes)
        assert rep.case_version
        assert rep.compute_engine_version
        assert rep.app_version
        assert rep.bundle_digest
        assert rep.report_digest == next(r.report_digest for r in suite_2.cases if r.case_id == cid)
        # Every P0 case has at least one honestly marked UNSUPPORTED aspect (e.g. human RTO / external operational factors)
        assert rep.status_counts.get(EmpiricalCheckStatus.UNSUPPORTED.value, 0) >= 1, (
            f"{cid} should transparently declare unsupported capabilities rather than fabricating results"
        )
        # No check may be hidden behind an opaque single compliance percentage
        assert not hasattr(rep, "overall_compliance_score")
        assert rep.sensitivity is not None


def test_p0_domain_invariants_across_five_historical_cases():
    """Verify key P0 modeling extensions & scientific findings without gaming exploratory checks."""
    runner = EmpiricalValidationRunner()

    # 1. Cloudflare 2022: weighted blast radius (~50% traffic) vs unweighted cohort component share (21.43% != 6.91%)
    cf22 = get_case_study("cloudflare-2022-bgp-outage")
    assert cf22 is not None
    r_cf22 = runner.run_case(cf22, include_sensitivity=True)
    checks_cf22 = {c.check_id: c for c in r_cf22.checks}
    assert checks_cf22["chk-cf2022-weighted-traffic-blast-radius"].status == EmpiricalCheckStatus.MATCH
    assert checks_cf22["chk-cf2022-weighted-traffic-blast-radius"].predicted_value == pytest.approx(50.0, abs=1.0)
    # Unweighted cohort share distortion is transparently reported as MISMATCH (exploratory check)
    assert checks_cf22["chk-cf2022-component-share-check"].status == EmpiricalCheckStatus.MISMATCH
    # Semantic conflation guard check must remain NOT_EVALUATED
    assert checks_cf22["chk-cf2022-block-component-vs-request-conflation"].status == EmpiricalCheckStatus.NOT_EVALUATED
    assert (
        checks_cf22["chk-cf2022-block-component-vs-request-conflation"].reason_code
        == "INCOMPATIBLE_SEMANTIC_METRICS"
    )

    # 2. GitHub 2018: native weighted_cascade + quorum/failover without scripted DES + honest UNSUPPORTED Raft divergence
    gh18 = get_case_study("github-2018-mysql-partition")
    assert gh18 is not None
    r_gh18 = runner.run_case(gh18, include_sensitivity=True)
    checks_gh18 = {c.check_id: c for c in r_gh18.checks}
    assert checks_gh18["chk-github-weighted-cascade-scope"].status == EmpiricalCheckStatus.MATCH
    assert checks_gh18["chk-github-failover-without-fencing"].status == EmpiricalCheckStatus.MATCH
    assert checks_gh18["chk-github-git-storage-negative-control"].status == EmpiricalCheckStatus.MATCH
    assert checks_gh18["chk-github-downstream-degradation-state"].status == EmpiricalCheckStatus.PARTIAL_MATCH
    assert checks_gh18["chk-github-partition-duration-anti-tautology"].status == EmpiricalCheckStatus.NOT_EVALUATED
    assert checks_gh18["chk-github-partition-duration-anti-tautology"].reason_code == "TAUTOLOGY_EXCLUDED"
    assert checks_gh18["chk-github-post-heal-divergence-unsupported"].status == EmpiricalCheckStatus.UNSUPPORTED

    # 3. Facebook 2021: native cascade + Tarjan SCC cycle + organic hop order + honest 3-dim PropagationEngine MISMATCH
    fb21 = get_case_study("facebook-2021-global-outage")
    assert fb21 is not None
    r_fb21 = runner.run_case(fb21, include_sensitivity=True)
    checks_fb21 = {c.check_id: c for c in r_fb21.checks}
    assert checks_fb21["chk-fb-cascade-classification"].status == EmpiricalCheckStatus.MATCH
    assert checks_fb21["chk-fb-admin-cycle-deadlock"].status == EmpiricalCheckStatus.MATCH
    assert checks_fb21["chk-fb-event-order"].status == EmpiricalCheckStatus.MATCH
    # Honest MISMATCH: native PropagationEngine preserves execution=running (1/3) but does not propagate connectivity=unreachable
    assert checks_fb21["chk-fb-3dim-state-decoupling"].status == EmpiricalCheckStatus.MISMATCH
    assert r_fb21.sensitivity is not None
    assert "chk-fb-admin-cycle-deadlock" in r_fb21.sensitivity["assumption_sensitive_check_ids"]

    # 4. Cloudflare 2023 vs 2024 DC Power: before/after resilience improvement + incomparable recovery time guard
    cf_dc = get_case_study("cloudflare-2023-2024-dc-power")
    assert cf_dc is not None
    r_cfdc = runner.run_case(cf_dc, include_sensitivity=True)
    checks_cfdc = {c.check_id: c for c in r_cfdc.checks}
    assert checks_cfdc["chk-cf-before-vs-after-resilience"].status == EmpiricalCheckStatus.MATCH
    assert checks_cfdc["chk-cf-block-noncomparable-recovery-times"].status == EmpiricalCheckStatus.NOT_EVALUATED
    assert (
        checks_cfdc["chk-cf-block-noncomparable-recovery-times"].reason_code
        == "INCOMPARABLE_FUNCTIONAL_SCOPE"
    )
    # Fail-safe data plane isolation verified on both variants; sensitivity confirms toggling fail_safe_data_plane=False breaks it
    assert checks_cfdc["chk-cf2023-before-data-plane-isolated"].status == EmpiricalCheckStatus.MATCH
    assert checks_cfdc["chk-cf2024-after-data-plane-isolated"].status == EmpiricalCheckStatus.MATCH
    assert r_cfdc.sensitivity is not None
    assert "chk-cf2023-before-data-plane-isolated" in r_cfdc.sensitivity["assumption_sensitive_check_ids"]
    # Honest PARTIAL_MATCH on 2024 PDX-04 physical node vs logical service classification is transparently retained
    assert checks_cfdc["chk-cf2024-after-classification"].status == EmpiricalCheckStatus.PARTIAL_MATCH

    # 5. GitLab 2017: RPO data loss detected + backup failure cascade + git NFS negative control
    gl17 = get_case_study("gitlab-2017-db-outage")
    assert gl17 is not None
    r_gl17 = runner.run_case(gl17, include_sensitivity=True)
    checks_gl17 = {c.check_id: c for c in r_gl17.checks}
    assert checks_gl17["chk-gitlab-rpo-data-loss"].status == EmpiricalCheckStatus.MATCH
    assert checks_gl17["chk-gitlab-negative-control-git-nfs"].status == EmpiricalCheckStatus.MATCH
    assert checks_gl17["chk-gitlab-financial-cost-unknown"].status == EmpiricalCheckStatus.INSUFFICIENT_DATA

    # 6. Promoted P1/P2 cases running natively on current engines without engine modifications
    fastly21 = get_case_study("fastly-2021-cdn-outage")
    assert fastly21 is not None
    r_fastly = runner.run_case(fastly21, include_sensitivity=True)
    checks_fastly = {c.check_id: c for c in r_fastly.checks}
    assert checks_fastly["chk-fastly-weighted-85pct-blast-radius"].status == EmpiricalCheckStatus.MATCH
    assert checks_fastly["chk-fastly-weighted-85pct-blast-radius"].predicted_value == pytest.approx(85.0, abs=1.0)
    assert checks_fastly["chk-fastly-surviving-pops-negative-controls"].status == EmpiricalCheckStatus.MATCH

    cs24 = get_case_study("crowdstrike-2024-falcon-update")
    assert cs24 is not None
    r_cs24 = runner.run_case(cs24, include_sensitivity=True)
    checks_cs24 = {c.check_id: c for c in r_cs24.checks}
    assert checks_cs24["chk-cs2024-windows-cascade"].status == EmpiricalCheckStatus.MATCH
    assert checks_cs24["chk-cs2024-linux-negative-controls"].status == EmpiricalCheckStatus.MATCH

    cf_bot = get_case_study("cloudflare-2025-bot-management")
    assert cf_bot is not None
    r_cfbot = runner.run_case(cf_bot, include_sensitivity=True)
    checks_cfbot = {c.check_id: c for c in r_cfbot.checks}
    assert checks_cfbot["chk-cf2025-bot-proxy-crash-cascade"].status == EmpiricalCheckStatus.MATCH
    assert r_cfbot.sensitivity is not None
    assert "chk-cf2025-bot-proxy-crash-cascade" in r_cfbot.sensitivity["assumption_sensitive_check_ids"]

    gcp25 = get_case_study("google-cloud-2025-service-control")
    assert gcp25 is not None
    r_gcp25 = runner.run_case(gcp25, include_sensitivity=True)
    checks_gcp25 = {c.check_id: c for c in r_gcp25.checks}
    assert checks_gcp25["chk-gcp-sc-multi-region-cascade"].status == EmpiricalCheckStatus.MATCH
    assert checks_gcp25["chk-gcp-sc-runtime-consistency"].status == EmpiricalCheckStatus.MATCH


def test_weighted_blast_radius_is_not_applicable_when_traffic_share_absent():
    """P0 extension invariant: omitting traffic_share_pct MUST yield NOT_APPLICABLE, never 0.0%."""
    model = Model(
        schema_version="0.1",
        components=[
            Node(id="c1", name="Edge-1", type_key="proxy_basic", type_version=1, properties={}),
            Node(id="c2", name="Edge-2", type_key="proxy_basic", type_version=1, properties={}),
        ],
        relationships=[
            Edge(id="r1", source="c2", target="c1", type_key="DEPENDS_ON", properties={}),
        ],
    )
    types = _load_component_types_map()
    topo = build_shared_topology(model, types)
    req = FailureSimulationRequest(model=model, failed_component_ids=["c1"])
    res = simulate_failure_on_topology(topo, req)
    metrics = res["metrics"]
    assert metrics["weighted_blast_radius_pct"] is None
    assert metrics["weighted_blast_radius_state"] == DataPresenceState.NOT_APPLICABLE.value
    assert "weighted_blast_radius" in CURRENT_ENGINE_CAPABILITIES
