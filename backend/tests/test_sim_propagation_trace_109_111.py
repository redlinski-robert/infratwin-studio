"""Comprehensive unit, cycle/oscillation, bounded-path, Hypothesis, and trace tests for INFRA-109 and INFRA-111."""
from __future__ import annotations

import copy
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st

from app.domain import analysis as analysis_mod
from app.domain import attack_sim as attack_sim_mod
from app.domain import failure_sim as failure_sim_mod
from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConfidentialityState,
    ExecutionState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.relationship_contracts import (
    AVAILABILITY_BLAST_RADIUS_REL_KINDS,
    EventClass,
)
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine import (
    AVAILABILITY_PROPAGATION_REL_KINDS,
    LATERAL_PROPAGATION_REL_KINDS,
    ActorContext,
    AssumptionOverride,
    CompareCondition,
    ComponentSnapshot,
    DependencyGroupSpec,
    DependencyOperator,
    FailoverContract,
    FieldRefExpr,
    LiteralScalarExpr,
    PropagationEngine,
    RelationshipSnapshot,
    RuleApplicability,
    SecondaryEventTemplate,
    SetDimensionEffect,
    SimulationEngine,
    SimulationEvent,
    SimulationMode,
    SimulationTrace,
    SimulationWorldState,
    TerminationStatus,
    TraceEntryStatus,
    TransitionRule,
    UncertaintyVariantKind,
    analyze_causal_paths,
    build_trace_from_engine_run,
    build_trace_from_propagation,
    extract_bounded_attack_paths,
    run_uncertainty_variants,
)


def _comp(
    uid: str,
    type_key: str = "service",
    *,
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    execution: ExecutionState = ExecutionState.RUNNING,
    security: SecurityState = SecurityState.TRUSTED,
    confidentiality: ConfidentialityState = ConfidentialityState.INTACT,
    capabilities: dict[str, CapabilityStatus] | None = None,
    properties: dict[str, object] | None = None,
) -> ComponentSnapshot:
    return ComponentSnapshot(
        state=ComponentState(
            component_uid=uid,
            type_key=type_key,
            availability=availability,
            execution=execution,
            security=security,
            confidentiality=confidentiality,
            capabilities=CapabilitySet(statuses=capabilities or {}),
        ),
        properties=dict(properties or {}),
    )


# ---------------------------------------------------------------------------
# INFRA-109 / SIM-ENG-11..16: Contract registry, non-propagation, cycles, oscillation
# ---------------------------------------------------------------------------


def test_single_relationship_contract_registry_across_all_backend_modules() -> None:
    assert AVAILABILITY_PROPAGATION_REL_KINDS == AVAILABILITY_BLAST_RADIUS_REL_KINDS
    assert attack_sim_mod.OUTAGE_PROPAGATION_EDGES == AVAILABILITY_BLAST_RADIUS_REL_KINDS
    assert attack_sim_mod.LATERAL_EDGE_TYPES == LATERAL_PROPAGATION_REL_KINDS
    # failure_sim & analysis critical sets are strict subsets of AVAILABILITY_BLAST_RADIUS_REL_KINDS
    assert failure_sim_mod.CRITICAL_DEP_EDGES.issubset(AVAILABILITY_BLAST_RADIUS_REL_KINDS)
    assert analysis_mod.CRITICAL_EDGE_TYPES.issubset(AVAILABILITY_BLAST_RADIUS_REL_KINDS)
    # Non-propagating organizational/monitoring edges are absent from availability sets everywhere
    for non_prop in ("MONITORED_BY", "LOCATED_IN", "BELONGS_TO_ZONE", "INSTANCE_OF", "BACKED_UP_BY", "OPTIONAL"):
        assert non_prop not in AVAILABILITY_PROPAGATION_REL_KINDS
        assert non_prop not in attack_sim_mod.OUTAGE_PROPAGATION_EDGES
        assert non_prop not in failure_sim_mod.CRITICAL_DEP_EDGES


def test_non_propagating_edges_monitoring_zone_and_confidentiality_boundaries() -> None:
    world = SimulationWorldState.from_components(
        [
            _comp("app-1", type_key="service"),
            _comp("siem-1", type_key="siem", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("zone-1", type_key="security_zone", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.STOPPED),
            _comp("backup-1", type_key="backup_storage", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.STOPPED),
            _comp("pdu-1", type_key="pdu"),
            _comp("db-1", type_key="database", confidentiality=ConfidentialityState.BREACHED),
            _comp("analytics-1", type_key="service"),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="m1", source_uid="app-1", target_uid="siem-1", type_key="MONITORED_BY"),
            RelationshipSnapshot(relationship_id="z1", source_uid="app-1", target_uid="zone-1", type_key="BELONGS_TO_ZONE"),
            RelationshipSnapshot(relationship_id="b1", source_uid="app-1", target_uid="backup-1", type_key="BACKED_UP_BY"),
            RelationshipSnapshot(relationship_id="p1", source_uid="db-1", target_uid="pdu-1", type_key="POWERED_BY"),
            RelationshipSnapshot(relationship_id="d1", source_uid="db-1", target_uid="analytics-1", type_key="REPLICATES_TO"),
        ],
    )
    eng = PropagationEngine()

    # 1. Monitoring / zone / backup failure NEVER changes monitored app availability!
    res_avail = eng.propagate(
        world,
        initial_trigger_uids=["siem-1", "zone-1", "backup-1"],
        event_class=EventClass.AVAILABILITY_LOSS,
    )
    assert res_avail.termination_status == TerminationStatus.FIXED_POINT
    assert res_avail.final_world.get_component("app-1").state.availability == AvailabilityState.OPERATIONAL

    # 2. Confidentiality breach propagates ONLY along data-flow contracts (REPLICATES_TO), NEVER along POWERED_BY!
    res_conf = eng.propagate(
        world,
        initial_trigger_uids=["db-1"],
        event_class=EventClass.CONFIDENTIALITY_BREACH,
    )
    assert res_conf.final_world.get_component("analytics-1").state.confidentiality == ConfidentialityState.BREACHED
    assert res_conf.final_world.get_component("pdu-1").state.confidentiality == ConfidentialityState.INTACT


def test_functional_cycle_converges_to_fixed_point_and_oscillation_is_detected() -> None:
    # 1. Permitted functional cycle (Scenario Q): A -> B -> C -> A via CALLS_API
    world_cycle = SimulationWorldState.from_components(
        [
            _comp("svc-a", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("svc-b"),
            _comp("svc-c"),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="e1", source_uid="svc-b", target_uid="svc-a", type_key="CALLS_API"),
            RelationshipSnapshot(relationship_id="e2", source_uid="svc-c", target_uid="svc-b", type_key="CALLS_API"),
            RelationshipSnapshot(relationship_id="e3", source_uid="svc-a", target_uid="svc-c", type_key="CALLS_API"),
        ],
    )
    eng = PropagationEngine(max_steps=50)
    res_cycle = eng.propagate(
        world_cycle,
        initial_trigger_uids=["svc-a"],
        event_class=EventClass.AVAILABILITY_LOSS,
    )
    assert res_cycle.termination_status == TerminationStatus.FIXED_POINT
    assert res_cycle.steps_executed <= 4
    assert res_cycle.final_world.get_component("svc-b").state.availability == AvailabilityState.UNAVAILABLE
    assert res_cycle.final_world.get_component("svc-c").state.availability == AvailabilityState.UNAVAILABLE

    # 2. Artificial state oscillation (operational -> degraded -> operational): detected & halted cleanly!
    world_osc = SimulationWorldState.from_components([_comp("osc-node")])
    flip_down = TransitionRule(
        rule_id="r.osc.down",
        trigger_event_types=("osc.tick",),
        applicability=RuleApplicability(component_uids=("osc-node",)),
        preconditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.state.availability"),
            right=LiteralScalarExpr(value="operational"),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
    )
    flip_up = TransitionRule(
        rule_id="r.osc.up",
        trigger_event_types=("osc.tick",),
        applicability=RuleApplicability(component_uids=("osc-node",)),
        preconditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.state.availability"),
            right=LiteralScalarExpr(value="degraded"),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="operational"),),
    )
    res_osc = eng.propagate(
        world_osc,
        initial_trigger_uids=["osc-node"],
        event_class=EventClass.DEGRADATION,
        transition_rules=[flip_down, flip_up],
        rule_trigger_event_type="osc.tick",
    )
    assert res_osc.termination_status == TerminationStatus.OSCILLATION_DETECTED
    assert res_osc.oscillation_cycle_start_step == 0
    assert res_osc.oscillation_cycle_end_step == 2
    assert res_osc.oscillation_involved_components == ("osc-node",)


def test_propagation_with_dependency_groups_quorum_failover_and_large_graph() -> None:
    # LB behind OR group absorbs 1 failure; 3-node QUORUM degrades to read-only after 2 failures
    world = SimulationWorldState.from_components(
        [
            _comp("lb"),
            _comp("b1", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("b2"),
            _comp("db-cluster"),
            _comp("q1", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("q2", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("q3"),
            _comp("app-fo"),
            _comp("pri", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("stby"),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="r1", source_uid="lb", target_uid="b1", type_key="ROUTES_TO"),
            RelationshipSnapshot(relationship_id="r2", source_uid="lb", target_uid="b2", type_key="ROUTES_TO"),
            RelationshipSnapshot(relationship_id="r3", source_uid="app-fo", target_uid="pri", type_key="REQUIRES"),
            RelationshipSnapshot(relationship_id="r4", source_uid="pri", target_uid="stby", type_key="FAILOVER_TO"),
        ],
    )
    groups = (
        DependencyGroupSpec(
            group_id="grp.lb",
            consumer_uid="lb",
            operator=DependencyOperator.K_OF_N,
            member_uids=("b1", "b2"),
            k=1,
        ),
        DependencyGroupSpec(
            group_id="grp.quorum",
            consumer_uid="db-cluster",
            operator=DependencyOperator.QUORUM,
            member_uids=("q1", "q2", "q3"),
            allow_read_only_without_quorum=True,
        ),
    )
    failovers = (
        FailoverContract(
            primary_uid="pri",
            standby_uid="stby",
            failover_mode="automatic",
            failover_mechanism_works=True,
        ),
    )
    res = PropagationEngine().propagate(
        world,
        initial_trigger_uids=["b1", "q1", "q2", "pri"],
        event_class=EventClass.AVAILABILITY_LOSS,
        dependency_groups=groups,
        failover_contracts=failovers,
    )
    assert res.termination_status == TerminationStatus.FIXED_POINT
    assert res.final_world.get_component("lb").state.availability == AvailabilityState.OPERATIONAL
    assert res.final_world.get_component("app-fo").state.availability == AvailabilityState.OPERATIONAL
    assert res.final_world.get_component("db-cluster").state.availability == AvailabilityState.DEGRADED
    assert res.final_world.get_component("db-cluster").state.capabilities.get("read") == CapabilityStatus.AVAILABLE
    assert res.final_world.get_component("db-cluster").state.capabilities.get("write") == CapabilityStatus.UNAVAILABLE

    # Incremental propagation scale test on 1000-node layered graph (10 layers x 100 nodes)
    big_comps = [_comp("n0", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED)] + [
        _comp(f"n{i}") for i in range(1, 1000)
    ]
    big_rels = [
        RelationshipSnapshot(
            relationship_id=f"e{i}",
            source_uid=f"n{i}",
            target_uid=f"n{(i - 1) // 10}",
            type_key="REQUIRES",
        )
        for i in range(1, 1000)
    ]
    big_world = SimulationWorldState.from_components(big_comps, relationships=big_rels)
    big_res = PropagationEngine(max_steps=50).propagate(
        big_world,
        initial_trigger_uids=["n0"],
        event_class=EventClass.AVAILABILITY_LOSS,
    )
    assert big_res.termination_status == TerminationStatus.FIXED_POINT
    assert big_res.final_world.get_component("n999").state.availability == AvailabilityState.UNAVAILABLE


def test_bounded_attack_paths_prevents_exponential_blowup_and_honors_contracts() -> None:
    # 1. Dense K_15 graph with NO crown jewels -> strictly bounded by max_expansions, returns instantly
    dense_adj = {
        f"n{i}": [(f"n{j}", f"e_{i}_{j}", "CALLS_API", {}) for j in range(15) if j != i]
        for i in range(15)
    }
    res_dense = extract_bounded_attack_paths(
        entries=["n0", "n1"],
        crown_jewels=set(),
        adjacency=dense_adj,
        max_depth=6,
        max_paths=12,
        max_expansions=250,
    )
    assert res_dense == []

    # 2. Non-propagating & blocked edges (MONITORED_BY, BELONGS_TO_ZONE, air-gapped BACKED_UP_BY) filtered out
    contract_adj = {
        "entry": [
            ("siem", "e_mon", "MONITORED_BY", {}),
            ("zone", "e_zone", "BELONGS_TO_ZONE", {}),
            ("vault", "e_airgap", "BACKED_UP_BY", {"air_gapped": True}),
            ("api", "e_api", "CALLS_API", {}),
        ],
        "api": [("db", "e_db", "READS_WRITES", {})],
    }
    res_contract = extract_bounded_attack_paths(
        entries=["entry"],
        crown_jewels={"siem", "zone", "vault", "db"},
        adjacency=contract_adj,
    )
    assert res_contract == [(["entry", "api", "db"], ["e_api", "e_db"])]


@settings(max_examples=25)
@given(
    comp_perm=st.permutations([0, 1, 2, 3]),
    rel_perm=st.permutations([0, 1, 2, 3]),
)
def test_propagation_permutation_invariance_hypothesis(
    comp_perm: list[int],
    rel_perm: list[int],
) -> None:
    comps = [
        _comp("db", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
        _comp("api"),
        _comp("gw"),
        _comp("ui"),
    ]
    rels = [
        RelationshipSnapshot(relationship_id="r1", source_uid="api", target_uid="db", type_key="READS_WRITES"),
        RelationshipSnapshot(relationship_id="r2", source_uid="gw", target_uid="api", type_key="CALLS_API"),
        RelationshipSnapshot(relationship_id="r3", source_uid="ui", target_uid="gw", type_key="ROUTES_TO"),
        RelationshipSnapshot(relationship_id="r4", source_uid="ui", target_uid="api", type_key="OPTIONAL"),
    ]
    eng = PropagationEngine()
    base = eng.propagate(
        SimulationWorldState.from_components(comps, relationships=rels),
        initial_trigger_uids=["db"],
        event_class=EventClass.AVAILABILITY_LOSS,
    )
    shuf = eng.propagate(
        SimulationWorldState.from_components(
            [comps[i] for i in comp_perm],
            relationships=[rels[i] for i in rel_perm],
        ),
        initial_trigger_uids=["db"],
        event_class=EventClass.AVAILABILITY_LOSS,
    )
    assert shuf.final_world == base.final_world
    assert shuf.termination_status == base.termination_status
    base_trace = build_trace_from_propagation(base)
    shuf_trace = build_trace_from_propagation(shuf)
    assert shuf_trace.trace_id == base_trace.trace_id
    assert shuf_trace.unique_transition_ids == base_trace.unique_transition_ids


# ---------------------------------------------------------------------------
# INFRA-111 / SIM-ENG-22..24: SimulationTrace, causal paths, uncertainty variants
# ---------------------------------------------------------------------------


def test_simulation_trace_causal_chain_cut_vertices_controls_and_serialization() -> None:
    # Diamond graph with alternative paths + WAF blocking one branch + unknown inspection_mode on another
    world = SimulationWorldState.from_components(
        [
            _comp("entry", security=SecurityState.COMPROMISED),
            _comp("mid-a"),
            _comp("mid-b"),
            _comp("choke"),
            _comp("crown-db"),
            _comp("guarded-svc"),
            _comp("waf-block", type_key="waf"),
            _comp("unk-svc"),
            _comp("waf-unk", type_key="waf"),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="r_a", source_uid="entry", target_uid="mid-a", type_key="CALLS_API"),
            RelationshipSnapshot(relationship_id="r_b", source_uid="entry", target_uid="mid-b", type_key="CALLS_API"),
            RelationshipSnapshot(relationship_id="r_ac", source_uid="mid-a", target_uid="choke", type_key="CALLS_API"),
            RelationshipSnapshot(relationship_id="r_bc", source_uid="mid-b", target_uid="choke", type_key="CALLS_API"),
            RelationshipSnapshot(relationship_id="r_cd", source_uid="choke", target_uid="crown-db", type_key="READS_WRITES"),
            RelationshipSnapshot(relationship_id="r_g", source_uid="entry", target_uid="guarded-svc", type_key="CALLS_API"),
            RelationshipSnapshot(
                relationship_id="p_blk",
                source_uid="guarded-svc",
                target_uid="waf-block",
                type_key="PROTECTED_BY",
                properties={"inspection_mode": "block_prevention"},
            ),
            RelationshipSnapshot(relationship_id="r_u", source_uid="entry", target_uid="unk-svc", type_key="CALLS_API"),
            RelationshipSnapshot(
                relationship_id="p_unk",
                source_uid="unk-svc",
                target_uid="waf-unk",
                type_key="PROTECTED_BY",
                properties={},  # unknown inspection_mode!
            ),
        ],
    )

    prop_res = PropagationEngine().propagate(
        world,
        initial_trigger_uids=["entry"],
        event_class=EventClass.LATERAL_MOVEMENT,
    )
    trace = build_trace_from_propagation(prop_res)
    assert trace.is_hypothetical_variant is False
    assert trace.variant_kind == UncertaintyVariantKind.CONFIRMED_CONSERVATIVE
    assert SimulationTrace.from_json(trace.to_json()) == trace

    # Full causal chain reconstruction for crown-db reaches back to entry
    chain = trace.causal_chain_for_component("crown-db")
    assert len(chain) >= 3
    chain_sources = {e.source_component_uid for e in chain}
    assert "entry" in chain_sources and "choke" in chain_sources
    assert all(e.transition_id.startswith("tr_") for e in chain)

    # Causal path analysis finds both alternative paths, cut vertices, bottleneck controls, and missing blockers
    analysis = analyze_causal_paths(trace)
    crown_paths = analysis.alternative_paths_by_target["crown-db"]
    assert len(crown_paths) == 2
    assert "entry" in analysis.critical_cut_vertices
    assert "choke" in analysis.critical_cut_vertices
    assert "mid-a" not in analysis.critical_cut_vertices
    assert "mid-b" not in analysis.critical_cut_vertices
    assert "waf-block" in analysis.bottleneck_controls
    assert any("guarded-svc" in b for b in analysis.blocking_conditions)
    assert any("inspection_mode" in m for m in analysis.missing_data_blockers)
    assert analysis.shared_transition_ids  # choke -> crown-db transition is shared across both paths

    # Truncation guard on tiny max_trace_entries
    tiny_trace = build_trace_from_propagation(prop_res, max_trace_entries=2)
    assert tiny_trace.truncated is True
    assert len(tiny_trace.entries) == 2


def test_trace_from_simulation_engine_preserves_rule_version_and_profile_capabilities() -> None:
    world = SimulationWorldState.from_components(
        [_comp("web-1"), _comp("db-1")],
        relationships=[
            RelationshipSnapshot(relationship_id="e1", source_uid="web-1", target_uid="db-1", type_key="READS_WRITES")
        ],
        actor=ActorContext(
            role="attacker",
            capabilities=CapabilitySet(statuses={"remote_exploit": CapabilityStatus.AVAILABLE}),
        ),
    )
    r1 = TransitionRule(
        rule_id="sec.web.rce",
        version="2.1.0",
        trigger_event_types=("attack.start",),
        applicability=RuleApplicability(component_uids=("web-1",)),
        required_actor_capabilities=("remote_exploit",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),),
        secondary_events=(
            SecondaryEventTemplate(
                event_type="attack.pivot",
                target_mode="outgoing_neighbors",
                relationship_types=("READS_WRITES",),
            ),
        ),
    )
    r2 = TransitionRule(
        rule_id="sec.db.pivot",
        version="1.4.0",
        trigger_event_types=("attack.pivot",),
        applicability=RuleApplicability(component_uids=("db-1",)),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="breached"),),
    )
    run_res = SimulationEngine().run(
        world,
        [r1, r2],
        [SimulationEvent(event_type="attack.start", target_component_uid="web-1", occurred_at_ms=Decimal("0"))],
        mode=SimulationMode.DISCRETE_TIME,
    )
    trace = build_trace_from_engine_run(run_res, rules_by_id={r1.rule_id: r1, r2.rule_id: r2})
    assert len(trace.entries) == 2
    web_entry = next(e for e in trace.entries if e.target_component_uid == "web-1")
    db_entry = next(e for e in trace.entries if e.target_component_uid == "db-1")
    assert web_entry.rule_version == "2.1.0"
    assert web_entry.required_profile_capabilities == ("remote_exploit",)
    assert web_entry.execution_status == TraceEntryStatus.EXECUTED
    assert db_entry.rule_version == "1.4.0"
    assert db_entry.after_state["confidentiality"] == "breached"


def test_uncertainty_variants_optimistic_pessimistic_explicit_and_user_defined() -> None:
    world = SimulationWorldState.from_components(
        [
            _comp("idp", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp("app-unknown-auth"),
        ],
        relationships=[
            RelationshipSnapshot(
                relationship_id="auth1",
                source_uid="app-unknown-auth",
                target_uid="idp",
                type_key="AUTHENTICATES_VIA",
                properties={},  # fail_closed is UNKNOWN!
            )
        ],
    )
    baseline_snapshot = copy.deepcopy(world)

    report = run_uncertainty_variants(
        world,
        initial_trigger_uids=["idp"],
        event_class=EventClass.AVAILABILITY_LOSS,
        explicit_assumptions=[
            AssumptionOverride(
                target_kind="relationship_property",
                relationship_id="auth1",
                key="fail_closed",
                assumed_value=True,
                justification="Analyst assumes strict fail-closed OIDC enforcement",
            )
        ],
        user_defined_variants=[
            (
                "Custom Fail-Open Scenario",
                UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
                (
                    AssumptionOverride(
                        target_kind="relationship_property",
                        relationship_id="auth1",
                        key="fail_closed",
                        assumed_value=False,
                        justification="Cached tokens allow degraded fail-open operation",
                    ),
                ),
            )
        ],
    )

    # Baseline world MUST remain untouched
    assert world == baseline_snapshot

    # Confirmed conservative: NOT hypothetical, indeterminate edge does NOT claim outage
    assert report.confirmed.is_hypothetical_variant is False
    assert report.confirmed.trace.is_hypothetical_variant is False
    assert report.confirmed.impacted_component_uids == ()
    assert "fail_closed" in report.confirmed.trace.missing_inputs_summary

    # Optimistic variant: hypothetical=True, explicit assumptions, app stays safe
    assert report.optimistic.is_hypothetical_variant is True
    assert report.optimistic.trace.is_hypothetical_variant is True
    assert report.optimistic.assumptions_ledger
    assert report.optimistic.impacted_component_uids == ()

    # Pessimistic variant: hypothetical=True, explicit assumptions, app impacted!
    assert report.pessimistic.is_hypothetical_variant is True
    assert report.pessimistic.trace.is_hypothetical_variant is True
    assert report.pessimistic.assumptions_ledger
    assert "app-unknown-auth" in report.pessimistic.impacted_component_uids
    assert "app-unknown-auth" in report.uncertainty_delta_components

    # Explicitly assumed (fail_closed=True) & user-defined (fail_closed=False): both hypothetical with explicit ledger
    assert len(report.additional_variants) == 2
    exp_var, usr_var = report.additional_variants
    assert exp_var.variant_kind == UncertaintyVariantKind.EXPLICITLY_ASSUMED
    assert exp_var.is_hypothetical_variant is True
    assert any("fail_closed=True" in a for a in exp_var.assumptions_ledger)
    assert exp_var.final_world.get_component("app-unknown-auth").state.availability == AvailabilityState.UNAVAILABLE

    assert usr_var.variant_kind == UncertaintyVariantKind.USER_DEFINED
    assert usr_var.is_hypothetical_variant is True
    assert any("fail_closed=False" in a for a in usr_var.assumptions_ledger)
    assert usr_var.final_world.get_component("app-unknown-auth").state.availability == AvailabilityState.DEGRADED
