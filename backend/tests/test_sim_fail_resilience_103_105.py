"""Comprehensive unit, reference-oracle, Hypothesis, and API tests for INFRA-103 and INFRA-105 (SIM-FAIL-01..17)."""
from __future__ import annotations

from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.domain.semantics.catalog_contract import (
    DefinitionValidationStatus,
    SimulationSupportStatus,
)
from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConnectivityState,
    DataState,
    ExecutionState,
    IntegrityState,
)
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.unknown_logic import (
    RuleEvaluationStatus,
    TriState,
    UnknownDataPolicy,
    tri_and,
    tri_or,
)
from app.domain.sim_engine import (
    MVP_FAILURE_MODES,
    ComponentSnapshot,
    DependencyGroupSpec,
    DependencyOperator,
    FailoverContract,
    FailoverOutcome,
    FailureDomainKind,
    FailureDomainSpec,
    FailureModeNotFoundError,
    RelationshipSnapshot,
    ResiliencePattern,
    SimulationEngine,
    SimulationEvent,
    SimulationMode,
    SimulationWorldState,
    build_legacy_failure_mode_meta,
    derive_failure_domains,
    detect_spof_findings,
    evaluate_dependency_group,
    evaluate_failover,
    evaluate_failure_mode_activation,
    expand_common_cause_failures,
    find_shared_failure_domains,
    get_failure_mode,
)


def _comp(
    uid: str,
    type_key: str = "service",
    *,
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    execution: ExecutionState = ExecutionState.RUNNING,
    connectivity: ConnectivityState = ConnectivityState.REACHABLE,
    data: DataState = DataState.CONSISTENT,
    integrity: IntegrityState = IntegrityState.INTACT,
    capabilities: dict[str, CapabilityStatus] | None = None,
    properties: dict[str, object] | None = None,
    quantities: dict[str, QuantityValue] | None = None,
) -> ComponentSnapshot:
    return ComponentSnapshot(
        state=ComponentState(
            component_uid=uid,
            type_key=type_key,
            availability=availability,
            execution=execution,
            connectivity=connectivity,
            data=data,
            integrity=integrity,
            capabilities=CapabilitySet(statuses=capabilities or {}),
        ),
        properties=dict(properties or {}),
        quantities=dict(quantities or {}),
    )


def _api_node(nid: str, tkey: str, props: dict | None = None, parent_id: str | None = None) -> dict:
    return {
        "id": nid,
        "name": nid,
        "type_key": tkey,
        "type_version": 1,
        "parent_id": parent_id,
        "properties": props or {},
        "layout": {"x": 0, "y": 0},
    }


def _api_edge(eid: str, src: str, tgt: str, tkey: str = "REQUIRES", props: dict | None = None) -> dict:
    return {"id": eid, "source": src, "target": tgt, "type_key": tkey, "properties": props or {}}


# ---------------------------------------------------------------------------
# INFRA-103 / SIM-FAIL-01,08..11: FailureModeDefinition contract & MVP catalog
# ---------------------------------------------------------------------------


def test_mvp_failure_modes_catalog_contract_and_engine_execution() -> None:
    expected_keys = {
        "crash_outage",
        "hardware_destruction",
        "degradation_50pct",
        "network_partition",
        "data_corruption",
        "disk_exhaustion",
        "dns_failure",
        "iam_outage",
        "certificate_expiration",
    }
    assert {m.legacy_key for m in MVP_FAILURE_MODES} == expected_keys
    legacy_meta = build_legacy_failure_mode_meta()
    assert set(legacy_meta.keys()) == expected_keys

    with pytest.raises(FailureModeNotFoundError):
        get_failure_mode("nonexistent_mode")

    engine = SimulationEngine(max_sim_time_ms=Decimal("100000000"))

    for mode in MVP_FAILURE_MODES:
        assert mode.model_limitations
        assert mode.reference_cases
        assert mode.affected_dimensions()
        assert mode.affected_capabilities()

        # 1. Valid SIM-SEM-CATALOG envelope (SCHEMA_VALIDATED, SIMULATION_SUPPORTED)
        env = mode.to_catalog_envelope()
        assert env.id == mode.id
        assert env.validation_status == DefinitionValidationStatus.SCHEMA_VALIDATED
        assert env.simulation_support == SimulationSupportStatus.SIMULATION_SUPPORTED
        assert env.limitations == list(mode.model_limitations)

        # 2. Compiles into executable TransitionRule & runs deterministically on SimulationEngine
        rule = mode.to_transition_rule()
        world = SimulationWorldState.from_components(
            [
                _comp(
                    "target-1",
                    properties={"storage_gb": 500, "tls_enabled": True},
                    capabilities={
                        "request_handling": CapabilityStatus.AVAILABLE,
                        "compute": CapabilityStatus.AVAILABLE,
                        "storage": CapabilityStatus.AVAILABLE,
                        "read": CapabilityStatus.AVAILABLE,
                        "write": CapabilityStatus.AVAILABLE,
                        "network_routing": CapabilityStatus.AVAILABLE,
                        "dns_resolution": CapabilityStatus.AVAILABLE,
                        "authentication": CapabilityStatus.AVAILABLE,
                        "tls_termination": CapabilityStatus.AVAILABLE,
                    },
                )
            ]
        )
        evt = SimulationEvent(
            event_type=mode.trigger_event_type,
            target_component_uid="target-1",
            occurred_at_ms=Decimal("0"),
        )
        # Execute in STATIC mode so reversible duration does not immediately revert at t>0
        res = engine.run(world, [rule], [evt], mode=SimulationMode.STATIC)
        assert len(res.all_deltas) >= 1
        final_state = res.final_world.get_component("target-1").state
        # Every mode must change availability or capabilities cleanly without breaking ComponentState invariants
        assert final_state != world.get_component("target-1").state

        # Verify reversible modes automatically recover after default_duration in DISCRETE_TIME
        if mode.reversible:
            dt_res = engine.run(world, [rule], [evt], mode=SimulationMode.DISCRETE_TIME)
            assert dt_res.final_world.get_component("target-1").state == world.get_component("target-1").state


def test_failure_mode_missing_required_properties_yield_indeterminate() -> None:
    world_missing = SimulationWorldState.from_components([_comp("srv-1")])

    # disk_exhaustion requires storage_gb -> INDETERMINATE when omitted
    rep_disk = evaluate_failure_mode_activation("disk_exhaustion", world_missing, "srv-1")
    assert rep_disk.evaluation.status == RuleEvaluationStatus.INDETERMINATE
    assert rep_disk.decision.should_execute is False
    assert "component.properties.storage_gb" in rep_disk.evaluation.missing_inputs

    # certificate_expiration requires tls_enabled -> INDETERMINATE when omitted, BLOCKED when False, REACHABLE when True
    rep_cert_unk = evaluate_failure_mode_activation("certificate_expiration", world_missing, "srv-1")
    assert rep_cert_unk.evaluation.status == RuleEvaluationStatus.INDETERMINATE
    assert "component.properties.tls_enabled" in rep_cert_unk.evaluation.missing_inputs

    world_no_tls = SimulationWorldState.from_components([_comp("srv-1", properties={"tls_enabled": False})])
    rep_cert_blk = evaluate_failure_mode_activation("certificate_expiration", world_no_tls, "srv-1")
    assert rep_cert_blk.evaluation.status == RuleEvaluationStatus.BLOCKED
    assert rep_cert_blk.decision.should_execute is False

    world_tls = SimulationWorldState.from_components([_comp("srv-1", properties={"tls_enabled": True})])
    rep_cert_ok = evaluate_failure_mode_activation("certificate_expiration", world_tls, "srv-1")
    assert rep_cert_ok.evaluation.status == RuleEvaluationStatus.REACHABLE
    assert rep_cert_ok.decision.should_execute is True


# ---------------------------------------------------------------------------
# INFRA-105 / SIM-FAIL-12: All 13 dependency operators under Kleene 3VL
# ---------------------------------------------------------------------------


def test_all_13_dependency_operators_3vl_and_quantitative_semantics() -> None:
    world = SimulationWorldState.from_components(
        [
            _comp("n1", availability=AvailabilityState.OPERATIONAL, quantities={"rps": QuantityValue.known(600, "rps")}),
            _comp("n2", availability=AvailabilityState.UNAVAILABLE, quantities={"rps": QuantityValue.known(600, "rps")}),
            _comp("n3", availability=AvailabilityState.OPERATIONAL, quantities={"rps": QuantityValue.known(400, "rps")}),
            _comp("n_unk", availability=AvailabilityState.UNKNOWN),
            _comp("n_nocap", availability=AvailabilityState.OPERATIONAL),
        ]
    )

    # 1. AND
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.and", consumer_uid="c", operator=DependencyOperator.AND, member_uids=("n1", "n2")),
        world,
    ).satisfied == TriState.FALSE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.and2", consumer_uid="c", operator=DependencyOperator.AND, member_uids=("n1", "n3")),
        world,
    ).satisfied == TriState.TRUE

    # 2. OR
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.or", consumer_uid="c", operator=DependencyOperator.OR, member_uids=("n1", "n2")),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.or.unk", consumer_uid="c", operator=DependencyOperator.OR, member_uids=("n2", "n_unk")),
        world,
    ).satisfied == TriState.UNKNOWN

    # 3. NOT
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.not", consumer_uid="c", operator=DependencyOperator.NOT, member_uids=("n2",)),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.not.unk", consumer_uid="c", operator=DependencyOperator.NOT, member_uids=("n_unk",)),
        world,
    ).satisfied == TriState.UNKNOWN

    # 4. ALL
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.all", consumer_uid="c", operator=DependencyOperator.ALL, member_uids=("n1", "n_unk")),
        world,
    ).satisfied == TriState.UNKNOWN

    # 5. ANY
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.any", consumer_uid="c", operator=DependencyOperator.ANY, member_uids=("n1", "n_unk")),
        world,
    ).satisfied == TriState.TRUE

    # 6. NONE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.none", consumer_uid="c", operator=DependencyOperator.NONE, member_uids=("n2",)),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.none2", consumer_uid="c", operator=DependencyOperator.NONE, member_uids=("n1", "n2")),
        world,
    ).satisfied == TriState.FALSE

    # 7. K_OF_N
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.kofn.ok", consumer_uid="c", operator=DependencyOperator.K_OF_N, member_uids=("n1", "n2", "n3"), k=2),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.kofn.fail", consumer_uid="c", operator=DependencyOperator.K_OF_N, member_uids=("n1", "n2", "n3"), k=3),
        world,
    ).satisfied == TriState.FALSE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.kofn.unk", consumer_uid="c", operator=DependencyOperator.K_OF_N, member_uids=("n1", "n2", "n_unk"), k=2),
        world,
    ).satisfied == TriState.UNKNOWN

    # 8. MIN_AVAILABLE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.min", consumer_uid="c", operator=DependencyOperator.MIN_AVAILABLE, member_uids=("n1", "n2", "n3"), min_available=2),
        world,
    ).satisfied == TriState.TRUE

    # 9. MAX_UNAVAILABLE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.maxu.ok", consumer_uid="c", operator=DependencyOperator.MAX_UNAVAILABLE, member_uids=("n1", "n2", "n3"), max_unavailable=1),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(group_id="g.maxu.fail", consumer_uid="c", operator=DependencyOperator.MAX_UNAVAILABLE, member_uids=("n1", "n2", "n3"), max_unavailable=0),
        world,
    ).satisfied == TriState.FALSE

    # 10. THRESHOLD (unit-aware sum & available_ratio)
    assert evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.thr.q",
            consumer_uid="c",
            operator=DependencyOperator.THRESHOLD,
            member_uids=("n1", "n2", "n3"),
            metric_key="rps",
            aggregation="sum",
            threshold_op=">=",
            threshold_value=QuantityValue.known(3600000, "tx/h"),  # 1000 rps == 3,600,000 tx/h
        ),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.thr.ratio",
            consumer_uid="c",
            operator=DependencyOperator.THRESHOLD,
            member_uids=("n1", "n2", "n3"),
            aggregation="available_ratio",
            threshold_op=">=",
            threshold_value=Decimal("0.6"),
        ),
        world,
    ).satisfied == TriState.TRUE

    # 11. RANGE
    assert evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.range.in",
            consumer_uid="c",
            operator=DependencyOperator.RANGE,
            member_uids=("n1", "n2", "n3"),
            metric_key="rps",
            aggregation="sum",
            range_min=QuantityValue.known(800, "rps"),
            range_max=QuantityValue.known(1200, "rps"),
        ),
        world,
    ).satisfied == TriState.TRUE
    assert evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.range.out",
            consumer_uid="c",
            operator=DependencyOperator.RANGE,
            member_uids=("n1", "n2", "n3"),
            metric_key="rps",
            aggregation="sum",
            range_min=QuantityValue.known(1100, "rps"),
            range_max=QuantityValue.known(1500, "rps"),
        ),
        world,
    ).satisfied == TriState.FALSE

    # 12. CAPACITY (satisfied, overloaded -> degraded, missing -> INDETERMINATE!)
    cap_ok = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.cap.ok",
            consumer_uid="lb",
            operator=DependencyOperator.CAPACITY,
            member_uids=("n1", "n2", "n3"),
            metric_key="rps",
            required_demand=QuantityValue.known(1000, "req/s"),
        ),
        world,
    )
    assert cap_ok.satisfied == TriState.TRUE
    assert cap_ok.resulting_availability == AvailabilityState.OPERATIONAL

    cap_overload = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.cap.over",
            consumer_uid="lb",
            operator=DependencyOperator.CAPACITY,
            member_uids=("n1", "n2"),
            metric_key="rps",
            required_demand=QuantityValue.known(900, "req/s"),
            degrade_on_overload=True,
        ),
        world,
    )
    assert cap_overload.satisfied == TriState.FALSE
    assert cap_overload.resulting_availability == AvailabilityState.DEGRADED
    assert cap_overload.resulting_capabilities["request_handling"] == CapabilityStatus.DEGRADED

    cap_missing = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.cap.unk",
            consumer_uid="lb",
            operator=DependencyOperator.CAPACITY,
            member_uids=("n_nocap", "n2"),
            metric_key="rps",
            required_demand=QuantityValue.known(500, "req/s"),
        ),
        world,
    )
    assert cap_missing.satisfied == TriState.UNKNOWN
    assert cap_missing.resulting_availability == AvailabilityState.UNKNOWN
    assert "n_nocap.quantities.rps" in cap_missing.missing_inputs

    # 13. QUORUM (Scenario M: 3-node cluster)
    world_q1_lost = SimulationWorldState.from_components(
        [
            _comp("q1", availability=AvailabilityState.OPERATIONAL),
            _comp("q2", availability=AvailabilityState.OPERATIONAL),
            _comp("q3", availability=AvailabilityState.UNAVAILABLE),
        ]
    )
    q_res_ok = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.quorum",
            consumer_uid="cluster",
            operator=DependencyOperator.QUORUM,
            pattern=ResiliencePattern.QUORUM_BASED,
            member_uids=("q1", "q2", "q3"),
            allow_read_only_without_quorum=True,
        ),
        world_q1_lost,
    )
    assert q_res_ok.satisfied == TriState.TRUE
    assert q_res_ok.resulting_availability == AvailabilityState.OPERATIONAL
    assert q_res_ok.resulting_capabilities["write"] == CapabilityStatus.AVAILABLE

    world_q2_lost = SimulationWorldState.from_components(
        [
            _comp("q1", availability=AvailabilityState.OPERATIONAL),
            _comp("q2", availability=AvailabilityState.UNAVAILABLE),
            _comp("q3", availability=AvailabilityState.UNAVAILABLE),
        ]
    )
    q_res_ro = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.quorum.ro",
            consumer_uid="cluster",
            operator=DependencyOperator.QUORUM,
            pattern=ResiliencePattern.QUORUM_BASED,
            member_uids=("q1", "q2", "q3"),
            allow_read_only_without_quorum=True,
        ),
        world_q2_lost,
    )
    assert q_res_ro.satisfied == TriState.FALSE
    assert q_res_ro.resulting_availability == AvailabilityState.DEGRADED
    assert q_res_ro.resulting_capabilities["read"] == CapabilityStatus.AVAILABLE
    assert q_res_ro.resulting_capabilities["write"] == CapabilityStatus.UNAVAILABLE

    q_res_strict = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.quorum.strict",
            consumer_uid="cluster",
            operator=DependencyOperator.QUORUM,
            member_uids=("q1", "q2", "q3"),
            allow_read_only_without_quorum=False,
        ),
        world_q2_lost,
    )
    assert q_res_strict.satisfied == TriState.FALSE
    assert q_res_strict.resulting_availability == AvailabilityState.UNAVAILABLE
    assert q_res_strict.resulting_capabilities["read"] == CapabilityStatus.UNAVAILABLE
    assert q_res_strict.resulting_capabilities["write"] == CapabilityStatus.UNAVAILABLE


# ---------------------------------------------------------------------------
# INFRA-105 / SIM-FAIL-13,14,15: Failover A = P OR (R AND F AND E) & Failure Domains
# ---------------------------------------------------------------------------


def test_failover_formula_and_promotion_blocking_conditions() -> None:
    world_failed_pri = SimulationWorldState.from_components(
        [
            _comp("db-pri", availability=AvailabilityState.UNAVAILABLE, execution=ExecutionState.CRASHED),
            _comp(
                "db-stby",
                availability=AvailabilityState.OPERATIONAL,
                quantities={"qps": QuantityValue.known(1000, "qps")},
            ),
        ]
    )

    # 1. All conditions satisfied -> FAILOVER_ABSORBED
    res_ok = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="automatic",
            failover_mechanism_works=True,
            switchover_time=QuantityValue.known(15, "s"),
            max_rto=QuantityValue.known(60, "s"),
            fencing_required=True,
            fencing_enabled=True,
            replication_mode="async",
            replication_lag=QuantityValue.known(2, "s"),
            max_rpo=QuantityValue.known(10, "s"),
            capacity_metric="qps",
            required_demand=QuantityValue.known(800, "qps"),
        ),
        world_failed_pri,
    )
    assert res_ok.outcome == FailoverOutcome.FAILOVER_ABSORBED
    assert res_ok.a_available == TriState.TRUE
    assert res_ok.switchover_time_ms == Decimal("15000")

    # 2. Broken failover mechanism (F=false) -> FAILOVER_FAILED despite healthy replica
    res_f_broken = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="automatic",
            failover_mechanism_works=False,
        ),
        world_failed_pri,
    )
    assert res_f_broken.outcome == FailoverOutcome.FAILOVER_FAILED
    assert res_f_broken.f_failover_ready == TriState.FALSE
    assert "failover_mechanism_disabled_or_broken" in res_f_broken.blocking_factors

    # 3. Manual failover without allow_manual_failover -> F=false -> FAILOVER_FAILED
    res_manual = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="manual",
            failover_mechanism_works=True,
        ),
        world_failed_pri,
    )
    assert res_manual.outcome == FailoverOutcome.FAILOVER_FAILED
    assert "manual_failover_requires_operator_intervention" in res_manual.blocking_factors

    # 4. Missing fencing (E=false) -> FAILOVER_FAILED despite healthy replica
    res_no_fence = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="automatic",
            fencing_required=True,
            fencing_enabled=False,
        ),
        world_failed_pri,
    )
    assert res_no_fence.outcome == FailoverOutcome.FAILOVER_FAILED
    assert res_no_fence.e_promotion_eligible == TriState.FALSE
    assert "fencing_disabled_split_brain_risk" in res_no_fence.blocking_factors

    # 5. Replication lag exceeds max_rpo (E=false) -> FAILOVER_FAILED
    res_lag = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="automatic",
            replication_lag=QuantityValue.known(5, "min"),
            max_rpo=QuantityValue.known(30, "s"),
        ),
        world_failed_pri,
    )
    assert res_lag.outcome == FailoverOutcome.FAILOVER_FAILED
    assert "replication_lag_exceeds_max_rpo" in res_lag.blocking_factors

    # 6. Logical data corruption replicated to standby -> E=false -> FAILOVER_FAILED
    res_corr = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="automatic",
            replication_mode="sync",
            data_corruption_active=True,
        ),
        world_failed_pri,
    )
    assert res_corr.outcome == FailoverOutcome.FAILOVER_FAILED
    assert "logical_corruption_replicated_to_standby" in res_corr.blocking_factors

    # 7. Standby capacity shortfall with degrade_on_capacity_shortfall=True -> FAILOVER_DEGRADED
    res_cap_deg = evaluate_failover(
        FailoverContract(
            primary_uid="db-pri",
            standby_uid="db-stby",
            failover_mode="automatic",
            capacity_metric="qps",
            required_demand=QuantityValue.known(1500, "qps"),
            degrade_on_capacity_shortfall=True,
        ),
        world_failed_pri,
    )
    assert res_cap_deg.outcome == FailoverOutcome.FAILOVER_DEGRADED
    assert res_cap_deg.resulting_availability == AvailabilityState.DEGRADED

    # 8. Unknown failover_mode -> INDETERMINATE with exact missing_inputs
    res_unk = evaluate_failover(
        FailoverContract(primary_uid="db-pri", standby_uid="db-stby", failover_mode=None),
        world_failed_pri,
    )
    assert res_unk.outcome == FailoverOutcome.INDETERMINATE
    assert res_unk.a_available == TriState.UNKNOWN
    assert res_unk.missing_inputs

    # Explicit UnknownDataPolicy overrides indeterminate failover cleanly
    res_pess = evaluate_failover(
        FailoverContract(primary_uid="db-pri", standby_uid="db-stby", failover_mode=None),
        world_failed_pri,
        policy=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED,
    )
    assert res_pess.outcome == FailoverOutcome.FAILOVER_FAILED
    res_opt = evaluate_failover(
        FailoverContract(primary_uid="db-pri", standby_uid="db-stby", failover_mode=None),
        world_failed_pri,
        policy=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE,
    )
    assert res_opt.outcome == FailoverOutcome.FAILOVER_ABSORBED


@settings(max_examples=81)
@given(
    p=st.sampled_from(list(TriState)),
    r=st.sampled_from(list(TriState)),
    f=st.sampled_from(list(TriState)),
    e=st.sampled_from(list(TriState)),
)
def test_failover_kleene_3vl_formula_hypothesis(
    p: TriState, r: TriState, f: TriState, e: TriState
) -> None:
    avail_map = {
        TriState.TRUE: AvailabilityState.OPERATIONAL,
        TriState.FALSE: AvailabilityState.UNAVAILABLE,
        TriState.UNKNOWN: AvailabilityState.UNKNOWN,
    }
    bool_map = {TriState.TRUE: True, TriState.FALSE: False, TriState.UNKNOWN: None}

    world = SimulationWorldState.from_components(
        [
            _comp("pri", availability=avail_map[p]),
            _comp("stby", availability=avail_map[r]),
        ]
    )
    contract = FailoverContract(
        primary_uid="pri",
        standby_uid="stby",
        failover_mode="automatic",
        failover_mechanism_works=bool_map[f],
        fencing_required=True,
        fencing_enabled=bool_map[e],
    )
    res = evaluate_failover(contract, world)
    assert res.p_primary_healthy == p
    assert res.r_replica_available == r
    assert res.f_failover_ready == f
    assert res.e_promotion_eligible == e
    assert res.a_available == tri_or(p, tri_and(r, f, e))


def test_failure_domains_common_cause_and_separation_from_resource_group() -> None:
    # Organizational ResourceGroup & BELONGS_TO_ZONE must NOT create a FailureDomain!
    world_rg = SimulationWorldState.from_components(
        [
            _comp("b1", properties={"resource_group": "rg-prod"}),
            _comp("b2", properties={"resource_group": "rg-prod"}),
            _comp("zone-dmz", type_key="security_zone"),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="z1", source_uid="b1", target_uid="zone-dmz", type_key="BELONGS_TO_ZONE"),
            RelationshipSnapshot(relationship_id="z2", source_uid="b2", target_uid="zone-dmz", type_key="BELONGS_TO_ZONE"),
        ],
    )
    assert derive_failure_domains(world_rg) == ()
    assert find_shared_failure_domains(("b1", "b2"), world_rg) == ()

    # Shared PDU (POWERED_BY) causes simultaneous common-cause failure of BOTH "redundant" backends
    world_pdu = SimulationWorldState.from_components(
        [
            _comp("pdu-1", type_key="pdu"),
            _comp("b1", type_key="service"),
            _comp("b2", type_key="service"),
            _comp("lb", type_key="load_balancer"),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="p1", source_uid="b1", target_uid="pdu-1", type_key="POWERED_BY"),
            RelationshipSnapshot(relationship_id="p2", source_uid="b2", target_uid="pdu-1", type_key="POWERED_BY"),
            RelationshipSnapshot(relationship_id="r1", source_uid="lb", target_uid="b1", type_key="ROUTES_TO"),
            RelationshipSnapshot(relationship_id="r2", source_uid="lb", target_uid="b2", type_key="ROUTES_TO"),
        ],
    )
    shared = find_shared_failure_domains(("b1", "b2"), world_pdu)
    assert len(shared) == 1
    assert shared[0].kind == FailureDomainKind.PDU_UPS

    expansion = expand_common_cause_failures(["pdu-1"], world_pdu)
    assert set(expansion.expanded_failed_uids) == {"pdu-1", "b1", "b2"}

    # Explicit FailureDomainSpec triggers common-cause failure when domain fails
    explicit = (
        FailureDomainSpec(
            domain_id="fd.rack-a",
            name="Rack A",
            kind=FailureDomainKind.RACK,
            member_component_uids=("b1", "b2"),
        ),
    )
    exp_explicit = expand_common_cause_failures([], world_rg, explicit_domains=explicit, failed_domain_ids=["fd.rack-a"])
    assert set(exp_explicit.expanded_failed_uids) == {"b1", "b2"}

    # SPOF detector catches both 1-to-1 critical chains AND common-cause failure domains!
    spofs = detect_spof_findings(world_pdu)
    spof_ids = {s.component_uid for s in spofs}
    assert "pdu-1" in spof_ids
    # Both b1 and b2 are exposed because their ROUTES_TO redundancy shares pdu-1
    assert "b1" in spof_ids and "b2" in spof_ids


def test_partial_capability_degradation_read_vs_write_consumers() -> None:
    # Database under disk_exhaustion: read=AVAILABLE, write=UNAVAILABLE
    world = SimulationWorldState.from_components(
        [
            _comp(
                "db-ro",
                availability=AvailabilityState.DEGRADED,
                data=DataState.READ_ONLY,
                capabilities={"read": CapabilityStatus.AVAILABLE, "write": CapabilityStatus.UNAVAILABLE},
            )
        ]
    )
    read_dep = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.read",
            consumer_uid="reporting",
            operator=DependencyOperator.AND,
            member_uids=("db-ro",),
            required_capability="read",
        ),
        world,
    )
    write_dep = evaluate_dependency_group(
        DependencyGroupSpec(
            group_id="g.write",
            consumer_uid="orders",
            operator=DependencyOperator.AND,
            member_uids=("db-ro",),
            required_capability="write",
        ),
        world,
    )
    assert read_dep.satisfied == TriState.TRUE
    assert read_dep.resulting_availability == AvailabilityState.DEGRADED
    assert write_dep.satisfied == TriState.FALSE
    assert write_dep.resulting_availability == AvailabilityState.UNAVAILABLE


# ---------------------------------------------------------------------------
# API / failure_sim.py & analysis.py integration tests (INFRA-103 + INFRA-105)
# ---------------------------------------------------------------------------


def test_failure_sim_api_hosted_degradation_routes_to_capacity_and_directed_failover(client) -> None:
    P = "/api/v1"

    # 1. INFRA-103: Host degradation_50pct MUST propagate degradation down HOSTED_ON (never skipped!)
    hosted_model = {
        "schema_version": "0.1",
        "components": [
            _api_node("host-1", "physical_server", {"cpu_cores": 16, "memory_gb": 64}),
            _api_node("vm-1", "virtual_machine", {"cpu_cores": 4, "memory_gb": 16}),
            _api_node("api-1", "fastapi", {"version": "0.115"}),
        ],
        "relationships": [
            _api_edge("e1", "vm-1", "host-1", "HOSTED_ON"),
            _api_edge("e2", "api-1", "vm-1", "HOSTED_ON"),
        ],
    }
    r_deg = client.post(
        P + "/simulations/failure",
        json={"model": hosted_model, "failed_component_ids": ["host-1"], "failure_mode": "degradation_50pct"},
    )
    assert r_deg.status_code == 200, r_deg.text
    deg_data = r_deg.json()
    assert set(deg_data["graph_overlay"]["degraded_ids"]) == {"host-1", "vm-1", "api-1"}

    # 2. INFRA-103: disk_exhaustion partial degradation (WRITES_TO fails, READS_FROM degrades) + missing storage_gb INDETERMINATE
    disk_model = {
        "schema_version": "0.1",
        "components": [
            _api_node("db-1", "postgresql", {"version": "17.2"}),  # storage_gb omitted -> INDETERMINATE check
            _api_node("writer", "fastapi", {"version": "0.115"}),
            _api_node("reader", "fastapi", {"version": "0.115"}),
        ],
        "relationships": [
            _api_edge("w1", "writer", "db-1", "WRITES_TO"),
            _api_edge("r1", "reader", "db-1", "READS_FROM"),
        ],
    }
    r_disk = client.post(
        P + "/simulations/failure",
        json={"model": disk_model, "failed_component_ids": ["db-1"], "failure_mode": "disk_exhaustion"},
    )
    assert r_disk.status_code == 200, r_disk.text
    disk_data = r_disk.json()
    assert "writer" in disk_data["graph_overlay"]["failed_cascade_ids"]
    assert "reader" in disk_data["graph_overlay"]["degraded_ids"]
    assert any(c["missing_input"] == "storage_gb" for c in disk_data["indeterminate_checks"])

    # 3. INFRA-105 Scenario L: LB -> 2 backends (ROUTES_TO OR + CAPACITY + common-cause host!)
    lb_ok_model = {
        "schema_version": "0.1",
        "components": [
            _api_node("host-a", "physical_server", {"cpu_cores": 16, "memory_gb": 64}),
            _api_node("host-b", "physical_server", {"cpu_cores": 16, "memory_gb": 64}),
            _api_node("lb", "nginx", {"version": "1.26"}),
            _api_node("b1", "fastapi", {"version": "0.115", "requests_per_second": 600}),
            _api_node("b2", "fastapi", {"version": "0.115", "requests_per_second": 600}),
        ],
        "relationships": [
            _api_edge("h1", "b1", "host-a", "HOSTED_ON"),
            _api_edge("h2", "b2", "host-b", "HOSTED_ON"),
            _api_edge("rt1", "lb", "b1", "ROUTES_TO", {"requests_per_second": 250}),
            _api_edge("rt2", "lb", "b2", "ROUTES_TO", {"requests_per_second": 250}),
        ],
    }
    r_lb_ok = client.post(
        P + "/simulations/failure",
        json={"model": lb_ok_model, "failed_component_ids": ["b1"], "failure_mode": "crash_outage"},
    )
    assert r_lb_ok.status_code == 200, r_lb_ok.text
    assert "lb" in r_lb_ok.json()["graph_overlay"]["protected_ids"]

    # Overloaded surviving backend (300 < 500 req/s) -> LB degraded
    lb_over_model = {
        **lb_ok_model,
        "components": [
            *[c for c in lb_ok_model["components"] if c["id"] != "b2"],
            _api_node("b2", "fastapi", {"version": "0.115", "requests_per_second": 300}),
        ],
    }
    r_lb_over = client.post(
        P + "/simulations/failure",
        json={"model": lb_over_model, "failed_component_ids": ["b1"], "failure_mode": "crash_outage"},
    )
    assert r_lb_over.status_code == 200, r_lb_over.text
    assert "lb" in r_lb_over.json()["graph_overlay"]["degraded_ids"]

    # Common-cause: both backends on host-a -> failing host-a kills both -> LB fails!
    lb_cc_model = {
        **lb_ok_model,
        "relationships": [
            _api_edge("h1", "b1", "host-a", "HOSTED_ON"),
            _api_edge("h2", "b2", "host-a", "HOSTED_ON"),
            _api_edge("rt1", "lb", "b1", "ROUTES_TO"),
            _api_edge("rt2", "lb", "b2", "ROUTES_TO"),
        ],
    }
    r_lb_cc = client.post(
        P + "/simulations/failure",
        json={"model": lb_cc_model, "failed_component_ids": ["host-a"], "failure_mode": "crash_outage"},
    )
    assert r_lb_cc.status_code == 200, r_lb_cc.text
    assert "lb" in r_lb_cc.json()["graph_overlay"]["failed_cascade_ids"]

    # 4. INFRA-105: Directed FAILOVER_TO + failover_mode="manual" + AUTHENTICATES_VIA.fail_closed
    auth_fo_model = {
        "schema_version": "0.1",
        "components": [
            _api_node("idp", "keycloak", {}),
            _api_node("app-closed", "fastapi", {"version": "0.115"}),
            _api_node("app-open", "fastapi", {"version": "0.115"}),
            _api_node("db-pri", "postgresql", {"version": "17.2"}),
            _api_node("db-stby", "postgresql", {"version": "17.2"}),
            _api_node("app-db", "fastapi", {"version": "0.115"}),
        ],
        "relationships": [
            _api_edge("a1", "app-closed", "idp", "AUTHENTICATES_VIA", {"fail_closed": True}),
            _api_edge("a2", "app-open", "idp", "AUTHENTICATES_VIA", {"fail_closed": False}),
            _api_edge("d1", "app-db", "db-pri", "REQUIRES"),
            _api_edge("fo1", "db-pri", "db-stby", "FAILOVER_TO", {"failover_mode": "manual"}),
        ],
    }
    r_iam = client.post(
        P + "/simulations/failure",
        json={"model": auth_fo_model, "failed_component_ids": ["idp", "db-pri"], "failure_mode": "iam_outage"},
    )
    assert r_iam.status_code == 200, r_iam.text
    iam_ov = r_iam.json()["graph_overlay"]
    assert "app-closed" in iam_ov["failed_cascade_ids"]
    assert "app-open" in iam_ov["degraded_ids"]
    # Manual failover does NOT auto-absorb db-pri outage!
    assert "app-db" in iam_ov["failed_cascade_ids"]

    # 5. INFRA-105: Analysis SPOF detects 1-to-1 critical chain AND common-cause same-host failover!
    spof_model = {
        "schema_version": "0.1",
        "components": [
            _api_node("host-shared", "physical_server", {"cpu_cores": 16, "memory_gb": 64}),
            _api_node("app-1", "fastapi", {"version": "0.115"}),
            _api_node("solo-db", "postgresql", {"version": "17.2"}),
            _api_node("app-2", "fastapi", {"version": "0.115"}),
            _api_node("ha-pri", "postgresql", {"version": "17.2"}),
            _api_node("ha-stby", "postgresql", {"version": "17.2"}),
        ],
        "relationships": [
            _api_edge("c1", "app-1", "solo-db", "REQUIRES"),
            _api_edge("c2", "app-2", "ha-pri", "REQUIRES"),
            _api_edge("fo", "ha-pri", "ha-stby", "FAILOVER_TO"),
            _api_edge("h_pri", "ha-pri", "host-shared", "HOSTED_ON"),
            _api_edge("h_stby", "ha-stby", "host-shared", "HOSTED_ON"),
        ],
    }
    r_an = client.post(P + "/analysis", json=spof_model)
    assert r_an.status_code == 200, r_an.text
    spofs = {s["id"]: s for s in r_an.json()["spof_candidates"]}
    # 1-to-1 chain solo-db detected!
    assert "solo-db" in spofs
    assert spofs["solo-db"]["spof_kind"] == "single_dependency"
    # Common-cause same-host ha-pri detected despite FAILOVER_TO!
    assert "ha-pri" in spofs
    assert spofs["ha-pri"]["spof_kind"] == "common_cause_domain"
    assert spofs["ha-pri"]["shared_failure_domain"] == "fd.host.host-shared"
