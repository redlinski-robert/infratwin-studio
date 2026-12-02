"""Independent first-principles reference oracles for Decision B compute optimization (INFRA-380).

Strict independence rules:
- NEVER imports internal optimization modules (`world_index`, `rule_ir`, `effects` internals) to
  compute expected values.
- Every expected result is derived independently from first-principles graph theory, textbook
  Kleene 3-valued logic truth tables, exact `Decimal` arithmetic, SI/IEC conversion factors,
  and Boolean failover algebra, then compared against the public simulation engine / runtime APIs.
- Runs standalone in-process (no external HTTP server required) via:
      python -m pytest -q tests_reference/test_optimization_oracles.py
"""
from __future__ import annotations

from collections import defaultdict, deque
from decimal import Decimal, ROUND_HALF_EVEN
import itertools
import pytest

from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    DataState,
    ExecutionState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.units import UnitConvention
from app.domain.semantics.unknown_logic import TriState, UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import (
    AllCondition,
    AnyCondition,
    ArithBinaryExpr,
    CompareCondition,
    ConvertUnitExpr,
    FieldRefExpr,
    LiteralQuantityExpr,
    LiteralScalarExpr,
    NotCondition,
)
from app.domain.sim_engine.compute_contracts import (
    ComputeExecutionRequest,
    DataPresenceState,
    ResourceLimits,
    TypedMetricEnvelope,
)
from app.domain.sim_engine.effects import (
    ComponentSnapshot,
    RelationshipSnapshot,
    SetCapabilityEffect,
    SetDimensionEffect,
    SetQuantityEffect,
    SimulationWorldState,
)
from app.domain.sim_engine.events import SimulationEvent, SimulationMode
from app.domain.sim_engine.propagation import TerminationStatus
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    DependencyOperator,
    FailoverContract,
    FailoverOutcome,
    FailureDomainKind,
    FailureDomainSpec,
    evaluate_failover,
)
from app.domain.sim_engine.rules import RuleApplicability, TransitionRule
from app.domain.sim_engine.runtime import SimulationRuntime


# ---------------------------------------------------------------------------
# First-principles helper oracles (zero imports from optimization internals)
# ---------------------------------------------------------------------------

_ORACLE_AVAIL_EDGES = frozenset(
    {"HOSTED_ON", "REQUIRES", "WRITES_TO", "READS_FROM", "READS_WRITES", "ROUTES_TO", "CALLS_API"}
)


def _oracle_reverse_bfs_availability(
    nodes: list[str],
    edges: list[tuple[str, str, str]],
    initial_failed: list[str],
) -> set[str]:
    """First-principles reverse BFS over availability-propagating edges only."""
    dependents: dict[str, set[str]] = defaultdict(set)
    for src, tgt, kind in edges:
        if kind in _ORACLE_AVAIL_EDGES:
            dependents[tgt].add(src)
    failed: set[str] = set(initial_failed)
    q = deque(initial_failed)
    while q:
        cur = q.popleft()
        for dep in dependents.get(cur, ()):
            if dep in nodes and dep not in failed:
                failed.add(dep)
                q.append(dep)
    return failed


def _oracle_kleene_not(v: str) -> str:
    return {"true": "false", "false": "true", "unknown": "unknown"}[v]


def _oracle_kleene_and(a: str, b: str) -> str:
    if a == "false" or b == "false":
        return "false"
    if a == "true" and b == "true":
        return "true"
    return "unknown"


def _oracle_kleene_or(a: str, b: str) -> str:
    if a == "true" or b == "true":
        return "true"
    if a == "false" and b == "false":
        return "false"
    return "unknown"


def _oracle_failover_available(p: bool, r: bool, f: bool, e: bool) -> bool:
    """First-principles reliability equation: A = P OR (R AND F AND E)."""
    return p or (r and f and e)


def _snapshot(
    uid: str,
    type_key: str = "service",
    *,
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    props: dict | None = None,
    quantities: dict[str, QuantityValue] | None = None,
) -> ComponentSnapshot:
    state = ComponentState(
        component_uid=uid,
        type_key=type_key,
        availability=availability,
        execution=(
            ExecutionState.RUNNING
            if availability == AvailabilityState.OPERATIONAL
            else ExecutionState.CRASHED
        ),
        security=SecurityState.TRUSTED,
        data=DataState.CONSISTENT,
        capabilities=CapabilitySet(statuses={"read": CapabilityStatus.AVAILABLE}),
    )
    return ComponentSnapshot(
        state=state,
        category="Application",
        properties=dict(props or {}),
        quantities=dict(quantities or {}),
    )


# ---------------------------------------------------------------------------
# Oracle 1: Availability Blast Radius, Non-Propagating Edges & Functional Cycle
# ---------------------------------------------------------------------------


def test_oracle_availability_propagation_and_cycle_fixed_point():
    """Verify optimized propagation matches independent reverse-BFS oracle on cycles and metadata edges."""
    nodes = ["host1", "db1", "api1", "svc_a", "svc_b", "monitor", "dc_eu"]
    edges = [
        ("db1", "host1", "HOSTED_ON"),
        ("api1", "db1", "REQUIRES"),
        ("svc_a", "api1", "REQUIRES"),
        ("svc_b", "svc_a", "REQUIRES"),
        ("svc_a", "svc_b", "REQUIRES"),  # functional dependency cycle
        ("db1", "monitor", "MONITORED_BY"),  # must NOT propagate outage
        ("host1", "dc_eu", "LOCATED_IN"),  # must NOT propagate outage
    ]
    expected_failed = _oracle_reverse_bfs_availability(nodes, edges, ["host1"])
    assert expected_failed == {"host1", "db1", "api1", "svc_a", "svc_b"}

    # host1 starts in UNAVAILABLE trigger state; dependents start OPERATIONAL
    world = SimulationWorldState.from_components(
        [
            _snapshot(
                uid,
                availability=(
                    AvailabilityState.UNAVAILABLE if uid == "host1" else AvailabilityState.OPERATIONAL
                ),
            )
            for uid in nodes
        ],
        relationships=[
            RelationshipSnapshot(
                relationship_id=f"e{i}",
                source_uid=src,
                target_uid=tgt,
                type_key=kind,
            )
            for i, (src, tgt, kind) in enumerate(edges)
        ],
    )
    res = SimulationRuntime().execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            event_class=EventClass.AVAILABILITY_LOSS,
            initial_trigger_uids=("host1",),
        )
    )

    assert res.status == "COMPLETED"
    assert res.completeness_status == "COMPLETE"
    assert res.termination_status == TerminationStatus.FIXED_POINT
    actual_failed = {
        uid
        for uid, st in res.final_component_states.items()
        if st.availability == AvailabilityState.UNAVAILABLE
    }
    assert actual_failed == expected_failed
    assert res.final_component_states["monitor"].availability == AvailabilityState.OPERATIONAL
    assert res.final_component_states["dc_eu"].availability == AvailabilityState.OPERATIONAL

    # 4 downstream components transitioned state (db1, api1, svc_a, svc_b) out of 7 total
    expected_pct = (Decimal("4") * Decimal("100") / Decimal(len(nodes))).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_EVEN
    )
    assert set(res.affected_component_uids) == {"db1", "api1", "svc_a", "svc_b"}
    assert res.metrics["affected_ratio_pct"].value == expected_pct


# ---------------------------------------------------------------------------
# Oracle 2: Resilience Algebra (K_OF_N, Common-Cause & Failover A=P|(R&F&E))
# ---------------------------------------------------------------------------


def test_oracle_resilience_k_of_n_quorum_and_common_cause():
    """Verify K_OF_N and common-cause failure domain expansion against pure combinatorial oracles."""
    dep_group = DependencyGroupSpec(
        group_id="k2of3",
        consumer_uid="app",
        operator=DependencyOperator.K_OF_N,
        member_uids=("n1", "n2", "n3"),
        k=2,
    )
    rels = [
        RelationshipSnapshot(relationship_id="r1", source_uid="app", target_uid="n1", type_key="REQUIRES"),
        RelationshipSnapshot(relationship_id="r2", source_uid="app", target_uid="n2", type_key="REQUIRES"),
        RelationshipSnapshot(relationship_id="r3", source_uid="app", target_uid="n3", type_key="REQUIRES"),
    ]
    rt = SimulationRuntime()

    # Case A: 1 node (n3) fails -> healthy count = 2 >= k=2 -> app MUST survive!
    world_one_down = SimulationWorldState.from_components(
        [
            _snapshot("app"),
            _snapshot("n1"),
            _snapshot("n2"),
            _snapshot("n3", availability=AvailabilityState.UNAVAILABLE),
        ],
        relationships=rels,
    )
    res_survives = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world_one_down,
            event_class=EventClass.AVAILABILITY_LOSS,
            initial_trigger_uids=("n3",),
            dependency_groups=(dep_group,),
        )
    )
    assert res_survives.final_component_states["app"].availability == AvailabilityState.OPERATIONAL

    # Case B: Common-cause rack-1 fails -> n1 and n2 BOTH fail -> healthy count = 1 < k=2 -> app MUST fail!
    world_all_up = SimulationWorldState.from_components(
        [_snapshot("app"), _snapshot("n1"), _snapshot("n2"), _snapshot("n3")],
        relationships=rels,
    )
    rack_domain = FailureDomainSpec(
        domain_id="rack-1",
        kind=FailureDomainKind.RACK,
        name="Rack 1 Power",
        member_component_uids=("n1", "n2"),
    )
    res_cc_fails = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world_all_up,
            event_class=EventClass.AVAILABILITY_LOSS,
            failed_domain_ids=("rack-1",),
            explicit_domains=(rack_domain,),
            dependency_groups=(dep_group,),
        )
    )
    assert res_cc_fails.final_component_states["n1"].availability == AvailabilityState.UNAVAILABLE
    assert res_cc_fails.final_component_states["n2"].availability == AvailabilityState.UNAVAILABLE
    assert res_cc_fails.final_component_states["app"].availability == AvailabilityState.UNAVAILABLE


def test_oracle_failover_boolean_truth_table_all_16_combinations():
    """Exhaustively compare evaluate_failover against first-principles equation A = P OR (R AND F AND E)."""
    for p, r, f, e in itertools.product((False, True), repeat=4):
        world = SimulationWorldState.from_components(
            [
                ComponentSnapshot(
                    state=ComponentState(
                        component_uid="primary",
                        type_key="postgresql",
                        availability=(
                            AvailabilityState.OPERATIONAL if p else AvailabilityState.UNAVAILABLE
                        ),
                    )
                ),
                ComponentSnapshot(
                    state=ComponentState(
                        component_uid="secondary",
                        type_key="postgresql",
                        availability=(
                            AvailabilityState.OPERATIONAL if r else AvailabilityState.UNAVAILABLE
                        ),
                    )
                ),
            ]
        )
        contract = FailoverContract(
            primary_uid="primary",
            standby_uid="secondary",
            failover_mode="automatic",
            failover_mechanism_works=f,
            quorum_required=True,
            quorum_satisfied=TriState.TRUE if e else TriState.FALSE,
            switchover_time=QuantityValue.known(Decimal("10"), "s"),
            max_rto=QuantityValue.known(Decimal("30"), "s"),
        )
        out = evaluate_failover(contract, world)
        expected_available = _oracle_failover_available(p, r, f, e)
        actual_available = out.outcome in (
            FailoverOutcome.PRIMARY_HEALTHY,
            FailoverOutcome.FAILOVER_ABSORBED,
            FailoverOutcome.FAILOVER_DEGRADED,
        )
        assert actual_available == expected_available, f"Mismatch for (P={p}, R={r}, F={f}, E={e}): {out}"


def test_oracle_failover_3vl_unknown_and_policies():
    """Verify evaluate_failover handles 3VL UNKNOWN inputs across all UnknownDataPolicy modes (REV-16)."""
    world_unknown_quorum = SimulationWorldState.from_components(
        [
            ComponentSnapshot(
                state=ComponentState(
                    component_uid="primary",
                    type_key="postgresql",
                    availability=AvailabilityState.UNAVAILABLE,
                )
            ),
            ComponentSnapshot(
                state=ComponentState(
                    component_uid="secondary",
                    type_key="postgresql",
                    availability=AvailabilityState.OPERATIONAL,
                )
            ),
        ]
    )
    contract_unknown_q = FailoverContract(
        primary_uid="primary",
        standby_uid="secondary",
        failover_mode="automatic",
        failover_mechanism_works=True,
        quorum_required=True,
        quorum_satisfied=TriState.UNKNOWN,
        switchover_time=QuantityValue.known(Decimal("10"), "s"),
        max_rto=QuantityValue.known(Decimal("30"), "s"),
    )
    out_cons = evaluate_failover(
        contract_unknown_q, world_unknown_quorum, policy=UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    )
    assert out_cons.outcome == FailoverOutcome.INDETERMINATE
    assert out_cons.missing_inputs

    out_pess = evaluate_failover(
        contract_unknown_q, world_unknown_quorum, policy=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
    )
    assert out_pess.outcome == FailoverOutcome.FAILOVER_FAILED

    out_opt = evaluate_failover(
        contract_unknown_q, world_unknown_quorum, policy=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE
    )
    assert out_opt.outcome == FailoverOutcome.FAILOVER_ABSORBED

    # Unknown standby availability must NOT claim failover absorbed under conservative policy
    world_unknown_standby = SimulationWorldState.from_components(
        [
            ComponentSnapshot(
                state=ComponentState(
                    component_uid="primary",
                    type_key="postgresql",
                    availability=AvailabilityState.UNAVAILABLE,
                )
            ),
            ComponentSnapshot(
                state=ComponentState(
                    component_uid="secondary",
                    type_key="postgresql",
                    availability=AvailabilityState.UNKNOWN,
                )
            ),
        ]
    )
    contract_known_q = FailoverContract(
        primary_uid="primary",
        standby_uid="secondary",
        failover_mode="automatic",
        failover_mechanism_works=True,
        quorum_required=False,
    )
    out_unk_standby = evaluate_failover(
        contract_known_q, world_unknown_standby, policy=UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    )
    assert out_unk_standby.outcome == FailoverOutcome.INDETERMINATE


# ---------------------------------------------------------------------------
# Oracle 3: Kleene 3VL Truth Tables + Exact Decimal & SI/IEC Unit Arithmetic
# ---------------------------------------------------------------------------


def test_oracle_kleene_3vl_truth_tables_via_runtime():
    """Verify full dynamic Kleene 3VL truth tables (AND, OR, NOT) at runtime via FieldRefExpr (REV-16).

    Uses runtime FieldRefExpr comparisons (NOT foldable ConstCondition) and verifies WHICH exact
    rules fired via per-rule capabilities on final_component_states.
    """
    rt = SimulationRuntime()
    vals = ("true", "false", "unknown")

    for a, b in itertools.product(vals, vals):
        props: dict[str, int] = {}
        if a == "true":
            props["a"] = 1
        elif a == "false":
            props["a"] = 0
        if b == "true":
            props["b"] = 1
        elif b == "false":
            props["b"] = 0

        world = SimulationWorldState.from_components([_snapshot("c1", props=props)])

        def _make_rule(rid: str, cond) -> TransitionRule:
            return TransitionRule(
                rule_id=rid,
                version="1.0.0",
                name=rid,
                trigger_event_types=("check",),
                applicability=RuleApplicability(component_uids=("c1",)),
                preconditions=cond,
                direct_effects=(
                    SetCapabilityEffect(capability=rid, status=CapabilityStatus.AVAILABLE),
                ),
                unknown_data_policy=UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
            )

        ca = CompareCondition(
            left=FieldRefExpr(path="component.properties.a"),
            op="eq",
            right=LiteralScalarExpr(value=1),
        )
        cb = CompareCondition(
            left=FieldRefExpr(path="component.properties.b"),
            op="eq",
            right=LiteralScalarExpr(value=1),
        )
        rules = (
            _make_rule("and_fired", AllCondition(children=(ca, cb))),
            _make_rule("or_fired", AnyCondition(children=(ca, cb))),
            _make_rule("not_a_fired", NotCondition(child=ca)),
            _make_rule("and_is_false", NotCondition(child=AllCondition(children=(ca, cb)))),
            _make_rule("or_is_false", NotCondition(child=AnyCondition(children=(ca, cb)))),
        )
        evt = SimulationEvent(event_type="check", target_component_uid="c1", occurred_at_ms=Decimal("0"))
        req = ComputeExecutionRequest(
            mode="discrete_events",
            world=world,
            simulation_mode=SimulationMode.DISCRETE_TIME,
            transition_rules=rules,
            initial_events=(evt,),
        )
        res = rt.execute(req)
        assert res.status == "COMPLETED"
        expected_and = _oracle_kleene_and(a, b)
        expected_or = _oracle_kleene_or(a, b)
        expected_not_a = _oracle_kleene_not(a)
        expected_caps = {
            "and_fired": expected_and == "true",
            "or_fired": expected_or == "true",
            "not_a_fired": expected_not_a == "true",
            "and_is_false": expected_and == "false",
            "or_is_false": expected_or == "false",
        }
        final_caps = res.final_component_states["c1"].capabilities
        for cap_name, should_fire in expected_caps.items():
            actually_fired = final_caps.is_available(cap_name)
            assert actually_fired == should_fire, (
                f"Dynamic Kleene 3VL mismatch for ({a}, {b}) on {cap_name}: "
                f"expected={should_fire}, actual={actually_fired}"
            )
        assert res.deltas_count == sum(expected_caps.values())


def test_oracle_exact_decimal_and_unit_conversion():
    """Verify exact Decimal arithmetic (0.1 + 0.2 == 0.3) and IEC conversion (2048 MiB == 2 GiB)."""
    world = SimulationWorldState.from_components(
        [
            _snapshot(
                "node1",
                props={"price_a": Decimal("0.1"), "price_b": Decimal("0.2")},
                quantities={
                    "mem": QuantityValue.known(
                        Decimal("2048"), "MiB", convention=UnitConvention.STRICT_SI_IEC
                    )
                },
            )
        ]
    )
    rule = TransitionRule(
        rule_id="exact-math",
        version="1.0.0",
        name="Exact decimal + IEC unit check",
        trigger_event_types=("calc",),
        applicability=RuleApplicability(component_uids=("node1",)),
        preconditions=AllCondition(
            children=(
                CompareCondition(
                    left=ArithBinaryExpr(
                        op="add",
                        left=FieldRefExpr(path="component.properties.price_a"),
                        right=FieldRefExpr(path="component.properties.price_b"),
                    ),
                    op="eq",
                    right=LiteralScalarExpr(value=Decimal("0.3")),
                ),
                CompareCondition(
                    left=ConvertUnitExpr(
                        value=FieldRefExpr(path="component.quantities.mem"),
                        target_unit="GiB",
                        convention=UnitConvention.STRICT_SI_IEC,
                    ),
                    op="eq",
                    right=LiteralQuantityExpr(
                        value=Decimal("2"), unit="GiB", convention=UnitConvention.STRICT_SI_IEC
                    ),
                ),
            )
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
            SetQuantityEffect(
                quantity_key="mem_gib",
                expression=ConvertUnitExpr(
                    value=FieldRefExpr(path="component.quantities.mem"),
                    target_unit="GiB",
                    convention=UnitConvention.STRICT_SI_IEC,
                ),
            ),
        ),
    )
    res = SimulationRuntime().execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=world,
            transition_rules=(rule,),
            initial_events=(
                SimulationEvent(event_type="calc", target_component_uid="node1", occurred_at_ms=Decimal("0")),
            ),
        )
    )
    assert res.status == "COMPLETED"
    assert res.final_component_states["node1"].availability == AvailabilityState.DEGRADED
    assert res.deltas_count == 2


# ---------------------------------------------------------------------------
# Oracle 4: Temporal Ordering, Delay & Finite-Duration Reversible Undo
# ---------------------------------------------------------------------------


def test_oracle_temporal_delay_and_atomic_revert():
    """Verify delayed reversible outage reverts cleanly back to OPERATIONAL at t_apply + duration."""
    world = SimulationWorldState.from_components([_snapshot("web")])
    rule = TransitionRule(
        rule_id="transient-glitch",
        version="1.0.0",
        name="Transient 100ms glitch delayed by 50ms",
        trigger_event_types=("glitch",),
        applicability=RuleApplicability(component_uids=("web",)),
        effect_delay=QuantityValue.known(Decimal("50"), "ms"),
        effect_duration=QuantityValue.known(Decimal("100"), "ms"),
        reversible=True,
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
        ),
    )
    res = SimulationRuntime().execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=world,
            transition_rules=(rule,),
            initial_events=(
                SimulationEvent(event_type="glitch", target_component_uid="web", occurred_at_ms=Decimal("0")),
            ),
        )
    )
    assert res.status == "COMPLETED"
    assert res.termination_status == TerminationStatus.QUEUE_EMPTY
    # Oracle timeline: t=0 trigger -> t=50 apply degraded -> t=150 revert to operational (3 events processed!)
    assert res.events_processed == 3
    assert res.final_component_states["web"].availability == AvailabilityState.OPERATIONAL
    assert res.affected_component_uids == ()


# ---------------------------------------------------------------------------
# Oracle 5: Oscillation Detection (A -> B -> A)
# ---------------------------------------------------------------------------


def test_oracle_oscillation_detection_a_b_a():
    """Verify alternating toggle rules terminate deterministically with OSCILLATION_DETECTED."""
    world = SimulationWorldState.from_components([_snapshot("osc")])
    r_degrade = TransitionRule(
        rule_id="osc-degrade",
        version="1.0.0",
        name="Operational -> Degraded",
        trigger_event_types=("tick",),
        applicability=RuleApplicability(component_uids=("osc",)),
        preconditions=CompareCondition(
            left=FieldRefExpr(path="component.state.availability"),
            op="eq",
            right=LiteralScalarExpr(value="operational"),
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
        ),
    )
    r_recover = TransitionRule(
        rule_id="osc-recover",
        version="1.0.0",
        name="Degraded -> Operational",
        trigger_event_types=("tick",),
        applicability=RuleApplicability(component_uids=("osc",)),
        preconditions=CompareCondition(
            left=FieldRefExpr(path="component.state.availability"),
            op="eq",
            right=LiteralScalarExpr(value="degraded"),
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="operational"),
        ),
    )
    res = SimulationRuntime().execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            event_class=EventClass.DEGRADATION,
            initial_trigger_uids=("osc",),
            transition_rules=(r_degrade, r_recover),
            rule_trigger_event_type="tick",
            limits=ResourceLimits(max_steps=50),
        )
    )
    assert res.termination_status == TerminationStatus.OSCILLATION_DETECTED
    assert res.steps_executed <= 4


# ---------------------------------------------------------------------------
# Oracle 6: ADR-006 9-Dim Decoupling & All Disjoint Data-Presence States
# ---------------------------------------------------------------------------


def test_oracle_nine_dim_decoupling_and_all_data_presence_states():
    """Verify ADR-006 orthogonal dimensions and lossless round-trip of all 9 DataPresenceState values."""
    stealth = ComponentState(
        component_uid="s1",
        type_key="nginx",
        availability=AvailabilityState.OPERATIONAL,
        security=SecurityState.COMPROMISED,
    )
    assert stealth.availability == AvailabilityState.OPERATIONAL
    assert stealth.security == SecurityState.COMPROMISED

    with pytest.raises(ValueError, match="Inconsistent state"):
        stealth.with_updates(dimensions={StateDimension.EXECUTION: ExecutionState.CRASHED})

    envelopes = [
        TypedMetricEnvelope.from_decimal(Decimal("12345678901234567890.987654321"), unit="PLN"),
        TypedMetricEnvelope.from_decimal(Decimal("0"), unit="PLN"),
        TypedMetricEnvelope.absent(DataPresenceState.NULL),
        TypedMetricEnvelope.absent(DataPresenceState.UNKNOWN, reason="missing_input"),
        TypedMetricEnvelope.absent(DataPresenceState.NOT_APPLICABLE),
        TypedMetricEnvelope.absent(DataPresenceState.NOT_CALCULATED),
        TypedMetricEnvelope.absent(DataPresenceState.DISABLED),
        TypedMetricEnvelope.absent(DataPresenceState.INCOMPLETE, reason="cancelled"),
        TypedMetricEnvelope.absent(DataPresenceState.LIMIT_REACHED, reason="max_steps"),
    ]
    assert {e.presence for e in envelopes} == set(DataPresenceState)
    for env in envelopes:
        roundtripped = TypedMetricEnvelope.model_validate_json(env.model_dump_json())
        assert roundtripped == env
        assert roundtripped.presence == env.presence
        assert roundtripped.value == env.value
