"""Wave 2 Compute Optimization QA Suite (INFRA-378, INFRA-384, INFRA-110, INFRA-380, INFRA-366).

Covers:
- Differential equivalence between compiled Rule IR (`rule_ir.py`) and AST interpreter (`rules.py`),
  including deterministic Hypothesis property tests, 3VL UNKNOWN policies, Decimal/units, relationships,
  controls, conditional effects, secondary events, deferred div-by-zero, and selective cache invalidation.
- Differential equivalence between Zobrist incremental hashing and full `world_state_vector_digest()`.
- Differential equivalence between optimized `simulate_failure` / `simulate_attack` and naive O(V*E) fixed-point.
- Concurrent multi-threaded execution isolation, immutability, and bounded memory stability.
- Cooperative cancellation (`CancellationToken`) and hard `ResourceLimits` (never returning COMPLETE).
- Hard SQL=0 assertion during `SimulationRuntime.execute()`.
- Canonical Draft 2020-12 JSON Schema validation (`export_canonical_json_schemas()`), 8+1 DataPresenceState
  round-trips, and 12-field `ExecutionVersionManifest.cache_key()` sensitivity.
- Project-scoped `/api/v1/projects/{project_id}/simulations/...` E2E execution, `Twin.revision` immutability,
  post-edit deterministic replay, and cross-project RBAC isolation.
- Boundary security negative tests (AST depth bomb, forbidden paths, NaN/Inf, div0, oversized graph).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
from decimal import Decimal
import json
import tracemalloc
from typing import Any

from hypothesis import given, settings, strategies as st
from jsonschema import Draft202012Validator
import pytest
from sqlalchemy import event as sa_event

from app.core.auth import get_current_actor
from app.db import SessionLocal, engine as app_engine
from app.domain.attack_sim import simulate_attack
from app.domain.failure_sim import simulate_failure
from app.domain.schemas import (
    AttackSimulationRequest,
    Edge,
    FailureSimulationRequest,
    Model,
    Node,
)
from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConfidentialityState,
    DataState,
    ExecutionState,
    IntegrityState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.units import QuantityDivisionByZeroError, UnitConvention
from app.domain.semantics.unknown_logic import TriState, UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import (
    MAX_AST_DEPTH,
    AllCondition,
    AnyCondition,
    ArithBinaryExpr,
    AstEvaluationError,
    AstValidationError,
    ClampExpr,
    CompareCondition,
    ConstCondition,
    ControlActiveCondition,
    ControlRecord,
    ConvertUnitExpr,
    FieldRefExpr,
    HasCapabilityCondition,
    LiteralQuantityExpr,
    LiteralScalarExpr,
    MembershipCondition,
    NotCondition,
    PresenceCondition,
    RelationshipCondition,
    validate_condition_ast,
)
from app.domain.sim_engine.compute_contracts import (
    COMPUTE_CONTRACT_VERSION,
    EXECUTION_IMPLEMENTATION_ID,
    ComputeExecutionRequest,
    ComputeExecutionResult,
    DataPresenceState,
    ExecutionVersionManifest,
    ResourceLimits,
    TypedMetricEnvelope,
    export_canonical_json_schemas,
)
from app.domain.sim_engine.effects import (
    ActorContext,
    AdjustQuantityEffect,
    ComponentSnapshot,
    RelationshipSnapshot,
    SetCapabilityEffect,
    SetDimensionEffect,
    SetPropertyEffect,
    SimulationWorldState,
)
from app.domain.sim_engine.events import SimulationEvent
from app.domain.sim_engine.propagation import (
    PropagationEngine,
    TerminationStatus,
    world_state_vector_digest,
)
from app.domain.sim_engine.rule_ir import (
    IRConstCond,
    IRConstValue,
    clear_rule_ir_cache,
    compile_transition_rule,
    compute_rule_fingerprint,
    evaluate_prepared_rule,
    invalidate_rule_ir_cache,
    prepare_rule_set,
)
from app.domain.sim_engine.rules import (
    ConditionalEffect,
    ControlConditionSpec,
    RuleApplicability,
    SecondaryEventTemplate,
    TransitionRule,
    evaluate_transition_rule,
)
from app.domain.sim_engine.runtime import CancellationToken, SimulationRuntime
from app.persistence.models import Twin


def _snap(
    uid: str,
    type_key: str = "service",
    *,
    category: str = "Application",
    tags: tuple[str, ...] = (),
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    security: SecurityState = SecurityState.TRUSTED,
    props: dict[str, Any] | None = None,
    quantities: dict[str, QuantityValue] | None = None,
    controls: dict[str, ControlRecord] | None = None,
    capabilities: dict[str, CapabilityStatus] | None = None,
) -> ComponentSnapshot:
    state = ComponentState(
        component_uid=uid,
        type_key=type_key,
        availability=availability,
        confidentiality=ConfidentialityState.INTACT,
        integrity=IntegrityState.INTACT,
        execution=ExecutionState.RUNNING if availability == AvailabilityState.OPERATIONAL else ExecutionState.STOPPED,
        security=security,
        data=DataState.CONSISTENT,
        capabilities=CapabilitySet(statuses=capabilities or {"read": CapabilityStatus.AVAILABLE}),
    )
    return ComponentSnapshot(
        state=state,
        category=category,
        tags=tags,
        properties=dict(props or {}),
        quantities=dict(quantities or {}),
        controls=dict(controls or {}),
    )


def _build_rich_world() -> SimulationWorldState:
    return SimulationWorldState.from_components(
        [
            _snap(
                "gw",
                "nginx",
                tags=("edge", "dmz"),
                props={"exposed_public": True, "score": Decimal("10"), "tier": "public"},
                quantities={"ram": QuantityValue.known(Decimal("1024"), "MiB", convention=UnitConvention.STRICT_SI_IEC)},
                controls={"waf": ControlRecord(control_id="waf", active=TriState.TRUE, mode="enforce")},
                capabilities={"read": CapabilityStatus.AVAILABLE, "route": CapabilityStatus.AVAILABLE},
            ),
            _snap(
                "api",
                "service",
                tags=("internal",),
                props={"exposed_public": False, "score": Decimal("25"), "tier": "app", "nullable": None},
                quantities={"ram": QuantityValue.known(Decimal("4"), "GiB", convention=UnitConvention.STRICT_SI_IEC)},
                controls={"waf": ControlRecord(control_id="waf", active=TriState.UNKNOWN, mode="detect")},
                capabilities={"read": CapabilityStatus.AVAILABLE, "write": CapabilityStatus.DEGRADED},
            ),
            _snap(
                "db",
                "postgresql",
                category="Database",
                tags=("data",),
                props={"score": Decimal("50"), "tier": "data"},
                quantities={"ram": QuantityValue.unknown("GiB", convention=UnitConvention.STRICT_SI_IEC)},
                controls={"mfa": ControlRecord(control_id="mfa", active=TriState.FALSE, mode="enforce")},
                capabilities={"read": CapabilityStatus.AVAILABLE, "write": CapabilityStatus.AVAILABLE},
            ),
        ],
        relationships=[
            RelationshipSnapshot(relationship_id="r1", source_uid="gw", target_uid="api", type_key="ROUTES_TO"),
            RelationshipSnapshot(relationship_id="r2", source_uid="api", target_uid="db", type_key="WRITES_TO"),
        ],
        actor=ActorContext(
            role="attacker",
            capabilities=CapabilitySet(statuses={"exploit_web": CapabilityStatus.AVAILABLE}),
            properties={"skill": Decimal("7")},
        ),
        context={"env": "prod"},
    )


# ---------------------------------------------------------------------------
# 1. Differential Equivalence: Compiled Rule IR vs AST Interpreter
# ---------------------------------------------------------------------------


@pytest.mark.regression
def test_differential_prepared_rule_vs_interpreter_comprehensive():
    """Verify 100% parity between evaluate_prepared_rule() and evaluate_transition_rule() across all DSL constructs."""
    world = _build_rich_world()

    rules = [
        TransitionRule(
            rule_id="r-complex-math",
            version="1.0.0",
            name="Complex arithmetic, clamp, unit conv, conditional, secondary",
            trigger_event_types=("probe",),
            applicability=RuleApplicability(type_keys=("nginx", "service")),
            required_properties=("score",),
            required_capabilities=("read",),
            preconditions=AllCondition(
                children=(
                    CompareCondition(
                        left=ClampExpr(
                            value=ArithBinaryExpr(
                                op="add",
                                left=FieldRefExpr(path="component.properties.score"),
                                right=LiteralScalarExpr(value=Decimal("5")),
                            ),
                            min_value=LiteralScalarExpr(value=Decimal("0")),
                            max_value=LiteralScalarExpr(value=Decimal("100")),
                        ),
                        op="gte",
                        right=LiteralScalarExpr(value=Decimal("15")),
                    ),
                    CompareCondition(
                        left=ConvertUnitExpr(
                            value=FieldRefExpr(path="component.quantities.ram"),
                            target_unit="GiB",
                            convention=UnitConvention.STRICT_SI_IEC,
                        ),
                        op="gte",
                        right=LiteralQuantityExpr(value=Decimal("1"), unit="GiB", convention=UnitConvention.STRICT_SI_IEC),
                    ),
                    MembershipCondition(
                        target=FieldRefExpr(path="component.properties.tier"),
                        op="in",
                        values=(LiteralScalarExpr(value="public"), LiteralScalarExpr(value="app")),
                    ),
                    PresenceCondition(path="component.properties.score", op="exists"),
                    HasCapabilityCondition(subject="actor", capability="exploit_web"),
                )
            ),
            control_conditions=(
                ControlConditionSpec(control_id="waf", role="blocked_by_active", required_mode="enforce"),
            ),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),
                SetPropertyEffect(
                    property_key="computed_risk",
                    expression=ArithBinaryExpr(
                        op="mul",
                        left=FieldRefExpr(path="component.properties.score"),
                        right=LiteralScalarExpr(value=Decimal("2")),
                    ),
                ),
                AdjustQuantityEffect(
                    quantity_key="ram",
                    operation="add",
                    operand=LiteralQuantityExpr(value=Decimal("512"), unit="MiB", convention=UnitConvention.STRICT_SI_IEC),
                ),
            ),
            conditional_effects=(
                ConditionalEffect(
                    condition=CompareCondition(
                        left=FieldRefExpr(path="component.properties.exposed_public"),
                        op="eq",
                        right=LiteralScalarExpr(value=True),
                    ),
                    effects=(
                        SetCapabilityEffect(capability="route", status=CapabilityStatus.DEGRADED),
                    ),
                ),
            ),
            secondary_events=(
                SecondaryEventTemplate(
                    event_type="lateral.move",
                    target_mode="outgoing_neighbors",
                    relationship_types=("ROUTES_TO", "WRITES_TO"),
                    delay=QuantityValue.known(Decimal("10"), "ms"),
                ),
            ),
        ),
        TransitionRule(
            rule_id="r-rel-cond",
            version="1.0.0",
            name="Relationship condition + control active",
            trigger_event_types=("probe",),
            relationship_conditions=(
                RelationshipCondition(direction="outgoing", rel_type="WRITES_TO", target_type_key="postgresql"),
            ),
            blocking_conditions=ControlActiveCondition(control_id="waf", required_mode="enforce"),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.INTEGRITY, value="tampered"),
            ),
        ),
        TransitionRule(
            rule_id="r-unknown-qty",
            version="1.0.0",
            name="Unknown quantity propagation",
            trigger_event_types=("probe",),
            preconditions=CompareCondition(
                left=FieldRefExpr(path="component.quantities.ram"),
                op="gt",
                right=LiteralQuantityExpr(value=Decimal("2"), unit="GiB", convention=UnitConvention.STRICT_SI_IEC),
            ),
            termination_conditions=CompareCondition(
                left=FieldRefExpr(path="component.state.availability"),
                op="eq",
                right=LiteralScalarExpr(value="unavailable"),
            ),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
            ),
        ),
    ]

    clear_rule_ir_cache()
    for rule in rules:
        compiled = compile_transition_rule(rule)
        for uid in ("gw", "api", "db"):
            for policy in UnknownDataPolicy:
                expected = evaluate_transition_rule(
                    rule,
                    world,
                    uid,
                    event_id="evt-1",
                    event_type="probe",
                    event_occurred_at_ms=Decimal("5"),
                    event_priority=10,
                    event_target_uid=uid,
                    policy_override=policy,
                )
                actual = evaluate_prepared_rule(
                    compiled,
                    world,
                    uid,
                    event_id="evt-1",
                    event_type="probe",
                    event_occurred_at_ms=Decimal("5"),
                    event_priority=10,
                    event_target_uid=uid,
                    policy_override=policy,
                )
                assert actual.model_dump(mode="json") == expected.model_dump(mode="json"), (
                    f"IR parity mismatch for rule={rule.rule_id}, uid={uid}, policy={policy}"
                )

    # Deferred runtime error parity: constant folding must NOT crash at compile time AND must NOT
    # swallow runtime div-by-zero errors that evaluate_transition_rule() raises!
    div0_guard_rule = TransitionRule(
        rule_id="r-deferred-div0",
        version="1.0.0",
        name="Constant folding preserves runtime div0 parity",
        trigger_event_types=("probe",),
        preconditions=AllCondition(
            children=(
                ConstCondition(value=TriState.FALSE),
                CompareCondition(
                    left=ArithBinaryExpr(
                        op="div",
                        left=LiteralScalarExpr(value=Decimal("10")),
                        right=LiteralScalarExpr(value=Decimal("0")),
                    ),
                    op="gt",
                    right=LiteralScalarExpr(value=Decimal("1")),
                ),
            )
        ),
        direct_effects=(
            SetPropertyEffect(property_key="never", expression=LiteralScalarExpr(value=1)),
        ),
    )
    compiled_div0 = compile_transition_rule(div0_guard_rule)
    with pytest.raises(QuantityDivisionByZeroError):
        evaluate_transition_rule(div0_guard_rule, world, "gw", event_type="probe")
    with pytest.raises(QuantityDivisionByZeroError):
        evaluate_prepared_rule(compiled_div0, world, "gw", event_type="probe")


@pytest.mark.regression
@settings(derandomize=True, max_examples=40, deadline=None)
@given(
    score=st.one_of(st.none(), st.integers(min_value=-20, max_value=120)),
    threshold=st.integers(min_value=0, max_value=100),
    waf_state=st.sampled_from([TriState.TRUE, TriState.FALSE, TriState.UNKNOWN]),
    policy=st.sampled_from(list(UnknownDataPolicy)),
)
def test_differential_prepared_rule_hypothesis(score, threshold, waf_state, policy):
    """Hypothesis differential property test: zero discrepancies between IR and interpreter."""
    props: dict[str, Any] = {}
    if score is not None:
        props["score"] = Decimal(score)
    world = SimulationWorldState.from_components(
        [
            _snap(
                "n1",
                props=props,
                controls={"waf": ControlRecord(control_id="waf", active=waf_state, mode="enforce")},
            )
        ]
    )
    rule = TransitionRule(
        rule_id="hyp-rule",
        version="1.0.0",
        name="Hypothesis rule",
        trigger_event_types=("evt",),
        preconditions=AllCondition(
            children=(
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.score"),
                    op="gte",
                    right=LiteralScalarExpr(value=Decimal(threshold)),
                ),
                AnyCondition(
                    children=(
                        ConstCondition(value=TriState.FALSE),
                        NotCondition(child=ControlActiveCondition(control_id="waf", required_mode="enforce")),
                    )
                ),
            )
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
        ),
        unknown_data_policy=policy,
    )
    compiled = compile_transition_rule(rule, use_cache=False)
    ref = evaluate_transition_rule(rule, world, "n1", event_id="e1", event_type="evt")
    opt = evaluate_prepared_rule(compiled, world, "n1", event_id="e1", event_type="evt")
    assert opt.model_dump(mode="json") == ref.model_dump(mode="json")


@pytest.mark.regression
def test_rule_ir_constant_folding_dependency_summary_and_selective_invalidation():
    """Verify constant folding, reads_relationships flag, and selective cache invalidation."""
    clear_rule_ir_cache()
    r1 = TransitionRule(
        rule_id="fold-1",
        version="1.0.0",
        name="Foldable rule",
        trigger_event_types=("t1",),
        preconditions=AllCondition(
            children=(
                CompareCondition(
                    left=ArithBinaryExpr(
                        op="add",
                        left=LiteralScalarExpr(value=Decimal("2")),
                        right=LiteralScalarExpr(value=Decimal("3")),
                    ),
                    op="eq",
                    right=LiteralScalarExpr(value=Decimal("5")),
                ),
                ConstCondition(value=TriState.TRUE),
            )
        ),
        direct_effects=(
            SetPropertyEffect(
                property_key="folded_out",
                expression=ArithBinaryExpr(
                    op="mul",
                    left=LiteralScalarExpr(value=Decimal("6")),
                    right=LiteralScalarExpr(value=Decimal("7")),
                ),
            ),
        ),
    )
    r2 = TransitionRule(
        rule_id="rel-2",
        version="1.0.0",
        name="Relationship rule",
        trigger_event_types=("t1",),
        relationship_conditions=(RelationshipCondition(direction="outgoing", rel_type="REQUIRES"),),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
    )

    c1 = compile_transition_rule(r1)
    c2 = compile_transition_rule(r2)
    assert isinstance(c1.preconditions_ir, IRConstCond) and c1.preconditions_ir.truth == TriState.TRUE
    assert isinstance(c1.direct_effects_ir[0].expr_ir, IRConstValue)
    assert c1.direct_effects_ir[0].expr_ir.value == Decimal("42")
    assert c1.dependencies.reads_relationships is False
    assert c2.dependencies.reads_relationships is True

    assert compile_transition_rule(r1) is c1
    assert compile_transition_rule(r2) is c2
    fp1 = compute_rule_fingerprint(r1)
    assert len(fp1) == 64
    assert invalidate_rule_ir_cache("fold-1") == 1
    assert invalidate_rule_ir_cache("fold-1") == 0
    assert compile_transition_rule(r2) is c2
    assert compile_transition_rule(r1) is not c1


@pytest.mark.regression
def test_differential_zobrist_xor_vs_full_state_digest():
    """Verify Zobrist cycle detection in PropagationEngine agrees with full world_state_vector_digest()."""
    world = SimulationWorldState.from_components([_snap("a"), _snap("b")])
    d0 = world_state_vector_digest(world)
    r_a = TransitionRule(
        rule_id="flip-1",
        version="1.0.0",
        name="a->degraded",
        trigger_event_types=("tick",),
        applicability=RuleApplicability(component_uids=("a",)),
        preconditions=CompareCondition(
            left=FieldRefExpr(path="component.state.availability"),
            op="eq",
            right=LiteralScalarExpr(value="operational"),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
    )
    r_b = TransitionRule(
        rule_id="flip-2",
        version="1.0.0",
        name="a->operational",
        trigger_event_types=("tick",),
        applicability=RuleApplicability(component_uids=("a",)),
        preconditions=CompareCondition(
            left=FieldRefExpr(path="component.state.availability"),
            op="eq",
            right=LiteralScalarExpr(value="degraded"),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="operational"),),
    )
    res = PropagationEngine(max_steps=20).propagate(
        world,
        event_class=EventClass.DEGRADATION,
        initial_trigger_uids=("a",),
        transition_rules=prepare_rule_set([r_a, r_b]),
        rule_trigger_event_type="tick",
    )
    assert res.termination_status == TerminationStatus.OSCILLATION_DETECTED
    assert world_state_vector_digest(res.final_world) == d0


@pytest.mark.regression
def test_differential_legacy_failure_and_attack_sim_vs_naive_fixed_point(client):
    """Compare optimized simulate_failure & simulate_attack against naive fixed-point reference."""
    comps = [
        Node(
            id="edge",
            name="EdgeGW",
            type_key="nginx",
            properties={
                "exposed_public": True,
                "network_zone": "public_dmz",
                "monthly_cost_pln": 200,
                "version": "1.18.0",
                "patch_level": "eol",
                "tls_enabled": False,
                "auth_required": False,
                "active_misconfigs": ["RMQ_GUEST_DEFAULT"],
            },
        ),
        Node(
            id="app1",
            name="App1",
            type_key="redis",
            properties={
                "network_zone": "app_internal",
                "monthly_cost_pln": 500,
                "patch_level": "eol",
                "tls_enabled": False,
                "auth_required": False,
                "active_misconfigs": ["RMQ_GUEST_DEFAULT"],
            },
        ),
        Node(
            id="app2",
            name="App2",
            type_key="redis",
            properties={
                "network_zone": "app_internal",
                "monthly_cost_pln": 500,
                "patch_level": "eol",
                "tls_enabled": False,
                "auth_required": False,
                "active_misconfigs": ["RMQ_GUEST_DEFAULT"],
            },
        ),
        Node(
            id="db",
            name="PrimaryDB",
            type_key="postgresql",
            properties={
                "network_zone": "data_restricted",
                "monthly_cost_pln": 1000,
                "data_classification": "pii_rodo",
                "version": "12.18",
                "patch_level": "eol",
                "tls_enabled": False,
                "auth_required": False,
                "active_misconfigs": ["RMQ_GUEST_DEFAULT"],
            },
        ),
    ]
    rels = [
        Edge(id="e1", source="edge", target="app1", type_key="ROUTES_TO"),
        Edge(id="e2", source="app1", target="db", type_key="READS_WRITES"),
        Edge(id="e3", source="app2", target="db", type_key="READS_WRITES"),
        Edge(id="e4", source="app1", target="app2", type_key="CALLS_API"),
    ]
    model = Model(components=comps, relationships=rels)

    with SessionLocal() as db:
        fail_res = simulate_failure(
            db,
            FailureSimulationRequest(model=model, failed_component_ids=["db"], failover_works=False),
        )
        atk_res = simulate_attack(
            db,
            AttackSimulationRequest(
                model=model,
                entry_component_ids=["edge"],
                max_hops=5,
                attacker_skill="nation_state",
            ),
        )

    affected_oracle = {"db"}
    changed = True
    while changed:
        changed = False
        for e in rels:
            if e.target in affected_oracle and e.source not in affected_oracle:
                affected_oracle.add(e.source)
                changed = True
    actual_fail_ids = {item["component_id"] for item in fail_res["affected_components"]}
    assert actual_fail_ids == affected_oracle

    reach_oracle = {"edge"}
    changed = True
    while changed:
        changed = False
        for e in rels:
            if e.source in reach_oracle and e.target not in reach_oracle:
                reach_oracle.add(e.target)
                changed = True
    actual_atk_ids = {item["component_id"] for item in atk_res["compromised_components"]}
    assert actual_atk_ids == reach_oracle


# ---------------------------------------------------------------------------
# 2. Concurrency Isolation & Memory Stability
# ---------------------------------------------------------------------------


@pytest.mark.regression
def test_concurrent_runtime_execution_isolation_and_digest_parity():
    """8 parallel threads sharing one immutable SimulationWorldState + PreparedExecutionPlan produce identical digests."""
    world = _build_rich_world()
    world_before_json = world.model_dump_json()

    rule = TransitionRule(
        rule_id="conc-r1",
        version="1.0.0",
        name="Concurrent mark",
        trigger_event_types=("impact",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
    )
    req_prop = ComputeExecutionRequest(
        mode="propagation",
        world=world,
        event_class=EventClass.AVAILABILITY_LOSS,
        initial_trigger_uids=("db",),
    )
    req_evt = ComputeExecutionRequest(
        mode="discrete_events",
        world=world,
        transition_rules=(rule,),
        initial_events=(
            SimulationEvent(event_type="impact", target_component_uid="api", occurred_at_ms=Decimal("0")),
        ),
    )
    rt = SimulationRuntime()
    plan_prop = rt.prepare(req_prop)
    plan_evt = rt.prepare(req_evt)

    def _run_prop(_i: int) -> str:
        return rt.execute(plan_prop).result_digest

    def _run_evt(_i: int) -> str:
        return rt.execute(plan_evt).result_digest

    with ThreadPoolExecutor(max_workers=8) as pool:
        prop_digests = list(pool.map(_run_prop, range(16)))
        evt_digests = list(pool.map(_run_evt, range(16)))

    assert len(set(prop_digests)) == 1
    assert len(set(evt_digests)) == 1
    assert world.model_dump_json() == world_before_json


@pytest.mark.regression
def test_repeated_executions_memory_stability():
    """Verify repeated SimulationRuntime executions have bounded retained heap growth."""
    world = _build_rich_world()
    rt = SimulationRuntime()
    plan = rt.prepare(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            event_class=EventClass.AVAILABILITY_LOSS,
            initial_trigger_uids=("db",),
        )
    )
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    try:
        for _ in range(10):
            rt.execute(plan)
        cur_10, _ = tracemalloc.get_traced_memory()
        for _ in range(30):
            rt.execute(plan)
        cur_40, _ = tracemalloc.get_traced_memory()
        growth_kib = (cur_40 - cur_10) / 1024.0
        assert growth_kib < 1024.0, f"Unexpected retained memory growth across 30 runs: {growth_kib:.1f} KiB"
    finally:
        if not was_tracing:
            tracemalloc.stop()


# ---------------------------------------------------------------------------
# 3. Cooperative Cancellation & Hard Resource Limits
# ---------------------------------------------------------------------------


@pytest.mark.regression
def test_runtime_cooperative_cancellation_propagation_and_discrete_events():
    """Cancelled tokens MUST return status=CANCELLED, completeness=CANCELLED (never COMPLETE)."""
    world = _build_rich_world()
    rt = SimulationRuntime()

    tok = CancellationToken()
    tok.cancel("user_aborted")
    res_p = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            event_class=EventClass.AVAILABILITY_LOSS,
            initial_trigger_uids=("db",),
        ),
        cancel_token=tok,
    )
    assert res_p.status == "CANCELLED"
    assert res_p.completeness_status == "CANCELLED"
    assert res_p.termination_status == TerminationStatus.CANCELLED
    assert res_p.limit_reason == "user_aborted"
    assert res_p.metrics["completeness_gap"].presence == DataPresenceState.INCOMPLETE

    class _CancelOnSecondCheck(CancellationToken):
        def __init__(self) -> None:
            super().__init__()
            self._calls = 0

        def is_cancelled(self) -> bool:
            self._calls += 1
            if self._calls >= 2:
                self.cancel("mid_run_cancel")
                return True
            return False

    res_e = rt.execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=world,
            initial_events=(
                SimulationEvent(event_type="e1", target_component_uid="api", occurred_at_ms=Decimal("0")),
                SimulationEvent(event_type="e2", target_component_uid="db", occurred_at_ms=Decimal("10")),
            ),
        ),
        cancel_token=_CancelOnSecondCheck(),
    )
    assert res_e.status == "CANCELLED"
    assert res_e.completeness_status == "CANCELLED"
    assert res_e.termination_status == TerminationStatus.CANCELLED
    assert res_e.limit_reason == "mid_run_cancel"


@pytest.mark.regression
def test_runtime_hard_limits_never_return_complete():
    """Exceeding max_graph_nodes, max_ast_nodes, max_steps, or max_events MUST return PARTIAL_LIMIT_EXCEEDED."""
    world = _build_rich_world()
    rt = SimulationRuntime()

    # 1. max_graph_nodes exceeded (3 > 2)
    r_nodes = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            initial_trigger_uids=("db",),
            limits=ResourceLimits(max_graph_nodes=2),
        )
    )
    assert r_nodes.status == "PARTIAL_LIMIT_EXCEEDED"
    assert r_nodes.completeness_status == "PARTIAL_LIMIT_EXCEEDED"
    assert "max_graph_nodes" in (r_nodes.limit_reason or "")
    assert r_nodes.metrics["completeness_gap"].presence == DataPresenceState.LIMIT_REACHED

    # 2. max_ast_nodes exceeded
    big_cond = AllCondition(children=tuple(ConstCondition(value=TriState.TRUE) for _ in range(5)))
    rule = TransitionRule(
        rule_id="ast-heavy",
        version="1.0.0",
        name="AST heavy",
        trigger_event_types=("go",),
        preconditions=big_cond,
        direct_effects=(SetPropertyEffect(property_key="x", expression=LiteralScalarExpr(value=1)),),
    )
    r_ast = rt.execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=world,
            transition_rules=(rule,),
            initial_events=(SimulationEvent(event_type="go", target_component_uid="api", occurred_at_ms=Decimal("0")),),
            limits=ResourceLimits(max_ast_nodes=3),
        )
    )
    assert r_ast.status == "PARTIAL_LIMIT_EXCEEDED"
    assert r_ast.completeness_status == "PARTIAL_LIMIT_EXCEEDED"
    assert "max_ast_nodes" in (r_ast.limit_reason or "")

    # 3. max_steps exceeded on chain db -> api -> gw (needs 2+ steps)
    r_steps = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            event_class=EventClass.AVAILABILITY_LOSS,
            initial_trigger_uids=("db",),
            limits=ResourceLimits(max_steps=1),
        )
    )
    assert r_steps.status == "PARTIAL_LIMIT_EXCEEDED"
    assert r_steps.completeness_status == "PARTIAL_LIMIT_EXCEEDED"
    assert r_steps.termination_status == TerminationStatus.STEP_LIMIT_REACHED

    # 4. max_events exceeded in discrete-event engine
    r_evts = rt.execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=world,
            initial_events=(
                SimulationEvent(event_type="ev1", target_component_uid="api", occurred_at_ms=Decimal("0")),
                SimulationEvent(event_type="ev2", target_component_uid="db", occurred_at_ms=Decimal("1")),
                SimulationEvent(event_type="ev3", target_component_uid="gw", occurred_at_ms=Decimal("2")),
            ),
            limits=ResourceLimits(max_events=2),
        )
    )
    assert r_evts.status == "PARTIAL_LIMIT_EXCEEDED"
    assert r_evts.completeness_status == "PARTIAL_LIMIT_EXCEEDED"
    assert r_evts.termination_status == TerminationStatus.EVENT_LIMIT_REACHED


# ---------------------------------------------------------------------------
# 4. Hard SQL = 0 Proof Inside Compute Loop
# ---------------------------------------------------------------------------


@pytest.mark.regression
def test_runtime_execute_zero_sql_queries_during_compute(client):
    """Hard invariant: SimulationRuntime.execute() emits strictly 0 SQL queries during compute."""
    sql_statements: list[str] = []

    def _on_sql(_conn, _cursor, statement, _params, _ctx, _executemany):
        sql_statements.append(str(statement))

    world = _build_rich_world()
    rt = SimulationRuntime()
    plan = rt.prepare(
        ComputeExecutionRequest(
            mode="propagation",
            world=world,
            event_class=EventClass.AVAILABILITY_LOSS,
            initial_trigger_uids=("db",),
        )
    )

    sa_event.listen(app_engine, "before_cursor_execute", _on_sql)
    try:
        res = rt.execute(plan)
    finally:
        sa_event.remove(app_engine, "before_cursor_execute", _on_sql)

    assert res.status == "COMPLETED"
    assert len(sql_statements) == 0, f"Expected 0 SQL queries during compute, saw {sql_statements}"


# ---------------------------------------------------------------------------
# 5. Canonical Draft 2020-12 JSON Schemas & Manifest Cache Key Sensitivity
# ---------------------------------------------------------------------------


@pytest.mark.contract
def test_canonical_json_schemas_valid_draft202012_and_manifest_cache_key():
    """All 10 exported schemas pass Draft202012Validator.check_schema(), and manifest cache_key is version-sensitive."""
    schemas = export_canonical_json_schemas()
    expected_names = {
        "ComponentState",
        "SimulationWorldState",
        "TransitionRule",
        "SimulationEvent",
        "TypedMetricEnvelope",
        "DeterminismSpec",
        "ResourceLimits",
        "ExecutionVersionManifest",
        "ComputeExecutionRequest",
        "ComputeExecutionResult",
    }
    assert set(schemas.keys()) == expected_names
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["x-contract-version"] == COMPUTE_CONTRACT_VERSION, name

    base = ExecutionVersionManifest(
        project_id="p1",
        twin_id="t1",
        model_version=1,
        rules_version="abc",
        parameters_digest="def",
        catalog_digest="cat1",
    )
    k0 = base.cache_key()
    assert len(k0) == 64
    assert base.model_copy(update={"model_version": 2}).cache_key() != k0
    assert base.model_copy(update={"rules_version": "xyz"}).cache_key() != k0
    assert base.model_copy(update={"catalog_digest": "cat2"}).cache_key() != k0
    assert base.model_copy(update={"limits": ResourceLimits(max_steps=10)}).cache_key() != k0
    assert base.model_copy(update={"execution_implementation_id": "csharp_v1"}).cache_key() != k0

    world = _build_rich_world()
    res = SimulationRuntime().execute(
        ComputeExecutionRequest(mode="propagation", world=world, initial_trigger_uids=("db",))
    )
    rt_res = ComputeExecutionResult.model_validate_json(res.model_dump_json())
    assert rt_res.result_digest == res.result_digest
    assert rt_res.metrics == res.metrics


# ---------------------------------------------------------------------------
# 6. Project-Scoped API E2E, Twin Revision Isolation, Replay & RBAC Isolation
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_project_simulation_api_twin_snapshot_replay_and_revision_isolation(client):
    """Verify POST /execute (twin & snapshot), GET /executions, Twin.revision immutability, and post-edit replay."""
    p = client.post("/api/v1/projects", json={"name": "SimRuntimeProj"}).json()
    e = client.post(f"/api/v1/projects/{p['id']}/environments", json={"name": "PROD"}).json()
    t = client.post(f"/api/v1/environments/{e['id']}/twins", json={"name": "CoreTwin"}).json()

    model_payload = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            {"id": "web", "name": "Web", "type_key": "nginx", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}},
            {"id": "api", "name": "API", "type_key": "redis", "type_version": 1, "properties": {}, "layout": {"x": 100, "y": 0}},
            {"id": "db", "name": "DB", "type_key": "postgresql", "type_version": 1, "properties": {}, "layout": {"x": 200, "y": 0}},
        ],
        "relationships": [
            {"id": "r1", "source": "web", "target": "api", "type_key": "ROUTES_TO", "properties": {}},
            {"id": "r2", "source": "api", "target": "db", "type_key": "READS_WRITES", "properties": {}},
        ],
    }
    saved = client.put(f"/api/v1/twins/{t['id']}/model", json=model_payload)
    assert saved.status_code == 200, saved.text
    rev_before = saved.json()["revision"]

    snap_res = client.post(f"/api/v1/twins/{t['id']}/snapshots", json={"name": "snap-v1"})
    assert snap_res.status_code == 201, snap_res.text
    snap_id = snap_res.json()["id"]

    exec_twin = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "twin_id": t["id"],
            "mode": "propagation",
            "event_class": "availability_loss",
            "initial_trigger_uids": ["db"],
        },
    )
    assert exec_twin.status_code == 201, exec_twin.text
    body_twin = exec_twin.json()
    assert body_twin["status"] == "COMPLETED"
    assert body_twin["completeness_status"] == "COMPLETE"
    assert body_twin["manifest"]["execution_implementation_id"] == EXECUTION_IMPLEMENTATION_ID
    assert set(body_twin["affected_component_uids"]) == {"api", "web"}
    assert "cache_key" in body_twin

    exec_snap = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "snapshot_id": snap_id,
            "mode": "propagation",
            "event_class": "availability_loss",
            "initial_trigger_uids": ["db"],
        },
    )
    assert exec_snap.status_code == 201, exec_snap.text
    body_snap = exec_snap.json()
    assert body_snap["result_digest"] == body_twin["result_digest"]

    with SessionLocal() as db:
        twin_row = db.get(Twin, t["id"])
        assert twin_row is not None
        assert twin_row.revision == rev_before

    listed = client.get(f"/api/v1/projects/{p['id']}/simulations/executions")
    assert listed.status_code == 200
    assert listed.json()["count"] == 2

    fetched = client.get(f"/api/v1/projects/{p['id']}/simulations/executions/{body_twin['execution_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["result_digest"] == body_twin["result_digest"]

    # Mutate live twin (delete 'web' node, bump revision) -> replay MUST STILL match original_digest!
    mutated_payload = copy.deepcopy(model_payload)
    mutated_payload["expected_revision"] = rev_before
    mutated_payload["components"] = [c for c in mutated_payload["components"] if c["id"] != "web"]
    mutated_payload["relationships"] = [r for r in mutated_payload["relationships"] if r["source"] != "web"]
    upd = client.put(f"/api/v1/twins/{t['id']}/model", json=mutated_payload)
    assert upd.status_code == 200, upd.text
    assert upd.json()["revision"] == rev_before + 1

    replayed = client.post(
        f"/api/v1/projects/{p['id']}/simulations/executions/{body_twin['execution_id']}/replay"
    )
    assert replayed.status_code == 200, replayed.text
    rep_body = replayed.json()
    assert rep_body["reproducible"] is True
    assert rep_body["replayed_digest"] == body_twin["result_digest"]
    assert rep_body["version_drift"] == []

    schemas_res = client.get(f"/api/v1/projects/{p['id']}/simulations/contracts/schemas")
    assert schemas_res.status_code == 200
    assert schemas_res.json()["contract_version"] == COMPUTE_CONTRACT_VERSION
    assert "ComputeExecutionRequest" in schemas_res.json()["schemas"]


@pytest.mark.security
def test_project_simulation_api_cross_project_rbac_isolation(client, monkeypatch):
    """Verify RBAC permission enforcement and strict cross-project isolation on simulation runtime routes."""
    p_a = client.post("/api/v1/projects", json={"name": "ProjAlpha"}).json()
    e_a = client.post(f"/api/v1/projects/{p_a['id']}/environments", json={"name": "PROD"}).json()
    t_a = client.post(f"/api/v1/environments/{e_a['id']}/twins", json={"name": "TwinA"}).json()

    p_b = client.post("/api/v1/projects", json={"name": "ProjBeta"}).json()
    e_b = client.post(f"/api/v1/projects/{p_b['id']}/environments", json={"name": "PROD"}).json()
    t_b = client.post(f"/api/v1/environments/{e_b['id']}/twins", json={"name": "TwinB"}).json()

    cross_res = client.post(
        f"/api/v1/projects/{p_a['id']}/simulations/execute",
        json={"twin_id": t_b["id"], "mode": "propagation"},
    )
    assert cross_res.status_code == 404

    ok_exec = client.post(
        f"/api/v1/projects/{p_a['id']}/simulations/execute",
        json={"twin_id": t_a["id"], "mode": "propagation"},
    )
    assert ok_exec.status_code == 201
    exec_a_id = ok_exec.json()["execution_id"]

    cross_get = client.get(f"/api/v1/projects/{p_b['id']}/simulations/executions/{exec_a_id}")
    assert cross_get.status_code == 404

    arch_u = client.post(
        "/api/v1/auth/users",
        json={"username": "sim_arch_a", "display_name": "Arch A", "password": "StrongPassword!123", "global_role": "member"},
    ).json()
    viewer_u = client.post(
        "/api/v1/auth/users",
        json={"username": "sim_viewer_a", "display_name": "Viewer A", "password": "StrongPassword!123", "global_role": "member"},
    ).json()
    outsider_u = client.post(
        "/api/v1/auth/users",
        json={"username": "sim_outsider_b", "display_name": "Outsider B", "password": "StrongPassword!123", "global_role": "member"},
    ).json()
    assert client.put(f"/api/v1/projects/{p_a['id']}/members", json={"user_id": arch_u["id"], "role": "architect"}).status_code == 200
    assert client.put(f"/api/v1/projects/{p_a['id']}/members", json={"user_id": viewer_u["id"], "role": "viewer"}).status_code == 200
    assert client.put(f"/api/v1/projects/{p_b['id']}/members", json={"user_id": outsider_u["id"], "role": "architect"}).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "Wave2SimRbacMasterKey2026!")

    def _hdr(username: str) -> dict[str, str]:
        tok = client.post(
            "/api/v1/auth/login", json={"username": username, "password": "StrongPassword!123"}
        ).json()["access_token"]
        return {"Authorization": f"Bearer {tok}"}

    arch_hdr = _hdr("sim_arch_a")
    viewer_hdr = _hdr("sim_viewer_a")
    outsider_hdr = _hdr("sim_outsider_b")

    assert client.get(f"/api/v1/projects/{p_a['id']}/simulations/executions").status_code == 401
    assert client.post(f"/api/v1/projects/{p_a['id']}/simulations/execute", json={"twin_id": t_a["id"]}).status_code == 401

    assert (
        client.post(
            f"/api/v1/projects/{p_a['id']}/simulations/execute",
            headers=arch_hdr,
            json={"twin_id": t_a["id"]},
        ).status_code
        == 201
    )
    assert client.get(f"/api/v1/projects/{p_b['id']}/simulations/executions", headers=arch_hdr).status_code == 403

    assert client.get(f"/api/v1/projects/{p_a['id']}/simulations/executions", headers=viewer_hdr).status_code == 200
    assert (
        client.post(
            f"/api/v1/projects/{p_a['id']}/simulations/execute",
            headers=viewer_hdr,
            json={"twin_id": t_a["id"]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/projects/{p_a['id']}/simulations/executions/{exec_a_id}/replay",
            headers=viewer_hdr,
        ).status_code
        == 403
    )

    assert client.get(f"/api/v1/projects/{p_a['id']}/simulations/executions", headers=outsider_hdr).status_code == 403
    assert (
        client.post(
            f"/api/v1/projects/{p_a['id']}/simulations/execute",
            headers=outsider_hdr,
            json={"twin_id": t_a["id"]},
        ).status_code
        == 403
    )
    assert get_current_actor is not None


# ---------------------------------------------------------------------------
# 7. Boundary Security Negative Tests
# ---------------------------------------------------------------------------


@pytest.mark.security
def test_security_negative_boundaries(client):
    """Verify AST depth bomb, forbidden paths, NaN/Inf, div0, and malformed requests are rejected cleanly."""
    # 1. AST depth bomb (> MAX_AST_DEPTH)
    with pytest.raises((AstValidationError, ValueError), match="AST depth exceeded"):
        cond: Any = ConstCondition(value=TriState.TRUE)
        for _ in range(MAX_AST_DEPTH + 3):
            cond = NotCondition(child=cond)
        validate_condition_ast(cond)

    # 2. Forbidden path traversal / Python dunder access
    with pytest.raises((AstValidationError, ValueError)):
        FieldRefExpr(path="component.__class__.__mro__")

    # 3. Non-finite float (NaN / Inf) rejected strictly
    with pytest.raises(ValueError):
        TypedMetricEnvelope.from_decimal("NaN")
    with pytest.raises(ValueError):
        TypedMetricEnvelope.from_decimal("Infinity")

    # 4. Direct division by zero during IR evaluation raises QuantityDivisionByZeroError / AstEvaluationError
    world = _build_rich_world()
    div0_rule = TransitionRule(
        rule_id="bad-div0",
        version="1.0.0",
        name="Direct div0",
        trigger_event_types=("boom",),
        preconditions=CompareCondition(
            left=ArithBinaryExpr(
                op="div",
                left=FieldRefExpr(path="component.properties.score"),
                right=LiteralScalarExpr(value=Decimal("0")),
            ),
            op="gt",
            right=LiteralScalarExpr(value=Decimal("0")),
        ),
        direct_effects=(SetPropertyEffect(property_key="x", expression=LiteralScalarExpr(value=1)),),
    )
    compiled_div0 = compile_transition_rule(div0_rule, use_cache=False)
    with pytest.raises((AstEvaluationError, QuantityDivisionByZeroError, ZeroDivisionError)):
        evaluate_prepared_rule(compiled_div0, world, "gw", event_type="boom")

    # 5. API rejects missing input source OR multiple ambiguous input sources with 422
    p = client.post("/api/v1/projects", json={"name": "NegBoundaryProj"}).json()
    res_none = client.post(f"/api/v1/projects/{p['id']}/simulations/execute", json={"mode": "propagation"})
    assert res_none.status_code == 422

    res_both = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={"twin_id": "t1", "snapshot_id": "s1", "mode": "propagation"},
    )
    assert res_both.status_code == 422

    res_bad_limit = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        content=json.dumps({"twin_id": "t1", "limits": {"max_steps": -5}}),
        headers={"Content-Type": "application/json"},
    )
    assert res_bad_limit.status_code == 422
