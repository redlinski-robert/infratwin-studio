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

    # REV-16: Also verify disrupted_ids BFS in attack_sim against naive fixed-point (adding an upstream dependent)
    comps_disrupt = [
        *comps,
        Node(id="portal", name="Portal", type_key="nginx", type_version=1, properties={"exposed_public": False}),
    ]
    rels_disrupt = [
        *rels,
        Edge(id="e5", source="portal", target="db", type_key="REQUIRES"),
    ]
    model_disrupt = Model(components=comps_disrupt, relationships=rels_disrupt)
    with SessionLocal() as db:
        atk_disrupt = simulate_attack(
            db,
            AttackSimulationRequest(
                model=model_disrupt,
                entry_component_ids=["edge"],
                max_hops=5,
                attacker_skill="nation_state",
            ),
        )
    disrupted_ids = set(atk_disrupt["graph_overlay"]["disrupted_ids"])
    comp_ids_disrupt = {item["component_id"] for item in atk_disrupt["compromised_components"]}
    assert "db" in comp_ids_disrupt
    assert "portal" in disrupted_ids and "portal" not in comp_ids_disrupt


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


# ---------------------------------------------------------------------------
# 8. Remediation Regression Suite (REV-02, REV-05..REV-09, REV-11..REV-20)
# ---------------------------------------------------------------------------


@pytest.mark.regression
def test_rev02_and_rev18_rule_fingerprint_type_preservation_duplicates_and_event_id():
    """REV-02: Decimal('10') vs '10' vs 10 must NEVER collide in _COMPILED_RULE_CACHE; REV-18 duplicates & event_id."""
    from app.domain.sim_engine.rule_ir import compute_rule_fingerprint, prepare_rule_set

    clear_rule_ir_cache()
    world = SimulationWorldState.from_components(
        [_snap("a"), _snap("b")],
        relationships=[
            RelationshipSnapshot(
                relationship_id="e1",
                source_uid="a",
                target_uid="b",
                type_key="REQUIRES",
                properties={"weight": 10},
            )
        ],
    )
    r_dec = TransitionRule(
        rule_id="same-id",
        version="1.0.0",
        name="Decimal weight",
        trigger_event_types=("check",),
        relationship_conditions=(RelationshipCondition(property_key="weight", expected_value=Decimal("10")),),
        direct_effects=(SetPropertyEffect(property_key="hit", expression=LiteralScalarExpr(value=True)),),
    )
    r_str = TransitionRule(
        rule_id="same-id",
        version="1.0.0",
        name="Decimal weight",
        trigger_event_types=("check",),
        relationship_conditions=(RelationshipCondition(property_key="weight", expected_value="10"),),
        direct_effects=(SetPropertyEffect(property_key="hit", expression=LiteralScalarExpr(value=True)),),
    )
    r_int = TransitionRule(
        rule_id="same-id",
        version="1.0.0",
        name="Decimal weight",
        trigger_event_types=("check",),
        relationship_conditions=(RelationshipCondition(property_key="weight", expected_value=10),),
        direct_effects=(SetPropertyEffect(property_key="hit", expression=LiteralScalarExpr(value=True)),),
    )

    fp_dec = compute_rule_fingerprint(r_dec)
    fp_str = compute_rule_fingerprint(r_str)
    fp_int = compute_rule_fingerprint(r_int)
    assert len({fp_dec, fp_str, fp_int}) == 3

    c_dec = compile_transition_rule(r_dec)
    c_str = compile_transition_rule(r_str)
    assert c_dec is not c_str

    ref_str = evaluate_transition_rule(r_str, world, "a", event_type="check")
    ir_str = evaluate_prepared_rule(c_str, world, "a", event_type="check")
    ref_dec = evaluate_transition_rule(r_dec, world, "a", event_type="check")
    ir_dec = evaluate_prepared_rule(c_dec, world, "a", event_type="check")
    assert ir_str.evaluation.status == ref_str.evaluation.status
    assert ir_dec.evaluation.status == ref_dec.evaluation.status
    assert ir_dec.evaluation.status != ir_str.evaluation.status

    # REV-18: Duplicate identical rules preserve cardinality in PreparedRuleSet.matching_rules()
    prs = prepare_rule_set([r_dec, r_dec])
    matched = prs.matching_rules("check", component_uid="a", type_key="service", category="Application", tags=())
    assert len(matched) == 2

    # REV-18: Synthetic event_id stays within ProposedSlotWrite max_length=128 for max-length rule_id + uid
    long_uid = "u" * 36
    long_rule = TransitionRule(
        rule_id="r" * 100,
        version="1.0.0",
        name="Max len rule",
        trigger_event_types=("go",),
        direct_effects=(SetPropertyEffect(property_key="ok", expression=LiteralScalarExpr(value=1)),),
    )
    long_world = SimulationWorldState.from_components([_snap(long_uid)])
    rep_ir = evaluate_prepared_rule(compile_transition_rule(long_rule), long_world, long_uid, event_type="go")
    rep_ref = evaluate_transition_rule(long_rule, long_world, long_uid, event_type="go")
    assert len(rep_ir.proposed_writes[0].event_id) <= 128
    assert rep_ir.proposed_writes[0].event_id == rep_ref.proposed_writes[0].event_id


@pytest.mark.regression
def test_rev05_rev06_rev13_limits_tracemalloc_preflight_db_release_and_dedup(client, monkeypatch):
    """REV-05/06/13: trace_memory blocked on HTTP, server caps enforced, pre-flight before prepare, memory/wall limits, dedup."""
    from app.domain.sim_engine import runtime as runtime_mod
    from app.persistence.models import SimulationExecution
    from sqlalchemy import select

    p = client.post("/api/v1/projects", json={"name": "Rev0506Proj"}).json()
    e = client.post(f"/api/v1/projects/{p['id']}/environments", json={"name": "PROD"}).json()
    t = client.post(f"/api/v1/environments/{e['id']}/twins", json={"name": "CapTwin"}).json()
    assert (
        client.put(
            f"/api/v1/twins/{t['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [
                    {"id": "n1", "name": "Node1", "type_key": "fastapi", "type_version": 1, "properties": {}},
                    {"id": "n2", "name": "Node2", "type_key": "postgresql", "type_version": 1, "properties": {}},
                ],
                "relationships": [{"id": "r1", "source": "n1", "target": "n2", "type_key": "REQUIRES", "properties": {}}],
            },
        ).status_code
        == 200
    )

    # REV-05: Public HTTP API rejects trace_memory with 422
    tm_res = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={"twin_id": t["id"], "trace_memory": True},
    )
    assert tm_res.status_code == 422

    # REV-05: Concurrent internal trace_memory=True executions remain thread-safe
    rt = SimulationRuntime()
    rich_world = _build_rich_world()
    req_mem = ComputeExecutionRequest(mode="propagation", world=rich_world, initial_trigger_uids=("db",))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results_tm = list(pool.map(lambda _i: rt.execute(req_mem, trace_memory=True), range(8)))
    assert all(r.status == "COMPLETED" and r.peak_tracemalloc_kib is not None for r in results_tm)

    # REV-06: Server-side sync cap rejects max_wall_time_ms=3600000 with 422
    cap_res = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={"twin_id": t["id"], "limits": {"max_wall_time_ms": 3_600_000}},
    )
    assert cap_res.status_code == 422
    assert "max_wall_time_ms" in cap_res.json()["detail"]

    # REV-06: Pre-flight max_graph_nodes / max_ast_nodes reject BEFORE prepare_execution_plan()
    prepare_calls = 0
    orig_prepare = runtime_mod.prepare_execution_plan

    def _spy_prepare(req):
        nonlocal prepare_calls
        prepare_calls += 1
        return orig_prepare(req)

    monkeypatch.setattr(runtime_mod, "prepare_execution_plan", _spy_prepare)
    preflight_res = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=rich_world,
            initial_trigger_uids=("db",),
            limits=ResourceLimits(max_graph_nodes=1),
        )
    )
    assert preflight_res.status == "PARTIAL_LIMIT_EXCEEDED"
    assert prepare_calls == 0, "prepare_execution_plan() must NOT run when pre-flight rejects max_graph_nodes"
    monkeypatch.setattr(runtime_mod, "prepare_execution_plan", orig_prepare)

    # REV-06: max_memory_mb is actively enforced via cooperative memory_check -> MEMORY_LIMIT_REACHED
    monkeypatch.setattr(runtime_mod, "_make_memory_check", lambda _mb: (lambda _est: True))
    mem_lim_res = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=rich_world,
            initial_trigger_uids=("db",),
            limits=ResourceLimits(max_memory_mb=16),
        )
    )
    assert mem_lim_res.status == "PARTIAL_LIMIT_EXCEEDED"
    assert mem_lim_res.termination_status == TerminationStatus.MEMORY_LIMIT_REACHED

    # REV-06: max_wall_time_ms enforced cleanly in discrete_events
    monkeypatch.undo()
    loop_rule = TransitionRule(
        rule_id="self-loop",
        version="1.0.0",
        name="Loop",
        trigger_event_types=("tick",),
        direct_effects=(SetPropertyEffect(property_key="ticked", expression=LiteralScalarExpr(value=True)),),
    )
    # Trigger wall-time limit via pre-expired clock patch
    orig_mono = runtime_mod.time.monotonic
    ticks = {"n": 0}

    def _advancing_mono() -> float:
        ticks["n"] += 1
        return orig_mono() + (ticks["n"] * 100.0)

    monkeypatch.setattr(runtime_mod.time, "monotonic", _advancing_mono)
    wt_res = rt.execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=rich_world,
            transition_rules=(loop_rule,),
            initial_events=(SimulationEvent(event_type="tick", target_component_uid="gw", occurred_at_ms=Decimal("0")),),
            limits=ResourceLimits(max_wall_time_ms=10),
        )
    )
    monkeypatch.setattr(runtime_mod.time, "monotonic", orig_mono)
    assert wt_res.status == "PARTIAL_LIMIT_EXCEEDED"
    assert wt_res.termination_status == TerminationStatus.WALL_TIME_LIMIT_REACHED

    # REV-13: Inline world executes with 0 queries against component_types; duplicate runs deduplicate request_json
    sql_seen: list[str] = []

    def _cap_sql(_conn, _cursor, stmt, *_args):
        sql_seen.append(str(stmt).lower())

    sa_event.listen(app_engine, "before_cursor_execute", _cap_sql)
    try:
        inline_res = client.post(
            f"/api/v1/projects/{p['id']}/simulations/execute",
            json={
                "world": rich_world.model_dump(mode="json"),
                "mode": "propagation",
                "initial_trigger_uids": ["db"],
            },
        )
    finally:
        sa_event.remove(app_engine, "before_cursor_execute", _cap_sql)
    assert inline_res.status_code == 201, inline_res.text
    assert not any("component_types" in s for s in sql_seen), "Inline world should not query component_types"

    # Run identical inline world a second time -> persisted request_json uses dedup_ref and replays cleanly!
    inline_res2 = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "world": rich_world.model_dump(mode="json"),
            "mode": "propagation",
            "initial_trigger_uids": ["db"],
        },
    )
    assert inline_res2.status_code == 201
    exec2_id = inline_res2.json()["execution_id"]
    with SessionLocal() as db:
        row2 = db.scalar(select(SimulationExecution).where(SimulationExecution.id == exec2_id))
        assert row2 is not None
        assert row2.request_json.get("_storage") == "dedup_ref"

    replay2 = client.post(f"/api/v1/projects/{p['id']}/simulations/executions/{exec2_id}/replay")
    assert replay2.status_code == 200, replay2.text
    assert replay2.json()["reproducible"] is True


@pytest.mark.regression
def test_rev07_rev08_rev09_mapping_cache_keys_digests_errors_and_partial_state(client):
    """REV-07/08/09: parent_id->CONTAINS, UID>36 remap, inline cache_key separation, property digests, ERROR envelope, partial discrete state."""
    from app.domain.sim_engine.compute_contracts import DeterminismSpec
    from app.domain.sim_engine.conflicts import ConflictPolicy
    from app.domain.sim_engine.resilience import DependencyGroupSpec, DependencyOperator
    from app.domain.sim_engine.rules import SecondaryEventTemplate
    from app.domain.sim_engine.runtime import world_from_domain_model

    # REV-07: parent_id generates implicit CONTAINS + maps tags/quantities/controls
    m = Model(
        components=[
            Node(id="parent_1", name="Host", type_key="physical_server", type_version=1, properties={"tags": ["tier0"]}),
            Node(id="child_1", name="App", type_key="fastapi", type_version=1, parent_id="parent_1", properties={}),
        ],
        relationships=[],
    )
    w_dom = world_from_domain_model(m)
    assert any(r.type_key == "CONTAINS" and r.source_uid == "parent_1" and r.target_uid == "child_1" for r in w_dom.relationships)
    assert w_dom.components["parent_1"].tags == ("tier0",)

    # REV-07: Node.id > 36 chars remapped transparently through HTTP /execute
    long_db_id = "very-long-database-component-identifier-exceeding-36-chars"
    long_api_id = "very-long-api-service-identifier-also-exceeding-36-chars"
    p = client.post("/api/v1/projects", json={"name": "Rev07LongUidProj"}).json()
    e = client.post(f"/api/v1/projects/{p['id']}/environments", json={"name": "PROD"}).json()
    t = client.post(f"/api/v1/environments/{e['id']}/twins", json={"name": "LongUidTwin"}).json()
    assert (
        client.put(
            f"/api/v1/twins/{t['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [
                    {"id": long_api_id, "name": "LongAPI", "type_key": "fastapi", "type_version": 1, "properties": {}},
                    {"id": long_db_id, "name": "LongDB", "type_key": "postgresql", "type_version": 1, "properties": {}},
                ],
                "relationships": [
                    {"id": "rel-long", "source": long_api_id, "target": long_db_id, "type_key": "REQUIRES", "properties": {}}
                ],
            },
        ).status_code
        == 200
    )
    long_exec = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={"twin_id": t["id"], "mode": "propagation", "initial_trigger_uids": [long_db_id]},
    )
    assert long_exec.status_code == 201, long_exec.text
    assert len(long_exec.json()["affected_component_uids"]) == 1

    # REV-08: Distinct inline worlds produce distinct manifest.cache_key(); determinism & order-invariance
    rt = SimulationRuntime()
    w1 = SimulationWorldState.from_components([_snap("x", type_key="fastapi")])
    w2 = SimulationWorldState.from_components([_snap("x", type_key="postgresql"), _snap("y", type_key="nginx")])
    r1 = rt.execute(ComputeExecutionRequest(mode="propagation", world=w1, initial_trigger_uids=("x",)))
    r2 = rt.execute(ComputeExecutionRequest(mode="propagation", world=w2, initial_trigger_uids=("x",)))
    assert r1.input_digest != r2.input_digest
    assert r1.manifest.cache_key() != r2.manifest.cache_key()

    r_det_a = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=w1,
            determinism=DeterminismSpec(prng_algorithm="pcg64", prng_stream_seed=42),
        )
    )
    r_det_b = rt.execute(
        ComputeExecutionRequest(
            mode="propagation",
            world=w1,
            determinism=DeterminismSpec(prng_algorithm="pcg64", prng_stream_seed=99),
        )
    )
    assert r_det_a.manifest.probabilistic_config is not None
    assert r_det_a.manifest.cache_key() != r_det_b.manifest.cache_key()

    g1 = DependencyGroupSpec(group_id="g1", consumer_uid="x", operator=DependencyOperator.ALL, member_uids=("y",))
    g2 = DependencyGroupSpec(group_id="g2", consumer_uid="x", operator=DependencyOperator.ANY, member_uids=("y",))
    r_ord1 = rt.execute(ComputeExecutionRequest(mode="propagation", world=w2, dependency_groups=(g1, g2)))
    r_ord2 = rt.execute(ComputeExecutionRequest(mode="propagation", world=w2, dependency_groups=(g2, g1)))
    assert r_ord1.manifest.cache_key() == r_ord2.manifest.cache_key()

    # REV-09: SetPropertyEffect changes affect result_digest AND affected_component_uids
    rule_cost_100 = TransitionRule(
        rule_id="set-cost",
        version="1.0.0",
        name="Cost 100",
        trigger_event_types=("bill",),
        direct_effects=(SetPropertyEffect(property_key="cost", expression=LiteralScalarExpr(value=100)),),
    )
    rule_cost_999 = TransitionRule(
        rule_id="set-cost",
        version="1.0.0",
        name="Cost 999",
        trigger_event_types=("bill",),
        direct_effects=(SetPropertyEffect(property_key="cost", expression=LiteralScalarExpr(value=999999)),),
    )
    ev_bill = (SimulationEvent(event_type="bill", target_component_uid="x", occurred_at_ms=Decimal("0")),)
    res_100 = rt.execute(ComputeExecutionRequest(mode="discrete_events", world=w1, transition_rules=(rule_cost_100,), initial_events=ev_bill))
    res_999 = rt.execute(ComputeExecutionRequest(mode="discrete_events", world=w1, transition_rules=(rule_cost_999,), initial_events=ev_bill))
    assert res_100.affected_component_uids == ("x",)
    assert res_100.result_digest != res_999.result_digest

    # REV-09: SemanticConflictError under conflict_policy="error_on_conflict" returns controlled ERROR envelope via HTTP (no 500!)
    r_c1 = TransitionRule(
        rule_id="conf-1",
        version="1.0.0",
        name="Conflict A",
        priority=10,
        trigger_event_types=("clash",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
    )
    r_c2 = TransitionRule(
        rule_id="conf-2",
        version="1.0.0",
        name="Conflict B",
        priority=10,
        trigger_event_types=("clash",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),),
    )
    err_http = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "world": w1.model_dump(mode="json"),
            "mode": "discrete_events",
            "conflict_policy": ConflictPolicy.ERROR_ON_CONFLICT.value,
            "transition_rules": [r_c1.model_dump(mode="json"), r_c2.model_dump(mode="json")],
            "initial_events": [
                SimulationEvent(event_type="clash", target_component_uid="x", occurred_at_ms=Decimal("0")).model_dump(mode="json")
            ],
        },
    )
    assert err_http.status_code == 201, err_http.text
    err_body = err_http.json()
    assert err_body["status"] == "ERROR"
    assert err_body["completeness_status"] == "ERROR"
    assert err_body["error_detail"] and "SemanticConflictError" in err_body["error_detail"]

    # REV-09: discrete_events max_waves_per_timestamp preserves partial progress AND emits WAVE_LIMIT_REACHED
    zero_loop_rule = TransitionRule(
        rule_id="wave-loop",
        version="1.0.0",
        name="Zero-delay self emission",
        trigger_event_types=("ping",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
        secondary_events=(SecondaryEventTemplate(event_type="ping", target_mode="same_component"),),
    )
    wave_res = rt.execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=w1,
            transition_rules=(zero_loop_rule,),
            initial_events=(SimulationEvent(event_type="ping", target_component_uid="x", occurred_at_ms=Decimal("0")),),
            limits=ResourceLimits(max_waves_per_timestamp=3, max_events=100),
        )
    )
    assert wave_res.status == "PARTIAL_LIMIT_EXCEEDED"
    assert wave_res.termination_status == TerminationStatus.WAVE_LIMIT_REACHED
    assert wave_res.steps_executed >= 2
    assert wave_res.events_processed >= 2
    assert wave_res.final_component_states["x"].availability == AvailabilityState.DEGRADED


@pytest.mark.regression
def test_rev11_rev12_rev16_rev17_rev20_world_copy_metric_envelope_policies_and_validators():
    """REV-11/12/16/17/20: model_copy resets index, read-only eval views, VALUE!=0, 3VL propagation policies, strict capability status."""
    from pydantic import ValidationError
    from app.domain.sim_engine.propagation import PropagationEngine
    from app.domain.validation import _build_cached_field_validator, _build_cached_validator, get_cached_schema_validator

    # REV-11: model_copy(update=...) invalidates _cached_index; eval dicts are read-only MappingProxyType
    w_rel = SimulationWorldState.from_components(
        [_snap("a"), _snap("b")],
        relationships=[RelationshipSnapshot(relationship_id="e1", source_uid="a", target_uid="b", type_key="REQUIRES")],
    )
    assert len(w_rel.outgoing_relationships("a")) == 1
    eval_views = w_rel.get_index().outgoing_eval_dicts("a")
    with pytest.raises(TypeError):
        eval_views[0]["type_key"] = "TAMPERED"  # type: ignore[index]
    w_copy = w_rel.model_copy(update={"relationships": ()})
    assert w_copy.outgoing_relationships("a") == ()

    # REV-12: TypedMetricEnvelope rejects presence=VALUE with value=0
    with pytest.raises(ValidationError):
        TypedMetricEnvelope.model_validate_json('{"presence": "value", "value": "0", "unit": "count"}')
    z_env = TypedMetricEnvelope.model_validate_json('{"presence": "zero", "value": "0", "unit": "count"}')
    assert z_env.presence == DataPresenceState.ZERO and z_env.value == Decimal("0")

    # REV-16: PropagationEngine unknown_data_policy branches on AUTHENTICATES_VIA with unknown fail_closed
    w_auth = SimulationWorldState.from_components(
        [_snap("idp", availability=AvailabilityState.UNAVAILABLE), _snap("svc")],
        relationships=[
            RelationshipSnapshot(
                relationship_id="auth1",
                source_uid="svc",
                target_uid="idp",
                type_key="AUTHENTICATES_VIA",
                properties={},
            )
        ],
    )
    res_pess = PropagationEngine(unknown_data_policy=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED).propagate(
        w_auth, initial_trigger_uids=("idp",), event_class=EventClass.AVAILABILITY_LOSS
    )
    res_cons = PropagationEngine(unknown_data_policy=UnknownDataPolicy.CONSERVATIVE_INDETERMINATE).propagate(
        w_auth, initial_trigger_uids=("idp",), event_class=EventClass.AVAILABILITY_LOSS
    )
    assert res_pess.final_world.components["svc"].state.availability == AvailabilityState.UNAVAILABLE
    assert res_cons.final_world.components["svc"].state.availability == AvailabilityState.OPERATIONAL

    # REV-17: CapabilitySet.with_status & ComponentState.with_updates reject non-str object with matching __str__
    class _FakeStatus:
        def __str__(self) -> str:
            return "available"

    cs = CapabilitySet()
    with pytest.raises(ValueError):
        cs.with_status("read", _FakeStatus())  # type: ignore[arg-type]
    st = _snap("c1").state
    with pytest.raises(ValueError):
        st.with_updates(capabilities={"read": _FakeStatus()})  # type: ignore[dict-item]

    # REV-20: Field sub-schema cache is separate from component schema cache
    _build_cached_validator.cache_clear()
    _build_cached_field_validator.cache_clear()
    s1 = {"type": "object", "additionalProperties": False, "properties": {"k": {"type": "string"}}}
    v1 = get_cached_schema_validator(s1, cache_tag=("comp", "demo", 1))
    v2 = get_cached_schema_validator(s1, cache_tag=("comp", "demo", 1))
    assert v1 is v2
    assert _build_cached_validator.cache_info().currsize == 1
    assert _build_cached_field_validator.cache_info().currsize == 0


@pytest.mark.regression
def test_new01_rule_fingerprint_cyclic_gc_no_deadlock_and_type_parity():
    """NEW-01 (P0) & REV-15: lock-free weakref eviction never deadlocks under cyclic GC; 9/9 types stay distinct."""
    import gc
    import threading
    from app.domain.sim_engine.rule_ir import (
        _RULE_FP_BY_ID,
        canonical_typed_sha256,
        compute_rule_fingerprint,
    )

    # 1. Verify all 9 canonical types produce strictly distinct digests
    nine_values: list[Any] = [
        Decimal("10"),
        Decimal("10.0"),
        "10",
        10,
        True,
        1,
        10.0,
        AvailabilityState.OPERATIONAL,
        ["Decimal", "10"],
    ]
    digests = [canonical_typed_sha256(v) for v in nine_values]
    assert len(set(digests)) == len(nine_values), "Expected 9/9 distinct type-preserving digests"

    # Nested dict key-order invariance & set order invariance
    assert canonical_typed_sha256({"b": 1, "a": {"y": 2, "x": 3}}) == canonical_typed_sha256(
        {"a": {"x": 3, "y": 2}, "b": 1}
    )
    assert canonical_typed_sha256({1, 2, 3}) == canonical_typed_sha256({3, 1, 2})

    # 2. Deterministic cyclic-GC stress test (would deadlock CPython 3.12 with non-reentrant _RULE_FP_LOCK)
    clear_rule_ir_cache()
    assert len(_RULE_FP_BY_ID) == 0
    errors: list[BaseException] = []
    old_thresh = gc.get_threshold()

    def _stress_worker(worker_id: int) -> None:
        try:
            for i in range(80):
                rule = TransitionRule(
                    rule_id=f"gc-stress-{worker_id}-{i}",
                    version="1.0.0",
                    name="GC Stress",
                    trigger_event_types=("tick",),
                    direct_effects=(SetPropertyEffect(property_key="v", expression=LiteralScalarExpr(value=i)),),
                )
                # Build reference cycle referencing rule so cyclic GC (not refcount=0) frees it and fires _evict
                cycle: list[Any] = [rule]
                cycle.append(cycle)
                fp = compute_rule_fingerprint(rule)
                assert len(fp) == 64
                del rule, cycle
                if i % 4 == 0:
                    gc.collect()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    gc.set_threshold(1, 1, 1)
    try:
        threads = [threading.Thread(target=_stress_worker, args=(tid,), daemon=True) for tid in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            assert not t.is_alive(), "Deadlock detected in compute_rule_fingerprint under cyclic GC!"
    finally:
        gc.set_threshold(*old_thresh)
        gc.collect()

    assert not errors, f"Worker error during GC stress: {errors}"

    # Trigger eviction drain via a fresh rule, then verify clear_rule_ir_cache() resets _RULE_FP_BY_ID (REV-15)
    probe = TransitionRule(
        rule_id="gc-probe",
        version="1.0.0",
        name="Probe",
        trigger_event_types=("tick",),
        direct_effects=(SetPropertyEffect(property_key="ok", expression=LiteralScalarExpr(value=1)),),
    )
    assert len(compute_rule_fingerprint(probe)) == 64
    assert len(_RULE_FP_BY_ID) >= 1
    clear_rule_ir_cache()
    assert len(_RULE_FP_BY_ID) == 0


@pytest.mark.regression
def test_new02_new03_new05_new06_new07_new09_new10_remediation_regressions(client, monkeypatch):
    """Regressions for NEW-02, NEW-03, NEW-05, NEW-06, NEW-07, NEW-09, and NEW-10."""
    from types import MappingProxyType
    from app.api.v1 import simulations as sim_routes
    from app.domain.sim_engine.ast_dsl import EvaluationContext
    from app.domain.sim_engine.resilience import (
        DependencyGroupSpec,
        DependencyOperator,
        FailoverContract,
        FailureDomainKind,
        FailureDomainSpec,
    )
    from app.domain.sim_engine.rules import ConditionalEffect, RuleApplicability, SecondaryEventTemplate
    from app.persistence.models import SimulationExecution
    from sqlalchemy import select

    # --- NEW-05: compute_result_digest distinguishes delta applied_at_ms timestamps ---
    rt = SimulationRuntime()
    w_ts = SimulationWorldState.from_components([_snap("a")])
    r_set = TransitionRule(
        rule_id="set-ts",
        version="1.0.0",
        name="Set prop",
        trigger_event_types=("apply",),
        direct_effects=(SetPropertyEffect(property_key="p", expression=LiteralScalarExpr(value=42)),),
    )
    ev_t100 = (
        SimulationEvent(event_type="apply", target_component_uid="a", occurred_at_ms=Decimal("100")),
        SimulationEvent(event_type="noop", target_component_uid="a", occurred_at_ms=Decimal("500")),
    )
    ev_t200 = (
        SimulationEvent(event_type="apply", target_component_uid="a", occurred_at_ms=Decimal("200")),
        SimulationEvent(event_type="noop", target_component_uid="a", occurred_at_ms=Decimal("500")),
    )
    res_t100 = rt.execute(
        ComputeExecutionRequest(mode="discrete_events", world=w_ts, transition_rules=(r_set,), initial_events=ev_t100)
    )
    res_t200 = rt.execute(
        ComputeExecutionRequest(mode="discrete_events", world=w_ts, transition_rules=(r_set,), initial_events=ev_t200)
    )
    assert res_t100.result_digest != res_t200.result_digest

    # --- NEW-06: EvaluationContext with read-only cached views supports JSON, model_dump, and deepcopy ---
    w_ctx = SimulationWorldState.from_components(
        [_snap("a"), _snap("b")],
        relationships=[
            RelationshipSnapshot(
                relationship_id="e1",
                source_uid="a",
                target_uid="b",
                type_key="REQUIRES",
                properties={"nested": {"k": "v"}, "tags": ["x"]},
            )
        ],
    )
    ctx = w_ctx.build_eval_context("a")
    with pytest.raises(TypeError):
        ctx.outgoing_relationships[0]["type_key"] = "TAMPERED"  # type: ignore[index]
    with pytest.raises(TypeError):
        ctx.outgoing_relationships[0]["properties"]["nested"]["k"] = "TAMPERED"
    dumped_ctx = ctx.model_dump(mode="json")
    assert dumped_ctx["outgoing_relationships"][0]["type_key"] == "REQUIRES"
    assert json.loads(ctx.model_dump_json())["outgoing_relationships"][0]["properties"]["nested"]["k"] == "v"
    assert json.loads(json.dumps(ctx.outgoing_relationships))[0]["target_uid"] == "b"
    deep_ctx = copy.deepcopy(ctx)
    deep_ctx.outgoing_relationships[0]["type_key"] = "MUTATED_COPY"  # type: ignore[index]
    assert ctx.outgoing_relationships[0]["type_key"] == "REQUIRES"

    # Even manually constructed EvaluationContext with MappingProxyType serializes & deep-copies cleanly
    proxy_ctx = EvaluationContext(
        component_state=_snap("a").state,
        active_relationship=MappingProxyType({"type_key": "REQUIRES", "nested": MappingProxyType({"x": 1})}),
        outgoing_relationships=(MappingProxyType({"id": "e1"}),),
    )
    assert proxy_ctx.model_dump(mode="json")["active_relationship"]["nested"]["x"] == 1
    assert json.loads(proxy_ctx.model_dump_json())["outgoing_relationships"][0]["id"] == "e1"
    assert copy.deepcopy(proxy_ctx).active_relationship["type_key"] == "REQUIRES"  # type: ignore[index]

    # --- Setup project, twin, snapshot with 75-char Node.ids (>36 and >64, <=80) ---
    long_db = "db-" + ("d" * 72)  # 75 chars
    long_api = "api-" + ("a" * 71)  # 75 chars
    long_web = "web-" + ("w" * 71)  # 75 chars
    assert len(long_db) == 75 and len(long_api) == 75 and len(long_web) == 75

    p = client.post("/api/v1/projects", json={"name": "NewFindingsProj"}).json()
    e = client.post(f"/api/v1/projects/{p['id']}/environments", json={"name": "PROD"}).json()
    t = client.post(f"/api/v1/environments/{e['id']}/twins", json={"name": "LongIdTwin"}).json()
    assert (
        client.put(
            f"/api/v1/twins/{t['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [
                    {"id": long_web, "name": "Web75", "type_key": "nginx", "type_version": 1, "properties": {}},
                    {"id": long_api, "name": "Api75", "type_key": "fastapi", "type_version": 1, "properties": {}},
                    {"id": long_db, "name": "Db75", "type_key": "postgresql", "type_version": 1, "properties": {}},
                ],
                "relationships": [
                    {"id": "r-wa", "source": long_web, "target": long_api, "type_key": "ROUTES_TO", "properties": {}},
                    {"id": "r-ad", "source": long_api, "target": long_db, "type_key": "REQUIRES", "properties": {}},
                ],
            },
        ).status_code
        == 200
    )
    snap_id = client.post(f"/api/v1/twins/{t['id']}/snapshots", json={"name": "snap-75"}).json()["id"]

    # --- NEW-02 & NEW-07: explicit_domains + dependency_groups + failover_contracts with 75-char Node.id ---
    dom_payload = FailureDomainSpec(
        domain_id="fd.rack.01",
        name="Shared Rack",
        kind=FailureDomainKind.RACK,
        member_component_uids=(long_db, long_api),
    ).model_dump(mode="json")
    dep_payload = DependencyGroupSpec(
        group_id="dg.web",
        consumer_uid=long_web,
        operator=DependencyOperator.ALL,
        member_uids=(long_api,),
    ).model_dump(mode="json")
    fo_payload = FailoverContract(
        primary_uid=long_api,
        standby_uid=long_web,
        failover_mechanism_works=False,
    ).model_dump(mode="json")

    for src_field in ({"twin_id": t["id"]}, {"snapshot_id": snap_id}):
        dom_res = client.post(
            f"/api/v1/projects/{p['id']}/simulations/execute",
            json={
                **src_field,
                "mode": "propagation",
                "initial_trigger_uids": [long_db],
                "explicit_domains": [dom_payload],
                "dependency_groups": [dep_payload],
                "failover_contracts": [fo_payload],
            },
        )
        assert dom_res.status_code == 201, dom_res.text
        dom_body = dom_res.json()
        assert dom_body["status"] == "COMPLETED"
        assert len(dom_body["affected_component_uids"]) >= 2

    # --- NEW-07: transition_rules & initial_events with 75-char Node.ids remap & fire properly ---
    rule_long = TransitionRule(
        rule_id="rule-long-75",
        version="1.0.0",
        name="Long UID rule",
        trigger_event_types=("trigger_long",),
        applicability=RuleApplicability(component_uids=(long_db,)),
        direct_effects=(
            SetPropertyEffect(
                property_key="hit_direct",
                expression=LiteralScalarExpr(value=True),
                target_component_uid=long_api,
            ),
        ),
        conditional_effects=(
            ConditionalEffect(
                condition=ConstCondition(value=TriState.TRUE),
                effects=(
                    SetPropertyEffect(
                        property_key="hit_cond",
                        expression=LiteralScalarExpr(value=1),
                        target_component_uid=long_web,
                    ),
                ),
            ),
        ),
        secondary_events=(
            SecondaryEventTemplate(
                event_type="followup_long",
                target_mode="explicit",
                target_component_uid=long_web,
            ),
        ),
    )
    ev_long = SimulationEvent(
        event_type="trigger_long",
        target_component_uid=long_db,
        source_component_uid=long_api,
        occurred_at_ms=Decimal("0"),
    )
    ev_exec = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "twin_id": t["id"],
            "mode": "discrete_events",
            "transition_rules": [rule_long.model_dump(mode="json")],
            "initial_events": [ev_long.model_dump(mode="json")],
        },
    )
    assert ev_exec.status_code == 201, ev_exec.text
    ev_body = ev_exec.json()
    assert ev_body["status"] == "COMPLETED"
    assert ev_body["deltas_count"] == 2
    assert len(ev_body["affected_component_uids"]) == 2

    # Verify default event_id was recomputed to canonical UID (not raw 75-char Node.id)
    with SessionLocal() as db:
        ev_row = db.scalar(select(SimulationExecution).where(SimulationExecution.id == ev_body["execution_id"]))
        assert ev_row is not None
        persisted_ev = ev_row.request_json["initial_events"][0]
        assert len(persisted_ev["target_component_uid"]) <= 36
        assert persisted_ev["event_id"] != ev_long.event_id

    # --- NEW-03: dedup_ref keyed by (project_id, cache_key) preserves differing ResourceLimits on /replay ---
    run_lim50 = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "twin_id": t["id"],
            "mode": "propagation",
            "initial_trigger_uids": [long_db],
            "limits": {"max_steps": 50},
        },
    )
    assert run_lim50.status_code == 201, run_lim50.text
    assert run_lim50.json()["status"] == "COMPLETED"

    run_lim1 = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "twin_id": t["id"],
            "mode": "propagation",
            "initial_trigger_uids": [long_db],
            "limits": {"max_steps": 1},
        },
    )
    assert run_lim1.status_code == 201, run_lim1.text
    lim1_body = run_lim1.json()
    assert lim1_body["status"] == "PARTIAL_LIMIT_EXCEEDED"
    assert lim1_body["cache_key"] != run_lim50.json()["cache_key"]

    replay_lim1 = client.post(f"/api/v1/projects/{p['id']}/simulations/executions/{lim1_body['execution_id']}/replay")
    assert replay_lim1.status_code == 200, replay_lim1.text
    assert replay_lim1.json()["reproducible"] is True
    assert replay_lim1.json()["result"]["status"] == "PARTIAL_LIMIT_EXCEEDED"

    # Identical repeat of max_steps=1 DOES deduplicate via dedup_ref and replays reproducibly
    run_lim1_dup = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={
            "twin_id": t["id"],
            "mode": "propagation",
            "initial_trigger_uids": [long_db],
            "limits": {"max_steps": 1},
        },
    )
    assert run_lim1_dup.status_code == 201
    dup_id = run_lim1_dup.json()["execution_id"]
    with SessionLocal() as db:
        dup_row = db.scalar(select(SimulationExecution).where(SimulationExecution.id == dup_id))
        assert dup_row is not None
        assert dup_row.request_json.get("_storage") == "dedup_ref"
        assert dup_row.request_json.get("ref_execution_id") == lim1_body["execution_id"]
    replay_dup = client.post(f"/api/v1/projects/{p['id']}/simulations/executions/{dup_id}/replay")
    assert replay_dup.status_code == 200 and replay_dup.json()["reproducible"] is True

    # --- NEW-09: /replay enforces current server-side sync caps ---
    monkeypatch.setenv("INFRATWIN_SIM_SYNC_MAX_STEPS", "10")
    replay_capped = client.post(
        f"/api/v1/projects/{p['id']}/simulations/executions/{run_lim50.json()['execution_id']}/replay"
    )
    assert replay_capped.status_code == 422
    assert "max_steps" in replay_capped.json()["detail"]
    monkeypatch.delenv("INFRATWIN_SIM_SYNC_MAX_STEPS", raising=False)

    # --- NEW-10: read_model ValidationError / ValueError inside twin execute converts cleanly to 422 ---
    monkeypatch.setattr(sim_routes, "read_model", lambda _db, _tid: (_ for _ in ()).throw(ValueError("corrupt row")))
    corrupt_res = client.post(
        f"/api/v1/projects/{p['id']}/simulations/execute",
        json={"twin_id": t["id"], "mode": "propagation"},
    )
    assert corrupt_res.status_code == 422
    assert "corrupt row" in corrupt_res.json()["detail"]


@pytest.mark.regression
def test_final_review_p2_p3_strict_affected_lossless_input_digest_and_tuple_freeze():
    """Verify P2/P3 final-review fixes: bool/int affected_component_uids, lossless input_digest, tuple freeze."""
    from app.domain.sim_engine.compute_contracts import prepare_execution_plan

    # 1. P2: affected_component_uids strictly distinguishes bool True vs int 1 in component properties
    w_bool_int = SimulationWorldState.from_components([_snap("a", props={"flag": 1})])
    r_bool = TransitionRule(
        rule_id="set-flag-bool",
        version="1.0.0",
        name="Set bool flag",
        trigger_event_types=("flip",),
        direct_effects=(SetPropertyEffect(property_key="flag", expression=LiteralScalarExpr(value=True)),),
    )
    ev_flip = (SimulationEvent(event_type="flip", target_component_uid="a", occurred_at_ms=Decimal("0")),)
    rt = SimulationRuntime()
    res_flip = rt.execute(
        ComputeExecutionRequest(
            mode="discrete_events",
            world=w_bool_int,
            transition_rules=(r_bool,),
            initial_events=ev_flip,
        )
    )
    assert res_flip.status == "COMPLETED"
    assert res_flip.deltas_count == 1
    assert res_flip.affected_component_uids == ("a",)
    assert res_flip.metrics["affected_components"].value == Decimal("1")

    # 2. P2: prepare_execution_plan input_digest & cache_key preserve exact types (Decimal vs str vs int vs bool vs float)
    typed_worlds = [
        SimulationWorldState.from_components([_snap("a", props={"v": val})])
        for val in (Decimal("10"), Decimal("10.0"), "10", 10, True, 1, 10.0)
    ]
    input_digests = []
    cache_keys = []
    for tw in typed_worlds:
        req = ComputeExecutionRequest(mode="propagation", world=tw, initial_trigger_uids=("a",))
        plan = prepare_execution_plan(req)
        input_digests.append(plan.input_digest)
        cache_keys.append(rt.execute(plan).manifest.cache_key())
    assert len(set(input_digests)) == len(typed_worlds), "input_digest collided across distinct Python types"
    assert len(set(cache_keys)) == len(typed_worlds), "cache_key collided across distinct Python types"

    # 3. P3: _freeze_read_only recursively freezes dicts nested inside tuples on RelationshipSnapshot
    w_tup = SimulationWorldState.from_components(
        [_snap("a"), _snap("b")],
        relationships=[
            RelationshipSnapshot(
                relationship_id="e-tup",
                source_uid="a",
                target_uid="b",
                type_key="REQUIRES",
                properties={"items": ({"nested": "ok"},)},
            )
        ],
    )
    rel_view = w_tup.get_index().outgoing_eval_dicts("a")[0]
    assert isinstance(rel_view["properties"]["items"], tuple)
    with pytest.raises(TypeError):
        rel_view["properties"]["items"][0]["nested"] = "TAMPERED"


@pytest.mark.regression
def test_get_process_rss_bytes_concurrent_platform_safety():
    """H3 regression: _get_process_rss_bytes uses 64-bit safe Win32 ctypes handles and works concurrently."""
    import sys
    from app.domain.sim_engine.runtime import _get_process_rss_bytes

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _i: _get_process_rss_bytes(), range(32)))

    if sys.platform.startswith("linux") or sys.platform == "win32":
        assert all(isinstance(r, int) and r > 0 for r in results), f"Expected positive RSS ints, got {results[:4]}"
