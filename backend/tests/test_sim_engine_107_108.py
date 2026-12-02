"""Comprehensive unit, security, and Hypothesis property tests for INFRA-107 and INFRA-108 (SIM-ENG-01..10)."""
from __future__ import annotations

import copy
from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from app.domain.semantics.component_state import (
    ALL_STATE_DIMENSIONS,
    DIMENSION_ENUM_MAP,
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConfidentialityState,
    ConnectivityState,
    DataState,
    ExecutionState,
    IntegrityState,
    RecoveryState,
    ReplicationState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import EventClass, PropagationOutcome
from app.domain.semantics.units import (
    IncompatibleUnitError,
    InvalidQuantityValueError,
    QuantityDivisionByZeroError,
    QuantityOverflowError,
    UnknownUnitError,
)
from app.domain.semantics.unknown_logic import (
    RuleEvaluationStatus,
    TriState,
    UnknownDataPolicy,
    tri_and,
    tri_not,
    tri_or,
)
from app.domain.sim_engine import (
    CAPABILITY_SEVERITY_RANK,
    CONDITION_EXPR_ADAPTER,
    DIMENSION_SEVERITY_RANK,
    MAX_AST_DEPTH,
    MAX_AST_NODES,
    ActorContext,
    AdjustQuantityEffect,
    AllCondition,
    AnyCondition,
    ArithBinaryExpr,
    AstEvaluationError,
    AstValidationError,
    ClampExpr,
    CompareCondition,
    ComponentSnapshot,
    ConditionalEffect,
    ConflictPolicy,
    ConstCondition,
    ControlActiveCondition,
    ControlConditionSpec,
    ControlRecord,
    ConvertUnitExpr,
    DeterministicEventQueue,
    EffectApplicationError,
    FieldRefExpr,
    HasCapabilityCondition,
    LiteralQuantityExpr,
    LiteralScalarExpr,
    MembershipCondition,
    NotCondition,
    PresenceCondition,
    RelationshipCondition,
    RelationshipSnapshot,
    RuleApplicability,
    RuleType,
    SecondaryEventTemplate,
    SemanticConflictError,
    SetCapabilityEffect,
    SetDimensionEffect,
    SetPropertyEffect,
    SetQuantityEffect,
    SimulationClock,
    SimulationClockError,
    SimulationEngine,
    SimulationEvent,
    SimulationLimitError,
    SimulationMode,
    SimulationModeError,
    SimulationWorldState,
    TransitionRule,
    condition_from_json,
    condition_from_yaml,
    condition_to_json,
    condition_to_yaml,
    evaluate_condition,
    evaluate_transition_rule,
    evaluate_value_expr,
    event_sort_key,
    execute_single_rule,
    validate_dsl_path,
)


def _make_component(
    uid: str,
    type_key: str = "service",
    *,
    category: str = "Application",
    tags: tuple[str, ...] = (),
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    execution: ExecutionState = ExecutionState.RUNNING,
    security: SecurityState = SecurityState.TRUSTED,
    confidentiality: ConfidentialityState = ConfidentialityState.INTACT,
    integrity: IntegrityState = IntegrityState.INTACT,
    connectivity: ConnectivityState = ConnectivityState.REACHABLE,
    data: DataState = DataState.CONSISTENT,
    replication: ReplicationState = ReplicationState.IN_SYNC,
    recovery: RecoveryState = RecoveryState.READY,
    capabilities: dict[str, CapabilityStatus] | None = None,
    properties: dict[str, object] | None = None,
    quantities: dict[str, QuantityValue] | None = None,
    controls: dict[str, ControlRecord] | None = None,
) -> ComponentSnapshot:
    state = ComponentState(
        component_uid=uid,
        type_key=type_key,
        availability=availability,
        execution=execution,
        security=security,
        confidentiality=confidentiality,
        integrity=integrity,
        connectivity=connectivity,
        data=data,
        replication=replication,
        recovery=recovery,
        capabilities=CapabilitySet(statuses=capabilities or {}),
    )
    return ComponentSnapshot(
        state=state,
        category=category,
        tags=tags,
        properties=dict(properties or {}),
        quantities=dict(quantities or {}),
        controls=dict(controls or {}),
    )


# ---------------------------------------------------------------------------
# INFRA-107 / SIM-ENG-03,04: Kleene 3VL truth tables & algebraic laws
# ---------------------------------------------------------------------------


def test_kleene_3vl_exhaustive_truth_tables() -> None:
    world = SimulationWorldState.from_components([_make_component("app-1")])
    ctx = world.build_eval_context("app-1")

    expected_and = {
        (TriState.TRUE, TriState.TRUE): TriState.TRUE,
        (TriState.TRUE, TriState.FALSE): TriState.FALSE,
        (TriState.TRUE, TriState.UNKNOWN): TriState.UNKNOWN,
        (TriState.FALSE, TriState.TRUE): TriState.FALSE,
        (TriState.FALSE, TriState.FALSE): TriState.FALSE,
        (TriState.FALSE, TriState.UNKNOWN): TriState.FALSE,
        (TriState.UNKNOWN, TriState.TRUE): TriState.UNKNOWN,
        (TriState.UNKNOWN, TriState.FALSE): TriState.FALSE,
        (TriState.UNKNOWN, TriState.UNKNOWN): TriState.UNKNOWN,
    }
    expected_or = {
        (TriState.TRUE, TriState.TRUE): TriState.TRUE,
        (TriState.TRUE, TriState.FALSE): TriState.TRUE,
        (TriState.TRUE, TriState.UNKNOWN): TriState.TRUE,
        (TriState.FALSE, TriState.TRUE): TriState.TRUE,
        (TriState.FALSE, TriState.FALSE): TriState.FALSE,
        (TriState.FALSE, TriState.UNKNOWN): TriState.UNKNOWN,
        (TriState.UNKNOWN, TriState.TRUE): TriState.TRUE,
        (TriState.UNKNOWN, TriState.FALSE): TriState.UNKNOWN,
        (TriState.UNKNOWN, TriState.UNKNOWN): TriState.UNKNOWN,
    }
    expected_not = {
        TriState.TRUE: TriState.FALSE,
        TriState.FALSE: TriState.TRUE,
        TriState.UNKNOWN: TriState.UNKNOWN,
    }

    for (a, b), expected in expected_and.items():
        expr = AllCondition(children=(ConstCondition(value=a), ConstCondition(value=b)))
        assert evaluate_condition(expr, ctx).truth == expected

    for (a, b), expected in expected_or.items():
        expr = AnyCondition(children=(ConstCondition(value=a), ConstCondition(value=b)))
        assert evaluate_condition(expr, ctx).truth == expected

    for a, expected in expected_not.items():
        expr = NotCondition(child=ConstCondition(value=a))
        assert evaluate_condition(expr, ctx).truth == expected


@settings(max_examples=80)
@given(
    a=st.sampled_from(list(TriState)),
    b=st.sampled_from(list(TriState)),
    c=st.sampled_from(list(TriState)),
)
def test_kleene_3vl_algebraic_properties_hypothesis(
    a: TriState, b: TriState, c: TriState
) -> None:
    world = SimulationWorldState.from_components([_make_component("node-1")])
    ctx = world.build_eval_context("node-1")

    ca, cb, cc = ConstCondition(value=a), ConstCondition(value=b), ConstCondition(value=c)

    # Commutativity
    assert evaluate_condition(AllCondition(children=(ca, cb)), ctx).truth == evaluate_condition(
        AllCondition(children=(cb, ca)), ctx
    ).truth
    assert evaluate_condition(AnyCondition(children=(ca, cb)), ctx).truth == evaluate_condition(
        AnyCondition(children=(cb, ca)), ctx
    ).truth

    # Associativity
    and_left = AllCondition(children=(AllCondition(children=(ca, cb)), cc))
    and_right = AllCondition(children=(ca, AllCondition(children=(cb, cc))))
    assert evaluate_condition(and_left, ctx).truth == evaluate_condition(and_right, ctx).truth

    # Involution: NOT(NOT(a)) == a
    assert evaluate_condition(NotCondition(child=NotCondition(child=ca)), ctx).truth == a

    # De Morgan laws in Kleene 3VL
    lhs_dm1 = NotCondition(child=AllCondition(children=(ca, cb)))
    rhs_dm1 = AnyCondition(children=(NotCondition(child=ca), NotCondition(child=cb)))
    assert evaluate_condition(lhs_dm1, ctx).truth == evaluate_condition(rhs_dm1, ctx).truth
    assert evaluate_condition(lhs_dm1, ctx).truth == tri_not(tri_and(a, b))

    lhs_dm2 = NotCondition(child=AnyCondition(children=(ca, cb)))
    rhs_dm2 = AllCondition(children=(NotCondition(child=ca), NotCondition(child=cb)))
    assert evaluate_condition(lhs_dm2, ctx).truth == evaluate_condition(rhs_dm2, ctx).truth
    assert evaluate_condition(lhs_dm2, ctx).truth == tri_not(tri_or(a, b))


def test_kleene_3vl_missing_inputs_propagation() -> None:
    world = SimulationWorldState.from_components(
        [_make_component("app-1", properties={"exposed": False})]
    )
    ctx = world.build_eval_context("app-1")

    # FALSE AND UNKNOWN -> decisive FALSE with no unresolved missing inputs
    decisive = AllCondition(
        children=(
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.properties.exposed"),
                right=LiteralScalarExpr(value=True),
            ),
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.properties.patch_level"),
                right=LiteralScalarExpr(value="unpatched"),
            ),
        )
    )
    res_dec = evaluate_condition(decisive, ctx)
    assert res_dec.truth == TriState.FALSE
    assert res_dec.missing_inputs == ()

    # TRUE AND UNKNOWN -> UNKNOWN with exact missing input path
    ambiguous = AllCondition(
        children=(
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.properties.exposed"),
                right=LiteralScalarExpr(value=False),
            ),
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.properties.patch_level"),
                right=LiteralScalarExpr(value="unpatched"),
            ),
        )
    )
    res_amb = evaluate_condition(ambiguous, ctx)
    assert res_amb.truth == TriState.UNKNOWN
    assert res_amb.missing_inputs == ("component.properties.patch_level",)


# ---------------------------------------------------------------------------
# INFRA-107 / SIM-ENG-02: AST security, static limits, units, serialization
# ---------------------------------------------------------------------------


def test_ast_rejects_disallowed_operators_code_and_unsafe_paths() -> None:
    # Arbitrary / unsafe operator rejected by discriminated union
    with pytest.raises(ValidationError):
        CONDITION_EXPR_ADAPTER.validate_python(
            {"op": "eval", "code": "__import__('os').system('id')"}
        )

    with pytest.raises(ValidationError):
        CONDITION_EXPR_ADAPTER.validate_python({"op": "regex", "pattern": "(a+)+$"})

    # Unsafe paths blocked before execution
    bad_paths = [
        "",
        "os.system",
        "__builtins__.eval",
        "component.__class__",
        "component.properties.__globals__",
        "component.state.nonexistent_dim",
        "component.properties.bad\x00key",
        "component.properties.a.b.c.d.e.f",
        "component.properties.foo;DROP TABLE",
        "component.uid.extra",
        "controls.waf_1.secret",
    ]
    for path in bad_paths:
        with pytest.raises((AstValidationError, ValidationError)):
            validate_dsl_path(path)
        with pytest.raises((AstValidationError, ValidationError)):
            FieldRefExpr(path=path)


def test_ast_rejects_excessive_depth_and_node_count() -> None:
    # Depth exceeding MAX_AST_DEPTH (12)
    expr: object = ConstCondition(value=TriState.TRUE)
    for _ in range(MAX_AST_DEPTH - 1):
        expr = NotCondition(child=expr)  # type: ignore[arg-type]
    assert isinstance(expr, NotCondition)

    with pytest.raises((AstValidationError, ValidationError)):
        NotCondition(child=expr)

    # Node count exceeding MAX_AST_NODES (128):
    # Each CompareCondition has 3 nodes (compare + left + right); 45 children = 1 + 45*3 = 136 > 128
    many_children = tuple(
        CompareCondition(
            op="eq",
            left=LiteralScalarExpr(value=i),
            right=LiteralScalarExpr(value=i),
        )
        for i in range(45)
    )
    with pytest.raises((AstValidationError, ValidationError)):
        AllCondition(children=many_children)
    assert MAX_AST_NODES == 128


def test_ast_numeric_safety_nan_inf_div0_overflow_and_units() -> None:
    world = SimulationWorldState.from_components(
        [
            _make_component(
                "db-1",
                quantities={
                    "latency": QuantityValue.known(1000, "ms"),
                    "memory": QuantityValue.known(1, "GiB"),
                    "temp": QuantityValue.known(0, "C"),
                    "unknown_latency": QuantityValue.unknown("ms"),
                },
            )
        ]
    )
    ctx = world.build_eval_context("db-1")

    # Reject NaN, Infinity, overflow, unknown unit, boolean quantity
    for bad_val in (float("nan"), float("inf"), float("-inf"), Decimal("1e35")):
        with pytest.raises((InvalidQuantityValueError, QuantityOverflowError, ValidationError)):
            LiteralScalarExpr(value=bad_val)
        with pytest.raises((InvalidQuantityValueError, QuantityOverflowError, ValidationError)):
            LiteralQuantityExpr(value=bad_val, unit="ms")  # type: ignore[arg-type]

    with pytest.raises((UnknownUnitError, ValidationError)):
        LiteralQuantityExpr(value=10, unit="furlongs")

    with pytest.raises((InvalidQuantityValueError, ValidationError)):
        LiteralQuantityExpr(value=True, unit="ms")  # type: ignore[arg-type]

    # Exact unit-aware comparisons: 1000 ms == 1 s, 1 GiB > 1 GB, 0 C == 32 F
    assert (
        evaluate_condition(
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.quantities.latency"),
                right=LiteralQuantityExpr(value=1, unit="s"),
            ),
            ctx,
        ).truth
        == TriState.TRUE
    )
    assert (
        evaluate_condition(
            CompareCondition(
                op="gt",
                left=FieldRefExpr(path="component.quantities.memory"),
                right=LiteralQuantityExpr(value=1, unit="GB"),
            ),
            ctx,
        ).truth
        == TriState.TRUE
    )
    assert (
        evaluate_condition(
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.quantities.temp"),
                right=LiteralQuantityExpr(value=32, unit="F"),
            ),
            ctx,
        ).truth
        == TriState.TRUE
    )

    # Incompatible physical dimensions raise IncompatibleUnitError
    with pytest.raises(IncompatibleUnitError):
        evaluate_condition(
            CompareCondition(
                op="gt",
                left=FieldRefExpr(path="component.quantities.latency"),
                right=LiteralQuantityExpr(value=1, unit="GB"),
            ),
            ctx,
        )

    # Comparing quantity with raw unitless scalar raises IncompatibleUnitError
    with pytest.raises(IncompatibleUnitError):
        evaluate_condition(
            CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.quantities.latency"),
                right=LiteralScalarExpr(value=1000),
            ),
            ctx,
        )

    # Division by zero rejected (even with unknown numerator!)
    with pytest.raises(QuantityDivisionByZeroError):
        evaluate_value_expr(
            ArithBinaryExpr(
                op="div",
                left=FieldRefExpr(path="component.quantities.latency"),
                right=LiteralScalarExpr(value=0),
            ),
            ctx,
        )
    with pytest.raises(QuantityDivisionByZeroError):
        evaluate_value_expr(
            ArithBinaryExpr(
                op="div",
                left=FieldRefExpr(path="component.quantities.unknown_latency"),
                right=LiteralScalarExpr(value=0),
            ),
            ctx,
        )

    # Unknown quantity propagates UNKNOWN, never silently becomes 0
    unk_cmp = evaluate_condition(
        CompareCondition(
            op="gt",
            left=FieldRefExpr(path="component.quantities.unknown_latency"),
            right=LiteralQuantityExpr(value=0, unit="ms"),
        ),
        ctx,
    )
    assert unk_cmp.truth == TriState.UNKNOWN
    assert unk_cmp.missing_inputs == ("component.quantities.unknown_latency",)

    # Convert unit & clamp arithmetic
    conv = evaluate_value_expr(
        ConvertUnitExpr(
            value=FieldRefExpr(path="component.quantities.latency"),
            target_unit="s",
        ),
        ctx,
    )
    assert conv.value == QuantityValue.known(1, "s")

    clamped = evaluate_value_expr(
        ClampExpr(
            value=ArithBinaryExpr(
                op="add",
                left=FieldRefExpr(path="component.quantities.latency"),
                right=LiteralQuantityExpr(value=5, unit="s"),
            ),
            min_value=LiteralQuantityExpr(value=500, unit="ms"),
            max_value=LiteralQuantityExpr(value=3, unit="s"),
        ),
        ctx,
    )
    assert clamped.value == QuantityValue.known(3000, "ms")

    # Strict bool vs int equality distinction (True != 1)
    assert (
        evaluate_condition(
            CompareCondition(
                op="eq",
                left=LiteralScalarExpr(value=True),
                right=LiteralScalarExpr(value=1),
            ),
            ctx,
        ).truth
        == TriState.FALSE
    )

    # Ordered comparison on bool or string raises AstEvaluationError
    with pytest.raises(AstEvaluationError):
        evaluate_condition(
            CompareCondition(
                op="lt",
                left=LiteralScalarExpr(value="abc"),
                right=LiteralScalarExpr(value=10),
            ),
            ctx,
        )


def test_ast_and_transition_rule_json_yaml_round_trip() -> None:
    expr = AllCondition(
        children=(
            CompareCondition(
                op="gte",
                left=FieldRefExpr(path="component.quantities.latency"),
                right=LiteralQuantityExpr(value=250, unit="ms"),
            ),
            NotCondition(
                child=ControlActiveCondition(control_id="waf_main", required_mode="block_prevention")
            ),
            MembershipCondition(
                op="in",
                target=FieldRefExpr(path="component.properties.tier"),
                values=(LiteralScalarExpr(value="prod"), LiteralScalarExpr(value="staging")),
            ),
            PresenceCondition(op="is_known", path="component.properties.owner"),
        )
    )
    assert condition_from_json(condition_to_json(expr)) == expr
    assert condition_from_yaml(condition_to_yaml(expr)) == expr

    rule = TransitionRule(
        rule_id="sec.rce.exploit",
        version="1.2.0",
        name="Remote code execution exploit",
        rule_type=RuleType.SECURITY,
        trigger_event_types=("exploit.attempt",),
        applicability=RuleApplicability(type_keys=("web_app",), required_tags=("internet_facing",)),
        required_properties=("cve_present",),
        required_capabilities=("request_handling",),
        required_actor_capabilities=("network_access",),
        preconditions=expr,
        control_conditions=(
            ControlConditionSpec(
                control_id="waf_main",
                required_mode="block_prevention",
                role="blocked_by_active",
            ),
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),
        ),
        conditional_effects=(
            ConditionalEffect(
                condition=CompareCondition(
                    op="eq",
                    left=FieldRefExpr(path="component.properties.has_secrets"),
                    right=LiteralScalarExpr(value=True),
                ),
                effects=(
                    SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="breached"),
                ),
            ),
        ),
        secondary_events=(
            SecondaryEventTemplate(
                event_type="lateral.move",
                target_mode="outgoing_neighbors",
                relationship_types=("CALLS_API",),
                delay=QuantityValue.known(5, "s"),
            ),
        ),
        effect_delay=QuantityValue.known(100, "ms"),
        effect_duration=QuantityValue.known(10, "min"),
        reversible=True,
        priority=250,
    )
    assert TransitionRule.from_json(rule.to_json()) == rule
    assert TransitionRule.from_yaml(rule.to_yaml()) == rule
    assert rule.to_descriptor().rule_id == "sec.rce.exploit"


# ---------------------------------------------------------------------------
# INFRA-107 / SIM-ENG-01,04,05: 4-status evaluation, zero side effects, isolation
# ---------------------------------------------------------------------------


def test_rule_four_outcomes_policies_detection_only_and_isolation() -> None:
    rule = TransitionRule(
        rule_id="sec.auth.bypass",
        rule_type=RuleType.SECURITY,
        trigger_event_types=("attack.exploit",),
        applicability=RuleApplicability(type_keys=("api_gateway",)),
        required_properties=("auth_strict",),
        preconditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.properties.auth_strict"),
            right=LiteralScalarExpr(value=False),
        ),
        relationship_conditions=(
            RelationshipCondition(
                rel_type="PROTECTED_BY",
                direction="outgoing",
                event_class=EventClass.LATERAL_MOVEMENT,
                expected_outcome=PropagationOutcome.PROPAGATES,
            ),
        ),
        control_conditions=(
            ControlConditionSpec(
                control_id="waf",
                required_mode="block_prevention",
                role="blocked_by_active",
            ),
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),
        ),
        conditional_effects=(
            ConditionalEffect(
                condition=HasCapabilityCondition(
                    subject="actor", capability="exfiltrate", require_status="available"
                ),
                effects=(
                    SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="breached"),
                ),
            ),
        ),
    )

    # 1. NOT_APPLICABLE (wrong type_key)
    world_na = SimulationWorldState.from_components([_make_component("db-1", type_key="database")])
    rep_na = evaluate_transition_rule(
        rule, world_na, "db-1", event_type="attack.exploit", event_id="e1"
    )
    assert rep_na.evaluation.status == RuleEvaluationStatus.NOT_APPLICABLE
    assert rep_na.decision.should_execute is False
    assert rep_na.proposed_writes == ()

    # 2. BLOCKED by active control (WAF block_prevention)
    world_blocked = SimulationWorldState.from_components(
        [
            _make_component(
                "gw-1",
                type_key="api_gateway",
                properties={"auth_strict": False},
                controls={
                    "waf": ControlRecord(
                        control_id="waf", active=TriState.TRUE, mode="block_prevention"
                    )
                },
            ),
            _make_component("waf-1", type_key="waf"),
        ],
        relationships=[
            RelationshipSnapshot(
                relationship_id="r1",
                source_uid="gw-1",
                target_uid="waf-1",
                type_key="PROTECTED_BY",
                properties={"inspection_mode": "detect_only"},
            )
        ],
    )
    rep_blk = evaluate_transition_rule(
        rule, world_blocked, "gw-1", event_type="attack.exploit", event_id="e2"
    )
    assert rep_blk.evaluation.status == RuleEvaluationStatus.BLOCKED
    assert rep_blk.decision.should_execute is False
    assert rep_blk.proposed_writes == ()

    # 3. INDETERMINATE when required property or edge inspection_mode is unknown
    world_unk = SimulationWorldState.from_components(
        [
            _make_component("gw-1", type_key="api_gateway"),
            _make_component("waf-1", type_key="waf"),
        ],
        relationships=[
            RelationshipSnapshot(
                relationship_id="r1",
                source_uid="gw-1",
                target_uid="waf-1",
                type_key="PROTECTED_BY",
                properties={},  # inspection_mode unknown!
            )
        ],
    )
    rep_ind = evaluate_transition_rule(
        rule, world_unk, "gw-1", event_type="attack.exploit", event_id="e3"
    )
    assert rep_ind.evaluation.status == RuleEvaluationStatus.INDETERMINATE
    assert rep_ind.decision.should_execute is False
    assert "component.properties.auth_strict" in rep_ind.evaluation.missing_inputs
    assert "relationship.r1.inspection_mode" in rep_ind.evaluation.missing_inputs

    # Same unknown world under PESSIMISTIC_ASSUME_EXPOSED -> REACHABLE with assumption_applied=True
    rep_pess = evaluate_transition_rule(
        rule,
        world_unk,
        "gw-1",
        event_type="attack.exploit",
        event_id="e3p",
        policy_override=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED,
    )
    assert rep_pess.evaluation.status == RuleEvaluationStatus.REACHABLE
    assert rep_pess.evaluation.assumption_applied is True
    assert rep_pess.decision.should_execute is True

    # Same unknown world under OPTIMISTIC_ASSUME_SAFE -> BLOCKED with assumption_applied=True
    rep_opt = evaluate_transition_rule(
        rule,
        world_unk,
        "gw-1",
        event_type="attack.exploit",
        event_id="e3o",
        policy_override=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE,
    )
    assert rep_opt.evaluation.status == RuleEvaluationStatus.BLOCKED
    assert rep_opt.evaluation.assumption_applied is True
    assert rep_opt.decision.should_execute is False

    # 4. REACHABLE without triggering event -> ZERO side effects!
    world_reach = SimulationWorldState.from_components(
        [
            _make_component(
                "gw-1",
                type_key="api_gateway",
                properties={"auth_strict": False},
                controls={"waf": ControlRecord(control_id="waf", active=TriState.FALSE)},
            ),
            _make_component("waf-1", type_key="waf"),
        ],
        relationships=[
            RelationshipSnapshot(
                relationship_id="r1",
                source_uid="gw-1",
                target_uid="waf-1",
                type_key="PROTECTED_BY",
                properties={"inspection_mode": "detect_only"},
            )
        ],
        actor=ActorContext(
            role="attacker",
            capabilities=CapabilitySet(statuses={"exfiltrate": CapabilityStatus.AVAILABLE}),
        ),
    )
    rep_no_evt = evaluate_transition_rule(rule, world_reach, "gw-1")
    assert rep_no_evt.evaluation.status == RuleEvaluationStatus.REACHABLE
    assert rep_no_evt.decision.should_execute is False
    assert rep_no_evt.proposed_writes == ()

    # 5. DETECTION_ONLY rule -> ZERO state mutations even with triggering event!
    det_only_rule = rule.model_copy(update={"simulation_supported": False})
    next_world_det, res_det = execute_single_rule(
        det_only_rule, world_reach, "gw-1", event_type="attack.exploit", event_id="e4"
    )
    assert res_det.report.evaluation.status == RuleEvaluationStatus.REACHABLE
    assert res_det.report.decision.should_execute is False
    assert res_det.applied_deltas == ()
    assert next_world_det == world_reach

    # 6. Executing single rule in isolation mutates ONLY returned copy, never baseline world!
    baseline_copy = copy.deepcopy(world_reach)
    next_world, exec_res = execute_single_rule(
        rule, world_reach, "gw-1", event_type="attack.exploit", event_id="e5"
    )
    assert exec_res.report.decision.should_execute is True
    assert world_reach == baseline_copy
    assert world_reach.get_component("gw-1").state.security == SecurityState.TRUSTED
    assert world_reach.get_component("gw-1").state.confidentiality == ConfidentialityState.INTACT
    assert next_world.get_component("gw-1").state.security == SecurityState.COMPROMISED
    assert next_world.get_component("gw-1").state.confidentiality == ConfidentialityState.BREACHED
    # Operational availability remains decoupled and untouched!
    assert next_world.get_component("gw-1").state.availability == AvailabilityState.OPERATIONAL


def test_cross_dimension_invariant_enforced_atomically() -> None:
    world = SimulationWorldState.from_components([_make_component("svc-1")])

    # Invalid single-dimension crash leaving availability=operational -> rejected cleanly
    bad_rule = TransitionRule(
        rule_id="fail.inconsistent",
        trigger_event_types=("crash",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.EXECUTION, value="crashed"),),
    )
    with pytest.raises(EffectApplicationError):
        execute_single_rule(bad_rule, world, "svc-1", event_type="crash", event_id="e_bad")

    # Valid bundled atomic transition setting both execution=crashed and availability=unavailable
    good_rule = TransitionRule(
        rule_id="fail.consistent",
        trigger_event_types=("crash",),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.EXECUTION, value="crashed"),
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
        ),
    )
    next_world, res = execute_single_rule(
        good_rule, world, "svc-1", event_type="crash", event_id="e_good"
    )
    assert len(res.applied_deltas) == 2
    assert next_world.get_component("svc-1").state.execution == ExecutionState.CRASHED
    assert next_world.get_component("svc-1").state.availability == AvailabilityState.UNAVAILABLE


# ---------------------------------------------------------------------------
# INFRA-108 / SIM-ENG-06..09: Event model, clock, queue, permutation determinism
# ---------------------------------------------------------------------------


def test_event_validation_clock_monotonicity_and_queue_canonical_order() -> None:
    # Negative time, non-positive duration, reversible without duration rejected
    with pytest.raises((AstValidationError, ValidationError)):
        SimulationEvent(event_type="ping", target_component_uid="n1", occurred_at_ms=Decimal("-1"))
    with pytest.raises((AstValidationError, ValidationError)):
        SimulationEvent(event_type="ping", target_component_uid="n1", duration_ms=Decimal("0"))
    with pytest.raises((AstValidationError, ValidationError)):
        SimulationEvent(event_type="ping", target_component_uid="n1", reversible=True)

    # from_time_quantities converts accurately to exact Decimal ms
    evt_q = SimulationEvent.from_time_quantities(
        event_type="cert.expire",
        target_component_uid="web-1",
        occurred_at=QuantityValue.known(2, "min"),
        duration=QuantityValue.known(30, "s"),
        reversible=True,
    )
    assert evt_q.occurred_at_ms == Decimal("120000")
    assert evt_q.duration_ms == Decimal("30000")

    # Clock monotonicity
    clock = SimulationClock()
    assert clock.advance_to(Decimal("500")) == Decimal("500")
    assert clock.advance_to(Decimal("500")) == Decimal("500")
    with pytest.raises(SimulationClockError):
        clock.advance_to(Decimal("499"))

    # Queue canonical ordering independent of push order
    events = [
        SimulationEvent(event_type="ev.b", target_component_uid="c2", occurred_at_ms=Decimal("10"), priority=100),
        SimulationEvent(event_type="ev.a", target_component_uid="c1", occurred_at_ms=Decimal("10"), priority=100),
        SimulationEvent(event_type="ev.hi", target_component_uid="c9", occurred_at_ms=Decimal("10"), priority=300),
        SimulationEvent(event_type="ev.early", target_component_uid="c5", occurred_at_ms=Decimal("5"), priority=50),
    ]
    q_fwd = DeterministicEventQueue(events)
    q_rev = DeterministicEventQueue(reversed(events))
    popped_fwd = [q_fwd.pop().event_id for _ in range(len(events))]
    popped_rev = [q_rev.pop().event_id for _ in range(len(events))]
    assert popped_fwd == popped_rev
    assert [e.event_id for e in sorted(events, key=event_sort_key)] == popped_fwd


@settings(max_examples=40)
@given(
    comp_order=st.permutations([0, 1, 2, 3]),
    rel_order=st.permutations([0, 1, 2]),
    rule_order=st.permutations([0, 1, 2, 3]),
    event_order=st.permutations([0, 1]),
)
def test_permutation_invariance_determinism_hypothesis(
    comp_order: list[int],
    rel_order: list[int],
    rule_order: list[int],
    event_order: list[int],
) -> None:
    """Shuffling components, relationships, rules, and initial events yields byte-identical results."""
    components = [
        _make_component(
            "host-a",
            type_key="vm_host",
            quantities={"latency": QuantityValue.known(10, "ms")},
            properties={"tier": "core"},
        ),
        _make_component(
            "svc-b",
            type_key="service",
            quantities={"latency": QuantityValue.known(20, "ms")},
            capabilities={"read": CapabilityStatus.AVAILABLE, "write": CapabilityStatus.AVAILABLE},
        ),
        _make_component(
            "svc-c",
            type_key="service",
            quantities={"latency": QuantityValue.known(15, "ms")},
        ),
        _make_component(
            "db-d",
            type_key="database",
            quantities={"latency": QuantityValue.known(5, "ms")},
        ),
    ]
    relationships = [
        RelationshipSnapshot(relationship_id="rel-1", source_uid="svc-b", target_uid="host-a", type_key="HOSTED_ON"),
        RelationshipSnapshot(relationship_id="rel-2", source_uid="svc-c", target_uid="svc-b", type_key="CALLS_API"),
        RelationshipSnapshot(relationship_id="rel-3", source_uid="svc-b", target_uid="db-d", type_key="WRITES_TO"),
    ]
    rules = [
        TransitionRule(
            rule_id="r.host.outage",
            trigger_event_types=("host.failure",),
            applicability=RuleApplicability(type_keys=("vm_host",)),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
                SetDimensionEffect(dimension=StateDimension.EXECUTION, value="crashed"),
            ),
            secondary_events=(
                SecondaryEventTemplate(
                    event_type="dep.degraded",
                    target_mode="incoming_neighbors",
                    relationship_types=("HOSTED_ON",),
                    delay=QuantityValue.known(1, "s"),
                ),
            ),
            effect_duration=QuantityValue.known(10, "s"),
            reversible=True,
            priority=200,
        ),
        TransitionRule(
            rule_id="r.svc.degrade",
            trigger_event_types=("dep.degraded",),
            applicability=RuleApplicability(type_keys=("service",)),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
                SetCapabilityEffect(capability="write", status=CapabilityStatus.UNAVAILABLE),
                AdjustQuantityEffect(
                    quantity_key="latency",
                    operation="add",
                    operand=LiteralQuantityExpr(value=50, unit="ms"),
                ),
            ),
            secondary_events=(
                SecondaryEventTemplate(
                    event_type="upstream.slow",
                    target_mode="incoming_neighbors",
                    relationship_types=("CALLS_API",),
                    delay=QuantityValue.known(500, "ms"),
                ),
            ),
            priority=150,
        ),
        TransitionRule(
            rule_id="r.svc.slow",
            trigger_event_types=("upstream.slow",),
            applicability=RuleApplicability(type_keys=("service",)),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.CONNECTIVITY, value="degraded"),
                SetPropertyEffect(property_key="alert_level", expression=LiteralScalarExpr(value="warn")),
            ),
            priority=100,
        ),
        TransitionRule(
            rule_id="r.db.heartbeat",
            trigger_event_types=("db.tick",),
            applicability=RuleApplicability(type_keys=("database",)),
            direct_effects=(
                AdjustQuantityEffect(
                    quantity_key="latency",
                    operation="add",
                    operand=LiteralQuantityExpr(value=2, unit="ms"),
                ),
            ),
            priority=80,
        ),
    ]
    initial_events = [
        SimulationEvent(event_type="host.failure", target_component_uid="host-a", occurred_at_ms=Decimal("0")),
        SimulationEvent(
            event_type="db.tick",
            target_component_uid="db-d",
            occurred_at_ms=Decimal("0"),
            recurrence_interval_ms=Decimal("3000"),
            max_occurrences=3,
        ),
    ]

    engine = SimulationEngine(conflict_policy=ConflictPolicy.PRIORITY_WINS)
    baseline_world = SimulationWorldState.from_components(components, relationships=relationships)
    baseline_res = engine.run(baseline_world, rules, initial_events, mode=SimulationMode.DISCRETE_TIME)

    c_shuf = [components[i] for i in comp_order]
    r_shuf = [relationships[i] for i in rel_order]
    ru_shuf = [rules[i] for i in rule_order]
    e_shuf = [initial_events[i] for i in event_order]

    shuffled_world = SimulationWorldState.from_components(c_shuf, relationships=r_shuf)
    shuffled_res = engine.run(shuffled_world, ru_shuf, e_shuf, mode=SimulationMode.DISCRETE_TIME)

    assert shuffled_res.canonical_digest() == baseline_res.canonical_digest()
    assert shuffled_res.final_world == baseline_res.final_world
    assert [s.step_index for s in shuffled_res.trace] == [s.step_index for s in baseline_res.trace]
    assert [[e.event_id for e in s.events] for s in shuffled_res.trace] == [
        [e.event_id for e in s.events] for s in baseline_res.trace
    ]


# ---------------------------------------------------------------------------
# INFRA-108 / SIM-ENG-10: Formal simultaneous conflict resolution
# ---------------------------------------------------------------------------


def test_simultaneous_conflict_policies_never_silently_overwrite() -> None:
    world = SimulationWorldState.from_components([_make_component("app-1")])

    rule_degrade = TransitionRule(
        rule_id="rule.degrade",
        trigger_event_types=("incident",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
        priority=100,
    )
    rule_outage = TransitionRule(
        rule_id="rule.outage",
        trigger_event_types=("incident",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),),
        priority=100,
    )
    evt = SimulationEvent(event_type="incident", target_component_uid="app-1")

    # 1. ERROR_ON_CONFLICT raises explicit SemanticConflictError
    eng_err = SimulationEngine(conflict_policy=ConflictPolicy.ERROR_ON_CONFLICT)
    with pytest.raises(SemanticConflictError) as exc_info:
        eng_err.run(world, [rule_degrade, rule_outage], [evt])
    assert exc_info.value.conflict.component_uid == "app-1"
    assert exc_info.value.conflict.target_name == "availability"

    # 2. PRIORITY_WINS with equal priority NEVER silently picks by order (default tie-breaker = error)
    eng_prio_err = SimulationEngine(
        conflict_policy=ConflictPolicy.PRIORITY_WINS,
        conflict_tie_breaker=ConflictPolicy.ERROR_ON_CONFLICT,
    )
    with pytest.raises(SemanticConflictError):
        eng_prio_err.run(world, [rule_degrade, rule_outage], [evt])

    # 3. PRIORITY_WINS with strictly distinct priorities resolves deterministically regardless of rule order
    rule_outage_hi = rule_outage.model_copy(update={"priority": 250})
    eng_prio = SimulationEngine(conflict_policy=ConflictPolicy.PRIORITY_WINS)
    res_a = eng_prio.run(world, [rule_degrade, rule_outage_hi], [evt])
    res_b = eng_prio.run(world, [rule_outage_hi, rule_degrade], [evt])
    assert res_a.final_world.get_component("app-1").state.availability == AvailabilityState.UNAVAILABLE
    assert res_a.canonical_digest() == res_b.canonical_digest()
    assert len(res_a.all_conflicts) == 1
    assert res_a.all_conflicts[0].resolution == "priority_wins"

    # 4. MARK_INDETERMINATE transitions conflicting dimension to unknown
    eng_indet = SimulationEngine(conflict_policy=ConflictPolicy.MARK_INDETERMINATE)
    res_indet = eng_indet.run(world, [rule_degrade, rule_outage], [evt])
    assert res_indet.final_world.get_component("app-1").state.availability == AvailabilityState.UNKNOWN
    assert res_indet.all_conflicts[0].resolution == "marked_indeterminate"

    # 5. MOST_SEVERE_WINS picks unavailable over degraded regardless of input order
    eng_sev = SimulationEngine(conflict_policy=ConflictPolicy.MOST_SEVERE_WINS)
    res_s1 = eng_sev.run(world, [rule_degrade, rule_outage], [evt])
    res_s2 = eng_sev.run(world, [rule_outage, rule_degrade], [evt])
    assert res_s1.final_world.get_component("app-1").state.availability == AvailabilityState.UNAVAILABLE
    assert res_s1.canonical_digest() == res_s2.canonical_digest()
    assert res_s1.all_conflicts[0].resolution == "most_severe_wins"

    # 6. Per-dimension policy override
    rule_sec_a = TransitionRule(
        rule_id="rule.sec.a",
        trigger_event_types=("incident",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.SECURITY, value="isolated"),),
        priority=100,
    )
    rule_sec_b = TransitionRule(
        rule_id="rule.sec.b",
        trigger_event_types=("incident",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),),
        priority=100,
    )
    eng_per_dim = SimulationEngine(
        conflict_policy=ConflictPolicy.ERROR_ON_CONFLICT,
        per_dimension_conflict_policy={
            StateDimension.AVAILABILITY: ConflictPolicy.MOST_SEVERE_WINS,
            StateDimension.SECURITY: ConflictPolicy.MARK_INDETERMINATE,
        },
    )
    res_pd = eng_per_dim.run(
        world, [rule_degrade, rule_outage, rule_sec_a, rule_sec_b], [evt]
    )
    assert res_pd.final_world.get_component("app-1").state.availability == AvailabilityState.UNAVAILABLE
    assert res_pd.final_world.get_component("app-1").state.security == SecurityState.UNKNOWN
    assert len(res_pd.all_conflicts) == 2


def test_unit_equivalent_concurrent_writes_merge_while_divergent_writes_conflict() -> None:
    world = SimulationWorldState.from_components(
        [_make_component("api-1", quantities={"timeout": QuantityValue.known(500, "ms")})]
    )
    r_ms = TransitionRule(
        rule_id="r.ms",
        trigger_event_types=("reconfig",),
        direct_effects=(
            SetQuantityEffect(
                quantity_key="timeout",
                expression=LiteralQuantityExpr(value=1000, unit="ms"),
            ),
        ),
        priority=100,
    )
    r_sec_same = TransitionRule(
        rule_id="r.sec.same",
        trigger_event_types=("reconfig",),
        direct_effects=(
            SetQuantityEffect(
                quantity_key="timeout",
                expression=LiteralQuantityExpr(value=1, unit="s"),
            ),
        ),
        priority=100,
    )
    r_sec_diff = TransitionRule(
        rule_id="r.sec.diff",
        trigger_event_types=("reconfig",),
        direct_effects=(
            SetQuantityEffect(
                quantity_key="timeout",
                expression=LiteralQuantityExpr(value=2, unit="s"),
            ),
        ),
        priority=100,
    )
    evt = SimulationEvent(event_type="reconfig", target_component_uid="api-1")

    eng = SimulationEngine(conflict_policy=ConflictPolicy.ERROR_ON_CONFLICT)
    ok_res = eng.run(world, [r_ms, r_sec_same], [evt])
    assert ok_res.all_conflicts == ()
    assert ok_res.final_world.get_component("api-1").quantities["timeout"].compare(
        QuantityValue.known(1, "s"), "=="
    ) == TriState.TRUE

    with pytest.raises(SemanticConflictError):
        eng.run(world, [r_ms, r_sec_diff], [evt])


def test_delayed_effect_colliding_with_domain_event_at_same_timestamp() -> None:
    world = SimulationWorldState.from_components([_make_component("svc-1")])

    r_delayed = TransitionRule(
        rule_id="r.delayed",
        trigger_event_types=("start",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
        effect_delay=QuantityValue.known(5, "s"),
        priority=100,
    )
    r_at_5s = TransitionRule(
        rule_id="r.at5s",
        trigger_event_types=("spike",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),),
        priority=100,
    )
    events = [
        SimulationEvent(event_type="start", target_component_uid="svc-1", occurred_at_ms=Decimal("0")),
        SimulationEvent(event_type="spike", target_component_uid="svc-1", occurred_at_ms=Decimal("5000")),
    ]

    eng_err = SimulationEngine(conflict_policy=ConflictPolicy.ERROR_ON_CONFLICT)
    with pytest.raises(SemanticConflictError):
        eng_err.run(world, [r_delayed, r_at_5s], events, mode=SimulationMode.DISCRETE_TIME)

    eng_sev = SimulationEngine(conflict_policy=ConflictPolicy.MOST_SEVERE_WINS)
    res = eng_sev.run(world, [r_delayed, r_at_5s], events, mode=SimulationMode.DISCRETE_TIME)
    assert res.final_world.get_component("svc-1").state.availability == AvailabilityState.UNAVAILABLE
    assert len(res.all_conflicts) == 1
    assert res.all_conflicts[0].occurred_at_ms == Decimal("5000")


# ---------------------------------------------------------------------------
# INFRA-108 / SIM-ENG-07,08: Discrete-time scenarios & STATIC mode separation
# ---------------------------------------------------------------------------


def test_discrete_time_delayed_failover_cert_expiry_and_reversible_outage() -> None:
    world = SimulationWorldState.from_components(
        [
            _make_component("primary-db", type_key="database"),
            _make_component(
                "standby-db",
                type_key="database",
                availability=AvailabilityState.DEGRADED,
                properties={"role": "standby"},
            ),
            _make_component("edge-tls", type_key="proxy", properties={"health_checked": False}),
        ]
    )

    rules = [
        # Reversible primary outage lasting 10 s (sets both execution=crashed & availability=unavailable)
        TransitionRule(
            rule_id="r.primary.outage",
            trigger_event_types=("primary.crash",),
            applicability=RuleApplicability(component_uids=("primary-db",)),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.EXECUTION, value="crashed"),
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            ),
            secondary_events=(
                SecondaryEventTemplate(
                    event_type="failover.promote",
                    target_mode="explicit",
                    target_component_uid="standby-db",
                    delay=QuantityValue.known(3, "s"),
                ),
            ),
            effect_duration=QuantityValue.known(10, "s"),
            reversible=True,
        ),
        # Delayed failover promotion at t=3s
        TransitionRule(
            rule_id="r.standby.promote",
            trigger_event_types=("failover.promote",),
            applicability=RuleApplicability(component_uids=("standby-db",)),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="operational"),
                SetPropertyEffect(property_key="role", expression=LiteralScalarExpr(value="primary")),
            ),
        ),
        # Post-recovery health check at exact t=10s verifies revert ran BEFORE domain event!
        TransitionRule(
            rule_id="r.primary.healthcheck",
            trigger_event_types=("health.check",),
            applicability=RuleApplicability(component_uids=("primary-db",)),
            preconditions=CompareCondition(
                op="eq",
                left=FieldRefExpr(path="component.state.availability"),
                right=LiteralScalarExpr(value="operational"),
            ),
            direct_effects=(
                SetPropertyEffect(property_key="post_recovery_ok", expression=LiteralScalarExpr(value=True)),
            ),
        ),
        # Certificate expiration at t=1 h
        TransitionRule(
            rule_id="r.cert.expire",
            trigger_event_types=("cert.expired",),
            applicability=RuleApplicability(component_uids=("edge-tls",)),
            direct_effects=(
                SetDimensionEffect(dimension=StateDimension.CONNECTIVITY, value="unreachable"),
                SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            ),
        ),
    ]

    events = [
        SimulationEvent(event_type="primary.crash", target_component_uid="primary-db", occurred_at_ms=Decimal("0")),
        SimulationEvent.from_time_quantities(
            event_type="health.check",
            target_component_uid="primary-db",
            occurred_at=QuantityValue.known(10, "s"),
        ),
        SimulationEvent.from_time_quantities(
            event_type="cert.expired",
            target_component_uid="edge-tls",
            occurred_at=QuantityValue.known(1, "h"),
        ),
    ]

    engine = SimulationEngine(max_sim_time_ms=Decimal("7200000"))
    res = engine.run(world, rules, events, mode=SimulationMode.DISCRETE_TIME)

    # Primary crashed at t=0, reverted atomically at t=10s, and passed health.check at t=10s!
    primary = res.final_world.get_component("primary-db")
    assert primary.state.execution == ExecutionState.RUNNING
    assert primary.state.availability == AvailabilityState.OPERATIONAL
    assert primary.properties["post_recovery_ok"] is True

    # Standby promoted at t=3s
    standby = res.final_world.get_component("standby-db")
    assert standby.state.availability == AvailabilityState.OPERATIONAL
    assert standby.properties["role"] == "primary"

    # Certificate expired at t=1h (3600000 ms)
    edge = res.final_world.get_component("edge-tls")
    assert edge.state.connectivity == ConnectivityState.UNREACHABLE
    assert edge.state.availability == AvailabilityState.UNAVAILABLE
    assert res.final_sim_time_ms == Decimal("3600000")

    # Verify strict monotonic trace timestamps
    times = [s.sim_time_ms for s in res.trace]
    assert times == sorted(times)
    assert Decimal("0") in times
    assert Decimal("3000") in times
    assert Decimal("10000") in times
    assert Decimal("3600000") in times


def test_static_vs_discrete_time_separation_and_loop_guard() -> None:
    world = SimulationWorldState.from_components(
        [_make_component("node-1", quantities={"ticks": QuantityValue.known(0, "count")})]
    )
    rule_delayed = TransitionRule(
        rule_id="r.delayed.degrade",
        trigger_event_types=("trigger",),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
        effect_delay=QuantityValue.known(5, "s"),
    )
    evt = SimulationEvent(event_type="trigger", target_component_uid="node-1", occurred_at_ms=Decimal("0"))

    # STATIC mode keeps clock at 0 and defers t > 0 delayed effect
    eng_static = SimulationEngine()
    res_static = eng_static.run(world, [rule_delayed], [evt], mode=SimulationMode.STATIC)
    assert res_static.final_sim_time_ms == Decimal("0")
    assert res_static.final_world.get_component("node-1").state.availability == AvailabilityState.OPERATIONAL
    assert len(res_static.deferred_future_events) == 1
    assert res_static.deferred_future_events[0].occurred_at_ms == Decimal("5000")

    # Strict STATIC mode raises SimulationModeError on temporal construct
    eng_strict_static = SimulationEngine(reject_temporal_in_static=True)
    with pytest.raises(SimulationModeError):
        eng_strict_static.run(world, [rule_delayed], [evt], mode=SimulationMode.STATIC)

    # DISCRETE_TIME mode advances clock to 5000 ms and executes delayed effect
    res_dt = eng_static.run(world, [rule_delayed], [evt], mode=SimulationMode.DISCRETE_TIME)
    assert res_dt.final_sim_time_ms == Decimal("5000")
    assert res_dt.final_world.get_component("node-1").state.availability == AvailabilityState.DEGRADED
    assert res_dt.deferred_future_events == ()

    # Recurring events bounded by max_sim_time_ms horizon
    rule_tick = TransitionRule(
        rule_id="r.tick",
        trigger_event_types=("heartbeat",),
        direct_effects=(
            AdjustQuantityEffect(
                quantity_key="ticks",
                operation="add",
                operand=LiteralQuantityExpr(value=1, unit="count"),
            ),
        ),
    )
    recurring_evt = SimulationEvent(
        event_type="heartbeat",
        target_component_uid="node-1",
        occurred_at_ms=Decimal("0"),
        recurrence_interval_ms=Decimal("1000"),
    )
    eng_bounded = SimulationEngine(max_sim_time_ms=Decimal("3500"))
    res_rec = eng_bounded.run(world, [rule_tick], [recurring_evt], mode=SimulationMode.DISCRETE_TIME)
    # Fires at t=0, 1000, 2000, 3000 -> 4 ticks; t=4000 deferred beyond 3500ms horizon
    assert res_rec.final_world.get_component("node-1").quantities["ticks"] == QuantityValue.known(4, "count")
    assert len(res_rec.deferred_future_events) == 1
    assert res_rec.deferred_future_events[0].occurred_at_ms == Decimal("4000")

    # Zero-delay infinite causal loop raises SimulationLimitError cleanly
    loop_a = TransitionRule(
        rule_id="r.loop.a",
        trigger_event_types=("ping",),
        secondary_events=(SecondaryEventTemplate(event_type="pong", target_mode="same_component"),),
    )
    loop_b = TransitionRule(
        rule_id="r.loop.b",
        trigger_event_types=("pong",),
        secondary_events=(SecondaryEventTemplate(event_type="ping", target_mode="same_component"),),
    )
    eng_loop = SimulationEngine(max_waves_per_timestamp=15)
    with pytest.raises(SimulationLimitError):
        eng_loop.run(
            world,
            [loop_a, loop_b],
            [SimulationEvent(event_type="ping", target_component_uid="node-1")],
            mode=SimulationMode.STATIC,
        )


def test_decimal_vs_string_literal_roundtrip_nested_nan_guard_termination_and_severity_lattices() -> None:
    # 1. Exact Decimal vs String literal round-trip in both JSON and YAML
    dec_cond = CompareCondition(
        op="eq",
        left=FieldRefExpr(path="component.properties.threshold"),
        right=LiteralScalarExpr(value=Decimal("12.5")),
    )
    str_cond = CompareCondition(
        op="eq",
        left=FieldRefExpr(path="component.properties.label"),
        right=LiteralScalarExpr(value="12.5"),
    )
    rt_dec_json = condition_from_json(condition_to_json(dec_cond))
    rt_dec_yaml = condition_from_yaml(condition_to_yaml(dec_cond))
    rt_str_json = condition_from_json(condition_to_json(str_cond))
    assert isinstance(rt_dec_json, CompareCondition)
    assert isinstance(rt_dec_json.right, LiteralScalarExpr)
    assert isinstance(rt_dec_json.right.value, Decimal)
    assert rt_dec_json.right.value == Decimal("12.5")
    assert rt_dec_yaml == dec_cond
    assert isinstance(rt_str_json, CompareCondition)
    assert isinstance(rt_str_json.right, LiteralScalarExpr)
    assert isinstance(rt_str_json.right.value, str)
    assert rt_str_json.right.value == "12.5"

    # 2. Nested NaN/Infinity rejected in untyped dicts (component properties & event payload)
    with pytest.raises((InvalidQuantityValueError, ValidationError)):
        _make_component("bad-1", properties={"nested": {"score": float("nan")}})
    with pytest.raises((InvalidQuantityValueError, ValidationError)):
        SimulationEvent(
            event_type="bad.evt",
            target_component_uid="bad-1",
            payload={"metrics": [1, float("inf")]},
        )

    # 3. RelationshipCondition rejects property_key without expected_value
    with pytest.raises((AstValidationError, ValidationError)):
        RelationshipCondition(rel_type="CALLS_API", property_key="tls_enabled", expected_value=None)

    # 4. Termination condition halts rule execution cleanly
    world_term = SimulationWorldState.from_components(
        [_make_component("svc-1", properties={"already_remediated": True})]
    )
    term_rule = TransitionRule(
        rule_id="r.terminated",
        trigger_event_types=("exploit",),
        termination_conditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.properties.already_remediated"),
            right=LiteralScalarExpr(value=True),
        ),
        direct_effects=(SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),),
    )
    next_w, term_res = execute_single_rule(
        term_rule, world_term, "svc-1", event_type="exploit", event_id="e_term"
    )
    assert term_res.report.terminated == TriState.TRUE
    assert term_res.applied_deltas == ()
    assert next_w.get_component("svc-1").state.security == SecurityState.TRUSTED

    # 5. Event-level reversible duration removes newly added property when expired
    world_rev = SimulationWorldState.from_components([_make_component("svc-2")])
    temp_flag_rule = TransitionRule(
        rule_id="r.temp.flag",
        trigger_event_types=("maintenance.start",),
        direct_effects=(
            SetPropertyEffect(property_key="maintenance_banner", expression=LiteralScalarExpr(value="active")),
        ),
    )
    rev_evt = SimulationEvent.from_time_quantities(
        event_type="maintenance.start",
        target_component_uid="svc-2",
        occurred_at=QuantityValue.known(0, "ms"),
        duration=QuantityValue.known(5, "s"),
        reversible=True,
    )
    res_rev = SimulationEngine().run(world_rev, [temp_flag_rule], [rev_evt], mode=SimulationMode.DISCRETE_TIME)
    assert res_rev.final_sim_time_ms == Decimal("5000")
    assert "maintenance_banner" not in res_rev.final_world.get_component("svc-2").properties
    assert len(res_rev.all_deltas) == 2

    # 6. Severity lattices cover 100% of StateDimension enums and CapabilityStatus with strictly unique ranks
    for dim in ALL_STATE_DIMENSIONS:
        ranks = DIMENSION_SEVERITY_RANK[dim]
        expected_members = {m.value for m in DIMENSION_ENUM_MAP[dim]}
        assert set(ranks.keys()) == expected_members
        assert len(set(ranks.values())) == len(expected_members)
    cap_members = {c.value for c in CapabilityStatus}
    assert set(CAPABILITY_SEVERITY_RANK.keys()) == cap_members
    assert len(set(CAPABILITY_SEVERITY_RANK.values())) == len(cap_members)

