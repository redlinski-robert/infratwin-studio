"""Pre-simulation typed Rule IR, Kleene-3VL constant folding, dependency indexing, and PreparedRuleSet (INFRA-384).

Extends the existing AST/DSL (`ast_dsl.py`, `rules.py`, `events.py`) without creating a separate
rule engine and with zero dynamic code execution (no eval/exec/compile/shell).
"""
from __future__ import annotations

import copy
import hashlib
import json
import threading
import weakref
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import Any, Callable, Iterable, Literal

from pydantic import BaseModel

from app.domain.semantics.component_state import CapabilityStatus, StateDimension
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
    get_relationship_contract,
)
from app.domain.semantics.units import (
    IncompatibleUnitError,
    QuantityDivisionByZeroError,
    UnitConvention,
    are_units_compatible,
    to_finite_decimal,
)
from app.domain.semantics.unknown_logic import (
    RuleEvaluationStatus,
    TriState,
    UnknownDataPolicy,
    decide_event_execution,
    evaluate_rule_transition,
    tri_and,
    tri_not,
    tri_or,
)
from app.domain.sim_engine.ast_dsl import (
    AllCondition,
    AnyCondition,
    ArithBinaryExpr,
    AstEvaluationError,
    ClampExpr,
    CompareCondition,
    ConditionExpr,
    ConstCondition,
    ControlActiveCondition,
    ConvertUnitExpr,
    EvaluationContext,
    FieldRefExpr,
    HasCapabilityCondition,
    LiteralQuantityExpr,
    LiteralScalarExpr,
    MembershipCondition,
    NotCondition,
    PresenceCondition,
    RelationshipCondition,
    ValueExpr,
    _apply_binary_arith,
    _as_decimal,
    _compare_values_3vl,
    _is_numeric_scalar,
    _lookup_nested,
)
from app.domain.sim_engine.conflicts import ProposedSlotWrite
from app.domain.sim_engine.effects import (
    AdjustQuantityEffect,
    EffectApplicationError,
    SetCapabilityEffect,
    SetDimensionEffect,
    SetPropertyEffect,
    SetQuantityEffect,
    SimulationWorldState,
    StateEffect,
)
from app.domain.sim_engine.rules import (
    ResolvedSecondaryEmission,
    RuleEvaluationReport,
    SecondaryEventTemplate,
    TransitionRule,
)

_RELATIONSHIP_SCALAR_FIELDS = frozenset({"id", "relationship_id", "source_uid", "target_uid", "type_key"})

# ---------------------------------------------------------------------------
# Typed slotted Value IR nodes
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class IRConstValue:
    value: Any
    is_unknown: bool


@dataclass(slots=True, frozen=True)
class IRFieldRef:
    path: str
    root: str
    second: str
    tail: tuple[str, ...]
    state_dim: StateDimension | None = None


@dataclass(slots=True, frozen=True)
class IRArithBinary:
    op: Literal["add", "sub", "mul", "div", "min", "max"]
    left: IRValueNode
    right: IRValueNode


@dataclass(slots=True, frozen=True)
class IRClamp:
    value: IRValueNode
    min_value: IRValueNode
    max_value: IRValueNode


@dataclass(slots=True, frozen=True)
class IRConvertUnit:
    value: IRValueNode
    target_unit: str
    convention: UnitConvention


IRValueNode = IRConstValue | IRFieldRef | IRArithBinary | IRClamp | IRConvertUnit


# ---------------------------------------------------------------------------
# Typed slotted Condition IR nodes
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class IRConstCond:
    truth: TriState


@dataclass(slots=True, frozen=True)
class IRAllCond:
    children: tuple[IRCondNode, ...]


@dataclass(slots=True, frozen=True)
class IRAnyCond:
    children: tuple[IRCondNode, ...]


@dataclass(slots=True, frozen=True)
class IRNotCond:
    child: IRCondNode


@dataclass(slots=True, frozen=True)
class IRCompareCond:
    op: Literal["eq", "ne", "lt", "lte", "gt", "gte"]
    left: IRValueNode
    right: IRValueNode


@dataclass(slots=True, frozen=True)
class IRMembershipCond:
    op: Literal["in", "not_in"]
    target: IRValueNode
    values: tuple[IRValueNode, ...]


@dataclass(slots=True, frozen=True)
class IRPresenceCond:
    op: Literal["exists", "is_known", "is_unknown"]
    ref: IRFieldRef


@dataclass(slots=True, frozen=True)
class IRHasCapabilityCond:
    subject: Literal["component", "actor"]
    capability: str
    require_status: Literal["available", "usable"]
    missing_label: str


@dataclass(slots=True, frozen=True)
class IRControlActiveCond:
    control_id: str
    required_mode: str | None
    missing_active_label: str
    missing_mode_label: str


@dataclass(slots=True, frozen=True)
class IRRelationshipCond:
    direction: Literal["any", "outgoing", "incoming"]
    canonical_rel_type: str | None
    target_type_key: str | None
    property_key: str | None
    expected_value: Any
    event_class: EventClass | None
    expected_outcome: PropagationOutcome | None


IRCondNode = (
    IRConstCond
    | IRAllCond
    | IRAnyCond
    | IRNotCond
    | IRCompareCond
    | IRMembershipCond
    | IRPresenceCond
    | IRHasCapabilityCond
    | IRControlActiveCond
    | IRRelationshipCond
)


# ---------------------------------------------------------------------------
# Compiled Effect, Secondary Emission, Dependency Summary & Rule IR
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class IRCompiledEffect:
    effect: StateEffect
    expr_ir: IRValueNode | None = None


@dataclass(slots=True, frozen=True)
class IRConditionalEffect:
    condition_ir: IRCondNode
    effects: tuple[IRCompiledEffect, ...]


@dataclass(slots=True, frozen=True)
class IRSecondaryEvent:
    template: SecondaryEventTemplate
    condition_ir: IRCondNode | None
    delay_ms: Decimal
    duration_ms: Decimal | None
    allowed_rel_types: frozenset[str]


@dataclass(slots=True, frozen=True)
class RuleDependencySummary:
    """Static read/write dependency profile extracted at rule compilation time."""

    reads_relationships: bool
    reads_dimensions: frozenset[str]
    reads_properties: frozenset[str]
    reads_quantities: frozenset[str]
    reads_controls: frozenset[str]
    writes_dimensions: frozenset[str]
    writes_capabilities: frozenset[str]
    writes_properties: frozenset[str]
    writes_quantities: frozenset[str]


@dataclass(slots=True, frozen=True)
class CompiledRule:
    """Immutable compiled TransitionRule with folded IR, precomputed time ms, and fast applicability sets."""

    rule: TransitionRule
    ir_fingerprint: str
    sort_key: tuple[int, str, str]
    effect_delay_ms: Decimal
    effect_duration_ms: Decimal | None
    component_uids_set: frozenset[str]
    type_keys_set: frozenset[str]
    excluded_type_keys_set: frozenset[str]
    categories_set: frozenset[str]
    required_tags_set: frozenset[str]
    trigger_event_types_set: frozenset[str]
    preconditions_ir: IRCondNode | None
    blocking_conditions_ir: IRCondNode | None
    termination_conditions_ir: IRCondNode | None
    relationship_conditions_ir: tuple[IRRelationshipCond, ...]
    control_conditions_ir: tuple[tuple[Literal["requires_active", "blocked_by_active"], IRControlActiveCond], ...]
    direct_effects_ir: tuple[IRCompiledEffect, ...]
    conditional_effects_ir: tuple[IRConditionalEffect, ...]
    secondary_events_ir: tuple[IRSecondaryEvent, ...]
    dependencies: RuleDependencySummary

    def matches_component(
        self,
        *,
        component_uid: str,
        type_key: str,
        category: str,
        tags: tuple[str, ...],
    ) -> bool:
        if self.component_uids_set and component_uid not in self.component_uids_set:
            return False
        if self.type_keys_set and type_key not in self.type_keys_set:
            return False
        if self.excluded_type_keys_set and type_key in self.excluded_type_keys_set:
            return False
        if self.categories_set and category not in self.categories_set:
            return False
        if self.required_tags_set and not self.required_tags_set.issubset(tags):
            return False
        return True


# ---------------------------------------------------------------------------
# AST -> IR lowering & Kleene-3VL constant folding
# ---------------------------------------------------------------------------


def _compile_field_ref(
    path: str,
    *,
    reads_rel: list[bool],
    reads_dims: set[str],
    reads_props: set[str],
    reads_qtys: set[str],
    reads_ctrls: set[str],
) -> IRFieldRef:
    segments = path.split(".")
    root = segments[0]
    second = segments[1] if len(segments) > 1 else ""
    tail = tuple(segments[2:]) if len(segments) > 2 else ()
    state_dim: StateDimension | None = None

    if root == "component":
        if second == "state" and tail:
            state_dim = StateDimension(tail[0])
            reads_dims.add(tail[0])
        elif second == "properties" and tail:
            reads_props.add(tail[0])
        elif second == "quantities" and tail:
            reads_qtys.add(tail[0])
    elif root == "relationship":
        reads_rel[0] = True
    elif root == "controls" and second:
        reads_ctrls.add(second)

    return IRFieldRef(path=path, root=root, second=second, tail=tail, state_dim=state_dim)


def _compile_value_expr(
    expr: ValueExpr,
    *,
    reads_rel: list[bool],
    reads_dims: set[str],
    reads_props: set[str],
    reads_qtys: set[str],
    reads_ctrls: set[str],
) -> IRValueNode:
    if isinstance(expr, LiteralScalarExpr):
        return IRConstValue(value=expr.value, is_unknown=(expr.value is None))

    if isinstance(expr, LiteralQuantityExpr):
        q = expr.to_quantity_value()
        return IRConstValue(value=q, is_unknown=q.is_unknown)

    if isinstance(expr, FieldRefExpr):
        return _compile_field_ref(
            expr.path,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )

    if isinstance(expr, ArithBinaryExpr):
        left = _compile_value_expr(
            expr.left,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        right = _compile_value_expr(
            expr.right,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if isinstance(left, IRConstValue) and isinstance(right, IRConstValue):
            try:
                val, is_unk = _apply_binary_arith(
                    expr.op, left.value, right.value, left.is_unknown, right.is_unknown
                )
                return IRConstValue(value=val, is_unknown=is_unk)
            except Exception:
                # Defer runtime errors (e.g. /0 or incompatible units) so unreached branches preserve interpreter parity
                return IRArithBinary(op=expr.op, left=left, right=right)
        return IRArithBinary(op=expr.op, left=left, right=right)

    if isinstance(expr, ClampExpr):
        val_ir = _compile_value_expr(
            expr.value,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        min_ir = _compile_value_expr(
            expr.min_value,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        max_ir = _compile_value_expr(
            expr.max_value,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if (
            isinstance(val_ir, IRConstValue)
            and isinstance(min_ir, IRConstValue)
            and isinstance(max_ir, IRConstValue)
        ):
            try:
                if isinstance(min_ir.value, QuantityValue) and isinstance(max_ir.value, QuantityValue):
                    if min_ir.value.compare(max_ir.value, "<=") == TriState.FALSE:
                        raise AstEvaluationError("Clamp min_value cannot exceed max_value.")
                elif not min_ir.is_unknown and not max_ir.is_unknown:
                    if _is_numeric_scalar(min_ir.value) and _is_numeric_scalar(max_ir.value):
                        if _as_decimal(min_ir.value) > _as_decimal(max_ir.value):
                            raise AstEvaluationError("Clamp min_value cannot exceed max_value.")
                s1_v, s1_u = _apply_binary_arith("max", val_ir.value, min_ir.value, val_ir.is_unknown, min_ir.is_unknown)
                s2_v, s2_u = _apply_binary_arith("min", s1_v, max_ir.value, s1_u, max_ir.is_unknown)
                return IRConstValue(value=s2_v, is_unknown=s2_u)
            except Exception:
                return IRClamp(value=val_ir, min_value=min_ir, max_value=max_ir)
        return IRClamp(value=val_ir, min_value=min_ir, max_value=max_ir)

    if isinstance(expr, ConvertUnitExpr):
        inner = _compile_value_expr(
            expr.value,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if isinstance(inner, IRConstValue):
            try:
                if inner.value is None:
                    q_unk = QuantityValue.unknown(expr.target_unit, convention=expr.convention)
                    return IRConstValue(value=q_unk, is_unknown=True)
                if isinstance(inner.value, QuantityValue):
                    conv = inner.value.convert_to(expr.target_unit)
                    return IRConstValue(value=conv, is_unknown=conv.is_unknown)
            except Exception:
                return IRConvertUnit(value=inner, target_unit=expr.target_unit, convention=expr.convention)
        return IRConvertUnit(value=inner, target_unit=expr.target_unit, convention=expr.convention)

    raise AstEvaluationError(f"Unsupported value AST node during IR lowering: {type(expr).__name__}")


def _is_exception_free_cond(node: IRCondNode) -> bool:
    """Return True when evaluating node cannot raise a runtime exception (safe for Kleene absorbing folds)."""
    if isinstance(node, (IRConstCond, IRPresenceCond, IRHasCapabilityCond, IRControlActiveCond)):
        return True
    if isinstance(node, IRNotCond):
        return _is_exception_free_cond(node.child)
    if isinstance(node, (IRAllCond, IRAnyCond)):
        return all(_is_exception_free_cond(c) for c in node.children)
    return False


def _compile_condition_expr(
    expr: ConditionExpr,
    *,
    reads_rel: list[bool],
    reads_dims: set[str],
    reads_props: set[str],
    reads_qtys: set[str],
    reads_ctrls: set[str],
) -> IRCondNode:
    if isinstance(expr, ConstCondition):
        return IRConstCond(truth=expr.value)

    if isinstance(expr, AllCondition):
        if not expr.children:
            return IRConstCond(truth=TriState.TRUE)
        compiled_children: list[IRCondNode] = []
        has_false = False
        all_safe = True
        for ch in expr.children:
            ch_ir = _compile_condition_expr(
                ch,
                reads_rel=reads_rel,
                reads_dims=reads_dims,
                reads_props=reads_props,
                reads_qtys=reads_qtys,
                reads_ctrls=reads_ctrls,
            )
            if not _is_exception_free_cond(ch_ir):
                all_safe = False
            if isinstance(ch_ir, IRConstCond):
                if ch_ir.truth == TriState.TRUE:
                    continue
                if ch_ir.truth == TriState.FALSE:
                    has_false = True
            compiled_children.append(ch_ir)
        if has_false and all_safe:
            return IRConstCond(truth=TriState.FALSE)
        if not compiled_children:
            return IRConstCond(truth=TriState.TRUE)
        if len(compiled_children) == 1:
            return compiled_children[0]
        return IRAllCond(children=tuple(compiled_children))

    if isinstance(expr, AnyCondition):
        if not expr.children:
            return IRConstCond(truth=TriState.FALSE)
        compiled_children = []
        has_true = False
        all_safe = True
        for ch in expr.children:
            ch_ir = _compile_condition_expr(
                ch,
                reads_rel=reads_rel,
                reads_dims=reads_dims,
                reads_props=reads_props,
                reads_qtys=reads_qtys,
                reads_ctrls=reads_ctrls,
            )
            if not _is_exception_free_cond(ch_ir):
                all_safe = False
            if isinstance(ch_ir, IRConstCond):
                if ch_ir.truth == TriState.FALSE:
                    continue
                if ch_ir.truth == TriState.TRUE:
                    has_true = True
            compiled_children.append(ch_ir)
        if has_true and all_safe:
            return IRConstCond(truth=TriState.TRUE)
        if not compiled_children:
            return IRConstCond(truth=TriState.FALSE)
        if len(compiled_children) == 1:
            return compiled_children[0]
        return IRAnyCond(children=tuple(compiled_children))

    if isinstance(expr, NotCondition):
        inner = _compile_condition_expr(
            expr.child,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if isinstance(inner, IRConstCond):
            return IRConstCond(truth=tri_not(inner.truth))
        return IRNotCond(child=inner)

    if isinstance(expr, CompareCondition):
        left = _compile_value_expr(
            expr.left,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        right = _compile_value_expr(
            expr.right,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if isinstance(left, IRConstValue) and isinstance(right, IRConstValue):
            try:
                t_val = _compare_values_3vl(
                    expr.op, left.value, right.value, left.is_unknown, right.is_unknown
                )
                return IRConstCond(truth=t_val)
            except Exception:
                return IRCompareCond(op=expr.op, left=left, right=right)
        return IRCompareCond(op=expr.op, left=left, right=right)

    if isinstance(expr, MembershipCondition):
        target = _compile_value_expr(
            expr.target,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        vals = tuple(
            _compile_value_expr(
                v,
                reads_rel=reads_rel,
                reads_dims=reads_dims,
                reads_props=reads_props,
                reads_qtys=reads_qtys,
                reads_ctrls=reads_ctrls,
            )
            for v in expr.values
        )
        return IRMembershipCond(op=expr.op, target=target, values=vals)

    if isinstance(expr, PresenceCondition):
        ref = _compile_field_ref(
            expr.path,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        return IRPresenceCond(op=expr.op, ref=ref)

    if isinstance(expr, HasCapabilityCondition):
        return IRHasCapabilityCond(
            subject=expr.subject,
            capability=expr.capability,
            require_status=expr.require_status,
            missing_label=f"{expr.subject}.capabilities.{expr.capability}",
        )

    if isinstance(expr, ControlActiveCondition):
        reads_ctrls.add(expr.control_id)
        return IRControlActiveCond(
            control_id=expr.control_id,
            required_mode=expr.required_mode,
            missing_active_label=f"controls.{expr.control_id}.active",
            missing_mode_label=f"controls.{expr.control_id}.mode",
        )

    if isinstance(expr, RelationshipCondition):
        reads_rel[0] = True
        canonical_rel = get_relationship_contract(expr.rel_type).key if expr.rel_type is not None else None
        return IRRelationshipCond(
            direction=expr.direction,
            canonical_rel_type=canonical_rel,
            target_type_key=expr.target_type_key,
            property_key=expr.property_key,
            expected_value=expr.expected_value,
            event_class=expr.event_class,
            expected_outcome=expr.expected_outcome,
        )

    raise AstEvaluationError(f"Unsupported condition AST node during IR lowering: {type(expr).__name__}")


def _compile_effect(
    eff: StateEffect,
    *,
    reads_rel: list[bool],
    reads_dims: set[str],
    reads_props: set[str],
    reads_qtys: set[str],
    reads_ctrls: set[str],
    writes_dims: set[str],
    writes_caps: set[str],
    writes_props: set[str],
    writes_qtys: set[str],
) -> IRCompiledEffect:
    if isinstance(eff, SetDimensionEffect):
        writes_dims.add(eff.dimension.value)
        return IRCompiledEffect(effect=eff)
    if isinstance(eff, SetCapabilityEffect):
        writes_caps.add(eff.capability)
        return IRCompiledEffect(effect=eff)
    if isinstance(eff, SetQuantityEffect):
        writes_qtys.add(eff.quantity_key)
        expr_ir = _compile_value_expr(
            eff.expression,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        return IRCompiledEffect(effect=eff, expr_ir=expr_ir)
    if isinstance(eff, AdjustQuantityEffect):
        writes_qtys.add(eff.quantity_key)
        reads_qtys.add(eff.quantity_key)
        expr_ir = _compile_value_expr(
            eff.operand,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        return IRCompiledEffect(effect=eff, expr_ir=expr_ir)
    if isinstance(eff, SetPropertyEffect):
        writes_props.add(eff.property_key)
        expr_ir = _compile_value_expr(
            eff.expression,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        return IRCompiledEffect(effect=eff, expr_ir=expr_ir)
    raise EffectApplicationError(f"Unsupported StateEffect type: {type(eff).__name__}")


# Identity cache for immutable frozen TransitionRule fingerprints with lock-free GC eviction queue (NEW-01)
_RULE_FP_BY_ID: dict[int, tuple[weakref.ReferenceType[TransitionRule], str]] = {}
_RULE_FP_PENDING_EVICTIONS: deque[tuple[int, weakref.ReferenceType[TransitionRule]]] = deque()
_RULE_FP_LOCK = threading.RLock()
_MODEL_FIELD_HEADERS: dict[type[BaseModel], tuple[str, tuple[tuple[str, str], ...]]] = {}
_MODEL_FIELD_HEADERS_LOCK = threading.Lock()


def _make_rule_fp_evict_cb(obj_id: int) -> Callable[[weakref.ReferenceType[TransitionRule]], None]:
    def _evict(dead_ref: weakref.ReferenceType[TransitionRule]) -> None:
        # Lock-free C deque.append(): NEVER acquire _RULE_FP_LOCK inside a cyclic-GC weakref callback (NEW-01).
        _RULE_FP_PENDING_EVICTIONS.append((obj_id, dead_ref))

    return _evict


def _drain_rule_fp_evictions_locked() -> None:
    """Apply queued weakref evictions while caller holds _RULE_FP_LOCK."""
    while True:
        try:
            dead_obj_id, dead_ref = _RULE_FP_PENDING_EVICTIONS.popleft()
        except IndexError:
            break
        current = _RULE_FP_BY_ID.get(dead_obj_id)
        if current is not None and current[0] is dead_ref:
            _RULE_FP_BY_ID.pop(dead_obj_id, None)


def _canonical_typed_encode(obj: Any) -> Any:
    """Lossless, type-preserving canonical encoding for rule fingerprints (distinguishes Decimal vs str vs int vs bool)."""
    if obj is None:
        return None
    if isinstance(obj, bool):
        return ["bool", obj]
    if isinstance(obj, Enum):
        return ["Enum", type(obj).__qualname__, _canonical_typed_encode(obj.value)]
    if isinstance(obj, int):
        return ["int", obj]
    if isinstance(obj, Decimal):
        return ["Decimal", str(obj)]
    if isinstance(obj, float):
        return ["float", repr(obj)]
    if isinstance(obj, str):
        return ["str", obj]
    if isinstance(obj, bytes):
        return ["bytes", obj.hex()]
    if isinstance(obj, Mapping):
        return [
            "dict",
            [
                [_canonical_typed_encode(k), _canonical_typed_encode(v)]
                for k, v in sorted(obj.items(), key=lambda kv: (type(kv[0]).__qualname__, str(kv[0])))
            ],
        ]
    if isinstance(obj, list):
        return ["list", [_canonical_typed_encode(x) for x in obj]]
    if isinstance(obj, tuple):
        return ["tuple", [_canonical_typed_encode(x) for x in obj]]
    if isinstance(obj, (set, frozenset)):
        encoded = [_canonical_typed_encode(x) for x in obj]
        encoded.sort(key=lambda e: json.dumps(e, separators=(",", ":")))
        return [type(obj).__name__, encoded]
    return [type(obj).__qualname__, str(obj)]


def _get_model_field_headers(cls: type[BaseModel]) -> tuple[str, tuple[tuple[str, str], ...]]:
    cached = _MODEL_FIELD_HEADERS.get(cls)
    if cached is not None:
        return cached
    cls_name = cls.__qualname__
    sorted_names = sorted(cls.model_fields.keys())
    header = f"P{len(cls_name)}:{cls_name}:{len(sorted_names)}:"
    field_headers = tuple((fname, f"{len(fname)}:{fname}=") for fname in sorted_names)
    entry = (header, field_headers)
    with _MODEL_FIELD_HEADERS_LOCK:
        _MODEL_FIELD_HEADERS.setdefault(cls, entry)
    return entry


def _append_canonical_typed(append: Callable[[str], None], obj: Any) -> None:
    """Append lossless, prefix-free, type-preserving canonical tokens into a string buffer."""
    if obj is None:
        append("N;")
        return
    t = type(obj)
    if t is str:
        append(f"S{len(obj)}:{obj};")
        return
    if t is bool:
        append("B1;" if obj else "B0;")
        return
    if t is int:
        s = str(obj)
        append(f"I{len(s)}:{s};")
        return
    if t is Decimal:
        s = str(obj)
        append(f"D{len(s)}:{s};")
        return
    if t is float:
        s = repr(obj)
        append(f"F{len(s)}:{s};")
        return
    if t is tuple:
        append(f"T{len(obj)}:")
        for x in obj:
            _append_canonical_typed(append, x)
        append(";")
        return
    if t is list:
        append(f"L{len(obj)}:")
        for x in obj:
            _append_canonical_typed(append, x)
        append(";")
        return
    if t is dict or isinstance(obj, Mapping):
        n = len(obj)
        if n == 0:
            append("M0;")
            return
        append(f"M{n}:")
        if n == 1:
            k, v = next(iter(obj.items()))
            _append_canonical_typed(append, k)
            _append_canonical_typed(append, v)
            append(";")
            return
        if all(type(k) is str for k in obj):
            items = sorted(obj.items())
        else:
            items = sorted(obj.items(), key=lambda kv: (type(kv[0]).__qualname__, str(kv[0])))
        for k, v in items:
            _append_canonical_typed(append, k)
            _append_canonical_typed(append, v)
        append(";")
        return
    if isinstance(obj, Enum):
        qn = t.__qualname__
        append(f"E{len(qn)}:{qn}:")
        _append_canonical_typed(append, obj.value)
        append(";")
        return
    if isinstance(obj, BaseModel):
        header, field_headers = _get_model_field_headers(t)
        append(header)
        for fname, fhdr in field_headers:
            append(fhdr)
            _append_canonical_typed(append, getattr(obj, fname))
        if obj.model_extra:
            append("+")
            _append_canonical_typed(append, obj.model_extra)
        append(";")
        return
    if isinstance(obj, bytes):
        hx = obj.hex()
        append(f"Y{len(hx)}:{hx};")
        return
    if isinstance(obj, (set, frozenset)):
        elem_tokens: list[str] = []
        for x in obj:
            sub: list[str] = []
            _append_canonical_typed(sub.append, x)
            elem_tokens.append("".join(sub))
        elem_tokens.sort()
        append(f"U{t.__name__}:{len(elem_tokens)}:")
        for tok in elem_tokens:
            append(tok)
        append(";")
        return
    if isinstance(obj, bool):
        append("B1;" if obj else "B0;")
        return
    if isinstance(obj, int):
        s = str(obj)
        append(f"I{len(s)}:{s};")
        return
    if isinstance(obj, Decimal):
        s = str(obj)
        append(f"D{len(s)}:{s};")
        return
    if isinstance(obj, float):
        s = repr(obj)
        append(f"F{len(s)}:{s};")
        return
    if isinstance(obj, str):
        append(f"S{len(obj)}:{obj};")
        return
    qn = t.__qualname__
    s = str(obj)
    append(f"O{len(qn)}:{qn}:{len(s)}:{s};")


def canonical_typed_sha256(obj: Any) -> str:
    """Compute a deterministic, type-preserving SHA-256 hex digest with single-pass string buffering."""
    parts: list[str] = []
    _append_canonical_typed(parts.append, obj)
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


def _bound_synthetic_event_id(raw_id: str) -> str:
    """Keep synthetic evaluation event_id within ProposedSlotWrite.event_id max_length=128."""
    if len(raw_id) <= 128:
        return raw_id
    digest = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]
    return f"{raw_id[:111]}_{digest}"


def compute_rule_fingerprint(rule: TransitionRule) -> str:
    """Compute a deterministic, type-preserving SHA-256 fingerprint for selective IR cache invalidation."""
    obj_id = id(rule)
    with _RULE_FP_LOCK:
        if _RULE_FP_PENDING_EVICTIONS:
            _drain_rule_fp_evictions_locked()
        entry = _RULE_FP_BY_ID.get(obj_id)
        if entry is not None and entry[0]() is rule:
            return entry[1]
    fp = canonical_typed_sha256(rule)
    try:
        ref = weakref.ref(rule, _make_rule_fp_evict_cb(obj_id))
        pair = (ref, fp)
        with _RULE_FP_LOCK:
            if _RULE_FP_PENDING_EVICTIONS:
                _drain_rule_fp_evictions_locked()
            existing = _RULE_FP_BY_ID.get(obj_id)
            if existing is not None and existing[0]() is rule:
                return existing[1]
            _RULE_FP_BY_ID[obj_id] = pair
    except TypeError:
        return fp
    return fp


# Selective bounded IR compilation cache keyed by deterministic rule fingerprint
_COMPILED_RULE_CACHE_LOCK = threading.Lock()
_COMPILED_RULE_CACHE: dict[str, CompiledRule] = {}
_MAX_COMPILED_RULE_CACHE = 2048


def clear_rule_ir_cache() -> None:
    """Clear all cached CompiledRule entries and rule fingerprint identity entries (REV-15)."""
    with _COMPILED_RULE_CACHE_LOCK:
        _COMPILED_RULE_CACHE.clear()
    with _RULE_FP_LOCK:
        _RULE_FP_BY_ID.clear()
        _RULE_FP_PENDING_EVICTIONS.clear()


def invalidate_rule_ir_cache(rule_id: str) -> int:
    """Selectively invalidate cached CompiledRule entries belonging to rule_id. Returns removed count."""
    with _COMPILED_RULE_CACHE_LOCK:
        stale_keys = [k for k, v in _COMPILED_RULE_CACHE.items() if v.rule.rule_id == rule_id]
        for k in stale_keys:
            del _COMPILED_RULE_CACHE[k]
        return len(stale_keys)


def compile_transition_rule(rule: TransitionRule, *, use_cache: bool = True) -> CompiledRule:
    """Compile a validated TransitionRule into an immutable slotted CompiledRule IR."""
    fp = compute_rule_fingerprint(rule)
    if use_cache:
        with _COMPILED_RULE_CACHE_LOCK:
            cached = _COMPILED_RULE_CACHE.get(fp)
            if cached is not None:
                return cached

    reads_rel = [False]
    reads_dims: set[str] = set()
    reads_props: set[str] = set(rule.required_properties)
    reads_qtys: set[str] = set()
    reads_ctrls: set[str] = set()
    writes_dims: set[str] = set()
    writes_caps: set[str] = set()
    writes_props: set[str] = set()
    writes_qtys: set[str] = set()

    pre_ir = (
        _compile_condition_expr(
            rule.preconditions,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if rule.preconditions is not None
        else None
    )
    blk_ir = (
        _compile_condition_expr(
            rule.blocking_conditions,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if rule.blocking_conditions is not None
        else None
    )
    term_ir = (
        _compile_condition_expr(
            rule.termination_conditions,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        if rule.termination_conditions is not None
        else None
    )
    rel_conds_ir = tuple(
        _compile_condition_expr(
            rc,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
        )
        for rc in rule.relationship_conditions
    )
    ctrl_conds_ir = tuple(
        (
            spec.role,
            IRControlActiveCond(
                control_id=spec.control_id,
                required_mode=spec.required_mode,
                missing_active_label=f"controls.{spec.control_id}.active",
                missing_mode_label=f"controls.{spec.control_id}.mode",
            ),
        )
        for spec in rule.control_conditions
    )
    for spec in rule.control_conditions:
        reads_ctrls.add(spec.control_id)

    direct_ir = tuple(
        _compile_effect(
            eff,
            reads_rel=reads_rel,
            reads_dims=reads_dims,
            reads_props=reads_props,
            reads_qtys=reads_qtys,
            reads_ctrls=reads_ctrls,
            writes_dims=writes_dims,
            writes_caps=writes_caps,
            writes_props=writes_props,
            writes_qtys=writes_qtys,
        )
        for eff in rule.direct_effects
    )
    cond_effs_ir = tuple(
        IRConditionalEffect(
            condition_ir=_compile_condition_expr(
                ce.condition,
                reads_rel=reads_rel,
                reads_dims=reads_dims,
                reads_props=reads_props,
                reads_qtys=reads_qtys,
                reads_ctrls=reads_ctrls,
            ),
            effects=tuple(
                _compile_effect(
                    eff,
                    reads_rel=reads_rel,
                    reads_dims=reads_dims,
                    reads_props=reads_props,
                    reads_qtys=reads_qtys,
                    reads_ctrls=reads_ctrls,
                    writes_dims=writes_dims,
                    writes_caps=writes_caps,
                    writes_props=writes_props,
                    writes_qtys=writes_qtys,
                )
                for eff in ce.effects
            ),
        )
        for ce in rule.conditional_effects
    )
    sec_ir_list: list[IRSecondaryEvent] = []
    for sec in rule.secondary_events:
        if sec.target_mode in ("outgoing_neighbors", "incoming_neighbors"):
            reads_rel[0] = True
        sec_cond = (
            _compile_condition_expr(
                sec.condition,
                reads_rel=reads_rel,
                reads_dims=reads_dims,
                reads_props=reads_props,
                reads_qtys=reads_qtys,
                reads_ctrls=reads_ctrls,
            )
            if sec.condition is not None
            else None
        )
        sec_ir_list.append(
            IRSecondaryEvent(
                template=sec,
                condition_ir=sec_cond,
                delay_ms=sec.delay_ms(),
                duration_ms=sec.duration_ms(),
                allowed_rel_types=frozenset(sec.relationship_types),
            )
        )

    compiled = CompiledRule(
        rule=rule,
        ir_fingerprint=fp,
        sort_key=rule.sort_key(),
        effect_delay_ms=rule.effect_delay_ms(),
        effect_duration_ms=rule.effect_duration_ms(),
        component_uids_set=frozenset(rule.applicability.component_uids),
        type_keys_set=frozenset(rule.applicability.type_keys),
        excluded_type_keys_set=frozenset(rule.applicability.excluded_type_keys),
        categories_set=frozenset(rule.applicability.categories),
        required_tags_set=frozenset(rule.applicability.required_tags),
        trigger_event_types_set=frozenset(rule.trigger_event_types),
        preconditions_ir=pre_ir,
        blocking_conditions_ir=blk_ir,
        termination_conditions_ir=term_ir,
        relationship_conditions_ir=rel_conds_ir,  # type: ignore[arg-type]
        control_conditions_ir=ctrl_conds_ir,
        direct_effects_ir=direct_ir,
        conditional_effects_ir=cond_effs_ir,
        secondary_events_ir=tuple(sec_ir_list),
        dependencies=RuleDependencySummary(
            reads_relationships=reads_rel[0],
            reads_dimensions=frozenset(reads_dims),
            reads_properties=frozenset(reads_props),
            reads_quantities=frozenset(reads_qtys),
            reads_controls=frozenset(reads_ctrls),
            writes_dimensions=frozenset(writes_dims),
            writes_capabilities=frozenset(writes_caps),
            writes_properties=frozenset(writes_props),
            writes_quantities=frozenset(writes_qtys),
        ),
    )

    if use_cache:
        with _COMPILED_RULE_CACHE_LOCK:
            if len(_COMPILED_RULE_CACHE) >= _MAX_COMPILED_RULE_CACHE:
                _COMPILED_RULE_CACHE.clear()
            _COMPILED_RULE_CACHE[fp] = compiled

    return compiled


# ---------------------------------------------------------------------------
# Fast IR evaluators (tuple return values avoid Pydantic churn in hot loops)
# ---------------------------------------------------------------------------


def _resolve_ir_field(ref: IRFieldRef, ctx: EvaluationContext) -> tuple[bool, Any]:
    root = ref.root
    second = ref.second

    if root == "component":
        if second == "state" and ref.state_dim is not None:
            val = ctx.component_state.dimension_value(ref.state_dim)
            return True, None if val == "unknown" else val
        if second == "properties":
            tail = ref.tail
            if len(tail) == 1:
                k = tail[0]
                if k in ctx.component_properties:
                    return True, ctx.component_properties[k]
                return False, None
            return _lookup_nested(ctx.component_properties, list(tail))
        if second == "quantities":
            key = ref.tail[0]
            if key not in ctx.component_quantities:
                return False, None
            return True, ctx.component_quantities[key]
        if second == "capabilities":
            cap_key = ref.tail[0]
            cap = ctx.component_state.capabilities.get(cap_key)
            return (cap_key in ctx.component_state.capabilities.statuses), (
                None if cap == CapabilityStatus.UNKNOWN else cap.value
            )
        if second == "uid":
            return True, ctx.component_state.component_uid
        if second == "type_key":
            return True, ctx.component_state.type_key
        if second == "category":
            return True, ctx.component_category
        if second == "tags":
            return True, ctx.component_tags

    elif root == "actor":
        if second == "role":
            return True, ctx.actor_role
        if second == "capabilities":
            cap_key = ref.tail[0]
            cap = ctx.actor_capabilities.get(cap_key)
            return (cap_key in ctx.actor_capabilities.statuses), (
                None if cap == CapabilityStatus.UNKNOWN else cap.value
            )
        if second == "properties":
            return _lookup_nested(ctx.actor_properties, list(ref.tail))

    elif root == "event":
        if second == "id":
            return ctx.event_id is not None, ctx.event_id
        if second == "type":
            return ctx.event_type is not None, ctx.event_type
        if second == "occurred_at_ms":
            return ctx.event_occurred_at_ms is not None, ctx.event_occurred_at_ms
        if second == "priority":
            return ctx.event_priority is not None, ctx.event_priority
        if second == "source_uid":
            return ctx.event_source_uid is not None, ctx.event_source_uid
        if second == "target_uid":
            return ctx.event_target_uid is not None, ctx.event_target_uid
        if second == "payload":
            return _lookup_nested(ctx.event_payload, list(ref.tail))

    elif root == "relationship":
        if ctx.active_relationship is None:
            return False, None
        if second in _RELATIONSHIP_SCALAR_FIELDS:
            return second in ctx.active_relationship, ctx.active_relationship.get(second)
        if second == "properties":
            props = ctx.active_relationship.get("properties")
            if not isinstance(props, Mapping):
                return False, None
            return _lookup_nested(props, list(ref.tail))

    elif root == "controls":
        ctrl = ctx.controls.get(second)
        if ctrl is None:
            return False, None
        field = ref.tail[0]
        if field == "active":
            if ctrl.active == TriState.UNKNOWN:
                return True, None
            return True, ctrl.active == TriState.TRUE
        if field == "mode":
            return ctrl.mode is not None, ctrl.mode
        if field == "scope":
            return ctrl.scope is not None, ctrl.scope

    elif root == "context":
        return _lookup_nested(ctx.context, [second, *ref.tail])

    return False, None


def eval_ir_value(node: IRValueNode, ctx: EvaluationContext) -> tuple[Any, bool, tuple[str, ...]]:
    """Evaluate a compiled IRValueNode into (value, is_unknown, missing_inputs)."""
    if isinstance(node, IRConstValue):
        return node.value, node.is_unknown, ()

    if isinstance(node, IRFieldRef):
        exists, val = _resolve_ir_field(node, ctx)
        if not exists or val is None:
            return None, True, (node.path,)
        if isinstance(val, QuantityValue):
            if val.is_unknown:
                return val, True, (node.path,)
            return val, False, ()
        if isinstance(val, float):
            return to_finite_decimal(val), False, ()
        return val, False, ()

    if isinstance(node, IRArithBinary):
        lv, lu, lm = eval_ir_value(node.left, ctx)
        rv, ru, rm = eval_ir_value(node.right, ctx)
        missing = tuple(dict.fromkeys((*lm, *rm))) if (lm or rm) else ()
        val, is_unk = _apply_binary_arith(node.op, lv, rv, lu, ru)
        return val, is_unk, missing

    if isinstance(node, IRClamp):
        vv, vu, vm = eval_ir_value(node.value, ctx)
        mnv, mnu, mnm = eval_ir_value(node.min_value, ctx)
        mxv, mxu, mxm = eval_ir_value(node.max_value, ctx)
        missing = tuple(dict.fromkeys((*vm, *mnm, *mxm))) if (vm or mnm or mxm) else ()
        if isinstance(mnv, QuantityValue) and isinstance(mxv, QuantityValue):
            if mnv.compare(mxv, "<=") == TriState.FALSE:
                raise AstEvaluationError("Clamp min_value cannot exceed max_value.")
        elif not mnu and not mxu:
            if _is_numeric_scalar(mnv) and _is_numeric_scalar(mxv):
                if _as_decimal(mnv) > _as_decimal(mxv):
                    raise AstEvaluationError("Clamp min_value cannot exceed max_value.")
        s1_v, s1_u = _apply_binary_arith("max", vv, mnv, vu, mnu)
        s2_v, s2_u = _apply_binary_arith("min", s1_v, mxv, s1_u, mxu)
        return s2_v, s2_u, missing

    if isinstance(node, IRConvertUnit):
        iv, _iu, im = eval_ir_value(node.value, ctx)
        if iv is None:
            return QuantityValue.unknown(node.target_unit, convention=node.convention), True, im
        if not isinstance(iv, QuantityValue):
            raise IncompatibleUnitError(
                f"convert_unit requires a QuantityValue operand, got {type(iv).__name__}."
            )
        converted = iv.convert_to(node.target_unit)
        return converted, converted.is_unknown, im

    raise AstEvaluationError(f"Unsupported IR value node: {type(node).__name__}")


def _eval_ir_relationship_cond(node: IRRelationshipCond, ctx: EvaluationContext) -> tuple[TriState, tuple[str, ...]]:
    candidates: list[Mapping[str, Any]] = []
    if node.direction in ("any", "outgoing"):
        candidates.extend(ctx.outgoing_relationships)
    if node.direction in ("any", "incoming"):
        candidates.extend(ctx.incoming_relationships)

    matched_edges: list[Mapping[str, Any]] = []
    comp_uid = ctx.component_state.component_uid
    for rel in candidates:
        if node.canonical_rel_type is not None:
            rel_key = get_relationship_contract(str(rel.get("type_key", ""))).key
            if rel_key != node.canonical_rel_type:
                continue
        if node.target_type_key is not None:
            peer_uid = rel.get("target_uid") if rel.get("source_uid") == comp_uid else rel.get("source_uid")
            if ctx.component_type_by_uid.get(str(peer_uid)) != node.target_type_key:
                continue
        matched_edges.append(rel)

    if not matched_edges:
        return TriState.FALSE, ()

    if node.event_class is not None and node.expected_outcome is not None:
        truths: list[TriState] = []
        missing: list[str] = []
        for rel in matched_edges:
            decision = evaluate_edge_propagation(
                str(rel["type_key"]),
                node.event_class,
                rel.get("properties") if isinstance(rel.get("properties"), Mapping) else {},
            )
            if decision.outcome == node.expected_outcome:
                truths.append(TriState.TRUE)
            elif decision.outcome == PropagationOutcome.INDETERMINATE:
                truths.append(TriState.UNKNOWN)
                rel_id = rel.get("relationship_id", rel.get("type_key", "rel"))
                for inp in decision.missing_inputs:
                    missing.append(f"relationship.{rel_id}.{inp}")
            else:
                truths.append(TriState.FALSE)
        overall = tri_or(*truths)
        return overall, (() if overall == TriState.TRUE else tuple(dict.fromkeys(missing)))

    if node.property_key is not None:
        truths = []
        missing = []
        for rel in matched_edges:
            props = rel.get("properties") if isinstance(rel.get("properties"), Mapping) else {}
            if node.property_key not in props or props[node.property_key] is None:
                truths.append(TriState.UNKNOWN)
                rel_id = rel.get("relationship_id", rel.get("type_key", "rel"))
                missing.append(f"relationship.{rel_id}.{node.property_key}")
            else:
                truths.append(
                    _compare_values_3vl(
                        "eq",
                        props[node.property_key],
                        node.expected_value,
                        False,
                        node.expected_value is None,
                    )
                )
        overall = tri_or(*truths)
        return overall, (() if overall == TriState.TRUE else tuple(dict.fromkeys(missing)))

    return TriState.TRUE, ()


def eval_ir_condition(node: IRCondNode, ctx: EvaluationContext) -> tuple[TriState, tuple[str, ...]]:
    """Evaluate a compiled IRCondNode under exact Kleene 3VL into (truth, missing_inputs)."""
    if isinstance(node, IRConstCond):
        return node.truth, ()

    if isinstance(node, IRCompareCond):
        lv, lu, lm = eval_ir_value(node.left, ctx)
        rv, ru, rm = eval_ir_value(node.right, ctx)
        truth = _compare_values_3vl(node.op, lv, rv, lu, ru)
        if truth == TriState.UNKNOWN:
            return truth, (tuple(dict.fromkeys((*lm, *rm))) if (lm or rm) else ())
        return truth, ()

    if isinstance(node, IRAllCond):
        truths: list[TriState] = []
        missing: list[str] = []
        for ch in node.children:
            t_val, m_val = eval_ir_condition(ch, ctx)
            truths.append(t_val)
            if m_val:
                missing.extend(m_val)
        overall = tri_and(*truths)
        return overall, (tuple(dict.fromkeys(missing)) if overall == TriState.UNKNOWN else ())

    if isinstance(node, IRAnyCond):
        truths = []
        missing = []
        for ch in node.children:
            t_val, m_val = eval_ir_condition(ch, ctx)
            truths.append(t_val)
            if m_val:
                missing.extend(m_val)
        overall = tri_or(*truths)
        return overall, (tuple(dict.fromkeys(missing)) if overall == TriState.UNKNOWN else ())

    if isinstance(node, IRNotCond):
        t_val, m_val = eval_ir_condition(node.child, ctx)
        return tri_not(t_val), (m_val if t_val == TriState.UNKNOWN else ())

    if isinstance(node, IRPresenceCond):
        exists, val = _resolve_ir_field(node.ref, ctx)
        is_known = exists and val is not None and not (isinstance(val, QuantityValue) and val.is_unknown)
        if node.op == "exists":
            return (TriState.TRUE if exists else TriState.FALSE), ()
        if node.op == "is_known":
            return (TriState.TRUE if is_known else TriState.FALSE), ()
        return (TriState.TRUE if not is_known else TriState.FALSE), ()

    if isinstance(node, IRHasCapabilityCond):
        caps = ctx.component_state.capabilities if node.subject == "component" else ctx.actor_capabilities
        status = caps.get(node.capability)
        if status == CapabilityStatus.UNKNOWN:
            return TriState.UNKNOWN, (node.missing_label,)
        if status == CapabilityStatus.AVAILABLE:
            return TriState.TRUE, ()
        if node.require_status == "usable" and status == CapabilityStatus.DEGRADED:
            return TriState.TRUE, ()
        return TriState.FALSE, ()

    if isinstance(node, IRControlActiveCond):
        ctrl = ctx.controls.get(node.control_id)
        if ctrl is None or ctrl.active == TriState.FALSE:
            return TriState.FALSE, ()
        if ctrl.active == TriState.UNKNOWN:
            return TriState.UNKNOWN, (node.missing_active_label,)
        if node.required_mode is None:
            return TriState.TRUE, ()
        if ctrl.mode is None:
            return TriState.UNKNOWN, (node.missing_mode_label,)
        return (TriState.TRUE if ctrl.mode == node.required_mode else TriState.FALSE), ()

    if isinstance(node, IRMembershipCond):
        tv, tu, tm = eval_ir_value(node.target, ctx)
        if tu:
            return TriState.UNKNOWN, tm
        elem_truths: list[TriState] = []
        for item_ir in node.values:
            iv, iu, _im = eval_ir_value(item_ir, ctx)
            elem_truths.append(_compare_values_3vl("eq", tv, iv, False, iu))
        is_member = tri_or(*elem_truths)
        return (is_member if node.op == "in" else tri_not(is_member)), ()

    if isinstance(node, IRRelationshipCond):
        return _eval_ir_relationship_cond(node, ctx)

    raise AstEvaluationError(f"Unsupported IR condition node: {type(node).__name__}")


def _eval_compiled_effect_to_slot_write(
    compiled_eff: IRCompiledEffect,
    world: SimulationWorldState,
    default_component_uid: str,
    ctx: EvaluationContext,
    *,
    priority: int,
    rule_id: str | None,
    event_id: str,
    occurred_at_ms: Decimal,
    reversible: bool,
    duration_ms: Decimal | None,
    policy_hint: Any,
) -> ProposedSlotWrite:
    effect = compiled_eff.effect
    target_uid = effect.target_component_uid or default_component_uid
    target_comp = world.get_component(target_uid)

    if isinstance(effect, SetDimensionEffect):
        return ProposedSlotWrite.model_construct(
            component_uid=target_uid,
            target_kind="dimension",
            target_name=effect.dimension.value,
            new_value=effect.value,
            priority=priority,
            rule_id=rule_id,
            event_id=event_id,
            occurred_at_ms=occurred_at_ms,
            reversible=reversible,
            duration_ms=duration_ms,
            policy_hint=policy_hint,
            remove_if_absent=False,
        )

    if isinstance(effect, SetCapabilityEffect):
        return ProposedSlotWrite.model_construct(
            component_uid=target_uid,
            target_kind="capability",
            target_name=effect.capability,
            new_value=effect.status,
            priority=priority,
            rule_id=rule_id,
            event_id=event_id,
            occurred_at_ms=occurred_at_ms,
            reversible=reversible,
            duration_ms=duration_ms,
            policy_hint=policy_hint,
            remove_if_absent=False,
        )

    if isinstance(effect, SetQuantityEffect):
        if compiled_eff.expr_ir is None:
            raise EffectApplicationError(f"Missing compiled expression for SetQuantityEffect '{effect.quantity_key}'.")
        val, _is_unk, _m = eval_ir_value(compiled_eff.expr_ir, ctx)
        existing_q = target_comp.quantities.get(effect.quantity_key)
        if val is None:
            if existing_q is not None:
                new_q = QuantityValue.unknown(existing_q.unit, convention=existing_q.convention)
            else:
                raise EffectApplicationError(
                    f"Cannot set unknown unitless value on undeclared quantity '{target_uid}.{effect.quantity_key}'."
                )
        elif isinstance(val, QuantityValue):
            new_q = val
            if existing_q is not None and not are_units_compatible(
                existing_q.unit, new_q.unit, convention=existing_q.convention
            ):
                raise IncompatibleUnitError(
                    f"Cannot overwrite quantity '{target_uid}.{effect.quantity_key}' "
                    f"('{existing_q.unit}') with incompatible unit '{new_q.unit}'."
                )
        else:
            raise IncompatibleUnitError(
                f"SetQuantityEffect on '{target_uid}.{effect.quantity_key}' requires a QuantityValue result."
            )
        return ProposedSlotWrite.model_construct(
            component_uid=target_uid,
            target_kind="quantity",
            target_name=effect.quantity_key,
            new_value=new_q,
            priority=priority,
            rule_id=rule_id,
            event_id=event_id,
            occurred_at_ms=occurred_at_ms,
            reversible=reversible,
            duration_ms=duration_ms,
            policy_hint=policy_hint,
            remove_if_absent=False,
        )

    if isinstance(effect, AdjustQuantityEffect):
        if compiled_eff.expr_ir is None:
            raise EffectApplicationError(
                f"Missing compiled operand for AdjustQuantityEffect '{effect.quantity_key}'."
            )
        current_q = target_comp.quantities.get(effect.quantity_key)
        op_val, op_unk, _m = eval_ir_value(compiled_eff.expr_ir, ctx)
        if effect.operation == "div":
            if isinstance(op_val, QuantityValue) and op_val.value is not None and op_val.value == 0:
                raise QuantityDivisionByZeroError("Division by zero quantity is not permitted.")
            if not isinstance(op_val, QuantityValue) and not op_unk and _is_numeric_scalar(op_val) and _as_decimal(op_val) == 0:
                raise QuantityDivisionByZeroError("Division by zero is not permitted.")
        if current_q is None:
            if effect.operation in ("add", "sub") and isinstance(op_val, QuantityValue):
                new_q = QuantityValue.unknown(op_val.unit, convention=op_val.convention)
            else:
                raise EffectApplicationError(
                    f"Cannot adjust missing quantity '{target_uid}.{effect.quantity_key}' with '{effect.operation}'."
                )
        else:
            res_val, _ = _apply_binary_arith(
                effect.operation, current_q, op_val, current_q.is_unknown, op_unk
            )
            if not isinstance(res_val, QuantityValue):
                raise EffectApplicationError(
                    f"AdjustQuantityEffect on '{target_uid}.{effect.quantity_key}' did not yield a QuantityValue."
                )
            new_q = res_val
        return ProposedSlotWrite.model_construct(
            component_uid=target_uid,
            target_kind="quantity",
            target_name=effect.quantity_key,
            new_value=new_q,
            priority=priority,
            rule_id=rule_id,
            event_id=event_id,
            occurred_at_ms=occurred_at_ms,
            reversible=reversible,
            duration_ms=duration_ms,
            policy_hint=policy_hint,
            remove_if_absent=False,
        )

    if isinstance(effect, SetPropertyEffect):
        if compiled_eff.expr_ir is None:
            raise EffectApplicationError(
                f"Missing compiled expression for SetPropertyEffect '{effect.property_key}'."
            )
        val, _is_unk, _m = eval_ir_value(compiled_eff.expr_ir, ctx)
        if isinstance(val, float):
            val = to_finite_decimal(val)
        return ProposedSlotWrite.model_construct(
            component_uid=target_uid,
            target_kind="property",
            target_name=effect.property_key,
            new_value=val,
            priority=priority,
            rule_id=rule_id,
            event_id=event_id,
            occurred_at_ms=occurred_at_ms,
            reversible=reversible,
            duration_ms=duration_ms,
            policy_hint=policy_hint,
            remove_if_absent=False,
        )

    raise EffectApplicationError(f"Unsupported StateEffect type: {type(effect).__name__}")


def _resolve_ir_secondary_targets(
    sec_ir: IRSecondaryEvent,
    world: SimulationWorldState,
    source_uid: str,
) -> list[str]:
    tpl = sec_ir.template
    if tpl.target_mode == "same_component":
        return [source_uid]
    if tpl.target_mode == "explicit":
        if tpl.target_component_uid and tpl.target_component_uid in world.components:
            return [tpl.target_component_uid]
        return []
    allowed = sec_ir.allowed_rel_types
    if tpl.target_mode == "outgoing_neighbors":
        targets = {
            r.target_uid
            for r in world.outgoing_relationships(source_uid)
            if (not allowed or r.type_key in allowed) and r.target_uid in world.components
        }
        return sorted(targets)
    if tpl.target_mode == "incoming_neighbors":
        targets = {
            r.source_uid
            for r in world.incoming_relationships(source_uid)
            if (not allowed or r.type_key in allowed) and r.source_uid in world.components
        }
        return sorted(targets)
    return []


def evaluate_prepared_rule(
    compiled: CompiledRule,
    world: SimulationWorldState,
    component_uid: str,
    *,
    event_id: str | None = None,
    event_type: str | None = None,
    event_occurred_at_ms: Decimal = Decimal("0"),
    event_priority: int | None = None,
    event_source_uid: str | None = None,
    event_target_uid: str | None = None,
    event_payload: dict[str, Any] | None = None,
    event_duration_ms: Decimal | None = None,
    event_reversible: bool = False,
    policy_override: UnknownDataPolicy | None = None,
    active_relationship: Any = None,
    prepared_ctx: EvaluationContext | None = None,
) -> RuleEvaluationReport:
    """Evaluate a precompiled CompiledRule with 100% semantic parity to evaluate_transition_rule()."""
    rule = compiled.rule
    comp = world.get_component(component_uid)
    effective_policy = policy_override or rule.unknown_data_policy
    event_present = event_type is not None

    applicable = rule.enabled and compiled.matches_component(
        component_uid=comp.component_uid,
        type_key=comp.type_key,
        category=comp.category,
        tags=comp.tags,
    )
    if event_present and event_type not in compiled.trigger_event_types_set:
        applicable = False
    if event_target_uid is not None and event_target_uid != component_uid:
        applicable = False

    if not applicable:
        outcome = evaluate_rule_transition(
            applicable=False,
            precondition=TriState.FALSE,
            blocked_by_control=TriState.FALSE,
            policy=effective_policy,
        )
        decision = decide_event_execution(
            outcome,
            event_present=event_present,
            simulation_supported=rule.simulation_supported,
        )
        return RuleEvaluationReport.model_construct(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            component_uid=component_uid,
            evaluation=outcome,
            decision=decision,
            terminated=TriState.FALSE,
            proposed_writes=(),
            emitted_events=(),
            conditional_missing_inputs=(),
            effect_delay_ms=Decimal("0"),
            effect_duration_ms=None,
            reversible=False,
        )

    if prepared_ctx is not None:
        ctx = prepared_ctx
    elif not compiled.dependencies.reads_relationships and active_relationship is None:
        # Fast lightweight context skipping relationship eval-dict materialization when rule never touches edges
        ctx = EvaluationContext.model_construct(
            component_state=comp.state,
            component_category=comp.category,
            component_tags=comp.tags,
            component_properties=comp.properties,
            component_quantities=comp.quantities,
            controls=comp.controls,
            actor_role=world.actor.role,
            actor_capabilities=world.actor.capabilities,
            actor_properties=world.actor.properties,
            event_id=event_id,
            event_type=event_type,
            event_occurred_at_ms=event_occurred_at_ms if event_present else None,
            event_priority=event_priority,
            event_source_uid=event_source_uid,
            event_target_uid=event_target_uid or (component_uid if event_present else None),
            event_payload=copy.deepcopy(event_payload) if event_payload else {},
            active_relationship=None,
            outgoing_relationships=(),
            incoming_relationships=(),
            component_type_by_uid=world.get_index().component_type_by_uid,
            context=world.context,
        )
    else:
        ctx = world.build_eval_context(
            component_uid,
            event_id=event_id,
            event_type=event_type,
            event_occurred_at_ms=event_occurred_at_ms if event_present else None,
            event_priority=event_priority,
            event_source_uid=event_source_uid,
            event_target_uid=event_target_uid or (component_uid if event_present else None),
            event_payload=event_payload,
            active_relationship=active_relationship,
        )

    pre_truths: list[TriState] = []
    block_truths: list[TriState] = []
    missing_inputs: list[str] = []

    for req_prop in rule.required_properties:
        if req_prop in comp.quantities:
            qv = comp.quantities[req_prop]
            if qv.is_unknown:
                pre_truths.append(TriState.UNKNOWN)
                missing_inputs.append(f"component.quantities.{req_prop}")
            else:
                pre_truths.append(TriState.TRUE)
        elif req_prop in comp.properties and comp.properties[req_prop] is not None:
            pre_truths.append(TriState.TRUE)
        else:
            pre_truths.append(TriState.UNKNOWN)
            missing_inputs.append(f"component.properties.{req_prop}")

    for cap_name in rule.required_capabilities:
        cap_status = comp.state.capabilities.get(cap_name)
        if cap_status == CapabilityStatus.AVAILABLE:
            pre_truths.append(TriState.TRUE)
        elif cap_status == CapabilityStatus.UNKNOWN:
            pre_truths.append(TriState.UNKNOWN)
            missing_inputs.append(f"component.capabilities.{cap_name}")
        else:
            pre_truths.append(TriState.FALSE)

    for cap_name in rule.required_actor_capabilities:
        cap_status = world.actor.capabilities.get(cap_name)
        if cap_status == CapabilityStatus.AVAILABLE:
            pre_truths.append(TriState.TRUE)
        elif cap_status == CapabilityStatus.UNKNOWN:
            pre_truths.append(TriState.UNKNOWN)
            missing_inputs.append(f"actor.capabilities.{cap_name}")
        else:
            pre_truths.append(TriState.FALSE)

    for rel_cond_ir in compiled.relationship_conditions_ir:
        rel_t, rel_m = eval_ir_condition(rel_cond_ir, ctx)
        pre_truths.append(rel_t)
        if rel_m:
            missing_inputs.extend(rel_m)

    for ctrl_role, ctrl_ir in compiled.control_conditions_ir:
        ctrl_t, ctrl_m = eval_ir_condition(ctrl_ir, ctx)
        if ctrl_role == "requires_active":
            pre_truths.append(ctrl_t)
        else:
            block_truths.append(ctrl_t)
        if ctrl_m:
            missing_inputs.extend(ctrl_m)

    if compiled.preconditions_ir is not None:
        pre_t, pre_m = eval_ir_condition(compiled.preconditions_ir, ctx)
        pre_truths.append(pre_t)
        if pre_m:
            missing_inputs.extend(pre_m)

    if compiled.blocking_conditions_ir is not None:
        blk_t, blk_m = eval_ir_condition(compiled.blocking_conditions_ir, ctx)
        block_truths.append(blk_t)
        if blk_m:
            missing_inputs.extend(blk_m)

    overall_pre = tri_and(*pre_truths) if pre_truths else TriState.TRUE
    overall_block = tri_or(*block_truths) if block_truths else TriState.FALSE
    effective_missing = (
        tuple(dict.fromkeys(missing_inputs))
        if (overall_pre == TriState.UNKNOWN or overall_block == TriState.UNKNOWN)
        else ()
    )

    outcome = evaluate_rule_transition(
        applicable=True,
        precondition=overall_pre,
        blocked_by_control=overall_block,
        policy=effective_policy,
        missing_inputs=effective_missing,
    )
    decision = decide_event_execution(
        outcome,
        event_present=event_present,
        simulation_supported=rule.simulation_supported,
    )

    terminated = TriState.FALSE
    if compiled.termination_conditions_ir is not None:
        terminated, _ = eval_ir_condition(compiled.termination_conditions_ir, ctx)

    if not decision.should_execute or terminated == TriState.TRUE:
        return RuleEvaluationReport.model_construct(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            component_uid=component_uid,
            evaluation=outcome,
            decision=decision,
            terminated=terminated,
            proposed_writes=(),
            emitted_events=(),
            conditional_missing_inputs=(),
            effect_delay_ms=Decimal("0"),
            effect_duration_ms=None,
            reversible=False,
        )

    eff_delay_ms = compiled.effect_delay_ms
    eff_duration_ms = compiled.effect_duration_ms if rule.effect_duration is not None else event_duration_ms
    eff_reversible = rule.reversible or (event_reversible and eff_duration_ms is not None)
    eff_event_id = _bound_synthetic_event_id(event_id or f"eval_{rule.rule_id}_{component_uid}")
    effective_priority = rule.priority
    write_time_ms = event_occurred_at_ms + eff_delay_ms

    proposed: list[ProposedSlotWrite] = []
    cond_missing: list[str] = []

    for c_eff in compiled.direct_effects_ir:
        proposed.append(
            _eval_compiled_effect_to_slot_write(
                c_eff,
                world,
                component_uid,
                ctx,
                priority=effective_priority,
                rule_id=rule.rule_id,
                event_id=eff_event_id,
                occurred_at_ms=write_time_ms,
                reversible=eff_reversible,
                duration_ms=eff_duration_ms,
                policy_hint=rule.conflict_policy,
            )
        )

    for cond_block in compiled.conditional_effects_ir:
        g_truth, g_missing = eval_ir_condition(cond_block.condition_ir, ctx)
        should_apply_cond = g_truth == TriState.TRUE or (
            g_truth == TriState.UNKNOWN
            and effective_policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
        )
        if g_truth == TriState.UNKNOWN and g_missing:
            cond_missing.extend(g_missing)
        if should_apply_cond:
            for c_eff in cond_block.effects:
                proposed.append(
                    _eval_compiled_effect_to_slot_write(
                        c_eff,
                        world,
                        component_uid,
                        ctx,
                        priority=effective_priority,
                        rule_id=rule.rule_id,
                        event_id=eff_event_id,
                        occurred_at_ms=write_time_ms,
                        reversible=eff_reversible,
                        duration_ms=eff_duration_ms,
                        policy_hint=rule.conflict_policy,
                    )
                )

    emissions: list[ResolvedSecondaryEmission] = []
    for sec_ir in compiled.secondary_events_ir:
        if sec_ir.condition_ir is not None:
            s_truth, s_missing = eval_ir_condition(sec_ir.condition_ir, ctx)
            sec_allowed = s_truth == TriState.TRUE or (
                s_truth == TriState.UNKNOWN
                and effective_policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
            )
            if s_truth == TriState.UNKNOWN and s_missing:
                cond_missing.extend(s_missing)
            if not sec_allowed:
                continue
        tpl = sec_ir.template
        for target_uid in _resolve_ir_secondary_targets(sec_ir, world, component_uid):
            emissions.append(
                ResolvedSecondaryEmission(
                    event_type=tpl.event_type,
                    source_component_uid=component_uid,
                    target_component_uid=target_uid,
                    rule_id=rule.rule_id,
                    delay_ms=sec_ir.delay_ms,
                    duration_ms=sec_ir.duration_ms,
                    reversible=tpl.reversible,
                    priority=tpl.priority if tpl.priority is not None else rule.priority,
                    payload=copy.deepcopy(tpl.payload) if tpl.payload else {},
                )
            )

    return RuleEvaluationReport.model_construct(
        rule_id=rule.rule_id,
        rule_version=rule.version,
        component_uid=component_uid,
        evaluation=outcome,
        decision=decision,
        terminated=terminated,
        proposed_writes=tuple(proposed),
        emitted_events=tuple(emissions),
        conditional_missing_inputs=tuple(dict.fromkeys(cond_missing)) if cond_missing else (),
        effect_delay_ms=eff_delay_ms,
        effect_duration_ms=eff_duration_ms,
        reversible=eff_reversible,
    )


# ---------------------------------------------------------------------------
# Multi-level indexed PreparedRuleSet
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class PreparedRuleSet:
    """Pre-compiled, canonically ordered, multi-level indexed rule set for SimulationEngine & PropagationEngine."""

    rules: tuple[CompiledRule, ...]
    ruleset_fingerprint: str
    by_event_type: dict[str, tuple[CompiledRule, ...]]
    # Multi-level applicability sub-indices per event_type keyed by canonical rule index for O(1) candidate lookup
    _universal_by_event: dict[str, tuple[tuple[int, CompiledRule], ...]]
    _by_event_type_key: dict[tuple[str, str], tuple[tuple[int, CompiledRule], ...]]
    _by_event_uid: dict[tuple[str, str], tuple[tuple[int, CompiledRule], ...]]

    def rules_for_event_type(self, event_type: str) -> tuple[CompiledRule, ...]:
        """Return all compiled rules triggered by event_type in canonical sort_key order."""
        return self.by_event_type.get(event_type, ())

    def matching_rules(
        self,
        event_type: str,
        *,
        component_uid: str,
        type_key: str,
        category: str,
        tags: tuple[str, ...],
    ) -> tuple[CompiledRule, ...]:
        """Return ONLY enabled, applicable compiled rules for (event_type, component) in canonical order."""
        candidates: list[tuple[int, CompiledRule]] = []
        seen_idx: set[int] = set()
        for bucket in (
            self._universal_by_event.get(event_type, ()),
            self._by_event_type_key.get((event_type, type_key), ()),
            self._by_event_uid.get((event_type, component_uid), ()),
        ):
            for idx, cr in bucket:
                if idx in seen_idx:
                    continue
                seen_idx.add(idx)
                if cr.rule.enabled and cr.matches_component(
                    component_uid=component_uid,
                    type_key=type_key,
                    category=category,
                    tags=tags,
                ):
                    candidates.append((idx, cr))
        if len(candidates) > 1:
            candidates.sort(key=lambda item: item[0])
        return tuple(cr for _idx, cr in candidates)


def prepare_rule_set(rules: Iterable[TransitionRule], *, use_cache: bool = True) -> PreparedRuleSet:
    """Compile and multi-level index an Iterable[TransitionRule] preserving canonical sort_key order."""
    sorted_raw = sorted(rules, key=lambda r: r.sort_key())
    compiled_list = tuple(compile_transition_rule(r, use_cache=use_cache) for r in sorted_raw)

    fp_hasher = hashlib.sha256()
    by_event_lists: dict[str, list[CompiledRule]] = defaultdict(list)
    univ_lists: dict[str, list[tuple[int, CompiledRule]]] = defaultdict(list)
    by_tk_lists: dict[tuple[str, str], list[tuple[int, CompiledRule]]] = defaultdict(list)
    by_uid_lists: dict[tuple[str, str], list[tuple[int, CompiledRule]]] = defaultdict(list)

    for idx, cr in enumerate(compiled_list):
        fp_hasher.update(cr.ir_fingerprint.encode("ascii"))
        entry = (idx, cr)
        for ev_type in cr.rule.trigger_event_types:
            by_event_lists[ev_type].append(cr)
            if cr.component_uids_set:
                for uid in cr.component_uids_set:
                    by_uid_lists[(ev_type, uid)].append(entry)
            elif cr.type_keys_set:
                for tk in cr.type_keys_set:
                    by_tk_lists[(ev_type, tk)].append(entry)
            else:
                univ_lists[ev_type].append(entry)

    return PreparedRuleSet(
        rules=compiled_list,
        ruleset_fingerprint=fp_hasher.hexdigest(),
        by_event_type={k: tuple(v) for k, v in by_event_lists.items()},
        _universal_by_event={k: tuple(v) for k, v in univ_lists.items()},
        _by_event_type_key={k: tuple(v) for k, v in by_tk_lists.items()},
        _by_event_uid={k: tuple(v) for k, v in by_uid_lists.items()},
    )


__all__ = [
    "CompiledRule",
    "IRAllCond",
    "IRAnyCond",
    "IRArithBinary",
    "IRClamp",
    "IRCompareCond",
    "IRCompiledEffect",
    "IRCondNode",
    "IRConditionalEffect",
    "IRConstCond",
    "IRConstValue",
    "IRControlActiveCond",
    "IRConvertUnit",
    "IRFieldRef",
    "IRHasCapabilityCond",
    "IRMembershipCond",
    "IRNotCond",
    "IRPresenceCond",
    "IRRelationshipCond",
    "IRSecondaryEvent",
    "IRValueNode",
    "PreparedRuleSet",
    "RuleDependencySummary",
    "RuleEvaluationStatus",
    "clear_rule_ir_cache",
    "compile_transition_rule",
    "compute_rule_fingerprint",
    "eval_ir_condition",
    "eval_ir_value",
    "evaluate_prepared_rule",
    "invalidate_rule_ir_cache",
    "prepare_rule_set",
]
