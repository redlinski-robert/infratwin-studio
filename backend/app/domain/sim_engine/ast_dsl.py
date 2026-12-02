"""Safe typed declarative AST/DSL and Kleene 3VL evaluator for transition rules (INFRA-107 / SIM-ENG-02,03,04).

Security and correctness guarantees:
- Zero dynamic code execution (no eval, exec, compile, regex backtracking, SQL/Cypher/shell).
- Strictly discriminated Pydantic v2 AST nodes with static bounds validated before execution:
  MAX_AST_DEPTH = 12, MAX_AST_NODES = 128, MAX_COLLECTION_SIZE = 64, MAX_STRING_LEN = 256.
- Strict allowlisted field paths blocking dunder attributes, private names, and control characters.
- Exact Decimal and unit-aware QuantityValue arithmetic and comparisons rejecting NaN, Infinity,
  division by zero, numeric overflow, and incompatible physical dimensions.
- Kleene three-valued logic (TRUE, FALSE, UNKNOWN) with explicit missing_inputs propagation.
- Deterministic JSON and safe YAML round-trip serialization.
"""
from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from decimal import Decimal
from typing import Annotated, Any, Literal, Protocol, Union

import yaml
from pydantic import ConfigDict, Field, TypeAdapter, field_serializer, model_validator

from app.domain.semantics.component_state import (
    ALL_STATE_DIMENSIONS,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    StateDimension,
)
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
    get_relationship_contract,
)
from app.domain.semantics.units import (
    MAX_FINITE_MAGNITUDE,
    IncompatibleUnitError,
    InvalidQuantityValueError,
    PhysicalDimension,
    QuantityDivisionByZeroError,
    QuantityOverflowError,
    UnitConvention,
    resolve_unit,
    to_finite_decimal,
)
from app.domain.semantics.unknown_logic import (
    TriState,
    tri_and,
    tri_not,
    tri_or,
)

AST_DSL_SCHEMA_VERSION = "1.0.0"
MAX_AST_DEPTH = 12
MAX_AST_NODES = 128
MAX_COLLECTION_SIZE = 64
MAX_STRING_LEN = 256
MAX_PATH_SEGMENTS = 6

_SEGMENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_CAPABILITY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_VALID_DIMENSION_NAMES: frozenset[str] = frozenset(d.value for d in ALL_STATE_DIMENSIONS)
_DIMENSIONLESS_UNITS: frozenset[str] = frozenset({"1", "unit", "ratio"})

_ALLOWED_PATH_ROOTS: frozenset[str] = frozenset(
    {
        "component",
        "actor",
        "event",
        "relationship",
        "controls",
        "context",
    }
)
_COMPONENT_SCALAR_FIELDS: frozenset[str] = frozenset({"uid", "type_key", "category", "tags"})
_COMPONENT_SUBTREES: frozenset[str] = frozenset({"properties", "state", "capabilities", "quantities"})
_ACTOR_SCALAR_FIELDS: frozenset[str] = frozenset({"role"})
_ACTOR_SUBTREES: frozenset[str] = frozenset({"capabilities", "properties"})
_EVENT_SCALAR_FIELDS: frozenset[str] = frozenset(
    {"id", "type", "occurred_at_ms", "priority", "source_uid", "target_uid"}
)
_RELATIONSHIP_SCALAR_FIELDS: frozenset[str] = frozenset({"id", "type_key", "source_uid", "target_uid"})
_CONTROL_FIELDS: frozenset[str] = frozenset({"active", "mode", "scope"})


class SimEngineError(ValueError):
    """Base controlled error for the deterministic simulation core."""


class AstValidationError(SimEngineError):
    """Raised when a declarative AST expression violates schema, security, or structural limits."""


class AstEvaluationError(SimEngineError):
    """Raised when evaluating a declarative AST expression hits an illegal runtime operation."""


def _validate_safe_string(value: str, *, field_name: str = "value") -> str:
    if len(value) > MAX_STRING_LEN:
        raise AstValidationError(
            f"String {field_name} length {len(value)} exceeds limit {MAX_STRING_LEN}."
        )
    if _CONTROL_CHAR_RE.search(value):
        raise AstValidationError(f"Control characters are forbidden in DSL {field_name}.")
    return value


def assert_finite_nested(value: Any, *, field_name: str = "payload", _depth: int = 0) -> None:
    """Recursively reject NaN, Infinity, or overflowing numbers inside untyped dicts/lists."""
    if _depth > MAX_AST_DEPTH:
        raise AstValidationError(f"Nested depth exceeded limit ({MAX_AST_DEPTH}) in {field_name}.")
    if isinstance(value, float):
        to_finite_decimal(value)
    elif isinstance(value, Decimal):
        to_finite_decimal(value)
    elif isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > int(MAX_FINITE_MAGNITUDE):
            raise QuantityOverflowError(f"Integer value in {field_name} exceeds finite magnitude bound.")
    elif isinstance(value, dict):
        for k, v in value.items():
            assert_finite_nested(v, field_name=f"{field_name}.{k}", _depth=_depth + 1)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            assert_finite_nested(item, field_name=f"{field_name}[{idx}]", _depth=_depth + 1)


def validate_dsl_path(path: str) -> str:
    """Validate that a DSL field path is strictly within the allowlisted read-only namespaces."""
    if not isinstance(path, str) or not path:
        raise AstValidationError("DSL field path must be a non-empty string.")
    if len(path) > MAX_STRING_LEN or _CONTROL_CHAR_RE.search(path):
        raise AstValidationError(f"Invalid characters or length in DSL path: {path!r}")
    if "__" in path:
        raise AstValidationError(f"Dunder segments are forbidden in DSL path: {path!r}")

    segments = path.split(".")
    if len(segments) < 2 or len(segments) > MAX_PATH_SEGMENTS:
        raise AstValidationError(
            f"DSL path '{path}' must have between 2 and {MAX_PATH_SEGMENTS} segments."
        )
    for seg in segments:
        if not _SEGMENT_RE.match(seg):
            raise AstValidationError(f"Unsafe or malformed segment {seg!r} in DSL path '{path}'.")

    root, second = segments[0], segments[1]
    if root not in _ALLOWED_PATH_ROOTS:
        raise AstValidationError(f"Disallowed DSL root namespace {root!r} in path '{path}'.")

    if root == "component":
        if second in _COMPONENT_SCALAR_FIELDS:
            if len(segments) != 2:
                raise AstValidationError(f"Component scalar path '{path}' cannot have child segments.")
            return path
        if second == "state":
            if len(segments) != 3 or segments[2] not in _VALID_DIMENSION_NAMES:
                raise AstValidationError(f"Unknown component state dimension in DSL path '{path}'.")
            return path
        if second == "capabilities":
            if len(segments) != 3 or not _CAPABILITY_RE.match(segments[2]):
                raise AstValidationError(f"Invalid component capability path '{path}'.")
            return path
        if second == "quantities":
            if len(segments) != 3:
                raise AstValidationError(f"Component quantity path '{path}' must have 3 segments.")
            return path
        if second == "properties":
            if len(segments) < 3:
                raise AstValidationError(f"Component property path '{path}' requires a property name.")
            return path
        raise AstValidationError(f"Unsupported component subtree {second!r} in DSL path '{path}'.")

    if root == "actor":
        if second in _ACTOR_SCALAR_FIELDS:
            if len(segments) != 2:
                raise AstValidationError(f"Actor scalar path '{path}' cannot have child segments.")
            return path
        if second == "capabilities":
            if len(segments) != 3 or not _CAPABILITY_RE.match(segments[2]):
                raise AstValidationError(f"Invalid actor capability path '{path}'.")
            return path
        if second == "properties":
            if len(segments) < 3:
                raise AstValidationError(f"Actor property path '{path}' requires a property name.")
            return path
        raise AstValidationError(f"Unsupported actor subtree {second!r} in DSL path '{path}'.")

    if root == "event":
        if second in _EVENT_SCALAR_FIELDS:
            if len(segments) != 2:
                raise AstValidationError(f"Event scalar path '{path}' cannot have child segments.")
            return path
        if second == "payload":
            if len(segments) < 3:
                raise AstValidationError(f"Event payload path '{path}' requires a key.")
            return path
        raise AstValidationError(f"Unsupported event field {second!r} in DSL path '{path}'.")

    if root == "relationship":
        if second in _RELATIONSHIP_SCALAR_FIELDS:
            if len(segments) != 2:
                raise AstValidationError(f"Relationship scalar path '{path}' cannot have child segments.")
            return path
        if second == "properties":
            if len(segments) < 3:
                raise AstValidationError(f"Relationship property path '{path}' requires a key.")
            return path
        raise AstValidationError(f"Unsupported relationship field {second!r} in DSL path '{path}'.")

    if root == "controls":
        if len(segments) != 3 or segments[2] not in _CONTROL_FIELDS:
            raise AstValidationError(
                f"Control path '{path}' must match controls.<control_id>.(active|mode|scope)."
            )
        return path

    # root == "context"
    return path


ScalarLiteral = Union[str, int, Decimal, bool, None]


class LiteralScalarExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["literal"] = "literal"
    value: ScalarLiteral
    value_type: Literal["decimal"] | None = None

    @model_validator(mode="before")
    @classmethod
    def coerce_scalar_value(cls, data: Any) -> Any:
        if isinstance(data, dict) and "value" in data:
            raw = data["value"]
            vtype = data.get("value_type")
            if vtype == "decimal" and raw is not None:
                data = dict(data)
                data["value"] = to_finite_decimal(raw)
            elif isinstance(raw, float):
                data = dict(data)
                data["value"] = to_finite_decimal(raw)
                data["value_type"] = "decimal"
            elif isinstance(raw, Decimal):
                data = dict(data)
                data["value"] = to_finite_decimal(raw)
                data["value_type"] = "decimal"
            elif isinstance(raw, int) and not isinstance(raw, bool):
                if abs(raw) > int(MAX_FINITE_MAGNITUDE):
                    raise QuantityOverflowError(f"Integer literal {raw} exceeds finite bound.")
        return data

    @model_validator(mode="after")
    def validate_scalar(self) -> "LiteralScalarExpr":
        if isinstance(self.value, str):
            _validate_safe_string(self.value, field_name="literal")
        elif isinstance(self.value, Decimal):
            to_finite_decimal(self.value)
            if self.value_type is None:
                object.__setattr__(self, "value_type", "decimal")
        return self


class LiteralQuantityExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["quantity"] = "quantity"
    value: Decimal | None = None
    unit: str = Field(min_length=1, max_length=32)
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC

    @model_validator(mode="before")
    @classmethod
    def coerce_value(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("value") is not None:
            data = dict(data)
            data["value"] = to_finite_decimal(data["value"])
        return data

    @model_validator(mode="after")
    def validate_quantity(self) -> "LiteralQuantityExpr":
        resolve_unit(self.unit, convention=self.convention)
        if self.value is not None:
            to_finite_decimal(self.value)
        return self

    def to_quantity_value(self) -> QuantityValue:
        return QuantityValue(value=self.value, unit=self.unit, convention=self.convention)


class FieldRefExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["ref"] = "ref"
    path: str

    @model_validator(mode="after")
    def validate_ref_path(self) -> "FieldRefExpr":
        validate_dsl_path(self.path)
        return self


class ArithBinaryExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["arith"] = "arith"
    op: Literal["add", "sub", "mul", "div", "min", "max"]
    left: "ValueExpr"
    right: "ValueExpr"

    @model_validator(mode="after")
    def validate_bounds(self) -> "ArithBinaryExpr":
        validate_value_ast(self)
        return self


class ClampExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["clamp"] = "clamp"
    value: "ValueExpr"
    min_value: "ValueExpr"
    max_value: "ValueExpr"

    @model_validator(mode="after")
    def validate_bounds(self) -> "ClampExpr":
        validate_value_ast(self)
        return self


class ConvertUnitExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["convert_unit"] = "convert_unit"
    value: "ValueExpr"
    target_unit: str = Field(min_length=1, max_length=32)
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC

    @model_validator(mode="after")
    def validate_unit_and_bounds(self) -> "ConvertUnitExpr":
        resolve_unit(self.target_unit, convention=self.convention)
        validate_value_ast(self)
        return self


ValueExpr = Annotated[
    Union[
        LiteralScalarExpr,
        LiteralQuantityExpr,
        FieldRefExpr,
        ArithBinaryExpr,
        ClampExpr,
        ConvertUnitExpr,
    ],
    Field(discriminator="kind"),
]


class ConstCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["const"] = "const"
    value: TriState


class AllCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["all"] = "all"
    children: tuple["ConditionExpr", ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    @model_validator(mode="after")
    def validate_bounds(self) -> "AllCondition":
        validate_condition_ast(self)
        return self


class AnyCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["any"] = "any"
    children: tuple["ConditionExpr", ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    @model_validator(mode="after")
    def validate_bounds(self) -> "AnyCondition":
        validate_condition_ast(self)
        return self


class NotCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["not"] = "not"
    child: "ConditionExpr"

    @model_validator(mode="after")
    def validate_bounds(self) -> "NotCondition":
        validate_condition_ast(self)
        return self


class CompareCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["eq", "ne", "lt", "lte", "gt", "gte"]
    left: ValueExpr
    right: ValueExpr

    @model_validator(mode="after")
    def validate_bounds(self) -> "CompareCondition":
        validate_condition_ast(self)
        return self


class MembershipCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["in", "not_in"]
    target: ValueExpr
    values: tuple[Union[LiteralScalarExpr, LiteralQuantityExpr], ...] = Field(
        min_length=1, max_length=MAX_COLLECTION_SIZE
    )

    @model_validator(mode="after")
    def validate_bounds(self) -> "MembershipCondition":
        validate_condition_ast(self)
        return self


class PresenceCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["exists", "is_known", "is_unknown"]
    path: str

    @model_validator(mode="after")
    def validate_path(self) -> "PresenceCondition":
        validate_dsl_path(self.path)
        return self


class HasCapabilityCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["has_capability"] = "has_capability"
    subject: Literal["component", "actor"] = "component"
    capability: str = Field(min_length=1, max_length=64)
    require_status: Literal["available", "usable"] = "available"

    @model_validator(mode="after")
    def validate_capability(self) -> "HasCapabilityCondition":
        if not _CAPABILITY_RE.match(self.capability):
            raise AstValidationError(f"Invalid capability identifier: {self.capability!r}")
        return self


class ControlActiveCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["control_active"] = "control_active"
    control_id: str = Field(min_length=1, max_length=64)
    required_mode: str | None = Field(default=None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_control(self) -> "ControlActiveCondition":
        if not _SEGMENT_RE.match(self.control_id):
            raise AstValidationError(f"Invalid control_id: {self.control_id!r}")
        if self.required_mode is not None:
            _validate_safe_string(self.required_mode, field_name="required_mode")
        return self


class RelationshipCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    op: Literal["relationship"] = "relationship"
    rel_type: str | None = Field(default=None, min_length=1, max_length=60)
    direction: Literal["any", "outgoing", "incoming"] = "any"
    event_class: EventClass | None = None
    expected_outcome: PropagationOutcome | None = None
    property_key: str | None = Field(default=None, min_length=1, max_length=64)
    expected_value: ScalarLiteral = None
    target_type_key: str | None = Field(default=None, min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_relationship_predicate(self) -> "RelationshipCondition":
        if self.rel_type is not None:
            try:
                get_relationship_contract(self.rel_type)
            except Exception as exc:
                raise AstValidationError(str(exc)) from exc
        if (self.event_class is None) != (self.expected_outcome is None):
            raise AstValidationError(
                "RelationshipCondition requires both event_class and expected_outcome when either is set."
            )
        if self.property_key is not None:
            if not _SEGMENT_RE.match(self.property_key):
                raise AstValidationError(f"Invalid relationship property_key: {self.property_key!r}")
            if self.expected_value is None:
                raise AstValidationError(
                    "RelationshipCondition with property_key requires a non-null expected_value."
                )
        if isinstance(self.expected_value, str):
            _validate_safe_string(self.expected_value, field_name="expected_value")
        return self


ConditionExpr = Annotated[
    Union[
        ConstCondition,
        AllCondition,
        AnyCondition,
        NotCondition,
        CompareCondition,
        MembershipCondition,
        PresenceCondition,
        HasCapabilityCondition,
        ControlActiveCondition,
        RelationshipCondition,
    ],
    Field(discriminator="op"),
]

# Rebuild forward-referenced Pydantic models now that unions are defined.
ArithBinaryExpr.model_rebuild()
ClampExpr.model_rebuild()
ConvertUnitExpr.model_rebuild()
AllCondition.model_rebuild()
AnyCondition.model_rebuild()
NotCondition.model_rebuild()
CompareCondition.model_rebuild()
MembershipCondition.model_rebuild()

VALUE_EXPR_ADAPTER: TypeAdapter[ValueExpr] = TypeAdapter(ValueExpr)
CONDITION_EXPR_ADAPTER: TypeAdapter[ConditionExpr] = TypeAdapter(ConditionExpr)


def _walk_value_ast(expr: ValueExpr, depth: int, counter: list[int]) -> None:
    if depth > MAX_AST_DEPTH:
        raise AstValidationError(f"Value AST depth exceeded maximum limit ({MAX_AST_DEPTH}).")
    counter[0] += 1
    if counter[0] > MAX_AST_NODES:
        raise AstValidationError(f"AST node count exceeded maximum limit ({MAX_AST_NODES}).")
    if isinstance(expr, ArithBinaryExpr):
        _walk_value_ast(expr.left, depth + 1, counter)
        _walk_value_ast(expr.right, depth + 1, counter)
    elif isinstance(expr, ClampExpr):
        _walk_value_ast(expr.value, depth + 1, counter)
        _walk_value_ast(expr.min_value, depth + 1, counter)
        _walk_value_ast(expr.max_value, depth + 1, counter)
    elif isinstance(expr, ConvertUnitExpr):
        _walk_value_ast(expr.value, depth + 1, counter)


def _walk_condition_ast(expr: ConditionExpr, depth: int, counter: list[int]) -> None:
    if depth > MAX_AST_DEPTH:
        raise AstValidationError(f"Condition AST depth exceeded maximum limit ({MAX_AST_DEPTH}).")
    counter[0] += 1
    if counter[0] > MAX_AST_NODES:
        raise AstValidationError(f"AST node count exceeded maximum limit ({MAX_AST_NODES}).")
    if isinstance(expr, (AllCondition, AnyCondition)):
        for child in expr.children:
            _walk_condition_ast(child, depth + 1, counter)
    elif isinstance(expr, NotCondition):
        _walk_condition_ast(expr.child, depth + 1, counter)
    elif isinstance(expr, CompareCondition):
        _walk_value_ast(expr.left, depth + 1, counter)
        _walk_value_ast(expr.right, depth + 1, counter)
    elif isinstance(expr, MembershipCondition):
        _walk_value_ast(expr.target, depth + 1, counter)
        for item in expr.values:
            _walk_value_ast(item, depth + 1, counter)


def validate_value_ast(expr: ValueExpr) -> int:
    """Validate depth and node budget of a ValueExpr AST. Returns total node count."""
    counter = [0]
    _walk_value_ast(expr, 1, counter)
    return counter[0]


def validate_condition_ast(expr: ConditionExpr) -> int:
    """Validate depth and node budget of a ConditionExpr AST. Returns total node count."""
    counter = [0]
    _walk_condition_ast(expr, 1, counter)
    return counter[0]


def condition_to_json(expr: ConditionExpr) -> str:
    return CONDITION_EXPR_ADAPTER.dump_json(expr).decode("utf-8")


def condition_from_json(raw: str) -> ConditionExpr:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AstValidationError(f"Invalid JSON in condition AST: {exc}") from exc
    return CONDITION_EXPR_ADAPTER.validate_python(parsed)


def condition_to_yaml(expr: ConditionExpr) -> str:
    data = CONDITION_EXPR_ADAPTER.dump_python(expr, mode="json")
    return yaml.safe_dump(data, sort_keys=True)


def condition_from_yaml(raw: str) -> ConditionExpr:
    try:
        parsed = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise AstValidationError(f"Invalid YAML in condition AST: {exc}") from exc
    return CONDITION_EXPR_ADAPTER.validate_python(parsed)


class ControlRecord(SemanticStrictModel):
    """Explicit 3VL control posture on a component."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    control_id: str = Field(min_length=1, max_length=64)
    active: TriState = TriState.UNKNOWN
    mode: str | None = Field(default=None, max_length=64)
    scope: str | None = Field(default=None, max_length=64)


class RelationshipView(Protocol):
    relationship_id: str
    source_uid: str
    target_uid: str
    type_key: str
    properties: dict[str, Any]


def _unfreeze_mapping(obj: Any) -> Any:
    """Recursively convert read-only Mapping/MappingProxyType views into plain JSON-serializable dicts (NEW-06)."""
    if isinstance(obj, Mapping):
        return {k: _unfreeze_mapping(v) for k, v in obj.items()}
    if isinstance(obj, tuple):
        return [_unfreeze_mapping(v) for v in obj]
    if isinstance(obj, list):
        return [_unfreeze_mapping(v) for v in obj]
    return obj


class EvaluationContext(SemanticStrictModel):
    """Read-only evaluation context passed to AST evaluators (guarantees zero state mutation)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True, arbitrary_types_allowed=True)

    component_state: ComponentState
    component_category: str = "Application"
    component_tags: tuple[str, ...] = ()
    component_properties: dict[str, Any] = Field(default_factory=dict)
    component_quantities: dict[str, QuantityValue] = Field(default_factory=dict)
    controls: dict[str, ControlRecord] = Field(default_factory=dict)

    actor_role: str = "system"
    actor_capabilities: CapabilitySet = Field(default_factory=CapabilitySet)
    actor_properties: dict[str, Any] = Field(default_factory=dict)

    event_id: str | None = None
    event_type: str | None = None
    event_occurred_at_ms: Decimal | None = None
    event_priority: int | None = None
    event_source_uid: str | None = None
    event_target_uid: str | None = None
    event_payload: dict[str, Any] = Field(default_factory=dict)

    active_relationship: Mapping[str, Any] | None = None
    outgoing_relationships: tuple[Mapping[str, Any], ...] = ()
    incoming_relationships: tuple[Mapping[str, Any], ...] = ()
    component_type_by_uid: dict[str, str] = Field(default_factory=dict)

    context: dict[str, Any] = Field(default_factory=dict)

    @field_serializer("active_relationship")
    def _serialize_active_relationship(self, value: Mapping[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _unfreeze_mapping(value)

    @field_serializer("outgoing_relationships", "incoming_relationships")
    def _serialize_relationship_views(self, value: tuple[Mapping[str, Any], ...]) -> list[dict[str, Any]]:
        return [_unfreeze_mapping(item) for item in value]

    def __deepcopy__(self, memo: dict[int, Any]) -> "EvaluationContext":
        copied_fields: dict[str, Any] = {}
        for fname in type(self).model_fields:
            val = getattr(self, fname)
            if fname == "active_relationship" and val is not None:
                copied_fields[fname] = copy.deepcopy(_unfreeze_mapping(val), memo)
            elif fname in ("outgoing_relationships", "incoming_relationships"):
                copied_fields[fname] = tuple(copy.deepcopy(_unfreeze_mapping(item), memo) for item in val)
            else:
                copied_fields[fname] = copy.deepcopy(val, memo)
        res = type(self).model_construct(**copied_fields)
        memo[id(self)] = res
        return res


class ValueEvalResult(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True, arbitrary_types_allowed=True)

    value: Any = None
    is_unknown: bool = False
    missing_inputs: tuple[str, ...] = ()


class ConditionEvalResult(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    truth: TriState
    missing_inputs: tuple[str, ...] = ()


def _lookup_nested(mapping: Mapping[str, Any], segments: list[str]) -> tuple[bool, Any]:
    cur: Any = mapping
    for seg in segments:
        if not isinstance(cur, Mapping) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _resolve_path(path: str, ctx: EvaluationContext) -> tuple[bool, Any]:
    """Resolve a validated DSL path into (exists, value). Never inspects private attributes."""
    segments = path.split(".")
    root, second = segments[0], segments[1]

    if root == "component":
        if second == "uid":
            return True, ctx.component_state.component_uid
        if second == "type_key":
            return True, ctx.component_state.type_key
        if second == "category":
            return True, ctx.component_category
        if second == "tags":
            return True, ctx.component_tags
        if second == "state":
            val = ctx.component_state.dimension_value(StateDimension(segments[2]))
            return True, None if val == "unknown" else val
        if second == "capabilities":
            cap = ctx.component_state.capabilities.get(segments[2])
            return (segments[2] in ctx.component_state.capabilities.statuses), (
                None if cap == CapabilityStatus.UNKNOWN else cap.value
            )
        if second == "quantities":
            key = segments[2]
            if key not in ctx.component_quantities:
                return False, None
            return True, ctx.component_quantities[key]
        if second == "properties":
            return _lookup_nested(ctx.component_properties, segments[2:])

    if root == "actor":
        if second == "role":
            return True, ctx.actor_role
        if second == "capabilities":
            cap = ctx.actor_capabilities.get(segments[2])
            return (segments[2] in ctx.actor_capabilities.statuses), (
                None if cap == CapabilityStatus.UNKNOWN else cap.value
            )
        if second == "properties":
            return _lookup_nested(ctx.actor_properties, segments[2:])

    if root == "event":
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
            return _lookup_nested(ctx.event_payload, segments[2:])

    if root == "relationship":
        if ctx.active_relationship is None:
            return False, None
        if second in _RELATIONSHIP_SCALAR_FIELDS:
            return second in ctx.active_relationship, ctx.active_relationship.get(second)
        if second == "properties":
            props = ctx.active_relationship.get("properties")
            if not isinstance(props, Mapping):
                return False, None
            return _lookup_nested(props, segments[2:])

    if root == "controls":
        ctrl = ctx.controls.get(second)
        if ctrl is None:
            return False, None
        field = segments[2]
        if field == "active":
            if ctrl.active == TriState.UNKNOWN:
                return True, None
            return True, ctrl.active == TriState.TRUE
        if field == "mode":
            return ctrl.mode is not None, ctrl.mode
        if field == "scope":
            return ctrl.scope is not None, ctrl.scope

    if root == "context":
        return _lookup_nested(ctx.context, segments[1:])

    return False, None


def _is_numeric_scalar(val: Any) -> bool:
    return isinstance(val, (int, Decimal)) and not isinstance(val, bool)


def _as_decimal(val: Any) -> Decimal:
    if isinstance(val, bool):
        raise InvalidQuantityValueError("Boolean value cannot be used in numeric arithmetic.")
    return to_finite_decimal(val)


def _check_decimal_bounds(val: Decimal) -> Decimal:
    if not val.is_finite():
        raise InvalidQuantityValueError(f"Non-finite arithmetic result: {val!r}")
    if abs(val) > MAX_FINITE_MAGNITUDE:
        raise QuantityOverflowError(f"Arithmetic result {val} exceeds finite bound {MAX_FINITE_MAGNITUDE}.")
    return val


def _apply_binary_arith(
    op: Literal["add", "sub", "mul", "div", "min", "max"],
    lhs: Any,
    rhs: Any,
    lhs_unknown: bool,
    rhs_unknown: bool,
) -> tuple[Any, bool]:
    """Execute exact Decimal / unit-aware QuantityValue arithmetic, validating units and /0 even on unknown."""
    lhs_is_q = isinstance(lhs, QuantityValue)
    rhs_is_q = isinstance(rhs, QuantityValue)

    # Reject division by explicit zero even if numerator is unknown
    if op == "div":
        if rhs_is_q and rhs.value is not None and rhs.value == 0:
            raise QuantityDivisionByZeroError("Division by zero quantity is not permitted.")
        if not rhs_is_q and not rhs_unknown and _is_numeric_scalar(rhs) and _as_decimal(rhs) == 0:
            raise QuantityDivisionByZeroError("Division by zero is not permitted.")

    # QuantityValue x QuantityValue
    if lhs_is_q and rhs_is_q:
        if op == "add":
            res = lhs.add(rhs)
            return res, res.is_unknown
        if op == "sub":
            res = lhs.sub(rhs)
            return res, res.is_unknown
        if op == "div":
            res = lhs.ratio_to(rhs)
            return res, res.is_unknown
        if op == "mul":
            if rhs.dimension == PhysicalDimension.DIMENSIONLESS and rhs.unit in _DIMENSIONLESS_UNITS:
                if rhs.value is None or lhs.value is None:
                    return QuantityValue.unknown(lhs.unit, convention=lhs.convention), True
                res = lhs.scale(rhs.value)
                return res, res.is_unknown
            if lhs.dimension == PhysicalDimension.DIMENSIONLESS and lhs.unit in _DIMENSIONLESS_UNITS:
                if lhs.value is None or rhs.value is None:
                    return QuantityValue.unknown(rhs.unit, convention=rhs.convention), True
                res = rhs.scale(lhs.value)
                return res, res.is_unknown
            raise IncompatibleUnitError(
                f"Cannot multiply quantities with dimensions '{lhs.dimension.value}' and '{rhs.dimension.value}'."
            )
        if op in ("min", "max"):
            cmp_res = lhs.compare(rhs, "<=" if op == "min" else ">=")
            if cmp_res == TriState.UNKNOWN:
                return QuantityValue.unknown(lhs.unit, convention=lhs.convention), True
            if cmp_res == TriState.TRUE:
                return lhs, False
            return rhs.convert_to(lhs.unit), False

    # QuantityValue x scalar (or scalar x QuantityValue)
    if lhs_is_q and not rhs_is_q:
        if rhs_unknown:
            if op in ("mul", "div"):
                return QuantityValue.unknown(lhs.unit, convention=lhs.convention), True
            raise IncompatibleUnitError(
                f"Cannot apply '{op}' between quantity ('{lhs.unit}') and unitless value."
            )
        if op == "mul":
            res = lhs.scale(_as_decimal(rhs))
            return res, res.is_unknown
        if op == "div":
            res = lhs.divide_by_scalar(_as_decimal(rhs))
            return res, res.is_unknown
        raise IncompatibleUnitError(
            f"Cannot apply '{op}' between quantity ('{lhs.unit}') and unitless scalar."
        )

    if rhs_is_q and not lhs_is_q:
        if lhs_unknown:
            if op == "mul":
                return QuantityValue.unknown(rhs.unit, convention=rhs.convention), True
            raise IncompatibleUnitError(
                f"Cannot apply '{op}' between unitless value and quantity ('{rhs.unit}')."
            )
        if op == "mul":
            res = rhs.scale(_as_decimal(lhs))
            return res, res.is_unknown
        raise IncompatibleUnitError(
            f"Cannot apply '{op}' between unitless scalar and quantity ('{rhs.unit}')."
        )

    # Scalar x Scalar
    if lhs_unknown or rhs_unknown:
        return None, True
    if not _is_numeric_scalar(lhs) or not _is_numeric_scalar(rhs):
        raise AstEvaluationError(f"Arithmetic operator '{op}' requires numeric operands.")
    a = _as_decimal(lhs)
    b = _as_decimal(rhs)
    if op == "add":
        return _check_decimal_bounds(a + b), False
    if op == "sub":
        return _check_decimal_bounds(a - b), False
    if op == "mul":
        return _check_decimal_bounds(a * b), False
    if op == "div":
        if b == 0:
            raise QuantityDivisionByZeroError("Division by zero is not permitted.")
        return _check_decimal_bounds(a / b), False
    if op == "min":
        return (a if a <= b else b), False
    if op == "max":
        return (a if a >= b else b), False
    raise AstEvaluationError(f"Unsupported arithmetic operator: {op!r}")


def evaluate_value_expr(expr: ValueExpr, ctx: EvaluationContext) -> ValueEvalResult:
    """Purely evaluate a typed ValueExpr without side effects."""
    if isinstance(expr, LiteralScalarExpr):
        return ValueEvalResult(value=expr.value, is_unknown=(expr.value is None))

    if isinstance(expr, LiteralQuantityExpr):
        q = expr.to_quantity_value()
        return ValueEvalResult(value=q, is_unknown=q.is_unknown)

    if isinstance(expr, FieldRefExpr):
        exists, val = _resolve_path(expr.path, ctx)
        if not exists or val is None:
            return ValueEvalResult(value=None, is_unknown=True, missing_inputs=(expr.path,))
        if isinstance(val, QuantityValue):
            if val.is_unknown:
                return ValueEvalResult(value=val, is_unknown=True, missing_inputs=(expr.path,))
            return ValueEvalResult(value=val, is_unknown=False)
        if isinstance(val, float):
            dec = to_finite_decimal(val)
            return ValueEvalResult(value=dec, is_unknown=False)
        return ValueEvalResult(value=val, is_unknown=False)

    if isinstance(expr, ArithBinaryExpr):
        left = evaluate_value_expr(expr.left, ctx)
        right = evaluate_value_expr(expr.right, ctx)
        missing = tuple(dict.fromkeys((*left.missing_inputs, *right.missing_inputs)))
        val, is_unk = _apply_binary_arith(
            expr.op, left.value, right.value, left.is_unknown, right.is_unknown
        )
        return ValueEvalResult(value=val, is_unknown=is_unk, missing_inputs=missing)

    if isinstance(expr, ClampExpr):
        val_r = evaluate_value_expr(expr.value, ctx)
        min_r = evaluate_value_expr(expr.min_value, ctx)
        max_r = evaluate_value_expr(expr.max_value, ctx)
        missing = tuple(
            dict.fromkeys((*val_r.missing_inputs, *min_r.missing_inputs, *max_r.missing_inputs))
        )
        # Validate min <= max when both are known (and unit compatibility always)
        if isinstance(min_r.value, QuantityValue) and isinstance(max_r.value, QuantityValue):
            bound_cmp = min_r.value.compare(max_r.value, "<=")
            if bound_cmp == TriState.FALSE:
                raise AstEvaluationError("Clamp min_value cannot exceed max_value.")
        elif not min_r.is_unknown and not max_r.is_unknown:
            if _is_numeric_scalar(min_r.value) and _is_numeric_scalar(max_r.value):
                if _as_decimal(min_r.value) > _as_decimal(max_r.value):
                    raise AstEvaluationError("Clamp min_value cannot exceed max_value.")
        step1_val, step1_unk = _apply_binary_arith(
            "max", val_r.value, min_r.value, val_r.is_unknown, min_r.is_unknown
        )
        step2_val, step2_unk = _apply_binary_arith(
            "min", step1_val, max_r.value, step1_unk, max_r.is_unknown
        )
        return ValueEvalResult(value=step2_val, is_unknown=step2_unk, missing_inputs=missing)

    if isinstance(expr, ConvertUnitExpr):
        inner = evaluate_value_expr(expr.value, ctx)
        if inner.value is None:
            return ValueEvalResult(
                value=QuantityValue.unknown(expr.target_unit, convention=expr.convention),
                is_unknown=True,
                missing_inputs=inner.missing_inputs,
            )
        if not isinstance(inner.value, QuantityValue):
            raise IncompatibleUnitError(
                f"convert_unit requires a QuantityValue operand, got {type(inner.value).__name__}."
            )
        converted = inner.value.convert_to(expr.target_unit)
        return ValueEvalResult(
            value=converted,
            is_unknown=converted.is_unknown,
            missing_inputs=inner.missing_inputs,
        )

    raise AstEvaluationError(f"Unsupported value AST node: {type(expr).__name__}")


_COMPARE_OP_SYMBOLS: dict[str, Literal["==", "!=", "<", "<=", ">", ">="]] = {
    "eq": "==",
    "ne": "!=",
    "lt": "<",
    "lte": "<=",
    "gt": ">",
    "gte": ">=",
}


def _compare_values_3vl(
    op: Literal["eq", "ne", "lt", "lte", "gt", "gte"],
    lhs: Any,
    rhs: Any,
    lhs_unknown: bool,
    rhs_unknown: bool,
) -> TriState:
    lhs_is_q = isinstance(lhs, QuantityValue)
    rhs_is_q = isinstance(rhs, QuantityValue)

    if lhs_is_q and rhs_is_q:
        return lhs.compare(rhs, _COMPARE_OP_SYMBOLS[op])

    if lhs_is_q != rhs_is_q:
        # If the non-quantity side is explicitly unknown (None from missing ref), propagate UNKNOWN;
        # otherwise reject mixing quantity with unitless scalar.
        if (lhs_is_q and rhs_unknown and rhs is None) or (rhs_is_q and lhs_unknown and lhs is None):
            return TriState.UNKNOWN
        raise IncompatibleUnitError("Cannot compare a QuantityValue against a unitless scalar value.")

    if lhs_unknown or rhs_unknown:
        return TriState.UNKNOWN

    if op in ("eq", "ne"):
        if isinstance(lhs, bool) != isinstance(rhs, bool):
            equal = False
        elif _is_numeric_scalar(lhs) and _is_numeric_scalar(rhs):
            equal = _as_decimal(lhs) == _as_decimal(rhs)
        else:
            equal = lhs == rhs
        if op == "eq":
            return TriState.TRUE if equal else TriState.FALSE
        return TriState.FALSE if equal else TriState.TRUE

    # Ordered comparison (<, <=, >, >=) on scalars
    if not (_is_numeric_scalar(lhs) and _is_numeric_scalar(rhs)):
        raise AstEvaluationError(
            f"Ordered comparison '{op}' requires compatible numeric or quantity operands."
        )
    a = _as_decimal(lhs)
    b = _as_decimal(rhs)
    if op == "lt":
        return TriState.TRUE if a < b else TriState.FALSE
    if op == "lte":
        return TriState.TRUE if a <= b else TriState.FALSE
    if op == "gt":
        return TriState.TRUE if a > b else TriState.FALSE
    return TriState.TRUE if a >= b else TriState.FALSE


def _evaluate_relationship_condition(
    expr: RelationshipCondition,
    ctx: EvaluationContext,
) -> ConditionEvalResult:
    candidates: list[dict[str, Any]] = []
    if expr.direction in ("any", "outgoing"):
        candidates.extend(ctx.outgoing_relationships)
    if expr.direction in ("any", "incoming"):
        candidates.extend(ctx.incoming_relationships)

    canonical_rel_type: str | None = None
    if expr.rel_type is not None:
        canonical_rel_type = get_relationship_contract(expr.rel_type).key

    matched_edges: list[dict[str, Any]] = []
    for rel in candidates:
        if canonical_rel_type is not None:
            rel_key = get_relationship_contract(str(rel.get("type_key", ""))).key
            if rel_key != canonical_rel_type:
                continue
        if expr.target_type_key is not None:
            peer_uid = (
                rel.get("target_uid")
                if rel.get("source_uid") == ctx.component_state.component_uid
                else rel.get("source_uid")
            )
            if ctx.component_type_by_uid.get(str(peer_uid)) != expr.target_type_key:
                continue
        matched_edges.append(rel)

    if not matched_edges:
        return ConditionEvalResult(truth=TriState.FALSE)

    if expr.event_class is not None and expr.expected_outcome is not None:
        truths: list[TriState] = []
        missing: list[str] = []
        for rel in matched_edges:
            decision = evaluate_edge_propagation(
                str(rel["type_key"]),
                expr.event_class,
                rel.get("properties") if isinstance(rel.get("properties"), Mapping) else {},
            )
            if decision.outcome == expr.expected_outcome:
                truths.append(TriState.TRUE)
            elif decision.outcome == PropagationOutcome.INDETERMINATE:
                truths.append(TriState.UNKNOWN)
                rel_id = rel.get("relationship_id", rel.get("type_key", "rel"))
                for inp in decision.missing_inputs:
                    missing.append(f"relationship.{rel_id}.{inp}")
            else:
                truths.append(TriState.FALSE)
        overall = tri_or(*truths)
        return ConditionEvalResult(
            truth=overall,
            missing_inputs=() if overall == TriState.TRUE else tuple(dict.fromkeys(missing)),
        )

    if expr.property_key is not None:
        truths = []
        missing = []
        for rel in matched_edges:
            props = rel.get("properties") if isinstance(rel.get("properties"), Mapping) else {}
            if expr.property_key not in props or props[expr.property_key] is None:
                truths.append(TriState.UNKNOWN)
                rel_id = rel.get("relationship_id", rel.get("type_key", "rel"))
                missing.append(f"relationship.{rel_id}.{expr.property_key}")
            else:
                actual = props[expr.property_key]
                truths.append(
                    _compare_values_3vl(
                        "eq",
                        actual,
                        expr.expected_value,
                        False,
                        expr.expected_value is None,
                    )
                )
        overall = tri_or(*truths)
        return ConditionEvalResult(
            truth=overall,
            missing_inputs=() if overall == TriState.TRUE else tuple(dict.fromkeys(missing)),
        )

    return ConditionEvalResult(truth=TriState.TRUE)


def evaluate_condition(expr: ConditionExpr, ctx: EvaluationContext) -> ConditionEvalResult:
    """Purely evaluate a ConditionExpr under Kleene 3VL, propagating missing_inputs cleanly."""
    if isinstance(expr, ConstCondition):
        return ConditionEvalResult(truth=expr.value)

    if isinstance(expr, AllCondition):
        if not expr.children:
            return ConditionEvalResult(truth=TriState.TRUE)
        truths: list[TriState] = []
        missing: list[str] = []
        for child in expr.children:
            res = evaluate_condition(child, ctx)
            truths.append(res.truth)
            missing.extend(res.missing_inputs)
        overall = tri_and(*truths)
        # In Kleene 3VL: FALSE AND UNKNOWN == FALSE (decisive; missing inputs did not cause ambiguity)
        return ConditionEvalResult(
            truth=overall,
            missing_inputs=tuple(dict.fromkeys(missing)) if overall == TriState.UNKNOWN else (),
        )

    if isinstance(expr, AnyCondition):
        if not expr.children:
            return ConditionEvalResult(truth=TriState.FALSE)
        truths = []
        missing = []
        for child in expr.children:
            res = evaluate_condition(child, ctx)
            truths.append(res.truth)
            missing.extend(res.missing_inputs)
        overall = tri_or(*truths)
        # In Kleene 3VL: TRUE OR UNKNOWN == TRUE (decisive)
        return ConditionEvalResult(
            truth=overall,
            missing_inputs=tuple(dict.fromkeys(missing)) if overall == TriState.UNKNOWN else (),
        )

    if isinstance(expr, NotCondition):
        inner = evaluate_condition(expr.child, ctx)
        return ConditionEvalResult(
            truth=tri_not(inner.truth),
            missing_inputs=inner.missing_inputs if inner.truth == TriState.UNKNOWN else (),
        )

    if isinstance(expr, CompareCondition):
        left = evaluate_value_expr(expr.left, ctx)
        right = evaluate_value_expr(expr.right, ctx)
        truth = _compare_values_3vl(
            expr.op, left.value, right.value, left.is_unknown, right.is_unknown
        )
        missing = tuple(dict.fromkeys((*left.missing_inputs, *right.missing_inputs)))
        return ConditionEvalResult(
            truth=truth,
            missing_inputs=missing if truth == TriState.UNKNOWN else (),
        )

    if isinstance(expr, MembershipCondition):
        target = evaluate_value_expr(expr.target, ctx)
        if target.is_unknown:
            return ConditionEvalResult(
                truth=TriState.UNKNOWN,
                missing_inputs=target.missing_inputs,
            )
        element_truths: list[TriState] = []
        for item_expr in expr.values:
            item_res = evaluate_value_expr(item_expr, ctx)
            element_truths.append(
                _compare_values_3vl(
                    "eq",
                    target.value,
                    item_res.value,
                    False,
                    item_res.is_unknown,
                )
            )
        is_member = tri_or(*element_truths)
        final_truth = is_member if expr.op == "in" else tri_not(is_member)
        return ConditionEvalResult(truth=final_truth)

    if isinstance(expr, PresenceCondition):
        exists, val = _resolve_path(expr.path, ctx)
        is_known = exists and val is not None and not (isinstance(val, QuantityValue) and val.is_unknown)
        if expr.op == "exists":
            return ConditionEvalResult(truth=TriState.TRUE if exists else TriState.FALSE)
        if expr.op == "is_known":
            return ConditionEvalResult(truth=TriState.TRUE if is_known else TriState.FALSE)
        return ConditionEvalResult(truth=TriState.TRUE if not is_known else TriState.FALSE)

    if isinstance(expr, HasCapabilityCondition):
        caps = (
            ctx.component_state.capabilities
            if expr.subject == "component"
            else ctx.actor_capabilities
        )
        status = caps.get(expr.capability)
        if status == CapabilityStatus.UNKNOWN:
            return ConditionEvalResult(
                truth=TriState.UNKNOWN,
                missing_inputs=(f"{expr.subject}.capabilities.{expr.capability}",),
            )
        if status == CapabilityStatus.AVAILABLE:
            return ConditionEvalResult(truth=TriState.TRUE)
        if expr.require_status == "usable" and status == CapabilityStatus.DEGRADED:
            return ConditionEvalResult(truth=TriState.TRUE)
        return ConditionEvalResult(truth=TriState.FALSE)

    if isinstance(expr, ControlActiveCondition):
        ctrl = ctx.controls.get(expr.control_id)
        if ctrl is None:
            return ConditionEvalResult(truth=TriState.FALSE)
        if ctrl.active == TriState.FALSE:
            return ConditionEvalResult(truth=TriState.FALSE)
        if ctrl.active == TriState.UNKNOWN:
            return ConditionEvalResult(
                truth=TriState.UNKNOWN,
                missing_inputs=(f"controls.{expr.control_id}.active",),
            )
        if expr.required_mode is None:
            return ConditionEvalResult(truth=TriState.TRUE)
        if ctrl.mode is None:
            return ConditionEvalResult(
                truth=TriState.UNKNOWN,
                missing_inputs=(f"controls.{expr.control_id}.mode",),
            )
        return ConditionEvalResult(
            truth=TriState.TRUE if ctrl.mode == expr.required_mode else TriState.FALSE
        )

    if isinstance(expr, RelationshipCondition):
        return _evaluate_relationship_condition(expr, ctx)

    raise AstEvaluationError(f"Unsupported condition AST node: {type(expr).__name__}")
