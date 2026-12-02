"""Isolated copy-on-write simulation state store, typed state effects, and reversible deltas (INFRA-107 / SIM-ENG-05).

Hard invariants:
- Simulation execution NEVER mutates caller baseline ComponentState or input dictionaries.
- Every state commit enforces ComponentState nine-dimensional consistency invariants atomically.
- Every committed change emits an immutable AppliedEffectDelta capturing exact before/after values
  for deterministic trace auditing and finite-duration reversible undo.
"""
from __future__ import annotations

import copy
import hashlib
import re
from collections import defaultdict
from decimal import Decimal
from typing import Annotated, Any, Iterable, Literal, Union

from pydantic import ConfigDict, Field, PrivateAttr, ValidationError, model_validator

from app.domain.semantics.component_state import (
    DIMENSION_ALLOWED_VALUES,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    StateDimension,
)
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import (
    get_relationship_contract,
    normalize_legacy_relationship,
)
from app.domain.semantics.units import (
    IncompatibleUnitError,
    QuantityDivisionByZeroError,
    UnitConvention,
    are_units_compatible,
    to_finite_decimal,
)
from app.domain.sim_engine.ast_dsl import (
    AstValidationError,
    ControlRecord,
    EvaluationContext,
    SimEngineError,
    ValueExpr,
    _apply_binary_arith,
    _as_decimal,
    _is_numeric_scalar,
    assert_finite_nested,
    evaluate_value_expr,
    validate_value_ast,
)
from app.domain.sim_engine.conflicts import (
    ConflictPolicy,
    EffectTargetKind,
    ProposedSlotWrite,
    _values_equivalent,
)
from app.domain.sim_engine.world_index import PreparedWorldIndex, build_world_index

_SAFE_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_CAPABILITY_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")


class EffectApplicationError(SimEngineError):
    """Raised when applying or reverting a simulation effect violates state invariants or types."""


class ComponentSnapshot(SemanticStrictModel):
    """Immutable simulation snapshot of a single component integrating SIM MS-A ComponentState."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    state: ComponentState
    category: str = Field(default="Application", min_length=1, max_length=80)
    tags: tuple[str, ...] = ()
    properties: dict[str, Any] = Field(default_factory=dict)
    quantities: dict[str, QuantityValue] = Field(default_factory=dict)
    controls: dict[str, ControlRecord] = Field(default_factory=dict)

    @model_validator(mode="after")
    def canonicalize_collections(self) -> "ComponentSnapshot":
        assert_finite_nested(self.properties, field_name="component.properties")
        # Defensively isolate mutable dicts and sort tags/keys for deterministic snapshots.
        object.__setattr__(self, "tags", tuple(sorted(set(self.tags))))
        object.__setattr__(
            self,
            "properties",
            {k: copy.deepcopy(self.properties[k]) for k in sorted(self.properties.keys())},
        )
        object.__setattr__(
            self,
            "quantities",
            {k: self.quantities[k] for k in sorted(self.quantities.keys())},
        )
        object.__setattr__(
            self,
            "controls",
            {k: self.controls[k] for k in sorted(self.controls.keys())},
        )
        return self

    @property
    def component_uid(self) -> str:
        return self.state.component_uid

    @property
    def type_key(self) -> str:
        return self.state.type_key


class RelationshipSnapshot(SemanticStrictModel):
    """Immutable canonicalized relationship edge in SimulationWorldState."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    relationship_id: str = Field(min_length=1, max_length=100)
    source_uid: str = Field(min_length=1, max_length=64)
    target_uid: str = Field(min_length=1, max_length=64)
    type_key: str = Field(min_length=1, max_length=60)
    properties: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def normalize_contract_and_props(self) -> "RelationshipSnapshot":
        assert_finite_nested(self.properties, field_name="relationship.properties")
        normalized = normalize_legacy_relationship(
            self.source_uid,
            self.target_uid,
            self.type_key,
            self.properties,
        )
        get_relationship_contract(normalized.type_key)
        object.__setattr__(self, "source_uid", normalized.source)
        object.__setattr__(self, "target_uid", normalized.target)
        object.__setattr__(self, "type_key", normalized.type_key)
        object.__setattr__(
            self,
            "properties",
            {k: copy.deepcopy(normalized.properties[k]) for k in sorted(normalized.properties.keys())},
        )
        return self

    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.source_uid, self.target_uid, self.type_key, self.relationship_id)

    def to_eval_dict(self) -> dict[str, Any]:
        return {
            "id": self.relationship_id,
            "relationship_id": self.relationship_id,
            "source_uid": self.source_uid,
            "target_uid": self.target_uid,
            "type_key": self.type_key,
            "properties": copy.deepcopy(self.properties),
        }


class ActorContext(SemanticStrictModel):
    """Immutable actor posture for capability-aware security and operational rules."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    role: str = Field(default="system", min_length=1, max_length=64)
    capabilities: CapabilitySet = Field(default_factory=CapabilitySet)
    properties: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def canonicalize_props(self) -> "ActorContext":
        assert_finite_nested(self.properties, field_name="actor.properties")
        object.__setattr__(
            self,
            "properties",
            {k: copy.deepcopy(self.properties[k]) for k in sorted(self.properties.keys())},
        )
        return self


class SimulationWorldState(SemanticStrictModel):
    """Immutable, canonically sorted simulation world state isolated from baseline models."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    components: dict[str, ComponentSnapshot] = Field(default_factory=dict)
    relationships: tuple[RelationshipSnapshot, ...] = ()
    actor: ActorContext = Field(default_factory=ActorContext)
    context: dict[str, Any] = Field(default_factory=dict)
    unit_convention: UnitConvention = UnitConvention.STRICT_SI_IEC

    _cached_index: PreparedWorldIndex | None = PrivateAttr(default=None)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SimulationWorldState):
            return NotImplemented
        return (
            self.components == other.components
            and self.relationships == other.relationships
            and self.actor == other.actor
            and self.context == other.context
            and self.unit_convention == other.unit_convention
        )

    def get_index(self) -> PreparedWorldIndex:
        """Return (and lazily cache) an immutable O(1) topology & type index for this world state."""
        idx = self._cached_index
        if idx is None:
            idx = build_world_index(self)
            self._cached_index = idx
        return idx

    def model_copy(
        self,
        *,
        update: dict[str, Any] | None = None,
        deep: bool = False,
    ) -> "SimulationWorldState":
        """Copy world state while invalidating stale _cached_index whenever fields are updated (REV-11)."""
        copied = super().model_copy(update=update, deep=deep)
        if update:
            copied._cached_index = None
        return copied

    @model_validator(mode="after")
    def canonicalize_world(self) -> "SimulationWorldState":
        assert_finite_nested(self.context, field_name="world.context")
        for uid, snap in self.components.items():
            if uid != snap.component_uid:
                raise EffectApplicationError(
                    f"Component map key '{uid}' does not match snapshot component_uid '{snap.component_uid}'."
                )
        sorted_components = {uid: self.components[uid] for uid in sorted(self.components.keys())}
        sorted_rels = tuple(sorted(self.relationships, key=lambda r: r.sort_key()))
        sorted_ctx = {k: copy.deepcopy(self.context[k]) for k in sorted(self.context.keys())}
        object.__setattr__(self, "components", sorted_components)
        object.__setattr__(self, "relationships", sorted_rels)
        object.__setattr__(self, "context", sorted_ctx)
        return self

    @classmethod
    def from_components(
        cls,
        components: Iterable[ComponentSnapshot],
        *,
        relationships: Iterable[RelationshipSnapshot] = (),
        actor: ActorContext | None = None,
        context: dict[str, Any] | None = None,
        unit_convention: UnitConvention = UnitConvention.STRICT_SI_IEC,
    ) -> "SimulationWorldState":
        comp_map: dict[str, ComponentSnapshot] = {}
        for snap in components:
            if snap.component_uid in comp_map:
                raise EffectApplicationError(
                    f"Duplicate component_uid '{snap.component_uid}' in SimulationWorldState."
                )
            comp_map[snap.component_uid] = snap
        return cls(
            components=comp_map,
            relationships=tuple(relationships),
            actor=actor or ActorContext(),
            context=dict(context or {}),
            unit_convention=unit_convention,
        )

    def get_component(self, component_uid: str) -> ComponentSnapshot:
        snap = self.components.get(component_uid)
        if snap is None:
            raise EffectApplicationError(f"Unknown component_uid in simulation world: {component_uid!r}")
        return snap

    def with_components(self, updated: dict[str, ComponentSnapshot]) -> "SimulationWorldState":
        if not updated:
            return self
        has_new_key = False
        types_changed = False
        for uid, snap in updated.items():
            if not isinstance(snap, ComponentSnapshot) or uid != snap.component_uid:
                raise EffectApplicationError(
                    f"Component map key '{uid}' does not match snapshot component_uid."
                )
            existing = self.components.get(uid)
            if existing is None:
                has_new_key = True
            elif existing.type_key != snap.type_key:
                types_changed = True
        merged = dict(self.components)
        merged.update(updated)
        if has_new_key:
            merged = {k: merged[k] for k in sorted(merged.keys())}
        # Existing ComponentSnapshots, relationships, actor, and context are already validated & frozen.
        new_world = SimulationWorldState.model_construct(
            components=merged,
            relationships=self.relationships,
            actor=self.actor,
            context=self.context,
            unit_convention=self.unit_convention,
        )
        # Share immutable topology/type index across state transitions when graph & component types are unchanged.
        if not has_new_key and not types_changed and self._cached_index is not None:
            new_world._cached_index = self._cached_index
        return new_world

    def outgoing_relationships(self, component_uid: str) -> tuple[RelationshipSnapshot, ...]:
        return self.get_index().outgoing(component_uid)

    def incoming_relationships(self, component_uid: str) -> tuple[RelationshipSnapshot, ...]:
        return self.get_index().incoming(component_uid)

    def build_eval_context(
        self,
        component_uid: str,
        *,
        event_id: str | None = None,
        event_type: str | None = None,
        event_occurred_at_ms: Decimal | None = None,
        event_priority: int | None = None,
        event_source_uid: str | None = None,
        event_target_uid: str | None = None,
        event_payload: dict[str, Any] | None = None,
        active_relationship: RelationshipSnapshot | None = None,
    ) -> EvaluationContext:
        comp = self.get_component(component_uid)
        idx = self.get_index()
        return EvaluationContext.model_construct(
            component_state=comp.state,
            component_category=comp.category,
            component_tags=comp.tags,
            component_properties=comp.properties,
            component_quantities=comp.quantities,
            controls=comp.controls,
            actor_role=self.actor.role,
            actor_capabilities=self.actor.capabilities,
            actor_properties=self.actor.properties,
            event_id=event_id,
            event_type=event_type,
            event_occurred_at_ms=event_occurred_at_ms,
            event_priority=event_priority,
            event_source_uid=event_source_uid,
            event_target_uid=event_target_uid,
            event_payload=copy.deepcopy(event_payload) if event_payload else {},
            active_relationship=active_relationship.to_eval_dict() if active_relationship else None,
            outgoing_relationships=idx.outgoing_eval_dicts(component_uid),
            incoming_relationships=idx.incoming_eval_dicts(component_uid),
            component_type_by_uid=idx.component_type_by_uid,
            context=self.context,
        )


class SetDimensionEffect(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["set_dimension"] = "set_dimension"
    dimension: StateDimension
    value: str = Field(min_length=1, max_length=64)
    target_component_uid: str | None = Field(default=None, min_length=1, max_length=80)

    @model_validator(mode="after")
    def validate_dimension_value(self) -> "SetDimensionEffect":
        allowed = DIMENSION_ALLOWED_VALUES[self.dimension]
        if self.value not in allowed:
            raise AstValidationError(
                f"Invalid value '{self.value}' for dimension '{self.dimension.value}'. "
                f"Allowed values: {sorted(allowed)}."
            )
        return self


class SetCapabilityEffect(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["set_capability"] = "set_capability"
    capability: str = Field(min_length=1, max_length=64)
    status: CapabilityStatus
    target_component_uid: str | None = Field(default=None, min_length=1, max_length=80)

    @model_validator(mode="after")
    def validate_capability_name(self) -> "SetCapabilityEffect":
        if not _CAPABILITY_KEY_RE.match(self.capability):
            raise AstValidationError(f"Invalid capability name in effect: {self.capability!r}")
        return self


class SetQuantityEffect(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["set_quantity"] = "set_quantity"
    quantity_key: str = Field(min_length=1, max_length=64)
    expression: ValueExpr
    target_component_uid: str | None = Field(default=None, min_length=1, max_length=80)

    @model_validator(mode="after")
    def validate_effect(self) -> "SetQuantityEffect":
        if not _SAFE_KEY_RE.match(self.quantity_key):
            raise AstValidationError(f"Invalid quantity_key in effect: {self.quantity_key!r}")
        validate_value_ast(self.expression)
        return self


class AdjustQuantityEffect(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["adjust_quantity"] = "adjust_quantity"
    quantity_key: str = Field(min_length=1, max_length=64)
    operation: Literal["add", "sub", "mul", "div"]
    operand: ValueExpr
    target_component_uid: str | None = Field(default=None, min_length=1, max_length=80)

    @model_validator(mode="after")
    def validate_effect(self) -> "AdjustQuantityEffect":
        if not _SAFE_KEY_RE.match(self.quantity_key):
            raise AstValidationError(f"Invalid quantity_key in adjust effect: {self.quantity_key!r}")
        validate_value_ast(self.operand)
        return self


class SetPropertyEffect(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    kind: Literal["set_property"] = "set_property"
    property_key: str = Field(min_length=1, max_length=64)
    expression: ValueExpr
    target_component_uid: str | None = Field(default=None, min_length=1, max_length=80)

    @model_validator(mode="after")
    def validate_effect(self) -> "SetPropertyEffect":
        if not _SAFE_KEY_RE.match(self.property_key):
            raise AstValidationError(f"Invalid property_key in effect: {self.property_key!r}")
        validate_value_ast(self.expression)
        return self


StateEffect = Annotated[
    Union[
        SetDimensionEffect,
        SetCapabilityEffect,
        SetQuantityEffect,
        AdjustQuantityEffect,
        SetPropertyEffect,
    ],
    Field(discriminator="kind"),
]


class AppliedEffectDelta(SemanticStrictModel):
    """Exact immutable delta recorded when a simulation effect commits to SimulationWorldState."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True, arbitrary_types_allowed=True)

    delta_id: str
    component_uid: str
    target_kind: EffectTargetKind
    target_name: str
    had_previous_value: bool
    before_value: Any = None
    after_value: Any = None
    was_changed: bool
    rule_id: str | None = None
    event_id: str
    applied_at_ms: Decimal
    reversible: bool = False
    duration_ms: Decimal | None = None


def _deterministic_delta_id(
    *,
    applied_at_ms: Decimal,
    event_id: str,
    rule_id: str | None,
    component_uid: str,
    target_kind: str,
    target_name: str,
) -> str:
    raw = f"{applied_at_ms}|{event_id}|{rule_id or ''}|{component_uid}|{target_kind}|{target_name}"
    return "delta_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def evaluate_effect_to_slot_write(
    effect: StateEffect,
    world: SimulationWorldState,
    default_component_uid: str,
    ctx: EvaluationContext,
    *,
    priority: int,
    rule_id: str | None,
    event_id: str,
    occurred_at_ms: Decimal,
    reversible: bool = False,
    duration_ms: Decimal | None = None,
    policy_hint: ConflictPolicy | None = None,
) -> ProposedSlotWrite:
    """Purely evaluate a StateEffect into a concrete ProposedSlotWrite without mutating world."""
    target_uid = effect.target_component_uid or default_component_uid
    target_comp = world.get_component(target_uid)

    if isinstance(effect, SetDimensionEffect):
        return ProposedSlotWrite(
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
        )

    if isinstance(effect, SetCapabilityEffect):
        return ProposedSlotWrite(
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
        )

    if isinstance(effect, SetQuantityEffect):
        evaluated = evaluate_value_expr(effect.expression, ctx)
        existing_q = target_comp.quantities.get(effect.quantity_key)
        if evaluated.value is None:
            if existing_q is not None:
                new_q = QuantityValue.unknown(existing_q.unit, convention=existing_q.convention)
            else:
                raise EffectApplicationError(
                    f"Cannot set unknown unitless value on undeclared quantity '{target_uid}.{effect.quantity_key}'."
                )
        elif isinstance(evaluated.value, QuantityValue):
            new_q = evaluated.value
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
        return ProposedSlotWrite(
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
        )

    if isinstance(effect, AdjustQuantityEffect):
        current_q = target_comp.quantities.get(effect.quantity_key)
        op_res = evaluate_value_expr(effect.operand, ctx)

        # Always reject explicit division by zero even when current quantity is absent/unknown
        if effect.operation == "div":
            if isinstance(op_res.value, QuantityValue) and op_res.value.value is not None and op_res.value.value == 0:
                raise QuantityDivisionByZeroError("Division by zero quantity is not permitted.")
            if (
                not isinstance(op_res.value, QuantityValue)
                and not op_res.is_unknown
                and _is_numeric_scalar(op_res.value)
                and _as_decimal(op_res.value) == 0
            ):
                raise QuantityDivisionByZeroError("Division by zero is not permitted.")

        if current_q is None:
            if effect.operation in ("add", "sub") and isinstance(op_res.value, QuantityValue):
                new_q = QuantityValue.unknown(op_res.value.unit, convention=op_res.value.convention)
            else:
                raise EffectApplicationError(
                    f"Cannot adjust missing quantity '{target_uid}.{effect.quantity_key}' with '{effect.operation}'."
                )
        else:
            res_val, _ = _apply_binary_arith(
                effect.operation,
                current_q,
                op_res.value,
                current_q.is_unknown,
                op_res.is_unknown,
            )
            if not isinstance(res_val, QuantityValue):
                raise EffectApplicationError(
                    f"AdjustQuantityEffect on '{target_uid}.{effect.quantity_key}' did not yield a QuantityValue."
                )
            new_q = res_val

        return ProposedSlotWrite(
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
        )

    if isinstance(effect, SetPropertyEffect):
        evaluated = evaluate_value_expr(effect.expression, ctx)
        val = evaluated.value
        if isinstance(val, float):
            val = to_finite_decimal(val)
        return ProposedSlotWrite(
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
        )

    raise EffectApplicationError(f"Unsupported StateEffect type: {type(effect).__name__}")


def commit_slot_writes(
    world: SimulationWorldState,
    writes: list[ProposedSlotWrite],
) -> tuple[SimulationWorldState, tuple[AppliedEffectDelta, ...]]:
    """Atomically commit resolved ProposedSlotWrites into a new immutable SimulationWorldState.

    All dimension and capability writes targeting the same component are validated together inside
    a single ComponentState.with_updates(...) call so cross-dimension invariants (e.g., execution=crashed
    paired with availability=unavailable) are enforced atomically without intermediate invalid states.
    """
    if not writes:
        return world, ()

    by_component: dict[str, list[ProposedSlotWrite]] = defaultdict(list)
    for write in writes:
        by_component[write.component_uid].append(write)

    updated_components: dict[str, ComponentSnapshot] = {}
    deltas: list[AppliedEffectDelta] = []

    for component_uid in sorted(by_component.keys()):
        comp = world.get_component(component_uid)
        comp_writes = sorted(
            by_component[component_uid],
            key=lambda w: (w.target_kind, w.target_name, w.event_id, w.rule_id or ""),
        )

        dim_updates: dict[StateDimension, Any] = {}
        cap_updates: dict[str, CapabilityStatus] = {}
        new_quantities: dict[str, QuantityValue] | None = None
        new_properties: dict[str, Any] | None = None

        for write in comp_writes:
            if write.target_kind == "dimension":
                dim = StateDimension(write.target_name)
                before = comp.state.dimension_value(dim)
                after = str(write.new_value)
                dim_updates[dim] = after
                deltas.append(
                    AppliedEffectDelta.model_construct(
                        delta_id=_deterministic_delta_id(
                            applied_at_ms=write.occurred_at_ms,
                            event_id=write.event_id,
                            rule_id=write.rule_id,
                            component_uid=component_uid,
                            target_kind="dimension",
                            target_name=write.target_name,
                        ),
                        component_uid=component_uid,
                        target_kind="dimension",
                        target_name=write.target_name,
                        had_previous_value=True,
                        before_value=before,
                        after_value=after,
                        was_changed=not _values_equivalent(before, after),
                        rule_id=write.rule_id,
                        event_id=write.event_id,
                        applied_at_ms=write.occurred_at_ms,
                        reversible=write.reversible,
                        duration_ms=write.duration_ms,
                    )
                )

            elif write.target_kind == "capability":
                had_prev = write.target_name in comp.state.capabilities.statuses
                before_cap = comp.state.capabilities.get(write.target_name)
                after_cap = (
                    write.new_value
                    if isinstance(write.new_value, CapabilityStatus)
                    else CapabilityStatus(str(write.new_value))
                )
                cap_updates[write.target_name] = after_cap
                deltas.append(
                    AppliedEffectDelta.model_construct(
                        delta_id=_deterministic_delta_id(
                            applied_at_ms=write.occurred_at_ms,
                            event_id=write.event_id,
                            rule_id=write.rule_id,
                            component_uid=component_uid,
                            target_kind="capability",
                            target_name=write.target_name,
                        ),
                        component_uid=component_uid,
                        target_kind="capability",
                        target_name=write.target_name,
                        had_previous_value=had_prev,
                        before_value=before_cap,
                        after_value=after_cap,
                        was_changed=not _values_equivalent(before_cap, after_cap),
                        rule_id=write.rule_id,
                        event_id=write.event_id,
                        applied_at_ms=write.occurred_at_ms,
                        reversible=write.reversible,
                        duration_ms=write.duration_ms,
                    )
                )

            elif write.target_kind == "quantity":
                if new_quantities is None:
                    new_quantities = dict(comp.quantities)
                had_prev = write.target_name in new_quantities
                before_q = new_quantities.get(write.target_name)
                if write.remove_if_absent and write.new_value is None:
                    new_quantities.pop(write.target_name, None)
                    after_q = None
                else:
                    if not isinstance(write.new_value, QuantityValue):
                        raise EffectApplicationError(
                            f"Quantity write on '{component_uid}.{write.target_name}' requires QuantityValue."
                        )
                    if before_q is not None and not are_units_compatible(
                        before_q.unit, write.new_value.unit, convention=before_q.convention
                    ):
                        raise IncompatibleUnitError(
                            f"Incompatible unit update on '{component_uid}.{write.target_name}': "
                            f"'{before_q.unit}' vs '{write.new_value.unit}'."
                        )
                    new_quantities[write.target_name] = write.new_value
                    after_q = write.new_value
                deltas.append(
                    AppliedEffectDelta.model_construct(
                        delta_id=_deterministic_delta_id(
                            applied_at_ms=write.occurred_at_ms,
                            event_id=write.event_id,
                            rule_id=write.rule_id,
                            component_uid=component_uid,
                            target_kind="quantity",
                            target_name=write.target_name,
                        ),
                        component_uid=component_uid,
                        target_kind="quantity",
                        target_name=write.target_name,
                        had_previous_value=had_prev,
                        before_value=before_q,
                        after_value=after_q,
                        was_changed=not _values_equivalent(before_q, after_q),
                        rule_id=write.rule_id,
                        event_id=write.event_id,
                        applied_at_ms=write.occurred_at_ms,
                        reversible=write.reversible,
                        duration_ms=write.duration_ms,
                    )
                )

            elif write.target_kind == "property":
                if new_properties is None:
                    new_properties = copy.deepcopy(comp.properties)
                had_prev = write.target_name in new_properties
                before_p = copy.deepcopy(new_properties.get(write.target_name))
                if write.remove_if_absent and write.new_value is None:
                    new_properties.pop(write.target_name, None)
                    after_p = None
                else:
                    assert_finite_nested(write.new_value, field_name=f"component.properties.{write.target_name}")
                    after_p = copy.deepcopy(write.new_value)
                    new_properties[write.target_name] = after_p
                deltas.append(
                    AppliedEffectDelta.model_construct(
                        delta_id=_deterministic_delta_id(
                            applied_at_ms=write.occurred_at_ms,
                            event_id=write.event_id,
                            rule_id=write.rule_id,
                            component_uid=component_uid,
                            target_kind="property",
                            target_name=write.target_name,
                        ),
                        component_uid=component_uid,
                        target_kind="property",
                        target_name=write.target_name,
                        had_previous_value=had_prev,
                        before_value=before_p,
                        after_value=after_p,
                        was_changed=not _values_equivalent(before_p, after_p),
                        rule_id=write.rule_id,
                        event_id=write.event_id,
                        applied_at_ms=write.occurred_at_ms,
                        reversible=write.reversible,
                        duration_ms=write.duration_ms,
                    )
                )

        new_state = comp.state
        if dim_updates or cap_updates:
            try:
                new_state = comp.state.with_updates(
                    dimensions=dim_updates or None,
                    capabilities=cap_updates or None,
                )
            except (ValidationError, ValueError) as exc:
                raise EffectApplicationError(
                    f"Effect commit on component '{component_uid}' violated ComponentState invariants: {exc}"
                ) from exc

        final_properties = (
            {k: new_properties[k] for k in sorted(new_properties.keys())}
            if new_properties is not None
            else comp.properties
        )
        final_quantities = (
            {k: new_quantities[k] for k in sorted(new_quantities.keys())}
            if new_quantities is not None
            else comp.quantities
        )

        # Copy-on-Write: unchanged properties/quantities/tags/controls are already validated & canonicalized.
        updated_components[component_uid] = ComponentSnapshot.model_construct(
            state=new_state,
            category=comp.category,
            tags=comp.tags,
            properties=final_properties,
            quantities=final_quantities,
            controls=comp.controls,
        )

    return world.with_components(updated_components), tuple(deltas)


def deltas_to_revert_writes(
    deltas: Iterable[AppliedEffectDelta],
    *,
    revert_event_id: str,
    revert_at_ms: Decimal,
    priority: int = 100,
) -> list[ProposedSlotWrite]:
    """Convert committed AppliedEffectDeltas into inverse ProposedSlotWrites for reversible undo."""
    revert_writes: list[ProposedSlotWrite] = []
    for delta in deltas:
        if not delta.was_changed:
            continue
        if delta.target_kind in ("quantity", "property") and not delta.had_previous_value:
            revert_writes.append(
                ProposedSlotWrite(
                    component_uid=delta.component_uid,
                    target_kind=delta.target_kind,
                    target_name=delta.target_name,
                    new_value=None,
                    priority=priority,
                    rule_id=delta.rule_id,
                    event_id=revert_event_id,
                    occurred_at_ms=revert_at_ms,
                    reversible=False,
                    remove_if_absent=True,
                )
            )
        else:
            revert_writes.append(
                ProposedSlotWrite(
                    component_uid=delta.component_uid,
                    target_kind=delta.target_kind,
                    target_name=delta.target_name,
                    new_value=delta.before_value,
                    priority=priority,
                    rule_id=delta.rule_id,
                    event_id=revert_event_id,
                    occurred_at_ms=revert_at_ms,
                    reversible=False,
                )
            )
    return revert_writes
