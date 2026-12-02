"""Versioned TransitionRule contract and pure 3VL rule evaluator (INFRA-107 / SIM-ENG-01,03,04,05).

Hard invariants:
- Rules are strictly declarative, versioned, JSON/YAML serializable, and statically validated before use.
- Evaluating a rule produces ZERO side effects; reachability evaluation is strictly separated from
  event execution (via evaluate_rule_transition and decide_event_execution from semantics.unknown_logic).
- Rules marked simulation_supported=False (DETECTION_ONLY) or evaluating to NOT_APPLICABLE, BLOCKED,
  or INDETERMINATE NEVER produce state mutations.
- Any single TransitionRule can be tested in isolation on a SimulationWorldState without FastAPI or DB.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from decimal import Decimal
from enum import Enum
from typing import Any, Literal

import yaml
from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.component_state import CapabilityStatus
from app.domain.semantics.domain_model import (
    SafeNotes,
    SafeShortStr,
    SemanticId,
    SemanticStrictModel,
    TransitionRuleDescriptor,
)
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import get_relationship_contract
from app.domain.semantics.units import PhysicalDimension, convert_value
from app.domain.semantics.unknown_logic import (
    EventExecutionDecision,
    RuleEvaluationOutcome,
    RuleEvaluationStatus,
    TriState,
    UnknownDataPolicy,
    decide_event_execution,
    evaluate_rule_transition,
    tri_and,
    tri_or,
)
from app.domain.sim_engine.ast_dsl import (
    AST_DSL_SCHEMA_VERSION,
    MAX_COLLECTION_SIZE,
    AstValidationError,
    ConditionExpr,
    ControlActiveCondition,
    EvaluationContext,
    RelationshipCondition,
    assert_finite_nested,
    evaluate_condition,
    validate_condition_ast,
)
from app.domain.sim_engine.conflicts import (
    ConflictPolicy,
    EffectConflictRecord,
    ProposedSlotWrite,
    resolve_simultaneous_effects,
)
from app.domain.sim_engine.effects import (
    AppliedEffectDelta,
    SimulationWorldState,
    StateEffect,
    commit_slot_writes,
    evaluate_effect_to_slot_write,
)

_SAFE_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_CAPABILITY_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")


class RuleType(str, Enum):
    SECURITY = "security"
    FAILURE = "failure"
    RECOVERY = "recovery"
    CAPACITY = "capacity"
    PROPAGATION = "propagation"
    CUSTOM = "custom"


class ControlConditionSpec(SemanticStrictModel):
    """Typed control predicate specifying whether an active control is required or blocks transition."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    control_id: str = Field(min_length=1, max_length=64)
    required_mode: str | None = Field(default=None, min_length=1, max_length=64)
    role: Literal["requires_active", "blocked_by_active"] = "blocked_by_active"

    def to_ast(self) -> ControlActiveCondition:
        return ControlActiveCondition(
            control_id=self.control_id,
            required_mode=self.required_mode,
        )


class RuleApplicability(SemanticStrictModel):
    """Static selector determining which components a TransitionRule applies to."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    component_uids: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    type_keys: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    categories: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    required_tags: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    excluded_type_keys: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    @model_validator(mode="after")
    def canonicalize(self) -> "RuleApplicability":
        object.__setattr__(self, "component_uids", tuple(sorted(set(self.component_uids))))
        object.__setattr__(self, "type_keys", tuple(sorted(set(self.type_keys))))
        object.__setattr__(self, "categories", tuple(sorted(set(self.categories))))
        object.__setattr__(self, "required_tags", tuple(sorted(set(self.required_tags))))
        object.__setattr__(self, "excluded_type_keys", tuple(sorted(set(self.excluded_type_keys))))
        return self

    def matches(
        self,
        *,
        component_uid: str,
        type_key: str,
        category: str,
        tags: tuple[str, ...],
    ) -> bool:
        if self.component_uids and component_uid not in self.component_uids:
            return False
        if self.type_keys and type_key not in self.type_keys:
            return False
        if self.excluded_type_keys and type_key in self.excluded_type_keys:
            return False
        if self.categories and category not in self.categories:
            return False
        if self.required_tags and not set(self.required_tags).issubset(set(tags)):
            return False
        return True


class ConditionalEffect(SemanticStrictModel):
    """Guarded state effects applied only when their typed AST condition holds."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    condition: ConditionExpr
    effects: tuple[StateEffect, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    description: SafeShortStr | None = None

    @model_validator(mode="after")
    def validate_ast(self) -> "ConditionalEffect":
        validate_condition_ast(self.condition)
        return self


def _validate_time_quantity(q: QuantityValue, *, field_name: str, allow_zero: bool) -> Decimal:
    if q.dimension != PhysicalDimension.TIME:
        raise AstValidationError(
            f"{field_name} must use a TIME unit, got '{q.unit}' ({q.dimension.value})."
        )
    if q.value is None:
        raise AstValidationError(f"{field_name} cannot be unknown (None).")
    ms = convert_value(q.value, q.unit, "ms", convention=q.convention)
    if allow_zero and ms < 0:
        raise AstValidationError(f"{field_name} cannot be negative ({ms} ms).")
    if not allow_zero and ms <= 0:
        raise AstValidationError(f"{field_name} must be strictly positive ({ms} ms).")
    return ms


class SecondaryEventTemplate(SemanticStrictModel):
    """Declarative template for a follow-up event emitted when a TransitionRule executes."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    event_type: SemanticId
    target_mode: Literal[
        "same_component",
        "explicit",
        "outgoing_neighbors",
        "incoming_neighbors",
    ] = "same_component"
    target_component_uid: str | None = Field(default=None, min_length=1, max_length=64)
    relationship_types: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    delay: QuantityValue | None = None
    duration: QuantityValue | None = None
    reversible: bool = False
    priority: int | None = Field(default=None, ge=0, le=10_000)
    condition: ConditionExpr | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_template(self) -> "SecondaryEventTemplate":
        if self.target_mode == "explicit" and not self.target_component_uid:
            raise AstValidationError(
                "SecondaryEventTemplate with target_mode='explicit' requires target_component_uid."
            )
        canonical_rels: list[str] = []
        for rel_key in self.relationship_types:
            try:
                canonical_rels.append(get_relationship_contract(rel_key).key)
            except Exception as exc:
                raise AstValidationError(str(exc)) from exc
        object.__setattr__(self, "relationship_types", tuple(sorted(set(canonical_rels))))

        if self.delay is not None:
            _validate_time_quantity(self.delay, field_name="secondary_event.delay", allow_zero=True)
        if self.duration is not None:
            _validate_time_quantity(self.duration, field_name="secondary_event.duration", allow_zero=False)
        if self.reversible and self.duration is None:
            raise AstValidationError(
                "SecondaryEventTemplate with reversible=True requires a positive duration."
            )
        if self.condition is not None:
            validate_condition_ast(self.condition)
        assert_finite_nested(self.payload, field_name="secondary_event.payload")
        object.__setattr__(
            self,
            "payload",
            {k: copy.deepcopy(self.payload[k]) for k in sorted(self.payload.keys())},
        )
        return self

    def delay_ms(self) -> Decimal:
        if self.delay is None or self.delay.value is None:
            return Decimal("0")
        return convert_value(self.delay.value, self.delay.unit, "ms", convention=self.delay.convention)

    def duration_ms(self) -> Decimal | None:
        if self.duration is None or self.duration.value is None:
            return None
        return convert_value(
            self.duration.value, self.duration.unit, "ms", convention=self.duration.convention
        )


class TransitionRule(SemanticStrictModel):
    """Formal versioned TransitionRule contract (SIM-ENG-01)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    schema_version: str = Field(default=AST_DSL_SCHEMA_VERSION, min_length=1, max_length=40)
    rule_id: SemanticId
    version: str = Field(default="1.0.0", min_length=1, max_length=40)
    name: SafeShortStr | None = None
    description: SafeNotes = ""
    rule_type: RuleType = RuleType.CUSTOM
    enabled: bool = True
    simulation_supported: bool = True

    trigger_event_types: tuple[SemanticId, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    applicability: RuleApplicability = Field(default_factory=RuleApplicability)

    required_properties: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    required_capabilities: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    required_actor_capabilities: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    preconditions: ConditionExpr | None = None
    blocking_conditions: ConditionExpr | None = None
    relationship_conditions: tuple[RelationshipCondition, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )
    control_conditions: tuple[ControlConditionSpec, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )

    direct_effects: tuple[StateEffect, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    conditional_effects: tuple[ConditionalEffect, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )
    secondary_events: tuple[SecondaryEventTemplate, ...] = Field(
        default=(), max_length=MAX_COLLECTION_SIZE
    )

    effect_delay: QuantityValue | None = None
    effect_duration: QuantityValue | None = None
    reversible: bool = False

    priority: int = Field(default=100, ge=0, le=10_000)
    conflict_policy: ConflictPolicy | None = None
    termination_conditions: ConditionExpr | None = None
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE

    @model_validator(mode="after")
    def validate_rule_contract(self) -> "TransitionRule":
        object.__setattr__(self, "trigger_event_types", tuple(sorted(set(self.trigger_event_types))))
        for prop in self.required_properties:
            if not _SAFE_KEY_RE.match(prop):
                raise AstValidationError(f"Invalid required_property identifier: {prop!r}")
        for cap in (*self.required_capabilities, *self.required_actor_capabilities):
            if not _CAPABILITY_KEY_RE.match(cap):
                raise AstValidationError(f"Invalid required capability identifier: {cap!r}")

        if self.preconditions is not None:
            validate_condition_ast(self.preconditions)
        if self.blocking_conditions is not None:
            validate_condition_ast(self.blocking_conditions)
        if self.termination_conditions is not None:
            validate_condition_ast(self.termination_conditions)
        for rel_cond in self.relationship_conditions:
            validate_condition_ast(rel_cond)

        if self.effect_delay is not None:
            _validate_time_quantity(self.effect_delay, field_name="effect_delay", allow_zero=True)
        if self.effect_duration is not None:
            _validate_time_quantity(self.effect_duration, field_name="effect_duration", allow_zero=False)
        if self.reversible and self.effect_duration is None:
            raise AstValidationError(
                f"TransitionRule '{self.rule_id}' with reversible=True requires a positive effect_duration."
            )
        return self

    def effect_delay_ms(self) -> Decimal:
        if self.effect_delay is None or self.effect_delay.value is None:
            return Decimal("0")
        return convert_value(
            self.effect_delay.value, self.effect_delay.unit, "ms", convention=self.effect_delay.convention
        )

    def effect_duration_ms(self) -> Decimal | None:
        if self.effect_duration is None or self.effect_duration.value is None:
            return None
        return convert_value(
            self.effect_duration.value,
            self.effect_duration.unit,
            "ms",
            convention=self.effect_duration.convention,
        )

    def sort_key(self) -> tuple[int, str, str]:
        return (-self.priority, self.rule_id, self.version)

    def to_json(self) -> str:
        return self.model_dump_json()

    @classmethod
    def from_json(cls, raw: str) -> "TransitionRule":
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AstValidationError(f"Invalid JSON in TransitionRule: {exc}") from exc
        return cls.model_validate(parsed)

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.model_dump(mode="json"), sort_keys=True)

    @classmethod
    def from_yaml(cls, raw: str) -> "TransitionRule":
        try:
            parsed = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise AstValidationError(f"Invalid YAML in TransitionRule: {exc}") from exc
        return cls.model_validate(parsed)

    def to_descriptor(self) -> TransitionRuleDescriptor:
        return TransitionRuleDescriptor(
            rule_id=self.rule_id,
            version=self.version,
            trigger_event_type=self.trigger_event_types[0],
            preconditions=list(self.required_properties),
            effects=[eff.kind for eff in self.direct_effects],
            deterministic=True,
            priority=self.priority,
        )


class ResolvedSecondaryEmission(SemanticStrictModel):
    """Concrete follow-up event emission resolved during rule evaluation."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    event_type: SemanticId
    source_component_uid: str
    target_component_uid: str
    rule_id: str
    delay_ms: Decimal = Decimal("0")
    duration_ms: Decimal | None = None
    reversible: bool = False
    priority: int
    payload: dict[str, Any] = Field(default_factory=dict)


class RuleEvaluationReport(SemanticStrictModel):
    """Pure side-effect-free report of evaluating one TransitionRule on one component."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    rule_id: str
    rule_version: str
    component_uid: str
    evaluation: RuleEvaluationOutcome
    decision: EventExecutionDecision
    terminated: TriState = TriState.FALSE
    proposed_writes: tuple[ProposedSlotWrite, ...] = ()
    emitted_events: tuple[ResolvedSecondaryEmission, ...] = ()
    conditional_missing_inputs: tuple[str, ...] = ()
    effect_delay_ms: Decimal = Decimal("0")
    effect_duration_ms: Decimal | None = None
    reversible: bool = False


class SingleRuleExecutionResult(SemanticStrictModel):
    """Result of executing a single TransitionRule in isolation without full engine orchestration."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    report: RuleEvaluationReport
    applied_deltas: tuple[AppliedEffectDelta, ...] = ()
    conflicts: tuple[EffectConflictRecord, ...] = ()


def _resolve_secondary_targets(
    template: SecondaryEventTemplate,
    world: SimulationWorldState,
    source_uid: str,
) -> list[str]:
    if template.target_mode == "same_component":
        return [source_uid]
    if template.target_mode == "explicit":
        if template.target_component_uid and template.target_component_uid in world.components:
            return [template.target_component_uid]
        return []
    allowed_rels = set(template.relationship_types)
    if template.target_mode == "outgoing_neighbors":
        targets = {
            r.target_uid
            for r in world.outgoing_relationships(source_uid)
            if (not allowed_rels or r.type_key in allowed_rels) and r.target_uid in world.components
        }
        return sorted(targets)
    if template.target_mode == "incoming_neighbors":
        targets = {
            r.source_uid
            for r in world.incoming_relationships(source_uid)
            if (not allowed_rels or r.type_key in allowed_rels) and r.source_uid in world.components
        }
        return sorted(targets)
    return []


def evaluate_transition_rule(
    rule: TransitionRule,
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
    """Purely evaluate a TransitionRule under Kleene 3VL without mutating world state."""
    comp = world.get_component(component_uid)
    effective_policy = policy_override or rule.unknown_data_policy
    event_present = event_type is not None

    applicable = rule.enabled and rule.applicability.matches(
        component_uid=comp.component_uid,
        type_key=comp.type_key,
        category=comp.category,
        tags=comp.tags,
    )
    if event_present and event_type not in rule.trigger_event_types:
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
        return RuleEvaluationReport(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            component_uid=component_uid,
            evaluation=outcome,
            decision=decision,
        )

    ctx = (
        prepared_ctx
        if prepared_ctx is not None
        else world.build_eval_context(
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
    )

    pre_truths: list[TriState] = []
    block_truths: list[TriState] = []
    missing_inputs: list[str] = []

    # 1. Required properties (present and non-None on properties or known on quantities)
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

    # 2. Required component capabilities
    for cap_name in rule.required_capabilities:
        cap_status = comp.state.capabilities.get(cap_name)
        if cap_status == CapabilityStatus.AVAILABLE:
            pre_truths.append(TriState.TRUE)
        elif cap_status == CapabilityStatus.UNKNOWN:
            pre_truths.append(TriState.UNKNOWN)
            missing_inputs.append(f"component.capabilities.{cap_name}")
        else:
            pre_truths.append(TriState.FALSE)

    # 3. Required actor capabilities
    for cap_name in rule.required_actor_capabilities:
        cap_status = world.actor.capabilities.get(cap_name)
        if cap_status == CapabilityStatus.AVAILABLE:
            pre_truths.append(TriState.TRUE)
        elif cap_status == CapabilityStatus.UNKNOWN:
            pre_truths.append(TriState.UNKNOWN)
            missing_inputs.append(f"actor.capabilities.{cap_name}")
        else:
            pre_truths.append(TriState.FALSE)

    # 4. Relationship conditions
    for rel_cond in rule.relationship_conditions:
        rel_res = evaluate_condition(rel_cond, ctx)
        pre_truths.append(rel_res.truth)
        missing_inputs.extend(rel_res.missing_inputs)

    # 5. Control conditions
    for ctrl_spec in rule.control_conditions:
        ctrl_res = evaluate_condition(ctrl_spec.to_ast(), ctx)
        if ctrl_spec.role == "requires_active":
            pre_truths.append(ctrl_res.truth)
        else:
            block_truths.append(ctrl_res.truth)
        missing_inputs.extend(ctrl_res.missing_inputs)

    # 6. Preconditions AST
    if rule.preconditions is not None:
        pre_res = evaluate_condition(rule.preconditions, ctx)
        pre_truths.append(pre_res.truth)
        missing_inputs.extend(pre_res.missing_inputs)

    # 7. Blocking conditions AST
    if rule.blocking_conditions is not None:
        blk_res = evaluate_condition(rule.blocking_conditions, ctx)
        block_truths.append(blk_res.truth)
        missing_inputs.extend(blk_res.missing_inputs)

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

    # 8. Termination condition check
    terminated = TriState.FALSE
    if rule.termination_conditions is not None:
        terminated = evaluate_condition(rule.termination_conditions, ctx).truth

    if not decision.should_execute or terminated == TriState.TRUE:
        return RuleEvaluationReport(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            component_uid=component_uid,
            evaluation=outcome,
            decision=decision,
            terminated=terminated,
        )

    # 9. Compute proposed effects and secondary emissions (still pure - zero mutation of world)
    eff_delay_ms = rule.effect_delay_ms()
    eff_duration_ms = rule.effect_duration_ms() if rule.effect_duration is not None else event_duration_ms
    eff_reversible = rule.reversible or (event_reversible and eff_duration_ms is not None)
    raw_event_id = event_id or f"eval_{rule.rule_id}_{component_uid}"
    if len(raw_event_id) > 128:
        eff_event_id = f"{raw_event_id[:111]}_{hashlib.sha256(raw_event_id.encode('utf-8')).hexdigest()[:16]}"
    else:
        eff_event_id = raw_event_id
    effective_priority = rule.priority

    proposed: list[ProposedSlotWrite] = []
    cond_missing: list[str] = []

    for eff in rule.direct_effects:
        proposed.append(
            evaluate_effect_to_slot_write(
                eff,
                world,
                component_uid,
                ctx,
                priority=effective_priority,
                rule_id=rule.rule_id,
                event_id=eff_event_id,
                occurred_at_ms=event_occurred_at_ms + eff_delay_ms,
                reversible=eff_reversible,
                duration_ms=eff_duration_ms,
                policy_hint=rule.conflict_policy,
            )
        )

    for cond_eff in rule.conditional_effects:
        guard = evaluate_condition(cond_eff.condition, ctx)
        should_apply_cond = guard.truth == TriState.TRUE or (
            guard.truth == TriState.UNKNOWN
            and effective_policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
        )
        if guard.truth == TriState.UNKNOWN:
            cond_missing.extend(guard.missing_inputs)
        if should_apply_cond:
            for eff in cond_eff.effects:
                proposed.append(
                    evaluate_effect_to_slot_write(
                        eff,
                        world,
                        component_uid,
                        ctx,
                        priority=effective_priority,
                        rule_id=rule.rule_id,
                        event_id=eff_event_id,
                        occurred_at_ms=event_occurred_at_ms + eff_delay_ms,
                        reversible=eff_reversible,
                        duration_ms=eff_duration_ms,
                        policy_hint=rule.conflict_policy,
                    )
                )

    emissions: list[ResolvedSecondaryEmission] = []
    for sec in rule.secondary_events:
        if sec.condition is not None:
            sec_guard = evaluate_condition(sec.condition, ctx)
            sec_allowed = sec_guard.truth == TriState.TRUE or (
                sec_guard.truth == TriState.UNKNOWN
                and effective_policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
            )
            if sec_guard.truth == TriState.UNKNOWN:
                cond_missing.extend(sec_guard.missing_inputs)
            if not sec_allowed:
                continue
        for target_uid in _resolve_secondary_targets(sec, world, component_uid):
            emissions.append(
                ResolvedSecondaryEmission(
                    event_type=sec.event_type,
                    source_component_uid=component_uid,
                    target_component_uid=target_uid,
                    rule_id=rule.rule_id,
                    delay_ms=sec.delay_ms(),
                    duration_ms=sec.duration_ms(),
                    reversible=sec.reversible,
                    priority=sec.priority if sec.priority is not None else rule.priority,
                    payload=copy.deepcopy(sec.payload),
                )
            )

    return RuleEvaluationReport(
        rule_id=rule.rule_id,
        rule_version=rule.version,
        component_uid=component_uid,
        evaluation=outcome,
        decision=decision,
        terminated=terminated,
        proposed_writes=tuple(proposed),
        emitted_events=tuple(emissions),
        conditional_missing_inputs=tuple(dict.fromkeys(cond_missing)),
        effect_delay_ms=eff_delay_ms,
        effect_duration_ms=eff_duration_ms,
        reversible=eff_reversible,
    )


def execute_single_rule(
    rule: TransitionRule,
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
    conflict_policy: ConflictPolicy = ConflictPolicy.ERROR_ON_CONFLICT,
    policy_override: UnknownDataPolicy | None = None,
    active_relationship: Any = None,
) -> tuple[SimulationWorldState, SingleRuleExecutionResult]:
    """Execute one TransitionRule in complete isolation, returning a new SimulationWorldState."""
    report = evaluate_transition_rule(
        rule,
        world,
        component_uid,
        event_id=event_id,
        event_type=event_type,
        event_occurred_at_ms=event_occurred_at_ms,
        event_priority=event_priority,
        event_source_uid=event_source_uid,
        event_target_uid=event_target_uid,
        event_payload=event_payload,
        policy_override=policy_override,
        active_relationship=active_relationship,
    )
    if not report.proposed_writes:
        return world, SingleRuleExecutionResult(report=report)

    winners, conflicts = resolve_simultaneous_effects(
        list(report.proposed_writes),
        default_policy=conflict_policy,
    )
    next_world, deltas = commit_slot_writes(world, winners)
    return next_world, SingleRuleExecutionResult(
        report=report,
        applied_deltas=deltas,
        conflicts=tuple(conflicts),
    )


__all__ = [
    "ConditionalEffect",
    "ControlConditionSpec",
    "ResolvedSecondaryEmission",
    "RuleApplicability",
    "RuleEvaluationReport",
    "RuleEvaluationStatus",
    "RuleType",
    "SecondaryEventTemplate",
    "SingleRuleExecutionResult",
    "TransitionRule",
    "evaluate_transition_rule",
    "execute_single_rule",
]
