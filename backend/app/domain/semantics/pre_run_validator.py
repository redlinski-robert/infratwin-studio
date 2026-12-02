"""Schema and pre-run semantic validator for deterministic simulation specs (INFRA-127 / SIM-QA-02,03)."""
from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
from enum import Enum
from math import isfinite
from typing import Any, Literal

from pydantic import ConfigDict, Field

from app.domain.semantics.component_contracts import resolve_component_contract
from app.domain.semantics.component_state import DIMENSION_ALLOWED_VALUES, StateDimension
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.relationship_contracts import (
    CONTAINMENT_REL_KINDS,
    RelationshipContractError,
    get_relationship_contract,
    validate_relationship_endpoints_and_cardinality,
)
from app.domain.semantics.units import (
    MAX_FINITE_MAGNITUDE,
    IncompatibleUnitError,
    InvalidQuantityValueError,
    QuantityOverflowError,
    UnitConvention,
    UnknownUnitError,
    are_units_compatible,
    convert_value,
    is_known_unit,
    to_finite_decimal,
)

MAX_SAFE_STEPS = 100_000
MAX_SAFE_EVENTS = 250_000
MAX_SAFE_RUNTIME_MS = 60_000
MAX_SAFE_DEPTH = 64
SUPPORTED_SCHEMA_MAJOR = 1


class ValidationSeverity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


class PreRunErrorCode(str, Enum):
    INVALID_SCHEMA_OR_TYPE = "INVALID_SCHEMA_OR_TYPE"
    OUT_OF_RANGE_VALUE = "OUT_OF_RANGE_VALUE"
    UNKNOWN_UNIT = "UNKNOWN_UNIT"
    INCOMPATIBLE_UNIT = "INCOMPATIBLE_UNIT"
    INVALID_IDENTIFIER = "INVALID_IDENTIFIER"
    DUPLICATE_IDENTIFIER = "DUPLICATE_IDENTIFIER"
    DANGLING_REFERENCE = "DANGLING_REFERENCE"
    CONTRACT_MISMATCH = "CONTRACT_MISMATCH"
    PORT_TYPE_MISMATCH = "PORT_TYPE_MISMATCH"
    MISSING_REQUIRED_PARAMETER = "MISSING_REQUIRED_PARAMETER"
    CONTRADICTORY_CONDITION = "CONTRADICTORY_CONDITION"
    UNREACHABLE_RULE = "UNREACHABLE_RULE"
    CONFLICTING_EFFECTS = "CONFLICTING_EFFECTS"
    DISALLOWED_CYCLE = "DISALLOWED_CYCLE"
    UNBOUNDED_EXECUTION_RISK = "UNBOUNDED_EXECUTION_RISK"
    VERSION_INCOMPATIBILITY = "VERSION_INCOMPATIBILITY"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    RESOURCE_LIMIT_EXCEEDED = "RESOURCE_LIMIT_EXCEEDED"
    NON_FINITE_NUMBER = "NON_FINITE_NUMBER"
    NUMERIC_OVERFLOW = "NUMERIC_OVERFLOW"
    DIVISION_BY_ZERO = "DIVISION_BY_ZERO"


class PreRunValidationIssue(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    code: PreRunErrorCode
    severity: ValidationSeverity = ValidationSeverity.ERROR
    entity_id: str | None = None
    field_path: str = ""
    message: str


class PreRunValidationReport(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    valid: bool
    issues: tuple[PreRunValidationIssue, ...] = ()
    checked_components_count: int = 0
    checked_relationships_count: int = 0
    checked_rules_count: int = 0

    @property
    def errors(self) -> list[PreRunValidationIssue]:
        return [i for i in self.issues if i.severity == ValidationSeverity.ERROR]

    @property
    def warnings(self) -> list[PreRunValidationIssue]:
        return [i for i in self.issues if i.severity == ValidationSeverity.WARNING]

    def error_codes(self) -> set[PreRunErrorCode]:
        return {i.code for i in self.issues if i.severity == ValidationSeverity.ERROR}


class PreRunValidationError(ValueError):
    """Raised when pre-run semantic validation rejects a simulation specification."""

    def __init__(self, report: PreRunValidationReport) -> None:
        self.report = report
        summary = "; ".join(f"[{e.code.value}] {e.message}" for e in report.errors[:5])
        super().__init__(f"Pre-run simulation validation failed ({len(report.errors)} error(s)): {summary}")


class SimulationResourceLimits(SemanticStrictModel):
    max_steps: int = 1000
    max_events: int = 5000
    max_runtime_ms: int = 10_000
    max_depth: int = 16


class PreRunComponentSpec(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=True)

    id: str
    type_key: str
    category: str = "Application"
    resource_role: Literal["provider", "consumer", "logical"] = "consumer"
    parent_id: str | None = None
    properties: dict[str, Any] = Field(default_factory=dict)
    property_units: dict[str, str] = Field(default_factory=dict)
    available_parameters: tuple[str, ...] = ()
    output_ports: dict[str, str] = Field(default_factory=dict)
    input_ports: dict[str, str] = Field(default_factory=dict)


class PreRunRelationshipSpec(SemanticStrictModel):
    id: str
    source: str
    target: str
    type_key: str
    properties: dict[str, Any] = Field(default_factory=dict)


class PreRunPortConnection(SemanticStrictModel):
    source_component_id: str
    source_port: str
    target_component_id: str
    target_port: str


class PreRunCondition(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=True)

    field: str
    op: Literal["==", "!=", "<", "<=", ">", ">=", "in", "always_false"]
    value: Any = None
    unit: str | None = None


class PreRunArithmeticExpr(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=True)

    target_field: str
    op: Literal["add", "sub", "mul", "div"]
    lhs_value: Any
    lhs_unit: str | None = None
    rhs_value: Any
    rhs_unit: str | None = None


class PreRunEffect(SemanticStrictModel):
    target_component_id: str | None = None
    target_type_key: str | None = None
    target_kind: Literal["dimension", "capability", "property"]
    target_name: str
    new_value: str


class PreRunRuleSpec(SemanticStrictModel):
    rule_id: str
    enabled: bool = True
    priority: int = 100
    trigger_event: str
    target_component_ids: list[str] = Field(default_factory=list)
    target_type_keys: list[str] = Field(default_factory=list)
    required_parameters: list[str] = Field(default_factory=list)
    conditions: list[PreRunCondition] = Field(default_factory=list)
    expressions: list[PreRunArithmeticExpr] = Field(default_factory=list)
    effects: list[PreRunEffect] = Field(default_factory=list)
    emits_events: list[str] = Field(default_factory=list)
    termination_bounded: bool = False


class PreRunSimulationSpec(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=True)

    schema_version: str = "1.0.0"
    required_engine_version: str = "1.0.0"
    current_engine_version: str = "1.0.0"
    unit_convention: UnitConvention = UnitConvention.STRICT_SI_IEC

    actor_permissions: set[str] = Field(default_factory=lambda: {"security:simulate"})
    required_permission: str = "security:simulate"
    resource_limits: SimulationResourceLimits = Field(default_factory=SimulationResourceLimits)

    components: list[PreRunComponentSpec] = Field(default_factory=list)
    relationships: list[PreRunRelationshipSpec] = Field(default_factory=list)
    port_connections: list[PreRunPortConnection] = Field(default_factory=list)
    rules: list[PreRunRuleSpec] = Field(default_factory=list)


def _parse_semver(ver: str) -> tuple[int, int, int] | None:
    parts = ver.strip().split("-")[0].split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return int(parts[0]), int(parts[1]), int(parts[2])


def _check_finite_recursive(
    value: Any,
    *,
    entity_id: str | None,
    field_path: str,
    issues: list[PreRunValidationIssue],
) -> None:
    if isinstance(value, float):
        if not isfinite(value):
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.NON_FINITE_NUMBER,
                    entity_id=entity_id,
                    field_path=field_path,
                    message=f"Non-finite floating-point value ({value!r}) is forbidden.",
                )
            )
            return
        if abs(value) > float(MAX_FINITE_MAGNITUDE):
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.NUMERIC_OVERFLOW,
                    entity_id=entity_id,
                    field_path=field_path,
                    message=f"Numeric value {value!r} exceeds finite safety bound {MAX_FINITE_MAGNITUDE}.",
                )
            )
    elif isinstance(value, Decimal):
        if not value.is_finite():
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.NON_FINITE_NUMBER,
                    entity_id=entity_id,
                    field_path=field_path,
                    message=f"Non-finite Decimal value ({value!r}) is forbidden.",
                )
            )
        elif abs(value) > MAX_FINITE_MAGNITUDE:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.NUMERIC_OVERFLOW,
                    entity_id=entity_id,
                    field_path=field_path,
                    message=f"Decimal value {value} exceeds finite safety bound {MAX_FINITE_MAGNITUDE}.",
                )
            )
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_finite_recursive(v, entity_id=entity_id, field_path=f"{field_path}.{k}", issues=issues)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_finite_recursive(item, entity_id=entity_id, field_path=f"{field_path}[{idx}]", issues=issues)


def _detect_contradictory_conditions(
    rule: PreRunRuleSpec,
    convention: UnitConvention,
    issues: list[PreRunValidationIssue],
) -> bool:
    """Return True if rule conditions are logically unsatisfiable."""
    contradictory = False
    by_field: dict[str, list[PreRunCondition]] = defaultdict(list)
    for cond in rule.conditions:
        if cond.op == "always_false":
            contradictory = True
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.UNREACHABLE_RULE,
                    entity_id=rule.rule_id,
                    field_path=f"rules.{rule.rule_id}.conditions.{cond.field}",
                    message="Rule contains an always_false condition and is unreachable.",
                )
            )
        by_field[cond.field].append(cond)

    for field_name, conds in by_field.items():
        eq_values: list[tuple[Any, str | None]] = []
        neq_values: list[tuple[Any, str | None]] = []
        lower_strict: list[tuple[Decimal, str | None]] = []
        lower_inc: list[tuple[Decimal, str | None]] = []
        upper_strict: list[tuple[Decimal, str | None]] = []
        upper_inc: list[tuple[Decimal, str | None]] = []
        reference_unit: str | None = None

        for cond in conds:
            if cond.unit is not None:
                if not is_known_unit(cond.unit):
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.UNKNOWN_UNIT,
                            entity_id=rule.rule_id,
                            field_path=f"rules.{rule.rule_id}.conditions.{field_name}",
                            message=f"Unknown unit '{cond.unit}' on condition for '{field_name}'.",
                        )
                    )
                    continue
                if reference_unit is None:
                    reference_unit = cond.unit
                elif not are_units_compatible(reference_unit, cond.unit, convention=convention):
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.INCOMPATIBLE_UNIT,
                            entity_id=rule.rule_id,
                            field_path=f"rules.{rule.rule_id}.conditions.{field_name}",
                            message=(
                                f"Incompatible units '{reference_unit}' and '{cond.unit}' "
                                f"compared on field '{field_name}'."
                            ),
                        )
                    )
                    continue

            if cond.op == "==":
                eq_values.append((cond.value, cond.unit))
            elif cond.op == "!=":
                neq_values.append((cond.value, cond.unit))
            elif cond.op in ("<", "<=", ">", ">="):
                try:
                    num = to_finite_decimal(cond.value)
                    if reference_unit and cond.unit and cond.unit != reference_unit:
                        num = convert_value(num, cond.unit, reference_unit, convention=convention)
                except (InvalidQuantityValueError, QuantityOverflowError, IncompatibleUnitError, UnknownUnitError):
                    continue
                if cond.op == ">":
                    lower_strict.append((num, reference_unit))
                elif cond.op == ">=":
                    lower_inc.append((num, reference_unit))
                elif cond.op == "<":
                    upper_strict.append((num, reference_unit))
                elif cond.op == "<=":
                    upper_inc.append((num, reference_unit))

        # Check conflicting equality values (e.g. x == True AND x == False)
        if len(eq_values) >= 2:
            first_val = eq_values[0][0]
            if any(v != first_val for v, _ in eq_values[1:]):
                contradictory = True
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.CONTRADICTORY_CONDITION,
                        entity_id=rule.rule_id,
                        field_path=f"rules.{rule.rule_id}.conditions.{field_name}",
                        message=f"Contradictory equality conditions on '{field_name}'.",
                    )
                )

        # Check x == v AND x != v
        for ev, _ in eq_values:
            if any(nv == ev for nv, _ in neq_values):
                contradictory = True
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.CONTRADICTORY_CONDITION,
                        entity_id=rule.rule_id,
                        field_path=f"rules.{rule.rule_id}.conditions.{field_name}",
                        message=f"Contradictory condition: '{field_name}' cannot both equal and not equal {ev!r}.",
                    )
                )

        # Check numeric range contradictions (e.g. x > 10 AND x < 5, or x > 10 AND x <= 10)
        max_low_s = max((v for v, _ in lower_strict), default=None)
        max_low_i = max((v for v, _ in lower_inc), default=None)
        min_up_s = min((v for v, _ in upper_strict), default=None)
        min_up_i = min((v for v, _ in upper_inc), default=None)

        range_broken = False
        if max_low_s is not None and min_up_s is not None and max_low_s >= min_up_s:
            range_broken = True
        if max_low_s is not None and min_up_i is not None and max_low_s >= min_up_i:
            range_broken = True
        if max_low_i is not None and min_up_s is not None and max_low_i >= min_up_s:
            range_broken = True
        if max_low_i is not None and min_up_i is not None and max_low_i > min_up_i:
            range_broken = True

        if range_broken:
            contradictory = True
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.CONTRADICTORY_CONDITION,
                    entity_id=rule.rule_id,
                    field_path=f"rules.{rule.rule_id}.conditions.{field_name}",
                    message=f"Contradictory numeric bounds on '{field_name}' leave an empty interval.",
                )
            )
    return contradictory


def validate_simulation_pre_run(spec: PreRunSimulationSpec) -> PreRunValidationReport:
    """Run full schema + semantic pre-run validation before executing a simulation model (SIM-QA-02/03)."""
    issues: list[PreRunValidationIssue] = []

    # 1. Version compatibility
    sv = _parse_semver(spec.schema_version)
    rv = _parse_semver(spec.required_engine_version)
    cv = _parse_semver(spec.current_engine_version)
    if sv is None or sv[0] != SUPPORTED_SCHEMA_MAJOR:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.VERSION_INCOMPATIBILITY,
                field_path="schema_version",
                message=f"Unsupported simulation schema_version '{spec.schema_version}' (major {SUPPORTED_SCHEMA_MAJOR} required).",
            )
        )
    if rv is None or cv is None or cv < rv:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.VERSION_INCOMPATIBILITY,
                field_path="required_engine_version",
                message=(
                    f"Engine version '{spec.current_engine_version}' does not satisfy "
                    f"required_engine_version '{spec.required_engine_version}'."
                ),
            )
        )

    # 2. Permissions
    if spec.required_permission and spec.required_permission not in spec.actor_permissions:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.PERMISSION_DENIED,
                field_path="actor_permissions",
                message=f"Missing required permission '{spec.required_permission}' to run simulation.",
            )
        )

    # 3. Resource limits
    lim = spec.resource_limits
    if lim.max_steps <= 0 or lim.max_steps > MAX_SAFE_STEPS:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.RESOURCE_LIMIT_EXCEEDED,
                field_path="resource_limits.max_steps",
                message=f"max_steps={lim.max_steps} must be within 1..{MAX_SAFE_STEPS}.",
            )
        )
    if lim.max_events <= 0 or lim.max_events > MAX_SAFE_EVENTS:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.RESOURCE_LIMIT_EXCEEDED,
                field_path="resource_limits.max_events",
                message=f"max_events={lim.max_events} must be within 1..{MAX_SAFE_EVENTS}.",
            )
        )
    if lim.max_runtime_ms <= 0 or lim.max_runtime_ms > MAX_SAFE_RUNTIME_MS:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.RESOURCE_LIMIT_EXCEEDED,
                field_path="resource_limits.max_runtime_ms",
                message=f"max_runtime_ms={lim.max_runtime_ms} must be within 1..{MAX_SAFE_RUNTIME_MS}.",
            )
        )
    if lim.max_depth <= 0 or lim.max_depth > MAX_SAFE_DEPTH:
        issues.append(
            PreRunValidationIssue(
                code=PreRunErrorCode.RESOURCE_LIMIT_EXCEEDED,
                field_path="resource_limits.max_depth",
                message=f"max_depth={lim.max_depth} must be within 1..{MAX_SAFE_DEPTH}.",
            )
        )

    # 4. Components: identifiers, finite numbers, units, cross-field consistency, containment
    comp_map: dict[str, PreRunComponentSpec] = {}
    comp_contracts = {}
    containment: dict[str, set[str]] = defaultdict(set)

    for comp in spec.components:
        if not comp.id.strip():
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.INVALID_IDENTIFIER,
                    field_path="components.id",
                    message="Component ID cannot be blank.",
                )
            )
            continue
        if comp.id in comp_map:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.DUPLICATE_IDENTIFIER,
                    entity_id=comp.id,
                    field_path=f"components.{comp.id}",
                    message=f"Duplicate component ID '{comp.id}'.",
                )
            )
            continue
        comp_map[comp.id] = comp
        comp_contracts[comp.id] = resolve_component_contract(
            comp.type_key,
            comp.category,
            resource_role=comp.resource_role,
        )

        _check_finite_recursive(
            comp.properties,
            entity_id=comp.id,
            field_path=f"components.{comp.id}.properties",
            issues=issues,
        )

        for prop_name, unit_sym in comp.property_units.items():
            if not is_known_unit(unit_sym):
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.UNKNOWN_UNIT,
                        entity_id=comp.id,
                        field_path=f"components.{comp.id}.property_units.{prop_name}",
                        message=f"Unknown unit '{unit_sym}' declared on '{comp.id}.{prop_name}'.",
                    )
                )

        # Cross-field domain consistency (e.g. data_size_gb <= storage_gb)
        data_sz = comp.properties.get("data_size_gb")
        stor_sz = comp.properties.get("storage_gb")
        if (
            isinstance(data_sz, (int, float))
            and not isinstance(data_sz, bool)
            and isinstance(stor_sz, (int, float))
            and not isinstance(stor_sz, bool)
            and isfinite(data_sz)
            and isfinite(stor_sz)
            and data_sz > stor_sz
        ):
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.OUT_OF_RANGE_VALUE,
                    entity_id=comp.id,
                    field_path=f"components.{comp.id}.properties.data_size_gb",
                    message=f"data_size_gb ({data_sz}) exceeds storage_gb ({stor_sz}) on '{comp.id}'.",
                )
            )

    for comp in spec.components:
        if comp.parent_id is not None:
            if comp.parent_id == comp.id:
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.DISALLOWED_CYCLE,
                        entity_id=comp.id,
                        field_path=f"components.{comp.id}.parent_id",
                        message=f"Component '{comp.id}' cannot be its own parent.",
                    )
                )
            elif comp.parent_id not in comp_map:
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.DANGLING_REFERENCE,
                        entity_id=comp.id,
                        field_path=f"components.{comp.id}.parent_id",
                        message=f"parent_id '{comp.parent_id}' references missing component.",
                    )
                )
            else:
                containment[comp.id].add(comp.parent_id)

    # 5. Relationships: references, contracts, cardinality, containment cycles
    seen_rel_ids: set[str] = set()
    outgoing_counts: dict[tuple[str, str], int] = defaultdict(int)
    incoming_counts: dict[tuple[str, str], int] = defaultdict(int)
    for rel in spec.relationships:
        if rel.id in seen_rel_ids:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.DUPLICATE_IDENTIFIER,
                    entity_id=rel.id,
                    field_path=f"relationships.{rel.id}",
                    message=f"Duplicate relationship ID '{rel.id}'.",
                )
            )
            continue
        seen_rel_ids.add(rel.id)
        if rel.source not in comp_map or rel.target not in comp_map:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.DANGLING_REFERENCE,
                    entity_id=rel.id,
                    field_path=f"relationships.{rel.id}",
                    message=f"Relationship '{rel.id}' references missing endpoint ({rel.source} -> {rel.target}).",
                )
            )
            continue
        outgoing_counts[(rel.source, rel.type_key)] += 1
        incoming_counts[(rel.target, rel.type_key)] += 1

    for rel in spec.relationships:
        if rel.source not in comp_map or rel.target not in comp_map:
            continue
        try:
            contract = get_relationship_contract(rel.type_key)
        except RelationshipContractError as exc:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.CONTRACT_MISMATCH,
                    entity_id=rel.id,
                    field_path=f"relationships.{rel.id}.type_key",
                    message=str(exc),
                )
            )
            continue

        src_comp = comp_map[rel.source]
        tgt_comp = comp_map[rel.target]
        tgt_profile = comp_contracts[rel.target].profile_name
        rel_errs = validate_relationship_endpoints_and_cardinality(
            type_key=contract.key,
            source_role=src_comp.resource_role,
            target_role=tgt_comp.resource_role,
            target_profile=tgt_profile,
            outgoing_count_for_type=outgoing_counts[(rel.source, rel.type_key)],
            incoming_count_for_type=incoming_counts[(rel.target, rel.type_key)],
        )
        for err in rel_errs:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.CONTRACT_MISMATCH,
                    entity_id=rel.id,
                    field_path=f"relationships.{rel.id}",
                    message=err,
                )
            )

        if contract.key in CONTAINMENT_REL_KINDS:
            if contract.key == "CONTAINS":
                containment[rel.target].add(rel.source)
            else:
                containment[rel.source].add(rel.target)

    # Containment cycle detection
    visiting: set[str] = set()
    visited: set[str] = set()
    for cid in comp_map:
        if cid in visited:
            continue
        stack: list[tuple[str, bool]] = [(cid, False)]
        while stack:
            cur, is_exit = stack.pop()
            if is_exit:
                visiting.discard(cur)
                visited.add(cur)
                continue
            if cur in visiting:
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.DISALLOWED_CYCLE,
                        entity_id=cur,
                        field_path=f"components.{cur}",
                        message=f"Disallowed structural containment cycle detected involving '{cur}'.",
                    )
                )
                break
            if cur in visited:
                continue
            visiting.add(cur)
            stack.append((cur, True))
            stack.extend((par, False) for par in containment.get(cur, ()))

    # 6. Typed editor port connections
    for idx, conn in enumerate(spec.port_connections):
        src = comp_map.get(conn.source_component_id)
        tgt = comp_map.get(conn.target_component_id)
        if src is None or tgt is None:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.DANGLING_REFERENCE,
                    field_path=f"port_connections[{idx}]",
                    message="Port connection references missing component.",
                )
            )
            continue
        src_type = src.output_ports.get(conn.source_port)
        tgt_type = tgt.input_ports.get(conn.target_port)
        if src_type is None or tgt_type is None:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.DANGLING_REFERENCE,
                    field_path=f"port_connections[{idx}]",
                    message=(
                        f"Missing port definition ({conn.source_component_id}.{conn.source_port} -> "
                        f"{conn.target_component_id}.{conn.target_port})."
                    ),
                )
            )
        elif src_type != tgt_type:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.PORT_TYPE_MISMATCH,
                    field_path=f"port_connections[{idx}]",
                    message=(
                        f"Port type mismatch: output '{conn.source_port}' ({src_type}) "
                        f"cannot connect to input '{conn.target_port}' ({tgt_type})."
                    ),
                )
            )

    # 7. Rules: references, units, arithmetic /0 & NaN/overflow, contradictions, conflicts, unbounded loops
    seen_rule_ids: set[str] = set()
    event_graph: dict[str, set[str]] = defaultdict(set)
    unbounded_events: set[str] = set()
    # Map (trigger_event, priority, target_scope, target_kind, target_name) -> list[(rule_id, new_value)]
    effect_assignments: dict[tuple[str, int, str, str, str], list[tuple[str, str]]] = defaultdict(list)

    for rule in spec.rules:
        if rule.rule_id in seen_rule_ids:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.DUPLICATE_IDENTIFIER,
                    entity_id=rule.rule_id,
                    field_path=f"rules.{rule.rule_id}",
                    message=f"Duplicate rule ID '{rule.rule_id}'.",
                )
            )
            continue
        seen_rule_ids.add(rule.rule_id)

        if not rule.enabled:
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.UNREACHABLE_RULE,
                    severity=ValidationSeverity.WARNING,
                    entity_id=rule.rule_id,
                    field_path=f"rules.{rule.rule_id}.enabled",
                    message=f"Rule '{rule.rule_id}' is disabled and unreachable.",
                )
            )

        for target_cid in rule.target_component_ids:
            if target_cid not in comp_map:
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.DANGLING_REFERENCE,
                        entity_id=rule.rule_id,
                        field_path=f"rules.{rule.rule_id}.target_component_ids",
                        message=f"Rule '{rule.rule_id}' references missing component '{target_cid}'.",
                    )
                )
            else:
                comp = comp_map[target_cid]
                known_params = set(comp.properties.keys()) | set(comp.available_parameters)
                for req_param in rule.required_parameters:
                    if known_params and req_param not in known_params:
                        issues.append(
                            PreRunValidationIssue(
                                code=PreRunErrorCode.MISSING_REQUIRED_PARAMETER,
                                entity_id=rule.rule_id,
                                field_path=f"rules.{rule.rule_id}.required_parameters.{req_param}",
                                message=(
                                    f"Required parameter '{req_param}' is unavailable on component '{target_cid}'."
                                ),
                            )
                        )

        # Conditions: NaN/Inf check + contradiction & unit checks
        for idx, cond in enumerate(rule.conditions):
            _check_finite_recursive(
                cond.value,
                entity_id=rule.rule_id,
                field_path=f"rules.{rule.rule_id}.conditions[{idx}].value",
                issues=issues,
            )
        _detect_contradictory_conditions(rule, spec.unit_convention, issues)

        # Arithmetic expressions: NaN/Inf, overflow, incompatible units, division by zero
        for idx, expr in enumerate(rule.expressions):
            _check_finite_recursive(
                expr.lhs_value,
                entity_id=rule.rule_id,
                field_path=f"rules.{rule.rule_id}.expressions[{idx}].lhs_value",
                issues=issues,
            )
            _check_finite_recursive(
                expr.rhs_value,
                entity_id=rule.rule_id,
                field_path=f"rules.{rule.rule_id}.expressions[{idx}].rhs_value",
                issues=issues,
            )
            for side_name, u in (("lhs_unit", expr.lhs_unit), ("rhs_unit", expr.rhs_unit)):
                if u is not None and not is_known_unit(u):
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.UNKNOWN_UNIT,
                            entity_id=rule.rule_id,
                            field_path=f"rules.{rule.rule_id}.expressions[{idx}].{side_name}",
                            message=f"Unknown unit '{u}' in expression on '{expr.target_field}'.",
                        )
                    )
            if (
                expr.op in ("add", "sub")
                and expr.lhs_unit
                and expr.rhs_unit
                and is_known_unit(expr.lhs_unit)
                and is_known_unit(expr.rhs_unit)
                and not are_units_compatible(expr.lhs_unit, expr.rhs_unit, convention=spec.unit_convention)
            ):
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.INCOMPATIBLE_UNIT,
                        entity_id=rule.rule_id,
                        field_path=f"rules.{rule.rule_id}.expressions[{idx}]",
                        message=(
                            f"Cannot apply '{expr.op}' across incompatible units "
                            f"'{expr.lhs_unit}' and '{expr.rhs_unit}'."
                        ),
                    )
                )
            if expr.op == "div":
                try:
                    rhs_dec = to_finite_decimal(expr.rhs_value)
                    if rhs_dec == 0:
                        issues.append(
                            PreRunValidationIssue(
                                code=PreRunErrorCode.DIVISION_BY_ZERO,
                                entity_id=rule.rule_id,
                                field_path=f"rules.{rule.rule_id}.expressions[{idx}].rhs_value",
                                message=f"Division by zero detected in expression for '{expr.target_field}'.",
                            )
                        )
                except (InvalidQuantityValueError, QuantityOverflowError):
                    pass

        # Effects: validate against ComponentContract dimensions & capabilities + collect conflicts
        for idx, eff in enumerate(rule.effects):
            target_scope = eff.target_component_id or eff.target_type_key or "*"
            if eff.target_component_id is not None and eff.target_component_id not in comp_map:
                issues.append(
                    PreRunValidationIssue(
                        code=PreRunErrorCode.DANGLING_REFERENCE,
                        entity_id=rule.rule_id,
                        field_path=f"rules.{rule.rule_id}.effects[{idx}].target_component_id",
                        message=f"Effect targets missing component '{eff.target_component_id}'.",
                    )
                )
                continue

            if eff.target_kind == "dimension":
                try:
                    dim = StateDimension(eff.target_name)
                except ValueError:
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.CONTRACT_MISMATCH,
                            entity_id=rule.rule_id,
                            field_path=f"rules.{rule.rule_id}.effects[{idx}].target_name",
                            message=f"Unknown state dimension '{eff.target_name}' in effect.",
                        )
                    )
                    continue
                if eff.new_value not in DIMENSION_ALLOWED_VALUES[dim]:
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.CONTRACT_MISMATCH,
                            entity_id=rule.rule_id,
                            field_path=f"rules.{rule.rule_id}.effects[{idx}].new_value",
                            message=f"Invalid value '{eff.new_value}' for state dimension '{dim.value}'.",
                        )
                    )
                if eff.target_component_id in comp_contracts:
                    contract = comp_contracts[eff.target_component_id]
                    if not contract.supports_dimension(dim) and eff.new_value != "not_applicable":
                        issues.append(
                            PreRunValidationIssue(
                                code=PreRunErrorCode.CONTRACT_MISMATCH,
                                entity_id=rule.rule_id,
                                field_path=f"rules.{rule.rule_id}.effects[{idx}]",
                                message=(
                                    f"Component '{eff.target_component_id}' ({contract.type_key}) "
                                    f"does not support state dimension '{dim.value}'."
                                ),
                            )
                        )
            elif eff.target_kind == "capability" and eff.target_component_id in comp_contracts:
                contract = comp_contracts[eff.target_component_id]
                if eff.target_name not in contract.offered_capabilities:
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.CONTRACT_MISMATCH,
                            entity_id=rule.rule_id,
                            field_path=f"rules.{rule.rule_id}.effects[{idx}].target_name",
                            message=(
                                f"Capability '{eff.target_name}' is not offered by component "
                                f"'{eff.target_component_id}' ({contract.type_key})."
                            ),
                        )
                    )

            if rule.enabled:
                key = (rule.trigger_event, rule.priority, target_scope, eff.target_kind, eff.target_name)
                effect_assignments[key].append((rule.rule_id, eff.new_value))

        # Event emission loop detection (unbounded execution risk)
        if rule.enabled:
            for emitted in rule.emits_events:
                event_graph[rule.trigger_event].add(emitted)
                if not rule.termination_bounded:
                    unbounded_events.add(rule.trigger_event)

    # Check effect conflicts (same trigger, same priority, same target & field, different values)
    for (trig, prio, scope, tkind, tname), entries in effect_assignments.items():
        distinct_vals = {val for _, val in entries}
        if len(distinct_vals) > 1:
            rule_ids = sorted({rid for rid, _ in entries})
            issues.append(
                PreRunValidationIssue(
                    code=PreRunErrorCode.CONFLICTING_EFFECTS,
                    entity_id=",".join(rule_ids),
                    field_path=f"effects.{scope}.{tkind}.{tname}",
                    message=(
                        f"Conflicting simultaneous effects on '{scope}.{tname}' for event '{trig}' "
                        f"(priority={prio}): values={sorted(distinct_vals)} from rules {rule_ids}."
                    ),
                )
            )

    # Detect unbounded event cycles (e.g. A -> A or A -> B -> A without termination_bounded=True)
    ev_visiting: set[str] = set()
    ev_visited: set[str] = set()
    for start_ev in list(event_graph.keys()):
        if start_ev in ev_visited:
            continue
        stack_ev: list[tuple[str, bool]] = [(start_ev, False)]
        while stack_ev:
            cur_ev, exiting = stack_ev.pop()
            if exiting:
                ev_visiting.discard(cur_ev)
                ev_visited.add(cur_ev)
                continue
            if cur_ev in ev_visiting:
                if cur_ev in unbounded_events:
                    issues.append(
                        PreRunValidationIssue(
                            code=PreRunErrorCode.UNBOUNDED_EXECUTION_RISK,
                            entity_id=cur_ev,
                            field_path=f"rules.events.{cur_ev}",
                            message=(
                                f"Unbounded event cycle detected involving '{cur_ev}' without explicit termination bound."
                            ),
                        )
                    )
                break
            if cur_ev in ev_visited:
                continue
            ev_visiting.add(cur_ev)
            stack_ev.append((cur_ev, True))
            stack_ev.extend((nxt, False) for nxt in event_graph.get(cur_ev, ()))

    has_errors = any(i.severity == ValidationSeverity.ERROR for i in issues)
    return PreRunValidationReport(
        valid=not has_errors,
        issues=tuple(issues),
        checked_components_count=len(comp_map),
        checked_relationships_count=len(spec.relationships),
        checked_rules_count=len(spec.rules),
    )


def assert_simulation_pre_run_valid(spec: PreRunSimulationSpec) -> PreRunValidationReport:
    """Validate `spec` before simulation execution and raise PreRunValidationError on any error."""
    report = validate_simulation_pre_run(spec)
    if not report.valid:
        raise PreRunValidationError(report)
    return report
