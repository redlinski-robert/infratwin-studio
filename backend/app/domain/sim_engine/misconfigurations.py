"""Formal declarative MisconfigurationDefinition contract and 6-class simulation impact (INFRA-100 / SIM-MIS-01..06).

Hard invariants:
- Detection of a misconfiguration NEVER implies automatic compromise or component failure
  (direct_compromise=False, direct_failure=False, mutates_state=False).
- Missing configuration parameters (e.g., unknown backup_enabled, monitoring_enabled, waf_protected)
  return INDETERMINATE / needs_verification instead of a falsely confirmed misconfiguration.
- Dead string field `auto_hint` is replaced by a statically validated Kleene-3VL AST (`detection_ast`).
- Formal model-impact operations across all 6 impact classes replace scalar `exploit_bonus`:
  (1) reachability, (2) auth_permissions, (3) availability_performance, (4) resilience,
  (5) detectability, (6) recovery_data.
- Removing a misconfiguration via formal MitigationAction deterministically changes recomputed
  simulation outcomes (reachability, quorum/resilience, or recovery path) on an isolated copy.
"""
from __future__ import annotations

import re
from decimal import Decimal
from enum import Enum
from typing import Any, Callable, Iterable, Literal

from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.catalog_contract import (
    CatalogApplicability,
    CatalogDefinitionEnvelope,
    DefinitionScope,
    DefinitionSource,
    DefinitionValidationStatus,
    LifecycleStatus,
    MisconfigurationCatalogSpec,
    SchemaComplianceStatus,
    SemVerStr,
    SimulationSupportStatus,
    validate_catalog_definition,
)
from app.domain.semantics.domain_model import (
    DefinitionCategory,
    SafeNotes,
    SafeShortStr,
    SemanticId,
    SemanticStrictModel,
)
from app.domain.semantics.units import to_finite_decimal
from app.domain.semantics.unknown_logic import TriState, UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import (
    MAX_COLLECTION_SIZE,
    AllCondition,
    AnyCondition,
    AstValidationError,
    CompareCondition,
    ConditionExpr,
    FieldRefExpr,
    LiteralScalarExpr,
    NotCondition,
    RelationshipCondition,
    evaluate_condition,
    validate_condition_ast,
)
from app.domain.sim_engine.conflicts import ConflictPolicy, resolve_simultaneous_effects
from app.domain.sim_engine.effects import (
    SetPropertyEffect,
    SimulationWorldState,
    StateEffect,
    commit_slot_writes,
    evaluate_effect_to_slot_write,
)
from app.domain.sim_engine.rules import RuleApplicability
from app.domain.sim_engine.vulnerabilities import (
    AccountImpactScope,
    DataAssetImpactScope,
    DataConfidentialityStage,
    ProbabilityOverrideRef,
)

_CAP_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")


class MisconfigurationImpactClass(str, Enum):
    """Six formal misconfiguration simulation impact classes (SIM-MIS-03)."""

    REACHABILITY = "reachability"
    AUTH_PERMISSIONS = "auth_permissions"
    AVAILABILITY_PERFORMANCE = "availability_performance"
    RESILIENCE = "resilience"
    DETECTABILITY = "detectability"
    RECOVERY_DATA = "recovery_data"


ALL_MISCONFIGURATION_IMPACT_CLASSES: tuple[MisconfigurationImpactClass, ...] = tuple(
    MisconfigurationImpactClass
)


class MisconfigurationDetectionStatus(str, Enum):
    """Three-state declarative misconfiguration detection outcome."""

    CONFIRMED = "CONFIRMED"
    NOT_DETECTED = "NOT_DETECTED"
    INDETERMINATE = "INDETERMINATE"


class MitigationActionSpec(SemanticStrictModel):
    """Formal declarative remediation action verified by re-simulation (MIT-01..04, MIT-12..15)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    action_id: SemanticId
    title: SafeShortStr
    description: SafeNotes = ""
    remediation_effects: tuple[StateEffect, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    related_control_ids: tuple[SemanticId, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    verification_requires_resimulation: Literal[True] = True


class MisconfigurationModelImpact(SemanticStrictModel):
    """Formal impact operation of a misconfiguration on the simulation model (replaces scalar exploit_bonus)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    impact_class: MisconfigurationImpactClass
    direct_compromise: Literal[False] = False
    direct_failure: Literal[False] = False

    enables_reachability: bool = False
    weakens_auth_or_permissions: bool = False
    degrades_capacity_guardrails: bool = False
    weakens_resilience_quorum: bool = False
    reduces_detectability_dwell_multiplier: Decimal | None = None
    impairs_recovery_rto_multiplier: Decimal | None = None
    impairs_recovery_availability: bool = False

    data_exposure_scope: DataAssetImpactScope = Field(default_factory=DataAssetImpactScope)
    account_exposure_scope: AccountImpactScope = Field(default_factory=AccountImpactScope)
    description: SafeShortStr = "Model simulation impact"

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for key in ("reduces_detectability_dwell_multiplier", "impairs_recovery_rto_multiplier"):
            if out.get(key) is not None:
                out[key] = to_finite_decimal(out[key])
        return out

    @model_validator(mode="after")
    def validate_multipliers(self) -> "MisconfigurationModelImpact":
        if (
            self.reduces_detectability_dwell_multiplier is not None
            and self.reduces_detectability_dwell_multiplier < Decimal("1")
        ):
            raise AstValidationError("reduces_detectability_dwell_multiplier must be >= 1.")
        if (
            self.impairs_recovery_rto_multiplier is not None
            and self.impairs_recovery_rto_multiplier < Decimal("1")
        ):
            raise AstValidationError("impairs_recovery_rto_multiplier must be >= 1.")
        return self


class MisconfigurationDefinition(SemanticStrictModel):
    """Declarative MisconfigurationDefinition contract with AST detection and 6-class model impacts."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    id: SemanticId
    code: SemanticId
    version: SemVerStr = "1.0.0"
    title: SafeShortStr = Field(min_length=3)
    description: SafeNotes = ""
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    area: SafeShortStr = "Konfiguracja"
    simulation_support: SimulationSupportStatus = SimulationSupportStatus.SIMULATION_SUPPORTED
    direct_compromise: Literal[False] = False

    applicability: RuleApplicability = Field(default_factory=RuleApplicability)
    detection_ast: ConditionExpr
    required_capabilities: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    impacts: tuple[MisconfigurationModelImpact, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    mitigation_actions: tuple[MitigationActionSpec, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    probability_override: ProbabilityOverrideRef | None = None
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    legacy_codes: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    limitations: tuple[SafeShortStr, ...] = Field(default=(), max_length=50)
    reference_cases: tuple[SemanticId, ...] = Field(default=(), max_length=50)

    @model_validator(mode="after")
    def validate_definition(self) -> "MisconfigurationDefinition":
        validate_condition_ast(self.detection_ast)
        for cap in self.required_capabilities:
            if not _CAP_KEY_RE.match(cap):
                raise AstValidationError(f"Invalid required capability identifier: {cap!r}")
        object.__setattr__(
            self,
            "legacy_codes",
            tuple(sorted(set(str(c).strip().upper() for c in self.legacy_codes if str(c).strip()))),
        )
        return self

    def impact_classes(self) -> tuple[MisconfigurationImpactClass, ...]:
        return tuple(dict.fromkeys(imp.impact_class for imp in self.impacts))

    def to_catalog_envelope(self) -> CatalogDefinitionEnvelope:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.title,
            "description": self.description,
            "category": DefinitionCategory.MISCONFIGURATION,
            "subcategory": self.impacts[0].impact_class.value,
            "schema_version": "1.0.0",
            "definition_version": self.version,
            "lifecycle_status": LifecycleStatus.ACTIVE,
            "scope": DefinitionScope.GLOBAL,
            "schema_status": SchemaComplianceStatus.VALID,
            "simulation_support": self.simulation_support,
            "validation_status": DefinitionValidationStatus.UNVALIDATED,
            "source": DefinitionSource.BUILT_IN,
            "applicability": CatalogApplicability(
                categories=list(self.applicability.categories),
                type_keys=list(self.applicability.type_keys),
                exclude_type_keys=list(self.applicability.excluded_type_keys),
            ).model_dump(),
            "detection_rules": [self.detection_ast.model_dump(mode="json")],
            "effects": [cls.value for cls in self.impact_classes()],
            "related_controls": list(
                dict.fromkeys(
                    ctrl
                    for act in self.mitigation_actions
                    for ctrl in act.related_control_ids
                )
            )[:50],
            "recommendations": [act.title for act in self.mitigation_actions][:50],
            "limitations": list(self.limitations),
            "reference_cases": list(self.reference_cases),
            "supported_model_types": ["deterministic_security", "deterministic_failure"],
            "spec": MisconfigurationCatalogSpec(
                code=self.code,
                product_key=self.applicability.type_keys[0] if self.applicability.type_keys else "universal",
                severity=self.severity,
                area=self.area,
                impact_types=[cls.value for cls in self.impact_classes()],
                auto_hint=None,
            ).model_dump(),
        }
        return validate_catalog_definition(payload)


class MisconfigurationEvaluationResult(SemanticStrictModel):
    """Pure 3VL detection result for one MisconfigurationDefinition on one component."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    definition_id: str
    code: str
    component_uid: str
    applicable: bool
    status: MisconfigurationDetectionStatus
    verification_status: Literal["confirmed", "not_detected", "needs_verification"]
    missing_inputs: tuple[str, ...] = ()
    impact_classes: tuple[MisconfigurationImpactClass, ...] = ()
    impacts: tuple[MisconfigurationModelImpact, ...] = ()
    data_exposure_scopes: tuple[DataAssetImpactScope, ...] = ()
    account_exposure_scopes: tuple[AccountImpactScope, ...] = ()
    required_capabilities: tuple[str, ...] = ()
    mitigation_action_ids: tuple[str, ...] = ()
    direct_compromise: Literal[False] = False
    direct_failure: Literal[False] = False
    mutates_state: Literal[False] = False


class ModelSimulationModifiers(SemanticStrictModel):
    """Aggregated declarative model modifiers derived from confirmed misconfigurations (never direct compromise)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    reachability_open_components: tuple[str, ...] = ()
    weak_auth_components: tuple[str, ...] = ()
    unbounded_capacity_components: tuple[str, ...] = ()
    weak_resilience_components: tuple[str, ...] = ()
    unmonitored_components: tuple[str, ...] = ()
    unrecoverable_components: tuple[str, ...] = ()
    dwell_multiplier_by_component: dict[str, Decimal] = Field(default_factory=dict)
    rto_multiplier_by_component: dict[str, Decimal] = Field(default_factory=dict)
    data_exposure_by_component: dict[str, tuple[DataAssetImpactScope, ...]] = Field(default_factory=dict)


class WorldMisconfigurationReport(SemanticStrictModel):
    """Whole-world declarative misconfiguration evaluation separating confirmed vs indeterminate findings."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    confirmed: tuple[MisconfigurationEvaluationResult, ...] = ()
    indeterminate: tuple[MisconfigurationEvaluationResult, ...] = ()
    not_detected_count: int = 0
    modifiers: ModelSimulationModifiers = Field(default_factory=ModelSimulationModifiers)
    direct_compromise_triggered: Literal[False] = False
    direct_failure_triggered: Literal[False] = False


class RemediationComparisonResult(SemanticStrictModel):
    """Deterministic before/after comparison produced by applying a MitigationAction and re-evaluating."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    definition_id: str
    code: str
    component_uid: str
    action_id: str
    before_status: MisconfigurationDetectionStatus
    after_status: MisconfigurationDetectionStatus
    misconfig_resolved: bool
    before_modifiers: ModelSimulationModifiers
    after_modifiers: ModelSimulationModifiers
    before_simulation: Any = None
    after_simulation: Any = None
    simulation_changed: bool = False
    delta_summary: tuple[str, ...] = ()


def evaluate_misconfiguration(
    defn: MisconfigurationDefinition,
    world: SimulationWorldState,
    component_uid: str,
) -> MisconfigurationEvaluationResult:
    """Evaluate a declarative MisconfigurationDefinition on a component with zero state mutation."""
    comp = world.get_component(component_uid)
    applicable = defn.applicability.matches(
        component_uid=comp.component_uid,
        type_key=comp.type_key,
        category=comp.category,
        tags=comp.tags,
    )
    if not applicable:
        return MisconfigurationEvaluationResult(
            definition_id=defn.id,
            code=defn.code,
            component_uid=component_uid,
            applicable=False,
            status=MisconfigurationDetectionStatus.NOT_DETECTED,
            verification_status="not_detected",
        )

    # Explicit user-selected active_misconfigs back-compat check (matches code or legacy_codes)
    active_mis = comp.properties.get("active_misconfigs")
    active_codes = (
        {str(x).strip().upper() for x in active_mis if isinstance(x, str)}
        if isinstance(active_mis, list)
        else set()
    )
    matched_explicit = bool(active_codes & ({defn.code.upper()} | set(defn.legacy_codes)))

    if matched_explicit:
        truth = TriState.TRUE
        missing_inputs: tuple[str, ...] = ()
    else:
        eval_ctx = world.build_eval_context(component_uid)
        cond_res = evaluate_condition(defn.detection_ast, eval_ctx)
        truth = cond_res.truth
        missing_inputs = cond_res.missing_inputs

    if truth == TriState.TRUE:
        data_scopes = tuple(
            imp.data_exposure_scope
            for imp in defn.impacts
            if imp.data_exposure_scope.confidentiality_stage != DataConfidentialityStage.NONE
            or imp.data_exposure_scope.integrity_impact != "none"
            or imp.data_exposure_scope.availability_impact != "none"
        )
        acct_scopes = tuple(
            imp.account_exposure_scope
            for imp in defn.impacts
            if imp.account_exposure_scope.compromise_level != "none"
            or imp.account_exposure_scope.credential_harvesting
            or imp.account_exposure_scope.session_hijacking
            or imp.account_exposure_scope.token_forgery
        )
        return MisconfigurationEvaluationResult(
            definition_id=defn.id,
            code=defn.code,
            component_uid=component_uid,
            applicable=True,
            status=MisconfigurationDetectionStatus.CONFIRMED,
            verification_status="confirmed",
            impact_classes=defn.impact_classes(),
            impacts=defn.impacts,
            data_exposure_scopes=data_scopes,
            account_exposure_scopes=acct_scopes,
            required_capabilities=defn.required_capabilities,
            mitigation_action_ids=tuple(a.action_id for a in defn.mitigation_actions),
        )

    if truth == TriState.UNKNOWN:
        return MisconfigurationEvaluationResult(
            definition_id=defn.id,
            code=defn.code,
            component_uid=component_uid,
            applicable=True,
            status=MisconfigurationDetectionStatus.INDETERMINATE,
            verification_status="needs_verification",
            missing_inputs=missing_inputs,
            impact_classes=defn.impact_classes(),
            mitigation_action_ids=tuple(a.action_id for a in defn.mitigation_actions),
        )

    return MisconfigurationEvaluationResult(
        definition_id=defn.id,
        code=defn.code,
        component_uid=component_uid,
        applicable=True,
        status=MisconfigurationDetectionStatus.NOT_DETECTED,
        verification_status="not_detected",
    )


def evaluate_world_misconfigurations(
    world: SimulationWorldState,
    definitions: Iterable[MisconfigurationDefinition] | None = None,
) -> WorldMisconfigurationReport:
    """Evaluate declarative misconfiguration rules across all components without mutating world state."""
    defs = tuple(definitions) if definitions is not None else BUILTIN_MISCONFIGURATION_DEFINITIONS
    confirmed: list[MisconfigurationEvaluationResult] = []
    indeterminate: list[MisconfigurationEvaluationResult] = []
    not_detected_count = 0

    reach_open: set[str] = set()
    weak_auth: set[str] = set()
    unbounded_cap: set[str] = set()
    weak_res: set[str] = set()
    unmon: set[str] = set()
    unrec: set[str] = set()
    dwell_mult: dict[str, Decimal] = {}
    rto_mult: dict[str, Decimal] = {}
    data_exp: dict[str, list[DataAssetImpactScope]] = {}

    for uid in sorted(world.components.keys()):
        for defn in defs:
            res = evaluate_misconfiguration(defn, world, uid)
            if not res.applicable:
                continue
            if res.status == MisconfigurationDetectionStatus.CONFIRMED:
                confirmed.append(res)
                for imp in res.impacts:
                    if imp.enables_reachability or imp.impact_class == MisconfigurationImpactClass.REACHABILITY:
                        reach_open.add(uid)
                    if imp.weakens_auth_or_permissions or imp.impact_class == MisconfigurationImpactClass.AUTH_PERMISSIONS:
                        weak_auth.add(uid)
                    if (
                        imp.degrades_capacity_guardrails
                        or imp.impact_class == MisconfigurationImpactClass.AVAILABILITY_PERFORMANCE
                    ):
                        unbounded_cap.add(uid)
                    if imp.weakens_resilience_quorum or imp.impact_class == MisconfigurationImpactClass.RESILIENCE:
                        weak_res.add(uid)
                    if imp.impact_class == MisconfigurationImpactClass.DETECTABILITY:
                        unmon.add(uid)
                    if imp.impairs_recovery_availability:
                        unrec.add(uid)
                    if imp.reduces_detectability_dwell_multiplier is not None:
                        prev = dwell_mult.get(uid, Decimal("1"))
                        dwell_mult[uid] = max(prev, imp.reduces_detectability_dwell_multiplier)
                    if imp.impairs_recovery_rto_multiplier is not None:
                        prev_rto = rto_mult.get(uid, Decimal("1"))
                        rto_mult[uid] = max(prev_rto, imp.impairs_recovery_rto_multiplier)
                    if imp.data_exposure_scope.confidentiality_stage != DataConfidentialityStage.NONE:
                        data_exp.setdefault(uid, []).append(imp.data_exposure_scope)
            elif res.status == MisconfigurationDetectionStatus.INDETERMINATE:
                indeterminate.append(res)
            else:
                not_detected_count += 1

    modifiers = ModelSimulationModifiers(
        reachability_open_components=tuple(sorted(reach_open)),
        weak_auth_components=tuple(sorted(weak_auth)),
        unbounded_capacity_components=tuple(sorted(unbounded_cap)),
        weak_resilience_components=tuple(sorted(weak_res)),
        unmonitored_components=tuple(sorted(unmon)),
        unrecoverable_components=tuple(sorted(unrec)),
        dwell_multiplier_by_component=dict(sorted(dwell_mult.items())),
        rto_multiplier_by_component=dict(sorted(rto_mult.items())),
        data_exposure_by_component={k: tuple(v) for k, v in sorted(data_exp.items())},
    )
    return WorldMisconfigurationReport(
        confirmed=tuple(confirmed),
        indeterminate=tuple(indeterminate),
        not_detected_count=not_detected_count,
        modifiers=modifiers,
    )


def apply_mitigation_and_compare(
    world: SimulationWorldState,
    component_uid: str,
    defn: MisconfigurationDefinition,
    *,
    action_id: str | None = None,
    definitions: Iterable[MisconfigurationDefinition] | None = None,
    simulator_fn: Callable[[SimulationWorldState], Any] | None = None,
) -> tuple[SimulationWorldState, RemediationComparisonResult]:
    """Apply a formal MitigationAction on a copy-on-write world and compare before/after outcomes (SIM-MIS-06)."""
    if not defn.mitigation_actions:
        raise AstValidationError(f"MisconfigurationDefinition '{defn.id}' declares no mitigation_actions.")

    action = (
        next((a for a in defn.mitigation_actions if a.action_id == action_id), None)
        if action_id is not None
        else defn.mitigation_actions[0]
    )
    if action is None:
        raise AstValidationError(f"MitigationAction '{action_id}' not found on '{defn.id}'.")

    defs = tuple(definitions) if definitions is not None else (defn,)
    before_single = evaluate_misconfiguration(defn, world, component_uid)
    before_report = evaluate_world_misconfigurations(world, defs)
    before_sim = simulator_fn(world) if simulator_fn is not None else None

    if not before_single.applicable:
        comparison = RemediationComparisonResult(
            definition_id=defn.id,
            code=defn.code,
            component_uid=component_uid,
            action_id=action.action_id,
            before_status=before_single.status,
            after_status=before_single.status,
            misconfig_resolved=False,
            before_modifiers=before_report.modifiers,
            after_modifiers=before_report.modifiers,
            before_simulation=before_sim,
            after_simulation=before_sim,
            simulation_changed=False,
            delta_summary=("not_applicable_no_change",),
        )
        return world, comparison

    eval_ctx = world.build_eval_context(component_uid)
    proposals = [
        evaluate_effect_to_slot_write(
            eff,
            world,
            component_uid,
            eval_ctx,
            priority=500,
            rule_id=action.action_id,
            event_id=f"mitigate_{action.action_id}_{component_uid}",
            occurred_at_ms=Decimal("0"),
            policy_hint=ConflictPolicy.PRIORITY_WINS,
        )
        for eff in action.remediation_effects
    ]
    winners, _ = resolve_simultaneous_effects(proposals, default_policy=ConflictPolicy.PRIORITY_WINS)
    world_after, _ = commit_slot_writes(world, winners)

    # Also remove code / legacy_codes from active_misconfigs on copy if explicitly set
    comp_after = world_after.get_component(component_uid)
    raw_active = comp_after.properties.get("active_misconfigs")
    if isinstance(raw_active, list):
        codes_to_strip = {defn.code.upper(), *defn.legacy_codes}
        cleaned = [x for x in raw_active if not (isinstance(x, str) and x.strip().upper() in codes_to_strip)]
        if len(cleaned) != len(raw_active):
            new_props = dict(comp_after.properties)
            new_props["active_misconfigs"] = cleaned
            updated_snap = comp_after.model_copy(update={"properties": new_props})
            world_after = world_after.with_components({component_uid: updated_snap})

    after_single = evaluate_misconfiguration(defn, world_after, component_uid)
    after_report = evaluate_world_misconfigurations(world_after, defs)
    after_sim = simulator_fn(world_after) if simulator_fn is not None else None

    deltas: list[str] = []
    if before_single.status != after_single.status:
        deltas.append(f"{defn.code}: {before_single.status.value} -> {after_single.status.value}")
    if before_report.modifiers != after_report.modifiers:
        deltas.append("model_modifiers_updated")
    sim_changed = simulator_fn is not None and (before_sim != after_sim)
    if sim_changed:
        deltas.append("simulation_outcome_changed")

    comparison = RemediationComparisonResult(
        definition_id=defn.id,
        code=defn.code,
        component_uid=component_uid,
        action_id=action.action_id,
        before_status=before_single.status,
        after_status=after_single.status,
        misconfig_resolved=(
            before_single.status == MisconfigurationDetectionStatus.CONFIRMED
            and after_single.status == MisconfigurationDetectionStatus.NOT_DETECTED
        ),
        before_modifiers=before_report.modifiers,
        after_modifiers=after_report.modifiers,
        before_simulation=before_sim,
        after_simulation=after_sim,
        simulation_changed=sim_changed,
        delta_summary=tuple(deltas),
    )
    return world_after, comparison


# ==================== Built-in Declarative Misconfiguration Catalog (6 Classes) ====================


BUILTIN_MISCONFIGURATION_DEFINITIONS: tuple[MisconfigurationDefinition, ...] = (
    # Class 1: REACHABILITY
    MisconfigurationDefinition(
        id="MIS-NO-SEGMENTATION",
        code="K8S_NO_NETWORK_POLICY",
        title="Missing network segmentation / NetworkPolicy",
        description="Disabled network policy widens east-west reachability without causing direct compromise.",
        severity="HIGH",
        area="Network Segmentation",
        detection_ast=CompareCondition(
            left=FieldRefExpr(path="component.properties.network_policy_enabled"),
            op="eq",
            right=LiteralScalarExpr(value=False),
        ),
        required_capabilities=("network_access",),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.REACHABILITY,
                enables_reachability=True,
                description="Opens east-west lateral reachability paths.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-NETPOL",
                title="Enable default-deny NetworkPolicy segmentation",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="network_policy_enabled",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-NET-SEGMENTATION",),
            ),
        ),
        legacy_codes=("NO_NETWORK_SEGMENTATION", "K8S_NO_NETWORK_POLICIES"),
        reference_cases=("ORACLE-MIS-REACHABILITY",),
    ),
    MisconfigurationDefinition(
        id="MIS-PUBLIC-DATA-STORE",
        code="PUBLIC_DATA_STORE",
        title="Publicly exposed database, cache, broker, or storage",
        description="Data store exposed publicly expands attack reachability and dataset exposure scope.",
        severity="CRITICAL",
        area="Network Exposure",
        applicability=RuleApplicability(categories=("Database", "Cache", "Messaging", "Storage")),
        detection_ast=CompareCondition(
            left=FieldRefExpr(path="component.properties.exposed_public"),
            op="eq",
            right=LiteralScalarExpr(value=True),
        ),
        required_capabilities=("network_access",),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.REACHABILITY,
                enables_reachability=True,
                data_exposure_scope=DataAssetImpactScope(
                    confidentiality_stage=DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED,
                    target_dataset_classes=("pii_rodo", "confidential", "financial_pci"),
                ),
                description="Exposes data tier directly to external network reachability.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-PRIVATE-DATA-STORE",
                title="Restrict data store to private network zone",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="exposed_public",
                        expression=LiteralScalarExpr(value=False),
                    ),
                ),
                related_control_ids=("CTL-NET-SEGMENTATION",),
            ),
        ),
        reference_cases=("ORACLE-MIS-REACHABILITY",),
    ),
    MisconfigurationDefinition(
        id="MIS-PUBLIC-NO-WAF",
        code="PUBLIC_NO_WAF",
        title="Publicly exposed service without WAF protection",
        description="Explicit waf_protected=false on exposed service widens HTTP attack surface; omitted is unknown.",
        severity="HIGH",
        area="Edge Security",
        applicability=RuleApplicability(
            excluded_type_keys=(
                "waf",
                "waf_basic",
                "cloudflare_waf",
                "firewall",
                "firewall_basic",
                "fortigate",
                "paloalto_panos",
                "pfsense",
                "cisco_asa",
            )
        ),
        detection_ast=AllCondition(
            children=(
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.exposed_public"),
                    op="eq",
                    right=LiteralScalarExpr(value=True),
                ),
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.waf_protected"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
                NotCondition(
                    child=RelationshipCondition(
                        rel_type="PROTECTED_BY",
                        direction="outgoing",
                        property_key="inspection_mode",
                        expected_value="block_prevention",
                    )
                ),
            )
        ),
        required_capabilities=("network_access",),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.REACHABILITY,
                enables_reachability=True,
                description="No preventive HTTP WAF filtering on public ingress.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-WAF",
                title="Enable preventive WAF in blocking mode",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="waf_protected",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-WAF-EDGE",),
            ),
        ),
        reference_cases=("ORACLE-MIS-UNKNOWN-PARAM",),
    ),
    # Class 2: AUTH_PERMISSIONS
    MisconfigurationDefinition(
        id="MIS-NO-AUTH",
        code="NO_AUTH",
        title="Authentication disabled (auth_required=false)",
        description="Disabled authentication weakens access barriers without causing automatic compromise.",
        severity="CRITICAL",
        area="Authentication",
        detection_ast=CompareCondition(
            left=FieldRefExpr(path="component.properties.auth_required"),
            op="eq",
            right=LiteralScalarExpr(value=False),
        ),
        required_capabilities=("network_access",),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.AUTH_PERMISSIONS,
                weakens_auth_or_permissions=True,
                account_exposure_scope=AccountImpactScope(compromise_level="single_service_account"),
                description="Removes authentication gate for reaching service operations.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-AUTH",
                title="Enforce strong authentication (auth_required=true)",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="auth_required",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-AUTH-STRONG",),
            ),
        ),
        reference_cases=("ORACLE-MIS-AUTH",),
    ),
    MisconfigurationDefinition(
        id="MIS-NO-MFA",
        code="NO_MFA",
        title="Multi-factor authentication disabled (mfa_enabled=false)",
        description="Single-factor authentication exposes accounts to credential reuse without direct compromise.",
        severity="MEDIUM",
        area="Authentication",
        detection_ast=CompareCondition(
            left=FieldRefExpr(path="component.properties.mfa_enabled"),
            op="eq",
            right=LiteralScalarExpr(value=False),
        ),
        required_capabilities=("stolen_credentials",),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.AUTH_PERMISSIONS,
                weakens_auth_or_permissions=True,
                account_exposure_scope=AccountImpactScope(
                    compromise_level="application_user_subset",
                    credential_harvesting=True,
                ),
                description="Allows credential-based login without second factor.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-MFA",
                title="Enforce MFA / FIDO2 on interactive access",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="mfa_enabled",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-MFA-ADMIN",),
            ),
        ),
        reference_cases=("ORACLE-MIS-AUTH",),
    ),
    MisconfigurationDefinition(
        id="MIS-RMQ-GUEST",
        code="RMQ_GUEST_DEFAULT",
        title="Default RabbitMQ guest/guest account enabled",
        description="Declarative AST replacing dead auto_hint='guest_user_enabled' for default broker credentials.",
        severity="CRITICAL",
        area="Authentication",
        applicability=RuleApplicability(type_keys=("rabbitmq", "rabbitmq_policy", "rabbitmq_vhost")),
        detection_ast=CompareCondition(
            left=FieldRefExpr(path="component.properties.guest_user_enabled"),
            op="eq",
            right=LiteralScalarExpr(value=True),
        ),
        required_capabilities=("network_access",),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.AUTH_PERMISSIONS,
                weakens_auth_or_permissions=True,
                account_exposure_scope=AccountImpactScope(compromise_level="privileged_admin"),
                description="Default administrative guest credentials weaken broker authentication.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-DISABLE-RMQ-GUEST",
                title="Remove or disable RabbitMQ guest account",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="guest_user_enabled",
                        expression=LiteralScalarExpr(value=False),
                    ),
                ),
                related_control_ids=("CTL-RMQ-VHOST-HARDENING",),
            ),
        ),
        legacy_codes=("BP_DEFAULT_GUEST_USER",),
        reference_cases=("ORACLE-MIS-AST-AUTOHINT",),
    ),
    # Class 3: AVAILABILITY_PERFORMANCE
    MisconfigurationDefinition(
        id="MIS-NO-RESOURCE-LIMITS",
        code="NO_RESOURCE_LIMITS",
        title="Missing CPU/RAM limits or healthcheck guardrails",
        description="Unbounded workloads risk noisy-neighbor saturation and slow failover detection.",
        severity="MEDIUM",
        area="Availability & Performance",
        detection_ast=AnyCondition(
            children=(
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.resource_limits_enabled"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.healthcheck_enabled"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
            )
        ),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.AVAILABILITY_PERFORMANCE,
                degrades_capacity_guardrails=True,
                description="Removes workload saturation isolation and automated health-probe detection.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-SET-LIMITS-HEALTHCHECK",
                title="Configure explicit resource limits and healthcheck probes",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="resource_limits_enabled",
                        expression=LiteralScalarExpr(value=True),
                    ),
                    SetPropertyEffect(
                        property_key="healthcheck_enabled",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
            ),
        ),
        reference_cases=("ORACLE-MIS-AVAIL-PERF",),
    ),
    # Class 4: RESILIENCE
    MisconfigurationDefinition(
        id="MIS-BROKEN-QUORUM",
        code="BROKEN_QUORUM",
        title="Insufficient cluster redundancy or invalid quorum configuration",
        description="Replica count below 2 or even quorum size degrades fault tolerance without immediate outage.",
        severity="HIGH",
        area="Resilience & HA",
        detection_ast=AnyCondition(
            children=(
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.replica_count"),
                    op="lt",
                    right=LiteralScalarExpr(value=2),
                ),
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.quorum_valid"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
            )
        ),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.RESILIENCE,
                weakens_resilience_quorum=True,
                description="Eliminates single-node fault tolerance and quorum failover safety.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-FIX-QUORUM-HA",
                title="Provision 3-node quorum cluster with valid consensus",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="replica_count",
                        expression=LiteralScalarExpr(value=3),
                    ),
                    SetPropertyEffect(
                        property_key="quorum_valid",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-HA-REDUNDANCY",),
            ),
        ),
        legacy_codes=("NO_REDUNDANCY",),
        reference_cases=("ORACLE-MIS-RESILIENCE-QUORUM",),
    ),
    # Class 5: DETECTABILITY
    MisconfigurationDefinition(
        id="MIS-NO-MONITORING",
        code="NO_MONITORING",
        title="Security monitoring / SIEM telemetry disabled",
        description="Explicit monitoring_enabled=false without MONITORED_BY increases incident dwell time; unknown is INDETERMINATE.",
        severity="MEDIUM",
        area="Detectability",
        detection_ast=AllCondition(
            children=(
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.monitoring_enabled"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
                NotCondition(
                    child=RelationshipCondition(rel_type="MONITORED_BY", direction="outgoing")
                ),
            )
        ),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.DETECTABILITY,
                reduces_detectability_dwell_multiplier=Decimal("1.5"),
                description="Increases incident dwell time due to lack of telemetry alerts.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-MONITORING",
                title="Enable security logging and SIEM forwarding",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="monitoring_enabled",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-SIEM-LOGGING",),
            ),
        ),
        reference_cases=("ORACLE-MIS-DETECTABILITY",),
    ),
    # Class 6: RECOVERY_DATA
    MisconfigurationDefinition(
        id="MIS-NO-BACKUP",
        code="NO_BACKUP",
        title="Database / storage backup disabled (backup_enabled=false)",
        description="Explicitly disabled backups without BACKED_UP_BY impair recovery; omitted backup_enabled is INDETERMINATE.",
        severity="HIGH",
        area="Recovery & Data",
        applicability=RuleApplicability(categories=("Database", "Storage")),
        detection_ast=AllCondition(
            children=(
                CompareCondition(
                    left=FieldRefExpr(path="component.properties.backup_enabled"),
                    op="eq",
                    right=LiteralScalarExpr(value=False),
                ),
                NotCondition(
                    child=RelationshipCondition(rel_type="BACKED_UP_BY", direction="outgoing")
                ),
            )
        ),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.RECOVERY_DATA,
                impairs_recovery_rto_multiplier=Decimal("3.0"),
                impairs_recovery_availability=True,
                data_exposure_scope=DataAssetImpactScope(availability_impact="destroyed"),
                description="Removes automated backup recovery path and increases rebuild RTO.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-IMMUTABLE-BACKUP",
                title="Enable tested immutable backup policy",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="backup_enabled",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-BACKUP-IMMUTABLE",),
            ),
        ),
        reference_cases=("ORACLE-MIS-RECOVERY",),
    ),
    MisconfigurationDefinition(
        id="MIS-NO-ENCRYPTION-AT-REST",
        code="NO_ENCRYPTION_AT_REST",
        title="Encryption at rest disabled on sensitive data store",
        description="Unencrypted storage increases confidentiality exposure if storage is breached; never causes direct compromise.",
        severity="HIGH",
        area="Recovery & Data",
        applicability=RuleApplicability(categories=("Database", "Storage")),
        detection_ast=CompareCondition(
            left=FieldRefExpr(path="component.properties.encryption_at_rest"),
            op="eq",
            right=LiteralScalarExpr(value=False),
        ),
        impacts=(
            MisconfigurationModelImpact(
                impact_class=MisconfigurationImpactClass.RECOVERY_DATA,
                data_exposure_scope=DataAssetImpactScope(
                    confidentiality_stage=DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED,
                    target_dataset_classes=("pii_rodo", "financial_pci", "confidential"),
                ),
                description="Allows plaintext dataset recovery if storage or snapshots are accessed.",
            ),
        ),
        mitigation_actions=(
            MitigationActionSpec(
                action_id="MIT-ENABLE-ENC-REST",
                title="Enable AES-256 encryption at rest with isolated KMS",
                remediation_effects=(
                    SetPropertyEffect(
                        property_key="encryption_at_rest",
                        expression=LiteralScalarExpr(value=True),
                    ),
                ),
                related_control_ids=("CTL-ENC-AT-REST",),
            ),
        ),
        reference_cases=("ORACLE-MIS-DATA-EXPOSURE",),
    ),
)

BUILTIN_MISCONFIGURATION_DEFINITIONS_BY_ID: dict[str, MisconfigurationDefinition] = {
    d.id: d for d in BUILTIN_MISCONFIGURATION_DEFINITIONS
}
BUILTIN_MISCONFIGURATION_DEFINITIONS_BY_CODE: dict[str, MisconfigurationDefinition] = {}
for _mdef in BUILTIN_MISCONFIGURATION_DEFINITIONS:
    BUILTIN_MISCONFIGURATION_DEFINITIONS_BY_CODE[_mdef.code.upper()] = _mdef
    for _alias in _mdef.legacy_codes:
        BUILTIN_MISCONFIGURATION_DEFINITIONS_BY_CODE[_alias.upper()] = _mdef


def get_misconfiguration_definition(code_or_id: str) -> MisconfigurationDefinition | None:
    norm = code_or_id.strip().upper()
    return (
        BUILTIN_MISCONFIGURATION_DEFINITIONS_BY_ID.get(norm)
        or BUILTIN_MISCONFIGURATION_DEFINITIONS_BY_CODE.get(norm)
    )


def list_misconfiguration_definitions() -> tuple[MisconfigurationDefinition, ...]:
    return BUILTIN_MISCONFIGURATION_DEFINITIONS
