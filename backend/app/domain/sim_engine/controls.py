"""Formal SecurityControlDefinition, 7 action classes, 6 verification stages, and evidence binding (INFRA-101 / SIM-CTRL-01..08).

Hard invariants:
- Seven distinct control action classes: prevention, detection, containment, mitigation,
  recovery, deterrence, compensating_control.
- Hard class separation: recovery, detection, mitigation, and deterrence controls NEVER
  act as prevention blocking event occurrence (backup != prevention, monitoring != prevention,
  redundancy protects availability != data integrity, detect_only firewall/WAF == detection).
- Six orthogonal maturity/effectiveness stages: declared, configured, active, verified,
  in_scope, effective_for_event_class.
- Strict scope enforcement: unconnected IAM/Vault/WAF components in a twin NEVER silently
  auto-mitigate confirmed findings on unrelated components (no silent __TWIN__ auto-mitigation).
- Missing required SecurityEvidence / SecurityVerificationTest or unknown operational state
  yields INDETERMINATE (NOT BLOCKED) under conservative policy unless explicit assumption chosen.
- Protocol & event-class scoping: HTTP WAF NEVER blocks non-HTTP OS/DB vulnerabilities;
  MFA NEVER blocks unauthenticated RCE.
- Cost items use exact Decimal (CostItem); optional probabilistic parameters (PROB-07) are
  strictly separated from deterministic blocking and cannot replace re-simulation (MIT-13).
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Iterable, Literal

from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.catalog_contract import (
    CatalogApplicability,
    CatalogDefinitionEnvelope,
    ControlCatalogSpec,
    DefinitionScope,
    DefinitionSource,
    DefinitionValidationStatus,
    LifecycleStatus,
    SchemaComplianceStatus,
    SemVerStr,
    SimulationSupportStatus,
    validate_catalog_definition,
)
from app.domain.semantics.component_state import AvailabilityState, ExecutionState
from app.domain.semantics.domain_model import (
    DefinitionCategory,
    SafeNotes,
    SafeShortStr,
    SemanticId,
    SemanticStrictModel,
)
from app.domain.semantics.units import to_finite_decimal
from app.domain.semantics.unknown_logic import (
    RuleEvaluationStatus,
    TriState,
    UnknownDataPolicy,
    tri_and,
)
from app.domain.sim_engine.ast_dsl import (
    MAX_COLLECTION_SIZE,
    AstValidationError,
    ControlRecord,
)
from app.domain.sim_engine.effects import SimulationWorldState
from app.domain.sim_engine.misconfigurations import MitigationActionSpec
from app.domain.sim_engine.vulnerabilities import DataConfidentialityStage


class ControlActionClass(str, Enum):
    """Seven formal security control action classes (SIM-CTRL-01)."""

    PREVENTION = "prevention"
    DETECTION = "detection"
    CONTAINMENT = "containment"
    MITIGATION = "mitigation"
    RECOVERY = "recovery"
    DETERRENCE = "deterrence"
    COMPENSATING_CONTROL = "compensating_control"


ALL_CONTROL_ACTION_CLASSES: tuple[ControlActionClass, ...] = tuple(ControlActionClass)

NON_PREVENTIVE_CONTROL_CLASSES: frozenset[ControlActionClass] = frozenset(
    {
        ControlActionClass.DETECTION,
        ControlActionClass.MITIGATION,
        ControlActionClass.RECOVERY,
        ControlActionClass.DETERRENCE,
    }
)

_CATALOG_CLASS_MAP: dict[ControlActionClass, Literal["preventive", "detective", "corrective", "deterrent", "recovery", "compensating", "containment"]] = {
    ControlActionClass.PREVENTION: "preventive",
    ControlActionClass.DETECTION: "detective",
    ControlActionClass.CONTAINMENT: "containment",
    ControlActionClass.MITIGATION: "corrective",
    ControlActionClass.RECOVERY: "recovery",
    ControlActionClass.DETERRENCE: "deterrent",
    ControlActionClass.COMPENSATING_CONTROL: "compensating",
}


class ControlCostItem(SemanticStrictModel):
    """Exact Decimal implementation & maintenance cost item (INFRA-217,218; replaces flat float)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    currency: Literal["PLN", "EUR", "USD"] = "PLN"
    implementation_cost: Decimal = Decimal("0.00")
    annual_maintenance_cost: Decimal = Decimal("0.00")
    effort_level: Literal["low", "medium", "high"] = "medium"

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for key in ("implementation_cost", "annual_maintenance_cost"):
            if out.get(key) is not None:
                out[key] = to_finite_decimal(out[key])
        return out

    @model_validator(mode="after")
    def validate_non_negative(self) -> "ControlCostItem":
        if self.implementation_cost < Decimal("0"):
            raise AstValidationError("implementation_cost must be non-negative.")
        if self.annual_maintenance_cost < Decimal("0"):
            raise AstValidationError("annual_maintenance_cost must be non-negative.")
        return self


class ProbabilisticControlEffectiveness(SemanticStrictModel):
    """Optional analytical probability parameters (PROB-07) strictly decoupled from deterministic blocking."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    p_bypass_given_control: Decimal | None = None
    p_detect_given_control: Decimal | None = None
    cannot_replace_resimulation: Literal[True] = True
    deterministic_blocking_independent: Literal[True] = True

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for key in ("p_bypass_given_control", "p_detect_given_control"):
            if out.get(key) is not None:
                out[key] = to_finite_decimal(out[key])
        return out

    @model_validator(mode="after")
    def validate_bounds(self) -> "ProbabilisticControlEffectiveness":
        for key, val in (
            ("p_bypass_given_control", self.p_bypass_given_control),
            ("p_detect_given_control", self.p_detect_given_control),
        ):
            if val is not None and (val < Decimal("0") or val > Decimal("1")):
                raise AstValidationError(f"{key} must be within [0, 1], got {val}.")
        return self


class DataAccountProtectionEffect(SemanticStrictModel):
    """Formal data & account protection semantics (POP-IMPACT-01, POP-PROTECTION-01; replaces 0.25 multiplier)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    protects_data_confidentiality: bool = False
    requires_isolated_kms: bool = False
    caps_confidentiality_stage_to: DataConfidentialityStage | None = None
    enforces_access_partitioning: bool = False
    protects_account_login: bool = False
    enforces_rate_limiting: bool = False
    protects_availability_only: bool = False


class ControlEvidenceRecord(SemanticStrictModel):
    """Domain contract bridging persisted SecurityEvidence rows to formal verification evaluation."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    evidence_id: str = Field(min_length=1, max_length=64)
    control_instance_id: str | None = Field(default=None, max_length=64)
    component_id: str | None = Field(default=None, max_length=80)
    evidence_type: str = Field(default="config_extract", min_length=1, max_length=40)
    source: str = Field(default="manual", min_length=1, max_length=120)
    verified_valid: bool = True
    collected_at: datetime | None = None


class ControlVerificationTestRecord(SemanticStrictModel):
    """Domain contract bridging persisted SecurityVerificationTest rows to formal verification evaluation."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    test_id: str = Field(min_length=1, max_length=64)
    control_instance_id: str | None = Field(default=None, max_length=64)
    test_method: str = Field(default="config_audit", min_length=1, max_length=40)
    status: Literal["not_run", "passed", "failed", "inconclusive", "blocked"] = "not_run"
    executed_at: datetime | None = None


class ControlSixStageStatus(SemanticStrictModel):
    """Six orthogonal control readiness/verification stages (SIM-CTRL-04)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    declared: TriState
    configured: TriState
    active: TriState
    verified: TriState
    in_scope: TriState
    effective_for_event_class: TriState

    def is_fully_verified_preventive(self) -> bool:
        return all(
            st == TriState.TRUE
            for st in (
                self.declared,
                self.configured,
                self.active,
                self.verified,
                self.in_scope,
                self.effective_for_event_class,
            )
        )


class SecurityControlDefinition(SemanticStrictModel):
    """Formal versioned SecurityControlDefinition contract (SIM-CTRL-01..08)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    id: SemanticId
    version: SemVerStr = "1.0.0"
    title: SafeShortStr = Field(min_length=3)
    description: SafeNotes = ""
    action_class: ControlActionClass
    layer: Literal["network", "identity", "application", "data", "platform", "ops"] = "application"

    supported_protocols: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    applicable_event_classes: tuple[str, ...] = Field(min_length=1, max_length=MAX_COLLECTION_SIZE)
    excluded_event_classes: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    effective_modes: tuple[str, ...] = Field(default=("block", "enforce", "active"), max_length=20)
    detect_only_modes: tuple[str, ...] = Field(default=("detect_only", "monitor", "audit"), max_length=20)

    requires_explicit_scope_binding: Literal[True] = True
    requires_evidence_for_verified: bool = True
    requires_passed_test_for_verified: bool = False
    dependency_component_types: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    detection_time_factor: Decimal | None = None
    recovery_time_factor: Decimal | None = None
    cost: ControlCostItem = Field(default_factory=ControlCostItem)
    mitigation_action: MitigationActionSpec | None = None
    probabilistic_effectiveness: ProbabilisticControlEffectiveness | None = None
    data_account_protection: DataAccountProtectionEffect | None = None

    limitations: tuple[SafeShortStr, ...] = Field(default=(), max_length=50)
    reference_cases: tuple[SemanticId, ...] = Field(default=(), max_length=50)

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for key in ("detection_time_factor", "recovery_time_factor"):
            if out.get(key) is not None:
                out[key] = to_finite_decimal(out[key])
        return out

    @model_validator(mode="after")
    def validate_class_invariants(self) -> "SecurityControlDefinition":
        norm_protos = tuple(sorted(set(str(p).strip().lower() for p in self.supported_protocols if str(p).strip())))
        norm_app_events = tuple(
            sorted(set(str(e).strip().lower() for e in self.applicable_event_classes if str(e).strip()))
        )
        if not norm_app_events:
            raise AstValidationError("SecurityControlDefinition requires at least one non-empty applicable_event_class.")
        norm_excl_events = tuple(
            sorted(set(str(e).strip().lower() for e in self.excluded_event_classes if str(e).strip()))
        )
        norm_eff_modes = tuple(sorted(set(str(m).strip().lower() for m in self.effective_modes if str(m).strip())))
        norm_det_modes = tuple(sorted(set(str(m).strip().lower() for m in self.detect_only_modes if str(m).strip())))
        mode_overlap = set(norm_eff_modes) & set(norm_det_modes)
        if self.can_ever_block_transition() and mode_overlap:
            raise AstValidationError(
                f"effective_modes and detect_only_modes must be disjoint; overlap: {sorted(mode_overlap)}"
            )
        object.__setattr__(self, "supported_protocols", norm_protos)
        object.__setattr__(self, "applicable_event_classes", norm_app_events)
        object.__setattr__(self, "excluded_event_classes", norm_excl_events)
        object.__setattr__(self, "effective_modes", norm_eff_modes)
        object.__setattr__(self, "detect_only_modes", norm_det_modes)
        if self.detection_time_factor is not None and (
            self.detection_time_factor <= Decimal("0") or self.detection_time_factor > Decimal("1")
        ):
            raise AstValidationError("detection_time_factor must be in (0, 1].")
        if self.recovery_time_factor is not None and (
            self.recovery_time_factor <= Decimal("0") or self.recovery_time_factor > Decimal("1")
        ):
            raise AstValidationError("recovery_time_factor must be in (0, 1].")
        return self

    def can_ever_block_transition(self) -> bool:
        """Hard invariant: recovery/detection/mitigation/deterrence controls NEVER block event occurrence."""
        return self.action_class in (
            ControlActionClass.PREVENTION,
            ControlActionClass.CONTAINMENT,
            ControlActionClass.COMPENSATING_CONTROL,
        )

    def to_catalog_envelope(self) -> CatalogDefinitionEnvelope:
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.title,
            "description": self.description,
            "category": DefinitionCategory.CONTROL,
            "subcategory": self.action_class.value,
            "schema_version": "1.0.0",
            "definition_version": self.version,
            "lifecycle_status": LifecycleStatus.ACTIVE,
            "scope": DefinitionScope.GLOBAL,
            "schema_status": SchemaComplianceStatus.VALID,
            "simulation_support": SimulationSupportStatus.SIMULATION_SUPPORTED,
            "validation_status": DefinitionValidationStatus.UNVALIDATED,
            "source": DefinitionSource.BUILT_IN,
            "applicability": CatalogApplicability(
                scope_kinds=["component", "relationship", "trust_boundary"],
            ).model_dump(),
            "effects": [self.action_class.value],
            "limitations": list(self.limitations),
            "reference_cases": list(self.reference_cases),
            "supported_model_types": ["deterministic_security", "deterministic_failure"],
            "spec": ControlCatalogSpec(
                control_class=_CATALOG_CLASS_MAP[self.action_class],
                layer=self.layer,
                mitigates_threats=[],
                verification_criteria=[lim for lim in self.limitations],
                risk_reduction_weight=0.5 if self.can_ever_block_transition() else 0.25,
            ).model_dump(),
        }
        return validate_catalog_definition(payload)


class SecurityControlInstanceSpec(SemanticStrictModel):
    """Scoped instance of a SecurityControlDefinition bound explicitly to components, edges, or boundaries."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    instance_id: str = Field(min_length=1, max_length=64)
    control_id: SemanticId
    scope_kind: Literal["component", "relationship", "boundary", "twin_unscoped"] = "component"
    target_component_uids: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    target_relationship_ids: tuple[str, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    provider_component_uid: str | None = Field(default=None, max_length=64)

    declared: TriState = TriState.TRUE
    configured_mode: str | None = Field(default="block", max_length=40)
    operational_active: TriState = TriState.UNKNOWN
    evidences: tuple[ControlEvidenceRecord, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)
    verification_tests: tuple[ControlVerificationTestRecord, ...] = Field(default=(), max_length=MAX_COLLECTION_SIZE)

    @model_validator(mode="after")
    def validate_safe_strings(self) -> "SecurityControlInstanceSpec":
        for val in (self.instance_id, self.provider_component_uid, self.configured_mode):
            if val is not None and any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
                raise AstValidationError("Control instance string fields must not contain ASCII control characters.")
        return self


class ControlEvaluationResult(SemanticStrictModel):
    """Formal deterministic evaluation of a control instance against a specific target and event class."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    control_id: str
    instance_id: str
    target_component_uid: str
    declared_class: ControlActionClass
    effective_runtime_class: ControlActionClass
    stages: ControlSixStageStatus
    blocks_transition: TriState
    rule_status: RuleEvaluationStatus
    provides_detection: bool = False
    provides_recovery: bool = False
    assumption_applied: bool = False
    missing_inputs: tuple[str, ...] = ()
    rationale: str = ""

    def to_control_record(self) -> ControlRecord:
        """Bridge evaluated security control into ast_dsl.ControlRecord for TransitionRule evaluation."""
        mode = "block" if self.blocks_transition == TriState.TRUE else (
            "detect_only" if self.provides_detection else self.effective_runtime_class.value
        )
        return ControlRecord(
            control_id=self.control_id,
            active=self.blocks_transition,
            mode=mode,
        )


def evaluate_control_verification(
    evidences: Iterable[ControlEvidenceRecord],
    tests: Iterable[ControlVerificationTestRecord],
    *,
    requires_evidence: bool = True,
    requires_passed_test: bool = False,
) -> tuple[TriState, tuple[str, ...]]:
    """Derive control verification TriState from SecurityEvidence and SecurityVerificationTest records."""
    ev_list = list(evidences)
    test_list = list(tests)

    if any(t.status == "failed" for t in test_list):
        return TriState.FALSE, ()

    has_valid_evidence = any(e.verified_valid for e in ev_list)
    has_passed_test = any(t.status == "passed" for t in test_list)

    missing: list[str] = []
    if requires_passed_test:
        if not has_passed_test:
            missing.append("security_verification_test.passed")
    if requires_evidence:
        if not (has_valid_evidence or has_passed_test):
            missing.append("security_evidence.verified")

    if missing:
        return TriState.UNKNOWN, tuple(missing)
    return TriState.TRUE, ()


def evaluate_security_control_for_event(
    defn: SecurityControlDefinition,
    instance: SecurityControlInstanceSpec,
    world: SimulationWorldState | None = None,
    *,
    target_component_uid: str,
    event_class: str,
    event_protocol: str | None = None,
    policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
) -> ControlEvaluationResult:
    """Evaluate a SecurityControlInstanceSpec across all 6 stages for a target component and event class."""
    norm_event = event_class.strip().lower()
    norm_proto = event_protocol.strip().lower() if event_protocol else None
    missing: list[str] = []

    # Stage 1: declared
    declared = instance.declared

    # Stage 2: configured (detect_only downgrades preventive firewall/WAF to DETECTION!)
    mode_low = (instance.configured_mode or "").strip().lower()
    is_detect_only_mode = bool(mode_low and mode_low in defn.detect_only_modes)
    if not mode_low:
        configured = TriState.UNKNOWN
        missing.append(f"control.{instance.control_id}.configured_mode")
    elif is_detect_only_mode:
        configured = TriState.FALSE if defn.can_ever_block_transition() else TriState.TRUE
    elif mode_low in defn.effective_modes:
        configured = TriState.TRUE
    else:
        configured = TriState.FALSE

    # Effective runtime class separation: detect_only firewall/WAF acts strictly as DETECTION
    effective_runtime_class = (
        ControlActionClass.DETECTION if is_detect_only_mode else defn.action_class
    )

    # Stage 3: active (check operational health and dependency type of provider component if present in world)
    active = instance.operational_active
    if instance.provider_component_uid and world is not None:
        if instance.provider_component_uid in world.components:
            prov_snap = world.get_component(instance.provider_component_uid)
            prov_state = prov_snap.state
            if (
                defn.dependency_component_types
                and prov_snap.type_key not in defn.dependency_component_types
            ):
                prov_active = TriState.FALSE
            elif prov_state.availability == AvailabilityState.UNAVAILABLE or prov_state.execution in (
                ExecutionState.STOPPED,
                ExecutionState.CRASHED,
            ):
                prov_active = TriState.FALSE
            elif prov_state.availability == AvailabilityState.UNKNOWN:
                prov_active = TriState.UNKNOWN
            elif prov_state.availability == AvailabilityState.OPERATIONAL:
                prov_active = TriState.TRUE
            else:
                prov_active = TriState.UNKNOWN
            # Never turn explicit operational_active=FALSE into UNKNOWN when provider availability is UNKNOWN!
            if instance.operational_active == TriState.UNKNOWN and prov_active == TriState.TRUE:
                active = TriState.TRUE
            else:
                active = tri_and(instance.operational_active, prov_active)
        else:
            active = TriState.FALSE
    if active == TriState.UNKNOWN:
        missing.append(f"control.{instance.control_id}.operational_active")

    # Stage 4: verified (SecurityEvidence + SecurityVerificationTest)
    verified, ver_missing = evaluate_control_verification(
        instance.evidences,
        instance.verification_tests,
        requires_evidence=defn.requires_evidence_for_verified,
        requires_passed_test=defn.requires_passed_test_for_verified,
    )
    missing.extend(ver_missing)

    # Stage 5: in_scope (strict scope binding; unconnected twin_unscoped component NEVER silently mitigates!)
    _non_security_rel_types = frozenset({"LOCATED_IN", "HOSTED_ON", "DEPENDS_ON_POWER", "DEPLOYED_IN", "CONTAINS"})

    def _provider_has_valid_edge() -> bool:
        if not instance.provider_component_uid or world is None:
            return False
        for r in world.relationships:
            is_pair = (
                (r.source_uid == target_component_uid and r.target_uid == instance.provider_component_uid)
                or (r.target_uid == target_component_uid and r.source_uid == instance.provider_component_uid)
            )
            if not is_pair:
                continue
            if r.type_key in _non_security_rel_types:
                continue
            if (
                r.type_key == "PROTECTED_BY"
                and effective_runtime_class == ControlActionClass.PREVENTION
                and str((r.properties or {}).get("inspection_mode") or "").strip().lower()
                in ("detect_only", "detection_only", "monitor", "rate_limit_only")
            ):
                continue
            return True
        return False

    if instance.scope_kind == "twin_unscoped":
        in_scope = TriState.FALSE
    elif instance.scope_kind == "relationship":
        if instance.target_relationship_ids and world is not None:
            connected = any(
                r.relationship_id in instance.target_relationship_ids
                and (r.source_uid == target_component_uid or r.target_uid == target_component_uid)
                for r in world.relationships
            )
            in_scope = TriState.TRUE if connected else TriState.FALSE
        else:
            in_scope = TriState.FALSE
    elif instance.provider_component_uid and world is not None:
        in_targets = (not instance.target_component_uids) or (target_component_uid in instance.target_component_uids)
        in_scope = TriState.TRUE if (in_targets and _provider_has_valid_edge()) else TriState.FALSE
    elif target_component_uid in instance.target_component_uids:
        in_scope = TriState.TRUE
    else:
        in_scope = TriState.FALSE

    # Stage 6: effective_for_event_class (event class + protocol scope)
    if norm_event in defn.excluded_event_classes:
        effective_for_event = TriState.FALSE
    elif norm_event not in defn.applicable_event_classes:
        effective_for_event = TriState.FALSE
    elif defn.supported_protocols:
        if norm_proto is None:
            effective_for_event = TriState.UNKNOWN
            missing.append("event.protocol")
        elif norm_proto in defn.supported_protocols:
            effective_for_event = TriState.TRUE
        else:
            effective_for_event = TriState.FALSE
    else:
        effective_for_event = TriState.TRUE

    stages = ControlSixStageStatus(
        declared=declared,
        configured=configured,
        active=active,
        verified=verified,
        in_scope=in_scope,
        effective_for_event_class=effective_for_event,
    )

    provides_detection = (
        effective_runtime_class == ControlActionClass.DETECTION
        and declared == TriState.TRUE
        and (configured == TriState.TRUE or is_detect_only_mode)
        and active == TriState.TRUE
        and verified != TriState.FALSE
        and in_scope == TriState.TRUE
        and effective_for_event == TriState.TRUE
    )
    provides_recovery = (
        effective_runtime_class == ControlActionClass.RECOVERY
        and declared == TriState.TRUE
        and configured == TriState.TRUE
        and active == TriState.TRUE
        and verified != TriState.FALSE
        and in_scope == TriState.TRUE
        and effective_for_event == TriState.TRUE
    )

    # Hard class separation: non-preventive classes (detection, recovery, mitigation, deterrence)
    # and detect_only mode NEVER block event occurrence!
    if effective_runtime_class in NON_PREVENTIVE_CONTROL_CLASSES or not defn.can_ever_block_transition():
        return ControlEvaluationResult(
            control_id=defn.id,
            instance_id=instance.instance_id,
            target_component_uid=target_component_uid,
            declared_class=defn.action_class,
            effective_runtime_class=effective_runtime_class,
            stages=stages,
            blocks_transition=TriState.FALSE,
            rule_status=RuleEvaluationStatus.NOT_APPLICABLE,
            provides_detection=provides_detection,
            provides_recovery=provides_recovery,
            missing_inputs=tuple(dict.fromkeys(missing)),
            rationale=(
                f"Control '{defn.id}' operates as '{effective_runtime_class.value}' and never blocks event occurrence."
            ),
        )

    combined_block = tri_and(
        stages.declared,
        stages.configured,
        stages.active,
        stages.verified,
        stages.in_scope,
        stages.effective_for_event_class,
    )

    if combined_block == TriState.TRUE:
        return ControlEvaluationResult(
            control_id=defn.id,
            instance_id=instance.instance_id,
            target_component_uid=target_component_uid,
            declared_class=defn.action_class,
            effective_runtime_class=effective_runtime_class,
            stages=stages,
            blocks_transition=TriState.TRUE,
            rule_status=RuleEvaluationStatus.BLOCKED,
            provides_detection=provides_detection,
            provides_recovery=provides_recovery,
            rationale=f"Control '{defn.id}' passed all 6 verification stages and blocks '{norm_event}'.",
        )

    if combined_block == TriState.FALSE:
        return ControlEvaluationResult(
            control_id=defn.id,
            instance_id=instance.instance_id,
            target_component_uid=target_component_uid,
            declared_class=defn.action_class,
            effective_runtime_class=effective_runtime_class,
            stages=stages,
            blocks_transition=TriState.FALSE,
            rule_status=RuleEvaluationStatus.REACHABLE,
            provides_detection=provides_detection,
            provides_recovery=provides_recovery,
            rationale=f"Control '{defn.id}' does not block '{norm_event}' (failed stage condition or out of scope).",
        )

    # combined_block == TriState.UNKNOWN (missing evidence or unknown operational active state)
    if policy == UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE:
        return ControlEvaluationResult(
            control_id=defn.id,
            instance_id=instance.instance_id,
            target_component_uid=target_component_uid,
            declared_class=defn.action_class,
            effective_runtime_class=effective_runtime_class,
            stages=stages,
            blocks_transition=TriState.TRUE,
            rule_status=RuleEvaluationStatus.BLOCKED,
            provides_detection=provides_detection,
            provides_recovery=provides_recovery,
            assumption_applied=True,
            missing_inputs=tuple(dict.fromkeys(missing)),
            rationale=f"Control '{defn.id}' assumed effective under explicit optimistic policy.",
        )

    if policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED:
        return ControlEvaluationResult(
            control_id=defn.id,
            instance_id=instance.instance_id,
            target_component_uid=target_component_uid,
            declared_class=defn.action_class,
            effective_runtime_class=effective_runtime_class,
            stages=stages,
            blocks_transition=TriState.FALSE,
            rule_status=RuleEvaluationStatus.REACHABLE,
            provides_detection=provides_detection,
            provides_recovery=provides_recovery,
            assumption_applied=True,
            missing_inputs=tuple(dict.fromkeys(missing)),
            rationale=f"Control '{defn.id}' assumed ineffective under explicit pessimistic policy.",
        )

    return ControlEvaluationResult(
        control_id=defn.id,
        instance_id=instance.instance_id,
        target_component_uid=target_component_uid,
        declared_class=defn.action_class,
        effective_runtime_class=effective_runtime_class,
        stages=stages,
        blocks_transition=TriState.UNKNOWN,
        rule_status=RuleEvaluationStatus.INDETERMINATE,
        provides_detection=provides_detection,
        provides_recovery=provides_recovery,
        missing_inputs=tuple(dict.fromkeys(missing)),
        rationale=(
            f"Control '{defn.id}' lacks required verification evidence or operational status; "
            "returning INDETERMINATE rather than BLOCKED."
        ),
    )


_DATA_CONFIDENTIALITY_ORDER: dict[DataConfidentialityStage, int] = {
    DataConfidentialityStage.NONE: 0,
    DataConfidentialityStage.METADATA_EXPOSED: 1,
    DataConfidentialityStage.SCHEMA_OR_INDEX_EXPOSED: 2,
    DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED: 3,
    DataConfidentialityStage.PLAINTEXT_SUBSET_ACCESSED: 4,
    DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED: 5,
    DataConfidentialityStage.FULL_EXFILTRATION: 6,
}


def evaluate_data_protection_stage(
    *,
    base_stage: DataConfidentialityStage,
    encryption_at_rest: bool | None,
    kms_key_isolated: bool | None,
    rls_or_partitioning: bool | None = None,
) -> tuple[DataConfidentialityStage, str]:
    """Deterministic data protection transition replacing arbitrary 0.25 encryption multiplier (POP-IMPACT-01)."""
    if base_stage == DataConfidentialityStage.NONE:
        return DataConfidentialityStage.NONE, "No confidentiality exposure."
    if (
        encryption_at_rest is True
        and kms_key_isolated is True
        and _DATA_CONFIDENTIALITY_ORDER[base_stage]
        > _DATA_CONFIDENTIALITY_ORDER[DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED]
    ):
        return (
            DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED,
            "Encryption at rest with isolated KMS caps exposure to encrypted blobs.",
        )
    if rls_or_partitioning is True and base_stage in (
        DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED,
        DataConfidentialityStage.FULL_EXFILTRATION,
    ):
        return (
            DataConfidentialityStage.PLAINTEXT_SUBSET_ACCESSED,
            "Row-level partitioning restricts plaintext exposure to caller tenant subset.",
        )
    return base_stage, "No deterministic confidentiality cap applies."


# ==================== Built-in Security Controls Catalog (All 7 Classes) ====================


BUILTIN_SECURITY_CONTROL_DEFINITIONS: tuple[SecurityControlDefinition, ...] = (
    # 1. PREVENTION (HTTP WAF - protocol scoped to http/https; detect_only -> DETECTION!)
    SecurityControlDefinition(
        id="CTL-WAF-EDGE",
        title="Web Application Firewall (OWASP CRS blocking mode)",
        description="HTTP/HTTPS layer preventive WAF blocking web exploits; detect_only mode acts strictly as detection.",
        action_class=ControlActionClass.PREVENTION,
        layer="network",
        supported_protocols=("http", "https"),
        applicable_event_classes=("http_exploit", "sqli_http", "xss", "http_flood"),
        excluded_event_classes=("os_local_privesc", "ssh_exploit", "db_binary_protocol_exploit"),
        effective_modes=("block", "block_prevention", "prevent", "enforce"),
        detect_only_modes=("detect_only", "detection_only", "monitor"),
        dependency_component_types=("waf", "waf_basic", "cloudflare_waf"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("3500.00"),
            annual_maintenance_cost=Decimal("4200.00"),
            effort_level="medium",
        ),
        data_account_protection=DataAccountProtectionEffect(enforces_rate_limiting=True),
        limitations=("Applies only to HTTP/HTTPS traffic; never blocks non-HTTP OS/DB exploits.",),
        reference_cases=("ORACLE-CTRL-WAF-SCOPE",),
    ),
    # 1b. PREVENTION (MFA - identity scoped; NEVER blocks unauthenticated RCE!)
    SecurityControlDefinition(
        id="CTL-MFA-ADMIN",
        title="Multi-Factor Authentication (MFA / FIDO2)",
        description="Blocks credential-based authentication takeover; does not prevent unauthenticated RCE.",
        action_class=ControlActionClass.PREVENTION,
        layer="identity",
        applicable_event_classes=("credential_login", "account_takeover", "password_spray"),
        excluded_event_classes=("unauthenticated_rce", "dos_flood"),
        effective_modes=("enforce", "block", "active"),
        detect_only_modes=("audit", "report_only"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("1800.00"),
            annual_maintenance_cost=Decimal("1200.00"),
            effort_level="low",
        ),
        data_account_protection=DataAccountProtectionEffect(protects_account_login=True),
        limitations=("Protects interactive authentication only; never blocks unauthenticated RCE.",),
        reference_cases=("ORACLE-CTRL-MFA-SCOPE",),
    ),
    # 2. DETECTION (SIEM / Security Monitoring - NEVER blocks attacks!)
    SecurityControlDefinition(
        id="CTL-SIEM-LOGGING",
        title="Central Security Monitoring & SIEM Correlation",
        description="Detective control shortening incident dwell time; never prevents or blocks attacks.",
        action_class=ControlActionClass.DETECTION,
        layer="ops",
        applicable_event_classes=("lateral_movement", "credential_login", "data_exfiltration", "http_exploit"),
        effective_modes=("active", "monitor", "detect_only"),
        detect_only_modes=("detect_only", "monitor"),
        dependency_component_types=("siem", "siem_basic", "wazuh", "splunk"),
        detection_time_factor=Decimal("0.45"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("5200.00"),
            annual_maintenance_cost=Decimal("6000.00"),
            effort_level="medium",
        ),
        limitations=("Detection only; alerts operators without blocking active exploit transitions.",),
        reference_cases=("ORACLE-CTRL-CLASS-SEPARATION",),
    ),
    # 3. CONTAINMENT (Network Segmentation / Micro-segmentation)
    SecurityControlDefinition(
        id="CTL-NET-SEGMENTATION",
        title="Zero-Trust Network Segmentation & Firewall ACL",
        description="Containment control isolating zones and blocking unauthorized lateral movement when active.",
        action_class=ControlActionClass.CONTAINMENT,
        layer="network",
        applicable_event_classes=("lateral_movement", "ransomware_propagation", "db_binary_protocol_exploit"),
        effective_modes=("block", "enforce", "default_deny"),
        detect_only_modes=("detect_only", "log_only"),
        dependency_component_types=("firewall", "firewall_basic", "fortigate", "paloalto_panos"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("4800.00"),
            annual_maintenance_cost=Decimal("2400.00"),
            effort_level="medium",
        ),
        limitations=("Requires active firewall/NetworkPolicy dependency; fails open/closed per policy if down.",),
        reference_cases=("ORACLE-CTRL-CONTAINMENT",),
    ),
    # 4. MITIGATION (Encryption at Rest with KMS + HA Redundancy)
    SecurityControlDefinition(
        id="CTL-ENC-AT-REST",
        title="Encryption at Rest with Isolated KMS/Vault",
        description="Mitigates plaintext data disclosure on storage compromise without blocking host breach.",
        action_class=ControlActionClass.MITIGATION,
        layer="data",
        applicable_event_classes=("data_exfiltration", "storage_theft"),
        effective_modes=("enforce", "active"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("3000.00"),
            annual_maintenance_cost=Decimal("1800.00"),
            effort_level="medium",
        ),
        data_account_protection=DataAccountProtectionEffect(
            protects_data_confidentiality=True,
            requires_isolated_kms=True,
            caps_confidentiality_stage_to=DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED,
        ),
        limitations=("Mitigation only; ineffective if attacker also compromises KMS/Vault keys.",),
        reference_cases=("ORACLE-CTRL-DATA-PROTECTION",),
    ),
    SecurityControlDefinition(
        id="CTL-HA-REDUNDANCY",
        title="High Availability Redundancy & Failover",
        description="Mitigates availability loss on node crash; never protects data integrity or prevents compromise.",
        action_class=ControlActionClass.MITIGATION,
        layer="platform",
        applicable_event_classes=("availability_loss", "node_crash"),
        excluded_event_classes=("data_corruption", "integrity_violation", "data_exfiltration"),
        effective_modes=("active", "enforce"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("8500.00"),
            annual_maintenance_cost=Decimal("7200.00"),
            effort_level="high",
        ),
        data_account_protection=DataAccountProtectionEffect(protects_availability_only=True),
        limitations=("Protects availability only; replicated corruption still damages data integrity.",),
        reference_cases=("ORACLE-CTRL-CLASS-SEPARATION",),
    ),
    # 5. RECOVERY (Immutable Backup - NEVER prevents corruption!)
    SecurityControlDefinition(
        id="CTL-BACKUP-IMMUTABLE",
        title="Immutable Air-Gapped Backup (3-2-1) & Tested Restore",
        description="Recovery control enabling restoration after corruption/ransomware; never prevents initial damage.",
        action_class=ControlActionClass.RECOVERY,
        layer="data",
        applicable_event_classes=("data_corruption", "ransomware_propagation", "availability_loss"),
        effective_modes=("active", "immutable"),
        dependency_component_types=("veeam_backup", "backup_storage"),
        recovery_time_factor=Decimal("0.30"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("3800.00"),
            annual_maintenance_cost=Decimal("3600.00"),
            effort_level="medium",
        ),
        limitations=("Recovery control only; never prevents data corruption or initial compromise.",),
        reference_cases=("ORACLE-CTRL-CLASS-SEPARATION",),
    ),
    # 6. DETERRENCE (Audit Attribution & Access Warning Banner)
    SecurityControlDefinition(
        id="CTL-AUDIT-DETERRENCE",
        title="Non-Repudiation Audit Trail & Privileged Access Banner",
        description="Deterrence control establishing attribution; never deterministically blocks technical exploits.",
        action_class=ControlActionClass.DETERRENCE,
        layer="ops",
        applicable_event_classes=("insider_abuse", "credential_login"),
        effective_modes=("active", "enforce"),
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("1000.00"),
            annual_maintenance_cost=Decimal("600.00"),
            effort_level="low",
        ),
        limitations=("Deterrence only; does not technically block exploitation or lateral movement.",),
        reference_cases=("ORACLE-CTRL-CLASS-SEPARATION",),
    ),
    # 7. COMPENSATING_CONTROL (Virtual Patching / Protocol Proxy Isolation)
    SecurityControlDefinition(
        id="CTL-COMPENSATING-VPATCH",
        title="Scoped Compensating Virtual Patch / Protocol Filter",
        description="Compensating control filtering a specific exploit vector when vendor patch is unavailable.",
        action_class=ControlActionClass.COMPENSATING_CONTROL,
        layer="application",
        supported_protocols=("http", "https"),
        applicable_event_classes=("http_exploit", "sqli_http"),
        effective_modes=("block", "enforce"),
        detect_only_modes=("detect_only", "monitor"),
        requires_evidence_for_verified=True,
        requires_passed_test_for_verified=True,
        cost=ControlCostItem(
            currency="PLN",
            implementation_cost=Decimal("2400.00"),
            annual_maintenance_cost=Decimal("1800.00"),
            effort_level="medium",
        ),
        limitations=("Compensating control requires passed verification test before blocking transition.",),
        reference_cases=("ORACLE-CTRL-COMPENSATING",),
    ),
)

BUILTIN_SECURITY_CONTROL_DEFINITIONS_BY_ID: dict[str, SecurityControlDefinition] = {
    c.id: c for c in BUILTIN_SECURITY_CONTROL_DEFINITIONS
}


def get_security_control_definition(control_id: str) -> SecurityControlDefinition | None:
    return BUILTIN_SECURITY_CONTROL_DEFINITIONS_BY_ID.get(control_id.strip().upper())


def list_security_control_definitions() -> tuple[SecurityControlDefinition, ...]:
    return BUILTIN_SECURITY_CONTROL_DEFINITIONS
