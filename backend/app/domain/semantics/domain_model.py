"""Canonical semantic domain model separating Definitions, Instances, Observations, State, Events, and TransitionRules (INFRA-94 / SIM-SEM-05,06,16)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from app.core.security import (
    validate_safe_multiline_text,
    validate_safe_single_line_text,
)
from app.domain.base_schemas import (
    FrozenStrictArbitraryModel,
    FrozenStrictModel,
    StrictModel,
)

_SAFE_LINE_PATTERN = r"^[^\x00-\x1f\x7f-\x9f]+$"

SemanticId = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{1,99}$"),
]
SafeShortStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=120, pattern=_SAFE_LINE_PATTERN),
    AfterValidator(validate_safe_single_line_text),
]
SafeNotes = Annotated[
    str,
    Field(max_length=4000),
    AfterValidator(validate_safe_multiline_text),
]

CANONICAL_DOMAIN_GLOSSARY: tuple[str, ...] = (
    "Component",
    "ComponentType",
    "Capabilities",
    "Configuration",
    "State",
    "TypedRelationship",
    "RelationshipContract",
    "Definitions",
    "Instances",
    "Observations",
    "SimulationEvent",
    "TransitionRule",
    "Scenario",
    "Snapshot",
    "Model",
    "Execution",
    "Result",
    "Trace",
    "ReferenceScenario",
)


# Backwards-compatible alias for the shared strict Pydantic base model.
SemanticStrictModel = StrictModel


class ProjectIsolationError(ValueError):
    """Raised when an entity attempts to reference a resource outside its authorized project_id."""


class DefinitionCategory(str, Enum):
    VULNERABILITY = "vulnerability"
    MISCONFIGURATION = "misconfiguration"
    THREAT = "threat"
    CONTROL = "control"
    FAILURE_MODE = "failure_mode"


class ObservationKind(str, Enum):
    VULNERABILITY_DETECTION = "vulnerability_detection"
    MISCONFIGURATION_DETECTION = "misconfiguration_detection"
    CONTROL_VERIFICATION = "control_verification"
    PROPERTY_MEASUREMENT = "property_measurement"
    TOPOLOGY_FACT = "topology_fact"
    AVAILABILITY_CHECK = "availability_check"


class ObservationScopeKind(str, Enum):
    PROJECT = "project"
    TWIN = "twin"
    COMPONENT = "component"
    RELATIONSHIP = "relationship"
    SECURITY_ZONE = "security_zone"


class FreshnessStatus(str, Enum):
    FRESH = "fresh"
    STALE = "stale"
    EXPIRED = "expired"
    UNKNOWN = "unknown"


class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    DECLARED = "declared"
    CORROBORATED = "corroborated"
    VERIFIED = "verified"
    CONTRADICTED = "contradicted"
    RETRACTED = "retracted"


class UncertaintyLevel(str, Enum):
    CERTAIN = "certain"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class VulnerabilityInstanceStatus(str, Enum):
    """VEX-aligned lifecycle states for a vulnerability instance on a component."""

    DETECTED = "detected"
    UNDER_INVESTIGATION = "under_investigation"
    CONFIRMED = "confirmed"
    NOT_AFFECTED = "not_affected"
    FIXED = "fixed"


class MisconfigurationInstanceStatus(str, Enum):
    DETECTED = "detected"
    CONFIRMED = "confirmed"
    REMEDIATED = "remediated"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"


class SecurityPostureState(str, Enum):
    TRUSTED = "trusted"
    POTENTIALLY_COMPROMISED = "potentially_compromised"
    COMPROMISED = "compromised"
    ISOLATED = "isolated"
    UNKNOWN = "unknown"


class OperationalAvailabilityState(str, Enum):
    OPERATIONAL = "operational"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    RECOVERING = "recovering"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


def _ensure_utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("Timestamp must include timezone information (UTC required).")
    return value.astimezone(timezone.utc)


class CatalogDefinitionRef(SemanticStrictModel):
    """Immutable reference to a versioned catalog Definition."""

    category: DefinitionCategory
    definition_id: SemanticId
    definition_version: str = Field(default="1.0.0", min_length=1, max_length=40)
    schema_version: str = Field(default="1.0.0", min_length=1, max_length=40)


class ObservationScope(SemanticStrictModel):
    """Attribute 3 of Observation: explicit scope within a project boundary."""

    scope_kind: ObservationScopeKind
    twin_id: str | None = Field(default=None, max_length=36)
    component_uid: str | None = Field(default=None, max_length=36)
    local_component_id: str | None = Field(default=None, max_length=80)
    relationship_id: str | None = Field(default=None, max_length=80)
    zone_key: str | None = Field(default=None, max_length=80)
    model_revision: int | None = Field(default=None, ge=0)
    snapshot_id: str | None = Field(default=None, max_length=36)

    @model_validator(mode="after")
    def validate_scope_targets(self) -> "ObservationScope":
        if self.scope_kind == ObservationScopeKind.COMPONENT and not (
            self.component_uid or self.local_component_id
        ):
            raise ValueError("Component-scoped observation requires component_uid or local_component_id.")
        if self.scope_kind == ObservationScopeKind.RELATIONSHIP and not self.relationship_id:
            raise ValueError("Relationship-scoped observation requires relationship_id.")
        if self.scope_kind == ObservationScopeKind.SECURITY_ZONE and not self.zone_key:
            raise ValueError("Security-zone observation requires zone_key.")
        return self


class ObservationEvidence(SemanticStrictModel):
    """Attribute 4 of Observation: structured evidence artifact or citation."""

    evidence_type: Literal[
        "scanner_report",
        "config_extract",
        "ansible_facts",
        "proxmox_api",
        "manual_audit",
        "telemetry_snapshot",
        "external_reference",
    ] = "manual_audit"
    summary: SafeNotes = ""
    reference: str = Field(default="", max_length=1000)
    checksum_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    payload: dict[str, Any] = Field(default_factory=dict)


class ObservationFreshness(SemanticStrictModel):
    """Attribute 5 of Observation: freshness window and expiration semantics."""

    ttl_seconds: int | None = Field(default=None, ge=1, le=315_360_000)
    expires_at: datetime | None = None
    status: FreshnessStatus = FreshnessStatus.FRESH

    @model_validator(mode="after")
    def normalize_expires(self) -> "ObservationFreshness":
        if self.expires_at is not None:
            self.expires_at = _ensure_utc_datetime(self.expires_at)
        return self

    def evaluate_at(self, observed_at: datetime, now: datetime | None = None) -> FreshnessStatus:
        ref = _ensure_utc_datetime(now or datetime.now(timezone.utc))
        obs = _ensure_utc_datetime(observed_at)
        if self.status == FreshnessStatus.UNKNOWN and self.ttl_seconds is None and self.expires_at is None:
            return FreshnessStatus.UNKNOWN
        deadline = self.expires_at
        if deadline is None and self.ttl_seconds is not None:
            deadline = obs + timedelta(seconds=self.ttl_seconds)
        if deadline is None:
            return self.status
        if ref >= deadline:
            return FreshnessStatus.EXPIRED
        if self.ttl_seconds is not None and ref >= obs + timedelta(seconds=int(self.ttl_seconds * 0.75)):
            return FreshnessStatus.STALE
        return FreshnessStatus.FRESH


class ObservationUncertainty(SemanticStrictModel):
    """Attribute 7 of Observation: explicit uncertainty representation without silent defaults."""

    level: UncertaintyLevel = UncertaintyLevel.UNKNOWN
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    notes: SafeNotes = ""


class ObservationRecord(SemanticStrictModel):
    """Domain contract for an Observation storing all 7 required attributes under project_id isolation.

    Required attributes (SIM-SEM-06):
    1. source
    2. observed_at
    3. scope
    4. evidence
    5. freshness
    6. verification_status
    7. uncertainty
    """

    id: str = Field(default_factory=lambda: str(uuid4()), max_length=36)
    project_id: str = Field(min_length=1, max_length=36)
    observation_kind: ObservationKind
    subject_definition: CatalogDefinitionRef | None = None

    source: SafeShortStr
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    scope: ObservationScope
    evidence: ObservationEvidence
    freshness: ObservationFreshness = Field(default_factory=ObservationFreshness)
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    uncertainty: ObservationUncertainty = Field(default_factory=ObservationUncertainty)

    @model_validator(mode="after")
    def validate_observed_at(self) -> "ObservationRecord":
        self.observed_at = _ensure_utc_datetime(self.observed_at)
        return self


class VulnerabilityInstanceRecord(SemanticStrictModel):
    """Persistent vulnerability instance scoped to (project_id, component_uid, cve_id).

    Invariant: creating or updating an instance never mutates operational or security state.
    """

    id: str = Field(default_factory=lambda: str(uuid4()), max_length=36)
    project_id: str = Field(min_length=1, max_length=36)
    component_uid: str = Field(min_length=1, max_length=36)
    twin_id: str | None = Field(default=None, max_length=36)
    local_component_id: str | None = Field(default=None, max_length=80)
    cve_id: SemanticId
    status: VulnerabilityInstanceStatus = VulnerabilityInstanceStatus.DETECTED
    vex_justification: Literal[
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    ] | None = None
    source_observation_id: str | None = Field(default=None, max_length=36)
    evidence_ref: str = Field(default="", max_length=1000)
    notes: SafeNotes = ""
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: datetime | None = None

    @model_validator(mode="after")
    def validate_timestamps_and_vex(self) -> "VulnerabilityInstanceRecord":
        self.detected_at = _ensure_utc_datetime(self.detected_at)
        if self.resolved_at is not None:
            self.resolved_at = _ensure_utc_datetime(self.resolved_at)
        if self.status == VulnerabilityInstanceStatus.NOT_AFFECTED and not self.vex_justification:
            raise ValueError("status='not_affected' requires an explicit vex_justification.")
        return self


class MisconfigurationInstanceRecord(SemanticStrictModel):
    """Persistent misconfiguration instance scoped to (project_id, component_uid, misconfiguration_code).

    Invariant: creating or updating an instance never mutates operational or security state.
    """

    id: str = Field(default_factory=lambda: str(uuid4()), max_length=36)
    project_id: str = Field(min_length=1, max_length=36)
    component_uid: str = Field(min_length=1, max_length=36)
    twin_id: str | None = Field(default=None, max_length=36)
    local_component_id: str | None = Field(default=None, max_length=80)
    misconfiguration_code: SemanticId
    status: MisconfigurationInstanceStatus = MisconfigurationInstanceStatus.DETECTED
    source_observation_id: str | None = Field(default=None, max_length=36)
    evidence_ref: str = Field(default="", max_length=1000)
    notes: SafeNotes = ""
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: datetime | None = None

    @model_validator(mode="after")
    def validate_timestamps(self) -> "MisconfigurationInstanceRecord":
        self.detected_at = _ensure_utc_datetime(self.detected_at)
        if self.resolved_at is not None:
            self.resolved_at = _ensure_utc_datetime(self.resolved_at)
        return self


class BaselineComponentState(SemanticStrictModel):
    """Minimal operational and security state snapshot for a component identity."""

    component_uid: str = Field(min_length=1, max_length=36)
    availability: OperationalAvailabilityState = OperationalAvailabilityState.OPERATIONAL
    security: SecurityPostureState = SecurityPostureState.TRUSTED


class SimulationEventRecord(SemanticStrictModel):
    """Discrete simulation event carrying explicit causal provenance."""

    event_id: str = Field(default_factory=lambda: str(uuid4()), max_length=36)
    event_type: SemanticId
    timestamp_sim_ms: int = Field(default=0, ge=0)
    source_component_uid: str | None = Field(default=None, max_length=36)
    target_component_uid: str | None = Field(default=None, max_length=36)
    relationship_id: str | None = Field(default=None, max_length=80)
    trigger_instance_id: str | None = Field(default=None, max_length=36)
    caused_by_event_id: str | None = Field(default=None, max_length=36)
    payload: dict[str, Any] = Field(default_factory=dict)


class TransitionRuleDescriptor(SemanticStrictModel):
    """Declarative metadata contract for a deterministic state transition rule."""

    rule_id: SemanticId
    version: str = Field(default="1.0.0", min_length=1, max_length=40)
    trigger_event_type: SemanticId
    preconditions: list[str] = Field(default_factory=list)
    effects: list[str] = Field(default_factory=list)
    deterministic: Literal[True] = True
    priority: int = Field(default=100, ge=0, le=10_000)


class ProjectSemanticWorkspace(SemanticStrictModel):
    """In-memory project-scoped container demonstrating the strict separation invariant.

    Registering vulnerability instances, misconfiguration instances, or observations never alters
    component operational availability or security posture states.
    """

    project_id: str = Field(min_length=1, max_length=36)
    component_states: dict[str, BaselineComponentState] = Field(default_factory=dict)
    observations: list[ObservationRecord] = Field(default_factory=list)
    vulnerability_instances: list[VulnerabilityInstanceRecord] = Field(default_factory=list)
    misconfiguration_instances: list[MisconfigurationInstanceRecord] = Field(default_factory=list)

    def register_observation(self, obs: ObservationRecord) -> ObservationRecord:
        if obs.project_id != self.project_id:
            raise ProjectIsolationError("Observation project_id does not match workspace project_id.")
        if obs.scope.component_uid and obs.scope.component_uid not in self.component_states:
            raise ProjectIsolationError("Observation references a component_uid outside this project.")
        self.observations.append(obs)
        return obs

    def register_vulnerability_detection(
        self,
        instance: VulnerabilityInstanceRecord,
        observation: ObservationRecord | None = None,
    ) -> VulnerabilityInstanceRecord:
        if instance.project_id != self.project_id:
            raise ProjectIsolationError("VulnerabilityInstance project_id does not match workspace project_id.")
        if instance.component_uid not in self.component_states:
            raise ProjectIsolationError("VulnerabilityInstance references a component_uid outside this project.")
        if observation is not None:
            self.register_observation(observation)
            if instance.source_observation_id is None:
                instance = instance.model_copy(update={"source_observation_id": observation.id})
        self.vulnerability_instances.append(instance)
        return instance

    def register_misconfiguration_detection(
        self,
        instance: MisconfigurationInstanceRecord,
        observation: ObservationRecord | None = None,
    ) -> MisconfigurationInstanceRecord:
        if instance.project_id != self.project_id:
            raise ProjectIsolationError("MisconfigurationInstance project_id does not match workspace project_id.")
        if instance.component_uid not in self.component_states:
            raise ProjectIsolationError("MisconfigurationInstance references a component_uid outside this project.")
        if observation is not None:
            self.register_observation(observation)
            if instance.source_observation_id is None:
                instance = instance.model_copy(update={"source_observation_id": observation.id})
        self.misconfiguration_instances.append(instance)
        return instance
