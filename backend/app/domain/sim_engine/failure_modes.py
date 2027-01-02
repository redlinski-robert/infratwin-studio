"""Formal FailureModeDefinition contract and declarative MVP failure mode catalog (INFRA-103 / SIM-FAIL-01,08..11).

Design invariants:
- Every FailureModeDefinition aligns with SIM-SEM-CATALOG (CatalogDefinitionEnvelope + FailureModeCatalogSpec)
  and compiles cleanly into an executable TransitionRule for SimulationEngine (INFRA-107 / INFRA-108).
- Direct effects target explicit ComponentState dimensions and CapabilityStatus entries (never single-flag hacks).
- Every mode explicitly declares required_properties, activation_conditions, recovery capabilities, related controls,
  model_limitations, and reference_cases.
- Modes requiring missing parameters (e.g. disk storage capacity or tls_enabled) evaluate to INDETERMINATE
  with explicit missing_inputs rather than silently assuming defaults.
- Degradation modes explicitly set propagates_hosted_degradation=True so HOSTED_ON degradation is never skipped.
"""
from __future__ import annotations

from decimal import Decimal
from enum import Enum
from typing import Any

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.catalog_contract import (
    CatalogApplicability,
    CatalogDefinitionEnvelope,
    DefinitionScope,
    DefinitionSource,
    DefinitionValidationStatus,
    FailureModeCatalogSpec,
    LifecycleStatus,
    SchemaComplianceStatus,
    SemVerStr,
    SimulationSupportStatus,
    validate_catalog_definition,
)
from app.domain.semantics.component_state import CapabilityStatus, StateDimension
from app.domain.semantics.domain_model import (
    DefinitionCategory,
    SafeNotes,
    SafeShortStr,
    SemanticId,
)
from app.domain.semantics.quantities import QuantityValue
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.units import PhysicalDimension, convert_value, to_finite_decimal
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import (
    AstValidationError,
    CompareCondition,
    ConditionExpr,
    FieldRefExpr,
    LiteralScalarExpr,
    validate_condition_ast,
)
from app.domain.sim_engine.effects import (
    SetCapabilityEffect,
    SetDimensionEffect,
    SimulationWorldState,
    StateEffect,
)
from app.domain.sim_engine.rules import (
    ConditionalEffect,
    RuleApplicability,
    RuleEvaluationReport,
    RuleType,
    SecondaryEventTemplate,
    TransitionRule,
    evaluate_transition_rule,
)


class FailureDomain(str, Enum):
    """Six canonical failure domains aligned with FailureModeCatalogSpec."""

    PHYSICAL = "physical"
    OS_PROCESS = "os_process"
    NETWORK = "network"
    DATA_STORAGE = "data_storage"
    APPLICATION = "application"
    OPERATIONAL = "operational"


class FailureInitiationMode(str, Enum):
    """Supported initiation mechanisms for a failure mode."""

    DIRECT_INJECTION = "direct_injection"
    SCHEDULED_EVENT = "scheduled_event"
    THRESHOLD_TRIGGERED = "threshold_triggered"
    CASCADING_DEPENDENCY = "cascading_dependency"
    COMMON_CAUSE = "common_cause"


class FailureModeNotFoundError(KeyError):
    """Raised when a requested failure mode ID or legacy key is not registered."""


class FailureModeDefinition(FrozenStrictModel):
    """Versioned declarative failure mode contract shared by quick simulations and SimulationEngine (SIM-FAIL-01)."""

    id: SemanticId
    mode_code: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    version: SemVerStr = "1.0.0"
    name: SafeShortStr
    label: SafeShortStr
    description: SafeNotes = ""

    failure_domain: FailureDomain
    initiation_modes: tuple[FailureInitiationMode, ...] = Field(
        default=(FailureInitiationMode.DIRECT_INJECTION,),
        min_length=1,
    )
    trigger_event_type: SemanticId
    applicability: RuleApplicability = Field(default_factory=RuleApplicability)

    required_properties: tuple[str, ...] = ()
    activation_conditions: ConditionExpr | None = None

    direct_effects: tuple[StateEffect, ...] = Field(min_length=1)
    conditional_effects: tuple[ConditionalEffect, ...] = ()
    secondary_events: tuple[SecondaryEventTemplate, ...] = ()

    dependency_propagation_class: EventClass = EventClass.AVAILABILITY_LOSS
    propagates_hosted_degradation: bool = True
    degrade_only: bool = False
    data_loss_risk: bool = False
    replace_mult: Decimal = Decimal("0")

    default_delay: QuantityValue = Field(default_factory=lambda: QuantityValue.known(0, "ms"))
    default_duration: QuantityValue = Field(default_factory=lambda: QuantityValue.known(4, "h"))
    reversible: bool = True
    recoverable: bool = True

    recovery_capabilities: tuple[str, ...] = ()
    related_controls: tuple[SemanticId, ...] = ()
    model_limitations: tuple[SafeShortStr, ...] = Field(min_length=1)
    reference_cases: tuple[SemanticId, ...] = Field(min_length=1)
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("replace_mult") is not None:
            data = dict(data)
            data["replace_mult"] = to_finite_decimal(data["replace_mult"])
        return data

    @model_validator(mode="after")
    def validate_contract(self) -> "FailureModeDefinition":
        if self.replace_mult < 0 or self.replace_mult > Decimal("1"):
            raise AstValidationError(f"replace_mult must be within [0, 1], got {self.replace_mult}.")
        if self.default_delay.dimension != PhysicalDimension.TIME or self.default_delay.value is None:
            raise AstValidationError("default_delay must be a known TIME QuantityValue.")
        if convert_value(self.default_delay.value, self.default_delay.unit, "ms") < 0:
            raise AstValidationError("default_delay cannot be negative.")
        if self.default_duration.dimension != PhysicalDimension.TIME or self.default_duration.value is None:
            raise AstValidationError("default_duration must be a known TIME QuantityValue.")
        if convert_value(self.default_duration.value, self.default_duration.unit, "ms") <= 0:
            raise AstValidationError("default_duration must be strictly positive.")
        if self.activation_conditions is not None:
            validate_condition_ast(self.activation_conditions)
        return self

    @property
    def legacy_key(self) -> str:
        """Backwards-compatible alias for mode_code."""
        return self.mode_code

    def default_mttr_hours(self) -> float:
        if self.default_duration.value is None:
            raise AstValidationError("default_duration cannot be unknown.")
        hrs = convert_value(self.default_duration.value, self.default_duration.unit, "h")
        return float(hrs)

    def affected_dimensions(self) -> tuple[str, ...]:
        dims: list[str] = []
        for eff in self.direct_effects:
            if isinstance(eff, SetDimensionEffect):
                dims.append(eff.dimension.value)
        for cond in self.conditional_effects:
            for eff in cond.effects:
                if isinstance(eff, SetDimensionEffect):
                    dims.append(eff.dimension.value)
        return tuple(dict.fromkeys(dims))

    def affected_capabilities(self) -> tuple[str, ...]:
        caps: list[str] = []
        for eff in self.direct_effects:
            if isinstance(eff, SetCapabilityEffect):
                caps.append(eff.capability)
        for cond in self.conditional_effects:
            for eff in cond.effects:
                if isinstance(eff, SetCapabilityEffect):
                    caps.append(eff.capability)
        return tuple(dict.fromkeys(caps))

    def to_transition_rule(self, *, priority: int = 200) -> TransitionRule:
        """Compile this FailureModeDefinition into an executable TransitionRule for SimulationEngine."""
        return TransitionRule(
            rule_id=self.id,
            version=self.version,
            name=self.name,
            description=self.description,
            rule_type=RuleType.FAILURE,
            enabled=True,
            simulation_supported=True,
            trigger_event_types=(self.trigger_event_type,),
            applicability=self.applicability,
            required_properties=self.required_properties,
            preconditions=self.activation_conditions,
            direct_effects=self.direct_effects,
            conditional_effects=self.conditional_effects,
            secondary_events=self.secondary_events,
            effect_delay=self.default_delay,
            effect_duration=self.default_duration if self.reversible else None,
            reversible=self.reversible,
            priority=priority,
            unknown_data_policy=self.unknown_data_policy,
        )

    def to_catalog_envelope(self) -> CatalogDefinitionEnvelope:
        """Export this FailureModeDefinition into a schema-validated SIM-SEM-CATALOG envelope."""
        rule = self.to_transition_rule()
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "category": DefinitionCategory.FAILURE_MODE,
            "subcategory": self.failure_domain.value,
            "schema_version": "1.0.0",
            "definition_version": self.version,
            "lifecycle_status": LifecycleStatus.ACTIVE,
            "scope": DefinitionScope.GLOBAL,
            "schema_status": SchemaComplianceStatus.VALID,
            "simulation_support": SimulationSupportStatus.SIMULATION_SUPPORTED,
            "validation_status": DefinitionValidationStatus.UNVALIDATED,
            "source": DefinitionSource.BUILT_IN,
            "applicability": CatalogApplicability(
                categories=list(self.applicability.categories),
                type_keys=list(self.applicability.type_keys),
                exclude_type_keys=list(self.applicability.excluded_type_keys),
            ).model_dump(),
            "required_properties": list(self.required_properties),
            "transition_rules": [rule.to_descriptor().model_dump()],
            "effects": [eff.kind for eff in self.direct_effects],
            "related_controls": list(self.related_controls),
            "limitations": list(self.model_limitations),
            "reference_cases": list(self.reference_cases),
            "supported_model_types": ["deterministic_failure", "resilience_analysis"],
            "spec": FailureModeCatalogSpec(
                failure_domain=self.failure_domain.value,
                activation_conditions=[self.trigger_event_type],
                affected_dimensions=list(self.affected_dimensions()),
                affected_capabilities=list(self.affected_capabilities()),
                recoverable=self.recoverable,
            ).model_dump(),
        }
        return validate_catalog_definition(payload)

    def to_legacy_meta(self) -> dict[str, Any]:
        """Compatibility metadata view matching legacy FAILURE_MODE_META structure."""
        return {
            "id": self.id,
            "legacy_key": self.mode_code,
            "mode_code": self.mode_code,
            "version": self.version,
            "failure_domain": self.failure_domain.value,
            "label": self.label,
            "replace_mult": float(self.replace_mult),
            "data_loss_risk": self.data_loss_risk,
            "degrade_only": self.degrade_only,
            "propagates_hosted_degradation": self.propagates_hosted_degradation,
            "default_mttr": self.default_mttr_hours(),
            "reversible": self.reversible,
            "recoverable": self.recoverable,
            "required_properties": list(self.required_properties),
            "affected_dimensions": list(self.affected_dimensions()),
            "affected_capabilities": list(self.affected_capabilities()),
            "model_limitations": list(self.model_limitations),
        }


# Declarative MVP Failure Mode Catalog (SIM-FAIL-08..11)
MVP_FAILURE_MODES: tuple[FailureModeDefinition, ...] = (
    FailureModeDefinition(
        id="fm.crash_outage",
        mode_code="crash_outage",
        name="Process or Host Crash Outage",
        label="Awaria / Crash (niedostepnosc uslugi lub hosta)",
        description=(
            "Sudden process termination, kernel panic, or host halt rendering the component "
            "unavailable without physical media destruction."
        ),
        failure_domain=FailureDomain.OS_PROCESS,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.CASCADING_DEPENDENCY,
            FailureInitiationMode.COMMON_CAUSE,
        ),
        trigger_event_type="failure.crash_outage",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetDimensionEffect(dimension=StateDimension.EXECUTION, value="crashed"),
            SetCapabilityEffect(capability="request_handling", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="compute", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(4, "h"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("restart", "failover"),
        related_controls=("ctrl.ha_cluster", "ctrl.auto_restart", "ctrl.failover"),
        model_limitations=(
            "Deterministic outage state without statistical MTBF prediction.",
            "Assumes clean process stop without silent disk corruption unless combined with data_corruption.",
        ),
        reference_cases=("ref.fail.crash_outage", "ref.fail.host_collapse"),
    ),
    FailureModeDefinition(
        id="fm.hardware_destruction",
        mode_code="hardware_destruction",
        name="Physical Hardware Destruction",
        label="Fizyczne uszkodzenie sprzetu / zniszczenie dyskow",
        description=(
            "Irreversible physical failure of host, storage media, or rack hardware requiring "
            "replacement and backup restoration."
        ),
        failure_domain=FailureDomain.PHYSICAL,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.COMMON_CAUSE,
        ),
        trigger_event_type="failure.hardware_destruction",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetDimensionEffect(dimension=StateDimension.EXECUTION, value="stopped"),
            SetDimensionEffect(dimension=StateDimension.DATA, value="lost"),
            SetCapabilityEffect(capability="compute", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="storage", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="read", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="write", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=True,
        replace_mult=Decimal("1"),
        default_duration=QuantityValue.known(24, "h"),
        reversible=False,
        recoverable=True,
        recovery_capabilities=("hardware_replacement", "backup_restore", "failover"),
        related_controls=("ctrl.offsite_backup", "ctrl.multi_az_redundancy", "ctrl.raid_protection"),
        model_limitations=(
            "Does not simulate physical thermal or fire spread beyond declared Failure Domains.",
            "Replacement lead time uses default_duration unless explicit rto_minutes/mttr_hours is declared.",
        ),
        reference_cases=("ref.fail.hardware_destruction", "ref.fail.no_backup_loss"),
    ),
    FailureModeDefinition(
        id="fm.performance_degradation",
        mode_code="degradation_50pct",
        name="Severe Performance Degradation",
        label="Silna degradacja wydajnosci (-50% przepustowosci / przeciazenie)",
        description=(
            "Resource saturation or throttling reducing throughput and responsiveness while "
            "keeping the service partially operational. Propagates degradation down HOSTED_ON."
        ),
        failure_domain=FailureDomain.APPLICATION,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.THRESHOLD_TRIGGERED,
            FailureInitiationMode.CASCADING_DEPENDENCY,
        ),
        trigger_event_type="failure.performance_degradation",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
            SetDimensionEffect(dimension=StateDimension.EXECUTION, value="degraded"),
            SetCapabilityEffect(capability="request_handling", status=CapabilityStatus.DEGRADED),
        ),
        dependency_propagation_class=EventClass.DEGRADATION,
        propagates_hosted_degradation=True,
        degrade_only=True,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(3, "h"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("autoscale", "load_shedding", "restart"),
        related_controls=("ctrl.autoscaling", "ctrl.rate_limiting", "ctrl.circuit_breaker"),
        model_limitations=(
            "Latency tail percentiles (p95/p99) require queueing workload parameters not modelled in MVP.",
            "Exact throughput reduction requires declared requests_per_second/bandwidth_mbps properties.",
        ),
        reference_cases=("ref.fail.degradation_hosted_cascade",),
    ),
    FailureModeDefinition(
        id="fm.network_partition",
        mode_code="network_partition",
        name="Network Partition and Split-Brain",
        label="Partycja sieciowa / utrata lacznosci (split-brain / izolacja)",
        description=(
            "Loss of network reachability isolating a component or cluster partition, impairing "
            "connectivity and replication sync."
        ),
        failure_domain=FailureDomain.NETWORK,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.COMMON_CAUSE,
        ),
        trigger_event_type="failure.network_partition",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.CONNECTIVITY, value="partitioned"),
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
            SetDimensionEffect(dimension=StateDimension.REPLICATION, value="split_brain"),
            SetCapabilityEffect(capability="network_routing", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(150, "min"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("network_reroute", "quorum_fencing"),
        related_controls=("ctrl.redundant_links", "ctrl.quorum_fencing"),
        model_limitations=(
            "Packet-level BGP/OSPF convergence dynamics are abstracted into connectivity and quorum state.",
        ),
        reference_cases=("ref.fail.network_partition", "ref.fail.quorum_loss"),
    ),
    FailureModeDefinition(
        id="fm.data_corruption",
        mode_code="data_corruption",
        name="Logical or Storage Data Corruption",
        label="Uszkodzenie / korupcja danych (blad migracji, bug, storage corruption)",
        description=(
            "Logical or storage-level data corruption compromising integrity and write usability; "
            "synchronous replication alone does not prevent logical corruption propagation."
        ),
        failure_domain=FailureDomain.DATA_STORAGE,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.CASCADING_DEPENDENCY,
        ),
        trigger_event_type="failure.data_corruption",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.INTEGRITY, value="corrupted"),
            SetDimensionEffect(dimension=StateDimension.DATA, value="corrupted"),
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetCapabilityEffect(capability="write", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="read", status=CapabilityStatus.DEGRADED),
        ),
        dependency_propagation_class=EventClass.INTEGRITY_TAMPERING,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=True,
        replace_mult=Decimal("0.15"),
        default_duration=QuantityValue.known(8, "h"),
        reversible=False,
        recoverable=True,
        recovery_capabilities=("point_in_time_recovery", "immutable_backup_restore"),
        related_controls=("ctrl.immutable_backup", "ctrl.pitr_wal", "ctrl.checksum_verification"),
        model_limitations=(
            "Corruption detection dwell time is not modelled probabilistically; requires immutable backup for recovery.",
        ),
        reference_cases=("ref.fail.data_corruption",),
    ),
    FailureModeDefinition(
        id="fm.disk_exhaustion",
        mode_code="disk_exhaustion",
        name="Disk Space Exhaustion (Read-Only Degradation)",
        label="Wyczerpanie przestrzeni dyskowej (tryb tylko do odczytu / blokada zapisu)",
        description=(
            "Filesystem or storage volume reaches 100% capacity, blocking writes while preserving "
            "read capability where supported (partial capability degradation)."
        ),
        failure_domain=FailureDomain.DATA_STORAGE,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.THRESHOLD_TRIGGERED,
        ),
        trigger_event_type="failure.disk_exhaustion",
        required_properties=("storage_gb",),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.DATA, value="read_only"),
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),
            SetCapabilityEffect(capability="write", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="read", status=CapabilityStatus.AVAILABLE),
        ),
        dependency_propagation_class=EventClass.DEGRADATION,
        propagates_hosted_degradation=True,
        degrade_only=True,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(2, "h"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("volume_expansion", "log_rotation"),
        related_controls=("ctrl.disk_monitoring", "ctrl.log_rotation", "ctrl.storage_autoscaling"),
        model_limitations=(
            "Requires storage_gb property to evaluate capacity threshold; returns INDETERMINATE when storage_gb is unknown.",
            "Inode exhaustion and WAL-specific database crashes are simplified to read_only write-block.",
        ),
        reference_cases=("ref.fail.disk_exhaustion_readonly",),
    ),
    FailureModeDefinition(
        id="fm.dns_failure",
        mode_code="dns_failure",
        name="DNS Resolution Outage",
        label="Awaria uslugi DNS (brak rozwiazywania nazw)",
        description=(
            "Authoritative or recursive DNS outage causing service discovery and connectivity "
            "failures once DNS TTL expires."
        ),
        failure_domain=FailureDomain.NETWORK,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.CASCADING_DEPENDENCY,
        ),
        trigger_event_type="failure.dns_failure",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.CONNECTIVITY, value="unreachable"),
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetCapabilityEffect(capability="dns_resolution", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(1, "h"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("secondary_dns", "cache_ttl_grace"),
        related_controls=("ctrl.redundant_dns", "ctrl.dns_cache"),
        model_limitations=(
            "Client-side DNS cache TTL grace period requires explicit delay parameter in discrete-time mode.",
        ),
        reference_cases=("ref.fail.dns_outage",),
    ),
    FailureModeDefinition(
        id="fm.iam_outage",
        mode_code="iam_outage",
        name="Identity Provider / IAM Outage",
        label="Awaria dostawcy tozsamosci IAM / IdP (brak uwierzytelniania)",
        description=(
            "Identity provider outage halting token issuance and authentication. Downstream impact "
            "depends explicitly on AUTHENTICATES_VIA.fail_closed contract."
        ),
        failure_domain=FailureDomain.OPERATIONAL,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.CASCADING_DEPENDENCY,
        ),
        trigger_event_type="failure.iam_outage",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetCapabilityEffect(capability="authentication", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(2, "h"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("idp_failover", "token_cache_grace"),
        related_controls=("ctrl.redundant_idp", "ctrl.break_glass_access"),
        model_limitations=(
            "Existing active JWT/session lifetimes before expiry require discrete-time delay modelling.",
            "Relying services with unknown AUTHENTICATES_VIA.fail_closed yield INDETERMINATE propagation.",
        ),
        reference_cases=("ref.fail.iam_fail_closed", "ref.fail.iam_fail_open"),
    ),
    FailureModeDefinition(
        id="fm.certificate_expiration",
        mode_code="certificate_expiration",
        name="TLS Certificate Expiration",
        label="Wygasniecie certyfikatu TLS (odrzucenie polaczen szyfrowanych)",
        description=(
            "Scheduled expiration of TLS/mTLS server certificate causing handshake failures on "
            "TLS-enabled endpoints."
        ),
        failure_domain=FailureDomain.OPERATIONAL,
        initiation_modes=(
            FailureInitiationMode.SCHEDULED_EVENT,
            FailureInitiationMode.DIRECT_INJECTION,
        ),
        trigger_event_type="failure.certificate_expiration",
        required_properties=("tls_enabled",),
        activation_conditions=CompareCondition(
            op="eq",
            left=FieldRefExpr(path="component.properties.tls_enabled"),
            right=LiteralScalarExpr(value=True),
        ),
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.CONNECTIVITY, value="unreachable"),
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetCapabilityEffect(capability="tls_termination", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(2, "h"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("certificate_renewal", "acme_automation"),
        related_controls=("ctrl.automated_cert_rotation", "ctrl.cert_expiry_monitoring"),
        model_limitations=(
            "Requires tls_enabled property on target component; returns INDETERMINATE when tls_enabled is unknown.",
            "Non-TLS plaintext endpoints evaluate to BLOCKED (not affected by TLS expiry).",
        ),
        reference_cases=("ref.fail.cert_expiration",),
    ),
    FailureModeDefinition(
        id="fm.power_outage",
        mode_code="power_outage",
        name="Temporary Power Outage (Utility / UPS Loss)",
        label="Tymczasowy brak prądu / utrata zasilania (odwracalna)",
        description=(
            "Reversible loss of electrical power to a facility, power feed, UPS/PDU, or host. "
            "Halts execution and availability across POWERED_BY dependents without permanent "
            "physical hardware destruction or CAPEX replacement cost."
        ),
        failure_domain=FailureDomain.PHYSICAL,
        initiation_modes=(
            FailureInitiationMode.DIRECT_INJECTION,
            FailureInitiationMode.SCHEDULED_EVENT,
            FailureInitiationMode.COMMON_CAUSE,
        ),
        trigger_event_type="failure.power_outage",
        direct_effects=(
            SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="unavailable"),
            SetDimensionEffect(dimension=StateDimension.EXECUTION, value="stopped"),
            SetCapabilityEffect(capability="compute", status=CapabilityStatus.UNAVAILABLE),
            SetCapabilityEffect(capability="request_handling", status=CapabilityStatus.UNAVAILABLE),
        ),
        dependency_propagation_class=EventClass.AVAILABILITY_LOSS,
        propagates_hosted_degradation=True,
        degrade_only=False,
        data_loss_risk=False,
        replace_mult=Decimal("0"),
        default_duration=QuantityValue.known(45, "min"),
        reversible=True,
        recoverable=True,
        recovery_capabilities=("power_restoration", "ups_transfer", "generator_start", "failover"),
        related_controls=("ctrl.dual_power_feed", "ctrl.ups_battery_backup", "ctrl.ats_generator", "ctrl.multi_az_redundancy"),
        model_limitations=(
            "Models power availability and UPS/ATS thresholds rather than electrical load-flow physics.",
            "Assumes clean filesystem recovery upon power restoration unless paired with data_corruption.",
        ),
        reference_cases=("ref.fail.power_outage", "cloudflare-2023-2024-dc-power"),
    ),
)

MVP_FAILURE_MODES_BY_ID: dict[str, FailureModeDefinition] = {m.id: m for m in MVP_FAILURE_MODES}
MVP_FAILURE_MODES_BY_KEY: dict[str, FailureModeDefinition] = {m.legacy_key: m for m in MVP_FAILURE_MODES}


def get_failure_mode(key_or_id: str) -> FailureModeDefinition:
    """Resolve a FailureModeDefinition by canonical ID (e.g. 'fm.crash_outage') or legacy key ('crash_outage')."""
    found = MVP_FAILURE_MODES_BY_KEY.get(key_or_id) or MVP_FAILURE_MODES_BY_ID.get(key_or_id)
    if found is None:
        raise FailureModeNotFoundError(f"Unknown failure mode: {key_or_id!r}")
    return found


def list_failure_modes() -> tuple[FailureModeDefinition, ...]:
    return MVP_FAILURE_MODES


def build_legacy_failure_mode_meta() -> dict[str, dict[str, Any]]:
    """Build backwards-compatible FAILURE_MODE_META dictionary derived directly from MVP_FAILURE_MODES."""
    return {mode.legacy_key: mode.to_legacy_meta() for mode in MVP_FAILURE_MODES}


def evaluate_failure_mode_activation(
    mode: FailureModeDefinition | str,
    world: SimulationWorldState,
    component_uid: str,
    *,
    event_id: str | None = None,
    trigger_present: bool = True,
    occurred_at_ms: Decimal = Decimal("0"),
    policy_override: UnknownDataPolicy | None = None,
) -> RuleEvaluationReport:
    """Evaluate FailureModeDefinition activation under Kleene 3VL without mutating world state."""
    resolved = get_failure_mode(mode) if isinstance(mode, str) else mode
    rule = resolved.to_transition_rule()
    return evaluate_transition_rule(
        rule,
        world,
        component_uid,
        event_id=event_id or f"fail_{resolved.legacy_key}_{component_uid}",
        event_type=resolved.trigger_event_type if trigger_present else None,
        event_occurred_at_ms=occurred_at_ms,
        policy_override=policy_override,
    )


__all__ = [
    "MVP_FAILURE_MODES",
    "MVP_FAILURE_MODES_BY_ID",
    "MVP_FAILURE_MODES_BY_KEY",
    "FailureDomain",
    "FailureInitiationMode",
    "FailureModeDefinition",
    "FailureModeNotFoundError",
    "build_legacy_failure_mode_meta",
    "evaluate_failure_mode_activation",
    "get_failure_mode",
    "list_failure_modes",
]
