"""Multidimensional ComponentState and CapabilitySet models (INFRA-95 / SIM-SEM-07,12)."""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.domain_model import SemanticStrictModel


class ComponentStateValidationError(ValueError):
    """Raised when a ComponentState violates dimension, capability, or contract rules."""


class StateDimension(str, Enum):
    AVAILABILITY = "availability"
    CONFIDENTIALITY = "confidentiality"
    INTEGRITY = "integrity"
    EXECUTION = "execution"
    SECURITY = "security"
    CONNECTIVITY = "connectivity"
    DATA = "data"
    REPLICATION = "replication"
    RECOVERY = "recovery"


ALL_STATE_DIMENSIONS: tuple[StateDimension, ...] = tuple(StateDimension)


class AvailabilityState(str, Enum):
    OPERATIONAL = "operational"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    RECOVERING = "recovering"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class ConfidentialityState(str, Enum):
    INTACT = "intact"
    AT_RISK = "at_risk"
    BREACHED = "breached"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class IntegrityState(str, Enum):
    INTACT = "intact"
    TAMPERED = "tampered"
    CORRUPTED = "corrupted"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class ExecutionState(str, Enum):
    RUNNING = "running"
    THROTTLED = "throttled"
    DEGRADED = "degraded"
    STOPPED = "stopped"
    CRASHED = "crashed"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class SecurityState(str, Enum):
    TRUSTED = "trusted"
    POTENTIALLY_COMPROMISED = "potentially_compromised"
    COMPROMISED = "compromised"
    ISOLATED = "isolated"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class ConnectivityState(str, Enum):
    REACHABLE = "reachable"
    DEGRADED = "degraded"
    PARTITIONED = "partitioned"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class DataState(str, Enum):
    CONSISTENT = "consistent"
    STALE = "stale"
    READ_ONLY = "read_only"
    CORRUPTED = "corrupted"
    LOST = "lost"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class ReplicationState(str, Enum):
    IN_SYNC = "in_sync"
    LAGGING = "lagging"
    SPLIT_BRAIN = "split_brain"
    BROKEN = "broken"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class RecoveryState(str, Enum):
    READY = "ready"
    IN_PROGRESS = "in_progress"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


DIMENSION_ENUM_MAP: dict[StateDimension, type[Enum]] = {
    StateDimension.AVAILABILITY: AvailabilityState,
    StateDimension.CONFIDENTIALITY: ConfidentialityState,
    StateDimension.INTEGRITY: IntegrityState,
    StateDimension.EXECUTION: ExecutionState,
    StateDimension.SECURITY: SecurityState,
    StateDimension.CONNECTIVITY: ConnectivityState,
    StateDimension.DATA: DataState,
    StateDimension.REPLICATION: ReplicationState,
    StateDimension.RECOVERY: RecoveryState,
}

_DIM_ENUM_BY_NAME: dict[str, type[Enum]] = {
    dim.value: enum_cls for dim, enum_cls in DIMENSION_ENUM_MAP.items()
}

DIMENSION_ALLOWED_VALUES: dict[StateDimension, frozenset[str]] = {
    dim: frozenset(member.value for member in enum_cls)
    for dim, enum_cls in DIMENSION_ENUM_MAP.items()
}


class CapabilityStatus(str, Enum):
    AVAILABLE = "available"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class CapabilitySet(SemanticStrictModel):
    """Typed capability state map supporting partial degradation (e.g., read=available, write=unavailable)."""

    statuses: dict[str, CapabilityStatus] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_capability_names(self) -> "CapabilitySet":
        for name in self.statuses:
            if not name or not name.replace("_", "").isalnum():
                raise ValueError(f"Invalid capability identifier: {name!r}")
        return self

    def get(self, capability: str) -> CapabilityStatus:
        return self.statuses.get(capability, CapabilityStatus.NOT_APPLICABLE)

    def is_available(self, capability: str) -> bool:
        return self.statuses.get(capability) == CapabilityStatus.AVAILABLE

    def is_usable(self, capability: str) -> bool:
        return self.statuses.get(capability) in (
            CapabilityStatus.AVAILABLE,
            CapabilityStatus.DEGRADED,
        )

    def with_status(self, capability: str, status: CapabilityStatus | str) -> "CapabilitySet":
        if not isinstance(capability, str) or not capability or not capability.replace("_", "").isalnum():
            raise ValueError(f"Invalid capability identifier: {capability!r}")
        if isinstance(status, CapabilityStatus):
            resolved_status = status
        elif isinstance(status, str):
            resolved_status = CapabilityStatus(status)
        else:
            raise ValueError(f"Invalid capability status {status!r} for capability '{capability}'.")
        updated = dict(self.statuses)
        updated[capability] = resolved_status
        return CapabilitySet.model_construct(statuses=updated)

    def active_capabilities(self) -> set[str]:
        return {k for k, v in self.statuses.items() if v == CapabilityStatus.AVAILABLE}

    def degraded_or_unavailable_capabilities(self) -> set[str]:
        return {
            k
            for k, v in self.statuses.items()
            if v in (CapabilityStatus.DEGRADED, CapabilityStatus.UNAVAILABLE)
        }

    def has_partial_degradation(self) -> bool:
        usable = {
            k for k, v in self.statuses.items() if v in (CapabilityStatus.AVAILABLE, CapabilityStatus.DEGRADED)
        }
        broken = {k for k, v in self.statuses.items() if v == CapabilityStatus.UNAVAILABLE}
        return bool(usable) and bool(broken)


class ComponentState(SemanticStrictModel):
    """Nine-dimensional component state decoupling operational availability from security posture.

    Invariants (ADR-006 / SIM-SEM-07):
    - `availability=operational` and `security=compromised` may coexist.
    - `availability=unavailable` and `security=trusted` may coexist.
    - `execution=crashed` or `execution=stopped` cannot coexist with `availability=operational`.
    - `data=lost` cannot coexist with `availability=operational`.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    component_uid: str = Field(min_length=1, max_length=36)
    type_key: str = Field(min_length=1, max_length=100)

    availability: AvailabilityState = AvailabilityState.NOT_APPLICABLE
    confidentiality: ConfidentialityState = ConfidentialityState.NOT_APPLICABLE
    integrity: IntegrityState = IntegrityState.NOT_APPLICABLE
    execution: ExecutionState = ExecutionState.NOT_APPLICABLE
    security: SecurityState = SecurityState.NOT_APPLICABLE
    connectivity: ConnectivityState = ConnectivityState.NOT_APPLICABLE
    data: DataState = DataState.NOT_APPLICABLE
    replication: ReplicationState = ReplicationState.NOT_APPLICABLE
    recovery: RecoveryState = RecoveryState.NOT_APPLICABLE

    capabilities: CapabilitySet = Field(default_factory=CapabilitySet)

    @model_validator(mode="after")
    def validate_cross_dimension_consistency(self) -> "ComponentState":
        if (
            self.execution in (ExecutionState.CRASHED, ExecutionState.STOPPED)
            and self.availability == AvailabilityState.OPERATIONAL
        ):
            raise ValueError(
                f"Inconsistent state: execution={self.execution.value} cannot coexist with availability=operational."
            )
        if self.data == DataState.LOST and self.availability == AvailabilityState.OPERATIONAL:
            raise ValueError(
                "Inconsistent state: data=lost cannot coexist with availability=operational."
            )
        return self

    def dimension_value(self, dimension: StateDimension) -> str:
        return getattr(self, dimension.value).value

    def dimension_map(self) -> dict[StateDimension, str]:
        return {dim: self.dimension_value(dim) for dim in ALL_STATE_DIMENSIONS}

    def active_dimensions(self) -> frozenset[StateDimension]:
        return frozenset(
            dim
            for dim in ALL_STATE_DIMENSIONS
            if self.dimension_value(dim) != "not_applicable"
        )

    def with_updates(
        self,
        *,
        dimensions: dict[StateDimension | str, Any] | None = None,
        capabilities: dict[str, CapabilityStatus | str] | None = None,
    ) -> "ComponentState":
        """Create an updated immutable ComponentState without full Pydantic dump/validate round-trip (INFRA-378).

        Preserves 100% of nine-dimensional enum validation, capability name checks, and cross-dimension invariants.
        """
        if not dimensions and not capabilities:
            return self

        availability = self.availability
        confidentiality = self.confidentiality
        integrity = self.integrity
        execution = self.execution
        security = self.security
        connectivity = self.connectivity
        data = self.data
        replication = self.replication
        recovery = self.recovery

        if dimensions:
            for key, raw_val in dimensions.items():
                dim_name = key.value if isinstance(key, StateDimension) else str(key)
                enum_cls = _DIM_ENUM_BY_NAME.get(dim_name)
                if enum_cls is None:
                    raise ComponentStateValidationError(f"Unknown state dimension: {dim_name!r}")
                if isinstance(raw_val, enum_cls):
                    coerced = raw_val
                elif isinstance(raw_val, str):
                    coerced = enum_cls(raw_val)
                else:
                    raise ValueError(f"Invalid value {raw_val!r} for dimension '{dim_name}'.")

                if dim_name == "availability":
                    availability = coerced  # type: ignore[assignment]
                elif dim_name == "confidentiality":
                    confidentiality = coerced  # type: ignore[assignment]
                elif dim_name == "integrity":
                    integrity = coerced  # type: ignore[assignment]
                elif dim_name == "execution":
                    execution = coerced  # type: ignore[assignment]
                elif dim_name == "security":
                    security = coerced  # type: ignore[assignment]
                elif dim_name == "connectivity":
                    connectivity = coerced  # type: ignore[assignment]
                elif dim_name == "data":
                    data = coerced  # type: ignore[assignment]
                elif dim_name == "replication":
                    replication = coerced  # type: ignore[assignment]
                elif dim_name == "recovery":
                    recovery = coerced  # type: ignore[assignment]

        new_caps = self.capabilities
        if capabilities:
            cap_statuses = dict(self.capabilities.statuses)
            for cap_name, raw_status in capabilities.items():
                if not isinstance(cap_name, str) or not cap_name or not cap_name.replace("_", "").isalnum():
                    raise ValueError(f"Invalid capability identifier: {cap_name!r}")
                if isinstance(raw_status, CapabilityStatus):
                    coerced_status = raw_status
                elif isinstance(raw_status, str):
                    coerced_status = CapabilityStatus(raw_status)
                else:
                    raise ValueError(
                        f"Invalid capability status {raw_status!r} for capability '{cap_name}'."
                    )
                cap_statuses[cap_name] = coerced_status
            new_caps = CapabilitySet.model_construct(statuses=cap_statuses)

        # Enforce exact ADR-006 cross-dimension consistency invariants atomically
        if (
            execution in (ExecutionState.CRASHED, ExecutionState.STOPPED)
            and availability == AvailabilityState.OPERATIONAL
        ):
            raise ValueError(
                f"Inconsistent state: execution={execution.value} cannot coexist with availability=operational."
            )
        if data == DataState.LOST and availability == AvailabilityState.OPERATIONAL:
            raise ValueError(
                "Inconsistent state: data=lost cannot coexist with availability=operational."
            )

        return ComponentState.model_construct(
            component_uid=self.component_uid,
            type_key=self.type_key,
            availability=availability,
            confidentiality=confidentiality,
            integrity=integrity,
            execution=execution,
            security=security,
            connectivity=connectivity,
            data=data,
            replication=replication,
            recovery=recovery,
            capabilities=new_caps,
        )
