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

    def with_status(self, capability: str, status: CapabilityStatus) -> "CapabilitySet":
        updated = dict(self.statuses)
        updated[capability] = status
        return CapabilitySet(statuses=updated)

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
        payload = self.model_dump()
        if dimensions:
            for key, raw_val in dimensions.items():
                dim_name = key.value if isinstance(key, StateDimension) else str(key)
                if dim_name not in {d.value for d in ALL_STATE_DIMENSIONS}:
                    raise ComponentStateValidationError(f"Unknown state dimension: {dim_name!r}")
                payload[dim_name] = raw_val
        if capabilities:
            cap_statuses = dict(self.capabilities.statuses)
            for cap_name, raw_status in capabilities.items():
                cap_statuses[cap_name] = (
                    raw_status
                    if isinstance(raw_status, CapabilityStatus)
                    else CapabilityStatus(str(raw_status))
                )
            payload["capabilities"] = {"statuses": cap_statuses}
        return ComponentState.model_validate(payload)
