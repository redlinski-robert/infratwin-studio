"""Zero-dependency leaf Pydantic input schemas for Failure Propagation models.

Kept separate from `sim_engine` package initialization so `app.domain.schemas` and
`app.domain.view_schemas` can reference these contracts without triggering cyclic imports.
"""
from __future__ import annotations

import math
from typing import Literal

from pydantic import Field, field_validator, model_validator

from app.domain.base_schemas import StrictModel

PropagationModelId = Literal["deterministic_bfs", "weighted_cascade", "linear_threshold"]
AggregationMethod = Literal["maximum", "capped_sum", "multiplicative_complement"]
LinearThresholdVariant = Literal["extended_infrastructure", "classic_ltm"]
WeightNormalizationPolicy = Literal["none", "per_component", "per_group"]
CompatibilityMode = Literal["standard", "legacy_v1"]
DependencyGroupOperator = Literal["AND", "OR", "K_OF_N", "QUORUM", "ACTIVE_STANDBY"]


def _check_finite_unit_float(value: float, field_name: str, *, allow_zero: bool = True) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number.")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{field_name} must be finite (NaN/Infinity are not allowed).")
    if allow_zero:
        if fval < 0.0 or fval > 1.0:
            raise ValueError(f"{field_name} must be within [0.0, 1.0], got {fval}.")
    else:
        if fval <= 0.0 or fval > 1.0:
            raise ValueError(f"{field_name} must be within (0.0, 1.0], got {fval}.")
    return fval


class ComponentThresholdOverride(StrictModel):
    """Per-component threshold overrides for Linear Threshold / Weighted Cascade."""

    degradation_threshold: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    failure_threshold: float | None = Field(default=None, gt=0.0, le=1.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_ordering(self) -> "ComponentThresholdOverride":
        if (
            self.degradation_threshold is not None
            and self.failure_threshold is not None
            and self.degradation_threshold > self.failure_threshold
        ):
            raise ValueError(
                f"degradation_threshold ({self.degradation_threshold}) cannot exceed "
                f"failure_threshold ({self.failure_threshold})."
            )
        return self


class DependencyGroupRuleInput(StrictModel):
    """Declarative boolean dependency group rule shared across all failure propagation models."""

    group_id: str = Field(min_length=1, max_length=80)
    consumer_id: str = Field(min_length=1, max_length=80)
    operator: DependencyGroupOperator = "AND"
    member_ids: list[str] = Field(min_length=1, max_length=200)
    minimum_required: int | None = Field(default=None, ge=1, le=200)
    quorum_size: int | None = Field(default=None, ge=1, le=200)
    standby_ids: list[str] = Field(default_factory=list, max_length=50)
    required: bool = True
    allow_degraded_member: bool = True
    weight: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_group(self) -> "DependencyGroupRuleInput":
        dedup_members = list(dict.fromkeys(self.member_ids))
        self.member_ids = dedup_members
        n = len(dedup_members)
        if self.operator == "K_OF_N":
            if self.minimum_required is None:
                raise ValueError(
                    f"Dependency group '{self.group_id}' with operator K_OF_N requires minimum_required."
                )
            if self.minimum_required > n:
                raise ValueError(
                    f"Dependency group '{self.group_id}' minimum_required ({self.minimum_required}) "
                    f"exceeds member count ({n})."
                )
        if self.operator == "QUORUM" and self.quorum_size is not None and self.quorum_size > n:
            raise ValueError(
                f"Dependency group '{self.group_id}' quorum_size ({self.quorum_size}) exceeds member count ({n})."
            )
        return self


class FailurePropagationParamsInput(StrictModel):
    """Validated model-specific parameters for failure propagation strategies."""

    # Common parameters
    max_iterations: int = Field(default=100, ge=1, le=5000)
    compatibility_mode: CompatibilityMode = "standard"
    source_degradation: float | None = Field(default=None, gt=0.0, le=1.0, allow_inf_nan=False)

    # Weighted Dependency Cascade parameters
    default_dependency_weight: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    relation_type_weights: dict[str, float] = Field(default_factory=dict, max_length=60)
    edge_weight_overrides: dict[str, float] = Field(default_factory=dict, max_length=2000)
    failure_threshold: float | None = Field(default=None, gt=0.0, le=1.0, allow_inf_nan=False)
    min_degradation_threshold: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    aggregation_method: AggregationMethod = "maximum"
    convergence_epsilon: float = Field(default=1e-4, gt=0.0, le=0.5, allow_inf_nan=False)

    # Linear Threshold Cascade parameters
    degradation_threshold: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    component_thresholds: dict[str, ComponentThresholdOverride] = Field(default_factory=dict, max_length=2000)
    weight_normalization: WeightNormalizationPolicy = "none"
    ltm_variant: LinearThresholdVariant = "extended_infrastructure"

    @field_validator("relation_type_weights", "edge_weight_overrides")
    @classmethod
    def validate_weight_maps(cls, value: dict[str, float]) -> dict[str, float]:
        cleaned: dict[str, float] = {}
        for key, raw_w in value.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError("Weight override keys must be non-empty strings.")
            cleaned[key.strip()] = _check_finite_unit_float(raw_w, f"weight[{key}]", allow_zero=True)
        return cleaned

    @model_validator(mode="after")
    def validate_thresholds(self) -> "FailurePropagationParamsInput":
        if (
            self.degradation_threshold is not None
            and self.failure_threshold is not None
            and self.degradation_threshold > self.failure_threshold
        ):
            raise ValueError(
                f"degradation_threshold ({self.degradation_threshold}) cannot exceed "
                f"failure_threshold ({self.failure_threshold})."
            )
        if (
            self.min_degradation_threshold is not None
            and self.failure_threshold is not None
            and self.min_degradation_threshold > self.failure_threshold
        ):
            raise ValueError(
                f"min_degradation_threshold ({self.min_degradation_threshold}) cannot exceed "
                f"failure_threshold ({self.failure_threshold})."
            )
        return self
