"""Typed QuantitativeProperty contracts, provenance metadata, and unknown-propagating QuantityValue algebra (INFRA-96 / SIM-SEM-08,09)."""
from __future__ import annotations

from decimal import Decimal
from enum import Enum
from fractions import Fraction
from typing import Literal

from pydantic import ConfigDict, Field, model_validator

from app.domain.semantics.domain_model import (
    ObservationFreshness,
    ObservationUncertainty,
    SafeShortStr,
    SemanticStrictModel,
    VerificationStatus,
)
from app.domain.semantics.units import (
    MAX_FINITE_MAGNITUDE,
    IncompatibleUnitError,
    InvalidQuantityValueError,
    PhysicalDimension,
    QuantityDivisionByZeroError,
    QuantityOverflowError,
    UnitConvention,
    are_units_compatible,
    convert_value,
    resolve_unit,
    to_finite_decimal,
)
from app.domain.semantics.unknown_logic import TriState


class ValueOrigin(str, Enum):
    MEASURED = "measured"
    DECLARED = "declared"
    ESTIMATED = "estimated"
    COMPUTED = "computed"


class ValueProvenance(str, Enum):
    """Source category of an effective component value (INFRA-395)."""

    VENDOR_DEFAULT = "vendor_default"
    TEMPLATE_DEFAULT = "template_default"
    USER_DEFINED = "user_defined"
    DISCOVERED = "discovered"
    ESTIMATED = "estimated"
    UNKNOWN = "unknown"


_METHODS_BY_PROVENANCE = {
    ValueProvenance.VENDOR_DEFAULT: (ValueOrigin.DECLARED,),
    ValueProvenance.TEMPLATE_DEFAULT: (ValueOrigin.DECLARED,),
    ValueProvenance.USER_DEFINED: (ValueOrigin.DECLARED,),
    ValueProvenance.DISCOVERED: (ValueOrigin.MEASURED, ValueOrigin.DECLARED),
    ValueProvenance.ESTIMATED: (ValueOrigin.ESTIMATED, ValueOrigin.COMPUTED),
}


class QuantityProvenance(SemanticStrictModel):
    """Provenance, freshness, and uncertainty metadata attached to a quantitative property."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    source: ValueOrigin = ValueOrigin.DECLARED
    freshness: ObservationFreshness = Field(default_factory=ObservationFreshness)
    uncertainty: ObservationUncertainty = Field(default_factory=ObservationUncertainty)
    collector: SafeShortStr = "manual"


class QuantityValue(SemanticStrictModel):
    """Exact Decimal quantity with physical unit and explicit unknown (`None`) propagation.

    Hard invariants (SIM-SEM-08/09):
    - `value=None` represents `unknown` and is NEVER automatically replaced with `0`.
    - Mixing incompatible dimensions raises `IncompatibleUnitError`.
    - `NaN`, `Infinity`, overflow, and division by zero raise controlled semantic errors.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    value: Decimal | None = None
    unit: str = Field(min_length=1, max_length=32)
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC

    @model_validator(mode="before")
    @classmethod
    def coerce_numeric_value(cls, data):
        if isinstance(data, dict) and data.get("value") is not None:
            data = dict(data)
            data["value"] = to_finite_decimal(data["value"])
        return data

    @model_validator(mode="after")
    def validate_unit_and_value(self) -> "QuantityValue":
        resolve_unit(self.unit, convention=self.convention)
        if self.value is not None:
            to_finite_decimal(self.value)
        return self

    @classmethod
    def known(
        cls,
        value: Decimal | int | float | str,
        unit: str,
        *,
        convention: UnitConvention = UnitConvention.STRICT_SI_IEC,
    ) -> "QuantityValue":
        resolve_unit(unit, convention=convention)
        return cls(value=to_finite_decimal(value), unit=unit, convention=convention)

    @classmethod
    def unknown(
        cls,
        unit: str,
        *,
        convention: UnitConvention = UnitConvention.STRICT_SI_IEC,
    ) -> "QuantityValue":
        resolve_unit(unit, convention=convention)
        return cls(value=None, unit=unit, convention=convention)

    @property
    def is_unknown(self) -> bool:
        return self.value is None

    @property
    def dimension(self) -> PhysicalDimension:
        return resolve_unit(self.unit, convention=self.convention).dimension

    def convert_to(self, target_unit: str) -> "QuantityValue":
        # Validate dimension compatibility even when value is unknown
        if not are_units_compatible(self.unit, target_unit, convention=self.convention):
            dst_dim = resolve_unit(target_unit, convention=self.convention).dimension
            raise IncompatibleUnitError(
                f"Cannot convert incompatible units '{self.unit}' ({self.dimension.value}) "
                f"and '{target_unit}' ({dst_dim.value})."
            )
        if self.value is None:
            return QuantityValue(value=None, unit=target_unit, convention=self.convention)
        converted = convert_value(self.value, self.unit, target_unit, convention=self.convention)
        return QuantityValue(value=converted, unit=target_unit, convention=self.convention)

    def _align(self, other: "QuantityValue") -> tuple[Decimal | None, Decimal | None]:
        if not isinstance(other, QuantityValue):
            raise InvalidQuantityValueError("Operation requires another QuantityValue.")
        if self.convention != other.convention:
            raise IncompatibleUnitError(
                f"Cannot combine quantities with mismatched conventions: "
                f"{self.convention.value} vs {other.convention.value}."
            )
        if not are_units_compatible(self.unit, other.unit, convention=self.convention):
            raise IncompatibleUnitError(
                f"Incompatible units: '{self.unit}' ({self.dimension.value}) vs "
                f"'{other.unit}' ({other.dimension.value})."
            )
        if self.value is None or other.value is None:
            return self.value, other.value
        other_in_self = convert_value(other.value, other.unit, self.unit, convention=self.convention)
        return self.value, other_in_self

    def add(self, other: "QuantityValue") -> "QuantityValue":
        if self.dimension == PhysicalDimension.TEMPERATURE:
            raise IncompatibleUnitError("Adding two absolute temperatures is physically invalid.")
        lhs, rhs = self._align(other)
        if lhs is None or rhs is None:
            return QuantityValue.unknown(self.unit, convention=self.convention)
        res = lhs + rhs
        if abs(res) > MAX_FINITE_MAGNITUDE:
            raise QuantityOverflowError(f"Quantity addition overflow: {res}")
        return QuantityValue(value=res, unit=self.unit, convention=self.convention)

    def sub(self, other: "QuantityValue") -> "QuantityValue":
        lhs, rhs = self._align(other)
        if lhs is None or rhs is None:
            return QuantityValue.unknown(self.unit, convention=self.convention)
        res = lhs - rhs
        if abs(res) > MAX_FINITE_MAGNITUDE:
            raise QuantityOverflowError(f"Quantity subtraction overflow: {res}")
        return QuantityValue(value=res, unit=self.unit, convention=self.convention)

    def scale(self, factor: Decimal | int | float | str) -> "QuantityValue":
        dec_factor = to_finite_decimal(factor)
        if self.value is None:
            return QuantityValue.unknown(self.unit, convention=self.convention)
        res = self.value * dec_factor
        if abs(res) > MAX_FINITE_MAGNITUDE:
            raise QuantityOverflowError(f"Quantity scaling overflow: {res}")
        return QuantityValue(value=res, unit=self.unit, convention=self.convention)

    def divide_by_scalar(self, divisor: Decimal | int | float | str) -> "QuantityValue":
        dec_div = to_finite_decimal(divisor)
        if dec_div == 0:
            raise QuantityDivisionByZeroError("Division by zero is not permitted.")
        if self.value is None:
            return QuantityValue.unknown(self.unit, convention=self.convention)
        res = self.value / dec_div
        if not res.is_finite() or abs(res) > MAX_FINITE_MAGNITUDE:
            raise QuantityOverflowError(f"Quantity division overflow: {res}")
        return QuantityValue(value=res, unit=self.unit, convention=self.convention)

    def ratio_to(self, other: "QuantityValue") -> "QuantityValue":
        lhs, rhs = self._align(other)
        if rhs is not None and rhs == 0:
            raise QuantityDivisionByZeroError("Cannot compute ratio with zero denominator.")
        if lhs is None or rhs is None:
            return QuantityValue.unknown("ratio", convention=self.convention)
        res = lhs / rhs
        if not res.is_finite() or abs(res) > MAX_FINITE_MAGNITUDE:
            raise QuantityOverflowError(f"Quantity ratio overflow: {res}")
        return QuantityValue(value=res, unit="ratio", convention=self.convention)

    def _exact_base_fraction(self) -> Fraction | None:
        if self.value is None:
            return None
        spec = resolve_unit(self.unit, convention=self.convention)
        val = Fraction(self.value)
        if spec.dimension == PhysicalDimension.TEMPERATURE:
            if spec.symbol == "C":
                return val + Fraction(27315, 100)
            if spec.symbol == "K":
                return val
            return (val - 32) * Fraction(5, 9) + Fraction(27315, 100)
        return val * Fraction(spec.scale_to_base)

    def compare(
        self,
        other: "QuantityValue",
        op: Literal["==", "!=", "<", "<=", ">", ">="],
    ) -> TriState:
        """Compare two compatible quantities using exact rational base values and 3VL (unknown yields TriState.UNKNOWN)."""
        if not isinstance(other, QuantityValue):
            raise InvalidQuantityValueError("Operation requires another QuantityValue.")
        if self.convention != other.convention:
            raise IncompatibleUnitError(
                f"Cannot compare quantities with mismatched conventions: "
                f"{self.convention.value} vs {other.convention.value}."
            )
        if not are_units_compatible(self.unit, other.unit, convention=self.convention):
            raise IncompatibleUnitError(
                f"Incompatible units: '{self.unit}' ({self.dimension.value}) vs "
                f"'{other.unit}' ({other.dimension.value})."
            )
        lhs = self._exact_base_fraction()
        rhs = other._exact_base_fraction()
        if lhs is None or rhs is None:
            return TriState.UNKNOWN
        if op == "==":
            return TriState.TRUE if lhs == rhs else TriState.FALSE
        if op == "!=":
            return TriState.TRUE if lhs != rhs else TriState.FALSE
        if op == "<":
            return TriState.TRUE if lhs < rhs else TriState.FALSE
        if op == "<=":
            return TriState.TRUE if lhs <= rhs else TriState.FALSE
        if op == ">":
            return TriState.TRUE if lhs > rhs else TriState.FALSE
        if op == ">=":
            return TriState.TRUE if lhs >= rhs else TriState.FALSE
        raise InvalidQuantityValueError(f"Unsupported comparison operator: {op!r}")

    def __add__(self, other: "QuantityValue") -> "QuantityValue":
        return self.add(other)

    def __sub__(self, other: "QuantityValue") -> "QuantityValue":
        return self.sub(other)


class EffectiveQuantity(SemanticStrictModel):
    """Read representation of a selected quantity and its provenance."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    quantity: QuantityValue
    category: ValueProvenance | None
    provenance: QuantityProvenance | None
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED

    @model_validator(mode="after")
    def validate_provenance(self) -> "EffectiveQuantity":
        if self.quantity.is_unknown:
            if (
                self.category is not ValueProvenance.UNKNOWN
                or self.provenance is not None
                or self.verification_status is not VerificationStatus.UNVERIFIED
            ):
                raise ValueError(
                    "A missing quantity requires the unknown category, no acquisition metadata, and unverified status."
                )
            return self

        if self.category is ValueProvenance.UNKNOWN or self.provenance is None:
            raise ValueError("A known quantity requires acquisition metadata and cannot have the unknown category.")
        if self.category is not None and self.provenance.source not in _METHODS_BY_PROVENANCE[self.category]:
            raise ValueError(
                f"Acquisition method '{self.provenance.source.value}' is incompatible with '{self.category.value}'."
            )
        if (
            self.category is ValueProvenance.TEMPLATE_DEFAULT
            and self.verification_status is not VerificationStatus.UNVERIFIED
        ):
            raise ValueError("A template default must be unverified as a value of actual infrastructure.")
        if (
            self.category in (ValueProvenance.VENDOR_DEFAULT, ValueProvenance.ESTIMATED)
            and self.verification_status in (VerificationStatus.VERIFIED, VerificationStatus.CORROBORATED)
        ):
            raise ValueError(
                f"A {self.category.value} value cannot be marked '{self.verification_status.value}' "
                "as a verified observation of actual infrastructure."
            )
        return self


class QuantitativeProperty(SemanticStrictModel):
    """Typed quantitative infrastructure property contract with provenance and range validation (SIM-SEM-08)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    property_id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    data_type: Literal["integer", "decimal", "float"] = "decimal"
    dimension: PhysicalDimension
    unit: str = Field(min_length=1, max_length=32)
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC

    min_value: Decimal | None = None
    max_value: Decimal | None = None
    default_value: Decimal | None = None
    value: Decimal | None = None

    provenance: QuantityProvenance = Field(default_factory=QuantityProvenance)

    @model_validator(mode="before")
    @classmethod
    def coerce_decimals(cls, data):
        if isinstance(data, dict):
            data = dict(data)
            for key in ("min_value", "max_value", "default_value", "value"):
                if data.get(key) is not None:
                    data[key] = to_finite_decimal(data[key])
        return data

    @model_validator(mode="after")
    def validate_property_contract(self) -> "QuantitativeProperty":
        spec = resolve_unit(self.unit, convention=self.convention)
        if spec.dimension != self.dimension:
            raise IncompatibleUnitError(
                f"Unit '{self.unit}' belongs to dimension '{spec.dimension.value}', "
                f"expected '{self.dimension.value}' for property '{self.property_id}'."
            )
        if self.min_value is not None and self.max_value is not None and self.min_value > self.max_value:
            raise InvalidQuantityValueError("min_value cannot exceed max_value.")

        for label, num in (("default_value", self.default_value), ("value", self.value)):
            if num is None:
                continue
            if self.data_type == "integer" and num != num.to_integral_value():
                raise InvalidQuantityValueError(
                    f"Property '{self.property_id}' expects an integer value for {label}, got {num}."
                )
            if self.min_value is not None and num < self.min_value:
                raise InvalidQuantityValueError(
                    f"Property '{self.property_id}' {label}={num} is below minimum {self.min_value}."
                )
            if self.max_value is not None and num > self.max_value:
                raise InvalidQuantityValueError(
                    f"Property '{self.property_id}' {label}={num} exceeds maximum {self.max_value}."
                )
        return self

    def to_quantity(self) -> QuantityValue:
        """Convert property value to QuantityValue, preserving None as unknown (never substituting default or 0)."""
        return QuantityValue(value=self.value, unit=self.unit, convention=self.convention)

    def describe_effective_value(
        self,
        category: ValueProvenance | None = None,
        *,
        verification_status: VerificationStatus = VerificationStatus.UNVERIFIED,
    ) -> EffectiveQuantity:
        """Describe the selected value using an explicit category when one is available."""
        quantity = self.to_quantity()
        if quantity.is_unknown and category is None:
            category = ValueProvenance.UNKNOWN
        return EffectiveQuantity(
            quantity=quantity,
            category=category,
            provenance=None if quantity.is_unknown else self.provenance.model_copy(deep=True),
            verification_status=verification_status,
        )

    def with_value(
        self,
        new_value: Decimal | int | float | str | None,
        *,
        provenance: QuantityProvenance | None = None,
    ) -> "QuantitativeProperty":
        coerced = None if new_value is None else to_finite_decimal(new_value)
        if coerced is not None:
            if self.data_type == "integer" and coerced != coerced.to_integral_value():
                raise InvalidQuantityValueError(
                    f"Property '{self.property_id}' expects an integer value, got {coerced}."
                )
            if self.min_value is not None and coerced < self.min_value:
                raise InvalidQuantityValueError(
                    f"Property '{self.property_id}' value={coerced} is below minimum {self.min_value}."
                )
            if self.max_value is not None and coerced > self.max_value:
                raise InvalidQuantityValueError(
                    f"Property '{self.property_id}' value={coerced} exceeds maximum {self.max_value}."
                )
        return QuantitativeProperty(
            property_id=self.property_id,
            data_type=self.data_type,
            dimension=self.dimension,
            unit=self.unit,
            convention=self.convention,
            min_value=self.min_value,
            max_value=self.max_value,
            default_value=self.default_value,
            value=coerced,
            provenance=provenance or self.provenance,
        )


STANDARD_QUANTITATIVE_PROPERTIES: dict[str, QuantitativeProperty] = {
    "cpu_cores": QuantitativeProperty(
        property_id="cpu_cores", data_type="integer", dimension=PhysicalDimension.COUNT, unit="vCPU", min_value=Decimal("0")
    ),
    "memory_gb": QuantitativeProperty(
        property_id="memory_gb", data_type="decimal", dimension=PhysicalDimension.CAPACITY, unit="GB", min_value=Decimal("0")
    ),
    "storage_gb": QuantitativeProperty(
        property_id="storage_gb", data_type="decimal", dimension=PhysicalDimension.CAPACITY, unit="GB", min_value=Decimal("0")
    ),
    "data_size_gb": QuantitativeProperty(
        property_id="data_size_gb", data_type="decimal", dimension=PhysicalDimension.CAPACITY, unit="GB", min_value=Decimal("0")
    ),
    "bandwidth_mbps": QuantitativeProperty(
        property_id="bandwidth_mbps", data_type="decimal", dimension=PhysicalDimension.THROUGHPUT, unit="Mbps", min_value=Decimal("0")
    ),
    "latency_ms": QuantitativeProperty(
        property_id="latency_ms", data_type="decimal", dimension=PhysicalDimension.TIME, unit="ms", min_value=Decimal("0")
    ),
    "packet_loss_pct": QuantitativeProperty(
        property_id="packet_loss_pct", data_type="decimal", dimension=PhysicalDimension.PERCENT, unit="%", min_value=Decimal("0"), max_value=Decimal("100")
    ),
    "throughput_rps": QuantitativeProperty(
        property_id="throughput_rps", data_type="decimal", dimension=PhysicalDimension.RATE, unit="req/s", min_value=Decimal("0")
    ),
    "connections": QuantitativeProperty(
        property_id="connections", data_type="integer", dimension=PhysicalDimension.COUNT, unit="connections", min_value=Decimal("0")
    ),
    "rps": QuantitativeProperty(
        property_id="rps", data_type="decimal", dimension=PhysicalDimension.RATE, unit="rps", min_value=Decimal("0")
    ),
    "error_rate_pct": QuantitativeProperty(
        property_id="error_rate_pct", data_type="decimal", dimension=PhysicalDimension.PERCENT, unit="%", min_value=Decimal("0"), max_value=Decimal("100")
    ),
    "queue_length": QuantitativeProperty(
        property_id="queue_length", data_type="integer", dimension=PhysicalDimension.COUNT, unit="count", min_value=Decimal("0")
    ),
    "replication_lag_ms": QuantitativeProperty(
        property_id="replication_lag_ms", data_type="decimal", dimension=PhysicalDimension.TIME, unit="ms", min_value=Decimal("0")
    ),
    "replica_count": QuantitativeProperty(
        property_id="replica_count", data_type="integer", dimension=PhysicalDimension.COUNT, unit="replicas", min_value=Decimal("0")
    ),
    "power_w": QuantitativeProperty(
        property_id="power_w", data_type="decimal", dimension=PhysicalDimension.POWER, unit="W", min_value=Decimal("0")
    ),
    "temperature_c": QuantitativeProperty(
        property_id="temperature_c", data_type="decimal", dimension=PhysicalDimension.TEMPERATURE, unit="C", min_value=Decimal("-273.15")
    ),
    "rpo_minutes": QuantitativeProperty(
        property_id="rpo_minutes", data_type="decimal", dimension=PhysicalDimension.TIME, unit="min", min_value=Decimal("0")
    ),
    "rto_minutes": QuantitativeProperty(
        property_id="rto_minutes", data_type="decimal", dimension=PhysicalDimension.TIME, unit="min", min_value=Decimal("0")
    ),
    "downtime_hours": QuantitativeProperty(
        property_id="downtime_hours", data_type="decimal", dimension=PhysicalDimension.TIME, unit="h", min_value=Decimal("0")
    ),
}
