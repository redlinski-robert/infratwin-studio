"""Exact Decimal physical dimensions, unit registry, and conversion engine (INFRA-96 / SIM-SEM-09)."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
from enum import Enum
from math import isfinite

from pydantic import ConfigDict

from app.domain.semantics.domain_model import SemanticStrictModel

MAX_FINITE_MAGNITUDE = Decimal("1e30")


class QuantitySemanticError(ValueError):
    """Base controlled semantic error for quantitative values and units."""


class UnknownUnitError(QuantitySemanticError):
    """Raised when a unit symbol is not registered in the unit catalog."""


class IncompatibleUnitError(QuantitySemanticError):
    """Raised when attempting to compare, add, subtract, or convert across incompatible dimensions."""


class InvalidQuantityValueError(QuantitySemanticError):
    """Raised on NaN, Infinity, non-numeric, or boolean values."""


class QuantityDivisionByZeroError(QuantitySemanticError):
    """Raised when dividing a quantity by zero."""


class QuantityOverflowError(QuantitySemanticError):
    """Raised when a numeric value or conversion exceeds finite safety bounds."""


class PhysicalDimension(str, Enum):
    PERCENT = "percent"
    DIMENSIONLESS = "dimensionless"
    TIME = "time"
    THROUGHPUT = "throughput"
    CAPACITY = "capacity"
    POWER = "power"
    TEMPERATURE = "temperature"
    COUNT = "count"
    RATE = "rate"
    CAPACITY_RATE = "capacity_rate"
    CURRENCY = "currency"


class UnitConvention(str, Enum):
    """Explicit binary vs decimal byte convention (ADR-006 / SIM-SEM-09)."""

    STRICT_SI_IEC = "strict_si_iec"  # KB/MB/GB/TB = 1000^n; KiB/MiB/GiB/TiB = 1024^n
    BINARY_LEGACY = "binary_legacy"  # KB/MB/GB/TB = 1024^n for legacy binary-GB tools


class UnitSpec(SemanticStrictModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    symbol: str
    dimension: PhysicalDimension
    scale_to_base: Decimal
    offset_to_base: Decimal = Decimal("0")
    is_binary: bool = False
    convertible: bool = True


def to_finite_decimal(raw: Decimal | int | float | str) -> Decimal:
    """Parse a finite numeric input into an exact Decimal, rejecting bool, NaN, Inf, and overflow."""
    if isinstance(raw, bool):
        raise InvalidQuantityValueError("Boolean values are not valid quantitative numbers.")
    if isinstance(raw, float) and not isfinite(raw):
        raise InvalidQuantityValueError(f"Non-finite float value is not permitted: {raw!r}")
    try:
        dec = raw if isinstance(raw, Decimal) else Decimal(str(raw))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise InvalidQuantityValueError(f"Invalid quantitative value: {raw!r}") from exc
    if not dec.is_finite():
        raise InvalidQuantityValueError(f"Non-finite Decimal value is not permitted: {raw!r}")
    if abs(dec) > MAX_FINITE_MAGNITUDE:
        raise QuantityOverflowError(f"Value {dec} exceeds maximum finite magnitude {MAX_FINITE_MAGNITUDE}.")
    return dec


def _build_unit_table(binary_si: bool = False) -> dict[str, UnitSpec]:
    si_base = Decimal("1024") if binary_si else Decimal("1000")
    iec_base = Decimal("1024")
    return {
        # Percent
        "%": UnitSpec(symbol="%", dimension=PhysicalDimension.PERCENT, scale_to_base=Decimal("1")),
        "pct": UnitSpec(symbol="pct", dimension=PhysicalDimension.PERCENT, scale_to_base=Decimal("1")),
        # Dimensionless
        "1": UnitSpec(symbol="1", dimension=PhysicalDimension.DIMENSIONLESS, scale_to_base=Decimal("1")),
        "unit": UnitSpec(symbol="unit", dimension=PhysicalDimension.DIMENSIONLESS, scale_to_base=Decimal("1")),
        "ratio": UnitSpec(symbol="ratio", dimension=PhysicalDimension.DIMENSIONLESS, scale_to_base=Decimal("1")),
        # Time (base: ms)
        "us": UnitSpec(symbol="us", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("0.001")),
        "ms": UnitSpec(symbol="ms", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("1")),
        "s": UnitSpec(symbol="s", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("1000")),
        "min": UnitSpec(symbol="min", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("60000")),
        "h": UnitSpec(symbol="h", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("3600000")),
        "d": UnitSpec(symbol="d", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("86400000")),
        "dni": UnitSpec(symbol="dni", dimension=PhysicalDimension.TIME, scale_to_base=Decimal("86400000")),
        # Capacity (base: B)
        "B": UnitSpec(symbol="B", dimension=PhysicalDimension.CAPACITY, scale_to_base=Decimal("1")),
        "KB": UnitSpec(symbol="KB", dimension=PhysicalDimension.CAPACITY, scale_to_base=si_base, is_binary=binary_si),
        "MB": UnitSpec(symbol="MB", dimension=PhysicalDimension.CAPACITY, scale_to_base=si_base ** 2, is_binary=binary_si),
        "GB": UnitSpec(symbol="GB", dimension=PhysicalDimension.CAPACITY, scale_to_base=si_base ** 3, is_binary=binary_si),
        "TB": UnitSpec(symbol="TB", dimension=PhysicalDimension.CAPACITY, scale_to_base=si_base ** 4, is_binary=binary_si),
        "PB": UnitSpec(symbol="PB", dimension=PhysicalDimension.CAPACITY, scale_to_base=si_base ** 5, is_binary=binary_si),
        "KiB": UnitSpec(symbol="KiB", dimension=PhysicalDimension.CAPACITY, scale_to_base=iec_base, is_binary=True),
        "MiB": UnitSpec(symbol="MiB", dimension=PhysicalDimension.CAPACITY, scale_to_base=iec_base ** 2, is_binary=True),
        "GiB": UnitSpec(symbol="GiB", dimension=PhysicalDimension.CAPACITY, scale_to_base=iec_base ** 3, is_binary=True),
        "TiB": UnitSpec(symbol="TiB", dimension=PhysicalDimension.CAPACITY, scale_to_base=iec_base ** 4, is_binary=True),
        "PiB": UnitSpec(symbol="PiB", dimension=PhysicalDimension.CAPACITY, scale_to_base=iec_base ** 5, is_binary=True),
        # Throughput (base: bps)
        "bps": UnitSpec(symbol="bps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("1")),
        "Kbps": UnitSpec(symbol="Kbps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("1000")),
        "Mbps": UnitSpec(symbol="Mbps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("1000000")),
        "Gbps": UnitSpec(symbol="Gbps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("1000000000")),
        "Tbps": UnitSpec(symbol="Tbps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("1000000000000")),
        "Bps": UnitSpec(symbol="Bps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("8")),
        "KBps": UnitSpec(symbol="KBps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("8000")),
        "MBps": UnitSpec(symbol="MBps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("8000000")),
        "GBps": UnitSpec(symbol="GBps", dimension=PhysicalDimension.THROUGHPUT, scale_to_base=Decimal("8000000000")),
        # Power (base: mW)
        "mW": UnitSpec(symbol="mW", dimension=PhysicalDimension.POWER, scale_to_base=Decimal("1")),
        "W": UnitSpec(symbol="W", dimension=PhysicalDimension.POWER, scale_to_base=Decimal("1000")),
        "kW": UnitSpec(symbol="kW", dimension=PhysicalDimension.POWER, scale_to_base=Decimal("1000000")),
        "MW": UnitSpec(symbol="MW", dimension=PhysicalDimension.POWER, scale_to_base=Decimal("1000000000")),
        # Temperature (base: K)
        "K": UnitSpec(symbol="K", dimension=PhysicalDimension.TEMPERATURE, scale_to_base=Decimal("1"), offset_to_base=Decimal("0")),
        "C": UnitSpec(symbol="C", dimension=PhysicalDimension.TEMPERATURE, scale_to_base=Decimal("1"), offset_to_base=Decimal("273.15")),
        "F": UnitSpec(
            symbol="F",
            dimension=PhysicalDimension.TEMPERATURE,
            scale_to_base=Decimal("5") / Decimal("9"),
            offset_to_base=Decimal("273.15") - (Decimal("32") * Decimal("5") / Decimal("9")),
        ),
        # Count (base: 1)
        "count": UnitSpec(symbol="count", dimension=PhysicalDimension.COUNT, scale_to_base=Decimal("1")),
        "vCPU": UnitSpec(symbol="vCPU", dimension=PhysicalDimension.COUNT, scale_to_base=Decimal("1")),
        "cores": UnitSpec(symbol="cores", dimension=PhysicalDimension.COUNT, scale_to_base=Decimal("1")),
        "replicas": UnitSpec(symbol="replicas", dimension=PhysicalDimension.COUNT, scale_to_base=Decimal("1")),
        "connections": UnitSpec(symbol="connections", dimension=PhysicalDimension.COUNT, scale_to_base=Decimal("1")),
        "rek.": UnitSpec(symbol="rek.", dimension=PhysicalDimension.COUNT, scale_to_base=Decimal("1")),
        # Event/request rates (base: 1/h for exact integer scaling of /s and /h)
        "tx/h": UnitSpec(symbol="tx/h", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("1")),
        "rps": UnitSpec(symbol="rps", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        "req/s": UnitSpec(symbol="req/s", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        "ops/s": UnitSpec(symbol="ops/s", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        "msg/s": UnitSpec(symbol="msg/s", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        "qps": UnitSpec(symbol="qps", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        "EPS": UnitSpec(symbol="EPS", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        "iops": UnitSpec(symbol="iops", dimension=PhysicalDimension.RATE, scale_to_base=Decimal("3600")),
        # Storage growth rates
        "GB/mies.": UnitSpec(symbol="GB/mies.", dimension=PhysicalDimension.CAPACITY_RATE, scale_to_base=Decimal("1")),
        "TB/mies.": UnitSpec(symbol="TB/mies.", dimension=PhysicalDimension.CAPACITY_RATE, scale_to_base=si_base),
        # Currency annotations (schema recognition only; multi-currency conversion belongs to COST-01 / INFRA-77)
        "PLN": UnitSpec(symbol="PLN", dimension=PhysicalDimension.CURRENCY, scale_to_base=Decimal("1"), convertible=False),
        "PLN/h": UnitSpec(symbol="PLN/h", dimension=PhysicalDimension.CURRENCY, scale_to_base=Decimal("1"), convertible=False),
        "PLN/rek.": UnitSpec(symbol="PLN/rek.", dimension=PhysicalDimension.CURRENCY, scale_to_base=Decimal("1"), convertible=False),
    }


_UNITS_STRICT_SI_IEC: dict[str, UnitSpec] = _build_unit_table(binary_si=False)
_UNITS_BINARY_LEGACY: dict[str, UnitSpec] = _build_unit_table(binary_si=True)


def resolve_unit(
    symbol: str,
    *,
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC,
) -> UnitSpec:
    table = (
        _UNITS_BINARY_LEGACY
        if convention == UnitConvention.BINARY_LEGACY
        else _UNITS_STRICT_SI_IEC
    )
    spec = table.get(symbol)
    if spec is None:
        raise UnknownUnitError(f"Unregistered unit symbol: {symbol!r}")
    return spec


def is_known_unit(symbol: str) -> bool:
    return symbol in _UNITS_STRICT_SI_IEC


def are_units_compatible(
    unit_a: str,
    unit_b: str,
    *,
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC,
) -> bool:
    spec_a = resolve_unit(unit_a, convention=convention)
    spec_b = resolve_unit(unit_b, convention=convention)
    if spec_a.dimension != spec_b.dimension:
        return False
    if not spec_a.convertible or not spec_b.convertible:
        return spec_a.symbol == spec_b.symbol
    return True


def convert_value(
    value: Decimal | int | float | str,
    from_unit: str,
    to_unit: str,
    *,
    convention: UnitConvention = UnitConvention.STRICT_SI_IEC,
) -> Decimal:
    """Deterministically convert a finite numeric value between compatible units using exact Decimal."""
    dec = to_finite_decimal(value)
    src = resolve_unit(from_unit, convention=convention)
    dst = resolve_unit(to_unit, convention=convention)

    if src.dimension != dst.dimension:
        raise IncompatibleUnitError(
            f"Cannot convert incompatible dimensions: '{from_unit}' ({src.dimension.value}) "
            f"to '{to_unit}' ({dst.dimension.value})."
        )
    if (not src.convertible or not dst.convertible) and src.symbol != dst.symbol:
        raise IncompatibleUnitError(
            f"Unit '{from_unit}' cannot be implicitly converted to '{to_unit}'."
        )
    if src.symbol == dst.symbol:
        return dec

    # Exact temperature affine conversion to avoid repeating decimal drift on Fahrenheit
    if src.dimension == PhysicalDimension.TEMPERATURE:
        if src.symbol == "C":
            kelvin = dec + Decimal("273.15")
        elif src.symbol == "K":
            kelvin = dec
        else:  # F
            kelvin = (dec - Decimal("32")) * Decimal("5") / Decimal("9") + Decimal("273.15")

        if dst.symbol == "K":
            result = kelvin
        elif dst.symbol == "C":
            result = kelvin - Decimal("273.15")
        else:  # F
            result = (kelvin - Decimal("273.15")) * Decimal("9") / Decimal("5") + Decimal("32")
    else:
        base_val = dec * src.scale_to_base
        result = base_val / dst.scale_to_base

    if not result.is_finite() or abs(result) > MAX_FINITE_MAGNITUDE:
        raise QuantityOverflowError(
            f"Conversion of {dec} {from_unit} to {to_unit} exceeded finite magnitude limit."
        )
    return result.normalize() if result == result.to_integral_value() else result
