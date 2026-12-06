"""Unit and Hypothesis property-based tests for INFRA-96 (SIM-SEM-08,09): QuantitativeProperty, provenance, and exact Decimal unit conversions."""
from __future__ import annotations

from decimal import Decimal
from hypothesis import given, settings, strategies as st
from pydantic import ValidationError
import pytest

from app.core.config import REGISTRY_DIR
from app.domain.schemas import TypeInput
from app.domain.semantics import (
    STANDARD_QUANTITATIVE_PROPERTIES,
    EffectiveQuantity,
    FreshnessStatus,
    IncompatibleUnitError,
    InvalidQuantityValueError,
    ObservationFreshness,
    ObservationUncertainty,
    PhysicalDimension,
    QuantitativeProperty,
    QuantityDivisionByZeroError,
    QuantityOverflowError,
    QuantityProvenance,
    QuantityValue,
    TriState,
    UncertaintyLevel,
    UnitConvention,
    UnknownUnitError,
    ValueOrigin,
    ValueProvenance,
    VerificationStatus,
    convert_value,
    is_known_unit,
)
from app.domain.validation import InvalidModel, validate_custom_type
from app.registry.loader import _build_default_catalog, _load_yaml_components

pytestmark = [pytest.mark.contract, pytest.mark.security]


def test_exact_boundary_conversions_across_dimensions():
    # Time boundaries
    assert convert_value(60000, "ms", "min") == Decimal("1")
    assert convert_value(1, "h", "s") == Decimal("3600")
    assert QuantityValue.known(60000, "ms").compare(QuantityValue.known(1, "min"), "==") == TriState.TRUE

    # Strict SI vs IEC capacity boundaries (ADR-006 default)
    assert convert_value(1000, "MB", "GB") == Decimal("1")
    assert convert_value(1024, "MiB", "GiB") == Decimal("1")
    assert QuantityValue.known(1024, "MiB").compare(QuantityValue.known(1, "GiB"), "==") == TriState.TRUE

    # Explicit binary-legacy convention (1024 MB == 1 GB)
    q_mb = QuantityValue.known(1024, "MB", convention=UnitConvention.BINARY_LEGACY)
    q_gb = QuantityValue.known(1, "GB", convention=UnitConvention.BINARY_LEGACY)
    assert q_mb.compare(q_gb, "==") == TriState.TRUE
    assert convert_value(1024, "MB", "GB", convention=UnitConvention.BINARY_LEGACY) == Decimal("1")

    # Throughput, power, temperature
    assert convert_value(1000, "Mbps", "Gbps") == Decimal("1")
    assert convert_value(1000, "W", "kW") == Decimal("1")
    assert convert_value(0, "C", "K") == Decimal("273.15")
    assert convert_value(0, "C", "F") == Decimal("32")
    assert convert_value(212, "F", "C") == Decimal("100")


def test_incompatible_units_always_raise_validation_error():
    ms_val = QuantityValue.known(50, "ms")
    gb_val = QuantityValue.known(16, "GB")
    pct_val = QuantityValue.known(95, "%")
    mbps_val = QuantityValue.known(1000, "Mbps")

    with pytest.raises(IncompatibleUnitError):
        _ = ms_val + gb_val
    with pytest.raises(IncompatibleUnitError):
        _ = pct_val + mbps_val
    with pytest.raises(IncompatibleUnitError):
        ms_val.compare(gb_val, "==")
    with pytest.raises(IncompatibleUnitError):
        pct_val.compare(mbps_val, "<")
    with pytest.raises(IncompatibleUnitError):
        convert_value(10, "W", "C")
    with pytest.raises(UnknownUnitError):
        QuantityValue.known(10, "parsecs")


def test_unknown_never_substitutes_zero_and_arithmetic_guards_catch_nan_inf_div_zero_overflow():
    unk_ms = QuantityValue.unknown("ms")
    known_ms = QuantityValue.known(100, "ms")

    # Hard rule: unknown propagates indeterminacy instead of silent 0
    assert unk_ms.is_unknown is True
    assert (unk_ms + known_ms).is_unknown is True
    assert (known_ms - unk_ms).is_unknown is True
    assert unk_ms.scale(2).is_unknown is True
    assert unk_ms.convert_to("s").is_unknown is True
    assert unk_ms.compare(QuantityValue.known(0, "ms"), "==") == TriState.UNKNOWN
    assert unk_ms.compare(known_ms, "<") == TriState.UNKNOWN

    # NaN / Inf / bool rejected
    for bad in (float("nan"), float("inf"), float("-inf"), Decimal("NaN"), Decimal("Infinity"), True):
        with pytest.raises(InvalidQuantityValueError):
            QuantityValue.known(bad, "ms")

    # Division by zero raises controlled semantic error
    with pytest.raises(QuantityDivisionByZeroError):
        known_ms.divide_by_scalar(0)
    with pytest.raises(QuantityDivisionByZeroError):
        known_ms.ratio_to(QuantityValue.known(0, "ms"))

    # Overflow raises controlled semantic error
    with pytest.raises(QuantityOverflowError):
        QuantityValue.known(Decimal("1e31"), "ms")


def test_quantitative_property_contract_provenance_and_registry_x_units():
    assert len(STANDARD_QUANTITATIVE_PROPERTIES) == 19

    # Missing value remains unknown even when default_value is declared
    prop = QuantitativeProperty(
        property_id="rpo_minutes",
        data_type="decimal",
        dimension=PhysicalDimension.TIME,
        unit="min",
        min_value=Decimal("0"),
        default_value=Decimal("15"),
        value=None,
        provenance=QuantityProvenance(
            source=ValueOrigin.ESTIMATED,
            freshness=ObservationFreshness(ttl_seconds=3600, status=FreshnessStatus.FRESH),
            uncertainty=ObservationUncertainty(level=UncertaintyLevel.MEDIUM, confidence=0.6),
            collector="dr_audit",
        ),
    )
    assert prop.to_quantity().is_unknown is True
    assert prop.provenance.source == ValueOrigin.ESTIMATED

    # Filled value respects bounds and data_type
    filled = prop.with_value("5")
    assert filled.to_quantity().value == Decimal("5")
    with pytest.raises(InvalidQuantityValueError):
        prop.with_value("-1")

    # Integer property rejects fractional values
    cpu_prop = STANDARD_QUANTITATIVE_PROPERTIES["cpu_cores"]
    with pytest.raises(InvalidQuantityValueError):
        cpu_prop.with_value("2.5")

    # All built-in x-unit annotations across 152 components and 26 relationships are registered
    builtins, rels = _build_default_catalog()
    yaml_comps = _load_yaml_components(REGISTRY_DIR)
    for item in [*builtins, *yaml_comps]:
        for fname, fdef in (item.get("schema") or {}).get("properties", {}).items():
            unit = fdef.get("x-unit")
            if unit is not None:
                assert is_known_unit(unit), f"Unregistered x-unit {unit!r} on {item['key']}.{fname}"
    for rkey, rschema in rels.items():
        for fname, fdef in rschema.get("properties", {}).items():
            unit = fdef.get("x-unit")
            if unit is not None:
                assert is_known_unit(unit), f"Unregistered x-unit {unit!r} on rel {rkey}.{fname}"

    # validate_custom_type rejects unregistered x-unit
    bad_custom_type = TypeInput(
        key="custom_sensor",
        version=1,
        label="Custom Sensor",
        category="Compute",
        schema={
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "flux": {"type": "number", "minimum": 0, "x-unit": "gigawatts_bogus"},
            },
        },
    )
    with pytest.raises(InvalidModel):
        validate_custom_type(bad_custom_type)


@pytest.mark.parametrize(
    ("category", "method", "status"),
    [
        (ValueProvenance.VENDOR_DEFAULT, ValueOrigin.DECLARED, VerificationStatus.UNVERIFIED),
        (ValueProvenance.TEMPLATE_DEFAULT, ValueOrigin.DECLARED, VerificationStatus.UNVERIFIED),
        (ValueProvenance.USER_DEFINED, ValueOrigin.DECLARED, VerificationStatus.DECLARED),
        (ValueProvenance.DISCOVERED, ValueOrigin.MEASURED, VerificationStatus.VERIFIED),
        (ValueProvenance.DISCOVERED, ValueOrigin.DECLARED, VerificationStatus.CORROBORATED),
        (ValueProvenance.ESTIMATED, ValueOrigin.ESTIMATED, VerificationStatus.UNVERIFIED),
        (ValueProvenance.ESTIMATED, ValueOrigin.COMPUTED, VerificationStatus.UNVERIFIED),
    ],
)
def test_effective_quantity_preserves_category_method_and_observation_metadata(category, method, status):
    property_value = STANDARD_QUANTITATIVE_PROPERTIES["rpo_minutes"].with_value(
        "5",
        provenance=QuantityProvenance(
            source=method,
            collector="backup_audit",
            freshness=ObservationFreshness(ttl_seconds=60, status=FreshnessStatus.STALE),
            uncertainty=ObservationUncertainty(level=UncertaintyLevel.MEDIUM, confidence=0.6),
        ),
    )

    effective = property_value.describe_effective_value(category, verification_status=status)

    assert effective.category is category
    assert effective.quantity == QuantityValue.known("5", "min")
    assert effective.verification_status is status
    assert effective.provenance == property_value.provenance
    assert effective.provenance.freshness is not property_value.provenance.freshness
    assert EffectiveQuantity.model_validate_json(effective.model_dump_json()) == effective


def test_effective_quantity_preserves_unknown_and_explicit_zero():
    property_value = QuantitativeProperty(
        property_id="rpo_minutes",
        dimension=PhysicalDimension.TIME,
        unit="min",
        default_value=Decimal("15"),
    )

    missing = property_value.describe_effective_value()

    assert missing.category is ValueProvenance.UNKNOWN
    assert missing.quantity.value is None
    assert missing.provenance is None
    assert property_value.describe_effective_value(ValueProvenance.UNKNOWN) == missing
    with pytest.raises(ValidationError, match="missing quantity"):
        property_value.describe_effective_value(ValueProvenance.TEMPLATE_DEFAULT)
    for bad_status in (
        VerificationStatus.DECLARED,
        VerificationStatus.CORROBORATED,
        VerificationStatus.VERIFIED,
    ):
        with pytest.raises(ValidationError, match="unverified status"):
            property_value.describe_effective_value(verification_status=bad_status)
        with pytest.raises(ValidationError, match="unverified status"):
            EffectiveQuantity(
                quantity=QuantityValue.unknown("min"),
                category=ValueProvenance.UNKNOWN,
                provenance=None,
                verification_status=bad_status,
            )

    zero = property_value.with_value(0)
    assert zero.describe_effective_value(ValueProvenance.USER_DEFINED).quantity.value == Decimal("0")
    with pytest.raises(ValidationError, match="known quantity"):
        zero.describe_effective_value(ValueProvenance.UNKNOWN)


def test_effective_quantity_rejects_template_verification_and_incompatible_acquisition():
    property_value = STANDARD_QUANTITATIVE_PROPERTIES["rpo_minutes"].with_value("5")

    with pytest.raises(ValidationError, match="template default must be unverified"):
        property_value.describe_effective_value(
            ValueProvenance.TEMPLATE_DEFAULT, verification_status=VerificationStatus.VERIFIED
        )

    for forbidden_status in (VerificationStatus.VERIFIED, VerificationStatus.CORROBORATED):
        with pytest.raises(ValidationError, match="vendor_default value cannot be marked"):
            property_value.describe_effective_value(
                ValueProvenance.VENDOR_DEFAULT, verification_status=forbidden_status
            )

    estimated_prop = STANDARD_QUANTITATIVE_PROPERTIES["rpo_minutes"].with_value(
        "5", provenance=QuantityProvenance(source=ValueOrigin.ESTIMATED)
    )
    for forbidden_status in (VerificationStatus.VERIFIED, VerificationStatus.CORROBORATED):
        with pytest.raises(ValidationError, match="estimated value cannot be marked"):
            estimated_prop.describe_effective_value(
                ValueProvenance.ESTIMATED, verification_status=forbidden_status
            )

    assert (
        property_value.describe_effective_value(
            ValueProvenance.VENDOR_DEFAULT, verification_status=VerificationStatus.DECLARED
        ).verification_status
        is VerificationStatus.DECLARED
    )

    with pytest.raises(ValidationError, match="incompatible with 'estimated'"):
        property_value.describe_effective_value(ValueProvenance.ESTIMATED)


def test_legacy_quantitative_json_keeps_its_shape_and_does_not_infer_category():
    legacy = QuantitativeProperty.model_validate_json(
        '{"property_id":"rpo_minutes","dimension":"time","unit":"min",'
        '"value":"5","provenance":{"source":"computed","collector":"simulator"}}'
    )
    serialized = legacy.model_dump_json()

    effective = legacy.describe_effective_value()

    assert effective.category is None
    assert effective.provenance.source is ValueOrigin.COMPUTED
    assert effective.verification_status is VerificationStatus.UNVERIFIED
    assert legacy.model_dump_json() == serialized
    assert set(legacy.model_dump()) == {
        "property_id", "data_type", "dimension", "unit", "convention",
        "min_value", "max_value", "default_value", "value", "provenance",
    }
    assert QuantitativeProperty.model_validate_json(serialized) == legacy


@settings(max_examples=80, deadline=None)
@given(
    amount=st.integers(min_value=0, max_value=10_000_000),
    pair=st.sampled_from(
        [
            ("ms", "s"),
            ("B", "KB"),
            ("MB", "GB"),
            ("KiB", "MiB"),
            ("MiB", "GiB"),
            ("bps", "Mbps"),
            ("Mbps", "Gbps"),
            ("mW", "W"),
            ("W", "kW"),
        ]
    ),
)
def test_hypothesis_roundtrip_conversion_is_exact(amount: int, pair: tuple[str, str]):
    u1, u2 = pair
    forward = convert_value(amount, u1, u2)
    backward = convert_value(forward, u2, u1)
    assert backward == Decimal(amount)


@settings(max_examples=80, deadline=None)
@given(
    minutes=st.integers(min_value=0, max_value=100_000),
)
def test_hypothesis_time_boundary_comparisons_are_exact(minutes: int):
    # Exact rational comparison holds without repeating-decimal drift
    assert QuantityValue.known(minutes * 60_000, "ms").compare(QuantityValue.known(minutes, "min"), "==") == TriState.TRUE
    assert QuantityValue.known(minutes * 60, "s").compare(QuantityValue.known(minutes, "min"), "==") == TriState.TRUE
    assert convert_value(minutes * 60_000, "ms", "min") == Decimal(minutes)


@settings(max_examples=80, deadline=None)
@given(
    amount_a=st.integers(min_value=0, max_value=10_000),
    amount_b=st.integers(min_value=0, max_value=10_000),
    pair=st.sampled_from(
        [
            ("ms", "GB"),
            ("%", "Mbps"),
            ("W", "C"),
            ("GiB", "min"),
            ("req/s", "MB"),
            ("count", "kW"),
        ]
    ),
)
def test_hypothesis_incompatible_dimensions_always_rejected(
    amount_a: int, amount_b: int, pair: tuple[str, str]
):
    qa = QuantityValue.known(amount_a, pair[0])
    qb = QuantityValue.known(amount_b, pair[1])
    with pytest.raises(IncompatibleUnitError):
        qa.add(qb)
    with pytest.raises(IncompatibleUnitError):
        qa.compare(qb, "==")
