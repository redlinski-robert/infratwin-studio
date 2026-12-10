"""Unit and Hypothesis property-based tests for INFRA-95 (SIM-SEM-07,10,12): ComponentState, CapabilitySet, and ComponentContracts."""
from __future__ import annotations

from hypothesis import given, settings, strategies as st
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.core.config import REGISTRY_DIR
from app.domain.semantics import (
    ALL_STATE_DIMENSIONS,
    DIMENSION_ALLOWED_VALUES,
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ComponentStateValidationError,
    DataState,
    ExecutionState,
    SecurityState,
    StateDimension,
    assert_valid_component_state,
    build_initial_component_state,
    resolve_component_contract,
    validate_component_state,
)
from app.domain.validation import (
    InvalidModel,
    resolve_contract_for_component_type,
    validate_component_state_for_type,
)
from app.persistence.db import SessionLocal
from app.persistence.models import ComponentType
from app.registry.loader import _build_default_catalog, _load_yaml_components

pytestmark = [pytest.mark.contract, pytest.mark.security]


def _all_builtin_component_specs() -> list[dict]:
    builtins, _ = _build_default_catalog()
    by_key = {(t["key"], t["version"]): t for t in builtins}
    for item in _load_yaml_components(REGISTRY_DIR):
        by_key[(item["key"], int(item.get("version", 1)))] = item
    return list(by_key.values())


def test_operational_availability_and_security_compromise_are_orthogonal():
    db_contract = resolve_component_contract("postgresql", "Database")

    # Case 1: Compromised server still serving traffic
    compromised_running = build_initial_component_state(
        "uid-pg-1",
        db_contract,
        overrides={
            StateDimension.AVAILABILITY: AvailabilityState.OPERATIONAL,
            StateDimension.SECURITY: SecurityState.COMPROMISED,
        },
    )
    assert compromised_running.availability == AvailabilityState.OPERATIONAL
    assert compromised_running.security == SecurityState.COMPROMISED
    assert validate_component_state(compromised_running, db_contract) == []

    # Case 2: Clean hardware outage (unavailable yet trusted)
    outage_trusted = build_initial_component_state(
        "uid-pg-2",
        db_contract,
        overrides={
            StateDimension.AVAILABILITY: AvailabilityState.UNAVAILABLE,
            StateDimension.EXECUTION: ExecutionState.CRASHED,
            StateDimension.SECURITY: SecurityState.TRUSTED,
        },
    )
    assert outage_trusted.availability == AvailabilityState.UNAVAILABLE
    assert outage_trusted.security == SecurityState.TRUSTED
    assert validate_component_state(outage_trusted, db_contract) == []


def test_database_partial_degradation_read_available_write_unavailable():
    db_contract = resolve_component_contract("postgresql", "Database")
    for expected_cap in ("read", "write", "transaction", "replication", "backup", "restore", "authentication", "query_execution"):
        assert expected_cap in db_contract.offered_capabilities

    ro_state = build_initial_component_state(
        "uid-pg-ro",
        db_contract,
        overrides={
            StateDimension.AVAILABILITY: AvailabilityState.DEGRADED,
            StateDimension.DATA: DataState.READ_ONLY,
        },
        capability_overrides={
            "read": CapabilityStatus.AVAILABLE,
            "query_execution": CapabilityStatus.AVAILABLE,
            "write": CapabilityStatus.UNAVAILABLE,
            "transaction": CapabilityStatus.DEGRADED,
        },
    )
    assert ro_state.capabilities.is_available("read") is True
    assert ro_state.capabilities.is_available("write") is False
    assert ro_state.capabilities.get("write") == CapabilityStatus.UNAVAILABLE
    assert ro_state.capabilities.has_partial_degradation() is True
    assert ro_state.availability == AvailabilityState.DEGRADED
    assert ro_state.data == DataState.READ_ONLY
    assert validate_component_state(ro_state, db_contract) == []


def test_unsupported_dimension_and_invalid_value_rejected():
    business_contract = resolve_component_contract("customer_portal_process", "Business")
    assert StateDimension.REPLICATION not in business_contract.supported_dimensions
    assert StateDimension.EXECUTION not in business_contract.supported_dimensions

    # Initial state explicitly marks unsupported dimensions as not_applicable
    base_state = build_initial_component_state("uid-biz-1", business_contract)
    assert base_state.replication.value == "not_applicable"
    assert base_state.execution.value == "not_applicable"
    assert base_state.availability == AvailabilityState.OPERATIONAL

    # Assigning an active value to an unsupported dimension raises ComponentStateValidationError
    with pytest.raises(ComponentStateValidationError):
        build_initial_component_state(
            "uid-biz-1",
            business_contract,
            overrides={StateDimension.REPLICATION: "in_sync"},
        )

    # Assigning an undeclared capability raises ComponentStateValidationError
    with pytest.raises(ComponentStateValidationError):
        build_initial_component_state(
            "uid-biz-1",
            business_contract,
            capability_overrides={"query_execution": CapabilityStatus.AVAILABLE},
        )

    # Invalid enum value rejected by Pydantic
    with pytest.raises(ValidationError):
        ComponentState(
            component_uid="uid-biz-1",
            type_key="customer_portal_process",
            availability="on_fire",  # type: ignore[arg-type]
        )

    # Contradictory cross-dimension state rejected (crashed yet operational)
    with pytest.raises(ValidationError):
        ComponentState(
            component_uid="uid-app-1",
            type_key="web_app",
            availability=AvailabilityState.OPERATIONAL,
            execution=ExecutionState.CRASHED,
        )

    # Contradictory cross-dimension state rejected (data lost yet operational)
    with pytest.raises(ValidationError):
        ComponentState(
            component_uid="uid-db-1",
            type_key="postgresql",
            availability=AvailabilityState.OPERATIONAL,
            data=DataState.LOST,
        )


def test_all_152_builtin_component_types_resolve_valid_contracts_and_states(client):
    specs = _all_builtin_component_specs()
    assert len(specs) >= 152

    with SessionLocal() as db:
        ctypes = list(db.scalars(select(ComponentType).order_by(ComponentType.key)))
        assert len(ctypes) == len(specs)

        for ctype in ctypes:
            contract = resolve_contract_for_component_type(ctype)
            assert contract.type_key == ctype.key
            assert StateDimension.AVAILABILITY in contract.supported_dimensions
            assert len(contract.offered_capabilities) >= 1

            state = build_initial_component_state(f"uid-{ctype.key[:28]}", contract)
            # Every unsupported dimension must explicitly be not_applicable
            for dim in contract.not_applicable_dimensions():
                assert state.dimension_value(dim) == "not_applicable"
            validate_component_state_for_type(state, ctype)

        # Verify validation.py rejects illegal state via InvalidModel
        biz_type = next(c for c in ctypes if c.category == "Business")
        bad_state = ComponentState(
            component_uid="uid-bad-biz",
            type_key=biz_type.key,
            availability=AvailabilityState.OPERATIONAL,
            execution=ExecutionState.RUNNING,
        )
        with pytest.raises(InvalidModel):
            validate_component_state_for_type(bad_state, biz_type)


@settings(max_examples=80, deadline=None)
@given(
    dim=st.sampled_from(list(ALL_STATE_DIMENSIONS)),
    invalid_val=st.text(min_size=1, max_size=24).filter(
        lambda s: all(s not in vals for vals in DIMENSION_ALLOWED_VALUES.values())
    ),
)
def test_hypothesis_rejects_arbitrary_invalid_dimension_values(dim: StateDimension, invalid_val: str):
    with pytest.raises(ValidationError):
        ComponentState.model_validate(
            {
                "component_uid": "uid-hyp-1",
                "type_key": "postgresql",
                dim.value: invalid_val,
            }
        )


@settings(max_examples=80, deadline=None)
@given(
    profile_pair=st.sampled_from(
        [
            ("customer_portal_process", "Business"),
            ("nginx", "Network"),
            ("pg_role", "Blueprint Resource"),
            ("k8s_namespace", "Blueprint Resource"),
            ("web_app", "Application"),
            ("linux_server", "Compute"),
        ]
    ),
    data_strategy=st.data(),
)
def test_hypothesis_rejects_active_value_on_any_unsupported_dimension(profile_pair, data_strategy):
    type_key, category = profile_pair
    contract = resolve_component_contract(type_key, category)
    unsupported = sorted(contract.not_applicable_dimensions(), key=lambda d: d.value)
    assert unsupported, f"Expected at least one unsupported dimension for {type_key}/{category}"

    dim = data_strategy.draw(st.sampled_from(unsupported))
    active_values = sorted(v for v in DIMENSION_ALLOWED_VALUES[dim] if v != "not_applicable")
    chosen_value = data_strategy.draw(st.sampled_from(active_values))

    state = ComponentState.model_validate(
        {
            "component_uid": "uid-hyp-2",
            "type_key": type_key,
            "availability": "degraded",
            dim.value: chosen_value,
        }
    )
    with pytest.raises(ComponentStateValidationError):
        assert_valid_component_state(state, contract)


def test_capability_set_transitions_and_validation():
    caps = CapabilitySet(
        statuses={
            "read": CapabilityStatus.AVAILABLE,
            "write": CapabilityStatus.AVAILABLE,
        }
    )
    degraded = caps.with_status("write", CapabilityStatus.UNAVAILABLE)
    assert degraded.has_partial_degradation() is True
    assert degraded.active_capabilities() == {"read"}
    assert degraded.degraded_or_unavailable_capabilities() == {"write"}

    with pytest.raises(ValidationError):
        CapabilitySet(statuses={"bad cap!": CapabilityStatus.AVAILABLE})
