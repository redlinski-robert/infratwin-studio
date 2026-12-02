"""Property-based tests (Hypothesis) verifying core domain invariants independently of fixed fixtures."""
from __future__ import annotations

from hypothesis import HealthCheck, given, settings, strategies as st
import pytest

from app.core.secrets import redact_secrets
from app.domain.analysis import analyze
from app.domain.schemas import Edge, Model, Node, Position
from app.domain.serialization import model_to_yaml, yaml_to_model
from app.domain.validation import InvalidModel, validate_model
from app.persistence.db import SessionLocal


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    count=st.integers(min_value=0, max_value=8),
    cpu_values=st.lists(st.integers(min_value=1, max_value=64), min_size=8, max_size=8),
    costs=st.lists(st.floats(min_value=0, max_value=50000, allow_nan=False, allow_infinity=False), min_size=8, max_size=8),
)
def test_property_yaml_roundtrip_preserves_structure(count, cpu_values, costs):
    nodes = [
        Node(
            id=f"node-{i}",
            name=f"svc-{i}",
            type_key="fastapi",
            type_version=1,
            properties={
                "cpu_cores": cpu_values[i],
                "monthly_cost_pln": round(costs[i], 2),
            },
            layout=Position(x=float(i * 120), y=40.0),
        )
        for i in range(count)
    ]
    edges = [
        Edge(
            id=f"e-{i}",
            source=f"node-{i}",
            target=f"node-{i + 1}",
            type_key="REQUIRES",
            properties={"port": 8000 + i},
        )
        for i in range(max(0, count - 1))
    ]
    original = Model(components=nodes, relationships=edges)
    restored = yaml_to_model(model_to_yaml(original))
    assert restored.model_dump() == original.model_dump()


@settings(derandomize=True, max_examples=15, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(cycle_len=st.integers(min_value=2, max_value=6))
def test_property_structural_hosted_on_cycles_always_rejected(client, cycle_len):
    nodes = [
        Node(id=f"vm-{i}", name=f"vm-{i}", type_key="virtual_machine", type_version=1, properties={})
        for i in range(cycle_len)
    ]
    edges = [
        Edge(
            id=f"h-{i}",
            source=f"vm-{i}",
            target=f"vm-{(i + 1) % cycle_len}",
            type_key="HOSTED_ON",
            properties={},
        )
        for i in range(cycle_len)
    ]
    cyclic_model = Model(components=nodes, relationships=edges)
    with SessionLocal() as db:
        with pytest.raises(InvalidModel, match="cycle"):
            validate_model(db, cyclic_model)


@settings(derandomize=True, max_examples=20, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    monthly_list=st.lists(
        st.one_of(st.none(), st.integers(min_value=0, max_value=10000)),
        min_size=1,
        max_size=6,
    ),
    setup_list=st.lists(
        st.one_of(st.none(), st.integers(min_value=0, max_value=50000)),
        min_size=1,
        max_size=6,
    ),
)
def test_property_analysis_cost_and_unknown_accounting(client, monthly_list, setup_list):
    n = min(len(monthly_list), len(setup_list))
    nodes = []
    expected_monthly = 0
    expected_monthly_unknown = 0
    expected_setup = 0
    expected_setup_unknown = 0

    for i in range(n):
        props = {}
        if monthly_list[i] is not None:
            props["monthly_cost_pln"] = monthly_list[i]
            expected_monthly += monthly_list[i]
        else:
            expected_monthly_unknown += 1
        if setup_list[i] is not None:
            props["setup_cost_pln"] = setup_list[i]
            expected_setup += setup_list[i]
        else:
            expected_setup_unknown += 1
        nodes.append(
            Node(id=f"vm-{i}", name=f"vm-{i}", type_key="virtual_machine", type_version=1, properties=props)
        )

    m = Model(components=nodes, relationships=[])
    with SessionLocal() as db:
        report = analyze(db, m)

    assert report["monthly_cost_pln"]["known_sum"] == pytest.approx(expected_monthly)
    assert report["monthly_cost_pln"]["unknown_count"] == expected_monthly_unknown
    assert report["setup_cost_pln"]["known_sum"] == pytest.approx(expected_setup)
    assert report["setup_cost_pln"]["unknown_count"] == expected_setup_unknown
    assert report["annual_tco_pln"] == pytest.approx(round(expected_monthly * 12 + expected_setup, 2))


@settings(derandomize=True, max_examples=25, deadline=None)
@given(
    token_body=st.text(alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", min_size=18, max_size=36),
    pwd=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=8, max_size=20),
)
def test_property_secret_redaction_always_masks_tokens_and_url_creds(token_body, pwd):
    sk_token = f"sk-{token_body}"
    url_with_creds = f"https://admin:{pwd}@internal.example/api"
    payload = {
        "components": [
            {
                "id": "c1",
                "properties": {
                    "description": f"Key={sk_token} endpoint={url_with_creds}",
                    "api_key": sk_token,
                },
            }
        ]
    }
    redacted = redact_secrets(payload)
    serialized = str(redacted)
    assert sk_token not in serialized
    assert f"admin:{pwd}@" not in serialized
    assert "[REDACTED]" in serialized
