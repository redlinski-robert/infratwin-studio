"""Contract & Edge-Case Tests – kontrakty OpenAPI/JSON Schema, limity, bledy 404/409/422."""
import pytest
from conftest import create_twin

P = "/api/v1"


@pytest.mark.contract
def test_contract_openapi_and_cost_models_metadata(client):
    spec = client.get("/openapi.json")
    assert spec.status_code == 200
    paths = spec.json()["paths"]
    for required_path in (
        f"{P}/projects",
        f"{P}/hierarchy/tree",
        f"{P}/registry/components",
        f"{P}/misconfigurations",
        f"{P}/vulnerabilities",
        f"{P}/simulations/attack",
        f"{P}/simulations/failure",
        f"{P}/ai/assist",
        f"{P}/ai/resolve-manual",
    ):
        assert required_path in paths, f"Missing API contract path: {required_path}"


@pytest.mark.contract
def test_contract_every_component_has_valid_schema_and_manual_url(client):
    comps = client.get(f"{P}/registry/components").json()
    for ct in comps:
        assert ct["schema"]["type"] == "object"
        assert ct["schema"]["additionalProperties"] is False
        assert isinstance(ct["schema"]["properties"], dict)
        assert ct["doc_url"].startswith("https://"), f"Missing doc_url for {ct['key']}"
        if ct["category"] == "Business":
            assert "patch_level" not in ct["schema"]["properties"]
            assert "tls_enabled" not in ct["schema"]["properties"]
        if ct["category"] != "Basic":
            assert "inherit_category_cves" not in ct["schema"]["properties"]


@pytest.mark.edge_case
def test_edge_case_property_limits_and_invalid_internals(client):
    _, _, t = create_twin(client)

    # 1. manual_url > 1000 chars rejected
    too_long_url = "https://example.com/" + ("a" * 1005)
    m_url = {
        "schema_version": "0.1",
        "components": [{"id": "n1", "name": "api", "type_key": "fastapi", "properties": {"manual_url": too_long_url}}],
        "relationships": [],
    }
    assert client.put(f"{P}/twins/{t['id']}/model", json={**m_url, "expected_revision": 0}).status_code == 422

    # 2. custom_ports > 16 rejected
    too_many_ports = [
        {"id": f"p{i}", "type": "source", "position": "bottom", "label": f"Port {i}"}
        for i in range(17)
    ]
    m_ports = {
        "schema_version": "0.1",
        "components": [{"id": "sw1", "name": "sw", "type_key": "core_switch", "properties": {"custom_ports": too_many_ports}}],
        "relationships": [],
    }
    assert client.put(f"{P}/twins/{t['id']}/model", json={**m_ports, "expected_revision": 0}).status_code == 422

    # 3. Unknown property rejected (additionalProperties: false)
    m_bad_field = {
        "schema_version": "0.1",
        "components": [{"id": "b1", "name": "shop", "type_key": "bp_ecommerce_sales", "properties": {"patch_level": "eol"}}],
        "relationships": [],
    }
    assert client.put(f"{P}/twins/{t['id']}/model", json={**m_bad_field, "expected_revision": 0}).status_code == 422


@pytest.mark.edge_case
def test_edge_case_missing_resources_404_and_empty_env_diff(client):
    assert client.get(f"{P}/twins/non-existent-id/model").status_code == 404
    assert client.get(f"{P}/templates/non-existent-template").status_code == 404
    assert client.delete(f"{P}/misconfigurations/NON_EXISTENT_CODE").status_code == 404
    assert client.post(f"{P}/misconfigurations/NON_EXISTENT_CODE/reset").status_code == 404

    # Comparing two completely empty environments should succeed cleanly with zero deltas
    proj = client.post(f"{P}/projects", json={"name": "EmptyDiffProj"}).json()
    e1 = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "DEV"}).json()
    e2 = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "PROD"}).json()
    diff = client.get(f"{P}/environments/{e1['id']}/diff/{e2['id']}")
    assert diff.status_code == 200
    body = diff.json()
    assert body["summary"]["variants_paired"] == 0
    assert body["deltas"]["monthly_cost_pln"] == 0


@pytest.mark.edge_case
def test_edge_case_duplicate_project_and_environment_names_409(client):
    p = client.post(f"{P}/projects", json={"name": "UniqueCorp"})
    assert p.status_code == 201
    assert client.post(f"{P}/projects", json={"name": "UniqueCorp"}).status_code == 409

    pid = p.json()["id"]
    assert client.post(f"{P}/projects/{pid}/environments", json={"name": "TEST"}).status_code == 201
    assert client.post(f"{P}/projects/{pid}/environments", json={"name": "TEST"}).status_code == 409
