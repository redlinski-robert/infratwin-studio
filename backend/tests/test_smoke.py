"""Smoke Tests – szybka weryfikacja gotowosci systemu, seedowania i krytycznych sciezek."""
import pytest

P = "/api/v1"


@pytest.mark.smoke
def test_smoke_health_endpoints(client):
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ok"
    assert body["postgresql"] == "ready"


@pytest.mark.smoke
def test_smoke_registries_and_databases_seeded(client):
    comps = client.get(f"{P}/registry/components")
    assert comps.status_code == 200
    assert len(comps.json()) >= 110

    rels = client.get(f"{P}/registry/relationships")
    assert rels.status_code == 200
    rel_keys = {r["key"] for r in rels.json()}
    assert {"HOSTED_ON", "REQUIRES", "ROUTES_TO", "PROTECTED_BY", "AUTHENTICATES_VIA"}.issubset(rel_keys)

    vulns = client.get(f"{P}/vulnerabilities")
    assert vulns.status_code == 200
    assert vulns.json()["stats"]["total"] >= 20

    misconfigs = client.get(f"{P}/misconfigurations")
    assert misconfigs.status_code == 200
    assert misconfigs.json()["stats"]["total"] >= 80

    templates = client.get(f"{P}/templates")
    assert templates.status_code == 200
    assert len(templates.json()) >= 7


@pytest.mark.smoke
def test_smoke_minimal_project_lifecycle_and_analysis(client):
    proj = client.post(f"{P}/projects", json={"name": "SmokeProj"}).json()
    env = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "PROD"}).json()
    twin = client.post(f"{P}/environments/{env['id']}/twins", json={"name": "Baseline"}).json()

    minimal_model = {
        "schema_version": "0.1",
        "components": [
            {"id": "h1", "name": "vm-1", "type_key": "virtual_machine", "properties": {"cpu_cores": 8, "memory_gb": 16, "storage_gb": 200, "monthly_cost_pln": 400}},
            {"id": "a1", "name": "api-1", "type_key": "fastapi", "properties": {"cpu_cores": 2, "memory_gb": 4}},
        ],
        "relationships": [
            {"id": "r1", "source": "a1", "target": "h1", "type_key": "HOSTED_ON", "properties": {}}
        ],
    }
    saved = client.put(f"{P}/twins/{twin['id']}/model", json={**minimal_model, "expected_revision": 0})
    assert saved.status_code == 200
    assert saved.json()["revision"] == 1

    an = client.post(f"{P}/analysis", json=minimal_model)
    assert an.status_code == 200
    assert an.json()["monthly_cost_pln"]["known_sum"] == 400


@pytest.mark.smoke
def test_smoke_local_ai_architect_and_manual_resolver(client):
    empty = {"schema_version": "0.1", "components": [], "relationships": []}
    ai_res = client.post(
        f"{P}/ai/assist",
        json={"model": empty, "prompt": "Dodaj PostgreSQL 17.4", "provider": "local"},
    )
    assert ai_res.status_code == 200, ai_res.text
    assert len(ai_res.json()["model"]["components"]) == 1

    man_res = client.post(
        f"{P}/ai/resolve-manual",
        json={
            "target_kind": "component",
            "type_key": "postgresql",
            "label": "PostgreSQL",
            "version": "17.4",
            "provider": "local",
        },
    )
    assert man_res.status_code == 200
    assert man_res.json()["url"].startswith("https://")
