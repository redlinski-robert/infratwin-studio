"""Etap 1 Slice 2 (INFRA-58 / DOM-02 & INFRA-59 / DOM-03):
Systems, Applications, Deployments, Deployment Stages, Application Environments,
Infrastructure Platforms, Locations, Resource Groups, Security Zones, Memberships,
3-valued SecurityContext (SEC-01), Scenarios A-F, side-effect isolation, RBAC & secret guards.
"""
from __future__ import annotations

import pytest

from app.core.auth import hash_password
from app.db import SessionLocal
from app.persistence.models import ProjectMembership, User

P = "/api/v1"


def _create_project_and_twin(client, proj_name: str, twin_name: str = "Baseline") -> tuple[dict, dict]:
    proj = client.post(f"{P}/projects", json={"name": proj_name, "description": ""}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": twin_name}).json()
    return proj, twin


@pytest.mark.integration
def test_scenario_a_minimal_infrastructure_project_without_logical_layers_or_dimensions(client):
    """Scenario A (INFRA-67): minimal single server + service project works with zero Region/System/App/Stage."""
    proj, twin = _create_project_and_twin(client, "MinimalInfraCorp")
    pid, tid = proj["id"], twin["id"]

    res = client.put(
        f"{P}/twins/{tid}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "srv-1",
                    "name": "Single-Host",
                    "type_key": "server_basic",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 80, "y": 100},
                },
                {
                    "id": "svc-1",
                    "name": "API-Service",
                    "type_key": "app_basic",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 280, "y": 100},
                },
            ],
            "relationships": [
                {"id": "r1", "source": "svc-1", "target": "srv-1", "type_key": "HOSTED_ON", "properties": {}}
            ],
        },
    )
    assert res.status_code == 200, res.text

    # Pure technical project has zero forced logical entities or locations
    assert client.get(f"{P}/projects/{pid}/systems").json() == []
    assert client.get(f"{P}/projects/{pid}/applications").json() == []
    assert client.get(f"{P}/projects/{pid}/deployments").json() == []
    assert client.get(f"{P}/projects/{pid}/deployment-stages").json() == []
    assert client.get(f"{P}/projects/{pid}/application-environments").json() == []
    assert client.get(f"{P}/projects/{pid}/locations").json() == []
    assert client.get(f"{P}/projects/{pid}/resource-groups").json() == []
    assert client.get(f"{P}/projects/{pid}/security-zones").json() == []

    # Vendor-agnostic platform derivation works out of the box
    platforms = client.get(f"{P}/twins/{tid}/platforms").json()
    assert platforms["platform_count"] == 1
    assert platforms["platforms"][0]["component_id"] == "srv-1"
    assert platforms["platforms"][0]["platform_kind"] == "bare_metal"
    assert platforms["platforms"][0]["hosted_component_count"] == 1

    # 3-valued SecurityContext reports all unset security fields explicitly as unknown/missing, NEVER False
    sec_ctx = client.get(f"{P}/twins/{tid}/security-context").json()
    assert sec_ctx["semantics"]["missing_value_policy"] == "three_valued_unknown"
    srv_ctx = next(c for c in sec_ctx["components"] if c["component_id"] == "srv-1")
    assert srv_ctx["completeness"] == "incomplete"
    assert srv_ctx["attributes"]["exposed_public"] == {
        "value": None,
        "state": "unknown",
        "provenance": "missing",
    }
    assert srv_ctx["attributes"]["tls_enabled"]["state"] == "unknown"
    assert srv_ctx["attributes"]["network_zone"]["state"] == "unknown"
    assert "exposed_public" in srv_ctx["missing_security_fields"]


@pytest.mark.integration
def test_scenarios_d_e_multi_platform_deployment_multiple_prod_stages_custom_stage_and_k8s_mapping(client):
    """Scenarios D & E (INFRA-58): multi-platform deployment, two independent PROD deployments (EU/US), custom stage, k8s_deployment link."""
    proj, twin = _create_project_and_twin(client, "PaymentsGlobalCorp")
    pid, tid = proj["id"], twin["id"]

    # Create model with on-prem VM, K8s cluster + k8s_deployment internal workload, and cloud managed DB
    save_res = client.put(
        f"{P}/twins/{tid}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "k8s-eu",
                    "name": "K8s-Cluster-EU",
                    "type_key": "kubernetes",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 80, "y": 80},
                },
                {
                    "id": "k8s-dep-pay",
                    "name": "payments-api-deploy",
                    "type_key": "k8s_deployment",
                    "type_version": 1,
                    "parent_id": "k8s-eu",
                    "properties": {},
                    "layout": {"x": 120, "y": 120},
                },
                {
                    "id": "vm-us",
                    "name": "Payments-VM-US",
                    "type_key": "virtual_machine",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 380, "y": 80},
                },
                {
                    "id": "rds-shared",
                    "name": "Payments-Managed-DB",
                    "type_key": "postgresql",
                    "type_version": 1,
                    "properties": {"tls_enabled": True, "encryption_at_rest": True},
                    "layout": {"x": 220, "y": 260},
                },
            ],
            "relationships": [],
        },
    )
    assert save_res.status_code == 200, save_res.text
    model_comps = {
        c["id"]: c["component_uid"]
        for c in client.get(f"{P}/twins/{tid}/model").json()["model"]["components"]
    }

    # Seed standard stages + create custom administrator stage
    seeded = client.post(f"{P}/projects/{pid}/deployment-stages/seed-defaults")
    assert seeded.status_code == 201
    stages = {s["key"]: s for s in seeded.json()}
    assert {"dev", "test", "integration", "uat", "staging", "prod", "dr", "sandbox"}.issubset(stages.keys())

    custom_stage = client.post(
        f"{P}/projects/{pid}/deployment-stages",
        json={"key": "canary_eu", "name": "Canary EU", "sort_order": 55},
    )
    assert custom_stage.status_code == 201, custom_stage.text
    assert custom_stage.json()["is_default"] is False

    # Rename stage name while key stays immutable
    upd_stage = client.put(
        f"{P}/projects/{pid}/deployment-stages/{custom_stage.json()['id']}",
        json={"name": "Canary Europe", "sort_order": 56},
    )
    assert upd_stage.status_code == 200
    assert upd_stage.json()["key"] == "canary_eu"
    assert upd_stage.json()["name"] == "Canary Europe"

    # Create Locations EU & US, System, Application
    loc_eu = client.post(
        f"{P}/projects/{pid}/locations",
        json={"key": "eu-central-1", "name": "EU Frankfurt", "location_kind": "cloud_region", "provider": "aws"},
    ).json()
    loc_us = client.post(
        f"{P}/projects/{pid}/locations",
        json={"key": "us-east-1", "name": "US Virginia", "location_kind": "cloud_region", "provider": "aws"},
    ).json()
    sys_core = client.post(
        f"{P}/projects/{pid}/systems",
        json={"name": "Core Payments", "owner": "FinTech Team", "criticality": "critical"},
    ).json()
    app_pay = client.post(
        f"{P}/projects/{pid}/applications",
        json={"name": "Payments API", "system_id": sys_core["id"], "criticality": "critical"},
    ).json()

    # Scenario E: TWO independent PROD deployments of the SAME Application in the SAME stage (`prod`)
    dep_eu = client.post(
        f"{P}/projects/{pid}/deployments",
        json={
            "application_id": app_pay["id"],
            "stage_id": stages["prod"]["id"],
            "name": "Payments PROD EU",
            "location_id": loc_eu["id"],
            "parameters": {"target_rps": 1500, "sla_pct": 99.95},
        },
    )
    assert dep_eu.status_code == 201, dep_eu.text
    dep_us = client.post(
        f"{P}/projects/{pid}/deployments",
        json={
            "application_id": app_pay["id"],
            "stage_id": stages["prod"]["id"],
            "name": "Payments PROD US",
            "location_id": loc_us["id"],
            "parameters": {"target_rps": 2200, "sla_pct": 99.95},
        },
    )
    assert dep_us.status_code == 201, dep_us.text
    assert dep_eu.json()["id"] != dep_us.json()["id"]

    # Scenario D: single deployment spans MULTIPLE platforms (K8s cluster + k8s_deployment + DB + VM)
    a1 = client.post(
        f"{P}/projects/{pid}/deployments/{dep_eu.json()['id']}/components",
        json={"component_uid": model_comps["k8s-eu"], "role": "runtime_platform"},
    )
    assert a1.status_code == 201
    a2 = client.post(
        f"{P}/projects/{pid}/deployments/{dep_eu.json()['id']}/components",
        json={"component_uid": model_comps["k8s-dep-pay"], "role": "runtime_platform"},
    )
    assert a2.status_code == 201
    # Auto-classified as k8s_workload because component type is k8s_deployment
    assert a2.json()["role"] == "k8s_workload"
    a3 = client.post(
        f"{P}/projects/{pid}/deployments/{dep_eu.json()['id']}/components",
        json={"component_uid": model_comps["rds-shared"], "role": "shared_service"},
    )
    assert a3.status_code == 201

    # US deployment shares the EXACT SAME durable `rds-shared` component_uid without duplication
    assert (
        client.post(
            f"{P}/projects/{pid}/deployments/{dep_us.json()['id']}/components",
            json={"component_uid": model_comps["vm-us"], "role": "runtime_platform"},
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{P}/projects/{pid}/deployments/{dep_us.json()['id']}/components",
            json={"component_uid": model_comps["rds-shared"], "role": "shared_service"},
        ).status_code
        == 201
    )

    deps = client.get(f"{P}/projects/{pid}/deployments", params={"stage_key": "prod"}).json()
    assert len(deps) == 2
    eu_view = next(d for d in deps if d["name"] == "Payments PROD EU")
    assert len(eu_view["k8s_workloads"]) == 1
    assert eu_view["k8s_workloads"][0]["type_key"] == "k8s_deployment"
    assert len(eu_view["unique_component_uids"]) == 3

    # Logical Application Environment view aggregates both PROD deployments and deduplicates shared component_uid
    app_envs = client.get(f"{P}/projects/{pid}/application-environments", params={"stage_key": "prod"}).json()
    assert len(app_envs) == 1
    env_view = app_envs[0]
    assert env_view["application_name"] == "Payments API"
    assert env_view["stage_key"] == "prod"
    assert env_view["deployment_count"] == 2
    assert env_view["unique_component_count"] == 4  # k8s-eu, k8s-dep-pay, vm-us, rds-shared (counted ONCE!)
    assert set(env_view["locations"]) == {"EU Frankfurt", "US Virginia"}

    # Cannot delete stage currently in use by deployments
    assert client.delete(f"{P}/projects/{pid}/deployment-stages/{stages['prod']['id']}").status_code == 409


@pytest.mark.integration
def test_scenarios_b_c_f_cloud_managed_multi_membership_trust_boundary_and_failure_isolation(client):
    """Scenarios B, C, F (INFRA-59): cloud managed services without fake hosts, optional location hierarchy, multi-membership, SecurityZone -> TrustBoundary, and zero ResourceGroup side-effect on failure_sim."""
    proj, twin = _create_project_and_twin(client, "HybridCloudCorp")
    pid, tid = proj["id"], twin["id"]

    model_payload = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "faas-api",
                "name": "Order-Lambda",
                "type_key": "serverless_faas",
                "type_version": 1,
                "properties": {"exposed_public": True, "tls_enabled": True},
                "layout": {"x": 80, "y": 80},
            },
            {
                "id": "shared-db",
                "name": "Core-Postgres",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"encryption_at_rest": True},
                "layout": {"x": 320, "y": 80},
            },
        ],
        "relationships": [
            {"id": "e1", "source": "faas-api", "target": "shared-db", "type_key": "READS_WRITES", "properties": {}}
        ],
    }
    assert client.put(f"{P}/twins/{tid}/model", json={**model_payload, "expected_revision": 0}).status_code == 200
    uids = {
        c["id"]: c["component_uid"]
        for c in client.get(f"{P}/twins/{tid}/model").json()["model"]["components"]
    }

    # Scenario C: managed cloud FaaS has platform_kind=managed_cloud and requires_physical_host=False
    platforms = client.get(f"{P}/twins/{tid}/platforms").json()["platforms"]
    faas_plat = next(p for p in platforms if p["component_id"] == "faas-api")
    assert faas_plat["platform_kind"] == "managed_cloud"
    assert faas_plat["requires_physical_host"] is False

    # Scenario B: optional hierarchical Location (Region -> Data Center) + cycle rejection
    loc_reg = client.post(
        f"{P}/projects/{pid}/locations",
        json={"key": "eu-west", "name": "Europe West", "location_kind": "region"},
    ).json()
    loc_dc = client.post(
        f"{P}/projects/{pid}/locations",
        json={"key": "dc-waw-1", "name": "DC Warsaw 1", "location_kind": "data_center", "parent_id": loc_reg["id"]},
    ).json()
    # Cycle attempt (loc_reg.parent_id = loc_dc.id) MUST fail with 422
    cyc = client.put(
        f"{P}/projects/{pid}/locations/{loc_reg['id']}",
        json={"name": "Europe West", "location_kind": "region", "parent_id": loc_dc["id"]},
    )
    assert cyc.status_code == 422

    # Scenario F: one durable shared-db component_uid belongs to MULTIPLE ResourceGroups and MULTIPLE SecurityZones
    rg_a = client.post(f"{P}/projects/{pid}/resource-groups", json={"name": "FinOps-Core", "group_kind": "cost_center"}).json()
    rg_b = client.post(f"{P}/projects/{pid}/resource-groups", json={"name": "PCI-Scope", "group_kind": "compliance"}).json()
    sz_data = client.post(
        f"{P}/projects/{pid}/security-zones",
        json={
            "key": "zone-data-strict",
            "name": "Restricted Data Zone",
            "zone_kind": "restricted",
            "trust_boundary_type": "data_restricted",
            "isolation_status": "verified_by_evidence",
            "isolation_evidence_ref": "EV-FW-2026-01",
        },
    ).json()
    sz_mgmt = client.post(
        f"{P}/projects/{pid}/security-zones",
        json={
            "key": "zone-audit",
            "name": "Audit Access Zone",
            "zone_kind": "management",
            "trust_boundary_type": "management",
            "isolation_status": "declared",
        },
    ).json()

    # Baseline failure simulation BEFORE changing ResourceGroup memberships
    sim_before = client.post(
        f"{P}/simulations/failure",
        json={"model": model_payload, "failed_component_ids": ["shared-db"], "failure_mode": "crash_outage"},
    )
    assert sim_before.status_code == 200, sim_before.text

    for kind, dim_id, status in [
        ("location", loc_dc["id"], "declared"),
        ("resource_group", rg_a["id"], "declared"),
        ("resource_group", rg_b["id"], "declared"),
        ("security_zone", sz_data["id"], "verified"),
        ("security_zone", sz_mgmt["id"], "declared"),
    ]:
        m = client.post(
            f"{P}/projects/{pid}/dimension-memberships",
            json={
                "component_uid": uids["shared-db"],
                "dimension_kind": kind,
                "dimension_id": dim_id,
                "assertion_status": status,
                "source": "manual",
            },
        )
        assert m.status_code == 201, m.text

    # Failure simulation AFTER changing ResourceGroup/Zone memberships MUST be identical (zero side effects!)
    sim_after = client.post(
        f"{P}/simulations/failure",
        json={"model": model_payload, "failed_component_ids": ["shared-db"], "failure_mode": "crash_outage"},
    )
    assert sim_after.status_code == 200
    assert sim_after.json()["summary"] == sim_before.json()["summary"]
    assert sim_after.json()["affected_components"] == sim_before.json()["affected_components"]

    # Run threat assessment -> TrustBoundary honors explicit SecurityZone mapping (data_restricted)
    assess = client.post(f"{P}/twins/{tid}/security/assessments", json={})
    assert assess.status_code == 201, assess.text

    # Inspect 3-valued SecurityContext
    sec_ctx = client.get(f"{P}/twins/{tid}/security-context").json()
    db_ctx = next(c for c in sec_ctx["components"] if c["component_id"] == "shared-db")
    assert db_ctx["component_uid"] == uids["shared-db"]
    assert len(db_ctx["resource_groups"]) == 2
    assert len(db_ctx["security_zones"]) == 2
    assert any(z["isolation_status"] == "verified_by_evidence" and z["isolation_evidence_ref"] == "EV-FW-2026-01" for z in db_ctx["security_zones"])
    assert any(z["isolation_status"] == "declared" for z in db_ctx["security_zones"])
    assert db_ctx["attributes"]["encryption_at_rest"] == {"value": True, "state": "true", "provenance": "declared"}
    assert db_ctx["attributes"]["exposed_public"] == {"value": None, "state": "unknown", "provenance": "missing"}
    assert any(tb["boundary_type"] == "data_restricted" for tb in db_ctx["trust_boundaries"])


@pytest.mark.security
@pytest.mark.integration
def test_dom02_dom03_cross_project_isolation_secret_guards_and_rbac(client, monkeypatch):
    """Hard project isolation, secret-pattern rejection in metadata, and RBAC read vs write enforcement."""
    proj_a, twin_a = _create_project_and_twin(client, "SecIsoAlpha")
    proj_b, _twin_b = _create_project_and_twin(client, "SecIsoBeta")
    pid_a, pid_b = proj_a["id"], proj_b["id"]

    # Create a component in Project A
    client.put(
        f"{P}/twins/{twin_a['id']}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {"id": "db-a", "name": "DB-A", "type_key": "postgresql", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}}
            ],
            "relationships": [],
        },
    )
    uid_a = client.get(f"{P}/twins/{twin_a['id']}/model").json()["model"]["components"][0]["component_uid"]

    # Secret keys and raw tokens MUST be rejected in metadata/parameters (422)
    bad_key = client.post(
        f"{P}/projects/{pid_a}/security-zones",
        json={"key": "z-bad", "name": "Bad Zone", "metadata": {"api_key": "12345"}},
    )
    assert bad_key.status_code == 422
    bad_tok = client.post(
        f"{P}/projects/{pid_a}/resource-groups",
        json={"name": "Bad Group", "metadata": {"note": "ghp_1234567890abcdefghij123456"}},
    )
    assert bad_tok.status_code == 422

    # Cross-project references MUST be rejected (422)
    sys_a = client.post(f"{P}/projects/{pid_a}/systems", json={"name": "AlphaSys"}).json()
    rg_b = client.post(f"{P}/projects/{pid_b}/resource-groups", json={"name": "BetaGroup"}).json()
    assert (
        client.post(
            f"{P}/projects/{pid_b}/applications",
            json={"name": "StolenApp", "system_id": sys_a["id"]},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{P}/projects/{pid_b}/dimension-memberships",
            json={"component_uid": uid_a, "dimension_kind": "resource_group", "dimension_id": rg_b["id"]},
        ).status_code
        == 422
    )

    # RBAC test: viewer in Project A can read systems/security-context (200) but CANNOT create (403)
    with SessionLocal() as db:
        viewer = User(
            username="dom_viewer",
            display_name="Domain Viewer",
            password_hash=hash_password("ViewerPass123!"),
            global_role="member",
        )
        db.add(viewer)
        db.flush()
        db.add(ProjectMembership(project_id=pid_a, user_id=viewer.id, role="viewer"))
        db.commit()

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    login_res = client.post(f"{P}/auth/login", json={"username": "dom_viewer", "password": "ViewerPass123!"})
    assert login_res.status_code == 200, login_res.text
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    assert client.get(f"{P}/projects/{pid_a}/systems", headers=headers).status_code == 200
    assert client.get(f"{P}/twins/{twin_a['id']}/security-context", headers=headers).status_code == 200
    assert client.post(f"{P}/projects/{pid_a}/systems", json={"name": "ForbiddenSys"}, headers=headers).status_code == 403
    assert client.get(f"{P}/projects/{pid_b}/systems", headers=headers).status_code == 403
