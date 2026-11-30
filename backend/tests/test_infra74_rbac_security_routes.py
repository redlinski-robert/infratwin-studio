"""INFRA-74 (SEC-AUTH-01): RBAC enforcement and project isolation across all 7 formerly unguarded routers."""
from __future__ import annotations

from fastapi.routing import APIRoute
import pytest
from sqlalchemy import select

from app.core.auth import get_current_actor
from app.db import SessionLocal
from app.main import app
from app.models import AuditLog

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _sample_model(comp_id: str = "edge-gw", name: str = "Public-NGINX") -> dict:
    return {
        "schema_version": "0.1",
        "components": [
            {
                "id": comp_id,
                "name": name,
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                },
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": f"{comp_id}-db",
                "name": f"{name}-PG",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "network_zone": "data_restricted",
                    "data_classification": "pii_rodo",
                    "backup_enabled": False,
                },
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": f"rel-{comp_id}",
                "source": comp_id,
                "target": f"{comp_id}-db",
                "type_key": "READS_WRITES",
                "properties": {},
            }
        ],
    }


def _collect_dependency_calls(dependant) -> set:
    calls = set()
    if dependant.call is not None:
        calls.add(dependant.call)
    for child in dependant.dependencies:
        calls |= _collect_dependency_calls(child)
    return calls


@pytest.mark.security
def test_infra74_every_api_v1_route_enforces_actor_auth():
    """Guard against future regressions: every /api/v1/* route except login must depend on get_current_actor."""
    public_allowlist = {
        ("/api/v1/auth/login", "POST"),
    }
    unguarded: list[tuple[str, str]] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not route.path.startswith("/api/v1"):
            continue
        calls = _collect_dependency_calls(route.dependant)
        for method in sorted(route.methods or set()):
            if method in {"HEAD", "OPTIONS"}:
                continue
            if (route.path, method) in public_allowlist:
                continue
            if get_current_actor not in calls:
                unguarded.append((route.path, method))

    assert unguarded == [], f"Found unguarded /api/v1 routes without get_current_actor: {unguarded}"


@pytest.mark.security
def test_infra74_security_router_rbac_matrix_and_cross_project_isolation(client, monkeypatch):
    # Bootstrap two projects, twins, snapshots, assessments, findings, boundaries, controls, evidences, tests, reports
    proj_a = client.post(f"{P}/projects", json={"name": "Sec-Alpha"}).json()
    env_a = client.post(f"{P}/projects/{proj_a['id']}/environments", json={"name": "PROD"}).json()
    twin_a = client.post(f"{P}/environments/{env_a['id']}/twins", json={"name": "Alpha-Twin"}).json()

    proj_b = client.post(f"{P}/projects", json={"name": "Sec-Beta"}).json()
    env_b = client.post(f"{P}/projects/{proj_b['id']}/environments", json={"name": "PROD"}).json()
    twin_b = client.post(f"{P}/environments/{env_b['id']}/twins", json={"name": "Beta-Twin"}).json()

    assert client.put(
        f"{P}/twins/{twin_a['id']}/model",
        json={"expected_revision": 0, **_sample_model("alpha-gw", "Alpha-GW")},
    ).status_code == 200
    assert client.put(
        f"{P}/twins/{twin_b['id']}/model",
        json={"expected_revision": 0, **_sample_model("beta-gw", "Beta-GW")},
    ).status_code == 200

    snap_b_res = client.post(f"{P}/twins/{twin_b['id']}/snapshots", json={"name": "beta-snap"})
    assert snap_b_res.status_code == 201, snap_b_res.text
    snap_b = snap_b_res.json()

    assess_a1 = client.post(f"{P}/twins/{twin_a['id']}/security/assessments", json={}).json()
    assess_a2 = client.post(f"{P}/twins/{twin_a['id']}/security/assessments", json={}).json()
    assess_b = client.post(f"{P}/twins/{twin_b['id']}/security/assessments", json={}).json()

    finding_a = assess_a1["findings"][0]
    finding_b = assess_b["findings"][0]
    rec_a = assess_a1["recommendations"][0]
    rec_b = assess_b["recommendations"][0]
    boundary_a_res = client.post(
        f"{P}/twins/{twin_a['id']}/security/boundaries",
        json={"name": "Alpha-DMZ", "boundary_type": "internet_dmz", "member_component_ids": ["alpha-gw"]},
    )
    assert boundary_a_res.status_code == 201, boundary_a_res.text
    boundary_a = boundary_a_res.json()
    boundary_b_res = client.post(
        f"{P}/twins/{twin_b['id']}/security/boundaries",
        json={"name": "Beta-DMZ", "boundary_type": "internet_dmz", "member_component_ids": ["beta-gw"]},
    )
    assert boundary_b_res.status_code == 201, boundary_b_res.text
    boundary_b = boundary_b_res.json()
    catalog = client.get(f"{P}/security/catalog").json()
    sample_ctrl_id = catalog["controls"][0]["id"]
    sample_threat_id = catalog["threats"][0]["id"]

    ctrl_a_res = client.post(
        f"{P}/twins/{twin_a['id']}/security/controls",
        json={"control_id": sample_ctrl_id, "scope_kind": "twin", "status": "implemented"},
    )
    assert ctrl_a_res.status_code == 201, ctrl_a_res.text
    ctrl_a = ctrl_a_res.json()
    ctrl_b_res = client.post(
        f"{P}/twins/{twin_b['id']}/security/controls",
        json={"control_id": sample_ctrl_id, "scope_kind": "twin", "status": "implemented"},
    )
    assert ctrl_b_res.status_code == 201, ctrl_b_res.text
    ctrl_b = ctrl_b_res.json()
    ev_a_res = client.post(
        f"{P}/twins/{twin_a['id']}/security/evidences",
        json={"title": "Alpha TLS Check", "finding_id": finding_a["id"], "evidence_type": "audit_artifact"},
    )
    assert ev_a_res.status_code == 201, ev_a_res.text
    ev_a = ev_a_res.json()
    vt_a_res = client.post(
        f"{P}/twins/{twin_a['id']}/security/verification-tests",
        json={"title": "Alpha TLS Test", "finding_id": finding_a["id"], "expected_result": "TLS 1.3 only"},
    )
    assert vt_a_res.status_code == 201, vt_a_res.text
    vt_a = vt_a_res.json()
    report_a_res = client.post(
        f"{P}/twins/{twin_a['id']}/security/reports",
        json={"assessment_id": assess_a1["assessment"]["id"], "export_format": "markdown", "title": "Confidential Alpha Report"},
    )
    assert report_a_res.status_code == 201, report_a_res.text
    report_a = report_a_res.json()

    # Create users across roles
    admin_u = client.post(
        f"{P}/auth/users",
        json={"username": "sec_admin", "display_name": "Admin", "password": "AdminPassword123!", "global_role": "admin"},
    ).json()
    analyst_u = client.post(
        f"{P}/auth/users",
        json={"username": "sec_analyst", "display_name": "Analyst", "password": "AnalystPassword123!", "global_role": "member"},
    ).json()
    arch_u = client.post(
        f"{P}/auth/users",
        json={"username": "sec_arch", "display_name": "Architect", "password": "ArchPassword123!", "global_role": "member"},
    ).json()
    auditor_u = client.post(
        f"{P}/auth/users",
        json={"username": "sec_auditor", "display_name": "Auditor", "password": "AuditorPassword123!", "global_role": "member"},
    ).json()
    viewer_u = client.post(
        f"{P}/auth/users",
        json={"username": "sec_viewer", "display_name": "Viewer", "password": "ViewerPassword123!", "global_role": "member"},
    ).json()
    beta_analyst_u = client.post(
        f"{P}/auth/users",
        json={"username": "beta_analyst", "display_name": "Beta Analyst", "password": "BetaPassword123!", "global_role": "member"},
    ).json()
    assert admin_u["id"]

    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": analyst_u["id"], "role": "security_analyst"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": arch_u["id"], "role": "architect"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": auditor_u["id"], "role": "auditor"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": viewer_u["id"], "role": "viewer"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_b['id']}/members", json={"user_id": beta_analyst_u["id"], "role": "security_analyst"}).status_code == 200

    # Enable strict RBAC mode
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "Infra74StrictRbacMasterKey2026!")

    h_admin = _login(client, "sec_admin", "AdminPassword123!")
    h_analyst = _login(client, "sec_analyst", "AnalystPassword123!")
    h_arch = _login(client, "sec_arch", "ArchPassword123!")
    h_auditor = _login(client, "sec_auditor", "AuditorPassword123!")
    h_viewer = _login(client, "sec_viewer", "ViewerPassword123!")
    h_beta = _login(client, "beta_analyst", "BetaPassword123!")

    # 1. Anonymous rejected with 401 across security routes
    assert client.get(f"{P}/security/catalog").status_code == 401
    assert client.get(f"{P}/twins/{twin_a['id']}/security/assessments").status_code == 401
    assert client.post(f"{P}/twins/{twin_a['id']}/security/assessments", json={}).status_code == 401
    assert client.get(f"{P}/twins/{twin_a['id']}/security/reports/{report_a['id']}").status_code == 401

    # 2. Cross-project isolation: Beta analyst gets 403 on ALL Alpha security resources
    cross_checks = [
        ("GET", f"{P}/twins/{twin_a['id']}/security/assessments", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/assessments", {}),
        ("GET", f"{P}/twins/{twin_a['id']}/security/assessments/{assess_a1['assessment']['id']}", None),
        ("GET", f"{P}/twins/{twin_a['id']}/security/assessments/{assess_a1['assessment']['id']}/diagram", None),
        ("GET", f"{P}/twins/{twin_a['id']}/security/assessments/{assess_a1['assessment']['id']}/diff/{assess_a2['assessment']['id']}", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/assessments/{assess_a1['assessment']['id']}/simulate-controls", {"overrides": []}),
        ("POST", f"{P}/twins/{twin_a['id']}/security/findings", {"threat_id": sample_threat_id, "scope_kind": "architecture_fragment"}),
        ("PUT", f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}", {"status": "accepted_risk"}),
        ("DELETE", f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}/ai-explain", {"provider": "local"}),
        ("GET", f"{P}/twins/{twin_a['id']}/security/boundaries", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/boundaries", {"name": "Rogue", "boundary_type": "internet_dmz"}),
        ("PUT", f"{P}/twins/{twin_a['id']}/security/boundaries/{boundary_a['id']}", {"name": "Hacked"}),
        ("DELETE", f"{P}/twins/{twin_a['id']}/security/boundaries/{boundary_a['id']}", None),
        ("GET", f"{P}/twins/{twin_a['id']}/security/controls", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/controls", {"control_id": sample_ctrl_id, "scope_kind": "twin", "status": "missing"}),
        ("PUT", f"{P}/twins/{twin_a['id']}/security/controls/{ctrl_a['id']}", {"status": "missing"}),
        ("DELETE", f"{P}/twins/{twin_a['id']}/security/controls/{ctrl_a['id']}", None),
        ("PUT", f"{P}/twins/{twin_a['id']}/security/recommendations/{rec_a['id']}", {"status": "verified"}),
        ("GET", f"{P}/twins/{twin_a['id']}/security/evidences", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/evidences", {"title": "Cross", "evidence_type": "manual_note"}),
        ("DELETE", f"{P}/twins/{twin_a['id']}/security/evidences/{ev_a['id']}", None),
        ("GET", f"{P}/twins/{twin_a['id']}/security/verification-tests", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/verification-tests", {"title": "Cross", "expected_result": "x"}),
        ("PUT", f"{P}/twins/{twin_a['id']}/security/verification-tests/{vt_a['id']}", {"status": "passed"}),
        ("DELETE", f"{P}/twins/{twin_a['id']}/security/verification-tests/{vt_a['id']}", None),
        ("GET", f"{P}/twins/{twin_a['id']}/security/reports", None),
        ("POST", f"{P}/twins/{twin_a['id']}/security/reports", {"export_format": "markdown"}),
        ("GET", f"{P}/twins/{twin_a['id']}/security/reports/{report_a['id']}", None),
        ("DELETE", f"{P}/twins/{twin_a['id']}/security/reports/{report_a['id']}", None),
    ]
    for method, url, payload in cross_checks:
        res = client.request(method, url, json=payload, headers=h_beta)
        assert res.status_code == 403, f"Expected 403 for Beta analyst on {method} {url}, got {res.status_code}"
        assert "Confidential Alpha Report" not in res.text

    # 3. Cross-twin reference injection inside Alpha twin must be blocked with 404
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/assessments",
        json={"snapshot_id": snap_b["id"]},
        headers=h_analyst,
    ).status_code == 404
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/assessments",
        json={"boundary_id": boundary_b["id"]},
        headers=h_analyst,
    ).status_code == 404
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/evidences",
        json={"title": "Injected", "finding_id": finding_b["id"], "evidence_type": "manual_note"},
        headers=h_analyst,
    ).status_code == 404
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/evidences",
        json={"title": "Injected", "control_instance_id": ctrl_b["id"], "evidence_type": "manual_note"},
        headers=h_analyst,
    ).status_code == 404
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/verification-tests",
        json={"title": "Injected", "recommendation_id": rec_b["id"], "expected_result": "x"},
        headers=h_analyst,
    ).status_code == 404

    # 4. Role separation inside Alpha:
    # Viewer can read, CANNOT simulate/triage/export/ai-explain
    assert client.get(f"{P}/twins/{twin_a['id']}/security/assessments", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/twins/{twin_a['id']}/security/assessments/{assess_a1['assessment']['id']}", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/twins/{twin_a['id']}/security/boundaries", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/twins/{twin_a['id']}/security/reports", headers=h_viewer).status_code == 200
    assert client.post(f"{P}/twins/{twin_a['id']}/security/assessments", json={}, headers=h_viewer).status_code == 403
    assert client.put(f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}", json={"status": "accepted_risk"}, headers=h_viewer).status_code == 403
    assert client.post(f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}/ai-explain", json={"provider": "local"}, headers=h_viewer).status_code == 403
    assert client.post(f"{P}/twins/{twin_a['id']}/security/reports", json={"export_format": "markdown"}, headers=h_viewer).status_code == 403
    assert client.get(f"{P}/twins/{twin_a['id']}/security/reports/{report_a['id']}", headers=h_viewer).status_code == 403

    # Auditor can read & export reports (with Cache-Control: no-store), CANNOT simulate or mutate
    rep_get = client.get(f"{P}/twins/{twin_a['id']}/security/reports/{report_a['id']}", headers=h_auditor)
    assert rep_get.status_code == 200
    assert "no-store" in rep_get.headers.get("cache-control", "").lower()
    rep_create = client.post(
        f"{P}/twins/{twin_a['id']}/security/reports",
        json={"assessment_id": assess_a1["assessment"]["id"], "export_format": "json", "title": "Auditor Export"},
        headers=h_auditor,
    )
    assert rep_create.status_code == 201
    assert "no-store" in rep_create.headers.get("cache-control", "").lower()
    assert client.post(f"{P}/twins/{twin_a['id']}/security/assessments", json={}, headers=h_auditor).status_code == 403
    assert client.put(f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}", json={"status": "accepted_risk"}, headers=h_auditor).status_code == 403
    assert client.delete(f"{P}/twins/{twin_a['id']}/security/reports/{report_a['id']}", headers=h_auditor).status_code == 403

    # Architect can run assessments, simulate controls, AI-explain, export reports, CANNOT triage findings or edit boundaries
    assert client.post(f"{P}/twins/{twin_a['id']}/security/assessments", json={}, headers=h_arch).status_code == 201
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/assessments/{assess_a1['assessment']['id']}/simulate-controls",
        json={"overrides": [{"control_id": sample_ctrl_id, "scope_kind": "twin", "status": "implemented"}]},
        headers=h_arch,
    ).status_code == 200
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}/ai-explain",
        json={"provider": "local"},
        headers=h_arch,
    ).status_code == 200
    assert client.put(f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}", json={"status": "accepted_risk"}, headers=h_arch).status_code == 403
    assert client.post(
        f"{P}/twins/{twin_a['id']}/security/boundaries",
        json={"name": "ArchBoundary", "boundary_type": "internet_dmz"},
        headers=h_arch,
    ).status_code == 403

    # Security Analyst can triage findings (accept risk) and mutate security entities, CANNOT mutate global catalog
    triage_res = client.put(
        f"{P}/twins/{twin_a['id']}/security/findings/{finding_a['id']}",
        json={"status": "accepted_risk", "triage_note": "Approved for Q4", "updated_by": "spoofed_user"},
        headers=h_analyst,
    )
    assert triage_res.status_code == 200
    assert client.post(f"{P}/security/catalog/reload", headers=h_analyst).status_code == 403
    assert client.post(
        f"{P}/security/catalog/threats",
        json={"id": "THR-UNAUTH-1", "stride_category": "I", "title": "Nope"},
        headers=h_analyst,
    ).status_code == 403
    assert client.post(
        f"{P}/security/catalog/controls",
        json={"id": "CTL-UNAUTH-1", "title": "Nope"},
        headers=h_analyst,
    ).status_code == 403
    assert client.post(
        f"{P}/security/catalog/rules",
        json={"id": "RUL-UNAUTH-1", "threat_id": "THR-T-001", "scope_kind": "component", "title": "Nope"},
        headers=h_analyst,
    ).status_code == 403

    # Admin can mutate global security catalog
    assert client.post(f"{P}/security/catalog/reload", headers=h_admin).status_code == 200
    assert client.post(
        f"{P}/security/catalog/threats",
        json={"id": "THR-ADM-74", "stride_category": "I", "title": "Admin Threat"},
        headers=h_admin,
    ).status_code == 201

    # 5. Audit log contains denials + security mutations/exports without leaking report body or secrets
    with SessionLocal() as db:
        logs = list(db.scalars(select(AuditLog)))
        actions = {row.action for row in logs}
        assert "auth.denied" in actions
        assert "security.finding.triage" in actions
        assert "security.report.create" in actions
        assert "security.report.read" in actions
        assert "security.catalog.threat.create" in actions
        for row in logs:
            details_str = str(row.details or {})
            assert "Confidential Alpha Report" not in details_str
            assert "content" not in (row.details or {})
            assert "api_key" not in (row.details or {})


@pytest.mark.security
def test_infra74_simulations_analysis_and_catalog_routers_rbac_matrix(client, monkeypatch):
    proj_a = client.post(f"{P}/projects", json={"name": "Catalog-Alpha"}).json()

    client.post(
        f"{P}/auth/users",
        json={"username": "cat_admin", "display_name": "Admin", "password": "AdminPassword123!", "global_role": "admin"},
    )
    arch_u = client.post(
        f"{P}/auth/users",
        json={"username": "cat_arch", "display_name": "Arch", "password": "ArchPassword123!", "global_role": "member"},
    ).json()
    viewer_u = client.post(
        f"{P}/auth/users",
        json={"username": "cat_viewer", "display_name": "Viewer", "password": "ViewerPassword123!", "global_role": "member"},
    ).json()
    client.post(
        f"{P}/auth/users",
        json={"username": "cat_unassigned", "display_name": "Unassigned", "password": "UnassignedPassword123!", "global_role": "member"},
    )
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": arch_u["id"], "role": "architect"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": viewer_u["id"], "role": "viewer"}).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "Infra74CatalogMasterKey2026!")

    h_admin = _login(client, "cat_admin", "AdminPassword123!")
    h_arch = _login(client, "cat_arch", "ArchPassword123!")
    h_viewer = _login(client, "cat_viewer", "ViewerPassword123!")
    h_unassigned = _login(client, "cat_unassigned", "UnassignedPassword123!")

    model = _sample_model("sim-gw", "Sim-GW")

    # 1. Anonymous rejected with 401 across all 6 remaining routers + templates
    anon_checks = [
        ("POST", f"{P}/analysis", model),
        ("POST", f"{P}/simulations/attack", {"model": model, "entry_component_ids": ["sim-gw"]}),
        ("POST", f"{P}/simulations/failure", {"model": model, "failed_component_ids": ["sim-gw"]}),
        ("GET", f"{P}/vulnerabilities", None),
        ("GET", f"{P}/vulnerabilities/sync-history", None),
        ("POST", f"{P}/vulnerabilities/match", model),
        ("POST", f"{P}/vulnerabilities/sync", {"sources": ["CISA_KEV"]}),
        ("GET", f"{P}/misconfigurations", None),
        ("POST", f"{P}/misconfigurations", {"code": "MISC-ANON", "product_key": "nginx", "title": "Anon Test", "detail": "d"}),
        ("GET", f"{P}/registry/versions", None),
        ("GET", f"{P}/registry/versions/nginx", None),
        ("GET", f"{P}/registry/misconfigs", None),
        ("GET", f"{P}/registry/misconfigs/nginx", None),
        ("GET", f"{P}/registry/components", None),
        ("GET", f"{P}/registry/relationships", None),
        ("POST", f"{P}/registry/components", {"key": "custom_x", "version": 1, "label": "X", "category": "compute", "schema": {"type": "object"}}),
        ("GET", f"{P}/manuals", None),
        ("POST", f"{P}/manuals/sync-catalog", None),
        ("POST", f"{P}/manuals/check-health", {"limit": 1}),
        ("POST", f"{P}/manuals/bulk-ai-resolve", {"provider": "local", "dry_run": True, "limit": 1}),
        ("GET", f"{P}/templates", None),
    ]
    for method, url, payload in anon_checks:
        res = client.request(method, url, json=payload)
        assert res.status_code == 401, f"Expected 401 for anonymous on {method} {url}, got {res.status_code}"

    # 2. Unassigned user (no project roles) rejected on model analysis/simulations/match
    assert client.post(f"{P}/analysis", json=model, headers=h_unassigned).status_code == 403
    assert client.post(f"{P}/simulations/attack", json={"model": model, "entry_component_ids": ["sim-gw"]}, headers=h_unassigned).status_code == 403
    assert client.post(f"{P}/simulations/failure", json={"model": model, "failed_component_ids": ["sim-gw"]}, headers=h_unassigned).status_code == 403
    assert client.post(f"{P}/vulnerabilities/match", json=model, headers=h_unassigned).status_code == 403

    # 3. Viewer can read catalogs/templates and run read-only analysis/match, CANNOT run simulations or global writes
    assert client.get(f"{P}/vulnerabilities", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/vulnerabilities/sync-history", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/misconfigurations", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/registry/versions", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/registry/components", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/registry/relationships", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/manuals", headers=h_viewer).status_code == 200
    assert client.get(f"{P}/templates", headers=h_viewer).status_code == 200
    assert client.post(f"{P}/analysis", json=model, headers=h_viewer).status_code == 200
    assert client.post(f"{P}/vulnerabilities/match", json=model, headers=h_viewer).status_code == 200

    assert client.post(f"{P}/simulations/attack", json={"model": model, "entry_component_ids": ["sim-gw"]}, headers=h_viewer).status_code == 403
    assert client.post(f"{P}/simulations/failure", json={"model": model, "failed_component_ids": ["sim-gw"]}, headers=h_viewer).status_code == 403

    # 4. Architect can run attack/failure simulations, but CANNOT execute admin/global mutations or external syncs
    assert client.post(f"{P}/simulations/attack", json={"model": model, "entry_component_ids": ["sim-gw"]}, headers=h_arch).status_code == 200
    assert client.post(f"{P}/simulations/failure", json={"model": model, "failed_component_ids": ["sim-gw"]}, headers=h_arch).status_code == 200

    apply_payload = {
        "provider": "local",
        "changes": [
            {
                "id": "component::nginx",
                "expected_updated_at": "2026-01-01T00:00:00Z",
                "before_url": "https://nginx.org/en/docs/",
                "after_url": "https://nginx.org/en/docs/",
            }
        ],
    }
    admin_only_checks = [
        ("POST", f"{P}/vulnerabilities", {"cve_id": "CVE-2026-99991", "product_key": "nginx", "title": "Test", "severity": "HIGH"}),
        ("DELETE", f"{P}/vulnerabilities/CVE-2026-99991", None),
        ("POST", f"{P}/vulnerabilities/sync", {"sources": ["CISA_KEV"]}),
        ("POST", f"{P}/misconfigurations", {"code": "MISC-RBAC-1", "product_key": "nginx", "title": "Test Misconfig", "detail": "Desc", "severity": "HIGH"}),
        ("PUT", f"{P}/misconfigurations/MISC-RBAC-1", {"title": "Updated"}),
        ("POST", f"{P}/misconfigurations/MISC-RBAC-1/reset", None),
        ("DELETE", f"{P}/misconfigurations/MISC-RBAC-1", None),
        ("POST", f"{P}/registry/components", {"key": "rbac_comp", "version": 1, "label": "RBAC Comp", "category": "compute", "schema": {"type": "object"}}),
        ("POST", f"{P}/manuals/sync-catalog", None),
        ("POST", f"{P}/manuals/check-health", {"limit": 1}),
        ("POST", f"{P}/manuals/bulk-ai-resolve", {"provider": "local", "dry_run": True, "limit": 1}),
        ("POST", f"{P}/manuals/apply-ai-updates", apply_payload),
        ("PUT", f"{P}/manuals/component::nginx", {"doc_url": "https://nginx.org/en/docs/"}),
        ("PUT", f"{P}/manuals/component::nginx/reset", None),
        ("POST", f"{P}/manuals/component::nginx/reset", None),
    ]
    for headers in (h_viewer, h_arch):
        for method, url, payload in admin_only_checks:
            res = client.request(method, url, json=payload, headers=headers)
            assert res.status_code == 403, f"Expected 403 for non-admin on {method} {url}, got {res.status_code}"

    # 5. Admin succeeds on global mutations and creates audit records
    v_create = client.post(
        f"{P}/vulnerabilities",
        json={"cve_id": "CVE-2026-99991", "product_key": "nginx", "title": "Admin CVE", "severity": "HIGH", "cvss_score": 7.5},
        headers=h_admin,
    )
    assert v_create.status_code == 201, v_create.text
    assert client.delete(f"{P}/vulnerabilities/CVE-2026-99991", headers=h_admin).status_code == 204

    m_create = client.post(
        f"{P}/misconfigurations",
        json={"code": "MISC-RBAC-1", "product_key": "nginx", "title": "Admin Misconfig", "detail": "Desc", "severity": "HIGH", "remediation": "Fix"},
        headers=h_admin,
    )
    assert m_create.status_code == 201, m_create.text
    m_code = m_create.json()["code"]
    assert client.put(f"{P}/misconfigurations/{m_code}", json={"title": "Admin Misconfig 2"}, headers=h_admin).status_code == 200
    assert client.delete(f"{P}/misconfigurations/{m_code}", headers=h_admin).status_code == 204

    r_create = client.post(
        f"{P}/registry/components",
        json={
            "key": "rbac_comp_ok",
            "version": 1,
            "label": "RBAC Comp",
            "category": "compute",
            "schema": {"type": "object", "additionalProperties": False, "properties": {}},
        },
        headers=h_admin,
    )
    assert r_create.status_code == 201, r_create.text

    assert client.post(f"{P}/manuals/sync-catalog", headers=h_admin).status_code == 200
    assert client.post(
        f"{P}/manuals/bulk-ai-resolve",
        json={"provider": "local", "dry_run": True, "limit": 1},
        headers=h_admin,
    ).status_code == 200

    with SessionLocal() as db:
        actions = {row.action for row in db.scalars(select(AuditLog))}
        assert "simulation.attack.run" in actions
        assert "simulation.failure.run" in actions
        assert "vulnerability.create" in actions
        assert "vulnerability.delete" in actions
        assert "misconfiguration.create" in actions
        assert "misconfiguration.delete" in actions
        assert "registry.component.create" in actions
        assert "manual.sync_catalog" in actions
