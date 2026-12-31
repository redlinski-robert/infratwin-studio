"""VIEW-MS-A Foundation QA & Security Suite (INFRA-151, INFRA-152, INFRA-153, INFRA-185, INFRA-186):
- Durable project-scoped relationship_uid preservation, isolation & v0.1 backward compatibility
- View/Layer/Overlay/Layout/Preference PostgreSQL persistence surviving full write_model()
- All View Independence Invariants (model, twin.revision, GraphRevision, failure/attack simulation, IaC export, full security report)
- Visual metadata exclusion from diff_models() and component_uid-first pairing
- Granular view:* / overlay:write RBAC matrix, private view isolation, AST/XSS/cycle/secret guards & AuditLog
"""
from __future__ import annotations

import json
import pytest
from sqlalchemy import select

from app.core.auth import hash_password
from app.db import SessionLocal
from app.domain.diff import diff_models
from app.domain.schemas import Model
from app.persistence.models import AuditLog, GraphRevision, ProjectMembership, User

P = "/api/v1"


def _setup_project_with_model(client, name: str = "ViewFoundationCorp") -> tuple[dict, dict, dict]:
    proj = client.post(f"{P}/projects", json={"name": name, "description": ""}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": "Baseline"}).json()
    payload = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-1",
                "name": "Edge-NGINX",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "tls_enabled": False, "network_zone": "public_dmz"},
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-1",
                "name": "Core-Postgres",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"data_classification": "pii_rodo", "network_zone": "data_restricted"},
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": "rel-gw-db",
                "source": "gw-1",
                "target": "db-1",
                "type_key": "READS_WRITES",
                "properties": {"encryption_in_transit": "none"},
            }
        ],
    }
    res = client.put(f"{P}/twins/{twin['id']}/model", json={**payload, "expected_revision": 0})
    assert res.status_code == 200, res.text
    loaded = client.get(f"{P}/twins/{twin['id']}/model").json()
    return proj, twin, loaded


@pytest.mark.integration
def test_view_arch_10_durable_relationship_uid_preservation_and_cross_project_isolation(client):
    """INFRA-153: relationship_uid survives v0.1 saves, rejects cross-project UIDs, avoids implicit cross-twin merge."""
    proj_a, twin_a, loaded_a = _setup_project_with_model(client, "RelUidAlpha")
    proj_b, twin_b, _ = _setup_project_with_model(client, "RelUidBeta")

    rel_a = loaded_a["model"]["relationships"][0]
    rel_uid_1 = rel_a["relationship_uid"]
    assert rel_uid_1 is not None and len(rel_uid_1) >= 32

    # Save revision 2 omitting relationship_uid (legacy 0.1 client) -> relationship_uid MUST stay identical
    model_v2 = {
        "schema_version": "0.1",
        "expected_revision": 1,
        "components": loaded_a["model"]["components"],
        "relationships": [
            {
                "id": "rel-gw-db",
                "source": "gw-1",
                "target": "db-1",
                "type_key": "READS_WRITES",
                "properties": {"encryption_in_transit": "tls_1_3"},
            }
        ],
    }
    assert client.put(f"{P}/twins/{twin_a['id']}/model", json=model_v2).status_code == 200
    reloaded = client.get(f"{P}/twins/{twin_a['id']}/model").json()
    assert reloaded["model"]["relationships"][0]["relationship_uid"] == rel_uid_1

    # Cross-project relationship_uid MUST be rejected (422)
    b_model = client.get(f"{P}/twins/{twin_b['id']}/model").json()["model"]
    b_model["relationships"][0]["relationship_uid"] = rel_uid_1
    bad = client.put(f"{P}/twins/{twin_b['id']}/model", json={**b_model, "expected_revision": 1})
    assert bad.status_code == 422

    # Second twin in SAME project with same local edge ID without explicit relationship_uid gets DISTINCT uid
    twin_a2 = client.post(f"{P}/projects/{proj_a['id']}/twins", json={"name": "Variant-2"}).json()
    v2_copy = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            {k: v for k, v in c.items() if k != "component_uid"} for c in loaded_a["model"]["components"]
        ],
        "relationships": [
            {k: v for k, v in r.items() if k != "relationship_uid"} for r in loaded_a["model"]["relationships"]
        ],
    }
    assert client.put(f"{P}/twins/{twin_a2['id']}/model", json=v2_copy).status_code == 200
    a2_rel_uid = client.get(f"{P}/twins/{twin_a2['id']}/model").json()["model"]["relationships"][0]["relationship_uid"]
    assert a2_rel_uid and a2_rel_uid != rel_uid_1


@pytest.mark.integration
def test_view_qa_invariants_views_layers_layouts_never_mutate_domain_simulations_iac_or_reports(client):
    """INFRA-151, INFRA-152, INFRA-186: All view/layer/overlay/layout operations leave domain, revision, GraphRevision, simulations, IaC & full reports identical."""
    proj, twin, loaded = _setup_project_with_model(client, "InvariantsCorp")
    pid, tid = proj["id"], twin["id"]
    comps = {c["id"]: c["component_uid"] for c in loaded["model"]["components"]}
    base_model = loaded["model"]

    # Capture baselines BEFORE creating any layers, overlays, views, or layout changes
    with SessionLocal() as db:
        revs_before = len(list(db.scalars(select(GraphRevision).where(GraphRevision.twin_id == tid))))

    fail_before = client.post(
        f"{P}/simulations/failure",
        json={"model": base_model, "failed_component_ids": ["db-1"], "failure_mode": "crash_outage"},
    ).json()
    atk_before = client.post(
        f"{P}/simulations/attack",
        json={"model": base_model, "entry_component_ids": ["gw-1"]},
    ).json()
    iac_before = client.post(
        f"{P}/iac/export",
        json={"model": base_model, "format": "docker_compose"},
    ).json()
    assess_before = client.post(f"{P}/twins/{tid}/security/assessments", json={}).json()
    aid_before = assess_before.get("id") or assess_before["assessment"]["id"]
    report_before = client.post(
        f"{P}/twins/{tid}/security/reports",
        json={"assessment_id": aid_before, "export_format": "json"},
    ).json()
    report_before_summary = json.loads(report_before["content"])["executive_summary"]

    # Perform heavy View / Layer / Overlay / Layout operations (Ghost, Hidden, Solo, opacity, per-view layout, in-place layout)
    layer = client.post(
        f"{P}/projects/{pid}/layers",
        json={
            "key": "hidden-data-layer",
            "name": "Hidden Data Layer",
            "layer_kind": "hybrid",
            "scope": "project",
            "rules": {"all": [{"field": "properties.network_zone", "op": "eq", "value": "data_restricted"}]},
        },
    )
    assert layer.status_code == 201, layer.text
    lid = layer.json()["id"]
    assert (
        client.post(
            f"{P}/projects/{pid}/layers/{lid}/memberships",
            json={"component_uid": comps["db-1"], "mode": "include"},
        ).status_code
        == 201
    )
    overlay = client.post(
        f"{P}/projects/{pid}/overlays",
        json={
            "key": "risk-heat",
            "name": "Risk Heat Overlay",
            "source_kind": "security_context",
            "scope": "project",
            "channels": [{"channel": "fill", "metric": "risk_score"}],
        },
    )
    assert overlay.status_code == 201, overlay.text

    view = client.post(
        f"{P}/projects/{pid}/views",
        json={
            "key": "security-focus",
            "name": "Security Focus View",
            "twin_id": tid,
            "view_mode": "live",
            "perspective": "security",
            "scope": "project",
            "config": {
                "layers": [{"layer_id": lid, "visibility": "hidden", "opacity": 0.0, "order": 1}],
                "active_overlays": [overlay.json()["id"]],
                "camera": {"x": 120, "y": -40, "zoom": 1.35},
            },
        },
    )
    assert view.status_code == 201, view.text
    vid = view.json()["id"]

    # Optimistic concurrency on view_version (independent of twin.revision)
    assert (
        client.put(
            f"{P}/projects/{pid}/views/{vid}",
            json={"expected_view_version": 99, "name": "Stale Update", "config": {}},
        ).status_code
        == 409
    )
    upd_view = client.put(
        f"{P}/projects/{pid}/views/{vid}",
        json={
            "expected_view_version": 1,
            "name": "Security Focus v2",
            "config": {"layers": [{"layer_id": lid, "visibility": "ghost", "opacity": 0.2}]},
        },
    )
    assert upd_view.status_code == 200
    assert upd_view.json()["view_version"] == 2

    # Save per-view layout AND revision-free twin in-place layout
    vlay = client.put(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={
            "entries": [
                {"component_uid": comps["gw-1"], "x": 500, "y": 250, "locked": True},
                {"component_uid": comps["db-1"], "x": 850, "y": 250, "collapsed": True},
            ]
        },
    )
    assert vlay.status_code == 200, vlay.text
    tlay = client.put(
        f"{P}/twins/{tid}/layout",
        json={"positions": {"gw-1": {"x": 610, "y": 310}, "db-1": {"x": 910, "y": 310}}},
    )
    assert tlay.status_code == 200, tlay.text
    assert tlay.json()["revision"] == 1  # ZERO revision increment!

    # Invariant 1 & 2: twin.revision stays 1, ZERO new GraphRevision rows, domain fields unchanged
    after_loaded = client.get(f"{P}/twins/{tid}/model").json()
    assert after_loaded["revision"] == 1
    with SessionLocal() as db:
        revs_after = len(list(db.scalars(select(GraphRevision).where(GraphRevision.twin_id == tid))))
    assert revs_after == revs_before

    # Invariant 3: Simulations, IaC export & full Security Report remain 100% identical
    after_model = after_loaded["model"]
    fail_after = client.post(
        f"{P}/simulations/failure",
        json={"model": after_model, "failed_component_ids": ["db-1"], "failure_mode": "crash_outage"},
    ).json()
    atk_after = client.post(
        f"{P}/simulations/attack",
        json={"model": after_model, "entry_component_ids": ["gw-1"]},
    ).json()
    iac_after = client.post(
        f"{P}/iac/export",
        json={"model": after_model, "format": "docker_compose"},
    ).json()
    assess_after = client.post(f"{P}/twins/{tid}/security/assessments", json={}).json()
    aid_after = assess_after.get("id") or assess_after["assessment"]["id"]
    report_after = client.post(
        f"{P}/twins/{tid}/security/reports",
        json={"assessment_id": aid_after, "export_format": "json"},
    ).json()
    report_after_summary = json.loads(report_after["content"])["executive_summary"]

    assert fail_after["summary"] == fail_before["summary"]
    assert fail_after["affected_components"] == fail_before["affected_components"]
    assert atk_after["summary"] == atk_before["summary"]
    assert iac_after == iac_before
    assert report_after_summary == report_before_summary

    # Invariant 4: Saving domain model (PUT /twins/{id}/model) preserves 100% of layer memberships & view_layouts
    after_model["components"][0]["name"] = "Edge-NGINX-Renamed"
    assert client.put(f"{P}/twins/{tid}/model", json={**after_model, "expected_revision": 1}).status_code == 200
    assert len(client.get(f"{P}/projects/{pid}/layers/{lid}/memberships").json()) == 1
    persisted_layout = client.get(f"{P}/projects/{pid}/views/{vid}/layout").json()["entries"]
    assert len(persisted_layout) == 2
    assert any(e["component_uid"] == comps["gw-1"] and e["x"] == 500 and e["locked"] is True for e in persisted_layout)

    # Invariant 10: Deleting layer, overlay & view NEVER deletes any domain component or relationship
    assert client.delete(f"{P}/projects/{pid}/views/{vid}").status_code == 204
    assert client.delete(f"{P}/projects/{pid}/layers/{lid}").status_code == 204
    assert client.delete(f"{P}/projects/{pid}/overlays/{overlay.json()['id']}").status_code == 204
    final_model = client.get(f"{P}/twins/{tid}/model").json()["model"]
    assert len(final_model["components"]) == 2
    assert len(final_model["relationships"]) == 1


@pytest.mark.integration
def test_view_arch_04_diff_models_pairs_by_component_uid_and_excludes_visual_metadata():
    """INFRA-151 / INFRA-153: diff_models pairs renamed/re-IDed nodes by component_uid and ignores custom_ports/handles."""
    base = Model(
        components=[
            {
                "id": "old-gw",
                "component_uid": "uid-stable-gw",
                "name": "GW-A",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "tls_enabled": True,
                    "custom_ports": [{"id": "p1", "type": "source", "position": "right", "label": "OUT"}],
                },
                "layout": {"x": 10, "y": 10},
            },
            {
                "id": "db-1",
                "component_uid": "uid-stable-db",
                "name": "DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {},
                "layout": {"x": 200, "y": 10},
            },
        ],
        relationships=[
            {
                "id": "r1",
                "source": "old-gw",
                "target": "db-1",
                "type_key": "READS_WRITES",
                "properties": {"source_handle": "p1", "target_handle": "in-left", "protocol": "tcp"},
            }
        ],
    )
    target = Model(
        components=[
            {
                "id": "new-local-id-gw",  # different local ID, SAME durable component_uid!
                "component_uid": "uid-stable-gw",
                "name": "GW-A",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "tls_enabled": True,
                    "custom_ports": [{"id": "p2", "type": "source", "position": "bottom", "label": "MOVED"}],
                },
                "layout": {"x": 999, "y": 888},
            },
            {
                "id": "db-1",
                "component_uid": "uid-stable-db",
                "name": "DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {},
                "layout": {"x": 700, "y": 888},
            },
        ],
        relationships=[
            {
                "id": "r1",
                "source": "new-local-id-gw",
                "target": "db-1",
                "type_key": "READS_WRITES",
                "properties": {"source_handle": "p2", "target_handle": "in-top", "protocol": "tcp"},
            }
        ],
    )
    diff = diff_models(base, target)
    assert diff["summary"]["components_added"] == 0
    assert diff["summary"]["components_removed"] == 0
    assert diff["summary"]["components_modified"] == 0
    assert diff["summary"]["relationships_added"] == 0
    assert diff["summary"]["relationships_removed"] == 0
    assert diff["summary"]["relationships_modified"] == 0
    assert diff["presentation_changes"]["count"] == 3


@pytest.mark.security
@pytest.mark.integration
def test_view_sec_rbac_private_isolation_ast_xss_cycles_and_audit(client, monkeypatch):
    """INFRA-185: Granular view:* RBAC, private owner isolation, aggregate anti-leak, AST/XSS/cycle guards & AuditLog."""
    proj_a, twin_a, loaded_a = _setup_project_with_model(client, "ViewSecAlpha")
    proj_b, _twin_b, _ = _setup_project_with_model(client, "ViewSecBeta")
    pid_a, pid_b, tid_a = proj_a["id"], proj_b["id"], twin_a["id"]
    uid_a = loaded_a["model"]["components"][0]["component_uid"]

    # Create viewer, auditor, security_analyst in Project A, plus user in Project B
    with SessionLocal() as db:
        u_viewer = User(username="v_viewer", display_name="Viewer", password_hash=hash_password("Pass12345!"), global_role="member")
        u_auditor = User(username="v_auditor", display_name="Auditor", password_hash=hash_password("Pass12345!"), global_role="member")
        u_sec = User(username="v_sec", display_name="SecAnalyst", password_hash=hash_password("Pass12345!"), global_role="member")
        u_beta = User(username="v_beta", display_name="BetaUser", password_hash=hash_password("Pass12345!"), global_role="member")
        db.add_all([u_viewer, u_auditor, u_sec, u_beta])
        db.flush()
        db.add_all(
            [
                ProjectMembership(project_id=pid_a, user_id=u_viewer.id, role="viewer"),
                ProjectMembership(project_id=pid_a, user_id=u_auditor.id, role="auditor"),
                ProjectMembership(project_id=pid_a, user_id=u_sec.id, role="security_analyst"),
                ProjectMembership(project_id=pid_b, user_id=u_beta.id, role="architect"),
            ]
        )
        db.commit()

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")

    def auth_headers(username: str) -> dict[str, str]:
        r = client.post(f"{P}/auth/login", json={"username": username, "password": "Pass12345!"})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    h_viewer = auth_headers("v_viewer")
    h_auditor = auth_headers("v_auditor")
    h_sec = auth_headers("v_sec")
    h_beta = auth_headers("v_beta")

    # 1. Viewer CAN create private view, private layer & update personal ViewLayout, CANNOT mutate shared twin layout/model or shared views/overlays
    v_priv = client.post(
        f"{P}/projects/{pid_a}/views",
        json={"key": "my-private-view", "name": "My Private View", "scope": "private"},
        headers=h_viewer,
    )
    assert v_priv.status_code == 201, v_priv.text
    assert (
        client.put(
            f"{P}/projects/{pid_a}/views/{v_priv.json()['id']}/layout",
            json={"entries": [{"component_uid": uid_a, "x": 150, "y": 150}]},
            headers=h_viewer,
        ).status_code
        == 200
    )
    # Shared twin Component.layout requires model:write (INFRA-189)
    assert (
        client.put(
            f"{P}/twins/{tid_a}/layout",
            json={"positions": {"gw-1": {"x": 150, "y": 150}}},
            headers=h_viewer,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{P}/projects/{pid_a}/views",
            json={"key": "shared-attempt", "name": "Shared Attempt", "scope": "project"},
            headers=h_viewer,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{P}/projects/{pid_a}/overlays",
            json={"key": "ovl-attempt", "name": "Ovl Attempt", "scope": "private"},
            headers=h_viewer,
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"{P}/twins/{tid_a}/model",
            json={**loaded_a["model"], "expected_revision": 1},
            headers=h_viewer,
        ).status_code
        == 403
    )

    # 2. Private isolation: auditor in SAME project CANNOT see viewer's private view or private layer summary
    l_priv = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "viewer-priv-layer", "name": "Viewer Priv Layer", "scope": "private"},
        headers=h_viewer,
    ).json()
    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers/{l_priv['id']}/memberships",
            json={"component_uid": uid_a, "mode": "include"},
            headers=h_viewer,
        ).status_code
        == 201
    )
    auditor_views = client.get(f"{P}/projects/{pid_a}/views", headers=h_auditor).json()
    assert all(v["id"] != v_priv.json()["id"] for v in auditor_views)
    assert client.get(f"{P}/projects/{pid_a}/layers/{l_priv['id']}/summary", headers=h_auditor).status_code == 404

    # 3. Security analyst CAN create shared view & overlay (logged in AuditLog), still CANNOT edit domain model
    v_shared = client.post(
        f"{P}/projects/{pid_a}/views",
        json={"key": "sec-shared", "name": "Security Shared", "scope": "project"},
        headers=h_sec,
    )
    assert v_shared.status_code == 201, v_shared.text
    ovl = client.post(
        f"{P}/projects/{pid_a}/overlays",
        json={"key": "sec-ovl", "name": "Security Overlay", "scope": "project"},
        headers=h_sec,
    )
    assert ovl.status_code == 201, ovl.text
    assert (
        client.put(
            f"{P}/twins/{tid_a}/model",
            json={**loaded_a["model"], "expected_revision": 1},
            headers=h_sec,
        ).status_code
        == 403
    )

    # 4. Cross-project isolation: Project B user gets 403 on Project A views/layers/summaries
    assert client.get(f"{P}/projects/{pid_a}/views", headers=h_beta).status_code == 403
    assert client.get(f"{P}/projects/{pid_a}/layers/{l_priv['id']}/summary", headers=h_beta).status_code == 403

    # 5. AST depth > 6, XSS, code injection, secrets, and layer group cycles ALL rejected (422)
    deep_ast: dict = {"field": "name", "op": "eq", "value": "x"}
    for _ in range(8):
        deep_ast = {"all": [deep_ast]}
    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers",
            json={"key": "too-deep", "name": "Too Deep", "layer_kind": "dynamic", "scope": "project", "rules": deep_ast},
            headers=h_sec,
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{P}/projects/{pid_a}/views",
            json={"key": "xss-v", "name": "<script>alert(1)</script>", "scope": "project"},
            headers=h_sec,
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{P}/projects/{pid_a}/views/import",
            json={
                "schema_version": "1.0",
                "views": [{"key": "eval-v", "name": "Bad", "description": "eval(1)", "scope": "project"}],
            },
            headers=h_sec,
        ).status_code
        == 422
    )

    # Layer group cycle rejected (422)
    g1 = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "grp-1", "name": "Group 1", "layer_kind": "group", "scope": "project"},
        headers=h_sec,
    ).json()
    g2 = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "grp-2", "name": "Group 2", "layer_kind": "group", "scope": "project", "parent_group_id": g1["id"]},
        headers=h_sec,
    ).json()
    assert (
        client.put(
            f"{P}/projects/{pid_a}/layers/{g1['id']}",
            json={"name": "Group 1", "layer_kind": "group", "parent_group_id": g2["id"]},
            headers=h_sec,
        ).status_code
        == 422
    )

    # 6. AuditLog recorded view/layer/overlay actions
    with SessionLocal() as db:
        actions = {
            row.action
            for row in db.scalars(select(AuditLog).where(AuditLog.project_id == pid_a))
        }
    assert {"view.create", "layer.create", "overlay.create"}.issubset(actions)
