"""VIEW-MS-D1 (INFRA-176): Backend tests for Saved Views lifecycle, private isolation,
sharing RBAC + optimistic concurrency + correlation_id audit, default view preference,
100% export/import round-trip, and zero domain mutation on delete.
"""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from app.core.auth import hash_password
from app.persistence.db import SessionLocal
from app.persistence.models import (
    AuditLog,
    GraphRevision,
    ProjectMembership,
    Twin,
    User,
    UserViewPreference,
    ViewDefinition,
)

P = "/api/v1"


def _create_project_with_model(client, name: str):
    proj = client.post(f"{P}/projects", json={"name": name}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name} Twin"}).json()
    model_payload = {
        "schema_version": "0.1",
        "expected_revision": twin["revision"],
        "components": [
            {
                "id": "fw1",
                "name": "Edge FW",
                "type_key": "firewall",
                "type_version": 1,
                "properties": {"exposed_public": True},
                "layout": {"x": 40, "y": 40},
            },
            {
                "id": "db1",
                "name": "Core DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"monthly_cost_pln": 2500},
                "layout": {"x": 260, "y": 40},
            },
        ],
        "relationships": [
            {
                "id": "rel1",
                "source": "fw1",
                "target": "db1",
                "type_key": "CONNECTS_TO",
                "properties": {"protocol": "TCP", "port": 5432},
            }
        ],
    }
    saved = client.put(f"{P}/twins/{twin['id']}/model", json=model_payload)
    assert saved.status_code == 200, saved.text
    return proj, {"id": twin["id"], "revision": saved.json()["revision"]}


def _setup_rbac_users(client, monkeypatch, project_id: str):
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    with SessionLocal() as db:
        u_arch = User(
            username="d1_arch",
            display_name="Architect D1",
            password_hash=hash_password("ArchPass123!"),
            global_role="member",
        )
        u_viewer = User(
            username="d1_viewer",
            display_name="Viewer D1",
            password_hash=hash_password("ViewPass123!"),
            global_role="member",
        )
        u_other = User(
            username="d1_other",
            display_name="Other Arch D1",
            password_hash=hash_password("OtherPass123!"),
            global_role="member",
        )
        db.add_all([u_arch, u_viewer, u_other])
        db.flush()
        db.add_all(
            [
                ProjectMembership(project_id=project_id, user_id=u_arch.id, role="architect"),
                ProjectMembership(project_id=project_id, user_id=u_viewer.id, role="viewer"),
                ProjectMembership(project_id=project_id, user_id=u_other.id, role="architect"),
            ]
        )
        db.commit()

    def login_headers(username: str, password: str) -> dict[str, str]:
        r = client.post(f"{P}/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    return (
        login_headers("d1_arch", "ArchPass123!"),
        login_headers("d1_viewer", "ViewPass123!"),
        login_headers("d1_other", "OtherPass123!"),
    )


@pytest.mark.integration
@pytest.mark.contract
def test_saved_view_full_lifecycle_export_import_roundtrip_and_zero_domain_mutation(client):
    """INFRA-176: Save, get, update (409 on stale version), duplicate, set-default, export -> import 100% round-trip, delete without deleting infrastructure."""
    proj, twin = _create_project_with_model(client, "SavedViewsLifecycle")
    pid, tid = proj["id"], twin["id"]
    rev_before = twin["revision"]
    with SessionLocal() as db:
        revs_before = db.scalar(select(func.count(GraphRevision.revision)))

    full_config = {
        "schema_version": "1.0",
        "active_preset_key": "security_engineering",
        "layer_visibility": {
            "network": "visible",
            "security": "visible",
            "observability": "ghost",
            "business_services": "hidden",
        },
        "layer_opacity": {"network": 0.9, "security": 1.0},
        "strict_exclude_layers": {"business_services": True},
        "layer_locks": {"security": {"layout": True, "config": False, "edit": True}},
        "solo_layer_keys": [],
        "solo_others_mode": "ghost",
        "multi_layer_policy": "union",
        "multi_layer_lock_policy": "any_locked",
        "global_ghost_opacity": 0.25,
        "element_opacity": {"components": 1.0, "edges": 0.85, "labels": 0.9},
        "active_overlay_key": "sec_cves_severity",
        "active_sim_dimension": "security",
        "edge_visibility_mode": "cross_layer",
        "selected_edge_types": ["CONNECTS_TO"],
        "show_hidden_dep_stubs": True,
        "master_filter": {
            "search_query": "db",
            "categories": ["Data"],
            "only_warnings": True,
            "only_with_cves": False,
        },
        "camera": {"x": 120.5, "y": -40.0, "zoom": 1.25},
        "ui_mode": "advanced",
        "group_by_host": True,
        "hide_host_edges": False,
    }

    # 1. Create saved view
    created_resp = client.post(
        f"{P}/projects/{pid}/views",
        json={
            "key": "audyt-dmz-q4",
            "name": "Audyt DMZ Q4",
            "twin_id": tid,
            "view_mode": "live",
            "perspective": "security",
            "scope": "private",
            "description": "Widok audytu DMZ z nakladka CVE",
            "config": full_config,
        },
    )
    assert created_resp.status_code == 201, created_resp.text
    created = created_resp.json()
    vid = created["id"]
    assert created["view_version"] == 1
    assert created["config"] == full_config

    # 2. GET detail
    detail_resp = client.get(f"{P}/projects/{pid}/views/{vid}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["id"] == vid

    # 3. Optimistic concurrency: stale version returns 409, valid version updates to v2
    stale_put = client.put(
        f"{P}/projects/{pid}/views/{vid}",
        json={
            "expected_view_version": 99,
            "name": "Stale Update",
            "perspective": "security",
            "config": full_config,
        },
    )
    assert stale_put.status_code == 409

    ok_put = client.put(
        f"{P}/projects/{pid}/views/{vid}",
        json={
            "expected_view_version": 1,
            "name": "Audyt DMZ Q4 (Final)",
            "perspective": "security",
            "description": "Zaktualizowany opis",
            "config": full_config,
        },
    )
    assert ok_put.status_code == 200, ok_put.text
    assert ok_put.json()["view_version"] == 2
    assert ok_put.json()["name"] == "Audyt DMZ Q4 (Final)"

    # 4. Duplicate view
    dup_resp = client.post(
        f"{P}/projects/{pid}/views/{vid}/duplicate",
        json={"name": "Audyt DMZ Q4 (Kopia)", "scope": "private"},
    )
    assert dup_resp.status_code == 201, dup_resp.text
    dup = dup_resp.json()
    assert dup["id"] != vid
    assert dup["key"] == "audyt-dmz-q4_copy"
    assert dup["config"] == full_config

    # 5. Set default view
    pref_resp = client.post(f"{P}/projects/{pid}/views/{vid}/set-default")
    assert pref_resp.status_code == 200, pref_resp.text
    assert pref_resp.json()["default_view_id"] == vid

    # 6. Export -> Re-import RAW export JSON directly into a second project restores 100% config & fields
    export_resp = client.get(f"{P}/projects/{pid}/views/{vid}/export")
    assert export_resp.status_code == 200, export_resp.text
    exported = export_resp.json()
    assert exported["schema_version"] == "1.0"
    assert "view" not in exported
    assert "owner_user_id" not in exported["views"][0]
    assert exported["views"][0]["twin_id"] is None
    assert exported["views"][0]["snapshot_id"] is None
    assert len(exported["views"]) == 1
    assert exported["views"][0]["config"] == full_config

    with SessionLocal() as db:
        export_audit = db.scalar(
            select(AuditLog)
            .where(AuditLog.project_id == pid, AuditLog.action == "view.export")
            .order_by(AuditLog.id.desc())
        )
        assert export_audit is not None
        assert export_audit.resource_id == vid

    proj2 = client.post(f"{P}/projects", json={"name": "ImportedTargetProject"}).json()
    pid2 = proj2["id"]
    # Post the RAW exported bundle directly (no cherry-picking) to verify Strict ViewImportRequest compatibility
    import_resp = client.post(f"{P}/projects/{pid2}/views/import", json=exported)
    assert import_resp.status_code == 201, import_resp.text
    assert import_resp.json()["views_created"] == 1

    imported_views = client.get(f"{P}/projects/{pid2}/views").json()
    assert len(imported_views) == 1
    assert imported_views[0]["name"] == "Audyt DMZ Q4 (Final)"
    assert imported_views[0]["perspective"] == "security"
    assert imported_views[0]["view_mode"] == "live"
    assert imported_views[0]["config"] == full_config

    # 7. Delete saved view clears dangling UserViewPreference.default_view_id and NEVER touches infrastructure!
    del_resp = client.delete(f"{P}/projects/{pid}/views/{vid}")
    assert del_resp.status_code == 204, del_resp.text

    prefs_after = client.get(f"{P}/projects/{pid}/view-preferences").json()
    assert prefs_after["default_view_id"] is None

    twin_after = client.get(f"{P}/twins/{tid}/model").json()
    assert twin_after["revision"] == rev_before
    assert len(twin_after["model"]["components"]) == 2
    assert len(twin_after["model"]["relationships"]) == 1

    with SessionLocal() as db:
        assert db.scalar(select(func.count(GraphRevision.revision))) == revs_before
        pref_rows = db.scalars(select(UserViewPreference).where(UserViewPreference.project_id == pid)).all()
        assert all(p.default_view_id != vid for p in pref_rows)


@pytest.mark.security
@pytest.mark.integration
def test_saved_views_private_isolation_share_rbac_409_and_audit_correlation_id(client, monkeypatch):
    """INFRA-176: Private view of User A is invisible (403/404) to User B; Viewer cannot share (403);
    Architect share requires matching version (409 on conflict) and writes AuditLog(action='view.share') with correlation_id.
    """
    proj, twin = _create_project_with_model(client, "SavedViewsRBAC")
    pid = proj["id"]
    h_arch, h_viewer, h_other = _setup_rbac_users(client, monkeypatch, pid)

    # Architect creates a private view
    create_a = client.post(
        f"{P}/projects/{pid}/views",
        headers=h_arch,
        json={
            "key": "arch-private-view",
            "name": "Prywatny Widok Architekta",
            "scope": "private",
            "perspective": "architecture",
            "config": {"active_overlay_key": "finops_cost_distribution"},
        },
    )
    assert create_a.status_code == 201, create_a.text
    vid_a = create_a.json()["id"]

    # User B (other architect) & Viewer CANNOT see, read, duplicate, share, set-default, export, or delete User A's private view
    for foreign_headers in (h_other, h_viewer):
        listed = client.get(f"{P}/projects/{pid}/views", headers=foreign_headers)
        assert listed.status_code == 200
        assert all(v["id"] != vid_a for v in listed.json())

        assert client.get(f"{P}/projects/{pid}/views/{vid_a}", headers=foreign_headers).status_code in (403, 404)
        assert (
            client.post(f"{P}/projects/{pid}/views/{vid_a}/duplicate", headers=foreign_headers, json={}).status_code
            in (403, 404)
        )
        assert (
            client.post(
                f"{P}/projects/{pid}/views/{vid_a}/share",
                headers=foreign_headers,
                json={"expected_view_version": 1, "scope": "project"},
            ).status_code
            in (403, 404)
        )
        assert client.post(f"{P}/projects/{pid}/views/{vid_a}/set-default", headers=foreign_headers).status_code in (
            403,
            404,
        )
        assert client.get(f"{P}/projects/{pid}/views/{vid_a}/export", headers=foreign_headers).status_code in (
            403,
            404,
        )
        assert client.delete(f"{P}/projects/{pid}/views/{vid_a}", headers=foreign_headers).status_code in (403, 404)

    # Viewer CAN create a personal private view, but CANNOT share it to project (403: view:write_shared)
    create_v = client.post(
        f"{P}/projects/{pid}/views",
        headers=h_viewer,
        json={"key": "viewer-priv", "name": "Widok Viewera", "scope": "private"},
    )
    assert create_v.status_code == 201, create_v.text
    vid_v = create_v.json()["id"]

    viewer_share = client.post(
        f"{P}/projects/{pid}/views/{vid_v}/share",
        headers=h_viewer,
        json={"expected_view_version": 1, "scope": "project"},
    )
    assert viewer_share.status_code == 403

    # Architect shares their view: stale version -> 409, matching version -> 200 + AuditLog(view.share) with correlation_id
    share_conflict = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/share",
        headers=h_arch,
        json={"expected_view_version": 5, "scope": "project"},
    )
    assert share_conflict.status_code == 409

    share_ok = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/share",
        headers={**h_arch, "X-Correlation-ID": "corr-view-share-176"},
        json={"expected_view_version": 1, "scope": "project"},
    )
    assert share_ok.status_code == 200, share_ok.text
    shared_item = share_ok.json()
    assert shared_item["scope"] == "project"
    assert shared_item["view_version"] == 2

    # Now User B and Viewer CAN read and duplicate the shared project view (and set it as their personal default)
    for member_headers in (h_other, h_viewer):
        r_get = client.get(f"{P}/projects/{pid}/views/{vid_a}", headers=member_headers)
        assert r_get.status_code == 200
        r_def = client.post(f"{P}/projects/{pid}/views/{vid_a}/set-default", headers=member_headers)
        assert r_def.status_code == 200
        assert r_def.json()["default_view_id"] == vid_a

    # Verify /access/status?project_id= accurately exposes project_role and view:write_shared per user
    st_viewer = client.get(f"{P}/access/status?project_id={pid}", headers=h_viewer).json()
    assert st_viewer["project_role"] == "viewer"
    assert "view:write_shared" not in st_viewer["project_permissions"]
    st_arch = client.get(f"{P}/access/status?project_id={pid}", headers=h_arch).json()
    assert st_arch["project_role"] == "architect"
    assert "view:write_shared" in st_arch["project_permissions"]

    # Non-owner architect (even with view:write_shared) CANNOT turn User A's shared view private (403)
    hijack_share = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/share",
        headers=h_other,
        json={"expected_view_version": 2, "scope": "private"},
    )
    assert hijack_share.status_code == 403
    hijack_put = client.put(
        f"{P}/projects/{pid}/views/{vid_a}",
        headers=h_other,
        json={
            "expected_view_version": 2,
            "name": "Attempted Private Hijack",
            "scope": "private",
            "config": {},
        },
    )
    assert hijack_put.status_code == 403

    # Project-scope duplicate auto-suffixes cleanly on collision
    dup_p1 = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/duplicate",
        headers=h_other,
        json={"scope": "project"},
    )
    assert dup_p1.status_code == 201, dup_p1.text
    assert dup_p1.json()["key"] == "arch-private-view_copy"
    dup_p2 = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/duplicate",
        headers=h_arch,
        json={"scope": "project"},
    )
    assert dup_p2.status_code == 201, dup_p2.text
    assert dup_p2.json()["key"] == "arch-private-view_copy_2"

    # Owner sets default for self, then unshares project -> private: other users' default_view_id MUST be cleared!
    assert client.post(f"{P}/projects/{pid}/views/{vid_a}/set-default", headers=h_arch).status_code == 200
    unshare_ok = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/share",
        headers=h_arch,
        json={"expected_view_version": 2, "scope": "private"},
    )
    assert unshare_ok.status_code == 200, unshare_ok.text
    assert unshare_ok.json()["scope"] == "private"
    assert client.get(f"{P}/projects/{pid}/view-preferences", headers=h_other).json()["default_view_id"] is None
    assert client.get(f"{P}/projects/{pid}/view-preferences", headers=h_viewer).json()["default_view_id"] is None
    assert client.get(f"{P}/projects/{pid}/view-preferences", headers=h_arch).json()["default_view_id"] == vid_a

    # Verify AuditLog recorded action='view.share' with correlation_id
    with SessionLocal() as db:
        audit_row = db.scalar(
            select(AuditLog)
            .where(AuditLog.project_id == pid, AuditLog.action == "view.share")
            .order_by(AuditLog.id.asc())
        )
        assert audit_row is not None
        assert audit_row.outcome == "allowed"
        assert audit_row.correlation_id is not None and len(audit_row.correlation_id) > 0
        assert audit_row.details.get("new_scope") == "project"
        assert audit_row.details.get("old_scope") == "private"
        # Ensure original Twin revision stayed untouched
        twin_row = db.get(Twin, twin["id"])
        assert twin_row is not None and twin_row.revision == twin["revision"]
        # Ensure view count matches created + 2 project duplicates
        assert db.scalar(select(func.count(ViewDefinition.id)).where(ViewDefinition.project_id == pid)) == 4


def test_share_view_enforces_owner_guard_and_clears_dangling_defaults(client, monkeypatch):
    """INFRA-368 / MAJOR-1 & MINOR-1: Non-owner cannot privatize or re-scope another user's shared view via /share;
    unsharing to private by owner clears dangling default_view_id of other users while keeping owner's default.
    """
    proj, _twin = _create_project_with_model(client, "ShareGuardAndDefaults")
    pid = proj["id"]
    h_arch, h_viewer, h_other = _setup_rbac_users(client, monkeypatch, pid)

    # Owner creates a private view, sets it as own default, and shares it to project
    created = client.post(
        f"{P}/projects/{pid}/views",
        headers=h_arch,
        json={"key": "team-ops-view", "name": "Team Ops", "scope": "private"},
    )
    assert created.status_code == 201, created.text
    vid = created.json()["id"]

    assert client.post(f"{P}/projects/{pid}/views/{vid}/set-default", headers=h_arch).status_code == 200
    shared = client.post(
        f"{P}/projects/{pid}/views/{vid}/share",
        headers=h_arch,
        json={"expected_view_version": 1, "scope": "project"},
    )
    assert shared.status_code == 200, shared.text

    # Non-owner architect & viewer set the shared view as their personal default
    for hdrs in (h_other, h_viewer):
        r = client.post(f"{P}/projects/{pid}/views/{vid}/set-default", headers=hdrs)
        assert r.status_code == 200
        assert r.json()["default_view_id"] == vid

    # Non-owner architect MUST get 403 when trying to privatize or re-scope (project -> org) via /share
    priv_attempt = client.post(
        f"{P}/projects/{pid}/views/{vid}/share",
        headers=h_other,
        json={"expected_view_version": 2, "scope": "private"},
    )
    assert priv_attempt.status_code == 403, priv_attempt.text

    org_attempt = client.post(
        f"{P}/projects/{pid}/views/{vid}/share",
        headers=h_other,
        json={"expected_view_version": 2, "scope": "org"},
    )
    assert org_attempt.status_code == 403, org_attempt.text

    # Owner unshares back to private -> 200 and clears other users' dangling default_view_id
    unshared = client.post(
        f"{P}/projects/{pid}/views/{vid}/share",
        headers=h_arch,
        json={"expected_view_version": 2, "scope": "private"},
    )
    assert unshared.status_code == 200, unshared.text
    assert unshared.json()["scope"] == "private"
    assert unshared.json()["view_version"] == 3

    assert client.get(f"{P}/projects/{pid}/view-preferences", headers=h_arch).json()["default_view_id"] == vid
    assert client.get(f"{P}/projects/{pid}/view-preferences", headers=h_other).json()["default_view_id"] is None
    assert client.get(f"{P}/projects/{pid}/view-preferences", headers=h_viewer).json()["default_view_id"] is None

    # Nonexistent project on set-default returns 404 (found(Project) guard)
    missing_proj = client.post(f"{P}/projects/00000000-0000-0000-0000-000000000000/views/{vid}/set-default", headers=h_arch)
    assert missing_proj.status_code == 404


def test_duplicate_and_clone_builtin_return_409_on_shared_key_conflict(client, monkeypatch):
    """INFRA-368 / MAJOR-2: ViewConflictError must map to HTTP 409 (never 422) on duplicate, clone-builtin, and share."""
    proj, _twin = _create_project_with_model(client, "SharedConflict409")
    pid = proj["id"]
    h_arch, _h_viewer, h_other = _setup_rbac_users(client, monkeypatch, pid)

    # User A creates shared project-scoped view, layer, and overlay
    v_a = client.post(
        f"{P}/projects/{pid}/views",
        headers=h_arch,
        json={"key": "shared-v-key", "name": "Shared View A", "scope": "project"},
    )
    assert v_a.status_code == 201, v_a.text
    vid_a = v_a.json()["id"]

    l_a = client.post(
        f"{P}/projects/{pid}/layers",
        headers=h_arch,
        json={"key": "shared-l-key", "name": "Shared Layer A", "layer_kind": "static", "scope": "project"},
    )
    assert l_a.status_code == 201, l_a.text

    o_a = client.post(
        f"{P}/projects/{pid}/overlays",
        headers=h_arch,
        json={
            "key": "shared-o-key",
            "name": "Shared Overlay A",
            "source_kind": "custom",
            "scope": "project",
        },
    )
    assert o_a.status_code == 201, o_a.text

    # User B triggers ViewConflictError via all 4 duplicate/clone endpoints -> MUST be 409 (not 422)
    dup_conflict = client.post(
        f"{P}/projects/{pid}/views/{vid_a}/duplicate",
        headers=h_other,
        json={"key": "shared-v-key", "scope": "project"},
    )
    assert dup_conflict.status_code == 409, dup_conflict.text

    clone_layer_conflict = client.post(
        f"{P}/projects/{pid}/layers/clone-builtin/network",
        headers=h_other,
        json={"key": "shared-l-key", "scope": "project"},
    )
    assert clone_layer_conflict.status_code == 409, clone_layer_conflict.text

    clone_ovl_conflict = client.post(
        f"{P}/projects/{pid}/overlays/clone-builtin/sec_vulnerabilities",
        headers=h_other,
        json={"key": "shared-o-key", "scope": "project"},
    )
    assert clone_ovl_conflict.status_code == 409, clone_ovl_conflict.text

    clone_preset_conflict = client.post(
        f"{P}/projects/{pid}/views/clone-builtin/infrastructure_overview",
        headers=h_other,
        json={"key": "shared-v-key", "scope": "project"},
    )
    assert clone_preset_conflict.status_code == 409, clone_preset_conflict.text

    # User B sharing a private view with a colliding shared key -> MUST also return 409
    v_b_priv = client.post(
        f"{P}/projects/{pid}/views",
        headers=h_other,
        json={"key": "shared-v-key", "name": "Private B Same Key", "scope": "private"},
    )
    assert v_b_priv.status_code == 201, v_b_priv.text
    share_conflict = client.post(
        f"{P}/projects/{pid}/views/{v_b_priv.json()['id']}/share",
        headers=h_other,
        json={"expected_view_version": 1, "scope": "project"},
    )
    assert share_conflict.status_code == 409, share_conflict.text


@pytest.mark.contract
def test_simulation_contract_trace_covers_all_dimension_changes_and_edgeless_components():
    """INFRA-171: Trace emitted by simulation_contract captures full dimension_changes and edge-less affected/mitigated nodes."""
    from app.domain.schemas import Model
    from app.domain.simulation_contract import build_simulation_visualization_from_attack

    model = Model.model_validate(
        {
            "schema_version": "0.1",
            "components": [
                {"id": "fw1", "name": "Edge FW", "type_key": "firewall", "type_version": 1, "properties": {"exposed_public": True}, "layout": {"x": 0, "y": 0}},
                {"id": "db1", "name": "Core DB", "type_key": "postgresql", "type_version": 1, "properties": {}, "layout": {"x": 200, "y": 0}},
                {"id": "waf1", "name": "WAF", "type_key": "firewall", "type_version": 1, "properties": {"exposed_public": True}, "layout": {"x": 400, "y": 0}},
                {"id": "pub1", "name": "Public Site", "type_key": "web_server", "type_version": 1, "properties": {"exposed_public": True}, "layout": {"x": 600, "y": 0}},
            ],
            "relationships": [
                {"id": "r1", "source": "fw1", "target": "db1", "type_key": "CONNECTS_TO", "properties": {}},
            ],
        }
    )
    attack_res = {
        "attack_profile": "ransomware",
        "attacker_skill": "high",
        "graph_overlay": {
            "breached_entry_ids": ["fw1"],
            "compromised_ids": ["db1"],
            "data_breach_ids": ["db1"],
            "disrupted_ids": ["db1"],
            "defended_ids": ["waf1"],
            "attack_edge_ids": ["r1"],
            "blocked_edge_ids": [],
        },
        "summary": {},
    }
    vis = build_simulation_visualization_from_attack(
        model=model,
        twin_id="twin-1",
        model_revision=1,
        attack_result=attack_res,
    )
    by_target = {st.target_id: st for st in vis.trace}
    assert "fw1" in by_target
    assert "db1" in by_target
    assert "waf1" in by_target  # edge-less mitigated node covered
    assert by_target["db1"].dimension_changes.get("confidentiality") == "breached"
    assert by_target["db1"].dimension_changes.get("availability") == "failed"
    assert by_target["db1"].dimension_changes.get("performance") == "degraded"
    assert by_target["waf1"].dimension_changes.get("security") == "blocked"
    assert vis.components["pub1"].dimensions.reachability == "exposed"
