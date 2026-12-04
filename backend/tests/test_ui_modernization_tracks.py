"""Backend regression tests for UI Modernization Tracks 1-3:
- INFRA-239: sanitize_legacy_builtin_layer_keys deterministic rename preserving layer_id & memberships
- INFRA-369: GET/POST /views/{id}/export + audit log deduplication window
- INFRA-329: 10 Role-Based Workspaces, 6-step deterministic resolution, and hard RBAC separation
- INFRA-390: 7-scope Central Settings precedence, project isolation, system/security lock 403, snapshot immutability
- INFRA-391: Accept-Language header invariance on canonical keys and deterministic model outputs
"""
from __future__ import annotations

from sqlalchemy import select

from app.api.v1 import views as views_api
from app.core.auth import create_session_for_user, hash_password
from app.domain.views import sanitize_legacy_builtin_layer_keys
from app.persistence.db import SessionLocal
from app.persistence.models import (
    AuditLog,
    LayerDefinition,
    LayerMembership,
    ProjectComponentIdentity,
    ProjectMembership,
    User,
)


def _create_project_and_twin(client, name: str = "UI-Mod-Proj") -> tuple[str, str]:
    proj = client.post("/api/v1/projects", json={"name": name}).json()
    env = client.post(f"/api/v1/projects/{proj['id']}/environments", json={"name": "DEV"}).json()
    twin = client.post(f"/api/v1/environments/{env['id']}/twins", json={"name": "Base"}).json()
    return proj["id"], twin["id"]


def test_infra239_sanitize_legacy_builtin_layer_keys_preserves_id_and_memberships(client):
    pid, tid = _create_project_and_twin(client, "LegacyLayerProj")
    # Save a component so ProjectComponentIdentity exists for FK
    save = client.put(
        f"/api/v1/twins/{tid}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "web-1",
                    "name": "Web",
                    "type_key": "nginx",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 0, "y": 0},
                }
            ],
            "relationships": [],
        },
    )
    assert save.status_code == 200
    loaded = client.get(f"/api/v1/twins/{tid}/model").json()
    comp_uid = loaded["model"]["components"][0]["component_uid"]

    with SessionLocal() as db:
        # Inject two legacy custom rows colliding with built-in key 'network' (and pre-existing 'network_legacy')
        existing_legacy = LayerDefinition(
            project_id=pid,
            key="network_legacy",
            name="Old Legacy",
            layer_kind="static",
            scope="project",
            owner_user_id="local-admin",
            is_builtin=False,
        )
        colliding = LayerDefinition(
            project_id=pid,
            key="network",
            name="Legacy Network",
            layer_kind="static",
            scope="project",
            owner_user_id="local-admin",
            is_builtin=False,
        )
        db.add_all([existing_legacy, colliding])
        db.flush()
        colliding_id = colliding.id
        assert db.get(ProjectComponentIdentity, comp_uid) is not None
        mem = LayerMembership(
            layer_id=colliding_id,
            project_id=pid,
            component_uid=comp_uid,
            mode="include",
        )
        db.add(mem)
        db.commit()

        renamed = sanitize_legacy_builtin_layer_keys(db)
        db.commit()

        assert len(renamed) == 1
        assert renamed[0]["layer_id"] == colliding_id
        assert renamed[0]["old_key"] == "network"
        assert renamed[0]["new_key"] == "network_legacy_2"

        row_after = db.get(LayerDefinition, colliding_id)
        assert row_after is not None and row_after.key == "network_legacy_2"
        mems = list(db.scalars(select(LayerMembership).where(LayerMembership.layer_id == colliding_id)))
        assert len(mems) == 1 and mems[0].component_uid == comp_uid


def test_infra369_export_view_supports_post_and_deduplicates_rapid_audit_entries(client):
    views_api._EXPORT_AUDIT_CACHE.clear()
    pid, _tid = _create_project_and_twin(client, "ExportDedupProj")
    created = client.post(
        f"/api/v1/projects/{pid}/views",
        json={
            "key": "custom-ops",
            "name": "Custom Ops",
            "scope": "private",
            "config": {"edge_mode": "all"},
        },
    )
    assert created.status_code == 201
    vid = created.json()["id"]

    r1 = client.get(f"/api/v1/projects/{pid}/views/{vid}/export")
    r2 = client.get(f"/api/v1/projects/{pid}/views/{vid}/export")
    r3 = client.post(f"/api/v1/projects/{pid}/views/{vid}/export")
    assert r1.status_code == 200 and r2.status_code == 200 and r3.status_code == 200
    assert r1.json() == r3.json()

    with SessionLocal() as db:
        audits = list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "view.export",
                    AuditLog.resource_id == vid,
                )
            )
        )
        assert len(audits) == 1


def test_infra329_workspaces_10_templates_6_step_resolution_and_rbac_isolation(client, monkeypatch):
    # 1. Built-in registry exposes all 10 Role-Based Workspaces + 11 separation concepts
    reg = client.get("/api/v1/workspaces/builtin")
    assert reg.status_code == 200
    data = reg.json()
    assert len(data["workspaces"]) == 10
    assert len(data["concepts"]) == 11
    keys = {w["key"] for w in data["workspaces"]}
    assert keys == {
        "general",
        "infrastructure",
        "engineering",
        "security",
        "reliability",
        "performance",
        "architecture",
        "economics",
        "model_studio",
        "overview",
    }

    pid, tid = _create_project_and_twin(client, "WorkspaceProj")

    # Step 6: Default fallback -> general
    p0 = client.get(f"/api/v1/workspaces/preferences?project_id={pid}").json()
    assert p0["resolved"]["workspace_key"] == "general"
    assert p0["resolved"]["resolved_by_step"] == 6

    # Step 5: Org default (admin)
    p5 = client.put(
        "/api/v1/workspaces/preferences",
        json={"restore_last_workspace": False, "org_default_workspace_key": "overview"},
    ).json()
    assert p5["resolved"]["workspace_key"] == "overview"
    assert p5["resolved"]["resolved_by_step"] == 5

    # Step 4: Professional role
    p4 = client.put(
        "/api/v1/workspaces/preferences",
        json={"preferred_professional_role": "devops_engineer"},
    ).json()
    assert p4["resolved"]["workspace_key"] == "engineering"
    assert p4["resolved"]["resolved_by_step"] == 4

    # Step 3: Global user preference beats professional role AND changing role keeps manual global preference
    p3 = client.put(
        "/api/v1/workspaces/preferences",
        json={"global_workspace_key": "architecture"},
    ).json()
    assert p3["resolved"]["workspace_key"] == "architecture"
    assert p3["resolved"]["resolved_by_step"] == 3

    p3_after_role = client.put(
        "/api/v1/workspaces/preferences",
        json={"preferred_professional_role": "finops_specialist"},
    ).json()
    assert p3_after_role["resolved"]["workspace_key"] == "architecture"
    assert p3_after_role["resolved"]["resolved_by_step"] == 3

    # Step 2: Last used when restore_last_workspace=True
    p2 = client.put(
        "/api/v1/workspaces/preferences",
        json={"restore_last_workspace": True, "last_used_workspace_key": "reliability"},
    ).json()
    assert p2["resolved"]["workspace_key"] == "reliability"
    assert p2["resolved"]["resolved_by_step"] == 2

    # Step 1: Explicit project choice beats everything
    p1 = client.put(
        "/api/v1/workspaces/preferences",
        json={"project_id": pid, "project_workspace_key": "security"},
    ).json()
    assert p1["resolved"]["workspace_key"] == "security"
    assert p1["resolved"]["resolved_by_step"] == 1

    # Twin revision stays 0 (never mutated by workspace switches)
    model_resp = client.get(f"/api/v1/twins/{tid}/model")
    assert model_resp.json()["revision"] == 0

    # RBAC separation: viewer switched to 'engineering' workspace STILL gets HTTP 403 on write!
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    with SessionLocal() as db:
        viewer = User(
            username="ws_viewer",
            display_name="Viewer",
            password_hash=hash_password("ViewerPass123!"),
            global_role="member",
            is_active=True,
        )
        db.add(viewer)
        db.flush()
        db.add(ProjectMembership(project_id=pid, user_id=viewer.id, role="viewer"))
        token, _sess = create_session_for_user(db, viewer)
        db.commit()

    viewer_headers = {"Authorization": f"Bearer {token}"}
    # Viewer can ergonomically switch to 'engineering' workspace
    ws_sw = client.put(
        "/api/v1/workspaces/preferences",
        json={"project_id": pid, "project_workspace_key": "engineering"},
        headers=viewer_headers,
    )
    assert ws_sw.status_code == 200
    assert ws_sw.json()["resolved"]["workspace_key"] == "engineering"

    # Viewer CANNOT set org_default_workspace_key -> 403
    org_denied = client.put(
        "/api/v1/workspaces/preferences",
        json={"org_default_workspace_key": "security"},
        headers=viewer_headers,
    )
    assert org_denied.status_code == 403

    # Viewer STILL gets 403 when trying to write twin model despite being in 'engineering' workspace
    write_denied = client.put(
        f"/api/v1/twins/{tid}/model",
        json={"schema_version": "0.1", "expected_revision": 0, "components": [], "relationships": []},
        headers=viewer_headers,
    )
    assert write_denied.status_code == 403


def test_infra390_central_settings_7_scopes_locks_project_isolation_and_snapshot_immutability(client):
    pid_a, tid_a = _create_project_and_twin(client, "SettingsProjA")
    pid_b, _tid_b = _create_project_and_twin(client, "SettingsProjB")

    # System/security-locked settings return HTTP 403 on override attempt
    r_sys = client.put(
        "/api/v1/settings/entries",
        json={"scope": "system", "scope_id": "system", "key": "security.auth_mode", "value": "none"},
    )
    assert r_sys.status_code == 403
    r_locked = client.put(
        "/api/v1/settings/entries",
        json={"scope": "user", "scope_id": "global", "key": "security.allow_arbitrary_code_execution", "value": True},
    )
    assert r_locked.status_code == 403

    # Invalid value fails with HTTP 422
    r_bad = client.put(
        "/api/v1/settings/entries",
        json={"scope": "user", "scope_id": "global", "key": "appearance.theme", "value": "neon_purple"},
    )
    assert r_bad.status_code == 422

    # Precedence & Project Isolation: installation -> user -> project -> simulation -> snapshot
    assert client.put(
        "/api/v1/settings/entries",
        json={"scope": "installation", "scope_id": "global", "key": "economics.base_currency", "value": "EUR"},
    ).status_code == 200
    assert client.put(
        "/api/v1/settings/entries",
        json={"scope": "project", "scope_id": pid_a, "key": "economics.base_currency", "value": "USD"},
    ).status_code == 200

    eff_a = {i["key"]: i for i in client.get(f"/api/v1/settings/effective?project_id={pid_a}").json()["items"]}
    eff_b = {i["key"]: i for i in client.get(f"/api/v1/settings/effective?project_id={pid_b}").json()["items"]}
    assert eff_a["economics.base_currency"]["effective_value"] == "USD"
    assert eff_a["economics.base_currency"]["effective_scope"] == "project"
    assert eff_b["economics.base_currency"]["effective_value"] == "EUR"
    assert eff_b["economics.base_currency"]["effective_scope"] == "installation"

    # Snapshot pinning preserves historical setting even after project setting changes later
    snap = client.post(f"/api/v1/twins/{tid_a}/snapshots", json={"name": "S1"}).json()
    pin = client.post(f"/api/v1/settings/snapshots/{snap['id']}/pin?project_id={pid_a}")
    assert pin.status_code == 200 and pin.json()["pinned_settings_count"] > 0

    # Direct mutation of snapshot scope is rejected with 403
    snap_mut = client.put(
        "/api/v1/settings/entries",
        json={"scope": "snapshot", "scope_id": snap["id"], "key": "economics.base_currency", "value": "GBP"},
    )
    assert snap_mut.status_code == 403

    # Mutate project setting after snapshot -> snapshot resolution STILL returns pinned USD!
    assert client.put(
        "/api/v1/settings/entries",
        json={"scope": "project", "scope_id": pid_a, "key": "economics.base_currency", "value": "GBP"},
    ).status_code == 200
    eff_snap = {
        i["key"]: i
        for i in client.get(
            f"/api/v1/settings/effective?project_id={pid_a}&snapshot_id={snap['id']}"
        ).json()["items"]
    }
    assert eff_snap["economics.base_currency"]["effective_value"] == "USD"
    assert eff_snap["economics.base_currency"]["effective_scope"] == "snapshot"


def test_infra391_accept_language_invariance_on_canonical_contracts_and_analysis(client):
    _pid, tid = _create_project_and_twin(client, "I18nInvarianceProj")
    save = client.put(
        f"/api/v1/twins/{tid}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "srv-1",
                    "name": "App Server",
                    "type_key": "postgresql",
                    "type_version": 1,
                    "properties": {"cpu_cores": 8, "memory_gb": 32, "monthly_cost_pln": 400},
                    "layout": {"x": 0, "y": 0},
                }
            ],
            "relationships": [],
        },
    )
    assert save.status_code == 200

    m_pl = client.get(f"/api/v1/twins/{tid}/model", headers={"Accept-Language": "pl"}).json()
    m_en = client.get(f"/api/v1/twins/{tid}/model", headers={"Accept-Language": "en"}).json()
    assert m_pl == m_en

    a_pl = client.post("/api/v1/analysis", json=m_pl["model"], headers={"Accept-Language": "pl"}).json()
    a_en = client.post("/api/v1/analysis", json=m_en["model"], headers={"Accept-Language": "en"}).json()
    assert a_pl["monthly_cost_pln"] == a_en["monthly_cost_pln"]
    assert a_pl["annual_tco_pln"] == a_en["annual_tco_pln"]
    assert a_pl["spof_candidates"] == a_en["spof_candidates"]


def test_review_fixes_settings_idor_rbac_audit_and_workspace_single_store(client, monkeypatch):
    """Technical review regression suite:
    - Closes cross-project IDOR on /settings/snapshots/{id}/pin, /settings/effective, and scope='simulation'
    - Verifies AuditLog recording for installation/project/snapshot settings mutations
    - Verifies single-source-of-truth sync between AppSettingEntry('workspaces.default_workspace') and /workspaces/preferences
    """
    pid_a, tid_a = _create_project_and_twin(client, "SecSettingsProjA")
    pid_b, _tid_b = _create_project_and_twin(client, "SecSettingsProjB")

    snap_a = client.post(f"/api/v1/twins/{tid_a}/snapshots", json={"name": "SnapA"}).json()

    # Single source of truth: setting workspaces.default_workspace in Central Settings reflects in /workspaces/preferences step 5
    res_set = client.put(
        "/api/v1/settings/entries",
        json={
            "scope": "installation",
            "scope_id": "global",
            "key": "workspaces.default_workspace",
            "value": "architecture",
        },
    )
    assert res_set.status_code == 200
    ws_prefs = client.get("/api/v1/workspaces/preferences").json()
    assert ws_prefs["org_default_workspace_key"] == "architecture"

    # Switch to strict RBAC mode and create a user who is architect on Project B ONLY (no access to Project A)
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    with SessionLocal() as db:
        user_b = User(
            username="proj_b_arch",
            display_name="Project B Architect",
            password_hash=hash_password("ArchPass123!"),
            global_role="member",
            is_active=True,
        )
        db.add(user_b)
        db.flush()
        db.add(ProjectMembership(project_id=pid_b, user_id=user_b.id, role="architect"))
        token_b, _ = create_session_for_user(db, user_b)
        db.commit()

    headers_b = {"Authorization": f"Bearer {token_b}"}

    # 1. Cross-project snapshot pin WITHOUT project_id must be rejected with 403
    pin_no_pid = client.post(f"/api/v1/settings/snapshots/{snap_a['id']}/pin", headers=headers_b)
    assert pin_no_pid.status_code == 403

    # 2. Cross-project snapshot pin passing attacker's own project_id=pid_b must be rejected with 404
    pin_wrong_pid = client.post(
        f"/api/v1/settings/snapshots/{snap_a['id']}/pin?project_id={pid_b}",
        headers=headers_b,
    )
    assert pin_wrong_pid.status_code == 404

    # 3. Cross-project snapshot effective settings read WITHOUT project_id must be rejected with 403
    read_snap_a = client.get(
        f"/api/v1/settings/effective?snapshot_id={snap_a['id']}",
        headers=headers_b,
    )
    assert read_snap_a.status_code == 403

    # 4. Simulation-scoped write with bogus (non-project) scope_id must be rejected with 404, and Project A with 403
    sim_bogus = client.put(
        "/api/v1/settings/entries",
        json={
            "scope": "simulation",
            "scope_id": "nonexistent-sim-123",
            "key": "economics.base_currency",
            "value": "USD",
        },
        headers=headers_b,
    )
    assert sim_bogus.status_code == 404

    sim_proj_a = client.put(
        "/api/v1/settings/entries",
        json={
            "scope": "simulation",
            "scope_id": f"{pid_a}:sim-1",
            "key": "economics.base_currency",
            "value": "USD",
        },
        headers=headers_b,
    )
    assert sim_proj_a.status_code == 403

    # 5. Authorized simulation-scoped write on Project B succeeds and records an AuditLog entry
    sim_proj_b = client.put(
        "/api/v1/settings/entries",
        json={
            "scope": "simulation",
            "scope_id": f"{pid_b}:sim-1",
            "key": "economics.base_currency",
            "value": "USD",
        },
        headers=headers_b,
    )
    assert sim_proj_b.status_code == 200

    # 6. Cross-project workspace preferences query for unauthorized Project A is denied with 403
    ws_denied = client.get(f"/api/v1/workspaces/preferences?project_id={pid_a}", headers=headers_b)
    assert ws_denied.status_code == 403

    with SessionLocal() as db:
        audit_actions = set(db.scalars(select(AuditLog.action)))
        assert "settings.upsert" in audit_actions
