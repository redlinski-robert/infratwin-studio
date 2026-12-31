"""Regression and QA gate suite for review bugfixes INFRA-189, INFRA-190, INFRA-191, INFRA-192, INFRA-193, INFRA-194, INFRA-195."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.auth import hash_password
from app.db import SessionLocal
from app.persistence.models import (
    AuditLog,
    ComponentDimensionMembership,
    DeploymentStage,
    GraphRevision,
    ProjectMembership,
    TrustBoundary,
    User,
)

P = "/api/v1"


def _seed_project(client, name: str) -> tuple[dict, dict, dict]:
    proj = client.post(f"{P}/projects", json={"name": name, "description": ""}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": "Baseline"}).json()
    payload = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            {
                "id": "app-1",
                "name": "App-API",
                "type_key": "app_basic",
                "type_version": 1,
                "properties": {"tls_enabled": True},
                "layout": {"x": 100, "y": 100},
            },
            {
                "id": "db-1",
                "name": "Core-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"data_classification": "pii_rodo"},
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": "rel-app-db",
                "source": "app-1",
                "target": "db-1",
                "type_key": "READS_WRITES",
                "properties": {"encryption_in_transit": "tls_1_3"},
            }
        ],
    }
    res = client.put(f"{P}/twins/{twin['id']}/model", json=payload)
    assert res.status_code == 200, res.text
    loaded = client.get(f"{P}/twins/{twin['id']}/model").json()
    return proj, twin, loaded


def _setup_six_roles(client, monkeypatch, project_id: str, prefix: str) -> dict[str, dict[str, str]]:
    roles = ("viewer", "auditor", "security_analyst", "devops", "architect", "admin")
    with SessionLocal() as db:
        for role in roles:
            user = User(
                username=f"{prefix}_{role}",
                display_name=role.title(),
                password_hash=hash_password("StrongPass123!"),
                global_role="member",
            )
            db.add(user)
            db.flush()
            db.add(ProjectMembership(project_id=project_id, user_id=user.id, role=role))
        db.commit()

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    headers: dict[str, dict[str, str]] = {}
    for role in roles:
        r = client.post(
            f"{P}/auth/login",
            json={"username": f"{prefix}_{role}", "password": "StrongPass123!"},
        )
        assert r.status_code == 200, r.text
        headers[role] = {"Authorization": f"Bearer {r.json()['access_token']}"}
    return headers


@pytest.mark.security
@pytest.mark.integration
def test_infra189_infra195_full_six_role_rbac_matrix_layout_scope_export_import(client, monkeypatch):
    """INFRA-189 + INFRA-195: 6-role RBAC matrix for shared twin layout, personal ViewLayout, scope hijack, export & import."""
    proj, twin, loaded = _seed_project(client, "SixRoleMatrixCorp")
    pid, tid = proj["id"], twin["id"]
    uid_app = loaded["model"]["components"][0]["component_uid"]
    hdrs = _setup_six_roles(client, monkeypatch, pid, "m6")

    # 1. PUT /twins/{id}/layout requires model:write (only devops, architect, admin allowed) + AuditLog, 0 rev bump, 0 GraphRevision rows
    with SessionLocal() as db:
        revs_before = len(list(db.scalars(select(GraphRevision).where(GraphRevision.twin_id == tid))))

    for denied_role in ("viewer", "auditor", "security_analyst"):
        r = client.put(
            f"{P}/twins/{tid}/layout",
            json={"positions": {"app-1": {"x": 222, "y": 333}}},
            headers=hdrs[denied_role],
        )
        assert r.status_code == 403, f"Role {denied_role} must not mutate shared twin layout"

    for allowed_role in ("devops", "architect", "admin"):
        r = client.put(
            f"{P}/twins/{tid}/layout",
            json={"positions": {"app-1": {"x": 250, "y": 350}}},
            headers=hdrs[allowed_role],
        )
        assert r.status_code == 200, r.text
        assert r.json()["revision"] == 1
        assert r.json()["updated_count"] == 1

    with SessionLocal() as db:
        revs_after = len(list(db.scalars(select(GraphRevision).where(GraphRevision.twin_id == tid))))
        layout_audits = list(
            db.scalars(
                select(AuditLog).where(AuditLog.project_id == pid, AuditLog.action == "twin.layout.update")
            )
        )
    assert revs_after == revs_before
    assert len(layout_audits) == 3

    # 2. Viewer and auditor CAN still persist personal ViewLayout on their own private view, NOT on shared view
    shared_v = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "team-overview", "name": "Team Overview", "scope": "project"},
        headers=hdrs["architect"],
    ).json()
    for ro_role in ("viewer", "auditor"):
        pv = client.post(
            f"{P}/projects/{pid}/views",
            json={"key": f"{ro_role}-mine", "name": f"{ro_role} Private", "scope": "private"},
            headers=hdrs[ro_role],
        )
        assert pv.status_code == 201
        assert (
            client.put(
                f"{P}/projects/{pid}/views/{pv.json()['id']}/layout",
                json={"entries": [{"component_uid": uid_app, "x": 10, "y": 20}]},
                headers=hdrs[ro_role],
            ).status_code
            == 200
        )
        assert (
            client.put(
                f"{P}/projects/{pid}/views/{shared_v['id']}/layout",
                json={"entries": [{"component_uid": uid_app, "x": 10, "y": 20}]},
                headers=hdrs[ro_role],
            ).status_code
            == 403
        )

    # 3. Scope hijack protection: non-owner security_analyst, devops, and even admin CANNOT privatize architect's shared view/layer/overlay
    shared_l = client.post(
        f"{P}/projects/{pid}/layers",
        json={"key": "shared-net", "name": "Shared Net", "scope": "project"},
        headers=hdrs["architect"],
    ).json()
    shared_o = client.post(
        f"{P}/projects/{pid}/overlays",
        json={"key": "shared-ovl", "name": "Shared Ovl", "scope": "project"},
        headers=hdrs["architect"],
    ).json()

    for other_role in ("security_analyst", "devops", "admin"):
        assert (
            client.put(
                f"{P}/projects/{pid}/views/{shared_v['id']}",
                json={"expected_view_version": 1, "name": "Hijacked", "scope": "private"},
                headers=hdrs[other_role],
            ).status_code
            == 403
        )
        assert (
            client.put(
                f"{P}/projects/{pid}/layers/{shared_l['id']}",
                json={"name": "Hijacked Layer", "scope": "private"},
                headers=hdrs[other_role],
            ).status_code
            == 403
        )
        assert (
            client.put(
                f"{P}/projects/{pid}/overlays/{shared_o['id']}",
                json={"name": "Hijacked Ovl", "scope": "private"},
                headers=hdrs[other_role],
            ).status_code
            == 403
        )

    # Non-owner non-admin cannot promote project -> org, whereas admin CAN promote project -> org
    assert (
        client.put(
            f"{P}/projects/{pid}/views/{shared_v['id']}",
            json={"expected_view_version": 1, "name": "Org View", "scope": "org"},
            headers=hdrs["devops"],
        ).status_code
        == 403
    )
    promoted = client.put(
        f"{P}/projects/{pid}/views/{shared_v['id']}",
        json={"expected_view_version": 1, "name": "Org View", "scope": "org"},
        headers=hdrs["admin"],
    )
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["scope"] == "org"

    # 4. Export & Import RBAC matrix across all 6 roles
    for role in ("viewer", "auditor", "security_analyst", "devops", "architect", "admin"):
        exp = client.get(f"{P}/projects/{pid}/views/{shared_v['id']}/export", headers=hdrs[role])
        assert exp.status_code == 200, f"{role} should export accessible shared view"

    for ro_role in ("viewer", "auditor"):
        # Can import private view, CANNOT import shared view or overlay
        assert (
            client.post(
                f"{P}/projects/{pid}/views/import",
                json={"schema_version": "1.0", "views": [{"key": f"imp-{ro_role}", "name": "Imp", "scope": "private"}]},
                headers=hdrs[ro_role],
            ).status_code
            == 201
        )
        assert (
            client.post(
                f"{P}/projects/{pid}/views/import",
                json={"schema_version": "1.0", "views": [{"key": f"imp-sh-{ro_role}", "name": "Imp", "scope": "project"}]},
                headers=hdrs[ro_role],
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"{P}/projects/{pid}/views/import",
                json={"schema_version": "1.0", "overlays": [{"key": f"imp-ov-{ro_role}", "name": "Ovl", "scope": "private"}]},
                headers=hdrs[ro_role],
            ).status_code
            == 403
        )


@pytest.mark.security
@pytest.mark.integration
def test_infra189_cross_project_snapshot_simulation_parent_and_subtree_depth(client, monkeypatch):
    """INFRA-189: snapshot_id, simulation_run_id, default_view_id, parent_group_id isolation + private parent & subtree depth."""
    proj_a, twin_a, _ = _seed_project(client, "CrossProjAlpha")
    proj_b, twin_b, _ = _seed_project(client, "CrossProjBeta")
    pid_a, tid_a = proj_a["id"], twin_a["id"]
    pid_b, tid_b = proj_b["id"], twin_b["id"]

    snap_a = client.post(f"{P}/twins/{tid_a}/snapshots", json={"name": "Snap A"}).json()
    snap_b = client.post(f"{P}/twins/{tid_b}/snapshots", json={"name": "Snap B"}).json()

    # Valid own-project snapshot accepted
    ok_v = client.post(
        f"{P}/projects/{pid_a}/views",
        json={
            "key": "snap-valid",
            "name": "Valid Snap View",
            "twin_id": tid_a,
            "view_mode": "snapshot",
            "snapshot_id": snap_a["id"],
            "scope": "project",
        },
    )
    assert ok_v.status_code == 201, ok_v.text

    # Cross-project snapshot_id rejected on create, update, and import (422)
    assert (
        client.post(
            f"{P}/projects/{pid_a}/views",
            json={"key": "snap-idor", "name": "IDOR", "snapshot_id": snap_b["id"], "scope": "project"},
        ).status_code
        == 422
    )
    assert (
        client.put(
            f"{P}/projects/{pid_a}/views/{ok_v.json()['id']}",
            json={"expected_view_version": 1, "name": "Upd", "snapshot_id": snap_b["id"]},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{P}/projects/{pid_a}/views/import",
            json={
                "schema_version": "1.0",
                "views": [{"key": "imp-idor", "name": "IDOR", "snapshot_id": snap_b["id"], "scope": "project"}],
            },
        ).status_code
        == 422
    )

    # Unverified simulation_run_id rejected on create/update/import (422)
    assert (
        client.post(
            f"{P}/projects/{pid_a}/views",
            json={
                "key": "sim-idor",
                "name": "Sim IDOR",
                "simulation_run_id": "11111111-2222-3333-4444-555555555555",
                "scope": "project",
            },
        ).status_code
        == 422
    )
    assert (
        client.put(
            f"{P}/projects/{pid_a}/views/{ok_v.json()['id']}",
            json={
                "expected_view_version": 1,
                "name": "Upd Sim",
                "simulation_run_id": "11111111-2222-3333-4444-555555555555",
            },
        ).status_code
        == 422
    )

    # Cross-project default_view_id rejected (422)
    vb = client.post(
        f"{P}/projects/{pid_b}/views",
        json={"key": "vb-1", "name": "Beta View", "scope": "project"},
    ).json()
    assert (
        client.put(
            f"{P}/projects/{pid_a}/view-preferences",
            json={"default_view_id": vb["id"], "ui_mode": "basic", "theme": "dark", "reduced_motion": False},
        ).status_code
        == 422
    )

    # Cross-project parent_group_id rejected (422)
    lb = client.post(
        f"{P}/projects/{pid_b}/layers",
        json={"key": "lb-grp", "name": "Beta Group", "layer_kind": "group", "scope": "project"},
    ).json()
    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers",
            json={"key": "la-bad", "name": "Bad Child", "parent_group_id": lb["id"], "scope": "project"},
        ).status_code
        == 422
    )

    # Shared layer CANNOT have a private parent; parent with shared child CANNOT be downgraded to private
    priv_parent = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "priv-parent", "name": "Priv Parent", "layer_kind": "group", "scope": "private"},
    ).json()
    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers",
            json={
                "key": "shared-child-bad",
                "name": "Shared Under Private",
                "parent_group_id": priv_parent["id"],
                "scope": "project",
            },
        ).status_code
        == 422
    )
    sh_parent = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "sh-parent", "name": "Shared Parent", "layer_kind": "group", "scope": "project"},
    ).json()
    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers",
            json={
                "key": "sh-child",
                "name": "Shared Child",
                "parent_group_id": sh_parent["id"],
                "scope": "project",
            },
        ).status_code
        == 201
    )
    assert (
        client.put(
            f"{P}/projects/{pid_a}/layers/{sh_parent['id']}",
            json={"name": "Shared Parent", "layer_kind": "group", "scope": "private"},
        ).status_code
        == 422
    )

    # Subtree depth check: moving a 3-node chain under a 4-node ancestor chain exceeds MAX_LAYER_GROUP_DEPTH=6 (422)
    top_chain: list[str] = []
    for i in range(4):
        parent_id = top_chain[-1] if top_chain else None
        r = client.post(
            f"{P}/projects/{pid_a}/layers",
            json={"key": f"anc-{i}", "name": f"Anc {i}", "layer_kind": "group", "parent_group_id": parent_id, "scope": "project"},
        )
        assert r.status_code == 201
        top_chain.append(r.json()["id"])

    sub_chain: list[str] = []
    for i in range(4):
        parent_id = sub_chain[-1] if sub_chain else None
        r = client.post(
            f"{P}/projects/{pid_a}/layers",
            json={"key": f"sub-{i}", "name": f"Sub {i}", "layer_kind": "group", "parent_group_id": parent_id, "scope": "project"},
        )
        assert r.status_code == 201
        sub_chain.append(r.json()["id"])

    # sub_chain[0] has subtree height 3; attaching under top_chain[3] (depth 4) => 4 + 3 = 7 > 6 => MUST be 422
    assert (
        client.put(
            f"{P}/projects/{pid_a}/layers/{sub_chain[0]}",
            json={"name": "Sub 0", "layer_kind": "group", "parent_group_id": top_chain[3]},
        ).status_code
        == 422
    )


@pytest.mark.security
@pytest.mark.integration
def test_infra190_redos_json_budget_and_layout_limits(client):
    """INFRA-190: regex_safe ReDoS guard, JSON global node/size budget, and TwinLayoutUpdateRequest bounds."""
    proj, twin, _ = _seed_project(client, "DoSGuardCorp")
    pid, tid = proj["id"], twin["id"]

    # Safe regex accepted
    ok = client.post(
        f"{P}/projects/{pid}/layers",
        json={
            "key": "safe-re",
            "name": "Safe Regex",
            "layer_kind": "dynamic",
            "rules": {"field": "name", "op": "regex_safe", "value": r"^prod-(eu|us)-[0-9]{1,3}$"},
        },
    )
    assert ok.status_code == 201, ok.text

    # Malicious ReDoS / lookaround / backreference / overlong / non-string patterns rejected (422)
    bad_patterns = [
        r"(a+)+$",
        r"(a|aa)+$",
        r"([a-zA-Z]+)*",
        r"(.*a){2,10}",
        r"(?=.+)",
        r"(\w+)\1",
        "a" * 129,
        12345,
        ["not-a-str"],
    ]
    for idx, pat in enumerate(bad_patterns):
        res = client.post(
            f"{P}/projects/{pid}/layers",
            json={
                "key": f"bad-re-{idx}",
                "name": f"Bad Regex {idx}",
                "layer_kind": "dynamic",
                "rules": {"field": "name", "op": "regex_safe", "value": pat},
            },
        )
        assert res.status_code == 422, f"Unsafe regex pattern {pat!r} was not rejected"

    # Global JSON node budget bomb (width 20 x depth 2 = >1000 leaf items inside depth <= 6) rejected (422)
    bomb_config = {f"k{i}": [j for j in range(60)] for i in range(20)}  # 20 * 61 = 1220 > MAX_JSON_NODES(1000)
    assert (
        client.post(
            f"{P}/projects/{pid}/views",
            json={"key": "json-bomb", "name": "Bomb", "config": bomb_config},
        ).status_code
        == 422
    )

    # TwinLayoutUpdateRequest bounds: >2000 keys, invalid key, NaN/Inf rejected (422)
    too_many = {f"comp-{i}": {"x": float(i), "y": 1.0} for i in range(2001)}
    assert client.put(f"{P}/twins/{tid}/layout", json={"positions": too_many}).status_code == 422
    assert client.put(f"{P}/twins/{tid}/layout", json={"positions": {"../bad key!": {"x": 1, "y": 2}}}).status_code == 422
    assert (
        client.put(
            f"{P}/twins/{tid}/layout",
            content='{"positions":{"app-1":{"x":1e500,"y":0}}}',
            headers={"Content-Type": "application/json"},
        ).status_code
        == 422
    )


@pytest.mark.integration
def test_infra191_shared_key_default_uniqueness_409_and_clone_rel_uid(client, monkeypatch):
    """INFRA-191: shared scope key uniqueness across authors, single is_default, 409 on IntegrityError, and clone relationship_uid."""
    proj, twin, loaded = _seed_project(client, "UniqAndCloneCorp")
    pid, tid = proj["id"], twin["id"]
    uid_app = loaded["model"]["components"][0]["component_uid"]
    orig_rel_uid = loaded["model"]["relationships"][0]["relationship_uid"]

    # Variant clone explicitly preserves relationship_uid (INFRA-153 + INFRA-191)
    cloned = client.post(f"{P}/twins/{tid}/clone", json={"name": "Cloned Variant"})
    assert cloned.status_code == 201, cloned.text
    cloned_model = client.get(f"{P}/twins/{cloned.json()['id']}/model").json()["model"]
    assert cloned_model["relationships"][0]["relationship_uid"] == orig_rel_uid

    hdrs = _setup_six_roles(client, monkeypatch, pid, "u91")

    # Two different users CANNOT create shared views/layers/overlays with the same key in scope='project' (409)
    assert (
        client.post(
            f"{P}/projects/{pid}/views",
            json={"key": "shared-dup", "name": "A View", "scope": "project", "is_default": True},
            headers=hdrs["architect"],
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{P}/projects/{pid}/views",
            json={"key": "shared-dup", "name": "B View", "scope": "project"},
            headers=hdrs["devops"],
        ).status_code
        == 409
    )
    # Second is_default=True in scope='project' MUST return 409
    assert (
        client.post(
            f"{P}/projects/{pid}/views",
            json={"key": "shared-other", "name": "Second Default", "scope": "project", "is_default": True},
            headers=hdrs["devops"],
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"{P}/projects/{pid}/layers",
            json={"key": "layer-dup", "name": "L1", "scope": "project"},
            headers=hdrs["architect"],
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{P}/projects/{pid}/layers",
            json={"key": "layer-dup", "name": "L2", "scope": "project"},
            headers=hdrs["devops"],
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"{P}/projects/{pid}/overlays",
            json={"key": "ovl-dup", "name": "O1", "scope": "project"},
            headers=hdrs["architect"],
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{P}/projects/{pid}/overlays",
            json={"key": "ovl-dup", "name": "O2", "scope": "project"},
            headers=hdrs["devops"],
        ).status_code
        == 409
    )

    # Simulated IntegrityError in put_view_layout returns 409 instead of 500
    v_ok = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "race-view", "name": "Race", "scope": "project"},
        headers=hdrs["architect"],
    ).json()

    from app.api.v1 import views as views_api

    def boom_commit(_db):
        raise IntegrityError("INSERT INTO view_layouts", {}, Exception("duplicate key"))

    monkeypatch.setattr(views_api, "commit", boom_commit)
    race_res = client.put(
        f"{P}/projects/{pid}/views/{v_ok['id']}/layout",
        json={"entries": [{"component_uid": uid_app, "x": 10, "y": 20}]},
        headers=hdrs["architect"],
    )
    assert race_res.status_code == 409


@pytest.mark.integration
def test_infra192_export_import_roundtrip_and_audit(client):
    """INFRA-192: GET /views/{id}/export produces valid ViewImportRequest payload, round-trips cleanly, and writes view.export AuditLog."""
    proj_a, twin_a, _ = _seed_project(client, "ExportRoundTripA")
    proj_b, _twin_b, _ = _seed_project(client, "ExportRoundTripB")
    pid_a, tid_a = proj_a["id"], twin_a["id"]
    pid_b = proj_b["id"]

    created = client.post(
        f"{P}/projects/{pid_a}/views",
        json={
            "key": "sec-blueprint",
            "name": "Security Blueprint",
            "twin_id": tid_a,
            "perspective": "security",
            "scope": "project",
            "description": "Exported view",
            "config": {"active_layers": ["network", "security"]},
        },
    )
    assert created.status_code == 201, created.text
    vid = created.json()["id"]

    exported = client.get(f"{P}/projects/{pid_a}/views/{vid}/export")
    assert exported.status_code == 200, exported.text
    bundle = exported.json()
    assert bundle["schema_version"] == "1.0"
    assert isinstance(bundle.get("views"), list) and len(bundle["views"]) == 1
    assert bundle["views"][0]["key"] == "sec-blueprint"
    assert "id" not in bundle["views"][0]
    assert "owner_user_id" not in bundle["views"][0]

    # Importing directly back into Project A hits 409 duplicate key (proving schema is valid!)
    assert client.post(f"{P}/projects/{pid_a}/views/import", json=bundle).status_code == 409

    # Re-keying and dropping project-specific twin_id imports cleanly into Project B (201)
    bundle_b = {
        **bundle,
        "views": [{**bundle["views"][0], "twin_id": None}],
    }
    imp = client.post(f"{P}/projects/{pid_b}/views/import", json=bundle_b)
    assert imp.status_code == 201, imp.text
    assert imp.json()["views_created"] == 1

    # AuditLog MUST contain view.export entry
    with SessionLocal() as db:
        exp_audits = list(
            db.scalars(select(AuditLog).where(AuditLog.project_id == pid_a, AuditLog.action == "view.export"))
        )
    assert len(exp_audits) >= 1
    assert exp_audits[-1].resource_id == vid


@pytest.mark.integration
def test_infra194_dom02_readonly_get_and_dom03_security_zone_semantics(client, monkeypatch):
    """INFRA-194: GET /deployment-stages never writes DB; unverified/disputed/conflicting SecurityZones handled safely + resync."""
    proj, twin, loaded = _seed_project(client, "DomBugfixCorp")
    pid, tid = proj["id"], twin["id"]
    app_uid = loaded["model"]["components"][0]["component_uid"]

    # 1. GET /deployment-stages?include_defaults=true returns preview WITHOUT persisting any rows
    preview = client.get(f"{P}/projects/{pid}/deployment-stages?include_defaults=true")
    assert preview.status_code == 200
    assert len(preview.json()) >= 8
    assert all(item["id"] is None and item.get("persisted") is False for item in preview.json())

    # Subsequent GET without include_defaults confirms DB is still untouched
    assert client.get(f"{P}/projects/{pid}/deployment-stages").json() == []
    with SessionLocal() as db:
        assert list(db.scalars(select(DeploymentStage).where(DeploymentStage.project_id == pid))) == []

    # 2. Unverified and disputed SecurityZones MUST NOT override TrustBoundary
    sz_unverified = client.post(
        f"{P}/projects/{pid}/security-zones",
        json={
            "key": "zone-unver",
            "name": "Unverified DMZ",
            "zone_kind": "dmz",
            "trust_boundary_type": "internet_dmz",
            "isolation_status": "unverified",
        },
    ).json()
    m_unver = client.post(
        f"{P}/projects/{pid}/dimension-memberships",
        json={
            "component_uid": app_uid,
            "dimension_kind": "security_zone",
            "dimension_id": sz_unverified["id"],
            "assertion_status": "verified",
        },
    )
    assert m_unver.status_code == 201
    ctx = client.get(f"{P}/twins/{tid}/security-context").json()
    app_ctx = next(c for c in ctx["components"] if c["component_id"] == "app-1")
    # app_basic defaults to app_internal, NOT internet_dmz from unverified zone
    assert all(tb["boundary_type"] != "internet_dmz" for tb in app_ctx["trust_boundaries"])

    # 3. Promote zone to verified_by_evidence -> persisted TrustBoundary automatically resyncs to internet_dmz
    # First trigger persisted auto-boundaries via threat assessment
    assert client.post(f"{P}/twins/{tid}/security/assessments", json={}).status_code == 201
    upd_sz = client.put(
        f"{P}/projects/{pid}/security-zones/{sz_unverified['id']}",
        json={
            "name": "Verified DMZ",
            "zone_kind": "dmz",
            "trust_boundary_type": "internet_dmz",
            "isolation_status": "verified_by_evidence",
        },
    )
    assert upd_sz.status_code == 200
    with SessionLocal() as db:
        persisted_dmz = db.scalar(
            select(TrustBoundary).where(
                TrustBoundary.twin_id == tid,
                TrustBoundary.auto_derived.is_(True),
                TrustBoundary.boundary_type == "internet_dmz",
            )
        )
    assert persisted_dmz is not None and "app-1" in (persisted_dmz.member_component_ids or [])

    # 4. Add second conflicting verified_by_evidence zone (management) at equal rank -> conflict falls back deterministically
    sz_conflict = client.post(
        f"{P}/projects/{pid}/security-zones",
        json={
            "key": "zone-mgmt-conflict",
            "name": "Verified Mgmt",
            "zone_kind": "management",
            "trust_boundary_type": "management",
            "isolation_status": "verified_by_evidence",
        },
    ).json()
    m_conf = client.post(
        f"{P}/projects/{pid}/dimension-memberships",
        json={
            "component_uid": app_uid,
            "dimension_kind": "security_zone",
            "dimension_id": sz_conflict["id"],
            "assertion_status": "verified",
        },
    )
    assert m_conf.status_code == 201
    with SessionLocal() as db:
        persisted_internal = db.scalar(
            select(TrustBoundary).where(
                TrustBoundary.twin_id == tid,
                TrustBoundary.auto_derived.is_(True),
                TrustBoundary.boundary_type == "app_internal",
            )
        )
    # Equal-rank conflict (internet_dmz vs management) refuses silent oldest-wins and falls back to default classification
    assert persisted_internal is not None and "app-1" in (persisted_internal.member_component_ids or [])

    # Delete conflicting membership -> resync restores internet_dmz
    assert client.delete(f"{P}/projects/{pid}/dimension-memberships/{m_conf.json()['id']}").status_code == 204
    with SessionLocal() as db:
        restored_dmz = db.scalar(
            select(TrustBoundary).where(
                TrustBoundary.twin_id == tid,
                TrustBoundary.auto_derived.is_(True),
                TrustBoundary.boundary_type == "internet_dmz",
            )
        )
        assert list(
            db.scalars(
                select(ComponentDimensionMembership).where(
                    ComponentDimensionMembership.project_id == pid,
                    ComponentDimensionMembership.component_uid == app_uid,
                )
            )
        )
    assert restored_dmz is not None and "app-1" in (restored_dmz.member_component_ids or [])


@pytest.mark.integration
def test_infra195_concurrency_view_layout_and_write_model(client):
    """INFRA-195: Concurrent put_view_layout and write_model never produce HTTP 500 and preserve durable component_uid."""
    proj, twin, loaded = _seed_project(client, "ConcurrencyCorp")
    pid, tid = proj["id"], twin["id"]
    uid_app = loaded["model"]["components"][0]["component_uid"]
    view = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "conc-view", "name": "Concurrent View", "scope": "project"},
    ).json()

    def write_layout(offset: int) -> int:
        r = client.put(
            f"{P}/projects/{pid}/views/{view['id']}/layout",
            json={"entries": [{"component_uid": uid_app, "x": float(100 + offset), "y": float(200 + offset)}]},
        )
        return r.status_code

    def write_domain(tag: str) -> int:
        m = client.get(f"{P}/twins/{tid}/model").json()["model"]
        m["components"][0]["name"] = f"App-API-{tag}"
        r = client.put(f"{P}/twins/{tid}/model", json={**m, "expected_revision": 1})
        return r.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(write_layout, 10),
            pool.submit(write_layout, 20),
            pool.submit(write_domain, "A"),
            pool.submit(write_domain, "B"),
        ]
        codes = [f.result() for f in futs]

    # Only 200 or 409 are valid outcomes under contention; 500 is strictly forbidden
    assert all(code in (200, 409) for code in codes), f"Unexpected status codes under concurrency: {codes}"
    assert 200 in codes[:2]
    assert 200 in codes[2:]
    assert 409 in codes[2:]  # Optimistic concurrency control rejects the stale concurrent write_model

    final_state = client.get(f"{P}/twins/{tid}/model").json()
    assert final_state["revision"] == 2
    assert final_state["model"]["components"][0]["component_uid"] == uid_app
