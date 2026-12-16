"""VIEW-MS-D2 (INFRA-177): Backend tests for independent per-view positions & pins,
incremental PATCH /views/{view_id}/layout (camera, layout_algorithm, expected_layout_version 409),
DELETE /views/{view_id}/layout reset + audit, duplicate layout cloning, RBAC isolation,
and zero Twin.revision / GraphRevision mutation.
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
    ViewLayout,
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
    loaded = client.get(f"{P}/twins/{twin['id']}/model").json()
    uid_by_id = {c["id"]: c["component_uid"] for c in loaded["model"]["components"]}
    assert uid_by_id["fw1"] and uid_by_id["db1"]
    return proj, {"id": twin["id"], "revision": saved.json()["revision"]}, uid_by_id


def _setup_rbac_users(client, monkeypatch, project_id: str):
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    with SessionLocal() as db:
        u_arch = User(
            username="d2_arch",
            display_name="Architect D2",
            password_hash=hash_password("ArchPass123!"),
            global_role="member",
        )
        u_viewer = User(
            username="d2_viewer",
            display_name="Viewer D2",
            password_hash=hash_password("ViewPass123!"),
            global_role="member",
        )
        u_other = User(
            username="d2_other",
            display_name="Other Arch D2",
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
        login_headers("d2_arch", "ArchPass123!"),
        login_headers("d2_viewer", "ViewPass123!"),
        login_headers("d2_other", "OtherPass123!"),
    )


@pytest.mark.integration
@pytest.mark.contract
def test_independent_per_view_positions_pins_camera_and_zero_domain_mutation(client):
    """INFRA-177: Two views on the same twin store independent positions, pins, camera, and layout_algorithm
    without ever incrementing twin.revision or creating GraphRevision rows."""
    proj, twin, uids = _create_project_with_model(client, "PerViewLayouts")
    pid, tid = proj["id"], twin["id"]
    rev_before = twin["revision"]
    with SessionLocal() as db:
        revs_before = db.scalar(select(func.count(GraphRevision.revision)))

    va = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "view-a", "name": "View A", "twin_id": tid, "scope": "private"},
    )
    assert va.status_code == 201, va.text
    vb = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "view-b", "name": "View B", "twin_id": tid, "scope": "private"},
    )
    assert vb.status_code == 201, vb.text
    va_id, vb_id = va.json()["id"], vb.json()["id"]

    # Patch View A with custom coordinates, pin on fw1, camera, and zone algorithm
    pa = client.patch(
        f"{P}/projects/{pid}/views/{va_id}/layout",
        json={
            "entries": [
                {"component_uid": uids["fw1"], "x": 120.5, "y": 240.0, "locked": True},
                {"component_uid": uids["db1"], "x": 520.0, "y": 240.0, "locked": False},
            ],
            "camera": {"x": -40.0, "y": 20.0, "zoom": 1.25},
            "layout_algorithm": "zone",
        },
    )
    assert pa.status_code == 200, pa.text
    pa_body = pa.json()
    assert pa_body["layout_algorithm"] == "zone"
    assert pa_body["camera"] == {"x": -40.0, "y": 20.0, "zoom": 1.25}
    assert len(pa_body["entries"]) == 2
    by_uid_a = {e["component_uid"]: e for e in pa_body["entries"]}
    assert by_uid_a[uids["fw1"]]["x"] == 120.5
    assert by_uid_a[uids["fw1"]]["locked"] is True
    assert by_uid_a[uids["fw1"]]["layout_version"] == 1

    # Patch View B with completely different positions & pin on db1
    pb = client.patch(
        f"{P}/projects/{pid}/views/{vb_id}/layout",
        json={
            "entries": [
                {"component_uid": uids["fw1"], "x": 900.0, "y": 100.0, "locked": False},
                {"component_uid": uids["db1"], "x": 900.0, "y": 600.0, "locked": True},
            ],
            "camera": {"x": 100.0, "y": -50.0, "zoom": 0.75},
            "layout_algorithm": "grid",
        },
    )
    assert pb.status_code == 200, pb.text

    # Re-read View A and confirm View B did not alter View A at all
    ga = client.get(f"{P}/projects/{pid}/views/{va_id}/layout")
    assert ga.status_code == 200
    ga_body = ga.json()
    assert ga_body["layout_algorithm"] == "zone"
    assert ga_body["camera"] == {"x": -40.0, "y": 20.0, "zoom": 1.25}
    ga_by_uid = {e["component_uid"]: e for e in ga_body["entries"]}
    assert ga_by_uid[uids["fw1"]]["x"] == 120.5
    assert ga_by_uid[uids["fw1"]]["locked"] is True

    # Incremental PATCH on View A updates only db1 and leaves fw1 untouched
    pa2 = client.patch(
        f"{P}/projects/{pid}/views/{va_id}/layout",
        json={
            "entries": [
                {
                    "component_uid": uids["db1"],
                    "x": 640.0,
                    "y": 320.0,
                    "locked": False,
                    "expected_layout_version": 1,
                }
            ]
        },
    )
    assert pa2.status_code == 200, pa2.text
    pa2_by_uid = {e["component_uid"]: e for e in pa2.json()["entries"]}
    assert pa2_by_uid[uids["fw1"]]["x"] == 120.5
    assert pa2_by_uid[uids["fw1"]]["layout_version"] == 1
    assert pa2_by_uid[uids["db1"]]["x"] == 640.0
    assert pa2_by_uid[uids["db1"]]["layout_version"] == 2

    # Base Twin model revision and GraphRevision history are 100% untouched
    with SessionLocal() as db:
        twin_after = db.get(Twin, tid)
        revs_after = db.scalar(select(func.count(GraphRevision.revision)))
    assert twin_after is not None and twin_after.revision == rev_before
    assert revs_after == revs_before

    # Base model component coordinates in /twins/{tid}/model are also untouched
    base_model = client.get(f"{P}/twins/{tid}/model").json()["model"]
    base_by_id = {c["id"]: c["layout"] for c in base_model["components"]}
    assert base_by_id["fw1"] == {"x": 40, "y": 40}
    assert base_by_id["db1"] == {"x": 260, "y": 40}


@pytest.mark.integration
@pytest.mark.contract
def test_view_layout_optimistic_concurrency_validation_duplicate_and_reset(client):
    """INFRA-177: Stale expected_layout_version -> 409; invalid/duplicate/foreign uids -> 422;
    duplicate view copies ViewLayout rows; DELETE /layout resets rows and writes AuditLog."""
    proj1, twin1, uids1 = _create_project_with_model(client, "LayoutGuards1")
    proj2, _twin2, uids2 = _create_project_with_model(client, "LayoutGuards2")
    pid = proj1["id"]

    v = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "guard-v", "name": "Guard View", "twin_id": twin1["id"], "scope": "private"},
    ).json()
    vid = v["id"]

    # Initial patch
    r1 = client.patch(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={"entries": [{"component_uid": uids1["fw1"], "x": 100, "y": 200, "locked": True}]},
    )
    assert r1.status_code == 200
    assert r1.json()["entries"][0]["layout_version"] == 1

    # Bump version to 2
    r2 = client.patch(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={
            "entries": [
                {
                    "component_uid": uids1["fw1"],
                    "x": 150,
                    "y": 250,
                    "locked": True,
                    "expected_layout_version": 1,
                }
            ]
        },
    )
    assert r2.status_code == 200
    assert r2.json()["entries"][0]["layout_version"] == 2

    # Stale expected_layout_version=1 must fail with 409 Conflict
    r_conflict = client.patch(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={
            "entries": [
                {
                    "component_uid": uids1["fw1"],
                    "x": 999,
                    "y": 999,
                    "locked": False,
                    "expected_layout_version": 1,
                }
            ]
        },
    )
    assert r_conflict.status_code == 409

    # Cross-project component_uid must fail with 422
    r_foreign = client.patch(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={"entries": [{"component_uid": uids2["fw1"], "x": 10, "y": 20, "locked": False}]},
    )
    assert r_foreign.status_code == 422

    # Duplicate component_uid in same PATCH payload must fail with 422
    r_dup_uid = client.patch(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={
            "entries": [
                {"component_uid": uids1["fw1"], "x": 10, "y": 20, "locked": False},
                {"component_uid": uids1["fw1"], "x": 30, "y": 40, "locked": True},
            ]
        },
    )
    assert r_dup_uid.status_code == 422

    # Out-of-bounds coordinates must fail validation (422)
    r_oob = client.patch(
        f"{P}/projects/{pid}/views/{vid}/layout",
        json={"entries": [{"component_uid": uids1["fw1"], "x": 9999999, "y": 0, "locked": False}]},
    )
    assert r_oob.status_code == 422

    # Duplicate view must clone ViewLayout rows (positions + locked pin)
    dup = client.post(
        f"{P}/projects/{pid}/views/{vid}/duplicate",
        json={"name": "Guard View Copy", "scope": "private"},
    )
    assert dup.status_code == 201, dup.text
    dup_id = dup.json()["id"]
    dup_layout = client.get(f"{P}/projects/{pid}/views/{dup_id}/layout").json()
    assert len(dup_layout["entries"]) == 1
    assert dup_layout["entries"][0]["component_uid"] == uids1["fw1"]
    assert dup_layout["entries"][0]["x"] == 150
    assert dup_layout["entries"][0]["y"] == 250
    assert dup_layout["entries"][0]["locked"] is True

    # DELETE /layout resets all entries and records AuditLog without affecting duplicated view
    rev_before = twin1["revision"]
    del_resp = client.delete(f"{P}/projects/{pid}/views/{vid}/layout")
    assert del_resp.status_code == 204
    after_reset = client.get(f"{P}/projects/{pid}/views/{vid}/layout").json()
    assert after_reset["entries"] == []
    assert after_reset["layout_algorithm"] == "manual"

    # Duplicated view layout remains intact
    dup_layout_after = client.get(f"{P}/projects/{pid}/views/{dup_id}/layout").json()
    assert len(dup_layout_after["entries"]) == 1

    with SessionLocal() as db:
        audit_row = db.scalar(
            select(AuditLog).where(
                AuditLog.project_id == pid,
                AuditLog.resource_id == vid,
                AuditLog.action == "view.layout_reset",
            )
        )
        twin_row = db.get(Twin, twin1["id"])
        remaining_rows = db.scalars(select(ViewLayout).where(ViewLayout.view_id == vid)).all()
    assert audit_row is not None
    assert twin_row is not None and twin_row.revision == rev_before
    assert remaining_rows == []


@pytest.mark.integration
@pytest.mark.security
def test_view_layout_patch_and_reset_rbac_and_private_isolation(client, monkeypatch):
    """INFRA-177: Viewer cannot PATCH/DELETE shared project view layout (403);
    other architect cannot GET/PATCH/DELETE someone else's private view layout (404)."""
    proj, twin, uids = _create_project_with_model(client, "LayoutRbac")
    pid, tid = proj["id"], twin["id"]
    arch_h, viewer_h, other_h = _setup_rbac_users(client, monkeypatch, pid)

    # Architect creates a shared project view and a private view
    shared_v = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "shared-lay", "name": "Shared Layout", "twin_id": tid, "scope": "project"},
        headers=arch_h,
    )
    assert shared_v.status_code == 201, shared_v.text
    shared_id = shared_v.json()["id"]

    priv_v = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "priv-lay", "name": "Private Layout", "twin_id": tid, "scope": "private"},
        headers=arch_h,
    )
    assert priv_v.status_code == 201, priv_v.text
    priv_id = priv_v.json()["id"]

    # Architect can PATCH shared and private layouts
    assert (
        client.patch(
            f"{P}/projects/{pid}/views/{shared_id}/layout",
            json={"entries": [{"component_uid": uids["fw1"], "x": 111, "y": 222, "locked": True}]},
            headers=arch_h,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"{P}/projects/{pid}/views/{priv_id}/layout",
            json={"entries": [{"component_uid": uids["fw1"], "x": 333, "y": 444, "locked": False}]},
            headers=arch_h,
        ).status_code
        == 200
    )

    # Viewer can GET shared layout, but gets 403 on PATCH and DELETE
    assert client.get(f"{P}/projects/{pid}/views/{shared_id}/layout", headers=viewer_h).status_code == 200
    assert (
        client.patch(
            f"{P}/projects/{pid}/views/{shared_id}/layout",
            json={"entries": [{"component_uid": uids["fw1"], "x": 1, "y": 2, "locked": False}]},
            headers=viewer_h,
        ).status_code
        == 403
    )
    assert client.delete(f"{P}/projects/{pid}/views/{shared_id}/layout", headers=viewer_h).status_code == 403

    # Other architect gets 404 on architect's private view layout (GET, PATCH, DELETE)
    assert client.get(f"{P}/projects/{pid}/views/{priv_id}/layout", headers=other_h).status_code == 404
    assert (
        client.patch(
            f"{P}/projects/{pid}/views/{priv_id}/layout",
            json={"entries": [{"component_uid": uids["fw1"], "x": 5, "y": 6, "locked": False}]},
            headers=other_h,
        ).status_code
        == 404
    )
    assert client.delete(f"{P}/projects/{pid}/views/{priv_id}/layout", headers=other_h).status_code == 404

    # Non-member outsider gets 403 uniformly on existing shared view AND nonexistent view (no existence oracle)
    with SessionLocal() as db:
        u_out = User(
            username="d2_outsider",
            display_name="Outsider D2",
            password_hash=hash_password("OutPass123!"),
            global_role="member",
        )
        db.add(u_out)
        db.commit()
    out_login = client.post(f"{P}/auth/login", json={"username": "d2_outsider", "password": "OutPass123!"})
    assert out_login.status_code == 200, out_login.text
    out_h = {"Authorization": f"Bearer {out_login.json()['access_token']}"}
    for target_vid in (shared_id, "00000000-0000-0000-0000-000000000000"):
        assert client.get(f"{P}/projects/{pid}/views/{target_vid}/layout", headers=out_h).status_code == 403
        assert (
            client.put(f"{P}/projects/{pid}/views/{target_vid}/layout", json={"entries": []}, headers=out_h).status_code
            == 403
        )
        assert (
            client.patch(
                f"{P}/projects/{pid}/views/{target_vid}/layout", json={"entries": []}, headers=out_h
            ).status_code
            == 403
        )
        assert client.delete(f"{P}/projects/{pid}/views/{target_vid}/layout", headers=out_h).status_code == 403


@pytest.mark.integration
def test_pin_only_patch_inherits_base_coords_and_rejects_unbound_missing_coords(client):
    """INFRA-374: Pin-only PATCH without x/y must NEVER silently snap a new ViewLayout row to (0, 0).
    - When view.twin_id is set, missing x/y are inherited from base Component.layout.
    - When view.twin_id is None (no base layout source), missing x/y on a new entry return HTTP 422.
    """
    proj, twin, uids = _create_project_with_model(client, "PinOnlyPatchCoords")
    pid, tid = proj["id"], twin["id"]

    bound_v = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "bound-pin-only", "name": "Bound Pin Only", "twin_id": tid},
    )
    assert bound_v.status_code == 201, bound_v.text
    bound_id = bound_v.json()["id"]

    # Pin-only PATCH on a component without an existing ViewLayout row -> inherits base Component.layout (40, 40)
    r_bound = client.patch(
        f"{P}/projects/{pid}/views/{bound_id}/layout",
        json={"entries": [{"component_uid": uids["fw1"], "locked": True}]},
    )
    assert r_bound.status_code == 200, r_bound.text
    entries = {e["component_uid"]: e for e in r_bound.json()["entries"]}
    assert entries[uids["fw1"]]["x"] == 40.0
    assert entries[uids["fw1"]]["y"] == 40.0
    assert entries[uids["fw1"]]["locked"] is True

    # Subsequent pin-only toggle on existing row still preserves (40, 40) and increments layout_version
    r_unpin = client.patch(
        f"{P}/projects/{pid}/views/{bound_id}/layout",
        json={"entries": [{"component_uid": uids["fw1"], "locked": False}]},
    )
    assert r_unpin.status_code == 200, r_unpin.text
    entries2 = {e["component_uid"]: e for e in r_unpin.json()["entries"]}
    assert entries2[uids["fw1"]]["x"] == 40.0
    assert entries2[uids["fw1"]]["y"] == 40.0
    assert entries2[uids["fw1"]]["locked"] is False
    assert entries2[uids["fw1"]]["layout_version"] == 2

    # Unbound view (twin_id=None) with no prior ViewLayout row -> rejects pin-only PATCH with 422
    unbound_v = client.post(
        f"{P}/projects/{pid}/views",
        json={"key": "unbound-pin-only", "name": "Unbound Pin Only"},
    )
    assert unbound_v.status_code == 201, unbound_v.text
    unbound_id = unbound_v.json()["id"]

    r_unbound = client.patch(
        f"{P}/projects/{pid}/views/{unbound_id}/layout",
        json={"entries": [{"component_uid": uids["fw1"], "locked": True}]},
    )
    assert r_unbound.status_code == 422, r_unbound.text
