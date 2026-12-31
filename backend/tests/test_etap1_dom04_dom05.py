"""Etap 1 Slice 1 (INFRA-60 / DOM-04 & INFRA-62 / DOM-05): Direct Project->Twin, durable project component identities, collision guards, migration dry-run/backfill, and project isolation."""
from __future__ import annotations

import pytest
from sqlalchemy import text

from app.db import SessionLocal

P = "/api/v1"


@pytest.mark.integration
def test_dom05_direct_project_twins_hierarchy_and_security_report_without_environment(client):
    proj = client.post(f"{P}/projects", json={"name": "DirectTwinCorp", "description": "No legacy env"}).json()
    pid = proj["id"]

    t1 = client.post(f"{P}/projects/{pid}/twins", json={"name": "Baseline"})
    assert t1.status_code == 201, t1.text
    twin = t1.json()
    assert twin["project_id"] == pid
    assert "environment_id" not in twin
    assert "legacy_environment_name" not in twin

    # Legacy /environments routes are retired (404)
    assert client.get(f"{P}/projects/{pid}/environments").status_code == 404
    assert client.post(f"{P}/projects/{pid}/environments", json={"name": "DEV"}).status_code == 404

    # Duplicate direct variant name within same project returns 409
    dup = client.post(f"{P}/projects/{pid}/twins", json={"name": "Baseline"})
    assert dup.status_code == 409

    # Direct listing & hierarchy/tree expose twins directly under Project without legacy environments
    listed = client.get(f"{P}/projects/{pid}/twins").json()
    assert [x["id"] for x in listed] == [twin["id"]]

    tree = client.get(f"{P}/hierarchy/tree").json()
    proj_node = next(p for p in tree if p["id"] == pid)
    assert "environments" not in proj_node
    assert [t["id"] for t in proj_node["twins"]] == [twin["id"]]

    # Save v0.1 model & run threat assessment + security report cleanly without any Environment
    save_res = client.put(
        f"{P}/twins/{twin['id']}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "edge-1",
                    "name": "Edge-NGINX",
                    "type_key": "nginx",
                    "type_version": 1,
                    "properties": {"exposed_public": True, "tls_enabled": False},
                    "layout": {"x": 80, "y": 100},
                }
            ],
            "relationships": [],
        },
    )
    assert save_res.status_code == 200, save_res.text

    assess = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={})
    assert assess.status_code == 201, assess.text
    rep = client.post(f"{P}/twins/{twin['id']}/security/reports", json={"export_format": "json"})
    assert rep.status_code == 201, rep.text
    assert rep.json()["environment_name"] == "Workspace"


@pytest.mark.security
@pytest.mark.integration
def test_dom04_durable_project_identity_sharing_collision_detection_and_cross_project_isolation(client):
    proj_a = client.post(f"{P}/projects", json={"name": "IdentityAlpha"}).json()
    proj_b = client.post(f"{P}/projects", json={"name": "IdentityBeta"}).json()

    twin_a1 = client.post(f"{P}/projects/{proj_a['id']}/twins", json={"name": "Baseline"}).json()
    twin_b1 = client.post(f"{P}/projects/{proj_b['id']}/twins", json={"name": "Baseline"}).json()

    # 1. Saving v0.1 model creates durable component_uid and preserves it across edits when client omits component_uid
    base_model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "shared-iam",
                "name": "Keycloak IAM",
                "type_key": "keycloak",
                "type_version": 1,
                "properties": {"mfa_enabled": True},
                "layout": {"x": 100, "y": 100},
            },
            {
                "id": "shared-san",
                "name": "Primary Storage",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {},
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [],
    }
    assert client.put(f"{P}/twins/{twin_a1['id']}/model", json={**base_model, "expected_revision": 0}).status_code == 200
    loaded_rev1 = client.get(f"{P}/twins/{twin_a1['id']}/model").json()["model"]
    iam_uid = next(c["component_uid"] for c in loaded_rev1["components"] if c["id"] == "shared-iam")
    san_uid = next(c["component_uid"] for c in loaded_rev1["components"] if c["id"] == "shared-san")
    assert iam_uid and san_uid and iam_uid != san_uid

    # Save revision 2 omitting component_uid (legacy 0.1 client) -> durable UIDs MUST stay identical
    updated_v2 = {
        **base_model,
        "components": [
            {**base_model["components"][0], "name": "Keycloak IAM Core"},
            base_model["components"][1],
        ],
    }
    assert client.put(f"{P}/twins/{twin_a1['id']}/model", json={**updated_v2, "expected_revision": 1}).status_code == 200
    loaded_rev2 = client.get(f"{P}/twins/{twin_a1['id']}/model").json()["model"]
    assert next(c["component_uid"] for c in loaded_rev2["components"] if c["id"] == "shared-iam") == iam_uid

    # 2. Cloning twin shares exact project identities (is_shared=True) without mutating base variant revision
    cloned = client.post(f"{P}/twins/{twin_a1['id']}/clone", json={"name": "Scenario-HA"})
    assert cloned.status_code == 201, cloned.text
    twin_a2 = cloned.json()
    assert client.get(f"{P}/twins/{twin_a1['id']}/model").json()["revision"] == 2  # base untouched

    identities = client.get(f"{P}/projects/{proj_a['id']}/identities").json()
    iam_ident = next(i for i in identities if i["uid"] == iam_uid)
    assert iam_ident["is_shared"] is True
    assert iam_ident["reference_count"] == 2

    # 3. Scenario AA: referencing Project A's component_uid inside Project B MUST be rejected (422)
    cross_proj_res = client.put(
        f"{P}/twins/{twin_b1['id']}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "stolen-iam",
                    "component_uid": iam_uid,
                    "name": "Cross Project Ref",
                    "type_key": "keycloak",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 0, "y": 0},
                }
            ],
            "relationships": [],
        },
    )
    assert cross_proj_res.status_code == 422

    # 4. Collision check reports unconfirmed legacy ID collision and type mismatch without implicit merge
    twin_a3 = client.post(f"{P}/projects/{proj_a['id']}/twins", json={"name": "ImportTarget"}).json()
    collision_report = client.post(
        f"{P}/projects/{proj_a['id']}/identities/check-collisions",
        json={
            "target_twin_id": twin_a3["id"],
            "model": {
                "schema_version": "0.1",
                "components": [
                    {
                        "id": "shared-iam",  # collides with canonical_key in Project A without explicit component_uid
                        "name": "Another IAM",
                        "type_key": "keycloak",
                        "type_version": 1,
                        "properties": {},
                        "layout": {"x": 0, "y": 0},
                    },
                    {
                        "id": "wrong-type",
                        "component_uid": san_uid,  # san_uid is postgresql, incoming is redis -> type_mismatch_conflict
                        "name": "Wrong Type",
                        "type_key": "redis",
                        "type_version": 1,
                        "properties": {},
                        "layout": {"x": 100, "y": 0},
                    },
                ],
                "relationships": [],
            },
        },
    )
    assert collision_report.status_code == 200, collision_report.text
    rep = collision_report.json()
    assert rep["safe_to_apply"] is False
    codes = {c["code"] for c in rep["conflicts"]}
    assert "unconfirmed_legacy_collision" in codes
    assert "type_mismatch_conflict" in codes

    # Saving twin_a3 with colliding local ID "shared-iam" without component_uid allocates a SEPARATE non-merged identity
    assert (
        client.put(
            f"{P}/twins/{twin_a3['id']}/model",
            json={
                "schema_version": "0.1",
                "expected_revision": 0,
                "components": [
                    {
                        "id": "shared-iam",
                        "name": "Separate Replica IAM",
                        "type_key": "keycloak",
                        "type_version": 1,
                        "properties": {},
                        "layout": {"x": 0, "y": 0},
                    }
                ],
                "relationships": [],
            },
        ).status_code
        == 200
    )
    a3_model = client.get(f"{P}/twins/{twin_a3['id']}/model").json()["model"]
    assert a3_model["components"][0]["component_uid"] != iam_uid
    assert twin_a2["id"] != twin_a3["id"]


@pytest.mark.integration
def test_dom05_migration_dry_run_and_idempotent_backfill_preserve_snapshots_and_collisions(client):
    proj = client.post(f"{P}/projects", json={"name": "LegacyMigCorp"}).json()
    pid = proj["id"]

    t_dev = client.post(f"{P}/projects/{pid}/twins", json={"name": "Baseline-DEV"}).json()
    t_prod = client.post(f"{P}/projects/{pid}/twins", json={"name": "Baseline-PROD"}).json()

    shared_shape = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            {"id": "db-01", "name": "Primary DB", "type_key": "postgresql", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}}
        ],
        "relationships": [],
    }
    assert client.put(f"{P}/twins/{t_dev['id']}/model", json=shared_shape).status_code == 200
    assert client.put(f"{P}/twins/{t_prod['id']}/model", json=shared_shape).status_code == 200
    assert client.post(f"{P}/twins/{t_prod['id']}/snapshots", json={"name": "PreMig-v1"}).status_code == 201

    # Simulate legacy unmapped rows before backfill
    with SessionLocal() as db:
        db.execute(
            text("UPDATE components SET component_uid = NULL WHERE twin_id IN (:t1, :t2)"),
            {"t1": t_dev["id"], "t2": t_prod["id"]},
        )
        db.execute(text("DELETE FROM project_components WHERE project_id = :pid"), {"pid": pid})
        db.commit()

    dry1 = client.get(f"{P}/projects/{pid}/migration/dry-run").json()
    assert dry1["ready_for_cutover"] is False
    assert dry1["summary"]["unmapped_components"] == 2
    assert dry1["summary"]["snapshots_preserved"] == 1
    assert dry1["summary"]["legacy_environments_count"] == 0
    assert dry1["duplicate_twin_names"] == []
    assert dry1["unresolved_legacy_environments"] == []
    assert len(dry1["blocking_reasons"]) == 1

    # First backfill creates 2 distinct non-merged identities for colliding `db-01` across variants
    bf1 = client.post(f"{P}/projects/{pid}/migration/backfill").json()
    assert bf1["identities_created"] == 2
    assert bf1["collisions_preserved"] == 1

    # Second backfill is strictly idempotent (zero duplicate identities created)
    bf2 = client.post(f"{P}/projects/{pid}/migration/backfill").json()
    assert bf2["identities_created"] == 0
    assert bf2["already_mapped"] == 2

    dry2 = client.get(f"{P}/projects/{pid}/migration/dry-run").json()
    assert dry2["ready_for_cutover"] is True
    assert dry2["summary"]["unmapped_components"] == 0
    assert dry2["summary"]["mapped_components"] == 2
    assert dry2["summary"]["snapshots_preserved"] == 1
    assert len(dry2["cross_variant_id_collisions"]) == 1  # preserved explicitly until user confirms merge
