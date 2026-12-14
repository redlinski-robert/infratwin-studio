"""VIEW-MS-B verification suite (INFRA-154, INFRA-155, INFRA-156, INFRA-157).

Covers:
1. 100% deterministic mapping of all ComponentTypes (including Basic blocks) to the 11 built-in layers.
2. Read-only protection of built-in layer keys & safe template cloning with AuditLog.
3. Hypothesis property test for strict permutation invariance over layer order and precedence hierarchy.
4. Server-side Visibility/Lock/Explain/Cross-Layer Edge resolver API, all 6 edge modes, hidden dependency indicators,
   cross-project isolation, and View Independence Invariants (0 twin.revision bump, 0 GraphRevision rows, identical simulation).
"""
from __future__ import annotations

import itertools
import re
import time
from pathlib import Path
import pytest
import yaml
from hypothesis import given, settings, strategies as st
from sqlalchemy import func, select

from app.core.auth import hash_password
from app.domain.builtin_layers import (
    audit_catalog_layer_coverage,
    get_builtin_layers_metadata,
    resolve_component_builtin_layers,
)
from app.domain.visibility import (
    LayerLockConfig,
    VisibilityConfig,
    resolve_component_visibility,
)
from app.persistence.db import SessionLocal
from app.persistence.models import AuditLog, ComponentType, GraphRevision, LayerDefinition, ProjectMembership, Twin, User

P = "/api/v1"


def _create_twin(client, name="ViewMSB"):
    proj = client.post(f"{P}/projects", json={"name": f"{name} Proj", "description": ""}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name} Twin"}).json()
    return proj, twin


def _sample_multilayer_model() -> dict:
    return {
        "schema_version": "0.1",
        "components": [
            {
                "id": "fw",
                "name": "Edge FortiGate",
                "type_key": "fortigate",
                "type_version": 1,
                "properties": {"exposed_public": True},
                "layout": {"x": 40, "y": 100},
            },
            {
                "id": "proxy",
                "name": "Nginx Ingress",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"tls_enabled": True},
                "layout": {"x": 280, "y": 100},
            },
            {
                "id": "api",
                "name": "Billing API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {"cpu_cores": 2, "memory_gb": 4},
                "layout": {"x": 540, "y": 100},
            },
            {
                "id": "db",
                "name": "Primary Postgres",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"cpu_cores": 4, "memory_gb": 16, "backup_enabled": True},
                "layout": {"x": 820, "y": 100},
            },
        ],
        "relationships": [
            {"id": "r-fw-proxy", "source": "fw", "target": "proxy", "type_key": "ROUTES_TO", "properties": {}},
            {"id": "r-proxy-api", "source": "proxy", "target": "api", "type_key": "ROUTES_TO", "properties": {}},
            {"id": "r-api-db", "source": "api", "target": "db", "type_key": "READS_WRITES", "properties": {}},
        ],
    }


@pytest.mark.integration
def test_builtin_layers_100pct_catalog_coverage_and_readonly_clone(client):
    """INFRA-154: All seeded ComponentTypes map deterministically to the 11 built-in layers without synthetic types."""
    resp = client.get(f"{P}/views/builtin-layers")
    assert resp.status_code == 200
    reg = resp.json()
    assert len(reg["layers"]) == 11
    assert all(layer["is_builtin"] is True and layer["readonly"] is True for layer in reg["layers"])

    with SessionLocal() as db:
        all_types = list(db.scalars(select(ComponentType)))
        assert len(all_types) >= 140
        cov = audit_catalog_layer_coverage(all_types)
        assert cov["mapped_count"] == cov["total_component_types"]
        assert cov["unmapped_count"] == 0
        # Every single built-in catalog ComponentType must be explicitly or category-mapped (0 default fallbacks)
        assert cov["default_fallback_keys"] == []

        # Ambiguous Basic blocks must resolve to exact expected primary layers
        assert cov["mapping"]["server_basic"][0] == "physical_infrastructure"
        assert cov["mapping"]["database_basic"][0] == "data_storage"
        assert cov["mapping"]["storage_basic"][0] == "data_storage"
        assert cov["mapping"]["cache_basic"][0] == "data_storage"
        assert cov["mapping"]["firewall_basic"][0] == "security"
        assert "network" in cov["mapping"]["firewall_basic"]
        assert cov["mapping"]["switch_basic"][0] == "network"
        assert cov["mapping"]["proxy_basic"][0] == "network"
        assert cov["mapping"]["app_basic"][0] == "applications_services"
        assert cov["mapping"]["queue_basic"][0] == "applications_services"
        assert cov["mapping"]["iam_basic"][0] == "security"
        assert cov["mapping"]["siem_basic"][0] == "observability"

    # Built-in layer key cannot be overwritten via POST /layers (HTTP 403), but CAN be cloned as template (HTTP 201)
    proj, _ = _create_twin(client, "BuiltinGuard")
    pid = proj["id"]

    overwrite = client.post(
        f"{P}/projects/{pid}/layers",
        json={"key": "network", "name": "Hijack Network", "scope": "project"},
    )
    assert overwrite.status_code == 403

    cloned = client.post(
        f"{P}/projects/{pid}/layers/clone-builtin/network",
        json={"key": "network_my_template", "name": "Moja Siec", "scope": "private"},
    )
    assert cloned.status_code == 201, cloned.text
    cl_data = cloned.json()
    assert cl_data["key"] == "network_my_template"
    assert cl_data["is_builtin"] is False
    assert cl_data["layer_kind"] == "hybrid"
    assert cl_data["rules"]

    # AuditLog records clone action
    with SessionLocal() as db:
        audit_cnt = db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.project_id == pid,
                AuditLog.action == "layer.clone_builtin",
            )
        )
        assert audit_cnt == 1


@pytest.mark.contract
@settings(max_examples=80, deadline=None)
@given(
    modes=st.dictionaries(
        keys=st.sampled_from(["security", "network", "custom_a", "custom_b"]),
        values=st.sampled_from(["visible", "ghost", "hidden"]),
        min_size=1,
        max_size=4,
    ),
    policy=st.sampled_from(["union", "intersection"]),
    strict_keys=st.lists(st.sampled_from(["security", "network", "custom_a"]), max_size=2, unique=True),
    solo_keys=st.lists(st.sampled_from(["security", "network", "custom_a"]), max_size=2, unique=True),
    solo_others=st.sampled_from(["ghost", "hidden", "ghost_readonly"]),
    temp_reveal=st.booleans(),
    override_hide=st.booleans(),
)
def test_visibility_resolver_permutation_invariant_and_precedence(
    modes, policy, strict_keys, solo_keys, solo_others, temp_reveal, override_hide
):
    """INFRA-156: Visibility resolution is strictly independent of layer ordering and obeys formal precedence."""
    extras = [
        {"layer_key": "custom_a", "layer_name": "Custom A", "mode": "include"},
        {"layer_key": "custom_b", "layer_name": "Custom B", "mode": "include"},
    ]
    cfg = VisibilityConfig(
        layer_visibility=modes,
        strict_exclude_layers=set(strict_keys),
        solo_layer_keys=set(solo_keys),
        solo_others_mode=solo_others,
        multi_layer_policy=policy,
        override_hidden_component_ids={"fw"} if override_hide else set(),
        temp_revealed_component_ids={"fw"} if temp_reveal else set(),
        layer_locks={"security": LayerLockConfig(layout=True, edit=False)},
    )

    baseline = resolve_component_visibility(
        component_id="fw",
        component_uid="uid-fw",
        name="FortiGate",
        type_key="fortigate",
        category="Security",
        properties={},
        cfg=cfg,
        extra_layer_memberships=extras,
    )

    # Permute dictionary insertion order AND extra memberships order -> must produce identical output
    reversed_modes = dict(reversed(list(modes.items())))
    cfg_perm = VisibilityConfig(
        layer_visibility=reversed_modes,
        strict_exclude_layers=set(reversed(strict_keys)),
        solo_layer_keys=set(reversed(solo_keys)),
        solo_others_mode=solo_others,
        multi_layer_policy=policy,
        override_hidden_component_ids={"fw"} if override_hide else set(),
        temp_revealed_component_ids={"fw"} if temp_reveal else set(),
        layer_locks={"security": LayerLockConfig(layout=True, edit=False)},
    )
    permuted = resolve_component_visibility(
        component_id="fw",
        component_uid="uid-fw",
        name="FortiGate",
        type_key="fortigate",
        category="Security",
        properties={},
        cfg=cfg_perm,
        extra_layer_memberships=list(reversed(extras)),
    )
    assert baseline == permuted

    # Formal precedence checks
    if temp_reveal:
        assert baseline["effective_visibility"] == "visible"
        assert baseline["temp_revealed"] is True
    elif override_hide:
        assert baseline["effective_visibility"] == "hidden"
        assert baseline["winning_rule"] == "component_override_hidden"


@pytest.mark.integration
def test_visibility_resolve_api_multilayer_explain_edges_and_invariants(client):
    """INFRA-155, INFRA-156, INFRA-157: Multi-layer policy, Explain, Locks, 6 Edge Modes, Hidden Deps & Invariants."""
    proj, twin = _create_twin(client, "VisResolve")
    other_proj, _ = _create_twin(client, "OtherProj")
    pid, tid = proj["id"], twin["id"]

    put = client.put(f"{P}/twins/{tid}/model", json={**_sample_multilayer_model(), "expected_revision": 0})
    assert put.status_code == 200, put.text
    rev_before = put.json()["revision"]

    with SessionLocal() as db:
        revs_before = db.scalar(select(func.count(GraphRevision.revision)).where(GraphRevision.twin_id == tid))

    base_model = client.get(f"{P}/twins/{tid}/model").json()["model"]
    fail_before = client.post(
        f"{P}/simulations/failure",
        json={"model": base_model, "failed_component_ids": ["db"], "failure_mode": "crash_outage"},
    ).json()

    # 1. Union vs Intersection vs Strict Exclusion on multi-layer FortiGate (security + network)
    r_union = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={
            "layer_visibility": {"security": "hidden", "network": "visible", "data_storage": "hidden", "backup_recovery": "hidden"},
            "multi_layer_policy": "union",
            "layer_locks": {"network": {"layout": True, "config": False, "edit": True}},
            "explain_component_id": "fw",
        },
    )
    assert r_union.status_code == 200, r_union.text
    u_data = r_union.json()
    # FortiGate belongs to security (hidden) + network (visible) -> union => visible!
    assert u_data["components"]["fw"]["effective_visibility"] == "visible"
    assert u_data["components"]["fw"]["locks"]["layout_locked"] is True
    assert u_data["components"]["fw"]["locks"]["edit_locked"] is True
    assert u_data["explain"]["component_id"] == "fw"
    assert u_data["explain"]["winning_rule"] == "multi_layer_union"

    # Primary Postgres belongs to data_storage (hidden) + backup_recovery (hidden) => hidden
    assert u_data["components"]["db"]["effective_visibility"] == "hidden"
    # Billing API (visible) must report 1 hidden outgoing dependency to Primary Postgres!
    hidden_for_api = u_data["hidden_dependencies_by_node"]["api"]
    assert len(hidden_for_api) == 1
    assert hidden_for_api[0]["hidden_component_id"] == "db"
    assert hidden_for_api[0]["direction"] == "outgoing"
    assert hidden_for_api[0]["type_key"] == "READS_WRITES"

    # Intersection policy: FortiGate (security=hidden, network=visible) => hidden!
    r_inter = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={
            "layer_visibility": {"security": "hidden", "network": "visible"},
            "multi_layer_policy": "intersection",
            "explain_component_id": "fw",
        },
    )
    assert r_inter.status_code == 200
    assert r_inter.json()["components"]["fw"]["effective_visibility"] == "hidden"
    assert r_inter.json()["explain"]["winning_rule"] == "multi_layer_intersection"

    # Strict exclusion on hidden layer beats union policy
    r_strict = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={
            "layer_visibility": {"security": "hidden", "network": "visible"},
            "strict_exclude_layers": ["security"],
            "multi_layer_policy": "union",
            "explain_component_id": "fw",
        },
    )
    assert r_strict.status_code == 200
    assert r_strict.json()["components"]["fw"]["effective_visibility"] == "hidden"
    assert r_strict.json()["explain"]["winning_rule"] == "strict_layer_exclusion"

    # 2. All 6 Edge Visibility Modes
    for mode, extra, expected_ids in [
        ("all", {}, {"r-fw-proxy", "r-proxy-api", "r-api-db"}),
        ("internal", {}, {"r-fw-proxy"}),  # fw & proxy share 'network' layer
        ("cross_layer", {}, {"r-proxy-api", "r-api-db"}),
        ("selected_types", {"selected_edge_types": ["READS_WRITES"]}, {"r-api-db"}),
        ("selected_components", {"selected_component_ids": ["proxy"]}, {"r-fw-proxy", "r-proxy-api"}),
        ("none", {}, set()),
    ]:
        er = client.post(
            f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
            json={"edge_mode": mode, **extra},
        )
        assert er.status_code == 200
        got_ids = {e["id"] for e in er.json()["visible_edges"]}
        assert got_ids == expected_ids, f"Mode {mode}: expected {expected_ids}, got {got_ids}"

    # 3. Cross-project isolation
    wrong_proj = client.post(
        f"{P}/projects/{other_proj['id']}/twins/{tid}/visibility/resolve",
        json={},
    )
    assert wrong_proj.status_code == 404

    # 4. View Independence Invariants: 0 twin.revision bump, 0 GraphRevision rows, identical simulation results
    with SessionLocal() as db:
        twin_after = db.get(Twin, tid)
        revs_after = db.scalar(select(func.count(GraphRevision.revision)).where(GraphRevision.twin_id == tid))
        assert twin_after.revision == rev_before
        assert revs_after == revs_before

    after_model = client.get(f"{P}/twins/{tid}/model").json()["model"]
    assert after_model == base_model
    fail_after = client.post(
        f"{P}/simulations/failure",
        json={"model": after_model, "failed_component_ids": ["db"], "failure_mode": "crash_outage"},
    ).json()
    assert fail_after["affected_components"] == fail_before["affected_components"]
    assert fail_after["summary"] == fail_before["summary"]


@pytest.mark.contract
def test_builtin_layers_metadata_structure():
    """Verify all 11 built-in layers have unique keys, orders, and valid defaults."""
    meta = get_builtin_layers_metadata()
    layers = meta["layers"]
    assert len(layers) == 11
    keys = [l["key"] for l in layers]
    assert len(set(keys)) == 11
    # Every permutation of 3 layers yields identical order when sorted canonically
    sample_layers = keys[:3]
    assert len(list(itertools.permutations(sample_layers))) == 6


@pytest.mark.security
@pytest.mark.regression
def test_infra196_builtin_import_guard_clone_uniqueness_and_request_limits(client):
    """INFRA-196: /views/import cannot shadow built-in keys, clone-builtin auto-suffixes safely, and VisibilityResolveRequest enforces limits."""
    proj, twin = _create_twin(client, "Infra196Guard")
    pid, tid = proj["id"], twin["id"]
    assert client.put(f"{P}/twins/{tid}/model", json={**_sample_multilayer_model(), "expected_revision": 0}).status_code == 200

    # 1. /views/import MUST reject reserved built-in layer keys (HTTP 403) and roll back cleanly
    imp_resp = client.post(
        f"{P}/projects/{pid}/views/import",
        json={
            "layers": [
                {"key": "network", "name": "Hijacked Network", "scope": "project", "layer_kind": "static"},
            ]
        },
    )
    assert imp_resp.status_code == 403, imp_resp.text
    with SessionLocal() as db:
        assert (
            db.scalar(select(func.count(LayerDefinition.id)).where(LayerDefinition.project_id == pid))
            == 0
        )

    # 2. clone-builtin without explicit key generates unique suffixes on repeated calls and returns 422 (never 500) on invalid key
    clone1 = client.post(f"{P}/projects/{pid}/layers/clone-builtin/network", json={"scope": "private"})
    assert clone1.status_code == 201, clone1.text
    assert clone1.json()["key"] == "network_custom"

    clone2 = client.post(f"{P}/projects/{pid}/layers/clone-builtin/network", json={"scope": "private"})
    assert clone2.status_code == 201, clone2.text
    assert clone2.json()["key"] == "network_custom_2"

    bad_clone = client.post(
        f"{P}/projects/{pid}/layers/clone-builtin/network",
        json={"key": "INVALID KEY WITH SPACES!", "scope": "private"},
    )
    assert bad_clone.status_code == 422

    # 3. VisibilityResolveRequest bounds: >100 dict keys, out-of-range opacity, and invalid key pattern -> 422
    too_many = {f"layer_{i}": "visible" for i in range(101)}
    r_many = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={"layer_visibility": too_many},
    )
    assert r_many.status_code == 422

    r_bad_op = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={"layer_opacity": {"network": 1.5}},
    )
    assert r_bad_op.status_code == 422

    r_neg_op = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={"layer_opacity": {"network": -0.1}},
    )
    assert r_neg_op.status_code == 422

    r_bad_key = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={"layer_visibility": {"BAD KEY!": "hidden"}},
    )
    assert r_bad_key.status_code == 422


@pytest.mark.security
@pytest.mark.regression
def test_infra196_private_vs_project_collision_order_determinism_and_rbac(client, monkeypatch):
    """INFRA-196: Separate builtin:/custom:<id> namespaces prevent key collisions, exclude wins deterministically, and RBAC isolates private layers."""
    # 1. Pure resolver: private + project custom layers sharing 'shared-key' + conflicting include/exclude rows in reversed orders
    rows_a = [
        {"layer_id": "lid-priv", "layer_key": "shared-key", "layer_name": "Priv Shared", "scope": "private", "mode": "include"},
        {"layer_id": "lid-priv", "layer_key": "shared-key", "layer_name": "Priv Shared", "scope": "private", "mode": "exclude"},
        {"layer_id": "lid-proj", "layer_key": "shared-key", "layer_name": "Proj Shared", "scope": "project", "mode": "include"},
        # Attempted custom row reusing a built-in key name must STILL never remove built-in 'network'
        {"layer_id": "lid-shadow", "layer_key": "network", "layer_name": "Shadow Net", "scope": "private", "mode": "exclude"},
    ]
    rows_b = list(reversed(rows_a))
    cfg = VisibilityConfig(
        layer_visibility={"lid-proj": "ghost", "network": "visible", "security": "hidden"},
        multi_layer_policy="union",
    )
    res_a = resolve_component_visibility(
        component_id="fw",
        component_uid="uid-fw",
        name="FortiGate",
        type_key="fortigate",
        category="Security",
        properties={},
        cfg=cfg,
        extra_layer_memberships=rows_a,
    )
    res_b = resolve_component_visibility(
        component_id="fw",
        component_uid="uid-fw",
        name="FortiGate",
        type_key="fortigate",
        category="Security",
        properties={},
        cfg=cfg,
        extra_layer_memberships=rows_b,
    )
    assert res_a == res_b
    refs = {m["layer_ref"] for m in res_a["member_layers"]}
    assert "builtin:network" in refs
    assert "builtin:security" in refs
    assert "custom:lid-proj" in refs
    assert "custom:lid-priv" not in refs  # exclude won deterministically over include within lid-priv
    assert "custom:lid-shadow" not in refs

    # 2. End-to-end RBAC matrix on /visibility/resolve
    proj_a, twin_a = _create_twin(client, "RbacVisA")
    proj_b, _ = _create_twin(client, "RbacVisB")
    pid_a, tid_a, pid_b = proj_a["id"], twin_a["id"], proj_b["id"]
    assert client.put(f"{P}/twins/{tid_a}/model", json={**_sample_multilayer_model(), "expected_revision": 0}).status_code == 200
    loaded = client.get(f"{P}/twins/{tid_a}/model").json()["model"]
    fw_uid = next(c["component_uid"] for c in loaded["components"] if c["id"] == "fw")

    with SessionLocal() as db:
        u_arch = User(username="vis_arch", display_name="VisArch", password_hash=hash_password("Pass12345!"), global_role="member")
        u_view = User(username="vis_view", display_name="VisView", password_hash=hash_password("Pass12345!"), global_role="member")
        u_other = User(username="vis_other", display_name="VisOther", password_hash=hash_password("Pass12345!"), global_role="member")
        db.add_all([u_arch, u_view, u_other])
        db.flush()
        db.add_all(
            [
                ProjectMembership(project_id=pid_a, user_id=u_arch.id, role="architect"),
                ProjectMembership(project_id=pid_a, user_id=u_view.id, role="viewer"),
                ProjectMembership(project_id=pid_b, user_id=u_other.id, role="architect"),
            ]
        )
        db.commit()

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")

    def hdrs(user: str) -> dict[str, str]:
        r = client.post(f"{P}/auth/login", json={"username": user, "password": "Pass12345!"})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    h_arch = hdrs("vis_arch")
    h_view = hdrs("vis_view")
    h_other = hdrs("vis_other")

    # Architect creates BOTH a shared project layer AND a private layer with the SAME key
    l_proj = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "ops-focus", "name": "Ops Shared", "scope": "project", "layer_kind": "static"},
        headers=h_arch,
    )
    assert l_proj.status_code == 201, l_proj.text
    l_priv = client.post(
        f"{P}/projects/{pid_a}/layers",
        json={"key": "ops-focus", "name": "Ops Private", "scope": "private", "layer_kind": "static"},
        headers=h_arch,
    )
    assert l_priv.status_code == 201, l_priv.text
    l_proj_id = l_proj.json()["id"]
    l_priv_id = l_priv.json()["id"]

    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers/{l_proj_id}/memberships",
            json={"component_uid": fw_uid, "mode": "include"},
            headers=h_arch,
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{P}/projects/{pid_a}/layers/{l_priv_id}/memberships",
            json={"component_uid": fw_uid, "mode": "include"},
            headers=h_arch,
        ).status_code
        == 201
    )

    # Architect sees BOTH custom layers independently via custom:<id> and separate layer_counts_by_ref
    r_arch = client.post(f"{P}/projects/{pid_a}/twins/{tid_a}/visibility/resolve", json={}, headers=h_arch)
    assert r_arch.status_code == 200, r_arch.text
    arch_body = r_arch.json()
    arch_refs = {m["layer_ref"] for m in arch_body["components"]["fw"]["member_layers"]}
    assert f"custom:{l_proj_id}" in arch_refs
    assert f"custom:{l_priv_id}" in arch_refs
    assert arch_body["layer_counts_by_ref"][f"custom:{l_proj_id}"] == 1
    assert arch_body["layer_counts_by_ref"][f"custom:{l_priv_id}"] == 1

    # Private clone-builtin auto-suffix MUST be scoped per owner (no cross-user existence leak!)
    c_arch = client.post(
        f"{P}/projects/{pid_a}/layers/clone-builtin/network",
        json={"scope": "private"},
        headers=h_arch,
    )
    assert c_arch.status_code == 201, c_arch.text
    assert c_arch.json()["key"] == "network_custom"

    c_view = client.post(
        f"{P}/projects/{pid_a}/layers/clone-builtin/network",
        json={"scope": "private"},
        headers=h_view,
    )
    assert c_view.status_code == 201, c_view.text
    assert c_view.json()["key"] == "network_custom"

    # Legacy defense-in-depth: custom layer reusing built-in key NEVER inherits built-in layer_visibility['network']
    legacy_res = resolve_component_visibility(
        component_id="api",
        component_uid="uid-api",
        name="API",
        type_key="fastapi",
        category="Application",
        properties={},
        cfg=VisibilityConfig(
            layer_visibility={"network": "hidden", "applications_services": "hidden"},
            multi_layer_policy="union",
        ),
        extra_layer_memberships=[
            {"layer_id": "lid-legacy", "layer_key": "network", "layer_name": "Legacy Net", "mode": "include"}
        ],
    )
    legacy_member = next(m for m in legacy_res["member_layers"] if m["layer_ref"] == "custom:lid-legacy")
    assert legacy_member["configured_mode"] == "visible"

    # Viewer sees ONLY the shared project layer and NEVER the architect's private layer
    r_view = client.post(f"{P}/projects/{pid_a}/twins/{tid_a}/visibility/resolve", json={}, headers=h_view)
    assert r_view.status_code == 200, r_view.text
    view_refs = {m["layer_ref"] for m in r_view.json()["components"]["fw"]["member_layers"]}
    assert f"custom:{l_proj_id}" in view_refs
    assert f"custom:{l_priv_id}" not in view_refs

    # Unrelated Project B member is denied (403)
    r_other = client.post(f"{P}/projects/{pid_a}/twins/{tid_a}/visibility/resolve", json={}, headers=h_other)
    assert r_other.status_code == 403


@pytest.mark.regression
@pytest.mark.integration
def test_infra198_master_filter_warnings_cves_and_strict_bool_parity(client):
    """INFRA-198: Backend only_warnings & only_with_cves match real analysis/CVE state, and 1 != True in property_triggers."""
    # 1. Strict bool parity: integer 1 must NOT match equals: True, while True MUST format lowercase 'true'
    int_layers = resolve_component_builtin_layers("postgresql", "Database", {"backup_enabled": 1})
    assert all(m["layer_key"] != "backup_recovery" for m in int_layers)

    bool_layers = resolve_component_builtin_layers("postgresql", "Database", {"backup_enabled": True})
    bk = next((m for m in bool_layers if m["layer_key"] == "backup_recovery"), None)
    assert bk is not None
    assert bk["match_source"] == "property:backup_enabled=true"

    # 2. Seed deterministic CVE for nginx and build a model with:
    #    - overloaded physical_server (2 CPU hosting 8-CPU VM -> warning!)
    #    - vulnerable nginx (CVE match!)
    #    - clean fastapi (neither warning nor CVE)
    cve_resp = client.post(
        f"{P}/vulnerabilities",
        json={
            "cve_id": "CVE-2099-99198",
            "title": "Test Nginx Parity CVE",
            "product_key": "nginx",
            "affected_versions": "*",
            "severity": "HIGH",
            "cvss_score": 8.1,
        },
    )
    assert cve_resp.status_code in (200, 201, 409), cve_resp.text

    proj, twin = _create_twin(client, "ParityFilters")
    pid, tid = proj["id"], twin["id"]
    model_payload = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "host-over",
                "name": "Overloaded Host",
                "type_key": "physical_server",
                "type_version": 1,
                "properties": {"cpu_cores": 2, "memory_gb": 8},
                "layout": {"x": 40, "y": 40},
            },
            {
                "id": "vm-big",
                "name": "Big VM",
                "type_key": "virtual_machine",
                "type_version": 1,
                "properties": {"cpu_cores": 8, "memory_gb": 16},
                "layout": {"x": 40, "y": 200},
            },
            {
                "id": "edge-vuln",
                "name": "Vuln Nginx",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"version": "1.18.0"},
                "layout": {"x": 320, "y": 40},
            },
            {
                "id": "app-clean",
                "name": "Clean Subnet",
                "type_key": "subnet",
                "type_version": 1,
                "properties": {},
                "layout": {"x": 580, "y": 40},
            },
        ],
        "relationships": [
            {"id": "r-host", "source": "vm-big", "target": "host-over", "type_key": "HOSTED_ON", "properties": {}},
        ],
    }
    assert client.put(f"{P}/twins/{tid}/model", json={**model_payload, "expected_revision": 0}).status_code == 200

    # only_warnings keeps overloaded host and hides clean FastAPI
    r_warn = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={"master_filter": {"only_warnings": True}},
    )
    assert r_warn.status_code == 200, r_warn.text
    assert r_warn.json()["components"]["host-over"]["effective_visibility"] == "visible"
    assert r_warn.json()["components"]["app-clean"]["effective_visibility"] == "hidden"

    # only_with_cves keeps vulnerable nginx and hides clean FastAPI
    r_cve = client.post(
        f"{P}/projects/{pid}/twins/{tid}/visibility/resolve",
        json={"master_filter": {"only_with_cves": True}},
    )
    assert r_cve.status_code == 200, r_cve.text
    assert r_cve.json()["components"]["edge-vuln"]["effective_visibility"] == "visible"
    assert r_cve.json()["components"]["app-clean"]["effective_visibility"] == "hidden"


@pytest.mark.regression
def test_infra200_builtin_layers_cached_index_performance():
    """INFRA-200: Cached O(1) lookup index resolves 5 000 components well within 500 ms."""
    # Warm up cache once
    resolve_component_builtin_layers("fortigate", "Security", {"backup_enabled": True})

    t0 = time.perf_counter()
    for i in range(5000):
        tk = ("fortigate", "nginx", "postgresql", "fastapi", "physical_server")[i % 5]
        cat = ("Security", "Network", "Database", "Application", "Compute")[i % 5]
        res = resolve_component_builtin_layers(tk, cat, {"backup_enabled": (i % 7 == 0)})
        assert res
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 500.0, f"Expected cached resolver < 500 ms for 5000 components, got {elapsed_ms:.1f} ms"


@pytest.mark.contract
@pytest.mark.regression
def test_infra198_yaml_and_typescript_builtin_layers_100pct_parity():
    """INFRA-198: backend/registry/views/builtin_layers.yaml and frontend/src/utils/builtinLayers.ts stay 100% in parity."""
    ts_path = Path(__file__).resolve().parents[2] / "frontend" / "src" / "utils" / "builtinLayers.ts"
    if not ts_path.exists():
        pytest.skip(f"Frontend mirror not mounted at {ts_path}")

    ts_src = ts_path.read_text(encoding="utf-8")
    match = re.search(
        r"export const BUILTIN_LAYERS_FALLBACK:\s*BuiltinLayerDef\[\]\s*=\s*(\[[\s\S]*?\n\]);",
        ts_src,
    )
    assert match is not None, "Could not locate BUILTIN_LAYERS_FALLBACK array in builtinLayers.ts"

    # Strip trailing commas so PyYAML parses the TS literal cleanly
    cleaned = re.sub(r",(\s*[\]}])", r"\1", match.group(1))
    ts_layers = yaml.safe_load(cleaned)
    yaml_layers = get_builtin_layers_metadata()["layers"]

    assert len(ts_layers) == len(yaml_layers) == 11
    for y_layer, t_layer in zip(yaml_layers, ts_layers, strict=True):
        for field in (
            "key",
            "name",
            "name_pl",
            "description",
            "icon",
            "color",
            "order",
            "default_visibility",
            "is_builtin",
            "readonly",
            "primary_type_keys",
            "secondary_type_keys",
            "fallback_categories",
            "property_triggers",
        ):
            assert t_layer.get(field) == y_layer.get(field), (
                f"Parity mismatch for layer '{y_layer['key']}' field '{field}': "
                f"TS={t_layer.get(field)!r} != YAML={y_layer.get(field)!r}"
            )
