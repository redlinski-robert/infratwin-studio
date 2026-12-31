"""VIEW-MS-C2 (INFRA-175, INFRA-169, INFRA-170): Backend tests for 11 Built-in View Presets,
Multidimensional Simulation Visualization Contract, Stale Result Validation, View Scope Opt-In,
and RBAC-Safe Off-View Impact & Causal Path Reveal.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.core.auth import hash_password
from app.domain.builtin_presets import validate_builtin_presets_integrity
from app.domain.simulation_contract import (
    SimulationComponentState,
    SimulationDimensions,
    SimulationVisualizationOutput,
    build_simulation_visualization_from_attack,
    compute_model_domain_signature,
    compute_off_view_impact,
)
from app.domain.schemas import Model
from app.persistence.db import SessionLocal
from app.persistence.models import AuditLog, GraphRevision, ProjectMembership, Snapshot, Twin, User, ViewDefinition

P = "/api/v1"

EXPECTED_11_PRESET_KEYS = [
    "infrastructure_overview",
    "network_architecture",
    "devops_engineering",
    "security_engineering",
    "threat_modeling",
    "attack_simulation",
    "failure_analysis",
    "disaster_recovery",
    "performance_analysis",
    "finops",
    "business_architecture",
]


def _create_twin(client, name: str):
    proj = client.post(f"{P}/projects", json={"name": name}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name} Twin"}).json()
    return proj, twin


@pytest.mark.contract
def test_builtin_presets_11_definitions_integrity_and_yaml_ts_100pct_parity(client):
    """INFRA-175: All 11 presets exist, reference valid layers/overlays, and match TS fallback 100%."""
    assert validate_builtin_presets_integrity() == []

    resp = client.get(f"{P}/views/builtin-presets")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    presets = data["presets"]
    assert len(presets) == 11
    assert [p["key"] for p in presets] == EXPECTED_11_PRESET_KEYS

    for p in presets:
        assert p["is_builtin"] is True
        assert p["readonly"] is True
        assert len(p["layer_visibility"]) == 11

    ts_path = Path(__file__).resolve().parents[2] / "frontend" / "src" / "utils" / "builtinPresets.ts"
    assert ts_path.exists(), f"Missing TS presets file at {ts_path}"
    ts_text = ts_path.read_text(encoding="utf-8")

    # Split TS array entries by leading `key: '<preset_key>'` to verify 100% field parity
    ts_keys = re.findall(r"(?m)^\s+key:\s*'([a-z0-9_]+)'", ts_text)
    assert ts_keys == EXPECTED_11_PRESET_KEYS

    for p in presets:
        block_match = re.search(
            rf"(?m)^\s+key:\s*'{re.escape(p['key'])}'(.*?)(?=^\s+key:\s*'[a-z0-9_]+'|\]\s*;)",
            ts_text,
            flags=re.DOTALL,
        )
        assert block_match is not None, f"Preset block missing in TS for {p['key']}"
        block = block_match.group(1)
        assert f"name: '{p['name']}'" in block
        assert f"name_pl: '{p['name_pl']}'" in block
        assert f"role: '{p['role']}'" in block
        assert f"edge_mode: '{p['edge_mode']}'" in block
        assert f"layout_preference: '{p['layout_preference']}'" in block
        expected_ov = "null" if p["active_overlay_key"] is None else f"'{p['active_overlay_key']}'"
        assert f"active_overlay_key: {expected_ov}" in block
        for lk, vis in p["layer_visibility"].items():
            assert f"{lk}: '{vis}'" in block, f"Layer visibility mismatch for {p['key']}.{lk}"


@pytest.mark.security
@pytest.mark.integration
def test_builtin_preset_protection_import_guard_clone_and_rbac_anti_leak(client, monkeypatch):
    """INFRA-175 & INFRA-169/170: Reserved preset keys blocked in POST/import, safe cloning, RBAC & anti-oracle."""
    proj_a, twin_a = _create_twin(client, "PresetGuardA")
    proj_b, _ = _create_twin(client, "PresetGuardB")
    pid_a, tid_a, pid_b = proj_a["id"], twin_a["id"], proj_b["id"]

    # 1. Reserved preset key blocked in POST /views and POST /views/import (HTTP 403)
    post_res = client.post(
        f"{P}/projects/{pid_a}/views",
        json={"key": "finops", "name": "Hijack FinOps", "scope": "project"},
    )
    assert post_res.status_code == 403

    imp_res = client.post(
        f"{P}/projects/{pid_a}/views/import",
        json={"views": [{"key": "security_engineering", "name": "Hijack Sec", "scope": "project"}]},
    )
    assert imp_res.status_code == 403
    with SessionLocal() as db:
        assert db.scalar(select(func.count(ViewDefinition.id)).where(ViewDefinition.project_id == pid_a)) == 0

    # 2. Safe cloning with auto-suffixing, 422 on invalid key, 404 on unknown preset, AuditLog entry
    cl1 = client.post(f"{P}/projects/{pid_a}/views/clone-builtin/finops", json={"scope": "private"})
    assert cl1.status_code == 201, cl1.text
    assert cl1.json()["key"] == "finops_custom"
    assert cl1.json()["config"]["cloned_from_preset_key"] == "finops"

    cl2 = client.post(f"{P}/projects/{pid_a}/views/clone-builtin/finops", json={"scope": "private"})
    assert cl2.status_code == 201, cl2.text
    assert cl2.json()["key"] == "finops_custom_2"

    bad_key = client.post(
        f"{P}/projects/{pid_a}/views/clone-builtin/finops",
        json={"key": "INVALID KEY!", "scope": "private"},
    )
    assert bad_key.status_code == 422

    missing = client.post(f"{P}/projects/{pid_a}/views/clone-builtin/nonexistent_preset", json={})
    assert missing.status_code == 404

    with SessionLocal() as db:
        audit_cnt = db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.project_id == pid_a,
                AuditLog.action == "view.clone_builtin",
            )
        )
        assert audit_cnt == 2

    # 3. RBAC matrix, private auto-suffix anti-leak & anti-oracle cross-project isolation
    with SessionLocal() as db:
        u_arch1 = User(username="pr_arch1", display_name="Arch1", password_hash=hash_password("Pass12345!"), global_role="member")
        u_arch2 = User(username="pr_arch2", display_name="Arch2", password_hash=hash_password("Pass12345!"), global_role="member")
        u_view = User(username="pr_view", display_name="View", password_hash=hash_password("Pass12345!"), global_role="member")
        u_other = User(username="pr_other", display_name="Other", password_hash=hash_password("Pass12345!"), global_role="member")
        db.add_all([u_arch1, u_arch2, u_view, u_other])
        db.flush()
        db.add_all(
            [
                ProjectMembership(project_id=pid_a, user_id=u_arch1.id, role="architect"),
                ProjectMembership(project_id=pid_a, user_id=u_arch2.id, role="architect"),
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

    h_a1, h_a2, h_view, h_other = hdrs("pr_arch1"), hdrs("pr_arch2"), hdrs("pr_view"), hdrs("pr_other")

    # Both architects cloning privately get 'security_engineering_custom' (no cross-user existence leak)
    ca1 = client.post(f"{P}/projects/{pid_a}/views/clone-builtin/security_engineering", json={"scope": "private"}, headers=h_a1)
    assert ca1.status_code == 201, ca1.text
    assert ca1.json()["key"] == "security_engineering_custom"

    ca2 = client.post(f"{P}/projects/{pid_a}/views/clone-builtin/security_engineering", json={"scope": "private"}, headers=h_a2)
    assert ca2.status_code == 201, ca2.text
    assert ca2.json()["key"] == "security_engineering_custom"

    # Viewer can clone privately (view:write_personal) but NOT into project scope (view:write_shared -> 403)
    assert client.post(f"{P}/projects/{pid_a}/views/clone-builtin/finops", json={"scope": "private"}, headers=h_view).status_code == 201
    assert client.post(f"{P}/projects/{pid_a}/views/clone-builtin/finops", json={"scope": "project"}, headers=h_view).status_code == 403
    assert client.get(f"{P}/views/builtin-presets", headers=h_view).status_code == 200

    # Viewer cannot run simulation visualize (requires security:simulate -> 403)
    assert (
        client.post(
            f"{P}/projects/{pid_a}/twins/{tid_a}/simulations/visualize",
            json={"simulation_kind": "attack"},
            headers=h_view,
        ).status_code
        == 403
    )

    # Cross-project isolation (project A denied 403, project B + foreign twin A -> 404 anti-oracle)
    assert (
        client.post(
            f"{P}/projects/{pid_a}/twins/{tid_a}/simulations/visualize",
            json={"simulation_kind": "attack"},
            headers=h_other,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{P}/projects/{pid_b}/twins/{tid_a}/simulations/visualize",
            json={"simulation_kind": "attack"},
            headers=h_other,
        ).status_code
        == 404
    )


@pytest.mark.integration
def test_simulation_contract_multidim_stale_scope_optin_offview_and_invariants(client):
    """INFRA-169 & INFRA-170: Multidimensional state, stale_result, VIEW-SIM-20 opt-in, off-view causal path & 0 domain mutation."""
    cve_resp = client.post(
        f"{P}/vulnerabilities",
        json={
            "cve_id": "CVE-2099-16901",
            "title": "Critical Edge RCE for Sim Contract",
            "product_key": "nginx",
            "affected_versions": "*",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "cisa_kev": True,
        },
    )
    assert cve_resp.status_code in (200, 201, 409), cve_resp.text

    proj, twin = _create_twin(client, "SimContract")
    pid, tid = proj["id"], twin["id"]
    payload = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "phys-host",
                "name": "Baremetal Host 01",
                "type_key": "physical_server",
                "type_version": 1,
                "properties": {"cpu_cores": 16, "memory_gb": 64},
                "layout": {"x": 40, "y": 40},
            },
            {
                "id": "vm-1",
                "name": "App VM 01",
                "type_key": "virtual_machine",
                "type_version": 1,
                "properties": {"cpu_cores": 4, "memory_gb": 16},
                "layout": {"x": 280, "y": 40},
            },
            {
                "id": "edge-nginx",
                "name": "Public Edge Nginx",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "version": "1.18.0",
                    "exposed_public": True,
                    "tls_enabled": False,
                    "auth_required": False,
                },
                "layout": {"x": 520, "y": 40},
            },
            {
                "id": "db-core",
                "name": "Core Postgres",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"cpu_cores": 4, "memory_gb": 16, "encryption_at_rest": False},
                "layout": {"x": 760, "y": 40},
            },
        ],
        "relationships": [
            {"id": "r-vm-host", "source": "vm-1", "target": "phys-host", "type_key": "HOSTED_ON", "properties": {}},
            {"id": "r-ng-vm", "source": "edge-nginx", "target": "vm-1", "type_key": "HOSTED_ON", "properties": {}},
            {"id": "r-ng-db", "source": "edge-nginx", "target": "db-core", "type_key": "READS_WRITES", "properties": {}},
        ],
    }
    put = client.put(f"{P}/twins/{tid}/model", json={**payload, "expected_revision": 0})
    assert put.status_code == 200, put.text
    rev_before = put.json()["revision"]

    with SessionLocal() as db:
        revs_before = db.scalar(select(func.count(GraphRevision.revision)))

    # 1. Attack simulation visualization: compromised component keeps availability='operational' + durable UIDs
    atk_resp = client.post(
        f"{P}/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "attack",
            "entry_component_ids": ["edge-nginx"],
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "nation_state",
            "expected_revision": rev_before,
        },
    )
    assert atk_resp.status_code == 200, atk_resp.text
    atk_data = atk_resp.json()
    assert atk_data["freshness"]["stale_result"] is False
    sim_atk = atk_data["simulation"]
    assert sim_atk["scope_mode"] == "full_model"
    assert sim_atk["components"]["edge-nginx"]["component_uid"] is not None
    assert sim_atk["components"]["edge-nginx"]["dimensions"]["security"] == "compromised"
    assert sim_atk["components"]["edge-nginx"]["dimensions"]["availability"] == "operational"
    assert len(sim_atk["trace"]) >= 1

    # 2. Stale result validation: expected_revision N+1 vs sim revision N -> stale_result=True
    stale_resp = client.post(
        f"{P}/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "attack",
            "entry_component_ids": ["edge-nginx"],
            "expected_revision": rev_before + 1,
        },
    )
    assert stale_resp.status_code == 200, stale_resp.text
    assert stale_resp.json()["freshness"]["stale_result"] is True
    assert str(rev_before) in stale_resp.json()["freshness"]["reason"]

    # 3. Failure simulation with hidden physical layer -> default full_model still cascades & reports off-view impact + causal path
    fail_resp = client.post(
        f"{P}/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "failure",
            "failed_component_ids": ["phys-host"],
            "failure_mode": "crash_outage",
            "visibility_by_component_id": {
                "phys-host": "hidden",
                "vm-1": "hidden",
                "edge-nginx": "visible",
                "db-core": "visible",
            },
        },
    )
    assert fail_resp.status_code == 200, fail_resp.text
    fail_data = fail_resp.json()
    sim_fail = fail_data["simulation"]
    assert sim_fail["components"]["phys-host"]["dimensions"]["availability"] == "failed"
    assert sim_fail["components"]["edge-nginx"]["dimensions"]["availability"] == "failed"
    off = fail_data["off_view_impact"]
    assert off["off_view_affected_count"] == 2
    assert off["off_view_root_cause_count"] == 1
    assert "+2 dotkniete komponenty poza aktualnym widokiem" in off["banner_message"]
    assert "edge-nginx" in off["causal_paths_by_component_id"]
    path_to_edge = off["causal_paths_by_component_id"]["edge-nginx"]
    assert path_to_edge["root_cause_id"] == "phys-host"
    assert "vm-1" in path_to_edge["hidden_component_ids"]

    # 4. VIEW-SIM-20: view_subset WITHOUT confirmed_view_scope=True -> rejected (422)
    unconfirmed = client.post(
        f"{P}/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "attack",
            "scope_mode": "view_subset",
            "confirmed_view_scope": False,
            "visible_component_ids": ["edge-nginx", "db-core"],
        },
    )
    assert unconfirmed.status_code == 422

    # 5. VIEW-SIM-20: confirmed closed_boundary_with_warning emits explicit severed-edge warning
    closed_res = client.post(
        f"{P}/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "attack",
            "scope_mode": "view_subset",
            "confirmed_view_scope": True,
            "boundary_policy": "closed_boundary_with_warning",
            "visible_component_ids": ["edge-nginx", "db-core"],
        },
    )
    assert closed_res.status_code == 200, closed_res.text
    closed_sim = closed_res.json()["simulation"]
    assert closed_sim["scope_mode"] == "view_subset"
    assert set(closed_sim["components"].keys()) == {"edge-nginx", "db-core"}
    assert any("closed_boundary_with_warning" in w for w in closed_sim["scope_warnings"])

    # 6. VIEW-SIM-20: confirmed include_external_dependencies pulls in vm-1 and phys-host with notice
    ext_res = client.post(
        f"{P}/projects/{pid}/twins/{tid}/simulations/visualize",
        json={
            "simulation_kind": "attack",
            "scope_mode": "view_subset",
            "confirmed_view_scope": True,
            "boundary_policy": "include_external_dependencies",
            "visible_component_ids": ["edge-nginx", "db-core"],
        },
    )
    assert ext_res.status_code == 200, ext_res.text
    ext_sim = ext_res.json()["simulation"]
    assert "phys-host" in ext_sim["components"]
    assert any("include_external_dependencies" in w for w in ext_sim["scope_warnings"])

    # 7. RBAC off-view sanitization: foreign unauthorized IDs are never included in counts or paths
    fake_sim = SimulationVisualizationOutput(
        simulation_kind="failure",
        twin_id=tid,
        model_revision=rev_before,
        root_cause_ids=["phys-host", "foreign-secret-node"],
        affected_ids=["phys-host", "edge-nginx", "foreign-secret-node"],
        components={
            "phys-host": SimulationComponentState(component_id="phys-host", name="Host", dimensions=SimulationDimensions()),
            "edge-nginx": SimulationComponentState(component_id="edge-nginx", name="Nginx", dimensions=SimulationDimensions()),
            "foreign-secret-node": SimulationComponentState(component_id="foreign-secret-node", name="Secret", dimensions=SimulationDimensions()),
        },
    )
    sanitized = compute_off_view_impact(
        sim_output=fake_sim,
        visibility_by_component_id={"phys-host": "hidden", "edge-nginx": "visible", "foreign-secret-node": "hidden"},
        allowed_component_ids={"phys-host", "edge-nginx"},
    )
    assert "foreign-secret-node" not in sanitized["hidden_affected_ids"]
    assert "foreign-secret-node" not in sanitized["hidden_root_cause_ids"]
    assert sanitized["off_view_affected_count"] == 1

    # 8. View Independence Invariant: 0 revision bump, 0 GraphRevision rows
    with SessionLocal() as db:
        twin_row = db.get(Twin, tid)
        assert twin_row is not None
        assert twin_row.revision == rev_before
        assert db.scalar(select(func.count(GraphRevision.revision))) == revs_before


@pytest.mark.regression
@pytest.mark.integration
def test_view_ms_c_review_fixes_snapshot_freshness_trace_order_client_eval_and_audit(client):
    """Covers VIEW-MS-C review fixes: real snapshot_id freshness (HIGH-1), domain_signature (HIGH-3),
    BFS chronological trace ordering (MEDIUM-5), client_evaluated status (MEDIUM-6),
    non-compromised data_breach_ids (LOW-3), include_raw_result=False & simulation.visualize AuditLog (LOW-6).
    """
    proj_a, twin_a = _create_twin(client, "SnapFreshA")
    proj_b, twin_b = _create_twin(client, "SnapFreshB")
    pid_a, tid_a, tid_b = proj_a["id"], twin_a["id"], twin_b["id"]

    # Relationships intentionally in REVERSE topological order to prove BFS-depth sorting
    payload = {
        "schema_version": "0.1",
        "components": [
            {"id": "host-1", "name": "Host", "type_key": "physical_server", "type_version": 1, "properties": {"cpu_cores": 8, "memory_gb": 32}, "layout": {"x": 0, "y": 0}},
            {"id": "vm-1", "name": "VM", "type_key": "virtual_machine", "type_version": 1, "properties": {"cpu_cores": 4, "memory_gb": 16}, "layout": {"x": 200, "y": 0}},
            {"id": "app-1", "name": "App", "type_key": "nginx", "type_version": 1, "properties": {"exposed_public": True}, "layout": {"x": 400, "y": 0}},
        ],
        "relationships": [
            {"id": "r-hop2", "source": "app-1", "target": "vm-1", "type_key": "HOSTED_ON", "properties": {}},
            {"id": "r-hop1", "source": "vm-1", "target": "host-1", "type_key": "HOSTED_ON", "properties": {}},
        ],
    }
    put = client.put(f"{P}/twins/{tid_a}/model", json={**payload, "expected_revision": 0})
    assert put.status_code == 200, put.text
    rev_a = put.json()["revision"]
    saved_model = client.get(f"{P}/twins/{tid_a}/model").json()["model"]

    # Create real Snapshot on twin_a AND a foreign snapshot on twin_b
    with SessionLocal() as db:
        snap_a = Snapshot(twin_id=tid_a, name="Snap A rev1", revision=rev_a, model=saved_model)
        snap_b = Snapshot(twin_id=tid_b, name="Foreign Snap B", revision=0, model={"schema_version": "0.1", "components": [], "relationships": []})
        db.add_all([snap_a, snap_b])
        db.commit()
        snap_a_id, snap_b_id = snap_a.id, snap_b.id

    # 1. HIGH-1: Live simulation with expected_snapshot_id=snap_a_id MUST NOT tautologically match -> stale_result=True!
    live_vs_snap = client.post(
        f"{P}/projects/{pid_a}/twins/{tid_a}/simulations/visualize",
        json={
            "simulation_kind": "failure",
            "failed_component_ids": ["host-1"],
            "expected_snapshot_id": snap_a_id,
            "include_raw_result": False,
        },
    )
    assert live_vs_snap.status_code == 200, live_vs_snap.text
    live_data = live_vs_snap.json()
    assert live_data["simulation"]["snapshot_id"] is None
    assert live_data["freshness"]["stale_result"] is True
    assert live_data["raw_result"] is None
    assert live_data["simulation"]["domain_signature"] == compute_model_domain_signature(Model.model_validate(saved_model))

    # 2. HIGH-1: Simulating ON real snapshot_id=snap_a_id with expected_snapshot_id=snap_a_id -> fresh (stale_result=False)!
    on_snap = client.post(
        f"{P}/projects/{pid_a}/twins/{tid_a}/simulations/visualize",
        json={
            "simulation_kind": "failure",
            "failed_component_ids": ["host-1"],
            "snapshot_id": snap_a_id,
            "expected_snapshot_id": snap_a_id,
            "expected_revision": rev_a,
        },
    )
    assert on_snap.status_code == 200, on_snap.text
    on_snap_data = on_snap.json()
    assert on_snap_data["simulation"]["snapshot_id"] == snap_a_id
    assert on_snap_data["freshness"]["stale_result"] is False

    # 3. HIGH-1: Foreign snapshot from twin_b rejected with 404
    foreign_snap = client.post(
        f"{P}/projects/{pid_a}/twins/{tid_a}/simulations/visualize",
        json={"simulation_kind": "attack", "snapshot_id": snap_b_id},
    )
    assert foreign_snap.status_code == 404

    # 4. MEDIUM-5: Chronological BFS ordering -> r-hop1 (host-1 -> vm-1) MUST appear before r-hop2 (vm-1 -> app-1)
    cascade_steps = [s for s in on_snap_data["simulation"]["trace"] if s["source_id"] is not None]
    assert len(cascade_steps) >= 2
    assert cascade_steps[0]["source_id"] == "host-1"
    assert cascade_steps[0]["target_id"] == "vm-1"
    assert cascade_steps[1]["source_id"] == "vm-1"
    assert cascade_steps[1]["target_id"] == "app-1"

    # 5. MEDIUM-6: Client-evaluated overlay returns 'client_evaluated' instead of misleading 'missing_data'
    cl_ov = client.post(
        f"{P}/projects/{pid_a}/twins/{tid_a}/overlays/evaluate",
        json={"overlay_key": "sim_attack_paths"},
    )
    assert cl_ov.status_code == 200, cl_ov.text
    assert cl_ov.json()["availability_status"] == "client_evaluated"

    # 6. LOW-3: Non-compromised component in data_breach_ids is still flagged confidentiality='breached'
    parsed_model = Model.model_validate(saved_model)
    atk_out = build_simulation_visualization_from_attack(
        model=parsed_model,
        twin_id=tid_a,
        model_revision=rev_a,
        attack_result={
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "graph_overlay": {
                "breached_entry_ids": ["app-1"],
                "compromised_ids": ["app-1"],
                "data_breach_ids": ["vm-1"],
            },
        },
    )
    assert atk_out.components["vm-1"].dimensions.confidentiality == "breached"
    assert "vm-1" in atk_out.affected_ids

    # 7. LOW-6: AuditLog records simulation.visualize
    with SessionLocal() as db:
        vis_audits = db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.project_id == pid_a,
                AuditLog.action == "simulation.visualize",
            )
        )
        assert vis_audits >= 2
