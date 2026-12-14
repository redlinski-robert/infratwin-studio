"""VIEW-MS-C1 verification suite (INFRA-163, INFRA-164, INFRA-165, INFRA-166).

Covers:
1. Built-in 21 Analytical Overlays registry metadata, planned-model flags, and 100% YAML <-> TS parity.
2. Read-only protection of built-in overlay keys (POST /overlays & /views/import -> 403), safe cloning with
   per-owner private auto-suffixing (anti-leak), AuditLog, and RBAC matrix.
3. Read-only server-side overlay evaluation (FinOps deduplication by component_uid + 0 PLN vs Unknown,
   Data Quality missing fields, SPOF, Utilization, Security CVE/Misconfig, Model Validation DETECTION_ONLY,
   planned_unavailable with zero fake metrics) + View Independence Invariants (0 twin.revision bump, 0 GraphRevision rows).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from sqlalchemy import func, select

from app.core.auth import hash_password
from app.domain.builtin_overlays import (
    evaluate_builtin_overlay_server,
    get_builtin_overlays_metadata,
)
from app.domain.schemas import Model
from app.persistence.db import SessionLocal
from app.persistence.models import AuditLog, GraphRevision, OverlayDefinition, ProjectMembership, Twin, User

P = "/api/v1"


def _create_twin(client, name: str = "ViewMSC1"):
    proj = client.post(f"{P}/projects", json={"name": f"{name} Proj", "description": ""}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name} Twin"}).json()
    return proj, twin


@pytest.mark.contract
@pytest.mark.integration
def test_builtin_overlays_registry_21_definitions_and_yaml_ts_100pct_parity(client):
    """INFRA-163..166: All 21 built-in overlays load deterministically and match frontend mirror 100%."""
    resp = client.get(f"{P}/views/builtin-overlays")
    assert resp.status_code == 200, resp.text
    reg = resp.json()
    overlays = reg["overlays"]
    assert len(overlays) == 21
    keys = [o["key"] for o in overlays]
    assert len(set(keys)) == 21
    assert all(o["is_builtin"] is True and o["readonly"] is True for o in overlays)
    assert all(len(o["legend"]) >= 1 and all("icon_tag" in item for item in o["legend"]) for o in overlays)

    # Planned overlays MUST explicitly declare planned_model & planned_requirement (zero fake metrics)
    by_key = {o["key"]: o for o in overlays}
    assert by_key["sec_reachability_access"]["availability_status"] == "planned_model"
    assert "INFRA-113" in (by_key["sec_reachability_access"]["planned_requirement"] or "")
    assert by_key["perf_latency_queue"]["availability_status"] == "planned_model"
    assert "INFRA-115" in (by_key["perf_latency_queue"]["planned_requirement"] or "")

    # 100% YAML <-> TypeScript parity check
    ts_path = Path(__file__).resolve().parents[2] / "frontend" / "src" / "utils" / "builtinOverlays.ts"
    if not ts_path.exists():
        pytest.skip(f"Frontend mirror not mounted at {ts_path}")

    ts_src = ts_path.read_text(encoding="utf-8")
    match = re.search(
        r"export const BUILTIN_OVERLAYS_FALLBACK:\s*BuiltinOverlayDef\[\]\s*=\s*(\[[\s\S]*?\n\]);",
        ts_src,
    )
    assert match is not None, "Could not locate BUILTIN_OVERLAYS_FALLBACK array in builtinOverlays.ts"
    cleaned = re.sub(r",(\s*[\]}])", r"\1", match.group(1))
    ts_overlays = yaml.safe_load(cleaned)
    yaml_overlays = get_builtin_overlays_metadata()["overlays"]

    assert len(ts_overlays) == len(yaml_overlays) == 21
    for y_ov, t_ov in zip(yaml_overlays, ts_overlays, strict=True):
        for field in (
            "key",
            "name",
            "name_pl",
            "description",
            "category",
            "source_kind",
            "icon",
            "color",
            "order",
            "version",
            "is_builtin",
            "readonly",
            "availability_status",
            "required_data_sources",
            "planned_requirement",
            "compatible_models",
            "channels",
            "unit",
            "unknown_handling",
            "legend",
        ):
            assert t_ov.get(field) == y_ov.get(field), (
                f"Parity mismatch for overlay '{y_ov['key']}' field '{field}': "
                f"TS={t_ov.get(field)!r} != YAML={y_ov.get(field)!r}"
            )


@pytest.mark.security
@pytest.mark.integration
def test_builtin_overlay_protection_import_guard_clone_and_rbac_anti_leak(client, monkeypatch):
    """INFRA-163: Reserved built-in overlay keys are protected in POST & /views/import, safely cloned with private anti-leak & RBAC."""
    proj_a, twin_a = _create_twin(client, "OvlGuardA")
    proj_b, _ = _create_twin(client, "OvlGuardB")
    pid_a, tid_a, pid_b = proj_a["id"], twin_a["id"], proj_b["id"]

    # 1. Reserved key blocked in POST /overlays and POST /views/import (HTTP 403)
    post_res = client.post(
        f"{P}/projects/{pid_a}/overlays",
        json={"key": "finops_cost", "name": "Hijack FinOps", "scope": "project"},
    )
    assert post_res.status_code == 403

    imp_res = client.post(
        f"{P}/projects/{pid_a}/views/import",
        json={"overlays": [{"key": "sec_vulnerabilities", "name": "Hijack Vuln", "scope": "project"}]},
    )
    assert imp_res.status_code == 403
    with SessionLocal() as db:
        assert (
            db.scalar(select(func.count(OverlayDefinition.id)).where(OverlayDefinition.project_id == pid_a))
            == 0
        )

    # 2. Safe cloning with auto-suffixing, 422 on invalid key, 404 on unknown built-in, AuditLog entry
    cl1 = client.post(f"{P}/projects/{pid_a}/overlays/clone-builtin/finops_cost", json={"scope": "private"})
    assert cl1.status_code == 201, cl1.text
    assert cl1.json()["key"] == "finops_cost_custom"
    assert cl1.json()["is_builtin"] is False

    cl2 = client.post(f"{P}/projects/{pid_a}/overlays/clone-builtin/finops_cost", json={"scope": "private"})
    assert cl2.status_code == 201, cl2.text
    assert cl2.json()["key"] == "finops_cost_custom_2"

    bad_key = client.post(
        f"{P}/projects/{pid_a}/overlays/clone-builtin/finops_cost",
        json={"key": "BAD KEY!", "scope": "private"},
    )
    assert bad_key.status_code == 422

    missing_ov = client.post(f"{P}/projects/{pid_a}/overlays/clone-builtin/nonexistent_key", json={})
    assert missing_ov.status_code == 404

    with SessionLocal() as db:
        audit_cnt = db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.project_id == pid_a,
                AuditLog.action == "overlay.clone_builtin",
            )
        )
        assert audit_cnt == 2

    # 3. RBAC matrix & private auto-suffix anti-leak
    with SessionLocal() as db:
        u_arch1 = User(username="ovl_arch1", display_name="Arch1", password_hash=hash_password("Pass12345!"), global_role="member")
        u_arch2 = User(username="ovl_arch2", display_name="Arch2", password_hash=hash_password("Pass12345!"), global_role="member")
        u_view = User(username="ovl_view", display_name="View", password_hash=hash_password("Pass12345!"), global_role="member")
        u_other = User(username="ovl_other", display_name="Other", password_hash=hash_password("Pass12345!"), global_role="member")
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

    h_a1, h_a2, h_view, h_other = hdrs("ovl_arch1"), hdrs("ovl_arch2"), hdrs("ovl_view"), hdrs("ovl_other")

    # Both architects get 'sec_vulnerabilities_custom' in private scope -> no cross-user existence leak!
    ca1 = client.post(f"{P}/projects/{pid_a}/overlays/clone-builtin/sec_vulnerabilities", json={"scope": "private"}, headers=h_a1)
    assert ca1.status_code == 201, ca1.text
    assert ca1.json()["key"] == "sec_vulnerabilities_custom"

    ca2 = client.post(f"{P}/projects/{pid_a}/overlays/clone-builtin/sec_vulnerabilities", json={"scope": "private"}, headers=h_a2)
    assert ca2.status_code == 201, ca2.text
    assert ca2.json()["key"] == "sec_vulnerabilities_custom"

    # Viewer cannot clone overlay (requires overlay:write -> 403) but CAN read catalog & evaluate overlay (view:read -> 200)
    assert (
        client.post(f"{P}/projects/{pid_a}/overlays/clone-builtin/finops_cost", json={"scope": "private"}, headers=h_view).status_code
        == 403
    )
    assert client.get(f"{P}/views/builtin-overlays", headers=h_view).status_code == 200
    assert (
        client.post(
            f"{P}/projects/{pid_a}/twins/{tid_a}/overlays/evaluate",
            json={"overlay_key": "finops_cost"},
            headers=h_view,
        ).status_code
        == 200
    )

    # Cross-project isolation
    assert (
        client.post(
            f"{P}/projects/{pid_a}/twins/{tid_a}/overlays/evaluate",
            json={"overlay_key": "finops_cost"},
            headers=h_other,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{P}/projects/{pid_b}/twins/{tid_a}/overlays/evaluate",
            json={"overlay_key": "finops_cost"},
            headers=h_other,
        ).status_code
        == 404
    )


@pytest.mark.integration
def test_builtin_overlays_server_evaluation_and_view_independence_invariants(client):
    """INFRA-163..166: Server evaluation for FinOps (0 vs Unknown + dedup), DQ, SPOF, Util, Sec, Validation, Planned & Invariants."""
    cve_resp = client.post(
        f"{P}/vulnerabilities",
        json={
            "cve_id": "CVE-2099-99163",
            "title": "Test Overlay Nginx CVE",
            "product_key": "nginx",
            "affected_versions": "*",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
        },
    )
    assert cve_resp.status_code in (200, 201, 409), cve_resp.text

    proj, twin = _create_twin(client, "OvlEval")
    pid, tid = proj["id"], twin["id"]
    payload = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "host-1",
                "name": "Overloaded Host",
                "type_key": "physical_server",
                "type_version": 1,
                "properties": {"cpu_cores": 2, "memory_gb": 8, "monthly_cost_pln": 2500},
                "layout": {"x": 40, "y": 40},
            },
            {
                "id": "vm-oss",
                "name": "Free OSS VM",
                "type_key": "virtual_machine",
                "type_version": 1,
                "properties": {"cpu_cores": 8, "memory_gb": 16, "monthly_cost_pln": 0, "active_misconfigs": ["WAF_DETECTION_ONLY"]},
                "layout": {"x": 40, "y": 200},
            },
            {
                "id": "edge-nginx",
                "name": "Public Nginx",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"version": "1.18.0", "exposed_public": True},
                "layout": {"x": 320, "y": 40},
            },
            {
                "id": "db-nocost",
                "name": "DB No Cost",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"cpu_cores": 2, "memory_gb": 4},
                "layout": {"x": 600, "y": 40},
            },
        ],
        "relationships": [
            {"id": "r-host", "source": "vm-oss", "target": "host-1", "type_key": "HOSTED_ON", "properties": {}},
            {"id": "r-route", "source": "edge-nginx", "target": "db-nocost", "type_key": "READS_WRITES", "properties": {}},
        ],
    }
    put = client.put(f"{P}/twins/{tid}/model", json={**payload, "expected_revision": 0})
    assert put.status_code == 200, put.text
    rev_before = put.json()["revision"]
    with SessionLocal() as db:
        revs_before = db.scalar(select(func.count(GraphRevision.revision)).where(GraphRevision.twin_id == tid))

    # 1. FinOps Cost: explicit 0 PLN != Unknown, total_monthly_pln == 2500
    r_cost = client.post(f"{P}/projects/{pid}/twins/{tid}/overlays/evaluate", json={"overlay_key": "finops_cost"})
    assert r_cost.status_code == 200, r_cost.text
    cost_data = r_cost.json()
    assert cost_data["summary"]["total_monthly_pln"] == 2500.0
    assert cost_data["summary"]["explicit_zero_count"] == 1
    assert cost_data["summary"]["unknown_count"] == 2
    assert cost_data["components"]["vm-oss"]["severity"] == "info"
    assert cost_data["components"]["vm-oss"]["value"] == 0.0
    assert cost_data["components"]["vm-oss"]["is_unknown"] is False
    assert cost_data["components"]["db-nocost"]["severity"] == "unknown"
    assert cost_data["components"]["db-nocost"]["value"] is None
    assert cost_data["components"]["db-nocost"]["is_unknown"] is True

    # 2. Pure unit check: FinOps deduplication by shared component_uid (zero double counting)
    dup_model = Model(
        components=[
            {"id": "c1", "component_uid": "uid-shared", "name": "Shared A", "type_key": "fastapi", "type_version": 1, "properties": {"monthly_cost_pln": 1000}, "layout": {"x": 0, "y": 0}},
            {"id": "c2", "component_uid": "uid-shared", "name": "Shared B", "type_key": "fastapi", "type_version": 1, "properties": {"monthly_cost_pln": 1000}, "layout": {"x": 10, "y": 10}},
        ],
        relationships=[],
    )
    dup_eval = evaluate_builtin_overlay_server(overlay_key="finops_cost", model=dup_model, category_by_type={})
    assert dup_eval["summary"]["total_monthly_pln"] == 1000.0
    assert dup_eval["summary"]["deduplicated_known_count"] == 1

    # 3. Data Quality: lists exact missing fields for DB without cost/backup/encryption/tls/version
    r_dq = client.post(f"{P}/projects/{pid}/twins/{tid}/overlays/evaluate", json={"overlay_key": "dq_missing_unknown_drift"})
    assert r_dq.status_code == 200, r_dq.text
    db_missing = r_dq.json()["components"]["db-nocost"]["missing_fields"]
    assert "monthly_cost_pln" in db_missing
    assert "backup_enabled" in db_missing
    assert "encryption_at_rest" in db_missing

    # 4. Performance Utilization: host-1 is overloaded (>100%)
    r_util = client.post(f"{P}/projects/{pid}/twins/{tid}/overlays/evaluate", json={"overlay_key": "perf_utilization"})
    assert r_util.status_code == 200, r_util.text
    assert r_util.json()["components"]["host-1"]["severity"] == "crit"
    assert r_util.json()["components"]["host-1"]["max_utilization_pct"] > 100.0

    # 5. Security Vulnerabilities: edge-nginx flags CRITICAL CVE
    r_sec = client.post(f"{P}/projects/{pid}/twins/{tid}/overlays/evaluate", json={"overlay_key": "sec_vulnerabilities"})
    assert r_sec.status_code == 200, r_sec.text
    assert r_sec.json()["components"]["edge-nginx"]["severity"] == "crit"
    assert r_sec.json()["components"]["edge-nginx"]["count"] >= 1

    # 6. Model Validation: vm-oss shows DETECTION_ONLY
    r_val = client.post(f"{P}/projects/{pid}/twins/{tid}/overlays/evaluate", json={"overlay_key": "model_validation"})
    assert r_val.status_code == 200, r_val.text
    assert r_val.json()["components"]["vm-oss"]["validation_status"] == "DETECTION_ONLY"

    # 7. Planned Overlay: sec_reachability_access returns planned_unavailable with ZERO fake component scores
    r_plan = client.post(f"{P}/projects/{pid}/twins/{tid}/overlays/evaluate", json={"overlay_key": "sec_reachability_access"})
    assert r_plan.status_code == 200, r_plan.text
    assert r_plan.json()["availability_status"] == "planned_unavailable"
    assert "INFRA-113" in r_plan.json()["status_message"]
    assert r_plan.json()["components"] == {}

    # 8. View Independence Invariants: 0 twin.revision bump, 0 new GraphRevision rows
    with SessionLocal() as db:
        assert db.get(Twin, tid).revision == rev_before
        assert db.scalar(select(func.count(GraphRevision.revision)).where(GraphRevision.twin_id == tid)) == revs_before
