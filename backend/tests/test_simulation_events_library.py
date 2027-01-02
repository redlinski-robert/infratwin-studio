"""Comprehensive tests for Modular Simulation Events Library (6 domains, YAML catalog, DB CRUD/RBAC,
Unreal-style event_flow blocks, stochastic SignalRef Monte Carlo, Failure Simulator bridge,
Empirical Validation Cloudflare PDX-04 integration, and Alembic migration 0024 roundtrip).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import sqlalchemy as sa

from app import models as _models  # noqa: F401
from app.domain.empirical.runner import compute_model_sha256
from app.domain.simulation_events import evaluate_event_for_simulation, get_builtin_event
from app.domain.behavioral_libraries import BUILTIN_BEHAVIOR_FLOWS, BUILTIN_SIGNALS
from app.persistence.db import Base
from app.registry.case_studies import get_case_study

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _bootstrap_project_and_twin(client, name: str = "Events-Project"):
    proj = client.post(f"{P}/projects", json={"name": name}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name}-Twin"}).json()
    return proj, twin


def _power_dc_model(*, auto_transfer_switch: bool | None = False, battery_runtime_minutes: float | None = 30.0) -> dict:
    pf_props: dict = {"failure_domain": "dc-power-a", "feed_identifier": "A"}
    if auto_transfer_switch is not None:
        pf_props["auto_transfer_switch"] = auto_transfer_switch
    ups_props: dict = {"failure_domain": "dc-power-a", "capacity_kw": 200}
    if battery_runtime_minutes is not None:
        ups_props["battery_runtime_minutes"] = battery_runtime_minutes
    return {
        "schema_version": "0.1",
        "components": [
            {
                "id": "pf-1",
                "name": "Utility Power Feed A",
                "type_key": "power_feed",
                "type_version": 1,
                "properties": pf_props,
                "layout": {"x": 0, "y": 0},
            },
            {
                "id": "ups-1",
                "name": "UPS Rack A",
                "type_key": "ups_pdu",
                "type_version": 1,
                "properties": ups_props,
                "layout": {"x": 200, "y": 0},
            },
            {
                "id": "srv-1",
                "name": "App Server 1",
                "type_key": "physical_server",
                "type_version": 1,
                "properties": {
                    "cpu_cores": 16,
                    "memory_gb": 64,
                    "replacement_cost_pln": 50000,
                    "downtime_cost_per_hour_pln": 2000,
                },
                "layout": {"x": 400, "y": 0},
            },
            {
                "id": "api-1",
                "name": "Core API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {"downtime_cost_per_hour_pln": 4000},
                "layout": {"x": 600, "y": 0},
            },
        ],
        "relationships": [
            {"id": "r1", "source": "ups-1", "target": "pf-1", "type_key": "POWERED_BY", "properties": {}},
            {"id": "r2", "source": "srv-1", "target": "ups-1", "type_key": "POWERED_BY", "properties": {}},
            {"id": "r3", "source": "api-1", "target": "srv-1", "type_key": "HOSTED_ON", "properties": {}},
        ],
    }


@pytest.mark.integration
def test_six_domain_yaml_catalog_and_crud_clone_lifecycle(client):
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-Catalog")
    pid = proj["id"]

    meta = client.get(f"{P}/projects/{pid}/simulation-events/catalog-meta")
    assert meta.status_code == 200, meta.text
    meta_body = meta.json()
    assert meta_body["builtin_count"] >= 26
    assert len(meta_body["catalog_digest"]) == 64
    assert set(meta_body["counts_by_domain"].keys()) == {
        "physical",
        "os_process",
        "network",
        "data_storage",
        "application",
        "operational",
    }

    events = client.get(f"{P}/projects/{pid}/simulation-events").json()
    assert len(events) >= 26
    power_evt = next(e for e in events if e["key"] == "builtin_power_outage_temporary")
    assert power_evt["domain"] == "physical"
    assert power_evt["is_builtin"] is True
    assert power_evt["spec"]["reversible"] is True
    assert power_evt["spec"]["replace_mult"] == 0.0
    assert power_evt["spec"]["failure_mode"] == "power_outage"
    assert power_evt["spec"]["event_flow_key"] == "builtin_power_outage_ups_ats_flow"
    assert power_evt["spec"]["duration_signal_key"] == "builtin_power_outage_duration_lognormal"
    assert "cloudflare-2023-2024-dc-power" in power_evt["spec"]["reference_case_studies"]

    # Built-ins are strictly read-only
    assert client.patch(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary",
        json={"name": "Tampered"},
    ).status_code == 403
    assert client.delete(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary"
    ).status_code == 403

    # Clone -> Update -> Delete lifecycle
    cloned = client.post(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary/clone",
        json={"scope": "project", "key": "custom_dc_blackout"},
    )
    assert cloned.status_code == 201, cloned.text
    cloned_body = cloned.json()
    assert cloned_body["key"] == "custom_dc_blackout"
    assert cloned_body["scope"] == "project"
    assert cloned_body["is_builtin"] is False

    updated = client.patch(
        f"{P}/projects/{pid}/simulation-events/{cloned_body['id']}",
        json={
            "name": "Custom DC Blackout",
            "spec": {**cloned_body["spec"], "default_duration_min": 180.0},
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    assert updated.json()["spec"]["default_duration_min"] == 180.0

    # Create custom event directly
    created = client.post(
        f"{P}/projects/{pid}/simulation-events",
        json={
            "key": "custom_generator_test",
            "name": "Generator Cutover Drill",
            "name_pl": "Test przełączenia generatora",
            "domain": "physical",
            "event_kind": "maintenance",
            "severity": "medium",
            "target_scope": "failure_domain",
            "scope": "private",
            "spec": {
                "failure_mode": "power_outage",
                "default_duration_min": 20.0,
                "reversible": True,
                "replace_mult": 0.0,
            },
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["scope"] == "private"

    # Delete custom events
    assert client.delete(f"{P}/projects/{pid}/simulation-events/{cloned_body['id']}").status_code == 204
    assert client.delete(f"{P}/projects/{pid}/simulation-events/{created.json()['id']}").status_code == 204


@pytest.mark.integration
def test_event_flow_blocks_in_catalog_and_preview_evaluation(client):
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-Flows")
    pid = proj["id"]

    # Catalog exposes all 6 event_flow blocks
    cat = client.get(f"{P}/projects/{pid}/behavioral/catalog").json()
    block_types = {b["block_type"] for b in cat["flow_blocks"]}
    assert {
        "event_trigger",
        "read_component_prop",
        "check_control",
        "emit_state_effect",
        "emit_secondary_event",
        "absorb_event",
    } <= block_types

    # Builtin behavior flows include event_flow definitions
    event_flows = client.get(f"{P}/projects/{pid}/behavior-flows", params={"flow_kind": "event_flow"}).json()
    flow_keys = {f["key"] for f in event_flows}
    assert {
        "builtin_power_outage_ups_ats_flow",
        "builtin_cooling_thermal_ramp_flow",
        "builtin_dns_ttl_grace_flow",
        "builtin_wan_partition_quorum_flow",
    } <= flow_keys

    # Evaluate builtin_power_outage_ups_ats_flow directly with event_context
    power_flow = next(f for f in event_flows if f["key"] == "builtin_power_outage_ups_ats_flow")

    # Case 1: UPS battery (60 min) >= outage (25 min), no ATS -> absorbed!
    res_absorbed = client.post(
        f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
        json={
            "flow_kind": "event_flow",
            "graph": power_flow["graph"],
            "seed": 42,
            "event_context": {
                "duration_min": 25.0,
                "target_properties": {"auto_transfer_switch": False, "battery_runtime_minutes": 60.0},
                "target_controls": {"auto_transfer_switch": False},
            },
        },
    )
    assert res_absorbed.status_code == 200, res_absorbed.text
    abs_body = res_absorbed.json()
    assert abs_body["event_absorbed"] is True
    assert abs_body["emitted_effects"] == []

    # Case 2: UPS battery (30 min) < outage (120 min), no ATS -> 30 min grace delay + reversible power_outage + secondary event
    res_cut = client.post(
        f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
        json={
            "flow_kind": "event_flow",
            "graph": power_flow["graph"],
            "seed": 42,
            "event_context": {
                "duration_min": 120.0,
                "target_properties": {"auto_transfer_switch": False, "battery_runtime_minutes": 30.0},
                "target_controls": {"auto_transfer_switch": False},
            },
        },
    )
    assert res_cut.status_code == 200, res_cut.text
    cut_body = res_cut.json()
    assert cut_body["event_absorbed"] is False
    assert cut_body["grace_delay_min"] == pytest.approx(30.0, abs=0.01)
    assert len(cut_body["emitted_effects"]) == 1
    assert cut_body["emitted_effects"][0]["failure_mode"] == "power_outage"
    assert cut_body["emitted_effects"][0]["reversible"] is True
    assert cut_body["emitted_effects"][0]["replace_mult"] == 0.0
    assert len(cut_body["emitted_secondary_events"]) == 1
    assert cut_body["emitted_secondary_events"][0]["event_type"] == "evt.power_restored"
    assert cut_body["emitted_secondary_events"][0]["delay_min"] == pytest.approx(120.0, abs=0.01)

    # Case 3: Missing UPS runtime -> 3VL indeterminate_inputs explicitly populated!
    res_3vl = client.post(
        f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
        json={
            "flow_kind": "event_flow",
            "graph": power_flow["graph"],
            "seed": 42,
            "event_context": {"duration_min": 45.0, "target_properties": {}, "target_controls": {}},
        },
    )
    assert res_3vl.status_code == 200, res_3vl.text
    assert "auto_transfer_switch" in res_3vl.json()["indeterminate_inputs"]
    assert "battery_runtime_minutes" in res_3vl.json()["indeterminate_inputs"]


@pytest.mark.integration
def test_failure_simulator_temporary_power_outage_vs_ups_absorption_and_monte_carlo(client):
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-FailureBridge")
    pid = proj["id"]

    # 1. Short 20 min power outage with 30 min UPS battery -> ABSORBED (zero outage, zero cost!)
    model_ups_30 = _power_dc_model(auto_transfer_switch=False, battery_runtime_minutes=30.0)
    r_absorbed = client.post(
        f"{P}/simulations/failure",
        json={
            "model": model_ups_30,
            "project_id": pid,
            "failed_domain_ids": ["dc-power-a"],
            "event_definition_id": "builtin_power_outage_temporary",
            "duration_hours": 20.0 / 60.0,
            "event_seed": 42,
        },
    )
    assert r_absorbed.status_code == 200, r_absorbed.text
    body_abs = r_absorbed.json()
    assert body_abs["simulation_event_evaluation"]["event_absorbed"] is True
    assert body_abs["summary"]["direct_failed_count"] == 0
    assert body_abs["summary"]["cascade_failed_count"] == 0
    assert body_abs["financial_impact"]["total_expected_loss_pln"] == 0.0
    assert body_abs["financial_impact"]["replacement_cost_pln"] == 0.0

    # 2. 2-hour power outage exceeding 30 min UPS -> reversible power_outage, ZERO CAPEX replacement!
    r_cut = client.post(
        f"{P}/simulations/failure",
        json={
            "model": model_ups_30,
            "project_id": pid,
            "failed_domain_ids": ["dc-power-a"],
            "event_definition_id": "builtin_power_outage_temporary",
            "duration_hours": 2.0,
            "event_seed": 42,
        },
    )
    assert r_cut.status_code == 200, r_cut.text
    body_cut = r_cut.json()
    assert body_cut["failure_mode"] == "power_outage"
    assert body_cut["simulation_event_evaluation"]["event_absorbed"] is False
    assert body_cut["simulation_event_evaluation"]["grace_delay_minutes"] == pytest.approx(30.0, abs=0.01)
    assert body_cut["simulation_event_evaluation"]["reversible"] is True
    assert body_cut["summary"]["direct_failed_count"] >= 2
    assert body_cut["summary"]["cascade_failed_count"] >= 2
    # Crucial improvement over hardware_destruction: ZERO replacement CAPEX cost for temporary power loss!
    assert body_cut["financial_impact"]["replacement_cost_pln"] == 0.0
    assert body_cut["financial_impact"]["downtime_loss_pln"] > 0.0

    # 3. Deterministic Monte Carlo evaluation via /evaluate endpoint
    mc_req = {
        "model": model_ups_30,
        "target_domain_ids": ["dc-power-a"],
        "seed": 123,
        "monte_carlo_runs": 25,
        "use_stochastic_duration": True,
    }
    mc1 = client.post(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary/evaluate",
        json=mc_req,
    )
    mc2 = client.post(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary/evaluate",
        json=mc_req,
    )
    assert mc1.status_code == 200, mc1.text
    assert mc1.json() == mc2.json()  # Bit-identical determinism for same seed!
    summary = mc1.json()["stochastic_summary"]
    assert summary["runs"] == 25
    assert summary["outage_triggered_count"] + summary["absorbed_count"] == 25
    assert summary["duration_p50_min"] > 0
    assert summary["duration_p95_min"] >= summary["duration_p50_min"]


@pytest.mark.integration
def test_empirical_cloudflare_pdx04_with_temporary_power_outage_event(client):
    """Verify temporary power outage event directly on Empirical Validation Cloudflare PDX-04 Before & After models."""
    bundle = get_case_study("cloudflare-2023-2024-dc-power")
    assert bundle is not None
    before_model = bundle.get_architecture("before")
    after_model = bundle.get_architecture("after")
    sha_before = compute_model_sha256(before_model)
    sha_after = compute_model_sha256(after_model)

    # 1. Unmodified PDX-04 Before: missing battery_runtime_minutes is honestly flagged in 3VL indeterminate_inputs
    evt = get_builtin_event("builtin_power_outage_temporary")
    assert evt is not None
    eval_raw = evaluate_event_for_simulation(
        evt,
        model=before_model,
        target_domain_ids=["pdx04-power-cascade"],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_minutes_override=120.0,
        seed=42,
        monte_carlo_runs=30,
    )
    assert "battery_runtime_minutes" in eval_raw["indeterminate_inputs"]
    assert eval_raw["stochastic_summary"] is not None
    assert eval_raw["stochastic_summary"]["runs"] == 30

    # 2. Simulate UPS exhaustion / reversible power_outage on PDX-04 Before vs After via Failure API
    res_before = client.post(
        f"{P}/simulations/failure",
        json={
            "model": before_model.model_dump(mode="json"),
            "failed_domain_ids": ["pdx04-power-cascade"],
            "event_definition_id": "builtin_ups_battery_exhaustion",
            "failover_works": False,
            "duration_hours": 4.0,
        },
    )
    res_after = client.post(
        f"{P}/simulations/failure",
        json={
            "model": after_model.model_dump(mode="json"),
            "failed_domain_ids": ["pdx04-power-cascade"],
            "event_definition_id": "builtin_ups_battery_exhaustion",
            "failover_works": True,
            "duration_hours": 4.0,
        },
    )
    assert res_before.status_code == 200, res_before.text
    assert res_after.status_code == 200, res_after.text
    b_json = res_before.json()
    a_json = res_after.json()

    assert b_json["failure_mode"] == "power_outage"
    assert a_json["failure_mode"] == "power_outage"
    # Zero fabricated hardware replacement cost on both Before and After!
    assert b_json["financial_impact"]["replacement_cost_pln"] == 0.0
    assert a_json["financial_impact"]["replacement_cost_pln"] == 0.0
    # After Code Orange (DR failover) strictly reduces blast radius vs Before while preserving Edge Data Plane!
    assert a_json["metrics"]["blast_radius_count"] < b_json["metrics"]["blast_radius_count"]
    assert "cf-edge-data-plane" not in b_json["graph_overlay"]["failed_cascade_ids"]
    assert "cf-edge-data-plane" not in a_json["graph_overlay"]["failed_cascade_ids"]
    assert "cf-dashboard" in b_json["graph_overlay"]["failed_cascade_ids"]
    assert "cf-dashboard" not in a_json["graph_overlay"]["failed_cascade_ids"]

    # Source empirical models strictly unmutated!
    assert compute_model_sha256(before_model) == sha_before
    assert compute_model_sha256(after_model) == sha_after


@pytest.mark.integration
def test_simulation_events_rbac_and_scope_isolation(client, monkeypatch):
    proj1, _ = _bootstrap_project_and_twin(client, "EvtRBAC-1")
    proj2, _ = _bootstrap_project_and_twin(client, "EvtRBAC-2")
    p1, p2 = proj1["id"], proj2["id"]

    users = {}
    for uname, grole in (
        ("evt_admin", "admin"),
        ("evt_arch", "member"),
        ("evt_devops", "member"),
        ("evt_analyst", "member"),
        ("evt_auditor", "member"),
        ("evt_viewer", "member"),
        ("evt_p2_arch", "member"),
    ):
        u = client.post(
            f"{P}/auth/users",
            json={
                "username": uname,
                "display_name": uname,
                "password": "StrongPassword123!",
                "global_role": grole,
            },
        )
        assert u.status_code == 201, u.text
        users[uname] = u.json()

    for uname, role in (
        ("evt_arch", "architect"),
        ("evt_devops", "devops"),
        ("evt_analyst", "security_analyst"),
        ("evt_auditor", "auditor"),
        ("evt_viewer", "viewer"),
    ):
        assert client.put(
            f"{P}/projects/{p1}/members",
            json={"user_id": users[uname]["id"], "role": role},
        ).status_code == 200
    assert client.put(
        f"{P}/projects/{p2}/members",
        json={"user_id": users["evt_p2_arch"]["id"], "role": "architect"},
    ).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "EvtRbacTestMasterKey2027!")

    headers = {uname: _login(client, uname, "StrongPassword123!") for uname in users}

    # Anonymous rejected with 401
    assert client.get(f"{P}/projects/{p1}/simulation-events").status_code == 401

    # All 6 roles in p1 can read; foreign project member gets 403
    for uname in ("evt_admin", "evt_arch", "evt_devops", "evt_analyst", "evt_auditor", "evt_viewer"):
        assert client.get(f"{P}/projects/{p1}/simulation-events", headers=headers[uname]).status_code == 200
    assert client.get(f"{P}/projects/{p1}/simulation-events", headers=headers["evt_p2_arch"]).status_code == 403
    assert client.get(f"{P}/projects/{p2}/simulation-events", headers=headers["evt_viewer"]).status_code == 403

    # Viewer can create private event, CANNOT create project/org event
    priv = client.post(
        f"{P}/projects/{p1}/simulation-events",
        json={"key": "viewer_priv_evt", "name": "Viewer Draft", "scope": "private", "domain": "physical"},
        headers=headers["evt_viewer"],
    )
    assert priv.status_code == 201, priv.text
    priv_id = priv.json()["id"]

    for uname in ("evt_auditor", "evt_viewer"):
        assert (
            client.post(
                f"{P}/projects/{p1}/simulation-events",
                json={"key": f"denied_proj_{uname}", "name": "Denied", "scope": "project", "domain": "physical"},
                headers=headers[uname],
            ).status_code
            == 403
        )

    # Architect cannot see viewer's private event, CAN create project event, CANNOT create org event
    assert client.get(f"{P}/projects/{p1}/simulation-events/{priv_id}", headers=headers["evt_arch"]).status_code == 404
    proj_evt = client.post(
        f"{P}/projects/{p1}/simulation-events",
        json={"key": "arch_proj_evt", "name": "Shared Outage", "scope": "project", "domain": "network"},
        headers=headers["evt_arch"],
    )
    assert proj_evt.status_code == 201, proj_evt.text
    assert (
        client.post(
            f"{P}/projects/{p1}/simulation-events",
            json={"key": "arch_org_evt", "name": "Denied Org", "scope": "org", "domain": "network"},
            headers=headers["evt_arch"],
        ).status_code
        == 403
    )

    # Admin CAN create org event visible across both p1 and p2
    org_evt = client.post(
        f"{P}/projects/{p1}/simulation-events",
        json={"key": "org_power_policy", "name": "Org Blackout Standard", "scope": "org", "domain": "physical"},
        headers=headers["evt_admin"],
    )
    assert org_evt.status_code == 201, org_evt.text
    p2_events = client.get(f"{P}/projects/{p2}/simulation-events", headers=headers["evt_p2_arch"]).json()
    assert any(e["key"] == "org_power_policy" for e in p2_events)
    assert not any(e["key"] == "arch_proj_evt" for e in p2_events)
    assert (
        client.patch(
            f"{P}/projects/{p2}/simulation-events/{org_evt.json()['id']}",
            json={"name": "Tamper Org"},
            headers=headers["evt_p2_arch"],
        ).status_code
        == 403
    )


@pytest.mark.integration
def test_migration_0024_roundtrip_and_event_flow_constraint(tmp_path: Path):
    backend_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "mig_0024_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    def _alembic(url: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=str(backend_dir),
            env={**os.environ, "DATABASE_URL": url, "AUTO_CREATE_SCHEMA": "0"},
            capture_output=True,
            text=True,
            check=False,
        )

    eng = sa.create_engine(db_url)
    try:
        Base.metadata.create_all(eng)
        with eng.begin() as conn:
            conn.execute(sa.text("DROP TABLE event_definitions"))
    finally:
        eng.dispose()

    assert _alembic(db_url, "stamp", "0023").returncode == 0

    up = _alembic(db_url, "upgrade", "0024")
    assert up.returncode == 0, up.stderr + up.stdout
    eng = sa.create_engine(db_url)
    try:
        insp = sa.inspect(eng)
        assert "event_definitions" in set(insp.get_table_names())
        evt_idx = {i["name"] for i in insp.get_indexes("event_definitions")}
        assert {"uq_event_def_private_key", "uq_event_def_project_key", "uq_event_def_org_key"} <= evt_idx
        # Verify behavior_flows accepts flow_kind='event_flow'
        with eng.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO behavior_flows (id, project_id, key, name, name_pl, description, flow_kind, scope, owner_user_id, graph_json, compiled_digest, validation_status, version, is_builtin, created_at, updated_at) "
                    "VALUES ('bf-evt-1', NULL, 'evt_flow_ok', 'Evt', 'Evt', '', 'event_flow', 'org', 'admin', '{}', '', 'valid', 1, 0, '2027-01-02T00:00:00Z', '2027-01-02T00:00:00Z')"
                )
            )
    finally:
        eng.dispose()

    down = _alembic(db_url, "downgrade", "0023")
    assert down.returncode == 0, down.stderr + down.stdout
    eng2 = sa.create_engine(db_url)
    try:
        assert "event_definitions" not in set(sa.inspect(eng2).get_table_names())
        # After downgrade to 0023, flow_kind='event_flow' must be rejected by CHECK constraint
        with pytest.raises(sa.exc.IntegrityError):
            with eng2.begin() as conn:
                conn.execute(
                    sa.text(
                        "INSERT INTO behavior_flows (id, project_id, key, name, name_pl, description, flow_kind, scope, owner_user_id, graph_json, compiled_digest, validation_status, version, is_builtin, created_at, updated_at) "
                        "VALUES ('bf-evt-2', NULL, 'evt_flow_bad', 'Evt', 'Evt', '', 'event_flow', 'org', 'admin', '{}', '', 'valid', 1, 0, '2027-01-02T00:00:00Z', '2027-01-02T00:00:00Z')"
                    )
                )
    finally:
        eng2.dispose()

    up2 = _alembic(db_url, "upgrade", "head")
    assert up2.returncode == 0, up2.stderr + up2.stdout

    # Verify PostgreSQL 17 offline SQL generation for both upgrade and downgrade
    pg_up = _alembic("postgresql+psycopg://user:pass@localhost:5432/infratwin", "upgrade", "0023:0024", "--sql")
    assert pg_up.returncode == 0, pg_up.stderr + pg_up.stdout
    assert "CREATE TABLE event_definitions" in pg_up.stdout
    assert "event_flow" in pg_up.stdout
    assert "JSONB" in pg_up.stdout

    pg_down = _alembic("postgresql+psycopg://user:pass@localhost:5432/infratwin", "downgrade", "0024:0023", "--sql")
    assert pg_down.returncode == 0, pg_down.stderr + pg_down.stdout
    assert "DROP TABLE event_definitions" in pg_down.stdout


@pytest.mark.integration
def test_stochastic_duration_precedence_and_post_ups_effective_outage_billing(client):
    """P1.2 + P3.3 regression: stochastic duration beats default duration_hours and UPS grace reduces billed outage."""
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-StochasticPrecedence")
    pid = proj["id"]
    model_ups_30 = _power_dc_model(auto_transfer_switch=False, battery_runtime_minutes=30.0)

    # 1. Explicit stochastic flag MUST sample from duration_signal_key even when UI also sends duration_hours=8.0
    r_stoch = client.post(
        f"{P}/simulations/failure",
        json={
            "model": model_ups_30,
            "project_id": pid,
            "failed_domain_ids": ["dc-power-a"],
            "event_definition_id": "builtin_power_outage_temporary",
            "duration_hours": 8.0,
            "event_seed": 77,
            "event_monte_carlo_runs": 25,
            "event_use_stochastic_duration": True,
        },
    )
    assert r_stoch.status_code == 200, r_stoch.text
    stoch_ev = r_stoch.json()["simulation_event_evaluation"]
    assert stoch_ev["duration_source"] == "signal:builtin_power_outage_duration_lognormal"
    assert stoch_ev["duration_minutes"] != pytest.approx(480.0, abs=0.01)
    assert stoch_ev["stochastic_summary"]["runs"] == 25
    assert stoch_ev["stochastic_summary"]["duration_p95_min"] > stoch_ev["stochastic_summary"]["duration_p50_min"]

    # 2. Deterministic 120 min outage with 30 min UPS -> 90 min effective outage (1.5h billed, NOT 2.0h)
    r_fixed = client.post(
        f"{P}/simulations/failure",
        json={
            "model": model_ups_30,
            "project_id": pid,
            "failed_domain_ids": ["dc-power-a"],
            "event_definition_id": "builtin_power_outage_temporary",
            "duration_hours": 2.0,
            "event_seed": 42,
            "event_use_stochastic_duration": False,
        },
    )
    assert r_fixed.status_code == 200, r_fixed.text
    fixed_body = r_fixed.json()
    fixed_ev = fixed_body["simulation_event_evaluation"]
    assert fixed_ev["duration_source"] == "explicit_override"
    assert fixed_ev["duration_minutes"] == pytest.approx(120.0, abs=0.01)
    assert fixed_ev["grace_delay_minutes"] == pytest.approx(30.0, abs=0.01)
    assert fixed_ev["effective_outage_minutes"] == pytest.approx(90.0, abs=0.01)
    assert fixed_body["duration_hours"] == pytest.approx(1.5, abs=0.01)
    assert len(fixed_ev["simulation_events"]) >= 1
    assert fixed_ev["simulation_events"][0]["occurred_at_ms"] == pytest.approx(30.0 * 60_000.0, abs=1.0)
    assert fixed_ev["simulation_events"][0]["duration_ms"] == pytest.approx(90.0 * 60_000.0, abs=1.0)


@pytest.mark.integration
def test_3vl_honesty_for_cooling_dns_and_wan_builtin_event_flows(client):
    """P1.3 regression: missing buffer properties MUST NOT fabricate non-zero absorption in built-in event flows."""
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-3VLHonesty")
    pid = proj["id"]
    flows_by_key = {
        f["key"]: f
        for f in client.get(f"{P}/projects/{pid}/behavior-flows", params={"flow_kind": "event_flow"}).json()
    }

    cases = [
        ("builtin_cooling_thermal_ramp_flow", 10.0, "thermal_buffer_minutes"),
        ("builtin_dns_ttl_grace_flow", 2.0, "dns_ttl_seconds"),
        ("builtin_wan_partition_quorum_flow", 0.3, "failover_timeout_sec"),
    ]
    for fkey, short_dur_min, missing_prop in cases:
        resp = client.post(
            f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
            json={
                "flow_kind": "event_flow",
                "graph": flows_by_key[fkey]["graph"],
                "seed": 42,
                "event_context": {"duration_min": short_dur_min, "target_properties": {}, "target_controls": {}},
            },
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["event_absorbed"] is False, f"{fkey} falsely absorbed outage without {missing_prop}!"
        assert len(body["emitted_effects"]) == 1
        assert missing_prop in body["indeterminate_inputs"]

    # Positive check: explicit thermal_buffer_minutes=25 DOES absorb 10-min HVAC outage cleanly
    resp_ok = client.post(
        f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
        json={
            "flow_kind": "event_flow",
            "graph": flows_by_key["builtin_cooling_thermal_ramp_flow"]["graph"],
            "seed": 42,
            "event_context": {
                "duration_min": 10.0,
                "target_properties": {"thermal_buffer_minutes": 25.0},
                "target_controls": {},
            },
        },
    )
    assert resp_ok.status_code == 200, resp_ok.text
    assert resp_ok.json()["event_absorbed"] is True
    assert resp_ok.json()["indeterminate_inputs"] == []


@pytest.mark.integration
def test_custom_mitigation_failure_signal_and_wired_grace_delay_pin(client):
    """P1.1 + P1.4 regression: mitigation_failure_signal_key overrides flow signal & emit_state_effect accepts wired grace."""
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-MitigationSignal")
    pid = proj["id"]

    # Create a deterministic Bernoulli(p=1.0) signal representing guaranteed generator failure
    sig_resp = client.post(
        f"{P}/projects/{pid}/signals",
        json={
            "key": "custom_always_fail_ats",
            "name": "Guaranteed ATS/Generator Failure",
            "name_pl": "Pewna awaria generatora ATS",
            "kind": "distribution",
            "sharing_mode": "independent_stream",
            "unit": "flag",
            "scope": "project",
            "spec": {"dist_kind": "bernoulli", "param_a": 1.0, "param_b": 0.0, "min_value": 0.0, "max_value": 1.0, "seed": 1},
        },
    )
    assert sig_resp.status_code == 201, sig_resp.text

    cloned = client.post(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary/clone",
        json={"scope": "project", "key": "power_outage_broken_gen"},
    )
    assert cloned.status_code == 201, cloned.text
    ev_row = cloned.json()

    patched = client.patch(
        f"{P}/projects/{pid}/simulation-events/{ev_row['id']}",
        json={"spec": {**ev_row["spec"], "mitigation_failure_signal_key": "custom_always_fail_ats"}},
    )
    assert patched.status_code == 200, patched.text

    # Model HAS auto_transfer_switch=True, UPS=15 min; with p=1.0 generator failure & 60 min outage -> MUST NOT absorb!
    model_ats_ups = _power_dc_model(auto_transfer_switch=True, battery_runtime_minutes=15.0)
    eval_resp = client.post(
        f"{P}/projects/{pid}/simulation-events/{ev_row['id']}/evaluate",
        json={
            "model": model_ats_ups,
            "target_domain_ids": ["dc-power-a"],
            "duration_minutes": 60.0,
            "seed": 42,
        },
    )
    assert eval_resp.status_code == 200, eval_resp.text
    ev_body = eval_resp.json()
    assert ev_body["event_absorbed"] is False
    assert ev_body["grace_delay_minutes"] == pytest.approx(15.0, abs=0.01)
    assert ev_body["effective_outage_minutes"] == pytest.approx(45.0, abs=0.01)

    # Verify wired grace_delay_min data input pin on emit_state_effect (P1.1)
    custom_graph = {
        "schema_version": "block_flow_v1",
        "entry_node_id": "start",
        "nodes": [
            {"id": "start", "block_type": "event_trigger", "label": "Start", "params": {"duration_min": 60.0}, "x": 0, "y": 0},
            {"id": "c_grace", "block_type": "const_number", "label": "12 min", "params": {"value": 12.5}, "x": 0, "y": 120},
            {"id": "eff", "block_type": "emit_state_effect", "label": "Cut", "params": {"failure_mode": "power_outage"}, "x": 240, "y": 0},
        ],
        "edges": [
            {"id": "e1", "source": "start", "target": "eff", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "d1", "source": "c_grace", "target": "eff", "source_port": "value", "target_port": "grace_delay_min", "edge_kind": "data"},
        ],
    }
    prev = client.post(
        f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
        json={"flow_kind": "event_flow", "graph": custom_graph, "seed": 42},
    )
    assert prev.status_code == 200, prev.text
    assert prev.json()["grace_delay_min"] == pytest.approx(12.5, abs=0.01)
    assert prev.json()["emitted_effects"][0]["grace_delay_min"] == pytest.approx(12.5, abs=0.01)


@pytest.mark.integration
def test_multihop_provider_discovery_safe_float_degrade_only_and_compare_mode(client):
    """P2.2 + P2.4 + P2.5 + P2.6 regression: multi-hop BFS, safe float parsing, degrade_only, compare mode, scope owner."""
    proj, _twin = _bootstrap_project_and_twin(client, "SimEvents-DeepRegression")
    pid = proj["id"]

    # 1. Multi-hop upstream discovery (P2.2): target ONLY srv-1 -> discovers ups-1 (1 hop) AND pf-1 (2 hops)!
    chain_model = _power_dc_model(auto_transfer_switch=True, battery_runtime_minutes=20.0)
    ev_chain = client.post(
        f"{P}/projects/{pid}/simulation-events/builtin_power_outage_temporary/evaluate",
        json={
            "model": chain_model,
            "target_component_ids": ["srv-1"],
            "duration_minutes": 60.0,
            "seed": 42,
        },
    )
    assert ev_chain.status_code == 200, ev_chain.text
    obs = ev_chain.json()["observed_target_properties"]
    assert obs.get("battery_runtime_minutes") == pytest.approx(20.0, abs=0.01)
    assert obs.get("auto_transfer_switch") is True

    # 2. Safe float & bool parsing (P2.2): malformed string grace property & string "false" ATS MUST NOT crash or false-absorb!
    bad_grace_model = _power_dc_model(auto_transfer_switch=False, battery_runtime_minutes=None)
    bad_grace_model["components"][0]["properties"]["auto_transfer_switch"] = "false"
    bad_grace_model["components"][1]["properties"]["battery_runtime_minutes"] = "approx 15 min"
    ev_bad = client.post(
        f"{P}/projects/{pid}/simulation-events/builtin_power_brownout_voltage_dip/evaluate",
        json={"model": bad_grace_model, "target_domain_ids": ["dc-power-a"], "duration_minutes": 30.0},
    )
    assert ev_bad.status_code == 200, ev_bad.text
    assert ev_bad.json()["observed_target_properties"].get("auto_transfer_switch") is False
    assert "battery_runtime_minutes" in ev_bad.json()["indeterminate_inputs"]
    assert ev_bad.json()["event_absorbed"] is False

    # 3. degrade_only=True enforcement (P2.4) on crash_outage failure mode -> direct node becomes degraded, NOT failed_direct
    deg_evt = client.post(
        f"{P}/projects/{pid}/simulation-events",
        json={
            "key": "custom_soft_degrade_only",
            "name": "Soft Degrade Event",
            "domain": "application",
            "scope": "project",
            "spec": {
                "failure_mode": "crash_outage",
                "default_duration_min": 30.0,
                "reversible": True,
                "replace_mult": 0.0,
                "degrade_only": True,
            },
        },
    )
    assert deg_evt.status_code == 201, deg_evt.text
    r_deg = client.post(
        f"{P}/simulations/failure",
        json={
            "model": chain_model,
            "project_id": pid,
            "failed_component_ids": ["srv-1"],
            "event_definition_id": deg_evt.json()["id"],
            "duration_hours": 1.0,
        },
    )
    assert r_deg.status_code == 200, r_deg.text
    deg_body = r_deg.json()
    assert deg_body["summary"]["direct_failed_count"] == 0
    assert deg_body["summary"]["degraded_count"] >= 1
    assert "srv-1" in deg_body["graph_overlay"]["degraded_ids"]

    # 4. POST /simulations/failure/compare with BOTH absorbed and triggered events (P2.4 initial_state_id + P2.5)
    model_ups_30 = _power_dc_model(auto_transfer_switch=False, battery_runtime_minutes=30.0)
    cmp_abs = client.post(
        f"{P}/simulations/failure/compare",
        json={
            "model": model_ups_30,
            "project_id": pid,
            "failed_domain_ids": ["dc-power-a"],
            "event_definition_id": "builtin_power_outage_temporary",
            "duration_hours": 20.0 / 60.0,
            "models": [{"model_id": "deterministic_bfs"}, {"model_id": "weighted_cascade"}],
        },
    )
    assert cmp_abs.status_code == 200, cmp_abs.text
    cmp_abs_body = cmp_abs.json()
    assert cmp_abs_body["models_compared"] == 2
    assert cmp_abs_body["initial_state_id"] != "event_absorbed_healthy"
    for mres in cmp_abs_body["results_by_model"].values():
        assert mres["initial_state_id"] == cmp_abs_body["initial_state_id"]
        assert mres["simulation_event_evaluation"]["event_absorbed"] is True

    cmp_trig = client.post(
        f"{P}/simulations/failure/compare",
        json={
            "model": model_ups_30,
            "project_id": pid,
            "failed_domain_ids": ["dc-power-a"],
            "event_definition_id": "builtin_power_outage_temporary",
            "duration_hours": 2.0,
            "models": [{"model_id": "deterministic_bfs"}, {"model_id": "weighted_cascade"}],
        },
    )
    assert cmp_trig.status_code == 200, cmp_trig.text
    for mres in cmp_trig.json()["results_by_model"].values():
        assert mres["simulation_event_evaluation"]["event_absorbed"] is False
        assert mres["simulation_event_evaluation"]["effective_outage_minutes"] == pytest.approx(90.0, abs=0.01)


@pytest.mark.integration
def test_rbac_org_to_private_transition_assigns_acting_owner(client, monkeypatch):
    """P2.6 regression: moving an org event to private assigns owner_user_id to acting admin (no self-lockout)."""
    proj, _ = _bootstrap_project_and_twin(client, "EvtRBAC-ScopeOwner")
    pid = proj["id"]

    for uname in ("evt_admin_a", "evt_admin_b"):
        u = client.post(
            f"{P}/auth/users",
            json={
                "username": uname,
                "display_name": uname,
                "password": "StrongPassword123!",
                "global_role": "admin",
            },
        )
        assert u.status_code == 201, u.text

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "EvtRbacOwnerKey2027!")
    hdr_a = _login(client, "evt_admin_a", "StrongPassword123!")
    hdr_b = _login(client, "evt_admin_b", "StrongPassword123!")

    created = client.post(
        f"{P}/projects/{pid}/simulation-events",
        json={"key": "org_shared_drill", "name": "Org Drill", "scope": "org", "domain": "operational"},
        headers=hdr_a,
    )
    assert created.status_code == 201, created.text
    eid = created.json()["id"]

    # Admin B demotes org -> private: Admin B MUST become owner so they can still read & patch it!
    moved = client.patch(
        f"{P}/projects/{pid}/simulation-events/{eid}",
        json={"scope": "private"},
        headers=hdr_b,
    )
    assert moved.status_code == 200, moved.text
    assert moved.json()["scope"] == "private"
    assert moved.json()["owner_user_id"] != created.json()["owner_user_id"]
    assert client.get(f"{P}/projects/{pid}/simulation-events/{eid}", headers=hdr_b).status_code == 200
    assert client.get(f"{P}/projects/{pid}/simulation-events/{eid}", headers=hdr_a).status_code == 404
