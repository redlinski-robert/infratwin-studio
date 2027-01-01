"""ADR-016 Phase 4 integration tests:
- Failure Simulation bridge using global `signal_definitions` (disturbance overlay + RBAC/isolation)
- Attack Simulation bridge using global `actor_definitions` + `memory_poisoning` vector (SharedMemoryRuntime)
- 2D/3D Inspector read-only component behavioral / MAS bindings endpoint
- Strict zero-mutation invariant on `InfraModel` and `Twin.revision` (ADR-007)
"""
from __future__ import annotations

import copy

import pytest

P = "/api/v1"


def _get_twin(client, project_id: str, twin_id: str) -> dict:
    res = client.get(f"{P}/projects/{project_id}/twins")
    assert res.status_code == 200, res.text
    return next(t for t in res.json() if t["id"] == twin_id)


def _bootstrap_project_twin_model(client, name: str = "Phase4-Proj"):
    proj = client.post(f"{P}/projects", json={"name": name}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name}-Twin"}).json()
    model_payload = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "llm_gw",
                "name": "LLM Gateway",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "downtime_cost_per_hour_pln": 5000,
                },
                "layout": {"x": 80, "y": 80},
            },
            {
                "id": "checkout_api",
                "name": "Checkout API",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": False,
                    "network_zone": "app_internal",
                    "downtime_cost_per_hour_pln": 8000,
                },
                "layout": {"x": 280, "y": 80},
            },
            {
                "id": "vec_db",
                "name": "Shared Vector Memory DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "exposed_public": False,
                    "network_zone": "data_restricted",
                    "downtime_cost_per_hour_pln": 10000,
                },
                "layout": {"x": 480, "y": 80},
            },
        ],
        "relationships": [
            {
                "id": "rel-gw-api",
                "source": "llm_gw",
                "target": "checkout_api",
                "type_key": "ROUTES_TO",
                "properties": {},
            },
            {
                "id": "rel-api-db-opt",
                "source": "checkout_api",
                "target": "vec_db",
                "type_key": "OPTIONAL",
                "properties": {},
            },
        ],
    }
    put_res = client.put(
        f"{P}/twins/{twin['id']}/model",
        json={"expected_revision": 0, **model_payload},
    )
    assert put_res.status_code == 200, put_res.text
    twin_after = _get_twin(client, proj["id"], twin["id"])
    saved_model = client.get(f"{P}/twins/{twin['id']}/model").json()["model"]
    return proj, twin_after, saved_model


@pytest.mark.integration
def test_failure_simulation_signal_bridge_and_immutability(client):
    proj_a, twin_a, saved_model = _bootstrap_project_twin_model(client, "Phase4-Fail-A")
    proj_b = client.post(f"{P}/projects", json={"name": "Phase4-Fail-B"}).json()
    pid_a = proj_a["id"]
    pid_b = proj_b["id"]
    rev_before = twin_a["revision"]
    model_before = copy.deepcopy(saved_model)

    # 1. Baseline run without Phase 4 signal stays 100% backward-compatible
    base_res = client.post(
        f"{P}/simulations/failure",
        json={
            "model": saved_model,
            "failed_component_ids": ["vec_db"],
            "failure_mode": "crash_outage",
            "duration_hours": 4.0,
            "degraded_impact_pct": 35,
        },
    )
    assert base_res.status_code == 200, base_res.text
    base_body = base_res.json()
    assert "behavioral_signal_overlay" not in base_body
    base_downtime = base_body["financial_impact"]["downtime_loss_pln"]

    # 2. Built-in signal bridge applies disturbance overlay & increases degraded component downtime cost
    sig_res = client.post(
        f"{P}/simulations/failure",
        json={
            "model": saved_model,
            "failed_component_ids": ["vec_db"],
            "failure_mode": "crash_outage",
            "duration_hours": 4.0,
            "degraded_impact_pct": 35,
            "project_id": pid_a,
            "disturbance_signal_id": "builtin_periodic_cron_spike",
            "disturbance_signal_seed": 77,
            "disturbance_duration_steps": 60,
        },
    )
    assert sig_res.status_code == 200, sig_res.text
    sig_body = sig_res.json()
    overlay = sig_body["behavioral_signal_overlay"]
    assert overlay["signal_key"] == "builtin_periodic_cron_spike"
    assert overlay["kind"] == "expression"
    assert overlay["effective_impact_boost_pct"] >= 5
    assert overlay["effective_degraded_impact_pct"] > 35
    assert sig_body["financial_impact"]["downtime_loss_pln"] > base_downtime

    # 3. Custom project signal works inside project A, blocked across project B (404) and without project_id (422)
    cloned = client.post(
        f"{P}/projects/{pid_a}/signals/builtin_gaussian_jitter/clone",
        json={"scope": "project", "key": "custom_link_disturbance"},
    )
    assert cloned.status_code == 201, cloned.text
    custom_sig_id = cloned.json()["id"]

    ok_custom = client.post(
        f"{P}/simulations/failure",
        json={
            "model": saved_model,
            "failed_component_ids": ["vec_db"],
            "project_id": pid_a,
            "disturbance_signal_id": custom_sig_id,
        },
    )
    assert ok_custom.status_code == 200, ok_custom.text
    assert ok_custom.json()["behavioral_signal_overlay"]["signal_key"] == "custom_link_disturbance"

    cross_proj = client.post(
        f"{P}/simulations/failure",
        json={
            "model": saved_model,
            "failed_component_ids": ["vec_db"],
            "project_id": pid_b,
            "disturbance_signal_id": custom_sig_id,
        },
    )
    assert cross_proj.status_code == 404

    missing_pid = client.post(
        f"{P}/simulations/failure",
        json={
            "model": saved_model,
            "failed_component_ids": ["vec_db"],
            "disturbance_signal_id": custom_sig_id,
        },
    )
    assert missing_pid.status_code == 422

    # 4. Strict zero-mutation invariant on Twin.revision & InfraModel
    twin_after = _get_twin(client, pid_a, twin_a["id"])
    model_after = client.get(f"{P}/twins/{twin_a['id']}/model").json()["model"]
    assert twin_after["revision"] == rev_before
    assert model_after == model_before


@pytest.mark.integration
def test_attack_simulation_actor_bridge_memory_poisoning_and_immutability(client):
    proj_a, twin_a, saved_model = _bootstrap_project_twin_model(client, "Phase4-Atk-A")
    proj_b = client.post(f"{P}/projects", json={"name": "Phase4-Atk-B"}).json()
    pid_a = proj_a["id"]
    pid_b = proj_b["id"]
    rev_before = twin_a["revision"]
    model_before = copy.deepcopy(saved_model)

    # 1. Baseline attack simulation stays 100% backward-compatible
    base_res = client.post(
        f"{P}/simulations/attack",
        json={
            "model": saved_model,
            "entry_component_ids": ["llm_gw"],
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
        },
    )
    assert base_res.status_code == 200, base_res.text
    base_body = base_res.json()
    assert "behavioral_actor_context" not in base_body
    assert "memory_poisoning_impact" not in base_body

    # 2. Attack simulation with BAS Actor + AI Shared Memory Poisoning vector
    bridge_res = client.post(
        f"{P}/simulations/attack",
        json={
            "model": saved_model,
            "entry_component_ids": ["llm_gw"],
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "project_id": pid_a,
            "adversarial_actor_id": "builtin_ai_coordinator",
            "include_memory_poisoning": True,
            "memory_poisoning_ratio": 0.35,
        },
    )
    assert bridge_res.status_code == 200, bridge_res.text
    body = bridge_res.json()

    actor_ctx = body["behavioral_actor_context"]
    assert actor_ctx["actor_key"] == "builtin_ai_coordinator"
    assert actor_ctx["archetype"] == "ai_agent"
    assert actor_ctx["capabilities_respected"] is True
    assert actor_ctx["persistence_factor"] >= 1.0

    mp = body["memory_poisoning_impact"]
    assert mp["enabled"] is True
    assert mp["vector"] == "memory_poisoning"
    assert mp["poisoned_ratio"] == 0.35
    assert "vec_db" in mp["targeted_component_ids"]
    assert mp["total_evaluated_reads"] > 0
    assert mp["poisoned_reads"] > 0
    assert mp["estimated_bad_decision_rate_pct"] > 0.0
    assert mp["estimated_replan_amplification"] > 1.0
    assert mp["severity"] == "CRITICAL"
    assert any("Memory Poisoning" in r["title"] for r in body["recommendations"])

    # 3. Custom project actor isolation (works in Project A, 404 in Project B, 422 without project_id)
    cloned_actor = client.post(
        f"{P}/projects/{pid_a}/actors/builtin_retry_api_bot/clone",
        json={"scope": "project", "key": "custom_redteam_bot"},
    )
    assert cloned_actor.status_code == 201, cloned_actor.text
    custom_actor_id = cloned_actor.json()["id"]

    ok_actor = client.post(
        f"{P}/simulations/attack",
        json={
            "model": saved_model,
            "entry_component_ids": ["llm_gw"],
            "project_id": pid_a,
            "adversarial_actor_id": custom_actor_id,
        },
    )
    assert ok_actor.status_code == 200, ok_actor.text
    assert ok_actor.json()["behavioral_actor_context"]["actor_key"] == "custom_redteam_bot"

    assert (
        client.post(
            f"{P}/simulations/attack",
            json={
                "model": saved_model,
                "entry_component_ids": ["llm_gw"],
                "project_id": pid_b,
                "adversarial_actor_id": custom_actor_id,
            },
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"{P}/simulations/attack",
            json={
                "model": saved_model,
                "entry_component_ids": ["llm_gw"],
                "adversarial_actor_id": custom_actor_id,
            },
        ).status_code
        == 422
    )

    # 4. Strict zero-mutation invariant on Twin.revision & InfraModel
    twin_after = _get_twin(client, pid_a, twin_a["id"])
    model_after = client.get(f"{P}/twins/{twin_a['id']}/model").json()["model"]
    assert twin_after["revision"] == rev_before
    assert model_after == model_before


@pytest.mark.integration
def test_component_behavioral_bindings_readonly_mas_roles_and_zero_mutation(client):
    proj_a, twin_a, saved_model = _bootstrap_project_twin_model(client, "Phase4-Inspector-A")
    pid_a = proj_a["id"]
    rev_before = twin_a["revision"]
    model_before = copy.deepcopy(saved_model)
    vec_db_uid = next(c["component_uid"] for c in saved_model["components"] if c["id"] == "vec_db")
    assert vec_db_uid

    # 1. Create an AI Agent referencing llm_gw, vec_db (by real durable component_uid!), and checkout_api
    ai_actor_res = client.post(
        f"{P}/projects/{pid_a}/actors",
        json={
            "key": "swarm_planner_agent",
            "name": "Swarm Planner Agent",
            "name_pl": "Agent Planujący Rój",
            "archetype": "ai_agent",
            "role_tag": "coordinator",
            "scope": "project",
            "default_instance_count": 4,
            "archetype_spec": {
                "agent_role": "coordinator",
                "llm_gateway_component_uid": "llm_gw",
                "shared_memory_id": vec_db_uid,
                "tool_target_uids": ["checkout_api"],
                "max_turns_per_task": 8,
                "max_total_tokens_per_task": 32000,
            },
        },
    )
    assert ai_actor_res.status_code == 201, ai_actor_res.text
    ai_actor_id = ai_actor_res.json()["id"]

    # 2. Create a business_process Behavior Flow bound to checkout_api
    biz_flow_res = client.post(
        f"{P}/projects/{pid_a}/behavior-flows",
        json={
            "key": "checkout_sla_process",
            "name": "Checkout SLA Business Process",
            "name_pl": "Proces biznesowy: Checkout SLA",
            "flow_kind": "business_process",
            "scope": "project",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "start",
                "sla_target_ms": 1500.0,
                "nodes": [
                    {"id": "start", "block_type": "business_trigger", "label": "Start", "x": 0, "y": 0},
                    {
                        "id": "call_checkout",
                        "block_type": "component_call",
                        "label": "Call Checkout API",
                        "label_pl": "Wywołaj Checkout API",
                        "component_uid": "checkout_api",
                        "x": 200,
                        "y": 0,
                    },
                ],
                "edges": [{"id": "e1", "source": "start", "target": "call_checkout", "condition": "always"}],
            },
        },
    )
    assert biz_flow_res.status_code == 201, biz_flow_res.text

    # 3. Create a Behavioral Scenario assigning Blackboard role to vec_db and A2A broker to llm_gw
    scen_res = client.post(
        f"{P}/projects/{pid_a}/behavioral-scenarios",
        json={
            "key": "swarm_checkout_scenario",
            "name": "Swarm Checkout Load",
            "twin_id": twin_a["id"],
            "scope": "project",
            "actor_bindings": [
                {
                    "actor_id": ai_actor_id,
                    "instance_count": 6,
                    "target_component_uids": ["checkout_api"],
                }
            ],
            "mas_topology": {
                "blackboards": [{"id": "bb_main", "backing_component_uid": "vec_db"}],
                "shared_memories": [{"id": "mem_main", "backing_component_uid": "vec_db"}],
                "a2a_channels": [
                    {
                        "id": "a2a_main",
                        "source_actor_id": "coord",
                        "target_actor_ids": ["worker"],
                        "broker_component_uid": "llm_gw",
                    }
                ],
            },
        },
    )
    assert scen_res.status_code == 201, scen_res.text

    # 4. Query read-only bindings for vec_db passing both component.id and real durable component_uid
    vec_res = client.get(
        f"{P}/projects/{pid_a}/components/vec_db/behavioral-bindings?component_uid={vec_db_uid}"
    )
    assert vec_res.status_code == 200, vec_res.text
    vec_data = vec_res.json()
    assert vec_data["read_only"] is True
    mas_role_names = {r["role"] for r in vec_data["mas_roles"]}
    assert {"shared_memory", "blackboard"} <= mas_role_names
    assert any(a["key"] == "swarm_planner_agent" for a in vec_data["bound_actors"])
    assert any(s["key"] == "swarm_checkout_scenario" for s in vec_data["bound_scenarios"])

    # 5. Query read-only bindings for checkout_api -> sees business_process flow + tool_endpoint + actor
    api_res = client.get(f"{P}/projects/{pid_a}/components/checkout_api/behavioral-bindings")
    assert api_res.status_code == 200, api_res.text
    api_data = api_res.json()
    assert api_data["read_only"] is True
    assert any(r["role"] == "tool_endpoint" for r in api_data["mas_roles"])
    assert any(
        f["key"] == "checkout_sla_process"
        and f["flow_kind"] == "business_process"
        and f["sla_target_ms"] == 1500.0
        for f in api_data["bound_flows"]
    )

    # 6. Query read-only bindings for llm_gw -> sees llm_gateway + a2a_broker
    gw_res = client.get(f"{P}/projects/{pid_a}/components/llm_gw/behavioral-bindings")
    assert gw_res.status_code == 200, gw_res.text
    gw_roles = {r["role"] for r in gw_res.json()["mas_roles"]}
    assert {"llm_gateway", "a2a_broker"} <= gw_roles

    # 7. Strict zero-mutation check on Twin.revision & InfraModel
    twin_after = _get_twin(client, pid_a, twin_a["id"])
    model_after = client.get(f"{P}/twins/{twin_a['id']}/model").json()["model"]
    assert twin_after["revision"] == rev_before
    assert model_after == model_before
