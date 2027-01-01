"""Hardening & regression tests for ADR-016 Technical Review #1 fixes:
- Failure Sim continuous-degradation models (`weighted_cascade`, `linear_threshold`) + `/failure/compare` signal overlay
- Cross-project `org`-scoped signals, actors, and behavioral scenarios (with & without `project_id`)
- Eager `mas_topology` DAG cycle validation (HTTP 422) on scenario create/update
- Playground V1/V2 RBAC enforcement (`viewer` denied 403 on `security:simulate`, `architect` allowed 200)
- Engine physics fixes: Human `instance_count` scaling, AI Agent early token-cap turn billing, CompiledSignal parity
- MAS runtime fixes: dynamic `post_incident_success_rate_pct` window, configurable `max_tokens_per_root_task`,
  multi-edge DAG topological propagation, and multi-Blackboard / multi-A2A / multi-Memory tick execution
"""
from __future__ import annotations

import pytest

from app.domain.behavioral_libraries import BUILTIN_ACTORS, BUILTIN_BEHAVIOR_FLOWS, BUILTIN_SIGNALS
from app.domain.schemas import Model
from app.domain.sim_engine.behavioral import (
    A2AChannelSpec,
    BlackboardSpec,
    DelegationEdge,
    FaultWindowSpec,
    MasTopologySpec,
    OrchestrationHierarchySpec,
    PheromoneChannelSpec,
    PheromoneFieldSpec,
    SharedMemorySpec,
    compile_signal_definition,
    evaluate_compiled_signal,
    evaluate_signal_value,
    run_behavioral_simulation,
)

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _sample_three_tier_model() -> dict:
    return {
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
                "name": "Shared Vector DB",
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


@pytest.mark.integration
def test_failure_sim_continuous_models_honor_disturbance_signal_and_compare_endpoint(client):
    proj = client.post(f"{P}/projects", json={"name": "Hardening-Fail-Proj"}).json()
    pid = proj["id"]
    model = _sample_three_tier_model()

    # 1. Both weighted_cascade and linear_threshold must increase downtime loss when disturbance signal is applied
    for prop_model in ("weighted_cascade", "linear_threshold"):
        base_res = client.post(
            f"{P}/simulations/failure",
            json={
                "model": model,
                "failed_component_ids": ["vec_db"],
                "failure_mode": "crash_outage",
                "duration_hours": 4.0,
                "degraded_impact_pct": 35,
                "propagation_model": prop_model,
            },
        )
        assert base_res.status_code == 200, base_res.text
        base_loss = base_res.json()["financial_impact"]["downtime_loss_pln"]

        sig_res = client.post(
            f"{P}/simulations/failure",
            json={
                "model": model,
                "failed_component_ids": ["vec_db"],
                "failure_mode": "crash_outage",
                "duration_hours": 4.0,
                "degraded_impact_pct": 35,
                "propagation_model": prop_model,
                "project_id": pid,
                "disturbance_signal_id": "builtin_periodic_cron_spike",
                "disturbance_signal_seed": 77,
                "disturbance_duration_steps": 60,
            },
        )
        assert sig_res.status_code == 200, sig_res.text
        sig_body = sig_res.json()
        assert sig_body["behavioral_signal_overlay"]["signal_key"] == "builtin_periodic_cron_spike"
        assert sig_body["financial_impact"]["downtime_loss_pln"] > base_loss, (
            f"Expected disturbance signal to increase downtime loss on {prop_model}"
        )

    # 2. /simulations/failure/compare forwards disturbance_signal_id to every compared propagation model
    cmp_res = client.post(
        f"{P}/simulations/failure/compare",
        json={
            "model": model,
            "failed_component_ids": ["vec_db"],
            "failure_mode": "crash_outage",
            "duration_hours": 4.0,
            "degraded_impact_pct": 35,
            "models": [
                {"model_id": "deterministic_bfs"},
                {"model_id": "weighted_cascade"},
                {"model_id": "linear_threshold"},
            ],
            "project_id": pid,
            "disturbance_signal_id": "builtin_periodic_cron_spike",
        },
    )
    assert cmp_res.status_code == 200, cmp_res.text
    cmp_body = cmp_res.json()
    assert len(cmp_body["results_by_model"]) == 3
    for model_key, res_payload in cmp_body["results_by_model"].items():
        assert "behavioral_signal_overlay" in res_payload, f"Missing overlay on compared model {model_key}"
        assert res_payload["behavioral_signal_overlay"]["signal_key"] == "builtin_periodic_cron_spike"


@pytest.mark.integration
def test_org_scope_signal_actor_and_scenario_access_and_eager_mas_validation(client):
    proj_a = client.post(f"{P}/projects", json={"name": "Hardening-Org-A"}).json()
    proj_b = client.post(f"{P}/projects", json={"name": "Hardening-Org-B"}).json()
    pid_a, pid_b = proj_a["id"], proj_b["id"]
    model = _sample_three_tier_model()

    # 1. Create org-scoped signal and actor in Project A, then resolve them WITHOUT project_id
    sig_clone = client.post(
        f"{P}/projects/{pid_a}/signals/builtin_periodic_cron_spike/clone",
        json={"scope": "org", "key": "org_wide_spike_signal"},
    )
    assert sig_clone.status_code == 201, sig_clone.text
    org_sig_id = sig_clone.json()["id"]

    fail_no_pid = client.post(
        f"{P}/simulations/failure",
        json={
            "model": model,
            "failed_component_ids": ["vec_db"],
            "disturbance_signal_id": org_sig_id,
        },
    )
    assert fail_no_pid.status_code == 200, fail_no_pid.text
    assert fail_no_pid.json()["behavioral_signal_overlay"]["signal_key"] == "org_wide_spike_signal"

    actor_clone = client.post(
        f"{P}/projects/{pid_a}/actors/builtin_ai_coordinator/clone",
        json={"scope": "org", "key": "org_wide_ai_attacker"},
    )
    assert actor_clone.status_code == 201, actor_clone.text
    org_actor_id = actor_clone.json()["id"]

    atk_no_pid = client.post(
        f"{P}/simulations/attack",
        json={
            "model": model,
            "entry_component_ids": ["llm_gw"],
            "adversarial_actor_id": org_actor_id,
            "include_memory_poisoning": True,
            "memory_target_component_ids": ["vec_db"],
        },
    )
    assert atk_no_pid.status_code == 200, atk_no_pid.text
    assert atk_no_pid.json()["behavioral_actor_context"]["actor_key"] == "org_wide_ai_attacker"
    assert atk_no_pid.json()["memory_poisoning_impact"]["targeted_component_ids"] == ["vec_db"]

    # 2. Eager mas_topology validation rejects cyclic hierarchy DAG with HTTP 422 at scenario create time
    bad_scen = client.post(
        f"{P}/projects/{pid_a}/behavioral-scenarios",
        json={
            "key": "cyclic_mas_scenario",
            "name": "Cyclic MAS Scenario",
            "scope": "project",
            "mas_topology": {
                "hierarchy": {
                    "edges": [
                        {"parent_actor_id": "coord", "child_actor_id": "worker", "fan_out_count": 2},
                        {"parent_actor_id": "worker", "child_actor_id": "coord", "fan_out_count": 1},
                    ],
                    "root_tasks_per_sec": 1.0,
                    "worker_count": 4,
                    "llm_gateway_component_uid": "llm_gw",
                    "tool_component_ids": ["checkout_api"],
                }
            },
        },
    )
    assert bad_scen.status_code == 422, bad_scen.text

    # 3. Valid org-scoped behavioral scenario created in Project A is readable from Project B
    ok_scen = client.post(
        f"{P}/projects/{pid_a}/behavioral-scenarios",
        json={
            "key": "org_shared_bas_scenario",
            "name": "Org Shared BAS Scenario",
            "scope": "org",
            "mas_topology": {
                "hierarchy": {
                    "edges": [{"parent_actor_id": "coord", "child_actor_id": "worker", "fan_out_count": 2}],
                    "root_tasks_per_sec": 1.0,
                    "worker_count": 4,
                    "llm_gateway_component_uid": "llm_gw",
                    "tool_component_ids": ["checkout_api"],
                }
            },
        },
    )
    assert ok_scen.status_code == 201, ok_scen.text
    org_scen_id = ok_scen.json()["id"]

    list_b = client.get(f"{P}/projects/{pid_b}/behavioral-scenarios")
    assert list_b.status_code == 200, list_b.text
    assert any(item["id"] == org_scen_id for item in list_b.json())

    get_b = client.get(f"{P}/projects/{pid_b}/behavioral-scenarios/{org_scen_id}")
    assert get_b.status_code == 200, get_b.text
    assert get_b.json()["key"] == "org_shared_bas_scenario"


@pytest.mark.security
def test_playground_routes_enforce_rbac_permissions(client, monkeypatch):
    proj = client.post(f"{P}/projects", json={"name": "Hardening-RBAC-PG"}).json()
    viewer_u = client.post(
        f"{P}/auth/users",
        json={"username": "pg_viewer", "display_name": "Viewer", "password": "ViewerPassword123!", "global_role": "member"},
    ).json()
    arch_u = client.post(
        f"{P}/auth/users",
        json={"username": "pg_arch", "display_name": "Architect", "password": "ArchPassword123!", "global_role": "member"},
    ).json()
    assert client.put(f"{P}/projects/{proj['id']}/members", json={"user_id": viewer_u["id"], "role": "viewer"}).status_code == 200
    assert client.put(f"{P}/projects/{proj['id']}/members", json={"user_id": arch_u["id"], "role": "architect"}).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "HardeningPlaygroundRbacKey2026!")

    h_viewer = _login(client, "pg_viewer", "ViewerPassword123!")
    h_arch = _login(client, "pg_arch", "ArchPassword123!")

    # Viewer lacks security:simulate -> 403 on playground experiment & simulate endpoints
    assert client.post(f"{P}/playground/experiments/retry-storm", headers=h_viewer).status_code == 403
    assert client.post(f"{P}/playground/v2/experiments/adaptive-actors", headers=h_viewer).status_code == 403

    # Architect has security:read + security:simulate -> 200 OK
    assert client.get(f"{P}/playground/catalog", headers=h_arch).status_code == 200
    assert client.post(f"{P}/playground/v2/experiments/adaptive-actors", headers=h_arch).status_code == 200


@pytest.mark.contract
def test_engine_human_instance_scaling_ai_token_cap_and_compiled_signal_parity():
    model = Model.model_validate(_sample_three_tier_model())

    # 1. CompiledSignal matches uncompiled evaluate_signal_value bit-for-bit across all 4 builtin signal kinds
    for sig_key in (
        "builtin_gaussian_jitter",
        "builtin_diurnal_web_curve",
        "builtin_periodic_cron_spike",
        "builtin_poisson_traffic_burst",
    ):
        sig_def = BUILTIN_SIGNALS[sig_key]
        compiled = compile_signal_definition(sig_def)
        for t in (0.0, 5.0, 17.5, 42.0, 89.0):
            v_direct = evaluate_signal_value(sig_def, time_sec=t, consumer_id="actor_x", base_seed=42)
            v_fast = evaluate_compiled_signal(compiled, time_sec=t, consumer_id="actor_x", base_seed=42)
            assert v_fast == v_direct, f"Parity mismatch on {sig_key} at t={t}: {v_fast} != {v_direct}"

    # 2. Human instance_count scaling: 4x instances must produce strictly more requests than default baseline
    human_actor = dict(BUILTIN_ACTORS["builtin_standard_web_user"])
    default_cnt = int(human_actor["default_instance_count"])
    res_base = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": human_actor, "instance_count": default_cnt, "target_component_ids": ["llm_gw"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=20,
        seed=42,
    )
    res_scaled = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": human_actor, "instance_count": default_cnt * 4, "target_component_ids": ["llm_gw"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=20,
        seed=42,
    )
    emitted_base = res_base.actor_summaries[0].total_emitted
    emitted_scaled = res_scaled.actor_summaries[0].total_emitted
    assert emitted_scaled > emitted_base * 2

    # 3. AI Agent early token cap stops loop after turn 1 without billing phantom turns
    capped_ai = {
        "id": "custom_capped_ai",
        "key": "custom_capped_ai",
        "name": "Capped AI Agent",
        "archetype": "ai_agent",
        "default_instance_count": 2,
        "version": 1,
        "capabilities": {},
        "archetype_spec": {
            "agent_role": "worker",
            "max_turns_per_task": 10,
            "avg_prompt_tokens": 1000,
            "avg_completion_tokens": 400,
            "context_growth_tokens_per_turn": 400,
            "max_total_tokens_per_task": 2000,  # Turn 0 = 1400 <= 2000; Turn 1 = 1800 -> 3200 > 2000 -> breaks!
            "llm_base_latency_ms": 200.0,
            "replan_probability_on_tool_error": 0.0,
        },
    }
    res_ai = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": capped_ai, "instance_count": 2, "target_component_ids": ["llm_gw", "checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=15,
        seed=42,
    )
    ai_sum = res_ai.actor_summaries[0]
    assert ai_sum.llm_calls > 0
    # Each task only executes 1 LLM turn before hard_token_cap stops the loop -> zero follow-up tool calls!
    assert ai_sum.tool_calls == 0
    assert ai_sum.llm_calls == ai_sum.total_emitted
    assert ai_sum.budget_exhausted_tasks == ai_sum.total_emitted


@pytest.mark.contract
def test_mas_dynamic_post_incident_window_custom_token_cap_multi_edge_dag_and_multi_resources():
    model = Model.model_validate(_sample_three_tier_model())
    mas_topo = MasTopologySpec(
        blackboards=(
            BlackboardSpec(id="bb_primary", backing_component_uid="vec_db", access_mode="polling", lock_concurrency_slots=4),
            BlackboardSpec(id="bb_secondary", backing_component_uid="checkout_api", access_mode="event_driven", lock_concurrency_slots=6),
        ),
        pheromone_field=PheromoneFieldSpec(
            enabled=True,
            channels=(
                PheromoneChannelSpec(
                    channel_key="congestion_avoid",
                    polarity="repulsive",
                    half_life_sec=8.0,
                    deposit_per_event=0.25,
                    max_intensity=1.0,
                    coupling_weight=0.75,
                ),
            ),
        ),
        a2a_channels=(
            A2AChannelSpec(
                id="a2a_coord_sub",
                mode="direct",
                source_actor_id="coord",
                target_actor_ids=("sub_orch",),
                broker_component_uid="llm_gw",
            ),
            A2AChannelSpec(
                id="a2a_sub_workers",
                mode="pubsub",
                source_actor_id="sub_orch",
                target_actor_ids=("worker_a", "worker_b"),
                broker_component_uid="checkout_api",
            ),
        ),
        shared_memories=(
            SharedMemorySpec(id="mem_hot", backing_component_uid="vec_db", capacity_entries=500, ttl_sec=60.0),
            SharedMemorySpec(id="mem_warm", backing_component_uid="checkout_api", capacity_entries=1000, ttl_sec=120.0),
        ),
        hierarchy=OrchestrationHierarchySpec(
            edges=(
                DelegationEdge(parent_actor_id="coord", child_actor_id="sub_orch", fan_out_count=2, parent_retry_max=1, worker_retry_max=1),
                DelegationEdge(parent_actor_id="sub_orch", child_actor_id="worker", fan_out_count=2, parent_retry_max=1, worker_retry_max=1),
            ),
            root_tasks_per_sec=1.0,
            worker_count=8,
            llm_gateway_component_uid="llm_gw",
            tool_component_ids=("checkout_api", "vec_db"),
            max_tokens_per_root_task=12_000,
            tool_circuit_breaker_enabled=True,
        ),
    )

    # Short 60s run with fault [15, 35] -> post-incident window must dynamically start after 35s (NOT hardcoded 70s!)
    res = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=60,
        seed=42,
        fault_windows=[
            FaultWindowSpec(
                component_id="checkout_api",
                start_sec=15.0,
                end_sec=35.0,
                capacity_scale=0.1,
                added_latency_ms=400.0,
                forced_error_rate_pct=90.0,
            )
        ],
        mas_topology=mas_topo,
    )
    mas = res.mas_summary
    assert mas is not None
    assert mas["all_invariants_ok"] is True
    assert mas["hierarchy"] is not None
    assert mas["hierarchy"]["post_incident_success_rate_pct"] is not None
    # Multi-edge DAG (coord -> sub_orch(x2) -> worker(x2)) yields effective fan-out 4 -> total_worker_calls >= root_submitted * 2
    assert mas["hierarchy"]["total_worker_calls"] >= mas["hierarchy"]["root_submitted"] * 2

    # Both blackboards, both A2A channels, and both shared memories actually received traffic & conserved state
    assert len(mas["blackboards"]) == 2
    assert all(bb["tasks_posted"] > 0 and bb["conservation_ok"] for bb in mas["blackboards"])
    assert len(mas["a2a_channels"]) == 2
    assert all(ch["msg_sent"] > 0 and ch["conservation_ok"] for ch in mas["a2a_channels"])
    assert len(mas["shared_memories"]) == 2
    assert all(m["total_reads"] > 0 for m in mas["shared_memories"])
