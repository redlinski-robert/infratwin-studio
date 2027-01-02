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


@pytest.mark.integration
def test_org_scenario_survives_creator_project_deletion_and_enforces_global_org_uniqueness(client):
    proj_a = client.post(f"{P}/projects", json={"name": "OrgScen-Creator-A"}).json()
    proj_b = client.post(f"{P}/projects", json={"name": "OrgScen-Reader-B"}).json()
    twin_a = client.post(f"{P}/projects/{proj_a['id']}/twins", json={"name": "Twin-A"}).json()
    pid_a, pid_b = proj_a["id"], proj_b["id"]

    # 1. Org-scoped scenario cannot pin a project-specific twin_id -> 422
    bad_org = client.post(
        f"{P}/projects/{pid_a}/behavioral-scenarios",
        json={"key": "org_with_twin", "name": "Org With Twin", "scope": "org", "twin_id": twin_a["id"]},
    )
    assert bad_org.status_code == 422, bad_org.text

    # 2. Valid org-scoped scenario stores project_id=None and twin_id=None (matches libraries)
    created = client.post(
        f"{P}/projects/{pid_a}/behavioral-scenarios",
        json={"key": "global_org_template", "name": "Global Org Template", "scope": "org"},
    )
    assert created.status_code == 201, created.text
    scen = created.json()
    assert scen["project_id"] is None
    assert scen["twin_id"] is None
    scen_id = scen["id"]

    # 3. Duplicate org key from ANOTHER project returns 409 Conflict (global org uniqueness)
    dup_org = client.post(
        f"{P}/projects/{pid_b}/behavioral-scenarios",
        json={"key": "global_org_template", "name": "Duplicate Org Key", "scope": "org"},
    )
    assert dup_org.status_code == 409, dup_org.text

    # 4. Deleting Project A must NOT cascade-delete the org scenario; Project B still reads it!
    del_a = client.delete(f"{P}/projects/{pid_a}")
    assert del_a.status_code in (200, 204), del_a.text

    get_b = client.get(f"{P}/projects/{pid_b}/behavioral-scenarios/{scen_id}")
    assert get_b.status_code == 200, get_b.text
    assert get_b.json()["key"] == "global_org_template"
    assert get_b.json()["project_id"] is None


@pytest.mark.integration
def test_signal_preview_spec_override_evaluates_unsaved_draft_without_mutating_db(client):
    proj = client.post(f"{P}/projects", json={"name": "Draft-Preview-Proj"}).json()
    pid = proj["id"]

    sig_res = client.post(
        f"{P}/projects/{pid}/signals",
        json={
            "key": "draft_preview_expr",
            "name": "Draft Preview Expr",
            "kind": "expression",
            "unit": "ratio",
            "spec": {"id": "draft_preview_expr", "name": "Draft Preview Expr", "expression": "1.0"},
        },
    )
    assert sig_res.status_code == 201, sig_res.text
    sig_id = sig_res.json()["id"]

    # 1. Preview with unsaved spec_override evaluates 7.5 without persisting it
    draft_prev = client.post(
        f"{P}/projects/{pid}/signals/{sig_id}/preview",
        json={
            "steps": 10,
            "dt_sec": 1.0,
            "seed": 42,
            "spec_override": {"id": "draft_preview_expr", "name": "Draft", "expression": "7.5"},
        },
    )
    assert draft_prev.status_code == 200, draft_prev.text
    assert draft_prev.json()["stats"]["mean"] == 7.5

    # 2. Subsequent preview without spec_override still sees persisted 1.0
    saved_prev = client.post(
        f"{P}/projects/{pid}/signals/{sig_id}/preview",
        json={"steps": 10, "dt_sec": 1.0, "seed": 42},
    )
    assert saved_prev.status_code == 200, saved_prev.text
    assert saved_prev.json()["stats"]["mean"] == 1.0

    # 3. Malicious/invalid spec_override rejected with HTTP 422
    bad_prev = client.post(
        f"{P}/projects/{pid}/signals/{sig_id}/preview",
        json={
            "steps": 10,
            "spec_override": {"id": "draft_preview_expr", "name": "Evil", "expression": "__import__('os').system('id')"},
        },
    )
    assert bad_prev.status_code == 422


@pytest.mark.contract
def test_per_tick_component_telemetry_explicit_mas_edge_routing_and_playground_deprecation():
    from pydantic import ValidationError
    from app.domain.sim_engine.behavioral import MasSimulationRuntime
    from app.main import app

    model = Model.model_validate(_sample_three_tier_model())

    # 1. Per-tick component_metrics animate dynamically across fault window [5, 10] and omit untouched components
    human_actor = dict(BUILTIN_ACTORS["builtin_standard_web_user"])
    res = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": human_actor, "instance_count": 100, "target_component_ids": ["llm_gw"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=16,
        seed=42,
        fault_windows=[
            FaultWindowSpec(
                component_id="llm_gw",
                start_sec=5.0,
                end_sec=10.0,
                capacity_scale=0.1,
                added_latency_ms=500.0,
                forced_error_rate_pct=90.0,
            )
        ],
    )
    pre_m = res.frames[2].component_metrics["llm_gw"]
    fault_m = res.frames[7].component_metrics["llm_gw"]
    post_m = res.frames[13].component_metrics["llm_gw"]
    assert pre_m["error_rate_pct"] < 20.0
    assert fault_m["error_rate_pct"] >= 80.0
    assert fault_m["latency_ms"] > pre_m["latency_ms"] + 300.0
    assert post_m["error_rate_pct"] < fault_m["error_rate_pct"]
    assert "vec_db" not in res.frames[7].component_metrics

    # 2. Explicit DelegationEdge blackboard_id & a2a_channel_id routing avoids blind broadcast + validates references
    with pytest.raises(ValidationError):
        MasTopologySpec(
            blackboards=(BlackboardSpec(id="bb_a", backing_component_uid="vec_db"),),
            hierarchy=OrchestrationHierarchySpec(
                edges=(DelegationEdge(parent_actor_id="c", child_actor_id="w", blackboard_id="missing_bb"),),
                tool_component_ids=("checkout_api",),
            ),
        )

    routed_topo = MasTopologySpec(
        blackboards=(
            BlackboardSpec(id="bb_bound", backing_component_uid="vec_db", access_mode="event_driven"),
            BlackboardSpec(id="bb_unused", backing_component_uid="checkout_api", access_mode="event_driven"),
        ),
        a2a_channels=(
            A2AChannelSpec(id="ch_bound", source_actor_id="coord", target_actor_ids=("sub",), broker_component_uid="llm_gw"),
            A2AChannelSpec(id="ch_unused", source_actor_id="sub", target_actor_ids=("worker",), broker_component_uid="checkout_api"),
        ),
        hierarchy=OrchestrationHierarchySpec(
            edges=(
                DelegationEdge(
                    parent_actor_id="coord",
                    child_actor_id="sub",
                    fan_out_count=2,
                    join_policy="first_success",
                    blackboard_id="bb_bound",
                    a2a_channel_id="ch_bound",
                ),
                DelegationEdge(
                    parent_actor_id="sub",
                    child_actor_id="worker",
                    fan_out_count=2,
                    join_policy="first_success",
                ),
            ),
            root_tasks_per_sec=1.0,
            worker_count=6,
            llm_gateway_component_uid="llm_gw",
            tool_component_ids=("checkout_api",),
        ),
    )
    rt_check = MasSimulationRuntime(routed_topo, seed=42, dt_sec=1.0, duration_sec=20, component_ids=["llm_gw", "checkout_api", "vec_db"], fault_windows=[])
    assert rt_check._effective_fan_out == 4
    assert rt_check._effective_req_ok == 1  # Multi-edge first_success * first_success = 1 (not 4!)

    routed_res = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=15,
        seed=42,
        mas_topology=routed_topo,
    )
    bb_map = {b["id"]: b for b in routed_res.mas_summary["blackboards"]}
    ch_map = {c["id"]: c for c in routed_res.mas_summary["a2a_channels"]}
    assert bb_map["bb_bound"]["tasks_posted"] > 0
    assert bb_map["bb_unused"]["tasks_posted"] == 0
    assert ch_map["ch_bound"]["msg_sent"] > 0
    assert ch_map["ch_unused"]["msg_sent"] == 0

    # 3. Legacy /api/v1/playground/* routes are marked deprecated=True in OpenAPI (ADR-016 Sunset Plan)
    schema = app.openapi()
    assert schema["paths"]["/api/v1/playground/v2/simulate"]["post"].get("deprecated") is True
    assert schema["paths"]["/api/v1/playground/catalog"]["get"].get("deprecated") is True


@pytest.mark.contract
def test_unreal_flow_eval_loops_math_logic_signals_and_step_cap():
    from app.domain.sim_engine.behavioral import evaluate_block_flow_graph

    # 1. For Loop (count = 3) calls checkout_api 3x per process execution
    for_graph = {
        "schema_version": "block_flow_v1",
        "entry_node_id": "start",
        "nodes": [
            {"id": "start", "block_type": "business_trigger", "label": "Start", "params": {}},
            {"id": "cnt", "block_type": "const_number", "label": "3", "params": {"value": 3}},
            {"id": "loop", "block_type": "for_loop", "label": "For 3", "params": {"count": 1, "max_iterations": 16}},
            {"id": "call", "block_type": "component_call", "label": "Call Checkout", "component_uid": "checkout_api", "params": {"expected_latency_ms": 50}},
            {"id": "done", "block_type": "business_complete", "label": "Done", "params": {}},
        ],
        "edges": [
            {"id": "e1", "source": "start", "target": "loop", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e2", "source": "cnt", "target": "loop", "source_port": "value", "target_port": "count", "edge_kind": "data"},
            {"id": "e3", "source": "loop", "target": "call", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e4", "source": "loop", "target": "done", "source_port": "completed", "target_port": "exec_in", "edge_kind": "exec"},
        ],
    }
    res_for = evaluate_block_flow_graph(for_graph)
    assert res_for.called_components == {"checkout_api": 3}
    assert res_for.total_latency_ms == 150.0
    assert res_for.terminated_by_step_cap is False
    assert "done" in res_for.visited_node_ids

    # 2. While Loop + Variables + Math + Compare executes exactly 4 times (i = 0..3 -> 4)
    while_graph = {
        "schema_version": "block_flow_v1",
        "entry_node_id": "start",
        "nodes": [
            {"id": "start", "block_type": "business_trigger", "label": "Start", "params": {}},
            {"id": "get_i", "block_type": "var_get", "label": "i", "params": {"var_name": "i", "default_value": 0}},
            {"id": "four", "block_type": "const_number", "label": "4", "params": {"value": 4}},
            {"id": "one", "block_type": "const_number", "label": "1", "params": {"value": 1}},
            {"id": "cmp", "block_type": "compare_op", "label": "i < 4", "params": {"op": "lt"}},
            {"id": "wloop", "block_type": "while_loop", "label": "While", "params": {"max_iterations": 16}},
            {"id": "call", "block_type": "component_call", "label": "Call DB", "component_uid": "vec_db", "params": {"expected_latency_ms": 20}},
            {"id": "inc", "block_type": "math_op", "label": "i + 1", "params": {"op": "add"}},
            {"id": "set_i", "block_type": "var_set", "label": "i = i+1", "params": {"var_name": "i"}},
            {"id": "done", "block_type": "business_complete", "label": "Done", "params": {}},
        ],
        "edges": [
            {"id": "e1", "source": "start", "target": "wloop", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e2", "source": "get_i", "target": "cmp", "source_port": "value", "target_port": "a", "edge_kind": "data"},
            {"id": "e3", "source": "four", "target": "cmp", "source_port": "value", "target_port": "b", "edge_kind": "data"},
            {"id": "e4", "source": "cmp", "target": "wloop", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
            {"id": "e5", "source": "wloop", "target": "call", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e6", "source": "call", "target": "set_i", "source_port": "ok", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e7", "source": "get_i", "target": "inc", "source_port": "value", "target_port": "a", "edge_kind": "data"},
            {"id": "e8", "source": "one", "target": "inc", "source_port": "value", "target_port": "b", "edge_kind": "data"},
            {"id": "e9", "source": "inc", "target": "set_i", "source_port": "result", "target_port": "value", "edge_kind": "data"},
            {"id": "e10", "source": "wloop", "target": "done", "source_port": "completed", "target_port": "exec_in", "edge_kind": "exec"},
        ],
    }
    res_while = evaluate_block_flow_graph(while_graph)
    assert res_while.variables["i"] == 4.0
    assert res_while.called_components == {"vec_db": 4}
    assert res_while.terminated_by_step_cap is False

    # 3. Infinite while loop guard hits safety cap deterministically
    inf_graph = {
        "schema_version": "block_flow_v1",
        "entry_node_id": "start",
        "nodes": [
            {"id": "start", "block_type": "business_trigger", "label": "Start", "params": {}},
            {"id": "always_true", "block_type": "compare_op", "label": "1==1", "params": {"op": "eq", "a": 1, "b": 1}},
            {"id": "wloop", "block_type": "while_loop", "label": "Inf", "params": {"max_iterations": 64}},
            {"id": "s1", "block_type": "business_step", "label": "S1", "params": {"expected_latency_ms": 1}},
            {"id": "s2", "block_type": "business_step", "label": "S2", "params": {"expected_latency_ms": 1}},
            {"id": "s3", "block_type": "business_step", "label": "S3", "params": {"expected_latency_ms": 1}},
        ],
        "edges": [
            {"id": "e1", "source": "start", "target": "wloop", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e2", "source": "always_true", "target": "wloop", "source_port": "result", "target_port": "condition", "edge_kind": "data"},
            {"id": "e3", "source": "wloop", "target": "s1", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e4", "source": "s1", "target": "s2", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e5", "source": "s2", "target": "s3", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
        ],
    }
    res_inf = evaluate_block_flow_graph(inf_graph)
    assert res_inf.terminated_by_step_cap is True
    assert res_inf.steps_executed == 128

    # 4. BAS engine multiplies load on checkout_api by 3x when executing for_graph as business_process
    model = Model.model_validate(_sample_three_tier_model())
    custom_flow = {
        "id": "flow_for3",
        "key": "flow_for3",
        "name": "Loop Checkout 3x",
        "flow_kind": "business_process",
        "version": 1,
        "compiled_digest": "digest-for3",
        "graph": for_graph,
    }
    bas_res = run_behavioral_simulation(
        model=model,
        resolved_bindings=[
            {
                "actor": dict(BUILTIN_ACTORS["builtin_standard_web_user"]),
                "instance_count": 20,
                "target_component_ids": ["llm_gw"],
                "business_flow": custom_flow,
            }
        ],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"flow_for3": custom_flow},
        duration_sec=10,
        seed=42,
    )
    assert len(bas_res.business_process_summaries) == 1
    bp_sum = bas_res.business_process_summaries[0]
    checkout_sum = next(c for c in bas_res.component_summaries if c.component_id == "checkout_api")
    assert bp_sum.executions > 0
    assert checkout_sum.total_requests == bp_sum.executions * 3

    # 5. Review #3 regression guards:
    # (a) entry_node_id pointing to a pure data node must fall back to the trigger node
    # (b) for_loop clears pure data cache between iterations (sum of (index + 1) * 10ms for index=0,1,2 -> 10+20+30 = 60ms)
    # (c) circuit_breaker_gate writes output bool to 'open_flag' pin matching catalog
    dyn_for_graph = {
        "schema_version": "block_flow_v1",
        "entry_node_id": "c_one",  # pure data node listed first must NOT hijack execution
        "nodes": [
            {"id": "c_one", "block_type": "const_number", "label": "1", "params": {"value": 1}},
            {"id": "c_ten", "block_type": "const_number", "label": "10", "params": {"value": 10}},
            {"id": "start", "block_type": "business_trigger", "label": "Start", "params": {}},
            {"id": "loop", "block_type": "for_loop", "label": "For 3", "params": {"count": 3}},
            {"id": "add1", "block_type": "math_op", "label": "idx+1", "params": {"op": "add"}},
            {"id": "mul10", "block_type": "math_op", "label": "*10", "params": {"op": "mul"}},
            {"id": "step", "block_type": "business_step", "label": "Dynamic Step", "params": {}},
            {"id": "cb", "block_type": "circuit_breaker_gate", "label": "CB", "params": {"failure_threshold_pct": 50}},
            {"id": "err_hi", "block_type": "const_number", "label": "80", "params": {"value": 80}},
            {"id": "br", "block_type": "branch_if", "label": "If Open", "params": {}},
            {"id": "comp", "block_type": "business_compensate", "label": "Compensate", "params": {}},
        ],
        "edges": [
            {"id": "e1", "source": "start", "target": "loop", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e2", "source": "loop", "target": "step", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e3", "source": "loop", "target": "add1", "source_port": "index", "target_port": "a", "edge_kind": "data"},
            {"id": "e4", "source": "c_one", "target": "add1", "source_port": "value", "target_port": "b", "edge_kind": "data"},
            {"id": "e5", "source": "add1", "target": "mul10", "source_port": "result", "target_port": "a", "edge_kind": "data"},
            {"id": "e6", "source": "c_ten", "target": "mul10", "source_port": "value", "target_port": "b", "edge_kind": "data"},
            {"id": "e7", "source": "mul10", "target": "step", "source_port": "result", "target_port": "latency_ms", "edge_kind": "data"},
            {"id": "e8", "source": "loop", "target": "cb", "source_port": "completed", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e9", "source": "err_hi", "target": "cb", "source_port": "value", "target_port": "error_rate", "edge_kind": "data"},
            {"id": "e10", "source": "cb", "target": "br", "source_port": "open", "target_port": "exec_in", "edge_kind": "exec"},
            {"id": "e11", "source": "cb", "target": "br", "source_port": "open_flag", "target_port": "condition", "edge_kind": "data"},
            {"id": "e12", "source": "br", "target": "comp", "source_port": "true", "target_port": "exec_in", "edge_kind": "exec"},
        ],
    }
    res_dyn = evaluate_block_flow_graph(dyn_for_graph)
    assert res_dyn.total_latency_ms == 60.0  # 10 + 20 + 30ms (recomputed each iteration, not 3x10ms!)
    assert res_dyn.node_outputs["cb"]["open_flag"] is True
    assert res_dyn.compensated is True


@pytest.mark.integration
def test_unreal_flow_preview_endpoint_and_owner_component_binding(client):
    proj = client.post(f"{P}/projects", json={"name": "Unreal-Flow-Proj"}).json()
    pid = proj["id"]

    # 1. Catalog exposes Unreal blocks with typed exec & data pins
    cat_res = client.get(f"{P}/projects/{pid}/behavioral/catalog")
    assert cat_res.status_code == 200, cat_res.text
    blocks_by_type = {b["block_type"]: b for b in cat_res.json()["flow_blocks"]}
    for required in ("branch_if", "for_loop", "while_loop", "math_op", "compare_op", "logic_op", "signal_sample"):
        assert required in blocks_by_type
        assert "inputs" in blocks_by_type[required]
        assert "outputs" in blocks_by_type[required]

    # 2. Evaluate-preview endpoint computes graph deterministically read-only
    prev_res = client.post(
        f"{P}/projects/{pid}/behavior-flows/evaluate-preview",
        json={
            "flow_kind": "business_process",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "start",
                "nodes": [
                    {"id": "start", "block_type": "business_trigger", "label": "Start", "params": {}},
                    {"id": "n_a", "block_type": "const_number", "label": "A", "params": {"value": 2}},
                    {"id": "n_b", "block_type": "const_number", "label": "B", "params": {"value": 3}},
                    {"id": "n_add", "block_type": "math_op", "label": "A+B", "params": {"op": "add"}},
                    {"id": "loop", "block_type": "for_loop", "label": "For", "params": {"count": 1}},
                    {"id": "call", "block_type": "component_call", "label": "Call", "component_uid": "uid-pay", "params": {"expected_latency_ms": 40}},
                ],
                "edges": [
                    {"id": "e1", "source": "n_a", "target": "n_add", "source_port": "value", "target_port": "a", "edge_kind": "data"},
                    {"id": "e2", "source": "n_b", "target": "n_add", "source_port": "value", "target_port": "b", "edge_kind": "data"},
                    {"id": "e3", "source": "n_add", "target": "loop", "source_port": "result", "target_port": "count", "edge_kind": "data"},
                    {"id": "e4", "source": "start", "target": "loop", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                    {"id": "e5", "source": "loop", "target": "call", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
                ],
            },
        },
    )
    assert prev_res.status_code == 200, prev_res.text
    pbody = prev_res.json()
    assert pbody["called_components"] == {"uid-pay": 5}
    assert pbody["node_outputs"]["n_add"]["result"] == 5.0
    assert pbody["total_latency_ms"] == 200.0

    # 3. Business Process component-owned flow shows up in component behavioral bindings
    create_res = client.post(
        f"{P}/projects/{pid}/behavior-flows",
        json={
            "key": "bp_comp_ecommerce_sales",
            "name": "E-commerce Sales Process",
            "flow_kind": "business_process",
            "scope": "project",
            "graph": {
                "schema_version": "block_flow_v1",
                "owner_component_uid": "uid-bp-ecom",
                "nodes": [
                    {"id": "s1", "block_type": "business_trigger", "label": "Start", "params": {}},
                ],
                "edges": [],
            },
        },
    )
    assert create_res.status_code == 201, create_res.text

    bind_res = client.get(f"{P}/projects/{pid}/components/uid-bp-ecom/behavioral-bindings")
    assert bind_res.status_code == 200, bind_res.text
    bdata = bind_res.json()
    assert any(f["key"] == "bp_comp_ecommerce_sales" for f in bdata["bound_flows"])


@pytest.mark.contract
def test_deep_review_bot_and_ai_flows_strict_target_resolution_and_signal_pinning():
    from pydantic import ValidationError
    from app.domain.sim_engine.behavioral import BehaviorFlowPreviewRequest, evaluate_block_flow_graph

    model = Model.model_validate(_sample_three_tier_model())

    # 1. Bot workflow with for_loop(count=3) -> http_call scales bot load 3x while preserving conservation
    bot_loop_flow = {
        "id": "bot_loop3",
        "key": "bot_loop3",
        "name": "Bot Loop 3x",
        "flow_kind": "bot_workflow",
        "version": 1,
        "compiled_digest": "d-bot-loop3",
        "graph": {
            "schema_version": "block_flow_v1",
            "entry_node_id": "t1",
            "nodes": [
                {"id": "t1", "block_type": "trigger", "label": "Start", "params": {}},
                {"id": "lp", "block_type": "for_loop", "label": "For 3", "params": {"count": 3}},
                {"id": "hc", "block_type": "http_call", "label": "Call", "params": {"expected_latency_ms": 20}},
            ],
            "edges": [
                {"id": "e1", "source": "t1", "target": "lp", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                {"id": "e2", "source": "lp", "target": "hc", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            ],
        },
    }
    bot_actor = {
        **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]),
        "archetype_spec": {
            **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]["archetype_spec"]),
            "trigger_kind": "continuous_rate",
            "rate_rps": 10.0,
            "concurrency_limit": 50,
            "workflow_flow_key": "bot_loop3",
        },
    }
    bot_base_actor = {
        **bot_actor,
        "archetype_spec": {**bot_actor["archetype_spec"], "workflow_flow_key": None},
    }
    res_bot_base = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": bot_base_actor, "instance_count": 5, "target_component_ids": ["checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={},
        duration_sec=8,
        seed=42,
    )
    res_bot_loop = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": bot_actor, "instance_count": 5, "target_component_ids": ["checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"bot_loop3": bot_loop_flow},
        duration_sec=8,
        seed=42,
    )
    assert res_bot_loop.request_conservation_ok is True
    assert res_bot_loop.actor_summaries[0].has_frustration is False
    assert res_bot_loop.actor_summaries[0].total_emitted >= res_bot_base.actor_summaries[0].total_emitted * 2

    # 2. AI Agent policy with for_loop(count=4) -> tool_call(component_uid="vec_db") multiplies tool calls on vec_db
    ai_policy_flow = {
        "id": "ai_loop4",
        "key": "ai_loop4",
        "name": "AI Loop 4 Tools",
        "flow_kind": "ai_agent_policy",
        "version": 1,
        "compiled_digest": "d-ai-loop4",
        "graph": {
            "schema_version": "block_flow_v1",
            "entry_node_id": "obs",
            "nodes": [
                {"id": "obs", "block_type": "mas_observe", "label": "Observe", "params": {}},
                {"id": "plan", "block_type": "llm_plan", "label": "Plan", "params": {"tokens": 1200}},
                {"id": "lp", "block_type": "for_loop", "label": "For 4", "params": {"count": 4}},
                {"id": "tc", "block_type": "tool_call", "label": "Query VecDB", "component_uid": "vec_db", "params": {"expected_latency_ms": 25}},
            ],
            "edges": [
                {"id": "e1", "source": "obs", "target": "plan", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                {"id": "e2", "source": "plan", "target": "lp", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                {"id": "e3", "source": "lp", "target": "tc", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            ],
        },
    }
    ai_actor = {
        **dict(BUILTIN_ACTORS["builtin_ai_coordinator"]),
        "archetype_spec": {
            **dict(BUILTIN_ACTORS["builtin_ai_coordinator"]["archetype_spec"]),
            "llm_gateway_component_uid": "llm_gw",
            "policy_flow_key": "ai_loop4",
        },
    }
    res_ai = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": ai_actor, "instance_count": 2, "target_component_ids": ["checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"ai_loop4": ai_policy_flow},
        duration_sec=6,
        seed=42,
    )
    assert res_ai.request_conservation_ok is True
    vec_sum = next(c for c in res_ai.component_summaries if c.component_id == "vec_db")
    checkout_sum = next(c for c in res_ai.component_summaries if c.component_id == "checkout_api")
    assert vec_sum.total_requests == res_ai.actor_summaries[0].total_emitted * 4
    # Explicit tool_call targeting vec_db must NOT emit phantom calls onto primary tool_target (checkout_api)
    assert checkout_sum.total_requests == 0
    assert res_ai.actor_summaries[0].tool_calls == res_ai.actor_summaries[0].total_emitted * 4

    # 3. Unknown component_uid in Business Process does NOT silently fall back to first model component + signal_sample pinned in manifest
    sig_key = next(iter(BUILTIN_SIGNALS.keys()))
    biz_missing_ref = {
        "id": "biz_missing_ref",
        "key": "biz_missing_ref",
        "name": "Missing Target + Signal Sample",
        "flow_kind": "business_process",
        "version": 1,
        "compiled_digest": "d-biz-miss",
        "graph": {
            "schema_version": "block_flow_v1",
            "entry_node_id": "s",
            "nodes": [
                {"id": "s", "block_type": "business_trigger", "label": "Start", "params": {}},
                {"id": "sig", "block_type": "signal_sample", "label": "Sig", "params": {"signal_key": sig_key}},
                {"id": "call", "block_type": "component_call", "label": "Ghost Service", "component_uid": "nonexistent_ghost_svc", "params": {"expected_latency_ms": 30}},
            ],
            "edges": [
                {"id": "e1", "source": "s", "target": "call", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            ],
        },
    }
    res_miss = run_behavioral_simulation(
        model=model,
        resolved_bindings=[
            {
                "actor": dict(BUILTIN_ACTORS["builtin_standard_web_user"]),
                "instance_count": 10,
                "target_component_ids": ["checkout_api"],
                "business_flow": biz_missing_ref,
            }
        ],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"biz_missing_ref": biz_missing_ref},
        duration_sec=6,
        seed=42,
    )
    # llm_gw is the FIRST component in _sample_three_tier_model() — it must remain completely unhit (NOT_APPLICABLE)!
    llm_sum = next(c for c in res_miss.component_summaries if c.component_id == "llm_gw")
    assert llm_sum.total_requests == 0
    assert llm_sum.data_presence == "NOT_APPLICABLE"
    assert sig_key in res_miss.manifest["signals"]

    # 4. Preview request validates component_metrics finiteness & bounds, and cyclic sequence respects MAX_CALL_DEPTH
    with pytest.raises(ValidationError):
        BehaviorFlowPreviewRequest(
            flow_kind="business_process",
            graph={"schema_version": "block_flow_v1", "nodes": [], "edges": []},
            component_metrics={"c1": {"latency_ms": float("nan")}},
        )

    self_seq_graph = {
        "schema_version": "block_flow_v1",
        "entry_node_id": "seq",
        "nodes": [{"id": "seq", "block_type": "sequence", "label": "Self Seq", "params": {}}],
        "edges": [{"id": "e1", "source": "seq", "target": "seq", "source_port": "then_0", "target_port": "exec_in", "edge_kind": "exec"}],
    }
    res_seq = evaluate_block_flow_graph(self_seq_graph)
    assert res_seq.terminated_by_step_cap is True
    assert res_seq.steps_executed <= 34  # Stopped by MAX_CALL_DEPTH = 32 without RecursionError!


@pytest.mark.contract
def test_bot_forced_dlq_skips_retry_and_targeted_secondary_calls_respect_caps_without_double_counting():
    model = Model.model_validate(_sample_three_tier_model())

    # 1. Retry-capable bot whose flow routes directly to dead_letter sends 100% to dead_letter (0 retries / 0 backoff)
    dlq_flow = {
        "id": "bot_direct_dlq",
        "key": "bot_direct_dlq",
        "name": "Direct DLQ Bot",
        "flow_kind": "bot_workflow",
        "version": 1,
        "compiled_digest": "d-bot-dlq",
        "graph": {
            "schema_version": "block_flow_v1",
            "entry_node_id": "t1",
            "nodes": [
                {"id": "t1", "block_type": "trigger", "label": "Start", "params": {}},
                {"id": "dlq", "block_type": "dead_letter", "label": "Direct DLQ", "params": {}},
            ],
            "edges": [
                {"id": "e1", "source": "t1", "target": "dlq", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            ],
        },
    }
    dlq_bot = {
        **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]),
        "archetype_spec": {
            **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]["archetype_spec"]),
            "trigger_kind": "continuous_rate",
            "rate_rps": 10.0,
            "workflow_flow_key": "bot_direct_dlq",
        },
    }
    res_dlq = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": dlq_bot, "instance_count": 3, "target_component_ids": ["checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"bot_direct_dlq": dlq_flow},
        duration_sec=6,
        seed=42,
    )
    assert res_dlq.request_conservation_ok is True
    bot_sum = res_dlq.actor_summaries[0]
    assert bot_sum.total_emitted > 0
    assert bot_sum.total_failed == bot_sum.total_emitted
    assert bot_sum.total_dead_letter == bot_sum.total_emitted
    assert bot_sum.total_retried == 0
    for frame in res_dlq.frames:
        assert frame.actor_states[bot_sum.actor_key]["states"]["backoff"] == 0
    assert next(c for c in res_dlq.component_summaries if c.component_id == "checkout_api").total_requests == 0

    # 2. Bot workflow with explicit http_call(component_uid="vec_db") does NOT double-hit checkout_api and enforces RPS cap
    sec_bot_flow = {
        "id": "bot_sec_only",
        "key": "bot_sec_only",
        "name": "Secondary Only Bot",
        "flow_kind": "bot_workflow",
        "version": 1,
        "compiled_digest": "d-bot-sec",
        "graph": {
            "schema_version": "block_flow_v1",
            "entry_node_id": "t1",
            "nodes": [
                {"id": "t1", "block_type": "trigger", "label": "Start", "params": {}},
                {"id": "lp", "block_type": "for_loop", "label": "For 4", "params": {"count": 4}},
                {"id": "hc", "block_type": "http_call", "label": "Hit VecDB", "component_uid": "vec_db", "params": {"expected_latency_ms": 20}},
            ],
            "edges": [
                {"id": "e1", "source": "t1", "target": "lp", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                {"id": "e2", "source": "lp", "target": "hc", "source_port": "loop_body", "target_port": "exec_in", "edge_kind": "exec"},
            ],
        },
    }
    capped_bot = {
        **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]),
        "capabilities": {
            **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]["capabilities"]),
            "max_requests_per_sec_cap": 20.0,
        },
        "archetype_spec": {
            **dict(BUILTIN_ACTORS["builtin_retry_api_bot"]["archetype_spec"]),
            "trigger_kind": "continuous_rate",
            "rate_rps": 10.0,
            "workflow_flow_key": "bot_sec_only",
        },
    }
    res_sec = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": capped_bot, "instance_count": 3, "target_component_ids": ["checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"bot_sec_only": sec_bot_flow},
        duration_sec=6,
        seed=42,
    )
    assert res_sec.request_conservation_ok is True
    assert next(c for c in res_sec.component_summaries if c.component_id == "checkout_api").total_requests == 0
    vec_sum = next(c for c in res_sec.component_summaries if c.component_id == "vec_db")
    assert vec_sum.total_requests > 0
    assert vec_sum.peak_rps <= 20.0 + 1e-6

    # 3. AI Agent secondary tool_call faults propagate into AI task failure accounting
    ai_sec_flow = {
        "id": "ai_sec_fault",
        "key": "ai_sec_fault",
        "name": "AI VecDB Tool",
        "flow_kind": "ai_agent_policy",
        "version": 1,
        "compiled_digest": "d-ai-sec-fault",
        "graph": {
            "schema_version": "block_flow_v1",
            "entry_node_id": "obs",
            "nodes": [
                {"id": "obs", "block_type": "mas_observe", "label": "Observe", "params": {}},
                {"id": "plan", "block_type": "llm_plan", "label": "Plan", "params": {"tokens": 1200}},
                {"id": "tc", "block_type": "tool_call", "label": "Query VecDB", "component_uid": "vec_db", "params": {"expected_latency_ms": 25}},
            ],
            "edges": [
                {"id": "e1", "source": "obs", "target": "plan", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
                {"id": "e2", "source": "plan", "target": "tc", "source_port": "exec_out", "target_port": "exec_in", "edge_kind": "exec"},
            ],
        },
    }
    ai_actor = {
        **dict(BUILTIN_ACTORS["builtin_ai_coordinator"]),
        "archetype_spec": {
            **dict(BUILTIN_ACTORS["builtin_ai_coordinator"]["archetype_spec"]),
            "llm_gateway_component_uid": "llm_gw",
            "policy_flow_key": "ai_sec_fault",
        },
    }
    res_ai_fault = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": ai_actor, "instance_count": 2, "target_component_ids": ["checkout_api"]}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={"ai_sec_fault": ai_sec_flow},
        fault_windows=[
            FaultWindowSpec(
                component_id="vec_db",
                start_sec=0.0,
                end_sec=6.0,
                capacity_scale=0.0,
                forced_error_rate_pct=100.0,
            )
        ],
        duration_sec=6,
        seed=42,
    )
    assert res_ai_fault.request_conservation_ok is True
    assert next(c for c in res_ai_fault.component_summaries if c.component_id == "checkout_api").total_requests == 0
    assert res_ai_fault.actor_summaries[0].total_failed > 0
