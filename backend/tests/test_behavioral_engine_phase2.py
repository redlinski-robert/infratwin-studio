"""ADR-016 Phase 2 tests: 3-archetype discriminated union parity, Bot zero-frustration & Circuit Breaker,
global SignalRef shared vs independent streams, Business Process SLA execution, honest NO DATA, and BAS API RBAC.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.db import SessionLocal
from app.domain.behavioral_libraries import BUILTIN_SIGNALS
from app.domain.schemas import Model
from app.domain.sim_engine.behavioral import (
    AiAgentActorSpec,
    BotActorSpec,
    CircuitBreakerSpec,
    FaultWindowSpec,
    HumanActorSpec,
    SignalRef,
    evaluate_signal_ref,
    run_behavioral_simulation,
)
from app.models import SimulationExecution

P = "/api/v1"


def _sample_two_tier_model() -> dict:
    return {
        "schema_version": "0.1",
        "components": [
            {
                "id": "api-primary",
                "name": "Primary API",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "network_zone": "public_dmz"},
                "layout": {"x": 80, "y": 80},
            },
            {
                "id": "api-fallback",
                "name": "Fallback API",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "network_zone": "public_dmz"},
                "layout": {"x": 80, "y": 220},
            },
            {
                "id": "orders-db",
                "name": "Orders PostgreSQL",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"network_zone": "data_restricted"},
                "layout": {"x": 340, "y": 80},
            },
            {
                "id": "llm-gw",
                "name": "LLM Gateway",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"network_zone": "app_internal"},
                "layout": {"x": 340, "y": 220},
            },
            {
                "id": "untouched-archive",
                "name": "Cold Archive (No Traffic)",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"network_zone": "data_restricted"},
                "layout": {"x": 580, "y": 220},
            },
        ],
        "relationships": [
            {
                "id": "r1",
                "source": "api-primary",
                "target": "orders-db",
                "type_key": "READS_WRITES",
                "properties": {},
            }
        ],
    }


@pytest.mark.contract
def test_three_archetype_discriminated_union_and_bot_forbids_frustration():
    # Human accepts radar dimensions + demand SignalRef
    human = HumanActorSpec(
        base_request_rate_rps=60.0,
        demand_signal=SignalRef(signal_id="builtin_diurnal_web_curve"),
    )
    assert human.archetype == "human"
    assert "patience" in human.dimensions

    # Bot strictly forbids human psychological fields via extra='forbid'
    for forbidden_field in ("patience", "frustration", "frustration_accumulation", "abandonment_tendency"):
        with pytest.raises(ValidationError):
            BotActorSpec.model_validate({"archetype": "bot", forbidden_field: 0.5})

    bot = BotActorSpec(
        circuit_breaker=CircuitBreakerSpec(enabled=True, failure_rate_threshold_pct=40.0, open_duration_sec=10.0)
    )
    assert bot.archetype == "bot"
    assert bot.circuit_breaker.enabled is True

    # AI Agent validates budgets and MAS hooks
    ai = AiAgentActorSpec(
        agent_role="coordinator",
        blackboard_id="bb-main",
        shared_memory_id="mem-rag",
        pheromone_channels_read=("congestion_avoid",),
    )
    assert ai.archetype == "ai_agent"
    assert ai.blackboard_id == "bb-main"


@pytest.mark.contract
def test_signal_ref_shared_vs_independent_stream_determinism():
    shared_curve = BUILTIN_SIGNALS["builtin_diurnal_web_curve"]
    indep_noise = BUILTIN_SIGNALS["builtin_gaussian_jitter"]

    ref_shared = SignalRef(signal_id=shared_curve["key"], scale=1.0, offset=0.0)
    ref_indep = SignalRef(signal_id=indep_noise["key"], scale=1.0, offset=0.0)

    # Shared signal produces identical values across consumers at the same tick
    v_a = evaluate_signal_ref(shared_curve, ref_shared, time_sec=45.0, consumer_id="actor_a", base_seed=42)
    v_b = evaluate_signal_ref(shared_curve, ref_shared, time_sec=45.0, consumer_id="actor_b", base_seed=42)
    assert v_a == v_b

    # Independent stream produces distinct streams for different consumers, yet identical for same consumer
    series_a1 = [
        evaluate_signal_ref(indep_noise, ref_indep, time_sec=float(t), consumer_id="bot_a", base_seed=42)
        for t in range(20)
    ]
    series_a2 = [
        evaluate_signal_ref(indep_noise, ref_indep, time_sec=float(t), consumer_id="bot_a", base_seed=42)
        for t in range(20)
    ]
    series_b = [
        evaluate_signal_ref(indep_noise, ref_indep, time_sec=float(t), consumer_id="bot_b", base_seed=42)
        for t in range(20)
    ]
    assert series_a1 == series_a2
    assert series_a1 != series_b


@pytest.mark.integration
def test_bot_has_zero_frustration_and_circuit_breaker_trips_blocks_and_recovers():
    model = Model.model_validate(_sample_two_tier_model())
    fault = [
        FaultWindowSpec(
            component_id="api-primary",
            start_sec=8.0,
            end_sec=24.0,
            capacity_scale=0.1,
            added_latency_ms=600.0,
            forced_error_rate_pct=92.0,
        )
    ]

    bot_with_cb = {
        "id": "bot-cb",
        "key": "bot_with_cb",
        "name": "API Bot (CB Enabled)",
        "archetype": "bot",
        "default_instance_count": 20,
        "version": 1,
        "capabilities": {
            "can_switch_target": False,
            "can_use_backoff": True,
            "max_requests_per_sec_cap": 200.0,
        },
        "archetype_spec": {
            "trigger_kind": "continuous_rate",
            "rate_rps": 30.0,
            "jitter_signal_key": "builtin_gaussian_jitter",
            "retry_strategy": "exponential_backoff",
            "max_retries": 3,
            "concurrency_limit": 50,
            "circuit_breaker_enabled": True,
            "circuit_breaker_failure_threshold_pct": 40.0,
            "circuit_breaker_open_duration_sec": 6.0,
            "circuit_breaker_half_open_probes": 2,
        },
    }
    bot_without_cb = {
        **bot_with_cb,
        "id": "bot-no-cb",
        "key": "bot_no_cb",
        "name": "API Bot (CB Disabled)",
        "archetype_spec": {
            **bot_with_cb["archetype_spec"],
            "circuit_breaker_enabled": False,
        },
    }

    res_cb = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": bot_with_cb, "target_component_ids": ["api-primary"], "enabled": True}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={},
        duration_sec=50,
        dt_sec=1.0,
        seed=42,
        fault_windows=fault,
    )
    res_no_cb = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": bot_without_cb, "target_component_ids": ["api-primary"], "enabled": True}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={},
        duration_sec=50,
        dt_sec=1.0,
        seed=42,
        fault_windows=fault,
    )

    assert res_cb.request_conservation_ok is True
    assert res_no_cb.request_conservation_ok is True

    s_cb = res_cb.actor_summaries[0]
    s_no_cb = res_no_cb.actor_summaries[0]

    # Hard invariant: Bot has ZERO frustration and ZERO abandonment in summary and every frame
    assert s_cb.has_frustration is False
    assert s_cb.avg_frustration is None
    assert s_cb.max_frustration is None
    assert s_cb.total_abandoned == 0
    assert "frustrated" not in s_cb.final_state_distribution
    assert "abandoned" not in s_cb.final_state_distribution
    for frame in res_cb.frames:
        ast = frame.actor_states["bot_with_cb"]
        assert "frustration" not in ast
        assert "frustrated" not in ast["states"]
        assert "abandoned" not in ast["states"]

    # Circuit Breaker must trip during outage, block excess traffic, reduce failures, and recover after T=24s
    assert s_cb.circuit_breaker_enabled is True
    assert s_cb.circuit_breaker_trips >= 1
    assert s_cb.total_circuit_blocked > 0
    assert s_cb.circuit_breaker_recoveries >= 1
    assert s_cb.final_circuit_state == "closed"

    assert s_no_cb.circuit_breaker_trips == 0
    assert s_no_cb.total_circuit_blocked == 0
    assert s_cb.total_failed < s_no_cb.total_failed

    # Bot with fallback target routes around primary when CB opens
    bot_fallback = {
        **bot_with_cb,
        "id": "bot-fb",
        "key": "bot_fb",
        "capabilities": {**bot_with_cb["capabilities"], "can_switch_target": True},
        "archetype_spec": {**bot_with_cb["archetype_spec"], "fallback_target_uids": ["api-fallback"]},
    }
    res_fb = run_behavioral_simulation(
        model=model,
        resolved_bindings=[{"actor": bot_fallback, "target_component_ids": ["api-primary"], "enabled": True}],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key={},
        duration_sec=40,
        dt_sec=1.0,
        seed=42,
        fault_windows=fault,
    )
    assert res_fb.actor_summaries[0].total_fallback_routed > 0


@pytest.mark.integration
def test_end_to_end_bas_api_all_three_archetypes_business_process_nodata_and_rbac(client, monkeypatch):
    proj = client.post(f"{P}/projects", json={"name": "BAS-Phase2"}).json()
    pid = proj["id"]
    twin = client.post(f"{P}/projects/{pid}/twins", json={"name": "Phase2-Twin"}).json()
    tid = twin["id"]

    # Write model at revision 0 -> revision becomes 1
    put_res = client.put(
        f"{P}/twins/{tid}/model",
        json={"expected_revision": 0, **_sample_two_tier_model()},
    )
    assert put_res.status_code == 200, put_res.text

    # 1. Verify catalog & signal preview endpoints
    cat = client.get(f"{P}/projects/{pid}/behavioral/catalog")
    assert cat.status_code == 200, cat.text
    cat_body = cat.json()
    assert {a["archetype"] for a in cat_body["archetypes"]} == {"human", "bot", "ai_agent"}
    block_types = {b["block_type"] for b in cat_body["flow_blocks"]}
    assert {"circuit_breaker_gate", "backoff_delay", "business_trigger", "component_call", "sla_timer"} <= block_types

    for sig_key in (
        "builtin_diurnal_web_curve",
        "builtin_gaussian_jitter",
        "builtin_poisson_traffic_burst",
        "builtin_periodic_cron_spike",
    ):
        prev = client.post(
            f"{P}/projects/{pid}/signals/{sig_key}/preview",
            json={"steps": 30, "dt_sec": 1.0, "seed": 42},
        )
        assert prev.status_code == 200, prev.text
        pbody = prev.json()
        assert len(pbody["values"]) == 30
        assert pbody["stats"]["min"] <= pbody["stats"]["mean"] <= pbody["stats"]["max"]

    # 2. Create custom Business Process Behavior Flow referencing real components
    biz = client.post(
        f"{P}/projects/{pid}/behavior-flows",
        json={
            "key": "checkout_live_proc",
            "name": "Live Checkout Process",
            "flow_kind": "business_process",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "start",
                "sla_target_ms": 1500,
                "nodes": [
                    {"id": "start", "block_type": "business_trigger", "label": "Submit Order"},
                    {"id": "api", "block_type": "component_call", "label": "Call API", "component_uid": "api-primary"},
                    {"id": "db", "block_type": "component_call", "label": "Write Orders DB", "component_uid": "orders-db"},
                    {"id": "done", "block_type": "business_complete", "label": "Confirmed"},
                ],
                "edges": [
                    {"id": "e1", "source": "start", "target": "api", "condition": "always"},
                    {"id": "e2", "source": "api", "target": "db", "condition": "always"},
                    {"id": "e3", "source": "db", "target": "done", "condition": "committed"},
                ],
            },
        },
    )
    assert biz.status_code == 201, biz.text
    biz_id = biz.json()["id"]

    # 3. Execute BAS simulation across ALL 3 archetypes (Human=350 -> internal bucket; Bot=25 -> discrete; AI=6 -> discrete)
    exec_payload = {
        "twin_id": tid,
        "duration_sec": 45,
        "dt_sec": 1.0,
        "seed": 777,
        "actor_bindings": [
            {
                "actor_id": "builtin_standard_web_user",
                "instance_count": 350,
                "target_component_ids": ["api-primary"],
                "business_flow_id": biz_id,
            },
            {
                "actor_id": "builtin_retry_api_bot",
                "instance_count": 25,
                "target_component_ids": ["api-primary"],
            },
            {
                "actor_id": "builtin_ai_worker",
                "instance_count": 6,
                "target_component_ids": ["orders-db"],
            },
        ],
        "fault_windows": [
            {
                "component_id": "api-primary",
                "start_sec": 10,
                "end_sec": 22,
                "capacity_scale": 0.15,
                "added_latency_ms": 500,
                "forced_error_rate_pct": 85,
            }
        ],
        "persist_execution": True,
    }
    r1 = client.post(f"{P}/projects/{pid}/simulations/behavioral/execute", json=exec_payload)
    assert r1.status_code == 200, r1.text
    d1 = r1.json()

    r2 = client.post(f"{P}/projects/{pid}/simulations/behavioral/execute", json=exec_payload)
    assert r2.status_code == 200, r2.text
    d2 = r2.json()

    # Deterministic bit-identical result_digest
    assert d1["result_digest"] == d2["result_digest"]
    assert d1["request_conservation_ok"] is True
    assert d1["base_snapshot_immutable"] is True

    by_arch = {a["archetype"]: a for a in d1["actor_summaries"]}
    assert set(by_arch.keys()) == {"human", "bot", "ai_agent"}

    # Verify automatic internal scaling without exposing cohorts on definitions
    assert by_arch["human"]["internal_execution_strategy"] == "internal_bucket_aggregation"
    assert by_arch["bot"]["internal_execution_strategy"] == "discrete_instances"
    assert by_arch["ai_agent"]["internal_execution_strategy"] == "discrete_instances"

    # Human experiences frustration, Bot strictly ZERO frustration + CB trips, AI Agent tracks tokens
    assert by_arch["human"]["has_frustration"] is True
    assert by_arch["human"]["max_frustration"] > 0.0
    assert by_arch["bot"]["has_frustration"] is False
    assert by_arch["bot"]["max_frustration"] is None
    assert by_arch["bot"]["circuit_breaker_trips"] >= 1
    assert by_arch["ai_agent"]["llm_calls"] > 0
    assert by_arch["ai_agent"]["tokens_consumed"] > 0

    # Business Process SLA tracking
    assert len(d1["business_process_summaries"]) == 1
    bp = d1["business_process_summaries"][0]
    assert bp["executions"] > 0
    assert set(bp["bound_components"]) == {"api-primary", "orders-db"}

    # ADR-006 Honest NO DATA for untouched component
    comp_map = {c["component_id"]: c for c in d1["component_summaries"]}
    assert comp_map["api-primary"]["data_presence"] == "OBSERVED"
    assert comp_map["untouched-archive"]["data_presence"] == "NOT_APPLICABLE"
    assert comp_map["untouched-archive"]["avg_latency_ms"] is None
    assert comp_map["untouched-archive"]["error_rate_pct"] is None

    # Persisted into simulation_executions with mode='behavioral_actor', Twin.revision unchanged (1)
    with SessionLocal() as db:
        exec_rows = db.scalars(
            select(SimulationExecution).where(
                SimulationExecution.project_id == pid,
                SimulationExecution.mode == "behavioral_actor",
            )
        ).all()
        assert len(exec_rows) >= 2
    twin_after = client.get(f"{P}/projects/{pid}/twins").json()[0]
    assert twin_after["revision"] == 1

    # 4. RBAC check on execute endpoint: viewer gets 403, architect gets 200
    viewer = client.post(
        f"{P}/auth/users",
        json={"username": "p2_viewer", "display_name": "Viewer", "password": "StrongPassword123!", "global_role": "member"},
    ).json()
    arch = client.post(
        f"{P}/auth/users",
        json={"username": "p2_arch", "display_name": "Arch", "password": "StrongPassword123!", "global_role": "member"},
    ).json()
    assert client.put(f"{P}/projects/{pid}/members", json={"user_id": viewer["id"], "role": "viewer"}).status_code == 200
    assert client.put(f"{P}/projects/{pid}/members", json={"user_id": arch["id"], "role": "architect"}).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "Phase2RbacKey2027!")

    tok_v = client.post(f"{P}/auth/login", json={"username": "p2_viewer", "password": "StrongPassword123!"}).json()["access_token"]
    tok_a = client.post(f"{P}/auth/login", json={"username": "p2_arch", "password": "StrongPassword123!"}).json()["access_token"]

    assert client.post(
        f"{P}/projects/{pid}/simulations/behavioral/execute",
        headers={"Authorization": f"Bearer {tok_v}"},
        json=exec_payload,
    ).status_code == 403
    assert client.post(
        f"{P}/projects/{pid}/simulations/behavioral/execute",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={**exec_payload, "persist_execution": False},
    ).status_code == 200
