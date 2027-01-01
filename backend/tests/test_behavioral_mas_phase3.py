"""ADR-016 Phase 3 tests: All 5 MAS MVP hard conservation invariants, exact pheromone half-life decay (T½),
A2A ping-pong loop detection, DAG cycle rejection (HTTP 422), multiplicative retry amplification,
Reference Experiment C (C1 Naive vs C2 Stigmergic Guardrails), and < 250 ms performance benchmark.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.domain.behavioral_libraries import BUILTIN_ACTORS, BUILTIN_BEHAVIOR_FLOWS, BUILTIN_SIGNALS
from app.domain.sim_engine.behavioral import (
    A2AChannelRuntime,
    A2AChannelSpec,
    BlackboardRuntime,
    BlackboardSpec,
    DelegationEdge,
    MasTopologySpec,
    MemoryPoisoningWindow,
    OrchestrationHierarchySpec,
    PheromoneChannelSpec,
    PheromoneFieldRuntime,
    PheromoneFieldSpec,
    SharedMemorySpec,
    build_experiment_c_model,
    run_behavioral_simulation,
    run_experiment_c_ai_swarm,
)
from app.domain.sim_engine.playground.prng import DeterministicPRNG

P = "/api/v1"


@pytest.mark.contract
def test_blackboard_conservation_contention_polling_and_stale_reclaim():
    rng = DeterministicPRNG(42)
    bb_poll = BlackboardRuntime(
        BlackboardSpec(
            id="bb_poll",
            backing_component_uid="blackboard_pg",
            access_mode="polling",
            poll_interval_sec=1.0,
            lock_concurrency_slots=2,
            claim_lease_sec=5.0,
        )
    )
    bb_event = BlackboardRuntime(
        BlackboardSpec(
            id="bb_event",
            backing_component_uid="blackboard_pg",
            access_mode="event_driven",
            poll_interval_sec=1.0,
            lock_concurrency_slots=2,
            claim_lease_sec=5.0,
        )
    )

    for tick in range(20):
        t = float(tick)
        bb_poll.reclaim_stale_claims(t)
        bb_poll.poll_if_applicable(t, 1.0, 6)
        bb_poll.post_tasks(3)
        bb_poll.attempt_claims(t, 6, exec_duration_sec=1.0, success_prob=0.8, rng=rng, stale_prob=0.2)
        bb_poll.complete_due_tasks(t + 1.0)

        bb_event.reclaim_stale_claims(t)
        bb_event.poll_if_applicable(t, 1.0, 6)
        bb_event.post_tasks(3)
        bb_event.attempt_claims(t, 2, exec_duration_sec=1.0, success_prob=0.8, rng=rng, stale_prob=0.0)
        bb_event.complete_due_tasks(t + 1.0)

    s_poll = bb_poll.summary(20.0)
    s_event = bb_event.summary(20.0)

    # Hard conservation invariant on both modes
    assert s_poll.conservation_ok is True
    assert s_poll.tasks_posted == (s_poll.tasks_completed + s_poll.tasks_failed + s_poll.tasks_open + s_poll.tasks_claimed)
    assert s_event.conservation_ok is True
    assert s_event.tasks_posted == (
        s_event.tasks_completed + s_event.tasks_failed + s_event.tasks_open + s_event.tasks_claimed
    )

    # Polling overhead, lock contention (409), and stale claim lease reclamation
    assert s_poll.polling_overhead_rps > 0.0
    assert s_event.polling_overhead_rps == 0.0
    assert s_poll.claim_conflicts_409 > 0
    assert s_poll.lock_contention_rate_pct > 0.0
    assert s_poll.stale_reclaim_count > 0


@pytest.mark.contract
def test_pheromone_exact_half_life_bounds_and_zero_coupling_identity():
    half_life = 10.0
    pf = PheromoneFieldRuntime(
        PheromoneFieldSpec(
            enabled=True,
            channels=(
                PheromoneChannelSpec(
                    channel_key="congestion_avoid",
                    polarity="repulsive",
                    half_life_sec=half_life,
                    deposit_per_event=0.4,
                    max_intensity=1.0,
                    coupling_weight=0.8,
                ),
            ),
        )
    )

    # Exact half-life test: deposit 0.8 (2 events * 0.4), then 10 steps of dt=1.0s with 0 deposits -> exactly 0.4 (±1e-6)
    pf.deposit("congestion_avoid", "tool_a", events=2)
    assert abs(pf.intensities["congestion_avoid"]["tool_a"] - 0.8) < 1e-9
    for _ in range(10):
        pf.decay_step(1.0)
    assert abs(pf.intensities["congestion_avoid"]["tool_a"] - 0.4) < 1e-6

    # Saturation & bounds test: huge deposit clamped strictly to max_intensity=1.0
    pf.deposit("congestion_avoid", "tool_a", events=50)
    assert 0.0 <= pf.intensities["congestion_avoid"]["tool_a"] <= 1.0
    assert pf.summary().bounds_ok is True

    # Repulsive coupling reduces weight of congested tool_a relative to clean tool_b
    w_coupled = pf.effective_weights(["tool_a", "tool_b"])
    assert w_coupled["tool_a"] < w_coupled["tool_b"]

    # Zero-coupling identity: α = 0 yields bit-identical result_digest to pheromones disabled!
    model = build_experiment_c_model()
    hier = OrchestrationHierarchySpec(
        edges=(DelegationEdge(parent_actor_id="coord", child_actor_id="worker", fan_out_count=2),),
        root_tasks_per_sec=1.0,
        worker_count=8,
        llm_gateway_component_uid="llm_gateway",
        tool_component_ids=("tool_a", "tool_b"),
    )
    mas_off = MasTopologySpec(pheromone_field=PheromoneFieldSpec(enabled=False, channels=()), hierarchy=hier)
    mas_alpha0 = MasTopologySpec(
        pheromone_field=PheromoneFieldSpec(
            enabled=True,
            channels=(
                PheromoneChannelSpec(
                    channel_key="congestion_avoid",
                    polarity="repulsive",
                    half_life_sec=10.0,
                    deposit_per_event=0.3,
                    max_intensity=1.0,
                    coupling_weight=0.0,
                ),
            ),
        ),
        hierarchy=hier,
    )
    r_off = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=30,
        seed=42,
        mas_topology=mas_off,
    )
    r_a0 = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=30,
        seed=42,
        mas_topology=mas_alpha0,
    )
    assert r_off.mas_summary["hierarchy"] == r_a0.mas_summary["hierarchy"]


@pytest.mark.contract
def test_a2a_messaging_conservation_loop_termination_and_broker_drops():
    rng = DeterministicPRNG(99)
    ch = A2AChannelRuntime(
        A2AChannelSpec(
            id="a2a_loop_test",
            source_actor_id="agent_a",
            target_actor_ids=("agent_b",),
            mode="handoff",
            broker_component_uid="blackboard_pg",
            avg_payload_tokens=200,
            base_transfer_ms=50.0,
            max_hops=3,
            drop_on_broker_down=True,
            ping_pong_probability=1.0,  # forces ping-pong until max_hops terminates loop!
        )
    )
    ch.send_batch(tick=0, dt_sec=1.0, count=5, broker_error_prob=0.0, rng=rng)
    for tick in range(1, 10):
        # Broker drops 50% on tick 2, healthy otherwise
        b_err = 0.5 if tick == 2 else 0.0
        ch.deliver_due(tick=tick, dt_sec=1.0, broker_error_prob=b_err, rng=rng)

    s = ch.summary()
    assert s.conservation_ok is True
    assert s.msg_sent == (s.msg_delivered + s.msg_dropped + s.msg_in_flight + s.msg_loop_terminated)
    assert s.msg_loop_terminated > 0, "Expected max_hops to terminate ping-pong message loop"
    assert s.msg_dropped > 0, "Expected broker errors to drop messages cleanly"
    assert s.a2a_amplification_ratio > 1.0


@pytest.mark.contract
def test_shared_memory_clean_invariant_and_backing_load_accounting():
    model = build_experiment_c_model()
    clean_mas = MasTopologySpec(
        shared_memories=(
            SharedMemorySpec(
                id="mem_clean",
                backing_component_uid="shared_memory_vec",
                ttl_sec=30.0,
                initial_poisoned_ratio=0.0,
                poisoning_windows=(),
            ),
        ),
        hierarchy=OrchestrationHierarchySpec(
            edges=(DelegationEdge(parent_actor_id="c", child_actor_id="w", fan_out_count=2),),
            root_tasks_per_sec=1.0,
            worker_count=6,
            llm_gateway_component_uid="llm_gateway",
            tool_component_ids=("tool_a",),
        ),
    )
    res = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=25,
        seed=42,
        mas_topology=clean_mas,
    )
    mem_sum = res.mas_summary["shared_memories"][0]
    assert mem_sum["poisoned_decisions"] == 0
    assert mem_sum["poisoned_reads"] == 0
    comp_map = {c.component_id: c for c in res.component_summaries}
    assert comp_map["shared_memory_vec"].total_requests == mem_sum["total_reads"] + mem_sum["total_writes"]


@pytest.mark.contract
def test_hierarchy_dag_rejects_cycles_422_and_exposes_multiplicative_retry(client):
    # Direct model validation rejects multi-hop cycle A -> B -> C -> A
    with pytest.raises(ValidationError, match="cycle"):
        OrchestrationHierarchySpec(
            edges=(
                DelegationEdge(parent_actor_id="a", child_actor_id="b"),
                DelegationEdge(parent_actor_id="b", child_actor_id="c"),
                DelegationEdge(parent_actor_id="c", child_actor_id="a"),
            )
        )

    # REST API returns HTTP 422 before executing when mas_topology has a delegation cycle
    proj = client.post(f"{P}/projects", json={"name": "MAS-DAG-Test"}).json()
    pid = proj["id"]
    bad_resp = client.post(
        f"{P}/projects/{pid}/simulations/behavioral/execute",
        json={
            "duration_sec": 20,
            "mas_topology": {
                "hierarchy": {
                    "edges": [
                        {"parent_actor_id": "coord", "child_actor_id": "worker"},
                        {"parent_actor_id": "worker", "child_actor_id": "coord"},
                    ]
                }
            },
            "persist_execution": False,
        },
    )
    assert bad_resp.status_code == 422

    # Multiplicative retry test: parent_retry=3 x worker_retry=3 amplifies calls strictly more than 0 x 0
    model = build_experiment_c_model()
    from app.domain.sim_engine.behavioral import FaultWindowSpec

    fault = [FaultWindowSpec(component_id="tool_a", start_sec=5.0, end_sec=25.0, forced_error_rate_pct=70.0)]
    low_retry = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=30,
        seed=42,
        fault_windows=fault,
        mas_topology=MasTopologySpec(
            hierarchy=OrchestrationHierarchySpec(
                edges=(DelegationEdge(parent_actor_id="c", child_actor_id="w", fan_out_count=2, parent_retry_max=0, worker_retry_max=0),),
                root_tasks_per_sec=1.0,
                llm_gateway_component_uid="llm_gateway",
                tool_component_ids=("tool_a",),
            )
        ),
    )
    high_retry = run_behavioral_simulation(
        model=model,
        resolved_bindings=[],
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=30,
        seed=42,
        fault_windows=fault,
        mas_topology=MasTopologySpec(
            hierarchy=OrchestrationHierarchySpec(
                edges=(DelegationEdge(parent_actor_id="c", child_actor_id="w", fan_out_count=2, parent_retry_max=3, worker_retry_max=3),),
                root_tasks_per_sec=1.0,
                llm_gateway_component_uid="llm_gateway",
                tool_component_ids=("tool_a",),
            )
        ),
    )
    h_low = low_retry.mas_summary["hierarchy"]
    h_high = high_retry.mas_summary["hierarchy"]
    assert h_low["conservation_ok"] is True
    assert h_high["conservation_ok"] is True
    assert h_high["call_amplification_factor"] > h_low["call_amplification_factor"]


@pytest.mark.integration
def test_experiment_c_ai_swarm_c1_vs_c2_benchmark_and_api(client, monkeypatch):
    # Direct execution + determinism + < 250 ms benchmark for 120s simulation
    exp1 = run_experiment_c_ai_swarm(seed=42, duration_sec=120)
    exp2 = run_experiment_c_ai_swarm(seed=42, duration_sec=120)

    assert exp1["c1_naive"]["result_digest"] == exp2["c1_naive"]["result_digest"]
    assert exp1["c2_guarded"]["result_digest"] == exp2["c2_guarded"]["result_digest"]

    cmp = exp1["comparison"]
    assert cmp["all_invariants_ok"] is True

    # ADR-016 Section 7 verifiable C2 > C1 improvements
    assert cmp["call_amplification_c2"] < cmp["call_amplification_c1"]
    assert cmp["llm_429_rate_pct_c2"] < cmp["llm_429_rate_pct_c1"]
    assert cmp["polling_overhead_rps_c2"] == 0.0
    assert cmp["polling_overhead_rps_c1"] > 0.0
    assert cmp["lock_contention_pct_c2"] < cmp["lock_contention_pct_c1"]
    assert cmp["tool_b_share_during_fault_pct_c2"] > cmp["tool_b_share_during_fault_pct_c1"]
    assert cmp["final_poisoned_ratio_c2"] < cmp["final_poisoned_ratio_c1"]

    # 3D overlay & A2A emitters populated on C2
    assert exp1["c2_guarded"]["pheromone_overlay"].get("tool_a", 0.0) > 0.0
    assert len(exp1["c2_guarded"]["a2a_emitters"]) > 0
    assert all(e["emitter_kind"] == "a2a_message" for e in exp1["c2_guarded"]["a2a_emitters"])

    # Hard performance benchmark from ADR-016 Section 8: < 250 ms per 120 s simulation
    assert exp1["c1_naive"]["wall_time_ms"] < 250.0, f"C1 took {exp1['c1_naive']['wall_time_ms']} ms"
    assert exp1["c2_guarded"]["wall_time_ms"] < 250.0, f"C2 took {exp1['c2_guarded']['wall_time_ms']} ms"

    # REST API + query validation + RBAC
    proj = client.post(f"{P}/projects", json={"name": "MAS-ExpC"}).json()
    pid = proj["id"]
    api_resp = client.post(
        f"{P}/projects/{pid}/simulations/behavioral/experiments/ai-swarm-cascade?seed=42&duration_sec=120"
    )
    assert api_resp.status_code == 200, api_resp.text
    assert api_resp.json()["comparison"]["all_invariants_ok"] is True

    # Out-of-range seed rejected cleanly with 422 (never 500)
    assert (
        client.post(
            f"{P}/projects/{pid}/simulations/behavioral/experiments/ai-swarm-cascade?seed=-1&duration_sec=120"
        ).status_code
        == 422
    )

    # RBAC: viewer gets 403
    viewer = client.post(
        f"{P}/auth/users",
        json={"username": "mas_viewer", "display_name": "Viewer", "password": "StrongPassword123!", "global_role": "member"},
    ).json()
    assert client.put(f"{P}/projects/{pid}/members", json={"user_id": viewer["id"], "role": "viewer"}).status_code == 200
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "Phase3MasRbacKey2027!")
    tok_v = client.post(f"{P}/auth/login", json={"username": "mas_viewer", "password": "StrongPassword123!"}).json()["access_token"]
    assert (
        client.post(
            f"{P}/projects/{pid}/simulations/behavioral/experiments/ai-swarm-cascade?seed=42&duration_sec=120",
            headers={"Authorization": f"Bearer {tok_v}"},
        ).status_code
        == 403
    )
    _ = (BUILTIN_ACTORS, MemoryPoisoningWindow)
