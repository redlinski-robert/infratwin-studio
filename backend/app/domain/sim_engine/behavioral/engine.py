"""ADR-016 Phase 2: Deterministic Behavioral Actor Simulation (BAS) execution engine.

Implements strict separation of the 3 actor archetypes:
- `human`: continuous radar profile (patience, frustration, manual reload bursts, abandonment, adaptability)
- `bot`: strictly technical block-flow + protocol FSM + real Circuit Breaker (`closed -> open -> half_open`),
         with ZERO frustration and ZERO abandonment states
- `ai_agent`: cognitive-tool turn loop with prompt/completion/context token budgets and LLM Gateway + tool targeting

Plus:
- Global `SignalRef` modulation (`shared_signal` vs `independent_stream`)
- Block-based `business_process` Behavior Flow traversal with SLA tracking
- Automatic internal scaling (`discrete_instances` <= 200 vs `internal_bucket_aggregation` > 200)
  with zero cohort concepts exposed in actor definitions
- Hard request conservation & honest `NO DATA` (`NOT_APPLICABLE`) for unhit components.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import uuid4

from app.domain.schemas import Model
from app.domain.sim_engine.behavioral.flow_eval import evaluate_block_flow_graph
from app.domain.sim_engine.behavioral.mas import (
    MasSimulationRuntime,
    MasTopologySpec,
    build_experiment_c_model,
    build_experiment_c_topologies,
)
from app.domain.sim_engine.behavioral.models import (
    INTERNAL_BUCKET_THRESHOLD,
    ActorArchetypeUnion,
    ActorCapabilities,
    ActorRunSummary,
    AiAgentActorSpec,
    AiAgentBudgetSpec,
    BehavioralSimulationResult,
    BehavioralTickFrame,
    BotActorSpec,
    BotTriggerSpec,
    BusinessProcessSummary,
    CircuitBreakerSpec,
    ComponentRunSummary,
    FaultWindowSpec,
    HumanActorSpec,
    SignalRef,
)
from app.domain.sim_engine.behavioral.signal_eval import (
    CompiledSignal,
    compile_signal_definition,
    evaluate_signal_ref,
)
from app.domain.sim_engine.playground.actors import RetryPolicySpec, RetryStrategyKind
from app.domain.sim_engine.playground.prng import DeterministicPRNG, derive_seed
from app.domain.simulation_contract import compute_model_domain_signature


def _sha256_json(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def resolve_actor_archetype_union(actor_def: dict[str, Any]) -> ActorArchetypeUnion:
    """Convert a persisted/builtin ActorDefinition dict into the strict discriminated 3-archetype union."""
    archetype = str(actor_def.get("archetype") or "human")
    raw = dict(actor_def.get("archetype_spec") or {})

    if archetype == "human":
        demand_sig = raw.get("demand_signal")
        if demand_sig is None and raw.get("demand_signal_key"):
            demand_sig = SignalRef(signal_id=str(raw["demand_signal_key"]))
        elif isinstance(demand_sig, dict):
            demand_sig = SignalRef.model_validate(demand_sig)
        return HumanActorSpec(
            archetype="human",
            base_request_rate_rps=float(raw.get("base_request_rate_rps", 50.0)),
            demand_signal=demand_sig,
            dimensions=dict(raw.get("dimensions") or HumanActorSpec().dimensions),
            behavioral_variability=float(raw.get("behavioral_variability", 0.20)),
            manual_refresh_burst_multiplier=float(raw.get("manual_refresh_burst_multiplier", 1.8)),
            optional_decision_flow_id=raw.get("optional_decision_flow_id") or raw.get("optional_decision_flow_key"),
        )

    if archetype == "bot":
        if "trigger" in raw and isinstance(raw["trigger"], dict):
            trigger = BotTriggerSpec.model_validate(raw["trigger"])
        else:
            jitter_ref = (
                SignalRef(signal_id=str(raw["jitter_signal_key"])) if raw.get("jitter_signal_key") else None
            )
            trigger = BotTriggerSpec(
                kind=raw.get("trigger_kind", "fixed_interval"),
                interval_sec=float(raw.get("interval_sec", 5.0)),
                rate_rps=float(raw.get("rate_rps", 20.0)),
                jitter_signal=jitter_ref,
            )
        if "circuit_breaker" in raw and isinstance(raw["circuit_breaker"], dict):
            cb = CircuitBreakerSpec.model_validate(raw["circuit_breaker"])
        else:
            cb = CircuitBreakerSpec(
                enabled=bool(raw.get("circuit_breaker_enabled", False)),
                failure_rate_threshold_pct=float(raw.get("circuit_breaker_failure_threshold_pct", 50.0)),
                open_duration_sec=float(raw.get("circuit_breaker_open_duration_sec", 15.0)),
                half_open_probe_count=int(raw.get("circuit_breaker_half_open_probes", 3)),
            )
        if "retry_policy" in raw and isinstance(raw["retry_policy"], dict):
            retry = RetryPolicySpec.model_validate(raw["retry_policy"])
        else:
            retry = RetryPolicySpec(
                strategy=RetryStrategyKind(raw.get("retry_strategy", "exponential_backoff")),
                max_retries=int(raw.get("max_retries", 3)),
                timeout_sec=float(raw.get("timeout_sec", 2.0)),
            )
        return BotActorSpec(
            archetype="bot",
            trigger=trigger,
            workflow_flow_id=raw.get("workflow_flow_id") or raw.get("workflow_flow_key"),
            workflow_flow_version=raw.get("workflow_flow_version"),
            retry_policy=retry,
            circuit_breaker=cb,
            timeout_sec=float(raw.get("timeout_sec", 2.0)),
            concurrency_limit=int(raw.get("concurrency_limit", 32)),
            respect_retry_after=bool(raw.get("respect_retry_after", True)),
            fallback_target_uids=tuple(raw.get("fallback_target_uids") or ()),
        )

    if archetype == "ai_agent":
        if "budgets" in raw and isinstance(raw["budgets"], dict):
            budgets = AiAgentBudgetSpec.model_validate(raw["budgets"])
        else:
            lat_ref = (
                SignalRef(signal_id=str(raw["llm_latency_signal_key"]))
                if raw.get("llm_latency_signal_key")
                else None
            )
            budgets = AiAgentBudgetSpec(
                max_turns_per_task=int(raw.get("max_turns_per_task", 12)),
                max_delegation_depth=int(raw.get("max_delegation_depth", 3)),
                avg_prompt_tokens=int(raw.get("avg_prompt_tokens", 1800)),
                avg_completion_tokens=int(raw.get("avg_completion_tokens", 450)),
                context_growth_tokens_per_turn=int(raw.get("context_growth_tokens_per_turn", 350)),
                max_total_tokens_per_task=int(raw.get("max_total_tokens_per_task", 64_000)),
                llm_base_latency_ms=float(raw.get("llm_base_latency_ms", 850.0)),
                llm_latency_signal=lat_ref,
            )
        return AiAgentActorSpec(
            archetype="ai_agent",
            agent_role=raw.get("agent_role", "worker"),
            policy_flow_id=raw.get("policy_flow_id") or raw.get("policy_flow_key"),
            budgets=budgets,
            llm_gateway_component_uid=raw.get("llm_gateway_component_uid"),
            tool_target_uids=tuple(raw.get("tool_target_uids") or ()),
            replan_probability_on_tool_error=float(raw.get("replan_probability_on_tool_error", 0.65)),
            blackboard_id=raw.get("blackboard_id"),
            shared_memory_id=raw.get("shared_memory_id"),
            pheromone_channels_read=tuple(raw.get("pheromone_channels_read") or ()),
            pheromone_channels_write=tuple(raw.get("pheromone_channels_write") or ()),
            a2a_outbound_channel_ids=tuple(raw.get("a2a_outbound_channel_ids") or ()),
            supervisor_actor_id=raw.get("supervisor_actor_id") or raw.get("supervisor_actor_key"),
        )

    raise ValueError(f"Unsupported actor archetype '{archetype}'")


def _resolve_capabilities(actor_def: dict[str, Any]) -> ActorCapabilities:
    raw = dict(actor_def.get("capabilities") or {})
    return ActorCapabilities(
        allowed_actions=tuple(raw.get("allowed_actions") or ("http_get", "http_post")),
        allowed_protocols=tuple(raw.get("allowed_protocols") or ("https",)),
        can_switch_target=bool(raw.get("can_switch_target", True)),
        can_use_backoff=bool(raw.get("can_use_backoff", True)),
        max_requests_per_sec_cap=float(raw.get("max_requests_per_sec_cap", 5000.0)),
        max_tokens_per_task=raw.get("max_tokens_per_task"),
    )


@dataclass
class _ComponentState:
    component_id: str
    component_uid: str | None
    name: str
    base_capacity_rps: float
    base_latency_ms: float
    total_requests: int = 0
    total_errors: int = 0
    peak_rps: float = 0.0
    latency_sum_ms: float = 0.0


@dataclass
class _BotCircuitBreakerRuntime:
    enabled: bool
    threshold_pct: float
    open_duration_sec: float
    half_open_probe_count: int
    state: Literal["disabled", "closed", "open", "half_open"] = "disabled"
    open_until_sec: float = 0.0
    trips: int = 0
    recoveries: int = 0
    recent_outcomes: deque[bool] = field(default_factory=lambda: deque(maxlen=24))

    def __post_init__(self) -> None:
        self.state = "closed" if self.enabled else "disabled"

    def before_tick(self, time_sec: float) -> str:
        if not self.enabled:
            return "disabled"
        if self.state == "open" and time_sec >= self.open_until_sec:
            self.state = "half_open"
        return self.state

    def record_batch(self, time_sec: float, succeeded: int, failed: int) -> None:
        if not self.enabled:
            return
        total = succeeded + failed
        if total <= 0:
            return
        # Compress large batches proportionally into the rolling outcome window
        slots = min(total, 12)
        fail_slots = int(round(slots * (failed / total)))
        succ_slots = slots - fail_slots
        for _ in range(succ_slots):
            self.recent_outcomes.append(True)
        for _ in range(fail_slots):
            self.recent_outcomes.append(False)

        if self.state == "half_open":
            fail_rate_pct = (failed / total) * 100.0
            if fail_rate_pct < self.threshold_pct:
                self.state = "closed"
                self.recoveries += 1
                self.recent_outcomes.clear()
            else:
                self.state = "open"
                self.trips += 1
                self.open_until_sec = time_sec + self.open_duration_sec
            return

        if self.state == "closed" and len(self.recent_outcomes) >= 3:
            recent_failures = sum(1 for ok in self.recent_outcomes if not ok)
            fail_rate_pct = (recent_failures / len(self.recent_outcomes)) * 100.0
            if fail_rate_pct >= self.threshold_pct:
                self.state = "open"
                self.trips += 1
                self.open_until_sec = time_sec + self.open_duration_sec


@dataclass
class _ActorRuntime:
    actor_id: str
    actor_key: str
    name: str
    archetype: Literal["human", "bot", "ai_agent"]
    spec: ActorArchetypeUnion
    capabilities: ActorCapabilities
    instance_count: int
    default_instance_count: int
    internal_strategy: Literal["discrete_instances", "internal_bucket_aggregation"]
    target_ids: list[str]
    business_flow: dict[str, Any] | None
    workflow_flow: dict[str, Any] | None
    rng: DeterministicPRNG
    cb: _BotCircuitBreakerRuntime | None = None
    # Human state
    frustration: float = 0.0
    frustration_sum: float = 0.0
    frustration_ticks: int = 0
    max_frustration: float = 0.0
    # Shared counters
    retry_schedule: dict[int, int] = field(default_factory=dict)
    total_emitted: int = 0
    total_succeeded: int = 0
    total_failed: int = 0
    total_retried: int = 0
    total_circuit_blocked: int = 0
    total_fallback_routed: int = 0
    total_dead_letter: int = 0
    total_abandoned: int = 0
    # AI Agent counters
    llm_calls: int = 0
    tool_calls: int = 0
    tokens_consumed: int = 0
    budget_exhausted_tasks: int = 0
    last_states: dict[str, int] = field(default_factory=dict)


@dataclass
class _BusinessProcessTracker:
    flow_id: str
    flow_key: str
    name: str
    sla_target_ms: float | None
    bound_components: set[str] = field(default_factory=set)
    executions: int = 0
    completed: int = 0
    compensated: int = 0
    sla_met_count: int = 0
    duration_sum_ms: float = 0.0


def _merge_flow_circuit_breaker(spec: BotActorSpec, flow: dict[str, Any] | None) -> CircuitBreakerSpec:
    """Honor explicit CircuitBreakerSpec OR a `circuit_breaker_gate` block in the bot's BehaviorFlow."""
    cb = spec.circuit_breaker
    if not flow:
        return cb
    graph = flow.get("graph") or {}
    for node in graph.get("nodes") or []:
        if isinstance(node, dict) and node.get("block_type") == "circuit_breaker_gate":
            params = node.get("params") or {}
            if cb.enabled:
                return cb
            # If the attached flow explicitly declares a circuit_breaker_gate block, activate with its params
            return CircuitBreakerSpec(
                enabled=True,
                failure_rate_threshold_pct=float(params.get("failure_threshold_pct", cb.failure_rate_threshold_pct)),
                open_duration_sec=float(params.get("open_sec", cb.open_duration_sec)),
                half_open_probe_count=int(params.get("half_open_probes", cb.half_open_probe_count)),
            )
    return cb


def _component_effective_profile(
    comp: _ComponentState,
    time_sec: float,
    fault_windows: list[FaultWindowSpec],
    tick_load_rps: float,
) -> tuple[float, float]:
    """Compute (error_probability [0..1], effective_latency_ms) on component at `time_sec`."""
    cap = comp.base_capacity_rps
    added_lat = 0.0
    forced_err = 0.0
    for fw in fault_windows:
        if (fw.component_id == comp.component_id or (comp.component_uid and fw.component_id == comp.component_uid)) and (
            fw.start_sec <= time_sec < fw.end_sec
        ):
            cap *= fw.capacity_scale
            added_lat += fw.added_latency_ms
            forced_err = max(forced_err, fw.forced_error_rate_pct / 100.0)

    if cap <= 1e-6:
        return 1.0, comp.base_latency_ms + added_lat + 1500.0

    util = tick_load_rps / cap
    overload_err = max(0.0, min(0.95, (util - 1.0) * 0.65)) if util > 1.0 else 0.0
    err_prob = max(0.0, min(1.0, 1.0 - (1.0 - forced_err) * (1.0 - overload_err)))
    queue_lat = max(0.0, util - 0.6) * 220.0
    latency_ms = comp.base_latency_ms + added_lat + queue_lat
    return err_prob, latency_ms


def _extract_model_components(model: Model) -> dict[str, _ComponentState]:
    comps: dict[str, _ComponentState] = {}
    for c in model.components:
        props = c.properties or {}
        cap = float(props.get("max_rps") or props.get("capacity_rps") or 200.0)
        lat = float(props.get("base_latency_ms") or props.get("latency_ms") or 35.0)
        comps[c.id] = _ComponentState(
            component_id=c.id,
            component_uid=c.component_uid,
            name=c.name,
            base_capacity_rps=max(1.0, cap),
            base_latency_ms=max(1.0, lat),
        )
    return comps


def _resolve_target_ids(
    requested: list[str],
    comps: dict[str, _ComponentState],
    *,
    fallback_to_first: bool = True,
) -> list[str]:
    uid_to_id = {st.component_uid: cid for cid, st in comps.items() if st.component_uid}
    resolved: list[str] = []
    for ref in requested:
        if ref in comps:
            resolved.append(ref)
        elif ref in uid_to_id:
            resolved.append(uid_to_id[ref])
    if not resolved and fallback_to_first and comps:
        resolved = [next(iter(comps.keys()))]
    return resolved


def _pin_and_compile_flow_signals(
    flow: dict[str, Any] | None,
    signals_by_key: dict[str, dict[str, Any]],
    pinned_signals: dict[str, dict[str, Any]],
    compiled_signals: dict[str, CompiledSignal],
) -> None:
    """Pin & precompile any `signal_sample` signals referenced inside a Behavior Flow graph."""
    if not flow:
        return
    graph = flow.get("graph")
    if not isinstance(graph, dict):
        return
    for node in graph.get("nodes") or []:
        if not isinstance(node, dict) or node.get("block_type") != "signal_sample":
            continue
        params = node.get("params") if isinstance(node.get("params"), dict) else {}
        sig_key = str(params.get("signal_key") or "").strip()
        if sig_key and sig_key in signals_by_key:
            s = signals_by_key[sig_key]
            pinned_signals[sig_key] = {
                "id": s["id"],
                "key": s["key"],
                "version": s["version"],
                "kind": s["kind"],
                "sharing_mode": s["sharing_mode"],
            }
            if sig_key not in compiled_signals:
                compiled_signals[sig_key] = compile_signal_definition(s)


_METRIC_CONSUMER_BLOCKS = frozenset({"get_metric", "component_call", "http_call", "tool_call"})


def _flow_needs_comp_metrics(graph: dict[str, Any] | None) -> bool:
    if not isinstance(graph, dict):
        return False
    return any(
        isinstance(n, dict) and n.get("block_type") in _METRIC_CONSUMER_BLOCKS
        for n in (graph.get("nodes") or [])
    )


def _build_live_comp_metrics(
    comps: dict[str, _ComponentState],
    time_sec: float,
    faults: list[FaultWindowSpec],
    tick_comp_load: dict[str, int],
    dt_sec: float,
) -> dict[str, dict[str, float]]:
    live: dict[str, dict[str, float]] = {}
    for cid_m, st_m in comps.items():
        c_err_m, c_lat_m = _component_effective_profile(
            st_m, time_sec, faults, tick_comp_load[cid_m] / dt_sec
        )
        m_payload = {
            "latency_ms": round(c_lat_m, 2),
            "error_rate_pct": round(c_err_m * 100.0, 2),
            "rps": round(tick_comp_load[cid_m] / dt_sec, 2),
        }
        live[cid_m] = m_payload
        if st_m.component_uid:
            live[st_m.component_uid] = m_payload
    return live


def run_behavioral_simulation(
    *,
    model: Model,
    resolved_bindings: list[dict[str, Any]],
    signals_by_key: dict[str, dict[str, Any]],
    flows_by_key: dict[str, dict[str, Any]],
    duration_sec: int = 60,
    dt_sec: float = 1.0,
    seed: int = 42,
    fault_windows: list[FaultWindowSpec] | None = None,
    mas_topology: MasTopologySpec | dict[str, Any] | None = None,
) -> BehavioralSimulationResult:
    """Execute deterministic BAS simulation across Human, Bot, and AI Agent archetypes + Business Process flows + MAS MVP."""
    t_start = time.perf_counter()
    faults = list(fault_windows or [])
    comps = _extract_model_components(model)
    model_digest = compute_model_domain_signature(model)

    parsed_mas: MasTopologySpec | None = None
    if isinstance(mas_topology, MasTopologySpec):
        parsed_mas = mas_topology
    elif isinstance(mas_topology, dict) and mas_topology:
        parsed_mas = MasTopologySpec.model_validate(mas_topology)

    mas_runtime: MasSimulationRuntime | None = (
        MasSimulationRuntime(
            parsed_mas,
            seed=seed,
            dt_sec=dt_sec,
            duration_sec=duration_sec,
            component_ids=list(comps.keys()),
            fault_windows=faults,
        )
        if parsed_mas is not None
        else None
    )

    runtimes: list[_ActorRuntime] = []
    biz_trackers: dict[str, _BusinessProcessTracker] = {}
    pinned_actors: list[dict[str, Any]] = []
    pinned_signals: dict[str, dict[str, Any]] = {}
    compiled_signals: dict[str, CompiledSignal] = {}
    pinned_flows: dict[str, dict[str, Any]] = {}

    for idx, entry in enumerate(resolved_bindings):
        if not entry.get("enabled", True):
            continue
        actor_def = entry["actor"]
        spec = resolve_actor_archetype_union(actor_def)
        caps = _resolve_capabilities(actor_def)
        default_inst = max(1, int(actor_def.get("default_instance_count") or 10))
        inst_count = max(1, int(entry.get("instance_count") or default_inst))
        strategy: Literal["discrete_instances", "internal_bucket_aggregation"] = (
            "discrete_instances" if inst_count <= INTERNAL_BUCKET_THRESHOLD else "internal_bucket_aggregation"
        )

        # Pin & precompile referenced signals once before the tick loop
        for sig_ref in (
            spec.demand_signal if isinstance(spec, HumanActorSpec) else None,
            spec.trigger.jitter_signal if isinstance(spec, BotActorSpec) else None,
            spec.budgets.llm_latency_signal if isinstance(spec, AiAgentActorSpec) else None,
        ):
            if sig_ref is not None and sig_ref.signal_id in signals_by_key:
                s = signals_by_key[sig_ref.signal_id]
                pinned_signals[sig_ref.signal_id] = {
                    "id": s["id"],
                    "key": s["key"],
                    "version": s["version"],
                    "kind": s["kind"],
                    "sharing_mode": s["sharing_mode"],
                }
                if sig_ref.signal_id not in compiled_signals:
                    compiled_signals[sig_ref.signal_id] = compile_signal_definition(s)

        workflow_flow: dict[str, Any] | None = None
        if isinstance(spec, BotActorSpec) and spec.workflow_flow_id and spec.workflow_flow_id in flows_by_key:
            workflow_flow = flows_by_key[spec.workflow_flow_id]
            pinned_flows[workflow_flow["key"]] = {
                "id": workflow_flow["id"],
                "key": workflow_flow["key"],
                "version": workflow_flow["version"],
                "compiled_digest": workflow_flow["compiled_digest"],
            }
        elif isinstance(spec, AiAgentActorSpec) and spec.policy_flow_id and spec.policy_flow_id in flows_by_key:
            workflow_flow = flows_by_key[spec.policy_flow_id]
            pinned_flows[workflow_flow["key"]] = {
                "id": workflow_flow["id"],
                "key": workflow_flow["key"],
                "version": workflow_flow["version"],
                "compiled_digest": workflow_flow["compiled_digest"],
            }
        _pin_and_compile_flow_signals(workflow_flow, signals_by_key, pinned_signals, compiled_signals)

        biz_flow: dict[str, Any] | None = entry.get("business_flow")
        if biz_flow is not None:
            _pin_and_compile_flow_signals(biz_flow, signals_by_key, pinned_signals, compiled_signals)
            pinned_flows[biz_flow["key"]] = {
                "id": biz_flow["id"],
                "key": biz_flow["key"],
                "version": biz_flow["version"],
                "flow_kind": biz_flow["flow_kind"],
                "compiled_digest": biz_flow["compiled_digest"],
            }
            if biz_flow["id"] not in biz_trackers:
                sla_raw = (biz_flow.get("graph") or {}).get("sla_target_ms")
                biz_trackers[biz_flow["id"]] = _BusinessProcessTracker(
                    flow_id=biz_flow["id"],
                    flow_key=biz_flow["key"],
                    name=biz_flow["name"],
                    sla_target_ms=float(sla_raw) if sla_raw is not None else None,
                )

        req_targets = list(entry.get("target_component_ids") or [])
        if isinstance(spec, AiAgentActorSpec) and not req_targets:
            req_targets = list(spec.tool_target_uids)
        target_ids = _resolve_target_ids(req_targets, comps)

        cb_runtime: _BotCircuitBreakerRuntime | None = None
        if isinstance(spec, BotActorSpec):
            eff_cb = _merge_flow_circuit_breaker(spec, workflow_flow)
            cb_runtime = _BotCircuitBreakerRuntime(
                enabled=eff_cb.enabled,
                threshold_pct=eff_cb.failure_rate_threshold_pct,
                open_duration_sec=eff_cb.open_duration_sec,
                half_open_probe_count=eff_cb.half_open_probe_count,
            )

        rt = _ActorRuntime(
            actor_id=str(actor_def["id"]),
            actor_key=str(actor_def["key"]),
            name=str(actor_def["name"]),
            archetype=spec.archetype,
            spec=spec,
            capabilities=caps,
            instance_count=inst_count,
            default_instance_count=default_inst,
            internal_strategy=strategy,
            target_ids=target_ids,
            business_flow=biz_flow,
            workflow_flow=workflow_flow,
            rng=DeterministicPRNG(derive_seed(seed, "bas_actor", idx, actor_def["key"])),
            cb=cb_runtime,
        )
        runtimes.append(rt)
        pinned_actors.append(
            {
                "id": rt.actor_id,
                "key": rt.actor_key,
                "version": actor_def.get("version", 1),
                "archetype": rt.archetype,
                "instance_count": rt.instance_count,
                "internal_execution_strategy": rt.internal_strategy,
                "target_ids": rt.target_ids,
                "business_flow_id": biz_flow["id"] if biz_flow else None,
            }
        )

    manifest = {
        "model_digest": model_digest,
        "duration_sec": duration_sec,
        "dt_sec": dt_sec,
        "seed": seed,
        "actors": pinned_actors,
        "signals": pinned_signals,
        "flows": pinned_flows,
        "fault_windows": [fw.model_dump(mode="json") for fw in faults],
        "mas_topology": parsed_mas.model_dump(mode="json") if parsed_mas is not None else None,
    }
    manifest_digest = _sha256_json(manifest)

    total_ticks = max(1, int(math.ceil(duration_sec / dt_sec)))
    frames: list[BehavioralTickFrame] = []
    conservation_ok = True
    uid_to_comp_id = {st.component_uid: cid for cid, st in comps.items() if st.component_uid}
    last_a2a_emitters: list[dict[str, Any]] = []

    for tick in range(total_ticks):
        time_sec = round(tick * dt_sec, 4)
        tick_comp_load: dict[str, int] = {cid: 0 for cid in comps}
        tick_start_comp = {
            cid: (st.total_requests, st.total_errors, st.latency_sum_ms)
            for cid, st in comps.items()
        }
        tick_emitted = 0
        tick_succeeded = 0
        tick_failed = 0
        tick_cb_blocked = 0
        tick_abandoned = 0
        tick_actor_states: dict[str, dict[str, Any]] = {}

        for rt in runtimes:
            due_retries = rt.retry_schedule.pop(tick, 0)
            target_id = rt.target_ids[0] if rt.target_ids else None

            if isinstance(rt.spec, HumanActorSpec):
                sig_mult = 1.0
                if rt.spec.demand_signal and rt.spec.demand_signal.signal_id in signals_by_key:
                    sig_val = evaluate_signal_ref(
                        signals_by_key[rt.spec.demand_signal.signal_id],
                        rt.spec.demand_signal,
                        time_sec=time_sec,
                        dt_sec=dt_sec,
                        consumer_id=rt.actor_key,
                        base_seed=seed,
                        compiled=compiled_signals.get(rt.spec.demand_signal.signal_id),
                    )
                    sig_mult = max(0.05, sig_val)

                inst_scale = rt.instance_count / max(1, rt.default_instance_count)
                burst = 1.0 + rt.frustration * (rt.spec.manual_refresh_burst_multiplier - 1.0)
                raw_rps = min(
                    rt.capabilities.max_requests_per_sec_cap,
                    rt.spec.base_request_rate_rps * inst_scale * sig_mult * burst,
                )
                orig_reqs = max(0, int(round(raw_rps * dt_sec)))
                total_intended = orig_reqs + due_retries

                # Target switching if adaptable & permitted
                if (
                    rt.capabilities.can_switch_target
                    and len(rt.target_ids) > 1
                    and rt.spec.dimensions.get("adaptability", 0.5) >= 0.5
                    and target_id in comps
                ):
                    cur_err, _ = _component_effective_profile(
                        comps[target_id], time_sec, faults, (tick_comp_load[target_id] + total_intended) / dt_sec
                    )
                    if cur_err > 0.25:
                        best_tid = min(
                            rt.target_ids,
                            key=lambda cid: _component_effective_profile(comps[cid], time_sec, faults, 0.0)[0],
                        )
                        target_id = best_tid

                err_prob, lat_ms = (0.0, 25.0)
                if target_id and target_id in comps:
                    tick_comp_load[target_id] += total_intended
                    err_prob, lat_ms = _component_effective_profile(
                        comps[target_id], time_sec, faults, tick_comp_load[target_id] / dt_sec
                    )
                    comps[target_id].total_requests += total_intended
                    comps[target_id].peak_rps = max(comps[target_id].peak_rps, tick_comp_load[target_id] / dt_sec)
                    comps[target_id].latency_sum_ms += lat_ms * total_intended

                failed = int(round(total_intended * err_prob))
                succeeded = total_intended - failed
                if target_id and target_id in comps:
                    comps[target_id].total_errors += failed

                # Update human frustration strictly inside Human archetype
                patience = max(0.05, rt.spec.dimensions.get("patience", 0.6))
                frust_acc = rt.spec.dimensions.get("frustration_accumulation", 0.35)
                if total_intended > 0 and (err_prob > 0.05 or lat_ms > 400.0):
                    delta = frust_acc * (err_prob + max(0.0, (lat_ms - 350.0) / 1500.0)) / patience
                    rt.frustration = min(1.0, rt.frustration + delta * dt_sec * 0.25)
                else:
                    rt.frustration = max(0.0, rt.frustration - 0.08 * dt_sec)
                rt.frustration_sum += rt.frustration
                rt.frustration_ticks += 1
                rt.max_frustration = max(rt.max_frustration, rt.frustration)

                retry_tend = rt.spec.dimensions.get("retry_tendency", 0.5)
                abandon_tend = min(1.0, rt.spec.dimensions.get("abandonment_tendency", 0.25) + 0.45 * rt.frustration)
                abandoned = int(round(failed * abandon_tend))
                to_retry = min(failed - abandoned, int(round(failed * retry_tend)))
                if to_retry > 0 and tick + 1 < total_ticks:
                    rt.retry_schedule[tick + 1] = rt.retry_schedule.get(tick + 1, 0) + to_retry

                rt.total_emitted += total_intended
                rt.total_succeeded += succeeded
                rt.total_failed += failed
                rt.total_retried += due_retries
                rt.total_abandoned += abandoned

                if total_intended != succeeded + failed:
                    conservation_ok = False

                state_dist = {
                    "active": max(0, rt.instance_count - abandoned),
                    "completed": succeeded,
                    "retrying": to_retry,
                    "frustrated": int(round(rt.instance_count * rt.frustration)),
                    "abandoned": abandoned,
                }
                rt.last_states = state_dist
                tick_actor_states[rt.actor_key] = {
                    "archetype": "human",
                    "emitted": total_intended,
                    "succeeded": succeeded,
                    "failed": failed,
                    "frustration": round(rt.frustration, 4),
                    "states": state_dist,
                }
                tick_emitted += total_intended
                tick_succeeded += succeeded
                tick_failed += failed
                tick_abandoned += abandoned

            elif isinstance(rt.spec, BotActorSpec):
                if rt.cb is None:
                    raise RuntimeError(f"Bot actor '{rt.actor_key}' missing circuit breaker runtime")
                cb_state = rt.cb.before_tick(time_sec)

                # Evaluate global jitter SignalRef if attached
                jitter_delta = 0.0
                if rt.spec.trigger.jitter_signal and rt.spec.trigger.jitter_signal.signal_id in signals_by_key:
                    jitter_delta = evaluate_signal_ref(
                        signals_by_key[rt.spec.trigger.jitter_signal.signal_id],
                        rt.spec.trigger.jitter_signal,
                        time_sec=time_sec,
                        dt_sec=dt_sec,
                        consumer_id=rt.actor_key,
                        base_seed=seed,
                        compiled=compiled_signals.get(rt.spec.trigger.jitter_signal.signal_id),
                    )

                if rt.spec.trigger.kind == "fixed_interval":
                    interval = max(dt_sec, rt.spec.trigger.interval_sec)
                    is_due = (tick % max(1, int(round(interval / dt_sec)))) == 0
                    base_orig = rt.instance_count if is_due else 0
                elif rt.spec.trigger.kind == "cron_burst":
                    interval = max(dt_sec, rt.spec.trigger.interval_sec)
                    is_due = (tick % max(1, int(round(interval / dt_sec)))) == 0
                    base_orig = int(round(rt.spec.trigger.rate_rps * dt_sec)) if is_due else 0
                else:
                    eff_rps = max(0.0, rt.spec.trigger.rate_rps * (1.0 + 0.15 * jitter_delta))
                    base_orig = int(round(eff_rps * dt_sec))

                capped_orig = min(
                    int(round(rt.capabilities.max_requests_per_sec_cap * dt_sec)),
                    min(rt.spec.concurrency_limit, base_orig),
                )
                total_intended = capped_orig + due_retries

                cb_blocked = 0
                fallback_routed = 0
                dispatched = total_intended
                chosen_target = target_id

                if cb_state == "open":
                    # Circuit Breaker OPEN -> block primary traffic! Optionally route to healthy fallback
                    fallback_ids = (
                        _resolve_target_ids(list(rt.spec.fallback_target_uids), comps, fallback_to_first=False)
                        if rt.spec.fallback_target_uids
                        else []
                    )
                    if rt.capabilities.can_switch_target and fallback_ids:
                        chosen_target = fallback_ids[0]
                        fallback_routed = total_intended
                        dispatched = total_intended
                    else:
                        cb_blocked = total_intended
                        dispatched = 0
                elif cb_state == "half_open":
                    probe_cap = min(total_intended, rt.cb.half_open_probe_count)
                    cb_blocked = total_intended - probe_cap
                    dispatched = probe_cap

                # Execute attached Bot Unreal Behavior Flow graph (loops, branches, math, signals, component calls)
                bot_flow_forced_dlq = False
                bot_flow_skip_primary = False
                bot_flow_secondary_calls: dict[str, int] = {}
                base_dispatched = dispatched
                cap_per_tick = max(base_dispatched, int(round(rt.capabilities.max_requests_per_sec_cap * dt_sec)))
                wf_graph = rt.workflow_flow.get("graph") if rt.workflow_flow else None
                if dispatched > 0 and isinstance(wf_graph, dict) and wf_graph.get("edges"):
                    live_metrics = (
                        _build_live_comp_metrics(comps, time_sec, faults, tick_comp_load, dt_sec)
                        if _flow_needs_comp_metrics(wf_graph)
                        else None
                    )
                    bot_eval = evaluate_block_flow_graph(
                        wf_graph,
                        signals_by_key=signals_by_key,
                        compiled_signals=compiled_signals,
                        component_metrics=live_metrics,
                        time_sec=time_sec,
                        dt_sec=dt_sec,
                        seed=seed,
                        consumer_id=f"{rt.actor_key}::{rt.workflow_flow['id']}",
                    )
                    primary_http_mult = bot_eval.untargeted_http_calls
                    for comp_ref, call_mult in bot_eval.http_called_components.items():
                        resolved_http = _resolve_target_ids([str(comp_ref)], comps, fallback_to_first=False)
                        if resolved_http and resolved_http[0] == chosen_target:
                            primary_http_mult += max(1, int(call_mult))
                    for comp_ref, call_mult in bot_eval.called_components.items():
                        resolved_sec = _resolve_target_ids([str(comp_ref)], comps, fallback_to_first=False)
                        if resolved_sec and resolved_sec[0] != chosen_target:
                            bot_flow_secondary_calls[resolved_sec[0]] = (
                                bot_flow_secondary_calls.get(resolved_sec[0], 0) + max(1, int(call_mult))
                            )
                    if bot_eval.http_calls == 0 and bot_eval.dead_lettered:
                        bot_flow_forced_dlq = True
                    elif bot_eval.http_calls > 0 and primary_http_mult == 0:
                        # All http_call blocks explicitly targeted non-primary components (or unresolved UIDs)
                        bot_flow_skip_primary = True
                    elif primary_http_mult > 1:
                        scaled_dispatched = min(cap_per_tick, base_dispatched * primary_http_mult)
                        delta = scaled_dispatched - dispatched
                        dispatched = scaled_dispatched
                        total_intended += delta
                        if fallback_routed > 0:
                            fallback_routed = dispatched

                failed = 0
                succeeded = 0
                lat_ms = 20.0
                if bot_flow_forced_dlq and dispatched > 0:
                    failed = dispatched
                    succeeded = 0
                elif bot_flow_skip_primary and dispatched > 0:
                    if bot_flow_secondary_calls:
                        rem_cap = cap_per_tick
                        sec_total_reqs = 0
                        sec_total_failed = 0
                        for sec_cid, sec_mult in bot_flow_secondary_calls.items():
                            sec_reqs = min(rem_cap, base_dispatched * sec_mult)
                            if sec_reqs <= 0:
                                continue
                            rem_cap -= sec_reqs
                            tick_comp_load[sec_cid] += sec_reqs
                            sec_err, sec_lat = _component_effective_profile(
                                comps[sec_cid], time_sec, faults, tick_comp_load[sec_cid] / dt_sec
                            )
                            comps[sec_cid].total_requests += sec_reqs
                            comps[sec_cid].peak_rps = max(comps[sec_cid].peak_rps, tick_comp_load[sec_cid] / dt_sec)
                            comps[sec_cid].latency_sum_ms += sec_lat * sec_reqs
                            sec_failed = int(round(sec_reqs * sec_err))
                            comps[sec_cid].total_errors += sec_failed
                            sec_total_reqs += sec_reqs
                            sec_total_failed += sec_failed
                        delta = sec_total_reqs - dispatched
                        dispatched = sec_total_reqs
                        total_intended += delta
                        if fallback_routed > 0:
                            fallback_routed = dispatched
                        failed = sec_total_failed
                        succeeded = dispatched - failed
                        if fallback_routed == 0 and dispatched > 0:
                            rt.cb.record_batch(time_sec, succeeded, failed)
                    else:
                        # Explicit http_call targeted only unknown component_uid -> do not touch chosen_target
                        succeeded = dispatched
                    bot_flow_secondary_calls = {}
                elif dispatched > 0 and chosen_target and chosen_target in comps:
                    tick_comp_load[chosen_target] += dispatched
                    err_prob, lat_ms = _component_effective_profile(
                        comps[chosen_target], time_sec, faults, tick_comp_load[chosen_target] / dt_sec
                    )
                    comps[chosen_target].total_requests += dispatched
                    comps[chosen_target].peak_rps = max(comps[chosen_target].peak_rps, tick_comp_load[chosen_target] / dt_sec)
                    comps[chosen_target].latency_sum_ms += lat_ms * dispatched
                    failed = int(round(dispatched * err_prob))
                    succeeded = dispatched - failed
                    comps[chosen_target].total_errors += failed
                    if fallback_routed == 0:
                        rt.cb.record_batch(time_sec, succeeded, failed)
                elif dispatched > 0:
                    succeeded = dispatched

                rem_sec_cap = max(0, cap_per_tick - dispatched)
                for sec_cid, sec_mult in bot_flow_secondary_calls.items():
                    sec_reqs = min(rem_sec_cap, base_dispatched * sec_mult)
                    if sec_reqs <= 0:
                        continue
                    rem_sec_cap -= sec_reqs
                    tick_comp_load[sec_cid] += sec_reqs
                    sec_err, sec_lat = _component_effective_profile(
                        comps[sec_cid], time_sec, faults, tick_comp_load[sec_cid] / dt_sec
                    )
                    comps[sec_cid].total_requests += sec_reqs
                    comps[sec_cid].peak_rps = max(comps[sec_cid].peak_rps, tick_comp_load[sec_cid] / dt_sec)
                    comps[sec_cid].latency_sum_ms += sec_lat * sec_reqs
                    comps[sec_cid].total_errors += int(round(sec_reqs * sec_err))

                # Purely technical backoff / dead-letter (NEVER frustration or abandonment)
                to_retry = 0
                dead_letter = 0
                if failed > 0:
                    if (
                        not bot_flow_forced_dlq
                        and rt.spec.retry_policy.strategy != RetryStrategyKind.NONE
                        and rt.spec.retry_policy.max_retries > 0
                        and rt.capabilities.can_use_backoff
                    ):
                        delay_ticks = max(1, int(round(rt.spec.retry_policy.base_delay_sec / dt_sec)))
                        if rt.cb.state != "open":
                            to_retry = min(failed, max(1, int(round(failed * 0.6))))
                            dead_letter = failed - to_retry
                            if tick + delay_ticks < total_ticks:
                                rt.retry_schedule[tick + delay_ticks] = rt.retry_schedule.get(tick + delay_ticks, 0) + to_retry
                        else:
                            dead_letter = failed
                    else:
                        dead_letter = failed

                rt.total_emitted += total_intended
                rt.total_succeeded += succeeded
                rt.total_failed += failed
                rt.total_retried += due_retries
                rt.total_circuit_blocked += cb_blocked
                rt.total_fallback_routed += fallback_routed
                rt.total_dead_letter += dead_letter

                if total_intended != succeeded + failed + cb_blocked:
                    conservation_ok = False

                # Strictly technical Bot FSM states (ZERO frustrated/abandoned keys!)
                state_dist = {
                    "idle": max(0, rt.instance_count - min(rt.instance_count, dispatched + cb_blocked)),
                    "executing": dispatched,
                    "completed": succeeded,
                    "backoff": to_retry,
                    "circuit_open": cb_blocked,
                    "fallback": fallback_routed,
                    "dead_letter": dead_letter,
                }
                rt.last_states = state_dist
                tick_actor_states[rt.actor_key] = {
                    "archetype": "bot",
                    "emitted": total_intended,
                    "succeeded": succeeded,
                    "failed": failed,
                    "circuit_state": rt.cb.state,
                    "circuit_blocked": cb_blocked,
                    "states": state_dist,
                }
                tick_emitted += total_intended
                tick_succeeded += succeeded
                tick_failed += failed
                tick_cb_blocked += cb_blocked

            else:  # AiAgentActorSpec
                ai_spec = rt.spec
                lat_jitter = 0.0
                if ai_spec.budgets.llm_latency_signal and ai_spec.budgets.llm_latency_signal.signal_id in signals_by_key:
                    lat_jitter = evaluate_signal_ref(
                        signals_by_key[ai_spec.budgets.llm_latency_signal.signal_id],
                        ai_spec.budgets.llm_latency_signal,
                        time_sec=time_sec,
                        dt_sec=dt_sec,
                        consumer_id=rt.actor_key,
                        base_seed=seed,
                        compiled=compiled_signals.get(ai_spec.budgets.llm_latency_signal.signal_id),
                    )

                tasks_this_tick = min(
                    rt.instance_count,
                    max(1, int(round(min(rt.capabilities.max_requests_per_sec_cap, float(rt.instance_count)) * dt_sec))),
                )
                resolved_llm = (
                    _resolve_target_ids([ai_spec.llm_gateway_component_uid], comps, fallback_to_first=False)
                    if ai_spec.llm_gateway_component_uid and comps
                    else []
                )
                llm_target = resolved_llm[0] if resolved_llm else target_id
                tool_target = target_id

                # Cognitive-tool turn simulation with hard token cap enforcement
                hard_token_cap = min(
                    ai_spec.budgets.max_total_tokens_per_task,
                    rt.capabilities.max_tokens_per_task or ai_spec.budgets.max_total_tokens_per_task,
                )
                err_prob = 0.0
                if tool_target and tool_target in comps:
                    err_prob, _ = _component_effective_profile(
                        comps[tool_target], time_sec, faults, (tick_comp_load[tool_target] + tasks_this_tick) / dt_sec
                    )

                base_turns = 2
                ai_flow_has_explicit_tools = False
                primary_tool_calls_per_task = 0
                ai_flow_secondary_calls: dict[str, int] = {}
                pf_graph = rt.workflow_flow.get("graph") if rt.workflow_flow else None
                if tasks_this_tick > 0 and isinstance(pf_graph, dict) and pf_graph.get("edges"):
                    live_metrics = (
                        _build_live_comp_metrics(comps, time_sec, faults, tick_comp_load, dt_sec)
                        if _flow_needs_comp_metrics(pf_graph)
                        else None
                    )
                    ai_eval = evaluate_block_flow_graph(
                        pf_graph,
                        signals_by_key=signals_by_key,
                        compiled_signals=compiled_signals,
                        component_metrics=live_metrics,
                        time_sec=time_sec,
                        dt_sec=dt_sec,
                        seed=seed,
                        consumer_id=f"{rt.actor_key}::{rt.workflow_flow['id']}",
                    )
                    if ai_eval.llm_turns > 0:
                        base_turns = ai_eval.llm_turns
                    if ai_eval.tool_calls > 0:
                        ai_flow_has_explicit_tools = True
                        primary_tool_calls_per_task = ai_eval.untargeted_tool_calls
                        for comp_ref, call_mult in ai_eval.tool_called_components.items():
                            resolved_tool = _resolve_target_ids([str(comp_ref)], comps, fallback_to_first=False)
                            if resolved_tool and resolved_tool[0] == tool_target:
                                primary_tool_calls_per_task += max(1, int(call_mult))
                    for comp_ref, call_mult in ai_eval.called_components.items():
                        resolved_sec = _resolve_target_ids([str(comp_ref)], comps, fallback_to_first=False)
                        if resolved_sec and resolved_sec[0] not in {tool_target, llm_target}:
                            ai_flow_secondary_calls[resolved_sec[0]] = (
                                ai_flow_secondary_calls.get(resolved_sec[0], 0) + max(1, int(call_mult))
                            )

                extra_replan_turns = int(round(err_prob * ai_spec.replan_probability_on_tool_error * 3.0))
                eff_turns = min(ai_spec.budgets.max_turns_per_task, base_turns + extra_replan_turns)

                tokens_per_task = 0
                actual_turns = 0
                exhausted = 0
                for turn_idx in range(eff_turns):
                    turn_tokens = (
                        ai_spec.budgets.avg_prompt_tokens
                        + turn_idx * ai_spec.budgets.context_growth_tokens_per_turn
                        + ai_spec.budgets.avg_completion_tokens
                    )
                    if tokens_per_task + turn_tokens > hard_token_cap:
                        exhausted = tasks_this_tick
                        break
                    tokens_per_task += turn_tokens
                    actual_turns += 1

                llm_calls_tick = tasks_this_tick * actual_turns
                max_tools_per_task = ai_spec.budgets.max_turns_per_task * 4 if actual_turns > 0 else 0
                if actual_turns == 0:
                    eff_primary_tool_per_task = 0
                elif ai_flow_has_explicit_tools:
                    eff_primary_tool_per_task = min(max_tools_per_task, primary_tool_calls_per_task)
                else:
                    eff_primary_tool_per_task = max(0, actual_turns - 1)
                primary_tool_calls_tick = tasks_this_tick * eff_primary_tool_per_task

                rem_sec_tools_per_task = max(0, max_tools_per_task - eff_primary_tool_per_task)
                planned_ai_secondary: list[tuple[str, int]] = []
                secondary_tool_calls_tick = 0
                for sec_cid, sec_mult in ai_flow_secondary_calls.items():
                    bounded_mult = min(rem_sec_tools_per_task, sec_mult)
                    if bounded_mult <= 0:
                        continue
                    rem_sec_tools_per_task -= bounded_mult
                    sec_reqs = tasks_this_tick * bounded_mult
                    planned_ai_secondary.append((sec_cid, sec_reqs))
                    secondary_tool_calls_tick += sec_reqs

                tool_calls_tick = primary_tool_calls_tick + secondary_tool_calls_tick
                rt.llm_calls += llm_calls_tick
                rt.tool_calls += tool_calls_tick
                rt.tokens_consumed += tokens_per_task * tasks_this_tick
                rt.budget_exhausted_tasks += exhausted

                if llm_target and llm_target in comps:
                    llm_lat = max(10.0, ai_spec.budgets.llm_base_latency_ms * (1.0 + 0.15 * lat_jitter))
                    tick_comp_load[llm_target] += llm_calls_tick
                    comps[llm_target].total_requests += llm_calls_tick
                    comps[llm_target].peak_rps = max(comps[llm_target].peak_rps, tick_comp_load[llm_target] / dt_sec)
                    comps[llm_target].latency_sum_ms += llm_lat * llm_calls_tick

                total_called_tool_reqs = 0
                weighted_tool_err = 0.0
                if primary_tool_calls_tick > 0 and tool_target and tool_target in comps:
                    tick_comp_load[tool_target] += primary_tool_calls_tick
                    tool_err_prob, tool_lat = _component_effective_profile(
                        comps[tool_target], time_sec, faults, tick_comp_load[tool_target] / dt_sec
                    )
                    comps[tool_target].total_requests += primary_tool_calls_tick
                    comps[tool_target].peak_rps = max(comps[tool_target].peak_rps, tick_comp_load[tool_target] / dt_sec)
                    comps[tool_target].latency_sum_ms += tool_lat * primary_tool_calls_tick
                    comps[tool_target].total_errors += int(round(primary_tool_calls_tick * tool_err_prob))
                    total_called_tool_reqs += primary_tool_calls_tick
                    weighted_tool_err += primary_tool_calls_tick * tool_err_prob

                for sec_cid, sec_reqs in planned_ai_secondary:
                    tick_comp_load[sec_cid] += sec_reqs
                    sec_err, sec_lat = _component_effective_profile(
                        comps[sec_cid], time_sec, faults, tick_comp_load[sec_cid] / dt_sec
                    )
                    comps[sec_cid].total_requests += sec_reqs
                    comps[sec_cid].peak_rps = max(comps[sec_cid].peak_rps, tick_comp_load[sec_cid] / dt_sec)
                    comps[sec_cid].latency_sum_ms += sec_lat * sec_reqs
                    comps[sec_cid].total_errors += int(round(sec_reqs * sec_err))
                    total_called_tool_reqs += sec_reqs
                    weighted_tool_err += sec_reqs * sec_err

                if total_called_tool_reqs > 0:
                    eff_tool_err_prob = weighted_tool_err / float(total_called_tool_reqs)
                    failed_tasks = min(tasks_this_tick, exhausted + int(round((tasks_this_tick - exhausted) * eff_tool_err_prob)))
                else:
                    failed_tasks = exhausted

                succeeded_tasks = tasks_this_tick - failed_tasks
                rt.total_emitted += tasks_this_tick
                rt.total_succeeded += succeeded_tasks
                rt.total_failed += failed_tasks

                if tasks_this_tick != succeeded_tasks + failed_tasks:
                    conservation_ok = False

                state_dist = {
                    "reasoning": llm_calls_tick,
                    "tool_executing": tool_calls_tick,
                    "completed": succeeded_tasks,
                    "budget_exhausted": exhausted,
                    "failed": failed_tasks,
                }
                rt.last_states = state_dist
                tick_actor_states[rt.actor_key] = {
                    "archetype": "ai_agent",
                    "emitted": tasks_this_tick,
                    "succeeded": succeeded_tasks,
                    "failed": failed_tasks,
                    "tokens_tick": tokens_per_task * tasks_this_tick,
                    "states": state_dist,
                }
                tick_emitted += tasks_this_tick
                tick_succeeded += succeeded_tasks
                tick_failed += failed_tasks

            # Traverse attached Business Process Behavior Flow (if any)
            if rt.business_flow is not None and rt.business_flow["id"] in biz_trackers:
                tracker = biz_trackers[rt.business_flow["id"]]
                graph = rt.business_flow.get("graph") or {}
                nodes = graph.get("nodes") or []
                edges = graph.get("edges") or []
                exec_count = max(0, int(tick_actor_states[rt.actor_key]["emitted"]))
                if exec_count > 0:
                    step_lat_sum = 0.0
                    step_fail_prob = 0.0
                    graph_compensated = False
                    graph_sla_breached = False

                    if edges:
                        live_comp_metrics = _build_live_comp_metrics(comps, time_sec, faults, tick_comp_load, dt_sec)
                        eval_res = evaluate_block_flow_graph(
                            graph,
                            signals_by_key=signals_by_key,
                            compiled_signals=compiled_signals,
                            component_metrics=live_comp_metrics,
                            time_sec=time_sec,
                            dt_sec=dt_sec,
                            seed=seed,
                            consumer_id=f"{rt.actor_key}::{rt.business_flow['id']}",
                        )
                        graph_compensated = eval_res.compensated
                        graph_sla_breached = eval_res.sla_breached
                        step_lat_sum = eval_res.total_latency_ms
                        for comp_ref, call_mult in eval_res.called_components.items():
                            resolved_cids = _resolve_target_ids([str(comp_ref)], comps, fallback_to_first=False)
                            if resolved_cids:
                                cid = resolved_cids[0]
                                tracker.bound_components.add(cid)
                                comp_reqs = exec_count * max(1, int(call_mult))
                                tick_comp_load[cid] += comp_reqs
                                c_err, c_lat = _component_effective_profile(
                                    comps[cid], time_sec, faults, tick_comp_load[cid] / dt_sec
                                )
                                comps[cid].total_requests += comp_reqs
                                comps[cid].peak_rps = max(comps[cid].peak_rps, tick_comp_load[cid] / dt_sec)
                                comps[cid].latency_sum_ms += c_lat * comp_reqs
                                comps[cid].total_errors += int(round(comp_reqs * c_err))
                                step_fail_prob = 1.0 - (1.0 - step_fail_prob) * ((1.0 - c_err) ** max(1, int(call_mult)))
                    else:
                        for node in nodes:
                            if not isinstance(node, dict):
                                continue
                            params = node.get("params") or {}
                            comp_ref = node.get("component_uid")
                            if comp_ref:
                                resolved_cids = _resolve_target_ids([str(comp_ref)], comps, fallback_to_first=False)
                                if resolved_cids:
                                    cid = resolved_cids[0]
                                    tracker.bound_components.add(cid)
                                    tick_comp_load[cid] += exec_count
                                    c_err, c_lat = _component_effective_profile(
                                        comps[cid], time_sec, faults, tick_comp_load[cid] / dt_sec
                                    )
                                    comps[cid].total_requests += exec_count
                                    comps[cid].peak_rps = max(comps[cid].peak_rps, tick_comp_load[cid] / dt_sec)
                                    comps[cid].latency_sum_ms += c_lat * exec_count
                                    comps[cid].total_errors += int(round(exec_count * c_err))
                                    step_lat_sum += c_lat
                                    step_fail_prob = 1.0 - (1.0 - step_fail_prob) * (1.0 - c_err)
                            elif node.get("block_type") in {"business_step", "component_call"}:
                                step_lat_sum += float(params.get("expected_latency_ms", 120.0))

                    if step_lat_sum <= 0.0:
                        step_lat_sum = 100.0
                    compensated = exec_count if graph_compensated else int(round(exec_count * step_fail_prob))
                    completed = exec_count - compensated
                    tracker.executions += exec_count
                    tracker.completed += completed
                    tracker.compensated += compensated
                    tracker.duration_sum_ms += step_lat_sum * exec_count
                    if not graph_sla_breached and (tracker.sla_target_ms is None or step_lat_sum <= tracker.sla_target_ms):
                        tracker.sla_met_count += completed

        tick_pheromones: dict[str, float] = {}
        tick_a2a_emitters: list[dict[str, Any]] = []
        if mas_runtime is not None:

            def _record_mas_load(
                comp_ref: str,
                requests: int,
                _load: dict[str, int] = tick_comp_load,
                _t: float = time_sec,
            ) -> tuple[float, float]:
                cid = comp_ref if comp_ref in comps else uid_to_comp_id.get(comp_ref)
                if cid is None or cid not in comps:
                    return 0.0, 25.0
                if requests > 0:
                    _load[cid] += requests
                err_p, lat_m = _component_effective_profile(
                    comps[cid], _t, faults, _load[cid] / dt_sec
                )
                if requests > 0:
                    comps[cid].total_requests += requests
                    comps[cid].peak_rps = max(comps[cid].peak_rps, _load[cid] / dt_sec)
                    comps[cid].latency_sum_ms += lat_m * requests
                    comps[cid].total_errors += int(round(requests * err_p))
                return err_p, lat_m

            tick_pheromones, tick_a2a_emitters = mas_runtime.step_tick(
                tick=tick,
                time_sec=time_sec,
                record_component_load=_record_mas_load,
            )
            if tick_a2a_emitters:
                last_a2a_emitters = tick_a2a_emitters

        tick_component_metrics: dict[str, dict[str, float]] = {}
        for cid, st in comps.items():
            prev_req, prev_err, prev_lat = tick_start_comp[cid]
            d_req = st.total_requests - prev_req
            if d_req > 0:
                d_err = st.total_errors - prev_err
                d_lat = st.latency_sum_ms - prev_lat
                tick_component_metrics[cid] = {
                    "rps": round(d_req / dt_sec, 2),
                    "latency_ms": round(d_lat / d_req, 2),
                    "error_rate_pct": round((d_err / d_req) * 100.0, 2),
                    "requests": float(d_req),
                    "errors": float(d_err),
                }

        frames.append(
            BehavioralTickFrame(
                tick=tick,
                time_sec=time_sec,
                total_emitted=tick_emitted,
                total_succeeded=tick_succeeded,
                total_failed=tick_failed,
                total_circuit_blocked=tick_cb_blocked,
                total_abandoned=tick_abandoned,
                actor_states=tick_actor_states,
                component_metrics=tick_component_metrics,
                pheromone_intensities=tick_pheromones,
                a2a_emitters=tuple(tick_a2a_emitters),
            )
        )

    actor_summaries: list[ActorRunSummary] = []
    for rt in runtimes:
        is_human = rt.archetype == "human"
        actor_summaries.append(
            ActorRunSummary(
                actor_id=rt.actor_id,
                actor_key=rt.actor_key,
                name=rt.name,
                archetype=rt.archetype,
                instance_count=rt.instance_count,
                internal_execution_strategy=rt.internal_strategy,
                total_emitted=rt.total_emitted,
                total_succeeded=rt.total_succeeded,
                total_failed=rt.total_failed,
                total_retried=rt.total_retried,
                total_circuit_blocked=rt.total_circuit_blocked,
                total_fallback_routed=rt.total_fallback_routed,
                total_dead_letter=rt.total_dead_letter,
                total_abandoned=rt.total_abandoned,
                has_frustration=is_human,
                avg_frustration=(
                    round(rt.frustration_sum / max(1, rt.frustration_ticks), 4) if is_human else None
                ),
                max_frustration=round(rt.max_frustration, 4) if is_human else None,
                circuit_breaker_enabled=bool(rt.cb and rt.cb.enabled),
                circuit_breaker_trips=rt.cb.trips if rt.cb else 0,
                circuit_breaker_recoveries=rt.cb.recoveries if rt.cb else 0,
                final_circuit_state=rt.cb.state if rt.cb else "disabled",
                llm_calls=rt.llm_calls,
                tool_calls=rt.tool_calls,
                tokens_consumed=rt.tokens_consumed,
                budget_exhausted_tasks=rt.budget_exhausted_tasks,
                final_state_distribution=rt.last_states,
            )
        )

    biz_summaries: list[BusinessProcessSummary] = []
    for tr in biz_trackers.values():
        biz_summaries.append(
            BusinessProcessSummary(
                flow_id=tr.flow_id,
                flow_key=tr.flow_key,
                name=tr.name,
                sla_target_ms=tr.sla_target_ms,
                executions=tr.executions,
                completed=tr.completed,
                compensated=tr.compensated,
                sla_met_count=tr.sla_met_count,
                sla_met_pct=round((tr.sla_met_count / tr.executions) * 100.0, 2) if tr.executions > 0 else None,
                avg_duration_ms=round(tr.duration_sum_ms / tr.executions, 2) if tr.executions > 0 else None,
                bound_components=tuple(sorted(tr.bound_components)),
            )
        )

    comp_summaries: list[ComponentRunSummary] = []
    for cid in sorted(comps.keys()):
        st = comps[cid]
        if st.total_requests == 0:
            # ADR-006: Honest NO DATA — never emit fake 0% error/latency for untouched components
            comp_summaries.append(
                ComponentRunSummary(
                    component_id=st.component_id,
                    component_uid=st.component_uid,
                    name=st.name,
                    data_presence="NOT_APPLICABLE",
                    total_requests=0,
                    total_errors=0,
                    peak_rps=None,
                    avg_latency_ms=None,
                    error_rate_pct=None,
                )
            )
        else:
            comp_summaries.append(
                ComponentRunSummary(
                    component_id=st.component_id,
                    component_uid=st.component_uid,
                    name=st.name,
                    data_presence="OBSERVED",
                    total_requests=st.total_requests,
                    total_errors=st.total_errors,
                    peak_rps=round(st.peak_rps, 2),
                    avg_latency_ms=round(st.latency_sum_ms / st.total_requests, 2),
                    error_rate_pct=round((st.total_errors / st.total_requests) * 100.0, 2),
                )
            )

    mas_summary_dict: dict[str, Any] | None = None
    pheromone_overlay: dict[str, float] = {}
    if mas_runtime is not None:
        mas_sum = mas_runtime.build_summary()
        mas_summary_dict = mas_sum.model_dump(mode="json")
        if mas_sum.pheromone_field is not None:
            pheromone_overlay = dict(mas_sum.pheromone_field.peak_intensity_by_component)
        if not mas_sum.all_invariants_ok:
            conservation_ok = False

    summary = {
        "total_actors": len(actor_summaries),
        "total_emitted": sum(a.total_emitted for a in actor_summaries),
        "total_succeeded": sum(a.total_succeeded for a in actor_summaries),
        "total_failed": sum(a.total_failed for a in actor_summaries),
        "total_circuit_blocked": sum(a.total_circuit_blocked for a in actor_summaries),
        "total_abandoned": sum(a.total_abandoned for a in actor_summaries),
        "total_tokens_consumed": sum(a.tokens_consumed for a in actor_summaries)
        + (int(mas_summary_dict["hierarchy"]["total_tokens_consumed"]) if (mas_summary_dict and mas_summary_dict.get("hierarchy")) else 0),
        "mas_all_invariants_ok": mas_summary_dict["all_invariants_ok"] if mas_summary_dict is not None else True,
        "request_conservation_ok": conservation_ok,
        "base_snapshot_immutable": True,
    }

    digest_payload = {
        "model_digest": model_digest,
        "manifest_digest": manifest_digest,
        "summary": summary,
        "actor_summaries": [a.model_dump(mode="json") for a in actor_summaries],
        "business_process_summaries": [b.model_dump(mode="json") for b in biz_summaries],
        "component_summaries": [c.model_dump(mode="json") for c in comp_summaries],
        "mas_summary": mas_summary_dict,
    }
    result_digest = _sha256_json(digest_payload)
    wall_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    return BehavioralSimulationResult(
        execution_id=str(uuid4()),
        mode="behavioral_actor",
        model_digest=model_digest,
        manifest_digest=manifest_digest,
        result_digest=result_digest,
        duration_sec=duration_sec,
        dt_sec=dt_sec,
        seed=seed,
        wall_time_ms=wall_ms,
        request_conservation_ok=conservation_ok,
        base_snapshot_immutable=True,
        manifest=manifest,
        summary=summary,
        actor_summaries=tuple(actor_summaries),
        business_process_summaries=tuple(biz_summaries),
        component_summaries=tuple(comp_summaries),
        mas_summary=mas_summary_dict,
        pheromone_overlay=pheromone_overlay,
        a2a_emitters=tuple(last_a2a_emitters),
        frames=tuple(frames),
    )


def run_experiment_c_ai_swarm(*, seed: int = 42, duration_sec: int = 120) -> dict[str, Any]:
    """Run ADR-016 Section 7 Experiment C: Variant C1 (Naive Swarm) vs Variant C2 (Stigmergic Guardrails)."""
    from app.domain.behavioral_libraries import BUILTIN_ACTORS, BUILTIN_BEHAVIOR_FLOWS, BUILTIN_SIGNALS

    model = build_experiment_c_model()
    c1_mas, c2_mas, fault_windows = build_experiment_c_topologies()

    bindings = [
        {
            "actor": BUILTIN_ACTORS["builtin_ai_coordinator"],
            "instance_count": 1,
            "target_component_ids": ["llm_gateway"],
            "enabled": True,
        },
        {
            "actor": BUILTIN_ACTORS["builtin_ai_worker"],
            "instance_count": 12,
            "target_component_ids": ["tool_a", "tool_b"],
            "enabled": True,
        },
    ]

    res_c1 = run_behavioral_simulation(
        model=model,
        resolved_bindings=bindings,
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=duration_sec,
        dt_sec=1.0,
        seed=seed,
        fault_windows=fault_windows,
        mas_topology=c1_mas,
    )
    res_c2 = run_behavioral_simulation(
        model=model,
        resolved_bindings=bindings,
        signals_by_key=BUILTIN_SIGNALS,
        flows_by_key=BUILTIN_BEHAVIOR_FLOWS,
        duration_sec=duration_sec,
        dt_sec=1.0,
        seed=seed,
        fault_windows=fault_windows,
        mas_topology=c2_mas,
    )

    c1_mas_sum = res_c1.mas_summary or {}
    c2_mas_sum = res_c2.mas_summary or {}
    c1_h = c1_mas_sum.get("hierarchy") or {}
    c2_h = c2_mas_sum.get("hierarchy") or {}
    c1_bb = (c1_mas_sum.get("blackboards") or [{}])[0]
    c2_bb = (c2_mas_sum.get("blackboards") or [{}])[0]
    c1_mem = (c1_mas_sum.get("shared_memories") or [{}])[0]
    c2_mem = (c2_mas_sum.get("shared_memories") or [{}])[0]

    comparison = {
        "call_amplification_c1": c1_h.get("call_amplification_factor", 0.0),
        "call_amplification_c2": c2_h.get("call_amplification_factor", 0.0),
        "llm_429_rate_pct_c1": c1_h.get("llm_429_rate_pct", 0.0),
        "llm_429_rate_pct_c2": c2_h.get("llm_429_rate_pct", 0.0),
        "polling_overhead_rps_c1": c1_bb.get("polling_overhead_rps", 0.0),
        "polling_overhead_rps_c2": c2_bb.get("polling_overhead_rps", 0.0),
        "lock_contention_pct_c1": c1_bb.get("lock_contention_rate_pct", 0.0),
        "lock_contention_pct_c2": c2_bb.get("lock_contention_rate_pct", 0.0),
        "tool_b_share_during_fault_pct_c1": c1_h.get("tool_b_share_during_fault_pct", 0.0),
        "tool_b_share_during_fault_pct_c2": c2_h.get("tool_b_share_during_fault_pct", 0.0),
        "final_poisoned_ratio_c1": c1_mem.get("final_poisoned_ratio", 0.0),
        "final_poisoned_ratio_c2": c2_mem.get("final_poisoned_ratio", 0.0),
        "post_incident_success_pct_c1": c1_h.get("post_incident_success_rate_pct", 0.0),
        "post_incident_success_pct_c2": c2_h.get("post_incident_success_rate_pct", 0.0),
        "wall_time_total_ms": round(res_c1.wall_time_ms + res_c2.wall_time_ms, 2),
        "all_invariants_ok": bool(
            res_c1.request_conservation_ok
            and res_c2.request_conservation_ok
            and c1_mas_sum.get("all_invariants_ok", False)
            and c2_mas_sum.get("all_invariants_ok", False)
        ),
    }

    return {
        "experiment": "experiment_c_ai_swarm_cascade",
        "seed": seed,
        "duration_sec": duration_sec,
        "model": model.model_dump(mode="json"),
        "c1_naive": res_c1.model_dump(mode="json"),
        "c2_guarded": res_c2.model_dump(mode="json"),
        "comparison": comparison,
    }
