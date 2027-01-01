"""ADR-016 Phase 3: Minimal Verifiable MVP for 5 Multi-Agent System (MAS) Mechanisms + Experiment C.

All 5 mechanisms run inside the deterministic discrete-time tick loop (`dt_sec`), zero external dependencies,
O(active_agents + channels + active_pheromones) per tick (< 250 ms for 120 s), with hard conservation invariants:
1. Blackboard (`BlackboardSpec`): tasks_posted == tasks_completed + tasks_failed + tasks_open + tasks_claimed
2. Digital Pheromones (`PheromoneFieldSpec`): exact half-life decay I(t+dt) = min(I_max, I(t)*2^(-dt/T½) + ΔI)
3. A2A Messaging (`A2AChannelSpec`): msg_sent == msg_delivered + msg_dropped + msg_in_flight + msg_loop_terminated
4. Shared Memory (`SharedMemorySpec`): reads + writes load backing component; zero poisoned decisions when clean
5. Hierarchical Orchestration (`OrchestrationHierarchySpec`): strict DAG validation (cycles -> HTTP 422) and
   root_submitted == root_completed + root_failed + root_budget_exhausted + root_in_progress.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Callable, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Model
from app.domain.sim_engine.behavioral.models import FaultWindowSpec
from app.domain.sim_engine.playground.prng import DeterministicPRNG, derive_seed

MAX_PHEROMONE_CHANNELS = 8


# ---------------------------------------------------------------------------
# 1. Strict Declarative Contracts (Pydantic v2)
# ---------------------------------------------------------------------------


class BlackboardSpec(FrozenStrictModel):
    id: str = Field(default="default_blackboard", min_length=1, max_length=64)
    backing_component_uid: str = Field(min_length=1, max_length=80)
    access_mode: Literal["event_driven", "polling"] = "event_driven"
    poll_interval_sec: float = Field(default=1.0, ge=0.25, le=60.0)
    lock_concurrency_slots: int = Field(default=4, ge=1, le=1000)
    claim_lease_sec: float = Field(default=10.0, ge=1.0, le=600.0)


class PheromoneChannelSpec(FrozenStrictModel):
    channel_key: str = Field(min_length=1, max_length=64)
    polarity: Literal["repulsive", "attractive"] = "repulsive"
    half_life_sec: float = Field(default=10.0, ge=0.5, le=3600.0)
    deposit_per_event: float = Field(default=0.25, ge=0.01, le=1.0)
    max_intensity: float = Field(default=1.0, ge=0.1, le=10.0)
    coupling_weight: float = Field(default=0.8, ge=0.0, le=1.0)


class PheromoneFieldSpec(FrozenStrictModel):
    enabled: bool = True
    channels: tuple[PheromoneChannelSpec, ...] = ()

    @model_validator(mode="after")
    def validate_channels(self) -> "PheromoneFieldSpec":
        if len(self.channels) > MAX_PHEROMONE_CHANNELS:
            raise ValueError(f"PheromoneFieldSpec exceeds max_channels={MAX_PHEROMONE_CHANNELS}")
        keys = [c.channel_key for c in self.channels]
        if len(keys) != len(set(keys)):
            raise ValueError("Duplicate pheromone channel_key in PheromoneFieldSpec")
        return self


class A2AChannelSpec(FrozenStrictModel):
    id: str = Field(default="a2a_default", min_length=1, max_length=64)
    source_actor_id: str = Field(min_length=1, max_length=80)
    target_actor_ids: tuple[str, ...] = Field(min_length=1, max_length=32)
    mode: Literal["direct", "broadcast", "pubsub", "handoff"] = "direct"
    broker_component_uid: str | None = Field(default=None, max_length=80)
    avg_payload_tokens: int = Field(default=320, ge=16, le=64_000)
    base_transfer_ms: float = Field(default=40.0, ge=1.0, le=30_000.0)
    max_hops: int = Field(default=6, ge=1, le=32)
    drop_on_broker_down: bool = True
    ping_pong_probability: float = Field(default=0.0, ge=0.0, le=1.0)


class MemoryPoisoningWindow(FrozenStrictModel):
    start_sec: float = Field(ge=0.0, le=3600.0)
    end_sec: float = Field(gt=0.0, le=3600.0)
    poisoned_ratio: float = Field(default=0.25, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_window(self) -> "MemoryPoisoningWindow":
        if self.end_sec <= self.start_sec:
            raise ValueError("MemoryPoisoningWindow end_sec must exceed start_sec")
        return self


class SharedMemorySpec(FrozenStrictModel):
    id: str = Field(default="default_shared_memory", min_length=1, max_length=64)
    backing_component_uid: str = Field(min_length=1, max_length=80)
    memory_kind: Literal["vector_rag", "kv_context", "episodic_log"] = "vector_rag"
    capacity_entries: int = Field(default=10_000, ge=10, le=10_000_000)
    base_retrieval_ms: float = Field(default=35.0, ge=1.0, le=10_000.0)
    cache_hit_ratio: float = Field(default=0.45, ge=0.0, le=1.0)
    ttl_sec: float = Field(default=60.0, ge=1.0, le=86_400.0)
    write_rate_per_turn: float = Field(default=0.35, ge=0.0, le=1.0)
    initial_poisoned_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    poisoning_windows: tuple[MemoryPoisoningWindow, ...] = ()


class DelegationEdge(FrozenStrictModel):
    parent_actor_id: str = Field(min_length=1, max_length=80)
    child_actor_id: str = Field(min_length=1, max_length=80)
    fan_out_count: int = Field(default=3, ge=1, le=64)
    join_policy: Literal["all", "quorum", "first_success"] = "all"
    quorum_k: int | None = Field(default=None, ge=1, le=64)
    parent_retry_max: int = Field(default=1, ge=0, le=10)
    worker_retry_max: int = Field(default=1, ge=0, le=10)
    task_timeout_sec: float = Field(default=15.0, ge=1.0, le=600.0)
    blackboard_id: str | None = Field(default=None, max_length=64)
    a2a_channel_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_edge(self) -> "DelegationEdge":
        if self.parent_actor_id == self.child_actor_id:
            raise ValueError(f"Self-delegation cycle detected on actor '{self.parent_actor_id}'")
        if self.join_policy == "quorum" and self.quorum_k is not None and self.quorum_k > self.fan_out_count:
            raise ValueError("quorum_k cannot exceed fan_out_count")
        return self


def validate_delegation_dag(edges: tuple[DelegationEdge, ...]) -> None:
    """Reject any cycle in hierarchical orchestration edges (Kahn topological sort -> HTTP 422)."""
    adj: dict[str, list[str]] = defaultdict(list)
    indeg: dict[str, int] = defaultdict(int)
    nodes: set[str] = set()
    for e in edges:
        nodes.add(e.parent_actor_id)
        nodes.add(e.child_actor_id)
        adj[e.parent_actor_id].append(e.child_actor_id)
        indeg[e.child_actor_id] += 1
        indeg.setdefault(e.parent_actor_id, 0)
    q = deque([n for n in nodes if indeg[n] == 0])
    visited = 0
    while q:
        u = q.popleft()
        visited += 1
        for v in adj[u]:
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    if visited != len(nodes):
        raise ValueError("OrchestrationHierarchySpec delegation graph contains a cycle; DAG required")


class OrchestrationHierarchySpec(FrozenStrictModel):
    edges: tuple[DelegationEdge, ...] = ()
    root_tasks_per_sec: float = Field(default=1.0, ge=0.05, le=1000.0)
    worker_count: int = Field(default=12, ge=1, le=500)
    llm_gateway_component_uid: str | None = Field(default=None, max_length=80)
    llm_rpm_limit: int = Field(default=120, ge=1, le=1_000_000)
    llm_tpm_limit: int = Field(default=180_000, ge=100, le=1_000_000_000)
    tokens_per_llm_turn: int = Field(default=2200, ge=64, le=200_000)
    max_tokens_per_root_task: int = Field(default=64_000, ge=256, le=2_000_000)
    tool_component_ids: tuple[str, ...] = ()
    tool_circuit_breaker_enabled: bool = False
    tool_cb_failure_threshold_pct: float = Field(default=50.0, ge=1.0, le=100.0)
    tool_cb_open_duration_sec: float = Field(default=10.0, ge=1.0, le=600.0)

    @model_validator(mode="after")
    def validate_dag(self) -> "OrchestrationHierarchySpec":
        validate_delegation_dag(self.edges)
        return self


class MasTopologySpec(FrozenStrictModel):
    blackboards: tuple[BlackboardSpec, ...] = ()
    pheromone_field: PheromoneFieldSpec | None = None
    a2a_channels: tuple[A2AChannelSpec, ...] = ()
    shared_memories: tuple[SharedMemorySpec, ...] = ()
    hierarchy: OrchestrationHierarchySpec | None = None

    @model_validator(mode="after")
    def validate_edge_bindings(self) -> "MasTopologySpec":
        if self.hierarchy is None:
            return self
        bb_ids = {b.id for b in self.blackboards}
        a2a_ids = {c.id for c in self.a2a_channels}
        for edge in self.hierarchy.edges:
            if edge.blackboard_id is not None and edge.blackboard_id not in bb_ids:
                raise ValueError(
                    f"DelegationEdge ({edge.parent_actor_id}->{edge.child_actor_id}) references unknown blackboard_id '{edge.blackboard_id}'"
                )
            if edge.a2a_channel_id is not None and edge.a2a_channel_id not in a2a_ids:
                raise ValueError(
                    f"DelegationEdge ({edge.parent_actor_id}->{edge.child_actor_id}) references unknown a2a_channel_id '{edge.a2a_channel_id}'"
                )
        return self


# ---------------------------------------------------------------------------
# 2. Output Summary Models
# ---------------------------------------------------------------------------


class BlackboardRunSummary(FrozenStrictModel):
    id: str
    backing_component_uid: str
    access_mode: Literal["event_driven", "polling"]
    tasks_posted: int
    tasks_completed: int
    tasks_failed: int
    tasks_open: int
    tasks_claimed: int
    backlog_depth: int
    max_backlog_depth: int
    claim_attempts: int
    claim_conflicts_409: int
    lock_contention_rate_pct: float
    polling_reads: int
    polling_overhead_rps: float
    stale_reclaim_count: int
    conservation_ok: bool


class PheromoneFieldRunSummary(FrozenStrictModel):
    enabled: bool
    channel_keys: tuple[str, ...]
    peak_intensity_by_component: dict[str, float]
    final_intensity_by_component: dict[str, float]
    total_deposits: int
    herding_oscillation_count: int
    bounds_ok: bool


class A2AChannelRunSummary(FrozenStrictModel):
    id: str
    mode: Literal["direct", "broadcast", "pubsub", "handoff"]
    broker_component_uid: str | None
    msg_sent: int
    msg_delivered: int
    msg_dropped: int
    msg_in_flight: int
    msg_loop_terminated: int
    a2a_amplification_ratio: float
    broker_queue_depth: int
    a2a_tokens_transferred: int
    conservation_ok: bool


class SharedMemoryRunSummary(FrozenStrictModel):
    id: str
    backing_component_uid: str
    memory_kind: Literal["vector_rag", "kv_context", "episodic_log"]
    ttl_sec: float
    total_reads: int
    total_writes: int
    cache_hits: int
    poisoned_reads: int
    poisoned_decisions: int
    avg_retrieval_ms: float
    peak_poisoned_ratio: float
    final_poisoned_ratio: float


class HierarchyRunSummary(FrozenStrictModel):
    root_submitted: int
    root_completed: int
    root_failed: int
    root_budget_exhausted: int
    root_in_progress: int
    total_worker_calls: int
    total_tool_calls: int
    tool_calls_by_component: dict[str, int]
    tool_b_share_during_fault_pct: float | None = None
    call_amplification_factor: float
    total_llm_calls: int
    llm_429_count: int
    llm_429_rate_pct: float
    total_tokens_consumed: int
    coordinator_queue_p95_ms: float
    post_incident_success_rate_pct: float | None = None
    conservation_ok: bool


class MasRunSummary(FrozenStrictModel):
    blackboards: tuple[BlackboardRunSummary, ...] = ()
    pheromone_field: PheromoneFieldRunSummary | None = None
    a2a_channels: tuple[A2AChannelRunSummary, ...] = ()
    shared_memories: tuple[SharedMemoryRunSummary, ...] = ()
    hierarchy: HierarchyRunSummary | None = None
    all_invariants_ok: bool = True


# ---------------------------------------------------------------------------
# 3. Deterministic Runtime Implementations
# ---------------------------------------------------------------------------


@dataclass
class _ClaimedTask:
    task_id: int
    claimed_at_sec: float
    due_finish_sec: float
    will_succeed: bool
    stale_abandon: bool = False


class BlackboardRuntime:
    """Exact conservation Blackboard runtime with polling overhead, lock slots, and claim lease reclamation."""

    def __init__(self, spec: BlackboardSpec) -> None:
        self.spec = spec
        self.next_task_id = 1
        self.open_tasks: deque[int] = deque()
        self.claimed_tasks: list[_ClaimedTask] = []
        self.tasks_posted = 0
        self.tasks_completed = 0
        self.tasks_failed = 0
        self.max_backlog_depth = 0
        self.claim_attempts = 0
        self.claim_conflicts_409 = 0
        self.polling_reads = 0
        self.stale_reclaim_count = 0

    def post_tasks(self, count: int) -> int:
        if count <= 0:
            return 0
        for _ in range(count):
            self.open_tasks.append(self.next_task_id)
            self.next_task_id += 1
        self.tasks_posted += count
        self.max_backlog_depth = max(self.max_backlog_depth, len(self.open_tasks))
        return count

    def poll_if_applicable(self, time_sec: float, dt_sec: float, idle_workers: int) -> int:
        if self.spec.access_mode != "polling" or idle_workers <= 0:
            return 0
        interval = max(dt_sec, self.spec.poll_interval_sec)
        tick_idx = int(round(time_sec / dt_sec))
        every_ticks = max(1, int(round(interval / dt_sec)))
        if tick_idx % every_ticks != 0:
            return 0
        self.polling_reads += idle_workers
        return idle_workers

    def reclaim_stale_claims(self, time_sec: float) -> int:
        reclaimed = 0
        still_claimed: list[_ClaimedTask] = []
        for task in self.claimed_tasks:
            if time_sec - task.claimed_at_sec >= self.spec.claim_lease_sec:
                self.open_tasks.append(task.task_id)
                reclaimed += 1
            else:
                still_claimed.append(task)
        self.claimed_tasks = still_claimed
        self.stale_reclaim_count += reclaimed
        self.max_backlog_depth = max(self.max_backlog_depth, len(self.open_tasks))
        return reclaimed

    def attempt_claims(
        self,
        time_sec: float,
        worker_attempts: int,
        *,
        exec_duration_sec: float,
        success_prob: float,
        rng: DeterministicPRNG,
        stale_prob: float = 0.0,
    ) -> tuple[int, int]:
        """Returns (claimed_count, conflict_409_count)."""
        if worker_attempts <= 0 or not self.open_tasks:
            return 0, 0
        self.claim_attempts += worker_attempts
        available_slots = min(self.spec.lock_concurrency_slots, len(self.open_tasks))
        granted = min(worker_attempts, available_slots)
        conflicts = max(0, worker_attempts - self.spec.lock_concurrency_slots)
        self.claim_conflicts_409 += conflicts
        for _ in range(granted):
            tid = self.open_tasks.popleft()
            is_stale = rng.next_float() < stale_prob
            self.claimed_tasks.append(
                _ClaimedTask(
                    task_id=tid,
                    claimed_at_sec=time_sec,
                    due_finish_sec=time_sec + (self.spec.claim_lease_sec + 5.0 if is_stale else exec_duration_sec),
                    will_succeed=rng.next_float() < success_prob,
                    stale_abandon=is_stale,
                )
            )
        return granted, conflicts

    def complete_due_tasks(self, time_sec: float) -> tuple[int, int]:
        done_ok = 0
        done_fail = 0
        remaining: list[_ClaimedTask] = []
        for task in self.claimed_tasks:
            if not task.stale_abandon and time_sec >= task.due_finish_sec:
                if task.will_succeed:
                    self.tasks_completed += 1
                    done_ok += 1
                else:
                    self.tasks_failed += 1
                    done_fail += 1
            else:
                remaining.append(task)
        self.claimed_tasks = remaining
        return done_ok, done_fail

    def summary(self, duration_sec: float) -> BlackboardRunSummary:
        t_open = len(self.open_tasks)
        t_claimed = len(self.claimed_tasks)
        conserved = self.tasks_posted == (self.tasks_completed + self.tasks_failed + t_open + t_claimed)
        contention = (
            round((self.claim_conflicts_409 / self.claim_attempts) * 100.0, 2) if self.claim_attempts > 0 else 0.0
        )
        return BlackboardRunSummary(
            id=self.spec.id,
            backing_component_uid=self.spec.backing_component_uid,
            access_mode=self.spec.access_mode,
            tasks_posted=self.tasks_posted,
            tasks_completed=self.tasks_completed,
            tasks_failed=self.tasks_failed,
            tasks_open=t_open,
            tasks_claimed=t_claimed,
            backlog_depth=t_open,
            max_backlog_depth=self.max_backlog_depth,
            claim_attempts=self.claim_attempts,
            claim_conflicts_409=self.claim_conflicts_409,
            lock_contention_rate_pct=contention,
            polling_reads=self.polling_reads,
            polling_overhead_rps=round(self.polling_reads / max(1.0, duration_sec), 3),
            stale_reclaim_count=self.stale_reclaim_count,
            conservation_ok=conserved,
        )


class PheromoneFieldRuntime:
    """Exact exponential half-life digital pheromone field with stigmergic routing weights."""

    def __init__(self, spec: PheromoneFieldSpec) -> None:
        self.spec = spec
        self.channels_by_key: dict[str, PheromoneChannelSpec] = {c.channel_key: c for c in spec.channels}
        # intensities[channel_key][entity_id] -> float in [0, max_intensity]
        self.intensities: dict[str, dict[str, float]] = {c.channel_key: {} for c in spec.channels}
        self.peak_by_entity: dict[str, float] = {}
        self.total_deposits = 0
        self.bounds_ok = True
        self._last_dominant_tool: str | None = None
        self.herding_oscillation_count = 0

    def decay_step(self, dt_sec: float) -> None:
        if not self.spec.enabled:
            return
        for ch_key, ch in self.channels_by_key.items():
            factor = math.pow(2.0, -dt_sec / ch.half_life_sec)
            cmap = self.intensities[ch_key]
            for eid in list(cmap.keys()):
                next_val = cmap[eid] * factor
                if next_val < 1e-12:
                    next_val = 0.0
                if next_val < -1e-9 or next_val > ch.max_intensity + 1e-9:
                    self.bounds_ok = False
                cmap[eid] = max(0.0, min(ch.max_intensity, next_val))

    def deposit(self, channel_key: str, entity_id: str, events: int = 1) -> float:
        if not self.spec.enabled or events <= 0:
            return 0.0
        ch = self.channels_by_key.get(channel_key)
        if ch is None:
            return 0.0
        prev = self.intensities[channel_key].get(entity_id, 0.0)
        delta = ch.deposit_per_event * events
        updated = min(ch.max_intensity, max(0.0, prev + delta))
        self.intensities[channel_key][entity_id] = updated
        self.total_deposits += events
        self._update_peak(entity_id)
        return updated

    def _update_peak(self, entity_id: str) -> None:
        agg = self.aggregate_entity_intensity(entity_id)
        if agg > self.peak_by_entity.get(entity_id, 0.0):
            self.peak_by_entity[entity_id] = agg

    def aggregate_entity_intensity(self, entity_id: str) -> float:
        if not self.spec.enabled:
            return 0.0
        vals = [self.intensities[ch_key].get(entity_id, 0.0) for ch_key in self.channels_by_key]
        return round(min(1.0, max(vals) if vals else 0.0), 6)

    def effective_weights(self, candidate_ids: list[str], base_weights: dict[str, float] | None = None) -> dict[str, float]:
        """Compute stigmergic routing weights: w_eff(c) = w_base(c) * max(0.05, 1 - α_rep*I_rep) * (1 + α_att*I_att)."""
        out: dict[str, float] = {}
        for cid in candidate_ids:
            w = float((base_weights or {}).get(cid, 1.0))
            if self.spec.enabled:
                rep_term = 0.0
                att_term = 0.0
                for ch_key, ch in self.channels_by_key.items():
                    if ch.coupling_weight <= 0.0:
                        continue
                    intensity = self.intensities[ch_key].get(cid, 0.0)
                    if ch.polarity == "repulsive":
                        rep_term += ch.coupling_weight * intensity
                    else:
                        att_term += ch.coupling_weight * intensity
                w = w * max(0.05, 1.0 - rep_term) * (1.0 + att_term)
            out[cid] = w
        return out

    def track_herding(self, tool_counts_this_tick: dict[str, int]) -> None:
        if len(tool_counts_this_tick) < 2:
            return
        total = sum(tool_counts_this_tick.values())
        if total <= 0:
            return
        dominant = max(tool_counts_this_tick.items(), key=lambda kv: kv[1])[0]
        if self._last_dominant_tool is not None and dominant != self._last_dominant_tool:
            self.herding_oscillation_count += 1
        self._last_dominant_tool = dominant

    def snapshot_intensities(self) -> dict[str, float]:
        entities: set[str] = set()
        for cmap in self.intensities.values():
            entities.update(cmap.keys())
        return {eid: self.aggregate_entity_intensity(eid) for eid in sorted(entities)}

    def summary(self) -> PheromoneFieldRunSummary:
        final_map = self.snapshot_intensities()
        return PheromoneFieldRunSummary(
            enabled=self.spec.enabled,
            channel_keys=tuple(self.channels_by_key.keys()),
            peak_intensity_by_component={k: round(v, 4) for k, v in sorted(self.peak_by_entity.items())},
            final_intensity_by_component={k: round(v, 4) for k, v in sorted(final_map.items())},
            total_deposits=self.total_deposits,
            herding_oscillation_count=self.herding_oscillation_count,
            bounds_ok=self.bounds_ok,
        )


@dataclass
class _InFlightA2AMessage:
    deliver_tick: int
    hop_count: int
    target_id: str


class A2AChannelRuntime:
    """Exact conservation Agent-to-Agent messaging runtime with broker fault handling and loop termination."""

    def __init__(self, spec: A2AChannelSpec) -> None:
        self.spec = spec
        self.in_flight: list[_InFlightA2AMessage] = []
        self.msg_sent = 0
        self.msg_delivered = 0
        self.msg_dropped = 0
        self.msg_loop_terminated = 0
        self.a2a_tokens_transferred = 0
        self.root_origin_count = 0

    def send_batch(
        self,
        *,
        tick: int,
        dt_sec: float,
        count: int,
        broker_error_prob: float,
        rng: DeterministicPRNG,
        hop_count: int = 1,
        is_root_origin: bool = True,
    ) -> int:
        if count <= 0:
            return 0
        if is_root_origin:
            self.root_origin_count += count

        fan = len(self.spec.target_actor_ids) if self.spec.mode in {"broadcast", "pubsub"} else 1
        total_msgs = count * fan
        self.msg_sent += total_msgs
        self.a2a_tokens_transferred += total_msgs * self.spec.avg_payload_tokens

        if hop_count > self.spec.max_hops:
            self.msg_loop_terminated += total_msgs
            return total_msgs

        delay_ticks = max(1, int(math.ceil(self.spec.base_transfer_ms / max(1.0, dt_sec * 1000.0))))
        for i in range(total_msgs):
            if self.spec.drop_on_broker_down and broker_error_prob > 0.0 and rng.next_float() < broker_error_prob:
                self.msg_dropped += 1
            else:
                tgt = self.spec.target_actor_ids[i % len(self.spec.target_actor_ids)]
                self.in_flight.append(
                    _InFlightA2AMessage(deliver_tick=tick + delay_ticks, hop_count=hop_count, target_id=tgt)
                )
        return total_msgs

    def deliver_due(
        self,
        *,
        tick: int,
        dt_sec: float,
        broker_error_prob: float,
        rng: DeterministicPRNG,
    ) -> int:
        delivered_now = 0
        remaining: list[_InFlightA2AMessage] = []
        ping_pong_batches: dict[int, int] = defaultdict(int)
        for msg in self.in_flight:
            if tick >= msg.deliver_tick:
                self.msg_delivered += 1
                delivered_now += 1
                if self.spec.ping_pong_probability > 0.0 and rng.next_float() < self.spec.ping_pong_probability:
                    ping_pong_batches[msg.hop_count + 1] += 1
            else:
                remaining.append(msg)
        self.in_flight = remaining
        for next_hop, cnt in ping_pong_batches.items():
            self.send_batch(
                tick=tick,
                dt_sec=dt_sec,
                count=cnt,
                broker_error_prob=broker_error_prob,
                rng=rng,
                hop_count=next_hop,
                is_root_origin=False,
            )
        return delivered_now

    def summary(self) -> A2AChannelRunSummary:
        in_flight_cnt = len(self.in_flight)
        conserved = self.msg_sent == (
            self.msg_delivered + self.msg_dropped + in_flight_cnt + self.msg_loop_terminated
        )
        amp = round(self.msg_sent / max(1, self.root_origin_count), 3)
        return A2AChannelRunSummary(
            id=self.spec.id,
            mode=self.spec.mode,
            broker_component_uid=self.spec.broker_component_uid,
            msg_sent=self.msg_sent,
            msg_delivered=self.msg_delivered,
            msg_dropped=self.msg_dropped,
            msg_in_flight=in_flight_cnt,
            msg_loop_terminated=self.msg_loop_terminated,
            a2a_amplification_ratio=amp,
            broker_queue_depth=in_flight_cnt,
            a2a_tokens_transferred=self.a2a_tokens_transferred,
            conservation_ok=conserved,
        )


class SharedMemoryRuntime:
    """Shared memory (Vector RAG / KV / Episodic) runtime with TTL-governed poisoning clearance."""

    def __init__(self, spec: SharedMemorySpec) -> None:
        self.spec = spec
        self.current_poisoned_ratio = spec.initial_poisoned_ratio
        self.peak_poisoned_ratio = spec.initial_poisoned_ratio
        self.total_reads = 0
        self.total_writes = 0
        self.cache_hits = 0
        self.poisoned_reads = 0
        self.poisoned_decisions = 0
        self.retrieval_latency_sum_ms = 0.0

    def update_poisoning(self, time_sec: float, dt_sec: float) -> float:
        active_ratio = 0.0
        for win in self.spec.poisoning_windows:
            if win.start_sec <= time_sec < win.end_sec:
                active_ratio = max(active_ratio, win.poisoned_ratio)
        if active_ratio > 0.0:
            self.current_poisoned_ratio = max(self.current_poisoned_ratio, active_ratio)
        elif self.current_poisoned_ratio > 0.0:
            # Entries expire according to TTL once the poisoning injection stops
            decay = math.exp(-dt_sec / max(1.0, self.spec.ttl_sec))
            self.current_poisoned_ratio *= decay
            if self.current_poisoned_ratio < 1e-4:
                self.current_poisoned_ratio = 0.0
        self.peak_poisoned_ratio = max(self.peak_poisoned_ratio, self.current_poisoned_ratio)
        return self.current_poisoned_ratio

    def access_batch(
        self,
        reads: int,
        *,
        backing_latency_ms: float,
        rng: DeterministicPRNG,
    ) -> tuple[int, int, int]:
        """Execute reads + probabilistic writes. Returns (total_ops, poisoned_decisions, avg_ms)."""
        if reads <= 0:
            return 0, 0, int(self.spec.base_retrieval_ms)
        self.total_reads += reads
        hits = int(round(reads * self.spec.cache_hit_ratio))
        misses = reads - hits
        self.cache_hits += hits

        hit_ms = self.spec.base_retrieval_ms * 0.15
        miss_ms = self.spec.base_retrieval_ms + backing_latency_ms
        self.retrieval_latency_sum_ms += hits * hit_ms + misses * miss_ms

        writes = int(round(reads * self.spec.write_rate_per_turn))
        self.total_writes += writes

        bad_decisions = 0
        if self.current_poisoned_ratio > 0.0:
            p_reads = 0
            for _ in range(reads):
                if rng.next_float() < self.current_poisoned_ratio:
                    p_reads += 1
            self.poisoned_reads += p_reads
            bad_decisions = p_reads
            self.poisoned_decisions += bad_decisions

        avg_ms = int(round((hits * hit_ms + misses * miss_ms) / max(1, reads)))
        return reads + writes, bad_decisions, avg_ms

    def summary(self) -> SharedMemoryRunSummary:
        return SharedMemoryRunSummary(
            id=self.spec.id,
            backing_component_uid=self.spec.backing_component_uid,
            memory_kind=self.spec.memory_kind,
            ttl_sec=self.spec.ttl_sec,
            total_reads=self.total_reads,
            total_writes=self.total_writes,
            cache_hits=self.cache_hits,
            poisoned_reads=self.poisoned_reads,
            poisoned_decisions=self.poisoned_decisions,
            avg_retrieval_ms=round(self.retrieval_latency_sum_ms / max(1, self.total_reads), 2),
            peak_poisoned_ratio=round(self.peak_poisoned_ratio, 4),
            final_poisoned_ratio=round(self.current_poisoned_ratio, 4),
        )


@dataclass
class _RootTaskRecord:
    task_id: int
    submitted_sec: float
    parent_retries_used: int = 0
    tokens_used: int = 0
    in_progress: bool = True


# ---------------------------------------------------------------------------
# 4. Integrated MAS Orchestrator Stepper (called per tick from BAS engine)
# ---------------------------------------------------------------------------


class MasSimulationRuntime:
    """Coordinates all 5 MAS mechanisms inside the BAS tick loop while loading real InfraModel components."""

    def __init__(
        self,
        topology: MasTopologySpec,
        *,
        seed: int,
        dt_sec: float,
        duration_sec: int,
        component_ids: list[str],
        fault_windows: list[FaultWindowSpec],
    ) -> None:
        self.topology = topology
        self.seed = seed
        self.dt_sec = dt_sec
        self.duration_sec = duration_sec
        self.component_ids = component_ids
        self.fault_windows = fault_windows
        self.rng = DeterministicPRNG(derive_seed(seed, "mas_runtime"))

        self.blackboards = {bb.id: BlackboardRuntime(bb) for bb in topology.blackboards}
        self.pheromone = PheromoneFieldRuntime(topology.pheromone_field) if topology.pheromone_field else None
        self.a2a_channels = {ch.id: A2AChannelRuntime(ch) for ch in topology.a2a_channels}
        self.memories = {m.id: SharedMemoryRuntime(m) for m in topology.shared_memories}
        self.hierarchy = topology.hierarchy

        # Hierarchy runtime state
        self.root_submitted = 0
        self.root_completed = 0
        self.root_failed = 0
        self.root_budget_exhausted = 0
        self.active_roots: list[_RootTaskRecord] = []
        self._next_root_id = 1
        self._root_accum = 0.0
        self.total_worker_calls = 0
        self.total_tool_calls = 0
        self.tool_calls_by_comp: dict[str, int] = defaultdict(int)
        self.fault_window_tool_calls: dict[str, int] = defaultdict(int)
        self.total_llm_calls = 0
        self.llm_429_count = 0
        self.total_tokens_consumed = 0
        self.coord_queue_samples_ms: list[float] = []
        self.post_incident_done = 0
        self.post_incident_ok = 0

        # Simple per-tool Circuit Breaker for Hierarchy when enabled
        self._tool_cb_open_until: dict[str, float] = {}
        self._tool_cb_window: dict[str, deque[bool]] = defaultdict(lambda: deque(maxlen=12))

        # Dynamic post-incident measurement boundary derived from fault_windows (zero hardcoded 70s)
        if self.fault_windows:
            max_fault_end = max(fw.end_sec for fw in self.fault_windows)
            recovery_margin = min(10.0, max(1.0, (float(self.duration_sec) - max_fault_end) * 0.15))
            self._post_incident_start_sec = min(float(self.duration_sec) - self.dt_sec, max_fault_end + recovery_margin)
        else:
            self._post_incident_start_sec = float(self.duration_sec) * 0.60

        # Precompute multi-edge delegation hierarchy fan-out, join policy & explicit BB/A2A edge routing
        (
            self._effective_fan_out,
            self._effective_parent_retry,
            self._effective_worker_retry,
            self._effective_timeout,
            self._effective_req_ok,
            self._edge_bb_routes,
            self._edge_a2a_routes,
        ) = self._compute_hierarchy_dag_params()

    def _compute_hierarchy_dag_params(
        self,
    ) -> tuple[int, int, int, float, int, list[tuple[str, int]], list[tuple[str, int]]]:
        if self.hierarchy is None or not self.hierarchy.edges:
            return 2, 1, 1, 15.0, 2, [], []
        edges = self.hierarchy.edges

        def _edge_quorum(edge: DelegationEdge) -> int:
            if edge.join_policy == "first_success":
                return 1
            if edge.join_policy == "quorum":
                return edge.quorum_k or max(1, (edge.fan_out_count + 1) // 2)
            return edge.fan_out_count

        if len(edges) == 1:
            e = edges[0]
            bb_routes = [(e.blackboard_id, e.fan_out_count)] if e.blackboard_id else []
            a2a_routes = [(e.a2a_channel_id, e.fan_out_count)] if e.a2a_channel_id else []
            return (
                e.fan_out_count,
                e.parent_retry_max,
                e.worker_retry_max,
                e.task_timeout_sec,
                _edge_quorum(e),
                bb_routes,
                a2a_routes,
            )

        # Walk validated DAG in topological order for leaf fan-out, explicit edge BB/A2A volumes & hierarchical join policy
        children_by_parent: dict[str, list[DelegationEdge]] = defaultdict(list)
        child_nodes: set[str] = set()
        for e in edges:
            children_by_parent[e.parent_actor_id].append(e)
            child_nodes.add(e.child_actor_id)
        roots = list(dict.fromkeys(e.parent_actor_id for e in edges if e.parent_actor_id not in child_nodes))
        if not roots:
            roots = [edges[0].parent_actor_id]

        leaf_fan = 0
        bb_vol: dict[str, int] = defaultdict(int)
        a2a_vol: dict[str, int] = defaultdict(int)
        stack: list[tuple[str, int]] = [(r, 1) for r in roots]
        while stack:
            node, mult = stack.pop()
            out = children_by_parent.get(node)
            if not out:
                leaf_fan += mult
                continue
            for edge in out:
                vol = min(64, mult * edge.fan_out_count)
                if edge.blackboard_id:
                    bb_vol[edge.blackboard_id] = min(64, bb_vol[edge.blackboard_id] + vol)
                if edge.a2a_channel_id:
                    a2a_vol[edge.a2a_channel_id] = min(64, a2a_vol[edge.a2a_channel_id] + vol)
                stack.append((edge.child_actor_id, vol))

        eff_fan = max(1, min(64, leaf_fan))
        req_memo: dict[str, int] = {}

        def _node_req(node_id: str) -> int:
            if node_id in req_memo:
                return req_memo[node_id]
            out = children_by_parent.get(node_id)
            if not out:
                req_memo[node_id] = 1
                return 1
            total_req = sum(_edge_quorum(ed) * _node_req(ed.child_actor_id) for ed in out)
            req_memo[node_id] = max(1, total_req)
            return req_memo[node_id]

        eff_req = max(1, min(eff_fan, sum(_node_req(r) for r in roots)))
        return (
            eff_fan,
            max(e.parent_retry_max for e in edges),
            max(e.worker_retry_max for e in edges),
            max(e.task_timeout_sec for e in edges),
            eff_req,
            list(bb_vol.items()),
            list(a2a_vol.items()),
        )

    def step_tick(
        self,
        *,
        tick: int,
        time_sec: float,
        record_component_load: Callable[[str, int], tuple[float, float]],
    ) -> tuple[dict[str, float], list[dict[str, Any]]]:
        """Advance all 5 MAS mechanisms by one tick `dt_sec`.

        `record_component_load(comp_id, requests) -> (error_prob, latency_ms)` charges real load
        onto the target InfraModel component and returns its current error rate & latency.
        Returns `(pheromone_intensities_map, a2a_particle_emitters)`.
        """
        dt = self.dt_sec
        a2a_emitters: list[dict[str, Any]] = []

        # 1. Decay pheromone field first (exact 2^(-dt / T½))
        if self.pheromone is not None:
            self.pheromone.decay_step(dt)

        # 2. Update shared memory poisoning windows & TTL clearance
        for mem in self.memories.values():
            mem.update_poisoning(time_sec, dt)

        # 3. Reclaim stale Blackboard claims & process polling overhead
        worker_count = self.hierarchy.worker_count if self.hierarchy else 8
        for bb in self.blackboards.values():
            bb.reclaim_stale_claims(time_sec)
            idle_workers = max(0, worker_count - len(bb.claimed_tasks))
            poll_ops = bb.poll_if_applicable(time_sec, dt, idle_workers)
            if poll_ops > 0:
                record_component_load(bb.spec.backing_component_uid, poll_ops)

        # 4. Deliver due A2A messages (handles ping-pong loop detection)
        for ch in self.a2a_channels.values():
            b_err = 0.0
            if ch.spec.broker_component_uid:
                b_err, _ = record_component_load(ch.spec.broker_component_uid, 0)
            delivered = ch.deliver_due(tick=tick, dt_sec=dt, broker_error_prob=b_err, rng=self.rng)
            if delivered > 0:
                a2a_emitters.append(
                    {
                        "emitter_kind": "a2a_message",
                        "source_id": ch.spec.broker_component_uid or ch.spec.source_actor_id,
                        "target_id": ch.spec.target_actor_ids[0],
                        "flow_kind": "a2a_message",
                        "rate_rps": round(delivered / dt, 2),
                        "latency_ms": ch.spec.base_transfer_ms,
                        "active": True,
                    }
                )

        # 5. Hierarchical Orchestration (Coordinator -> Blackboard/A2A -> Workers -> Memory -> LLM -> Tools)
        if self.hierarchy is not None:
            h = self.hierarchy
            fan_out = self._effective_fan_out
            parent_retry_max = self._effective_parent_retry
            worker_retry_max = self._effective_worker_retry
            task_timeout_sec = self._effective_timeout
            req_ok = self._effective_req_ok

            # Submit new root tasks deterministically
            self._root_accum += h.root_tasks_per_sec * dt
            new_roots = int(math.floor(self._root_accum))
            self._root_accum -= new_roots
            for _ in range(new_roots):
                self.root_submitted += 1
                self.active_roots.append(_RootTaskRecord(task_id=self._next_root_id, submitted_sec=time_sec))
                self._next_root_id += 1

            # Per-tick LLM Gateway RPM / TPM budget
            tick_rpm_cap = max(1, int(math.ceil((h.llm_rpm_limit / 60.0) * dt)))
            tick_tpm_cap = max(h.tokens_per_llm_turn, int(math.ceil((h.llm_tpm_limit / 60.0) * dt)))
            llm_used_this_tick = 0
            tokens_used_this_tick = 0

            # Candidate tool components (filtered by Tool CB if enabled)
            candidate_tools = list(h.tool_component_ids)
            if not candidate_tools and self.component_ids:
                candidate_tools = [self.component_ids[0]]

            # Check if any tool fault window is active right now (for C1 vs C2 fault-diversion metric)
            in_fault_window = any(fw.start_sec <= time_sec < fw.end_sec for fw in self.fault_windows)
            post_incident_window = time_sec >= self._post_incident_start_sec
            tick_tool_counts: dict[str, int] = defaultdict(int)

            # Process active root tasks (bounded by coordinator throughput per tick)
            next_active: list[_RootTaskRecord] = []
            coord_queue_depth = len(self.active_roots)
            self.coord_queue_samples_ms.append(round(coord_queue_depth * 45.0, 2))

            for root in self.active_roots:
                if time_sec - root.submitted_sec > task_timeout_sec:
                    self.root_failed += 1
                    if post_incident_window:
                        self.post_incident_done += 1
                    continue

                # Fan out child tasks to explicitly bound Blackboards (or all configured Blackboards if unbound)
                bb_targets = (
                    [(self.blackboards[bb_id], vol) for bb_id, vol in self._edge_bb_routes if bb_id in self.blackboards]
                    if self._edge_bb_routes
                    else [(bb, fan_out) for bb in self.blackboards.values()]
                )
                for bb, bb_fan in bb_targets:
                    bb.post_tasks(bb_fan)
                    record_component_load(bb.spec.backing_component_uid, bb_fan)
                    contenders = min(worker_count, bb_fan + (worker_count // 2 if bb.spec.access_mode == "polling" else 0))
                    record_component_load(bb.spec.backing_component_uid, contenders)
                    bb.attempt_claims(
                        time_sec,
                        contenders,
                        exec_duration_sec=dt,
                        success_prob=0.92,
                        rng=self.rng,
                    )
                    bb.complete_due_tasks(time_sec + dt)

                a2a_targets = (
                    [(self.a2a_channels[ch_id], vol) for ch_id, vol in self._edge_a2a_routes if ch_id in self.a2a_channels]
                    if self._edge_a2a_routes
                    else [(ch, fan_out) for ch in self.a2a_channels.values()]
                )
                for ch, ch_fan in a2a_targets:
                    b_err = 0.0
                    if ch.spec.broker_component_uid:
                        b_err, _ = record_component_load(ch.spec.broker_component_uid, ch_fan)
                    sent = ch.send_batch(
                        tick=tick,
                        dt_sec=dt,
                        count=ch_fan,
                        broker_error_prob=b_err,
                        rng=self.rng,
                    )
                    if sent > 0:
                        a2a_emitters.append(
                            {
                                "emitter_kind": "a2a_message",
                                "source_id": ch.spec.source_actor_id,
                                "target_id": ch.spec.broker_component_uid or ch.spec.target_actor_ids[0],
                                "flow_kind": "a2a_message",
                                "rate_rps": round(sent / dt, 2),
                                "latency_ms": ch.spec.base_transfer_ms,
                                "active": True,
                            }
                        )

                # Execute fan_out worker subtasks
                child_successes = 0
                budget_hit = False
                for _child_idx in range(fan_out):
                    self.total_worker_calls += 1

                    # Step A: Shared Memory Reads across all configured memories (+ poisoning check)
                    extra_replan_turns = 0
                    for mem in self.memories.values():
                        _, backing_lat = record_component_load(mem.spec.backing_component_uid, 0)
                        mem_ops, bad_dec, _ = mem.access_batch(
                            1, backing_latency_ms=backing_lat, rng=self.rng
                        )
                        record_component_load(mem.spec.backing_component_uid, mem_ops)
                        if bad_dec > 0:
                            extra_replan_turns = max(extra_replan_turns, 1)

                    # Step B: LLM Turn(s) subject to LLM Gateway RPM/TPM
                    llm_turns_needed = 1 + extra_replan_turns
                    llm_ok = True
                    for _ in range(llm_turns_needed):
                        self.total_llm_calls += 1
                        if h.llm_gateway_component_uid:
                            record_component_load(h.llm_gateway_component_uid, 1)
                        if llm_used_this_tick >= tick_rpm_cap or (
                            tokens_used_this_tick + h.tokens_per_llm_turn > tick_tpm_cap
                        ):
                            self.llm_429_count += 1
                            llm_ok = False
                            if self.pheromone is not None and h.llm_gateway_component_uid:
                                self.pheromone.deposit("rate_limit_429", h.llm_gateway_component_uid, 1)
                            break
                        llm_used_this_tick += 1
                        tokens_used_this_tick += h.tokens_per_llm_turn
                        self.total_tokens_consumed += h.tokens_per_llm_turn
                        root.tokens_used += h.tokens_per_llm_turn

                    if root.tokens_used > h.max_tokens_per_root_task:
                        budget_hit = True
                        break
                    if not llm_ok:
                        continue

                    # Step C: Tool Call with Pheromone-weighted routing + optional Tool CB + Worker Retries
                    tool_succeeded = False
                    for _attempt in range(1 + worker_retry_max):
                        # Pick tool using pheromone weights & skipping CB-open tools when alternatives exist
                        open_eligible = [
                            cid
                            for cid in candidate_tools
                            if not (h.tool_circuit_breaker_enabled and time_sec < self._tool_cb_open_until.get(cid, 0.0))
                        ]
                        pool = open_eligible if open_eligible else candidate_tools
                        weights = (
                            self.pheromone.effective_weights(pool)
                            if self.pheromone is not None
                            else {cid: 1.0 for cid in pool}
                        )
                        chosen_tool = self._pick_weighted(pool, weights)

                        self.total_tool_calls += 1
                        self.tool_calls_by_comp[chosen_tool] += 1
                        tick_tool_counts[chosen_tool] += 1
                        if in_fault_window:
                            self.fault_window_tool_calls[chosen_tool] += 1

                        t_err, t_lat = record_component_load(chosen_tool, 1)
                        call_failed = self.rng.next_float() < t_err
                        if h.tool_circuit_breaker_enabled:
                            win_q = self._tool_cb_window[chosen_tool]
                            win_q.append(not call_failed)
                            if len(win_q) >= 3:
                                fail_pct = (sum(1 for ok in win_q if not ok) / len(win_q)) * 100.0
                                if fail_pct >= h.tool_cb_failure_threshold_pct:
                                    self._tool_cb_open_until[chosen_tool] = time_sec + h.tool_cb_open_duration_sec
                                    win_q.clear()

                        if not call_failed:
                            tool_succeeded = True
                            if self.pheromone is not None:
                                self.pheromone.deposit("high_success_route", chosen_tool, 1)
                            break

                        # Failure / high latency deposits repulsive congestion pheromone
                        if self.pheromone is not None and (call_failed or t_lat > 300.0):
                            self.pheromone.deposit("congestion_avoid", chosen_tool, 1)

                    if tool_succeeded:
                        child_successes += 1

                # Join policy evaluation (multi-edge hierarchical all / quorum / first_success)
                if budget_hit:
                    self.root_budget_exhausted += 1
                    if post_incident_window:
                        self.post_incident_done += 1
                    continue

                if child_successes >= req_ok:
                    self.root_completed += 1
                    if post_incident_window:
                        self.post_incident_done += 1
                        self.post_incident_ok += 1
                elif root.parent_retries_used < parent_retry_max:
                    root.parent_retries_used += 1
                    next_active.append(root)
                else:
                    self.root_failed += 1
                    if post_incident_window:
                        self.post_incident_done += 1

            self.active_roots = next_active
            if self.pheromone is not None:
                self.pheromone.track_herding(tick_tool_counts)

        pheromone_snap = self.pheromone.snapshot_intensities() if self.pheromone is not None else {}
        return pheromone_snap, a2a_emitters

    def _pick_weighted(self, pool: list[str], weights: dict[str, float]) -> str:
        if len(pool) == 1:
            return pool[0]
        total_w = sum(max(0.001, weights.get(cid, 1.0)) for cid in pool)
        r = self.rng.next_float() * total_w
        acc = 0.0
        for cid in pool:
            acc += max(0.001, weights.get(cid, 1.0))
            if r <= acc:
                return cid
        return pool[-1]

    def build_summary(self) -> MasRunSummary:
        bb_summaries = tuple(bb.summary(float(self.duration_sec)) for bb in self.blackboards.values())
        pher_summary = self.pheromone.summary() if self.pheromone is not None else None
        a2a_summaries = tuple(ch.summary() for ch in self.a2a_channels.values())
        mem_summaries = tuple(m.summary() for m in self.memories.values())

        hier_summary: HierarchyRunSummary | None = None
        if self.hierarchy is not None:
            in_prog = len(self.active_roots)
            conserved = self.root_submitted == (
                self.root_completed + self.root_failed + self.root_budget_exhausted + in_prog
            )
            sorted_q = sorted(self.coord_queue_samples_ms) or [0.0]
            p95_idx = min(len(sorted_q) - 1, int(math.floor(0.95 * (len(sorted_q) - 1))))

            fault_total_tools = sum(self.fault_window_tool_calls.values())
            tool_b_share: float | None = None
            if fault_total_tools > 0 and len(self.hierarchy.tool_component_ids) >= 2:
                tool_b_id = self.hierarchy.tool_component_ids[1]
                tool_b_share = round((self.fault_window_tool_calls.get(tool_b_id, 0) / fault_total_tools) * 100.0, 2)

            post_rate = (
                round((self.post_incident_ok / self.post_incident_done) * 100.0, 2)
                if self.post_incident_done > 0
                else None
            )

            hier_summary = HierarchyRunSummary(
                root_submitted=self.root_submitted,
                root_completed=self.root_completed,
                root_failed=self.root_failed,
                root_budget_exhausted=self.root_budget_exhausted,
                root_in_progress=in_prog,
                total_worker_calls=self.total_worker_calls,
                total_tool_calls=self.total_tool_calls,
                tool_calls_by_component=dict(sorted(self.tool_calls_by_comp.items())),
                tool_b_share_during_fault_pct=tool_b_share,
                call_amplification_factor=round(
                    (self.total_llm_calls + self.total_tool_calls) / max(1, self.root_submitted), 3
                ),
                total_llm_calls=self.total_llm_calls,
                llm_429_count=self.llm_429_count,
                llm_429_rate_pct=round((self.llm_429_count / max(1, self.total_llm_calls)) * 100.0, 2),
                total_tokens_consumed=self.total_tokens_consumed,
                coordinator_queue_p95_ms=round(sorted_q[p95_idx], 2),
                post_incident_success_rate_pct=post_rate,
                conservation_ok=conserved,
            )

        all_ok = (
            all(b.conservation_ok for b in bb_summaries)
            and (pher_summary.bounds_ok if pher_summary is not None else True)
            and all(a.conservation_ok for a in a2a_summaries)
            and (hier_summary.conservation_ok if hier_summary is not None else True)
        )
        return MasRunSummary(
            blackboards=bb_summaries,
            pheromone_field=pher_summary,
            a2a_channels=a2a_summaries,
            shared_memories=mem_summaries,
            hierarchy=hier_summary,
            all_invariants_ok=all_ok,
        )


# ---------------------------------------------------------------------------
# 5. Reference Experiment C: AI Swarm Cascade vs Stigmergic Guardrails (ADR-016 §7)
# ---------------------------------------------------------------------------


def build_experiment_c_model() -> Model:
    """Canonical ADR-016 Section 7 topology: LLM Gateway + Blackboard PG + Shared Memory VectorDB + tool_a + tool_b."""
    return Model.model_validate(
        {
            "schema_version": "0.1",
            "components": [
                {
                    "id": "llm_gateway",
                    "name": "LLM Gateway (120 RPM / 180k TPM)",
                    "type_key": "nginx",
                    "type_version": 1,
                    "properties": {"max_rps": 60, "base_latency_ms": 220},
                    "layout": {"x": 80, "y": 80},
                },
                {
                    "id": "blackboard_pg",
                    "name": "Blackboard (PostgreSQL)",
                    "type_key": "postgresql",
                    "type_version": 1,
                    "properties": {"max_rps": 120, "base_latency_ms": 22},
                    "layout": {"x": 320, "y": 40},
                },
                {
                    "id": "shared_memory_vec",
                    "name": "Shared Memory (VectorDB)",
                    "type_key": "postgresql",
                    "type_version": 1,
                    "properties": {"max_rps": 140, "base_latency_ms": 30},
                    "layout": {"x": 320, "y": 170},
                },
                {
                    "id": "tool_a",
                    "name": "Tool Service A",
                    "type_key": "nginx",
                    "type_version": 1,
                    "properties": {"max_rps": 60, "base_latency_ms": 45},
                    "layout": {"x": 580, "y": 40},
                },
                {
                    "id": "tool_b",
                    "name": "Tool Service B",
                    "type_key": "nginx",
                    "type_version": 1,
                    "properties": {"max_rps": 60, "base_latency_ms": 45},
                    "layout": {"x": 580, "y": 170},
                },
            ],
            "relationships": [
                {"id": "rel_bb", "source": "llm_gateway", "target": "blackboard_pg", "type_key": "READS_WRITES", "properties": {}},
                {"id": "rel_mem", "source": "llm_gateway", "target": "shared_memory_vec", "type_key": "READS_WRITES", "properties": {}},
                {"id": "rel_ta", "source": "blackboard_pg", "target": "tool_a", "type_key": "DEPENDS_ON", "properties": {}},
                {"id": "rel_tb", "source": "blackboard_pg", "target": "tool_b", "type_key": "DEPENDS_ON", "properties": {}},
            ],
        }
    )


def build_experiment_c_topologies() -> tuple[MasTopologySpec, MasTopologySpec, list[FaultWindowSpec]]:
    """Build Variant C1 (Naive Swarm) vs Variant C2 (Stigmergic Guardrails) + shared fault windows."""
    fault_windows = [
        FaultWindowSpec(
            component_id="tool_a",
            start_sec=25.0,
            end_sec=65.0,
            capacity_scale=0.30,
            added_latency_ms=400.0,
            forced_error_rate_pct=75.0,
        )
    ]
    poison_window = (MemoryPoisoningWindow(start_sec=50.0, end_sec=70.0, poisoned_ratio=0.25),)

    c1_naive = MasTopologySpec(
        blackboards=(
            BlackboardSpec(
                id="bb_main",
                backing_component_uid="blackboard_pg",
                access_mode="polling",
                poll_interval_sec=1.0,
                lock_concurrency_slots=4,
                claim_lease_sec=12.0,
            ),
        ),
        pheromone_field=PheromoneFieldSpec(enabled=False, channels=()),
        a2a_channels=(
            A2AChannelSpec(
                id="a2a_coord_workers",
                source_actor_id="builtin_ai_coordinator",
                target_actor_ids=("builtin_ai_worker",),
                mode="direct",
                broker_component_uid="blackboard_pg",
                avg_payload_tokens=320,
                base_transfer_ms=35.0,
                max_hops=6,
            ),
        ),
        shared_memories=(
            SharedMemorySpec(
                id="mem_rag",
                backing_component_uid="shared_memory_vec",
                memory_kind="vector_rag",
                ttl_sec=120.0,
                cache_hit_ratio=0.35,
                write_rate_per_turn=0.40,
                poisoning_windows=poison_window,
            ),
        ),
        hierarchy=OrchestrationHierarchySpec(
            edges=(
                DelegationEdge(
                    parent_actor_id="builtin_ai_coordinator",
                    child_actor_id="builtin_ai_worker",
                    fan_out_count=4,
                    join_policy="all",
                    parent_retry_max=3,
                    worker_retry_max=3,
                    task_timeout_sec=20.0,
                ),
            ),
            root_tasks_per_sec=1.0,
            worker_count=12,
            llm_gateway_component_uid="llm_gateway",
            llm_rpm_limit=120,
            llm_tpm_limit=180_000,
            tokens_per_llm_turn=2200,
            tool_component_ids=("tool_a", "tool_b"),
            tool_circuit_breaker_enabled=False,
        ),
    )

    c2_guarded = MasTopologySpec(
        blackboards=(
            BlackboardSpec(
                id="bb_main",
                backing_component_uid="blackboard_pg",
                access_mode="event_driven",
                poll_interval_sec=1.0,
                lock_concurrency_slots=4,
                claim_lease_sec=12.0,
            ),
        ),
        pheromone_field=PheromoneFieldSpec(
            enabled=True,
            channels=(
                PheromoneChannelSpec(
                    channel_key="congestion_avoid",
                    polarity="repulsive",
                    half_life_sec=10.0,
                    deposit_per_event=0.30,
                    max_intensity=1.0,
                    coupling_weight=0.90,
                ),
                PheromoneChannelSpec(
                    channel_key="high_success_route",
                    polarity="attractive",
                    half_life_sec=12.0,
                    deposit_per_event=0.12,
                    max_intensity=1.0,
                    coupling_weight=0.45,
                ),
                PheromoneChannelSpec(
                    channel_key="rate_limit_429",
                    polarity="repulsive",
                    half_life_sec=8.0,
                    deposit_per_event=0.25,
                    max_intensity=1.0,
                    coupling_weight=0.70,
                ),
            ),
        ),
        a2a_channels=(
            A2AChannelSpec(
                id="a2a_coord_workers",
                source_actor_id="builtin_ai_coordinator",
                target_actor_ids=("builtin_ai_worker",),
                mode="direct",
                broker_component_uid="blackboard_pg",
                avg_payload_tokens=280,
                base_transfer_ms=30.0,
                max_hops=6,
            ),
        ),
        shared_memories=(
            SharedMemorySpec(
                id="mem_rag",
                backing_component_uid="shared_memory_vec",
                memory_kind="vector_rag",
                ttl_sec=15.0,
                cache_hit_ratio=0.55,
                write_rate_per_turn=0.30,
                poisoning_windows=poison_window,
            ),
        ),
        hierarchy=OrchestrationHierarchySpec(
            edges=(
                DelegationEdge(
                    parent_actor_id="builtin_ai_coordinator",
                    child_actor_id="builtin_ai_worker",
                    fan_out_count=2,
                    join_policy="quorum",
                    quorum_k=2,
                    parent_retry_max=1,
                    worker_retry_max=1,
                    task_timeout_sec=20.0,
                ),
            ),
            root_tasks_per_sec=1.0,
            worker_count=12,
            llm_gateway_component_uid="llm_gateway",
            llm_rpm_limit=120,
            llm_tpm_limit=180_000,
            tokens_per_llm_turn=2200,
            tool_component_ids=("tool_a", "tool_b"),
            tool_circuit_breaker_enabled=True,
            tool_cb_failure_threshold_pct=45.0,
            tool_cb_open_duration_sec=10.0,
        ),
    )

    return c1_naive, c2_guarded, fault_windows
