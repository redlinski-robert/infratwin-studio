"""Actor Profile & Cohort Population System for InfraTwin Simulation Playground.

Architectural guarantees:
- Actors represent ALL simulation participants (End Users, Power Users, Admins, API Clients,
  Automated Processes, Monitoring Agents, Bots, Attackers, Custom Actors) — NOT only attackers.
- Three simulation granularities:
  1. `aggregate`   — closed-form aggregate flow rate (fastest, O(1))
  2. `cohort`      — default behavioral cohort buckets (retrying / waiting / abandoning x retry attempts),
                     O(max_retries) per tick regardless of population size (100 to 100,000 actors!).
  3. `agent_based` — individual agent state machines (strictly bounded <= MAX_AGENT_BASED_POPULATION).
- Distinguishes HTTP retry, manual page refresh, polling, and ICMP monitoring mechanisms.
"""
from __future__ import annotations

import math
from enum import Enum
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.playground.operators import (
    OperatorEvalContext,
    OperatorGraph,
    evaluate_operator_graph,
)
from app.domain.sim_engine.playground.prng import (
    DeterministicPRNG,
    NoiseGeneratorSpec,
    derive_seed,
    sample_noise_value,
)

MAX_ACTOR_POPULATION = 100_000
MAX_AGENT_BASED_POPULATION = 2_000


class ActorRoleKind(str, Enum):
    END_USER = "end_user"
    POWER_USER = "power_user"
    ADMINISTRATOR = "administrator"
    API_CLIENT = "api_client"
    AUTOMATED_PROCESS = "automated_process"
    MONITORING_AGENT = "monitoring_agent"
    BOT = "bot"
    ATTACKER = "attacker"
    CUSTOM_ACTOR = "custom_actor"


class SimulationGranularity(str, Enum):
    AGGREGATE = "aggregate"
    COHORT = "cohort"
    AGENT_BASED = "agent_based"


class InteractionMechanism(str, Enum):
    HTTP_RETRY = "http_retry"
    MANUAL_REFRESH = "manual_refresh"
    POLLING = "polling"
    ICMP_MONITORING = "icmp_monitoring"


class RetryStrategyKind(str, Enum):
    NONE = "none"
    FIXED_INTERVAL = "fixed_interval"
    EXPONENTIAL_BACKOFF = "exponential_backoff"
    LINEAR_BACKOFF = "linear_backoff"


class RetryPolicySpec(FrozenStrictModel):
    strategy: RetryStrategyKind = RetryStrategyKind.FIXED_INTERVAL
    base_delay_sec: float = Field(default=1.0, ge=0.1, le=300.0)
    max_delay_sec: float = Field(default=30.0, ge=0.1, le=600.0)
    jitter_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    max_retries: int = Field(default=5, ge=0, le=50)
    retry_multiplier: float = Field(default=2.0, ge=1.0, le=10.0)
    timeout_sec: float = Field(default=2.0, ge=0.05, le=120.0)

    @model_validator(mode="after")
    def validate_delays(self) -> "RetryPolicySpec":
        if self.max_delay_sec < self.base_delay_sec:
            raise AstValidationError("RetryPolicySpec max_delay_sec cannot be smaller than base_delay_sec.")
        return self


class ActorProfile(FrozenStrictModel):
    """Declarative behavioral specification of a simulation participant group."""

    id: str = Field(default="actor_end_users", min_length=1, max_length=64)
    name: str = Field(default="End Users", min_length=1, max_length=120)
    role: ActorRoleKind = ActorRoleKind.END_USER
    granularity: SimulationGranularity = SimulationGranularity.COHORT
    population_size: int = Field(default=1000, ge=1, le=MAX_ACTOR_POPULATION)

    # Traffic & behavior
    base_request_rate_rps: float = Field(default=100.0, ge=0.0, le=1_000_000.0)
    activity_distribution: Literal["constant", "poisson", "diurnal_curve", "operator_graph"] = "constant"
    allowed_actions: tuple[str, ...] = ("http_get", "http_post")
    target_component_ids: tuple[str, ...] = ()
    constraints: dict[str, Any] = Field(default_factory=dict)

    # Behavioral reaction splits (for failed/timed-out requests)
    patience_sec: float = Field(default=15.0, ge=0.5, le=3600.0)
    retry_probability: float = Field(default=0.60, ge=0.0, le=1.0)
    wait_probability: float = Field(default=0.25, ge=0.0, le=1.0)
    abandon_probability: float = Field(default=0.15, ge=0.0, le=1.0)

    interaction_mechanism: InteractionMechanism = InteractionMechanism.HTTP_RETRY
    retry_policy: RetryPolicySpec = Field(default_factory=RetryPolicySpec)
    error_reaction: Literal["retry_policy", "manual_reload_burst", "backoff_on_high_error", "constant_probe"] = (
        "retry_policy"
    )

    # Optional procedural modulation
    noise: NoiseGeneratorSpec | None = None
    operator_graph: OperatorGraph | None = None
    time_curve_points: tuple[tuple[float, float], ...] = ()
    enabled: bool = True

    @model_validator(mode="after")
    def validate_profile(self) -> "ActorProfile":
        total_prob = self.retry_probability + self.wait_probability + self.abandon_probability
        if total_prob > 1.0001:
            raise AstValidationError(
                f"ActorProfile '{self.id}' behavioral split exceeds 1.0 "
                f"(retry={self.retry_probability}, wait={self.wait_probability}, abandon={self.abandon_probability})."
            )
        if self.granularity == SimulationGranularity.AGENT_BASED and self.population_size > MAX_AGENT_BASED_POPULATION:
            raise AstValidationError(
                f"Agent-based simulation is capped at {MAX_AGENT_BASED_POPULATION} actors; "
                f"use 'cohort' granularity for population_size={self.population_size}."
            )
        return self


def get_actor_profile_presets() -> list[dict[str, Any]]:
    """Curated built-in actor profiles covering all 9 roles and 4 interaction mechanisms."""
    presets = [
        ActorProfile(
            id="preset_end_user",
            name="End User (Web)",
            role=ActorRoleKind.END_USER,
            population_size=1000,
            base_request_rate_rps=100.0,
            retry_probability=0.60,
            wait_probability=0.25,
            abandon_probability=0.15,
            patience_sec=15.0,
            interaction_mechanism=InteractionMechanism.MANUAL_REFRESH,
            retry_policy=RetryPolicySpec(strategy=RetryStrategyKind.FIXED_INTERVAL, base_delay_sec=1.0, max_retries=6),
        ),
        ActorProfile(
            id="preset_power_user",
            name="Power User",
            role=ActorRoleKind.POWER_USER,
            population_size=150,
            base_request_rate_rps=45.0,
            retry_probability=0.75,
            wait_probability=0.20,
            abandon_probability=0.05,
            patience_sec=30.0,
            interaction_mechanism=InteractionMechanism.HTTP_RETRY,
            retry_policy=RetryPolicySpec(
                strategy=RetryStrategyKind.EXPONENTIAL_BACKOFF, base_delay_sec=1.0, jitter_ratio=0.25, max_retries=4
            ),
        ),
        ActorProfile(
            id="preset_admin",
            name="Administrator",
            role=ActorRoleKind.ADMINISTRATOR,
            population_size=10,
            base_request_rate_rps=3.0,
            allowed_actions=("admin_console", "config_change", "health_check"),
            retry_probability=0.80,
            wait_probability=0.15,
            abandon_probability=0.05,
            patience_sec=60.0,
            interaction_mechanism=InteractionMechanism.MANUAL_REFRESH,
        ),
        ActorProfile(
            id="preset_api_client",
            name="API Client (SDK)",
            role=ActorRoleKind.API_CLIENT,
            population_size=500,
            base_request_rate_rps=120.0,
            allowed_actions=("api_call", "batch_sync"),
            retry_probability=0.85,
            wait_probability=0.05,
            abandon_probability=0.10,
            interaction_mechanism=InteractionMechanism.HTTP_RETRY,
            retry_policy=RetryPolicySpec(
                strategy=RetryStrategyKind.EXPONENTIAL_BACKOFF,
                base_delay_sec=1.0,
                max_delay_sec=16.0,
                jitter_ratio=0.35,
                max_retries=3,
            ),
        ),
        ActorProfile(
            id="preset_automated_process",
            name="Automated Process (Worker)",
            role=ActorRoleKind.AUTOMATED_PROCESS,
            population_size=50,
            base_request_rate_rps=25.0,
            allowed_actions=("poll_queue", "sync_job"),
            retry_probability=0.90,
            wait_probability=0.10,
            abandon_probability=0.0,
            interaction_mechanism=InteractionMechanism.POLLING,
            retry_policy=RetryPolicySpec(strategy=RetryStrategyKind.LINEAR_BACKOFF, base_delay_sec=2.0, max_retries=5),
        ),
        ActorProfile(
            id="preset_monitoring_agent",
            name="Monitoring Agent (ICMP/Health)",
            role=ActorRoleKind.MONITORING_AGENT,
            population_size=20,
            base_request_rate_rps=10.0,
            allowed_actions=("icmp_ping", "health_probe"),
            retry_probability=0.0,
            wait_probability=1.0,
            abandon_probability=0.0,
            interaction_mechanism=InteractionMechanism.ICMP_MONITORING,
            error_reaction="constant_probe",
            retry_policy=RetryPolicySpec(strategy=RetryStrategyKind.NONE, max_retries=0),
        ),
        ActorProfile(
            id="preset_bot",
            name="Crawler / Bot",
            role=ActorRoleKind.BOT,
            population_size=200,
            base_request_rate_rps=60.0,
            allowed_actions=("crawl_get",),
            retry_probability=0.40,
            wait_probability=0.10,
            abandon_probability=0.50,
            interaction_mechanism=InteractionMechanism.POLLING,
        ),
        ActorProfile(
            id="preset_attacker",
            name="Adversarial Attacker",
            role=ActorRoleKind.ATTACKER,
            population_size=25,
            base_request_rate_rps=40.0,
            allowed_actions=("probe_exploit", "credential_stuffing", "flood_request"),
            retry_probability=0.90,
            wait_probability=0.0,
            abandon_probability=0.10,
            interaction_mechanism=InteractionMechanism.HTTP_RETRY,
            retry_policy=RetryPolicySpec(strategy=RetryStrategyKind.FIXED_INTERVAL, base_delay_sec=1.0, max_retries=8),
        ),
        ActorProfile(
            id="preset_custom",
            name="Custom Actor",
            role=ActorRoleKind.CUSTOM_ACTOR,
            population_size=100,
            base_request_rate_rps=20.0,
        ),
    ]
    return [p.model_dump(mode="json") for p in presets]


def _interp_curve(points: tuple[tuple[float, float], ...], t: float) -> float:
    if not points:
        return 1.0
    ordered = sorted(points, key=lambda p: p[0])
    if t <= ordered[0][0]:
        return ordered[0][1]
    if t >= ordered[-1][0]:
        return ordered[-1][1]
    for i in range(len(ordered) - 1):
        x0, y0 = ordered[i]
        x1, y1 = ordered[i + 1]
        if x0 <= t <= x1:
            if abs(x1 - x0) < 1e-12:
                return y1
            return y0 + ((t - x0) / (x1 - x0)) * (y1 - y0)
    return ordered[-1][1]


def compute_retry_delay_ticks(
    policy: RetryPolicySpec,
    mechanism: InteractionMechanism,
    attempt_number: int,
    rng: DeterministicPRNG,
    dt_sec: float = 1.0,
) -> int:
    """Compute discrete tick delay for a retry attempt respecting mechanism, strategy, and jitter."""
    if policy.strategy == RetryStrategyKind.NONE or mechanism == InteractionMechanism.ICMP_MONITORING:
        return 0

    if policy.strategy == RetryStrategyKind.FIXED_INTERVAL:
        raw_delay = policy.base_delay_sec
    elif policy.strategy == RetryStrategyKind.LINEAR_BACKOFF:
        raw_delay = policy.base_delay_sec * max(1, attempt_number)
    else:  # EXPONENTIAL_BACKOFF
        raw_delay = policy.base_delay_sec * (policy.retry_multiplier ** max(0, attempt_number - 1))

    # Manual refresh adds slight human reaction overhead vs automated HTTP retry
    if mechanism == InteractionMechanism.MANUAL_REFRESH:
        raw_delay *= 1.15
    elif mechanism == InteractionMechanism.POLLING:
        raw_delay = max(raw_delay, policy.base_delay_sec)

    capped = min(policy.max_delay_sec, raw_delay)
    if policy.jitter_ratio > 0.0:
        # Full/equal symmetric deterministic jitter around capped backoff
        jitter_factor = rng.uniform(max(0.05, 1.0 - policy.jitter_ratio), 1.0 + policy.jitter_ratio)
        capped = min(policy.max_delay_sec, max(dt_sec, capped * jitter_factor))

    return max(1, int(round(capped / max(1e-6, dt_sec))))


class CohortActorRuntime:
    """Memory-flat O(max_retries) cohort state tracker for an ActorProfile across discrete ticks.

    Tracks scheduled retries bucketed by `(due_tick, attempt_index)` and waiting actors cleanly
    so 100 and 100,000 actors execute in near-identical CPU time and memory.
    """

    def __init__(self, profile: ActorProfile, seed: int, dt_sec: float = 1.0) -> None:
        self.profile = profile
        self.dt_sec = dt_sec
        self.demand_rng = DeterministicPRNG(derive_seed(seed, "actor_demand", profile.id))
        self.retry_rng = DeterministicPRNG(derive_seed(seed, "actor_retry", profile.id))
        # Scheduled retries: due_tick -> {attempt_number: count}
        self._retry_schedule: dict[int, dict[int, int]] = {}
        # Waiting requests (patient users waiting before re-checking): due_tick -> count
        self._wait_schedule: dict[int, int] = {}
        self.total_original_emitted = 0
        self.total_retries_emitted = 0
        self.total_abandoned = 0

    def sample_original_requests(
        self,
        tick: int,
        sim_time_sec: float,
        *,
        traffic_multiplier: float = 1.0,
        component_states: dict[str, dict[str, Any]] | None = None,
        external_noise_delta: float = 0.0,
    ) -> int:
        """Compute original (first-attempt) requests emitted by this actor population during tick."""
        if not self.profile.enabled or self.profile.population_size <= 0:
            return 0

        rate = self.profile.base_request_rate_rps * max(0.0, traffic_multiplier)
        if self.profile.time_curve_points:
            rate *= max(0.0, _interp_curve(self.profile.time_curve_points, sim_time_sec))

        if self.profile.operator_graph is not None:
            op_res = evaluate_operator_graph(
                self.profile.operator_graph,
                OperatorEvalContext(
                    sim_time_sec=sim_time_sec,
                    seed=self.profile.noise.seed if self.profile.noise else 42,
                    component_states=component_states or {},
                    actor_populations={self.profile.id: float(self.profile.population_size)},
                ),
            )
            if isinstance(op_res.output_value, (int, float)) and not isinstance(op_res.output_value, bool):
                rate = max(0.0, rate * float(op_res.output_value))

        if self.profile.noise is not None:
            rate += sample_noise_value(self.profile.noise, sim_time_sec, entity_key=self.profile.id)

        rate += external_noise_delta
        expected = max(0.0, rate * self.dt_sec)

        if self.profile.granularity == SimulationGranularity.AGGREGATE:
            count = int(round(expected))
        elif self.profile.activity_distribution == "poisson":
            count = self.demand_rng.poisson(expected)
        elif self.profile.granularity == SimulationGranularity.AGENT_BASED:
            # Individual Bernoulli trials per agent (bounded <= 2,000)
            p_agent = min(1.0, expected / max(1, self.profile.population_size))
            count = sum(1 for _ in range(self.profile.population_size) if self.demand_rng.bernoulli(p_agent))
        else:
            # Default Cohort mode: deterministic low-variance Poisson/rounded draw scaled smoothly
            count = self.demand_rng.poisson(expected)

        self.total_original_emitted += count
        return count

    def pop_due_retries(self, tick: int) -> dict[int, int]:
        """Return `{attempt_number: count}` of retry attempts scheduled to fire at `tick`."""
        due = self._retry_schedule.pop(tick, {})
        waiting = self._wait_schedule.pop(tick, 0)
        if waiting > 0:
            due[1] = due.get(1, 0) + waiting
        emitted = sum(due.values())
        self.total_retries_emitted += emitted
        return due

    def schedule_reactions_to_failures(
        self,
        tick: int,
        failed_by_attempt: dict[int, int],
        *,
        override_retry_policy: RetryPolicySpec | None = None,
        current_error_rate: float = 0.0,
    ) -> tuple[int, int, int]:
        """Partition failed requests into (scheduled_retries, waiting_deferred, abandoned).

        Preserves exact request conservation:
            sum(failed_by_attempt.values()) == scheduled_retries + waiting_deferred + abandoned_now
        where `abandoned_now` covers both immediate abandoners and retry-limit exhaustions.
        """
        policy = override_retry_policy or self.profile.retry_policy
        retries_scheduled = 0
        waiting_scheduled = 0
        abandoned = 0

        # State-dependent reaction: backoff_on_high_error lowers retry propensity slightly when error_rate > 0.7
        eff_retry_p = self.profile.retry_probability
        eff_wait_p = self.profile.wait_probability
        if self.profile.error_reaction == "backoff_on_high_error" and current_error_rate > 0.7:
            eff_retry_p *= 0.75
        elif self.profile.error_reaction == "constant_probe" or self.profile.interaction_mechanism == InteractionMechanism.ICMP_MONITORING:
            eff_retry_p = 0.0
            eff_wait_p = 0.0

        for attempt_idx in sorted(failed_by_attempt.keys()):
            n_failed = failed_by_attempt[attempt_idx]
            if n_failed <= 0:
                continue

            next_attempt = attempt_idx + 1
            can_retry = (
                policy.strategy != RetryStrategyKind.NONE
                and policy.max_retries > 0
                and next_attempt <= policy.max_retries
            )

            if not can_retry:
                # Retry limit exhausted (or retry disabled) -> remaining requests are abandoned/terminal
                abandoned += n_failed
                continue

            # Deterministic integer split conserving n_failed exactly
            n_retry = int(round(n_failed * eff_retry_p))
            n_wait = int(round(n_failed * eff_wait_p)) if attempt_idx == 0 else 0
            if n_retry + n_wait > n_failed:
                n_wait = max(0, n_failed - n_retry)
            n_abandon = n_failed - n_retry - n_wait

            # Schedule retries across 1..3 jittered buckets in cohort mode so jitter visibly spreads spikes!
            if n_retry > 0:
                if policy.jitter_ratio > 0.0 and n_retry >= 3:
                    buckets = min(4, n_retry)
                    base_share = n_retry // buckets
                    rem = n_retry % buckets
                    for b_idx in range(buckets):
                        chunk = base_share + (1 if b_idx < rem else 0)
                        if chunk <= 0:
                            continue
                        delay_ticks = compute_retry_delay_ticks(
                            policy, self.profile.interaction_mechanism, next_attempt, self.retry_rng, self.dt_sec
                        )
                        due_t = tick + delay_ticks
                        bucket_map = self._retry_schedule.setdefault(due_t, {})
                        bucket_map[next_attempt] = bucket_map.get(next_attempt, 0) + chunk
                else:
                    delay_ticks = compute_retry_delay_ticks(
                        policy, self.profile.interaction_mechanism, next_attempt, self.retry_rng, self.dt_sec
                    )
                    due_t = tick + delay_ticks
                    bucket_map = self._retry_schedule.setdefault(due_t, {})
                    bucket_map[next_attempt] = bucket_map.get(next_attempt, 0) + n_retry
                retries_scheduled += n_retry

            # Waiting cohort waits a fraction of patience_sec before re-trying once
            if n_wait > 0:
                wait_delay = max(2, int(round(min(self.profile.patience_sec * 0.4, 8.0) / max(1e-6, self.dt_sec))))
                due_w = tick + wait_delay
                self._wait_schedule[due_w] = self._wait_schedule.get(due_w, 0) + n_wait
                waiting_scheduled += n_wait

            abandoned += n_abandon

        self.total_abandoned += abandoned
        return retries_scheduled, waiting_scheduled, abandoned

    def pending_retry_count(self) -> int:
        scheduled = sum(sum(attempts.values()) for attempts in self._retry_schedule.values())
        waiting = sum(self._wait_schedule.values())
        return scheduled + waiting

    def estimate_affected_actors(self, failed_this_tick: int, pending_total: int) -> int:
        """Bounded cohort estimate of currently affected unique actors (never exceeds population_size)."""
        if self.profile.population_size <= 0:
            return 0
        # Active rate per actor -> translate failed + pending requests into affected actor fraction
        req_per_actor = max(0.05, self.profile.base_request_rate_rps / float(self.profile.population_size))
        est = int(round((failed_this_tick + pending_total) / req_per_actor))
        return max(0, min(self.profile.population_size, est))
