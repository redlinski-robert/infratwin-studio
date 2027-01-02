"""ADR-016 Phase 2: Canonical discriminated 3-archetype actor models, SignalRef, Behavior Flow block catalog, and BAS contracts."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel, StrictModel
from app.domain.schemas import Model
from app.domain.sim_engine.playground.actors import RetryPolicySpec

MAX_BAS_DURATION_SEC = 3600
MAX_BAS_SEED = 2**62
INTERNAL_BUCKET_THRESHOLD = 200


class SignalRef(FrozenStrictModel):
    """Reference to a reusable SignalDefinition from the global Signals library."""

    signal_id: str = Field(min_length=1, max_length=80)
    signal_version: int | None = Field(default=None, ge=1, le=100_000)
    cadence: Literal["init_actor", "time_varying", "on_event", "env_reactive"] = "time_varying"
    scale: float = Field(default=1.0, ge=-1e6, le=1e6)
    offset: float = Field(default=0.0, ge=-1e6, le=1e6)
    seed_offset: int = Field(default=0, ge=0, le=1_000_000)


class ActorCapabilities(FrozenStrictModel):
    """Hard actor permissions & caps — NEVER escalated by behavioral dimensions, flows, or pheromones."""

    allowed_actions: tuple[str, ...] = ("http_get", "http_post")
    allowed_protocols: tuple[str, ...] = ("https",)
    can_switch_target: bool = True
    can_use_backoff: bool = True
    max_requests_per_sec_cap: float = Field(default=5000.0, ge=0.0, le=1_000_000.0)
    max_tokens_per_task: int | None = Field(default=None, ge=64, le=2_000_000)


class HumanActorSpec(FrozenStrictModel):
    """Archetype 1: Continuous radar-driven human actor (end-user, power-user, operator)."""

    archetype: Literal["human"] = "human"
    base_request_rate_rps: float = Field(default=50.0, ge=0.0, le=500_000.0)
    demand_signal: SignalRef | None = None
    dimensions: dict[str, float] = Field(
        default_factory=lambda: {
            "patience": 0.65,
            "frustration_accumulation": 0.35,
            "persistence": 0.60,
            "reaction_time": 0.40,
            "retry_tendency": 0.55,
            "abandonment_tendency": 0.25,
            "adaptability": 0.50,
            "technical_skill": 0.50,
            "error_probability": 0.08,
            "risk_tolerance": 0.35,
        }
    )
    behavioral_variability: float = Field(default=0.20, ge=0.0, le=1.0)
    manual_refresh_burst_multiplier: float = Field(default=1.8, ge=1.0, le=10.0)
    optional_decision_flow_id: str | None = Field(default=None, max_length=80)

    @model_validator(mode="after")
    def validate_dimensions(self) -> "HumanActorSpec":
        for key, value in self.dimensions.items():
            if not (0.0 <= value <= 1.0):
                raise ValueError(f"Human dimension '{key}' must be in [0.0, 1.0], got {value}")
        return self


class BotTriggerSpec(FrozenStrictModel):
    kind: Literal["fixed_interval", "cron_burst", "continuous_rate", "event_driven", "queue_poll"] = "fixed_interval"
    interval_sec: float = Field(default=5.0, ge=0.25, le=3600.0)
    rate_rps: float = Field(default=20.0, ge=0.0, le=500_000.0)
    jitter_signal: SignalRef | None = None


class CircuitBreakerSpec(FrozenStrictModel):
    enabled: bool = False
    failure_rate_threshold_pct: float = Field(default=50.0, ge=1.0, le=100.0)
    open_duration_sec: float = Field(default=15.0, ge=1.0, le=600.0)
    half_open_probe_count: int = Field(default=3, ge=1, le=50)


class BotActorSpec(FrozenStrictModel):
    """Archetype 2: Deterministic block-flow & protocol bot (strictly ZERO frustration/patience fields)."""

    archetype: Literal["bot"] = "bot"
    trigger: BotTriggerSpec = Field(default_factory=BotTriggerSpec)
    workflow_flow_id: str | None = Field(default="builtin_exp_backoff_cb_bot", max_length=80)
    workflow_flow_version: int | None = Field(default=None, ge=1, le=100_000)
    retry_policy: RetryPolicySpec = Field(default_factory=RetryPolicySpec)
    circuit_breaker: CircuitBreakerSpec = Field(default_factory=CircuitBreakerSpec)
    timeout_sec: float = Field(default=2.0, ge=0.05, le=120.0)
    concurrency_limit: int = Field(default=32, ge=1, le=100_000)
    respect_retry_after: bool = True
    fallback_target_uids: tuple[str, ...] = ()


class AiAgentBudgetSpec(FrozenStrictModel):
    max_turns_per_task: int = Field(default=12, ge=1, le=100)
    max_delegation_depth: int = Field(default=3, ge=0, le=8)
    avg_prompt_tokens: int = Field(default=1800, ge=50, le=200_000)
    avg_completion_tokens: int = Field(default=450, ge=16, le=64_000)
    context_growth_tokens_per_turn: int = Field(default=350, ge=0, le=32_000)
    max_total_tokens_per_task: int = Field(default=64_000, ge=256, le=2_000_000)
    llm_base_latency_ms: float = Field(default=850.0, ge=10.0, le=60_000.0)
    llm_latency_signal: SignalRef | None = None


class AiAgentActorSpec(FrozenStrictModel):
    """Archetype 3: Cognitive-tool AI agent with explicit MAS hooks (Blackboard, Memory, Pheromones, A2A, Hierarchy)."""

    archetype: Literal["ai_agent"] = "ai_agent"
    agent_role: Literal["coordinator", "planner", "worker", "evaluator", "monitor", "tool_runner"] = "worker"
    policy_flow_id: str | None = Field(default="builtin_ai_coordinator_loop", max_length=80)
    budgets: AiAgentBudgetSpec = Field(default_factory=AiAgentBudgetSpec)
    llm_gateway_component_uid: str | None = Field(default=None, max_length=64)
    tool_target_uids: tuple[str, ...] = ()
    tool_retry_policy: RetryPolicySpec = Field(default_factory=RetryPolicySpec)
    replan_probability_on_tool_error: float = Field(default=0.65, ge=0.0, le=1.0)
    blackboard_id: str | None = Field(default=None, max_length=64)
    shared_memory_id: str | None = Field(default=None, max_length=64)
    pheromone_channels_read: tuple[str, ...] = ()
    pheromone_channels_write: tuple[str, ...] = ()
    a2a_outbound_channel_ids: tuple[str, ...] = ()
    supervisor_actor_id: str | None = Field(default=None, max_length=80)


ActorArchetypeUnion = Annotated[
    HumanActorSpec | BotActorSpec | AiAgentActorSpec,
    Field(discriminator="archetype"),
]


# ---------------------------------------------------------------------------
# Behavior Flow Block Catalog (Bot FSM, Business Process, AI Agent Policy)
# ---------------------------------------------------------------------------

_ALL_FLOW_KINDS = ["bot_workflow", "business_process", "ai_agent_policy", "decision_modifier", "subgraph", "event_flow"]


BEHAVIOR_FLOW_BLOCK_CATALOG: tuple[dict[str, Any], ...] = (
    # --- Shared Unreal Blueprints Flow Control & Loops ---
    {
        "block_type": "branch_if",
        "category": "control",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Branch (If / Else)",
        "label_pl": "Warunek (If / Else)",
        "default_params": {"default_cond": True},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "condition", "pin_type": "bool", "label": "Cond"},
        ],
        "outputs": [
            {"name": "true", "pin_type": "exec", "label": "True"},
            {"name": "false", "pin_type": "exec", "label": "False"},
        ],
    },
    {
        "block_type": "for_loop",
        "category": "control",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "For Loop",
        "label_pl": "Pętla For",
        "default_params": {"count": 3, "max_iterations": 32},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "count", "pin_type": "number", "label": "Count"},
        ],
        "outputs": [
            {"name": "loop_body", "pin_type": "exec", "label": "Loop Body"},
            {"name": "completed", "pin_type": "exec", "label": "Completed"},
            {"name": "index", "pin_type": "number", "label": "Index"},
        ],
    },
    {
        "block_type": "while_loop",
        "category": "control",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "While Loop (Bounded)",
        "label_pl": "Pętla While (z limitem)",
        "default_params": {"max_iterations": 16},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "condition", "pin_type": "bool", "label": "Cond"},
        ],
        "outputs": [
            {"name": "loop_body", "pin_type": "exec", "label": "Loop Body"},
            {"name": "completed", "pin_type": "exec", "label": "Completed"},
            {"name": "iteration", "pin_type": "number", "label": "Iter"},
        ],
    },
    {
        "block_type": "sequence",
        "category": "control",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Sequence",
        "label_pl": "Sekwencja (Then 0/1/2)",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "then_0", "pin_type": "exec", "label": "Then 0"},
            {"name": "then_1", "pin_type": "exec", "label": "Then 1"},
            {"name": "then_2", "pin_type": "exec", "label": "Then 2"},
        ],
    },
    {
        "block_type": "delay_wait",
        "category": "control",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Delay / Wait",
        "label_pl": "Opóźnienie (Delay)",
        "default_params": {"seconds": 0.5},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "seconds", "pin_type": "number", "label": "Sec"},
        ],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Done"}],
    },
    # --- Shared Unreal Blueprints Math & Variables ---
    {
        "block_type": "const_number",
        "category": "math",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Constant Number",
        "label_pl": "Stała liczbowa",
        "default_params": {"value": 1.0},
        "inputs": [],
        "outputs": [{"name": "value", "pin_type": "number", "label": "Val"}],
    },
    {
        "block_type": "math_op",
        "category": "math",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Math (+ − × ÷ min max clamp)",
        "label_pl": "Operacja matematyczna",
        "default_params": {"op": "add", "a": 1.0, "b": 1.0, "min": 0.0, "max": 100.0},
        "inputs": [
            {"name": "a", "pin_type": "number", "label": "A"},
            {"name": "b", "pin_type": "number", "label": "B"},
        ],
        "outputs": [{"name": "result", "pin_type": "number", "label": "Out"}],
    },
    {
        "block_type": "var_get",
        "category": "math",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Get Variable",
        "label_pl": "Odczyt zmiennej",
        "default_params": {"var_name": "counter", "default_value": 0.0},
        "inputs": [],
        "outputs": [{"name": "value", "pin_type": "number", "label": "Val"}],
    },
    {
        "block_type": "var_set",
        "category": "math",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Set Variable",
        "label_pl": "Zapis zmiennej",
        "default_params": {"var_name": "counter", "value": 0.0},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "value", "pin_type": "number", "label": "Val"},
        ],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Out"},
            {"name": "value", "pin_type": "number", "label": "Val"},
        ],
    },
    # --- Shared Unreal Blueprints Logic & Comparisons ---
    {
        "block_type": "compare_op",
        "category": "logic",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Compare (> >= < <= == !=)",
        "label_pl": "Porównanie (> >= < <= == !=)",
        "default_params": {"op": "gt", "a": 0.0, "b": 0.5},
        "inputs": [
            {"name": "a", "pin_type": "number", "label": "A"},
            {"name": "b", "pin_type": "number", "label": "B"},
        ],
        "outputs": [{"name": "result", "pin_type": "bool", "label": "Bool"}],
    },
    {
        "block_type": "logic_op",
        "category": "logic",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Logic (AND / OR / NOT / XOR)",
        "label_pl": "Logika (AND / OR / NOT / XOR)",
        "default_params": {"op": "and"},
        "inputs": [
            {"name": "a", "pin_type": "bool", "label": "A"},
            {"name": "b", "pin_type": "bool", "label": "B"},
        ],
        "outputs": [{"name": "result", "pin_type": "bool", "label": "Bool"}],
    },
    # --- Shared Global Signals & Infrastructure Telemetry ---
    {
        "block_type": "signal_sample",
        "category": "signal",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Sample Global Signal",
        "label_pl": "Pobierz sygnał globalny",
        "default_params": {"signal_key": "builtin_diurnal_web_curve", "scale": 1.0, "offset": 0.0},
        "inputs": [],
        "outputs": [{"name": "value", "pin_type": "number", "label": "Val"}],
    },
    {
        "block_type": "get_metric",
        "category": "signal",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Read Component Metric",
        "label_pl": "Odczytaj metrykę komponentu",
        "default_params": {"metric": "error_rate_pct"},
        "inputs": [],
        "outputs": [{"name": "value", "pin_type": "number", "label": "Val"}],
    },
    # --- Bot Workflow & Protocol FSM blocks ---
    {
        "block_type": "trigger",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Trigger (Interval / Cron / Event)",
        "label_pl": "Wyzwalacz (Interwał / Cron / Zdarzenie)",
        "default_params": {"interval_sec": 5.0},
        "inputs": [],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    {
        "block_type": "circuit_breaker_gate",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Circuit Breaker Gate",
        "label_pl": "Bramka Circuit Breaker",
        "default_params": {"failure_threshold_pct": 50.0, "open_sec": 15.0, "half_open_probes": 3},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "error_rate", "pin_type": "number", "label": "Err %"},
        ],
        "outputs": [
            {"name": "closed", "pin_type": "exec", "label": "Closed"},
            {"name": "open", "pin_type": "exec", "label": "Open (Trip)"},
        ],
    },
    {
        "block_type": "http_call",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "HTTP / API Call",
        "label_pl": "Wywołanie HTTP / API",
        "default_params": {"timeout_sec": 2.0, "method": "POST"},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "timeout_sec", "pin_type": "number", "label": "Timeout"},
        ],
        "outputs": [
            {"name": "ok", "pin_type": "exec", "label": "2xx OK"},
            {"name": "error", "pin_type": "exec", "label": "429/5xx"},
            {"name": "latency_ms", "pin_type": "number", "label": "Lat ms"},
        ],
    },
    {
        "block_type": "status_branch",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Status Branch (2xx / 429 / 5xx)",
        "label_pl": "Rozgałęzienie statusu (2xx / 429 / 5xx)",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "ok_2xx", "pin_type": "exec", "label": "2xx"},
            {"name": "retry_429", "pin_type": "exec", "label": "429/5xx"},
            {"name": "fatal", "pin_type": "exec", "label": "Fatal"},
        ],
    },
    {
        "block_type": "backoff_delay",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Backoff Delay",
        "label_pl": "Opóźnienie Backoff",
        "default_params": {"strategy": "exponential_backoff", "base_sec": 1.0, "max_sec": 16.0, "max_retries": 3},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "attempt", "pin_type": "number", "label": "Attempt"},
        ],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Retry"},
            {"name": "delay_sec", "pin_type": "number", "label": "Delay s"},
        ],
    },
    {
        "block_type": "rate_limit_bucket",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Rate Limit Bucket",
        "label_pl": "Kubełek limitu przepustowości",
        "default_params": {"max_rps": 100.0},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "allowed", "pin_type": "exec", "label": "Allowed"},
            {"name": "throttled", "pin_type": "exec", "label": "429"},
        ],
    },
    {
        "block_type": "switch_target",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Switch Fallback Target",
        "label_pl": "Przełączenie na cel zapasowy",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    {
        "block_type": "health_probe",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Health Probe",
        "label_pl": "Sonda dostępności (Health Probe)",
        "default_params": {"timeout_sec": 1.0},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "healthy", "pin_type": "exec", "label": "Healthy"},
            {"name": "unhealthy", "pin_type": "exec", "label": "Down"},
            {"name": "is_up", "pin_type": "bool", "label": "Up"},
        ],
    },
    {
        "block_type": "dead_letter",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Dead Letter Queue",
        "label_pl": "Kolejka błędów (Dead Letter)",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [],
    },
    {
        "block_type": "complete",
        "category": "bot",
        "flow_kinds": ["bot_workflow"],
        "label": "Complete",
        "label_pl": "Zakończono",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [],
    },
    {
        "block_type": "emit_signal",
        "category": "signal",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Emit Signal / Metric",
        "label_pl": "Emituj sygnał / metrykę",
        "default_params": {"metric_name": "custom_metric"},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "value", "pin_type": "number", "label": "Val"},
        ],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    # --- Business Process blocks ---
    {
        "block_type": "business_trigger",
        "category": "business",
        "flow_kinds": ["business_process"],
        "label": "Process Start Trigger",
        "label_pl": "Start procesu biznesowego",
        "default_params": {},
        "inputs": [],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Start"}],
    },
    {
        "block_type": "business_step",
        "category": "business",
        "flow_kinds": ["business_process"],
        "label": "Business Step",
        "label_pl": "Krok biznesowy",
        "default_params": {"expected_latency_ms": 120.0},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "latency_ms", "pin_type": "number", "label": "Lat ms"},
        ],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Next"},
            {"name": "elapsed_ms", "pin_type": "number", "label": "Elapsed"},
        ],
    },
    {
        "block_type": "component_call",
        "category": "business",
        "flow_kinds": ["business_process"],
        "label": "Infrastructure Component Call",
        "label_pl": "Wywołanie komponentu infrastruktury",
        "default_params": {"expected_latency_ms": 180.0, "critical": True},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "ok", "pin_type": "exec", "label": "OK"},
            {"name": "error", "pin_type": "exec", "label": "Error"},
            {"name": "latency_ms", "pin_type": "number", "label": "Lat ms"},
        ],
    },
    {
        "block_type": "decision_gate",
        "category": "business",
        "flow_kinds": ["business_process", "decision_modifier"],
        "label": "Decision Gate",
        "label_pl": "Bramka decyzyjna",
        "default_params": {"default_cond": True},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "condition", "pin_type": "bool", "label": "Cond"},
        ],
        "outputs": [
            {"name": "true", "pin_type": "exec", "label": "Yes"},
            {"name": "false", "pin_type": "exec", "label": "No"},
        ],
    },
    {
        "block_type": "sla_timer",
        "category": "business",
        "flow_kinds": ["business_process"],
        "label": "SLA Timer Checkpoint",
        "label_pl": "Punkt kontrolny SLA",
        "default_params": {"sla_limit_ms": 2500.0},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "limit_ms", "pin_type": "number", "label": "SLA ms"},
        ],
        "outputs": [
            {"name": "within_sla", "pin_type": "exec", "label": "Within SLA"},
            {"name": "breached", "pin_type": "exec", "label": "Breached"},
            {"name": "elapsed_ms", "pin_type": "number", "label": "Elapsed"},
        ],
    },
    {
        "block_type": "business_complete",
        "category": "business",
        "flow_kinds": ["business_process"],
        "label": "Process Completed",
        "label_pl": "Zakończenie procesu",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [],
    },
    {
        "block_type": "business_compensate",
        "category": "business",
        "flow_kinds": ["business_process"],
        "label": "Rollback / Compensation",
        "label_pl": "Kompensacja / Wycofanie",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [],
    },
    # --- AI Agent Policy & MAS blocks ---
    {
        "block_type": "mas_observe",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "Observe Pheromones & Queue",
        "label_pl": "Obserwacja feromonów i kolejki",
        "default_params": {"channel_key": "congestion_avoid"},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Out"},
            {"name": "intensity", "pin_type": "number", "label": "Pheromone"},
        ],
    },
    {
        "block_type": "shared_memory_read",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "Shared Memory Read",
        "label_pl": "Odczyt wspólnej pamięci",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Out"},
            {"name": "hit", "pin_type": "bool", "label": "Cache Hit"},
            {"name": "poisoned", "pin_type": "bool", "label": "Poisoned"},
        ],
    },
    {
        "block_type": "shared_memory_write",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "Shared Memory Write",
        "label_pl": "Zapis do wspólnej pamięci",
        "default_params": {},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    {
        "block_type": "llm_plan",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "LLM Reasoning Turn",
        "label_pl": "Tura wnioskowania LLM",
        "default_params": {"tokens": 2200, "latency_ms": 650.0},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "max_tokens", "pin_type": "number", "label": "Budget"},
        ],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Next"},
            {"name": "budget_hit", "pin_type": "exec", "label": "Cap Hit"},
            {"name": "tokens_used", "pin_type": "number", "label": "Tokens"},
        ],
    },
    {
        "block_type": "tool_call",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "Tool Service Call",
        "label_pl": "Wywołanie narzędzia",
        "default_params": {"expected_latency_ms": 140.0},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "ok", "pin_type": "exec", "label": "OK"},
            {"name": "error", "pin_type": "exec", "label": "Error"},
            {"name": "latency_ms", "pin_type": "number", "label": "Lat ms"},
        ],
    },
    {
        "block_type": "a2a_or_blackboard",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "Delegate (A2A / Blackboard)",
        "label_pl": "Delegacja (A2A / Tablica)",
        "default_params": {"fan_out": 2},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "fan_out", "pin_type": "number", "label": "Fan-out"},
        ],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Done"}],
    },
    {
        "block_type": "pheromone_deposit",
        "category": "ai_mas",
        "flow_kinds": ["ai_agent_policy"],
        "label": "Deposit Digital Pheromone",
        "label_pl": "Depozyt cyfrowego feromonu",
        "default_params": {"channel_key": "congestion_avoid", "amount": 0.25},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "amount", "pin_type": "number", "label": "Amount"},
        ],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    # --- Modular Simulation Event / Disruption Flow blocks ---
    {
        "block_type": "event_trigger",
        "category": "event",
        "flow_kinds": ["event_flow"],
        "label": "Event Trigger (Start)",
        "label_pl": "Wyzwalacz zdarzenia (Start)",
        "default_params": {"duration_min": 45.0, "severity": 3.0},
        "inputs": [],
        "outputs": [
            {"name": "exec_out", "pin_type": "exec", "label": "Start"},
            {"name": "duration_min", "pin_type": "number", "label": "Dur (min)"},
            {"name": "severity", "pin_type": "number", "label": "Severity"},
        ],
    },
    {
        "block_type": "read_component_prop",
        "category": "event",
        "flow_kinds": _ALL_FLOW_KINDS,
        "label": "Read Infrastructure Property (3VL)",
        "label_pl": "Odczytaj właściwość komponentu (3VL)",
        "default_params": {"property_key": "battery_runtime_minutes", "fallback_value": 0.0, "fallback_bool": False},
        "inputs": [],
        "outputs": [
            {"name": "value", "pin_type": "number", "label": "Num"},
            {"name": "bool_val", "pin_type": "bool", "label": "Bool"},
            {"name": "is_known", "pin_type": "bool", "label": "Known"},
        ],
    },
    {
        "block_type": "check_control",
        "category": "event",
        "flow_kinds": ["event_flow", "decision_modifier"],
        "label": "Check Protection / Control (3VL)",
        "label_pl": "Sprawdź zabezpieczenie / mechanizm (3VL)",
        "default_params": {"control_key": "auto_transfer_switch"},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [
            {"name": "active", "pin_type": "exec", "label": "Active"},
            {"name": "inactive", "pin_type": "exec", "label": "Inactive"},
            {"name": "unknown", "pin_type": "exec", "label": "Unknown"},
            {"name": "is_active", "pin_type": "bool", "label": "Active?"},
        ],
    },
    {
        "block_type": "emit_state_effect",
        "category": "event",
        "flow_kinds": ["event_flow"],
        "label": "Emit Infrastructure State Effect",
        "label_pl": "Emituj efekt stanu infrastruktury",
        "default_params": {
            "failure_mode": "power_outage",
            "availability": "unavailable",
            "execution": "stopped",
            "reversible": True,
            "replace_mult": 0.0,
            "degrade_only": False,
        },
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "grace_delay_min", "pin_type": "number", "label": "Grace (min)"},
        ],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    {
        "block_type": "emit_secondary_event",
        "category": "event",
        "flow_kinds": ["event_flow"],
        "label": "Emit Follow-up Event",
        "label_pl": "Emituj zdarzenie wtórne",
        "default_params": {"event_type": "evt.power_restored", "delay_min": 0.0, "reversible": True},
        "inputs": [
            {"name": "exec_in", "pin_type": "exec", "label": "In"},
            {"name": "delay_min", "pin_type": "number", "label": "Delay min"},
        ],
        "outputs": [{"name": "exec_out", "pin_type": "exec", "label": "Out"}],
    },
    {
        "block_type": "absorb_event",
        "category": "event",
        "flow_kinds": ["event_flow"],
        "label": "Absorb / Mitigate Locally",
        "label_pl": "Pochłoń zdarzenie (mitygacja lokalna)",
        "default_params": {"reason": "Absorbed by local redundancy / buffer", "degrade_redundancy": True},
        "inputs": [{"name": "exec_in", "pin_type": "exec", "label": "In"}],
        "outputs": [],
    },
)


# ---------------------------------------------------------------------------
# Request & Result Contracts
# ---------------------------------------------------------------------------


class SignalPreviewRequest(StrictModel):
    steps: int = Field(default=60, ge=2, le=500)
    dt_sec: float = Field(default=1.0, ge=0.25, le=60.0)
    seed: int = Field(default=42, ge=0, le=MAX_BAS_SEED)
    consumer_id: str = Field(default="preview", min_length=1, max_length=64)
    spec_override: dict[str, Any] | None = None
    sharing_mode_override: Literal["shared_signal", "independent_stream"] | None = None


class BehaviorFlowPreviewRequest(StrictModel):
    flow_kind: Literal[
        "bot_workflow",
        "ai_agent_policy",
        "business_process",
        "decision_modifier",
        "subgraph",
        "event_flow",
    ] = "business_process"
    graph: dict[str, Any]
    time_sec: float = Field(default=0.0, ge=0.0, le=86_400.0)
    seed: int = Field(default=42, ge=0, le=MAX_BAS_SEED)
    component_metrics: dict[str, dict[str, float]] = Field(default_factory=dict)
    event_context: dict[str, Any] = Field(default_factory=dict)


class FaultWindowSpec(FrozenStrictModel):
    """Deterministic component degradation / outage window during a BAS run."""

    component_id: str = Field(min_length=1, max_length=80)
    start_sec: float = Field(ge=0.0, le=MAX_BAS_DURATION_SEC)
    end_sec: float = Field(gt=0.0, le=MAX_BAS_DURATION_SEC)
    capacity_scale: float = Field(default=0.2, ge=0.0, le=2.0)
    added_latency_ms: float = Field(default=350.0, ge=0.0, le=60_000.0)
    forced_error_rate_pct: float = Field(default=80.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def validate_window(self) -> "FaultWindowSpec":
        if self.end_sec <= self.start_sec:
            raise ValueError("FaultWindowSpec end_sec must exceed start_sec")
        return self


class BehavioralActorBindingInput(StrictModel):
    actor_id: str = Field(min_length=1, max_length=80)
    instance_count: int | None = Field(default=None, ge=1, le=100_000)
    target_component_ids: list[str] = Field(default_factory=list, max_length=64)
    business_flow_id: str | None = Field(default=None, max_length=80)
    enabled: bool = True


class BehavioralExecuteRequest(StrictModel):
    scenario_id: str | None = Field(default=None, max_length=36)
    twin_id: str | None = Field(default=None, max_length=36)
    model: Model | None = None
    duration_sec: int = Field(default=60, ge=5, le=MAX_BAS_DURATION_SEC)
    dt_sec: float = Field(default=1.0, ge=0.25, le=5.0)
    seed: int = Field(default=42, ge=0, le=MAX_BAS_SEED)
    actor_bindings: list[BehavioralActorBindingInput] = Field(default_factory=list, max_length=32)
    fault_windows: list[FaultWindowSpec] = Field(default_factory=list, max_length=64)
    mas_topology: dict[str, Any] | None = None
    persist_execution: bool = True


class ActorRunSummary(FrozenStrictModel):
    actor_id: str
    actor_key: str
    name: str
    archetype: Literal["human", "bot", "ai_agent"]
    instance_count: int
    internal_execution_strategy: Literal["discrete_instances", "internal_bucket_aggregation"]
    total_emitted: int
    total_succeeded: int
    total_failed: int
    total_retried: int
    total_circuit_blocked: int
    total_fallback_routed: int
    total_dead_letter: int
    total_abandoned: int
    has_frustration: bool
    avg_frustration: float | None = None
    max_frustration: float | None = None
    circuit_breaker_enabled: bool = False
    circuit_breaker_trips: int = 0
    circuit_breaker_recoveries: int = 0
    final_circuit_state: Literal["disabled", "closed", "open", "half_open"] = "disabled"
    llm_calls: int = 0
    tool_calls: int = 0
    tokens_consumed: int = 0
    budget_exhausted_tasks: int = 0
    final_state_distribution: dict[str, int] = Field(default_factory=dict)


class BusinessProcessSummary(FrozenStrictModel):
    flow_id: str
    flow_key: str
    name: str
    sla_target_ms: float | None = None
    executions: int
    completed: int
    compensated: int
    sla_met_count: int
    sla_met_pct: float | None = None
    avg_duration_ms: float | None = None
    bound_components: tuple[str, ...] = ()


class ComponentRunSummary(FrozenStrictModel):
    component_id: str
    component_uid: str | None = None
    name: str
    data_presence: Literal["OBSERVED", "NOT_APPLICABLE"]
    total_requests: int
    total_errors: int
    peak_rps: float | None = None
    avg_latency_ms: float | None = None
    error_rate_pct: float | None = None


class BehavioralTickFrame(FrozenStrictModel):
    tick: int
    time_sec: float
    total_emitted: int
    total_succeeded: int
    total_failed: int
    total_circuit_blocked: int
    total_abandoned: int
    actor_states: dict[str, dict[str, Any]] = Field(default_factory=dict)
    component_metrics: dict[str, dict[str, float]] = Field(default_factory=dict)
    pheromone_intensities: dict[str, float] = Field(default_factory=dict)
    a2a_emitters: tuple[dict[str, Any], ...] = ()


class BehavioralSimulationResult(FrozenStrictModel):
    execution_id: str
    mode: Literal["behavioral_actor"] = "behavioral_actor"
    model_digest: str
    manifest_digest: str
    result_digest: str
    duration_sec: int
    dt_sec: float
    seed: int
    wall_time_ms: float
    request_conservation_ok: bool
    base_snapshot_immutable: bool = True
    manifest: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    actor_summaries: tuple[ActorRunSummary, ...] = ()
    business_process_summaries: tuple[BusinessProcessSummary, ...] = ()
    component_summaries: tuple[ComponentRunSummary, ...] = ()
    mas_summary: dict[str, Any] | None = None
    pheromone_overlay: dict[str, float] = Field(default_factory=dict)
    a2a_emitters: tuple[dict[str, Any], ...] = ()
    frames: tuple[BehavioralTickFrame, ...] = ()
