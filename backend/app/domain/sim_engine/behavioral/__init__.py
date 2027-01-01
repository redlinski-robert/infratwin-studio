"""ADR-016 Phase 2: Behavioral Actor Simulation (BAS) Engine package.

Provides:
- Discriminated 3-archetype actor runtime specs (`HumanActorSpec`, `BotActorSpec`, `AiAgentActorSpec`)
- Unified zero-eval `SignalRef` evaluation across global Signals library (`noise`, `curve`, `expression`, `distribution`)
- Block-based Behavior Flow catalog (Bot FSM/Circuit Breaker, Business Process, AI Agent Policy)
- Deterministic tick engine with strict request conservation, zero-frustration Bot FSM + real Circuit Breaker,
  Business Process SLA execution, and automatic internal scaling (cohorts hidden from actor definitions).
"""
from app.domain.sim_engine.behavioral.engine import (
    resolve_actor_archetype_union,
    run_behavioral_simulation,
)
from app.domain.sim_engine.behavioral.models import (
    BEHAVIOR_FLOW_BLOCK_CATALOG,
    ActorArchetypeUnion,
    ActorCapabilities,
    ActorRunSummary,
    AiAgentActorSpec,
    AiAgentBudgetSpec,
    BehavioralActorBindingInput,
    BehavioralExecuteRequest,
    BehavioralSimulationResult,
    BehavioralTickFrame,
    BotActorSpec,
    BotTriggerSpec,
    BusinessProcessSummary,
    CircuitBreakerSpec,
    ComponentRunSummary,
    FaultWindowSpec,
    HumanActorSpec,
    SignalPreviewRequest,
    SignalRef,
)
from app.domain.sim_engine.behavioral.signal_eval import (
    evaluate_signal_ref,
    preview_signal_definition,
)

__all__ = [
    "BEHAVIOR_FLOW_BLOCK_CATALOG",
    "ActorArchetypeUnion",
    "ActorCapabilities",
    "ActorRunSummary",
    "AiAgentActorSpec",
    "AiAgentBudgetSpec",
    "BehavioralActorBindingInput",
    "BehavioralExecuteRequest",
    "BehavioralSimulationResult",
    "BehavioralTickFrame",
    "BotActorSpec",
    "BotTriggerSpec",
    "BusinessProcessSummary",
    "CircuitBreakerSpec",
    "ComponentRunSummary",
    "FaultWindowSpec",
    "HumanActorSpec",
    "SignalPreviewRequest",
    "SignalRef",
    "evaluate_signal_ref",
    "preview_signal_definition",
    "resolve_actor_archetype_union",
    "run_behavioral_simulation",
]
