"""Contract-driven state propagation engine, cycle handling, oscillation detection, and bounded attack paths (INFRA-109 / SIM-ENG-11..16).

Hard invariants:
- Single source of truth: ALL edge propagation semantics come exclusively from RelationshipContract (INFRA-61)
  and ComponentContract (SIM-SEM-STATE). Edges without propagation semantics for an EventClass (e.g.,
  MONITORED_BY, LOCATED_IN, BELONGS_TO_ZONE, INSTANCE_OF) NEVER propagate outages or confidentiality leaks.
- Incremental neighbor & dependency-group re-evaluation (O(deg(u)) per changed node) for large graph scalability.
- Permitted functional cycles converge deterministically to FIXED_POINT in finite steps.
- Artificial state oscillations (returning to a previously visited world state vector, A -> B -> A) are
  detected and reported as a controlled TerminationStatus.OSCILLATION_DETECTED.
- Bounded attack-path search replaces exponential path enumeration with deterministic depth, path,
  expansion, and slack-distance pruning strictly obeying RelationshipContract.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import defaultdict, deque
from decimal import Decimal
from enum import Enum
from typing import Any, Callable, Iterable, Literal

from pydantic import ConfigDict

from app.domain.semantics.component_state import (
    ALL_STATE_DIMENSIONS,
    AvailabilityState,
    ConfidentialityState,
    DataState,
    IntegrityState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.relationship_contracts import (
    AVAILABILITY_BLAST_RADIUS_REL_KINDS,
    RELATIONSHIP_CONTRACTS,
    EdgePropagationDecision,
    EventClass,
    PropagationOutcome,
    RelationshipContractError,
    evaluate_edge_propagation,
    get_relationship_contract,
    propagates_availability_failure_for_edge,
)
from app.domain.semantics.unknown_logic import TriState, UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.conflicts import (
    DIMENSION_SEVERITY_RANK,
    ConflictPolicy,
    EffectConflictRecord,
    ProposedSlotWrite,
    resolve_simultaneous_effects,
)
from app.domain.sim_engine.effects import (
    AppliedEffectDelta,
    RelationshipSnapshot,
    SimulationWorldState,
    commit_slot_writes,
)
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailoverOutcome,
    FailureDomainSpec,
    evaluate_dependency_group,
    evaluate_failover,
    expand_common_cause_failures,
)
from app.domain.sim_engine.rule_ir import (
    PreparedRuleSet,
    evaluate_prepared_rule,
    prepare_rule_set,
)
from app.domain.sim_engine.rules import (
    TransitionRule,
)
from app.domain.sim_engine.world_index import (
    FailureDomainIndex,
    build_failure_domain_index,
)

# Canonical contract-derived edge sets shared across validation, Neo4j, failure_sim, attack_sim, and analysis.
AVAILABILITY_PROPAGATION_REL_KINDS: frozenset[str] = AVAILABILITY_BLAST_RADIUS_REL_KINDS

LATERAL_PROPAGATION_REL_KINDS: frozenset[str] = frozenset(
    key
    for key, contract in RELATIONSHIP_CONTRACTS.items()
    if key != "PROTECTED_BY"
    and contract.default_event_matrix.get(EventClass.LATERAL_MOVEMENT, PropagationOutcome.DOES_NOT_PROPAGATE)
    != PropagationOutcome.DOES_NOT_PROPAGATE
)

DATA_FLOW_REL_KINDS: frozenset[str] = frozenset(
    key for key, contract in RELATIONSHIP_CONTRACTS.items() if contract.transfers_data
)


class TerminationStatus(str, Enum):
    """Explicit controlled termination status for propagation and simulation runs (SIM-ENG-16)."""

    FIXED_POINT = "FIXED_POINT"
    QUEUE_EMPTY = "QUEUE_EMPTY"
    OSCILLATION_DETECTED = "OSCILLATION_DETECTED"
    STEP_LIMIT_REACHED = "STEP_LIMIT_REACHED"
    EVENT_LIMIT_REACHED = "EVENT_LIMIT_REACHED"
    WAVE_LIMIT_REACHED = "WAVE_LIMIT_REACHED"
    WALL_TIME_LIMIT_REACHED = "WALL_TIME_LIMIT_REACHED"
    MEMORY_LIMIT_REACHED = "MEMORY_LIMIT_REACHED"
    CANCELLED = "CANCELLED"


class PropagationHopRecord(SemanticStrictModel):
    """Structured audit record for one contract-driven propagation evaluation or transition."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    step_index: int
    sim_time_ms: Decimal = Decimal("0")
    event_class: EventClass
    source_component_uid: str
    target_component_uid: str
    relationship_id: str | None = None
    relationship_type: str | None = None
    contract_summary: str | None = None
    outcome: Literal[
        "PROPAGATED",
        "DEGRADED",
        "ABSORBED_BY_RESILIENCE",
        "BLOCKED",
        "DOES_NOT_PROPAGATE",
        "INDETERMINATE",
        "RULE_EXECUTED",
    ]
    affected_dimension: str | None = None
    before_value: str | None = None
    after_value: str | None = None
    rule_id: str | None = None
    rule_version: str | None = None
    applied_controls: tuple[str, ...] = ()
    assumptions_applied: tuple[str, ...] = ()
    missing_inputs: tuple[str, ...] = ()
    required_capabilities: tuple[str, ...] = ()
    rationale: str = ""


class PropagationResult(SemanticStrictModel):
    """Complete deterministic output of PropagationEngine.propagate()."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    event_class: EventClass
    initial_trigger_uids: tuple[str, ...]
    initial_world: SimulationWorldState
    final_world: SimulationWorldState
    termination_status: TerminationStatus
    steps_executed: int
    events_processed: int
    records: tuple[PropagationHopRecord, ...] = ()
    deltas: tuple[AppliedEffectDelta, ...] = ()
    conflicts: tuple[EffectConflictRecord, ...] = ()
    oscillation_cycle_start_step: int | None = None
    oscillation_cycle_end_step: int | None = None
    oscillation_involved_components: tuple[str, ...] = ()
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE


def _component_state_digest(comp: Any) -> bytes:
    payload = {
        "uid": comp.component_uid,
        "dims": tuple(comp.state.dimension_value(d) for d in ALL_STATE_DIMENSIONS),
        "caps": tuple(
            (k, comp.state.capabilities.statuses[k].value)
            for k in sorted(comp.state.capabilities.statuses.keys())
        ),
        "quantities": tuple(
            (k, str(comp.quantities[k].value), comp.quantities[k].unit)
            for k in sorted(comp.quantities.keys())
        ),
        "properties": comp.properties,
    }
    encoded = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).digest()


def _combine_component_digests(sorted_uids: tuple[str, ...], comp_digests: dict[str, bytes]) -> str:
    h = hashlib.sha256()
    for uid in sorted_uids:
        h.update(comp_digests[uid])
    return h.hexdigest()


def _fast_component_state_hash(comp: Any) -> int:
    """Fast 128-bit BLAKE2b hash of a ComponentSnapshot for O(|changed|) XOR oscillation tracking."""
    st = comp.state
    parts = [
        comp.component_uid,
        st.availability.value,
        st.confidentiality.value,
        st.integrity.value,
        st.execution.value,
        st.security.value,
        st.connectivity.value,
        st.data.value,
        st.replication.value,
        st.recovery.value,
    ]
    cap_statuses = st.capabilities.statuses
    if cap_statuses:
        for k in sorted(cap_statuses.keys()):
            parts.append(f"c:{k}={cap_statuses[k].value}")
    if comp.quantities:
        for k in sorted(comp.quantities.keys()):
            q = comp.quantities[k]
            parts.append(f"q:{k}={q.value}|{q.unit}")
    if comp.properties:
        parts.append("p:" + json.dumps(comp.properties, sort_keys=True, default=str, separators=(",", ":")))
    raw = "\x1f".join(parts).encode("utf-8")
    return int.from_bytes(hashlib.blake2b(raw, digest_size=16).digest(), "big")


def _xor_cycle_matches_exact(
    candidate_step: int,
    current_step: int,
    step_hash_diffs: dict[int, list[tuple[str, int, int]]],
    current_comp_hashes: dict[str, int],
) -> bool:
    """Verify exact per-component equality between candidate_step and current_step on an XOR hit."""
    # For every component modified in (candidate_step, current_step], its earliest old_hash
    # was its exact hash at candidate_step; oscillation holds iff current hash equals that earliest old_hash.
    earliest_before: dict[str, int] = {}
    for s_idx in range(candidate_step + 1, current_step + 1):
        for uid, old_h, _new_h in step_hash_diffs.get(s_idx, ()):
            if uid not in earliest_before:
                earliest_before[uid] = old_h
    return all(current_comp_hashes[uid] == orig_h for uid, orig_h in earliest_before.items())


def world_state_vector_digest(world: SimulationWorldState) -> str:
    """Deterministic SHA-256 hash of the entire component state vector for oscillation & fixed-point checks."""
    sorted_uids = tuple(sorted(world.components.keys()))
    comp_digests = {uid: _component_state_digest(world.components[uid]) for uid in sorted_uids}
    return _combine_component_digests(sorted_uids, comp_digests)


def edge_allows_event_propagation(
    type_key: str,
    event_class: EventClass,
    edge_properties: dict[str, Any] | None = None,
) -> EdgePropagationDecision:
    """Canonical single-source-of-truth edge propagation query."""
    return evaluate_edge_propagation(type_key, event_class, edge_properties)


def _severity_more_severe(dimension: StateDimension, current_val: str, candidate_val: str) -> bool:
    ranks = DIMENSION_SEVERITY_RANK[dimension]
    return ranks.get(candidate_val, 0) > ranks.get(current_val, 0)


def _target_dimension_and_values(
    event_class: EventClass,
    outcome: PropagationOutcome,
    source_is_degraded: bool,
) -> tuple[StateDimension, str] | None:
    if outcome in (PropagationOutcome.DOES_NOT_PROPAGATE, PropagationOutcome.BLOCKED):
        return None
    if outcome == PropagationOutcome.INDETERMINATE:
        return None

    if event_class == EventClass.AVAILABILITY_LOSS:
        if outcome == PropagationOutcome.DEGRADES_ONLY or source_is_degraded:
            return StateDimension.AVAILABILITY, AvailabilityState.DEGRADED.value
        return StateDimension.AVAILABILITY, AvailabilityState.UNAVAILABLE.value
    if event_class == EventClass.DEGRADATION:
        return StateDimension.AVAILABILITY, AvailabilityState.DEGRADED.value
    if event_class == EventClass.CONFIDENTIALITY_BREACH:
        if outcome == PropagationOutcome.DEGRADES_ONLY:
            return StateDimension.CONFIDENTIALITY, ConfidentialityState.AT_RISK.value
        return StateDimension.CONFIDENTIALITY, ConfidentialityState.BREACHED.value
    if event_class == EventClass.INTEGRITY_TAMPERING:
        if outcome == PropagationOutcome.DEGRADES_ONLY:
            return StateDimension.INTEGRITY, IntegrityState.TAMPERED.value
        return StateDimension.INTEGRITY, IntegrityState.CORRUPTED.value
    if event_class == EventClass.LATERAL_MOVEMENT:
        if outcome == PropagationOutcome.DEGRADES_ONLY:
            return StateDimension.SECURITY, SecurityState.POTENTIALLY_COMPROMISED.value
        return StateDimension.SECURITY, SecurityState.COMPROMISED.value
    if event_class == EventClass.RANSOMWARE_PROPAGATION:
        if outcome == PropagationOutcome.DEGRADES_ONLY:
            return StateDimension.DATA, DataState.STALE.value
        return StateDimension.DATA, DataState.CORRUPTED.value
    if event_class == EventClass.STARTUP_DELAY:
        return StateDimension.RECOVERY, "degraded"
    return None


def _check_target_protection_controls(
    target_uid: str,
    event_class: EventClass,
    world: SimulationWorldState,
    *,
    protected_by_uid: dict[str, tuple[RelationshipSnapshot, ...]] | None = None,
) -> tuple[Literal["clear", "blocked", "indeterminate"], tuple[str, ...], tuple[str, ...]]:
    """Inspect outgoing PROTECTED_BY edges on target_uid for security/ransomware event classes."""
    if event_class not in (EventClass.LATERAL_MOVEMENT, EventClass.RANSOMWARE_PROPAGATION):
        return "clear", (), ()

    prot_edges = (
        protected_by_uid.get(target_uid, ())
        if protected_by_uid is not None
        else world.get_index().protected_by(target_uid)
    )
    if not prot_edges:
        return "clear", (), ()

    blocking_controls: list[str] = []
    missing: list[str] = []
    for rel in prot_edges:
        dec = evaluate_edge_propagation("PROTECTED_BY", event_class, rel.properties)
        if dec.outcome == PropagationOutcome.BLOCKED:
            blocking_controls.append(rel.target_uid)
        elif dec.outcome == PropagationOutcome.INDETERMINATE:
            for inp in dec.missing_inputs:
                missing.append(f"relationship.{rel.relationship_id}.{inp}")

    if blocking_controls:
        return "blocked", tuple(sorted(set(blocking_controls))), ()
    if missing:
        return "indeterminate", (), tuple(dict.fromkeys(missing))
    return "clear", (), ()


class PropagationEngine:
    """Unified contract-driven, incremental, cycle-safe, oscillation-detecting propagation engine."""

    def __init__(
        self,
        *,
        unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
        conflict_policy: ConflictPolicy = ConflictPolicy.MOST_SEVERE_WINS,
        max_steps: int = 500,
        max_events: int = 50_000,
    ) -> None:
        if max_steps <= 0 or max_steps > 100_000:
            raise AstValidationError("max_steps must be within 1..100000.")
        if max_events <= 0 or max_events > 250_000:
            raise AstValidationError("max_events must be within 1..250000.")
        self.unknown_data_policy = unknown_data_policy
        self.conflict_policy = conflict_policy
        self.max_steps = max_steps
        self.max_events = max_events

    def propagate(
        self,
        world: SimulationWorldState,
        *,
        initial_trigger_uids: Iterable[str],
        event_class: EventClass = EventClass.AVAILABILITY_LOSS,
        dependency_groups: Iterable[DependencyGroupSpec] = (),
        failover_contracts: Iterable[FailoverContract] = (),
        explicit_domains: Iterable[FailureDomainSpec] = (),
        failed_domain_ids: Iterable[str] = (),
        transition_rules: Iterable[TransitionRule] | PreparedRuleSet = (),
        rule_trigger_event_type: str | None = None,
        precomputed_domains: FailureDomainIndex | None = None,
        cancel_check: Callable[[], bool] | None = None,
        deadline_monotonic: float | None = None,
        memory_check: Callable[[int], bool] | None = None,
    ) -> PropagationResult:
        """Propagate state changes incrementally across RelationshipContracts, resilience groups, and optional rules.

        Never mutates input SimulationWorldState.
        """
        triggers = tuple(sorted(set(u for u in initial_trigger_uids if u in world.components)))
        groups = tuple(sorted(dependency_groups, key=lambda g: (g.consumer_uid, g.group_id)))
        failovers = tuple(sorted(failover_contracts, key=lambda f: (f.primary_uid, f.standby_uid)))
        explicit_domains_tuple = tuple(explicit_domains)
        prepared_rules: PreparedRuleSet | None = None
        if rule_trigger_event_type:
            if isinstance(transition_rules, PreparedRuleSet):
                prepared_rules = transition_rules
            else:
                raw_rules = tuple(transition_rules)
                if raw_rules:
                    prepared_rules = prepare_rule_set(raw_rules)
        active_rules = (
            prepared_rules.rules_for_event_type(rule_trigger_event_type)
            if (prepared_rules is not None and rule_trigger_event_type)
            else ()
        )

        # Reuse cached O(1) topology & PROTECTED_BY indices on SimulationWorldState (zero O(E) rebuild)
        world_idx = world.get_index()
        incoming_by_target = world_idx.incoming_by_uid
        outgoing_by_source = world_idx.outgoing_by_uid
        protected_by_uid = world_idx.protected_by_uid

        groups_by_member: dict[str, list[DependencyGroupSpec]] = defaultdict(list)
        covered_pairs: set[tuple[str, str]] = set()
        for grp in groups:
            for member_uid in grp.member_uids:
                groups_by_member[member_uid].append(grp)
                covered_pairs.add((grp.consumer_uid, member_uid))

        failover_by_primary: dict[str, list[FailoverContract]] = defaultdict(list)
        for fo in failovers:
            failover_by_primary[fo.primary_uid].append(fo)

        current_world = world
        records: list[PropagationHopRecord] = []
        all_deltas: list[AppliedEffectDelta] = []
        all_conflicts: list[EffectConflictRecord] = []

        # Precompute FailureDomainIndex ONCE when availability/degradation or dependency groups are active
        need_domains = (
            bool(groups)
            or bool(failovers)
            or (event_class == EventClass.AVAILABILITY_LOSS and bool(triggers or failed_domain_ids))
        )
        domain_idx: FailureDomainIndex | None = (
            precomputed_domains
            if precomputed_domains is not None
            else (build_failure_domain_index(current_world, explicit_domains_tuple) if need_domains else None)
        )

        # Purely monotonic runs (no custom transition_rules and conflict_policy != MARK_INDETERMINATE)
        # cannot oscillate; skip O(V) state-vector hashing when oscillation is mathematically impossible.
        track_oscillation = bool(active_rules) or self.conflict_policy == ConflictPolicy.MARK_INDETERMINATE
        comp_hashes: dict[str, int] = {}
        state_xor: int = 0
        seen_xor: dict[int, list[int]] = {}
        step_changed_components: dict[int, set[str]] = {}
        step_hash_diffs: dict[int, list[tuple[str, int, int]]] = {}
        if track_oscillation:
            for uid, snap in current_world.components.items():
                h_val = _fast_component_state_hash(snap)
                comp_hashes[uid] = h_val
                state_xor ^= h_val
            seen_xor[state_xor] = [-1]

        # Optional common-cause expansion for availability failures
        frontier: list[str] = list(triggers)
        if event_class == EventClass.AVAILABILITY_LOSS and (triggers or failed_domain_ids):
            cc = expand_common_cause_failures(
                triggers,
                current_world,
                explicit_domains=explicit_domains_tuple,
                failed_domain_ids=failed_domain_ids,
                precomputed_domains=domain_idx,
            )
            cc_extra = [u for u in cc.expanded_failed_uids if u not in set(triggers)]
            if cc_extra:
                cc_writes: list[ProposedSlotWrite] = []
                for uid in cc_extra:
                    cur_avail = current_world.components[uid].state.availability.value
                    if _severity_more_severe(StateDimension.AVAILABILITY, cur_avail, AvailabilityState.UNAVAILABLE.value):
                        cc_writes.append(
                            ProposedSlotWrite(
                                component_uid=uid,
                                target_kind="dimension",
                                target_name=StateDimension.AVAILABILITY.value,
                                new_value=AvailabilityState.UNAVAILABLE.value,
                                priority=200,
                                rule_id="propagation.common_cause",
                                event_id=f"cc_{uid}",
                                occurred_at_ms=Decimal("0"),
                            )
                        )
                        records.append(
                            PropagationHopRecord(
                                step_index=0,
                                event_class=event_class,
                                source_component_uid=triggers[0] if triggers else uid,
                                target_component_uid=uid,
                                outcome="PROPAGATED",
                                affected_dimension=StateDimension.AVAILABILITY.value,
                                before_value=cur_avail,
                                after_value=AvailabilityState.UNAVAILABLE.value,
                                rationale="Common-cause failure across shared FailureDomain.",
                            )
                        )
                if cc_writes:
                    winners, cc_conflicts = resolve_simultaneous_effects(
                        cc_writes, default_policy=self.conflict_policy
                    )
                    current_world, cc_deltas = commit_slot_writes(current_world, winners)
                    all_deltas.extend(cc_deltas)
                    all_conflicts.extend(cc_conflicts)
                    if track_oscillation:
                        cc_diffs: list[tuple[str, int, int]] = []
                        for d in cc_deltas:
                            if not d.was_changed:
                                continue
                            uid = d.component_uid
                            old_h = comp_hashes[uid]
                            new_h = _fast_component_state_hash(current_world.components[uid])
                            comp_hashes[uid] = new_h
                            state_xor ^= old_h ^ new_h
                            cc_diffs.append((uid, old_h, new_h))
                        if cc_diffs:
                            step_hash_diffs[0] = cc_diffs
                        seen_xor.setdefault(state_xor, []).append(0)
                    frontier = sorted(set(frontier) | set(cc_extra))

        step = 0
        events_processed = 0
        termination: TerminationStatus = TerminationStatus.FIXED_POINT
        osc_start: int | None = None
        osc_end: int | None = None
        osc_comps: set[str] = set()

        while frontier:
            if cancel_check is not None and cancel_check():
                termination = TerminationStatus.CANCELLED
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                termination = TerminationStatus.WALL_TIME_LIMIT_REACHED
                break
            if memory_check is not None:
                est_bytes = (
                    len(world.components) * 2048
                    + len(world.relationships) * 512
                    + len(records) * 640
                    + len(all_deltas) * 512
                    + len(all_conflicts) * 512
                    + len(frontier) * 128
                )
                if memory_check(est_bytes):
                    termination = TerminationStatus.MEMORY_LIMIT_REACHED
                    break
            if step >= self.max_steps:
                termination = TerminationStatus.STEP_LIMIT_REACHED
                break
            if events_processed + len(frontier) > self.max_events:
                termination = TerminationStatus.EVENT_LIMIT_REACHED
                break

            step += 1
            active_nodes = sorted(set(frontier))
            events_processed += len(active_nodes)

            wave_writes: list[ProposedSlotWrite] = []
            re_eval_groups: dict[str, DependencyGroupSpec] = {}
            next_frontier_candidates: set[str] = set()

            for src_uid in active_nodes:
                src_comp = current_world.components[src_uid]
                src_avail = src_comp.state.availability
                src_is_degraded = src_avail == AvailabilityState.DEGRADED

                # Collect affected dependency groups incrementally (O(groups touching src_uid))
                for grp in groups_by_member.get(src_uid, ()):
                    re_eval_groups[grp.group_id] = grp

                # Check directional failover absorption on src_uid (for availability/degradation)
                failover_absorbed = False
                failover_degraded = False
                failover_note = ""
                if event_class in (EventClass.AVAILABILITY_LOSS, EventClass.DEGRADATION):
                    for fo_contract in failover_by_primary.get(src_uid, ()):
                        fo_res = evaluate_failover(
                            fo_contract,
                            current_world,
                            explicit_domains=explicit_domains_tuple,
                            policy=self.unknown_data_policy,
                            precomputed_domains=domain_idx,
                        )
                        if fo_res.outcome == FailoverOutcome.FAILOVER_ABSORBED:
                            failover_absorbed = True
                            failover_note = fo_res.rationale
                            break
                        if fo_res.outcome == FailoverOutcome.FAILOVER_DEGRADED:
                            failover_degraded = True
                            failover_note = fo_res.rationale

                # 1. Edge propagation according to EventClass direction & RelationshipContract
                candidate_edges: list[tuple[RelationshipSnapshot, str]] = []
                if event_class in (
                    EventClass.AVAILABILITY_LOSS,
                    EventClass.DEGRADATION,
                    EventClass.STARTUP_DELAY,
                ):
                    # Dependents (incoming edges: dep -> src_uid) + contained children (outgoing CONTAINS)
                    for rel in incoming_by_target.get(src_uid, ()):
                        if rel.type_key != "CONTAINS":
                            candidate_edges.append((rel, rel.source_uid))
                    for rel in outgoing_by_source.get(src_uid, ()):
                        if rel.type_key == "CONTAINS":
                            candidate_edges.append((rel, rel.target_uid))
                else:
                    # Security / Confidentiality / Integrity / Ransomware propagate along outgoing links
                    # (and for HOSTED_ON/CONTAINS upward/downward hosting plane)
                    for rel in outgoing_by_source.get(src_uid, ()):
                        if rel.type_key != "PROTECTED_BY":
                            candidate_edges.append((rel, rel.target_uid))
                    for rel in incoming_by_target.get(src_uid, ()):
                        if rel.type_key == "HOSTED_ON":
                            candidate_edges.append((rel, rel.source_uid))

                candidate_edges.sort(key=lambda pair: (pair[1], pair[0].type_key, pair[0].relationship_id))

                for rel, tgt_uid in candidate_edges:
                    if tgt_uid == src_uid or tgt_uid not in current_world.components:
                        continue
                    # If target consumer has a formal DependencyGroup covering src_uid, defer to group evaluation!
                    if (
                        event_class in (EventClass.AVAILABILITY_LOSS, EventClass.DEGRADATION)
                        and (tgt_uid, src_uid) in covered_pairs
                    ):
                        continue

                    contract = get_relationship_contract(rel.type_key)
                    decision = evaluate_edge_propagation(rel.type_key, event_class, rel.properties)

                    if decision.outcome == PropagationOutcome.DOES_NOT_PROPAGATE:
                        continue

                    if decision.outcome == PropagationOutcome.BLOCKED:
                        records.append(
                            PropagationHopRecord(
                                step_index=step,
                                event_class=event_class,
                                source_component_uid=src_uid,
                                target_component_uid=tgt_uid,
                                relationship_id=rel.relationship_id,
                                relationship_type=rel.type_key,
                                contract_summary=contract.semantic_summary,
                                outcome="BLOCKED",
                                affected_dimension=decision.affected_dimension.value if decision.affected_dimension else None,
                                rationale=decision.rationale,
                            )
                        )
                        continue

                    # Check target's PROTECTED_BY controls for lateral movement / ransomware (O(deg_protected))
                    ctrl_status, ctrl_ids, ctrl_missing = _check_target_protection_controls(
                        tgt_uid, event_class, current_world, protected_by_uid=protected_by_uid
                    )
                    if ctrl_status == "blocked":
                        records.append(
                            PropagationHopRecord(
                                step_index=step,
                                event_class=event_class,
                                source_component_uid=src_uid,
                                target_component_uid=tgt_uid,
                                relationship_id=rel.relationship_id,
                                relationship_type=rel.type_key,
                                contract_summary=contract.semantic_summary,
                                outcome="BLOCKED",
                                affected_dimension=decision.affected_dimension.value if decision.affected_dimension else None,
                                applied_controls=ctrl_ids,
                                rationale=f"Propagation blocked by PROTECTED_BY control(s): {', '.join(ctrl_ids)}.",
                            )
                        )
                        continue

                    effective_outcome = decision.outcome
                    assumptions: list[str] = []
                    missing = list(decision.missing_inputs)
                    if ctrl_status == "indeterminate":
                        effective_outcome = PropagationOutcome.INDETERMINATE
                        missing.extend(ctrl_missing)

                    if effective_outcome == PropagationOutcome.INDETERMINATE:
                        if self.unknown_data_policy == UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED:
                            effective_outcome = PropagationOutcome.PROPAGATES
                            assumptions.append(
                                f"pessimistic_assume_exposed on {rel.relationship_id} ({', '.join(missing)})"
                            )
                        elif self.unknown_data_policy == UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE:
                            records.append(
                                PropagationHopRecord(
                                    step_index=step,
                                    event_class=event_class,
                                    source_component_uid=src_uid,
                                    target_component_uid=tgt_uid,
                                    relationship_id=rel.relationship_id,
                                    relationship_type=rel.type_key,
                                    contract_summary=contract.semantic_summary,
                                    outcome="BLOCKED",
                                    affected_dimension=decision.affected_dimension.value if decision.affected_dimension else None,
                                    assumptions_applied=(
                                        f"optimistic_assume_safe on {rel.relationship_id} ({', '.join(missing)})",
                                    ),
                                    missing_inputs=tuple(dict.fromkeys(missing)),
                                    rationale="Indeterminate edge treated as safe under optimistic policy.",
                                )
                            )
                            continue
                        else:
                            records.append(
                                PropagationHopRecord(
                                    step_index=step,
                                    event_class=event_class,
                                    source_component_uid=src_uid,
                                    target_component_uid=tgt_uid,
                                    relationship_id=rel.relationship_id,
                                    relationship_type=rel.type_key,
                                    contract_summary=contract.semantic_summary,
                                    outcome="INDETERMINATE",
                                    affected_dimension=decision.affected_dimension.value if decision.affected_dimension else None,
                                    missing_inputs=tuple(dict.fromkeys(missing)),
                                    rationale=decision.rationale or "Indeterminate edge propagation due to missing attributes.",
                                )
                            )
                            continue

                    # Honor directional failover absorption before cascading availability loss
                    if failover_absorbed and event_class in (EventClass.AVAILABILITY_LOSS, EventClass.DEGRADATION):
                        records.append(
                            PropagationHopRecord(
                                step_index=step,
                                event_class=event_class,
                                source_component_uid=src_uid,
                                target_component_uid=tgt_uid,
                                relationship_id=rel.relationship_id,
                                relationship_type=rel.type_key,
                                contract_summary=contract.semantic_summary,
                                outcome="ABSORBED_BY_RESILIENCE",
                                affected_dimension=StateDimension.AVAILABILITY.value,
                                rationale=failover_note,
                            )
                        )
                        continue
                    if failover_degraded and event_class == EventClass.AVAILABILITY_LOSS:
                        effective_outcome = PropagationOutcome.DEGRADES_ONLY

                    dim_and_val = _target_dimension_and_values(event_class, effective_outcome, src_is_degraded)
                    if dim_and_val is None:
                        continue
                    dim, new_val = dim_and_val
                    cur_val = current_world.components[tgt_uid].state.dimension_value(dim)

                    if not _severity_more_severe(dim, cur_val, new_val):
                        continue

                    wave_writes.append(
                        ProposedSlotWrite(
                            component_uid=tgt_uid,
                            target_kind="dimension",
                            target_name=dim.value,
                            new_value=new_val,
                            priority=100,
                            rule_id=f"contract.{rel.type_key}",
                            event_id=f"prop_s{step}_{rel.relationship_id}",
                            occurred_at_ms=Decimal("0"),
                        )
                    )
                    records.append(
                        PropagationHopRecord(
                            step_index=step,
                            event_class=event_class,
                            source_component_uid=src_uid,
                            target_component_uid=tgt_uid,
                            relationship_id=rel.relationship_id,
                            relationship_type=rel.type_key,
                            contract_summary=contract.semantic_summary,
                            outcome="DEGRADED" if effective_outcome == PropagationOutcome.DEGRADES_ONLY else "PROPAGATED",
                            affected_dimension=dim.value,
                            before_value=cur_val,
                            after_value=new_val,
                            assumptions_applied=tuple(assumptions),
                            missing_inputs=tuple(dict.fromkeys(missing)) if assumptions else (),
                            rationale=decision.rationale,
                        )
                    )
                    next_frontier_candidates.add(tgt_uid)

                # 2. Optional custom TransitionRules evaluated via compiled IR (supports non-monotonic oscillation detection!)
                if prepared_rules is not None and rule_trigger_event_type and active_rules:
                    for compiled_rule in prepared_rules.matching_rules(
                        rule_trigger_event_type,
                        component_uid=src_comp.component_uid,
                        type_key=src_comp.type_key,
                        category=src_comp.category,
                        tags=src_comp.tags,
                    ):
                        rule = compiled_rule.rule
                        rep = evaluate_prepared_rule(
                            compiled_rule,
                            current_world,
                            src_uid,
                            event_id=f"rule_s{step}_{rule.rule_id}_{src_uid}",
                            event_type=rule_trigger_event_type,
                            policy_override=self.unknown_data_policy,
                        )
                        if rep.proposed_writes:
                            wave_writes.extend(rep.proposed_writes)
                            for pw in rep.proposed_writes:
                                next_frontier_candidates.add(pw.component_uid)
                                before_v: str | None = None
                                if pw.target_kind == "dimension":
                                    before_v = current_world.components[pw.component_uid].state.dimension_value(
                                        StateDimension(pw.target_name)
                                    )
                                records.append(
                                    PropagationHopRecord(
                                        step_index=step,
                                        event_class=event_class,
                                        source_component_uid=src_uid,
                                        target_component_uid=pw.component_uid,
                                        outcome="RULE_EXECUTED",
                                        affected_dimension=pw.target_name if pw.target_kind == "dimension" else None,
                                        before_value=before_v,
                                        after_value=str(pw.new_value),
                                        rule_id=rule.rule_id,
                                        rule_version=rule.version,
                                        required_capabilities=rule.required_actor_capabilities,
                                        assumptions_applied=(
                                            (f"policy={self.unknown_data_policy.value}",)
                                            if rep.evaluation.assumption_applied
                                            else ()
                                        ),
                                        missing_inputs=rep.evaluation.missing_inputs,
                                        rationale=rep.evaluation.rationale,
                                    )
                                )
                        elif rep.evaluation.status.value in ("BLOCKED", "INDETERMINATE"):
                            records.append(
                                PropagationHopRecord(
                                    step_index=step,
                                    event_class=event_class,
                                    source_component_uid=src_uid,
                                    target_component_uid=src_uid,
                                    outcome=rep.evaluation.status.value,  # type: ignore[arg-type]
                                    rule_id=rule.rule_id,
                                    rule_version=rule.version,
                                    required_capabilities=rule.required_actor_capabilities,
                                    missing_inputs=rep.evaluation.missing_inputs,
                                    rationale=rep.evaluation.rationale,
                                )
                            )

            # 3. Re-evaluate affected formal DependencyGroupSpecs (AND/OR/K_OF_N/QUORUM/CAPACITY)
            for grp_id in sorted(re_eval_groups.keys()):
                grp = re_eval_groups[grp_id]
                if grp.consumer_uid not in current_world.components:
                    continue
                grp_eval = evaluate_dependency_group(
                    grp,
                    current_world,
                    explicit_domains=explicit_domains_tuple,
                    policy=self.unknown_data_policy,
                    precomputed_domains=domain_idx,
                )
                cur_avail = current_world.components[grp.consumer_uid].state.availability
                new_avail = grp_eval.resulting_availability

                if grp_eval.satisfied == TriState.TRUE and new_avail == AvailabilityState.OPERATIONAL:
                    records.append(
                        PropagationHopRecord(
                            step_index=step,
                            event_class=event_class,
                            source_component_uid=grp.member_uids[0],
                            target_component_uid=grp.consumer_uid,
                            outcome="ABSORBED_BY_RESILIENCE",
                            affected_dimension=StateDimension.AVAILABILITY.value,
                            before_value=cur_avail.value,
                            after_value=cur_avail.value,
                            rule_id=f"group.{grp.group_id}",
                            rationale=grp_eval.rationale,
                        )
                    )
                elif grp_eval.satisfied == TriState.UNKNOWN and new_avail == AvailabilityState.UNKNOWN:
                    records.append(
                        PropagationHopRecord(
                            step_index=step,
                            event_class=event_class,
                            source_component_uid=grp.member_uids[0],
                            target_component_uid=grp.consumer_uid,
                            outcome="INDETERMINATE",
                            affected_dimension=StateDimension.AVAILABILITY.value,
                            missing_inputs=grp_eval.missing_inputs,
                            rule_id=f"group.{grp.group_id}",
                            rationale=grp_eval.rationale,
                        )
                    )
                elif _severity_more_severe(StateDimension.AVAILABILITY, cur_avail.value, new_avail.value):
                    wave_writes.append(
                        ProposedSlotWrite(
                            component_uid=grp.consumer_uid,
                            target_kind="dimension",
                            target_name=StateDimension.AVAILABILITY.value,
                            new_value=new_avail.value,
                            priority=150,
                            rule_id=f"group.{grp.group_id}",
                            event_id=f"grp_s{step}_{grp.group_id}",
                            occurred_at_ms=Decimal("0"),
                        )
                    )
                    for cap_k, cap_v in sorted(grp_eval.resulting_capabilities.items()):
                        wave_writes.append(
                            ProposedSlotWrite(
                                component_uid=grp.consumer_uid,
                                target_kind="capability",
                                target_name=cap_k,
                                new_value=cap_v,
                                priority=150,
                                rule_id=f"group.{grp.group_id}",
                                event_id=f"grp_s{step}_{grp.group_id}",
                                occurred_at_ms=Decimal("0"),
                            )
                        )
                    records.append(
                        PropagationHopRecord(
                            step_index=step,
                            event_class=event_class,
                            source_component_uid=grp.member_uids[0],
                            target_component_uid=grp.consumer_uid,
                            outcome="DEGRADED" if new_avail == AvailabilityState.DEGRADED else "PROPAGATED",
                            affected_dimension=StateDimension.AVAILABILITY.value,
                            before_value=cur_avail.value,
                            after_value=new_avail.value,
                            rule_id=f"group.{grp.group_id}",
                            rationale=grp_eval.rationale,
                        )
                    )
                    next_frontier_candidates.add(grp.consumer_uid)

            if not wave_writes:
                termination = TerminationStatus.FIXED_POINT
                break

            winners, wave_conflicts = resolve_simultaneous_effects(
                wave_writes, default_policy=self.conflict_policy
            )
            next_world, wave_deltas = commit_slot_writes(current_world, winners)
            changed_deltas = [d for d in wave_deltas if d.was_changed]
            all_deltas.extend(wave_deltas)
            all_conflicts.extend(wave_conflicts)

            if not changed_deltas:
                termination = TerminationStatus.FIXED_POINT
                break

            changed_uids = {d.component_uid for d in changed_deltas}
            current_world = next_world

            # Invalidate precomputed FailureDomainIndex only if a custom rule mutated failure_domain property
            if domain_idx is not None and any(
                d.target_kind == "property" and d.target_name in ("failure_domain", "failure_domains")
                for d in changed_deltas
            ):
                domain_idx = build_failure_domain_index(current_world, explicit_domains_tuple)

            # Incremental O(|changed|) Zobrist XOR oscillation detection with exact collision verification
            if track_oscillation:
                step_changed_components[step] = changed_uids
                diffs_for_step: list[tuple[str, int, int]] = []
                for uid in changed_uids:
                    old_h = comp_hashes[uid]
                    new_h = _fast_component_state_hash(current_world.components[uid])
                    comp_hashes[uid] = new_h
                    state_xor ^= old_h ^ new_h
                    diffs_for_step.append((uid, old_h, new_h))
                step_hash_diffs[step] = diffs_for_step

                candidate_steps = seen_xor.get(state_xor)
                matched_start: int | None = None
                if candidate_steps:
                    for cand_step in candidate_steps:
                        if _xor_cycle_matches_exact(cand_step, step, step_hash_diffs, comp_hashes):
                            matched_start = cand_step
                            break
                if matched_start is not None:
                    osc_start = max(0, matched_start)
                    osc_end = step
                    for s_idx in range(osc_start + 1, step + 1):
                        osc_comps.update(step_changed_components.get(s_idx, set()))
                    termination = TerminationStatus.OSCILLATION_DETECTED
                    break

                seen_xor.setdefault(state_xor, []).append(step)

            frontier = sorted(changed_uids | (next_frontier_candidates & changed_uids))

        return PropagationResult(
            event_class=event_class,
            initial_trigger_uids=triggers,
            initial_world=world,
            final_world=current_world,
            termination_status=termination,
            steps_executed=step,
            events_processed=events_processed,
            records=tuple(records),
            deltas=tuple(all_deltas),
            conflicts=tuple(all_conflicts),
            oscillation_cycle_start_step=osc_start,
            oscillation_cycle_end_step=osc_end,
            oscillation_involved_components=tuple(sorted(osc_comps)),
            unknown_data_policy=self.unknown_data_policy,
        )


def extract_bounded_attack_paths(
    *,
    entries: Iterable[str],
    crown_jewels: set[str],
    adjacency: dict[str, list[tuple[str, str, str, dict[str, Any]]]],
    max_depth: int = 6,
    max_paths: int = 12,
    max_expansions: int = 2000,
    max_slack_hops: int = 1,
) -> list[tuple[list[str], list[str]]]:
    """Bounded, pruned, contract-respecting BFS attack-path finder replacing exponential enumeration (SIM-ENG-16).

    Adjacency maps source_uid -> list[(target_uid, edge_id, rel_type_key, edge_properties)].
    Filters edges through RelationshipContract (LATERAL_MOVEMENT) so non-propagating edges
    (MONITORED_BY, LOCATED_IN, BELONGS_TO_ZONE, air-gapped BACKED_UP_BY, block_prevention PROTECTED_BY)
    are never traversed, and enforces hard caps on depth, total paths, total expansions, and per-node slack.
    """
    if max_depth <= 0 or max_paths <= 0 or max_expansions <= 0:
        return []

    filtered_adj: dict[str, list[tuple[str, str, str]]] = {}
    for src, edges in adjacency.items():
        allowed: list[tuple[str, str, str]] = []
        for tgt, eid, rtype, eprops in edges:
            if rtype == "ESCALATES_TO_PARENT":
                allowed.append((tgt, eid, rtype))
                continue
            try:
                dec = evaluate_edge_propagation(rtype, EventClass.LATERAL_MOVEMENT, eprops)
            except RelationshipContractError:
                continue
            if dec.outcome in (PropagationOutcome.PROPAGATES, PropagationOutcome.DEGRADES_ONLY, PropagationOutcome.INDETERMINATE):
                allowed.append((tgt, eid, rtype))
        allowed.sort(key=lambda item: (item[0], item[1], item[2]))
        if allowed:
            filtered_adj[src] = allowed

    results: list[tuple[list[str], list[str]]] = []
    seen_sigs: set[tuple[str, ...]] = set()
    expansions = 0

    for start in sorted(dict.fromkeys(entries)):
        if len(results) >= max_paths or expansions >= max_expansions:
            break
        best_dist: dict[str, int] = {start: 0}
        queue: deque[tuple[str, list[str], list[str]]] = deque([(start, [start], [])])
        while queue and len(results) < max_paths and expansions < max_expansions:
            cur, node_path, edge_path = queue.popleft()
            expansions += 1
            cur_hops = len(node_path) - 1

            if cur in crown_jewels and (len(node_path) > 1 or cur == start):
                sig = tuple(node_path)
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    results.append((node_path, edge_path))
                if len(results) >= max_paths:
                    break

            if cur_hops >= max_depth:
                continue

            for nxt, eid, _rtype in filtered_adj.get(cur, ()):
                if nxt in node_path:
                    continue
                nxt_hops = cur_hops + 1
                prev_best = best_dist.get(nxt)
                if prev_best is None:
                    best_dist[nxt] = nxt_hops
                elif nxt_hops > prev_best + max_slack_hops:
                    continue
                queue.append((nxt, [*node_path, nxt], [*edge_path, eid]))

    return results


__all__ = [
    "AVAILABILITY_PROPAGATION_REL_KINDS",
    "DATA_FLOW_REL_KINDS",
    "LATERAL_PROPAGATION_REL_KINDS",
    "PropagationEngine",
    "PropagationHopRecord",
    "PropagationResult",
    "TerminationStatus",
    "edge_allows_event_propagation",
    "extract_bounded_attack_paths",
    "propagates_availability_failure_for_edge",
    "world_state_vector_digest",
]
