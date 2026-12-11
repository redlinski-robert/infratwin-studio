"""Non-destructive Modifier Stack, declarative ScenarioGraphDelta, and shared graph scope selection.

Architectural invariants:
- Base infrastructure Model / Snapshot is NEVER mutated (verified via `compute_model_domain_signature`).
- Stack composition order (how modifiers build declarative overrides) is strictly separated from
  chronological runtime execution order (sorted by `(occurred_at_ms, -priority, ...)` via `SimulationEvent`).
- Shared scope selection (`resolve_component_scope`) strictly separates `graph_distance`
  (BFS topology hops), `component_hierarchy`, `failure_domain` (`build_failure_domain_index`),
  `group_or_layer`, and `explicit_selection` from layout coordinates (`spatial_distance`).
- Conflict resolution reuses `ConflictPolicy` from `app.domain.sim_engine.conflicts`.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from decimal import Decimal
from enum import Enum
from typing import Any

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Model, Node
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.events import SimulationEvent, event_sort_key
from app.domain.sim_engine.playground.actors import ActorProfile, RetryPolicySpec
from app.domain.sim_engine.playground.prng import NoiseGeneratorSpec
from app.domain.sim_engine.runtime import world_and_uid_map_from_domain_model
from app.domain.sim_engine.world_index import build_failure_domain_index
from app.domain.simulation_contract import compute_model_domain_signature

MAX_MODIFIERS = 128


class SelectionMode(str, Enum):
    """Shared non-destructive component scoping modes (topology, hierarchy, failure domain, layer, explicit)."""

    EXPLICIT_SELECTION = "explicit_selection"
    GRAPH_DISTANCE = "graph_distance"
    COMPONENT_HIERARCHY = "component_hierarchy"
    FAILURE_DOMAIN = "failure_domain"
    GROUP_OR_LAYER = "group_or_layer"
    SPATIAL_DISTANCE = "spatial_distance"


class ModifierType(str, Enum):
    BASE_SNAPSHOT = "base_snapshot"
    ACTOR_POPULATION = "actor_population"
    TRAFFIC_GENERATOR = "traffic_generator"
    NOISE_INJECTION = "noise_injection"
    COMPONENT_FAILURE = "component_failure"
    RETRY_POLICY = "retry_policy"
    NETWORK_DEGRADATION = "network_degradation"
    RECOVERY_EVENT = "recovery_event"
    RELATIONSHIP_DEACTIVATION = "relationship_deactivation"
    OPERATOR_BINDING = "operator_binding"


class TimeWindowSpec(FrozenStrictModel):
    start_sec: float = Field(default=0.0, ge=0.0, le=86_400.0)
    end_sec: float | None = Field(default=None, ge=0.0, le=86_400.0)

    @model_validator(mode="after")
    def validate_window(self) -> "TimeWindowSpec":
        if self.end_sec is not None and self.end_sec < self.start_sec:
            raise AstValidationError(f"TimeWindowSpec end_sec ({self.end_sec}) < start_sec ({self.start_sec}).")
        return self


class ModifierScope(FrozenStrictModel):
    component_ids: tuple[str, ...] = ()
    relationship_ids: tuple[str, ...] = ()
    layers: tuple[str, ...] = ()
    component_types: tuple[str, ...] = ()
    selection_mode: SelectionMode = SelectionMode.EXPLICIT_SELECTION


class ModifierStackItem(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    order: int = Field(ge=0, le=10_000)
    enabled: bool = True
    name: str = Field(min_length=1, max_length=120)
    modifier_type: ModifierType
    params: dict[str, Any] = Field(default_factory=dict)
    scope: ModifierScope = Field(default_factory=ModifierScope)
    time_window: TimeWindowSpec | None = None
    priority: int = Field(default=100, ge=0, le=10_000)
    conflict_policy: ConflictPolicy = ConflictPolicy.PRIORITY_WINS


class ModifierConflictRecord(FrozenStrictModel):
    target_key: str
    winning_modifier_id: str
    competing_modifier_ids: tuple[str, ...]
    policy: ConflictPolicy
    reason: str


class ScenarioGraphDelta(FrozenStrictModel):
    """Non-destructive declarative graph delta computed from Base Snapshot + enabled Modifiers."""

    base_domain_signature: str
    deactivated_relationship_ids: tuple[str, ...] = ()
    masked_component_ids: tuple[str, ...] = ()
    initial_failed_component_ids: tuple[str, ...] = ()
    component_capacity_multipliers: dict[str, float] = Field(default_factory=dict)
    component_latency_add_ms: dict[str, float] = Field(default_factory=dict)
    component_error_bias: dict[str, float] = Field(default_factory=dict)
    component_noise: dict[str, NoiseGeneratorSpec] = Field(default_factory=dict)
    traffic_multiplier: float = 1.0
    traffic_noise: NoiseGeneratorSpec | None = None
    retry_policy_override: RetryPolicySpec | None = None
    actor_profile_overrides: tuple[ActorProfile, ...] = ()
    scheduled_events: tuple[SimulationEvent, ...] = ()
    stack_execution_order: tuple[str, ...] = ()
    chronological_event_order: tuple[str, ...] = ()
    conflicts: tuple[ModifierConflictRecord, ...] = ()


def _infer_builtin_layer(node: Node) -> str:
    tk = node.type_key.lower()
    if any(k in tk for k in ("load_balancer", "nginx", "haproxy", "firewall", "router", "switch", "vpn", "dns", "cdn")):
        return "network"
    if any(k in tk for k in ("postgres", "mysql", "mongo", "redis", "db", "database", "storage", "s3", "elastic")):
        return "data"
    if any(k in tk for k in ("kafka", "rabbit", "queue", "broker", "mq")):
        return "integration"
    if any(k in tk for k in ("iam", "auth", "vault", "waf", "siem")):
        return "security"
    if any(k in tk for k in ("k8s", "docker", "vm", "host", "server", "proxmox", "hyper", "bare_metal")):
        return "compute"
    return "application"


def resolve_component_scope(
    model: Model,
    *,
    mode: SelectionMode = SelectionMode.EXPLICIT_SELECTION,
    anchor_component_id: str | None = None,
    explicit_component_ids: tuple[str, ...] = (),
    max_hops: int = 1,
    spatial_radius: float = 180.0,
    target_component_types: tuple[str, ...] = (),
    target_layers: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """Pure, non-mutating component scoping helper decoupled from any presentation tool.

    Strictly separates logical graph distance (`GRAPH_DISTANCE`), component hierarchy,
    failure-domain membership (`build_failure_domain_index`), layer filtering, and layout coordinates.
    """
    nodes_by_id = {c.id: c for c in model.components}
    selected: set[str] = set()

    if mode == SelectionMode.EXPLICIT_SELECTION:
        for cid in explicit_component_ids:
            if cid in nodes_by_id:
                selected.add(cid)
        if not selected and anchor_component_id and anchor_component_id in nodes_by_id:
            selected.add(anchor_component_id)

    elif mode == SelectionMode.GRAPH_DISTANCE:
        adj: dict[str, list[str]] = defaultdict(list)
        for rel in model.relationships:
            adj[rel.source].append(rel.target)
            adj[rel.target].append(rel.source)
        for k in adj:
            adj[k].sort()
        seeds = [cid for cid in explicit_component_ids if cid in nodes_by_id]
        if anchor_component_id and anchor_component_id in nodes_by_id and anchor_component_id not in seeds:
            seeds.insert(0, anchor_component_id)
        if seeds:
            seen: dict[str, int] = {s: 0 for s in seeds}
            q: deque[tuple[str, int]] = deque((s, 0) for s in sorted(seeds))
            while q:
                cur, d = q.popleft()
                if d >= max_hops:
                    continue
                for nxt in adj.get(cur, ()):
                    if nxt not in seen:
                        seen[nxt] = d + 1
                        q.append((nxt, d + 1))
            selected.update(seen.keys())

    elif mode == SelectionMode.COMPONENT_HIERARCHY:
        children_by_parent: dict[str, list[str]] = defaultdict(list)
        for node in model.components:
            if node.parent_id:
                children_by_parent[node.parent_id].append(node.id)
        roots = [cid for cid in explicit_component_ids if cid in nodes_by_id]
        if anchor_component_id and anchor_component_id in nodes_by_id and anchor_component_id not in roots:
            roots.insert(0, anchor_component_id)
        q_h: deque[str] = deque(sorted(roots))
        selected.update(roots)
        while q_h:
            cur = q_h.popleft()
            for child in sorted(children_by_parent.get(cur, ())):
                if child not in selected:
                    selected.add(child)
                    q_h.append(child)

    elif mode == SelectionMode.FAILURE_DOMAIN:
        world, uid_map = world_and_uid_map_from_domain_model(model)
        rev_uid = {uid: nid for nid, uid in uid_map.items()}
        domain_index = build_failure_domain_index(world)
        anchor_id = anchor_component_id or (explicit_component_ids[0] if explicit_component_ids else None)
        if anchor_id and anchor_id in uid_map:
            anchor_uid = uid_map[anchor_id]
            selected.add(anchor_id)
            for dom in domain_index.domains_by_uid.get(anchor_uid, ()):
                for member_uid in dom.member_component_uids:
                    nid = rev_uid.get(member_uid)
                    if nid and nid in nodes_by_id:
                        selected.add(nid)

    elif mode == SelectionMode.GROUP_OR_LAYER:
        layers_set = set(target_layers)
        if not layers_set and anchor_component_id and anchor_component_id in nodes_by_id:
            layers_set.add(
                str(nodes_by_id[anchor_component_id].properties.get("layer") or _infer_builtin_layer(nodes_by_id[anchor_component_id]))
            )
        for cid, node in sorted(nodes_by_id.items()):
            n_layer = str(node.properties.get("layer") or _infer_builtin_layer(node))
            if n_layer in layers_set:
                selected.add(cid)

    elif mode == SelectionMode.SPATIAL_DISTANCE:
        if anchor_component_id and anchor_component_id in nodes_by_id:
            anchor = nodes_by_id[anchor_component_id]
            ax, ay = float(anchor.layout.x), float(anchor.layout.y)
            for cid, node in sorted(nodes_by_id.items()):
                if math.hypot(float(node.layout.x) - ax, float(node.layout.y) - ay) <= spatial_radius + 1e-9:
                    selected.add(cid)

    # Apply component type & layer filters deterministically
    result: list[str] = []
    for cid in sorted(selected):
        node = nodes_by_id[cid]
        if target_component_types and node.type_key not in target_component_types:
            continue
        if target_layers:
            node_layer = str(node.properties.get("layer") or _infer_builtin_layer(node))
            if node_layer not in target_layers:
                continue
        result.append(cid)
    return tuple(result)


def compile_modifier_stack(
    base_model: Model,
    modifiers: tuple[ModifierStackItem, ...] | list[ModifierStackItem],
    *,
    default_conflict_policy: ConflictPolicy = ConflictPolicy.PRIORITY_WINS,
) -> ScenarioGraphDelta:
    """Compile ordered scenario modifiers over an immutable Base Snapshot into ScenarioGraphDelta + SimulationEvents.

    Strictly separates:
    1. Stack composition order (`order`, ascending) for declarative scenario overrides.
    2. Chronological runtime execution order (canonical `SimulationEvent` sort key by `occurred_at_ms`).
    """
    if len(modifiers) > MAX_MODIFIERS:
        raise AstValidationError(f"Modifier stack exceeds MAX_MODIFIERS ({MAX_MODIFIERS}).")

    base_sig = compute_model_domain_signature(base_model)
    valid_comp_ids = {c.id for c in base_model.components}
    valid_rel_ids = {r.id for r in base_model.relationships}

    ordered_mods = sorted([m for m in modifiers if m.enabled], key=lambda item: (item.order, item.id))

    masked_ids: set[str] = set()
    deactivated_rels: set[str] = set()
    initial_failed: set[str] = set()
    cap_mult: dict[str, float] = {}
    lat_add: dict[str, float] = {}
    err_bias: dict[str, float] = {}
    comp_noise: dict[str, NoiseGeneratorSpec] = {}
    traffic_mult = 1.0
    traffic_noise: NoiseGeneratorSpec | None = None
    retry_override: RetryPolicySpec | None = None
    actor_overrides: list[ActorProfile] = []
    events: list[SimulationEvent] = []
    conflicts: list[ModifierConflictRecord] = []

    slot_owners: dict[str, tuple[ModifierStackItem, Any]] = {}

    def _resolve_slot(slot_key: str, mod: ModifierStackItem, new_val: Any) -> bool:
        prev = slot_owners.get(slot_key)
        if prev is None:
            slot_owners[slot_key] = (mod, new_val)
            return True
        prev_mod, prev_val = prev
        if prev_val == new_val:
            return True
        policy = mod.conflict_policy or default_conflict_policy
        if policy == ConflictPolicy.ERROR_ON_CONFLICT:
            raise AstValidationError(
                f"Conflicting modifiers on '{slot_key}': '{prev_mod.id}' vs '{mod.id}' under error_on_conflict."
            )
        if policy == ConflictPolicy.MOST_SEVERE_WINS:
            wins = str(new_val) > str(prev_val)
            winner = mod if wins else prev_mod
            conflicts.append(
                ModifierConflictRecord(
                    target_key=slot_key,
                    winning_modifier_id=winner.id,
                    competing_modifier_ids=(prev_mod.id, mod.id),
                    policy=policy,
                    reason="Resolved deterministically via most_severe_wins.",
                )
            )
            if wins:
                slot_owners[slot_key] = (mod, new_val)
            return wins
        wins = mod.priority >= prev_mod.priority
        winner = mod if wins else prev_mod
        conflicts.append(
            ModifierConflictRecord(
                target_key=slot_key,
                winning_modifier_id=winner.id,
                competing_modifier_ids=(prev_mod.id, mod.id),
                policy=policy,
                reason=f"Priority {winner.priority} resolved modifier conflict between '{prev_mod.id}' and '{mod.id}'.",
            )
        )
        if wins:
            slot_owners[slot_key] = (mod, new_val)
        return wins

    def _scope_cids(mod: ModifierStackItem) -> list[str]:
        if mod.scope.component_ids:
            return [cid for cid in mod.scope.component_ids if cid in valid_comp_ids]
        return []

    def _schedule_event(
        event_type: str,
        target_uid: str,
        start_sec: float,
        mod: ModifierStackItem,
        payload: dict[str, Any],
        duration_sec: float | None = None,
    ) -> None:
        events.append(
            SimulationEvent(
                event_type=event_type,
                target_component_uid=target_uid,
                rule_id=mod.id,
                occurred_at_ms=Decimal(str(round(start_sec * 1000.0, 3))),
                duration_ms=Decimal(str(round(duration_sec * 1000.0, 3))) if duration_sec and duration_sec > 0 else None,
                priority=mod.priority,
                reversible=bool(duration_sec and duration_sec > 0),
                payload=payload,
            )
        )

    for mod in ordered_mods:
        mt = mod.modifier_type
        tw = mod.time_window
        start_sec = tw.start_sec if tw else 0.0
        end_sec = tw.end_sec if tw else None
        dur_sec = (end_sec - start_sec) if (end_sec is not None and end_sec > start_sec) else None
        cids = _scope_cids(mod)

        if mt == ModifierType.BASE_SNAPSHOT:
            continue

        if mt == ModifierType.ACTOR_POPULATION:
            if "profile" in mod.params and isinstance(mod.params["profile"], dict):
                actor_overrides.append(ActorProfile.model_validate(mod.params["profile"]))

        elif mt == ModifierType.TRAFFIC_GENERATOR:
            mult = float(mod.params.get("traffic_multiplier", 1.0))
            if start_sec <= 0.0 and end_sec is None:
                if _resolve_slot("global.traffic_multiplier", mod, mult):
                    traffic_mult = max(0.0, mult)
            else:
                _schedule_event(
                    "playground.traffic_scale",
                    "__global__",
                    start_sec,
                    mod,
                    {"traffic_multiplier": max(0.0, mult), "end_sec": end_sec},
                    dur_sec,
                )

        elif mt == ModifierType.NOISE_INJECTION:
            raw_noise = mod.params.get("noise", mod.params)
            noise_spec = NoiseGeneratorSpec.model_validate(raw_noise)
            if cids:
                for cid in cids:
                    if cid in masked_ids:
                        continue
                    if start_sec <= 0.0 and end_sec is None:
                        comp_noise[cid] = noise_spec
                    else:
                        _schedule_event(
                            "playground.noise_inject",
                            cid,
                            start_sec,
                            mod,
                            {"noise": noise_spec.model_dump(mode="json"), "end_sec": end_sec},
                            dur_sec,
                        )
            else:
                if start_sec <= 0.0 and end_sec is None:
                    traffic_noise = noise_spec
                else:
                    _schedule_event(
                        "playground.traffic_noise",
                        "__global__",
                        start_sec,
                        mod,
                        {"noise": noise_spec.model_dump(mode="json"), "end_sec": end_sec},
                        dur_sec,
                    )

        elif mt == ModifierType.COMPONENT_FAILURE:
            for cid in cids:
                if cid in masked_ids:
                    continue
                if start_sec <= 0.0 and end_sec is None:
                    if _resolve_slot(f"comp:{cid}:availability", mod, "unavailable"):
                        initial_failed.add(cid)
                else:
                    _schedule_event(
                        "playground.component_failure",
                        cid,
                        start_sec,
                        mod,
                        {"availability": "unavailable", "end_sec": end_sec},
                        dur_sec,
                    )
                    if end_sec is not None:
                        _schedule_event(
                            "playground.component_recovery",
                            cid,
                            end_sec,
                            mod,
                            {"availability": "operational", "source_modifier": mod.id},
                        )

        elif mt == ModifierType.RECOVERY_EVENT:
            for cid in cids:
                if start_sec <= 0.0:
                    if _resolve_slot(f"comp:{cid}:availability", mod, "operational"):
                        initial_failed.discard(cid)
                else:
                    _schedule_event(
                        "playground.component_recovery",
                        cid,
                        start_sec,
                        mod,
                        {"availability": "operational"},
                    )
            for rid in mod.scope.relationship_ids:
                deactivated_rels.discard(rid)

        elif mt == ModifierType.RETRY_POLICY:
            raw_pol = mod.params.get("retry_policy", mod.params)
            pol = RetryPolicySpec.model_validate(raw_pol)
            if _resolve_slot("global.retry_policy", mod, pol.model_dump(mode="json")):
                retry_override = pol

        elif mt == ModifierType.NETWORK_DEGRADATION:
            lat = float(mod.params.get("latency_add_ms", 45.0))
            cap_factor = max(0.05, min(1.0, float(mod.params.get("capacity_multiplier", 0.7))))
            err_add = max(0.0, min(1.0, float(mod.params.get("error_bias", 0.05))))
            targets = cids or ["__global__"]
            for cid in targets:
                if cid in masked_ids:
                    continue
                if start_sec <= 0.0 and end_sec is None and cid != "__global__":
                    cap_mult[cid] = cap_mult.get(cid, 1.0) * cap_factor
                    lat_add[cid] = lat_add.get(cid, 0.0) + lat
                    err_bias[cid] = min(1.0, err_bias.get(cid, 0.0) + err_add)
                else:
                    _schedule_event(
                        "playground.degrade",
                        cid,
                        start_sec,
                        mod,
                        {
                            "latency_add_ms": lat,
                            "capacity_multiplier": cap_factor,
                            "error_bias": err_add,
                            "end_sec": end_sec,
                        },
                        dur_sec,
                    )

        elif mt == ModifierType.RELATIONSHIP_DEACTIVATION:
            rel_ids = list(mod.scope.relationship_ids)
            if not rel_ids and cids:
                cid_set = set(cids)
                rel_ids = sorted(r.id for r in base_model.relationships if r.source in cid_set or r.target in cid_set)
            for rid in rel_ids:
                if rid not in valid_rel_ids:
                    continue
                if start_sec <= 0.0 and end_sec is None:
                    deactivated_rels.add(rid)
                else:
                    _schedule_event(
                        "playground.relationship_cut",
                        rid,
                        start_sec,
                        mod,
                        {"active": False, "end_sec": end_sec},
                        dur_sec,
                    )

    events.sort(key=event_sort_key)

    return ScenarioGraphDelta(
        base_domain_signature=base_sig,
        deactivated_relationship_ids=tuple(sorted(deactivated_rels)),
        masked_component_ids=tuple(sorted(masked_ids)),
        initial_failed_component_ids=tuple(sorted(initial_failed)),
        component_capacity_multipliers={k: cap_mult[k] for k in sorted(cap_mult)},
        component_latency_add_ms={k: lat_add[k] for k in sorted(lat_add)},
        component_error_bias={k: err_bias[k] for k in sorted(err_bias)},
        component_noise={k: comp_noise[k] for k in sorted(comp_noise)},
        traffic_multiplier=traffic_mult,
        traffic_noise=traffic_noise,
        retry_policy_override=retry_override,
        actor_profile_overrides=tuple(actor_overrides),
        scheduled_events=tuple(events),
        stack_execution_order=tuple(m.id for m in ordered_mods),
        chronological_event_order=tuple(e.event_id for e in events),
        conflicts=tuple(conflicts),
    )
