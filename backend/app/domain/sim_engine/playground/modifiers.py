"""Non-destructive Modifier Stack, declarative ScenarioGraphDelta, and Infrastructure Sculpt Mode.

Architectural invariants:
- Base infrastructure Model / Snapshot is NEVER mutated (verified via `compute_model_domain_signature`).
- Stack composition order (how modifiers build declarative overrides) is strictly separated from
  chronological runtime execution order (sorted by `(occurred_at_ms, -priority, ...)` via `SimulationEvent`).
- Sculpt selection strictly separates `spatial_distance` (layout coordinates) from `graph_distance`
  (BFS topology hops), `component_hierarchy`, `failure_domain` (`build_failure_domain_index`),
  `group_or_layer`, and `explicit_selection`.
- Conflict resolution reuses `ConflictPolicy` from `app.domain.sim_engine.conflicts`.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from decimal import Decimal
from enum import Enum
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Model, Node
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.events import SimulationEvent, event_sort_key
from app.domain.sim_engine.playground.actors import ActorProfile, RetryPolicySpec
from app.domain.sim_engine.playground.prng import DeterministicPRNG, NoiseGeneratorSpec, derive_seed
from app.domain.sim_engine.runtime import world_and_uid_map_from_domain_model
from app.domain.sim_engine.world_index import build_failure_domain_index
from app.domain.simulation_contract import compute_model_domain_signature

MAX_MODIFIERS = 128


class SculptToolKind(str, Enum):
    # P0 implemented
    CUT = "cut"
    FAILURE_BRUSH = "failure_brush"
    DEGRADE = "degrade"
    NOISE = "noise"
    MASK = "mask"
    HEAL = "heal"
    # P1 implemented
    INFLATE = "inflate"
    DEFLATE = "deflate"
    SMOOTH = "smooth"
    COLLAPSE = "collapse"
    FRACTURE = "fracture"
    # P2 roadmap (explicitly unavailable in PoC)
    CLONE = "clone"
    EXTRUDE = "extrude"
    SUBDIVIDE = "subdivide"


class SculptSelectionMode(str, Enum):
    SPATIAL_DISTANCE = "spatial_distance"
    GRAPH_DISTANCE = "graph_distance"
    COMPONENT_HIERARCHY = "component_hierarchy"
    FAILURE_DOMAIN = "failure_domain"
    GROUP_OR_LAYER = "group_or_layer"
    EXPLICIT_SELECTION = "explicit_selection"


class BrushFalloffKind(str, Enum):
    CONSTANT = "constant"
    LINEAR = "linear"
    SMOOTH = "smooth"
    GAUSSIAN = "gaussian"


SCULPT_TOOL_CATALOG: tuple[dict[str, Any], ...] = (
    {"tool": "cut", "label": "Cut", "label_pl": "Cut (Odcięcie relacji)", "implemented": True, "priority": "P0", "description": "Logically deactivates relationships/connections without deleting them from the base model."},
    {"tool": "failure_brush", "label": "Failure Brush", "label_pl": "Failure Brush (Awaria)", "implemented": True, "priority": "P0", "description": "Simulates component outage non-destructively in the scenario."},
    {"tool": "degrade", "label": "Degrade", "label_pl": "Degrade (Degradacja)", "implemented": True, "priority": "P0", "description": "Degrades component capacity, latency, and error resilience."},
    {"tool": "noise", "label": "Noise", "label_pl": "Noise (Zaburzenie)", "implemented": True, "priority": "P0", "description": "Applies procedural disturbance to selected components."},
    {"tool": "mask", "label": "Mask", "label_pl": "Mask (Ochrona)", "implemented": True, "priority": "P0", "description": "Protects selected components from subsequent sculpt brushes."},
    {"tool": "heal", "label": "Heal", "label_pl": "Heal (Przywrócenie)", "implemented": True, "priority": "P0", "description": "Restores selected components/connections to operational baseline."},
    {"tool": "inflate", "label": "Inflate", "label_pl": "Inflate (Zwiększ zasoby/ruch)", "implemented": True, "priority": "P1", "description": "Scales up capacity or traffic pressure within brush scope."},
    {"tool": "deflate", "label": "Deflate", "label_pl": "Deflate (Zmniejsz zasoby/ruch)", "implemented": True, "priority": "P1", "description": "Scales down capacity or traffic pressure within brush scope."},
    {"tool": "smooth", "label": "Smooth", "label_pl": "Smooth (Wyrównanie obciążenia)", "implemented": True, "priority": "P1", "description": "Rebalances load weights across sibling targets."},
    {"tool": "collapse", "label": "Collapse", "label_pl": "Collapse (Redukcja redundancji)", "implemented": True, "priority": "P1", "description": "Deactivates failover/redundancy edges within scope."},
    {"tool": "fracture", "label": "Fracture", "label_pl": "Fracture (Fragmentacja topologii)", "implemented": True, "priority": "P1", "description": "Partitions cross-group connections into isolated islands."},
    {"tool": "clone", "label": "Clone (P2)", "label_pl": "Clone (Niedostępne - P2)", "implemented": False, "priority": "P2", "description": "Virtual topology replication (planned P2)."},
    {"tool": "extrude", "label": "Extrude (P2)", "label_pl": "Extrude (Niedostępne - P2)", "implemented": False, "priority": "P2", "description": "Procedural model expansion (planned P2)."},
    {"tool": "subdivide", "label": "Subdivide (P2)", "label_pl": "Subdivide (Niedostępne - P2)", "implemented": False, "priority": "P2", "description": "Logical component subdivision (planned P2)."},
)

_IMPLEMENTED_SCULPT_TOOLS = frozenset(t["tool"] for t in SCULPT_TOOL_CATALOG if t["implemented"])


class SculptBrushParams(FrozenStrictModel):
    radius: float = Field(default=180.0, ge=0.0, le=100_000.0)
    strength: float = Field(default=0.7, ge=0.0, le=1.0)
    falloff: BrushFalloffKind = BrushFalloffKind.SMOOTH
    probability: float = Field(default=1.0, ge=0.0, le=1.0)
    seed: int = Field(default=42, ge=0, le=(1 << 62))
    start_sec: float = Field(default=0.0, ge=0.0, le=86_400.0)
    duration_sec: float | None = Field(default=None, gt=0.0, le=86_400.0)
    target_component_types: tuple[str, ...] = ()
    target_layers: tuple[str, ...] = ()
    target_state_dimensions: tuple[str, ...] = ("availability", "performance")
    selection_mode: SculptSelectionMode = SculptSelectionMode.GRAPH_DISTANCE
    max_hops: int = Field(default=1, ge=0, le=12)


class SculptOperationRequest(FrozenStrictModel):
    tool: SculptToolKind
    anchor_component_id: str | None = Field(default=None, max_length=80)
    anchor_position: tuple[float, float] | None = None
    explicit_component_ids: tuple[str, ...] = ()
    explicit_relationship_ids: tuple[str, ...] = ()
    brush: SculptBrushParams = Field(default_factory=SculptBrushParams)
    existing_masked_ids: tuple[str, ...] = ()
    noise_spec: NoiseGeneratorSpec | None = None


class SculptTargetPreview(FrozenStrictModel):
    component_id: str
    name: str
    distance: float
    weight: float
    effective_strength: float


class SculptPreviewResult(FrozenStrictModel):
    tool: SculptToolKind
    implemented: bool
    selection_mode: SculptSelectionMode
    affected_components: tuple[SculptTargetPreview, ...] = ()
    affected_relationship_ids: tuple[str, ...] = ()
    excluded_masked_ids: tuple[str, ...] = ()
    modifier_preview: "ModifierStackItem | None" = None
    warnings: tuple[str, ...] = ()


class ModifierType(str, Enum):
    BASE_SNAPSHOT = "base_snapshot"
    ACTOR_POPULATION = "actor_population"
    TRAFFIC_GENERATOR = "traffic_generator"
    NOISE_INJECTION = "noise_injection"
    COMPONENT_FAILURE = "component_failure"
    RETRY_POLICY = "retry_policy"
    NETWORK_DEGRADATION = "network_degradation"
    RECOVERY_EVENT = "recovery_event"
    SCULPT_OPERATION = "sculpt_operation"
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
    selection_mode: SculptSelectionMode = SculptSelectionMode.EXPLICIT_SELECTION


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
    """Non-destructive declarative graph delta computed from Base Snapshot + enabled Modifier Stack."""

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


SculptPreviewResult.model_rebuild()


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


def _compute_falloff(distance: float, radius: float, kind: BrushFalloffKind) -> float:
    if radius <= 0.0:
        return 1.0 if distance <= 0.0 else 0.0
    norm = max(0.0, min(1.0, distance / radius))
    if kind == BrushFalloffKind.CONSTANT:
        return 1.0
    if kind == BrushFalloffKind.LINEAR:
        return 1.0 - norm
    if kind == BrushFalloffKind.SMOOTH:
        t = 1.0 - norm
        return t * t * (3.0 - 2.0 * t)
    # Gaussian
    return math.exp(-3.0 * norm * norm)


def _node_matches_filters(node: Node, brush: SculptBrushParams) -> bool:
    if brush.target_component_types and node.type_key not in brush.target_component_types:
        return False
    if brush.target_layers:
        node_layer = str(node.properties.get("layer") or _infer_builtin_layer(node))
        if node_layer not in brush.target_layers:
            return False
    return True


def preview_sculpt_brush(model: Model, req: SculptOperationRequest) -> SculptPreviewResult:
    """Pure, non-mutating preview of a Sculpt Mode operation before committing it to the Modifier Stack."""
    if req.tool.value not in _IMPLEMENTED_SCULPT_TOOLS:
        return SculptPreviewResult(
            tool=req.tool,
            implemented=False,
            selection_mode=req.brush.selection_mode,
            warnings=(f"Sculpt tool '{req.tool.value}' is planned for P2 and unavailable in this PoC.",),
        )

    nodes_by_id = {c.id: c for c in model.components}
    masked_set = set(req.existing_masked_ids)
    mode = req.brush.selection_mode
    brush = req.brush
    candidates: dict[str, float] = {}  # component_id -> normalized distance metric
    warnings: list[str] = []

    if mode == SculptSelectionMode.EXPLICIT_SELECTION:
        for cid in req.explicit_component_ids:
            if cid in nodes_by_id:
                candidates[cid] = 0.0
        if not candidates and req.anchor_component_id and req.anchor_component_id in nodes_by_id:
            candidates[req.anchor_component_id] = 0.0

    elif mode == SculptSelectionMode.SPATIAL_DISTANCE:
        # Uses layout coordinates ONLY (explicitly decoupled from logical topology)
        if req.anchor_position is not None:
            ax, ay = req.anchor_position
        elif req.anchor_component_id and req.anchor_component_id in nodes_by_id:
            anchor = nodes_by_id[req.anchor_component_id]
            ax, ay = float(anchor.layout.x), float(anchor.layout.y)
        else:
            ax, ay = 0.0, 0.0
        for cid, node in sorted(nodes_by_id.items()):
            dist = math.hypot(float(node.layout.x) - ax, float(node.layout.y) - ay)
            if dist <= brush.radius + 1e-9:
                candidates[cid] = dist

    elif mode == SculptSelectionMode.GRAPH_DISTANCE:
        # Pure topological BFS distance (completely ignores x/y/z coordinates!)
        adj: dict[str, list[str]] = defaultdict(list)
        for rel in model.relationships:
            adj[rel.source].append(rel.target)
            adj[rel.target].append(rel.source)
        for k in adj:
            adj[k].sort()
        seeds = [cid for cid in req.explicit_component_ids if cid in nodes_by_id]
        if req.anchor_component_id and req.anchor_component_id in nodes_by_id and req.anchor_component_id not in seeds:
            seeds.insert(0, req.anchor_component_id)
        if seeds:
            q: deque[tuple[str, int]] = deque((s, 0) for s in sorted(seeds))
            for s in seeds:
                candidates[s] = 0.0
            while q:
                cur, d = q.popleft()
                if d >= brush.max_hops:
                    continue
                for nxt in adj.get(cur, ()):
                    if nxt not in candidates:
                        candidates[nxt] = float(d + 1)
                        q.append((nxt, d + 1))

    elif mode == SculptSelectionMode.COMPONENT_HIERARCHY:
        children_by_parent: dict[str, list[str]] = defaultdict(list)
        for node in model.components:
            if node.parent_id:
                children_by_parent[node.parent_id].append(node.id)
        root_ids = [cid for cid in req.explicit_component_ids if cid in nodes_by_id]
        if req.anchor_component_id and req.anchor_component_id in nodes_by_id and req.anchor_component_id not in root_ids:
            root_ids.insert(0, req.anchor_component_id)
        q_h: deque[tuple[str, int]] = deque((r, 0) for r in sorted(root_ids))
        for r in root_ids:
            candidates[r] = 0.0
        while q_h:
            cur, depth = q_h.popleft()
            for child in sorted(children_by_parent.get(cur, ())):
                if child not in candidates:
                    candidates[child] = float(depth + 1)
                    q_h.append((child, depth + 1))

    elif mode == SculptSelectionMode.FAILURE_DOMAIN:
        # Uses existing sim_engine world_index.build_failure_domain_index()!
        world, uid_map = world_and_uid_map_from_domain_model(model)
        rev_uid = {uid: nid for nid, uid in uid_map.items()}
        domain_index = build_failure_domain_index(world)
        anchor_id = req.anchor_component_id or (req.explicit_component_ids[0] if req.explicit_component_ids else None)
        if anchor_id and anchor_id in uid_map:
            anchor_uid = uid_map[anchor_id]
            candidates[anchor_id] = 0.0
            for dom in domain_index.domains_by_uid.get(anchor_uid, ()):
                for member_uid in dom.member_component_uids:
                    nid = rev_uid.get(member_uid)
                    if nid and nid in nodes_by_id:
                        candidates.setdefault(nid, 0.5)
        else:
            warnings.append("No anchor component provided for failure_domain selection.")

    elif mode == SculptSelectionMode.GROUP_OR_LAYER:
        target_layers = set(brush.target_layers)
        if not target_layers and req.anchor_component_id and req.anchor_component_id in nodes_by_id:
            target_layers.add(str(nodes_by_id[req.anchor_component_id].properties.get("layer") or _infer_builtin_layer(nodes_by_id[req.anchor_component_id])))
        for cid, node in sorted(nodes_by_id.items()):
            n_layer = str(node.properties.get("layer") or _infer_builtin_layer(node))
            if n_layer in target_layers:
                candidates[cid] = 0.0

    # Apply type/layer filters, mask protection, falloff, and deterministic probability draw
    rng = DeterministicPRNG(derive_seed(brush.seed, "sculpt", req.tool.value, mode.value))
    radius_denom = brush.radius if mode == SculptSelectionMode.SPATIAL_DISTANCE else float(max(1, brush.max_hops))
    affected: list[SculptTargetPreview] = []
    excluded_masked: list[str] = []

    for cid in sorted(candidates.keys()):
        node = nodes_by_id[cid]
        if not _node_matches_filters(node, brush):
            continue
        if cid in masked_set and req.tool not in (SculptToolKind.MASK, SculptToolKind.HEAL):
            excluded_masked.append(cid)
            continue
        dist = candidates[cid]
        weight = _compute_falloff(dist, radius_denom, brush.falloff)
        eff_strength = round(brush.strength * weight, 4)
        if brush.probability < 1.0 and not rng.bernoulli(brush.probability * max(0.1, weight)):
            continue
        affected.append(
            SculptTargetPreview(
                component_id=cid,
                name=node.name,
                distance=round(dist, 4),
                weight=round(weight, 4),
                effective_strength=eff_strength,
            )
        )

    affected_ids = {t.component_id for t in affected}
    affected_rel_ids: list[str] = []
    if req.tool == SculptToolKind.CUT:
        if req.explicit_relationship_ids:
            valid_rel_ids = {r.id for r in model.relationships}
            affected_rel_ids = sorted(rid for rid in req.explicit_relationship_ids if rid in valid_rel_ids)
        else:
            affected_rel_ids = sorted(
                r.id
                for r in model.relationships
                if (r.source in affected_ids or r.target in affected_ids)
                and r.source not in masked_set
                and r.target not in masked_set
            )
    elif req.tool == SculptToolKind.COLLAPSE:
        affected_rel_ids = sorted(
            r.id
            for r in model.relationships
            if r.type_key in ("FAILOVER_TO", "REPLICATES_TO")
            and (r.source in affected_ids or r.target in affected_ids)
        )
    elif req.tool == SculptToolKind.FRACTURE:
        affected_rel_ids = sorted(
            r.id
            for r in model.relationships
            if (r.source in affected_ids) ^ (r.target in affected_ids)
        )

    tw = (
        TimeWindowSpec(
            start_sec=brush.start_sec,
            end_sec=(brush.start_sec + brush.duration_sec) if brush.duration_sec is not None else None,
        )
        if brush.start_sec > 0.0 or brush.duration_sec is not None
        else None
    )

    mod_params: dict[str, Any] = {
        "tool": req.tool.value,
        "strength": brush.strength,
        "falloff": brush.falloff.value,
        "weights": {t.component_id: t.effective_strength for t in affected},
        "target_state_dimensions": list(brush.target_state_dimensions),
    }
    if req.noise_spec is not None:
        mod_params["noise"] = req.noise_spec.model_dump(mode="json")

    mod_preview = ModifierStackItem(
        id=f"mod_sculpt_{req.tool.value}_{brush.seed % 10000}",
        order=0,
        enabled=True,
        name=f"Sculpt: {req.tool.value} ({len(affected)} nodes, {len(affected_rel_ids)} edges)",
        modifier_type=ModifierType.SCULPT_OPERATION,
        params=mod_params,
        scope=ModifierScope(
            component_ids=tuple(t.component_id for t in affected),
            relationship_ids=tuple(affected_rel_ids),
            layers=brush.target_layers,
            component_types=brush.target_component_types,
            selection_mode=mode,
        ),
        time_window=tw,
        priority=200 if req.tool == SculptToolKind.HEAL else 150,
    )

    return SculptPreviewResult(
        tool=req.tool,
        implemented=True,
        selection_mode=mode,
        affected_components=tuple(affected),
        affected_relationship_ids=tuple(affected_rel_ids),
        excluded_masked_ids=tuple(sorted(excluded_masked)),
        modifier_preview=mod_preview,
        warnings=tuple(warnings),
    )


def compile_modifier_stack(
    base_model: Model,
    modifiers: tuple[ModifierStackItem, ...] | list[ModifierStackItem],
    *,
    default_conflict_policy: ConflictPolicy = ConflictPolicy.PRIORITY_WINS,
) -> ScenarioGraphDelta:
    """Compile ordered Modifier Stack over an immutable Base Snapshot into ScenarioGraphDelta + SimulationEvents.

    Strictly separates:
    1. Stack composition order (`order`, ascending) for declarative scenario overrides & masking.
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

    # Track slot writes for deterministic conflict detection on simultaneous overrides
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
            # Higher numeric impact or failure state wins deterministically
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
        # PRIORITY_WINS (higher priority wins; equal priority: later explicit stack order wins with recorded conflict)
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

        elif mt == ModifierType.SCULPT_OPERATION:
            tool_str = str(mod.params.get("tool", "degrade"))
            strength = max(0.0, min(1.0, float(mod.params.get("strength", 0.7))))
            weights = mod.params.get("weights", {}) if isinstance(mod.params.get("weights"), dict) else {}

            if tool_str == SculptToolKind.MASK.value:
                for cid in cids:
                    masked_ids.add(cid)
            elif tool_str in (SculptToolKind.CUT.value, SculptToolKind.COLLAPSE.value, SculptToolKind.FRACTURE.value):
                for rid in mod.scope.relationship_ids:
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
            elif tool_str == SculptToolKind.FAILURE_BRUSH.value:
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
                                {"availability": "operational"},
                            )
            elif tool_str == SculptToolKind.DEGRADE.value:
                for cid in cids:
                    if cid in masked_ids:
                        continue
                    w = float(weights.get(cid, strength))
                    c_fac = max(0.15, 1.0 - 0.65 * w)
                    l_ms = round(120.0 * w, 2)
                    e_b = round(0.15 * w, 4)
                    if start_sec <= 0.0 and end_sec is None:
                        cap_mult[cid] = round(cap_mult.get(cid, 1.0) * c_fac, 4)
                        lat_add[cid] = round(lat_add.get(cid, 0.0) + l_ms, 2)
                        err_bias[cid] = round(min(1.0, err_bias.get(cid, 0.0) + e_b), 4)
                    else:
                        _schedule_event(
                            "playground.degrade",
                            cid,
                            start_sec,
                            mod,
                            {"capacity_multiplier": c_fac, "latency_add_ms": l_ms, "error_bias": e_b, "end_sec": end_sec},
                            dur_sec,
                        )
            elif tool_str == SculptToolKind.NOISE.value:
                raw_n = mod.params.get("noise") or {"kind": "gaussian", "amplitude": round(25.0 * strength, 2)}
                n_spec = NoiseGeneratorSpec.model_validate(raw_n)
                for cid in cids:
                    if cid in masked_ids:
                        continue
                    comp_noise[cid] = n_spec
            elif tool_str == SculptToolKind.INFLATE.value:
                for cid in cids:
                    if cid in masked_ids:
                        continue
                    w = float(weights.get(cid, strength))
                    cap_mult[cid] = round(cap_mult.get(cid, 1.0) * (1.0 + 0.75 * w), 4)
            elif tool_str == SculptToolKind.DEFLATE.value:
                for cid in cids:
                    if cid in masked_ids:
                        continue
                    w = float(weights.get(cid, strength))
                    cap_mult[cid] = round(max(0.1, cap_mult.get(cid, 1.0) * (1.0 - 0.5 * w)), 4)
            elif tool_str == SculptToolKind.SMOOTH.value:
                # Rebalances capacity multipliers gently toward their group mean
                active_cids = [cid for cid in cids if cid not in masked_ids]
                if active_cids:
                    avg_cap = sum(cap_mult.get(cid, 1.0) for cid in active_cids) / len(active_cids)
                    for cid in active_cids:
                        cur = cap_mult.get(cid, 1.0)
                        cap_mult[cid] = round(cur + strength * (avg_cap - cur), 4)
            elif tool_str == SculptToolKind.HEAL.value:
                for cid in cids:
                    if start_sec <= 0.0:
                        initial_failed.discard(cid)
                        cap_mult[cid] = 1.0
                        lat_add[cid] = 0.0
                        err_bias[cid] = 0.0
                        comp_noise.pop(cid, None)
                    else:
                        _schedule_event(
                            "playground.component_recovery",
                            cid,
                            start_sec,
                            mod,
                            {"availability": "operational", "reset_degradation": True},
                        )
                for rid in mod.scope.relationship_ids:
                    deactivated_rels.discard(rid)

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
