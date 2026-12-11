"""Multi-Track Timeline Editor Model, Deterministic Conflict Composition,
Property Expiration Recomputation, and Contextual Sculpt Mode V2 (Sections 14-17).

Architectural guarantees:
- Strict separation of responsibilities:
    * Timeline (Tracks, Clips, Point Markers, Keyframes) -> WHAT happens during simulation and WHEN.
    * Local Modifier Stack (`LocalPropertyModifier`) -> Ordered local composition where order matters.
    * History -> Managed cleanly as chronological user edit log (never mixed into Timeline!).
- Explicit property-aware conflict rules: `add`, `multiply`, `override`, `min`, `max`, `blend`, `priority`.
  Categorical properties (e.g. `availability`) forbid numeric `add`/`multiply`/`blend`!
- Correct expiration recomputation: when any temporary clip expires, the effective property value is
  ALWAYS recomputed from immutable base + all remaining active modifiers (never blindly restoring old state).
- Sculpt Mode V2: 5 categories (Topology, State, Resource, Signal, Selection), explicit target property +
  unit + operation mode + magnitude + min/max + live before/after/delta preview + stroke aggregation.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Model
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.playground.functions import (
    CurveKeyframe,
    CurveSpec,
    CustomExpressionSpec,
    FunctionDefinition,
    NamedNoiseSource,
    compile_function_definition,
    evaluate_compiled_expression,
    evaluate_curve,
    sample_named_noise,
)
from app.domain.sim_engine.playground.modifiers import BrushFalloffKind, SculptSelectionMode
from app.domain.sim_engine.playground.prng import DeterministicPRNG, derive_seed
from app.domain.sim_engine.runtime import world_and_uid_map_from_domain_model
from app.domain.sim_engine.world_index import build_failure_domain_index

MAX_TIMELINE_CLIPS = 256
MAX_TIMELINE_MARKERS = 256
MAX_LOCAL_MODIFIERS = 128

# ---------------------------------------------------------------------------
# 1. Property Metadata & Legal Conflict Operations (Section 17)
# ---------------------------------------------------------------------------

ConflictCompositionOp = Literal["add", "multiply", "override", "min", "max", "blend", "priority"]
SculptOperationMode = Literal["set", "add", "subtract", "multiply", "divide", "randomize", "clamp", "restore"]
SculptCategory = Literal["topology", "state", "resource", "signal", "selection"]

PROPERTY_SEMANTICS: dict[str, dict[str, Any]] = {
    "capacity_rps": {
        "label": "Capacity",
        "label_pl": "Przepustowość (Capacity)",
        "unit": "rps",
        "kind": "numeric",
        "min": 1.0,
        "max": 100_000.0,
        "default": 75.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "latency_ms": {
        "label": "Network Latency",
        "label_pl": "Opóźnienie sieci (Latency)",
        "unit": "ms",
        "kind": "numeric",
        "min": 0.0,
        "max": 30_000.0,
        "default": 25.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "cpu_limit": {
        "label": "CPU Allocation",
        "label_pl": "Zasób CPU",
        "unit": "vCPU",
        "kind": "numeric",
        "min": 0.25,
        "max": 256.0,
        "default": 4.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "memory_gb": {
        "label": "Memory Allocation",
        "label_pl": "Pamięć RAM",
        "unit": "GB",
        "kind": "numeric",
        "min": 0.25,
        "max": 2048.0,
        "default": 16.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "bandwidth_mbps": {
        "label": "Bandwidth",
        "label_pl": "Przepustowość łącza",
        "unit": "Mbps",
        "kind": "numeric",
        "min": 1.0,
        "max": 400_000.0,
        "default": 1000.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "storage_gb": {
        "label": "Storage",
        "label_pl": "Przestrzeń dyskowa",
        "unit": "GB",
        "kind": "numeric",
        "min": 1.0,
        "max": 1_000_000.0,
        "default": 250.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "packet_loss_pct": {
        "label": "Packet Loss",
        "label_pl": "Utrata pakietów",
        "unit": "%",
        "kind": "numeric",
        "min": 0.0,
        "max": 100.0,
        "default": 0.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "failure_probability": {
        "label": "Failure Probability",
        "label_pl": "Prawd. awarii",
        "unit": "prob",
        "kind": "numeric",
        "min": 0.0,
        "max": 1.0,
        "default": 0.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "noise_amplitude": {
        "label": "Noise Amplitude",
        "label_pl": "Amplituda szumu",
        "unit": "rps",
        "kind": "numeric",
        "min": 0.0,
        "max": 10_000.0,
        "default": 0.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "request_rate_rps": {
        "label": "Request Rate",
        "label_pl": "Natężenie ruchu",
        "unit": "rps",
        "kind": "numeric",
        "min": 0.0,
        "max": 500_000.0,
        "default": 100.0,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "activity": {
        "label": "Actor Activity",
        "label_pl": "Aktywność aktorów",
        "unit": "ratio",
        "kind": "numeric",
        "min": 0.0,
        "max": 1.0,
        "default": 0.65,
        "allowed_ops": ("add", "multiply", "override", "min", "max", "blend", "priority"),
    },
    "availability": {
        "label": "Availability State",
        "label_pl": "Stan dostępności",
        "unit": "state",
        "kind": "categorical",
        "min": 0.0,
        "max": 1.0,
        "default": 1.0,
        "allowed_ops": ("override", "priority"),  # Categorical state: cannot sum or blend!
    },
}


# ---------------------------------------------------------------------------
# 2. Multi-Track Timeline Model (Sections 15 & 16 & 17)
# ---------------------------------------------------------------------------

TimelineTrackKind = Literal[
    "actor_populations",
    "actor_behavior",
    "traffic",
    "noise",
    "resource_changes",
    "topology_changes",
    "failures",
    "network_events",
    "threat_events",
    "recovery",
    "custom_signals",
]


class TimelineTrack(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=100)
    kind: TimelineTrackKind = "custom_signals"
    group: str = Field(default="Scenario", max_length=64)
    color: str = Field(default="#38bdf8", max_length=32)
    muted: bool = False
    solo: bool = False
    collapsed: bool = False
    order: int = 0


class TimelineClip(FrozenStrictModel):
    """Time-bounded clip on a Timeline track driving real simulation state & keyframes."""

    id: str = Field(min_length=1, max_length=64)
    track_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    clip_type: Literal[
        "traffic_modifier",
        "noise_injection",
        "resource_change",
        "network_degradation",
        "component_failure",
        "topology_cut",
        "actor_behavior_override",
        "recovery_ramp",
        "threat_event",
        "custom_signal",
    ] = "resource_change"
    start_sec: float = Field(default=0.0, ge=0.0, le=86_400.0)
    duration_sec: float = Field(default=30.0, gt=0.0, le=86_400.0)
    target_ids: tuple[str, ...] = ()
    target_relationship_ids: tuple[str, ...] = ()
    target_property: str = Field(default="capacity_rps", max_length=64)
    target_unit: str = Field(default="rps", max_length=24)
    composition_op: ConflictCompositionOp = "multiply"
    magnitude: float = 0.65
    blend_alpha: float = Field(default=0.5, ge=0.0, le=1.0)
    priority: int = Field(default=10, ge=0, le=1000)
    enabled: bool = True
    muted: bool = False
    solo: bool = False
    # Optional keyframe animation (relative or absolute simulation seconds)
    keyframes: tuple[CurveKeyframe, ...] = ()
    # Optional procedural signal / Blueprint / Custom Function binding
    noise_id: str | None = None
    blueprint_id: str | None = None
    function_id: str | None = None
    curve_id: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)

    @property
    def end_sec(self) -> float:
        return round(self.start_sec + self.duration_sec, 4)

    @model_validator(mode="after")
    def validate_clip(self) -> "TimelineClip":
        meta = PROPERTY_SEMANTICS.get(self.target_property)
        if meta and self.composition_op not in meta["allowed_ops"]:
            raise AstValidationError(
                f"Clip '{self.id}': composition_op '{self.composition_op}' is invalid for property "
                f"'{self.target_property}' (allowed: {', '.join(meta['allowed_ops'])})."
            )
        if not math.isfinite(self.magnitude):
            raise AstValidationError(f"Clip '{self.id}' magnitude must be finite.")
        return self


class TimelineMarker(FrozenStrictModel):
    """Point-in-time simulation event marker (distinct from sustained duration clips!)."""

    id: str = Field(min_length=1, max_length=64)
    track_id: str = Field(min_length=1, max_length=64)
    time_sec: float = Field(ge=0.0, le=86_400.0)
    name: str = Field(min_length=1, max_length=120)
    marker_type: Literal[
        "component_failure",
        "topology_change",
        "relation_disconnect",
        "component_recovery",
        "actor_profile_change",
        "custom_event",
    ] = "component_failure"
    target_ids: tuple[str, ...] = ()
    target_relationship_ids: tuple[str, ...] = ()
    params: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    priority: int = Field(default=20, ge=0, le=1000)


class LocalPropertyModifier(FrozenStrictModel):
    """Optional local Modifier Stack item where mathematical composition order explicitly matters."""

    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    target_id: str = Field(min_length=1, max_length=64)
    target_property: str = Field(default="capacity_rps", max_length=64)
    operation: Literal["add", "subtract", "multiply", "divide", "clamp", "override", "min", "max"] = "multiply"
    value: float = 1.0
    clamp_min: float | None = None
    clamp_max: float | None = None
    order: int = 0
    enabled: bool = True
    start_sec: float | None = None
    end_sec: float | None = None


class TimelineSpec(FrozenStrictModel):
    duration_sec: float = Field(default=120.0, ge=5.0, le=3600.0)
    snap_sec: float = Field(default=1.0, gt=0.0, le=60.0)
    loop_enabled: bool = False
    loop_start_sec: float = Field(default=0.0, ge=0.0, le=3600.0)
    loop_end_sec: float = Field(default=120.0, ge=1.0, le=3600.0)
    tracks: tuple[TimelineTrack, ...] = ()
    clips: tuple[TimelineClip, ...] = ()
    markers: tuple[TimelineMarker, ...] = ()
    local_modifiers: tuple[LocalPropertyModifier, ...] = ()

    @model_validator(mode="after")
    def validate_limits(self) -> "TimelineSpec":
        if len(self.clips) > MAX_TIMELINE_CLIPS:
            raise AstValidationError(f"Timeline exceeds MAX_TIMELINE_CLIPS={MAX_TIMELINE_CLIPS}.")
        if len(self.markers) > MAX_TIMELINE_MARKERS:
            raise AstValidationError(f"Timeline exceeds MAX_TIMELINE_MARKERS={MAX_TIMELINE_MARKERS}.")
        if len(self.local_modifiers) > MAX_LOCAL_MODIFIERS:
            raise AstValidationError(f"Timeline exceeds MAX_LOCAL_MODIFIERS={MAX_LOCAL_MODIFIERS}.")
        return self


def evaluate_clip_value_at_tick(
    clip: TimelineClip,
    time_sec: float,
    *,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    seed: int = 42,
) -> float:
    """Evaluate a clip's effective magnitude at `time_sec`, honoring keyframes, curves, functions & noise."""
    val = float(clip.magnitude)
    if clip.keyframes:
        tmp_curve = CurveSpec(id=f"kf_{clip.id}", name=clip.name, points=clip.keyframes)
        val = evaluate_curve(tmp_curve, time_sec)
    elif clip.curve_id and curve_library and clip.curve_id in curve_library:
        val = evaluate_curve(curve_library[clip.curve_id], time_sec - clip.start_sec)
    elif clip.function_id and custom_functions and clip.function_id in custom_functions:
        fspec = custom_functions[clip.function_id]
        plan = compile_function_definition(
            FunctionDefinition(id=fspec.id, name=fspec.name, version=fspec.version, kind="expression", expression_spec=fspec)
        )
        val = evaluate_compiled_expression(
            plan,
            {"t": time_sec, "x": time_sec - clip.start_sec},
            noise_library=noise_library,
            curve_library=curve_library,
            consumer_id=f"clip:{clip.id}",
            seed=seed,
        )

    if clip.noise_id and noise_library and clip.noise_id in noise_library:
        n_val = sample_named_noise(noise_library[clip.noise_id], time_sec=time_sec, consumer_id=f"clip:{clip.id}")
        val = val + n_val if clip.composition_op in ("add", "override", "blend") else val * max(0.05, 1.0 + n_val)
    return val


def resolve_property_at_tick(
    base_value: float,
    target_id: str,
    property_name: str,
    time_sec: float,
    timeline: TimelineSpec,
    *,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    seed: int = 42,
) -> tuple[float, list[str]]:
    """Deterministically compose active Timeline clips & Local Modifiers from immutable base value.

    Guarantees (Section 17):
    - Recomputes from `base_value` every tick using ONLY currently active clips & local modifiers,
      so when a temporary clip expires, remaining active modifiers remain cleanly intact!
    - Resolves conflicts in deterministic `(priority, start_sec, id)` order.
    """
    track_by_id = {tr.id: tr for tr in timeline.tracks}
    any_track_solo = any(tr.solo for tr in timeline.tracks)
    any_clip_solo = any(c.solo and c.enabled for c in timeline.clips)

    active_clips: list[TimelineClip] = []
    for clip in timeline.clips:
        if not clip.enabled or clip.muted:
            continue
        tr = track_by_id.get(clip.track_id)
        if tr is not None:
            if tr.muted:
                continue
            if any_track_solo and not tr.solo:
                continue
        if any_clip_solo and not clip.solo:
            continue
        if clip.target_property != property_name:
            continue
        if clip.target_ids and target_id not in clip.target_ids:
            continue
        if clip.start_sec <= time_sec < clip.end_sec:
            active_clips.append(clip)

    active_clips.sort(key=lambda c: (c.priority, c.start_sec, c.id))

    val = float(base_value)
    applied_ids: list[str] = []
    highest_priority_seen = -1

    for clip in active_clips:
        mag = evaluate_clip_value_at_tick(
            clip,
            time_sec,
            noise_library=noise_library,
            curve_library=curve_library,
            custom_functions=custom_functions,
            seed=seed,
        )
        op = clip.composition_op
        if op == "add":
            val += mag
        elif op == "multiply":
            val *= mag
        elif op == "override":
            val = mag
        elif op == "min":
            val = min(val, mag)
        elif op == "max":
            val = max(val, mag)
        elif op == "blend":
            alpha = clip.blend_alpha
            val = val * (1.0 - alpha) + mag * alpha
        elif op == "priority":
            if clip.priority >= highest_priority_seen:
                val = mag
                highest_priority_seen = clip.priority
        applied_ids.append(clip.id)

    # Apply Local Property Modifier Stack (explicit mathematical order: e.g. Multiply -> Add -> Clamp)
    local_mods = [
        m
        for m in timeline.local_modifiers
        if m.enabled
        and m.target_property == property_name
        and (m.target_id in (target_id, "*"))
        and (m.start_sec is None or time_sec >= m.start_sec)
        and (m.end_sec is None or time_sec < m.end_sec)
    ]
    local_mods.sort(key=lambda m: (m.order, m.id))
    for mod in local_mods:
        if mod.operation == "add":
            val += mod.value
        elif mod.operation == "subtract":
            val -= mod.value
        elif mod.operation == "multiply":
            val *= mod.value
        elif mod.operation == "divide":
            if abs(mod.value) > 1e-12:
                val /= mod.value
        elif mod.operation == "override":
            val = mod.value
        elif mod.operation == "min":
            val = min(val, mod.value)
        elif mod.operation == "max":
            val = max(val, mod.value)
        elif mod.operation == "clamp":
            if mod.clamp_min is not None:
                val = max(mod.clamp_min, val)
            if mod.clamp_max is not None:
                val = min(mod.clamp_max, val)
        applied_ids.append(mod.id)

    meta = PROPERTY_SEMANTICS.get(property_name)
    if meta and meta["kind"] == "numeric":
        val = max(float(meta["min"]), min(float(meta["max"]), val))
    return round(val, 6), applied_ids


# ---------------------------------------------------------------------------
# 3. Sculpt Mode V2: 5 Categories, Live Before/After/Delta Preview & Stroke Aggregation (Section 14)
# ---------------------------------------------------------------------------

SCULPT_V2_CATALOG: tuple[dict[str, Any], ...] = (
    # Topology
    {"tool": "cut", "category": "topology", "label": "Cut", "label_pl": "Cut (Przetnij relacje)", "default_property": "availability", "default_op": "set", "default_magnitude": 0.0, "implemented": True},
    {"tool": "connect", "category": "topology", "label": "Connect", "label_pl": "Connect (Połącz)", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
    {"tool": "disconnect", "category": "topology", "label": "Disconnect", "label_pl": "Disconnect (Rozłącz)", "default_property": "availability", "default_op": "set", "default_magnitude": 0.0, "implemented": True},
    {"tool": "collapse", "category": "topology", "label": "Collapse", "label_pl": "Collapse (Redukuj redundancję)", "default_property": "capacity_rps", "default_op": "multiply", "default_magnitude": 0.5, "implemented": True},
    {"tool": "fracture", "category": "topology", "label": "Fracture", "label_pl": "Fracture (Fragmentacja)", "default_property": "availability", "default_op": "set", "default_magnitude": 0.0, "implemented": True},
    {"tool": "restore", "category": "topology", "label": "Restore", "label_pl": "Restore (Przywróć topologię)", "default_property": "availability", "default_op": "restore", "default_magnitude": 1.0, "implemented": True},
    {"tool": "clone", "category": "topology", "label": "Clone (P4)", "label_pl": "Clone (Niedostępne - P4)", "default_property": "capacity_rps", "default_op": "multiply", "default_magnitude": 2.0, "implemented": False},
    {"tool": "subdivide", "category": "topology", "label": "Subdivide (P4)", "label_pl": "Subdivide (Niedostępne - P4)", "default_property": "capacity_rps", "default_op": "divide", "default_magnitude": 2.0, "implemented": False},
    # State
    {"tool": "failure", "category": "state", "label": "Failure", "label_pl": "Failure (Awaria)", "default_property": "availability", "default_op": "set", "default_magnitude": 0.0, "implemented": True},
    {"tool": "heal", "category": "state", "label": "Heal", "label_pl": "Heal (Napraw)", "default_property": "availability", "default_op": "restore", "default_magnitude": 1.0, "implemented": True},
    {"tool": "degrade", "category": "state", "label": "Degrade", "label_pl": "Degrade (Degradacja)", "default_property": "capacity_rps", "default_op": "multiply", "default_magnitude": 0.55, "implemented": True},
    {"tool": "recover", "category": "state", "label": "Recover", "label_pl": "Recover (Odzyskiwanie)", "default_property": "capacity_rps", "default_op": "restore", "default_magnitude": 1.0, "implemented": True},
    {"tool": "disable", "category": "state", "label": "Disable", "label_pl": "Disable (Wyłącz)", "default_property": "availability", "default_op": "set", "default_magnitude": 0.0, "implemented": True},
    {"tool": "enable", "category": "state", "label": "Enable", "label_pl": "Enable (Włącz)", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
    # Resource
    {"tool": "inflate", "category": "resource", "label": "Inflate", "label_pl": "Inflate (Zwiększ zasób)", "default_property": "capacity_rps", "default_op": "multiply", "default_magnitude": 1.4, "implemented": True},
    {"tool": "deflate", "category": "resource", "label": "Deflate", "label_pl": "Deflate (Zmniejsz zasób)", "default_property": "capacity_rps", "default_op": "multiply", "default_magnitude": 0.65, "implemented": True},
    {"tool": "set_capacity", "category": "resource", "label": "Set Capacity", "label_pl": "Ustaw przepustowość", "default_property": "capacity_rps", "default_op": "set", "default_magnitude": 45.0, "implemented": True},
    {"tool": "change_cpu", "category": "resource", "label": "Change CPU", "label_pl": "Zmień CPU", "default_property": "cpu_limit", "default_op": "add", "default_magnitude": -2.0, "implemented": True},
    {"tool": "change_memory", "category": "resource", "label": "Change Memory", "label_pl": "Zmień pamięć", "default_property": "memory_gb", "default_op": "add", "default_magnitude": -4.0, "implemented": True},
    {"tool": "change_bandwidth", "category": "resource", "label": "Change Bandwidth", "label_pl": "Zmień przepustowość łącza", "default_property": "bandwidth_mbps", "default_op": "multiply", "default_magnitude": 0.5, "implemented": True},
    {"tool": "change_storage", "category": "resource", "label": "Change Storage", "label_pl": "Zmień przestrzeń dyskową", "default_property": "storage_gb", "default_op": "add", "default_magnitude": -50.0, "implemented": True},
    # Signal
    {"tool": "noise", "category": "signal", "label": "Noise", "label_pl": "Noise (Nałóż szum)", "default_property": "latency_ms", "default_op": "add", "default_magnitude": 25.0, "implemented": True},
    {"tool": "smooth", "category": "signal", "label": "Smooth", "label_pl": "Smooth (Wygładź obciążenie)", "default_property": "capacity_rps", "default_op": "multiply", "default_magnitude": 1.05, "implemented": True},
    {"tool": "randomize", "category": "signal", "label": "Randomize", "label_pl": "Randomize (Losowe zaburzenie)", "default_property": "latency_ms", "default_op": "randomize", "default_magnitude": 35.0, "implemented": True},
    {"tool": "amplify", "category": "signal", "label": "Amplify", "label_pl": "Amplify (Wzmocnij sygnał)", "default_property": "noise_amplitude", "default_op": "multiply", "default_magnitude": 1.5, "implemented": True},
    {"tool": "attenuate", "category": "signal", "label": "Attenuate", "label_pl": "Attenuate (Stłum sygnał)", "default_property": "noise_amplitude", "default_op": "multiply", "default_magnitude": 0.5, "implemented": True},
    # Selection
    {"tool": "mask", "category": "selection", "label": "Mask", "label_pl": "Mask (Chroń przed pędzlem)", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
    {"tool": "unmask", "category": "selection", "label": "Unmask", "label_pl": "Unmask (Zdejmij maskę)", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
    {"tool": "select_region", "category": "selection", "label": "Select Region", "label_pl": "Zaznacz region", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
    {"tool": "select_dependency_neighborhood", "category": "selection", "label": "Select Dependencies", "label_pl": "Zaznacz sąsiedztwo zależności", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
    {"tool": "select_failure_domain", "category": "selection", "label": "Select Failure Domain", "label_pl": "Zaznacz domenę awarii", "default_property": "availability", "default_op": "set", "default_magnitude": 1.0, "implemented": True},
)

_SCULPT_V2_BY_TOOL = {item["tool"]: item for item in SCULPT_V2_CATALOG}


class SculptV2BrushConfig(FrozenStrictModel):
    tool: str = "degrade"
    radius: float = Field(default=180.0, ge=0.0, le=100_000.0)
    strength: float = Field(default=1.0, ge=0.0, le=1.0)
    falloff: BrushFalloffKind = BrushFalloffKind.SMOOTH
    target_property: str = Field(default="latency_ms", max_length=64)
    target_unit: str = Field(default="ms", max_length=24)
    operation_mode: SculptOperationMode = "add"
    magnitude: float = 25.0
    min_value: float | None = None
    max_value: float | None = None
    probability: float = Field(default=1.0, ge=0.0, le=1.0)
    start_sec: float = Field(default=30.0, ge=0.0, le=86_400.0)
    duration_sec: float | None = Field(default=30.0, gt=0.0, le=86_400.0)
    temporal_accumulation: bool = False
    seed: int = Field(default=42, ge=0, le=(1 << 62))
    selection_mode: SculptSelectionMode = SculptSelectionMode.GRAPH_DISTANCE
    max_hops: int = Field(default=1, ge=0, le=12)
    target_component_types: tuple[str, ...] = ()
    target_relation_types: tuple[str, ...] = ()
    target_layers: tuple[str, ...] = ()
    noise_id: str | None = None
    function_id: str | None = None
    save_as: Literal["scenario_change", "point_event", "timeline_clip", "procedural_modifier"] = "timeline_clip"


class SculptV2Request(FrozenStrictModel):
    anchor_component_id: str | None = None
    stroke_component_ids: tuple[str, ...] = ()  # Supports aggregated stroke across multiple hovered nodes!
    anchor_position: tuple[float, float] | None = None
    brush: SculptV2BrushConfig = Field(default_factory=SculptV2BrushConfig)
    existing_masked_ids: tuple[str, ...] = ()
    current_values: dict[str, float] = Field(default_factory=dict)


class SculptComponentDeltaPreview(FrozenStrictModel):
    component_id: str
    component_name: str
    distance: float
    weight: float
    property_name: str
    unit: str
    current_value: float
    predicted_value: float
    delta: float
    change_classification: Literal["direct_parameter", "topology_change", "selection_only"] = "direct_parameter"
    constraint_notes: tuple[str, ...] = ()


class SculptV2PreviewResult(FrozenStrictModel):
    tool: str
    category: SculptCategory
    implemented: bool
    selection_mode: SculptSelectionMode
    affected_count: int
    affected_components: tuple[SculptComponentDeltaPreview, ...] = ()
    affected_relationship_ids: tuple[str, ...] = ()
    excluded_masked_ids: tuple[str, ...] = ()
    topology_impact: str = ""
    analytical_estimate_note: str = ""
    requires_simulation_recompute: bool = True
    generated_clip: TimelineClip | None = None
    generated_marker: TimelineMarker | None = None
    generated_local_modifier: LocalPropertyModifier | None = None
    warnings: tuple[str, ...] = ()


def _falloff_weight(dist: float, max_dist: float, kind: BrushFalloffKind) -> float:
    if max_dist <= 1e-9:
        return 1.0 if dist <= 1e-9 else 0.0
    if dist > max_dist:
        return 0.0
    u = max(0.0, min(1.0, dist / max_dist))
    if kind == BrushFalloffKind.CONSTANT:
        return 1.0
    if kind == BrushFalloffKind.LINEAR:
        return 1.0 - u
    if kind == BrushFalloffKind.GAUSSIAN:
        return math.exp(-3.0 * u * u)
    # smooth
    return 1.0 - (u * u * (3.0 - 2.0 * u))


def _base_property_for_node(node: Any, prop_name: str, overrides: dict[str, float]) -> float:
    if node.id in overrides:
        return float(overrides[node.id])
    p = node.properties or {}
    if prop_name in p and isinstance(p[prop_name], (int, float)):
        return float(p[prop_name])
    if prop_name == "capacity_rps":
        if isinstance(p.get("max_rps"), (int, float)):
            return float(p["max_rps"])
        if isinstance(p.get("capacity_rps"), (int, float)):
            return float(p["capacity_rps"])
    if prop_name == "latency_ms" and isinstance(p.get("base_latency_ms"), (int, float)):
        return float(p["base_latency_ms"])
    meta = PROPERTY_SEMANTICS.get(prop_name)
    return float(meta["default"]) if meta else 1.0


def _apply_sculpt_op(
    current: float,
    base: float,
    op: SculptOperationMode,
    magnitude: float,
    eff_weight: float,
    *,
    lo: float,
    hi: float,
    rng: DeterministicPRNG,
) -> tuple[float, list[str]]:
    notes: list[str] = []
    if op == "set":
        target = current + (magnitude - current) * eff_weight
    elif op == "add":
        target = current + magnitude * eff_weight
    elif op == "subtract":
        target = current - magnitude * eff_weight
    elif op == "multiply":
        # Strength modulates factor smoothly between 1.0 and magnitude
        eff_factor = 1.0 + (magnitude - 1.0) * eff_weight
        target = current * eff_factor
    elif op == "divide":
        if abs(magnitude) <= 1e-9:
            notes.append("Division by 0 guarded; value unchanged.")
            target = current
        else:
            eff_div = 1.0 + (magnitude - 1.0) * eff_weight
            target = current / max(1e-6, eff_div)
    elif op == "randomize":
        jitter = rng.uniform(-abs(magnitude), abs(magnitude)) * eff_weight
        target = current + jitter
    elif op == "clamp":
        target = max(lo, min(hi, current))
    else:  # restore
        target = current + (base - current) * eff_weight

    clamped = max(lo, min(hi, target))
    if abs(clamped - target) > 1e-6:
        notes.append(f"Clamped to [{lo}, {hi}].")
    return round(clamped, 4), notes


def preview_sculpt_v2(model: Model, req: SculptV2Request) -> SculptV2PreviewResult:
    """Compute live contextual Sculpt V2 preview with exact before/after/delta values & artifact preview."""
    meta = _SCULPT_V2_BY_TOOL.get(req.brush.tool)
    if meta is None:
        raise AstValidationError(f"Unknown Sculpt V2 tool '{req.brush.tool}'.")
    cat: SculptCategory = meta["category"]
    implemented = bool(meta["implemented"])
    if not implemented:
        return SculptV2PreviewResult(
            tool=req.brush.tool,
            category=cat,
            implemented=False,
            selection_mode=req.brush.selection_mode,
            affected_count=0,
            warnings=(f"Tool '{req.brush.tool}' is deferred to P4 and disabled in this PoC.",),
            requires_simulation_recompute=False,
        )

    b = req.brush
    masked = set(req.existing_masked_ids)
    nodes_by_id = {n.id: n for n in model.components}
    anchors = list(req.stroke_component_ids)
    if req.anchor_component_id and req.anchor_component_id not in anchors:
        anchors.append(req.anchor_component_id)
    if not anchors and model.components:
        anchors = [model.components[0].id]

    # Build undirected adjacency for graph-hop selection (strictly distinct from spatial distance!)
    adj: dict[str, set[str]] = defaultdict(set)
    for rel in model.relationships:
        if b.target_relation_types and rel.type_key not in b.target_relation_types:
            continue
        adj[rel.source].add(rel.target)
        adj[rel.target].add(rel.source)

    # Multi-anchor distance map (stroke aggregation!)
    dist_map: dict[str, float] = {}
    if b.selection_mode == SculptSelectionMode.EXPLICIT_SELECTION:
        for aid in anchors:
            if aid in nodes_by_id:
                dist_map[aid] = 0.0
    elif b.selection_mode == SculptSelectionMode.GRAPH_DISTANCE:
        q: deque[tuple[str, int]] = deque()
        for aid in anchors:
            if aid in nodes_by_id:
                dist_map[aid] = 0.0
                q.append((aid, 0))
        while q:
            cur, d = q.popleft()
            if d >= b.max_hops:
                continue
            for nxt in sorted(adj.get(cur, ())):
                if nxt not in dist_map:
                    dist_map[nxt] = float(d + 1)
                    q.append((nxt, d + 1))
    elif b.selection_mode == SculptSelectionMode.SPATIAL_DISTANCE:
        anchor_pts: list[tuple[float, float]] = []
        if req.anchor_position is not None:
            anchor_pts.append(req.anchor_position)
        for aid in anchors:
            n = nodes_by_id.get(aid)
            if n:
                anchor_pts.append((float(n.position.x), float(n.position.y)))
        for n in model.components:
            best = min(
                (math.hypot(float(n.position.x) - ax, float(n.position.y) - ay) for ax, ay in anchor_pts),
                default=1e9,
            )
            if best <= b.radius:
                dist_map[n.id] = best
    elif b.selection_mode == SculptSelectionMode.FAILURE_DOMAIN:
        world, uid_map = world_and_uid_map_from_domain_model(model)
        dom_idx = build_failure_domain_index(world)
        anchor_domains: set[str] = set()
        for aid in anchors:
            uid = uid_map.get(aid)
            if uid:
                anchor_domains.update(dom_idx.domains_by_uid.get(uid, ()))
        for n in model.components:
            uid = uid_map.get(n.id)
            ndoms = set(dom_idx.domains_by_uid.get(uid, ())) if uid else set()
            if n.id in anchors or (anchor_domains and (anchor_domains & ndoms)):
                dist_map[n.id] = 0.0 if n.id in anchors else 1.0
    elif b.selection_mode == SculptSelectionMode.GROUP_OR_LAYER:
        anchor_layers = {str(nodes_by_id[aid].properties.get("layer", "")) for aid in anchors if aid in nodes_by_id}
        for n in model.components:
            if n.id in anchors or (str(n.properties.get("layer", "")) in anchor_layers and anchor_layers != {""}):
                dist_map[n.id] = 0.0 if n.id in anchors else 0.5
    else:  # COMPONENT_HIERARCHY
        anchor_cats = {nodes_by_id[aid].type_key for aid in anchors if aid in nodes_by_id}
        for n in model.components:
            if n.id in anchors or n.type_key in anchor_cats:
                dist_map[n.id] = 0.0 if n.id in anchors else 0.5

    max_dist = float(b.max_hops) if b.selection_mode == SculptSelectionMode.GRAPH_DISTANCE else max(1.0, b.radius if b.selection_mode == SculptSelectionMode.SPATIAL_DISTANCE else 1.0)
    prop_name = b.target_property or meta["default_property"]
    prop_meta = PROPERTY_SEMANTICS.get(prop_name, PROPERTY_SEMANTICS["capacity_rps"])
    unit = b.target_unit or prop_meta["unit"]
    lo = b.min_value if b.min_value is not None else float(prop_meta["min"])
    hi = b.max_value if b.max_value is not None else float(prop_meta["max"])

    previews: list[SculptComponentDeltaPreview] = []
    excluded_masked: list[str] = []
    rng = DeterministicPRNG(derive_seed(b.seed, b.tool, prop_name))

    for cid in sorted(dist_map.keys()):
        node = nodes_by_id[cid]
        if b.target_component_types and node.type_key not in b.target_component_types:
            continue
        if b.target_layers and str(node.properties.get("layer", "")) not in b.target_layers:
            continue
        if cid in masked and b.tool not in ("mask", "unmask"):
            excluded_masked.append(cid)
            continue
        if b.probability < 1.0 and not rng.bernoulli(b.probability):
            continue

        d = dist_map[cid]
        w = _falloff_weight(d, max_dist, b.falloff)
        eff_w = round(max(0.0, min(1.0, w * b.strength)), 4)
        base_val = _base_property_for_node(node, prop_name, {})
        cur_val = _base_property_for_node(node, prop_name, req.current_values)

        if cat == "selection":
            pred_val, notes = cur_val, []
            cls: Literal["direct_parameter", "topology_change", "selection_only"] = "selection_only"
        elif b.tool in ("cut", "disconnect", "fracture"):
            pred_val, notes = 0.0, ["Incident relationships deactivated non-destructively."]
            cls = "topology_change"
        elif b.tool in ("failure", "disable"):
            pred_val, notes = 0.0, ["Component marked unavailable during scenario window."]
            cls = "direct_parameter"
        elif b.tool in ("heal", "recover", "enable", "restore"):
            pred_val, notes = base_val, ["Restores component parameter/state toward base snapshot."]
            cls = "direct_parameter"
        else:
            pred_val, notes = _apply_sculpt_op(cur_val, base_val, b.operation_mode, b.magnitude, eff_w, lo=lo, hi=hi, rng=rng)
            cls = "direct_parameter"

        previews.append(
            SculptComponentDeltaPreview(
                component_id=cid,
                component_name=node.name,
                distance=round(d, 3),
                weight=eff_w,
                property_name=prop_name,
                unit=unit,
                current_value=round(cur_val, 4),
                predicted_value=round(pred_val, 4),
                delta=round(pred_val - cur_val, 4),
                change_classification=cls,
                constraint_notes=tuple(notes),
            )
        )

    affected_set = {p.component_id for p in previews}
    affected_rels = tuple(
        rel.id
        for rel in model.relationships
        if (rel.source in affected_set or rel.target in affected_set)
        and (not b.target_relation_types or rel.type_key in b.target_relation_types)
    )

    topo_impact = (
        f"Affects {len(affected_rels)} relationship(s) across {len(previews)} component(s) non-destructively (base snapshot unchanged)."
        if affected_rels
        else f"Affects {len(previews)} component(s); no incident relationships severed."
    )
    est_note = (
        "Direct parameter preview only — analytical estimate. Run simulation to recompute actor responses, queues, and latencies."
        if cat != "selection"
        else "Selection/Mask operation only — does not mutate parameters or invalidate simulation results."
    )

    # Synthesize preview clip / marker / local modifier according to `save_as`
    clip_preview: TimelineClip | None = None
    marker_preview: TimelineMarker | None = None
    local_mod_preview: LocalPropertyModifier | None = None

    if previews and cat != "selection":
        comp_op: ConflictCompositionOp = {
            "set": "override",
            "add": "add",
            "subtract": "add",
            "multiply": "multiply",
            "divide": "multiply",
            "randomize": "add",
            "clamp": "min",
            "restore": "override",
        }.get(b.operation_mode, "override")
        eff_mag = b.magnitude
        if b.operation_mode == "subtract":
            eff_mag = -b.magnitude
        elif b.operation_mode == "divide" and abs(b.magnitude) > 1e-9:
            eff_mag = 1.0 / b.magnitude
        if prop_name == "availability":
            comp_op = "override"
            eff_mag = 0.0 if b.tool in ("failure", "disable", "cut", "disconnect") else 1.0

        track_id = (
            "tr_failures"
            if b.tool in ("failure", "disable")
            else "tr_topology"
            if cat == "topology"
            else "tr_noise"
            if cat == "signal"
            else "tr_resources"
        )
        clip_type: Any = (
            "component_failure"
            if b.tool in ("failure", "disable")
            else "topology_cut"
            if b.tool in ("cut", "disconnect", "fracture")
            else "network_degradation"
            if prop_name in ("latency_ms", "packet_loss_pct")
            else "noise_injection"
            if cat == "signal"
            else "resource_change"
        )
        op_id = f"sculpt_{b.tool}_{int(b.start_sec)}_{len(previews)}"
        if b.save_as in ("timeline_clip", "scenario_change"):
            clip_preview = TimelineClip(
                id=op_id,
                track_id=track_id,
                name=f"Sculpt {meta['label']} ({len(previews)} comp)",
                clip_type=clip_type,
                start_sec=0.0 if b.save_as == "scenario_change" else b.start_sec,
                duration_sec=120.0 if b.save_as == "scenario_change" else (b.duration_sec or 30.0),
                target_ids=tuple(p.component_id for p in previews),
                target_relationship_ids=affected_rels if b.tool in ("cut", "disconnect", "fracture") else (),
                target_property=prop_name,
                target_unit=unit,
                composition_op=comp_op,
                magnitude=round(eff_mag, 4),
                priority=25,
                noise_id=b.noise_id,
                function_id=b.function_id,
                params={"tool": b.tool, "strength": b.strength, "selection_mode": b.selection_mode.value},
            )
        elif b.save_as == "point_event":
            marker_preview = TimelineMarker(
                id=op_id,
                track_id=track_id,
                time_sec=b.start_sec,
                name=f"Sculpt {meta['label']} @ T={int(b.start_sec)}s",
                marker_type=(
                    "relation_disconnect"
                    if b.tool in ("cut", "disconnect")
                    else "component_recovery"
                    if b.tool in ("heal", "recover", "restore")
                    else "component_failure"
                ),
                target_ids=tuple(p.component_id for p in previews),
                target_relationship_ids=affected_rels if b.tool in ("cut", "disconnect") else (),
                params={"tool": b.tool, "property": prop_name, "magnitude": eff_mag},
            )
        elif b.save_as == "procedural_modifier":
            local_mod_preview = LocalPropertyModifier(
                id=op_id,
                name=f"Sculpt {meta['label']} ({prop_name})",
                target_id=previews[0].component_id,
                target_property=prop_name,
                operation="add" if comp_op == "add" else ("multiply" if comp_op == "multiply" else "override"),
                value=round(eff_mag, 4),
                start_sec=b.start_sec,
                end_sec=(b.start_sec + b.duration_sec) if b.duration_sec else None,
            )

    return SculptV2PreviewResult(
        tool=req.brush.tool,
        category=cat,
        implemented=True,
        selection_mode=b.selection_mode,
        affected_count=len(previews),
        affected_components=tuple(previews),
        affected_relationship_ids=affected_rels,
        excluded_masked_ids=tuple(excluded_masked),
        topology_impact=topo_impact,
        analytical_estimate_note=est_note,
        requires_simulation_recompute=(cat != "selection" and len(previews) > 0),
        generated_clip=clip_preview,
        generated_marker=marker_preview,
        generated_local_modifier=local_mod_preview,
    )
