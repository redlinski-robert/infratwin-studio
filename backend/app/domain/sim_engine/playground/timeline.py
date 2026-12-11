"""Multi-Track Timeline Editor Model, Deterministic Conflict Composition,
and Property Expiration Recomputation.

Architectural guarantees:
- Strict separation of responsibilities:
    * Timeline (Tracks, Clips, Point Markers, Keyframes) -> WHAT happens during simulation and WHEN.
    * Local Modifier Stack (`LocalPropertyModifier`) -> Ordered local composition where order matters.
    * History -> Managed cleanly as chronological user edit log (never mixed into Timeline!).
- Explicit property-aware conflict rules: `add`, `multiply`, `override`, `min`, `max`, `blend`, `priority`.
  Categorical properties (e.g. `availability`) forbid numeric `add`/`multiply`/`blend`!
- Correct expiration recomputation: when any temporary clip expires, the effective property value is
  ALWAYS recomputed from immutable base + all remaining active modifiers (never blindly restoring old state).
"""
from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.sim_engine.ast_dsl import AstValidationError
from app.domain.sim_engine.playground.functions import (
    CompiledFunctionPlan,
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

MAX_TIMELINE_CLIPS = 256
MAX_TIMELINE_MARKERS = 256
MAX_LOCAL_MODIFIERS = 128

# ---------------------------------------------------------------------------
# 1. Property Metadata & Legal Conflict Operations (Section 17)
# ---------------------------------------------------------------------------

ConflictCompositionOp = Literal["add", "multiply", "override", "min", "max", "blend", "priority"]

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


def get_active_clips_at_tick(timeline: TimelineSpec, time_sec: float) -> list[TimelineClip]:
    """Return all currently active Timeline clips honoring clip/track enabled, mute, and solo flags."""
    track_by_id = {tr.id: tr for tr in timeline.tracks}
    any_track_solo = any(tr.solo for tr in timeline.tracks)
    any_clip_solo = any(c.solo and c.enabled for c in timeline.clips)

    active: list[TimelineClip] = []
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
        if clip.start_sec <= time_sec < clip.end_sec:
            active.append(clip)
    active.sort(key=lambda c: (c.priority, c.start_sec, c.id))
    return active


def evaluate_clip_value_at_tick(
    clip: TimelineClip,
    time_sec: float,
    *,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    compiled_functions: dict[str, CompiledFunctionPlan] | None = None,
    seed: int = 42,
) -> float:
    """Evaluate a clip's effective magnitude at `time_sec`, honoring keyframes, curves, functions & noise."""
    val = float(clip.magnitude)
    if clip.keyframes:
        tmp_curve = CurveSpec(id=f"kf_{clip.id}", name=clip.name, points=clip.keyframes)
        val = evaluate_curve(tmp_curve, time_sec)
    elif clip.curve_id and curve_library and clip.curve_id in curve_library:
        val = evaluate_curve(curve_library[clip.curve_id], time_sec - clip.start_sec)
    elif clip.function_id:
        plan = (compiled_functions or {}).get(clip.function_id)
        if plan is None and custom_functions and clip.function_id in custom_functions:
            fspec = custom_functions[clip.function_id]
            plan = compile_function_definition(
                FunctionDefinition(id=fspec.id, name=fspec.name, version=fspec.version, kind="expression", expression_spec=fspec)
            )
        if plan is not None:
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
    compiled_functions: dict[str, CompiledFunctionPlan] | None = None,
    precomputed_active_clips: list[TimelineClip] | None = None,
    seed: int = 42,
) -> tuple[float, list[str]]:
    """Deterministically compose active Timeline clips & Local Modifiers from immutable base value.

    Guarantees (Section 17):
    - Recomputes from `base_value` every tick using ONLY currently active clips & local modifiers,
      so when a temporary clip expires, remaining active modifiers remain cleanly intact!
    - Resolves conflicts in deterministic `(priority, start_sec, id)` order.
    """
    candidates = precomputed_active_clips if precomputed_active_clips is not None else get_active_clips_at_tick(timeline, time_sec)
    active_clips = [
        clip
        for clip in candidates
        if clip.target_property == property_name and (not clip.target_ids or target_id in clip.target_ids)
    ]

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
            compiled_functions=compiled_functions,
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

