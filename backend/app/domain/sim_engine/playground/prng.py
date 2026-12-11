"""Deterministic seeded PRNG and procedural noise generators for Simulation Playground.

Hard guarantees:
- 100% pure-Python deterministic SplitMix64 stream (never mutates global `random` state).
- Independent named substreams (`derive_stream`) so scenario comparisons (A/B/C) share identical
  base traffic randomness while keeping retry jitter independent.
- Strict finite-number validation (rejects NaN, Infinity, invalid bounds).
- Supports all 10 procedural noise types across temporal, spatial, correlated, independent, and visual modes.
"""
from __future__ import annotations

import hashlib
import math
from enum import Enum
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.sim_engine.ast_dsl import AstValidationError

_MASK64 = (1 << 64) - 1
_INV_2_53 = 1.0 / float(1 << 53)
_MAX_FINITE_ABS = 1e12


def _assert_finite(val: float, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise AstValidationError(f"Numeric parameter '{name}' must be a finite number.")
    f = float(val)
    if not math.isfinite(f) or abs(f) > _MAX_FINITE_ABS:
        raise AstValidationError(f"Numeric parameter '{name}' is non-finite or out of bounds: {val!r}.")
    return f


def _splitmix64_next(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & _MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
    return state, (z ^ (z >> 31)) & _MASK64


def derive_seed(base_seed: int, *labels: str | int) -> int:
    """Derive a stable 64-bit deterministic seed from a base seed and domain stream labels."""
    h = hashlib.sha256()
    h.update(str(int(base_seed)).encode("utf-8"))
    for label in labels:
        h.update(b"|")
        h.update(str(label).encode("utf-8"))
    return int.from_bytes(h.digest()[:8], "big")


class DeterministicPRNG:
    """Zero-global-state deterministic SplitMix64 PRNG with analytical distribution samplers."""

    __slots__ = ("_state", "_spare_gauss")

    def __init__(self, seed: int) -> None:
        self._state = int(seed) & _MASK64
        self._spare_gauss: float | None = None

    def next_u64(self) -> int:
        self._state, out = _splitmix64_next(self._state)
        return out

    def next_float(self) -> float:
        """Uniform float in [0.0, 1.0) with 53-bit precision."""
        return (self.next_u64() >> 11) * _INV_2_53

    def uniform(self, low: float = 0.0, high: float = 1.0) -> float:
        if low > high:
            raise AstValidationError(f"Uniform bounds invalid: low={low} > high={high}.")
        return low + (high - low) * self.next_float()

    def normal(self, mean: float = 0.0, std: float = 1.0) -> float:
        if std < 0:
            raise AstValidationError(f"Normal std cannot be negative: {std}.")
        if std == 0:
            return mean
        if self._spare_gauss is not None:
            g = self._spare_gauss
            self._spare_gauss = None
            return mean + std * g
        while True:
            u1 = self.next_float()
            u2 = self.next_float()
            if u1 > 1e-15:
                break
        r = math.sqrt(-2.0 * math.log(u1))
        theta = 2.0 * math.pi * u2
        self._spare_gauss = r * math.sin(theta)
        return mean + std * (r * math.cos(theta))

    def bernoulli(self, p: float) -> bool:
        if p <= 0.0:
            return False
        if p >= 1.0:
            return True
        return self.next_float() < p

    def poisson(self, lam: float) -> int:
        if lam <= 0.0:
            return 0
        if lam > 50.0:
            # Deterministic normal approximation for large lambda (O(1) time even for 100k populations)
            sample = self.normal(lam, math.sqrt(lam))
            return max(0, int(round(sample)))
        limit = math.exp(-lam)
        k = 0
        prod = 1.0
        while True:
            k += 1
            prod *= self.next_float()
            if prod <= limit:
                return k - 1

    def derive(self, *labels: str | int) -> "DeterministicPRNG":
        return DeterministicPRNG(derive_seed(self._state, *labels))


class NoiseKind(str, Enum):
    WHITE = "white"
    GAUSSIAN = "gaussian"
    PINK = "pink"
    BROWNIAN = "brownian"
    PERLIN = "perlin"
    SIMPLEX = "simplex"
    RANDOM_WALK = "random_walk"
    BURST = "burst"
    IMPULSE = "impulse"
    PERIODIC_DISTURBANCE = "periodic_disturbance"


class NoiseMode(str, Enum):
    TEMPORAL = "temporal"
    SPATIAL = "spatial"
    CORRELATED = "correlated"
    INDEPENDENT = "independent"
    VISUAL = "visual"


NOISE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "kind": NoiseKind.WHITE.value,
        "label": "White Noise",
        "label_pl": "Szum biały (White Noise)",
        "implemented": True,
        "priority": "P0",
        "description": "Uniform independent random disturbance in [-amplitude, +amplitude].",
    },
    {
        "kind": NoiseKind.GAUSSIAN.value,
        "label": "Gaussian Noise",
        "label_pl": "Szum Gaussa (Gaussian Noise)",
        "implemented": True,
        "priority": "P0",
        "description": "Zero-mean normal disturbance N(bias, amplitude^2) via deterministic Box-Muller.",
    },
    {
        "kind": NoiseKind.BURST.value,
        "label": "Burst Noise",
        "label_pl": "Szum impulsowy / Burst",
        "implemented": True,
        "priority": "P0",
        "description": "Clustered two-state burst disturbance modeling sudden load or retry spikes.",
    },
    {
        "kind": NoiseKind.IMPULSE.value,
        "label": "Impulse Noise",
        "label_pl": "Szum pojedynczych szpilek (Impulse)",
        "implemented": True,
        "priority": "P1",
        "description": "Sparse high-amplitude spikes controlled by frequency and seed.",
    },
    {
        "kind": NoiseKind.PERIODIC_DISTURBANCE.value,
        "label": "Periodic Disturbance",
        "label_pl": "Zakłócenie okresowe (Periodic)",
        "implemented": True,
        "priority": "P1",
        "description": "Periodic wave disturbance (cron jobs, batch jobs, diurnal oscillations) with harmonic jitter.",
    },
    {
        "kind": NoiseKind.RANDOM_WALK.value,
        "label": "Random Walk",
        "label_pl": "Błądzenie losowe (Random Walk)",
        "implemented": True,
        "priority": "P1",
        "description": "Mean-reverting correlated step process modeling drifting traffic or latency.",
    },
    {
        "kind": NoiseKind.PINK.value,
        "label": "Pink Noise (1/f)",
        "label_pl": "Szum różowy (1/f Pink)",
        "implemented": True,
        "priority": "P1",
        "description": "Multi-octave 1/f spectral noise capturing self-similar network traffic.",
    },
    {
        "kind": NoiseKind.BROWNIAN.value,
        "label": "Brownian Noise (1/f^2)",
        "label_pl": "Szum Browna (Brownian)",
        "implemented": True,
        "priority": "P1",
        "description": "Smooth integrated Wiener-like drift bounded by persistence and clamping.",
    },
    {
        "kind": NoiseKind.PERLIN.value,
        "label": "Perlin Noise (1D/2D)",
        "label_pl": "Szum Perlina (1D/2D)",
        "implemented": True,
        "priority": "P1",
        "description": "Smooth coherent gradient noise for temporal waves or spatial fields.",
    },
    {
        "kind": NoiseKind.SIMPLEX.value,
        "label": "Simplex Noise (2D)",
        "label_pl": "Szum Simplex (2D)",
        "implemented": True,
        "priority": "P1",
        "description": "Isotropic 2D simplex gradient noise for smooth spatial/temporal fields.",
    },
)


class NoiseGeneratorSpec(FrozenStrictModel):
    """Declarative procedural noise configuration shared across operators, actors, and modifiers."""

    kind: NoiseKind = NoiseKind.GAUSSIAN
    mode: NoiseMode = NoiseMode.TEMPORAL
    amplitude: float = Field(default=1.0, ge=0.0, le=1e6)
    frequency: float = Field(default=0.15, ge=0.0, le=1e4)
    seed: int = Field(default=42, ge=0, le=(1 << 62))
    bias: float = Field(default=0.0, ge=-1e6, le=1e6)
    scale: float = Field(default=1.0, gt=0.0, le=1e6)
    persistence: float = Field(default=0.5, ge=0.0, le=1.0)
    correlation: float = Field(default=0.0, ge=0.0, le=0.999)
    minimum: float | None = None
    maximum: float | None = None
    octaves: int = Field(default=3, ge=1, le=6)
    stream_key: str = Field(default="default", min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_bounds(self) -> "NoiseGeneratorSpec":
        _assert_finite(self.amplitude, "amplitude")
        _assert_finite(self.frequency, "frequency")
        _assert_finite(self.bias, "bias")
        _assert_finite(self.scale, "scale")
        _assert_finite(self.persistence, "persistence")
        _assert_finite(self.correlation, "correlation")
        if self.minimum is not None:
            _assert_finite(self.minimum, "minimum")
        if self.maximum is not None:
            _assert_finite(self.maximum, "maximum")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise AstValidationError(
                f"NoiseGeneratorSpec minimum ({self.minimum}) cannot exceed maximum ({self.maximum})."
            )
        return self


def _fade(t: float) -> float:
    return t * t * t * (t * (t * 6.0 - 15.0) + 10.0)


def _hash_grid_2d(ix: int, iy: int, seed: int) -> float:
    h = ((ix * 0x9E3779B185EBCA87) ^ (iy * 0xC2B2AE3D27D4EB4F) ^ (seed * 0x165667B19E3779F9)) & _MASK64
    _, mixed = _splitmix64_next(h)
    return ((mixed >> 11) * _INV_2_53) * 2.0 - 1.0


def _grad_2d(ix: int, iy: int, dx: float, dy: float, seed: int) -> float:
    h = ((ix * 0x9E3779B185EBCA87) ^ (iy * 0xC2B2AE3D27D4EB4F) ^ (seed * 0x165667B19E3779F9)) & _MASK64
    _, mixed = _splitmix64_next(h)
    angle = ((mixed >> 11) * _INV_2_53) * 2.0 * math.pi
    return math.cos(angle) * dx + math.sin(angle) * dy


def _perlin_2d(x: float, y: float, seed: int) -> float:
    x0 = math.floor(x)
    y0 = math.floor(y)
    dx = x - x0
    dy = y - y0
    u = _fade(dx)
    v = _fade(dy)
    n00 = _grad_2d(x0, y0, dx, dy, seed)
    n10 = _grad_2d(x0 + 1, y0, dx - 1.0, dy, seed)
    n01 = _grad_2d(x0, y0 + 1, dx, dy - 1.0, seed)
    n11 = _grad_2d(x0 + 1, y0 + 1, dx - 1.0, dy - 1.0, seed)
    nx0 = n00 + u * (n10 - n00)
    nx1 = n01 + u * (n11 - n01)
    return nx0 + v * (nx1 - nx0)


_F2 = 0.5 * (math.sqrt(3.0) - 1.0)
_G2 = (3.0 - math.sqrt(3.0)) / 6.0


def _simplex_2d(x: float, y: float, seed: int) -> float:
    s = (x + y) * _F2
    i = math.floor(x + s)
    j = math.floor(y + s)
    t = (i + j) * _G2
    x0 = x - (i - t)
    y0 = y - (j - t)
    if x0 > y0:
        i1, j1 = 1, 0
    else:
        i1, j1 = 0, 1
    x1 = x0 - i1 + _G2
    y1 = y0 - j1 + _G2
    x2 = x0 - 1.0 + 2.0 * _G2
    y2 = y0 - 1.0 + 2.0 * _G2

    total = 0.0
    for gx, gy, lx, ly in (
        (i, j, x0, y0),
        (i + i1, j + j1, x1, y1),
        (i + 1, j + 1, x2, y2),
    ):
        t_val = 0.5 - lx * lx - ly * ly
        if t_val > 0.0:
            t_val *= t_val
            total += t_val * t_val * _grad_2d(gx, gy, lx, ly, seed)
    return max(-1.0, min(1.0, 45.0 * total))


def _clamp_output(val: float, spec: NoiseGeneratorSpec) -> float:
    if spec.minimum is not None and val < spec.minimum:
        val = spec.minimum
    if spec.maximum is not None and val > spec.maximum:
        val = spec.maximum
    return val


def sample_noise_series(
    spec: NoiseGeneratorSpec,
    steps: int,
    *,
    dt: float = 1.0,
    entity_key: str = "global",
    coords: tuple[float, float] = (0.0, 0.0),
) -> list[float]:
    """Generate a reproducible procedural noise series of length `steps`."""
    if steps < 0 or steps > 100_000:
        raise AstValidationError(f"steps must be within 0..100000, got {steps}.")
    if steps == 0:
        return []

    # Shared stream for correlated mode, entity-specific stream for independent mode
    if spec.mode == NoiseMode.CORRELATED:
        eff_seed = derive_seed(spec.seed, spec.stream_key, "correlated")
    elif spec.mode == NoiseMode.SPATIAL:
        eff_seed = derive_seed(spec.seed, spec.stream_key, "spatial")
    else:
        eff_seed = derive_seed(spec.seed, spec.stream_key, entity_key)

    rng = DeterministicPRNG(eff_seed)
    corr_rng = DeterministicPRNG(derive_seed(spec.seed, spec.stream_key, "shared_corr"))
    out: list[float] = []

    walk_state = 0.0
    brown_state = 0.0
    burst_active = False
    pink_rows = [0.0] * 6
    freq = max(1e-6, spec.frequency) / max(1e-6, spec.scale)

    for step in range(steps):
        t = step * dt
        sx = (coords[0] * 0.05) + t * freq
        sy = (coords[1] * 0.05) + (0.37 if spec.mode != NoiseMode.SPATIAL else 0.0)

        raw = 0.0
        if spec.kind == NoiseKind.WHITE:
            raw = rng.uniform(-1.0, 1.0)
        elif spec.kind == NoiseKind.GAUSSIAN:
            raw = rng.normal(0.0, 1.0)
        elif spec.kind == NoiseKind.BURST:
            # Two-state Markov burst process controlled by frequency and persistence
            p_enter = min(0.85, max(0.01, spec.frequency * dt))
            p_stay = min(0.95, max(0.15, spec.persistence))
            if burst_active:
                burst_active = rng.bernoulli(p_stay)
            else:
                burst_active = rng.bernoulli(p_enter)
            if burst_active:
                raw = 0.65 + 0.35 * abs(rng.normal(0.0, 0.5))
            else:
                raw = rng.normal(0.0, 0.12)
        elif spec.kind == NoiseKind.IMPULSE:
            p_spike = min(0.5, max(0.005, spec.frequency * dt * 0.5))
            if rng.bernoulli(p_spike):
                raw = 1.0 if rng.bernoulli(0.75) else -1.0
            else:
                raw = 0.0
        elif spec.kind == NoiseKind.PERIODIC_DISTURBANCE:
            phase = 2.0 * math.pi * freq * t
            raw = math.sin(phase) + 0.25 * spec.persistence * math.sin(3.0 * phase)
            if spec.correlation < 0.99:
                raw += 0.1 * (1.0 - spec.correlation) * rng.normal(0.0, 1.0)
        elif spec.kind == NoiseKind.RANDOM_WALK:
            decay = max(0.05, 1.0 - 0.85 * spec.persistence)
            step_delta = rng.normal(0.0, math.sqrt(max(0.01, freq * dt)))
            walk_state = (1.0 - decay) * walk_state + step_delta
            walk_state = max(-3.0, min(3.0, walk_state))
            raw = walk_state
        elif spec.kind == NoiseKind.PINK:
            # Deterministic Voss-McCartney octave update
            for oct_idx in range(len(pink_rows)):
                if step == 0 or (step % (1 << oct_idx) == 0):
                    pink_rows[oct_idx] = rng.uniform(-1.0, 1.0) * (spec.persistence ** (oct_idx * 0.35))
            raw = sum(pink_rows) / max(1.0, math.sqrt(len(pink_rows)))
        elif spec.kind == NoiseKind.BROWNIAN:
            brown_state = (0.94 * brown_state) + 0.35 * rng.normal(0.0, 1.0)
            brown_state = max(-2.5, min(2.5, brown_state))
            raw = brown_state
        elif spec.kind == NoiseKind.PERLIN:
            amp_acc = 1.0
            freq_acc = 1.0
            norm_acc = 0.0
            val_acc = 0.0
            for oct_i in range(spec.octaves):
                val_acc += amp_acc * _perlin_2d(sx * freq_acc, sy * freq_acc, eff_seed + oct_i * 1013)
                norm_acc += amp_acc
                amp_acc *= max(0.1, spec.persistence)
                freq_acc *= 2.0
            raw = val_acc / max(1e-6, norm_acc)
        elif spec.kind == NoiseKind.SIMPLEX:
            amp_acc = 1.0
            freq_acc = 1.0
            norm_acc = 0.0
            val_acc = 0.0
            for oct_i in range(spec.octaves):
                val_acc += amp_acc * _simplex_2d(sx * freq_acc, sy * freq_acc, eff_seed + oct_i * 2027)
                norm_acc += amp_acc
                amp_acc *= max(0.1, spec.persistence)
                freq_acc *= 2.0
            raw = val_acc / max(1e-6, norm_acc)

        if spec.correlation > 0.0 and spec.mode != NoiseMode.CORRELATED:
            shared = corr_rng.normal(0.0, 1.0)
            c = spec.correlation
            raw = math.sqrt(1.0 - c * c) * raw + c * shared

        val = spec.bias + spec.amplitude * raw
        out.append(round(_clamp_output(val, spec), 6))

    return out


def sample_noise_value(
    spec: NoiseGeneratorSpec,
    time_sec: float,
    *,
    entity_key: str = "global",
    coords: tuple[float, float] = (0.0, 0.0),
) -> float:
    """Point-sample a noise generator deterministically at time `time_sec`."""
    _assert_finite(time_sec, "time_sec")
    t_idx = max(0, int(round(time_sec)))
    if spec.kind in (NoiseKind.PERLIN, NoiseKind.SIMPLEX, NoiseKind.PERIODIC_DISTURBANCE):
        eff_seed = derive_seed(spec.seed, spec.stream_key, "correlated" if spec.mode == NoiseMode.CORRELATED else entity_key)
        freq = max(1e-6, spec.frequency) / max(1e-6, spec.scale)
        sx = (coords[0] * 0.05) + time_sec * freq
        sy = coords[1] * 0.05
        if spec.kind == NoiseKind.PERLIN:
            raw = _perlin_2d(sx, sy, eff_seed)
        elif spec.kind == NoiseKind.SIMPLEX:
            raw = _simplex_2d(sx, sy, eff_seed)
        else:
            raw = math.sin(2.0 * math.pi * freq * time_sec)
        return round(_clamp_output(spec.bias + spec.amplitude * raw, spec), 6)
    series = sample_noise_series(spec, t_idx + 1, dt=1.0, entity_key=entity_key, coords=coords)
    return series[-1]
