"""Unified deterministic zero-eval evaluator for global SignalDefinition library entries."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from app.domain.behavioral_libraries import SignalDistributionSpec
from app.domain.sim_engine.behavioral.models import SignalRef
from app.domain.sim_engine.playground.functions import (
    _ALLOWED_SIM_VARS,
    CurveSpec,
    CustomExpressionSpec,
    _eval_expr_ast,
    _SafeExprParser,
    evaluate_curve,
)
from app.domain.sim_engine.playground.prng import (
    DeterministicPRNG,
    NoiseGeneratorSpec,
    derive_seed,
    sample_noise_value,
)


def _sample_distribution(
    spec: SignalDistributionSpec,
    *,
    time_sec: float,
    stream_seed: int,
) -> float:
    tick_key = int(round(time_sec * 1000.0))
    rng = DeterministicPRNG(derive_seed(stream_seed, "dist_tick", tick_key))
    dk = spec.dist_kind
    if dk == "normal":
        val = rng.normal(spec.param_a, max(0.0, spec.param_b))
    elif dk == "uniform":
        lo = min(spec.param_a, spec.param_b)
        hi = max(spec.param_a, spec.param_b)
        val = rng.uniform(lo, hi) if hi > lo else lo
    elif dk == "lognormal":
        z = rng.normal(spec.param_a, max(0.0, spec.param_b))
        val = math.exp(max(-20.0, min(20.0, z)))
    elif dk == "bernoulli":
        val = 1.0 if rng.next_float() < spec.param_a else 0.0
    elif dk == "poisson":
        lam = max(0.0, min(spec.param_a, 50_000.0))
        if lam <= 0.0:
            val = 0.0
        elif lam < 30.0:
            # Exact Knuth Poisson sampler
            limit = math.exp(-lam)
            k = 0
            p = 1.0
            while p > limit and k < 10_000:
                k += 1
                p *= max(1e-15, rng.next_float())
            val = float(k - 1)
        else:
            # Normal approximation for large lambda
            val = max(0.0, round(rng.normal(lam, math.sqrt(lam))))
    else:  # exponential
        rate = max(1e-6, spec.param_a)
        u = max(1e-12, 1.0 - rng.next_float())
        val = -math.log(u) / rate

    if spec.min_value is not None:
        val = max(spec.min_value, val)
    if spec.max_value is not None:
        val = min(spec.max_value, val)
    return round(val, 6)


@dataclass(frozen=True)
class CompiledSignal:
    """Pre-validated and pre-parsed SignalDefinition compiled once per simulation run (zero per-tick Pydantic/AST overhead)."""

    kind: str
    sharing_mode: str
    sig_key: str
    noise_spec: NoiseGeneratorSpec | None = None
    curve_spec: CurveSpec | None = None
    expr_spec: CustomExpressionSpec | None = None
    expr_ast: Any | None = None
    dist_spec: SignalDistributionSpec | None = None


def compile_signal_definition(signal_def: dict[str, Any]) -> CompiledSignal:
    """Compile a `SignalDefinition` dict once so tick loops skip repeated Pydantic validation and AST parsing."""
    kind = str(signal_def.get("kind") or "noise")
    sharing_mode = str(signal_def.get("sharing_mode") or "shared_signal")
    sig_key = str(signal_def.get("key") or signal_def.get("id") or "signal")
    spec_raw = signal_def.get("spec") or {}

    if kind == "noise":
        return CompiledSignal(
            kind=kind,
            sharing_mode=sharing_mode,
            sig_key=sig_key,
            noise_spec=NoiseGeneratorSpec.model_validate(spec_raw),
        )
    if kind == "curve":
        return CompiledSignal(
            kind=kind,
            sharing_mode=sharing_mode,
            sig_key=sig_key,
            curve_spec=CurveSpec.model_validate(spec_raw),
        )
    if kind == "expression":
        espec = CustomExpressionSpec.model_validate(spec_raw)
        arg_names = frozenset(_ALLOWED_SIM_VARS | {a.name for a in espec.arguments})
        ast_node = _SafeExprParser(espec.expression, arg_names).parse()
        return CompiledSignal(
            kind=kind,
            sharing_mode=sharing_mode,
            sig_key=sig_key,
            expr_spec=espec,
            expr_ast=ast_node,
        )
    if kind == "distribution":
        return CompiledSignal(
            kind=kind,
            sharing_mode=sharing_mode,
            sig_key=sig_key,
            dist_spec=SignalDistributionSpec.model_validate(spec_raw),
        )
    return CompiledSignal(kind=kind, sharing_mode=sharing_mode, sig_key=sig_key)


def evaluate_compiled_signal(
    compiled: CompiledSignal,
    *,
    time_sec: float,
    dt_sec: float = 1.0,
    consumer_id: str = "global",
    base_seed: int = 42,
    seed_offset: int = 0,
    extra_vars: dict[str, float] | None = None,
) -> float:
    """Fast deterministic evaluation of a pre-compiled `CompiledSignal` at `time_sec`."""
    entity_key = compiled.sig_key if compiled.sharing_mode == "shared_signal" else f"{compiled.sig_key}::{consumer_id}"
    stream_seed = derive_seed(base_seed + seed_offset, entity_key)

    if compiled.kind == "noise" and compiled.noise_spec is not None:
        nspec = compiled.noise_spec
        if seed_offset != 0 or compiled.sharing_mode == "independent_stream":
            effective_seed = derive_seed(nspec.seed + base_seed + seed_offset, entity_key)
            nspec = nspec.model_copy(update={"seed": effective_seed & ((1 << 62) - 1)})
        return round(sample_noise_value(nspec, time_sec, entity_key=entity_key), 6)

    if compiled.kind == "curve" and compiled.curve_spec is not None:
        return evaluate_curve(compiled.curve_spec, time_sec)

    if compiled.kind == "expression" and compiled.expr_spec is not None and compiled.expr_ast is not None:
        espec = compiled.expr_spec
        variables: dict[str, float] = {
            "t": float(time_sec),
            "dt": float(dt_sec),
            "sim.t": float(time_sec),
            "sim.dt": float(dt_sec),
        }
        for arg in espec.arguments:
            variables.setdefault(arg.name, float(arg.default))
        if extra_vars:
            variables.update(extra_vars)
        val = float(_eval_expr_ast(compiled.expr_ast, variables, consumer_id=entity_key, seed=stream_seed))
        if espec.min_output is not None:
            val = max(espec.min_output, val)
        if espec.max_output is not None:
            val = min(espec.max_output, val)
        return round(val, 6)

    if compiled.kind == "distribution" and compiled.dist_spec is not None:
        dspec = compiled.dist_spec
        dist_seed = derive_seed(dspec.seed + base_seed + seed_offset, entity_key)
        return _sample_distribution(dspec, time_sec=time_sec, stream_seed=dist_seed)

    return 0.0


def evaluate_signal_value(
    signal_def: dict[str, Any],
    *,
    time_sec: float,
    dt_sec: float = 1.0,
    consumer_id: str = "global",
    base_seed: int = 42,
    seed_offset: int = 0,
    extra_vars: dict[str, float] | None = None,
    compiled: CompiledSignal | None = None,
) -> float:
    """Deterministically evaluate a `SignalDefinition` dict at `time_sec`, honoring `sharing_mode`."""
    plan = compiled if compiled is not None else compile_signal_definition(signal_def)
    return evaluate_compiled_signal(
        plan,
        time_sec=time_sec,
        dt_sec=dt_sec,
        consumer_id=consumer_id,
        base_seed=base_seed,
        seed_offset=seed_offset,
        extra_vars=extra_vars,
    )


def evaluate_signal_ref(
    signal_def: dict[str, Any],
    ref: SignalRef,
    *,
    time_sec: float,
    dt_sec: float = 1.0,
    consumer_id: str = "global",
    base_seed: int = 42,
    extra_vars: dict[str, float] | None = None,
    compiled: CompiledSignal | None = None,
) -> float:
    raw = evaluate_signal_value(
        signal_def,
        time_sec=time_sec,
        dt_sec=dt_sec,
        consumer_id=consumer_id,
        base_seed=base_seed,
        seed_offset=ref.seed_offset,
        extra_vars=extra_vars,
        compiled=compiled,
    )
    return round(raw * ref.scale + ref.offset, 6)


def preview_signal_definition(
    signal_def: dict[str, Any],
    *,
    steps: int = 60,
    dt_sec: float = 1.0,
    seed: int = 42,
    consumer_id: str = "preview",
) -> dict[str, Any]:
    clamped = max(2, min(steps, 500))
    compiled = compile_signal_definition(signal_def)
    values: list[float] = []
    times: list[float] = []
    for i in range(clamped):
        t = round(i * dt_sec, 4)
        times.append(t)
        values.append(
            evaluate_compiled_signal(
                compiled,
                time_sec=t,
                dt_sec=dt_sec,
                consumer_id=consumer_id,
                base_seed=seed,
            )
        )
    n = len(values)
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / max(1, n)
    svals = sorted(values)
    p10 = svals[max(0, min(n - 1, int(math.floor(0.10 * (n - 1)))))]
    p90 = svals[max(0, min(n - 1, int(math.ceil(0.90 * (n - 1)))))]
    return {
        "signal_id": signal_def["id"],
        "key": signal_def["key"],
        "name": signal_def["name"],
        "kind": signal_def["kind"],
        "unit": signal_def.get("unit", "ratio"),
        "sharing_mode": signal_def.get("sharing_mode", "shared_signal"),
        "times": times,
        "values": values,
        "stats": {
            "min": round(svals[0], 4),
            "max": round(svals[-1], 4),
            "mean": round(mean, 4),
            "std": round(math.sqrt(max(0.0, var)), 4),
            "p10": round(p10, 4),
            "p90": round(p90, 4),
        },
    }
