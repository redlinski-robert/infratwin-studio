"""Unified Function Execution Layer (Function IR), Safe Expression Parser, Curves,
Shared Noise Signal Library, and V2 Blueprint Graph Validator/Evaluator.

Architectural guarantees (Sections 9, 10, 11, 12, 13):
- ONE shared execution layer for Expressions, Curves, and Blueprints:
    Expression / Curve / Blueprint -> FunctionDefinition -> CompiledFunctionPlan -> Simulation Runtime.
- ZERO dynamic code execution (`eval`, `exec`, `compile`, Python/JS scripts strictly forbidden).
- Safe recursive-descent tokenizer & bounded AST (`MAX_EXPR_LENGTH = 512`, `MAX_EXPR_AST_NODES = 128`,
  `MAX_EXPR_DEPTH = 16`) with static allowlist of math/conditional functions & simulation variables.
- Extended typed Blueprint ports (16 port types including `probability`, `percentage`, `duration`,
  `rate`, `time`, `component_ref`, `actor_ref`, `state_ref`, `event`, `action`) + strict unit checks
  (rejecting e.g. adding seconds to percentage without explicit unit conversion).
- Pure vs stateful/event operator classification: ordinary cycles are forbidden; feedback loops are
  permitted ONLY when broken by explicit `delay` / `memory` / `previous_state` / `accumulator` nodes.
- Shared Procedural Noise Library with explicit `shared_signal` vs `independent_stream` semantics.
- Bounded deterministic compilation cache (`MAX_COMPILED_CACHE = 256`).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from collections import OrderedDict, defaultdict, deque
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.units import are_units_compatible, resolve_unit
from app.domain.sim_engine.ast_dsl import AstEvaluationError, AstValidationError
from app.domain.sim_engine.playground.prng import (
    DeterministicPRNG,
    NoiseGeneratorSpec,
    NoiseKind,
    derive_seed,
    sample_noise_series,
    sample_noise_value,
)

MAX_EXPR_LENGTH = 512
MAX_EXPR_AST_NODES = 128
MAX_EXPR_DEPTH = 16
MAX_BLUEPRINT_NODES = 256
MAX_BLUEPRINT_EDGES = 512
MAX_BLUEPRINT_DEPTH = 48
MAX_CURVE_POINTS = 128
MAX_COMPILED_CACHE = 256
_MAX_FINITE = 1e12

_FORBIDDEN_EXPR_TOKENS = (
    "__",
    "import",
    "exec",
    "eval",
    "open",
    "os.",
    "sys.",
    "lambda",
    "class",
    "def ",
    "while",
    "for ",
    "subprocess",
    "getattr",
    "setattr",
    "globals",
    "locals",
    "builtins",
    "compile",
)

# ---------------------------------------------------------------------------
# 1. Shared Noise Signal Library (Section 13)
# ---------------------------------------------------------------------------

NoiseSharingMode = Literal["shared_signal", "independent_stream"]


class NamedNoiseSource(FrozenStrictModel):
    """Reusable named procedural signal source shared across Blueprints, Actors, Functions & Timeline."""

    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=320)
    spec: NoiseGeneratorSpec = Field(default_factory=NoiseGeneratorSpec)
    duration_sec: float = Field(default=120.0, gt=0.0, le=86_400.0)
    temporal_resolution_sec: float = Field(default=1.0, gt=0.0, le=60.0)
    sharing_mode: NoiseSharingMode = "shared_signal"
    render_only: bool = False  # Visual-only noise never alters simulation state


def sample_named_noise(
    source: NamedNoiseSource,
    *,
    time_sec: float,
    consumer_id: str = "global",
    x: float = 0.0,
    y: float = 0.0,
    step_index: int | None = None,
) -> float:
    """Sample a named noise source honoring `shared_signal` vs `independent_stream` explicitly."""
    if source.render_only:
        return 0.0
    if source.duration_sec > 0.0 and time_sec > source.duration_sec:
        # Wrap deterministically when queried past duration
        eff_t = math.fmod(time_sec, source.duration_sec)
    else:
        eff_t = max(0.0, time_sec)
    quantized_t = round(eff_t / source.temporal_resolution_sec) * source.temporal_resolution_sec
    _ = step_index
    entity_key = source.id if source.sharing_mode == "shared_signal" else f"{source.id}::{consumer_id}"
    return sample_noise_value(
        source.spec,
        quantized_t,
        entity_key=entity_key,
        coords=(x, y),
    )


def summarize_noise_source(
    source: NamedNoiseSource,
    *,
    steps: int = 120,
    consumer_id: str = "preview",
) -> dict[str, Any]:
    """Generate waveform preview and summary statistics (mean, std, min, max, p10, p90)."""
    clamped_steps = max(2, min(steps, 1000))
    dt = source.temporal_resolution_sec
    entity_key = source.id if source.sharing_mode == "shared_signal" else f"{source.id}::{consumer_id}"
    values = sample_noise_series(source.spec, clamped_steps, dt=dt, entity_key=entity_key)
    if not values:
        return {
            "id": source.id,
            "values": [],
            "stats": {"min": 0.0, "max": 0.0, "mean": 0.0, "std": 0.0, "p10": 0.0, "p90": 0.0},
        }
    n = len(values)
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / max(1, n)
    sorted_vals = sorted(values)
    p10 = sorted_vals[max(0, min(n - 1, int(math.floor(0.10 * (n - 1)))))]
    p90 = sorted_vals[max(0, min(n - 1, int(math.ceil(0.90 * (n - 1)))))]
    return {
        "id": source.id,
        "name": source.name,
        "kind": source.spec.kind.value,
        "mode": source.spec.mode.value,
        "sharing_mode": source.sharing_mode,
        "seed": source.spec.seed,
        "values": values,
        "stats": {
            "min": round(sorted_vals[0], 4),
            "max": round(sorted_vals[-1], 4),
            "mean": round(mean, 4),
            "std": round(math.sqrt(max(0.0, var)), 4),
            "p10": round(p10, 4),
            "p90": round(p90, 4),
        },
    }


# ---------------------------------------------------------------------------
# 2. Curve Editor Model & Deterministic Evaluator (Section 11)
# ---------------------------------------------------------------------------

CurveInterpolation = Literal["step", "linear", "smooth", "bezier"]
CurveRepeatMode = Literal["none", "loop", "pingpong"]


class CurveKeyframe(FrozenStrictModel):
    t: float = Field(ge=-1e6, le=1e6)
    value: float = Field(ge=-1e9, le=1e9)
    interpolation: CurveInterpolation = "linear"
    handle_in_dt: float = Field(default=-0.25, le=0.0, ge=-1e6)
    handle_in_dv: float = Field(default=0.0, ge=-1e9, le=1e9)
    handle_out_dt: float = Field(default=0.25, ge=0.0, le=1e6)
    handle_out_dv: float = Field(default=0.0, ge=-1e9, le=1e9)


class CurveSpec(FrozenStrictModel):
    """Temporal/scalar procedural curve executable by Runtime, Actors, Blueprints & Timeline."""

    id: str = Field(default="curve_default", min_length=1, max_length=64)
    name: str = Field(default="Custom Curve", min_length=1, max_length=120)
    description: str = Field(default="", max_length=320)
    input_unit: str = Field(default="s", max_length=24)
    output_unit: str = Field(default="ratio", max_length=24)
    points: tuple[CurveKeyframe, ...] = Field(default_factory=tuple)
    min_value: float | None = None
    max_value: float | None = None
    repeat_mode: CurveRepeatMode = "none"
    reverse: bool = False
    time_scale: float = Field(default=1.0, gt=0.0, le=1000.0)
    value_scale: float = Field(default=1.0, ge=-1e6, le=1e6)
    value_offset: float = Field(default=0.0, ge=-1e6, le=1e6)

    @model_validator(mode="after")
    def validate_curve(self) -> "CurveSpec":
        if len(self.points) > MAX_CURVE_POINTS:
            raise AstValidationError(f"Curve '{self.id}' exceeds MAX_CURVE_POINTS={MAX_CURVE_POINTS}.")
        if self.min_value is not None and self.max_value is not None and self.max_value < self.min_value:
            raise AstValidationError(f"Curve '{self.id}' max_value < min_value.")
        for pt in self.points:
            if not (math.isfinite(pt.t) and math.isfinite(pt.value)):
                raise AstValidationError(f"Curve '{self.id}' contains non-finite keyframe.")
        return self


def _cubic_bezier_eval(p0: float, p1: float, p2: float, p3: float, u: float) -> float:
    inv = 1.0 - u
    return (
        inv * inv * inv * p0
        + 3.0 * inv * inv * u * p1
        + 3.0 * inv * u * u * p2
        + u * u * u * p3
    )


def evaluate_curve(curve: CurveSpec, t_input: float) -> float:
    """Deterministically evaluate a CurveSpec at input coordinate t_input."""
    if not math.isfinite(t_input):
        raise AstEvaluationError(f"Curve '{curve.id}' received non-finite input {t_input!r}.")
    if not curve.points:
        raw = curve.value_offset
    else:
        pts = sorted(curve.points, key=lambda p: p.t)
        t_start = pts[0].t
        t_end = pts[-1].t
        span = t_end - t_start
        t = t_input * curve.time_scale
        if span > 1e-9:
            if curve.repeat_mode == "loop":
                t = t_start + ((t - t_start) % span)
            elif curve.repeat_mode == "pingpong":
                period = 2.0 * span
                pos = (t - t_start) % period
                t = t_start + (pos if pos <= span else period - pos)
            if curve.reverse:
                t = t_end - (t - t_start)

        if t <= pts[0].t:
            raw = pts[0].value
        elif t >= pts[-1].t:
            raw = pts[-1].value
        else:
            raw = pts[-1].value
            for i in range(len(pts) - 1):
                a = pts[i]
                b = pts[i + 1]
                if a.t <= t <= b.t:
                    seg_span = b.t - a.t
                    if seg_span <= 1e-9:
                        raw = b.value
                        break
                    u = (t - a.t) / seg_span
                    interp = a.interpolation
                    if interp == "step":
                        raw = a.value
                    elif interp == "linear":
                        raw = a.value + (b.value - a.value) * u
                    elif interp == "smooth":
                        s = u * u * (3.0 - 2.0 * u)
                        raw = a.value + (b.value - a.value) * s
                    else:  # bezier
                        # Solve monotonic x(s) = t via 8-step bisection then evaluate y(s)
                        x0, x3 = a.t, b.t
                        x1 = max(x0, min(x3, a.t + max(0.0, a.handle_out_dt)))
                        x2 = max(x0, min(x3, b.t + min(0.0, b.handle_in_dt)))
                        lo, hi = 0.0, 1.0
                        s = u
                        for _ in range(10):
                            s = 0.5 * (lo + hi)
                            xs = _cubic_bezier_eval(x0, x1, x2, x3, s)
                            if xs < t:
                                lo = s
                            else:
                                hi = s
                        y0, y3 = a.value, b.value
                        y1 = a.value + a.handle_out_dv
                        y2 = b.value + b.handle_in_dv
                        raw = _cubic_bezier_eval(y0, y1, y2, y3, s)
                    break

    scaled = raw * curve.value_scale + curve.value_offset
    if curve.min_value is not None:
        scaled = max(curve.min_value, scaled)
    if curve.max_value is not None:
        scaled = min(curve.max_value, scaled)
    if not math.isfinite(scaled) or abs(scaled) > _MAX_FINITE:
        raise AstEvaluationError(f"Curve '{curve.id}' produced non-finite value.")
    return round(scaled, 6)


def sample_curve_series(curve: CurveSpec, t_min: float = 0.0, t_max: float = 120.0, steps: int = 121) -> list[dict[str, float]]:
    n = max(2, min(steps, 1000))
    span = t_max - t_min
    out: list[dict[str, float]] = []
    for i in range(n):
        t = t_min + span * (i / (n - 1))
        out.append({"t": round(t, 4), "value": evaluate_curve(curve, t)})
    return out


# ---------------------------------------------------------------------------
# 3. Safe Mathematical Expression Parser & Bounded AST (Section 10)
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<NUMBER>(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?)"
    r"|(?P<STRING>'[^'\\]{0,64}'|\"[^\"\\]{0,64}\")"
    r"|(?P<OP>==|!=|<=|>=|\*\*|[+\-*/^%(),<>])"
    r"|(?P<IDENT>[A-Za-z][A-Za-z0-9_.]*)"
    r"|(?P<BAD>.)"
    r")"
)

_SAFE_MATH_FUNCS: dict[str, tuple[int, int]] = {
    "sin": (1, 1),
    "cos": (1, 1),
    "tan": (1, 1),
    "exp": (1, 1),
    "log": (1, 2),
    "sqrt": (1, 1),
    "abs": (1, 1),
    "floor": (1, 1),
    "ceil": (1, 1),
    "round": (1, 2),
    "min": (2, 8),
    "max": (2, 8),
    "clamp": (3, 3),
    "lerp": (3, 3),
    "step": (2, 2),
    "smoothstep": (3, 3),
    "sigmoid": (1, 2),
    "gaussian": (1, 3),
    "if": (3, 3),
    "noise": (1, 2),
    "curve": (2, 2),
}

_SAFE_CONSTANTS: dict[str, float] = {
    "pi": math.pi,
    "e": math.e,
    "true": 1.0,
    "false": 0.0,
}

_ALLOWED_SIM_VARS: frozenset[str] = frozenset(
    {
        "t",
        "dt",
        "sim.t",
        "sim.dt",
        "attempt",
        "previous_attempts",
        "latency",
        "error_rate",
        "utilization",
        "queue_length",
        "availability",
        "activity",
        "persistence",
        "patience",
        "reaction_time",
        "retry_tendency",
        "abandonment_tendency",
        "adaptability",
        "frustration",
        "technical_skill",
        "risk_tolerance",
        "predictability",
        "population",
        "x",
        "y",
    }
)


class _ExprNode:
    __slots__ = ("kind", "value", "children")

    def __init__(self, kind: str, value: Any = None, children: tuple["_ExprNode", ...] = ()) -> None:
        self.kind = kind
        self.value = value
        self.children = children


class _SafeExprParser:
    """Zero-eval recursive-descent mathematical expression parser with strict node & depth bounds."""

    def __init__(self, text: str, allowed_args: frozenset[str]) -> None:
        if len(text) > MAX_EXPR_LENGTH:
            raise AstValidationError(f"Expression length {len(text)} exceeds MAX_EXPR_LENGTH={MAX_EXPR_LENGTH}.")
        lowered = text.lower()
        for bad in _FORBIDDEN_EXPR_TOKENS:
            if bad in lowered:
                raise AstValidationError(f"Forbidden token '{bad.strip()}' in mathematical expression.")
        self.allowed_args = allowed_args
        self.tokens: list[tuple[str, str]] = []
        for m in _TOKEN_RE.finditer(text):
            kind = m.lastgroup
            val = m.group(kind) if kind else ""
            if kind == "BAD":
                raise AstValidationError(f"Illegal character {val!r} in mathematical expression.")
            if kind:
                self.tokens.append((kind, val))
        if not self.tokens:
            raise AstValidationError("Expression cannot be empty.")
        self.pos = 0
        self.node_count = 0

    def _bump(self, depth: int) -> None:
        self.node_count += 1
        if self.node_count > MAX_EXPR_AST_NODES:
            raise AstValidationError(f"Expression AST exceeds MAX_EXPR_AST_NODES={MAX_EXPR_AST_NODES}.")
        if depth > MAX_EXPR_DEPTH:
            raise AstValidationError(f"Expression nesting exceeds MAX_EXPR_DEPTH={MAX_EXPR_DEPTH}.")

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> _ExprNode:
        node = self._parse_or(0)
        if self.pos < len(self.tokens):
            raise AstValidationError(f"Unexpected trailing token {self.tokens[self.pos][1]!r}.")
        return node

    def _parse_or(self, depth: int) -> _ExprNode:
        node = self._parse_and(depth)
        while self._peek() == ("IDENT", "or"):
            self._consume()
            self._bump(depth + 1)
            right = self._parse_and(depth + 1)
            node = _ExprNode("binop", "or", (node, right))
        return node

    def _parse_and(self, depth: int) -> _ExprNode:
        node = self._parse_not(depth)
        while self._peek() == ("IDENT", "and"):
            self._consume()
            self._bump(depth + 1)
            right = self._parse_not(depth + 1)
            node = _ExprNode("binop", "and", (node, right))
        return node

    def _parse_not(self, depth: int) -> _ExprNode:
        if self._peek() == ("IDENT", "not"):
            self._consume()
            self._bump(depth + 1)
            return _ExprNode("unop", "not", (self._parse_not(depth + 1),))
        return self._parse_compare(depth)

    def _parse_compare(self, depth: int) -> _ExprNode:
        node = self._parse_add(depth)
        while (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in ("<", "<=", ">", ">=", "==", "!="):
            op = self._consume()[1]
            self._bump(depth + 1)
            right = self._parse_add(depth + 1)
            node = _ExprNode("binop", op, (node, right))
        return node

    def _parse_add(self, depth: int) -> _ExprNode:
        node = self._parse_mul(depth)
        while (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in ("+", "-"):
            op = self._consume()[1]
            self._bump(depth + 1)
            right = self._parse_mul(depth + 1)
            node = _ExprNode("binop", op, (node, right))
        return node

    def _parse_mul(self, depth: int) -> _ExprNode:
        node = self._parse_pow(depth)
        while (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in ("*", "/", "%"):
            op = self._consume()[1]
            self._bump(depth + 1)
            right = self._parse_pow(depth + 1)
            if op in ("/", "%") and right.kind == "number" and abs(float(right.value)) <= 1e-12:
                raise AstValidationError("Static division/modulo by zero detected in expression.")
            node = _ExprNode("binop", op, (node, right))
        return node

    def _parse_pow(self, depth: int) -> _ExprNode:
        node = self._parse_unary(depth)
        if (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in ("^", "**"):
            self._consume()
            self._bump(depth + 1)
            right = self._parse_pow(depth + 1)
            return _ExprNode("binop", "^", (node, right))
        return node

    def _parse_unary(self, depth: int) -> _ExprNode:
        if (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in ("+", "-"):
            op = self._consume()[1]
            self._bump(depth + 1)
            return _ExprNode("unop", op, (self._parse_unary(depth + 1),))
        return self._parse_primary(depth)

    def _parse_primary(self, depth: int) -> _ExprNode:
        tok = self._peek()
        if tok is None:
            raise AstValidationError("Unexpected end of expression.")
        kind, val = tok
        if kind == "NUMBER":
            self._consume()
            self._bump(depth)
            num = float(val)
            if not math.isfinite(num) or abs(num) > _MAX_FINITE:
                raise AstValidationError(f"Numeric literal out of finite bounds: {val!r}.")
            return _ExprNode("number", num)
        if kind == "STRING":
            self._consume()
            self._bump(depth)
            return _ExprNode("string", val[1:-1])
        if kind == "OP" and val == "(":
            self._consume()
            inner = self._parse_or(depth + 1)
            if self._peek() != ("OP", ")"):
                raise AstValidationError("Missing closing parenthesis ')' in expression.")
            self._consume()
            return inner
        if kind == "IDENT":
            self._consume()
            self._bump(depth)
            low = val.lower()
            if self._peek() == ("OP", "("):
                if low not in _SAFE_MATH_FUNCS:
                    raise AstValidationError(f"Unsupported or disallowed function '{val}'.")
                self._consume()  # '('
                args: list[_ExprNode] = []
                if self._peek() != ("OP", ")"):
                    while True:
                        args.append(self._parse_or(depth + 1))
                        if self._peek() == ("OP", ","):
                            self._consume()
                        else:
                            break
                if self._peek() != ("OP", ")"):
                    raise AstValidationError(f"Missing ')' after arguments to '{val}'.")
                self._consume()
                min_a, max_a = _SAFE_MATH_FUNCS[low]
                if not (min_a <= len(args) <= max_a):
                    raise AstValidationError(
                        f"Function '{val}' expects {min_a}..{max_a} arguments, got {len(args)}."
                    )
                return _ExprNode("call", low, tuple(args))
            if low in _SAFE_CONSTANTS:
                return _ExprNode("number", _SAFE_CONSTANTS[low])
            if val in self.allowed_args or val in _ALLOWED_SIM_VARS:
                return _ExprNode("var", val)
            raise AstValidationError(
                f"Unknown identifier '{val}'. Declare it as a function argument or use an allowed simulation variable."
            )
        raise AstValidationError(f"Unexpected token {val!r} in expression.")


def _eval_expr_ast(
    node: _ExprNode,
    variables: dict[str, float],
    *,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    consumer_id: str = "expr",
    seed: int = 42,
) -> float:
    k = node.kind
    if k == "number":
        return float(node.value)
    if k == "var":
        name = str(node.value)
        if name in variables:
            val = float(variables[name])
            if not math.isfinite(val):
                raise AstEvaluationError(f"Variable '{name}' is non-finite.")
            return val
        return 0.0
    if k == "unop":
        v = _eval_expr_ast(
            node.children[0],
            variables,
            noise_library=noise_library,
            curve_library=curve_library,
            consumer_id=consumer_id,
            seed=seed,
        )
        if node.value == "-":
            return -v
        if node.value == "+":
            return v
        return 0.0 if abs(v) > 1e-12 else 1.0
    if k == "binop":
        a = _eval_expr_ast(
            node.children[0],
            variables,
            noise_library=noise_library,
            curve_library=curve_library,
            consumer_id=consumer_id,
            seed=seed,
        )
        b = _eval_expr_ast(
            node.children[1],
            variables,
            noise_library=noise_library,
            curve_library=curve_library,
            consumer_id=consumer_id,
            seed=seed,
        )
        op = str(node.value)
        if op == "+":
            res = a + b
        elif op == "-":
            res = a - b
        elif op == "*":
            res = a * b
        elif op == "/":
            if abs(b) <= 1e-12:
                raise AstEvaluationError("Runtime division by zero in expression.")
            res = a / b
        elif op == "%":
            if abs(b) <= 1e-12:
                raise AstEvaluationError("Runtime modulo by zero in expression.")
            res = math.fmod(a, b)
        elif op == "^":
            if a < 0.0 and not float(b).is_integer():
                raise AstEvaluationError("Negative base raised to non-integer exponent.")
            if abs(b) > 64.0:
                raise AstEvaluationError("Exponent magnitude exceeds safe limit (64).")
            res = math.pow(a, b)
        elif op == "<":
            res = 1.0 if a < b else 0.0
        elif op == "<=":
            res = 1.0 if a <= b else 0.0
        elif op == ">":
            res = 1.0 if a > b else 0.0
        elif op == ">=":
            res = 1.0 if a >= b else 0.0
        elif op == "==":
            res = 1.0 if abs(a - b) <= 1e-9 else 0.0
        elif op == "!=":
            res = 1.0 if abs(a - b) > 1e-9 else 0.0
        elif op == "and":
            res = 1.0 if (abs(a) > 1e-12 and abs(b) > 1e-12) else 0.0
        else:  # or
            res = 1.0 if (abs(a) > 1e-12 or abs(b) > 1e-12) else 0.0
        if not math.isfinite(res) or abs(res) > _MAX_FINITE:
            raise AstEvaluationError(f"Expression overflow or non-finite result for operator '{op}'.")
        return res

    # Function calls
    fn = str(node.value)
    if fn == "noise":
        if len(node.children) == 1:
            t_val = _eval_expr_ast(node.children[0], variables, noise_library=noise_library, curve_library=curve_library, consumer_id=consumer_id, seed=seed)
            src = next(iter(noise_library.values())) if noise_library else NamedNoiseSource(
                id="default_noise",
                name="Default Noise",
                spec=NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, amplitude=0.1, seed=seed),
            )
            return sample_named_noise(src, time_sec=t_val, consumer_id=consumer_id)
        if node.children[0].kind != "string":
            raise AstEvaluationError("noise(source_id, t) expects a string noise source ID as first argument.")
        nid = str(node.children[0].value)
        t_val = _eval_expr_ast(node.children[1], variables, noise_library=noise_library, curve_library=curve_library, consumer_id=consumer_id, seed=seed)
        src = (noise_library or {}).get(nid)
        if src is None:
            src = NamedNoiseSource(
                id=nid,
                name=nid,
                spec=NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, amplitude=0.1, seed=derive_seed(seed, nid)),
            )
        return sample_named_noise(src, time_sec=t_val, consumer_id=consumer_id)

    if fn == "curve":
        if node.children[0].kind != "string":
            raise AstEvaluationError("curve(curve_id, t) expects a string curve ID as first argument.")
        cid = str(node.children[0].value)
        t_val = _eval_expr_ast(node.children[1], variables, noise_library=noise_library, curve_library=curve_library, consumer_id=consumer_id, seed=seed)
        cspec = (curve_library or {}).get(cid)
        if cspec is None:
            raise AstEvaluationError(f"Referenced curve '{cid}' not found in curve library.")
        return evaluate_curve(cspec, t_val)

    args = [
        _eval_expr_ast(c, variables, noise_library=noise_library, curve_library=curve_library, consumer_id=consumer_id, seed=seed)
        for c in node.children
    ]
    if fn == "if":
        res = args[1] if abs(args[0]) > 1e-12 else args[2]
    elif fn == "sin":
        res = math.sin(args[0])
    elif fn == "cos":
        res = math.cos(args[0])
    elif fn == "tan":
        c = math.cos(args[0])
        if abs(c) <= 1e-9:
            raise AstEvaluationError("tan() singularity encountered.")
        res = max(-1e6, min(1e6, math.tan(args[0])))
    elif fn == "exp":
        res = math.exp(max(-50.0, min(50.0, args[0])))
    elif fn == "log":
        if args[0] <= 0.0:
            raise AstEvaluationError("log() requires strictly positive input.")
        if len(args) == 2:
            if args[1] <= 0.0 or abs(args[1] - 1.0) <= 1e-12:
                raise AstEvaluationError("log() base must be > 0 and != 1.")
            res = math.log(args[0], args[1])
        else:
            res = math.log(args[0])
    elif fn == "sqrt":
        if args[0] < 0.0:
            raise AstEvaluationError("sqrt() requires non-negative input.")
        res = math.sqrt(args[0])
    elif fn == "abs":
        res = abs(args[0])
    elif fn == "floor":
        res = float(math.floor(args[0]))
    elif fn == "ceil":
        res = float(math.ceil(args[0]))
    elif fn == "round":
        res = round(args[0], int(args[1])) if len(args) == 2 else round(args[0])
    elif fn == "min":
        res = min(args)
    elif fn == "max":
        res = max(args)
    elif fn == "clamp":
        lo, hi = (args[1], args[2]) if args[1] <= args[2] else (args[2], args[1])
        res = max(lo, min(hi, args[0]))
    elif fn == "lerp":
        u = max(0.0, min(1.0, args[2]))
        res = args[0] + (args[1] - args[0]) * u
    elif fn == "step":
        res = 1.0 if args[1] >= args[0] else 0.0
    elif fn == "smoothstep":
        e0, e1, x = args
        if abs(e1 - e0) <= 1e-12:
            res = 1.0 if x >= e1 else 0.0
        else:
            u = max(0.0, min(1.0, (x - e0) / (e1 - e0)))
            res = u * u * (3.0 - 2.0 * u)
    elif fn == "sigmoid":
        k_slope = args[1] if len(args) == 2 else 1.0
        z = max(-50.0, min(50.0, -k_slope * args[0]))
        res = 1.0 / (1.0 + math.exp(z))
    elif fn == "gaussian":
        x = args[0]
        mu = args[1] if len(args) >= 2 else 0.0
        sigma = max(1e-6, abs(args[2])) if len(args) == 3 else 1.0
        res = math.exp(-0.5 * ((x - mu) / sigma) ** 2)
    else:
        raise AstEvaluationError(f"Unknown function '{fn}'.")

    if not math.isfinite(res) or abs(res) > _MAX_FINITE:
        raise AstEvaluationError(f"Function '{fn}' produced non-finite value.")
    return res


class FunctionArgumentSpec(FrozenStrictModel):
    name: str = Field(min_length=1, max_length=40, pattern=r"^[A-Za-z][A-Za-z0-9_]{0,39}$")
    port_type: "BlueprintPortType" = "float"
    unit: str | None = Field(default=None, max_length=24)
    default: float = 0.0
    min_value: float | None = None
    max_value: float | None = None


class FunctionTestCase(FrozenStrictModel):
    name: str = Field(default="Case 1", max_length=80)
    inputs: dict[str, float] = Field(default_factory=dict)
    expected: float | None = None
    tolerance: float = Field(default=1e-3, ge=0.0, le=1e6)


class CustomExpressionSpec(FrozenStrictModel):
    """User-defined mathematical expression with typed arguments, units, range, and test cases."""

    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=320)
    version: int = Field(default=1, ge=1, le=1000)
    expression: str = Field(min_length=1, max_length=MAX_EXPR_LENGTH)
    arguments: tuple[FunctionArgumentSpec, ...] = ()
    return_type: "BlueprintPortType" = "float"
    return_unit: str | None = Field(default=None, max_length=24)
    min_output: float | None = None
    max_output: float | None = None
    test_cases: tuple[FunctionTestCase, ...] = ()


# ---------------------------------------------------------------------------
# 4. Blueprint V2 Graph Model (Section 9 & 9.1 & 9.2 & 9.3)
# ---------------------------------------------------------------------------

BlueprintPortType = Literal[
    "boolean",
    "integer",
    "float",
    "probability",
    "percentage",
    "duration",
    "rate",
    "time",
    "vector",
    "distribution",
    "time_series",
    "component_ref",
    "actor_ref",
    "state_ref",
    "event",
    "action",
]

OperatorPurity = Literal["pure", "stateful", "event_emitter"]

_NUMERIC_PORTS: frozenset[str] = frozenset(
    {"integer", "float", "probability", "percentage", "duration", "rate", "time"}
)

_PORT_DEFAULT_UNITS: dict[str, str | None] = {
    "duration": "s",
    "time": "s",
    "percentage": "%",
    "rate": "rps",
    "probability": "ratio",
    "float": None,
    "integer": None,
    "boolean": None,
    "vector": None,
    "distribution": None,
    "time_series": None,
    "component_ref": None,
    "actor_ref": None,
    "state_ref": None,
    "event": None,
    "action": None,
}


def are_blueprint_ports_compatible(
    src_type: BlueprintPortType,
    dst_type: BlueprintPortType,
    src_unit: str | None,
    dst_unit: str | None,
    *,
    allow_unit_mismatch: bool = False,
) -> tuple[bool, str | None]:
    """Strict port type & physical unit compatibility check (Section 9.1)."""
    # Control/Event ports never mix with value ports
    if (src_type == "event") != (dst_type == "event"):
        return False, f"Cannot connect control/event port ({src_type}) with value port ({dst_type})."
    if src_type != dst_type:
        # Allow numeric subtypes ONLY if units are compatible (e.g. never add seconds to percentage!)
        if src_type in _NUMERIC_PORTS and dst_type in _NUMERIC_PORTS:
            eff_src_unit = src_unit or _PORT_DEFAULT_UNITS.get(src_type)
            eff_dst_unit = dst_unit or _PORT_DEFAULT_UNITS.get(dst_type)
            if eff_src_unit and eff_dst_unit and not allow_unit_mismatch:
                if not _units_compatible_extended(eff_src_unit, eff_dst_unit):
                    return (
                        False,
                        f"Incompatible physical units: cannot connect '{src_type}' ({eff_src_unit}) to '{dst_type}' ({eff_dst_unit}) without explicit conversion.",
                    )
            return True, None
        return False, f"Port type mismatch: '{src_type}' cannot connect to '{dst_type}'."

    eff_src_unit = src_unit or _PORT_DEFAULT_UNITS.get(src_type)
    eff_dst_unit = dst_unit or _PORT_DEFAULT_UNITS.get(dst_type)
    if eff_src_unit and eff_dst_unit and not allow_unit_mismatch:
        if not _units_compatible_extended(eff_src_unit, eff_dst_unit):
            return (
                False,
                f"Unit mismatch: source unit '{eff_src_unit}' is incompatible with target unit '{eff_dst_unit}'.",
            )
    return True, None


_UNIT_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"s", "ms", "sec", "second", "seconds", "min", "minute", "h", "hour"}),
    frozenset({"%", "pct", "percent", "percentage"}),
    frozenset({"rps", "req/s", "ops/s", "hz", "1/s"}),
    frozenset({"ratio", "prob", "probability", "1", "unit", "score"}),
    frozenset({"mbps", "gbps", "kbps", "bps"}),
    frozenset({"mb", "gb", "tb", "kb", "b"}),
)


def _units_compatible_extended(u1: str, u2: str) -> bool:
    n1 = u1.strip().lower()
    n2 = u2.strip().lower()
    if n1 == n2:
        return True
    for grp in _UNIT_GROUPS:
        if n1 in grp and n2 in grp:
            return True
    try:
        r1 = resolve_unit(u1)
        r2 = resolve_unit(u2)
        return are_units_compatible(r1, r2)
    except Exception:
        return False


class BlueprintPortSpec(FrozenStrictModel):
    name: str = Field(min_length=1, max_length=40)
    port_type: BlueprintPortType = "float"
    unit: str | None = Field(default=None, max_length=24)
    required: bool = False
    default: Any = None


class BlueprintOperatorDef(FrozenStrictModel):
    op_type: str
    category: Literal[
        "arithmetic",
        "mathematical",
        "logical",
        "temporal",
        "statistical",
        "domain",
        "signal",
        "custom",
    ]
    label: str
    label_pl: str
    purity: OperatorPurity = "pure"
    breaks_cycle: bool = False  # True ONLY for explicit delay/memory/previous_state/accumulator
    implemented: bool = True
    inputs: tuple[BlueprintPortSpec, ...] = ()
    outputs: tuple[BlueprintPortSpec, ...] = ()
    default_params: dict[str, Any] = Field(default_factory=dict)
    description: str = ""


def _bp(
    name: str,
    port_type: BlueprintPortType = "float",
    *,
    unit: str | None = None,
    required: bool = False,
    default: Any = 0.0,
) -> BlueprintPortSpec:
    return BlueprintPortSpec(name=name, port_type=port_type, unit=unit, required=required, default=default)


BLUEPRINT_OPERATOR_CATALOG: dict[str, BlueprintOperatorDef] = {
    # Arithmetic
    "constant": BlueprintOperatorDef(op_type="constant", category="arithmetic", label="Constant", label_pl="Stała", outputs=(_bp("out", "float"),), default_params={"value": 1.0, "unit": None}),
    "add": BlueprintOperatorDef(op_type="add", category="arithmetic", label="Add", label_pl="Dodaj (+)", inputs=(_bp("a"), _bp("b")), outputs=(_bp("out"),)),
    "subtract": BlueprintOperatorDef(op_type="subtract", category="arithmetic", label="Subtract", label_pl="Odejmij (−)", inputs=(_bp("a"), _bp("b")), outputs=(_bp("out"),)),
    "multiply": BlueprintOperatorDef(op_type="multiply", category="arithmetic", label="Multiply", label_pl="Pomnóż (×)", inputs=(_bp("a"), _bp("b", default=1.0)), outputs=(_bp("out"),)),
    "divide": BlueprintOperatorDef(op_type="divide", category="arithmetic", label="Divide", label_pl="Podziel (÷)", inputs=(_bp("a"), _bp("b", default=1.0)), outputs=(_bp("out"),)),
    "power": BlueprintOperatorDef(op_type="power", category="arithmetic", label="Power", label_pl="Potęga (a^b)", inputs=(_bp("base", default=2.0), _bp("exp", default=1.0)), outputs=(_bp("out"),)),
    "modulo": BlueprintOperatorDef(op_type="modulo", category="arithmetic", label="Modulo", label_pl="Modulo (%)", inputs=(_bp("a"), _bp("b", default=1.0)), outputs=(_bp("out"),)),
    "min": BlueprintOperatorDef(op_type="min", category="arithmetic", label="Min", label_pl="Min", inputs=(_bp("a"), _bp("b")), outputs=(_bp("out"),)),
    "max": BlueprintOperatorDef(op_type="max", category="arithmetic", label="Max", label_pl="Max", inputs=(_bp("a"), _bp("b")), outputs=(_bp("out"),)),
    "clamp": BlueprintOperatorDef(op_type="clamp", category="arithmetic", label="Clamp", label_pl="Clamp", inputs=(_bp("x"), _bp("min", default=0.0), _bp("max", default=1.0)), outputs=(_bp("out"),)),
    "normalize": BlueprintOperatorDef(op_type="normalize", category="arithmetic", label="Normalize", label_pl="Normalizuj", inputs=(_bp("x"), _bp("min", default=0.0), _bp("max", default=100.0)), outputs=(_bp("out", "probability", unit="ratio"),)),
    "interpolate": BlueprintOperatorDef(op_type="interpolate", category="arithmetic", label="Interpolate (Lerp)", label_pl="Interpoluj (Lerp)", inputs=(_bp("a"), _bp("b", default=1.0), _bp("t", "probability", default=0.5)), outputs=(_bp("out"),)),
    "convert_unit": BlueprintOperatorDef(op_type="convert_unit", category="arithmetic", label="Convert Unit", label_pl="Konwersja jednostki", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"factor": 1.0, "target_unit": "ratio"}),

    # Mathematical
    "linear": BlueprintOperatorDef(op_type="linear", category="mathematical", label="Linear (mx+b)", label_pl="Liniowa (mx+b)", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"slope": 1.0, "intercept": 0.0}),
    "polynomial": BlueprintOperatorDef(op_type="polynomial", category="mathematical", label="Polynomial", label_pl="Wielomian", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"coeffs": [0.0, 1.0, 0.0]}),
    "exponential": BlueprintOperatorDef(op_type="exponential", category="mathematical", label="Exponential", label_pl="Wykładnicza", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"scale": 1.0, "rate": 1.0}),
    "logarithmic": BlueprintOperatorDef(op_type="logarithmic", category="mathematical", label="Logarithmic", label_pl="Logarytmiczna", inputs=(_bp("x", default=1.0),), outputs=(_bp("out"),), default_params={"base": math.e}),
    "sine": BlueprintOperatorDef(op_type="sine", category="mathematical", label="Sine", label_pl="Sinus", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"amplitude": 1.0, "frequency": 0.1, "phase": 0.0, "bias": 0.0}),
    "cosine": BlueprintOperatorDef(op_type="cosine", category="mathematical", label="Cosine", label_pl="Cosinus", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"amplitude": 1.0, "frequency": 0.1, "phase": 0.0, "bias": 0.0}),
    "tangent": BlueprintOperatorDef(op_type="tangent", category="mathematical", label="Tangent", label_pl="Tangens", inputs=(_bp("x"),), outputs=(_bp("out"),)),
    "sigmoid": BlueprintOperatorDef(op_type="sigmoid", category="mathematical", label="Sigmoid", label_pl="Sigmoida", inputs=(_bp("x"),), outputs=(_bp("out", "probability", unit="ratio"),), default_params={"slope": 1.0, "midpoint": 0.0}),
    "gaussian_fn": BlueprintOperatorDef(op_type="gaussian_fn", category="mathematical", label="Gaussian Function", label_pl="Funkcja Gaussa", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"mean": 0.0, "sigma": 1.0, "amplitude": 1.0}),
    "step": BlueprintOperatorDef(op_type="step", category="mathematical", label="Step", label_pl="Skok (Step)", inputs=(_bp("x"), _bp("edge", default=0.5)), outputs=(_bp("out"),)),
    "smoothstep": BlueprintOperatorDef(op_type="smoothstep", category="mathematical", label="Smoothstep", label_pl="Smoothstep", inputs=(_bp("x"), _bp("edge0", default=0.0), _bp("edge1", default=1.0)), outputs=(_bp("out"),)),
    "piecewise": BlueprintOperatorDef(op_type="piecewise", category="mathematical", label="Piecewise", label_pl="Przedziałowa", inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"points": [[0.0, 0.0], [60.0, 1.0], [120.0, 0.2]]}),

    # Logical
    "and": BlueprintOperatorDef(op_type="and", category="logical", label="AND", label_pl="AND", inputs=(_bp("a", "boolean", default=False), _bp("b", "boolean", default=False)), outputs=(_bp("out", "boolean"),)),
    "or": BlueprintOperatorDef(op_type="or", category="logical", label="OR", label_pl="OR", inputs=(_bp("a", "boolean", default=False), _bp("b", "boolean", default=False)), outputs=(_bp("out", "boolean"),)),
    "not": BlueprintOperatorDef(op_type="not", category="logical", label="NOT", label_pl="NOT", inputs=(_bp("a", "boolean", default=False),), outputs=(_bp("out", "boolean"),)),
    "xor": BlueprintOperatorDef(op_type="xor", category="logical", label="XOR", label_pl="XOR", inputs=(_bp("a", "boolean", default=False), _bp("b", "boolean", default=False)), outputs=(_bp("out", "boolean"),)),
    "compare": BlueprintOperatorDef(op_type="compare", category="logical", label="Compare", label_pl="Porównaj", inputs=(_bp("a"), _bp("b")), outputs=(_bp("out", "boolean"),), default_params={"op": ">="}),
    "switch": BlueprintOperatorDef(op_type="switch", category="logical", label="Switch", label_pl="Przełącznik", inputs=(_bp("index", "integer", default=0), _bp("case0", default=0.0), _bp("case1", default=1.0), _bp("case2", default=2.0)), outputs=(_bp("out"),)),
    "conditional": BlueprintOperatorDef(op_type="conditional", category="logical", label="Conditional (If)", label_pl="Warunek (If)", inputs=(_bp("cond", "boolean", default=False), _bp("when_true", default=1.0), _bp("when_false", default=0.0)), outputs=(_bp("out"),)),
    "threshold": BlueprintOperatorDef(op_type="threshold", category="logical", label="Threshold", label_pl="Próg", inputs=(_bp("x"), _bp("limit", default=0.5)), outputs=(_bp("out", "boolean"),)),
    "weighted_choice": BlueprintOperatorDef(op_type="weighted_choice", category="logical", label="Weighted Choice", label_pl="Wybór ważony", purity="stateful", inputs=(_bp("w0", default=0.6), _bp("w1", default=0.25), _bp("w2", default=0.15)), outputs=(_bp("index", "integer"),)),

    # Temporal (explicit cycle-breakers marked `breaks_cycle=True`)
    "simulation_time": BlueprintOperatorDef(op_type="simulation_time", category="temporal", label="Simulation Time", label_pl="Czas symulacji (t)", outputs=(_bp("t", "time", unit="s"),)),
    "delta_time": BlueprintOperatorDef(op_type="delta_time", category="temporal", label="Delta Time (dt)", label_pl="Krok czasu (dt)", outputs=(_bp("dt", "duration", unit="s"),)),
    "delay": BlueprintOperatorDef(op_type="delay", category="temporal", label="Delay (Feedback Safe)", label_pl="Opóźnienie (Delay)", purity="stateful", breaks_cycle=True, inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"delay_ticks": 1, "initial": 0.0}),
    "memory": BlueprintOperatorDef(op_type="memory", category="temporal", label="Previous State (Memory)", label_pl="Poprzedni stan", purity="stateful", breaks_cycle=True, inputs=(_bp("x"),), outputs=(_bp("out"),), default_params={"initial": 0.0}),
    "timer": BlueprintOperatorDef(op_type="timer", category="temporal", label="Timer", label_pl="Stoper (Timer)", purity="stateful", inputs=(_bp("reset", "boolean", default=False),), outputs=(_bp("elapsed", "duration", unit="s"),)),
    "time_window": BlueprintOperatorDef(op_type="time_window", category="temporal", label="Time Window", label_pl="Okno czasowe", inputs=(_bp("t", "time", unit="s"),), outputs=(_bp("active", "boolean"),), default_params={"start_sec": 30.0, "end_sec": 75.0}),
    "periodic_signal": BlueprintOperatorDef(op_type="periodic_signal", category="temporal", label="Periodic Signal", label_pl="Sygnał okresowy", inputs=(_bp("t", "time", unit="s"),), outputs=(_bp("out"),), default_params={"period_sec": 30.0, "amplitude": 1.0, "bias": 0.0}),
    "accumulator": BlueprintOperatorDef(op_type="accumulator", category="temporal", label="Accumulator", label_pl="Akumulator", purity="stateful", breaks_cycle=True, inputs=(_bp("delta"),), outputs=(_bp("total"),), default_params={"initial": 0.0, "decay": 0.0, "min": 0.0, "max": 1000.0}),
    "moving_average": BlueprintOperatorDef(op_type="moving_average", category="temporal", label="Moving Average", label_pl="Średnia krocząca", purity="stateful", breaks_cycle=True, inputs=(_bp("x"),), outputs=(_bp("avg"),), default_params={"window": 5}),

    # Statistical
    "uniform": BlueprintOperatorDef(op_type="uniform", category="statistical", label="Uniform Dist", label_pl="Rozkład jednostajny", purity="stateful", outputs=(_bp("out"),), default_params={"low": 0.0, "high": 1.0, "seed": 42}),
    "normal": BlueprintOperatorDef(op_type="normal", category="statistical", label="Normal Dist", label_pl="Rozkład normalny", purity="stateful", outputs=(_bp("out"),), default_params={"mean": 0.0, "std": 1.0, "seed": 42}),
    "lognormal": BlueprintOperatorDef(op_type="lognormal", category="statistical", label="Lognormal Dist", label_pl="Rozkład log-normalny", purity="stateful", outputs=(_bp("out"),), default_params={"mu": 0.0, "sigma": 0.35, "seed": 42}),
    "poisson": BlueprintOperatorDef(op_type="poisson", category="statistical", label="Poisson Dist", label_pl="Rozkład Poissona", purity="stateful", inputs=(_bp("lam", default=10.0),), outputs=(_bp("out", "integer"),), default_params={"seed": 42}),
    "bernoulli": BlueprintOperatorDef(op_type="bernoulli", category="statistical", label="Bernoulli Dist", label_pl="Rozkład Bernoulliego", purity="stateful", inputs=(_bp("p", "probability", default=0.5),), outputs=(_bp("out", "boolean"),), default_params={"seed": 42}),
    "exponential_dist": BlueprintOperatorDef(op_type="exponential_dist", category="statistical", label="Exponential Dist", label_pl="Rozkład wykładniczy", purity="stateful", inputs=(_bp("rate", "rate", default=1.0),), outputs=(_bp("out", "duration", unit="s"),), default_params={"seed": 42}),
    "weighted_sampling": BlueprintOperatorDef(op_type="weighted_sampling", category="statistical", label="Weighted Sampling (P4)", label_pl="Próbkowanie ważone (P4)", implemented=False, purity="stateful", outputs=(_bp("out"),)),

    # Signal / Curve / Custom Function / Subgraph tiles (Section 9.3, 10, 11, 13)
    "noise_source": BlueprintOperatorDef(op_type="noise_source", category="signal", label="Noise Source", label_pl="Źródło szumu", inputs=(_bp("t", "time", unit="s"),), outputs=(_bp("out"),), default_params={"noise_id": "traffic_burst", "amplitude": 0.2, "seed": 42}),
    "curve_sample": BlueprintOperatorDef(op_type="curve_sample", category="signal", label="Curve Sample", label_pl="Krzywa czasowa", inputs=(_bp("t", "time", unit="s"),), outputs=(_bp("out"),), default_params={"curve_id": "diurnal_activity"}),
    "custom_function": BlueprintOperatorDef(op_type="custom_function", category="custom", label="Custom Function Tile", label_pl="Własna funkcja", inputs=(_bp("x"), _bp("y", default=0.0)), outputs=(_bp("out"),), default_params={"function_id": "retry_delay", "version": 1}),
    "subgraph": BlueprintOperatorDef(op_type="subgraph", category="custom", label="Reusable Subgraph Tile", label_pl="Podgraf (Własny kafelek)", inputs=(_bp("in_a"), _bp("in_b", default=0.0)), outputs=(_bp("out"),), default_params={"subgraph_id": "adaptive_retry", "version": 1}),

    # Domain getters & action/event emitters
    "get_component_state": BlueprintOperatorDef(op_type="get_component_state", category="domain", label="Get Component State", label_pl="Stan komponentu", outputs=(_bp("state", "state_ref"), _bp("available", "boolean")), default_params={"component_id": "app_2"}),
    "get_actor_state": BlueprintOperatorDef(op_type="get_actor_state", category="domain", label="Get Actor State", label_pl="Stan aktora", outputs=(_bp("persistence", "probability"), _bp("patience", "duration", unit="s"), _bp("frustration", "probability"), _bp("adaptability", "probability")), default_params={"actor_id": "standard_users"}),
    "get_population": BlueprintOperatorDef(op_type="get_population", category="domain", label="Get Population", label_pl="Populacja aktorów", outputs=(_bp("count", "integer"),), default_params={"actor_id": "standard_users"}),
    "get_latency": BlueprintOperatorDef(op_type="get_latency", category="domain", label="Get Latency", label_pl="Opóźnienie komponentu", outputs=(_bp("latency_ms", "duration", unit="ms"),), default_params={"component_id": "lb_1"}),
    "get_error_rate": BlueprintOperatorDef(op_type="get_error_rate", category="domain", label="Get Error Rate", label_pl="Wskaźnik błędów", outputs=(_bp("error_pct", "percentage", unit="%"),), default_params={"component_id": "lb_1"}),
    "get_resource_utilization": BlueprintOperatorDef(op_type="get_resource_utilization", category="domain", label="Get Resource Utilization", label_pl="Wykorzystanie zasobu", outputs=(_bp("util_pct", "percentage", unit="%"),), default_params={"component_id": "app_1"}),
    "get_queue_length": BlueprintOperatorDef(op_type="get_queue_length", category="domain", label="Get Queue Length", label_pl="Długość kolejki", outputs=(_bp("queue", "integer"),), default_params={"component_id": "app_1"}),
    "get_availability": BlueprintOperatorDef(op_type="get_availability", category="domain", label="Get Availability", label_pl="Dostępność komponentu", outputs=(_bp("ratio", "probability", unit="ratio"),), default_params={"component_id": "app_2"}),
    "get_target_preference": BlueprintOperatorDef(op_type="get_target_preference", category="domain", label="Get Target Preference", label_pl="Preferencja celu", outputs=(_bp("weight", "probability", unit="ratio"),), default_params={"actor_id": "power_users", "target_id": "app_1"}),
    "select_component": BlueprintOperatorDef(op_type="select_component", category="domain", label="Select Component", label_pl="Wybierz komponent", outputs=(_bp("component", "component_ref"),), default_params={"component_id": "app_1"}),
    "select_action": BlueprintOperatorDef(op_type="select_action", category="domain", label="Select Action", label_pl="Wybierz akcję", purity="event_emitter", inputs=(_bp("retry_w", "probability", default=0.5), _bp("switch_w", "probability", default=0.2), _bp("abandon_w", "probability", default=0.3)), outputs=(_bp("action", "action"),)),
    "emit_simulation_event": BlueprintOperatorDef(op_type="emit_simulation_event", category="domain", label="Emit Simulation Event", label_pl="Emituj zdarzenie", purity="event_emitter", inputs=(_bp("trigger", "boolean", default=False),), outputs=(_bp("event", "event"),), default_params={"event_type": "behavior_shift"}),
    "change_actor_state": BlueprintOperatorDef(op_type="change_actor_state", category="domain", label="Change Actor State", label_pl="Zmień stan aktora", purity="event_emitter", inputs=(_bp("trigger", "boolean", default=False),), outputs=(_bp("action", "action"),), default_params={"next_state": "switching_target"}),
    "request_retry": BlueprintOperatorDef(op_type="request_retry", category="domain", label="Request Retry", label_pl="Zleć ponowienie (Retry)", purity="event_emitter", inputs=(_bp("delay_sec", "duration", unit="s", default=1.0), _bp("allow", "boolean", default=True)), outputs=(_bp("action", "action"),)),
    "abandon_action": BlueprintOperatorDef(op_type="abandon_action", category="domain", label="Abandon Action", label_pl="Rezygnuj (Abandon)", purity="event_emitter", inputs=(_bp("trigger", "boolean", default=False),), outputs=(_bp("action", "action"),)),
}


class BlueprintNode(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    op_type: str = Field(min_length=1, max_length=64)
    label: str = Field(default="", max_length=120)
    params: dict[str, Any] = Field(default_factory=dict)
    x: float = 0.0
    y: float = 0.0
    group_id: str | None = Field(default=None, max_length=64)
    comment: str | None = Field(default=None, max_length=280)
    output_unit_override: str | None = Field(default=None, max_length=24)


class BlueprintEdge(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    source_node: str = Field(min_length=1, max_length=64)
    source_port: str = Field(min_length=1, max_length=40)
    target_node: str = Field(min_length=1, max_length=64)
    target_port: str = Field(min_length=1, max_length=40)


class BlueprintCommentBox(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=120)
    text: str = Field(default="", max_length=400)
    x: float = 0.0
    y: float = 0.0
    width: float = Field(default=280.0, ge=80.0, le=2000.0)
    height: float = Field(default=180.0, ge=60.0, le=2000.0)


class BlueprintGraphSpec(FrozenStrictModel):
    """Full V2 Visual Blueprint graph with reusable subgraphs, comments, versioning & typed ports."""

    id: str = Field(default="bp_default", min_length=1, max_length=64)
    name: str = Field(default="Procedural Blueprint", min_length=1, max_length=120)
    description: str = Field(default="", max_length=320)
    version: int = Field(default=1, ge=1, le=1000)
    kind: Literal["pure_function", "actor_behavior", "signal_graph", "subgraph_tile"] = "pure_function"
    nodes: tuple[BlueprintNode, ...] = ()
    edges: tuple[BlueprintEdge, ...] = ()
    comments: tuple[BlueprintCommentBox, ...] = ()
    output_node_id: str | None = None
    output_port_name: str | None = None
    exposed_inputs: tuple[FunctionArgumentSpec, ...] = ()


class BlueprintValidationIssue(FrozenStrictModel):
    severity: Literal["error", "warning"]
    code: str
    message: str
    node_id: str | None = None
    edge_id: str | None = None


class BlueprintValidationResult(FrozenStrictModel):
    valid: bool
    topo_order: tuple[str, ...] = ()
    max_depth: int = 0
    purity: OperatorPurity = "pure"
    feedback_edges: tuple[str, ...] = ()
    issues: tuple[BlueprintValidationIssue, ...] = ()


class BlueprintEvalContext(FrozenStrictModel):
    time_sec: float = 0.0
    dt_sec: float = 1.0
    seed: int = 42
    attempt: int = 0
    actor_vars: dict[str, float] = Field(default_factory=dict)
    component_metrics: dict[str, dict[str, Any]] = Field(default_factory=dict)
    inputs: dict[str, float] = Field(default_factory=dict)
    consumer_id: str = "bp"


def validate_blueprint_graph(
    graph: BlueprintGraphSpec,
    *,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    subgraphs: dict[str, BlueprintGraphSpec] | None = None,
) -> BlueprintValidationResult:
    issues: list[BlueprintValidationIssue] = []
    if len(graph.nodes) > MAX_BLUEPRINT_NODES:
        issues.append(BlueprintValidationIssue(severity="error", code="MAX_NODES", message=f"Blueprint exceeds MAX_BLUEPRINT_NODES={MAX_BLUEPRINT_NODES}."))
    if len(graph.edges) > MAX_BLUEPRINT_EDGES:
        issues.append(BlueprintValidationIssue(severity="error", code="MAX_EDGES", message=f"Blueprint exceeds MAX_BLUEPRINT_EDGES={MAX_BLUEPRINT_EDGES}."))

    nodes_by_id: dict[str, BlueprintNode] = {}
    purity_rank = {"pure": 0, "stateful": 1, "event_emitter": 2}
    overall_purity: OperatorPurity = "pure"

    for node in graph.nodes:
        if node.id in nodes_by_id:
            issues.append(BlueprintValidationIssue(severity="error", code="DUP_NODE", message=f"Duplicate node id '{node.id}'.", node_id=node.id))
            continue
        nodes_by_id[node.id] = node
        op = BLUEPRINT_OPERATOR_CATALOG.get(node.op_type)
        if op is None:
            issues.append(BlueprintValidationIssue(severity="error", code="UNKNOWN_OP", message=f"Unknown operator '{node.op_type}'.", node_id=node.id))
            continue
        if not op.implemented:
            issues.append(BlueprintValidationIssue(severity="error", code="UNIMPLEMENTED_OP", message=f"Operator '{node.op_type}' is marked unavailable in this PoC.", node_id=node.id))
        if purity_rank[op.purity] > purity_rank[overall_purity]:
            overall_purity = op.purity
        for pk, pv in node.params.items():
            if isinstance(pv, float) and (not math.isfinite(pv) or abs(pv) > _MAX_FINITE):
                issues.append(BlueprintValidationIssue(severity="error", code="NON_FINITE", message=f"Parameter '{pk}' is non-finite.", node_id=node.id))
        if node.op_type == "custom_function":
            fid = str(node.params.get("function_id", ""))
            if custom_functions is not None and fid and fid not in custom_functions:
                issues.append(BlueprintValidationIssue(severity="warning", code="MISSING_CUSTOM_FN", message=f"Custom function '{fid}' is not registered yet.", node_id=node.id))
        if node.op_type == "subgraph":
            sid = str(node.params.get("subgraph_id", ""))
            if sid == graph.id:
                issues.append(BlueprintValidationIssue(severity="error", code="RECURSIVE_SUBGRAPH", message="Recursive subgraph self-reference is forbidden.", node_id=node.id))
            elif subgraphs is not None and sid and sid not in subgraphs:
                issues.append(BlueprintValidationIssue(severity="warning", code="MISSING_SUBGRAPH", message=f"Subgraph '{sid}' not found.", node_id=node.id))

    adj: dict[str, list[str]] = defaultdict(list)
    indeg: dict[str, int] = {nid: 0 for nid in nodes_by_id}
    feedback_edges: list[str] = []

    for edge in graph.edges:
        src = nodes_by_id.get(edge.source_node)
        dst = nodes_by_id.get(edge.target_node)
        if src is None or dst is None:
            issues.append(BlueprintValidationIssue(severity="error", code="DANGLING_EDGE", message=f"Edge '{edge.id}' references unknown node.", edge_id=edge.id))
            continue
        src_op = BLUEPRINT_OPERATOR_CATALOG.get(src.op_type)
        dst_op = BLUEPRINT_OPERATOR_CATALOG.get(dst.op_type)
        if src_op and dst_op:
            s_port = next((p for p in src_op.outputs if p.name == edge.source_port), None)
            d_port = next((p for p in dst_op.inputs if p.name == edge.target_port), None)
            if s_port is None:
                issues.append(BlueprintValidationIssue(severity="error", code="BAD_SRC_PORT", message=f"Unknown output port '{edge.source_port}' on '{src.op_type}'.", node_id=src.id, edge_id=edge.id))
            if d_port is None:
                issues.append(BlueprintValidationIssue(severity="error", code="BAD_DST_PORT", message=f"Unknown input port '{edge.target_port}' on '{dst.op_type}'.", node_id=dst.id, edge_id=edge.id))
            if s_port and d_port:
                src_u = src.output_unit_override or src.params.get("unit") or s_port.unit
                dst_u = d_port.unit
                ok, err = are_blueprint_ports_compatible(
                    s_port.port_type,
                    d_port.port_type,
                    src_u,
                    dst_u,
                    allow_unit_mismatch=(dst.op_type == "convert_unit"),
                )
                if not ok and err:
                    issues.append(BlueprintValidationIssue(severity="error", code="PORT_INCOMPATIBLE", message=err, node_id=dst.id, edge_id=edge.id))

            # Explicit feedback loops are allowed ONLY when feeding into a cycle-breaking temporal node
            if dst_op.breaks_cycle:
                feedback_edges.append(edge.id)
                continue

        adj[edge.source_node].append(edge.target_node)
        indeg[edge.target_node] = indeg.get(edge.target_node, 0) + 1

        # Static division by zero check
        if dst.op_type in ("divide", "modulo") and edge.target_port == "b" and src.op_type == "constant":
            if abs(float(src.params.get("value", 0.0))) <= 1e-12:
                issues.append(BlueprintValidationIssue(severity="error", code="STATIC_DIV_ZERO", message=f"Static division by zero feeding '{dst.id}'.", node_id=dst.id, edge_id=edge.id))

    # Kahn topological sort on non-feedback edges + depth calculation
    q = deque(sorted(nid for nid, deg in indeg.items() if deg == 0))
    order: list[str] = []
    depth_map: dict[str, int] = {nid: 1 for nid in nodes_by_id}
    while q:
        cur = q.popleft()
        order.append(cur)
        for nxt in adj.get(cur, ()):
            depth_map[nxt] = max(depth_map.get(nxt, 1), depth_map[cur] + 1)
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)

    if len(order) != len(nodes_by_id):
        issues.append(
            BlueprintValidationIssue(
                severity="error",
                code="CYCLE_DETECTED",
                message="Cycle detected in pure Blueprint graph. Break feedback loops explicitly with Delay, Memory, or Accumulator.",
            )
        )

    max_depth = max(depth_map.values(), default=0)
    if max_depth > MAX_BLUEPRINT_DEPTH:
        issues.append(BlueprintValidationIssue(severity="error", code="MAX_DEPTH", message=f"Blueprint graph depth {max_depth} exceeds MAX_BLUEPRINT_DEPTH={MAX_BLUEPRINT_DEPTH}."))

    valid = not any(i.severity == "error" for i in issues)
    return BlueprintValidationResult(
        valid=valid,
        topo_order=tuple(order),
        max_depth=max_depth,
        purity=overall_purity,
        feedback_edges=tuple(feedback_edges),
        issues=tuple(issues),
    )


# ---------------------------------------------------------------------------
# 5. Unified Function Definition, Execution Plan & Compilation Cache (Section 12)
# ---------------------------------------------------------------------------

FunctionKind = Literal["expression", "curve", "blueprint"]


class FunctionDefinition(FrozenStrictModel):
    """Single canonical Function IR wrapper for Expressions, Curves, and Blueprints."""

    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    version: int = Field(default=1, ge=1, le=1000)
    kind: FunctionKind
    expression_spec: CustomExpressionSpec | None = None
    curve_spec: CurveSpec | None = None
    blueprint_spec: BlueprintGraphSpec | None = None

    @model_validator(mode="after")
    def validate_discriminant(self) -> "FunctionDefinition":
        if self.kind == "expression" and self.expression_spec is None:
            raise AstValidationError("FunctionDefinition kind='expression' requires expression_spec.")
        if self.kind == "curve" and self.curve_spec is None:
            raise AstValidationError("FunctionDefinition kind='curve' requires curve_spec.")
        if self.kind == "blueprint" and self.blueprint_spec is None:
            raise AstValidationError("FunctionDefinition kind='blueprint' requires blueprint_spec.")
        return self


class CompiledFunctionPlan:
    """Cached, validated execution plan shared by Runtime, Actors, Blueprints & Timeline."""

    __slots__ = ("content_hash", "definition", "expr_ast", "blueprint_validation")

    def __init__(
        self,
        content_hash: str,
        definition: FunctionDefinition,
        *,
        expr_ast: _ExprNode | None = None,
        blueprint_validation: BlueprintValidationResult | None = None,
    ) -> None:
        self.content_hash = content_hash
        self.definition = definition
        self.expr_ast = expr_ast
        self.blueprint_validation = blueprint_validation


_COMPILED_CACHE: OrderedDict[str, CompiledFunctionPlan] = OrderedDict()
_COMPILED_CACHE_LOCK = threading.Lock()


def get_function_cache_stats() -> dict[str, int]:
    with _COMPILED_CACHE_LOCK:
        return {"entries": len(_COMPILED_CACHE), "capacity": MAX_COMPILED_CACHE}


def compile_function_definition(
    definition: FunctionDefinition,
    *,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    subgraphs: dict[str, BlueprintGraphSpec] | None = None,
) -> CompiledFunctionPlan:
    """Validate and compile any Expression / Curve / Blueprint into a thread-safe cached Execution Plan."""
    canonical = json.dumps(definition.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    with _COMPILED_CACHE_LOCK:
        cached = _COMPILED_CACHE.get(digest)
        if cached is not None:
            _COMPILED_CACHE.move_to_end(digest)
            return cached

    expr_ast: _ExprNode | None = None
    bp_val: BlueprintValidationResult | None = None
    if definition.kind == "expression":
        if definition.expression_spec is None:
            raise AstValidationError(f"Expression function '{definition.id}' is missing expression_spec.")
        allowed_args = frozenset(a.name for a in definition.expression_spec.arguments)
        expr_ast = _SafeExprParser(definition.expression_spec.expression, allowed_args).parse()
    elif definition.kind == "blueprint":
        if definition.blueprint_spec is None:
            raise AstValidationError(f"Blueprint function '{definition.id}' is missing blueprint_spec.")
        bp_val = validate_blueprint_graph(
            definition.blueprint_spec,
            custom_functions=custom_functions,
            subgraphs=subgraphs,
        )
        if not bp_val.valid:
            first = next((i.message for i in bp_val.issues if i.severity == "error"), "Invalid blueprint")
            raise AstValidationError(f"Blueprint '{definition.id}' validation failed: {first}")

    plan = CompiledFunctionPlan(digest, definition, expr_ast=expr_ast, blueprint_validation=bp_val)
    with _COMPILED_CACHE_LOCK:
        _COMPILED_CACHE[digest] = plan
        if len(_COMPILED_CACHE) > MAX_COMPILED_CACHE:
            _COMPILED_CACHE.popitem(last=False)
    return plan


def evaluate_compiled_expression(
    plan: CompiledFunctionPlan,
    variables: dict[str, float],
    *,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    consumer_id: str = "expr",
    seed: int = 42,
) -> float:
    if plan.expr_ast is None or plan.definition.expression_spec is None:
        raise AstEvaluationError(f"Compiled plan '{plan.definition.id}' is not an expression plan.")
    spec = plan.definition.expression_spec
    env = {a.name: float(a.default) for a in spec.arguments}
    env.update(variables)
    val = _eval_expr_ast(
        plan.expr_ast,
        env,
        noise_library=noise_library,
        curve_library=curve_library,
        consumer_id=consumer_id,
        seed=seed,
    )
    if spec.min_output is not None:
        val = max(spec.min_output, val)
    if spec.max_output is not None:
        val = min(spec.max_output, val)
    return round(val, 6)


def evaluate_blueprint_plan(
    plan: CompiledFunctionPlan,
    ctx: BlueprintEvalContext,
    *,
    state_memory: dict[str, Any] | None = None,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    custom_functions: dict[str, CustomExpressionSpec] | None = None,
    subgraphs: dict[str, BlueprintGraphSpec] | None = None,
    _depth: int = 0,
) -> dict[str, Any]:
    """Deterministically execute a compiled Blueprint execution plan and return per-port values."""
    if _depth > 8:
        raise AstEvaluationError("Subgraph nesting depth limit (8) exceeded.")
    if plan.definition.blueprint_spec is None or plan.blueprint_validation is None:
        raise AstEvaluationError(f"Compiled plan '{plan.definition.id}' is not a blueprint plan.")
    graph = plan.definition.blueprint_spec
    mem = state_memory if state_memory is not None else {}
    nodes_by_id = {n.id: n for n in graph.nodes}
    incoming: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
    for edge in graph.edges:
        incoming[edge.target_node][edge.target_port] = (edge.source_node, edge.source_port)

    port_values: dict[str, dict[str, Any]] = {}
    emitted_events: list[dict[str, Any]] = []
    emitted_actions: list[dict[str, Any]] = []

    def _read_in(node: BlueprintNode, op: BlueprintOperatorDef, port_name: str, fallback: Any = 0.0) -> Any:
        link = incoming.get(node.id, {}).get(port_name)
        if link is not None:
            s_id, s_port = link
            if s_id in port_values and s_port in port_values[s_id]:
                return port_values[s_id][s_port]
            # Feedback edge: read previous tick memory
            prev_key = f"{graph.id}::{s_id}::{s_port}"
            if prev_key in mem:
                return mem[prev_key]
        if port_name in ctx.inputs:
            return ctx.inputs[port_name]
        spec_p = next((p for p in op.inputs if p.name == port_name), None)
        if spec_p is not None and spec_p.default is not None:
            return spec_p.default
        return fallback

    for nid in plan.blueprint_validation.topo_order:
        node = nodes_by_id[nid]
        op = BLUEPRINT_OPERATOR_CATALOG[node.op_type]
        p = node.params
        t = node.op_type
        out: dict[str, Any] = {}

        if t == "constant":
            out["out"] = float(p.get("value", 0.0))
        elif t == "add":
            out["out"] = float(_read_in(node, op, "a")) + float(_read_in(node, op, "b"))
        elif t == "subtract":
            out["out"] = float(_read_in(node, op, "a")) - float(_read_in(node, op, "b"))
        elif t == "multiply":
            out["out"] = float(_read_in(node, op, "a")) * float(_read_in(node, op, "b", 1.0))
        elif t == "divide":
            a = float(_read_in(node, op, "a"))
            b = float(_read_in(node, op, "b", 1.0))
            if abs(b) <= 1e-12:
                raise AstEvaluationError(f"Runtime division by zero in Blueprint node '{nid}'.")
            out["out"] = a / b
        elif t == "power":
            base = float(_read_in(node, op, "base", 2.0))
            ex = max(-32.0, min(32.0, float(_read_in(node, op, "exp", 1.0))))
            out["out"] = math.pow(base, ex) if (base >= 0.0 or ex.is_integer()) else 0.0
        elif t == "modulo":
            a = float(_read_in(node, op, "a"))
            b = float(_read_in(node, op, "b", 1.0))
            if abs(b) <= 1e-12:
                raise AstEvaluationError(f"Runtime modulo by zero in node '{nid}'.")
            out["out"] = math.fmod(a, b)
        elif t == "min":
            out["out"] = min(float(_read_in(node, op, "a")), float(_read_in(node, op, "b")))
        elif t == "max":
            out["out"] = max(float(_read_in(node, op, "a")), float(_read_in(node, op, "b")))
        elif t == "clamp":
            x = float(_read_in(node, op, "x"))
            lo = float(_read_in(node, op, "min", 0.0))
            hi = float(_read_in(node, op, "max", 1.0))
            out["out"] = max(min(lo, hi), min(max(lo, hi), x))
        elif t == "normalize":
            x = float(_read_in(node, op, "x"))
            lo = float(_read_in(node, op, "min", 0.0))
            hi = float(_read_in(node, op, "max", 100.0))
            out["out"] = max(0.0, min(1.0, (x - lo) / max(1e-9, hi - lo)))
        elif t == "interpolate":
            a = float(_read_in(node, op, "a"))
            b = float(_read_in(node, op, "b", 1.0))
            u = max(0.0, min(1.0, float(_read_in(node, op, "t", 0.5))))
            out["out"] = a + (b - a) * u
        elif t == "convert_unit":
            out["out"] = float(_read_in(node, op, "x")) * float(p.get("factor", 1.0))
        elif t == "linear":
            out["out"] = float(_read_in(node, op, "x")) * float(p.get("slope", 1.0)) + float(p.get("intercept", 0.0))
        elif t == "polynomial":
            x = float(_read_in(node, op, "x"))
            coeffs = p.get("coeffs", [0.0, 1.0])
            out["out"] = sum(float(c) * (x ** idx) for idx, c in enumerate(coeffs[:6]))
        elif t == "exponential":
            x = max(-30.0, min(30.0, float(_read_in(node, op, "x")) * float(p.get("rate", 1.0))))
            out["out"] = float(p.get("scale", 1.0)) * math.exp(x)
        elif t == "logarithmic":
            x = max(1e-9, float(_read_in(node, op, "x", 1.0)))
            base = float(p.get("base", math.e))
            out["out"] = math.log(x) if abs(base - math.e) < 1e-6 else math.log(x, max(1.0001, base))
        elif t == "sine":
            x = float(_read_in(node, op, "x"))
            out["out"] = float(p.get("bias", 0.0)) + float(p.get("amplitude", 1.0)) * math.sin(2.0 * math.pi * float(p.get("frequency", 0.1)) * x + float(p.get("phase", 0.0)))
        elif t == "cosine":
            x = float(_read_in(node, op, "x"))
            out["out"] = float(p.get("bias", 0.0)) + float(p.get("amplitude", 1.0)) * math.cos(2.0 * math.pi * float(p.get("frequency", 0.1)) * x + float(p.get("phase", 0.0)))
        elif t == "tangent":
            x = float(_read_in(node, op, "x"))
            out["out"] = max(-1e4, min(1e4, math.tan(x))) if abs(math.cos(x)) > 1e-6 else 0.0
        elif t == "sigmoid":
            x = float(_read_in(node, op, "x"))
            z = max(-40.0, min(40.0, -float(p.get("slope", 1.0)) * (x - float(p.get("midpoint", 0.0)))))
            out["out"] = 1.0 / (1.0 + math.exp(z))
        elif t == "gaussian_fn":
            x = float(_read_in(node, op, "x"))
            mu = float(p.get("mean", 0.0))
            sigma = max(1e-6, float(p.get("sigma", 1.0)))
            out["out"] = float(p.get("amplitude", 1.0)) * math.exp(-0.5 * ((x - mu) / sigma) ** 2)
        elif t == "step":
            out["out"] = 1.0 if float(_read_in(node, op, "x")) >= float(_read_in(node, op, "edge", 0.5)) else 0.0
        elif t == "smoothstep":
            x = float(_read_in(node, op, "x"))
            e0 = float(_read_in(node, op, "edge0", 0.0))
            e1 = float(_read_in(node, op, "edge1", 1.0))
            u = max(0.0, min(1.0, (x - e0) / max(1e-9, e1 - e0)))
            out["out"] = u * u * (3.0 - 2.0 * u)
        elif t == "piecewise":
            x = float(_read_in(node, op, "x"))
            pts = sorted([(float(a), float(b)) for a, b in p.get("points", [[0.0, 0.0], [1.0, 1.0]])], key=lambda item: item[0])
            if x <= pts[0][0]:
                out["out"] = pts[0][1]
            elif x >= pts[-1][0]:
                out["out"] = pts[-1][1]
            else:
                val = pts[-1][1]
                for i in range(len(pts) - 1):
                    if pts[i][0] <= x <= pts[i + 1][0]:
                        u = (x - pts[i][0]) / max(1e-9, pts[i + 1][0] - pts[i][0])
                        val = pts[i][1] + (pts[i + 1][1] - pts[i][1]) * u
                        break
                out["out"] = val
        elif t == "and":
            out["out"] = bool(_read_in(node, op, "a", False)) and bool(_read_in(node, op, "b", False))
        elif t == "or":
            out["out"] = bool(_read_in(node, op, "a", False)) or bool(_read_in(node, op, "b", False))
        elif t == "not":
            out["out"] = not bool(_read_in(node, op, "a", False))
        elif t == "xor":
            out["out"] = bool(_read_in(node, op, "a", False)) != bool(_read_in(node, op, "b", False))
        elif t == "compare":
            a = float(_read_in(node, op, "a"))
            b = float(_read_in(node, op, "b"))
            cmp_op = str(p.get("op", ">="))
            out["out"] = {
                ">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b,
                "==": abs(a - b) <= 1e-9, "!=": abs(a - b) > 1e-9,
            }.get(cmp_op, a >= b)
        elif t == "switch":
            idx = int(round(float(_read_in(node, op, "index", 0))))
            out["out"] = float(_read_in(node, op, f"case{max(0, min(2, idx))}", 0.0))
        elif t == "conditional":
            cond = bool(_read_in(node, op, "cond", False))
            out["out"] = float(_read_in(node, op, "when_true", 1.0)) if cond else float(_read_in(node, op, "when_false", 0.0))
        elif t == "threshold":
            out["out"] = float(_read_in(node, op, "x")) >= float(_read_in(node, op, "limit", 0.5))
        elif t == "weighted_choice":
            weights = [max(0.0, float(_read_in(node, op, f"w{i}", 0.0))) for i in range(3)]
            total_w = sum(weights)
            rng = DeterministicPRNG(derive_seed(ctx.seed, graph.id, nid, int(ctx.time_sec * 1000), ctx.attempt))
            if total_w <= 1e-12:
                out["index"] = 0
            else:
                r = rng.next_float() * total_w
                acc = 0.0
                chosen = 0
                for idx, w in enumerate(weights):
                    acc += w
                    if r <= acc:
                        chosen = idx
                        break
                out["index"] = chosen
        elif t == "simulation_time":
            out["t"] = float(ctx.time_sec)
        elif t == "delta_time":
            out["dt"] = float(ctx.dt_sec)
        elif t in ("delay", "memory"):
            key = f"delay::{graph.id}::{nid}"
            buf: list[float] = list(mem.get(key, [float(p.get("initial", 0.0))]))
            out["out"] = buf[0]
            # Deferred latch after topological pass so feedback edges capture current tick's computed output!
            mem[f"__pending_delay::{nid}"] = (key, max(1, int(p.get("delay_ticks", 1))) if t == "delay" else 1, float(p.get("initial", 0.0)))
        elif t == "timer":
            key = f"timer::{graph.id}::{nid}"
            val = 0.0 if bool(_read_in(node, op, "reset", False)) else float(mem.get(key, 0.0)) + float(ctx.dt_sec)
            mem[key] = val
            out["elapsed"] = val
        elif t == "time_window":
            t_in = float(_read_in(node, op, "t", ctx.time_sec))
            out["active"] = float(p.get("start_sec", 0.0)) <= t_in <= float(p.get("end_sec", 120.0))
        elif t == "periodic_signal":
            t_in = float(_read_in(node, op, "t", ctx.time_sec))
            per = max(1e-3, float(p.get("period_sec", 30.0)))
            out["out"] = float(p.get("bias", 0.0)) + float(p.get("amplitude", 1.0)) * math.sin(2.0 * math.pi * t_in / per)
        elif t == "accumulator":
            key = f"acc::{graph.id}::{nid}"
            prev = float(mem.get(key, float(p.get("initial", 0.0))))
            decay = max(0.0, min(1.0, float(p.get("decay", 0.0))))
            lo = float(p.get("min", 0.0))
            hi = float(p.get("max", 1000.0))
            delta_link = incoming.get(nid, {}).get("delta")
            if delta_link is not None and delta_link[0] not in port_values:
                # Source runs later in topo order (or feedback loop): output previous & latch in post-pass
                out["total"] = prev
                mem[f"__pending_acc::{nid}"] = (key, decay, lo, hi, prev)
            else:
                nxt = prev * (1.0 - decay) + float(_read_in(node, op, "delta", 0.0))
                nxt = max(lo, min(hi, nxt))
                mem[key] = nxt
                out["total"] = nxt
        elif t == "moving_average":
            key = f"ma::{graph.id}::{nid}"
            win = max(1, min(60, int(p.get("window", 5))))
            hist: list[float] = list(mem.get(key, []))
            hist.append(float(_read_in(node, op, "x", 0.0)))
            if len(hist) > win:
                hist = hist[-win:]
            mem[key] = hist
            out["avg"] = sum(hist) / len(hist)
        elif t in ("uniform", "normal", "lognormal", "poisson", "bernoulli", "exponential_dist"):
            rng = DeterministicPRNG(derive_seed(ctx.seed, graph.id, nid, int(p.get("seed", 42)), int(ctx.time_sec * 100), ctx.attempt))
            if t == "uniform":
                out["out"] = rng.uniform(float(p.get("low", 0.0)), float(p.get("high", 1.0)))
            elif t == "normal":
                out["out"] = rng.normal(float(p.get("mean", 0.0)), max(0.0, float(p.get("std", 1.0))))
            elif t == "lognormal":
                g = rng.normal(float(p.get("mu", 0.0)), max(0.0, float(p.get("sigma", 0.35))))
                out["out"] = math.exp(max(-20.0, min(20.0, g)))
            elif t == "poisson":
                out["out"] = float(rng.poisson(max(0.0, float(_read_in(node, op, "lam", 10.0)))))
            elif t == "bernoulli":
                out["out"] = rng.bernoulli(max(0.0, min(1.0, float(_read_in(node, op, "p", 0.5)))))
            else:
                rate = max(1e-6, float(_read_in(node, op, "rate", 1.0)))
                u = max(1e-12, 1.0 - rng.next_float())
                out["out"] = -math.log(u) / rate
        elif t == "noise_source":
            t_in = float(_read_in(node, op, "t", ctx.time_sec))
            nid_ref = str(p.get("noise_id", "traffic_burst"))
            src = (noise_library or {}).get(nid_ref)
            if src is None:
                src = NamedNoiseSource(
                    id=nid_ref,
                    name=nid_ref,
                    spec=NoiseGeneratorSpec(kind=NoiseKind.GAUSSIAN, amplitude=float(p.get("amplitude", 0.2)), seed=int(p.get("seed", ctx.seed))),
                )
            out["out"] = sample_named_noise(src, time_sec=t_in, consumer_id=f"{ctx.consumer_id}:{nid}")
        elif t == "curve_sample":
            t_in = float(_read_in(node, op, "t", ctx.time_sec))
            cid = str(p.get("curve_id", ""))
            cspec = (curve_library or {}).get(cid)
            out["out"] = evaluate_curve(cspec, t_in) if cspec is not None else 0.0
        elif t == "custom_function":
            fid = str(p.get("function_id", ""))
            fspec = (custom_functions or {}).get(fid)
            if fspec is None:
                out["out"] = float(_read_in(node, op, "x", 0.0))
            else:
                fplan = compile_function_definition(
                    FunctionDefinition(id=fspec.id, name=fspec.name, version=fspec.version, kind="expression", expression_spec=fspec)
                )
                fvars = {
                    "t": ctx.time_sec,
                    "dt": ctx.dt_sec,
                    "attempt": float(ctx.attempt),
                    "x": float(_read_in(node, op, "x", 0.0)),
                    "y": float(_read_in(node, op, "y", 0.0)),
                    **ctx.actor_vars,
                }
                if fspec.arguments:
                    fvars[fspec.arguments[0].name] = float(_read_in(node, op, "x", fspec.arguments[0].default))
                if len(fspec.arguments) >= 2:
                    fvars[fspec.arguments[1].name] = float(_read_in(node, op, "y", fspec.arguments[1].default))
                out["out"] = evaluate_compiled_expression(
                    fplan,
                    fvars,
                    noise_library=noise_library,
                    curve_library=curve_library,
                    consumer_id=f"{ctx.consumer_id}:{nid}",
                    seed=ctx.seed,
                )
        elif t == "subgraph":
            sid = str(p.get("subgraph_id", ""))
            sg = (subgraphs or {}).get(sid)
            if sg is None:
                out["out"] = float(_read_in(node, op, "in_a", 0.0))
            else:
                splan = compile_function_definition(
                    FunctionDefinition(id=sg.id, name=sg.name, version=sg.version, kind="blueprint", blueprint_spec=sg),
                    custom_functions=custom_functions,
                    subgraphs=subgraphs,
                )
                sub_ctx = BlueprintEvalContext(
                    time_sec=ctx.time_sec,
                    dt_sec=ctx.dt_sec,
                    seed=derive_seed(ctx.seed, sid),
                    attempt=ctx.attempt,
                    actor_vars=ctx.actor_vars,
                    component_metrics=ctx.component_metrics,
                    inputs={"in_a": float(_read_in(node, op, "in_a", 0.0)), "in_b": float(_read_in(node, op, "in_b", 0.0))},
                    consumer_id=f"{ctx.consumer_id}:{sid}",
                )
                sub_res = evaluate_blueprint_plan(
                    splan,
                    sub_ctx,
                    state_memory=mem,
                    noise_library=noise_library,
                    curve_library=curve_library,
                    custom_functions=custom_functions,
                    subgraphs=subgraphs,
                    _depth=_depth + 1,
                )
                out["out"] = sub_res["output_value"]
        elif t == "get_component_state":
            cid = str(p.get("component_id", "app_2"))
            cm = ctx.component_metrics.get(cid, {})
            st = str(cm.get("availability", "operational"))
            out["state"] = st
            out["available"] = st in ("operational", "recovering")
        elif t == "get_actor_state":
            out["persistence"] = float(ctx.actor_vars.get("persistence", 0.6))
            out["patience"] = float(ctx.actor_vars.get("patience", 15.0))
            out["frustration"] = float(ctx.actor_vars.get("frustration", 0.0))
            out["adaptability"] = float(ctx.actor_vars.get("adaptability", 0.35))
        elif t == "get_population":
            out["count"] = float(ctx.actor_vars.get("population", 1000.0))
        elif t == "get_latency":
            cid = str(p.get("component_id", "lb_1"))
            out["latency_ms"] = float(ctx.component_metrics.get(cid, {}).get("latency_ms", 35.0))
        elif t == "get_error_rate":
            cid = str(p.get("component_id", "lb_1"))
            out["error_pct"] = float(ctx.component_metrics.get(cid, {}).get("error_rate_pct", 0.0))
        elif t == "get_resource_utilization":
            cid = str(p.get("component_id", "app_1"))
            out["util_pct"] = float(ctx.component_metrics.get(cid, {}).get("cpu_utilization_pct", 0.0))
        elif t == "get_queue_length":
            cid = str(p.get("component_id", "app_1"))
            out["queue"] = float(ctx.component_metrics.get(cid, {}).get("queue_length", 0.0))
        elif t == "get_availability":
            cid = str(p.get("component_id", "app_2"))
            st = str(ctx.component_metrics.get(cid, {}).get("availability", "operational"))
            out["ratio"] = {"operational": 1.0, "recovering": 0.75, "degraded": 0.5, "unavailable": 0.0}.get(st, 1.0)
        elif t == "get_target_preference":
            out["weight"] = float(ctx.actor_vars.get(f"pref:{p.get('target_id', 'app_1')}", 0.5))
        elif t == "select_component":
            out["component"] = str(p.get("component_id", "app_1"))
        elif t == "select_action":
            rw = max(0.0, float(_read_in(node, op, "retry_w", 0.5)))
            sw = max(0.0, float(_read_in(node, op, "switch_w", 0.2)))
            aw = max(0.0, float(_read_in(node, op, "abandon_w", 0.3)))
            if rw >= sw and rw >= aw:
                act = "retry"
            elif sw >= aw:
                act = "switch_target"
            else:
                act = "abandon"
            out["action"] = act
            emitted_actions.append({"node_id": nid, "action": act, "weights": {"retry": rw, "switch_target": sw, "abandon": aw}})
        elif t == "emit_simulation_event":
            trig = bool(_read_in(node, op, "trigger", False))
            out["event"] = str(p.get("event_type", "behavior_shift")) if trig else ""
            if trig:
                emitted_events.append({"node_id": nid, "event_type": out["event"], "time_sec": ctx.time_sec})
        elif t == "change_actor_state":
            trig = bool(_read_in(node, op, "trigger", False))
            st_name = str(p.get("next_state", "switching_target")) if trig else ""
            out["action"] = st_name
            if trig:
                emitted_actions.append({"node_id": nid, "action": "change_state", "next_state": st_name})
        elif t == "request_retry":
            allow = bool(_read_in(node, op, "allow", True))
            delay = max(0.1, float(_read_in(node, op, "delay_sec", 1.0)))
            out["action"] = "retry" if allow else "none"
            if allow:
                emitted_actions.append({"node_id": nid, "action": "retry", "delay_sec": round(delay, 4)})
        elif t == "abandon_action":
            trig = bool(_read_in(node, op, "trigger", False))
            out["action"] = "abandon" if trig else "none"
            if trig:
                emitted_actions.append({"node_id": nid, "action": "abandon"})

        port_values[nid] = out
        for pname, pval in out.items():
            mem[f"{graph.id}::{nid}::{pname}"] = pval

    # Post-pass Z^-1 latch update for Delay / Memory / deferred Accumulator registers
    outgoing_sources = {e.source_node for e in graph.edges}
    for nid in plan.blueprint_validation.topo_order:
        pending_key = f"__pending_delay::{nid}"
        if pending_key in mem:
            reg_key, delay_ticks, init_val = mem.pop(pending_key)
            node = nodes_by_id[nid]
            op = BLUEPRINT_OPERATOR_CATALOG[node.op_type]
            buf = list(mem.get(reg_key, [init_val]))
            cur_in = float(_read_in(node, op, "x", init_val))
            buf.append(cur_in)
            if len(buf) > delay_ticks:
                buf = buf[-delay_ticks:]
            mem[reg_key] = buf
        pending_acc_key = f"__pending_acc::{nid}"
        if pending_acc_key in mem:
            reg_key, decay, lo, hi, prev = mem.pop(pending_acc_key)
            node = nodes_by_id[nid]
            op = BLUEPRINT_OPERATOR_CATALOG[node.op_type]
            nxt = max(lo, min(hi, prev * (1.0 - decay) + float(_read_in(node, op, "delta", 0.0))))
            mem[reg_key] = nxt
            if nid not in outgoing_sources:
                port_values[nid]["total"] = nxt
                mem[f"{graph.id}::{nid}::total"] = nxt

    out_nid = graph.output_node_id or (plan.blueprint_validation.topo_order[-1] if plan.blueprint_validation.topo_order else None)
    out_val: Any = 0.0
    if out_nid and out_nid in port_values:
        ports = port_values[out_nid]
        if graph.output_port_name and graph.output_port_name in ports:
            out_val = ports[graph.output_port_name]
        elif ports:
            out_val = next(iter(ports.values()))

    return {
        "blueprint_id": graph.id,
        "output_node_id": out_nid,
        "output_value": out_val,
        "port_values": port_values,
        "emitted_events": emitted_events,
        "emitted_actions": emitted_actions,
        "validation": plan.blueprint_validation.model_dump(mode="json"),
    }


def evaluate_custom_function_with_tests(
    spec: CustomExpressionSpec,
    *,
    noise_library: dict[str, NamedNoiseSource] | None = None,
    curve_library: dict[str, CurveSpec] | None = None,
    seed: int = 42,
    sample_arg: str | None = None,
    sample_min: float = 0.0,
    sample_max: float = 120.0,
    sample_steps: int = 61,
) -> dict[str, Any]:
    """Validate expression, run declared test cases, and return plot preview series."""
    fdef = FunctionDefinition(id=spec.id, name=spec.name, version=spec.version, kind="expression", expression_spec=spec)
    plan = compile_function_definition(fdef)
    case_results: list[dict[str, Any]] = []
    for tc in spec.test_cases:
        try:
            actual = evaluate_compiled_expression(
                plan,
                tc.inputs,
                noise_library=noise_library,
                curve_library=curve_library,
                seed=seed,
            )
            passed = True if tc.expected is None else abs(actual - tc.expected) <= tc.tolerance
            case_results.append({"name": tc.name, "inputs": tc.inputs, "actual": actual, "expected": tc.expected, "passed": passed, "error": None})
        except Exception as exc:
            case_results.append({"name": tc.name, "inputs": tc.inputs, "actual": None, "expected": tc.expected, "passed": False, "error": str(exc)})

    arg_name = sample_arg or (spec.arguments[0].name if spec.arguments else "t")
    n = max(2, min(sample_steps, 400))
    span = sample_max - sample_min
    preview: list[dict[str, float]] = []
    for i in range(n):
        x = sample_min + span * (i / (n - 1))
        try:
            y = evaluate_compiled_expression(plan, {arg_name: x}, noise_library=noise_library, curve_library=curve_library, seed=seed)
        except AstEvaluationError:
            y = 0.0
        preview.append({"x": round(x, 4), "y": y})

    return {
        "valid": True,
        "content_hash": plan.content_hash,
        "test_results": case_results,
        "preview": preview,
        "cache_stats": get_function_cache_stats(),
    }


def get_blueprint_operator_catalog() -> list[dict[str, Any]]:
    return [op.model_dump(mode="json") for op in BLUEPRINT_OPERATOR_CATALOG.values()]
