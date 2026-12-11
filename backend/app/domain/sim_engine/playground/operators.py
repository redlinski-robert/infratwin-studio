"""Typed Visual Operator Graph Editor, static validator, safe evaluator, and Rule IR bridge.

Security & Correctness Guarantees:
- ZERO dynamic code execution (`eval`, `exec`, `compile`, arbitrary user scripts strictly forbidden).
- Typed input/output ports (`number`, `boolean`, `signal`, `state`) with optional physical unit compatibility
  verified via `app.domain.semantics.units`.
- Static DAG validation: enforces `MAX_OPERATORS = 256`, detects cycles (Kahn topological sort),
  rejects non-finite constants, static division-by-zero, port type/unit mismatches, and missing inputs.
- Compatible subgraphs can be lowered directly to InfraTwin's existing `ast_dsl.ValueExpr` / `ConditionExpr`
  and compiled by `rule_ir.py`.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from decimal import Decimal
from typing import Any, Literal

from pydantic import Field, model_validator

from app.domain.base_schemas import FrozenStrictModel
from app.domain.semantics.units import are_units_compatible, resolve_unit
from app.domain.sim_engine.ast_dsl import (
    AllCondition,
    AnyCondition,
    ArithBinaryExpr,
    AstEvaluationError,
    AstValidationError,
    ClampExpr,
    CompareCondition,
    ConditionExpr,
    FieldRefExpr,
    LiteralScalarExpr,
    NotCondition,
    ValueExpr,
)
from app.domain.sim_engine.playground.prng import (
    DeterministicPRNG,
    NoiseGeneratorSpec,
    derive_seed,
    sample_noise_value,
)

MAX_OPERATORS = 256
MAX_OPERATOR_EDGES = 512
_MAX_FINITE = 1e12

PortType = Literal["number", "boolean", "signal", "state"]
OperatorCategory = Literal[
    "arithmetic",
    "mathematical",
    "logical",
    "temporal",
    "statistical",
    "domain",
    "noise",
]


class PortSpec(FrozenStrictModel):
    name: str = Field(min_length=1, max_length=40)
    port_type: PortType
    required: bool = True
    default: float | bool | str | None = None
    unit: str | None = Field(default=None, max_length=32)


class OperatorDefinition(FrozenStrictModel):
    op_type: str
    category: OperatorCategory
    label: str
    label_pl: str
    implemented: bool = True
    inputs: tuple[PortSpec, ...] = ()
    outputs: tuple[PortSpec, ...] = ()
    default_params: dict[str, Any] = Field(default_factory=dict)
    rule_ir_compatible: bool = False
    description: str = ""


def _p(
    name: str,
    port_type: PortType = "number",
    *,
    required: bool = True,
    default: float | bool | str | None = None,
    unit: str | None = None,
) -> PortSpec:
    return PortSpec(name=name, port_type=port_type, required=required, default=default, unit=unit)


OPERATOR_CATALOG: dict[str, OperatorDefinition] = {
    # --- Arithmetic ---
    "constant": OperatorDefinition(
        op_type="constant",
        category="arithmetic",
        label="Constant",
        label_pl="Stała",
        outputs=(_p("out", "number"),),
        default_params={"value": 1.0, "unit": None},
        rule_ir_compatible=True,
        description="Emits a validated finite constant scalar.",
    ),
    "add": OperatorDefinition(
        op_type="add",
        category="arithmetic",
        label="Add",
        label_pl="Dodawanie",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out"),),
        rule_ir_compatible=True,
    ),
    "subtract": OperatorDefinition(
        op_type="subtract",
        category="arithmetic",
        label="Subtract",
        label_pl="Odejmowanie",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out"),),
        rule_ir_compatible=True,
    ),
    "multiply": OperatorDefinition(
        op_type="multiply",
        category="arithmetic",
        label="Multiply",
        label_pl="Mnożenie",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out"),),
        rule_ir_compatible=True,
    ),
    "divide": OperatorDefinition(
        op_type="divide",
        category="arithmetic",
        label="Divide",
        label_pl="Dzielenie",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out"),),
        rule_ir_compatible=True,
        description="Divides a / b with strict zero-division protection.",
    ),
    "min": OperatorDefinition(
        op_type="min",
        category="arithmetic",
        label="Min",
        label_pl="Minimum",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out"),),
        rule_ir_compatible=True,
    ),
    "max": OperatorDefinition(
        op_type="max",
        category="arithmetic",
        label="Max",
        label_pl="Maksimum",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out"),),
        rule_ir_compatible=True,
    ),
    "clamp": OperatorDefinition(
        op_type="clamp",
        category="arithmetic",
        label="Clamp",
        label_pl="Ograniczenie (Clamp)",
        inputs=(_p("value"), _p("min", required=False, default=0.0), _p("max", required=False, default=1.0)),
        outputs=(_p("out"),),
        default_params={"min": 0.0, "max": 1.0},
        rule_ir_compatible=True,
    ),
    "normalize": OperatorDefinition(
        op_type="normalize",
        category="arithmetic",
        label="Normalize",
        label_pl="Normalizacja [0..1]",
        inputs=(_p("value"), _p("in_min", required=False, default=0.0), _p("in_max", required=False, default=100.0)),
        outputs=(_p("out"),),
        default_params={"in_min": 0.0, "in_max": 100.0},
    ),
    # --- Mathematical ---
    "linear": OperatorDefinition(
        op_type="linear",
        category="mathematical",
        label="Linear (ax + b)",
        label_pl="Funkcja liniowa (ax + b)",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"slope": 1.0, "intercept": 0.0},
        rule_ir_compatible=True,
    ),
    "exponential": OperatorDefinition(
        op_type="exponential",
        category="mathematical",
        label="Exponential",
        label_pl="Funkcja wykładnicza",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"scale": 1.0, "rate": 1.0},
    ),
    "logarithmic": OperatorDefinition(
        op_type="logarithmic",
        category="mathematical",
        label="Logarithmic",
        label_pl="Funkcja logarytmiczna",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"base": math.e, "offset": 1.0},
    ),
    "sine": OperatorDefinition(
        op_type="sine",
        category="mathematical",
        label="Sine",
        label_pl="Sinus",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"amplitude": 1.0, "frequency": 1.0, "phase": 0.0},
    ),
    "cosine": OperatorDefinition(
        op_type="cosine",
        category="mathematical",
        label="Cosine",
        label_pl="Cosinus",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"amplitude": 1.0, "frequency": 1.0, "phase": 0.0},
    ),
    "step": OperatorDefinition(
        op_type="step",
        category="mathematical",
        label="Step",
        label_pl="Funkcja schodkowa (Step)",
        inputs=(_p("x"), _p("edge", required=False, default=0.5)),
        outputs=(_p("out"),),
        default_params={"edge": 0.5, "low": 0.0, "high": 1.0},
    ),
    "smoothstep": OperatorDefinition(
        op_type="smoothstep",
        category="mathematical",
        label="Smoothstep",
        label_pl="Smoothstep",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"edge0": 0.0, "edge1": 1.0},
    ),
    "piecewise": OperatorDefinition(
        op_type="piecewise",
        category="mathematical",
        label="Piecewise Function",
        label_pl="Funkcja przedziałowa",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"segments": [{"min_x": 0.0, "max_x": 30.0, "value": 1.0}, {"min_x": 30.0, "max_x": 120.0, "value": 1.5}]},
    ),
    "curve": OperatorDefinition(
        op_type="curve",
        category="mathematical",
        label="Curve (Control Points)",
        label_pl="Krzywa (punkty kontrolne)",
        inputs=(_p("x"),),
        outputs=(_p("out"),),
        default_params={"points": [[0.0, 1.0], [15.0, 1.25], [30.0, 1.35], [75.0, 1.0], [120.0, 1.0]]},
    ),
    # --- Logical ---
    "and": OperatorDefinition(
        op_type="and",
        category="logical",
        label="AND",
        label_pl="I (AND)",
        inputs=(_p("a", "boolean"), _p("b", "boolean")),
        outputs=(_p("out", "boolean"),),
        rule_ir_compatible=True,
    ),
    "or": OperatorDefinition(
        op_type="or",
        category="logical",
        label="OR",
        label_pl="LUB (OR)",
        inputs=(_p("a", "boolean"), _p("b", "boolean")),
        outputs=(_p("out", "boolean"),),
        rule_ir_compatible=True,
    ),
    "not": OperatorDefinition(
        op_type="not",
        category="logical",
        label="NOT",
        label_pl="NIE (NOT)",
        inputs=(_p("a", "boolean"),),
        outputs=(_p("out", "boolean"),),
        rule_ir_compatible=True,
    ),
    "compare": OperatorDefinition(
        op_type="compare",
        category="logical",
        label="Compare",
        label_pl="Porównanie",
        inputs=(_p("a"), _p("b")),
        outputs=(_p("out", "boolean"),),
        default_params={"op": "gt"},
        rule_ir_compatible=True,
    ),
    "conditional": OperatorDefinition(
        op_type="conditional",
        category="logical",
        label="Conditional (If/Else)",
        label_pl="Warunek (If/Else)",
        inputs=(_p("cond", "boolean"), _p("if_true"), _p("if_false")),
        outputs=(_p("out"),),
    ),
    "threshold": OperatorDefinition(
        op_type="threshold",
        category="logical",
        label="Threshold",
        label_pl="Próg (Threshold)",
        inputs=(_p("value"),),
        outputs=(_p("out", "boolean"),),
        default_params={"threshold": 0.8, "inclusive": True},
        rule_ir_compatible=True,
    ),
    # --- Temporal ---
    "simulation_time": OperatorDefinition(
        op_type="simulation_time",
        category="temporal",
        label="Simulation Time",
        label_pl="Czas symulacji (T)",
        outputs=(_p("out", "number", unit="s"),),
        rule_ir_compatible=True,
    ),
    "delay": OperatorDefinition(
        op_type="delay",
        category="temporal",
        label="Delay",
        label_pl="Opóźnienie (Delay)",
        inputs=(_p("signal"),),
        outputs=(_p("out"),),
        default_params={"delay_sec": 5.0},
    ),
    "periodic_signal": OperatorDefinition(
        op_type="periodic_signal",
        category="temporal",
        label="Periodic Signal",
        label_pl="Sygnał okresowy",
        outputs=(_p("out", "number"),),
        default_params={"period_sec": 30.0, "amplitude": 1.0, "bias": 0.0, "waveform": "sine"},
    ),
    "time_window": OperatorDefinition(
        op_type="time_window",
        category="temporal",
        label="Time Window",
        label_pl="Okno czasowe",
        outputs=(_p("active", "boolean"), _p("value", "number")),
        default_params={"start_sec": 15.0, "end_sec": 75.0, "inside_value": 1.0, "outside_value": 0.0},
    ),
    # --- Statistical ---
    "uniform_distribution": OperatorDefinition(
        op_type="uniform_distribution",
        category="statistical",
        label="Uniform Distribution",
        label_pl="Rozkład jednostajny",
        outputs=(_p("out", "number"),),
        default_params={"low": 0.0, "high": 1.0, "seed": 42},
    ),
    "normal_distribution": OperatorDefinition(
        op_type="normal_distribution",
        category="statistical",
        label="Normal Distribution",
        label_pl="Rozkład normalny",
        outputs=(_p("out", "number"),),
        default_params={"mean": 0.0, "std": 1.0, "seed": 42},
    ),
    "poisson_distribution": OperatorDefinition(
        op_type="poisson_distribution",
        category="statistical",
        label="Poisson Distribution",
        label_pl="Rozkład Poissona",
        outputs=(_p("out", "number"),),
        default_params={"lambda": 10.0, "seed": 42},
    ),
    "bernoulli_distribution": OperatorDefinition(
        op_type="bernoulli_distribution",
        category="statistical",
        label="Bernoulli Distribution",
        label_pl="Rozkład Bernoulliego",
        outputs=(_p("out", "boolean"),),
        default_params={"p": 0.5, "seed": 42},
    ),
    # --- Noise ---
    "noise_source": OperatorDefinition(
        op_type="noise_source",
        category="noise",
        label="Noise Generator",
        label_pl="Generator szumu",
        outputs=(_p("out", "number"),),
        default_params={"kind": "gaussian", "mode": "temporal", "amplitude": 10.0, "frequency": 0.2, "seed": 42, "bias": 0.0},
    ),
    # --- Domain ---
    "component_state": OperatorDefinition(
        op_type="component_state",
        category="domain",
        label="Component State",
        label_pl="Stan komponentu",
        outputs=(_p("is_available", "boolean"), _p("health_score", "number")),
        default_params={"component_id": ""},
        rule_ir_compatible=True,
    ),
    "actor_population": OperatorDefinition(
        op_type="actor_population",
        category="domain",
        label="Actor Population",
        label_pl="Populacja aktorów",
        outputs=(_p("out", "number"),),
        default_params={"actor_id": "default"},
    ),
    "request_rate": OperatorDefinition(
        op_type="request_rate",
        category="domain",
        label="Request Rate",
        label_pl="Natężenie żądań (RPS)",
        outputs=(_p("out", "number"),),
        default_params={"component_id": ""},
    ),
    "resource_utilization": OperatorDefinition(
        op_type="resource_utilization",
        category="domain",
        label="Resource Utilization",
        label_pl="Wykorzystanie zasobów",
        outputs=(_p("out", "number", unit="%"),),
        default_params={"component_id": "", "resource": "cpu"},
    ),
    "connection_latency": OperatorDefinition(
        op_type="connection_latency",
        category="domain",
        label="Connection Latency",
        label_pl="Opóźnienie połączenia (ms)",
        outputs=(_p("out", "number", unit="ms"),),
        default_params={"component_id": ""},
    ),
    "error_rate": OperatorDefinition(
        op_type="error_rate",
        category="domain",
        label="Error Rate",
        label_pl="Wskaźnik błędów",
        outputs=(_p("out", "number"),),
        default_params={"component_id": ""},
    ),
    "failure_probability": OperatorDefinition(
        op_type="failure_probability",
        category="domain",
        label="Failure Probability",
        label_pl="Prawdopodobieństwo awarii",
        outputs=(_p("out", "number"),),
        default_params={"component_id": ""},
    ),
}


def get_operator_catalog() -> list[dict[str, Any]]:
    return [defn.model_dump(mode="json") for defn in OPERATOR_CATALOG.values()]


class OperatorNode(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    op_type: str = Field(min_length=1, max_length=64)
    label: str = Field(default="", max_length=120)
    params: dict[str, Any] = Field(default_factory=dict)
    unit: str | None = Field(default=None, max_length=32)
    x: float = 0.0
    y: float = 0.0

    @model_validator(mode="after")
    def check_finite_coords(self) -> "OperatorNode":
        if not math.isfinite(self.x) or not math.isfinite(self.y):
            raise AstValidationError(f"Operator node '{self.id}' has non-finite coordinates.")
        return self


class OperatorEdge(FrozenStrictModel):
    id: str = Field(min_length=1, max_length=64)
    source_node: str = Field(min_length=1, max_length=64)
    source_port: str = Field(min_length=1, max_length=40)
    target_node: str = Field(min_length=1, max_length=64)
    target_port: str = Field(min_length=1, max_length=40)


class OperatorGraph(FrozenStrictModel):
    id: str = Field(default="op_graph_1", min_length=1, max_length=64)
    name: str = Field(default="Procedural Function", min_length=1, max_length=120)
    nodes: tuple[OperatorNode, ...] = ()
    edges: tuple[OperatorEdge, ...] = ()
    output_node_id: str | None = None
    output_port: str = "out"

    @model_validator(mode="after")
    def validate_size_limits(self) -> "OperatorGraph":
        if len(self.nodes) > MAX_OPERATORS:
            raise AstValidationError(f"OperatorGraph exceeds MAX_OPERATORS ({MAX_OPERATORS}).")
        if len(self.edges) > MAX_OPERATOR_EDGES:
            raise AstValidationError(f"OperatorGraph exceeds MAX_OPERATOR_EDGES ({MAX_OPERATOR_EDGES}).")
        return self


class OperatorValidationIssue(FrozenStrictModel):
    severity: Literal["error", "warning"]
    code: str
    message: str
    node_id: str | None = None
    edge_id: str | None = None


class OperatorValidationResult(FrozenStrictModel):
    valid: bool
    topological_order: tuple[str, ...] = ()
    cycle_nodes: tuple[str, ...] = ()
    issues: tuple[OperatorValidationIssue, ...] = ()
    rule_ir_compatible: bool = False


def _port_types_compatible(src: PortType, tgt: PortType) -> bool:
    if src == tgt:
        return True
    if {src, tgt} == {"number", "signal"}:
        return True
    return False


def _validate_finite_params(node: OperatorNode, issues: list[OperatorValidationIssue]) -> None:
    def _walk(obj: Any, path: str) -> None:
        if isinstance(obj, bool):
            return
        if isinstance(obj, (int, float)):
            if not math.isfinite(float(obj)) or abs(float(obj)) > _MAX_FINITE:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="NON_FINITE_VALUE",
                        message=f"Node '{node.id}' parameter '{path}' has non-finite or out-of-range value: {obj!r}.",
                        node_id=node.id,
                    )
                )
        elif isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, f"{path}.{k}")
        elif isinstance(obj, (list, tuple)):
            for idx, v in enumerate(obj):
                _walk(v, f"{path}[{idx}]")

    _walk(node.params, "params")


def validate_operator_graph(graph: OperatorGraph) -> OperatorValidationResult:
    """Validate operator definitions, port types, physical units, finite constants, div-by-zero, and DAG cycles."""
    issues: list[OperatorValidationIssue] = []
    nodes_by_id: dict[str, OperatorNode] = {}

    for node in graph.nodes:
        if node.id in nodes_by_id:
            issues.append(
                OperatorValidationIssue(
                    severity="error",
                    code="DUPLICATE_NODE_ID",
                    message=f"Duplicate operator node id '{node.id}'.",
                    node_id=node.id,
                )
            )
            continue
        nodes_by_id[node.id] = node
        defn = OPERATOR_CATALOG.get(node.op_type)
        if defn is None:
            issues.append(
                OperatorValidationIssue(
                    severity="error",
                    code="UNKNOWN_OPERATOR",
                    message=f"Unknown operator type '{node.op_type}' on node '{node.id}'.",
                    node_id=node.id,
                )
            )
            continue
        if not defn.implemented:
            issues.append(
                OperatorValidationIssue(
                    severity="error",
                    code="UNIMPLEMENTED_OPERATOR",
                    message=f"Operator '{node.op_type}' is marked as not implemented.",
                    node_id=node.id,
                )
            )
        _validate_finite_params(node, issues)
        if node.unit:
            try:
                resolve_unit(node.unit)
            except Exception as exc:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="INVALID_UNIT",
                        message=f"Invalid physical unit '{node.unit}' on node '{node.id}': {exc}",
                        node_id=node.id,
                    )
                )

    incoming_by_port: dict[tuple[str, str], list[OperatorEdge]] = defaultdict(list)
    adj: dict[str, list[str]] = defaultdict(list)
    in_degree: dict[str, int] = {nid: 0 for nid in nodes_by_id}

    for edge in graph.edges:
        if edge.source_node not in nodes_by_id:
            issues.append(
                OperatorValidationIssue(
                    severity="error",
                    code="MISSING_SOURCE_NODE",
                    message=f"Edge '{edge.id}' references unknown source node '{edge.source_node}'.",
                    edge_id=edge.id,
                )
            )
            continue
        if edge.target_node not in nodes_by_id:
            issues.append(
                OperatorValidationIssue(
                    severity="error",
                    code="MISSING_TARGET_NODE",
                    message=f"Edge '{edge.id}' references unknown target node '{edge.target_node}'.",
                    edge_id=edge.id,
                )
            )
            continue
        if edge.source_node == edge.target_node:
            issues.append(
                OperatorValidationIssue(
                    severity="error",
                    code="SELF_CYCLE",
                    message=f"Edge '{edge.id}' creates a self-loop on node '{edge.source_node}'.",
                    node_id=edge.source_node,
                    edge_id=edge.id,
                )
            )

        src_node = nodes_by_id[edge.source_node]
        tgt_node = nodes_by_id[edge.target_node]
        src_def = OPERATOR_CATALOG.get(src_node.op_type)
        tgt_def = OPERATOR_CATALOG.get(tgt_node.op_type)
        if src_def and tgt_def:
            src_port = next((p for p in src_def.outputs if p.name == edge.source_port), None)
            tgt_port = next((p for p in tgt_def.inputs if p.name == edge.target_port), None)
            if src_port is None:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="UNKNOWN_SOURCE_PORT",
                        message=f"Unknown output port '{edge.source_port}' on node '{src_node.id}' ({src_node.op_type}).",
                        node_id=src_node.id,
                        edge_id=edge.id,
                    )
                )
            if tgt_port is None:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="UNKNOWN_TARGET_PORT",
                        message=f"Unknown input port '{edge.target_port}' on node '{tgt_node.id}' ({tgt_node.op_type}).",
                        node_id=tgt_node.id,
                        edge_id=edge.id,
                    )
                )
            if src_port and tgt_port:
                if not _port_types_compatible(src_port.port_type, tgt_port.port_type):
                    issues.append(
                        OperatorValidationIssue(
                            severity="error",
                            code="PORT_TYPE_MISMATCH",
                            message=(
                                f"Incompatible port types on edge '{edge.id}': "
                                f"{src_node.id}.{src_port.name} ({src_port.port_type}) -> "
                                f"{tgt_node.id}.{tgt_port.name} ({tgt_port.port_type})."
                            ),
                            edge_id=edge.id,
                        )
                    )
                src_unit = src_node.unit or src_port.unit
                tgt_unit = tgt_node.unit or tgt_port.unit
                if src_unit and tgt_unit and tgt_node.op_type in ("add", "subtract", "min", "max", "compare"):
                    if not are_units_compatible(src_unit, tgt_unit):
                        issues.append(
                            OperatorValidationIssue(
                                severity="error",
                                code="UNIT_MISMATCH",
                                message=(
                                    f"Incompatible physical units on edge '{edge.id}': "
                                    f"'{src_unit}' -> '{tgt_unit}'."
                                ),
                                edge_id=edge.id,
                            )
                        )

        incoming_by_port[(edge.target_node, edge.target_port)].append(edge)
        adj[edge.source_node].append(edge.target_node)
        in_degree[edge.target_node] = in_degree.get(edge.target_node, 0) + 1

    # Check duplicate port connections, missing required inputs, and static div-by-zero
    for nid, node in sorted(nodes_by_id.items()):
        defn = OPERATOR_CATALOG.get(node.op_type)
        if not defn:
            continue
        for port in defn.inputs:
            edges_in = incoming_by_port.get((nid, port.name), [])
            if len(edges_in) > 1:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="MULTIPLE_INPUT_CONNECTIONS",
                        message=f"Input port '{nid}.{port.name}' has {len(edges_in)} incoming edges (max 1).",
                        node_id=nid,
                    )
                )
            elif len(edges_in) == 0 and port.required and port.name not in node.params and port.default is None:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="MISSING_REQUIRED_INPUT",
                        message=f"Required input port '{nid}.{port.name}' is unconnected and has no parameter default.",
                        node_id=nid,
                    )
                )
        # Static constant division-by-zero detection
        if node.op_type == "divide":
            b_edges = incoming_by_port.get((nid, "b"), [])
            if len(b_edges) == 1:
                src = nodes_by_id.get(b_edges[0].source_node)
                if src and src.op_type == "constant" and float(src.params.get("value", 1.0)) == 0.0:
                    issues.append(
                        OperatorValidationIssue(
                            severity="error",
                            code="DIVISION_BY_ZERO",
                            message=f"Divide node '{nid}' receives constant 0 on divisor port 'b'.",
                            node_id=nid,
                        )
                    )
            elif not b_edges and "b" in node.params and float(node.params["b"]) == 0.0:
                issues.append(
                    OperatorValidationIssue(
                        severity="error",
                        code="DIVISION_BY_ZERO",
                        message=f"Divide node '{nid}' has constant divisor parameter b=0.",
                        node_id=nid,
                    )
                )
        # Unit mismatch between add/sub/compare siblings
        if node.op_type in ("add", "subtract", "min", "max", "compare"):
            a_edges = incoming_by_port.get((nid, "a"), [])
            b_edges = incoming_by_port.get((nid, "b"), [])
            if len(a_edges) == 1 and len(b_edges) == 1:
                sa = nodes_by_id.get(a_edges[0].source_node)
                sb = nodes_by_id.get(b_edges[0].source_node)
                if sa and sb and sa.unit and sb.unit and not are_units_compatible(sa.unit, sb.unit):
                    issues.append(
                        OperatorValidationIssue(
                            severity="error",
                            code="UNIT_MISMATCH",
                            message=f"Node '{nid}' combines incompatible units '{sa.unit}' and '{sb.unit}'.",
                            node_id=nid,
                        )
                    )

    # Kahn topological sort for deterministic order & cycle detection
    q = deque(sorted(nid for nid, deg in in_degree.items() if deg == 0))
    topo: list[str] = []
    while q:
        cur = q.popleft()
        topo.append(cur)
        for nxt in sorted(adj.get(cur, ())):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                q.append(nxt)

    cycle_nodes = tuple(sorted(nid for nid in nodes_by_id if nid not in set(topo)))
    if cycle_nodes:
        issues.append(
            OperatorValidationIssue(
                severity="error",
                code="DEPENDENCY_CYCLE",
                message=f"Cyclic dependency detected among operator nodes: {', '.join(cycle_nodes)}.",
            )
        )

    if graph.output_node_id and graph.output_node_id not in nodes_by_id:
        issues.append(
            OperatorValidationIssue(
                severity="error",
                code="MISSING_OUTPUT_NODE",
                message=f"Declared output_node_id '{graph.output_node_id}' does not exist in graph.",
            )
        )

    has_errors = any(i.severity == "error" for i in issues)
    rule_ir_compat = (
        not has_errors
        and len(nodes_by_id) > 0
        and all(
            (OPERATOR_CATALOG.get(n.op_type) is not None and OPERATOR_CATALOG[n.op_type].rule_ir_compatible)
            for n in nodes_by_id.values()
        )
    )

    return OperatorValidationResult(
        valid=not has_errors,
        topological_order=tuple(topo),
        cycle_nodes=cycle_nodes,
        issues=tuple(issues),
        rule_ir_compatible=rule_ir_compat,
    )


class OperatorEvalContext(FrozenStrictModel):
    sim_time_sec: float = 0.0
    seed: int = 42
    component_states: dict[str, dict[str, Any]] = Field(default_factory=dict)
    actor_populations: dict[str, float] = Field(default_factory=dict)
    history: dict[str, list[tuple[float, float]]] = Field(default_factory=dict)


class OperatorEvalResult(FrozenStrictModel):
    output_value: float | bool | None
    node_outputs: dict[str, dict[str, float | bool]]
    validation: OperatorValidationResult


def _ensure_finite_float(val: Any, node_id: str) -> float:
    if isinstance(val, bool):
        return 1.0 if val else 0.0
    f = float(val)
    if not math.isfinite(f) or abs(f) > _MAX_FINITE:
        raise AstEvaluationError(f"Non-finite or overflowing result on operator '{node_id}': {val!r}.")
    return f


def evaluate_operator_graph(
    graph: OperatorGraph,
    ctx: OperatorEvalContext | None = None,
) -> OperatorEvalResult:
    """Deterministically evaluate a validated OperatorGraph with zero dynamic code execution."""
    validation = validate_operator_graph(graph)
    if not validation.valid:
        msgs = "; ".join(i.message for i in validation.issues if i.severity == "error")
        raise AstValidationError(f"OperatorGraph '{graph.id}' validation failed: {msgs}")

    eval_ctx = ctx or OperatorEvalContext()
    nodes_by_id = {n.id: n for n in graph.nodes}
    in_edges: dict[tuple[str, str], OperatorEdge] = {
        (e.target_node, e.target_port): e for e in graph.edges
    }
    outputs: dict[str, dict[str, float | bool]] = {}

    def _get_input(node: OperatorNode, port_name: str, default: float | bool = 0.0) -> float | bool:
        edge = in_edges.get((node.id, port_name))
        if edge is not None:
            return outputs[edge.source_node][edge.source_port]
        if port_name in node.params:
            return node.params[port_name]
        defn = OPERATOR_CATALOG[node.op_type]
        for p in defn.inputs:
            if p.name == port_name and p.default is not None:
                return p.default
        return default

    for nid in validation.topological_order:
        node = nodes_by_id[nid]
        op = node.op_type
        params = node.params

        if op == "constant":
            outputs[nid] = {"out": _ensure_finite_float(params.get("value", 0.0), nid)}
        elif op == "add":
            a = _ensure_finite_float(_get_input(node, "a", 0.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 0.0), nid)
            outputs[nid] = {"out": _ensure_finite_float(a + b, nid)}
        elif op == "subtract":
            a = _ensure_finite_float(_get_input(node, "a", 0.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 0.0), nid)
            outputs[nid] = {"out": _ensure_finite_float(a - b, nid)}
        elif op == "multiply":
            a = _ensure_finite_float(_get_input(node, "a", 1.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 1.0), nid)
            outputs[nid] = {"out": _ensure_finite_float(a * b, nid)}
        elif op == "divide":
            a = _ensure_finite_float(_get_input(node, "a", 0.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 1.0), nid)
            if abs(b) < 1e-12:
                raise AstEvaluationError(f"Division by zero on operator '{nid}'.")
            outputs[nid] = {"out": _ensure_finite_float(a / b, nid)}
        elif op == "min":
            a = _ensure_finite_float(_get_input(node, "a", 0.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 0.0), nid)
            outputs[nid] = {"out": min(a, b)}
        elif op == "max":
            a = _ensure_finite_float(_get_input(node, "a", 0.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 0.0), nid)
            outputs[nid] = {"out": max(a, b)}
        elif op == "clamp":
            val = _ensure_finite_float(_get_input(node, "value", 0.0), nid)
            lo = _ensure_finite_float(_get_input(node, "min", params.get("min", 0.0)), nid)
            hi = _ensure_finite_float(_get_input(node, "max", params.get("max", 1.0)), nid)
            if lo > hi:
                raise AstEvaluationError(f"Clamp node '{nid}' has min ({lo}) > max ({hi}).")
            outputs[nid] = {"out": max(lo, min(hi, val))}
        elif op == "normalize":
            val = _ensure_finite_float(_get_input(node, "value", 0.0), nid)
            lo = _ensure_finite_float(_get_input(node, "in_min", params.get("in_min", 0.0)), nid)
            hi = _ensure_finite_float(_get_input(node, "in_max", params.get("in_max", 100.0)), nid)
            if abs(hi - lo) < 1e-12:
                raise AstEvaluationError(f"Normalize node '{nid}' has zero input span ({lo}..{hi}).")
            outputs[nid] = {"out": max(0.0, min(1.0, (val - lo) / (hi - lo)))}
        elif op == "linear":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            slope = _ensure_finite_float(params.get("slope", 1.0), nid)
            intercept = _ensure_finite_float(params.get("intercept", 0.0), nid)
            outputs[nid] = {"out": _ensure_finite_float(slope * x + intercept, nid)}
        elif op == "exponential":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            scale = _ensure_finite_float(params.get("scale", 1.0), nid)
            rate = _ensure_finite_float(params.get("rate", 1.0), nid)
            exp_arg = max(-50.0, min(50.0, rate * x))
            outputs[nid] = {"out": _ensure_finite_float(scale * math.exp(exp_arg), nid)}
        elif op == "logarithmic":
            x = _ensure_finite_float(_get_input(node, "x", 1.0), nid)
            offset = _ensure_finite_float(params.get("offset", 1.0), nid)
            base = _ensure_finite_float(params.get("base", math.e), nid)
            arg = x + offset
            if arg <= 0.0 or base <= 0.0 or abs(base - 1.0) < 1e-12:
                raise AstEvaluationError(f"Logarithmic domain error on node '{nid}': arg={arg}, base={base}.")
            outputs[nid] = {"out": _ensure_finite_float(math.log(arg, base), nid)}
        elif op == "sine":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            amp = _ensure_finite_float(params.get("amplitude", 1.0), nid)
            freq = _ensure_finite_float(params.get("frequency", 1.0), nid)
            phase = _ensure_finite_float(params.get("phase", 0.0), nid)
            outputs[nid] = {"out": _ensure_finite_float(amp * math.sin(2.0 * math.pi * freq * x + phase), nid)}
        elif op == "cosine":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            amp = _ensure_finite_float(params.get("amplitude", 1.0), nid)
            freq = _ensure_finite_float(params.get("frequency", 1.0), nid)
            phase = _ensure_finite_float(params.get("phase", 0.0), nid)
            outputs[nid] = {"out": _ensure_finite_float(amp * math.cos(2.0 * math.pi * freq * x + phase), nid)}
        elif op == "step":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            edge_v = _ensure_finite_float(_get_input(node, "edge", params.get("edge", 0.5)), nid)
            low = _ensure_finite_float(params.get("low", 0.0), nid)
            high = _ensure_finite_float(params.get("high", 1.0), nid)
            outputs[nid] = {"out": high if x >= edge_v else low}
        elif op == "smoothstep":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            e0 = _ensure_finite_float(params.get("edge0", 0.0), nid)
            e1 = _ensure_finite_float(params.get("edge1", 1.0), nid)
            if abs(e1 - e0) < 1e-12:
                t = 1.0 if x >= e1 else 0.0
            else:
                t = max(0.0, min(1.0, (x - e0) / (e1 - e0)))
            outputs[nid] = {"out": t * t * (3.0 - 2.0 * t)}
        elif op == "piecewise":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            segs = params.get("segments", [])
            val = _ensure_finite_float(params.get("default", 0.0), nid)
            for seg in segs:
                if float(seg.get("min_x", -1e12)) <= x <= float(seg.get("max_x", 1e12)):
                    val = _ensure_finite_float(seg.get("value", 0.0), nid)
                    break
            outputs[nid] = {"out": val}
        elif op == "curve":
            x = _ensure_finite_float(_get_input(node, "x", 0.0), nid)
            pts = sorted(
                [(float(p[0]), float(p[1])) for p in params.get("points", [[0.0, 1.0], [120.0, 1.0]])],
                key=lambda item: item[0],
            )
            if not pts:
                outputs[nid] = {"out": 0.0}
            elif x <= pts[0][0]:
                outputs[nid] = {"out": pts[0][1]}
            elif x >= pts[-1][0]:
                outputs[nid] = {"out": pts[-1][1]}
            else:
                res = pts[-1][1]
                for idx in range(len(pts) - 1):
                    x0, y0 = pts[idx]
                    x1, y1 = pts[idx + 1]
                    if x0 <= x <= x1:
                        if abs(x1 - x0) < 1e-12:
                            res = y1
                        else:
                            alpha = (x - x0) / (x1 - x0)
                            res = y0 + alpha * (y1 - y0)
                        break
                outputs[nid] = {"out": _ensure_finite_float(res, nid)}
        elif op == "and":
            outputs[nid] = {"out": bool(_get_input(node, "a", False)) and bool(_get_input(node, "b", False))}
        elif op == "or":
            outputs[nid] = {"out": bool(_get_input(node, "a", False)) or bool(_get_input(node, "b", False))}
        elif op == "not":
            outputs[nid] = {"out": not bool(_get_input(node, "a", False))}
        elif op == "compare":
            a = _ensure_finite_float(_get_input(node, "a", 0.0), nid)
            b = _ensure_finite_float(_get_input(node, "b", 0.0), nid)
            cmp_op = str(params.get("op", "gt"))
            if cmp_op == "eq":
                res_b = abs(a - b) <= 1e-9
            elif cmp_op == "ne":
                res_b = abs(a - b) > 1e-9
            elif cmp_op == "lt":
                res_b = a < b
            elif cmp_op == "lte":
                res_b = a <= b
            elif cmp_op == "gte":
                res_b = a >= b
            else:
                res_b = a > b
            outputs[nid] = {"out": res_b}
        elif op == "conditional":
            cond = bool(_get_input(node, "cond", False))
            t_val = _ensure_finite_float(_get_input(node, "if_true", 1.0), nid)
            f_val = _ensure_finite_float(_get_input(node, "if_false", 0.0), nid)
            outputs[nid] = {"out": t_val if cond else f_val}
        elif op == "threshold":
            v = _ensure_finite_float(_get_input(node, "value", 0.0), nid)
            thr = _ensure_finite_float(params.get("threshold", 0.8), nid)
            inc = bool(params.get("inclusive", True))
            outputs[nid] = {"out": (v >= thr) if inc else (v > thr)}
        elif op == "simulation_time":
            outputs[nid] = {"out": _ensure_finite_float(eval_ctx.sim_time_sec, nid)}
        elif op == "delay":
            sig = _ensure_finite_float(_get_input(node, "signal", 0.0), nid)
            delay_sec = max(0.0, _ensure_finite_float(params.get("delay_sec", 5.0), nid))
            hist = eval_ctx.history.get(nid, [])
            target_t = eval_ctx.sim_time_sec - delay_sec
            delayed = sig if delay_sec <= 0.0 else 0.0
            for ht, hv in hist:
                if ht <= target_t + 1e-9:
                    delayed = hv
                else:
                    break
            outputs[nid] = {"out": _ensure_finite_float(delayed, nid)}
        elif op == "periodic_signal":
            period = max(1e-6, _ensure_finite_float(params.get("period_sec", 30.0), nid))
            amp = _ensure_finite_float(params.get("amplitude", 1.0), nid)
            bias = _ensure_finite_float(params.get("bias", 0.0), nid)
            waveform = str(params.get("waveform", "sine"))
            frac = (eval_ctx.sim_time_sec % period) / period
            if waveform == "square":
                wave = 1.0 if frac < 0.5 else -1.0
            elif waveform == "triangle":
                wave = 4.0 * abs(frac - 0.5) - 1.0
            else:
                wave = math.sin(2.0 * math.pi * frac)
            outputs[nid] = {"out": _ensure_finite_float(bias + amp * wave, nid)}
        elif op == "time_window":
            start = _ensure_finite_float(params.get("start_sec", 15.0), nid)
            end = _ensure_finite_float(params.get("end_sec", 75.0), nid)
            inside = start <= eval_ctx.sim_time_sec <= end
            in_val = _ensure_finite_float(params.get("inside_value", 1.0), nid)
            out_val = _ensure_finite_float(params.get("outside_value", 0.0), nid)
            outputs[nid] = {"active": inside, "value": in_val if inside else out_val}
        elif op in ("uniform_distribution", "normal_distribution", "poisson_distribution", "bernoulli_distribution"):
            node_seed = int(params.get("seed", eval_ctx.seed))
            rng = DeterministicPRNG(derive_seed(eval_ctx.seed ^ node_seed, graph.id, nid, int(round(eval_ctx.sim_time_sec * 100))))
            if op == "uniform_distribution":
                outputs[nid] = {"out": rng.uniform(float(params.get("low", 0.0)), float(params.get("high", 1.0)))}
            elif op == "normal_distribution":
                outputs[nid] = {"out": rng.normal(float(params.get("mean", 0.0)), float(params.get("std", 1.0)))}
            elif op == "poisson_distribution":
                outputs[nid] = {"out": float(rng.poisson(float(params.get("lambda", 10.0))))}
            else:
                outputs[nid] = {"out": rng.bernoulli(float(params.get("p", 0.5)))}
        elif op == "noise_source":
            spec_data = dict(params)
            spec_data.setdefault("seed", eval_ctx.seed)
            spec_data.setdefault("stream_key", f"{graph.id}_{nid}")
            noise_spec = NoiseGeneratorSpec.model_validate(spec_data)
            outputs[nid] = {"out": sample_noise_value(noise_spec, eval_ctx.sim_time_sec, entity_key=nid)}
        elif op == "component_state":
            cid = str(params.get("component_id", ""))
            st = eval_ctx.component_states.get(cid, {})
            avail = str(st.get("availability", "operational"))
            is_avail = avail not in ("unavailable", "failed")
            score = 1.0 if avail == "operational" else (0.5 if avail in ("degraded", "recovering") else 0.0)
            outputs[nid] = {"is_available": is_avail, "health_score": score}
        elif op == "actor_population":
            aid = str(params.get("actor_id", "default"))
            pop = eval_ctx.actor_populations.get(aid, sum(eval_ctx.actor_populations.values()))
            outputs[nid] = {"out": _ensure_finite_float(pop, nid)}
        elif op in ("request_rate", "resource_utilization", "connection_latency", "error_rate", "failure_probability"):
            cid = str(params.get("component_id", ""))
            st = eval_ctx.component_states.get(cid, {})
            key_map = {
                "request_rate": "request_rate_rps",
                "resource_utilization": "cpu_utilization" if params.get("resource", "cpu") == "cpu" else f"{params.get('resource')}_utilization",
                "connection_latency": "latency_ms",
                "error_rate": "error_rate",
                "failure_probability": "failure_probability",
            }
            val = st.get(key_map[op], 0.0)
            outputs[nid] = {"out": _ensure_finite_float(val, nid)}
        else:
            raise AstEvaluationError(f"Unsupported operator type '{op}'.")

    out_nid = graph.output_node_id or (validation.topological_order[-1] if validation.topological_order else None)
    out_val: float | bool | None = None
    if out_nid and out_nid in outputs:
        node_out = outputs[out_nid]
        if graph.output_port in node_out:
            out_val = node_out[graph.output_port]
        elif node_out:
            out_val = next(iter(node_out.values()))

    return OperatorEvalResult(output_value=out_val, node_outputs=outputs, validation=validation)


def lower_operator_graph_to_ast_expr(graph: OperatorGraph) -> ValueExpr | ConditionExpr | None:
    """Lower a Rule-IR-compatible OperatorGraph into existing InfraTwin `ast_dsl` ValueExpr or ConditionExpr."""
    validation = validate_operator_graph(graph)
    if not validation.valid or not validation.rule_ir_compatible or not validation.topological_order:
        return None

    nodes_by_id = {n.id: n for n in graph.nodes}
    in_edges = {(e.target_node, e.target_port): e for e in graph.edges}
    target_nid = graph.output_node_id or validation.topological_order[-1]

    def _to_val(nid: str) -> ValueExpr:
        node = nodes_by_id[nid]
        op = node.op_type
        if op == "constant":
            return LiteralScalarExpr(value=Decimal(str(node.params.get("value", 0.0))))
        if op == "simulation_time":
            return FieldRefExpr(path="event.occurred_at_ms")
        if op in ("add", "subtract", "multiply", "divide", "min", "max"):
            op_map = {"add": "add", "subtract": "sub", "multiply": "mul", "divide": "div", "min": "min", "max": "max"}
            ea = in_edges.get((nid, "a"))
            eb = in_edges.get((nid, "b"))
            left = _to_val(ea.source_node) if ea else LiteralScalarExpr(value=Decimal(str(node.params.get("a", 0))))
            right = _to_val(eb.source_node) if eb else LiteralScalarExpr(value=Decimal(str(node.params.get("b", 0))))
            return ArithBinaryExpr(op=op_map[op], left=left, right=right)  # type: ignore[arg-type]
        if op == "clamp":
            ev = in_edges.get((nid, "value"))
            em = in_edges.get((nid, "min"))
            ex = in_edges.get((nid, "max"))
            return ClampExpr(
                value=_to_val(ev.source_node) if ev else LiteralScalarExpr(value=Decimal("0")),
                min_value=_to_val(em.source_node) if em else LiteralScalarExpr(value=Decimal(str(node.params.get("min", 0)))),
                max_value=_to_val(ex.source_node) if ex else LiteralScalarExpr(value=Decimal(str(node.params.get("max", 1)))),
            )
        if op == "linear":
            ex = in_edges.get((nid, "x"))
            x_expr = _to_val(ex.source_node) if ex else LiteralScalarExpr(value=Decimal("0"))
            slope = LiteralScalarExpr(value=Decimal(str(node.params.get("slope", 1))))
            intercept = LiteralScalarExpr(value=Decimal(str(node.params.get("intercept", 0))))
            return ArithBinaryExpr(op="add", left=ArithBinaryExpr(op="mul", left=slope, right=x_expr), right=intercept)
        return FieldRefExpr(path="context.sim_metric")

    def _to_cond(nid: str) -> ConditionExpr:
        node = nodes_by_id[nid]
        op = node.op_type
        if op == "and":
            ea, eb = in_edges.get((nid, "a")), in_edges.get((nid, "b"))
            return AllCondition(children=(_to_cond(ea.source_node), _to_cond(eb.source_node)))  # type: ignore[union-attr]
        if op == "or":
            ea, eb = in_edges.get((nid, "a")), in_edges.get((nid, "b"))
            return AnyCondition(children=(_to_cond(ea.source_node), _to_cond(eb.source_node)))  # type: ignore[union-attr]
        if op == "not":
            ea = in_edges.get((nid, "a"))
            return NotCondition(child=_to_cond(ea.source_node))  # type: ignore[union-attr]
        if op == "compare":
            ea, eb = in_edges.get((nid, "a")), in_edges.get((nid, "b"))
            cmp_op = str(node.params.get("op", "gt"))
            return CompareCondition(
                op=cmp_op,  # type: ignore[arg-type]
                left=_to_val(ea.source_node) if ea else LiteralScalarExpr(value=Decimal("0")),
                right=_to_val(eb.source_node) if eb else LiteralScalarExpr(value=Decimal("0")),
            )
        if op == "threshold":
            ev = in_edges.get((nid, "value"))
            thr = LiteralScalarExpr(value=Decimal(str(node.params.get("threshold", 0.8))))
            return CompareCondition(
                op="gte" if node.params.get("inclusive", True) else "gt",
                left=_to_val(ev.source_node) if ev else LiteralScalarExpr(value=Decimal("0")),
                right=thr,
            )
        raise AstValidationError(f"Operator '{op}' cannot be lowered as ConditionExpr.")

    root_def = OPERATOR_CATALOG[nodes_by_id[target_nid].op_type]
    if root_def.outputs and root_def.outputs[0].port_type == "boolean":
        return _to_cond(target_nid)
    return _to_val(target_nid)
