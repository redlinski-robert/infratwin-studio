"""REST API endpoints for InfraTwin Studio Experimental Simulation Playground (DO NOT MERGE).

Strictly in-memory synthetic simulation endpoints:
- Never mutates PostgreSQL models, snapshots, or Neo4j graph state.
- Never generates real network traffic or executes user-supplied code.
- Enforces strict Pydantic v2 validation and server-side resource limits.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field

from app.core.auth import Actor, get_current_actor
from app.domain.base_schemas import FrozenStrictModel
from app.domain.schemas import Model
from app.domain.sim_engine.ast_dsl import SimEngineError
from app.domain.sim_engine.playground.actors import (
    MAX_ACTOR_POPULATION,
    MAX_AGENT_BASED_POPULATION,
    get_actor_profile_presets,
)
from app.domain.sim_engine.playground.engine import (
    HEATMAP_METRIC_CATALOG,
    PlaygroundSimulationRequest,
    RetryStormParams,
    build_retry_storm_model,
    run_playground_simulation,
    run_retry_storm_experiment,
)
from app.domain.sim_engine.playground.modifiers import (
    SCULPT_TOOL_CATALOG,
    SculptOperationRequest,
    preview_sculpt_brush,
)
from app.domain.sim_engine.playground.operators import (
    MAX_OPERATORS,
    OperatorEvalContext,
    OperatorGraph,
    evaluate_operator_graph,
    get_operator_catalog,
    lower_operator_graph_to_ast_expr,
    validate_operator_graph,
)
from app.domain.sim_engine.playground.prng import (
    NOISE_CATALOG,
    NoiseGeneratorSpec,
    sample_noise_series,
)

router = APIRouter(prefix="/api/v1/playground", tags=["simulation-playground-experimental"])


class NoisePreviewRequest(FrozenStrictModel):
    spec: NoiseGeneratorSpec
    steps: int = Field(default=60, ge=1, le=1000)
    dt: float = Field(default=1.0, gt=0.0, le=60.0)
    entity_key: str = Field(default="preview", min_length=1, max_length=64)


class OperatorEvaluateRequest(FrozenStrictModel):
    graph: OperatorGraph
    context: OperatorEvalContext = Field(default_factory=OperatorEvalContext)


class SculptPreviewApiRequest(FrozenStrictModel):
    model: Model
    operation: SculptOperationRequest


@router.get("/catalog")
def get_playground_catalog(_actor: Actor = Depends(get_current_actor)) -> dict[str, Any]:
    """Return catalogs for operators, noise generators, actor presets, sculpt tools, heatmaps, and Retry Storm defaults."""
    default_params = RetryStormParams()
    return {
        "banner": "EXPERIMENTAL – SIMULATION PLAYGROUND – DO NOT MERGE",
        "limits": {
            "max_actor_population": MAX_ACTOR_POPULATION,
            "max_agent_based_population": MAX_AGENT_BASED_POPULATION,
            "max_operators": MAX_OPERATORS,
        },
        "operators": get_operator_catalog(),
        "noise_generators": list(NOISE_CATALOG),
        "actor_presets": get_actor_profile_presets(),
        "sculpt_tools": list(SCULPT_TOOL_CATALOG),
        "heatmap_metrics": list(HEATMAP_METRIC_CATALOG),
        "retry_storm_defaults": default_params.model_dump(mode="json"),
        "retry_storm_model": build_retry_storm_model(default_params).model_dump(mode="json"),
    }


@router.post("/noise/preview")
def preview_noise(
    body: NoisePreviewRequest,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    try:
        series = sample_noise_series(body.spec, body.steps, dt=body.dt, entity_key=body.entity_key)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "kind": body.spec.kind.value,
        "mode": body.spec.mode.value,
        "seed": body.spec.seed,
        "values": series,
        "min": min(series) if series else 0.0,
        "max": max(series) if series else 0.0,
    }


@router.post("/operators/validate")
def validate_operators_endpoint(
    graph: OperatorGraph,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    res = validate_operator_graph(graph)
    lowered = None
    if res.valid and res.rule_ir_compatible:
        try:
            ast_expr = lower_operator_graph_to_ast_expr(graph)
            if ast_expr is not None:
                lowered = ast_expr.model_dump(mode="json")
        except SimEngineError:
            lowered = None
    return {
        **res.model_dump(mode="json"),
        "lowered_ast_dsl": lowered,
    }


@router.post("/operators/evaluate")
def evaluate_operators_endpoint(
    body: OperatorEvaluateRequest,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    try:
        res = evaluate_operator_graph(body.graph, body.context)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/sculpt/preview")
def preview_sculpt_endpoint(
    body: SculptPreviewApiRequest,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    try:
        res = preview_sculpt_brush(body.model, body.operation)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/simulate")
def simulate_playground_endpoint(
    body: PlaygroundSimulationRequest,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    try:
        res = run_playground_simulation(body)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/experiments/retry-storm")
def run_retry_storm_endpoint(
    params: RetryStormParams | None = None,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    try:
        res = run_retry_storm_experiment(params or RetryStormParams())
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/scenarios/validate")
def validate_scenario_endpoint(
    body: PlaygroundSimulationRequest,
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Validate a saved/imported Playground scenario payload without executing it."""
    return {
        "valid": True,
        "scenario_id": body.scenario_id,
        "scenario_name": body.scenario_name,
        "components": len(body.model.components),
        "relationships": len(body.model.relationships),
        "modifiers": len(body.modifiers),
        "actors": len(body.actors),
        "operators": len(body.operators),
    }
