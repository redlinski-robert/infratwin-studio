"""REST API endpoints for InfraTwin Studio Experimental Simulation Playground (DO NOT MERGE).

Strictly in-memory synthetic simulation endpoints:
- Never mutates PostgreSQL models, snapshots, or graph revision state.
- Never generates real network traffic or executes user-supplied code.
- Enforces strict Pydantic v2 validation and server-side resource limits.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field
from sqlalchemy.orm import Session

from app.core.auth import Actor, get_current_actor, require_any_project_permission
from app.persistence.db import get_db
from app.domain.base_schemas import FrozenStrictModel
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
from app.domain.sim_engine.playground.behavior import (
    ActorPopulationV2,
    compute_radar_spectrum,
    default_behavior_dimensions,
)
from app.domain.sim_engine.playground.engine_v2 import (
    HEATMAP_V2_METRIC_CATALOG,
    PlaygroundScenarioV2,
    build_adaptive_actor_experiment,
    build_fault_isolation_experiment,
    run_playground_v2,
)
from app.domain.sim_engine.playground.functions import (
    BlueprintEvalContext,
    BlueprintGraphSpec,
    CurveSpec,
    CustomExpressionSpec,
    FunctionDefinition,
    NamedNoiseSource,
    compile_function_definition,
    evaluate_blueprint_plan,
    evaluate_custom_function_with_tests,
    get_blueprint_operator_catalog,
    sample_curve_series,
    summarize_noise_source,
    validate_blueprint_graph,
)
from app.domain.sim_engine.playground.timeline import (
    PROPERTY_SEMANTICS,
)

router = APIRouter(
    prefix="/api/v1/playground",
    tags=["simulation-playground-experimental"],
    deprecated=True,
)

MAX_PLAYGROUND_SEED = 2**62


class NoisePreviewRequest(FrozenStrictModel):
    spec: NoiseGeneratorSpec
    steps: int = Field(default=60, ge=1, le=1000)
    dt: float = Field(default=1.0, gt=0.0, le=60.0)
    entity_key: str = Field(default="preview", min_length=1, max_length=64)


class OperatorEvaluateRequest(FrozenStrictModel):
    graph: OperatorGraph
    context: OperatorEvalContext = Field(default_factory=OperatorEvalContext)


@router.get("/catalog")
def get_playground_catalog(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Return catalogs for operators, noise generators, actor presets, heatmaps, and Retry Storm defaults."""
    require_any_project_permission(db, actor, "security:read", resource_type="playground", resource_id="catalog")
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
        "heatmap_metrics": list(HEATMAP_METRIC_CATALOG),
        "retry_storm_defaults": default_params.model_dump(mode="json"),
        "retry_storm_model": build_retry_storm_model(default_params).model_dump(mode="json"),
    }


@router.post("/noise/preview")
def preview_noise(
    body: NoisePreviewRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(db, actor, "security:read", resource_type="playground", resource_id="noise_preview")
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
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:read", resource_type="playground", resource_id="operators_validate"
    )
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
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="operators_evaluate"
    )
    try:
        res = evaluate_operator_graph(body.graph, body.context)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/simulate")
def simulate_playground_endpoint(
    body: PlaygroundSimulationRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(db, actor, "security:simulate", resource_type="playground", resource_id="simulate")
    db.close()
    try:
        res = run_playground_simulation(body)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/experiments/retry-storm")
def run_retry_storm_endpoint(
    params: RetryStormParams | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="retry_storm"
    )
    db.close()
    try:
        res = run_retry_storm_experiment(params or RetryStormParams())
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return res.model_dump(mode="json")


@router.post("/scenarios/validate")
def validate_scenario_endpoint(
    body: PlaygroundSimulationRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Validate a saved/imported Playground scenario payload without executing it."""
    require_any_project_permission(
        db, actor, "security:read", resource_type="playground", resource_id="scenarios_validate"
    )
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


# ---------------------------------------------------------------------------
# Simulation Playground V2 REST Endpoints
# ---------------------------------------------------------------------------


class FunctionEvaluateV2Request(FrozenStrictModel):
    spec: CustomExpressionSpec
    seed: int = Field(default=42, ge=0, le=MAX_PLAYGROUND_SEED)
    sample_arg: str | None = None
    sample_min: float = 0.0
    sample_max: float = 120.0
    sample_steps: int = Field(default=61, ge=2, le=400)


class CurveEvaluateV2Request(FrozenStrictModel):
    curve: CurveSpec
    t_min: float = 0.0
    t_max: float = 120.0
    steps: int = Field(default=121, ge=2, le=500)


class BlueprintEvaluateV2Request(FrozenStrictModel):
    blueprint: BlueprintGraphSpec
    context: BlueprintEvalContext = Field(default_factory=BlueprintEvalContext)
    custom_functions: tuple[CustomExpressionSpec, ...] = ()
    curves: tuple[CurveSpec, ...] = ()
    noise_library: tuple[NamedNoiseSource, ...] = ()


class NoiseSourcePreviewV2Request(FrozenStrictModel):
    source: NamedNoiseSource
    steps: int = Field(default=120, ge=2, le=1000)
    consumer_id: str = Field(default="preview", max_length=64)


class RadarPreviewV2Request(FrozenStrictModel):
    population: ActorPopulationV2
    seed: int = Field(default=42, ge=0, le=MAX_PLAYGROUND_SEED)


@router.get("/v2/catalog")
def get_playground_v2_catalog(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Return V2 catalogs: Blueprint operators, behavior dimensions, property semantics, Heatmap V2, and Experiments A & B."""
    require_any_project_permission(db, actor, "security:read", resource_type="playground", resource_id="v2_catalog")
    exp_a = build_adaptive_actor_experiment()
    exp_b = build_fault_isolation_experiment()
    return {
        "banner": "EXPERIMENTAL – SIMULATION PLAYGROUND V2 – DO NOT MERGE",
        "blueprint_operators": get_blueprint_operator_catalog(),
        "behavior_dimensions": [d.model_dump(mode="json") for d in default_behavior_dimensions()],
        "property_semantics": PROPERTY_SEMANTICS,
        "heatmap_v2_metrics": list(HEATMAP_V2_METRIC_CATALOG),
        "experiment_a": exp_a.model_dump(mode="json"),
        "experiment_b": exp_b.model_dump(mode="json"),
    }


@router.post("/v2/functions/evaluate")
def evaluate_custom_function_v2(
    body: FunctionEvaluateV2Request,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="v2_functions_evaluate"
    )
    try:
        return evaluate_custom_function_with_tests(
            body.spec,
            seed=body.seed,
            sample_arg=body.sample_arg,
            sample_min=body.sample_min,
            sample_max=body.sample_max,
            sample_steps=body.sample_steps,
        )
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/v2/curves/evaluate")
def evaluate_curve_v2(
    body: CurveEvaluateV2Request,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:read", resource_type="playground", resource_id="v2_curves_evaluate"
    )
    try:
        return {
            "curve_id": body.curve.id,
            "series": sample_curve_series(body.curve, body.t_min, body.t_max, body.steps),
        }
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/v2/blueprints/validate")
def validate_blueprint_v2(
    blueprint: BlueprintGraphSpec,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:read", resource_type="playground", resource_id="v2_blueprints_validate"
    )
    return validate_blueprint_graph(blueprint).model_dump(mode="json")


@router.post("/v2/blueprints/evaluate")
def evaluate_blueprint_v2(
    body: BlueprintEvaluateV2Request,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="v2_blueprints_evaluate"
    )
    try:
        fn_map = {f.id: f for f in body.custom_functions}
        curve_map = {c.id: c for c in body.curves}
        noise_map = {n.id: n for n in body.noise_library}
        plan = compile_function_definition(
            FunctionDefinition(
                id=body.blueprint.id,
                name=body.blueprint.name,
                version=body.blueprint.version,
                kind="blueprint",
                blueprint_spec=body.blueprint,
            ),
            custom_functions=fn_map,
        )
        return evaluate_blueprint_plan(
            plan,
            body.context,
            noise_library=noise_map,
            curve_library=curve_map,
            custom_functions=fn_map,
        )
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/v2/noise/library/preview")
def preview_noise_source_v2(
    body: NoiseSourcePreviewV2Request,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:read", resource_type="playground", resource_id="v2_noise_preview"
    )
    try:
        return summarize_noise_source(body.source, steps=body.steps, consumer_id=body.consumer_id)
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/v2/radar/preview")
def preview_radar_v2(
    body: RadarPreviewV2Request,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:read", resource_type="playground", resource_id="v2_radar_preview"
    )
    return compute_radar_spectrum(body.population, seed=body.seed)


@router.post("/v2/simulate")
def simulate_playground_v2_endpoint(
    body: PlaygroundScenarioV2,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="v2_simulate"
    )
    db.close()
    try:
        return run_playground_v2(body).model_dump(mode="json")
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/v2/experiments/adaptive-actors")
def run_adaptive_actors_experiment_endpoint(
    seed: int = Query(default=42, ge=0, le=MAX_PLAYGROUND_SEED),
    duration_sec: int = Query(default=120, ge=10, le=600),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="v2_adaptive_actors"
    )
    db.close()
    try:
        scenario = build_adaptive_actor_experiment(seed=seed, duration_sec=duration_sec)
        return {
            "scenario": scenario.model_dump(mode="json"),
            "result": run_playground_v2(scenario).model_dump(mode="json"),
        }
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/v2/experiments/fault-isolation")
def run_fault_isolation_experiment_endpoint(
    seed: int = Query(default=42, ge=0, le=MAX_PLAYGROUND_SEED),
    duration_sec: int = Query(default=120, ge=10, le=600),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_any_project_permission(
        db, actor, "security:simulate", resource_type="playground", resource_id="v2_fault_isolation"
    )
    db.close()
    try:
        scenario = build_fault_isolation_experiment(seed=seed, duration_sec=duration_sec)
        return {
            "scenario": scenario.model_dump(mode="json"),
            "result": run_playground_v2(scenario).model_dump(mode="json"),
        }
    except SimEngineError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
