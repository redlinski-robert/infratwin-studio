"""Aggregated v1 API router."""
from fastapi import APIRouter
from app.api.v1 import (
    access,
    ai,
    analysis,
    behavioral,
    case_studies,
    discovery,
    domain_model,
    events,
    graph,
    health,
    hierarchy,
    iac,
    manuals,
    misconfigurations,
    models,
    playground,
    registry,
    security,
    settings,
    simulation_events,
    simulations,
    templates,
    views,
    vulnerabilities,
    workspaces,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(access.router)
api_router.include_router(events.router)
api_router.include_router(hierarchy.router)
api_router.include_router(domain_model.router)
api_router.include_router(views.router)
api_router.include_router(workspaces.router)
api_router.include_router(settings.router)
api_router.include_router(registry.router)
api_router.include_router(models.router)
api_router.include_router(analysis.router)
api_router.include_router(graph.router)
api_router.include_router(templates.router)
api_router.include_router(case_studies.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(misconfigurations.router)
api_router.include_router(manuals.router)
api_router.include_router(simulations.router)
api_router.include_router(simulations.project_router)
api_router.include_router(behavioral.router)
api_router.include_router(simulation_events.router)
api_router.include_router(playground.router)
api_router.include_router(iac.router)
api_router.include_router(discovery.router)
api_router.include_router(ai.router)
api_router.include_router(security.router)
