"""Aggregated v1 API router."""
from fastapi import APIRouter
from app.api.v1 import (
    access,
    ai,
    analysis,
    discovery,
    graph,
    health,
    hierarchy,
    iac,
    manuals,
    misconfigurations,
    models,
    registry,
    security,
    simulations,
    templates,
    vulnerabilities,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(access.router)
api_router.include_router(hierarchy.router)
api_router.include_router(registry.router)
api_router.include_router(models.router)
api_router.include_router(analysis.router)
api_router.include_router(graph.router)
api_router.include_router(templates.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(misconfigurations.router)
api_router.include_router(manuals.router)
api_router.include_router(simulations.router)
api_router.include_router(iac.router)
api_router.include_router(discovery.router)
api_router.include_router(ai.router)
api_router.include_router(security.router)
