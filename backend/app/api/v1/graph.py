"""Graph projection & dependency impact query endpoints (with SEC-01 RBAC enforcement & ADR-012 engine)."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.v1.helpers import found
from app.core.auth import Actor, get_current_actor, require_twin_permission
from app.core.config import get_graph_engine
from app.domain.graph_engine import (
    GraphBackendUnavailableError,
    GraphProjectionPendingError,
    get_graph_engine_adapter,
)
from app.domain.validation import InvalidModel
from app.persistence.db import get_db
from app.persistence.models import Twin

router = APIRouter(prefix="/api/v1", tags=["graph"])


@router.get("/twins/{twin_id}/graph")
def get_projected_graph(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    t, _ = require_twin_permission(db, actor, twin_id, "graph:read")
    if get_graph_engine() == "neo4j":
        t = found(db, Twin, twin_id, lock=True)
    adapter = get_graph_engine_adapter()
    try:
        return adapter.read_graph(db, t)
    except GraphProjectionPendingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except GraphBackendUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/twins/{twin_id}/components/{component_id}/impact")
def get_component_impact(
    twin_id: str,
    component_id: str,
    max_depth: int = Query(default=6, ge=1, le=10),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return upstream blast radius & downstream dependencies via active GraphEngine (ADR-012)."""
    t, _ = require_twin_permission(db, actor, twin_id, "graph:read")
    adapter = get_graph_engine_adapter()
    try:
        return adapter.query_component_impact(db, t, component_id, max_depth=max_depth)
    except InvalidModel as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
