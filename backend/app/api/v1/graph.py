"""Graph projection & dependency impact query endpoints (with SEC-01 RBAC enforcement)."""
import logging
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.v1.helpers import found
from app.core.auth import Actor, get_current_actor, require_twin_permission
from app.domain.repository import read_model
from app.domain.validation import InvalidModel, compute_impact_from_model
from app.persistence.db import get_db
from app.persistence.models import Twin

log = logging.getLogger("infratwin.graph")
router = APIRouter(prefix="/api/v1", tags=["graph"])


@router.get("/twins/{twin_id}/graph")
def get_projected_graph(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_twin_permission(db, actor, twin_id, "graph:read")
    t = found(db, Twin, twin_id, lock=True)
    if t.graph_revision != t.revision:
        raise HTTPException(
            status_code=409,
            detail=f"Graf zależności oczekuje na aktualizację do rewizji {t.revision}.",
        )
    try:
        from app.persistence.neo4j_graph import StaleProjectionError, read_graph
        result = read_graph(twin_id, expected_revision=t.revision)
    except StaleProjectionError as exc:
        raise HTTPException(
            status_code=409,
            detail=f"Graf zależności w Neo4j jest nieaktualny dla rewizji {t.revision}: {exc}",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503, detail="Graf zależności jest chwilowo niedostępny."
        ) from exc
    return {"revision": t.graph_revision, **result}


@router.get("/twins/{twin_id}/components/{component_id}/impact")
def get_component_impact(
    twin_id: str,
    component_id: str,
    max_depth: int = Query(default=6, ge=1, le=10),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return upstream blast radius & downstream dependencies (prefers synced Neo4j, falls back to PostgreSQL)."""
    t, _ = require_twin_permission(db, actor, twin_id, "graph:read")
    model = read_model(db, twin_id)
    if not any(c.id == component_id for c in model.components):
        raise HTTPException(status_code=404, detail="Component not found")

    projection_stale = t.graph_revision != t.revision
    if not projection_stale:
        try:
            from app.persistence.neo4j_graph import query_component_impact
            res = query_component_impact(twin_id, component_id, max_depth=max_depth)
            return {"projection_stale": False, **res}
        except Exception as exc:
            log.debug("Neo4j impact query failed for twin=%s; falling back to PostgreSQL: %s", twin_id, exc)

    try:
        pg_res = compute_impact_from_model(model, component_id, max_depth=max_depth)
        return {"projection_stale": projection_stale, **pg_res}
    except InvalidModel as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
