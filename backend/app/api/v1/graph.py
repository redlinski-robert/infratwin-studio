"""Graph projection, dependency impact, and P07 historical revision query endpoints (SEC-01 RBAC & ADR-012)."""
import logging
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.v1.helpers import found
from app.core.auth import Actor, get_current_actor, require_twin_permission
from app.core.config import get_graph_engine
from app.domain.graph_engine import (
    GraphBackendUnavailableError,
    GraphHistoricalRevisionUnsupportedError,
    GraphProjectionPendingError,
    get_graph_engine_adapter,
)
from app.domain.graph_revisions import (
    GraphRevisionIntegrityError,
    GraphRevisionNotFoundError,
    get_deltas_since,
    list_graph_revisions,
    reconstruct_model_at_revision,
    revision_row_view,
)
from app.domain.validation import InvalidModel
from app.persistence.db import get_db
from app.persistence.models import Twin

log = logging.getLogger("infratwin.graph")
router = APIRouter(prefix="/api/v1", tags=["graph"])

_INTEGRITY_ERROR_DETAIL = "Błąd integralności historii rewizji grafu."


@router.get("/twins/{twin_id}/graph")
def get_projected_graph(
    twin_id: str,
    revision: int | None = Query(default=None, ge=0),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    t, _ = require_twin_permission(db, actor, twin_id, "graph:read")
    if get_graph_engine() == "neo4j" and (revision is None or revision == t.revision):
        t = found(db, Twin, twin_id, lock=True)
    adapter = get_graph_engine_adapter()
    try:
        return adapter.read_graph(db, t, revision=revision)
    except GraphRevisionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except GraphHistoricalRevisionUnsupportedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except GraphProjectionPendingError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except GraphBackendUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except GraphRevisionIntegrityError as exc:
        log.error("Graph revision integrity failure on /graph twin=%s rev=%s: %s", twin_id, revision, exc)
        raise HTTPException(status_code=500, detail=_INTEGRITY_ERROR_DETAIL) from exc


@router.get("/twins/{twin_id}/components/{component_id}/impact")
def get_component_impact(
    twin_id: str,
    component_id: str,
    max_depth: int = Query(default=6, ge=1, le=10),
    revision: int | None = Query(default=None, ge=0),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return upstream blast radius & downstream dependencies via active GraphEngine (ADR-012)."""
    t, _ = require_twin_permission(db, actor, twin_id, "graph:read")
    adapter = get_graph_engine_adapter()
    try:
        return adapter.query_component_impact(
            db, t, component_id, max_depth=max_depth, revision=revision
        )
    except (InvalidModel, GraphRevisionNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except GraphHistoricalRevisionUnsupportedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except GraphRevisionIntegrityError as exc:
        log.error(
            "Graph revision integrity failure on /impact twin=%s comp=%s rev=%s: %s",
            twin_id,
            component_id,
            revision,
            exc,
        )
        raise HTTPException(status_code=500, detail=_INTEGRITY_ERROR_DETAIL) from exc


@router.get("/twins/{twin_id}/revisions")
def get_twin_revisions(
    twin_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """List P07 compressed Checkpoint + Delta revision history metadata for a twin (ADR-012 Stage 2)."""
    require_twin_permission(db, actor, twin_id, "graph:read")
    return list_graph_revisions(db, twin_id, limit=limit, offset=offset)


@router.get("/twins/{twin_id}/revisions/deltas")
def get_twin_revision_deltas(
    twin_id: str,
    since_revision: int = Query(ge=0),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return incremental P07 deltas after `since_revision` (detects gaps/checkpoint boundaries for resync)."""
    require_twin_permission(db, actor, twin_id, "graph:read")
    try:
        return get_deltas_since(db, twin_id, since_revision)
    except GraphRevisionIntegrityError as exc:
        log.error(
            "Graph revision integrity failure on /revisions/deltas twin=%s since=%s: %s",
            twin_id,
            since_revision,
            exc,
        )
        raise HTTPException(status_code=500, detail=_INTEGRITY_ERROR_DETAIL) from exc


@router.get("/twins/{twin_id}/revisions/{revision}")
def get_twin_revision_model(
    twin_id: str,
    revision: int,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Reconstruct and return the verified canonical model at historical `revision` (ADR-012 Stage 2)."""
    if revision < 0:
        raise HTTPException(status_code=422, detail="revision must be >= 0")
    require_twin_permission(db, actor, twin_id, "graph:read")
    try:
        model, row = reconstruct_model_at_revision(db, twin_id, revision, verify_hash=True)
    except GraphRevisionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except GraphRevisionIntegrityError as exc:
        log.error(
            "Graph revision integrity failure on /revisions/%s twin=%s: %s",
            revision,
            twin_id,
            exc,
        )
        raise HTTPException(status_code=500, detail=_INTEGRITY_ERROR_DETAIL) from exc
    return {
        **revision_row_view(row),
        "model": model.model_dump(),
    }
