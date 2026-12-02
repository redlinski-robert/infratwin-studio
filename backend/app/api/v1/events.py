"""LOG-03 (INFRA-29): Event Explorer REST API router (technical, security, audit tabs, timeline, safe export)."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.core.auth import Actor, get_current_actor
from app.domain.event_explorer import (
    DEFAULT_CORRELATION_LIMIT,
    DEFAULT_EXPORT_LIMIT,
    DEFAULT_PAGE_LIMIT,
    EventSortOrder,
    EventTab,
    ExportFormat,
    InvalidEventQueryError,
    MAX_CORRELATION_LIMIT,
    MAX_EXPORT_LIMIT,
    MAX_PAGE_LIMIT,
    export_events,
    get_actor_tab_capabilities,
    get_correlation_timeline,
    get_event_detail_by_id,
    query_event_explorer,
)
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1", tags=["events"])


@router.get("/events/meta")
def get_event_explorer_meta(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return actor's accessible Event Explorer tabs, levels, categories, and outcomes."""
    return get_actor_tab_capabilities(db, actor)


@router.get("/events")
def list_events(
    tab: EventTab = Query(default="technical"),
    from_time: str | None = Query(default=None, max_length=64),
    to_time: str | None = Query(default=None, max_length=64),
    level: str | None = Query(default=None, max_length=16),
    category: str | None = Query(default=None, max_length=32),
    outcome: str | None = Query(default=None, max_length=20),
    action: str | None = Query(default=None, max_length=80),
    actor_id: str | None = Query(default=None, max_length=120),
    actor_type: str | None = Query(default=None, max_length=24),
    project_id: str | None = Query(default=None, max_length=36),
    component_id: str | None = Query(default=None, max_length=80),
    snapshot_id: str | None = Query(default=None, max_length=36),
    change_id: str | None = Query(default=None, max_length=80),
    correlation_id: str | None = Query(default=None, max_length=64),
    q: str | None = Query(default=None, max_length=128),
    order: EventSortOrder = Query(default="desc"),
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    cursor: str | None = Query(default=None, max_length=256),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Paginated, RBAC-scoped listing of technical, security, or audit events.

    - Audit tab reads are always audited (with per-page deduplication).
    - Technical tab field visibility: all 6 built-in roles in `ROLE_PERMISSIONS` currently include
      `security:read` for their assigned projects; any custom/future role holding `project:read`
      without `security:read` automatically receives narrowed technical fields and restricted filters.
    """
    try:
        return query_event_explorer(
            db,
            actor,
            tab=tab,
            from_time=from_time,
            to_time=to_time,
            level=level,
            category=category,
            outcome=outcome,
            action=action,
            actor_id=actor_id,
            actor_type=actor_type,
            project_id=project_id,
            component_id=component_id,
            snapshot_id=snapshot_id,
            change_id=change_id,
            correlation_id=correlation_id,
            q=q,
            order=order,
            limit=limit,
            cursor=cursor,
        )
    except InvalidEventQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/events/export")
def export_events_endpoint(
    tab: EventTab = Query(default="technical"),
    format: ExportFormat = Query(default="json"),
    from_time: str | None = Query(default=None, max_length=64),
    to_time: str | None = Query(default=None, max_length=64),
    level: str | None = Query(default=None, max_length=16),
    category: str | None = Query(default=None, max_length=32),
    outcome: str | None = Query(default=None, max_length=20),
    action: str | None = Query(default=None, max_length=80),
    actor_id: str | None = Query(default=None, max_length=120),
    actor_type: str | None = Query(default=None, max_length=24),
    project_id: str | None = Query(default=None, max_length=36),
    component_id: str | None = Query(default=None, max_length=80),
    snapshot_id: str | None = Query(default=None, max_length=36),
    change_id: str | None = Query(default=None, max_length=80),
    correlation_id: str | None = Query(default=None, max_length=64),
    q: str | None = Query(default=None, max_length=128),
    order: EventSortOrder = Query(default="desc"),
    limit: int = Query(default=DEFAULT_EXPORT_LIMIT, ge=1, le=MAX_EXPORT_LIMIT),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """RBAC-scoped, secret-redacted JSON or formula-safe CSV export of Event Explorer records."""
    try:
        body, media_type, filename = export_events(
            db,
            actor,
            tab=tab,
            fmt=format,
            from_time=from_time,
            to_time=to_time,
            level=level,
            category=category,
            outcome=outcome,
            action=action,
            actor_id=actor_id,
            actor_type=actor_type,
            project_id=project_id,
            component_id=component_id,
            snapshot_id=snapshot_id,
            change_id=change_id,
            correlation_id=correlation_id,
            q=q,
            order=order,
            limit=limit,
        )
    except InvalidEventQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/events/correlations/{correlation_id}")
def get_correlated_events(
    correlation_id: str,
    limit: int = Query(default=DEFAULT_CORRELATION_LIMIT, ge=1, le=MAX_CORRELATION_LIMIT),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return chronological unified timeline of all accessible technical, security, and audit events for correlation_id."""
    try:
        return get_correlation_timeline(db, actor, correlation_id, limit=limit)
    except InvalidEventQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Fetch full details and JSON payload for a single event_id across accessible stores."""
    try:
        item = get_event_detail_by_id(db, actor, event_id)
    except InvalidEventQueryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if item is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return item


# Explicit re-export for OpenAPI clarity
_EXPORT_FORMATS: tuple[Literal["json", "csv"], ...] = ("json", "csv")
