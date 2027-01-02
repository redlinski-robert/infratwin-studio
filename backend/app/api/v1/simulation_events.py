"""REST API router for Modular Simulation Events / Disruptions Library.

Mirrors ADR-016 Behavioral Libraries RBAC & scope isolation:
- `builtin`: read-only versioned 6-domain YAML catalog (`view:read`); cloneable into `private`/`project`/`org`.
- `private`: visible & editable strictly by `owner_user_id` (`view:write_personal` — all 6 roles).
- `project`: visible to project members (`view:read`); editable by `view:write_shared`.
- `org`: visible across all projects (`view:read`); editable strictly by `admin:manage`.
"""
from __future__ import annotations

from typing import Any, Callable, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found, integrity_conflict_guard, require_project_access
from app.core.audit import audit_action
from app.core.auth import Actor, get_current_actor, require_admin, require_project_permission
from app.domain.behavioral_libraries import (
    BehavioralConflictError,
    BehavioralLibraryError,
    LibraryCloneRequest,
    LibraryScope,
)
from app.domain.repository import read_model
from app.domain.simulation_events import (
    EventCreate,
    EventDomain,
    EventEvaluateRequest,
    EventKind,
    EventSeverity,
    EventSimulationSupport,
    EventUpdate,
    clone_simulation_event_source,
    create_simulation_event,
    evaluate_event_for_simulation,
    get_builtin_event,
    get_simulation_events_catalog_meta,
    list_simulation_events,
    load_project_signals_and_flows_maps,
    serialize_event_definition,
    update_simulation_event,
)
from app.persistence.db import get_db
from app.persistence.models import EventDefinition, Project, Twin

router = APIRouter(prefix="/api/v1", tags=["simulation-events"])

_T = TypeVar("_T")


def _map_domain_errors(fn: Callable[[], _T]) -> _T:
    try:
        return fn()
    except BehavioralLibraryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except BehavioralConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _require_scope_write(
    db: Session,
    actor: Actor,
    project_id: str,
    scope: str,
) -> None:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="simulation_event")
    if scope == "private":
        perm = "view:write_personal"
    elif scope == "project":
        perm = "view:write_shared"
    elif scope == "org":
        require_admin(db, actor, resource_type="simulation_event", resource_id=project_id)
        return
    else:
        raise HTTPException(status_code=403, detail="Built-in simulation events are read-only; clone them to customize")
    require_project_permission(db, actor, project_id, perm, resource_type="simulation_event")


def _require_scope_transition(
    db: Session,
    actor: Actor,
    project_id: str,
    row: EventDefinition,
    next_scope: str | None,
) -> None:
    _require_scope_write(db, actor, project_id, row.scope)
    if row.scope == "private" and row.owner_user_id != actor.id:
        raise HTTPException(status_code=404, detail="Simulation event definition not found")
    if next_scope is not None and next_scope != row.scope:
        _require_scope_write(db, actor, project_id, next_scope)


def _get_accessible_event_row(
    db: Session,
    event_id: str,
    project_id: str,
    actor: Actor,
) -> EventDefinition:
    row = db.get(EventDefinition, event_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Simulation event definition not found")
    if row.scope == "org":
        return row
    if row.project_id != project_id:
        raise HTTPException(status_code=404, detail="Simulation event definition not found")
    if row.scope == "private" and row.owner_user_id != actor.id:
        raise HTTPException(status_code=404, detail="Simulation event definition not found")
    return row


@router.get("/projects/{project_id}/simulation-events/catalog-meta")
def get_project_simulation_events_meta(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="simulation_event"),
) -> dict[str, Any]:
    """Return 6-domain catalog metadata, YAML digest, and visibility counts."""
    return get_simulation_events_catalog_meta(db, project_id, actor)


@router.get("/projects/{project_id}/simulation-events")
def list_project_simulation_events(
    project_id: str,
    scope: LibraryScope | None = Query(default=None),
    domain: EventDomain | None = Query(default=None),
    event_kind: EventKind | None = Query(default=None),
    severity: EventSeverity | None = Query(default=None),
    simulation_support: EventSimulationSupport | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="simulation_event"),
) -> list[dict[str, Any]]:
    return list_simulation_events(
        db,
        project_id,
        actor,
        scope=scope,
        domain=domain,
        event_kind=event_kind,
        severity=severity,
        simulation_support=simulation_support,
        q=q,
    )


@router.get("/projects/{project_id}/simulation-events/{event_id}")
def get_project_simulation_event(
    project_id: str,
    event_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="simulation_event"),
) -> dict[str, Any]:
    builtin = get_builtin_event(event_id)
    if builtin is not None:
        return builtin
    row = _get_accessible_event_row(db, event_id, project_id, actor)
    return serialize_event_definition(row)


@router.post("/projects/{project_id}/simulation-events", status_code=201)
def create_project_simulation_event(
    project_id: str,
    payload: EventCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, payload.scope)
    with integrity_conflict_guard(db, "Simulation event key already exists in this scope"):
        row = _map_domain_errors(lambda: create_simulation_event(db, project_id, actor, payload))
    audit_action(
        db,
        actor=actor,
        action="simulation_event.create",
        resource_type="simulation_event",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "domain": row.domain, "scope": row.scope},
    )
    commit(db, conflict_detail="Simulation event key already exists in this scope")
    return serialize_event_definition(row)


@router.patch("/projects/{project_id}/simulation-events/{event_id}")
def update_project_simulation_event(
    project_id: str,
    event_id: str,
    payload: EventUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="simulation_event")
    if get_builtin_event(event_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in simulation events are read-only; clone them to customize")
    row = _get_accessible_event_row(db, event_id, project_id, actor)
    _require_scope_transition(db, actor, project_id, row, payload.scope)
    with integrity_conflict_guard(db, "Simulation event key already exists in target scope"):
        updated = _map_domain_errors(lambda: update_simulation_event(db, project_id, actor, row, payload))
    audit_action(
        db,
        actor=actor,
        action="simulation_event.update",
        resource_type="simulation_event",
        resource_id=updated.id,
        project_id=project_id,
        details={"key": updated.key, "domain": updated.domain, "scope": updated.scope, "version": updated.version},
    )
    commit(db, conflict_detail="Simulation event key already exists in target scope")
    return serialize_event_definition(updated)


@router.delete("/projects/{project_id}/simulation-events/{event_id}", status_code=204)
def delete_project_simulation_event(
    project_id: str,
    event_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> Response:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="simulation_event")
    if get_builtin_event(event_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in simulation events cannot be deleted")
    row = _get_accessible_event_row(db, event_id, project_id, actor)
    _require_scope_write(db, actor, project_id, row.scope)
    row_key, row_scope = row.key, row.scope
    db.delete(row)
    audit_action(
        db,
        actor=actor,
        action="simulation_event.delete",
        resource_type="simulation_event",
        resource_id=event_id,
        project_id=project_id,
        details={"key": row_key, "scope": row_scope},
    )
    commit(db)
    return Response(status_code=204)


@router.post("/projects/{project_id}/simulation-events/{event_id}/clone", status_code=201)
def clone_project_simulation_event(
    project_id: str,
    event_id: str,
    req: LibraryCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, req.scope)
    source = get_builtin_event(event_id)
    if source is None:
        row = _get_accessible_event_row(db, event_id, project_id, actor)
        source = serialize_event_definition(row)
    with integrity_conflict_guard(db, "Simulation event key already exists in target scope"):
        cloned = _map_domain_errors(lambda: clone_simulation_event_source(db, project_id, actor, source, req))
    audit_action(
        db,
        actor=actor,
        action="simulation_event.clone",
        resource_type="simulation_event",
        resource_id=cloned.id,
        project_id=project_id,
        details={"source_id": event_id, "key": cloned.key, "scope": cloned.scope},
    )
    commit(db, conflict_detail="Simulation event key already exists in target scope")
    return serialize_event_definition(cloned)


@router.post("/projects/{project_id}/simulation-events/{event_id}/evaluate")
def evaluate_project_simulation_event(
    project_id: str,
    event_id: str,
    body: EventEvaluateRequest,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="simulation_event"),
) -> dict[str, Any]:
    """Deterministically preview / Monte Carlo evaluate a Simulation Event against a Twin or inline Model without mutations."""
    source = get_builtin_event(event_id)
    if source is None:
        row = _get_accessible_event_row(db, event_id, project_id, actor)
        source = serialize_event_definition(row)

    target_model = body.model
    if target_model is None and body.twin_id:
        twin = db.get(Twin, body.twin_id)
        if twin is None or twin.project_id != project_id:
            raise HTTPException(status_code=404, detail="Twin not found in project")
        target_model = read_model(db, twin.id)

    signals_map, flows_map = load_project_signals_and_flows_maps(db, project_id, actor)
    return evaluate_event_for_simulation(
        source,
        model=target_model,
        target_component_ids=body.target_component_ids,
        target_domain_ids=body.target_domain_ids,
        signals_by_key=signals_map,
        flows_by_key=flows_map,
        duration_minutes_override=body.duration_minutes,
        seed=body.seed,
        monte_carlo_runs=body.monte_carlo_runs,
        use_stochastic_duration=body.use_stochastic_duration,
    )
