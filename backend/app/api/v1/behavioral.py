"""ADR-016 REST API router for Behavioral Actor Simulation (BAS) libraries & scenarios.

Provides project-aware CRUD + clone endpoints with full INFRA-74 RBAC enforcement:
- `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/signals` (+ `/{signal_id}/clone`)
- `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/behavior-flows` (+ `/{flow_id}/clone`)
- `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/actors` (+ `/{actor_id}/clone`)
- `GET/POST/PATCH/DELETE /api/v1/projects/{project_id}/behavioral-scenarios`

Scope RBAC matrix:
- `builtin`: read-only for all authorized project readers (`view:read`); cloneable into `private`/`project`/`org`.
- `private`: visible & editable strictly by `owner_user_id` (`view:write_personal` — all 6 roles).
- `project`: visible to project members (`view:read`); editable by `view:write_shared` (`admin`, `architect`, `devops`, `security_analyst`).
- `org`: visible across all projects (`view:read`); editable strictly by `admin:manage` (`admin` only).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found, integrity_conflict_guard, require_project_access
from app.core.audit import audit_action
from app.core.auth import Actor, get_current_actor, require_admin, require_project_permission
from app.domain.behavioral_libraries import (
    ActorArchetype,
    ActorCreate,
    ActorUpdate,
    BehavioralConflictError,
    BehavioralLibraryError,
    BehavioralScenarioCreate,
    BehavioralScenarioUpdate,
    BehaviorFlowCreate,
    BehaviorFlowKind,
    BehaviorFlowUpdate,
    LibraryCloneRequest,
    LibraryScope,
    PersistedScope,
    SignalCreate,
    SignalKind,
    SignalUpdate,
    clone_actor_source,
    clone_behavior_flow_source,
    clone_signal_source,
    create_actor,
    create_behavior_flow,
    create_behavioral_scenario,
    create_signal,
    get_builtin_actor,
    get_builtin_behavior_flow,
    get_builtin_signal,
    list_actors,
    list_behavior_flows,
    list_behavioral_scenarios,
    list_signals,
    serialize_actor,
    serialize_behavior_flow,
    serialize_behavioral_scenario,
    serialize_signal,
    update_actor,
    update_behavior_flow,
    update_behavioral_scenario,
    update_signal,
)
from app.persistence.db import get_db
from app.persistence.models import (
    ActorDefinition,
    BehavioralScenario,
    BehaviorFlow,
    Project,
    SignalDefinition,
)

router = APIRouter(prefix="/api/v1", tags=["behavioral"])


# ---------------------------------------------------------------------------
# Shared RBAC & visibility helpers
# ---------------------------------------------------------------------------


def _require_scope_write(
    db: Session,
    actor: Actor,
    project_id: str,
    scope: str,
    *,
    resource_type: str,
) -> None:
    """Enforce project existence, membership, and per-scope write permission."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type=resource_type)
    if scope == "private":
        perm = "view:write_personal"
    elif scope == "project":
        perm = "view:write_shared"
    elif scope == "org":
        require_admin(db, actor, resource_type=resource_type, resource_id=project_id)
        return
    else:
        raise HTTPException(status_code=403, detail="Built-in entries are read-only; clone them to customize")
    require_project_permission(db, actor, project_id, perm, resource_type=resource_type)


def _require_scope_transition(
    db: Session,
    actor: Actor,
    project_id: str,
    row: Any,
    next_scope: str | None,
    *,
    resource_type: str,
) -> None:
    _require_scope_write(db, actor, project_id, row.scope, resource_type=resource_type)
    if row.scope == "private" and row.owner_user_id != actor.id:
        raise HTTPException(status_code=404, detail="Library entry not found")
    if next_scope is None or next_scope == row.scope:
        return
    _require_scope_write(db, actor, project_id, next_scope, resource_type=resource_type)
    if row.owner_user_id != actor.id and next_scope == "private":
        raise HTTPException(
            status_code=403,
            detail="Cannot change another user's shared entry to private; clone it instead",
        )


def _get_accessible_library_row(
    db: Session,
    model_cls,
    row_id: str,
    project_id: str,
    actor: Actor,
):
    row = db.get(model_cls, row_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Library entry not found")
    if row.scope == "org":
        return row
    if row.project_id != project_id:
        raise HTTPException(status_code=404, detail="Library entry not found")
    if row.scope == "private" and row.owner_user_id != actor.id:
        raise HTTPException(status_code=404, detail="Library entry not found")
    return row


def _get_accessible_scenario_row(
    db: Session,
    scenario_id: str,
    project_id: str,
    actor: Actor,
) -> BehavioralScenario:
    row = db.get(BehavioralScenario, scenario_id)
    if row is None or row.project_id != project_id:
        raise HTTPException(status_code=404, detail="Behavioral scenario not found")
    if row.scope == "private" and row.owner_user_id != actor.id:
        raise HTTPException(status_code=404, detail="Behavioral scenario not found")
    return row


def _map_domain_errors(fn):
    try:
        return fn()
    except BehavioralLibraryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except BehavioralConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# 1. Signals Library (`/api/v1/projects/{project_id}/signals`)
# ---------------------------------------------------------------------------


@router.get("/projects/{project_id}/signals")
def list_project_signals(
    project_id: str,
    scope: LibraryScope | None = Query(default=None),
    kind: SignalKind | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    include_builtin: bool = Query(default=True),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="signal"),
) -> list[dict[str, Any]]:
    return list_signals(
        db,
        project_id,
        actor,
        scope=scope,
        kind=kind,
        q=q,
        include_builtin=include_builtin,
    )


@router.get("/projects/{project_id}/signals/{signal_id}")
def get_project_signal(
    project_id: str,
    signal_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="signal"),
) -> dict[str, Any]:
    builtin = get_builtin_signal(signal_id)
    if builtin is not None:
        return builtin
    row = _get_accessible_library_row(db, SignalDefinition, signal_id, project_id, actor)
    return serialize_signal(row)


@router.post("/projects/{project_id}/signals", status_code=201)
def create_project_signal(
    project_id: str,
    payload: SignalCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, payload.scope, resource_type="signal")
    with integrity_conflict_guard(db, "Signal key already exists in this scope"):
        row = _map_domain_errors(lambda: create_signal(db, project_id, actor, payload))
    audit_action(
        db,
        actor=actor,
        action="signal.create",
        resource_type="signal",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "kind": row.kind, "scope": row.scope},
    )
    commit(db, conflict_detail="Signal key already exists in this scope")
    return serialize_signal(row)


@router.patch("/projects/{project_id}/signals/{signal_id}")
def update_project_signal(
    project_id: str,
    signal_id: str,
    payload: SignalUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="signal")
    if get_builtin_signal(signal_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in signals are read-only; clone them to customize")
    row = _get_accessible_library_row(db, SignalDefinition, signal_id, project_id, actor)
    _require_scope_transition(db, actor, project_id, row, payload.scope, resource_type="signal")
    with integrity_conflict_guard(db, "Signal key already exists in target scope"):
        updated = _map_domain_errors(lambda: update_signal(db, row, project_id, payload))
    audit_action(
        db,
        actor=actor,
        action="signal.update",
        resource_type="signal",
        resource_id=updated.id,
        project_id=project_id,
        details={"key": updated.key, "scope": updated.scope, "version": updated.version},
    )
    commit(db, conflict_detail="Signal key already exists in target scope")
    return serialize_signal(updated)


@router.delete("/projects/{project_id}/signals/{signal_id}", status_code=204)
def delete_project_signal(
    project_id: str,
    signal_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> Response:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="signal")
    if get_builtin_signal(signal_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in signals cannot be deleted")
    row = _get_accessible_library_row(db, SignalDefinition, signal_id, project_id, actor)
    _require_scope_write(db, actor, project_id, row.scope, resource_type="signal")
    row_key, row_scope = row.key, row.scope
    db.delete(row)
    audit_action(
        db,
        actor=actor,
        action="signal.delete",
        resource_type="signal",
        resource_id=signal_id,
        project_id=project_id,
        details={"key": row_key, "scope": row_scope},
    )
    commit(db)
    return Response(status_code=204)


@router.post("/projects/{project_id}/signals/{signal_id}/clone", status_code=201)
def clone_project_signal(
    project_id: str,
    signal_id: str,
    req: LibraryCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, req.scope, resource_type="signal")
    source = get_builtin_signal(signal_id)
    if source is None:
        row = _get_accessible_library_row(db, SignalDefinition, signal_id, project_id, actor)
        source = serialize_signal(row)
    with integrity_conflict_guard(db, "Signal key already exists in target scope"):
        cloned = _map_domain_errors(lambda: clone_signal_source(db, project_id, actor, source, req))
    audit_action(
        db,
        actor=actor,
        action="signal.clone",
        resource_type="signal",
        resource_id=cloned.id,
        project_id=project_id,
        details={"source_id": signal_id, "key": cloned.key, "scope": cloned.scope},
    )
    commit(db, conflict_detail="Signal key already exists in target scope")
    return serialize_signal(cloned)


# ---------------------------------------------------------------------------
# 2. Behavior Flows Library (`/api/v1/projects/{project_id}/behavior-flows`)
# ---------------------------------------------------------------------------


@router.get("/projects/{project_id}/behavior-flows")
def list_project_behavior_flows(
    project_id: str,
    scope: LibraryScope | None = Query(default=None),
    flow_kind: BehaviorFlowKind | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    include_builtin: bool = Query(default=True),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavior_flow"),
) -> list[dict[str, Any]]:
    return list_behavior_flows(
        db,
        project_id,
        actor,
        scope=scope,
        flow_kind=flow_kind,
        q=q,
        include_builtin=include_builtin,
    )


@router.get("/projects/{project_id}/behavior-flows/{flow_id}")
def get_project_behavior_flow(
    project_id: str,
    flow_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavior_flow"),
) -> dict[str, Any]:
    builtin = get_builtin_behavior_flow(flow_id)
    if builtin is not None:
        return builtin
    row = _get_accessible_library_row(db, BehaviorFlow, flow_id, project_id, actor)
    return serialize_behavior_flow(row)


@router.post("/projects/{project_id}/behavior-flows", status_code=201)
def create_project_behavior_flow(
    project_id: str,
    payload: BehaviorFlowCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, payload.scope, resource_type="behavior_flow")
    with integrity_conflict_guard(db, "Behavior flow key already exists in this scope"):
        row = _map_domain_errors(lambda: create_behavior_flow(db, project_id, actor, payload))
    audit_action(
        db,
        actor=actor,
        action="behavior_flow.create",
        resource_type="behavior_flow",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "flow_kind": row.flow_kind, "scope": row.scope},
    )
    commit(db, conflict_detail="Behavior flow key already exists in this scope")
    return serialize_behavior_flow(row)


@router.patch("/projects/{project_id}/behavior-flows/{flow_id}")
def update_project_behavior_flow(
    project_id: str,
    flow_id: str,
    payload: BehaviorFlowUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="behavior_flow")
    if get_builtin_behavior_flow(flow_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in behavior flows are read-only; clone them to customize")
    row = _get_accessible_library_row(db, BehaviorFlow, flow_id, project_id, actor)
    _require_scope_transition(db, actor, project_id, row, payload.scope, resource_type="behavior_flow")
    with integrity_conflict_guard(db, "Behavior flow key already exists in target scope"):
        updated = _map_domain_errors(lambda: update_behavior_flow(db, row, project_id, payload))
    audit_action(
        db,
        actor=actor,
        action="behavior_flow.update",
        resource_type="behavior_flow",
        resource_id=updated.id,
        project_id=project_id,
        details={"key": updated.key, "flow_kind": updated.flow_kind, "scope": updated.scope, "version": updated.version},
    )
    commit(db, conflict_detail="Behavior flow key already exists in target scope")
    return serialize_behavior_flow(updated)


@router.delete("/projects/{project_id}/behavior-flows/{flow_id}", status_code=204)
def delete_project_behavior_flow(
    project_id: str,
    flow_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> Response:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="behavior_flow")
    if get_builtin_behavior_flow(flow_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in behavior flows cannot be deleted")
    row = _get_accessible_library_row(db, BehaviorFlow, flow_id, project_id, actor)
    _require_scope_write(db, actor, project_id, row.scope, resource_type="behavior_flow")
    row_key, row_scope = row.key, row.scope
    db.delete(row)
    audit_action(
        db,
        actor=actor,
        action="behavior_flow.delete",
        resource_type="behavior_flow",
        resource_id=flow_id,
        project_id=project_id,
        details={"key": row_key, "scope": row_scope},
    )
    commit(db)
    return Response(status_code=204)


@router.post("/projects/{project_id}/behavior-flows/{flow_id}/clone", status_code=201)
def clone_project_behavior_flow(
    project_id: str,
    flow_id: str,
    req: LibraryCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, req.scope, resource_type="behavior_flow")
    source = get_builtin_behavior_flow(flow_id)
    if source is None:
        row = _get_accessible_library_row(db, BehaviorFlow, flow_id, project_id, actor)
        source = serialize_behavior_flow(row)
    with integrity_conflict_guard(db, "Behavior flow key already exists in target scope"):
        cloned = _map_domain_errors(lambda: clone_behavior_flow_source(db, project_id, actor, source, req))
    audit_action(
        db,
        actor=actor,
        action="behavior_flow.clone",
        resource_type="behavior_flow",
        resource_id=cloned.id,
        project_id=project_id,
        details={"source_id": flow_id, "key": cloned.key, "scope": cloned.scope},
    )
    commit(db, conflict_detail="Behavior flow key already exists in target scope")
    return serialize_behavior_flow(cloned)


# ---------------------------------------------------------------------------
# 3. Actors Library (`/api/v1/projects/{project_id}/actors`)
# ---------------------------------------------------------------------------


@router.get("/projects/{project_id}/actors")
def list_project_actors(
    project_id: str,
    scope: LibraryScope | None = Query(default=None),
    archetype: ActorArchetype | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    include_builtin: bool = Query(default=True),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="actor"),
) -> list[dict[str, Any]]:
    return list_actors(
        db,
        project_id,
        actor,
        scope=scope,
        archetype=archetype,
        q=q,
        include_builtin=include_builtin,
    )


@router.get("/projects/{project_id}/actors/{actor_id}")
def get_project_actor(
    project_id: str,
    actor_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="actor"),
) -> dict[str, Any]:
    builtin = get_builtin_actor(actor_id)
    if builtin is not None:
        return builtin
    row = _get_accessible_library_row(db, ActorDefinition, actor_id, project_id, actor)
    return serialize_actor(row)


@router.post("/projects/{project_id}/actors", status_code=201)
def create_project_actor(
    project_id: str,
    payload: ActorCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, payload.scope, resource_type="actor")
    with integrity_conflict_guard(db, "Actor key already exists in this scope"):
        row = _map_domain_errors(lambda: create_actor(db, project_id, actor, payload))
    audit_action(
        db,
        actor=actor,
        action="actor.create",
        resource_type="actor",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "archetype": row.archetype, "scope": row.scope},
    )
    commit(db, conflict_detail="Actor key already exists in this scope")
    return serialize_actor(row)


@router.patch("/projects/{project_id}/actors/{actor_id}")
def update_project_actor(
    project_id: str,
    actor_id: str,
    payload: ActorUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="actor")
    if get_builtin_actor(actor_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in actors are read-only; clone them to customize")
    row = _get_accessible_library_row(db, ActorDefinition, actor_id, project_id, actor)
    _require_scope_transition(db, actor, project_id, row, payload.scope, resource_type="actor")
    with integrity_conflict_guard(db, "Actor key already exists in target scope"):
        updated = _map_domain_errors(lambda: update_actor(db, row, project_id, payload))
    audit_action(
        db,
        actor=actor,
        action="actor.update",
        resource_type="actor",
        resource_id=updated.id,
        project_id=project_id,
        details={"key": updated.key, "archetype": updated.archetype, "scope": updated.scope, "version": updated.version},
    )
    commit(db, conflict_detail="Actor key already exists in target scope")
    return serialize_actor(updated)


@router.delete("/projects/{project_id}/actors/{actor_id}", status_code=204)
def delete_project_actor(
    project_id: str,
    actor_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> Response:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="actor")
    if get_builtin_actor(actor_id) is not None:
        raise HTTPException(status_code=403, detail="Built-in actors cannot be deleted")
    row = _get_accessible_library_row(db, ActorDefinition, actor_id, project_id, actor)
    _require_scope_write(db, actor, project_id, row.scope, resource_type="actor")
    row_key, row_scope = row.key, row.scope
    db.delete(row)
    audit_action(
        db,
        actor=actor,
        action="actor.delete",
        resource_type="actor",
        resource_id=actor_id,
        project_id=project_id,
        details={"key": row_key, "scope": row_scope},
    )
    commit(db)
    return Response(status_code=204)


@router.post("/projects/{project_id}/actors/{actor_id}/clone", status_code=201)
def clone_project_actor(
    project_id: str,
    actor_id: str,
    req: LibraryCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, req.scope, resource_type="actor")
    source = get_builtin_actor(actor_id)
    if source is None:
        row = _get_accessible_library_row(db, ActorDefinition, actor_id, project_id, actor)
        source = serialize_actor(row)
    with integrity_conflict_guard(db, "Actor key already exists in target scope"):
        cloned = _map_domain_errors(lambda: clone_actor_source(db, project_id, actor, source, req))
    audit_action(
        db,
        actor=actor,
        action="actor.clone",
        resource_type="actor",
        resource_id=cloned.id,
        project_id=project_id,
        details={"source_id": actor_id, "key": cloned.key, "scope": cloned.scope},
    )
    commit(db, conflict_detail="Actor key already exists in target scope")
    return serialize_actor(cloned)


# ---------------------------------------------------------------------------
# 4. Behavioral Scenarios (`/api/v1/projects/{project_id}/behavioral-scenarios`)
# ---------------------------------------------------------------------------


@router.get("/projects/{project_id}/behavioral-scenarios")
def list_project_behavioral_scenarios(
    project_id: str,
    scope: PersistedScope | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavioral_scenario"),
) -> list[dict[str, Any]]:
    return list_behavioral_scenarios(db, project_id, actor, scope=scope, q=q)


@router.get("/projects/{project_id}/behavioral-scenarios/{scenario_id}")
def get_project_behavioral_scenario(
    project_id: str,
    scenario_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavioral_scenario"),
) -> dict[str, Any]:
    row = _get_accessible_scenario_row(db, scenario_id, project_id, actor)
    return serialize_behavioral_scenario(row)


@router.post("/projects/{project_id}/behavioral-scenarios", status_code=201)
def create_project_behavioral_scenario(
    project_id: str,
    payload: BehavioralScenarioCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _require_scope_write(db, actor, project_id, payload.scope, resource_type="behavioral_scenario")
    with integrity_conflict_guard(db, "Behavioral scenario key already exists in this scope"):
        row = _map_domain_errors(lambda: create_behavioral_scenario(db, project_id, actor, payload))
    audit_action(
        db,
        actor=actor,
        action="behavioral_scenario.create",
        resource_type="behavioral_scenario",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "scope": row.scope},
    )
    commit(db, conflict_detail="Behavioral scenario key already exists in this scope")
    return serialize_behavioral_scenario(row)


@router.patch("/projects/{project_id}/behavioral-scenarios/{scenario_id}")
def update_project_behavioral_scenario(
    project_id: str,
    scenario_id: str,
    payload: BehavioralScenarioUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="behavioral_scenario")
    row = _get_accessible_scenario_row(db, scenario_id, project_id, actor)
    _require_scope_transition(db, actor, project_id, row, payload.scope, resource_type="behavioral_scenario")
    with integrity_conflict_guard(db, "Behavioral scenario key already exists in target scope"):
        updated = _map_domain_errors(lambda: update_behavioral_scenario(db, row, project_id, payload))
    audit_action(
        db,
        actor=actor,
        action="behavioral_scenario.update",
        resource_type="behavioral_scenario",
        resource_id=updated.id,
        project_id=project_id,
        details={"key": updated.key, "scope": updated.scope, "version": updated.version},
    )
    commit(db, conflict_detail="Behavioral scenario key already exists in target scope")
    return serialize_behavioral_scenario(updated)


@router.delete("/projects/{project_id}/behavioral-scenarios/{scenario_id}", status_code=204)
def delete_project_behavioral_scenario(
    project_id: str,
    scenario_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> Response:
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="behavioral_scenario")
    row = _get_accessible_scenario_row(db, scenario_id, project_id, actor)
    _require_scope_write(db, actor, project_id, row.scope, resource_type="behavioral_scenario")
    row_key, row_scope = row.key, row.scope
    db.delete(row)
    audit_action(
        db,
        actor=actor,
        action="behavioral_scenario.delete",
        resource_type="behavioral_scenario",
        resource_id=scenario_id,
        project_id=project_id,
        details={"key": row_key, "scope": row_scope},
    )
    commit(db)
    return Response(status_code=204)
