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

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found, integrity_conflict_guard, require_project_access
from app.core.audit import audit_action
from app.core.auth import Actor, get_current_actor, require_admin, require_project_permission
from app.core.config import get_sim_exec_max_persisted_bytes
from app.core.correlation import get_correlation_context
from app.domain.repository import read_model
from app.domain.schemas import Model
from app.domain.sim_engine.behavioral import (
    BEHAVIOR_FLOW_BLOCK_CATALOG,
    BehavioralActorBindingInput,
    BehavioralExecuteRequest,
    BehaviorFlowPreviewRequest,
    MasTopologySpec,
    SignalPreviewRequest,
    evaluate_block_flow_graph,
    preview_signal_definition,
    run_behavioral_simulation,
    run_experiment_c_ai_swarm,
)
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
    get_component_behavioral_bindings,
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
    validate_behavior_flow_graph,
    validate_signal_spec,
)
from app.persistence.db import SessionLocal, get_db
from app.persistence.models import (
    ActorDefinition,
    BehavioralScenario,
    BehaviorFlow,
    Project,
    SignalDefinition,
    SimulationExecution,
    Twin,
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
    if row is None:
        raise HTTPException(status_code=404, detail="Behavioral scenario not found")
    if row.scope == "org":
        return row
    if row.project_id != project_id:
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


@router.post("/projects/{project_id}/behavior-flows/evaluate-preview")
def preview_project_behavior_flow(
    project_id: str,
    body: BehaviorFlowPreviewRequest,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavior_flow"),
) -> dict[str, Any]:
    """Deterministically evaluate a draft Unreal-style Behavior Flow graph without mutating DB or Twin."""
    normalized_graph, _digest = _map_domain_errors(
        lambda: validate_behavior_flow_graph(body.flow_kind, body.graph)
    )
    all_signals = list_signals(db, project_id, actor, include_builtin=True)
    signals_by_key: dict[str, dict[str, Any]] = {}
    for sig in all_signals:
        signals_by_key[str(sig["key"])] = sig
        signals_by_key[str(sig["id"])] = sig
    res = evaluate_block_flow_graph(
        normalized_graph,
        signals_by_key=signals_by_key,
        component_metrics=body.component_metrics,
        event_context=body.event_context,
        time_sec=body.time_sec,
        dt_sec=1.0,
        seed=body.seed,
        consumer_id="flow_preview",
    )
    return res.to_dict()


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


# ---------------------------------------------------------------------------
# 5. Phase 2: BAS Catalog, Signal Preview & Execution Engine Endpoint
# ---------------------------------------------------------------------------


@router.get("/projects/{project_id}/behavioral/catalog")
def get_behavioral_catalog(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavioral"),
) -> dict[str, Any]:
    """Return Phase 2 block catalog (Bot FSM, Business Process, AI Policy) and archetype metadata."""
    _ = (db, project_id, actor)
    return {
        "module": "behavioral_actor",
        "archetypes": [
            {
                "archetype": "human",
                "label": "Human",
                "label_pl": "Człowiek",
                "editor_kind": "radar",
                "has_frustration": True,
            },
            {
                "archetype": "bot",
                "label": "Bot",
                "label_pl": "Bot",
                "editor_kind": "block_flow",
                "has_frustration": False,
                "supports_circuit_breaker": True,
            },
            {
                "archetype": "ai_agent",
                "label": "AI Agent",
                "label_pl": "Agent AI",
                "editor_kind": "mas_policy",
                "has_frustration": False,
                "supports_mas": True,
            },
        ],
        "flow_blocks": list(BEHAVIOR_FLOW_BLOCK_CATALOG),
    }


@router.post("/projects/{project_id}/signals/{signal_id}/preview")
def preview_project_signal(
    project_id: str,
    signal_id: str,
    body: SignalPreviewRequest,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="signal"),
) -> dict[str, Any]:
    """Evaluate a builtin, persisted, or unsaved-draft (`spec_override`) SignalDefinition without mutating state."""
    source = get_builtin_signal(signal_id)
    if source is None:
        row = _get_accessible_library_row(db, SignalDefinition, signal_id, project_id, actor)
        source = serialize_signal(row)
    eval_source = dict(source)
    if body.spec_override is not None:
        validated_spec = _map_domain_errors(lambda: validate_signal_spec(str(source["kind"]), body.spec_override or {}))
        eval_source["spec"] = validated_spec
    if body.sharing_mode_override is not None:
        eval_source["sharing_mode"] = body.sharing_mode_override
    return preview_signal_definition(
        eval_source,
        steps=body.steps,
        dt_sec=body.dt_sec,
        seed=body.seed,
        consumer_id=body.consumer_id,
    )


def _lookup_accessible_actor(
    db: Session,
    project_id: str,
    actor: Actor,
    actor_id_or_key: str,
    all_actors: list[dict[str, Any]],
) -> dict[str, Any]:
    builtin = get_builtin_actor(actor_id_or_key)
    if builtin is not None:
        return builtin
    for item in all_actors:
        if item["id"] == actor_id_or_key or item["key"] == actor_id_or_key:
            return item
    raise HTTPException(status_code=404, detail=f"Actor '{actor_id_or_key}' not found in accessible libraries")


def _lookup_accessible_flow(
    flow_id_or_key: str,
    all_flows: list[dict[str, Any]],
) -> dict[str, Any]:
    builtin = get_builtin_behavior_flow(flow_id_or_key)
    if builtin is not None:
        return builtin
    for item in all_flows:
        if item["id"] == flow_id_or_key or item["key"] == flow_id_or_key:
            return item
    raise HTTPException(status_code=404, detail=f"Behavior flow '{flow_id_or_key}' not found in accessible libraries")


@router.post("/projects/{project_id}/simulations/behavioral/execute")
def execute_behavioral_simulation(
    project_id: str,
    body: BehavioralExecuteRequest,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("security:simulate", resource_type="behavioral_simulation"),
) -> dict[str, Any]:
    """Execute a deterministic Behavioral Actor Simulation (BAS) using pinned library definitions.

    Never mutates `Twin.revision`, `InfraModel`, or library definitions.
    """
    scenario_row: BehavioralScenario | None = None
    if body.scenario_id is not None:
        scenario_row = _get_accessible_scenario_row(db, body.scenario_id, project_id, actor)

    resolved_twin_id = body.twin_id or (scenario_row.twin_id if scenario_row else None)
    model_revision = 0
    if body.model is not None:
        model = body.model
    elif resolved_twin_id is not None:
        twin = db.get(Twin, resolved_twin_id)
        if twin is None or twin.project_id != project_id:
            raise HTTPException(status_code=404, detail="Target twin not found in project")
        model = read_model(db, twin.id)
        model_revision = twin.revision
    else:
        model = Model(schema_version="0.1", components=[], relationships=[])

    all_signals = list_signals(db, project_id, actor, include_builtin=True)
    all_flows = list_behavior_flows(db, project_id, actor, include_builtin=True)
    all_actors = list_actors(db, project_id, actor, include_builtin=True)

    signals_by_key: dict[str, dict[str, Any]] = {}
    for s in all_signals:
        signals_by_key[s["key"]] = s
        signals_by_key[s["id"]] = s

    flows_by_key: dict[str, dict[str, Any]] = {}
    for f in all_flows:
        flows_by_key[f["key"]] = f
        flows_by_key[f["id"]] = f

    bindings_input = body.actor_bindings
    if not bindings_input and scenario_row is not None:
        raw_bindings = scenario_row.actor_bindings_json or []
        bindings_input = [
            BehavioralActorBindingInput(
                actor_id=str(b["actor_id"]),
                instance_count=b.get("instance_count"),
                target_component_ids=list(b.get("target_component_uids") or b.get("target_component_ids") or []),
                business_flow_id=b.get("business_flow_id"),
                enabled=bool(b.get("enabled", True)),
            )
            for b in raw_bindings
        ]

    resolved_bindings: list[dict[str, Any]] = []
    for b in bindings_input:
        actor_item = _lookup_accessible_actor(db, project_id, actor, b.actor_id, all_actors)
        biz_flow = _lookup_accessible_flow(b.business_flow_id, all_flows) if b.business_flow_id else None
        resolved_bindings.append(
            {
                "actor": actor_item,
                "instance_count": b.instance_count,
                "target_component_ids": b.target_component_ids,
                "business_flow": biz_flow,
                "enabled": b.enabled,
            }
        )

    duration_sec = scenario_row.duration_sec if (scenario_row and not body.actor_bindings) else body.duration_sec
    dt_sec = scenario_row.dt_sec if (scenario_row and not body.actor_bindings) else body.dt_sec
    seed = scenario_row.seed if (scenario_row and not body.actor_bindings) else body.seed

    raw_mas = body.mas_topology if body.mas_topology is not None else (
        scenario_row.mas_topology_json if (scenario_row and scenario_row.mas_topology_json) else None
    )
    parsed_mas: MasTopologySpec | None = None
    if raw_mas:
        try:
            parsed_mas = MasTopologySpec.model_validate(raw_mas)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"Invalid mas_topology: {exc}") from exc

    # Phase 1 -> Phase 2 boundary (REV-06): return DB connection to pool BEFORE CPU-bound compute
    db.close()

    result = run_behavioral_simulation(
        model=model,
        resolved_bindings=resolved_bindings,
        signals_by_key=signals_by_key,
        flows_by_key=flows_by_key,
        duration_sec=duration_sec,
        dt_sec=dt_sec,
        seed=seed,
        fault_windows=body.fault_windows,
        mas_topology=parsed_mas,
    )
    payload = result.model_dump(mode="json")

    if body.persist_execution:
        max_persisted_bytes = get_sim_exec_max_persisted_bytes()
        corr_id = get_correlation_context().correlation_id
        persisted_result_json: dict[str, Any] = {
            "summary": result.summary,
            "actor_summaries": payload["actor_summaries"],
            "business_process_summaries": payload["business_process_summaries"],
            "component_summaries": payload["component_summaries"],
            "mas_summary": payload.get("mas_summary"),
        }
        if len(json.dumps(persisted_result_json, separators=(",", ":"), default=str).encode("utf-8")) > max_persisted_bytes:
            persisted_result_json = {
                "summary": result.summary,
                "truncated_by_size_limit": True,
                "actor_count": len(payload["actor_summaries"]),
                "component_count": len(payload["component_summaries"]),
            }

        with SessionLocal() as persist_db:
            existing_ref = persist_db.scalar(
                select(SimulationExecution.id)
                .where(
                    SimulationExecution.project_id == project_id,
                    SimulationExecution.mode == "behavioral_actor",
                    SimulationExecution.cache_key == result.manifest_digest,
                )
                .order_by(SimulationExecution.created_at.asc())
                .limit(1)
            )
            if existing_ref is not None:
                persisted_request_json: dict[str, Any] = {
                    "_storage": "dedup_ref",
                    "ref_execution_id": existing_ref,
                    "cache_key": result.manifest_digest,
                }
            else:
                persisted_request_json = {
                    "scenario_id": body.scenario_id,
                    "twin_id": resolved_twin_id,
                    "duration_sec": duration_sec,
                    "dt_sec": dt_sec,
                    "seed": seed,
                }

            exec_row = SimulationExecution(
                id=result.execution_id,
                project_id=project_id,
                twin_id=resolved_twin_id,
                snapshot_id=None,
                model_revision=model_revision,
                mode="behavioral_actor",
                status="COMPLETED",
                completeness_status="COMPLETE",
                termination_status="COMPLETED",
                execution_implementation_id="behavioral_engine_v2",
                contract_version="1.0.0",
                engine_version="1.0.0",
                cache_key=result.manifest_digest,
                input_digest=result.manifest_digest,
                result_digest=result.result_digest,
                manifest_json=result.manifest,
                request_json=persisted_request_json,
                result_json=persisted_result_json,
                wall_time_ms=result.wall_time_ms,
                created_by=actor.username,
                correlation_id=corr_id,
            )
            persist_db.add(exec_row)
            audit_action(
                persist_db,
                actor=actor,
                action="behavioral.simulation.execute",
                resource_type="simulation_execution",
                resource_id=result.execution_id,
                project_id=project_id,
                revision=model_revision,
                details={
                    "mode": "behavioral_actor",
                    "twin_id": resolved_twin_id,
                    "result_digest": result.result_digest,
                    "actor_count": len(result.actor_summaries),
                },
            )
            commit(persist_db)

    return payload


@router.post("/projects/{project_id}/simulations/behavioral/experiments/ai-swarm-cascade")
def run_project_experiment_c_ai_swarm(
    project_id: str,
    seed: int = Query(default=42, ge=0, le=2**62),
    duration_sec: int = Query(default=120, ge=20, le=300),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("security:simulate", resource_type="behavioral_simulation"),
) -> dict[str, Any]:
    """Run ADR-016 Reference Experiment C: AI Swarm Cascade (C1 Naive) vs Stigmergic Guardrails (C2)."""
    _ = (project_id, actor)
    db.close()
    return run_experiment_c_ai_swarm(seed=seed, duration_sec=duration_sec)


@router.get("/projects/{project_id}/components/{component_ref}/behavioral-bindings")
def get_project_component_behavioral_bindings(
    project_id: str,
    component_ref: str,
    component_uid: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("view:read", resource_type="behavioral"),
) -> dict[str, Any]:
    """ADR-016 Phase 4: Read-only lookup of Actors, Behavior Flows, Scenarios, and MAS roles bound to a component.

    Strictly read-only — never mutates `InfraModel`, `Twin.revision`, or any library definition.
    """
    return get_component_behavioral_bindings(
        db,
        project_id,
        actor,
        component_ref,
        component_uid=component_uid,
    )
