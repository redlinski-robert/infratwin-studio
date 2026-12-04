"""INFRA-329 (WS-01..05): Role-Based Workspaces API routes (ergonomic layer decoupled from RBAC)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found
from app.core.audit import record_audit
from app.core.auth import Actor, get_current_actor, require_admin, require_project_permission
from app.db import get_db
from app.domain.workspaces import (
    WorkspacePreferenceUpdate,
    load_builtin_workspaces_registry,
    serialize_workspace_preferences,
    upsert_user_workspace_preferences,
)
from app.persistence.models import Project

router = APIRouter(prefix="/api/v1/workspaces", tags=["workspaces"])


@router.get("/builtin")
def get_builtin_workspaces(
    _actor: Actor = Depends(get_current_actor),
):
    """Return the versioned catalog of all 10 Role-Based Workspace templates and 11-concept separation metadata."""
    return load_builtin_workspaces_registry()


@router.get("/preferences")
def get_workspace_preferences(
    project_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return current user workspace preferences and the 6-step deterministic resolved workspace."""
    if project_id:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, "project:read", resource_type="workspace")
    return serialize_workspace_preferences(db, actor, project_id=project_id)


@router.put("/preferences")
def put_workspace_preferences(
    body: WorkspacePreferenceUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Persist user ergonomic workspace preferences without mutating any infrastructure model or RBAC role."""
    if body.project_id:
        found(db, Project, body.project_id)
        require_project_permission(db, actor, body.project_id, "project:read", resource_type="workspace")
    if "org_default_workspace_key" in body.model_fields_set:
        require_admin(db, actor, resource_type="workspace")
    result = upsert_user_workspace_preferences(db, actor, body)
    if "org_default_workspace_key" in body.model_fields_set:
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="workspace.org_default_update",
            resource_type="workspace",
            resource_id="global",
            details={"org_default_workspace_key": body.org_default_workspace_key},
        )
    commit(db)
    return result
