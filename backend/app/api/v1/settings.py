"""INFRA-390 (SETTINGS-ARCH-01): Central 7-Scope Settings API."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found
from app.core.auth import Actor, get_current_actor, require_admin, require_project_permission
from app.db import get_db
from app.domain.settings import (
    SettingForbiddenError,
    SettingUpsertRequest,
    SettingValidationError,
    delete_setting_entry,
    pin_snapshot_settings,
    resolve_effective_settings,
    upsert_setting_entry,
)
from app.persistence.models import Project, Snapshot

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


def _authorize_and_normalize_scope(
    db: Session,
    actor: Actor,
    scope: str,
    scope_id: str,
) -> str:
    if scope == "system":
        raise HTTPException(
            status_code=403,
            detail="System and security-locked settings cannot be overridden via API.",
        )
    if scope == "snapshot":
        raise HTTPException(
            status_code=403,
            detail="Snapshot settings are immutable once captured.",
        )
    if scope == "installation":
        require_admin(db, actor, resource_type="settings")
        return "global"
    if scope == "user":
        return actor.id
    if scope == "workspace":
        ws_key = scope_id.split(":", 1)[-1].strip() or "general"
        return f"{actor.id}:{ws_key}"
    if scope == "project":
        found(db, Project, scope_id)
        require_project_permission(db, actor, scope_id, "project:write", resource_type="settings")
        return scope_id
    if scope == "simulation":
        # Simulation scope_id may carry "<project_id>:<sim_id>" or a project_id; verify project write when project exists
        proj_candidate = scope_id.split(":", 1)[0]
        if db.get(Project, proj_candidate) is not None:
            require_project_permission(db, actor, proj_candidate, "project:write", resource_type="settings")
        return scope_id
    raise HTTPException(status_code=422, detail=f"Unsupported settings scope '{scope}'.")


@router.get("/effective")
def get_effective_settings(
    project_id: str | None = Query(default=None, max_length=64),
    workspace_key: str | None = Query(default=None, max_length=64),
    simulation_id: str | None = Query(default=None, max_length=120),
    snapshot_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Resolve effective settings across all 7 scopes with provenance and system-lock metadata."""
    if project_id:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, "project:read", resource_type="settings")
    return resolve_effective_settings(
        db,
        actor=actor,
        workspace_key=workspace_key,
        project_id=project_id,
        simulation_id=simulation_id,
        snapshot_id=snapshot_id,
    )


@router.put("/entries")
def put_setting_entry(
    body: SettingUpsertRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Set a setting override at an authorized scope; blocks system/security/snapshot writes with HTTP 403."""
    normalized_scope_id = _authorize_and_normalize_scope(db, actor, body.scope, body.scope_id)
    try:
        row = upsert_setting_entry(
            db,
            actor=actor,
            scope=body.scope,
            scope_id=normalized_scope_id,
            key=body.key,
            value=body.value,
        )
    except SettingForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except SettingValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    commit(db)
    return {
        "id": row.id,
        "scope": row.scope,
        "scope_id": row.scope_id,
        "key": row.setting_key,
        "value": row.value_json.get("value") if isinstance(row.value_json, dict) else row.value_json,
        "updated_by": row.updated_by,
        "updated_at": row.updated_at,
    }


@router.delete("/entries", status_code=204)
def remove_setting_entry(
    scope: str = Query(..., min_length=1, max_length=24),
    scope_id: str = Query(default="global", min_length=1, max_length=120),
    key: str = Query(..., min_length=1, max_length=120),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Reset a setting override at the specified scope back to its inherited value."""
    normalized_scope_id = _authorize_and_normalize_scope(db, actor, scope, scope_id)
    try:
        deleted = delete_setting_entry(db, scope=scope, scope_id=normalized_scope_id, key=key)
    except SettingForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except SettingValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if deleted:
        commit(db)
    return Response(status_code=204)


@router.post("/snapshots/{snapshot_id}/pin")
def pin_settings_for_snapshot(
    snapshot_id: str,
    project_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Idempotently capture effective settings onto an immutable snapshot."""
    snap = found(db, Snapshot, snapshot_id)
    if project_id:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, "project:write", resource_type="settings")
    count = pin_snapshot_settings(db, actor=actor, snapshot_id=snap.id, project_id=project_id)
    commit(db)
    return {"snapshot_id": snap.id, "pinned_settings_count": count}
