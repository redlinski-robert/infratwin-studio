"""INFRA-390 (SETTINGS-ARCH-01): Central 7-Scope Settings API with strict RBAC, ownership, and AuditLog guards."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found
from app.core.audit import record_audit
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
from app.persistence.models import Project, Snapshot, Twin

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


def _resolve_snapshot_project(db: Session, snapshot_id: str) -> tuple[Snapshot, str]:
    snap = found(db, Snapshot, snapshot_id)
    twin = found(db, Twin, snap.twin_id)
    return snap, twin.project_id


def _authorize_simulation_scope(
    db: Session,
    actor: Actor,
    scope_id: str,
    permission: str,
) -> tuple[str, str]:
    """Require canonical `<project_id>` or `<project_id>:<sim_id>` and enforce project RBAC unconditionally."""
    proj_id = scope_id.split(":", 1)[0].strip()
    if not proj_id:
        raise HTTPException(
            status_code=422,
            detail="Simulation settings scope_id must start with a valid project_id.",
        )
    found(db, Project, proj_id)
    require_project_permission(db, actor, proj_id, permission, resource_type="settings")
    return scope_id, proj_id


def _authorize_and_normalize_scope(
    db: Session,
    actor: Actor,
    scope: str,
    scope_id: str,
) -> tuple[str, str | None]:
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
        return "global", None
    if scope == "user":
        return actor.id, None
    if scope == "workspace":
        ws_key = scope_id.split(":", 1)[-1].strip() or "general"
        return f"{actor.id}:{ws_key}", None
    if scope == "project":
        found(db, Project, scope_id)
        require_project_permission(db, actor, scope_id, "project:write", resource_type="settings")
        return scope_id, scope_id
    if scope == "simulation":
        return _authorize_simulation_scope(db, actor, scope_id, "project:write")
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
    """Resolve effective settings across all 7 scopes with strict cross-project RBAC checks."""
    effective_project_id = project_id
    if project_id:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, "project:read", resource_type="settings")

    if snapshot_id:
        _snap, snap_project_id = _resolve_snapshot_project(db, snapshot_id)
        if project_id and project_id != snap_project_id:
            raise HTTPException(status_code=404, detail="Snapshot not found in specified project.")
        require_project_permission(db, actor, snap_project_id, "project:read", resource_type="settings")
        effective_project_id = snap_project_id

    if simulation_id:
        _norm_sim, sim_project_id = _authorize_simulation_scope(db, actor, simulation_id, "project:read")
        if effective_project_id and effective_project_id != sim_project_id:
            raise HTTPException(status_code=404, detail="Simulation scope does not belong to specified project.")
        effective_project_id = sim_project_id

    return resolve_effective_settings(
        db,
        actor=actor,
        workspace_key=workspace_key,
        project_id=effective_project_id,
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
    normalized_scope_id, audit_project_id = _authorize_and_normalize_scope(db, actor, body.scope, body.scope_id)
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
    if body.scope in ("installation", "project", "simulation"):
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="settings.upsert",
            resource_type="settings",
            resource_id=f"{row.scope}:{row.scope_id}:{row.setting_key}",
            project_id=audit_project_id,
            details={"scope": row.scope, "key": row.setting_key},
        )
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
    normalized_scope_id, audit_project_id = _authorize_and_normalize_scope(db, actor, scope, scope_id)
    try:
        deleted = delete_setting_entry(db, scope=scope, scope_id=normalized_scope_id, key=key)
    except SettingForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except SettingValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if deleted:
        if scope in ("installation", "project", "simulation"):
            record_audit(
                db,
                actor_id=actor.id,
                actor_name=actor.username,
                actor_role=actor.global_role,
                action="settings.delete",
                resource_type="settings",
                resource_id=f"{scope}:{normalized_scope_id}:{key}",
                project_id=audit_project_id,
                details={"scope": scope, "key": key},
            )
        commit(db)
    return Response(status_code=204)


@router.post("/snapshots/{snapshot_id}/pin")
def pin_settings_for_snapshot(
    snapshot_id: str,
    project_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Idempotently capture effective settings onto an immutable snapshot (enforces snapshot project write RBAC)."""
    snap, snap_project_id = _resolve_snapshot_project(db, snapshot_id)
    if project_id and project_id != snap_project_id:
        raise HTTPException(status_code=404, detail="Snapshot not found in specified project.")
    require_project_permission(db, actor, snap_project_id, "project:write", resource_type="settings")
    count = pin_snapshot_settings(db, actor=actor, snapshot_id=snap.id, project_id=snap_project_id)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="settings.snapshot_pin",
        resource_type="settings",
        resource_id=snap.id,
        project_id=snap_project_id,
        details={"snapshot_id": snap.id, "pinned_settings_count": count},
    )
    commit(db)
    return {"snapshot_id": snap.id, "pinned_settings_count": count}
