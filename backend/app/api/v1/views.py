"""REST API router for Layers, Overlays, Views, Per-View Layouts, Twin In-Place Layout & User View Preferences (VIEW-MS-A)."""
from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found
from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_current_actor,
    require_project_permission,
    require_twin_permission,
)
from app.domain.analysis import analyze
from app.domain.attack_sim import simulate_attack
from app.domain.builtin_layers import (
    build_clone_rules_for_builtin_layer,
    get_builtin_layer,
    get_builtin_layers_metadata,
    is_builtin_layer_key,
)
from app.domain.builtin_overlays import (
    build_clone_payload_for_builtin_overlay,
    evaluate_builtin_overlay_server,
    get_builtin_overlay,
    get_builtin_overlays_metadata,
    is_builtin_overlay_key,
)
from app.domain.builtin_presets import (
    build_clone_view_payload_for_builtin_preset,
    get_builtin_preset,
    get_builtin_presets_metadata,
    is_builtin_preset_key,
)
from app.domain.failure_sim import simulate_failure
from app.domain.repository import read_model, update_twin_layout_in_place
from app.domain.schemas import AttackSimulationRequest, FailureSimulationRequest, Model
from app.domain.simulation_contract import (
    build_simulation_visualization_from_attack,
    build_simulation_visualization_from_failure,
    compute_model_domain_signature,
    compute_off_view_impact,
    evaluate_simulation_freshness,
    resolve_simulation_scope,
)
from app.domain.validation import InvalidModel
from app.domain.vulnerabilities import match_model_vulnerabilities
from app.domain.view_schemas import (
    BuiltinLayerCloneRequest,
    BuiltinOverlayCloneRequest,
    BuiltinPresetCloneRequest,
    LayerCreate,
    LayerMembershipUpsert,
    LayerUpdate,
    OverlayCreate,
    OverlayEvaluateRequest,
    OverlayUpdate,
    SimulationVisualizeRequest,
    TwinLayoutUpdateRequest,
    UserViewPreferenceUpdate,
    ViewCreate,
    ViewDuplicateRequest,
    ViewImportRequest,
    ViewLayoutPatchRequest,
    ViewLayoutUpdateRequest,
    ViewShareRequest,
    ViewUpdate,
    VisibilityResolveRequest,
)
from app.domain.visibility import (
    LayerLockConfig,
    MasterFilterConfig,
    VisibilityConfig,
    resolve_component_visibility,
    resolve_cross_layer_edges,
)
from app.domain.views import (
    ViewConflictError,
    create_layer,
    create_overlay,
    create_view,
    is_definition_visible_to_actor,
    patch_view_layout,
    replace_view_layout,
    reset_view_layout,
    serialize_layer,
    serialize_overlay,
    serialize_preference,
    serialize_view,
    serialize_view_for_export,
    serialize_view_layout,
    share_view,
    summarize_layer_memberships,
    update_layer,
    update_overlay,
    update_view,
    upsert_layer_membership,
    upsert_user_view_preference,
)
from app.persistence.db import get_db
from app.persistence.models import (
    ComponentType,
    LayerDefinition,
    LayerMembership,
    OverlayDefinition,
    Project,
    Snapshot,
    Twin,
    UserViewPreference,
    ViewDefinition,
    ViewLayout,
)

router = APIRouter(prefix="/api/v1", tags=["views"])


def _require_scope_write_permission(
    db: Session,
    actor: Actor,
    project_id: str,
    scope: str,
    *,
    resource_type: str,
    is_overlay: bool = False,
) -> None:
    if is_overlay:
        perm = "overlay:write"
    elif scope == "private":
        perm = "view:write_personal"
    else:
        perm = "view:write_shared"
    require_project_permission(db, actor, project_id, perm, resource_type=resource_type)


def _require_scope_change_permission(
    db: Session,
    actor: Actor,
    project_id: str,
    row,
    target_scope: str,
    *,
    resource_type: str,
    is_overlay: bool = False,
) -> None:
    """Enforce write RBAC on current & target scope and prevent non-owners from privatizing/hijacking shared definitions."""
    _require_scope_write_permission(
        db, actor, project_id, row.scope, resource_type=resource_type, is_overlay=is_overlay
    )
    if target_scope == row.scope:
        return
    _require_scope_write_permission(
        db, actor, project_id, target_scope, resource_type=resource_type, is_overlay=is_overlay
    )
    if row.owner_user_id != actor.id:
        if target_scope == "private":
            raise HTTPException(
                status_code=403,
                detail="Cannot change another user's shared definition to private; clone it as a private copy instead",
            )
        require_project_permission(db, actor, project_id, "project:members", resource_type=resource_type)


def _get_accessible_def(db: Session, model_cls, row_id: str, project_id: str, actor: Actor):
    row = db.get(model_cls, row_id)
    if not row or row.project_id != project_id:
        raise HTTPException(status_code=404, detail="Definition not found in project")
    if not is_definition_visible_to_actor(row.scope, row.owner_user_id, actor):
        raise HTTPException(status_code=404, detail="Definition not found in project")
    return row


def _commit_or_409(db: Session, detail: str = "Key already exists in this scope") -> None:
    try:
        commit(db)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=detail) from exc


def _clear_dangling_default_prefs(
    db: Session,
    project_id: str,
    view_id: str,
    *,
    keep_user_id: str | None = None,
) -> None:
    """Clear user default_view_id pointers when a view is deleted or unshared back to private."""
    stmt = select(UserViewPreference).where(
        UserViewPreference.project_id == project_id,
        UserViewPreference.default_view_id == view_id,
    )
    if keep_user_id is not None:
        stmt = stmt.where(UserViewPreference.user_id != keep_user_id)
    for pref in db.scalars(stmt):
        pref.default_view_id = None


# ================= In-Place Presentation Layout Update (Decoupled from twin.revision / Outbox) =================


@router.put("/twins/{twin_id}/layout")
def put_twin_layout(
    twin_id: str,
    body: TwinLayoutUpdateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-ARCH-04: Save shared presentation x/y layout coordinates without incrementing twin.revision or emitting Outbox.

    Requires `model:write` because this mutates shared `Component.layout` visible to all project members.
    Read-only roles (`viewer`, `auditor`) persist personal layouts via `PUT /projects/{id}/views/{view_id}/layout`.
    """
    twin, project_id = require_twin_permission(db, actor, twin_id, "model:write")
    raw_positions = {k: {"x": pos.x, "y": pos.y} for k, pos in body.positions.items()}
    updated_count = update_twin_layout_in_place(db, twin.id, raw_positions)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="twin.layout.update",
        resource_type="twin",
        resource_id=twin.id,
        project_id=project_id,
        revision=twin.revision,
        details={"updated_count": updated_count, "requested_count": len(raw_positions)},
    )
    commit(db)
    return {
        "twin_id": twin.id,
        "project_id": project_id,
        "revision": twin.revision,
        "updated_count": updated_count,
    }


# ================= Layers =================


@router.get("/projects/{project_id}/layers")
def list_layers(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="layer")
    rows = db.scalars(
        select(LayerDefinition).where(LayerDefinition.project_id == project_id).order_by(LayerDefinition.name)
    )
    return [serialize_layer(r) for r in rows if is_definition_visible_to_actor(r.scope, r.owner_user_id, actor)]


@router.post("/projects/{project_id}/layers", status_code=201)
def post_layer(
    project_id: str,
    body: LayerCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="layer")
    if is_builtin_layer_key(body.key):
        raise HTTPException(
            status_code=403,
            detail="Built-in layer keys cannot be overwritten; clone the built-in layer as a template instead",
        )
    try:
        row = create_layer(db, project_id, actor, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Layer key already exists in this scope") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="layer.create",
        resource_type="layer",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "scope": row.scope, "layer_kind": row.layer_kind},
    )
    _commit_or_409(db, "Layer key already exists in this scope")
    return serialize_layer(row)


@router.put("/projects/{project_id}/layers/{layer_id}")
def put_layer(
    project_id: str,
    layer_id: str,
    body: LayerUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    row = _get_accessible_def(db, LayerDefinition, layer_id, project_id, actor)
    if row.is_builtin:
        raise HTTPException(
            status_code=403,
            detail="Built-in layer definitions are read-only; clone as template to customize",
        )
    target_scope = body.scope or row.scope
    _require_scope_change_permission(db, actor, project_id, row, target_scope, resource_type="layer")
    try:
        update_layer(db, row, actor, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Layer key conflict in target scope") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="layer.update",
        resource_type="layer",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "scope": row.scope, "version": row.version},
    )
    _commit_or_409(db, "Layer key conflict in target scope")
    return serialize_layer(row)


@router.delete("/projects/{project_id}/layers/{layer_id}", status_code=204)
def delete_layer(
    project_id: str,
    layer_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    row = _get_accessible_def(db, LayerDefinition, layer_id, project_id, actor)
    if row.is_builtin:
        raise HTTPException(
            status_code=403,
            detail="Built-in layer definitions are read-only and cannot be deleted",
        )
    _require_scope_write_permission(db, actor, project_id, row.scope, resource_type="layer")
    key, scope = row.key, row.scope
    db.delete(row)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="layer.delete",
        resource_type="layer",
        resource_id=layer_id,
        project_id=project_id,
        details={"key": key, "scope": scope},
    )
    commit(db)
    return Response(status_code=204)


@router.get("/projects/{project_id}/layers/{layer_id}/memberships")
def list_layer_memberships(
    project_id: str,
    layer_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="layer")
    layer = _get_accessible_def(db, LayerDefinition, layer_id, project_id, actor)
    rows = db.scalars(
        select(LayerMembership)
        .where(LayerMembership.project_id == project_id, LayerMembership.layer_id == layer.id)
        .order_by(LayerMembership.component_uid)
    )
    return [
        {
            "id": r.id,
            "layer_id": r.layer_id,
            "component_uid": r.component_uid,
            "mode": r.mode,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.post("/projects/{project_id}/layers/{layer_id}/memberships", status_code=201)
def post_layer_membership(
    project_id: str,
    layer_id: str,
    body: LayerMembershipUpsert,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    layer = _get_accessible_def(db, LayerDefinition, layer_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, layer.scope, resource_type="layer")
    try:
        row = upsert_layer_membership(db, project_id, layer, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent layer membership conflict") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="layer.membership.upsert",
        resource_type="layer",
        resource_id=layer.id,
        project_id=project_id,
        details={"component_uid": row.component_uid, "mode": row.mode},
    )
    _commit_or_409(db, "Concurrent layer membership conflict")
    return {
        "id": row.id,
        "layer_id": row.layer_id,
        "component_uid": row.component_uid,
        "mode": row.mode,
        "created_at": row.created_at,
    }


@router.delete("/projects/{project_id}/layers/{layer_id}/memberships/{component_uid}", status_code=204)
def delete_layer_membership(
    project_id: str,
    layer_id: str,
    component_uid: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    layer = _get_accessible_def(db, LayerDefinition, layer_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, layer.scope, resource_type="layer")
    row = db.scalar(
        select(LayerMembership).where(
            LayerMembership.project_id == project_id,
            LayerMembership.layer_id == layer.id,
            LayerMembership.component_uid == component_uid,
        )
    )
    if not row:
        raise HTTPException(status_code=404, detail="Membership not found")
    db.delete(row)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="layer.membership.delete",
        resource_type="layer",
        resource_id=layer.id,
        project_id=project_id,
        details={"component_uid": component_uid},
    )
    commit(db)
    return Response(status_code=204)


@router.get("/projects/{project_id}/layers/{layer_id}/summary")
def get_layer_summary(
    project_id: str,
    layer_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="layer")
    layer = _get_accessible_def(db, LayerDefinition, layer_id, project_id, actor)
    return summarize_layer_memberships(db, project_id, layer)


# ================= Overlays =================


@router.get("/projects/{project_id}/overlays")
def list_overlays(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="overlay")
    rows = db.scalars(
        select(OverlayDefinition).where(OverlayDefinition.project_id == project_id).order_by(OverlayDefinition.name)
    )
    return [serialize_overlay(r) for r in rows if is_definition_visible_to_actor(r.scope, r.owner_user_id, actor)]


@router.post("/projects/{project_id}/overlays", status_code=201)
def post_overlay(
    project_id: str,
    body: OverlayCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="overlay", is_overlay=True)
    if is_builtin_overlay_key(body.key):
        raise HTTPException(
            status_code=403,
            detail=f"Built-in overlay key '{body.key}' is read-only; clone it as a custom template instead",
        )
    try:
        row = create_overlay(db, project_id, actor, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Overlay key already exists in this scope") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="overlay.create",
        resource_type="overlay",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "scope": row.scope, "source_kind": row.source_kind},
    )
    _commit_or_409(db, "Overlay key already exists in this scope")
    return serialize_overlay(row)


@router.put("/projects/{project_id}/overlays/{overlay_id}")
def put_overlay(
    project_id: str,
    overlay_id: str,
    body: OverlayUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    row = _get_accessible_def(db, OverlayDefinition, overlay_id, project_id, actor)
    target_scope = body.scope or row.scope
    _require_scope_change_permission(
        db, actor, project_id, row, target_scope, resource_type="overlay", is_overlay=True
    )
    try:
        update_overlay(db, row, body)
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Overlay key conflict in target scope") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="overlay.update",
        resource_type="overlay",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "scope": row.scope, "version": row.version},
    )
    _commit_or_409(db, "Overlay key conflict in target scope")
    return serialize_overlay(row)


@router.delete("/projects/{project_id}/overlays/{overlay_id}", status_code=204)
def delete_overlay(
    project_id: str,
    overlay_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    row = _get_accessible_def(db, OverlayDefinition, overlay_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, row.scope, resource_type="overlay", is_overlay=True)
    key, scope = row.key, row.scope
    db.delete(row)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="overlay.delete",
        resource_type="overlay",
        resource_id=overlay_id,
        project_id=project_id,
        details={"key": key, "scope": scope},
    )
    commit(db)
    return Response(status_code=204)


# ================= Views, Layouts & Safe Import/Export =================


@router.get("/projects/{project_id}/views")
def list_views(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    rows = db.scalars(
        select(ViewDefinition).where(ViewDefinition.project_id == project_id).order_by(ViewDefinition.name)
    )
    return [serialize_view(r) for r in rows if is_definition_visible_to_actor(r.scope, r.owner_user_id, actor)]


@router.post("/projects/{project_id}/views", status_code=201)
def post_view(
    project_id: str,
    body: ViewCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="view")
    if is_builtin_preset_key(body.key):
        raise HTTPException(
            status_code=403,
            detail=f"Built-in preset key '{body.key}' is read-only; clone it as a custom view instead",
        )
    try:
        row = create_view(db, project_id, actor, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc) if isinstance(exc, ViewConflictError) else "View key or default conflict in this scope") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.create",
        resource_type="view",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "scope": row.scope, "view_mode": row.view_mode},
    )
    _commit_or_409(db, "View key or default conflict in this scope")
    return serialize_view(row)


@router.get("/projects/{project_id}/views/{view_id}")
def get_view_detail(
    project_id: str,
    view_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-13..16 (INFRA-176): Retrieve a single saved view with strict private isolation."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    row = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    return serialize_view(row)


@router.post("/projects/{project_id}/views/{view_id}/duplicate", status_code=201)
def duplicate_view_endpoint(
    project_id: str,
    view_id: str,
    body: ViewDuplicateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-13 (INFRA-176): Duplicate an accessible saved view safely with private anti-leak."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    src = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="view")

    base_key = body.key or f"{src.key}_copy"
    target_key = base_key
    if body.key is None:
        existing_stmt = select(ViewDefinition.key).where(
            ViewDefinition.project_id == project_id,
            ViewDefinition.scope == body.scope,
        )
        if body.scope == "private":
            existing_stmt = existing_stmt.where(ViewDefinition.owner_user_id == actor.id)
        existing_keys = set(db.scalars(existing_stmt))
        suffix = 2
        while target_key in existing_keys:
            target_key = f"{base_key}_{suffix}"
            suffix += 1
    if is_builtin_preset_key(target_key):
        raise HTTPException(
            status_code=403,
            detail="Duplicated view key must not reuse a reserved built-in preset key",
        )
    target_name = body.name or f"{src.name} (Copy)"
    try:
        create_req = ViewCreate(
            key=target_key,
            name=target_name,
            twin_id=src.twin_id,
            view_mode=src.view_mode,
            perspective=src.perspective,
            scope=body.scope,
            snapshot_id=src.snapshot_id,
            simulation_run_id=src.simulation_run_id,
            description=src.description or "",
            config=dict(src.config_json or {}),
            is_default=False,
        )
        row = create_view(db, project_id, actor, create_req)
        src_layouts = list(
            db.scalars(
                select(ViewLayout).where(
                    ViewLayout.project_id == project_id,
                    ViewLayout.view_id == src.id,
                )
            )
        )
        for sl in src_layouts:
            db.add(
                ViewLayout(
                    project_id=project_id,
                    view_id=row.id,
                    component_uid=sl.component_uid,
                    x=sl.x,
                    y=sl.y,
                    width=sl.width,
                    height=sl.height,
                    collapsed=sl.collapsed,
                    locked=sl.locked,
                    layout_version=1,
                )
            )
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "View key already exists in this scope",
        ) from exc
    except (InvalidModel, ValidationError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.duplicate",
        resource_type="view",
        resource_id=row.id,
        project_id=project_id,
        details={"source_view_id": src.id, "key": row.key, "scope": row.scope},
    )
    _commit_or_409(db, "View key already exists in this scope")
    return serialize_view(row)


@router.post("/projects/{project_id}/views/{view_id}/share")
def share_view_endpoint(
    project_id: str,
    view_id: str,
    body: ViewShareRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-15 (INFRA-176): Share or unshare a saved view with owner/RBAC guard, view_version 409 & AuditLog."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    row = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    _require_scope_change_permission(db, actor, project_id, row, body.scope, resource_type="view")
    if row.view_version != body.expected_view_version:
        raise HTTPException(status_code=409, detail="View changed concurrently; reload before sharing")
    old_scope = row.scope
    try:
        share_view(db, row, body.scope)
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "View key conflict in target scope",
        ) from exc
    if old_scope != "private" and row.scope == "private":
        _clear_dangling_default_prefs(db, project_id, row.id, keep_user_id=row.owner_user_id)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.share",
        resource_type="view",
        resource_id=row.id,
        project_id=project_id,
        details={
            "key": row.key,
            "old_scope": old_scope,
            "new_scope": row.scope,
            "scope": row.scope,
            "view_version": row.view_version,
        },
    )
    _commit_or_409(db, "View key conflict in target scope")
    return serialize_view(row)


@router.post("/projects/{project_id}/views/{view_id}/set-default")
def set_default_view_endpoint(
    project_id: str,
    view_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-14 (INFRA-176): Set an accessible saved view as the current user's default view."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:write_personal", resource_type="view_preference")
    view = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    existing = db.scalar(
        select(UserViewPreference).where(
            UserViewPreference.project_id == project_id,
            UserViewPreference.user_id == actor.id,
        )
    )
    pref_req = UserViewPreferenceUpdate(
        default_view_id=view.id,
        ui_mode=existing.ui_mode if existing else "basic",
        theme=existing.theme if existing else "dark",
        reduced_motion=bool(existing.reduced_motion) if existing else False,
        preferences=dict(existing.preferences_json or {}) if existing else {},
    )
    try:
        pref = upsert_user_view_preference(db, project_id, actor, pref_req)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent view preferences update conflict") from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.set_default",
        resource_type="view",
        resource_id=view.id,
        project_id=project_id,
        details={"key": view.key, "scope": view.scope},
    )
    _commit_or_409(db, "Concurrent view preferences update conflict")
    return serialize_preference(pref)


@router.put("/projects/{project_id}/views/{view_id}")
def put_view(
    project_id: str,
    view_id: str,
    body: ViewUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    row = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    target_scope = body.scope or row.scope
    _require_scope_change_permission(db, actor, project_id, row, target_scope, resource_type="view")
    if row.view_version != body.expected_view_version:
        raise HTTPException(status_code=409, detail="View changed concurrently; reload before saving")
    old_scope = row.scope
    try:
        update_view(db, row, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc) if isinstance(exc, ViewConflictError) else "View key or default conflict in target scope") from exc
    if old_scope != "private" and row.scope == "private":
        _clear_dangling_default_prefs(db, project_id, row.id, keep_user_id=row.owner_user_id)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.share" if old_scope != row.scope else "view.update",
        resource_type="view",
        resource_id=row.id,
        project_id=project_id,
        details={"key": row.key, "old_scope": old_scope, "scope": row.scope, "view_version": row.view_version},
    )
    _commit_or_409(db, "View key or default conflict in target scope")
    return serialize_view(row)


@router.delete("/projects/{project_id}/views/{view_id}", status_code=204)
def delete_view(
    project_id: str,
    view_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    row = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, row.scope, resource_type="view")
    key, scope = row.key, row.scope
    # Clear any user preferences pointing to the deleted view (never touches domain model)
    _clear_dangling_default_prefs(db, project_id, view_id)
    db.delete(row)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.delete",
        resource_type="view",
        resource_id=view_id,
        project_id=project_id,
        details={"key": key, "scope": scope},
    )
    commit(db)
    return Response(status_code=204)


@router.get("/projects/{project_id}/views/{view_id}/layout")
def get_view_layout(
    project_id: str,
    view_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    view = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    rows = db.scalars(
        select(ViewLayout)
        .where(ViewLayout.project_id == project_id, ViewLayout.view_id == view.id)
        .order_by(ViewLayout.component_uid)
    )
    cfg = view.config_json or {}
    return {
        "view_id": view.id,
        "project_id": project_id,
        "camera": cfg.get("camera"),
        "layout_algorithm": cfg.get("layout_algorithm", "manual"),
        "entries": [serialize_view_layout(r) for r in rows],
    }


@router.put("/projects/{project_id}/views/{view_id}/layout")
def put_view_layout(
    project_id: str,
    view_id: str,
    body: ViewLayoutUpdateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    view = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, view.scope, resource_type="view")
    try:
        rows = replace_view_layout(db, project_id, view, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent view layout write conflict") from exc
    _commit_or_409(db, "Concurrent view layout write conflict")
    cfg = view.config_json or {}
    return {
        "view_id": view.id,
        "project_id": project_id,
        "camera": cfg.get("camera"),
        "layout_algorithm": cfg.get("layout_algorithm", "manual"),
        "entries": [serialize_view_layout(r) for r in rows],
    }


@router.patch("/projects/{project_id}/views/{view_id}/layout")
def patch_view_layout_endpoint(
    project_id: str,
    view_id: str,
    body: ViewLayoutPatchRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-17..20 (INFRA-177): Lightweight incremental layout/pin/camera patch on drag-stop or auto-layout."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    view = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, view.scope, resource_type="view")
    try:
        rows = patch_view_layout(db, project_id, view, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "Concurrent view layout write conflict",
        ) from exc
    _commit_or_409(db, "Concurrent view layout write conflict")
    cfg = view.config_json or {}
    return {
        "view_id": view.id,
        "project_id": project_id,
        "camera": cfg.get("camera"),
        "layout_algorithm": cfg.get("layout_algorithm", "manual"),
        "entries": [serialize_view_layout(r) for r in rows],
    }


@router.delete("/projects/{project_id}/views/{view_id}/layout", status_code=204)
def delete_view_layout_endpoint(
    project_id: str,
    view_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-21 (INFRA-177): Reset per-view layout overrides back to base twin coordinates."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    view = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    _require_scope_write_permission(db, actor, project_id, view.scope, resource_type="view")
    removed_count = reset_view_layout(db, project_id, view)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.layout_reset",
        resource_type="view",
        resource_id=view.id,
        project_id=project_id,
        details={"key": view.key, "scope": view.scope, "removed_entries": removed_count},
    )
    commit(db)
    return Response(status_code=204)


_EXPORT_AUDIT_DEDUP_SECONDS = 5.0
_EXPORT_AUDIT_LOCK = threading.Lock()
_EXPORT_AUDIT_CACHE: dict[tuple[str, str], float] = {}


def _should_record_export_audit(actor_id: str, view_id: str) -> bool:
    """Thread-safe process-local deduplication guard for rapid view.export audit events."""
    now = time.monotonic()
    key = (actor_id, view_id)
    with _EXPORT_AUDIT_LOCK:
        last = _EXPORT_AUDIT_CACHE.get(key)
        if last is not None and (now - last) < _EXPORT_AUDIT_DEDUP_SECONDS:
            return False
        if len(_EXPORT_AUDIT_CACHE) > 2048:
            cutoff = now - _EXPORT_AUDIT_DEDUP_SECONDS
            stale = [k for k, ts in _EXPORT_AUDIT_CACHE.items() if ts < cutoff]
            for k in stale:
                _EXPORT_AUDIT_CACHE.pop(k, None)
        _EXPORT_AUDIT_CACHE[key] = now
        return True


@router.get("/projects/{project_id}/views/{view_id}/export")
@router.post("/projects/{project_id}/views/{view_id}/export")
def export_view_bundle(
    project_id: str,
    view_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-16 (INFRA-176 / INFRA-369): Export a portable, raw-importable ViewImportRequest bundle
    without internal IDs/owner PII. Supports both GET and POST and deduplicates rapid repeat audit entries."""
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view")
    view = _get_accessible_def(db, ViewDefinition, view_id, project_id, actor)
    bundle = serialize_view_for_export(view)
    if _should_record_export_audit(actor.id, view.id):
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="view.export",
            resource_type="view",
            resource_id=view.id,
            project_id=project_id,
            details={"key": view.key, "scope": view.scope, "view_version": view.view_version},
        )
        commit(db)
    return bundle


@router.post("/projects/{project_id}/views/import", status_code=201)
def import_view_bundle(
    project_id: str,
    body: ViewImportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    created_layers = 0
    created_overlays = 0
    created_views = 0
    try:
        for l_in in body.layers:
            _require_scope_write_permission(db, actor, project_id, l_in.scope, resource_type="layer")
            if is_builtin_layer_key(l_in.key):
                db.rollback()
                raise HTTPException(
                    status_code=403,
                    detail=f"Built-in layer key '{l_in.key}' cannot be overwritten via import",
                )
            create_layer(db, project_id, actor, l_in)
            created_layers += 1
        for o_in in body.overlays:
            _require_scope_write_permission(db, actor, project_id, o_in.scope, resource_type="overlay", is_overlay=True)
            if is_builtin_overlay_key(o_in.key):
                db.rollback()
                raise HTTPException(
                    status_code=403,
                    detail=f"Built-in overlay key '{o_in.key}' cannot be overwritten via import",
                )
            create_overlay(db, project_id, actor, o_in)
            created_overlays += 1
        for v_in in body.views:
            _require_scope_write_permission(db, actor, project_id, v_in.scope, resource_type="view")
            if is_builtin_preset_key(v_in.key):
                db.rollback()
                raise HTTPException(
                    status_code=403,
                    detail=f"Built-in preset key '{v_in.key}' cannot be overwritten via import",
                )
            create_view(db, project_id, actor, v_in)
            created_views += 1
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "Duplicate key in imported view/layer/overlay definitions",
        ) from exc

    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.import",
        resource_type="view",
        resource_id=project_id,
        project_id=project_id,
        details={
            "layers_created": created_layers,
            "overlays_created": created_overlays,
            "views_created": created_views,
        },
    )
    _commit_or_409(db, "Duplicate key in imported view/layer/overlay definitions")
    return {
        "layers_created": created_layers,
        "overlays_created": created_overlays,
        "views_created": created_views,
    }


# ================= User View Preferences =================


@router.get("/projects/{project_id}/view-preferences")
def get_view_preferences(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:read", resource_type="view_preference")
    row = db.scalar(
        select(UserViewPreference).where(
            UserViewPreference.project_id == project_id,
            UserViewPreference.user_id == actor.id,
        )
    )
    if not row:
        return {
            "project_id": project_id,
            "user_id": actor.id,
            "default_view_id": None,
            "ui_mode": "basic",
            "theme": "dark",
            "reduced_motion": False,
            "preferences": {},
        }
    return serialize_preference(row)


@router.put("/projects/{project_id}/view-preferences")
def put_view_preferences(
    project_id: str,
    body: UserViewPreferenceUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    found(db, Project, project_id)
    require_project_permission(db, actor, project_id, "view:write_personal", resource_type="view_preference")
    try:
        row = upsert_user_view_preference(db, project_id, actor, body)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Concurrent view preferences update conflict") from exc
    _commit_or_409(db, "Concurrent view preferences update conflict")
    return serialize_preference(row)


# ================= Built-in 11 Layers Registry, Clone & Visibility Resolver (VIEW-MS-B) =================


@router.get("/views/builtin-layers")
def get_builtin_layers_endpoint(
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-LAYER-01..02: Return the read-only 11 Built-in Infrastructure Layers registry and deterministic mappings."""
    _ = actor
    return get_builtin_layers_metadata()


@router.post("/projects/{project_id}/layers/clone-builtin/{builtin_key}", status_code=201)
def clone_builtin_layer_endpoint(
    project_id: str,
    builtin_key: str,
    body: BuiltinLayerCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-LAYER-01: Clone a protected built-in layer definition as a customizable user/project template."""
    found(db, Project, project_id)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="layer")
    builtin = get_builtin_layer(builtin_key)
    if not builtin:
        raise HTTPException(status_code=404, detail=f"Built-in layer '{builtin_key}' not found")
    if body.key:
        target_key = body.key
    else:
        base_key = f"{builtin['key']}_custom"
        key_query = select(LayerDefinition.key).where(
            LayerDefinition.project_id == project_id,
            LayerDefinition.scope == body.scope,
        )
        if body.scope == "private":
            key_query = key_query.where(LayerDefinition.owner_user_id == actor.id)
        existing_keys = set(db.scalars(key_query))
        target_key = base_key
        suffix = 2
        while target_key in existing_keys:
            target_key = f"{base_key}_{suffix}"
            suffix += 1
    if is_builtin_layer_key(target_key):
        raise HTTPException(
            status_code=403,
            detail="Cloned layer key must not reuse a reserved built-in layer key",
        )
    target_name = body.name or f"{builtin['name']} (Copy)"
    clone_rules = build_clone_rules_for_builtin_layer(builtin)
    try:
        create_req = LayerCreate(
            key=target_key,
            name=target_name,
            layer_kind="hybrid",
            scope=body.scope,
            description=builtin["description"],
            rules=clone_rules,
        )
        row = create_layer(db, project_id, actor, create_req)
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "Layer key already exists in this scope",
        ) from exc
    except (InvalidModel, ValidationError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="layer.clone_builtin",
        resource_type="layer",
        resource_id=row.id,
        project_id=project_id,
        details={"source_builtin_key": builtin_key, "key": row.key, "scope": row.scope},
    )
    _commit_or_409(db, "Layer key already exists in this scope")
    return serialize_layer(row)


@router.post("/projects/{project_id}/twins/{twin_id}/visibility/resolve")
def resolve_twin_visibility_endpoint(
    project_id: str,
    twin_id: str,
    body: VisibilityResolveRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-LAYER-05..16 / VIEW-REL-01..09: Read-only deterministic visibility, lock, explain & cross-layer edge resolver."""
    found(db, Project, project_id)
    twin, twin_project_id = require_twin_permission(db, actor, twin_id, "view:read")
    if twin_project_id != project_id:
        raise HTTPException(status_code=404, detail="Twin not found in project")
    model = read_model(db, twin.id)
    used_type_keys = sorted({comp.type_key for comp in model.components})
    ct_map = (
        {
            (ct.key, ct.version): ct.category
            for ct in db.scalars(select(ComponentType).where(ComponentType.key.in_(used_type_keys)))
        }
        if used_type_keys
        else {}
    )

    # Collect authorized custom memberships in this project (RBAC-filtered & deterministically ordered BEFORE resolution)
    accessible_layers = {
        row.id: row
        for row in db.scalars(
            select(LayerDefinition)
            .where(LayerDefinition.project_id == project_id)
            .order_by(LayerDefinition.id)
        )
        if is_definition_visible_to_actor(row.scope, row.owner_user_id, actor)
    }
    extra_by_uid: dict[str, list[dict]] = {}
    if accessible_layers:
        for mem in db.scalars(
            select(LayerMembership)
            .where(
                LayerMembership.project_id == project_id,
                LayerMembership.layer_id.in_(list(accessible_layers.keys())),
            )
            .order_by(LayerMembership.layer_id, LayerMembership.component_uid, LayerMembership.id)
        ):
            layer_row = accessible_layers[mem.layer_id]
            extra_by_uid.setdefault(mem.component_uid, []).append(
                {
                    "layer_id": layer_row.id,
                    "layer_key": layer_row.key,
                    "layer_name": layer_row.name,
                    "layer_name_pl": layer_row.name,
                    "scope": layer_row.scope,
                    "mode": mem.mode,
                    "match_source": f"project_membership:{layer_row.key}",
                }
            )

    # Lazily compute warning/CVE sets ONLY when requested via master_filter (parity with frontend, 0 overhead otherwise)
    warning_component_ids: set[str] = set()
    if body.master_filter.only_warnings and model.components:
        try:
            report = analyze(db, model)
        except InvalidModel as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        for issue in report.get("compatibility_issues") or []:
            cid = issue.get("component_id")
            if cid and issue.get("severity") in ("error", "warning"):
                warning_component_ids.add(str(cid))
        for prov in report.get("providers") or []:
            util = prov.get("utilization_pct") or {}
            if (util.get("cpu_cores") or 0) > 100 or (util.get("memory_gb") or 0) > 100:
                warning_component_ids.add(str(prov["id"]))

    cve_component_ids: set[str] = set()
    if body.master_filter.only_with_cves and model.components:
        try:
            vm = match_model_vulnerabilities(db, model)
        except InvalidModel as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        for comp_match in vm.get("components") or []:
            if int(comp_match.get("vulnerability_count") or 0) > 0:
                cve_component_ids.add(str(comp_match["component_id"]))

    cfg = VisibilityConfig(
        layer_visibility=dict(body.layer_visibility),
        layer_opacity={k: float(v) for k, v in body.layer_opacity.items()},
        strict_exclude_layers=set(body.strict_exclude_layers),
        layer_locks={
            k: LayerLockConfig(layout=v.layout, config=v.config, edit=v.edit)
            for k, v in body.layer_locks.items()
        },
        solo_layer_keys=set(body.solo_layer_keys),
        solo_others_mode=body.solo_others_mode,
        multi_layer_policy=body.multi_layer_policy,
        multi_layer_lock_policy=body.multi_layer_lock_policy,
        global_ghost_opacity=body.global_ghost_opacity,
        component_opacity=body.component_opacity,
        edge_opacity=body.edge_opacity,
        label_opacity=body.label_opacity,
        dim_unselected=body.dim_unselected,
        unselected_opacity=body.unselected_opacity,
        selected_component_ids=set(body.selected_component_ids),
        override_hidden_component_ids=set(body.override_hidden_component_ids),
        temp_revealed_component_ids=set(body.temp_revealed_component_ids),
        temp_revealed_layer_keys=set(body.temp_revealed_layer_keys),
        master_filter=MasterFilterConfig(
            search_query=body.master_filter.search_query,
            categories=tuple(body.master_filter.categories),
            type_keys=tuple(body.master_filter.type_keys),
            only_warnings=body.master_filter.only_warnings,
            only_with_cves=body.master_filter.only_with_cves,
        ),
        warning_component_ids=warning_component_ids,
        cve_component_ids=cve_component_ids,
    )

    resolved_nodes: dict[str, dict] = {}
    node_meta: dict[str, dict] = {}
    counts = {"visible": 0, "ghost": 0, "hidden": 0}
    layer_counts: dict[str, int] = {}
    layer_counts_by_ref: dict[str, int] = {}

    for comp in model.components:
        cat = ct_map.get((comp.type_key, comp.type_version))
        res = resolve_component_visibility(
            component_id=comp.id,
            component_uid=comp.component_uid,
            name=comp.name,
            type_key=comp.type_key,
            category=cat,
            properties=comp.properties,
            cfg=cfg,
            extra_layer_memberships=extra_by_uid.get(comp.component_uid or "", []),
        )
        resolved_nodes[comp.id] = res
        node_meta[comp.id] = {"id": comp.id, "name": comp.name, "type_key": comp.type_key, "category": cat}
        counts[res["effective_visibility"]] += 1
        for m in res["member_layers"]:
            layer_counts[m["layer_key"]] = layer_counts.get(m["layer_key"], 0) + 1
            ref = m["layer_ref"]
            layer_counts_by_ref[ref] = layer_counts_by_ref.get(ref, 0) + 1

    edge_result = resolve_cross_layer_edges(
        relationships=[r.model_dump() for r in model.relationships],
        resolved_nodes=resolved_nodes,
        node_meta=node_meta,
        edge_mode=body.edge_mode,
        selected_edge_types=set(body.selected_edge_types),
        selected_component_ids=set(body.selected_component_ids),
        edge_opacity=body.edge_opacity,
        ghost_opacity=body.global_ghost_opacity,
    )

    explain_payload = resolved_nodes.get(body.explain_component_id) if body.explain_component_id else None

    return {
        "twin_id": twin.id,
        "project_id": project_id,
        "revision": twin.revision,
        "summary": {**counts, "total": len(model.components)},
        "layer_counts": layer_counts,
        "layer_counts_by_ref": layer_counts_by_ref,
        "components": resolved_nodes,
        "visible_edges": edge_result["visible_edges"],
        "hidden_dependencies_by_node": edge_result["hidden_dependencies_by_node"],
        "explain": explain_payload,
    }


# ================= Built-in 21 Analytical Overlays Registry, Clone & Evaluator (VIEW-MS-C1) =================


@router.get("/views/builtin-overlays")
def get_builtin_overlays_endpoint(
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-OVL-01: Return the read-only Built-in Analytical Overlay Library metadata and legends."""
    _ = actor
    return get_builtin_overlays_metadata()


@router.post("/projects/{project_id}/overlays/clone-builtin/{builtin_key}", status_code=201)
def clone_builtin_overlay_endpoint(
    project_id: str,
    builtin_key: str,
    body: BuiltinOverlayCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-OVL-01: Clone a protected built-in overlay definition as a customizable user/project template."""
    found(db, Project, project_id)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="overlay", is_overlay=True)
    builtin = get_builtin_overlay(builtin_key)
    if not builtin:
        raise HTTPException(status_code=404, detail=f"Built-in overlay '{builtin_key}' not found")
    if body.key:
        target_key = body.key
    else:
        base_key = f"{builtin['key']}_custom"
        key_query = select(OverlayDefinition.key).where(
            OverlayDefinition.project_id == project_id,
            OverlayDefinition.scope == body.scope,
        )
        if body.scope == "private":
            key_query = key_query.where(OverlayDefinition.owner_user_id == actor.id)
        existing_keys = set(db.scalars(key_query))
        target_key = base_key
        suffix = 2
        while target_key in existing_keys:
            target_key = f"{base_key}_{suffix}"
            suffix += 1
    if is_builtin_overlay_key(target_key):
        raise HTTPException(
            status_code=403,
            detail="Cloned overlay key must not reuse a reserved built-in overlay key",
        )
    target_name = body.name or f"{builtin['name']} (Copy)"
    clone_payload = build_clone_payload_for_builtin_overlay(builtin)
    try:
        create_req = OverlayCreate(
            key=target_key,
            name=target_name,
            source_kind=clone_payload["source_kind"],
            scope=body.scope,
            description=builtin["description"],
            data_binding=clone_payload["data_binding"],
            visual_mapping=clone_payload["visual_mapping"],
            channels=clone_payload["channels"],
            legend=clone_payload["legend"],
        )
        row = create_overlay(db, project_id, actor, create_req)
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "Overlay key already exists in this scope",
        ) from exc
    except (InvalidModel, ValidationError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="overlay.clone_builtin",
        resource_type="overlay",
        resource_id=row.id,
        project_id=project_id,
        details={"source_builtin_key": builtin_key, "key": row.key, "scope": row.scope},
    )
    _commit_or_409(db, "Overlay key already exists in this scope")
    return serialize_overlay(row)


@router.post("/projects/{project_id}/twins/{twin_id}/overlays/evaluate")
def evaluate_twin_overlay_endpoint(
    project_id: str,
    twin_id: str,
    body: OverlayEvaluateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-OVL-01..21: Read-only deterministic server-side built-in overlay evaluator (0 revision bump, 0 outbox)."""
    require_project_permission(db, actor, project_id, "view:read")
    if body.overlay_key.startswith("sec_"):
        require_project_permission(db, actor, project_id, "security:read", resource_type="overlay")
    else:
        require_project_permission(db, actor, project_id, "model:read", resource_type="overlay")
    twin = db.get(Twin, twin_id)
    if twin is None or twin.project_id != project_id:
        raise HTTPException(status_code=404, detail="Twin not found in project")
    builtin = get_builtin_overlay(body.overlay_key)
    if not builtin:
        raise HTTPException(status_code=404, detail=f"Built-in overlay '{body.overlay_key}' not found")

    model = read_model(db, twin.id)
    used_type_keys = sorted({comp.type_key for comp in model.components})
    ct_map = (
        {
            (ct.key, ct.version): ct.category
            for ct in db.scalars(select(ComponentType).where(ComponentType.key.in_(used_type_keys)))
        }
        if used_type_keys
        else {}
    )

    analysis_report: dict | None = None
    vuln_match_res: dict | None = None
    if body.overlay_key in ("avail_redundancy_spof", "perf_utilization", "model_validation") and model.components:
        try:
            analysis_report = analyze(db, model)
        except InvalidModel as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.overlay_key in ("sec_vulnerabilities", "sec_misconfigurations") and model.components:
        try:
            vuln_match_res = match_model_vulnerabilities(db, model)
        except InvalidModel as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    evaluated = evaluate_builtin_overlay_server(
        overlay_key=body.overlay_key,
        model=model,
        category_by_type=ct_map,
        analysis_report=analysis_report,
        vuln_match=vuln_match_res,
    )
    return {
        "twin_id": twin.id,
        "project_id": project_id,
        "revision": twin.revision,
        **evaluated,
    }


# ================= Built-in 11 View Presets & Simulation Visualization Contract (VIEW-MS-C2) =================


@router.get("/views/builtin-presets")
def get_builtin_presets(actor: Actor = Depends(get_current_actor)):
    """VIEW-PRESET-01..12: Return the versioned read-only 11 Built-in View Presets registry."""
    _ = actor
    return get_builtin_presets_metadata()


@router.post("/projects/{project_id}/views/clone-builtin/{builtin_key}", status_code=201)
def clone_builtin_preset_endpoint(
    project_id: str,
    builtin_key: str,
    body: BuiltinPresetCloneRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-PRESET-01: Clone a protected built-in preset into a customizable user/project ViewDefinition."""
    found(db, Project, project_id)
    _require_scope_write_permission(db, actor, project_id, body.scope, resource_type="view")
    preset = get_builtin_preset(builtin_key)
    if not preset:
        raise HTTPException(status_code=404, detail=f"Built-in preset '{builtin_key}' not found")
    base_key = body.key or f"{builtin_key}_custom"
    target_key = base_key
    if body.key is None:
        existing_stmt = select(ViewDefinition.key).where(
            ViewDefinition.project_id == project_id,
            ViewDefinition.scope == body.scope,
        )
        if body.scope == "private":
            existing_stmt = existing_stmt.where(ViewDefinition.owner_user_id == actor.id)
        existing_keys = set(db.scalars(existing_stmt))
        suffix = 2
        while target_key in existing_keys:
            target_key = f"{base_key}_{suffix}"
            suffix += 1
    if is_builtin_preset_key(target_key):
        raise HTTPException(
            status_code=403,
            detail="Cloned view key must not reuse a reserved built-in preset key",
        )
    target_name = body.name or f"{preset['name']} (Copy)"
    clone_payload = build_clone_view_payload_for_builtin_preset(preset)
    try:
        create_req = ViewCreate(
            key=target_key,
            name=target_name,
            twin_id=body.twin_id,
            view_mode=clone_payload["view_mode"],
            perspective=clone_payload["perspective"],
            scope=body.scope,
            description=clone_payload["description"],
            config=clone_payload["config"],
            is_default=False,
        )
        row = create_view(db, project_id, actor, create_req)
    except (ViewConflictError, IntegrityError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=str(exc) if isinstance(exc, ViewConflictError) else "View key already exists in this scope",
        ) from exc
    except (InvalidModel, ValidationError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="view.clone_builtin",
        resource_type="view",
        resource_id=row.id,
        project_id=project_id,
        details={"source_builtin_key": builtin_key, "key": row.key, "scope": row.scope},
    )
    _commit_or_409(db, "View key already exists in this scope")
    return serialize_view(row)


@router.post("/projects/{project_id}/twins/{twin_id}/simulations/visualize")
def visualize_twin_simulation_endpoint(
    project_id: str,
    twin_id: str,
    body: SimulationVisualizeRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """VIEW-SIM-01..10,19,20: Read-only multidimensional simulation visualization, freshness & RBAC-safe off-view impact."""
    require_project_permission(db, actor, project_id, "security:simulate", resource_type="simulation")
    twin = db.get(Twin, twin_id)
    if twin is None or twin.project_id != project_id:
        raise HTTPException(status_code=404, detail="Twin not found in project")

    actual_snapshot_id: str | None = None
    if body.snapshot_id is not None:
        snap = db.get(Snapshot, body.snapshot_id)
        if snap is None or snap.twin_id != twin.id:
            raise HTTPException(status_code=404, detail="Snapshot not found in twin")
        try:
            full_model = Model.model_validate(snap.model)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid snapshot model: {exc}") from exc
        effective_revision = snap.revision
        actual_snapshot_id = snap.id
    else:
        full_model = read_model(db, twin.id)
        effective_revision = twin.revision

    if body.visibility_by_component_id and len(full_model.components) > 10_000:
        raise HTTPException(
            status_code=422,
            detail="Model przekracza limit mapy widocznosci (10000 komponentow) dla off_view_impact.",
        )

    allowed_component_ids = {c.id for c in full_model.components}
    actual_domain_signature = compute_model_domain_signature(full_model)

    try:
        scoped_model, scope_warnings = resolve_simulation_scope(
            model=full_model,
            scope_mode=body.scope_mode,
            visible_component_ids=body.visible_component_ids,
            confirmed_view_scope=body.confirmed_view_scope,
            boundary_policy=body.boundary_policy,
        )
        if body.simulation_kind == "attack":
            sim_req = AttackSimulationRequest(
                model=scoped_model,
                entry_component_ids=body.entry_component_ids,
                attack_profile=body.attack_profile,
                attacker_skill=body.attacker_skill,
            )
            raw_res = simulate_attack(db, sim_req)
            sim_output = build_simulation_visualization_from_attack(
                model=scoped_model,
                twin_id=twin.id,
                model_revision=effective_revision,
                attack_result=raw_res,
                snapshot_id=actual_snapshot_id,
                domain_signature=actual_domain_signature,
                scope_mode=body.scope_mode,
                boundary_policy=body.boundary_policy,
                scope_warnings=scope_warnings,
            )
        else:
            failed_ids = list(body.failed_component_ids)
            if not failed_ids:
                raise InvalidModel("Wybierz co najmniej jeden komponent do symulacji awarii.")
            sim_req_fail = FailureSimulationRequest(
                model=scoped_model,
                failed_component_ids=failed_ids,
                failure_mode=body.failure_mode,
                duration_hours=body.duration_hours,
                ha_works=body.ha_works,
                failover_works=body.failover_works,
                replication_works=body.replication_works,
            )
            raw_res = simulate_failure(db, sim_req_fail)
            sim_output = build_simulation_visualization_from_failure(
                model=scoped_model,
                twin_id=twin.id,
                model_revision=effective_revision,
                failure_result=raw_res,
                snapshot_id=actual_snapshot_id,
                domain_signature=actual_domain_signature,
                scope_mode=body.scope_mode,
                boundary_policy=body.boundary_policy,
                scope_warnings=scope_warnings,
            )
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    freshness = evaluate_simulation_freshness(
        sim_revision=sim_output.model_revision,
        current_revision=body.expected_revision if body.expected_revision is not None else twin.revision,
        sim_snapshot_id=sim_output.snapshot_id,
        current_snapshot_id=body.expected_snapshot_id,
    )
    off_view = compute_off_view_impact(
        sim_output=sim_output,
        visibility_by_component_id=dict(body.visibility_by_component_id),
        allowed_component_ids=allowed_component_ids,
    )
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="simulation.visualize",
        resource_type="twin",
        resource_id=twin.id,
        project_id=project_id,
        details={
            "simulation_kind": body.simulation_kind,
            "scope_mode": body.scope_mode,
            "boundary_policy": body.boundary_policy,
            "snapshot_id": actual_snapshot_id,
            "revision": effective_revision,
        },
    )
    commit(db)
    return {
        "twin_id": twin.id,
        "project_id": project_id,
        "revision": effective_revision,
        "simulation": sim_output.model_dump(),
        "freshness": freshness,
        "off_view_impact": off_view,
        "raw_result": raw_res if body.include_raw_result else None,
    }
