"""VIEW-MS-A service layer: Layers, Overlays, Views, ViewLayouts, Preferences with RBAC scope isolation and cycle guards."""
from __future__ import annotations

import math
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.auth import Actor
from app.domain.builtin_layers import is_builtin_layer_key
from app.domain.builtin_overlays import is_builtin_overlay_key
from app.domain.builtin_presets import is_builtin_preset_key
from app.domain.validation import InvalidModel
from app.domain.view_schemas import (
    MAX_LAYER_GROUP_DEPTH,
    LayerCreate,
    LayerMembershipUpsert,
    LayerUpdate,
    OverlayCreate,
    OverlayUpdate,
    UserViewPreferenceUpdate,
    ViewCreate,
    ViewLayoutPatchRequest,
    ViewLayoutUpdateRequest,
    ViewUpdate,
)
from app.persistence.models import (
    Component,
    LayerDefinition,
    LayerMembership,
    OverlayDefinition,
    ProjectComponentIdentity,
    Snapshot,
    Twin,
    UserViewPreference,
    ViewDefinition,
    ViewLayout,
    utcnow,
)


class ViewConflictError(Exception):
    """Raised when a view/layer/overlay uniqueness or default constraint would be violated (maps to HTTP 409)."""


def is_definition_visible_to_actor(scope: str, owner_user_id: str, actor: Actor) -> bool:
    """Private definitions are visible strictly to their owner; project/org definitions to any authorized project member."""
    if scope == "private":
        return owner_user_id == actor.id
    return True


def serialize_layer(row: LayerDefinition) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "parent_group_id": row.parent_group_id,
        "key": row.key,
        "name": row.name,
        "layer_kind": row.layer_kind,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "description": row.description,
        "rules": row.rules_json or {},
        "version": row.version,
        "is_builtin": bool(row.is_builtin),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_overlay(row: OverlayDefinition) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "source_kind": row.source_kind,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "description": row.description,
        "data_binding": row.data_binding_json or {},
        "visual_mapping": row.visual_mapping_json or {},
        "channels": row.channels_json or [],
        "legend": row.legend_json or {},
        "validation_status": row.validation_status,
        "version": row.version,
        "is_builtin": bool(row.is_builtin),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_view(row: ViewDefinition) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "twin_id": row.twin_id,
        "key": row.key,
        "name": row.name,
        "view_mode": row.view_mode,
        "perspective": row.perspective,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "snapshot_id": row.snapshot_id,
        "simulation_run_id": row.simulation_run_id,
        "description": row.description,
        "config": row.config_json or {},
        "view_version": row.view_version,
        "is_default": bool(row.is_default),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_view_layout(row: ViewLayout) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "view_id": row.view_id,
        "component_uid": row.component_uid,
        "x": row.x,
        "y": row.y,
        "width": row.width,
        "height": row.height,
        "collapsed": bool(row.collapsed),
        "locked": bool(row.locked),
        "layout_version": row.layout_version,
        "updated_at": row.updated_at,
    }


def serialize_preference(row: UserViewPreference) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "user_id": row.user_id,
        "default_view_id": row.default_view_id,
        "ui_mode": row.ui_mode,
        "theme": row.theme,
        "reduced_motion": bool(row.reduced_motion),
        "preferences": row.preferences_json or {},
        "updated_at": row.updated_at,
    }


def serialize_view_for_export(row: ViewDefinition) -> dict[str, Any]:
    """Build a strict ViewImportRequest-compatible bundle for lossless export -> import round-trip (INFRA-192)."""
    from app.domain.view_schemas import ViewImportRequest

    export_item = ViewCreate(
        key=row.key,
        name=row.name,
        twin_id=None,
        view_mode=row.view_mode,
        perspective=row.perspective,
        scope=row.scope,
        snapshot_id=None,
        simulation_run_id=None,
        description=row.description or "",
        config=dict(row.config_json or {}),
        is_default=False,
    )
    bundle = ViewImportRequest(schema_version="1.0", views=[export_item], layers=[], overlays=[])
    return bundle.model_dump()


def _ensure_shared_key_unique(
    db: Session,
    model_cls: type[LayerDefinition] | type[OverlayDefinition] | type[ViewDefinition],
    project_id: str,
    scope: str,
    key: str,
    *,
    exclude_id: str | None = None,
) -> None:
    """Enforce project/org scope key uniqueness across all authors (mirrors PostgreSQL partial unique index)."""
    if scope == "private":
        return
    stmt = select(model_cls.id).where(
        model_cls.project_id == project_id,
        model_cls.scope == scope,
        model_cls.key == key,
    )
    if exclude_id is not None:
        stmt = stmt.where(model_cls.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise ViewConflictError(f"Key '{key}' already exists in shared scope '{scope}' for this project.")


def _ensure_default_view_unique(
    db: Session,
    project_id: str,
    scope: str,
    owner_user_id: str,
    *,
    is_default: bool,
    exclude_id: str | None = None,
) -> None:
    """Ensure at most one default view exists per private owner or per shared scope in a project."""
    if not is_default:
        return
    stmt = select(ViewDefinition.id).where(
        ViewDefinition.project_id == project_id,
        ViewDefinition.scope == scope,
        ViewDefinition.is_default.is_(True),
    )
    if scope == "private":
        stmt = stmt.where(ViewDefinition.owner_user_id == owner_user_id)
    if exclude_id is not None:
        stmt = stmt.where(ViewDefinition.id != exclude_id)
    if db.scalar(stmt) is not None:
        raise ViewConflictError(
            f"A default view already exists for scope '{scope}' in this project; unset the existing default first."
        )


def _layer_subtree_height(db: Session, project_id: str, root_id: str) -> int:
    """Compute maximum downward depth below `root_id` (0 if leaf) to prevent exceeding MAX_LAYER_GROUP_DEPTH on re-parent."""
    rows = db.execute(
        select(LayerDefinition.id, LayerDefinition.parent_group_id).where(
            LayerDefinition.project_id == project_id,
            LayerDefinition.parent_group_id.is_not(None),
        )
    ).all()
    children_by_parent: dict[str, list[str]] = {}
    for cid, pid in rows:
        if pid is not None:
            children_by_parent.setdefault(pid, []).append(cid)

    max_height = 0
    stack: list[tuple[str, int]] = [(root_id, 0)]
    visited: set[str] = {root_id}
    while stack:
        cur_id, h = stack.pop()
        if h > max_height:
            max_height = h
        for child_id in children_by_parent.get(cur_id, ()):
            if child_id not in visited:
                visited.add(child_id)
                stack.append((child_id, h + 1))
    return max_height


def _validate_layer_group_parent(
    db: Session,
    project_id: str,
    parent_group_id: str | None,
    *,
    actor: Actor,
    child_scope: str,
    self_id: str | None = None,
) -> None:
    if parent_group_id is None:
        return
    if self_id and parent_group_id == self_id:
        raise InvalidModel("Grupa warstw nie moze wskazywac samej siebie jako rodzica.")
    parent = db.get(LayerDefinition, parent_group_id)
    if not parent or parent.project_id != project_id or not is_definition_visible_to_actor(parent.scope, parent.owner_user_id, actor):
        raise InvalidModel(f"Nadrzedna grupa warstw '{parent_group_id}' nie istnieje w projekcie.")
    if child_scope != "private" and parent.scope == "private":
        raise InvalidModel("Wspoldzielona warstwa nie moze miec prywatnej grupy nadrzednej.")
    seen = {self_id} if self_id else set()
    cur: LayerDefinition | None = parent
    ancestor_depth = 0
    while cur is not None:
        if cur.id in seen:
            raise InvalidModel("Wykryto cykl w hierarchii grup warstw.")
        ancestor_depth += 1
        if ancestor_depth > MAX_LAYER_GROUP_DEPTH:
            raise InvalidModel(f"Hierarchia grup warstw przekracza limit glebokosci ({MAX_LAYER_GROUP_DEPTH}).")
        seen.add(cur.id)
        cur = db.get(LayerDefinition, cur.parent_group_id) if cur.parent_group_id else None

    subtree_height = _layer_subtree_height(db, project_id, self_id) if self_id else 0
    if ancestor_depth + subtree_height > MAX_LAYER_GROUP_DEPTH:
        raise InvalidModel(
            f"Przeniesienie grupy warstw przekracza maksymalna glebokosc poddrzewa ({MAX_LAYER_GROUP_DEPTH})."
        )


def _validate_view_references(
    db: Session,
    project_id: str,
    *,
    twin_id: str | None,
    snapshot_id: str | None,
    simulation_run_id: str | None,
) -> None:
    """Enforce hard project_id isolation for twin_id, snapshot_id, and simulation_run_id (INFRA-189)."""
    if twin_id is not None:
        twin = db.get(Twin, twin_id)
        if not twin or twin.project_id != project_id:
            raise InvalidModel(f"Wariant '{twin_id}' nie nalezy do projektu '{project_id}'.")
    if snapshot_id is not None:
        snap = db.get(Snapshot, snapshot_id)
        snap_twin = db.get(Twin, snap.twin_id) if snap is not None else None
        if not snap or not snap_twin or snap_twin.project_id != project_id:
            raise InvalidModel(f"Snapshot '{snapshot_id}' nie nalezy do projektu '{project_id}'.")
        if twin_id is not None and snap.twin_id != twin_id:
            raise InvalidModel(f"Snapshot '{snapshot_id}' nie nalezy do wskazanego wariantu '{twin_id}'.")
    if simulation_run_id is not None:
        raise InvalidModel(
            f"Uruchomienie symulacji '{simulation_run_id}' nie istnieje w projekcie '{project_id}'."
        )


def create_layer(db: Session, project_id: str, actor: Actor, body: LayerCreate) -> LayerDefinition:
    if is_builtin_layer_key(body.key):
        raise InvalidModel(
            f"Klucz '{body.key}' jest zarezerwowany dla wbudowanej warstwy infrastruktury; uzyj klonowania szablonu."
        )
    _ensure_shared_key_unique(db, LayerDefinition, project_id, body.scope, body.key)
    _validate_layer_group_parent(db, project_id, body.parent_group_id, actor=actor, child_scope=body.scope)
    now = utcnow()
    row = LayerDefinition(
        project_id=project_id,
        parent_group_id=body.parent_group_id,
        key=body.key,
        name=body.name,
        layer_kind=body.layer_kind,
        scope=body.scope,
        owner_user_id=actor.id,
        description=body.description,
        rules_json=dict(body.rules),
        version=1,
        is_builtin=False,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_layer(db: Session, row: LayerDefinition, actor: Actor, body: LayerUpdate) -> LayerDefinition:
    target_scope = body.scope or row.scope
    if target_scope != row.scope:
        _ensure_shared_key_unique(db, LayerDefinition, row.project_id, target_scope, row.key, exclude_id=row.id)
    if target_scope == "private" and row.scope != "private":
        shared_child = db.scalar(
            select(LayerDefinition.id).where(
                LayerDefinition.project_id == row.project_id,
                LayerDefinition.parent_group_id == row.id,
                LayerDefinition.scope != "private",
            )
        )
        if shared_child is not None:
            raise InvalidModel("Nie mozna zmienic na private grupy posiadajacej wspoldzielone warstwy podrzedne.")
    _validate_layer_group_parent(
        db,
        row.project_id,
        body.parent_group_id,
        actor=actor,
        child_scope=target_scope,
        self_id=row.id,
    )
    row.name = body.name
    row.layer_kind = body.layer_kind
    row.scope = target_scope
    row.parent_group_id = body.parent_group_id
    row.description = body.description
    row.rules_json = dict(body.rules)
    row.version += 1
    row.updated_at = utcnow()
    return row


def upsert_layer_membership(
    db: Session,
    project_id: str,
    layer: LayerDefinition,
    body: LayerMembershipUpsert,
) -> LayerMembership:
    ident = db.get(ProjectComponentIdentity, body.component_uid)
    if not ident or ident.project_id != project_id:
        raise InvalidModel(f"Komponent '{body.component_uid}' nie nalezy do projektu '{project_id}'.")
    existing = db.scalar(
        select(LayerMembership).where(
            LayerMembership.layer_id == layer.id,
            LayerMembership.component_uid == ident.uid,
        )
    )
    if existing:
        existing.mode = body.mode
        db.flush()
        return existing
    row = LayerMembership(
        project_id=project_id,
        layer_id=layer.id,
        component_uid=ident.uid,
        mode=body.mode,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def summarize_layer_memberships(db: Session, project_id: str, layer: LayerDefinition) -> dict[str, Any]:
    """RBAC-filtered aggregate count strictly scoped to project_id & authorized layer."""
    counts = dict(
        db.execute(
            select(LayerMembership.mode, func.count(LayerMembership.id))
            .join(ProjectComponentIdentity, ProjectComponentIdentity.uid == LayerMembership.component_uid)
            .where(
                LayerMembership.project_id == project_id,
                LayerMembership.layer_id == layer.id,
                ProjectComponentIdentity.project_id == project_id,
            )
            .group_by(LayerMembership.mode)
        ).all()
    )
    return {
        "layer_id": layer.id,
        "project_id": project_id,
        "include_count": int(counts.get("include", 0)),
        "exclude_count": int(counts.get("exclude", 0)),
    }


def create_overlay(db: Session, project_id: str, actor: Actor, body: OverlayCreate) -> OverlayDefinition:
    if is_builtin_overlay_key(body.key):
        raise InvalidModel(
            f"Klucz nakladki '{body.key}' jest zarezerwowany dla wbudowanej biblioteki nakladek."
        )
    _ensure_shared_key_unique(db, OverlayDefinition, project_id, body.scope, body.key)
    now = utcnow()
    row = OverlayDefinition(
        project_id=project_id,
        key=body.key,
        name=body.name,
        source_kind=body.source_kind,
        scope=body.scope,
        owner_user_id=actor.id,
        description=body.description,
        data_binding_json=dict(body.data_binding),
        visual_mapping_json=dict(body.visual_mapping),
        channels_json=list(body.channels),
        legend_json=dict(body.legend),
        validation_status="valid",
        version=1,
        is_builtin=False,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_overlay(db: Session, row: OverlayDefinition, body: OverlayUpdate) -> OverlayDefinition:
    target_scope = body.scope or row.scope
    if target_scope != row.scope:
        _ensure_shared_key_unique(db, OverlayDefinition, row.project_id, target_scope, row.key, exclude_id=row.id)
    row.name = body.name
    row.source_kind = body.source_kind
    row.scope = target_scope
    row.description = body.description
    row.data_binding_json = dict(body.data_binding)
    row.visual_mapping_json = dict(body.visual_mapping)
    row.channels_json = list(body.channels)
    row.legend_json = dict(body.legend)
    row.validation_status = body.validation_status
    row.version += 1
    row.updated_at = utcnow()
    return row


def create_view(db: Session, project_id: str, actor: Actor, body: ViewCreate) -> ViewDefinition:
    if is_builtin_preset_key(body.key):
        raise InvalidModel(
            f"Klucz widoku '{body.key}' jest zarezerwowany dla wbudowanej biblioteki presetow."
        )
    _ensure_shared_key_unique(db, ViewDefinition, project_id, body.scope, body.key)
    _ensure_default_view_unique(db, project_id, body.scope, actor.id, is_default=body.is_default)
    _validate_view_references(
        db,
        project_id,
        twin_id=body.twin_id,
        snapshot_id=body.snapshot_id,
        simulation_run_id=body.simulation_run_id,
    )
    now = utcnow()
    row = ViewDefinition(
        project_id=project_id,
        twin_id=body.twin_id,
        key=body.key,
        name=body.name,
        view_mode=body.view_mode,
        perspective=body.perspective,
        scope=body.scope,
        owner_user_id=actor.id,
        snapshot_id=body.snapshot_id,
        simulation_run_id=body.simulation_run_id,
        description=body.description,
        config_json=dict(body.config),
        view_version=1,
        is_default=body.is_default,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_view(db: Session, row: ViewDefinition, body: ViewUpdate) -> ViewDefinition:
    target_scope = body.scope or row.scope
    if target_scope != row.scope:
        _ensure_shared_key_unique(db, ViewDefinition, row.project_id, target_scope, row.key, exclude_id=row.id)
    _ensure_default_view_unique(
        db,
        row.project_id,
        target_scope,
        row.owner_user_id,
        is_default=body.is_default,
        exclude_id=row.id,
    )
    _validate_view_references(
        db,
        row.project_id,
        twin_id=row.twin_id,
        snapshot_id=body.snapshot_id,
        simulation_run_id=body.simulation_run_id,
    )
    row.name = body.name
    row.view_mode = body.view_mode
    row.perspective = body.perspective
    row.scope = target_scope
    row.snapshot_id = body.snapshot_id
    row.simulation_run_id = body.simulation_run_id
    row.description = body.description
    row.config_json = dict(body.config)
    row.is_default = body.is_default
    row.view_version += 1
    row.updated_at = utcnow()
    return row


def share_view(db: Session, row: ViewDefinition, target_scope: str) -> ViewDefinition:
    """Change a view's visibility scope while enforcing shared-key and default-view uniqueness invariants."""
    if target_scope != row.scope:
        _ensure_shared_key_unique(db, ViewDefinition, row.project_id, target_scope, row.key, exclude_id=row.id)
    _ensure_default_view_unique(
        db,
        row.project_id,
        target_scope,
        row.owner_user_id,
        is_default=bool(row.is_default),
        exclude_id=row.id,
    )
    row.scope = target_scope
    row.view_version += 1
    row.updated_at = utcnow()
    return row


def replace_view_layout(
    db: Session,
    project_id: str,
    view: ViewDefinition,
    body: ViewLayoutUpdateRequest,
) -> list[ViewLayout]:
    """Persist per-view positions by durable component_uid without touching twin.revision or graph_revisions."""
    requested_uids: list[str] = []
    seen: set[str] = set()
    for entry in body.entries:
        if entry.component_uid in seen:
            raise InvalidModel(f"Zduplikowany component_uid '{entry.component_uid}' w zapisie ukladu.")
        seen.add(entry.component_uid)
        requested_uids.append(entry.component_uid)

    valid_uids: set[str] = set()
    if requested_uids:
        valid_uids = set(
            db.scalars(
                select(ProjectComponentIdentity.uid).where(
                    ProjectComponentIdentity.project_id == project_id,
                    ProjectComponentIdentity.uid.in_(requested_uids),
                )
            )
        )
    for uid in requested_uids:
        if uid not in valid_uids:
            raise InvalidModel(
                f"Komponent '{uid}' nie istnieje w projekcie '{project_id}'."
            )

    existing_by_uid = {
        row.component_uid: row
        for row in db.scalars(select(ViewLayout).where(ViewLayout.view_id == view.id))
    }
    now = utcnow()
    out: list[ViewLayout] = []
    for entry in body.entries:
        cur = existing_by_uid.get(entry.component_uid)
        if cur:
            cur.x = entry.x
            cur.y = entry.y
            cur.width = entry.width
            cur.height = entry.height
            cur.collapsed = entry.collapsed
            cur.locked = entry.locked
            cur.layout_version += 1
            cur.updated_at = now
            out.append(cur)
        else:
            row = ViewLayout(
                project_id=project_id,
                view_id=view.id,
                component_uid=entry.component_uid,
                x=entry.x,
                y=entry.y,
                width=entry.width,
                height=entry.height,
                collapsed=entry.collapsed,
                locked=entry.locked,
                layout_version=1,
                updated_at=now,
            )
            db.add(row)
            out.append(row)
    db.flush()
    return sorted(out, key=lambda r: r.component_uid)


def patch_view_layout(
    db: Session,
    project_id: str,
    view: ViewDefinition,
    body: ViewLayoutPatchRequest,
) -> list[ViewLayout]:
    """VIEW-PRESET-17..20 (INFRA-177): Lightweight incremental layout/pin/camera patch per view.

    Never touches twin.revision or graph_revisions. Enforces optional per-entry optimistic layout_version (409).
    """
    seen_entries: set[str] = set()
    requested_uids: list[str] = []
    for entry in body.entries:
        if entry.component_uid in seen_entries:
            raise InvalidModel(f"Zduplikowany component_uid '{entry.component_uid}' w patchu ukladu.")
        seen_entries.add(entry.component_uid)
        requested_uids.append(entry.component_uid)

    if requested_uids:
        valid_uids = set(
            db.scalars(
                select(ProjectComponentIdentity.uid).where(
                    ProjectComponentIdentity.project_id == project_id,
                    ProjectComponentIdentity.uid.in_(requested_uids),
                )
            )
        )
        for uid in requested_uids:
            if uid not in valid_uids:
                raise InvalidModel(f"Komponent '{uid}' nie istnieje w projekcie '{project_id}'.")

    existing_by_uid = {
        row.component_uid: row
        for row in db.scalars(
            select(ViewLayout).where(
                ViewLayout.project_id == project_id,
                ViewLayout.view_id == view.id,
            )
        )
    }

    now = utcnow()
    remove_set = set(body.remove_component_uids) - seen_entries
    for rem_uid in remove_set:
        cur = existing_by_uid.pop(rem_uid, None)
        if cur is not None:
            db.delete(cur)

    missing_coord_uids = [
        entry.component_uid
        for entry in body.entries
        if entry.component_uid not in existing_by_uid and (entry.x is None or entry.y is None)
    ]
    base_layout_by_uid: dict[str, tuple[float, float]] = {}
    if missing_coord_uids and view.twin_id:
        base_rows = db.execute(
            select(Component.component_uid, Component.layout).where(
                Component.twin_id == view.twin_id,
                Component.component_uid.in_(missing_coord_uids),
            )
        ).all()
        for comp_uid, layout_obj in base_rows:
            if not comp_uid or not isinstance(layout_obj, dict):
                continue
            bx = layout_obj.get("x")
            by = layout_obj.get("y")
            if (
                not isinstance(bx, bool)
                and isinstance(bx, (int, float))
                and not isinstance(by, bool)
                and isinstance(by, (int, float))
                and math.isfinite(float(bx))
                and math.isfinite(float(by))
            ):
                base_layout_by_uid[comp_uid] = (float(bx), float(by))

    for entry in body.entries:
        cur = existing_by_uid.get(entry.component_uid)
        if cur is not None:
            if (
                entry.expected_layout_version is not None
                and cur.layout_version != entry.expected_layout_version
            ):
                raise ViewConflictError(
                    f"Wpis ukladu dla komponentu '{entry.component_uid}' zostal zmieniony rownolegle."
                )
            changed = False
            if entry.x is not None and cur.x != entry.x:
                cur.x = entry.x
                changed = True
            if entry.y is not None and cur.y != entry.y:
                cur.y = entry.y
                changed = True
            if entry.width is not None and cur.width != entry.width:
                cur.width = entry.width
                changed = True
            if entry.height is not None and cur.height != entry.height:
                cur.height = entry.height
                changed = True
            if entry.collapsed is not None and cur.collapsed != entry.collapsed:
                cur.collapsed = entry.collapsed
                changed = True
            if entry.locked is not None and cur.locked != entry.locked:
                cur.locked = entry.locked
                changed = True
            if changed:
                cur.layout_version += 1
                cur.updated_at = now
        else:
            if entry.expected_layout_version is not None:
                raise ViewConflictError(
                    f"Wpis ukladu dla komponentu '{entry.component_uid}' nie istnieje jeszcze w wersji {entry.expected_layout_version}."
                )
            resolved_x = entry.x
            resolved_y = entry.y
            if (resolved_x is None or resolved_y is None) and entry.component_uid in base_layout_by_uid:
                base_x, base_y = base_layout_by_uid[entry.component_uid]
                if resolved_x is None:
                    resolved_x = base_x
                if resolved_y is None:
                    resolved_y = base_y
            if resolved_x is None or resolved_y is None:
                raise InvalidModel(
                    f"Nowy wpis ukladu dla komponentu '{entry.component_uid}' wymaga podania wspolrzednych x oraz y."
                )
            row = ViewLayout(
                project_id=project_id,
                view_id=view.id,
                component_uid=entry.component_uid,
                x=resolved_x,
                y=resolved_y,
                width=entry.width,
                height=entry.height,
                collapsed=bool(entry.collapsed) if entry.collapsed is not None else False,
                locked=bool(entry.locked) if entry.locked is not None else False,
                layout_version=1,
                updated_at=now,
            )
            db.add(row)
            existing_by_uid[entry.component_uid] = row

    if body.camera is not None or body.layout_algorithm is not None:
        cfg = dict(view.config_json or {})
        if body.camera is not None:
            cfg["camera"] = {
                "x": body.camera.x,
                "y": body.camera.y,
                "zoom": body.camera.zoom,
            }
        if body.layout_algorithm is not None:
            cfg["layout_algorithm"] = body.layout_algorithm
        view.config_json = cfg
        view.updated_at = now

    db.flush()
    return sorted(existing_by_uid.values(), key=lambda r: r.component_uid)


def reset_view_layout(
    db: Session,
    project_id: str,
    view: ViewDefinition,
) -> int:
    """Clear all per-view layout overrides so the view returns to default twin coordinates without touching domain."""
    rows = list(
        db.scalars(
            select(ViewLayout).where(
                ViewLayout.project_id == project_id,
                ViewLayout.view_id == view.id,
            )
        )
    )
    for row in rows:
        db.delete(row)
    cfg = dict(view.config_json or {})
    if "layout_algorithm" in cfg:
        cfg["layout_algorithm"] = "manual"
        view.config_json = cfg
        view.updated_at = utcnow()
    db.flush()
    return len(rows)


def upsert_user_view_preference(
    db: Session,
    project_id: str,
    actor: Actor,
    body: UserViewPreferenceUpdate,
) -> UserViewPreference:
    if body.default_view_id is not None:
        vw = db.get(ViewDefinition, body.default_view_id)
        if not vw or vw.project_id != project_id or not is_definition_visible_to_actor(vw.scope, vw.owner_user_id, actor):
            raise InvalidModel(f"Widok domyslny '{body.default_view_id}' nie jest dostepny w projekcie.")
    existing = db.scalar(
        select(UserViewPreference).where(
            UserViewPreference.project_id == project_id,
            UserViewPreference.user_id == actor.id,
        )
    )
    now = utcnow()
    if existing:
        existing.default_view_id = body.default_view_id
        existing.ui_mode = body.ui_mode
        existing.theme = body.theme
        existing.reduced_motion = body.reduced_motion
        existing.preferences_json = dict(body.preferences)
        existing.updated_at = now
        db.flush()
        return existing
    row = UserViewPreference(
        project_id=project_id,
        user_id=actor.id,
        default_view_id=body.default_view_id,
        ui_mode=body.ui_mode,
        theme=body.theme,
        reduced_motion=body.reduced_motion,
        preferences_json=dict(body.preferences),
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def sanitize_legacy_builtin_layer_keys(db: Session) -> list[dict[str, str]]:
    """INFRA-239: Deterministically rename legacy custom layer_definitions whose key collides with
    a reserved built-in layer key, preserving layer.id and all layer_memberships intact."""
    rows = list(
        db.scalars(
            select(LayerDefinition)
            .where(LayerDefinition.is_builtin.is_(False))
            .order_by(LayerDefinition.project_id, LayerDefinition.created_at, LayerDefinition.id)
        )
    )
    existing_keys_by_project: dict[str, set[str]] = {}
    for r in rows:
        existing_keys_by_project.setdefault(r.project_id, set()).add(r.key)

    renamed: list[dict[str, str]] = []
    now = utcnow()
    for r in rows:
        if not is_builtin_layer_key(r.key):
            continue
        old_key = r.key
        used = existing_keys_by_project[r.project_id]
        base = f"{old_key}_legacy"
        candidate = base
        suffix = 2
        while candidate in used or is_builtin_layer_key(candidate):
            candidate = f"{base}_{suffix}"
            suffix += 1
        used.discard(old_key)
        used.add(candidate)
        r.key = candidate
        r.updated_at = now
        renamed.append({
            "layer_id": r.id,
            "project_id": r.project_id,
            "old_key": old_key,
            "new_key": candidate,
        })
    if renamed:
        db.flush()
    return renamed
