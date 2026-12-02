"""Model read/write, secret-safe YAML/JSON serialization, cloning, snapshots, and variant diff endpoints."""
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.api.v1.helpers import commit, found, named, safe_write, twin_view
from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_current_actor,
    require_env_permission,
    require_twin_permission,
)
from app.core.correlation import update_correlation_context
from app.core.structured_logging import emit_event_safe
from app.domain.analysis import analyze
from app.domain.diff import diff_environments, diff_models
from app.domain.hierarchy import bridge_legacy_logical_blueprints, build_component_subtree
from app.domain.repository import read_model
from app.domain.schemas import DiffModelsRequest, Model, Named, SaveModel, YamlTextPayload
from app.domain.serialization import model_to_export_dict, model_to_yaml, yaml_to_model
from app.domain.validation import InvalidModel, validate_model
from app.domain.vulnerabilities import match_model_vulnerabilities
from app.persistence.db import get_db
from app.persistence.models import ComponentType, Outbox, Project, Snapshot, Twin

router = APIRouter(prefix="/api/v1", tags=["models"])


def _domain_component_signature(comp: Any) -> dict[str, Any]:
    return {
        "name": comp.name,
        "type_key": comp.type_key,
        "type_version": comp.type_version,
        "parent_id": comp.parent_id,
        "properties": comp.properties,
    }


def _domain_relationship_signature(rel: Any) -> dict[str, Any]:
    return {
        "source": rel.source,
        "target": rel.target,
        "type_key": rel.type_key,
        "properties": rel.properties,
    }


def _summarize_model_domain_changes(previous: Model, updated: Model) -> dict[str, Any]:
    """Compare domain entities while ignoring pure presentation layout (x/y/zoom/collapse)."""
    prev_comps = {c.id: _domain_component_signature(c) for c in previous.components}
    next_comps = {c.id: _domain_component_signature(c) for c in updated.components}
    added_comps = sorted(set(next_comps) - set(prev_comps))
    removed_comps = sorted(set(prev_comps) - set(next_comps))
    modified_comps = sorted(
        cid for cid in (set(prev_comps) & set(next_comps)) if prev_comps[cid] != next_comps[cid]
    )

    prev_rels = {r.id: _domain_relationship_signature(r) for r in previous.relationships}
    next_rels = {r.id: _domain_relationship_signature(r) for r in updated.relationships}
    added_rels = sorted(set(next_rels) - set(prev_rels))
    removed_rels = sorted(set(prev_rels) - set(next_rels))
    modified_rels = sorted(
        rid for rid in (set(prev_rels) & set(next_rels)) if prev_rels[rid] != next_rels[rid]
    )

    has_domain_changes = bool(
        added_comps or removed_comps or modified_comps or added_rels or removed_rels or modified_rels
    )
    return {
        "has_domain_changes": has_domain_changes,
        "added_components": added_comps[:25],
        "removed_components": removed_comps[:25],
        "modified_components": modified_comps[:25],
        "_all_added_components": added_comps,
        "_all_modified_components": modified_comps,
        "_all_removed_components": removed_comps,
        "total_added_components": len(added_comps),
        "total_removed_components": len(removed_comps),
        "total_modified_components": len(modified_comps),
        "total_changed_components": len(added_comps) + len(removed_comps) + len(modified_comps),
        "added_relationships_count": len(added_rels),
        "removed_relationships_count": len(removed_rels),
        "modified_relationships_count": len(modified_rels),
    }


def _select_balanced_component_changes(
    added: list[str],
    modified: list[str],
    removed: list[str],
    *,
    max_events: int = 20,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Select up to `max_events` component changes via round-robin across added/modified/removed
    so bulk additions never starve modified or removed component events.
    """
    buckets: list[list[tuple[str, str]]] = [
        [(cid, "added") for cid in added],
        [(cid, "modified") for cid in modified],
        [(cid, "removed") for cid in removed],
    ]
    selected: list[tuple[str, str]] = []
    idx = [0, 0, 0]
    while len(selected) < max_events:
        progressed = False
        for b_i, bucket in enumerate(buckets):
            if idx[b_i] < len(bucket) and len(selected) < max_events:
                selected.append(bucket[idx[b_i]])
                idx[b_i] += 1
                progressed = True
        if not progressed:
            break
    omitted: list[tuple[str, str]] = []
    for b_i, bucket in enumerate(buckets):
        omitted.extend(bucket[idx[b_i] :])
    return selected, omitted


def _link_outbox_parent(db: Session, twin_id: str, revision: int, event_id: str) -> None:
    """Link the Outbox row for (twin_id, revision) back to its triggering AuditLog event_id."""
    outbox_row = db.scalar(
        select(Outbox)
        .where(Outbox.twin_id == twin_id, Outbox.revision == revision)
        .order_by(Outbox.id.desc())
        .limit(1)
    )
    if outbox_row is not None:
        outbox_row.parent_event_id = event_id


@router.get("/twins/{twin_id}/model")
def get_model(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_twin_permission(db, actor, twin_id, "model:read")
    t = found(db, Twin, twin_id, lock=True)
    return {**twin_view(t), "model": read_model(db, twin_id).model_dump()}


@router.put("/twins/{twin_id}/model")
def save_model(
    twin_id: str,
    body: SaveModel,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    _, project_id = require_twin_permission(db, actor, twin_id, "model:write")
    update_correlation_context(project_id=project_id)
    t = found(db, Twin, twin_id, lock=True)
    if t.revision != body.expected_revision:
        raise HTTPException(status_code=409, detail="Model changed; reload before saving")
    prev_revision = t.revision
    prev_model = read_model(db, twin_id)
    new_model = Model(**body.model_dump(exclude={"expected_revision"}))
    domain_diff = _summarize_model_domain_changes(prev_model, new_model)
    safe_write(db, t, new_model, expected_revision=prev_revision)

    if domain_diff["has_domain_changes"] or prev_revision == 0:
        audit_entry = record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="model.save",
            resource_type="twin",
            resource_id=t.id,
            project_id=project_id,
            revision=t.revision,
            before_ref={
                "revision": prev_revision,
                "component_count": len(prev_model.components),
                "relationship_count": len(prev_model.relationships),
            },
            after_ref={
                "revision": t.revision,
                "component_count": len(new_model.components),
                "relationship_count": len(new_model.relationships),
                **{
                    k: v
                    for k, v in domain_diff.items()
                    if k != "has_domain_changes" and not k.startswith("_")
                },
            },
            details={
                "component_count": len(new_model.components),
                "relationship_count": len(new_model.relationships),
            },
        )
        _link_outbox_parent(db, t.id, t.revision, audit_entry.event_id)
        commit(db)
        # Emit bounded per-component change events (round-robin across added/modified/removed)
        # so embedded component log view & Event Explorer track all change kinds fairly.
        emitted_pairs, omitted_pairs = _select_balanced_component_changes(
            domain_diff["_all_added_components"],
            domain_diff["_all_modified_components"],
            domain_diff["_all_removed_components"],
            max_events=20,
        )
        for cid, change_kind in emitted_pairs:
            emit_event_safe(
                module="infratwin.models",
                source="api",
                action="component.changed",
                category="COMPONENT",
                level="INFO",
                outcome="success",
                project_id=project_id,
                component_id=cid,
                resource_type="component",
                resource_id=cid,
                details={"twin_id": t.id, "revision": t.revision, "change_kind": change_kind},
            )
        total_changed = int(domain_diff["total_changed_components"])
        omitted_count = len(omitted_pairs)
        if omitted_count > 0:
            emit_event_safe(
                module="infratwin.models",
                source="api",
                action="component.changed.summary",
                category="COMPONENT",
                level="INFO",
                outcome="partial",
                project_id=project_id,
                resource_type="twin",
                resource_id=t.id,
                details={
                    "twin_id": t.id,
                    "revision": t.revision,
                    "truncated": True,
                    "emitted_count": len(emitted_pairs),
                    "omitted_count": omitted_count,
                    "total_changed": total_changed,
                    "added_count": int(domain_diff["total_added_components"]),
                    "modified_count": int(domain_diff["total_modified_components"]),
                    "removed_count": int(domain_diff["total_removed_components"]),
                    "omitted_component_ids": [cid for cid, _ in omitted_pairs[:25]],
                },
            )
    else:
        commit(db)
        emit_event_safe(
            module="infratwin.models",
            source="api",
            action="model.layout.updated",
            category="COMPONENT",
            level="INFO",
            outcome="success",
            project_id=project_id,
            resource_type="twin",
            resource_id=t.id,
            details={
                "twin_id": t.id,
                "revision": t.revision,
                "component_count": len(new_model.components),
            },
        )
    return twin_view(t)


@router.get("/twins/{twin_id}/components/{component_id}/subtree")
def get_component_subtree(
    twin_id: str,
    component_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    _, project_id = require_twin_permission(db, actor, twin_id, "model:read")
    update_correlation_context(project_id=project_id, component_id=component_id)
    model = read_model(db, twin_id)
    if not any(c.id == component_id for c in model.components):
        raise HTTPException(status_code=404, detail="Component not found")
    types = {(t.key, t.version): t for t in db.scalars(select(ComponentType))}
    analysis_rep = analyze(db, model)
    vuln_rep = match_model_vulnerabilities(db, model)
    return build_component_subtree(
        model,
        types,
        component_id,
        issues=analysis_rep.get("compatibility_issues"),
        vuln_scan=vuln_rep,
    )


@router.post("/twins/{twin_id}/migrate-blueprints")
def migrate_twin_legacy_blueprints(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Idempotently migrate legacy `logical_blueprint` blobs into first-class child components & relationships."""
    _, project_id = require_twin_permission(db, actor, twin_id, "model:write")
    t = found(db, Twin, twin_id, lock=True)
    current = read_model(db, twin_id)
    types = {(ct.key, ct.version): ct for ct in db.scalars(select(ComponentType))}
    migrated, stats = bridge_legacy_logical_blueprints(current, types)
    if stats["components_created"] > 0 or stats["relationships_created"] > 0:
        safe_write(db, t, migrated)
        audit_entry = record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="model.migrate_blueprints",
            resource_type="twin",
            resource_id=t.id,
            project_id=project_id,
            revision=t.revision,
            details=stats,
        )
        _link_outbox_parent(db, t.id, t.revision, audit_entry.event_id)
        commit(db)
    return {**twin_view(t), "migration": stats, "model": migrated.model_dump()}


@router.get("/twins/{twin_id}/model/export-json")
def export_model_json(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    t, project_id = require_twin_permission(db, actor, twin_id, "model:export")
    exported = model_to_export_dict(read_model(db, twin_id))
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="model.export",
        resource_type="twin",
        resource_id=twin_id,
        project_id=project_id,
        revision=t.revision,
        details={"format": "json"},
    )
    commit(db)
    return exported


@router.get("/twins/{twin_id}/model/yaml")
def export_model_yaml(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    t, project_id = require_twin_permission(db, actor, twin_id, "model:export")
    yaml_text = model_to_yaml(read_model(db, twin_id))
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="model.export",
        resource_type="twin",
        resource_id=twin_id,
        project_id=project_id,
        revision=t.revision,
        details={"format": "yaml"},
    )
    commit(db)
    return Response(content=yaml_text, media_type="application/x-yaml")


@router.post("/models/export-yaml")
def convert_model_to_yaml(
    body: Model,
    actor: Actor = Depends(get_current_actor),
):
    return Response(content=model_to_yaml(body), media_type="application/x-yaml")


@router.post("/models/parse-yaml")
def parse_yaml_model(
    body: YamlTextPayload,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    try:
        parsed = yaml_to_model(body.yaml)
        validate_model(db, parsed)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return parsed.model_dump()


@router.post("/twins/{twin_id}/clone", status_code=201)
def clone_twin(
    twin_id: str,
    body: Named,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    _, project_id = require_twin_permission(db, actor, twin_id, "model:write")
    original = found(db, Twin, twin_id, lock=True)
    m = read_model(db, twin_id)
    t = Twin(
        project_id=original.project_id,
        environment_id=original.environment_id,
        legacy_environment_name=original.legacy_environment_name,
        name=body.name,
    )
    db.add(t)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Name already exists") from exc
    safe_write(db, t, m)
    audit_entry = record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="twin.clone",
        resource_type="twin",
        resource_id=t.id,
        project_id=project_id,
        revision=t.revision,
        details={"source_twin_id": twin_id, "name": t.name},
    )
    _link_outbox_parent(db, t.id, t.revision, audit_entry.event_id)
    commit(db)
    return twin_view(t)


@router.get("/twins/{twin_id}/snapshots")
def list_snapshots(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_twin_permission(db, actor, twin_id, "model:read")
    return [
        {**named(s), "revision": s.revision, "created_at": s.created_at}
        for s in db.scalars(
            select(Snapshot)
            .where(Snapshot.twin_id == twin_id)
            .order_by(Snapshot.created_at.desc())
        )
    ]


@router.post("/twins/{twin_id}/snapshots", status_code=201)
def create_snapshot(
    twin_id: str,
    body: Named,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    _, project_id = require_twin_permission(db, actor, twin_id, "model:write")
    t = found(db, Twin, twin_id, lock=True)
    s = Snapshot(
        twin_id=twin_id,
        name=body.name,
        revision=t.revision,
        model=read_model(db, twin_id).model_dump(),
    )
    db.add(s)
    db.flush()
    update_correlation_context(project_id=project_id, snapshot_id=s.id)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="snapshot.create",
        resource_type="snapshot",
        resource_id=s.id,
        project_id=project_id,
        revision=t.revision,
        after_ref={"snapshot_id": s.id, "twin_id": twin_id, "revision": t.revision, "name": s.name},
        details={"twin_id": twin_id, "name": s.name},
    )
    commit(db)
    return {**named(s), "revision": s.revision}


@router.get("/twins/{twin_id}/snapshots/{snapshot_id}")
def get_snapshot(
    twin_id: str,
    snapshot_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_twin_permission(db, actor, twin_id, "model:read")
    s = found(db, Snapshot, snapshot_id)
    if s.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Not found")
    return s.model


@router.post("/models/diff")
def diff_two_models(
    body: DiffModelsRequest,
    actor: Actor = Depends(get_current_actor),
):
    return diff_models(body.base, body.target)


@router.get("/twins/{twin_id}/diff/{other_twin_id}")
def diff_two_twins(
    twin_id: str,
    other_twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_twin_permission(db, actor, twin_id, "model:read")
    require_twin_permission(db, actor, other_twin_id, "model:read")
    return diff_models(read_model(db, twin_id), read_model(db, other_twin_id))


@router.get("/environments/{base_env_id}/diff/{target_env_id}")
def diff_two_environments(
    base_env_id: str,
    target_env_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    base_env, _ = require_env_permission(db, actor, base_env_id, "model:read")
    target_env, _ = require_env_permission(db, actor, target_env_id, "model:read")
    base_proj = found(db, Project, base_env.project_id)
    target_proj = found(db, Project, target_env.project_id)

    base_twins = [
        (twin_view(t), read_model(db, t.id))
        for t in db.scalars(
            select(Twin).where(Twin.environment_id == base_env_id).order_by(Twin.name)
        )
    ]
    target_twins = [
        (twin_view(t), read_model(db, t.id))
        for t in db.scalars(
            select(Twin).where(Twin.environment_id == target_env_id).order_by(Twin.name)
        )
    ]

    return diff_environments(
        {
            "id": base_env.id,
            "name": base_env.name,
            "project_id": base_proj.id,
            "project_name": base_proj.name,
        },
        {
            "id": target_env.id,
            "name": target_env.name,
            "project_id": target_proj.id,
            "project_name": target_proj.name,
        },
        base_twins,
        target_twins,
    )
