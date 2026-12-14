"""CRUD endpoints for Projects, Environments, and Digital Twins (with SEC-01 RBAC & Audit Log)."""
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.v1.helpers import (
    commit,
    flush,
    named,
    require_env_access,
    require_project_access,
    require_project_entity,
    require_twin_access,
    twin_view,
)
from app.core.audit import audit_action
from app.core.auth import (
    Actor,
    get_accessible_project_ids,
    get_current_actor,
    require_admin,
)
from app.core.config import get_graph_engine
from app.core.correlation import build_outbox_correlation_fields
from app.domain.graph_engine import invalidate_graph_cache
from app.domain.graph_revisions import record_graph_revision
from app.domain.identity import check_import_collisions, list_project_identities
from app.domain.migration import run_project_identity_backfill, run_project_migration_dry_run
from app.domain.schemas import IdentityCollisionCheckRequest, Named, ProjectInput
from app.persistence.db import get_db
from app.persistence.models import Environment, Outbox, Project, Twin

router = APIRouter(prefix="/api/v1", tags=["hierarchy"])


@router.get("/hierarchy/tree")
def get_hierarchy_tree(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    accessible = get_accessible_project_ids(db, actor)
    proj_stmt = select(Project).order_by(Project.name)
    if accessible is not None:
        if not accessible:
            return []
        proj_stmt = proj_stmt.where(Project.id.in_(accessible))
    projects = list(db.scalars(proj_stmt))
    proj_ids = {p.id for p in projects}
    if not proj_ids:
        return []

    envs = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id.in_(proj_ids))
            .order_by(Environment.name)
        )
    )
    twins = list(
        db.scalars(
            select(Twin)
            .where(Twin.project_id.in_(proj_ids))
            .order_by(Twin.name, Twin.id)
        )
    )

    twins_by_env: dict[str, list[dict]] = {}
    twins_by_proj: dict[str, list[dict]] = {}
    for t in twins:
        view = twin_view(t)
        twins_by_proj.setdefault(t.project_id, []).append(view)
        if t.environment_id:
            twins_by_env.setdefault(t.environment_id, []).append(view)

    envs_by_proj: dict[str, list[dict]] = {}
    for e in envs:
        envs_by_proj.setdefault(e.project_id, []).append(
            {
                **named(e),
                "project_id": e.project_id,
                "twins": twins_by_env.get(e.id, []),
            }
        )

    return [
        {
            **named(p),
            "description": p.description,
            "twins": twins_by_proj.get(p.id, []),
            "environments": envs_by_proj.get(p.id, []),
        }
        for p in projects
    ]


@router.get("/projects")
def list_projects(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    accessible = get_accessible_project_ids(db, actor)
    stmt = select(Project).order_by(Project.name)
    if accessible is not None:
        if not accessible:
            return []
        stmt = stmt.where(Project.id.in_(accessible))
    return [{**named(p), "description": p.description} for p in db.scalars(stmt)]


@router.post("/projects", status_code=201)
def create_project(
    body: ProjectInput,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="project")
    p = Project(**body.model_dump())
    db.add(p)
    flush(db)
    audit_action(
        db,
        actor,
        action="project.create",
        resource_type="project",
        resource_id=p.id,
        project_id=p.id,
        details={"name": p.name},
    )
    commit(db)
    return {**named(p), "description": p.description}


@router.put("/projects/{project_id}")
def update_project(
    project_id: str,
    body: ProjectInput,
    db: Session = Depends(get_db),
    access: tuple[Actor, Project] = require_project_entity("project:write", resource_type="project"),
):
    actor, p = access
    p.name = body.name
    p.description = body.description
    audit_action(
        db,
        actor,
        action="project.update",
        resource_type="project",
        resource_id=p.id,
        project_id=p.id,
        details={"name": p.name},
    )
    commit(db)
    return {**named(p), "description": p.description}


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    access: tuple[Actor, Project] = require_project_entity("project:delete", resource_type="project"),
):
    actor, p = access
    proj_name = p.name
    twins = db.scalars(
        select(Twin).where(Twin.project_id == project_id)
    ).all()
    audit_entry = audit_action(
        db,
        actor,
        action="project.delete",
        resource_type="project",
        resource_id=project_id,
        project_id=project_id,
        details={"name": proj_name},
    )
    twin_ids = [t.id for t in twins]
    if get_graph_engine() != "pg_native":
        for t in twins:
            db.add(
                Outbox(
                    twin_id=t.id,
                    revision=t.revision + 1,
                    **build_outbox_correlation_fields(parent_event_id=audit_entry.event_id),
                )
            )
    db.delete(p)
    commit(db)
    for tid in twin_ids:
        invalidate_graph_cache(tid)
    return Response(status_code=204)


@router.get("/projects/{project_id}/twins")
def list_project_twins(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("model:read", resource_type="project"),
):
    return [
        twin_view(t)
        for t in db.scalars(
            select(Twin)
            .where(Twin.project_id == project_id)
            .order_by(Twin.name, Twin.id)
        )
    ]


@router.post("/projects/{project_id}/twins", status_code=201)
def create_project_twin(
    project_id: str,
    body: Named,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="twin"),
):
    use_pg_native = get_graph_engine() == "pg_native"
    t = Twin(
        project_id=project_id,
        environment_id=None,
        name=body.name,
        graph_revision=0 if use_pg_native else -1,
    )
    db.add(t)
    flush(db, conflict_detail="Name already exists")
    record_graph_revision(
        db,
        t.id,
        0,
        {"schema_version": "0.1", "components": [], "relationships": []},
        force_checkpoint=True,
    )
    audit_entry = audit_action(
        db,
        actor,
        action="twin.create",
        resource_type="twin",
        resource_id=t.id,
        project_id=project_id,
        revision=0,
        details={"name": t.name, "project_id": project_id},
    )
    if not use_pg_native:
        db.add(
            Outbox(
                twin_id=t.id,
                revision=0,
                **build_outbox_correlation_fields(parent_event_id=audit_entry.event_id),
            )
        )
    commit(db)
    return twin_view(t)


@router.get("/projects/{project_id}/identities")
def get_project_identities(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("model:read", resource_type="project"),
):
    return list_project_identities(db, project_id)


@router.post("/projects/{project_id}/identities/check-collisions")
def post_check_identity_collisions(
    project_id: str,
    body: IdentityCollisionCheckRequest,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("model:read", resource_type="project"),
):
    if body.target_twin_id:
        target = db.get(Twin, body.target_twin_id)
        if not target or target.project_id != project_id:
            raise HTTPException(status_code=404, detail="Target twin not found in project")
    return check_import_collisions(
        db, project_id, body.model, target_twin_id=body.target_twin_id
    )


@router.get("/projects/{project_id}/migration/dry-run")
def get_project_migration_dry_run(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    return run_project_migration_dry_run(db, project_id)


@router.post("/projects/{project_id}/migration/backfill")
def post_project_migration_backfill(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("project:write", resource_type="project"),
):
    report = run_project_identity_backfill(db, project_id)
    audit_action(
        db,
        actor,
        action="project.migration.backfill",
        resource_type="project",
        resource_id=project_id,
        project_id=project_id,
        details=report,
    )
    commit(db)
    return report


@router.get("/projects/{project_id}/environments")
def list_environments(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    return [
        named(e)
        for e in db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.name)
        )
    ]


@router.post("/projects/{project_id}/environments", status_code=201)
def create_environment(
    project_id: str,
    body: Named,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("project:write", resource_type="environment"),
):
    e = Environment(project_id=project_id, name=body.name)
    db.add(e)
    flush(db)
    audit_action(
        db,
        actor,
        action="environment.create",
        resource_type="environment",
        resource_id=e.id,
        project_id=project_id,
        details={"name": e.name},
    )
    commit(db)
    return named(e)


@router.put("/environments/{env_id}")
def rename_environment(
    env_id: str,
    body: Named,
    db: Session = Depends(get_db),
    access: tuple[Actor, Environment, str] = require_env_access("project:write"),
):
    actor, e, project_id = access
    e.name = body.name
    audit_action(
        db,
        actor,
        action="environment.update",
        resource_type="environment",
        resource_id=e.id,
        project_id=project_id,
        details={"name": e.name},
    )
    commit(db)
    return named(e)


@router.delete("/environments/{env_id}", status_code=204)
def delete_environment(
    env_id: str,
    db: Session = Depends(get_db),
    access: tuple[Actor, Environment, str] = require_env_access("project:write"),
):
    actor, e, project_id = access
    env_name = e.name
    twins = list(db.scalars(select(Twin).where(Twin.environment_id == env_id)))
    audit_entry = audit_action(
        db,
        actor,
        action="environment.delete",
        resource_type="environment",
        resource_id=env_id,
        project_id=project_id,
        details={"name": env_name},
    )
    twin_ids = [t.id for t in twins]
    if get_graph_engine() != "pg_native":
        for t in twins:
            db.add(
                Outbox(
                    twin_id=t.id,
                    revision=t.revision + 1,
                    **build_outbox_correlation_fields(parent_event_id=audit_entry.event_id),
                )
            )
    db.delete(e)
    commit(db)
    for tid in twin_ids:
        invalidate_graph_cache(tid)
    return Response(status_code=204)


@router.get("/environments/{env_id}/twins")
def list_twins(
    env_id: str,
    db: Session = Depends(get_db),
    _access: tuple[Actor, Environment, str] = require_env_access("model:read"),
):
    return [
        twin_view(t)
        for t in db.scalars(
            select(Twin).where(Twin.environment_id == env_id).order_by(Twin.name)
        )
    ]


@router.post("/environments/{env_id}/twins", status_code=201)
def create_twin(
    env_id: str,
    body: Named,
    db: Session = Depends(get_db),
    access: tuple[Actor, Environment, str] = require_env_access("model:write"),
):
    actor, env_obj, project_id = access
    use_pg_native = get_graph_engine() == "pg_native"
    t = Twin(
        project_id=project_id,
        environment_id=env_id,
        legacy_environment_name=env_obj.name,
        name=body.name,
        graph_revision=0 if use_pg_native else -1,
    )
    db.add(t)
    flush(db, conflict_detail="Name already exists")
    record_graph_revision(
        db,
        t.id,
        0,
        {"schema_version": "0.1", "components": [], "relationships": []},
        force_checkpoint=True,
    )
    audit_entry = audit_action(
        db,
        actor,
        action="twin.create",
        resource_type="twin",
        resource_id=t.id,
        project_id=project_id,
        revision=0,
        details={"name": t.name, "environment_id": env_id},
    )
    if not use_pg_native:
        db.add(
            Outbox(
                twin_id=t.id,
                revision=0,
                **build_outbox_correlation_fields(parent_event_id=audit_entry.event_id),
            )
        )
    commit(db)
    return twin_view(t)


@router.put("/twins/{twin_id}")
def rename_twin(
    twin_id: str,
    body: Named,
    db: Session = Depends(get_db),
    access: tuple[Actor, Twin, str] = require_twin_access("model:write", lock=True),
):
    actor, t, project_id = access
    t.name = body.name
    audit_action(
        db,
        actor,
        action="twin.update",
        resource_type="twin",
        resource_id=t.id,
        project_id=project_id,
        revision=t.revision,
        details={"name": t.name},
    )
    commit(db)
    return twin_view(t)


@router.delete("/twins/{twin_id}", status_code=204)
def delete_twin(
    twin_id: str,
    db: Session = Depends(get_db),
    access: tuple[Actor, Twin, str] = require_twin_access("model:write", lock=True),
):
    actor, t, project_id = access
    twin_name = t.name
    rev = t.revision
    audit_entry = audit_action(
        db,
        actor,
        action="twin.delete",
        resource_type="twin",
        resource_id=twin_id,
        project_id=project_id,
        revision=rev,
        details={"name": twin_name},
    )
    if get_graph_engine() != "pg_native":
        db.add(
            Outbox(
                twin_id=twin_id,
                revision=rev + 1,
                **build_outbox_correlation_fields(parent_event_id=audit_entry.event_id),
            )
        )
    db.delete(t)
    commit(db)
    invalidate_graph_cache(twin_id)
    return Response(status_code=204)
