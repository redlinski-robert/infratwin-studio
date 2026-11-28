"""CRUD endpoints for Projects, Environments, and Digital Twins."""
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.api.v1.helpers import commit, found, named, twin_view
from app.domain.schemas import Named, ProjectInput
from app.persistence.db import get_db
from app.persistence.models import Environment, Outbox, Project, Twin

router = APIRouter(prefix="/api/v1", tags=["hierarchy"])


@router.get("/hierarchy/tree")
def get_hierarchy_tree(db: Session = Depends(get_db)):
    projects = list(db.scalars(select(Project).order_by(Project.name)))
    envs = list(db.scalars(select(Environment).order_by(Environment.name)))
    twins = list(db.scalars(select(Twin).order_by(Twin.name)))

    twins_by_env: dict[str, list[dict]] = {}
    for t in twins:
        twins_by_env.setdefault(t.environment_id, []).append(twin_view(t))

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
            "environments": envs_by_proj.get(p.id, []),
        }
        for p in projects
    ]


@router.get("/projects")
def list_projects(db: Session = Depends(get_db)):
    return [
        {**named(p), "description": p.description}
        for p in db.scalars(select(Project).order_by(Project.name))
    ]


@router.post("/projects", status_code=201)
def create_project(body: ProjectInput, db: Session = Depends(get_db)):
    p = Project(**body.model_dump())
    db.add(p)
    commit(db)
    return {**named(p), "description": p.description}


@router.put("/projects/{project_id}")
def update_project(project_id: str, body: ProjectInput, db: Session = Depends(get_db)):
    p = found(db, Project, project_id)
    p.name = body.name
    p.description = body.description
    commit(db)
    return {**named(p), "description": p.description}


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: str, db: Session = Depends(get_db)):
    p = found(db, Project, project_id)
    twins = db.scalars(
        select(Twin).join(Environment).where(Environment.project_id == project_id)
    ).all()
    for t in twins:
        db.add(Outbox(twin_id=t.id, revision=t.revision + 1))
    db.delete(p)
    commit(db)
    return Response(status_code=204)


@router.get("/projects/{project_id}/environments")
def list_environments(project_id: str, db: Session = Depends(get_db)):
    found(db, Project, project_id)
    return [
        named(e)
        for e in db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.name)
        )
    ]


@router.post("/projects/{project_id}/environments", status_code=201)
def create_environment(project_id: str, body: Named, db: Session = Depends(get_db)):
    found(db, Project, project_id)
    e = Environment(project_id=project_id, name=body.name)
    db.add(e)
    commit(db)
    return named(e)


@router.put("/environments/{env_id}")
def rename_environment(env_id: str, body: Named, db: Session = Depends(get_db)):
    e = found(db, Environment, env_id)
    e.name = body.name
    commit(db)
    return named(e)


@router.delete("/environments/{env_id}", status_code=204)
def delete_environment(env_id: str, db: Session = Depends(get_db)):
    e = found(db, Environment, env_id)
    for t in db.scalars(select(Twin).where(Twin.environment_id == env_id)):
        db.add(Outbox(twin_id=t.id, revision=t.revision + 1))
    db.delete(e)
    commit(db)
    return Response(status_code=204)


@router.get("/environments/{env_id}/twins")
def list_twins(env_id: str, db: Session = Depends(get_db)):
    found(db, Environment, env_id)
    return [
        twin_view(t)
        for t in db.scalars(
            select(Twin).where(Twin.environment_id == env_id).order_by(Twin.name)
        )
    ]


@router.post("/environments/{env_id}/twins", status_code=201)
def create_twin(env_id: str, body: Named, db: Session = Depends(get_db)):
    found(db, Environment, env_id)
    t = Twin(environment_id=env_id, name=body.name)
    db.add(t)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Name already exists") from exc
    db.add(Outbox(twin_id=t.id, revision=0))
    commit(db)
    return twin_view(t)


@router.put("/twins/{twin_id}")
def rename_twin(twin_id: str, body: Named, db: Session = Depends(get_db)):
    t = found(db, Twin, twin_id, lock=True)
    t.name = body.name
    commit(db)
    return twin_view(t)


@router.delete("/twins/{twin_id}", status_code=204)
def delete_twin(twin_id: str, db: Session = Depends(get_db)):
    t = found(db, Twin, twin_id, lock=True)
    db.add(Outbox(twin_id=twin_id, revision=t.revision + 1))
    db.delete(t)
    commit(db)
    return Response(status_code=204)
