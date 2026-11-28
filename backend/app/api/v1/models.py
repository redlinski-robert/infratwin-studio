"""Model read/write, YAML serialization, cloning, snapshots, and variant diff endpoints."""
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.api.v1.helpers import commit, found, named, safe_write, twin_view
from app.domain.analysis import analyze
from app.domain.diff import diff_environments, diff_models
from app.domain.hierarchy import bridge_legacy_logical_blueprints, build_component_subtree
from app.domain.repository import read_model
from app.domain.schemas import DiffModelsRequest, Model, Named, SaveModel, YamlTextPayload
from app.domain.serialization import model_to_yaml, yaml_to_model
from app.domain.validation import InvalidModel, validate_model
from app.domain.vulnerabilities import match_model_vulnerabilities
from app.persistence.db import get_db
from app.persistence.models import ComponentType, Environment, Project, Snapshot, Twin

router = APIRouter(prefix="/api/v1", tags=["models"])


@router.get("/twins/{twin_id}/model")
def get_model(twin_id: str, db: Session = Depends(get_db)):
    t = found(db, Twin, twin_id, lock=True)
    return {**twin_view(t), "model": read_model(db, twin_id).model_dump()}


@router.put("/twins/{twin_id}/model")
def save_model(twin_id: str, body: SaveModel, db: Session = Depends(get_db)):
    t = found(db, Twin, twin_id, lock=True)
    if t.revision != body.expected_revision:
        raise HTTPException(status_code=409, detail="Model has changed. Reload it before saving.")
    safe_write(db, t, Model(**body.model_dump(exclude={"expected_revision"})))
    commit(db)
    return twin_view(t)


@router.get("/twins/{twin_id}/components/{component_id}/subtree")
def get_component_subtree(twin_id: str, component_id: str, db: Session = Depends(get_db)):
    found(db, Twin, twin_id)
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
def migrate_twin_legacy_blueprints(twin_id: str, db: Session = Depends(get_db)):
    """Idempotently migrate legacy `logical_blueprint` blobs into first-class child components & relationships."""
    t = found(db, Twin, twin_id, lock=True)
    current = read_model(db, twin_id)
    types = {(ct.key, ct.version): ct for ct in db.scalars(select(ComponentType))}
    migrated, stats = bridge_legacy_logical_blueprints(current, types)
    if stats["components_created"] > 0 or stats["relationships_created"] > 0:
        safe_write(db, t, migrated)
        commit(db)
    return {**twin_view(t), "migration": stats, "model": migrated.model_dump()}


@router.get("/twins/{twin_id}/model/yaml")
def export_model_yaml(twin_id: str, db: Session = Depends(get_db)):
    found(db, Twin, twin_id)
    yaml_text = model_to_yaml(read_model(db, twin_id))
    return Response(content=yaml_text, media_type="application/x-yaml")


@router.post("/models/export-yaml")
def convert_model_to_yaml(body: Model):
    return Response(content=model_to_yaml(body), media_type="application/x-yaml")


@router.post("/models/parse-yaml")
def parse_yaml_model(body: YamlTextPayload, db: Session = Depends(get_db)):
    try:
        parsed = yaml_to_model(body.yaml)
        validate_model(db, parsed)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return parsed.model_dump()


@router.post("/twins/{twin_id}/clone", status_code=201)
def clone_twin(twin_id: str, body: Named, db: Session = Depends(get_db)):
    original = found(db, Twin, twin_id, lock=True)
    m = read_model(db, twin_id)
    t = Twin(environment_id=original.environment_id, name=body.name)
    db.add(t)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Name already exists") from exc
    safe_write(db, t, m)
    commit(db)
    return twin_view(t)


@router.get("/twins/{twin_id}/snapshots")
def list_snapshots(twin_id: str, db: Session = Depends(get_db)):
    found(db, Twin, twin_id)
    return [
        {**named(s), "revision": s.revision, "created_at": s.created_at}
        for s in db.scalars(
            select(Snapshot)
            .where(Snapshot.twin_id == twin_id)
            .order_by(Snapshot.created_at.desc())
        )
    ]


@router.post("/twins/{twin_id}/snapshots", status_code=201)
def create_snapshot(twin_id: str, body: Named, db: Session = Depends(get_db)):
    t = found(db, Twin, twin_id, lock=True)
    s = Snapshot(
        twin_id=twin_id,
        name=body.name,
        revision=t.revision,
        model=read_model(db, twin_id).model_dump(),
    )
    db.add(s)
    commit(db)
    return {**named(s), "revision": s.revision}


@router.get("/twins/{twin_id}/snapshots/{snapshot_id}")
def get_snapshot(twin_id: str, snapshot_id: str, db: Session = Depends(get_db)):
    s = found(db, Snapshot, snapshot_id)
    if s.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Not found")
    return s.model


@router.post("/models/diff")
def diff_two_models(body: DiffModelsRequest):
    return diff_models(body.base, body.target)


@router.get("/twins/{twin_id}/diff/{other_twin_id}")
def diff_two_twins(twin_id: str, other_twin_id: str, db: Session = Depends(get_db)):
    found(db, Twin, twin_id)
    found(db, Twin, other_twin_id)
    return diff_models(read_model(db, twin_id), read_model(db, other_twin_id))


@router.get("/environments/{base_env_id}/diff/{target_env_id}")
def diff_two_environments(
    base_env_id: str, target_env_id: str, db: Session = Depends(get_db)
):
    base_env = found(db, Environment, base_env_id)
    target_env = found(db, Environment, target_env_id)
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
