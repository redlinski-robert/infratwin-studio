"""Component Registry & Relationship Registry endpoints."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.v1.helpers import commit, type_view
from app.domain.manuals_db import get_component_manual_overrides
from app.domain.misconfigurations import get_misconfigs_for_component_db
from app.domain.schemas import TypeInput
from app.domain.validation import InvalidModel, validate_custom_type
from app.persistence.db import get_db
from app.persistence.models import ComponentType, RelationshipType
from app.registry.misconfigs import PRODUCT_MISCONFIGS
from app.registry.versions import VERSION_CATALOG, get_versions_for_type

router = APIRouter(prefix="/api/v1/registry", tags=["registry"])


@router.get("/versions")
def list_all_versions():
    return VERSION_CATALOG


@router.get("/versions/{type_key}")
def list_type_versions(type_key: str):
    return get_versions_for_type(type_key)


@router.get("/misconfigs")
def list_all_misconfigs():
    return PRODUCT_MISCONFIGS


@router.get("/misconfigs/{type_key}")
def list_type_misconfigs(type_key: str, db: Session = Depends(get_db)):
    ctype = db.get(ComponentType, (type_key, 1))
    return get_misconfigs_for_component_db(db, type_key, ctype.category if ctype else None)


@router.get("/components")
def list_component_types(db: Session = Depends(get_db)):
    overrides = get_component_manual_overrides(db)
    return [
        type_view(t, manual_override=overrides.get(t.key))
        for t in db.scalars(
            select(ComponentType).order_by(
                ComponentType.category, ComponentType.label, ComponentType.version
            )
        )
    ]


@router.post("/components", status_code=201)
def register_component_type(body: TypeInput, db: Session = Depends(get_db)):
    try:
        validate_custom_type(body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    ctype = ComponentType(**body.model_dump(by_alias=True))
    db.add(ctype)
    commit(db)
    return type_view(ctype)


@router.get("/relationships")
def list_relationship_types(db: Session = Depends(get_db)):
    return [
        {"key": r.key, "label": r.label, "schema": r.schema}
        for r in db.scalars(select(RelationshipType).order_by(RelationshipType.key))
    ]
