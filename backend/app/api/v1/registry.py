"""Component Registry & Relationship Registry endpoints."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.v1.helpers import commit, type_view
from app.core.audit import audit_action
from app.core.auth import Actor, get_current_actor, require_admin
from app.domain.manuals_db import get_component_manual_overrides
from app.domain.misconfigurations import get_misconfigs_for_component_db
from app.domain.schemas import ResolveTechnologyStackRequest, TypeInput
from app.domain.validation import validate_custom_type
from app.persistence.db import get_db
from app.persistence.models import ComponentType, RelationshipType
from app.registry.misconfigs import PRODUCT_MISCONFIGS
from app.registry.technology_stacks import (
    get_technology_catalog,
    resolve_default_technology_stack,
)
from app.registry.versions import VERSION_CATALOG, get_versions_for_type

router = APIRouter(prefix="/api/v1/registry", tags=["registry"])


@router.get("/versions")
def list_all_versions(_actor: Actor = Depends(get_current_actor)):
    return VERSION_CATALOG


@router.get("/versions/{type_key}")
def list_type_versions(type_key: str, _actor: Actor = Depends(get_current_actor)):
    return get_versions_for_type(type_key)


@router.get("/technology-catalog")
def list_technology_catalog(_actor: Actor = Depends(get_current_actor)):
    return get_technology_catalog()


@router.post("/technology-stack/resolve")
def resolve_technology_stack(
    body: ResolveTechnologyStackRequest,
    _actor: Actor = Depends(get_current_actor),
):
    return resolve_default_technology_stack(
        body.type_key,
        product_version=body.product_version,
        enabled_roles=body.enabled_roles,
        include_optional=body.include_optional,
    )


@router.get("/misconfigs")
def list_all_misconfigs(_actor: Actor = Depends(get_current_actor)):
    return PRODUCT_MISCONFIGS


@router.get("/misconfigs/{type_key}")
def list_type_misconfigs(
    type_key: str,
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
):
    ctype = db.get(ComponentType, (type_key, 1))
    return get_misconfigs_for_component_db(db, type_key, ctype.category if ctype else None)


@router.get("/components")
def list_component_types(
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
):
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
def register_component_type(
    body: TypeInput,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="component_type", resource_id=body.key)
    validate_custom_type(body)
    ctype = ComponentType(**body.model_dump(by_alias=True))
    db.add(ctype)
    audit_action(
        db,
        actor,
        "registry.component.create",
        "component_type",
        f"{body.key}@{body.version}",
        details={"category": body.category},
    )
    commit(db)
    return type_view(ctype)


@router.get("/relationships")
def list_relationship_types(
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
):
    return [
        {"key": r.key, "label": r.label, "schema": r.schema}
        for r in db.scalars(select(RelationshipType).order_by(RelationshipType.key))
    ]
