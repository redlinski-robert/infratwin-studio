"""Misconfiguration Database REST API (list, filter, create, edit, reset, delete)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import Actor, get_current_actor, require_admin
from app.domain.misconfigurations import (
    create_misconfiguration,
    delete_misconfiguration,
    list_misconfigurations_db,
    reset_misconfiguration,
    update_misconfiguration,
)
from app.domain.schemas import MisconfigurationCreate, MisconfigurationUpdate
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/misconfigurations", tags=["misconfigurations"])


@router.get("")
def list_misconfigurations(
    product_key: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    area: str | None = Query(default=None),
    only_custom: bool | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
):
    return list_misconfigurations_db(
        db,
        product_key=product_key,
        severity=severity,
        area=area,
        only_custom=only_custom,
        q=q,
        limit=limit,
    )


@router.post("", status_code=201)
def add_misconfiguration(
    body: MisconfigurationCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="misconfiguration", resource_id=body.code)
    result = create_misconfiguration(db, body)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="misconfiguration.create",
        resource_type="misconfiguration",
        resource_id=result.get("code") or body.code,
        details={"product_key": body.product_key, "severity": body.severity},
    )
    db.commit()
    return result


@router.put("/{code}")
def edit_misconfiguration(
    code: str,
    body: MisconfigurationUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="misconfiguration", resource_id=code)
    result = update_misconfiguration(db, code, body)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="misconfiguration.update",
        resource_type="misconfiguration",
        resource_id=code,
    )
    db.commit()
    return result


@router.post("/{code}/reset")
def reset_builtin_misconfiguration(
    code: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="misconfiguration", resource_id=code)
    result = reset_misconfiguration(db, code)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="misconfiguration.reset",
        resource_type="misconfiguration",
        resource_id=code,
    )
    db.commit()
    return result


@router.delete("/{code}", status_code=204)
def remove_misconfiguration(
    code: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="misconfiguration", resource_id=code)
    delete_misconfiguration(db, code)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="misconfiguration.delete",
        resource_type="misconfiguration",
        resource_id=code,
    )
    db.commit()
