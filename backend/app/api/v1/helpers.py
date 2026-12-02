"""Common HTTP helpers for v1 API routers."""
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session
from app.domain.repository import RevisionConflictError, write_model
from app.domain.schemas import Model
from app.domain.validation import InvalidModel
from app.persistence.models import ComponentType, Twin
from app.registry.manuals import get_component_manual_url
from app.registry.versions import get_versions_for_type


def found(db: Session, cls, obj_id: str, lock: bool = False):
    obj = (
        db.scalar(select(cls).where(cls.id == obj_id).with_for_update())
        if lock
        else db.get(cls, obj_id)
    )
    if not obj:
        raise HTTPException(status_code=404, detail="Not found")
    return obj


def flush(db: Session) -> None:
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Name or identifier already exists, or constraint violated",
        ) from exc


def commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Name or identifier already exists, or constraint violated",
        ) from exc


def named(obj) -> dict:
    return {"id": obj.id, "name": obj.name}


def twin_view(twin: Twin) -> dict:
    return {
        **named(twin),
        "project_id": twin.project_id,
        "environment_id": twin.environment_id,
        "legacy_environment_name": getattr(twin, "legacy_environment_name", None),
        "revision": twin.revision,
        "graph_revision": twin.graph_revision,
    }


def type_view(ctype: ComponentType, manual_override: str | None = None) -> dict:
    return {
        "key": ctype.key,
        "version": ctype.version,
        "label": ctype.label,
        "category": ctype.category,
        "resource_role": ctype.resource_role,
        "presentation_scope": getattr(ctype, "presentation_scope", "main_graph") or "main_graph",
        "blueprint_domain": getattr(ctype, "blueprint_domain", None),
        "hierarchy_rules": getattr(ctype, "hierarchy_rules", None) or {},
        "schema": ctype.schema,
        "versions": get_versions_for_type(ctype.key),
        "doc_url": manual_override or get_component_manual_url(ctype.key, ctype.category),
    }


def safe_write(
    db: Session,
    twin: Twin,
    model: Model,
    *,
    expected_revision: int | None = None,
) -> None:
    try:
        write_model(db, twin, model, expected_revision=expected_revision)
    except InvalidModel as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RevisionConflictError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Integrity conflict") from exc
    except OperationalError as exc:
        db.rollback()
        msg = str(exc).lower()
        if "locked" in msg or "deadlock" in msg or "could not serialize" in msg:
            raise HTTPException(status_code=409, detail="Concurrent modification conflict; retry") from exc
        raise
