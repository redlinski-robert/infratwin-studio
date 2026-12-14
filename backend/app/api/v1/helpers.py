"""Common HTTP helpers for v1 API routers."""
from collections.abc import Iterator
from contextlib import contextmanager
from fastapi import Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session
from app.core.auth import (
    Actor,
    get_current_actor,
    require_env_permission,
    require_project_permission,
    require_twin_permission,
)
from app.core.config import get_graph_engine
from app.domain.iac_catalog import get_type_iac_profile
from app.domain.repository import RevisionConflictError, write_model
from app.domain.schemas import Model
from app.domain.validation import InvalidModel
from app.persistence.db import get_db
from app.persistence.models import ComponentType, Environment, Project, Twin
from app.registry.manuals import get_component_manual_url
from app.registry.technology_stacks import get_technology_profile_for_type
from app.registry.versions import get_versions_for_type

_DEFAULT_CONFLICT_DETAIL = "Name or identifier already exists, or constraint violated"


def require_project_access(permission: str, *, resource_type: str):
    """FastAPI dependency verifying project existence (404) and RBAC permission (403) before endpoint execution."""

    def _dependency(
        project_id: str,
        db: Session = Depends(get_db),
        actor: Actor = Depends(get_current_actor),
    ) -> Actor:
        found(db, Project, project_id)
        require_project_permission(db, actor, project_id, permission, resource_type=resource_type)
        return actor

    return Depends(_dependency)


def require_project_entity(permission: str, *, resource_type: str):
    """FastAPI dependency verifying project existence (404) + RBAC (403) and returning `(Actor, Project)`."""

    def _dependency(
        project_id: str,
        db: Session = Depends(get_db),
        actor: Actor = Depends(get_current_actor),
    ) -> tuple[Actor, Project]:
        project = found(db, Project, project_id)
        require_project_permission(db, actor, project_id, permission, resource_type=resource_type)
        return actor, project

    return Depends(_dependency)


def require_twin_access(permission: str, *, lock: bool = False):
    """FastAPI dependency verifying twin existence (404), project RBAC (403), and optional FOR UPDATE lock."""

    def _dependency(
        twin_id: str,
        db: Session = Depends(get_db),
        actor: Actor = Depends(get_current_actor),
    ) -> tuple[Actor, Twin, str]:
        twin, project_id = require_twin_permission(db, actor, twin_id, permission)
        if lock:
            twin = found(db, Twin, twin_id, lock=True)
        return actor, twin, project_id

    return Depends(_dependency)


def require_env_access(permission: str):
    """FastAPI dependency verifying environment existence (404) and project RBAC (403)."""

    def _dependency(
        env_id: str,
        db: Session = Depends(get_db),
        actor: Actor = Depends(get_current_actor),
    ) -> tuple[Actor, Environment, str]:
        env, project_id = require_env_permission(db, actor, env_id, permission)
        return actor, env, project_id

    return Depends(_dependency)


def found(db: Session, cls, obj_id: str, lock: bool = False):
    obj = (
        db.scalar(select(cls).where(cls.id == obj_id).with_for_update())
        if lock
        else db.get(cls, obj_id)
    )
    if not obj:
        raise HTTPException(status_code=404, detail="Not found")
    return obj


@contextmanager
def integrity_conflict_guard(
    db: Session,
    detail: str = _DEFAULT_CONFLICT_DETAIL,
) -> Iterator[None]:
    """Convert SQLAlchemy IntegrityError inside a DB mutation/commit block into HTTP 409."""
    try:
        yield
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=detail) from exc


def flush(db: Session, *, conflict_detail: str = _DEFAULT_CONFLICT_DETAIL) -> None:
    with integrity_conflict_guard(db, conflict_detail):
        db.flush()


def commit(db: Session, *, conflict_detail: str = _DEFAULT_CONFLICT_DETAIL) -> None:
    with integrity_conflict_guard(db, conflict_detail):
        db.commit()


def named(obj) -> dict:
    return {"id": obj.id, "name": obj.name}


def twin_view(twin: Twin) -> dict:
    graph_rev = twin.revision if get_graph_engine() == "pg_native" else twin.graph_revision
    return {
        **named(twin),
        "project_id": twin.project_id,
        "environment_id": twin.environment_id,
        "legacy_environment_name": getattr(twin, "legacy_environment_name", None),
        "revision": twin.revision,
        "graph_revision": graph_rev,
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
        "iac_profile": get_type_iac_profile(ctype),
        "technology_profile": get_technology_profile_for_type(ctype),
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
