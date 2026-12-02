"""REST API router for Global Documentation Manuals Database (Baza manuali)."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import AfterValidator, AliasChoices, BaseModel, Field
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import Actor, get_current_actor, require_admin
from app.core.security import validate_safe_multiline_text
from app.domain.manuals_db import (
    apply_manual_ai_updates,
    bulk_resolve_manuals,
    check_manuals_health,
    list_manuals,
    reset_manual_entry,
    seed_manuals,
    update_manual_entry,
)
from app.domain.schemas import ApplyManualAiUpdates, ManualSourceOrder
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/manuals", tags=["manuals"])


class ManualUpdatePayload(BaseModel):
    doc_url: str = Field(default="", max_length=1000)
    notes: Annotated[str, Field(max_length=2000), AfterValidator(validate_safe_multiline_text)] | None = None


class ManualHealthCheckPayload(BaseModel):
    manual_ids: list[str] | None = None
    limit: int = Field(default=30, ge=1, le=60)


class BulkAiResolveManualsPayload(BaseModel):
    source_order: ManualSourceOrder | None = None
    manual_ids: list[str] | None = None
    only_broken_or_search: bool = False
    higher_priority_only: bool = Field(False, validation_alias=AliasChoices("higher_priority_only", "confirmed_broken_only"))
    provider: Literal["local", "gemini", "openai_compatible"] = "local"
    api_key: str | None = Field(default=None, max_length=512)
    base_url: str | None = Field(default=None, max_length=500)
    llm_model: str | None = Field(default=None, max_length=120)
    dry_run: bool = False
    limit: int = Field(default=25, ge=1, le=50)


@router.get("")
def get_manuals(
    target_kind: str | None = Query(default=None),
    category: str | None = Query(default=None),
    health_status: str | None = Query(default=None),
    only_custom: bool = Query(default=False),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    return list_manuals(
        db,
        target_kind=target_kind,
        category=category,
        health_status=health_status,
        only_custom=only_custom,
        q=q,
    )


@router.post("/sync-catalog")
def sync_manuals_catalog(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, int]:
    require_admin(db, actor, resource_type="manual", resource_id="sync-catalog")
    result = seed_manuals(db)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="manual.sync_catalog",
        resource_type="manual",
        resource_id="sync-catalog",
    )
    db.commit()
    return result


@router.post("/check-health")
def post_check_manuals_health(
    body: ManualHealthCheckPayload,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="manual", resource_id="check-health")
    result = check_manuals_health(db, manual_ids=body.manual_ids, limit=body.limit)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="manual.check_health",
        resource_type="manual",
        resource_id="check-health",
        details={"limit": body.limit, "requested_count": len(body.manual_ids or [])},
    )
    db.commit()
    return result


@router.post("/bulk-ai-resolve")
def post_bulk_ai_resolve(
    body: BulkAiResolveManualsPayload,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="manual", resource_id="bulk-ai-resolve")
    result = bulk_resolve_manuals(
        db,
        manual_ids=body.manual_ids,
        source_order=body.source_order,
        only_broken_or_search=body.only_broken_or_search,
        higher_priority_only=body.higher_priority_only,
        provider=body.provider,
        api_key=body.api_key,
        base_url=body.base_url,
        llm_model=body.llm_model,
        dry_run=body.dry_run,
        limit=body.limit,
    )
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="manual.bulk_ai_resolve",
        resource_type="manual",
        resource_id="bulk-ai-resolve",
        details={"provider": body.provider, "dry_run": body.dry_run, "limit": body.limit},
    )
    db.commit()
    return result


@router.post("/apply-ai-updates")
def post_apply_ai_updates(
    body: ApplyManualAiUpdates,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="manual", resource_id="apply-ai-updates")
    result = apply_manual_ai_updates(db, body)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="manual.apply_ai_updates",
        resource_type="manual",
        resource_id="apply-ai-updates",
        details={"updates_count": len(body.changes)},
    )
    db.commit()
    return result


@router.put("/{manual_id:path}/reset")
@router.post("/{manual_id:path}/reset")
def reset_manual(
    manual_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="manual", resource_id=manual_id)
    result = reset_manual_entry(db, manual_id)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="manual.reset",
        resource_type="manual",
        resource_id=manual_id,
    )
    db.commit()
    return result


@router.put("/{manual_id:path}")
def put_manual(
    manual_id: str,
    body: ManualUpdatePayload,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="manual", resource_id=manual_id)
    result = update_manual_entry(db, manual_id, body.doc_url, body.notes)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="manual.update",
        resource_type="manual",
        resource_id=manual_id,
    )
    db.commit()
    return result
