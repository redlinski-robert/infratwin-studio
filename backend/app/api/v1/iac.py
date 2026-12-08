"""Infrastructure-as-Code (IaC) import, evaluation & export endpoints (with secret redaction & audit log)."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.v1.helpers import found
from app.core.audit import audit_action
from app.core.auth import (
    Actor,
    get_current_actor,
    require_any_project_permission,
    require_project_permission,
)
from app.core.secrets import redact_text_secrets, sanitize_model_dict_for_export
from app.domain.iac import evaluate_iac, export_iac, import_iac
from app.domain.schemas import IacEvaluateRequest, IacExportRequest, IacImportRequest, Model
from app.persistence.db import get_db
from app.persistence.models import Project

router = APIRouter(prefix="/api/v1/iac", tags=["iac"])


@router.post("/import")
def run_iac_import(
    body: IacImportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if body.project_id:
        found(db, Project, body.project_id)
        require_project_permission(db, actor, body.project_id, "model:write", resource_type="iac")
    else:
        require_any_project_permission(db, actor, "model:write", resource_type="iac", resource_id="import")
    return import_iac(db, body)


@router.post("/evaluate")
def run_iac_evaluate(
    body: IacEvaluateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if body.project_id:
        found(db, Project, body.project_id)
        require_project_permission(db, actor, body.project_id, "project:read", resource_type="iac")
    else:
        require_any_project_permission(db, actor, "project:read", resource_type="iac", resource_id="evaluate")
    sanitized_model = Model.model_validate(sanitize_model_dict_for_export(body.model.model_dump()))
    sanitized_req = IacEvaluateRequest(
        model=sanitized_model,
        format=body.format,
        scope_type=body.scope_type,
        scope_id=body.scope_id,
        component_id=body.component_id,
        component_ids=body.component_ids,
        project_id=body.project_id,
    )
    return evaluate_iac(db, sanitized_req)


@router.post("/export")
def run_iac_export(
    body: IacExportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if body.project_id:
        found(db, Project, body.project_id)
        require_project_permission(db, actor, body.project_id, "model:export", resource_type="iac")
    else:
        require_any_project_permission(db, actor, "model:export", resource_type="iac", resource_id="export")
    sanitized_model = Model.model_validate(sanitize_model_dict_for_export(body.model.model_dump()))
    sanitized_req = IacExportRequest(
        model=sanitized_model,
        format=body.format,
        component_id=body.component_id,
        mode=body.mode,
        scope_type=body.scope_type,
        scope_id=body.scope_id,
        component_ids=body.component_ids,
        project_id=body.project_id,
    )
    result = export_iac(db, sanitized_req)
    if isinstance(result, dict):
        if isinstance(result.get("code"), str):
            result["code"] = redact_text_secrets(result["code"])
        if isinstance(result.get("artifacts"), list):
            for art in result["artifacts"]:
                if isinstance(art, dict) and isinstance(art.get("content"), str):
                    art["content"] = redact_text_secrets(art["content"])
    audit_action(
        db,
        actor,
        "iac.export",
        "iac",
        project_id=body.project_id,
        details={
            "format": body.format,
            "mode": body.mode,
            "scope_type": body.scope_type,
            "status": result.get("status") if isinstance(result, dict) else None,
            "component_count": len(sanitized_model.components),
        },
    )
    db.commit()
    return result
