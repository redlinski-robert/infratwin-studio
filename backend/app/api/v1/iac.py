"""Infrastructure-as-Code (IaC) import & export endpoints (with secret redaction & audit log)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import Actor, get_current_actor
from app.core.secrets import redact_text_secrets, sanitize_model_dict_for_export
from app.domain.iac import export_iac, import_iac
from app.domain.schemas import IacExportRequest, IacImportRequest, Model
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/iac", tags=["iac"])


@router.post("/import")
def run_iac_import(
    body: IacImportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    try:
        return import_iac(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/export")
def run_iac_export(
    body: IacExportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    try:
        sanitized_model = Model.model_validate(sanitize_model_dict_for_export(body.model.model_dump()))
        sanitized_req = IacExportRequest(
            model=sanitized_model,
            format=body.format,
            component_id=body.component_id,
        )
        result = export_iac(db, sanitized_req)
        if isinstance(result, dict) and isinstance(result.get("code"), str):
            result["code"] = redact_text_secrets(result["code"])
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="iac.export",
            resource_type="iac",
            details={"format": body.format, "component_count": len(sanitized_model.components)},
        )
        db.commit()
        return result
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
