"""Infrastructure-as-Code (IaC) import & export endpoints (with secret redaction & audit log)."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.audit import audit_action
from app.core.auth import Actor, get_current_actor
from app.core.secrets import redact_text_secrets, sanitize_model_dict_for_export
from app.domain.iac import export_iac, import_iac
from app.domain.schemas import IacExportRequest, IacImportRequest, Model
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/iac", tags=["iac"])


@router.post("/import")
def run_iac_import(
    body: IacImportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    return import_iac(db, body)


@router.post("/export")
def run_iac_export(
    body: IacExportRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    sanitized_model = Model.model_validate(sanitize_model_dict_for_export(body.model.model_dump()))
    sanitized_req = IacExportRequest(
        model=sanitized_model,
        format=body.format,
        component_id=body.component_id,
    )
    result = export_iac(db, sanitized_req)
    if isinstance(result, dict) and isinstance(result.get("code"), str):
        result["code"] = redact_text_secrets(result["code"])
    audit_action(
        db,
        actor,
        "iac.export",
        "iac",
        details={"format": body.format, "component_count": len(sanitized_model.components)},
    )
    db.commit()
    return result
