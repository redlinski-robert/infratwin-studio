"""Infrastructure-as-Code (IaC) import & export endpoints (Docker Compose, Kubernetes, Terraform, Native Config)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.domain.iac import export_iac, import_iac
from app.domain.schemas import IacExportRequest, IacImportRequest
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/iac", tags=["iac"])


@router.post("/import")
def run_iac_import(body: IacImportRequest, db: Session = Depends(get_db)):
    try:
        return import_iac(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/export")
def run_iac_export(body: IacExportRequest, db: Session = Depends(get_db)):
    try:
        return export_iac(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
