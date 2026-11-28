"""Misconfiguration Database REST API (list, filter, create, edit, reset, delete)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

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
def add_misconfiguration(body: MisconfigurationCreate, db: Session = Depends(get_db)):
    return create_misconfiguration(db, body)


@router.put("/{code}")
def edit_misconfiguration(
    code: str, body: MisconfigurationUpdate, db: Session = Depends(get_db)
):
    return update_misconfiguration(db, code, body)


@router.post("/{code}/reset")
def reset_builtin_misconfiguration(code: str, db: Session = Depends(get_db)):
    return reset_misconfiguration(db, code)


@router.delete("/{code}", status_code=204)
def remove_misconfiguration(code: str, db: Session = Depends(get_db)):
    delete_misconfiguration(db, code)
