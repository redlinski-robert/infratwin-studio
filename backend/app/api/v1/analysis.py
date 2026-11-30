"""Resource, cost, storage growth, compatibility, and SPOF analysis endpoints."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.auth import Actor, get_current_actor, require_any_project_permission
from app.domain.analysis import analyze
from app.domain.schemas import Model
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1", tags=["analysis"])


@router.post("/analysis")
def run_analysis(
    body: Model,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_any_project_permission(
        db, actor, "model:read", resource_type="analysis", resource_id="model"
    )
    try:
        return analyze(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
