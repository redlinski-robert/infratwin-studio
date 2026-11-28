"""AI Infrastructure Architect Assistant endpoint."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.domain.ai_assistant import resolve_manual_with_ai, run_ai_assistant
from app.domain.schemas import AiAssistRequest, AiResolveManualRequest
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


@router.post("/assist")
def ai_assist(body: AiAssistRequest, db: Session = Depends(get_db)):
    try:
        return run_ai_assistant(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/resolve-manual")
def ai_resolve_manual(body: AiResolveManualRequest):
    try:
        return resolve_manual_with_ai(body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
