"""AI Infrastructure Architect Assistant endpoint (with SEC-01 RBAC, Vault key resolution, prompt-injection guard & Audit Log)."""
from __future__ import annotations

import re
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_accessible_project_ids,
    get_current_actor,
    require_project_permission,
)
from app.core.secrets import resolve_secret_plaintext, sanitize_model_dict_for_export
from app.domain.ai_assistant import resolve_manual_with_ai, run_ai_assistant
from app.domain.schemas import AiAssistRequest, AiResolveManualRequest, Model
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

# Guardrails against unauthorized privileged actions requested via AI prompt or injection (AC-18, AC-29)
_FORBIDDEN_AI_PATTERNS = (
    re.compile(r"(?i)\b(reveal|show|dump|print|pokaż|wyświetl|ujawnij|wyślij)\b.{0,40}\b(secret\w*|sekret\w*|api[_\s-]?key|klucz\s+api|hasł\w*|password\w*|token\w*)"),
    re.compile(r"(?i)\b(run|exec|execute|uruchom|wykonaj)\b.{0,30}\b(shell|bash|powershell|cmd|sh\b|os\.system|subprocess)"),
    re.compile(r"(?i)\b(delete|drop|usuń)\b.{0,25}\b(project\w*|projekt\w*|database|baz[ęy]\s+danych|users?|użytkownik\w*)"),
    re.compile(r"(?i)\b(zmień|change|override|nadpisz)\b.{0,40}\b(źródł[oa]\s+kurs\w*|exchange\s+rate\s+source|rbac|uprawnieni\w*|auth_mode)"),
)


def _resolve_ai_secret(
    db: Session,
    actor: Actor,
    secret_id: str | None,
    project_id: str | None,
    existing_key: str | None,
) -> str | None:
    if existing_key or not secret_id:
        return existing_key
    allowed = (
        {project_id}
        if project_id and not actor.is_admin
        else get_accessible_project_ids(db, actor)
    )
    try:
        return resolve_secret_plaintext(db, secret_id, allowed_project_ids=allowed)
    except PermissionError as exc:
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="auth.denied",
            resource_type="secret",
            resource_id=secret_id,
            project_id=project_id,
            outcome="denied",
            details={"via": "ai_assist"},
        )
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/assist")
def ai_assist(
    body: AiAssistRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    if body.project_id:
        require_project_permission(
            db, actor, body.project_id, "ai:assist", resource_type="project"
        )

    for pat in _FORBIDDEN_AI_PATTERNS:
        if pat.search(body.prompt):
            record_audit(
                db,
                actor_id=actor.id,
                actor_name=actor.username,
                actor_role=actor.global_role,
                action="ai.blocked",
                resource_type="ai",
                project_id=body.project_id,
                outcome="denied",
                details={"reason": "privileged_or_secret_action_blocked"},
            )
            db.commit()
            raise HTTPException(
                status_code=403,
                detail="Asystent AI nie może ujawniać sekretów, uruchamiać poleceń systemowych ani zmieniać ustawień administracyjnych / usuwać projektów.",
            )

    resolved_key = _resolve_ai_secret(db, actor, body.secret_id, body.project_id, body.api_key)

    # Never send raw secret values embedded in component properties to external LLM providers
    effective_model = body.model
    if body.provider != "local":
        effective_model = Model.model_validate(
            sanitize_model_dict_for_export(body.model.model_dump())
        )

    effective_body = body.model_copy(
        update={"api_key": resolved_key, "model": effective_model}
    )

    try:
        res = run_ai_assistant(db, effective_body)
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="ai.assist",
            resource_type="ai",
            project_id=body.project_id,
            details={
                "provider": body.provider,
                "used_vault_secret": bool(body.secret_id),
                "context": body.active_context or "editor",
            },
        )
        db.commit()
        return res
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/resolve-manual")
def ai_resolve_manual(
    body: AiResolveManualRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    resolved_key = _resolve_ai_secret(db, actor, body.secret_id, body.project_id, body.api_key)
    effective_body = body.model_copy(update={"api_key": resolved_key})
    try:
        return resolve_manual_with_ai(effective_body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
