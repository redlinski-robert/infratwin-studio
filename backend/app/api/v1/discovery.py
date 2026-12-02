"""System Discovery & Non-Destructive Sync endpoints (with SEC-01 RBAC, Vault secret resolution & Audit Log)."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found
from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_accessible_project_ids,
    get_current_actor,
    require_twin_permission,
)
from app.core.secrets import resolve_secret_plaintext
from app.domain.discovery import probe_component_discovery
from app.domain.discovery_inventory import apply_inventory
from app.domain.proxmox_observations import (
    observation_summary,
    read_observation,
    save_observation,
    view_observations,
)
from app.domain.schemas import (
    DiscoveryInput,
    DiscoveryInventoryApplyRequest,
    DiscoveryProbeRequest,
    Key,
    Model,
)
from app.domain.validation import InvalidModel
from app.persistence.db import get_db
from app.persistence.models import Component, Twin

router = APIRouter(prefix="/api/v1/discovery", tags=["discovery"])
PROXMOX_OBSERVATIONS = "/twins/{twin_id}/proxmox/{scope_id}/observations"


def _saved_proxmox_scope(db: Session, twin_id: str, scope_id: str) -> Component:
    scope = db.get(Component, (twin_id, scope_id))
    if not scope or scope.type_key != "proxmox":
        raise HTTPException(
            404, "Zapisz komponent Proxmox VE w tym wariancie, aby tworzyć odczyty."
        )
    return scope


def _resolve_discovery_secret(
    db: Session,
    actor: Actor,
    body: DiscoveryInput,
    *,
    project_id: str | None = None,
) -> DiscoveryInput:
    """Resolve optional Vault secret_id server-side without ever echoing it back."""
    if not body.secret_id:
        return body
    allowed = {project_id} if project_id and not actor.is_admin else get_accessible_project_ids(db, actor)
    try:
        plaintext = resolve_secret_plaintext(db, body.secret_id, allowed_project_ids=allowed)
    except PermissionError as exc:
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="auth.denied",
            resource_type="secret",
            resource_id=body.secret_id,
            project_id=project_id,
            outcome="denied",
            details={"reason": "cross_project_secret_use"},
        )
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    updates: dict = {}
    if body.auth_type == "basic" and not body.password:
        updates["password"] = plaintext
    elif not body.bearer_token:
        updates["bearer_token"] = plaintext
        if body.auth_type == "none":
            updates["auth_type"] = "bearer"
    return body.model_copy(update=updates)


@router.post(PROXMOX_OBSERVATIONS, status_code=201)
def capture_proxmox_observation(
    twin_id: Key,
    scope_id: Key,
    body: DiscoveryInput,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    _, project_id = require_twin_permission(db, actor, twin_id, "discovery:run")
    _saved_proxmox_scope(db, twin_id, scope_id)
    effective_body = _resolve_discovery_secret(db, actor, body, project_id=project_id)
    db.rollback()
    observation = read_observation(effective_body)

    twin = found(db, Twin, twin_id, lock=True)
    scope = _saved_proxmox_scope(db, twin_id, scope_id)
    save_observation(db, twin, scope, observation)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="discovery.proxmox_observation",
        resource_type="twin",
        resource_id=twin_id,
        project_id=project_id,
        revision=twin.revision,
        details={
            "scope_id": scope_id,
            "mode": body.mode,
            "status": observation.status,
            "resource_count": observation.resource_count,
            "used_vault_secret": bool(body.secret_id),
        },
    )
    commit(db)
    return observation_summary(observation)


@router.get(PROXMOX_OBSERVATIONS)
def get_proxmox_observations(
    twin_id: Key,
    scope_id: Key,
    observation_id: Key | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_twin_permission(db, actor, twin_id, "model:read")
    twin = found(db, Twin, twin_id, lock=True)
    scope = _saved_proxmox_scope(db, twin_id, scope_id)
    result = view_observations(db, twin, scope, observation_id)
    if result is None:
        raise HTTPException(404, "Brak odczytu w wybranym zakresie.")
    return result


@router.post("/probe")
def run_discovery_probe(
    body: DiscoveryProbeRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    effective_body = _resolve_discovery_secret(db, actor, body)
    try:
        res = probe_component_discovery(db, effective_body)
        record_audit(
            db,
            actor_id=actor.id,
            actor_name=actor.username,
            actor_role=actor.global_role,
            action="discovery.probe",
            resource_type="discovery",
            resource_id=body.component_id,
            details={
                "connector": body.connector,
                "mode": body.mode,
                "used_vault_secret": bool(body.secret_id),
            },
        )
        db.commit()
        return res
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail="Odczyt zawiera nieprawidłową nazwę, identyfikator lub konfigurację zasobu.",
        ) from exc


@router.post("/apply-inventory")
def apply_inventory_to_draft(
    body: DiscoveryInventoryApplyRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> Model:
    try:
        return apply_inventory(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(
            status_code=422, detail="Brakuje poprawnego identyfikatora źródła zasobu."
        ) from exc
