"""System Discovery & Non-Destructive Sync endpoints (Ansible, RabbitMQ/K8s/Proxmox/Docker/REST APIs)."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, found
from app.domain.discovery import probe_component_discovery
from app.domain.discovery_inventory import apply_inventory
from app.domain.proxmox_observations import observation_summary, read_observation, save_observation, view_observations
from app.domain.schemas import DiscoveryInput, DiscoveryInventoryApplyRequest, DiscoveryProbeRequest, Key, Model
from app.domain.validation import InvalidModel
from app.persistence.db import get_db
from app.persistence.models import Component, Twin

router = APIRouter(prefix="/api/v1/discovery", tags=["discovery"])
PROXMOX_OBSERVATIONS = "/twins/{twin_id}/proxmox/{scope_id}/observations"


def _saved_proxmox_scope(db: Session, twin_id: str, scope_id: str) -> Component:
    scope = db.get(Component, (twin_id, scope_id))
    if not scope or scope.type_key != "proxmox":
        raise HTTPException(404, "Zapisz komponent Proxmox VE w tym wariancie, aby tworzyć odczyty.")
    return scope


@router.post(PROXMOX_OBSERVATIONS, status_code=201)
def capture_proxmox_observation(twin_id: Key, scope_id: Key, body: DiscoveryInput, db: Session = Depends(get_db)):
    _saved_proxmox_scope(db, twin_id, scope_id)
    db.rollback()
    observation = read_observation(body)

    twin = found(db, Twin, twin_id, lock=True)
    scope = _saved_proxmox_scope(db, twin_id, scope_id)
    save_observation(db, twin, scope, observation)
    commit(db)
    return observation_summary(observation)


@router.get(PROXMOX_OBSERVATIONS)
def get_proxmox_observations(twin_id: Key, scope_id: Key, observation_id: Key | None = None, db: Session = Depends(get_db)):
    twin = found(db, Twin, twin_id, lock=True)
    scope = _saved_proxmox_scope(db, twin_id, scope_id)
    result = view_observations(db, twin, scope, observation_id)
    if result is None:
        raise HTTPException(404, "Brak odczytu w wybranym zakresie.")
    return result


@router.post("/probe")
def run_discovery_probe(body: DiscoveryProbeRequest, db: Session = Depends(get_db)):
    try:
        return probe_component_discovery(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail="Odczyt zawiera nieprawidłową nazwę, identyfikator lub konfigurację zasobu.") from exc


@router.post("/apply-inventory")
def apply_inventory_to_draft(body: DiscoveryInventoryApplyRequest, db: Session = Depends(get_db)) -> Model:
    try:
        return apply_inventory(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail="Brakuje poprawnego identyfikatora źródła zasobu.") from exc
