"""Hypothetical attack simulation and infrastructure failure simulation endpoints."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import Actor, get_current_actor, require_any_project_permission
from app.domain.attack_sim import simulate_attack
from app.domain.failure_sim import simulate_failure
from app.domain.schemas import AttackSimulationRequest, FailureSimulationRequest
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/simulations", tags=["simulations"])


@router.post("/attack")
def run_attack_simulation(
    body: AttackSimulationRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="attack"
    )
    try:
        result = simulate_attack(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=role,
        action="simulation.attack.run",
        resource_type="simulation",
        resource_id="attack",
        details={
            "components_count": len(body.model.components),
            "relationships_count": len(body.model.relationships),
            "entry_component_ids_count": len(body.entry_component_ids),
        },
    )
    db.commit()
    return result


@router.post("/failure")
def run_failure_simulation(
    body: FailureSimulationRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="failure"
    )
    try:
        result = simulate_failure(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=role,
        action="simulation.failure.run",
        resource_type="simulation",
        resource_id="failure",
        details={
            "components_count": len(body.model.components),
            "failed_component_ids_count": len(body.failed_component_ids),
        },
    )
    db.commit()
    return result
