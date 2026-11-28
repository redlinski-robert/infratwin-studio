"""Hypothetical attack simulation and infrastructure failure simulation endpoints."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.domain.attack_sim import simulate_attack
from app.domain.failure_sim import simulate_failure
from app.domain.schemas import AttackSimulationRequest, FailureSimulationRequest
from app.domain.validation import InvalidModel
from app.persistence.db import get_db

router = APIRouter(prefix="/api/v1/simulations", tags=["simulations"])


@router.post("/attack")
def run_attack_simulation(body: AttackSimulationRequest, db: Session = Depends(get_db)):
    try:
        return simulate_attack(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/failure")
def run_failure_simulation(body: FailureSimulationRequest, db: Session = Depends(get_db)):
    try:
        return simulate_failure(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
