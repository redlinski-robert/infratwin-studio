"""Simulation API endpoints: legacy attack/failure endpoints + isolated project-scoped SimulationRuntime (INFRA-110 / INFRA-378)."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_current_actor,
    require_any_project_permission,
    require_project_permission,
)
from app.core.correlation import get_correlation_context, update_correlation_context
from app.domain.attack_sim import simulate_attack
from app.domain.failure_sim import simulate_failure
from app.domain.repository import read_model
from app.domain.schemas import AttackSimulationRequest, FailureSimulationRequest, Model
from app.domain.semantics.domain_model import SemanticStrictModel
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.compute_contracts import (
    COMPUTE_CONTRACT_VERSION,
    EXECUTION_IMPLEMENTATION_ID,
    ComputeExecutionRequest,
    DeterminismSpec,
    ResourceLimits,
    export_canonical_json_schemas,
)
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.effects import SimulationWorldState
from app.domain.sim_engine.events import SimulationEvent, SimulationMode
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailureDomainSpec,
)
from app.domain.sim_engine.rules import TransitionRule
from app.domain.sim_engine.runtime import SimulationRuntime, world_from_domain_model
from app.domain.validation import InvalidModel
from app.persistence.db import get_db
from app.persistence.models import ComponentType, Project, SimulationExecution, Snapshot, Twin

router = APIRouter(prefix="/api/v1/simulations", tags=["simulations"])
project_router = APIRouter(prefix="/api/v1/projects/{project_id}/simulations", tags=["simulations"])

_RUNTIME = SimulationRuntime()


class ProjectSimulationExecuteRequest(SemanticStrictModel):
    """Project-scoped request to execute an isolated, versioned simulation via SimulationRuntime (INFRA-110)."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)

    # Exactly one input source: pinned snapshot, live twin read-only copy, or inline canonical world
    snapshot_id: str | None = Field(default=None, max_length=36)
    twin_id: str | None = Field(default=None, max_length=36)
    world: SimulationWorldState | None = None

    mode: Literal["propagation", "discrete_events"] = "propagation"

    # Propagation mode inputs
    event_class: EventClass = EventClass.AVAILABILITY_LOSS
    initial_trigger_uids: tuple[str, ...] = ()
    dependency_groups: tuple[DependencyGroupSpec, ...] = ()
    failover_contracts: tuple[FailoverContract, ...] = ()
    explicit_domains: tuple[FailureDomainSpec, ...] = ()
    failed_domain_ids: tuple[str, ...] = ()
    rule_trigger_event_type: str | None = None

    # Discrete-event mode inputs
    simulation_mode: SimulationMode = SimulationMode.DISCRETE_TIME
    transition_rules: tuple[TransitionRule, ...] = ()
    initial_events: tuple[SimulationEvent, ...] = ()

    # Policies & hard limits
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    conflict_policy: ConflictPolicy = ConflictPolicy.MOST_SEVERE_WINS
    limits: ResourceLimits = Field(default_factory=ResourceLimits)
    determinism: DeterminismSpec = Field(default_factory=DeterminismSpec)
    trace_memory: bool = False

    @model_validator(mode="after")
    def validate_single_input_source(self) -> "ProjectSimulationExecuteRequest":
        provided = sum(x is not None for x in (self.snapshot_id, self.twin_id, self.world))
        if provided == 0:
            raise ValueError("Provide exactly one of 'snapshot_id', 'twin_id', or 'world'.")
        if provided > 1:
            raise ValueError("Provide only one of 'snapshot_id', 'twin_id', or 'world' per execution.")
        return self


def _compute_catalog_digest(types: dict[tuple[str, int], ComponentType]) -> str:
    payload = [
        {
            "key": ct.key,
            "version": ct.version,
            "category": ct.category,
            "resource_role": ct.resource_role,
        }
        for _k, ct in sorted(types.items())
    ]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _execution_summary_view(row: SimulationExecution) -> dict[str, Any]:
    return {
        "execution_id": row.id,
        "project_id": row.project_id,
        "twin_id": row.twin_id,
        "snapshot_id": row.snapshot_id,
        "model_revision": row.model_revision,
        "mode": row.mode,
        "status": row.status,
        "completeness_status": row.completeness_status,
        "termination_status": row.termination_status,
        "limit_reason": row.limit_reason,
        "execution_implementation_id": row.execution_implementation_id,
        "contract_version": row.contract_version,
        "engine_version": row.engine_version,
        "cache_key": row.cache_key,
        "input_digest": row.input_digest,
        "result_digest": row.result_digest,
        "wall_time_ms": row.wall_time_ms,
        "created_by": row.created_by,
        "correlation_id": row.correlation_id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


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


@project_router.post("/execute", status_code=201)
def execute_project_simulation(
    project_id: str,
    body: ProjectSimulationExecuteRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Execute an isolated, immutable, versioned simulation in memory (zero DB queries during compute)."""
    role = require_project_permission(
        db, actor, project_id, "security:simulate", resource_type="simulation", resource_id=project_id
    )
    update_correlation_context(project_id=project_id)

    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    # Phase 1: DB reads only — materialize immutable SimulationWorldState BEFORE entering compute engine.
    resolved_twin_id: str | None = None
    resolved_snapshot_id: str | None = None
    model_revision = 0
    types = {(ct.key, ct.version): ct for ct in db.scalars(select(ComponentType))}
    catalog_digest = _compute_catalog_digest(types)

    if body.snapshot_id is not None:
        snap = db.get(Snapshot, body.snapshot_id)
        if snap is None:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        twin = db.get(Twin, snap.twin_id)
        if twin is None or twin.project_id != project_id:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        domain_model = Model.model_validate(snap.model)
        world = world_from_domain_model(domain_model, types)
        resolved_twin_id = twin.id
        resolved_snapshot_id = snap.id
        model_revision = snap.revision
    elif body.twin_id is not None:
        twin = db.get(Twin, body.twin_id)
        if twin is None or twin.project_id != project_id:
            raise HTTPException(status_code=404, detail="Twin not found")
        domain_model = read_model(db, twin.id)
        world = world_from_domain_model(domain_model, types)
        resolved_twin_id = twin.id
        model_revision = twin.revision
    else:
        world = body.world  # type: ignore[assignment]

    compute_req = ComputeExecutionRequest(
        mode=body.mode,
        world=world,
        event_class=body.event_class,
        initial_trigger_uids=body.initial_trigger_uids,
        dependency_groups=body.dependency_groups,
        failover_contracts=body.failover_contracts,
        explicit_domains=body.explicit_domains,
        failed_domain_ids=body.failed_domain_ids,
        rule_trigger_event_type=body.rule_trigger_event_type,
        simulation_mode=body.simulation_mode,
        transition_rules=body.transition_rules,
        initial_events=body.initial_events,
        unknown_data_policy=body.unknown_data_policy,
        conflict_policy=body.conflict_policy,
        limits=body.limits,
        determinism=body.determinism,
        project_id=project_id,
        twin_id=resolved_twin_id,
        snapshot_id=resolved_snapshot_id,
        model_revision=model_revision,
        catalog_digest=catalog_digest,
    )
    plan = _RUNTIME.prepare(compute_req)

    # Phase 2: Pure in-memory isolated simulation execution (0 SQL queries, 0 model mutations).
    result = _RUNTIME.execute(plan, trace_memory=body.trace_memory)

    # Phase 3: Persist isolated execution record & audit log (Twin.revision remains untouched).
    cache_key = result.manifest.cache_key()
    corr_id = get_correlation_context().correlation_id
    result_payload = result.model_dump(mode="json")

    exec_row = SimulationExecution(
        id=result.execution_id,
        project_id=project_id,
        twin_id=resolved_twin_id,
        snapshot_id=resolved_snapshot_id,
        model_revision=model_revision,
        mode=body.mode,
        status=result.status,
        completeness_status=result.completeness_status,
        termination_status=(
            result.termination_status.value if result.termination_status is not None else None
        ),
        limit_reason=result.limit_reason,
        execution_implementation_id=result.manifest.execution_implementation_id,
        contract_version=result.manifest.contract_version,
        engine_version=result.manifest.engine_version,
        cache_key=cache_key,
        input_digest=result.input_digest,
        result_digest=result.result_digest,
        manifest_json=result.manifest.model_dump(mode="json"),
        request_json=compute_req.model_dump(mode="json"),
        result_json=result_payload,
        wall_time_ms=result.wall_time_ms,
        created_by=actor.username,
        correlation_id=corr_id,
    )
    db.add(exec_row)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=role,
        action="simulation.runtime.execute",
        resource_type="simulation_execution",
        resource_id=result.execution_id,
        project_id=project_id,
        revision=model_revision,
        details={
            "mode": body.mode,
            "status": result.status,
            "completeness_status": result.completeness_status,
            "twin_id": resolved_twin_id,
            "snapshot_id": resolved_snapshot_id,
            "cache_key": cache_key,
            "result_digest": result.result_digest,
            "affected_count": len(result.affected_component_uids),
        },
    )
    db.commit()
    return {**result_payload, "cache_key": cache_key}


@project_router.get("/executions")
def list_project_simulation_executions(
    project_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """List isolated simulation executions belonging strictly to project_id."""
    require_project_permission(
        db, actor, project_id, "security:read", resource_type="simulation", resource_id=project_id
    )
    rows = db.scalars(
        select(SimulationExecution)
        .where(SimulationExecution.project_id == project_id)
        .order_by(SimulationExecution.created_at.desc())
        .limit(limit)
    ).all()
    return {"items": [_execution_summary_view(r) for r in rows], "count": len(rows)}


@project_router.get("/executions/{execution_id}")
def get_project_simulation_execution(
    project_id: str,
    execution_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Fetch a single simulation execution record strictly scoped to project_id."""
    require_project_permission(
        db,
        actor,
        project_id,
        "security:read",
        resource_type="simulation_execution",
        resource_id=execution_id,
    )
    row = db.scalar(
        select(SimulationExecution).where(
            SimulationExecution.id == execution_id,
            SimulationExecution.project_id == project_id,
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Simulation execution not found")
    return {
        **_execution_summary_view(row),
        "manifest": row.manifest_json,
        "result": row.result_json,
    }


@project_router.post("/executions/{execution_id}/replay")
def replay_project_simulation_execution(
    project_id: str,
    execution_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Deterministically replay a persisted execution from its immutable request snapshot and verify digest parity."""
    role = require_project_permission(
        db,
        actor,
        project_id,
        "security:simulate",
        resource_type="simulation_execution",
        resource_id=execution_id,
    )
    row = db.scalar(
        select(SimulationExecution).where(
            SimulationExecution.id == execution_id,
            SimulationExecution.project_id == project_id,
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Simulation execution not found")

    stored_req = ComputeExecutionRequest.model_validate(row.request_json)
    replayed = _RUNTIME.execute(stored_req)

    orig_manifest = row.manifest_json or {}
    new_manifest = replayed.manifest.model_dump(mode="json")
    drift: list[str] = []
    for key in (
        "engine_version",
        "execution_implementation_id",
        "contract_version",
        "rules_version",
        "parameters_digest",
    ):
        if orig_manifest.get(key) != new_manifest.get(key):
            drift.append(f"{key}: {orig_manifest.get(key)!r} -> {new_manifest.get(key)!r}")

    reproducible = replayed.result_digest == row.result_digest
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=role,
        action="simulation.runtime.replay",
        resource_type="simulation_execution",
        resource_id=execution_id,
        project_id=project_id,
        revision=row.model_revision,
        details={
            "replayed_execution_id": replayed.execution_id,
            "reproducible": reproducible,
            "original_digest": row.result_digest,
            "replayed_digest": replayed.result_digest,
            "version_drift": drift,
        },
    )
    db.commit()
    return {
        "execution_id": row.id,
        "replayed_execution_id": replayed.execution_id,
        "reproducible": reproducible,
        "original_digest": row.result_digest,
        "replayed_digest": replayed.result_digest,
        "version_drift": drift,
        "result": replayed.model_dump(mode="json"),
    }


@project_router.get("/contracts/schemas")
def get_compute_contract_schemas(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Export canonical Draft 2020-12 JSON Schemas for language-independent compute contracts (INFRA-378)."""
    require_project_permission(
        db, actor, project_id, "security:read", resource_type="simulation", resource_id=project_id
    )
    return {
        "contract_version": COMPUTE_CONTRACT_VERSION,
        "execution_implementation_id": EXECUTION_IMPLEMENTATION_ID,
        "schemas": export_canonical_json_schemas(),
    }
