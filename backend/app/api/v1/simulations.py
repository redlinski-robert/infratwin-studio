"""Simulation API endpoints: legacy attack/failure endpoints + isolated project-scoped SimulationRuntime (INFRA-110 / INFRA-378)."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field, ValidationError, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.base_schemas import FrozenStrictModel
from app.core.audit import audit_action
from app.core.auth import (
    Actor,
    get_current_actor,
    require_any_project_permission,
    require_project_permission,
    require_twin_permission,
)
from app.core.config import get_sim_exec_max_persisted_bytes, get_sim_sync_limit_caps
from app.core.correlation import get_correlation_context, update_correlation_context
from app.domain.attack_sim import (
    run_multi_criteria_attack_paths,
    run_single_attack_path_evaluation,
    simulate_attack,
)
from app.domain.behavioral_libraries import (
    get_builtin_actor,
    get_builtin_signal,
    resolve_accessible_actor_for_project,
    resolve_accessible_signal_for_project,
)
from app.domain.failure_sim import (
    compare_failure_simulations,
    list_failure_propagation_models,
    simulate_failure,
)
from app.domain.repository import read_model
from app.domain.schemas import (
    AttackPathAnalysisRequest,
    AttackSimulationRequest,
    FailureSimulationCompareRequest,
    FailureSimulationRequest,
    Model,
    SingleAttackPathEvaluateRequest,
)
from app.domain.sim_engine.failure_propagation import UnknownPropagationModelError
from app.domain.validation import InvalidModel
from app.domain.sim_engine.ranking import (
    DEFAULT_CRITERION_REGISTRY,
    InvalidWeightConfigError,
    UnknownCriterionError,
)
from app.domain.semantics.relationship_contracts import EventClass, RelationshipContractError
from app.domain.semantics.units import QuantitySemanticError
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.ast_dsl import SimEngineError
from app.domain.sim_engine.compute_contracts import (
    COMPUTE_CONTRACT_VERSION,
    EXECUTION_IMPLEMENTATION_ID,
    ComputeExecutionRequest,
    DeterminismSpec,
    ResourceLimits,
    export_canonical_json_schemas,
)
from app.domain.sim_engine.conflicts import ConflictPolicy
from app.domain.sim_engine.effects import SimulationWorldState, StateEffect
from app.domain.sim_engine.events import SimulationEvent, SimulationMode, deterministic_event_id
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailureDomainSpec,
)
from app.domain.sim_engine.rules import TransitionRule
from app.domain.sim_engine.runtime import (
    SimulationRuntime,
    world_and_uid_map_from_domain_model,
)
from app.persistence.db import SessionLocal, get_db
from app.persistence.models import ComponentType, Project, SimulationExecution, Snapshot, Twin

router = APIRouter(prefix="/api/v1/simulations", tags=["simulations"])
project_router = APIRouter(prefix="/api/v1/projects/{project_id}/simulations", tags=["simulations"])

_RUNTIME = SimulationRuntime()


class ProjectSimulationExecuteRequest(FrozenStrictModel):
    """Project-scoped request to execute an isolated, versioned simulation via SimulationRuntime (INFRA-110)."""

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

    # Policies & hard limits (global process tracemalloc is intentionally NOT exposed in HTTP API — REV-05)
    unknown_data_policy: UnknownDataPolicy = UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    conflict_policy: ConflictPolicy = ConflictPolicy.MOST_SEVERE_WINS
    limits: ResourceLimits = Field(default_factory=ResourceLimits)
    determinism: DeterminismSpec = Field(default_factory=DeterminismSpec)

    @model_validator(mode="after")
    def validate_single_input_source(self) -> "ProjectSimulationExecuteRequest":
        provided = sum(x is not None for x in (self.snapshot_id, self.twin_id, self.world))
        if provided == 0:
            raise ValueError("Provide exactly one of 'snapshot_id', 'twin_id', or 'world'.")
        if provided > 1:
            raise ValueError("Provide only one of 'snapshot_id', 'twin_id', or 'world' per execution.")
        return self


def _validate_sync_limits(limits: ResourceLimits) -> None:
    """Enforce server-side resource caps on synchronous HTTP execution requests (REV-06)."""
    caps = get_sim_sync_limit_caps()
    exceeded: list[str] = []
    for field_name, max_allowed in caps.items():
        requested = getattr(limits, field_name)
        if requested > max_allowed:
            exceeded.append(f"{field_name}={requested} exceeds server sync cap ({max_allowed})")
    if exceeded:
        raise HTTPException(
            status_code=422,
            detail="Requested simulation resource limits exceed synchronous API caps: " + "; ".join(exceeded),
        )


def _load_lightweight_catalog(db: Session) -> tuple[dict[tuple[str, int], Any], str]:
    """Load column-projected ComponentType metadata (including presentation_scope & schema) and compute digest (REV-08/13)."""
    rows = db.execute(
        select(
            ComponentType.key,
            ComponentType.version,
            ComponentType.category,
            ComponentType.resource_role,
            ComponentType.presentation_scope,
            ComponentType.schema,
        ).order_by(ComponentType.key, ComponentType.version)
    ).all()
    types: dict[tuple[str, int], Any] = {}
    payload: list[dict[str, Any]] = []
    for key, version, category, resource_role, presentation_scope, schema in rows:
        types[(key, version)] = SimpleNamespace(
            key=key,
            version=version,
            category=category,
            resource_role=resource_role,
            presentation_scope=presentation_scope,
            schema=schema,
        )
        payload.append(
            {
                "key": key,
                "version": version,
                "category": category,
                "resource_role": resource_role,
                "presentation_scope": presentation_scope,
                "schema": schema,
            }
        )
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return types, hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _remap_state_effect(eff: StateEffect, remap: Callable[[str], str]) -> StateEffect:
    if eff.target_component_uid is None:
        return eff
    mapped = remap(eff.target_component_uid)
    if mapped == eff.target_component_uid:
        return eff
    return eff.model_copy(update={"target_component_uid": mapped})


def _remap_transition_rule(rule: TransitionRule, remap: Callable[[str], str]) -> TransitionRule:
    app = rule.applicability
    new_app = app
    if app.component_uids:
        mapped_uids = tuple(sorted({remap(u) for u in app.component_uids}))
        if mapped_uids != app.component_uids:
            new_app = app.model_copy(update={"component_uids": mapped_uids})

    new_direct = tuple(_remap_state_effect(eff, remap) for eff in rule.direct_effects)
    direct_changed = any(a is not b for a, b in zip(new_direct, rule.direct_effects, strict=True))

    new_cond_list = []
    cond_changed = False
    for ce in rule.conditional_effects:
        mapped_effs = tuple(_remap_state_effect(eff, remap) for eff in ce.effects)
        if any(a is not b for a, b in zip(mapped_effs, ce.effects, strict=True)):
            cond_changed = True
            new_cond_list.append(ce.model_copy(update={"effects": mapped_effs}))
        else:
            new_cond_list.append(ce)

    new_sec_list = []
    sec_changed = False
    for sec in rule.secondary_events:
        if sec.target_component_uid is not None:
            mapped_tgt = remap(sec.target_component_uid)
            if mapped_tgt != sec.target_component_uid:
                sec_changed = True
                new_sec_list.append(sec.model_copy(update={"target_component_uid": mapped_tgt}))
                continue
        new_sec_list.append(sec)

    if new_app is app and not direct_changed and not cond_changed and not sec_changed:
        return rule

    return rule.model_copy(
        update={
            "applicability": new_app,
            "direct_effects": new_direct,
            "conditional_effects": tuple(new_cond_list),
            "secondary_events": tuple(new_sec_list),
        }
    )


def _remap_request_uids(
    body: ProjectSimulationExecuteRequest,
    uid_map: dict[str, str],
) -> tuple[
    tuple[str, ...],
    tuple[DependencyGroupSpec, ...],
    tuple[FailoverContract, ...],
    tuple[FailureDomainSpec, ...],
    tuple[TransitionRule, ...],
    tuple[SimulationEvent, ...],
]:
    """Translate domain Node.id (including >36-char IDs) & component_uid references to canonical world UIDs (REV-07/NEW-02/NEW-07)."""
    if not uid_map:
        return (
            body.initial_trigger_uids,
            body.dependency_groups,
            body.failover_contracts,
            body.explicit_domains,
            body.transition_rules,
            body.initial_events,
        )

    def _m(raw: str) -> str:
        return uid_map.get(raw, raw)

    triggers = tuple(_m(u) for u in body.initial_trigger_uids)
    dep_groups = tuple(
        g.model_copy(
            update={
                "consumer_uid": _m(g.consumer_uid),
                "member_uids": tuple(sorted({_m(u) for u in g.member_uids})),
            }
        )
        for g in body.dependency_groups
    )
    failovers = tuple(
        f.model_copy(
            update={
                "primary_uid": _m(f.primary_uid),
                "standby_uid": _m(f.standby_uid),
            }
        )
        for f in body.failover_contracts
    )
    domains = tuple(
        d.model_copy(
            update={
                "member_component_uids": tuple(sorted({_m(u) for u in d.member_component_uids})),
            }
        )
        for d in body.explicit_domains
    )
    rules = tuple(_remap_transition_rule(r, _m) for r in body.transition_rules)

    remapped_events: list[SimulationEvent] = []
    for e in body.initial_events:
        new_target = _m(e.target_component_uid)
        new_source = _m(e.source_component_uid) if e.source_component_uid is not None else None
        new_deferred = tuple(
            w.model_copy(update={"component_uid": _m(w.component_uid)})
            if _m(w.component_uid) != w.component_uid
            else w
            for w in e.deferred_writes
        )
        deferred_changed = any(a is not b for a, b in zip(new_deferred, e.deferred_writes, strict=True))
        if (
            new_target == e.target_component_uid
            and new_source == e.source_component_uid
            and not deferred_changed
        ):
            remapped_events.append(e)
            continue

        update_fields: dict[str, Any] = {
            "target_component_uid": new_target,
            "source_component_uid": new_source,
        }
        if deferred_changed:
            update_fields["deferred_writes"] = new_deferred

        old_default_id = deterministic_event_id(
            internal_kind=e.internal_kind,
            event_type=e.event_type,
            target_component_uid=e.target_component_uid,
            source_component_uid=e.source_component_uid,
            rule_id=e.rule_id,
            occurred_at_ms=e.occurred_at_ms,
            delay_ms=e.delay_ms,
            duration_ms=e.duration_ms,
            occurrence_index=e.occurrence_index,
            parent_event_id=e.parent_event_id,
            payload=e.payload,
        )
        if e.event_id == old_default_id:
            update_fields["event_id"] = deterministic_event_id(
                internal_kind=e.internal_kind,
                event_type=e.event_type,
                target_component_uid=new_target,
                source_component_uid=new_source,
                rule_id=e.rule_id,
                occurred_at_ms=e.occurred_at_ms,
                delay_ms=e.delay_ms,
                duration_ms=e.duration_ms,
                occurrence_index=e.occurrence_index,
                parent_event_id=e.parent_event_id,
                payload=e.payload,
            )
        remapped_events.append(e.model_copy(update=update_fields))

    return triggers, dep_groups, failovers, domains, rules, tuple(remapped_events)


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


def _json_byte_size(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":"), default=str).encode("utf-8"))


def _authorize_optional_threat_refs(
    db: Session,
    actor: Actor,
    twin_id: str | None,
    assessment_id: str | None,
    snapshot_id: str | None = None,
) -> None:
    """Enforce independent RBAC on optional twin_id, assessment_id, and snapshot_id without existence oracle."""
    if twin_id:
        require_twin_permission(db, actor, twin_id, "security:read")
    if assessment_id:
        from app.persistence.models import ThreatAssessment

        assess = db.get(ThreatAssessment, assessment_id)
        if assess is None:
            raise HTTPException(status_code=404, detail="Threat assessment not found")
        # Always verify authorization on the assessment's twin before revealing mismatch
        require_twin_permission(db, actor, assess.twin_id, "security:read")
        if twin_id and assess.twin_id != twin_id:
            raise HTTPException(status_code=404, detail="Threat assessment does not belong to specified twin")
    if snapshot_id:
        snap = db.get(Snapshot, snapshot_id)
        if snap is None:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        # Always verify authorization on the snapshot's twin before revealing mismatch
        require_twin_permission(db, actor, snap.twin_id, "security:read")
        if twin_id and snap.twin_id != twin_id:
            raise HTTPException(status_code=404, detail="Snapshot does not belong to specified twin")


@router.get("/attack-paths/criteria")
def list_attack_path_criteria(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return the extensible registry of Multi-Criteria Attack Path Analysis criteria and methodologies."""
    require_any_project_permission(
        db, actor, "security:read", resource_type="simulation", resource_id="attack_paths_criteria"
    )
    criteria = [c.model_dump(mode="json") for c in DEFAULT_CRITERION_REGISTRY.list_all(domain="attack_path")]
    return {
        "domain": "attack_path",
        "count": len(criteria),
        "criteria": criteria,
    }


@router.post("/attack-paths")
def run_attack_path_analysis(
    body: AttackPathAnalysisRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Run Multi-Criteria Attack Path Analysis with independent Top-K rankings and custom weights."""
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="attack_paths"
    )
    _authorize_optional_threat_refs(db, actor, body.twin_id, body.assessment_id, body.snapshot_id)
    try:
        result = run_multi_criteria_attack_paths(db, body)
    except (UnknownCriterionError, InvalidWeightConfigError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit_action(
        db,
        actor,
        action="simulation.attack_paths.run",
        resource_type="simulation",
        resource_id="attack_paths",
        actor_role=role,
        details={
            "components_count": len(body.model.components),
            "relationships_count": len(body.model.relationships),
            "criteria_count": len(body.criteria or []),
            "top_k": body.top_k,
            "candidate_count": result["metadata"]["candidate_count"],
        },
    )
    db.commit()
    return result


@router.post("/attack-paths/evaluate")
def evaluate_single_attack_path_endpoint(
    body: SingleAttackPathEvaluateRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Evaluate additional metrics/consequences for ONE Individual Attack Scenario without re-running candidate search."""
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="attack_paths_evaluate"
    )
    _authorize_optional_threat_refs(db, actor, body.twin_id, body.assessment_id, body.snapshot_id)
    try:
        result = run_single_attack_path_evaluation(db, body)
    except (UnknownCriterionError, InvalidWeightConfigError, ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit_action(
        db,
        actor,
        action="simulation.attack_paths.evaluate_single",
        resource_type="simulation",
        resource_id=result["path"]["id"],
        actor_role=role,
        details={
            "path_id": result["path"]["id"],
            "hop_count": result["path"]["hop_count"],
            "evaluated_stages": result["evaluated_stages"],
            "snapshot_id": body.snapshot_id,
        },
    )
    db.commit()
    return result


def _resolve_optional_attack_actor(
    db: Session,
    actor: Actor,
    project_id: str | None,
    adversarial_actor_id: str | None,
) -> dict[str, Any] | None:
    if not adversarial_actor_id:
        return None
    builtin = get_builtin_actor(adversarial_actor_id)
    if builtin is not None:
        return builtin
    if not project_id:
        org_resolved = resolve_accessible_actor_for_project(db, None, actor, adversarial_actor_id)
        if org_resolved is not None:
            return org_resolved
        raise HTTPException(
            status_code=422,
            detail="project_id is required to resolve custom adversarial_actor_id",
        )
    require_project_permission(db, actor, project_id, "view:read", resource_type="actor")
    resolved = resolve_accessible_actor_for_project(db, project_id, actor, adversarial_actor_id)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Actor definition not found")
    return resolved


def _resolve_optional_failure_signal(
    db: Session,
    actor: Actor,
    project_id: str | None,
    disturbance_signal_id: str | None,
) -> dict[str, Any] | None:
    if not disturbance_signal_id:
        return None
    builtin = get_builtin_signal(disturbance_signal_id)
    if builtin is not None:
        return builtin
    if not project_id:
        org_resolved = resolve_accessible_signal_for_project(db, None, actor, disturbance_signal_id)
        if org_resolved is not None:
            return org_resolved
        raise HTTPException(
            status_code=422,
            detail="project_id is required to resolve custom disturbance_signal_id",
        )
    require_project_permission(db, actor, project_id, "view:read", resource_type="signal")
    resolved = resolve_accessible_signal_for_project(db, project_id, actor, disturbance_signal_id)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Signal definition not found")
    return resolved


def _resolve_optional_failure_event(
    db: Session,
    actor: Actor,
    project_id: str | None,
    event_definition_id: str | None,
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]] | None, dict[str, dict[str, Any]] | None]:
    if not event_definition_id:
        return None, None, None
    from app.domain.simulation_events import (
        get_builtin_event,
        load_project_signals_and_flows_maps,
        lookup_accessible_event,
    )

    builtin = get_builtin_event(event_definition_id)
    if builtin is not None:
        if project_id:
            require_project_permission(db, actor, project_id, "view:read", resource_type="simulation_event")
            sigs, flws = load_project_signals_and_flows_maps(db, project_id, actor)
            return builtin, sigs, flws
        return builtin, None, None

    if not project_id:
        raise HTTPException(
            status_code=422,
            detail="project_id is required to resolve custom event_definition_id",
        )
    require_project_permission(db, actor, project_id, "view:read", resource_type="simulation_event")
    resolved = lookup_accessible_event(db, project_id, actor, event_definition_id)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Simulation event definition not found")
    sigs, flws = load_project_signals_and_flows_maps(db, project_id, actor)
    return resolved, sigs, flws


@router.post("/attack")
def run_attack_simulation(
    body: AttackSimulationRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="attack"
    )
    _authorize_optional_threat_refs(db, actor, body.twin_id, body.assessment_id, body.snapshot_id)
    resolved_adv_actor = _resolve_optional_attack_actor(db, actor, body.project_id, body.adversarial_actor_id)
    try:
        result = simulate_attack(db, body, adversarial_actor=resolved_adv_actor)
    except (UnknownCriterionError, InvalidWeightConfigError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit_action(
        db,
        actor,
        action="simulation.attack.run",
        resource_type="simulation",
        resource_id="attack",
        actor_role=role,
        details={
            "components_count": len(body.model.components),
            "relationships_count": len(body.model.relationships),
            "entry_component_ids_count": len(body.entry_component_ids),
            "include_path_analysis": body.include_path_analysis,
            "adversarial_actor_id": body.adversarial_actor_id,
            "include_memory_poisoning": body.include_memory_poisoning,
        },
    )
    db.commit()
    return result


@router.get("/failure/models")
def get_failure_propagation_models(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return the extensible registry of failure propagation models, parameters, and limitations."""
    require_any_project_permission(
        db, actor, "security:read", resource_type="simulation", resource_id="failure_models"
    )
    return list_failure_propagation_models()


@router.post("/failure")
def run_failure_simulation(
    body: FailureSimulationRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="failure"
    )
    resolved_signal = _resolve_optional_failure_signal(db, actor, body.project_id, body.disturbance_signal_id)
    resolved_event, event_signals, event_flows = _resolve_optional_failure_event(
        db, actor, body.project_id, body.event_definition_id
    )
    try:
        result = simulate_failure(
            db,
            body,
            signal_def=resolved_signal,
            event_def=resolved_event,
            signals_by_key=event_signals,
            flows_by_key=event_flows,
        )
    except (InvalidModel, UnknownPropagationModelError, ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    conv = result.get("convergence") if isinstance(result.get("convergence"), dict) else {}
    audit_action(
        db,
        actor,
        action="simulation.failure.run",
        resource_type="simulation",
        resource_id="failure",
        actor_role=role,
        details={
            "components_count": len(body.model.components),
            "failed_component_ids_count": len(body.failed_component_ids),
            "propagation_model": body.propagation_model,
            "converged": conv.get("converged", True),
            "disturbance_signal_id": body.disturbance_signal_id,
            "event_definition_id": body.event_definition_id,
        },
    )
    db.commit()
    return result


@router.post("/failure/compare")
def run_failure_simulation_comparison(
    body: FailureSimulationCompareRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Run multiple failure propagation models on an identical immutable topology & initial state and compare results."""
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="simulation", resource_id="failure_compare"
    )
    resolved_signal = _resolve_optional_failure_signal(db, actor, body.project_id, body.disturbance_signal_id)
    resolved_event, event_signals, event_flows = _resolve_optional_failure_event(
        db, actor, body.project_id, body.event_definition_id
    )
    try:
        result = compare_failure_simulations(
            db,
            body,
            signal_def=resolved_signal,
            event_def=resolved_event,
            signals_by_key=event_signals,
            flows_by_key=event_flows,
        )
    except (InvalidModel, UnknownPropagationModelError, ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit_action(
        db,
        actor,
        action="simulation.failure.compare",
        resource_type="simulation",
        resource_id="failure_compare",
        actor_role=role,
        details={
            "components_count": len(body.model.components),
            "failed_component_ids_count": len(body.failed_component_ids),
            "models": [spec.model_id for spec in body.models],
            "disturbance_signal_id": body.disturbance_signal_id,
            "event_definition_id": body.event_definition_id,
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
    """Execute an isolated, immutable, versioned simulation in memory (zero DB queries or held PG connections during compute)."""
    role = require_project_permission(
        db, actor, project_id, "security:simulate", resource_type="simulation", resource_id=project_id
    )
    update_correlation_context(project_id=project_id)
    _validate_sync_limits(body.limits)

    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    # Phase 1: Short DB reads only — materialize immutable SimulationWorldState BEFORE closing DB session.
    resolved_twin_id: str | None = None
    resolved_snapshot_id: str | None = None
    model_revision = 0
    catalog_digest: str | None = None
    uid_map: dict[str, str] = {}

    if body.snapshot_id is not None:
        snap = db.get(Snapshot, body.snapshot_id)
        if snap is None:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        twin = db.get(Twin, snap.twin_id)
        if twin is None or twin.project_id != project_id:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        types, catalog_digest = _load_lightweight_catalog(db)
        try:
            domain_model = Model.model_validate(snap.model)
            world, node_uid_map = world_and_uid_map_from_domain_model(domain_model, types)
        except (ValidationError, ValueError, RelationshipContractError, SimEngineError, QuantitySemanticError) as exc:
            raise HTTPException(status_code=422, detail=f"Invalid snapshot model for simulation: {exc}") from exc
        uid_map = dict(node_uid_map)
        for node in domain_model.components:
            if node.component_uid and node.component_uid not in uid_map:
                uid_map[node.component_uid] = node_uid_map[node.id]
        resolved_twin_id = twin.id
        resolved_snapshot_id = snap.id
        model_revision = snap.revision
    elif body.twin_id is not None:
        twin = db.get(Twin, body.twin_id)
        if twin is None or twin.project_id != project_id:
            raise HTTPException(status_code=404, detail="Twin not found")
        types, catalog_digest = _load_lightweight_catalog(db)
        try:
            domain_model = read_model(db, twin.id)
            world, node_uid_map = world_and_uid_map_from_domain_model(domain_model, types)
        except (ValidationError, ValueError, RelationshipContractError, SimEngineError, QuantitySemanticError) as exc:
            raise HTTPException(status_code=422, detail=f"Invalid twin model for simulation: {exc}") from exc
        uid_map = dict(node_uid_map)
        for node in domain_model.components:
            if node.component_uid and node.component_uid not in uid_map:
                uid_map[node.component_uid] = node_uid_map[node.id]
        resolved_twin_id = twin.id
        model_revision = twin.revision
    else:
        # Inline canonical world is self-contained — avoid unnecessary ComponentType catalog DB reads (REV-13).
        world = body.world  # type: ignore[assignment]

    # Immediately return Phase 1 DB connection to the pool BEFORE entering CPU-bound compute (REV-06).
    db.close()

    try:
        triggers, dep_groups, failovers, domains, remapped_rules, init_events = _remap_request_uids(body, uid_map)
        compute_req = ComputeExecutionRequest(
            mode=body.mode,
            world=world,
            event_class=body.event_class,
            initial_trigger_uids=triggers,
            dependency_groups=dep_groups,
            failover_contracts=failovers,
            explicit_domains=domains,
            failed_domain_ids=body.failed_domain_ids,
            rule_trigger_event_type=body.rule_trigger_event_type,
            simulation_mode=body.simulation_mode,
            transition_rules=remapped_rules,
            initial_events=init_events,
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
    except (ValidationError, ValueError, RelationshipContractError, SimEngineError, QuantitySemanticError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid simulation request: {exc}") from exc

    # Phase 2: Pure in-memory isolated simulation execution (0 SQL queries, 0 held PG connections,
    # pre-flight limits checked BEFORE prepare_execution_plan(), trace_memory never exposed to HTTP).
    result = _RUNTIME.execute(compute_req)

    # Phase 3: Persist isolated execution record & audit log using a fresh short DB session (REV-06 / REV-13).
    cache_key = result.manifest.cache_key()
    corr_id = get_correlation_context().correlation_id
    result_payload = result.model_dump(mode="json")
    max_persisted_bytes = get_sim_exec_max_persisted_bytes()

    is_preflight_rejected = (
        result.status == "PARTIAL_LIMIT_EXCEEDED"
        and result.steps_executed == 0
        and result.events_processed == 0
        and bool(result.limit_reason)
        and any(
            marker in (result.limit_reason or "")
            for marker in ("max_graph_nodes exceeded", "max_ast_nodes exceeded", "max_memory_mb exceeded before start")
        )
    )

    persisted_result_json: dict[str, Any] = dict(result_payload)
    if is_preflight_rejected or _json_byte_size(persisted_result_json) > max_persisted_bytes:
        persisted_result_json = {
            **result_payload,
            "final_component_states": {},
            "final_component_states_truncated": True,
        }

    with SessionLocal() as persist_db:
        if is_preflight_rejected:
            persisted_request_json: dict[str, Any] = {
                "_storage": "omitted_preflight_limit",
                "mode": body.mode,
                "input_digest": result.input_digest,
                "limit_reason": result.limit_reason,
                "limits": body.limits.model_dump(mode="json"),
            }
        else:
            # Content-addressed deduplication keyed on indexed (project_id, cache_key) so limits & metadata always match (NEW-03)
            existing_rows = persist_db.scalars(
                select(SimulationExecution)
                .where(
                    SimulationExecution.project_id == project_id,
                    SimulationExecution.cache_key == cache_key,
                )
                .order_by(SimulationExecution.created_at.asc())
                .limit(10)
            ).all()
            dedup_source = next(
                (r for r in existing_rows if isinstance(r.request_json, dict) and "world" in r.request_json),
                None,
            )
            if dedup_source is not None:
                persisted_request_json = {
                    "_storage": "dedup_ref",
                    "ref_execution_id": dedup_source.id,
                    "cache_key": cache_key,
                    "input_digest": result.input_digest,
                }
            else:
                full_req_json = compute_req.model_dump(mode="json")
                req_bytes = _json_byte_size(full_req_json)
                if req_bytes > max_persisted_bytes:
                    persisted_request_json = {
                        "_storage": "omitted_size_limit",
                        "mode": body.mode,
                        "input_digest": result.input_digest,
                        "snapshot_id": resolved_snapshot_id,
                        "payload_bytes": req_bytes,
                    }
                else:
                    persisted_request_json = full_req_json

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
            request_json=persisted_request_json,
            result_json=persisted_result_json,
            wall_time_ms=result.wall_time_ms,
            created_by=actor.username,
            correlation_id=corr_id,
        )
        persist_db.add(exec_row)
        audit_action(
            persist_db,
            actor,
            action="simulation.runtime.execute",
            resource_type="simulation_execution",
            resource_id=result.execution_id,
            actor_role=role,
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
        persist_db.commit()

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

    raw_req = row.request_json if isinstance(row.request_json, dict) else {}
    storage_kind = raw_req.get("_storage")
    if storage_kind == "dedup_ref":
        ref_id = raw_req.get("ref_execution_id")
        ref_row = (
            db.scalar(
                select(SimulationExecution).where(
                    SimulationExecution.id == ref_id,
                    SimulationExecution.project_id == project_id,
                )
            )
            if isinstance(ref_id, str)
            else None
        )
        if ref_row is None or not isinstance(ref_row.request_json, dict) or "world" not in ref_row.request_json:
            raise HTTPException(
                status_code=409,
                detail="Referenced deduplicated execution request snapshot is no longer available for replay.",
            )
        raw_req = ref_row.request_json
    elif storage_kind in ("omitted_preflight_limit", "omitted_size_limit"):
        raise HTTPException(
            status_code=409,
            detail=f"Execution request snapshot was not persisted ({storage_kind}) and cannot be replayed.",
        )

    orig_id = row.id
    orig_model_revision = row.model_revision
    orig_digest = row.result_digest
    orig_manifest = dict(row.manifest_json or {})

    # Close Phase 1 DB session BEFORE compute (REV-06)
    db.close()

    try:
        stored_req = ComputeExecutionRequest.model_validate(raw_req)
    except (ValidationError, ValueError, RelationshipContractError, SimEngineError, QuantitySemanticError) as exc:
        raise HTTPException(status_code=422, detail=f"Stored execution request is invalid: {exc}") from exc

    # Enforce current server-side sync resource caps on /replay as well (NEW-09)
    _validate_sync_limits(stored_req.limits)

    replayed = _RUNTIME.execute(stored_req)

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

    reproducible = replayed.result_digest == orig_digest
    with SessionLocal() as persist_db:
        audit_action(
            persist_db,
            actor,
            action="simulation.runtime.replay",
            resource_type="simulation_execution",
            resource_id=execution_id,
            actor_role=role,
            project_id=project_id,
            revision=orig_model_revision,
            details={
                "replayed_execution_id": replayed.execution_id,
                "reproducible": reproducible,
                "original_digest": orig_digest,
                "replayed_digest": replayed.result_digest,
                "version_drift": drift,
            },
        )
        persist_db.commit()

    return {
        "execution_id": orig_id,
        "replayed_execution_id": replayed.execution_id,
        "reproducible": reproducible,
        "original_digest": orig_digest,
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
