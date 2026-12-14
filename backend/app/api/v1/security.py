"""Security & Threat Modeling REST API router."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit
from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_current_actor,
    get_project_role,
    require_admin,
    require_twin_permission,
)
from app.domain.hierarchy import is_internal_node
from app.domain.repository import read_model
from app.domain.security_reports import (
    explain_finding_with_optional_ai,
    generate_security_report,
    report_view,
)
from app.domain.security_schemas import (
    AiExplainFindingRequest,
    ControlDefinitionCreate,
    ControlInstanceCreate,
    ControlInstanceUpdate,
    EvidenceCreate,
    FindingTriageUpdate,
    GenerateReportRequest,
    ManualFindingCreate,
    RecommendationUpdate,
    RunAssessmentRequest,
    SimulateControlsRequest,
    ThreatDefinitionCreate,
    ThreatRuleCreate,
    TrustBoundaryCreate,
    TrustBoundaryUpdate,
    VerificationTestCreate,
    VerificationTestUpdate,
)
from pydantic import ValidationError
from app.domain.schemas import ThreatAssessmentAttackPathsRequest
from app.domain.sim_engine.attack_paths import CandidateSearchOptions
from app.domain.sim_engine.ranking import (
    CustomWeightConfig,
    InvalidWeightConfigError,
    MissingDataPolicy,
    UnknownCriterionError,
)
from app.domain.threat_engine import (
    STRIDE_LABELS,
    AssessmentNotFoundError,
    analyze_threat_assessment_attack_paths,
    build_control_verification_maps,
    build_threat_diagram_payload,
    compute_effective_control_state,
    diff_threat_assessments,
    effective_control_projection_items,
    ensure_diagram_code,
    evaluate_with_control_overrides,
    get_assessment_detail,
    recompute_assessment_summary,
    risk_to_severity,
    run_threat_assessment,
)
from app.domain.validation import validate_model
from app.persistence.db import get_db
from app.persistence.models import (
    ControlDefinition,
    SecurityControlInstance,
    SecurityEvidence,
    SecurityRecommendation,
    SecurityReport,
    SecurityVerificationTest,
    ThreatAssessment,
    ThreatDefinition,
    ThreatFinding,
    ThreatRule,
    TrustBoundary,
    utcnow,
)
from app.core.config import get_graph_engine
from app.registry.security_loader import get_active_catalog_meta, seed_security_catalog

log = logging.getLogger("infratwin.security_api")
router = APIRouter(prefix="/api/v1", tags=["security"])


def _try_project_security_to_neo4j(db: Session, twin_id: str, assessment_id: str) -> None:
    """Best-effort read-projection sync into legacy Neo4j; skipped in ADR-012 pg_native mode."""
    if get_graph_engine() == "pg_native":
        return
    try:
        from app.persistence.neo4j_graph import project_security_safe

        boundaries = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin_id)))
        findings = list(db.scalars(select(ThreatFinding).where(ThreatFinding.assessment_id == assessment_id)))
        controls_raw = list(db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == twin_id)))
        controls = effective_control_projection_items(db, twin_id, controls_raw)
        project_security_safe(twin_id, boundaries, findings, controls)
    except Exception:
        log.debug("Optional Neo4j security projection skipped for twin=%s", twin_id)


def _effective_actor_name(actor: Actor, requested_label: str) -> str:
    """In RBAC mode never trust client-supplied actor strings; use authenticated username."""
    return actor.username if actor.auth_mode == "rbac" else requested_label


def _audit_security(
    db: Session,
    actor: Actor,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    project_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    role = get_project_role(db, actor, project_id) if project_id else actor.global_role
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=role or actor.global_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        project_id=project_id,
        details=details,
    )


def _ensure_twin_boundary(db: Session, twin_id: str, boundary_id: str | None) -> None:
    if not boundary_id:
        return
    row = db.get(TrustBoundary, boundary_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Trust boundary not found")


def _ensure_twin_finding(db: Session, twin_id: str, finding_id: str | None) -> None:
    if not finding_id:
        return
    row = db.get(ThreatFinding, finding_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Finding not found")


def _ensure_twin_control(db: Session, twin_id: str, control_instance_id: str | None) -> None:
    if not control_instance_id:
        return
    row = db.get(SecurityControlInstance, control_instance_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Control instance not found")


def _ensure_twin_recommendation(db: Session, twin_id: str, recommendation_id: str | None) -> None:
    if not recommendation_id:
        return
    row = db.get(SecurityRecommendation, recommendation_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Recommendation not found")


# ==================== 1. VERSIONED SECURITY CATALOG ====================


@router.get("/security/catalog")
def get_security_catalog(
    stride: str | None = Query(default=None),
    scope_kind: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    meta = get_active_catalog_meta(db)
    t_q = select(ThreatDefinition).order_by(ThreatDefinition.id)
    if stride:
        t_q = t_q.where(ThreatDefinition.stride_category == stride.upper())
    threats = list(db.scalars(t_q))
    controls = list(db.scalars(select(ControlDefinition).order_by(ControlDefinition.id)))
    r_q = select(ThreatRule).order_by(ThreatRule.id)
    if scope_kind:
        r_q = r_q.where(ThreatRule.scope_kind == scope_kind)
    rules = list(db.scalars(r_q))

    return {
        "catalog": meta,
        "stride_labels": STRIDE_LABELS,
        "threats": [
            {
                "id": t.id,
                "version": t.version,
                "catalog_version": t.catalog_version,
                "stride_category": t.stride_category,
                "title": t.title,
                "description": t.description,
                "scope_kinds": t.scope_kinds,
                "default_likelihood": t.default_likelihood,
                "default_impact": t.default_impact,
                "mappings": t.mappings,
                "is_custom": t.is_custom,
            }
            for t in threats
        ],
        "controls": [
            {
                "id": c.id,
                "version": c.version,
                "catalog_version": c.catalog_version,
                "title": c.title,
                "description": c.description,
                "control_type": c.control_type,
                "layer": c.layer,
                "mitigates_threats": c.mitigates_threats,
                "mappings": c.mappings,
                "verification_criteria": c.verification_criteria,
                "effort_level": c.effort_level,
                "estimated_cost_pln": c.estimated_cost_pln,
                "risk_reduction_weight": c.risk_reduction_weight,
                "is_custom": c.is_custom,
            }
            for c in controls
        ],
        "rules": [
            {
                "id": r.id,
                "version": r.version,
                "catalog_version": r.catalog_version,
                "threat_id": r.threat_id,
                "scope_kind": r.scope_kind,
                "title": r.title,
                "description": r.description,
                "enabled": r.enabled,
                "target_selector": r.target_selector,
                "required_inputs": r.required_inputs,
                "mitigating_control_ids": r.mitigating_control_ids,
                "likelihood_base": r.likelihood_base,
                "impact_base": r.impact_base,
                "is_custom": r.is_custom,
            }
            for r in rules
        ],
    }


@router.post("/security/catalog/reload")
def reload_security_catalog(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="security_catalog", resource_id="reload")
    result = seed_security_catalog(db)
    _audit_security(
        db,
        actor,
        action="security.catalog.reload",
        resource_type="security_catalog",
        resource_id="reload",
    )
    commit(db)
    return result


@router.post("/security/catalog/threats", status_code=201)
def create_custom_threat(
    req: ThreatDefinitionCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="security_threat", resource_id=req.id)
    existing = db.get(ThreatDefinition, req.id)
    if existing:
        detail = (
            "User-defined threat cannot override a built-in global definition"
            if not existing.is_custom
            else "Threat ID already exists"
        )
        raise HTTPException(status_code=409, detail=detail)
    meta = get_active_catalog_meta(db)
    row = ThreatDefinition(
        id=req.id,
        version=1,
        catalog_version=meta.get("version") or "1.0.0",
        stride_category=req.stride_category,
        title=req.title,
        description=req.description,
        scope_kinds=req.scope_kinds,
        default_likelihood=req.default_likelihood,
        default_impact=req.default_impact,
        mappings=req.mappings,
        is_custom=True,
    )
    db.add(row)
    _audit_security(
        db,
        actor,
        action="security.catalog.threat.create",
        resource_type="security_threat",
        resource_id=row.id,
        details={"stride_category": row.stride_category, "scope": req.scope},
    )
    commit(db)
    return {
        "id": row.id,
        "stride_category": row.stride_category,
        "title": row.title,
        "is_custom": True,
        "scope": req.scope,
        "source": "USER_DEFINED",
        "schema_status": "VALID",
        "simulation_support": "DETECTION_ONLY",
        "validation_status": req.validation_status,
    }


@router.post("/security/catalog/controls", status_code=201)
def create_custom_control(
    req: ControlDefinitionCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="security_control", resource_id=req.id)
    existing = db.get(ControlDefinition, req.id)
    if existing:
        detail = (
            "User-defined control cannot override a built-in global definition"
            if not existing.is_custom
            else "Control ID already exists"
        )
        raise HTTPException(status_code=409, detail=detail)
    meta = get_active_catalog_meta(db)
    row = ControlDefinition(
        id=req.id,
        version=1,
        catalog_version=meta.get("version") or "1.0.0",
        title=req.title,
        description=req.description,
        control_type=req.control_type,
        layer=req.layer,
        mitigates_threats=req.mitigates_threats,
        mappings=req.mappings,
        property_signals=req.property_signals,
        verification_criteria=req.verification_criteria,
        effort_level=req.effort_level,
        estimated_cost_pln=req.estimated_cost_pln,
        risk_reduction_weight=req.risk_reduction_weight,
        is_custom=True,
    )
    db.add(row)
    _audit_security(
        db,
        actor,
        action="security.catalog.control.create",
        resource_type="security_control",
        resource_id=row.id,
        details={"control_type": row.control_type, "layer": row.layer, "scope": req.scope},
    )
    commit(db)
    return {
        "id": row.id,
        "title": row.title,
        "is_custom": True,
        "scope": req.scope,
        "source": "USER_DEFINED",
        "schema_status": "VALID",
        "simulation_support": "DETECTION_ONLY",
        "validation_status": req.validation_status,
    }


@router.post("/security/catalog/rules", status_code=201)
def create_custom_rule(
    req: ThreatRuleCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    require_admin(db, actor, resource_type="security_rule", resource_id=req.id)
    existing = db.get(ThreatRule, req.id)
    if existing:
        detail = (
            "User-defined rule cannot override a built-in global definition"
            if not existing.is_custom
            else "Rule ID already exists"
        )
        raise HTTPException(status_code=409, detail=detail)
    if not db.get(ThreatDefinition, req.threat_id):
        raise HTTPException(status_code=404, detail="Referenced threat_id not found")
    meta = get_active_catalog_meta(db)
    row = ThreatRule(
        id=req.id,
        version=1,
        catalog_version=meta.get("version") or "1.0.0",
        threat_id=req.threat_id,
        scope_kind=req.scope_kind,
        title=req.title,
        description=req.description,
        enabled=req.enabled,
        target_selector=req.target_selector,
        required_inputs=req.required_inputs,
        trigger_conditions=req.trigger_conditions,
        mitigating_control_ids=req.mitigating_control_ids,
        recommendation_template=req.recommendation_template,
        likelihood_base=req.likelihood_base,
        impact_base=req.impact_base,
        is_custom=True,
    )
    db.add(row)
    _audit_security(
        db,
        actor,
        action="security.catalog.rule.create",
        resource_type="security_rule",
        resource_id=row.id,
        details={"threat_id": row.threat_id, "scope_kind": row.scope_kind, "scope": req.scope},
    )
    commit(db)
    return {
        "id": row.id,
        "threat_id": row.threat_id,
        "scope_kind": row.scope_kind,
        "is_custom": True,
        "scope": req.scope,
        "source": "USER_DEFINED",
        "schema_status": "VALID",
        "simulation_support": "DETECTION_ONLY",
        "validation_status": req.validation_status,
    }


# ==================== 2. ASSESSMENTS, DIAGRAMS, DIFF & WHAT-IF ====================


@router.get("/twins/{twin_id}/security/assessments")
def list_assessments(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    require_twin_permission(db, actor, twin_id, "security:read")
    rows = list(
        db.scalars(
            select(ThreatAssessment)
            .where(ThreatAssessment.twin_id == twin_id)
            .order_by(ThreatAssessment.created_at.desc())
        )
    )
    return [
        {
            "id": a.id,
            "twin_id": a.twin_id,
            "model_revision": a.model_revision,
            "snapshot_id": a.snapshot_id,
            "catalog_version": a.catalog_version,
            "catalog_checksum": a.catalog_checksum,
            "engine_version": a.engine_version,
            "input_hash_sha256": a.input_hash_sha256,
            "scope": a.scope_json or {},
            "summary": a.summary_json or {},
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "created_by": a.created_by,
        }
        for a in rows
    ]


@router.post("/twins/{twin_id}/security/assessments", status_code=201)
def run_assessment_endpoint(
    twin_id: str,
    req: RunAssessmentRequest | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, project_id = require_twin_permission(db, actor, twin_id, "security:simulate")
    body = req or RunAssessmentRequest()
    _ensure_twin_boundary(db, twin.id, body.boundary_id)
    try:
        result = run_threat_assessment(
            db,
            twin,
            snapshot_id=body.snapshot_id,
            include_internal_resources=body.include_internal_resources,
            component_ids=body.component_ids,
            boundary_id=body.boundary_id,
            created_by=_effective_actor_name(actor, body.created_by),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit_security(
        db,
        actor,
        action="security.assessment.run",
        resource_type="threat_assessment",
        resource_id=result["assessment"]["id"],
        project_id=project_id,
        details={
            "twin_id": twin.id,
            "snapshot_id": body.snapshot_id,
            "model_revision": result["assessment"]["model_revision"],
        },
    )
    commit(db)
    _try_project_security_to_neo4j(db, twin.id, result["assessment"]["id"])
    return result


@router.get("/twins/{twin_id}/security/assessments/{assessment_id}")
def get_assessment_endpoint(
    twin_id: str,
    assessment_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, _project_id = require_twin_permission(db, actor, twin_id, "security:read")
    try:
        return get_assessment_detail(db, twin, assessment_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/twins/{twin_id}/security/assessments/{assessment_id}/diagram")
def get_threat_diagram(
    twin_id: str,
    assessment_id: str,
    include_internal_resources: bool = Query(default=True),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, _project_id = require_twin_permission(db, actor, twin_id, "security:read")
    try:
        return build_threat_diagram_payload(
            db, twin, assessment_id, include_internal_resources=include_internal_resources
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/twins/{twin_id}/security/assessments/{assessment_id}/attack-paths")
def analyze_assessment_attack_paths_endpoint(
    twin_id: str,
    assessment_id: str,
    req: ThreatAssessmentAttackPathsRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Run Multi-Criteria Attack Path Analysis pinned to a persisted ThreatAssessment without mutating DB."""
    twin, project_id = require_twin_permission(db, actor, twin_id, "security:simulate")
    try:
        search_opts = CandidateSearchOptions(
            max_depth=req.search_options.max_depth,
            max_expansions=req.search_options.max_expansions,
            max_candidates=req.search_options.max_candidates,
            max_slack_hops=req.search_options.max_slack_hops,
            max_visits_per_node=req.search_options.max_visits_per_node,
            max_wall_time_ms=req.search_options.max_wall_time_ms,
            max_memory_mb=req.search_options.max_memory_mb,
            include_blocked=req.search_options.include_blocked,
            include_conditional=req.search_options.include_conditional,
            diversity_enabled=req.search_options.diversity_enabled,
            diversity_max_similarity=req.search_options.diversity_max_similarity,
        )
        cw: CustomWeightConfig | None = None
        if req.custom_weights is not None:
            cw = CustomWeightConfig(
                name=req.custom_weights.name,
                weights=dict(req.custom_weights.weights),
                missing_data_policy=MissingDataPolicy(req.custom_weights.missing_data_policy),
                min_weight_coverage=req.custom_weights.min_weight_coverage,
            )
        result = analyze_threat_assessment_attack_paths(
            db,
            twin,
            assessment_id,
            include_internal_resources=req.include_internal_resources,
            criteria=req.criteria,
            top_k=req.top_k,
            custom_weights=cw,
            search_options=search_opts,
            entry_component_ids=req.entry_component_ids or None,
            target_component_ids=req.target_component_ids or None,
            attack_profile=req.attack_profile,
            attacker_skill=req.attacker_skill,
            cost_model=req.cost_model,
            simulation_mode=req.simulation_mode,
        )
    except (UnknownCriterionError, InvalidWeightConfigError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AssessmentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit_security(
        db,
        actor,
        action="security.assessment.attack_paths.run",
        resource_type="threat_assessment",
        resource_id=assessment_id,
        project_id=project_id,
        details={
            "twin_id": twin_id,
            "criteria_count": len(req.criteria or []),
            "top_k": req.top_k,
            "candidate_count": result["metadata"]["candidate_count"],
        },
    )
    commit(db)
    return result


@router.get("/twins/{twin_id}/security/assessments/{base_id}/diff/{target_id}")
def diff_assessments_endpoint(
    twin_id: str,
    base_id: str,
    target_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, _project_id = require_twin_permission(db, actor, twin_id, "security:read")
    try:
        return diff_threat_assessments(db, twin, base_id, target_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/twins/{twin_id}/security/assessments/{assessment_id}/simulate-controls")
def simulate_controls_endpoint(
    twin_id: str,
    assessment_id: str,
    req: SimulateControlsRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, project_id = require_twin_permission(db, actor, twin_id, "security:simulate")
    try:
        result = evaluate_with_control_overrides(
            db, twin, assessment_id, [o.model_dump() for o in req.overrides]
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit_security(
        db,
        actor,
        action="security.controls.simulate",
        resource_type="threat_assessment",
        resource_id=assessment_id,
        project_id=project_id,
        details={"twin_id": twin.id, "overrides_count": len(req.overrides)},
    )
    commit(db)
    return result


# ==================== 3. FINDINGS: MANUAL ASSIGN, TRIAGE & OPTIONAL AI ====================


@router.post("/twins/{twin_id}/security/findings", status_code=201)
def create_manual_finding(
    twin_id: str,
    req: ManualFindingCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    _ensure_twin_boundary(db, twin.id, req.target_boundary_id)
    threat = db.get(ThreatDefinition, req.threat_id)
    if not threat:
        raise HTTPException(status_code=404, detail="Threat definition not found")

    actor_label = _effective_actor_name(actor, req.created_by)
    assessment: ThreatAssessment | None = None
    if req.assessment_id:
        assessment = db.get(ThreatAssessment, req.assessment_id)
        if not assessment or assessment.twin_id != twin.id:
            raise HTTPException(status_code=404, detail="Assessment not found")
    else:
        assessment = db.scalar(
            select(ThreatAssessment)
            .where(ThreatAssessment.twin_id == twin.id)
            .order_by(ThreatAssessment.created_at.desc())
            .limit(1)
        )
        if not assessment:
            run_threat_assessment(db, twin, created_by=actor_label)
            assessment = db.scalar(
                select(ThreatAssessment)
                .where(ThreatAssessment.twin_id == twin.id)
                .order_by(ThreatAssessment.created_at.desc())
                .limit(1)
            )
    if assessment is None:
        raise HTTPException(status_code=500, detail="Threat assessment could not be initialized")

    model = read_model(db, twin.id)
    types = validate_model(db, model)
    nodes_by_id = {c.id: c for c in model.components}
    comp = nodes_by_id.get(req.target_component_id) if req.target_component_id else None
    is_internal = bool(comp and is_internal_node(comp, types))
    parent_id = comp.parent_id if comp else None

    target_ref = (
        req.target_component_id
        or req.target_relationship_id
        or req.target_boundary_id
        or "architecture"
    )
    fp = f"MANUAL::{req.threat_id}::{req.scope_kind}::{target_ref}"
    code = ensure_diagram_code(db, twin.id, "threat_finding", fp, "T", width=3)

    inherent = float(req.likelihood * req.impact)
    aff = list(req.affected_component_ids or ([] if not req.target_component_id else [req.target_component_id]))

    frow = ThreatFinding(
        assessment_id=assessment.id,
        twin_id=twin.id,
        model_revision=assessment.model_revision,
        code=code,
        stable_fingerprint=fp,
        threat_id=threat.id,
        rule_id=None,
        stride_category=threat.stride_category,
        scope_kind=req.scope_kind,
        target_component_id=req.target_component_id,
        target_relationship_id=req.target_relationship_id,
        target_boundary_id=req.target_boundary_id,
        affected_component_ids=aff,
        is_internal_resource=is_internal,
        parent_component_id=parent_id,
        status=req.status,
        likelihood=req.likelihood,
        impact=req.impact,
        inherent_risk_score=inherent,
        residual_risk_score=inherent,
        severity=risk_to_severity(inherent),
        title=(req.title or f"{threat.title}" + (f": {comp.name}" if comp else ""))[:300],
        rationale=req.rationale or threat.description,
        catalog_version=assessment.catalog_version,
        rule_version=0,
        evaluated_inputs={"manual": True, "target_ref": target_ref},
        missing_inputs=[],
        matched_controls=[],
        data_sources=["manual_assignment"],
        triage_note=req.triage_note,
        triage_updated_by=actor_label,
        triage_updated_at=utcnow(),
        manual_override=True,
    )
    db.add(frow)
    db.flush()
    recompute_assessment_summary(db, assessment)
    _audit_security(
        db,
        actor,
        action="security.finding.create",
        resource_type="threat_finding",
        resource_id=frow.id,
        project_id=project_id,
        details={"twin_id": twin.id, "code": frow.code, "threat_id": threat.id, "status": frow.status},
    )
    commit(db)
    _try_project_security_to_neo4j(db, twin.id, assessment.id)
    return {"id": frow.id, "code": frow.code, "assessment_id": assessment.id, "status": frow.status}


@router.put("/twins/{twin_id}/security/findings/{finding_id}")
def triage_finding(
    twin_id: str,
    finding_id: str,
    req: FindingTriageUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    frow = db.get(ThreatFinding, finding_id)
    if not frow or frow.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Finding not found")

    prev_status = frow.status
    frow.status = req.status
    if req.likelihood is not None:
        frow.likelihood = req.likelihood
    if req.impact is not None:
        frow.impact = req.impact
    frow.inherent_risk_score = float(frow.likelihood * frow.impact)
    if req.status == "mitigated":
        frow.residual_risk_score = min(float(frow.residual_risk_score), max(1.0, round(frow.inherent_risk_score * 0.45, 2)))
    elif req.status in ("confirmed", "needs_verification", "potential"):
        frow.residual_risk_score = max(1.0, min(frow.inherent_risk_score, float(frow.residual_risk_score)))
    frow.severity = risk_to_severity(frow.residual_risk_score if req.status == "mitigated" else frow.inherent_risk_score)
    frow.triage_note = req.triage_note
    frow.triage_updated_by = _effective_actor_name(actor, req.updated_by)
    frow.triage_updated_at = utcnow()
    frow.manual_override = True

    assessment = db.get(ThreatAssessment, frow.assessment_id)
    if assessment:
        recompute_assessment_summary(db, assessment)
    _audit_security(
        db,
        actor,
        action="security.finding.triage",
        resource_type="threat_finding",
        resource_id=frow.id,
        project_id=project_id,
        details={
            "twin_id": twin_id,
            "code": frow.code,
            "previous_status": prev_status,
            "status": frow.status,
            "severity": frow.severity,
        },
    )
    commit(db)
    _try_project_security_to_neo4j(db, twin_id, frow.assessment_id)
    return {
        "id": frow.id,
        "code": frow.code,
        "status": frow.status,
        "severity": frow.severity,
        "inherent_risk_score": frow.inherent_risk_score,
        "residual_risk_score": frow.residual_risk_score,
        "triage_note": frow.triage_note,
    }


@router.delete("/twins/{twin_id}/security/findings/{finding_id}", status_code=204)
def delete_manual_finding(
    twin_id: str,
    finding_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> None:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    frow = db.get(ThreatFinding, finding_id)
    if not frow or frow.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Finding not found")
    aid = frow.assessment_id
    code = frow.code
    db.delete(frow)
    db.flush()
    assessment = db.get(ThreatAssessment, aid)
    if assessment:
        recompute_assessment_summary(db, assessment)
    _audit_security(
        db,
        actor,
        action="security.finding.delete",
        resource_type="threat_finding",
        resource_id=finding_id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": code},
    )
    commit(db)


@router.post("/twins/{twin_id}/security/findings/{finding_id}/ai-explain")
def ai_explain_finding_endpoint(
    twin_id: str,
    finding_id: str,
    req: AiExplainFindingRequest | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, project_id = require_twin_permission(db, actor, twin_id, "ai:assist")
    frow = db.get(ThreatFinding, finding_id)
    if not frow or frow.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Finding not found")
    body = req or AiExplainFindingRequest()
    result = explain_finding_with_optional_ai(db, twin, frow, body)
    _audit_security(
        db,
        actor,
        action="security.finding.ai_explain",
        resource_type="threat_finding",
        resource_id=frow.id,
        project_id=project_id,
        details={"twin_id": twin_id, "provider": body.provider},
    )
    commit(db)
    return result


# ==================== 4. TRUST BOUNDARIES CRUD ====================


@router.get("/twins/{twin_id}/security/boundaries")
def list_boundaries(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    require_twin_permission(db, actor, twin_id, "security:read")
    rows = list(db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin_id).order_by(TrustBoundary.code)))
    return [
        {
            "id": b.id,
            "code": b.code,
            "name": b.name,
            "boundary_type": b.boundary_type,
            "zone_key": b.zone_key,
            "member_component_ids": list(b.member_component_ids or []),
            "description": b.description,
            "auto_derived": bool(b.auto_derived),
        }
        for b in rows
    ]


@router.post("/twins/{twin_id}/security/boundaries", status_code=201)
def create_boundary(
    twin_id: str,
    req: TrustBoundaryCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    stable_k = f"manual::{req.name.strip().lower()}::{utcnow().timestamp()}"
    code = ensure_diagram_code(db, twin_id, "trust_boundary", stable_k, "TB", width=2)
    row = TrustBoundary(
        twin_id=twin_id,
        code=code,
        name=req.name,
        boundary_type=req.boundary_type,
        zone_key=req.zone_key,
        member_component_ids=list(dict.fromkeys(req.member_component_ids)),
        description=req.description,
        auto_derived=False,
    )
    db.add(row)
    db.flush()
    _audit_security(
        db,
        actor,
        action="security.boundary.create",
        resource_type="trust_boundary",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": row.code, "boundary_type": row.boundary_type},
    )
    commit(db)
    return {"id": row.id, "code": row.code, "name": row.name, "boundary_type": row.boundary_type, "member_component_ids": row.member_component_ids}


@router.put("/twins/{twin_id}/security/boundaries/{boundary_id}")
def update_boundary(
    twin_id: str,
    boundary_id: str,
    req: TrustBoundaryUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(TrustBoundary, boundary_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Trust boundary not found")
    if req.name is not None:
        row.name = req.name
    if req.boundary_type is not None:
        row.boundary_type = req.boundary_type
    if req.zone_key is not None:
        row.zone_key = req.zone_key
    if req.member_component_ids is not None:
        row.member_component_ids = list(dict.fromkeys(req.member_component_ids))
    if req.description is not None:
        row.description = req.description
    row.auto_derived = False
    row.updated_at = utcnow()
    _audit_security(
        db,
        actor,
        action="security.boundary.update",
        resource_type="trust_boundary",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": row.code},
    )
    commit(db)
    return {"id": row.id, "code": row.code, "name": row.name, "member_component_ids": row.member_component_ids}


@router.delete("/twins/{twin_id}/security/boundaries/{boundary_id}", status_code=204)
def delete_boundary(
    twin_id: str,
    boundary_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> None:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(TrustBoundary, boundary_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Trust boundary not found")
    code = row.code
    db.delete(row)
    _audit_security(
        db,
        actor,
        action="security.boundary.delete",
        resource_type="trust_boundary",
        resource_id=boundary_id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": code},
    )
    commit(db)


# ==================== 5. SECURITY CONTROLS CRUD ====================


@router.get("/twins/{twin_id}/security/controls")
def list_control_instances(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    require_twin_permission(db, actor, twin_id, "security:read")
    defs = {c.id: c for c in db.scalars(select(ControlDefinition))}
    rows = list(
        db.scalars(
            select(SecurityControlInstance)
            .where(SecurityControlInstance.twin_id == twin_id)
            .order_by(SecurityControlInstance.code)
        )
    )
    ev_by_ctrl, passed_by_ctrl, failed_by_ctrl, _, _ = build_control_verification_maps(db, twin_id)
    out: list[dict[str, Any]] = []
    for ci in rows:
        eff = compute_effective_control_state(
            ci.status,
            float(ci.effectiveness),
            ci.id,
            ev_by_ctrl,
            passed_by_ctrl,
            failed_by_ctrl,
        )
        out.append(
            {
                "id": ci.id,
                "code": ci.code,
                "control_id": ci.control_id,
                "control_title": defs[ci.control_id].title if ci.control_id in defs else ci.control_id,
                "scope_kind": ci.scope_kind,
                "target_id": ci.target_id,
                "status": eff["status"],
                "source": ci.source,
                "source_detail": ci.source_detail,
                "effectiveness": eff["effectiveness"],
                "verification_status": eff["verification_status"],
                "evidence_count": eff["evidence_count"],
                "passed_test_count": eff["passed_test_count"],
                "failed_test_count": eff["failed_test_count"],
                "notes": ci.notes,
            }
        )
    return out


@router.post("/twins/{twin_id}/security/controls", status_code=201)
def create_control_instance(
    twin_id: str,
    req: ControlInstanceCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    if not db.get(ControlDefinition, req.control_id):
        raise HTTPException(status_code=404, detail="Control definition not found")
    stable_k = f"{req.control_id}::{req.scope_kind}::{req.target_id or 'twin'}"
    code = ensure_diagram_code(db, twin_id, "control_instance", stable_k, "K", width=3)
    existing = db.scalar(
        select(SecurityControlInstance).where(
            SecurityControlInstance.twin_id == twin_id,
            SecurityControlInstance.control_id == req.control_id,
            SecurityControlInstance.scope_kind == req.scope_kind,
            SecurityControlInstance.target_id == req.target_id,
        )
    )
    if existing:
        existing.status = req.status
        existing.source = req.source
        existing.source_detail = req.source_detail
        existing.effectiveness = req.effectiveness
        existing.notes = req.notes
        existing.updated_at = utcnow()
        row = existing
    else:
        row = SecurityControlInstance(
            twin_id=twin_id,
            code=code,
            control_id=req.control_id,
            scope_kind=req.scope_kind,
            target_id=req.target_id,
            status=req.status,
            source=req.source,
            source_detail=req.source_detail,
            effectiveness=req.effectiveness,
            notes=req.notes,
        )
        db.add(row)
    db.flush()
    _audit_security(
        db,
        actor,
        action="security.control.upsert",
        resource_type="security_control_instance",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "control_id": row.control_id, "status": row.status},
    )
    commit(db)
    return {"id": row.id, "code": row.code, "control_id": row.control_id, "status": row.status}


@router.put("/twins/{twin_id}/security/controls/{instance_id}")
def update_control_instance(
    twin_id: str,
    instance_id: str,
    req: ControlInstanceUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityControlInstance, instance_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Control instance not found")
    if req.status is not None:
        row.status = req.status
    if req.effectiveness is not None:
        row.effectiveness = req.effectiveness
    if req.notes is not None:
        row.notes = req.notes
    if req.source_detail is not None:
        row.source_detail = req.source_detail
    row.source = "manual"
    row.updated_at = utcnow()
    _audit_security(
        db,
        actor,
        action="security.control.update",
        resource_type="security_control_instance",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": row.code, "status": row.status},
    )
    commit(db)
    return {"id": row.id, "code": row.code, "status": row.status, "effectiveness": row.effectiveness}


@router.delete("/twins/{twin_id}/security/controls/{instance_id}", status_code=204)
def delete_control_instance(
    twin_id: str,
    instance_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> None:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityControlInstance, instance_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Control instance not found")
    code = row.code
    db.delete(row)
    _audit_security(
        db,
        actor,
        action="security.control.delete",
        resource_type="security_control_instance",
        resource_id=instance_id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": code},
    )
    commit(db)


# ==================== 6. RECOMMENDATIONS, EVIDENCES & VERIFICATION TESTS ====================


@router.put("/twins/{twin_id}/security/recommendations/{rec_id}")
def update_recommendation(
    twin_id: str,
    rec_id: str,
    req: RecommendationUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityRecommendation, rec_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Recommendation not found")
    row.status = req.status
    if req.priority is not None:
        row.priority = req.priority
    row.updated_at = utcnow()
    _audit_security(
        db,
        actor,
        action="security.recommendation.update",
        resource_type="security_recommendation",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "code": row.code, "status": row.status, "priority": row.priority},
    )
    commit(db)
    return {"id": row.id, "code": row.code, "status": row.status, "priority": row.priority}


@router.get("/twins/{twin_id}/security/evidences")
def list_evidences(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    require_twin_permission(db, actor, twin_id, "security:read")
    rows = list(
        db.scalars(
            select(SecurityEvidence)
            .where(SecurityEvidence.twin_id == twin_id)
            .order_by(SecurityEvidence.collected_at.desc())
        )
    )
    return [
        {
            "id": e.id,
            "finding_id": e.finding_id,
            "control_instance_id": e.control_instance_id,
            "component_id": e.component_id,
            "evidence_type": e.evidence_type,
            "title": e.title,
            "source": e.source,
            "reference_url": e.reference_url,
            "content_excerpt": e.content_excerpt,
            "collected_by": e.collected_by,
            "collected_at": e.collected_at.isoformat() if e.collected_at else None,
        }
        for e in rows
    ]


@router.post("/twins/{twin_id}/security/evidences", status_code=201)
def create_evidence(
    twin_id: str,
    req: EvidenceCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    _ensure_twin_finding(db, twin_id, req.finding_id)
    _ensure_twin_control(db, twin_id, req.control_instance_id)
    row = SecurityEvidence(
        twin_id=twin_id,
        finding_id=req.finding_id,
        control_instance_id=req.control_instance_id,
        component_id=req.component_id,
        evidence_type=req.evidence_type,
        title=req.title,
        source=req.source,
        reference_url=req.reference_url,
        content_excerpt=req.content_excerpt,
        collected_by=_effective_actor_name(actor, req.collected_by),
    )
    db.add(row)
    db.flush()
    _audit_security(
        db,
        actor,
        action="security.evidence.create",
        resource_type="security_evidence",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "evidence_type": row.evidence_type},
    )
    commit(db)
    return {
        "id": row.id,
        "title": row.title,
        "evidence_type": row.evidence_type,
        "collected_at": row.collected_at.isoformat() if row.collected_at else None,
    }


@router.delete("/twins/{twin_id}/security/evidences/{evidence_id}", status_code=204)
def delete_evidence(
    twin_id: str,
    evidence_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> None:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityEvidence, evidence_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Evidence not found")
    db.delete(row)
    _audit_security(
        db,
        actor,
        action="security.evidence.delete",
        resource_type="security_evidence",
        resource_id=evidence_id,
        project_id=project_id,
        details={"twin_id": twin_id},
    )
    commit(db)


@router.get("/twins/{twin_id}/security/verification-tests")
def list_verification_tests(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    require_twin_permission(db, actor, twin_id, "security:read")
    rows = list(
        db.scalars(
            select(SecurityVerificationTest)
            .where(SecurityVerificationTest.twin_id == twin_id)
            .order_by(SecurityVerificationTest.created_at.desc())
        )
    )
    return [
        {
            "id": t.id,
            "recommendation_id": t.recommendation_id,
            "finding_id": t.finding_id,
            "control_instance_id": t.control_instance_id,
            "title": t.title,
            "test_method": t.test_method,
            "expected_result": t.expected_result,
            "status": t.status,
            "result_notes": t.result_notes,
            "executed_by": t.executed_by,
            "executed_at": t.executed_at.isoformat() if t.executed_at else None,
            "created_at": t.created_at.isoformat() if t.created_at else None,
        }
        for t in rows
    ]


@router.post("/twins/{twin_id}/security/verification-tests", status_code=201)
def create_verification_test(
    twin_id: str,
    req: VerificationTestCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Always initializes verification tests as `not_run` - never fabricates execution results."""
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    _ensure_twin_recommendation(db, twin_id, req.recommendation_id)
    _ensure_twin_finding(db, twin_id, req.finding_id)
    _ensure_twin_control(db, twin_id, req.control_instance_id)
    row = SecurityVerificationTest(
        twin_id=twin_id,
        recommendation_id=req.recommendation_id,
        finding_id=req.finding_id,
        control_instance_id=req.control_instance_id,
        title=req.title,
        test_method=req.test_method,
        expected_result=req.expected_result,
        status="not_run",
        result_notes="",
        executed_by=None,
        executed_at=None,
    )
    db.add(row)
    db.flush()
    _audit_security(
        db,
        actor,
        action="security.verification_test.create",
        resource_type="security_verification_test",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "test_method": row.test_method},
    )
    commit(db)
    return {"id": row.id, "title": row.title, "status": row.status}


@router.put("/twins/{twin_id}/security/verification-tests/{test_id}")
def update_verification_test(
    twin_id: str,
    test_id: str,
    req: VerificationTestUpdate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityVerificationTest, test_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Verification test not found")
    row.status = req.status
    row.result_notes = req.result_notes
    if req.status != "not_run":
        row.executed_by = _effective_actor_name(actor, req.executed_by)
        row.executed_at = utcnow()
    else:
        row.executed_by = None
        row.executed_at = None
    _audit_security(
        db,
        actor,
        action="security.verification_test.update",
        resource_type="security_verification_test",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "status": row.status},
    )
    commit(db)
    return {
        "id": row.id,
        "status": row.status,
        "result_notes": row.result_notes,
        "executed_by": row.executed_by,
        "executed_at": row.executed_at.isoformat() if row.executed_at else None,
    }


@router.delete("/twins/{twin_id}/security/verification-tests/{test_id}", status_code=204)
def delete_verification_test(
    twin_id: str,
    test_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> None:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityVerificationTest, test_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Verification test not found")
    db.delete(row)
    _audit_security(
        db,
        actor,
        action="security.verification_test.delete",
        resource_type="security_verification_test",
        resource_id=test_id,
        project_id=project_id,
        details={"twin_id": twin_id},
    )
    commit(db)


# ==================== 7. SECURITY REPORT GENERATOR ====================


@router.get("/twins/{twin_id}/security/reports")
def list_reports(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    require_twin_permission(db, actor, twin_id, "security:read")
    rows = list(
        db.scalars(
            select(SecurityReport)
            .where(SecurityReport.twin_id == twin_id)
            .order_by(SecurityReport.created_at.desc())
        )
    )
    return [report_view(r, include_content=False) for r in rows]


@router.post("/twins/{twin_id}/security/reports", status_code=201)
def create_report(
    twin_id: str,
    req: GenerateReportRequest,
    response: Response,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    twin, project_id = require_twin_permission(db, actor, twin_id, "security:export")
    _ensure_twin_boundary(db, twin.id, req.boundary_id)
    try:
        result = generate_security_report(db, twin, req)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit_security(
        db,
        actor,
        action="security.report.create",
        resource_type="security_report",
        resource_id=result["id"],
        project_id=project_id,
        details={
            "twin_id": twin.id,
            "export_format": result["export_format"],
            "assessment_id": result["assessment_id"],
        },
    )
    commit(db)
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get("/twins/{twin_id}/security/reports/{report_id}")
def get_report(
    twin_id: str,
    report_id: str,
    response: Response,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:export")
    row = db.get(SecurityReport, report_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Report not found")
    _audit_security(
        db,
        actor,
        action="security.report.read",
        resource_type="security_report",
        resource_id=row.id,
        project_id=project_id,
        details={"twin_id": twin_id, "export_format": row.export_format, "assessment_id": row.assessment_id},
    )
    commit(db)
    response.headers["Cache-Control"] = "no-store"
    return report_view(row, include_content=True)


@router.delete("/twins/{twin_id}/security/reports/{report_id}", status_code=204)
def delete_report(
    twin_id: str,
    report_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
) -> None:
    _twin, project_id = require_twin_permission(db, actor, twin_id, "security:write")
    row = db.get(SecurityReport, report_id)
    if not row or row.twin_id != twin_id:
        raise HTTPException(status_code=404, detail="Report not found")
    db.delete(row)
    _audit_security(
        db,
        actor,
        action="security.report.delete",
        resource_type="security_report",
        resource_id=report_id,
        project_id=project_id,
        details={"twin_id": twin_id},
    )
    commit(db)
