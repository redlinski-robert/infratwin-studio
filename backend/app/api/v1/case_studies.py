"""Historical Case Studies & Empirical Validation API endpoints (ADR-015)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy.orm import Session

from app.core.audit import audit_action
from app.core.auth import Actor, get_current_actor, require_any_project_permission
from app.domain.base_schemas import StrictModel
from app.domain.empirical.runner import EmpiricalValidationRunner, extract_failure_sim_preset
from app.persistence.db import get_db
from app.registry.case_studies import get_backlog_catalog, get_case_study, list_case_studies

router = APIRouter(prefix="/api/v1/case-studies", tags=["case-studies"])


class CaseStudyValidateRequest(StrictModel):
    include_sensitivity: bool = True
    verify_determinism: bool = False


@router.get("")
def list_historical_case_studies(
    infrastructure_category: str | None = Query(default=None, max_length=64),
    failure_class: str | None = Query(default=None, max_length=80),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """List versioned historical case studies with optional filtering by category and failure class."""
    require_any_project_permission(
        db, actor, "security:read", resource_type="case_study", resource_id="catalog"
    )
    bundles = list_case_studies(db=db)
    out: list[dict] = []
    for b in bundles:
        meta = b.metadata
        if infrastructure_category and meta.infrastructure_category.value != infrastructure_category:
            continue
        if failure_class and failure_class not in meta.failure_classification:
            continue
        out.append(
            {
                "id": meta.id,
                "version": meta.version,
                "title": meta.title,
                "organization": meta.organization,
                "incident_date": meta.incident_date.isoformat(),
                "incident_end_date": meta.incident_end_date.isoformat() if meta.incident_end_date else None,
                "infrastructure_category": meta.infrastructure_category.value,
                "failure_classification": list(meta.failure_classification),
                "reconstruction_scope": meta.reconstruction_scope.value,
                "completeness_status": meta.completeness_status.value,
                "engine_support_status": meta.engine_support_status.value,
                "engine_support_notes": meta.engine_support_notes,
                "summary": meta.summary,
                "variants": [
                    {
                        "variant_id": v.variant_id,
                        "label": v.label,
                        "template_key": f"case-study:{meta.id}:{v.variant_id}",
                        "incident_date": v.incident_date.isoformat(),
                        "comparability_scope": v.comparability_scope,
                        "component_count": len(b.get_architecture(v.variant_id).components),
                        "relationship_count": len(b.get_architecture(v.variant_id).relationships),
                    }
                    for v in meta.architecture_variants
                ],
                "sources_count": len(b.sources.sources),
                "checks_count": len(b.validation_contract.checks),
                "bundle_digest": b.bundle_digest,
            }
        )
    return out


@router.get("/backlog")
def get_historical_case_studies_backlog(
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return assessed backlog of additional historical incidents and missing domain contracts."""
    require_any_project_permission(
        db, actor, "security:read", resource_type="case_study", resource_id="backlog"
    )
    return get_backlog_catalog().model_dump(mode="json")


_CASE_ID_PATH_PATTERN = r"^[a-z0-9][a-z0-9-]{2,63}$"


@router.get("/{case_id}")
def get_historical_case_study_detail(
    case_id: str = Path(..., min_length=3, max_length=64, pattern=_CASE_ID_PATH_PATTERN),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Return full provenance, sources, assumptions, variants, and validation contract for one case."""
    require_any_project_permission(
        db, actor, "security:read", resource_type="case_study", resource_id=case_id
    )
    bundle = get_case_study(case_id, db=db)
    if bundle is None:
        raise HTTPException(status_code=404, detail="Historical case study not found")
    meta = bundle.metadata
    return {
        "metadata": meta.model_dump(mode="json"),
        "bundle_digest": bundle.bundle_digest,
        "sources": [s.model_dump(mode="json") for s in bundle.sources.sources],
        "assumptions": bundle.assumptions.model_dump(mode="json"),
        "observed_results": bundle.observed_results.model_dump(mode="json"),
        "validation_contract": bundle.validation_contract.model_dump(mode="json"),
        "variants": [
            {
                "variant_id": v.variant_id,
                "label": v.label,
                "template_key": f"case-study:{meta.id}:{v.variant_id}",
                "incident_date": v.incident_date.isoformat(),
                "comparability_scope": v.comparability_scope,
                "description": v.description,
                "component_count": len(bundle.get_architecture(v.variant_id).components),
                "relationship_count": len(bundle.get_architecture(v.variant_id).relationships),
                "failure_sim_preset": extract_failure_sim_preset(bundle, v.variant_id),
            }
            for v in meta.architecture_variants
        ],
        "readme_markdown": bundle.readme_markdown,
    }


@router.post("/{case_id}/validate")
def run_historical_case_study_validation(
    case_id: str = Path(..., min_length=3, max_length=64, pattern=_CASE_ID_PATH_PATTERN),
    body: CaseStudyValidateRequest | None = None,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    """Execute EmpiricalValidationRunner offline against a versioned historical case study without mutating it."""
    role = require_any_project_permission(
        db, actor, "security:simulate", resource_type="case_study", resource_id=case_id
    )
    bundle = get_case_study(case_id, db=db)
    if bundle is None:
        raise HTTPException(status_code=404, detail="Historical case study not found")

    opts = body or CaseStudyValidateRequest()
    runner = EmpiricalValidationRunner(db=db)
    report = runner.run_case(
        bundle,
        include_sensitivity=opts.include_sensitivity,
        verify_determinism_repeat=opts.verify_determinism,
    )
    audit_action(
        db,
        actor,
        action="empirical.case_study.validate",
        resource_type="case_study",
        resource_id=case_id,
        actor_role=role,
        details={
            "case_version": report.case_version,
            "report_digest": report.report_digest,
            "status_counts": report.status_counts,
            "include_sensitivity": opts.include_sensitivity,
            "source_model_unmutated": report.source_model_unmutated,
        },
    )
    db.commit()
    return report.model_dump(mode="json")
