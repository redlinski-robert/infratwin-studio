"""Vulnerability database, multi-source sync (CISA KEV, NVD, OSV), and model matching endpoints."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.auth import (
    Actor,
    get_current_actor,
    require_admin,
    require_any_project_permission,
)
from app.domain.schemas import Model, VulnerabilityCreate, VulnerabilitySyncRequest
from app.domain.validation import InvalidModel
from app.domain.vulnerabilities import (
    PRODUCT_CATALOG,
    create_manual_vulnerability,
    match_model_vulnerabilities,
    sync_run_view,
    sync_vulnerabilities,
    vuln_view,
)
from app.persistence.db import get_db
from app.persistence.models import Vulnerability, VulnerabilitySyncRun

router = APIRouter(prefix="/api/v1/vulnerabilities", tags=["vulnerabilities"])


@router.get("")
def list_vulnerabilities(
    product_key: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    cisa_kev: bool | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
):
    stmt = select(Vulnerability)
    if product_key:
        stmt = stmt.where(Vulnerability.product_key == product_key)
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity.upper())
    if cisa_kev is not None:
        stmt = stmt.where(Vulnerability.cisa_kev == cisa_kev)
    if q:
        pat = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Vulnerability.cve_id.ilike(pat),
                Vulnerability.title.ilike(pat),
                Vulnerability.description.ilike(pat),
                Vulnerability.product_name.ilike(pat),
                Vulnerability.product_key.ilike(pat),
            )
        )
    stmt = stmt.order_by(
        Vulnerability.cisa_kev.desc(),
        Vulnerability.cvss_score.desc().nulls_last(),
        Vulnerability.cve_id.desc(),
    ).limit(limit)

    items = [vuln_view(v) for v in db.scalars(stmt)]

    total = db.scalar(select(func.count(Vulnerability.cve_id))) or 0
    kev_total = db.scalar(select(func.count(Vulnerability.cve_id)).where(Vulnerability.cisa_kev.is_(True))) or 0
    crit_total = db.scalar(select(func.count(Vulnerability.cve_id)).where(Vulnerability.severity == "CRITICAL")) or 0
    high_total = db.scalar(select(func.count(Vulnerability.cve_id)).where(Vulnerability.severity == "HIGH")) or 0

    last_runs = [
        sync_run_view(r)
        for r in db.scalars(
            select(VulnerabilitySyncRun).order_by(VulnerabilitySyncRun.started_at.desc()).limit(5)
        )
    ]

    return {
        "stats": {
            "total": total,
            "cisa_kev": kev_total,
            "critical": crit_total,
            "high": high_total,
            "supported_products": sorted(PRODUCT_CATALOG.keys()),
        },
        "items": items,
        "recent_syncs": last_runs,
    }


@router.post("", status_code=201)
def add_vulnerability(
    body: VulnerabilityCreate,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="vulnerability", resource_id=body.cve_id)
    result = create_manual_vulnerability(db, body)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="vulnerability.create",
        resource_type="vulnerability",
        resource_id=result.get("cve_id") or body.cve_id,
        details={"product_key": body.product_key, "severity": body.severity},
    )
    db.commit()
    return result


@router.delete("/{cve_id}", status_code=204)
def delete_vulnerability(
    cve_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    norm_id = cve_id.strip().upper()
    require_admin(db, actor, resource_type="vulnerability", resource_id=norm_id)
    v = db.get(Vulnerability, norm_id)
    if not v:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    db.delete(v)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="vulnerability.delete",
        resource_type="vulnerability",
        resource_id=norm_id,
    )
    db.commit()


@router.post("/sync")
def trigger_sync(
    body: VulnerabilitySyncRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_admin(db, actor, resource_type="vulnerability", resource_id="sync")
    result = sync_vulnerabilities(db, body)
    record_audit(
        db,
        actor_id=actor.id,
        actor_name=actor.username,
        actor_role=actor.global_role,
        action="vulnerability.sync",
        resource_type="vulnerability",
        resource_id="sync",
        details={"sources": list(body.sources or [])},
    )
    db.commit()
    return result


@router.get("/sync-history")
def list_sync_history(
    db: Session = Depends(get_db),
    _actor: Actor = Depends(get_current_actor),
):
    return [
        sync_run_view(r)
        for r in db.scalars(
            select(VulnerabilitySyncRun).order_by(VulnerabilitySyncRun.started_at.desc()).limit(20)
        )
    ]


@router.post("/match")
def match_vulnerabilities(
    body: Model,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    require_any_project_permission(
        db, actor, "model:read", resource_type="vulnerability", resource_id="match"
    )
    try:
        return match_model_vulnerabilities(db, body)
    except InvalidModel as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
