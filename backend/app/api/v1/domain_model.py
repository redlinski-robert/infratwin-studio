"""REST API router for DOM-02 (Logical Organization) and DOM-03 (Dimensions, Platforms & 3-valued SecurityContext)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.helpers import commit, integrity_conflict_guard, require_project_access
from app.core.audit import audit_action
from app.core.auth import (
    Actor,
    get_current_actor,
    require_twin_permission,
)
from app.domain.dimensions import (
    build_twin_security_context,
    create_dimension_membership,
    create_location,
    create_resource_group,
    create_security_zone,
    list_dimension_memberships,
    list_twin_platforms,
    serialize_location,
    serialize_membership,
    serialize_resource_group,
    serialize_security_zone,
    update_location,
    update_resource_group,
    update_security_zone,
)
from app.domain.domain_model_schemas import (
    ApplicationCreate,
    ApplicationUpdate,
    DeploymentComponentAssignRequest,
    DeploymentCreate,
    DeploymentStageCreate,
    DeploymentStageUpdate,
    DeploymentUpdate,
    DimensionMembershipCreate,
    LocationCreate,
    LocationUpdate,
    ResourceGroupCreate,
    ResourceGroupUpdate,
    SecurityZoneCreate,
    SecurityZoneUpdate,
    SystemCreate,
    SystemUpdate,
)
from app.domain.logical_org import (
    assign_component_to_deployment,
    build_application_environments_view,
    create_application,
    create_deployment,
    create_deployment_stage,
    create_system,
    list_deployment_stages,
    list_deployments_enriched,
    seed_default_deployment_stages,
    serialize_application,
    serialize_stage,
    serialize_system,
    update_application,
    update_deployment,
    update_deployment_stage,
    update_system,
)
from app.persistence.db import get_db
from app.persistence.models import (
    Application,
    ComponentDimensionMembership,
    Deployment,
    DeploymentComponentAssignment,
    DeploymentStage,
    Location,
    ResourceGroup,
    SecurityZone,
    System,
)

router = APIRouter(prefix="/api/v1", tags=["domain-model"])


def _project_scoped_found(db: Session, model_cls, row_id: str, project_id: str):
    row = db.get(model_cls, row_id)
    if not row or getattr(row, "project_id", None) != project_id:
        raise HTTPException(status_code=404, detail="Resource not found in project")
    return row


def _resync_project_auto_trust_boundaries(db: Session, project_id: str) -> None:
    """Refresh persisted auto-derived TrustBoundary rows for project twins after SecurityZone changes (INFRA-194)."""
    from app.domain.repository import read_model
    from app.domain.threat_engine import sync_auto_trust_boundaries
    from app.persistence.models import ComponentType, TrustBoundary, Twin

    twin_ids = list(
        db.scalars(
            select(TrustBoundary.twin_id)
            .join(Twin, Twin.id == TrustBoundary.twin_id)
            .where(Twin.project_id == project_id, TrustBoundary.auto_derived.is_(True))
            .distinct()
        )
    )
    if not twin_ids:
        return
    types = {(t.key, t.version): t for t in db.scalars(select(ComponentType))}
    for tid in twin_ids:
        sync_auto_trust_boundaries(db, tid, read_model(db, tid), types, persist=True)


# ================= DOM-02: Deployment Stages =================


@router.get("/projects/{project_id}/deployment-stages")
def get_deployment_stages(
    project_id: str,
    include_defaults: bool = Query(default=False),
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    """Read-only listing of deployment stages; use POST .../seed-defaults to persist standard stages."""
    return list_deployment_stages(db, project_id, include_defaults=include_defaults)


@router.post("/projects/{project_id}/deployment-stages/seed-defaults", status_code=201)
def post_seed_deployment_stages(
    project_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment_stage"),
):
    rows = seed_default_deployment_stages(db, project_id)
    audit_action(
        db,
        actor,
        "deployment_stage.seed_defaults",
        "deployment_stage",
        project_id,
        project_id=project_id,
        details={"count": len(rows)},
    )
    commit(db)
    return [serialize_stage(r) for r in rows]


@router.post("/projects/{project_id}/deployment-stages", status_code=201)
def post_deployment_stage(
    project_id: str,
    body: DeploymentStageCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment_stage"),
):
    with integrity_conflict_guard(db, "Deployment stage key already exists in project"):
        row = create_deployment_stage(db, project_id, body)
        audit_action(
            db,
            actor,
            "deployment_stage.create",
            "deployment_stage",
            row.id,
            project_id=project_id,
            details={"key": row.key, "name": row.name},
        )
        db.commit()
    return serialize_stage(row)


@router.put("/projects/{project_id}/deployment-stages/{stage_id}")
def put_deployment_stage(
    project_id: str,
    stage_id: str,
    body: DeploymentStageUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment_stage"),
):
    row = _project_scoped_found(db, DeploymentStage, stage_id, project_id)
    update_deployment_stage(row, body)
    audit_action(
        db,
        actor,
        "deployment_stage.update",
        "deployment_stage",
        row.id,
        project_id=project_id,
        details={"key": row.key, "name": row.name},
    )
    commit(db)
    return serialize_stage(row)


@router.delete("/projects/{project_id}/deployment-stages/{stage_id}", status_code=204)
def delete_deployment_stage(
    project_id: str,
    stage_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment_stage"),
):
    row = _project_scoped_found(db, DeploymentStage, stage_id, project_id)
    in_use = db.scalar(
        select(Deployment.id).where(Deployment.project_id == project_id, Deployment.stage_id == stage_id).limit(1)
    )
    if in_use:
        raise HTTPException(status_code=409, detail="Cannot delete deployment stage currently referenced by deployments")
    key = row.key
    db.delete(row)
    audit_action(
        db,
        actor,
        "deployment_stage.delete",
        "deployment_stage",
        stage_id,
        project_id=project_id,
        details={"key": key},
    )
    commit(db)
    return Response(status_code=204)


# ================= DOM-02: Systems =================


@router.get("/projects/{project_id}/systems")
def get_systems(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    rows = db.scalars(select(System).where(System.project_id == project_id).order_by(System.name))
    return [serialize_system(r) for r in rows]


@router.post("/projects/{project_id}/systems", status_code=201)
def post_system(
    project_id: str,
    body: SystemCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="system"),
):
    with integrity_conflict_guard(db, "System name already exists in project"):
        row = create_system(db, project_id, body)
        audit_action(
            db,
            actor,
            "system.create",
            "system",
            row.id,
            project_id=project_id,
            details={"name": row.name},
        )
        db.commit()
    return serialize_system(row)


@router.put("/projects/{project_id}/systems/{system_id}")
def put_system(
    project_id: str,
    system_id: str,
    body: SystemUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="system"),
):
    row = _project_scoped_found(db, System, system_id, project_id)
    update_system(row, body)
    audit_action(
        db,
        actor,
        "system.update",
        "system",
        row.id,
        project_id=project_id,
        details={"name": row.name},
    )
    commit(db, conflict_detail="System name already exists in project")
    return serialize_system(row)


@router.delete("/projects/{project_id}/systems/{system_id}", status_code=204)
def delete_system(
    project_id: str,
    system_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="system"),
):
    row = _project_scoped_found(db, System, system_id, project_id)
    name = row.name
    db.delete(row)
    audit_action(
        db,
        actor,
        "system.delete",
        "system",
        system_id,
        project_id=project_id,
        details={"name": name},
    )
    commit(db)
    return Response(status_code=204)


# ================= DOM-02: Applications =================


@router.get("/projects/{project_id}/applications")
def get_applications(
    project_id: str,
    system_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    stmt = select(Application).where(Application.project_id == project_id)
    if system_id:
        stmt = stmt.where(Application.system_id == system_id)
    rows = db.scalars(stmt.order_by(Application.name))
    return [serialize_application(r) for r in rows]


@router.post("/projects/{project_id}/applications", status_code=201)
def post_application(
    project_id: str,
    body: ApplicationCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="application"),
):
    with integrity_conflict_guard(db, "Application name already exists in project"):
        row = create_application(db, project_id, body)
        audit_action(
            db,
            actor,
            "application.create",
            "application",
            row.id,
            project_id=project_id,
            details={"name": row.name, "system_id": row.system_id},
        )
        db.commit()
    return serialize_application(row)


@router.put("/projects/{project_id}/applications/{app_id}")
def put_application(
    project_id: str,
    app_id: str,
    body: ApplicationUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="application"),
):
    row = _project_scoped_found(db, Application, app_id, project_id)
    update_application(db, row, body)
    audit_action(
        db,
        actor,
        "application.update",
        "application",
        row.id,
        project_id=project_id,
        details={"name": row.name, "system_id": row.system_id},
    )
    commit(db, conflict_detail="Application name already exists in project")
    return serialize_application(row)


@router.delete("/projects/{project_id}/applications/{app_id}", status_code=204)
def delete_application(
    project_id: str,
    app_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="application"),
):
    row = _project_scoped_found(db, Application, app_id, project_id)
    name = row.name
    db.delete(row)
    audit_action(
        db,
        actor,
        "application.delete",
        "application",
        app_id,
        project_id=project_id,
        details={"name": name},
    )
    commit(db)
    return Response(status_code=204)


# ================= DOM-02: Deployments, Assignments & Application Environments =================


@router.get("/projects/{project_id}/deployments")
def get_deployments(
    project_id: str,
    application_id: str | None = Query(default=None),
    stage_key: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("model:read", resource_type="project"),
):
    return list_deployments_enriched(db, project_id, application_id=application_id, stage_key=stage_key)


@router.post("/projects/{project_id}/deployments", status_code=201)
def post_deployment(
    project_id: str,
    body: DeploymentCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment"),
):
    with integrity_conflict_guard(db, "Deployment name already exists for this application"):
        row = create_deployment(db, project_id, body)
        audit_action(
            db,
            actor,
            "deployment.create",
            "deployment",
            row.id,
            project_id=project_id,
            details={"name": row.name, "application_id": row.application_id, "stage_id": row.stage_id},
        )
        db.commit()
    enriched = list_deployments_enriched(db, project_id, application_id=row.application_id)
    return next(d for d in enriched if d["id"] == row.id)


@router.put("/projects/{project_id}/deployments/{deployment_id}")
def put_deployment(
    project_id: str,
    deployment_id: str,
    body: DeploymentUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment"),
):
    row = _project_scoped_found(db, Deployment, deployment_id, project_id)
    update_deployment(db, row, body)
    audit_action(
        db,
        actor,
        "deployment.update",
        "deployment",
        row.id,
        project_id=project_id,
        details={"name": row.name, "stage_id": row.stage_id},
    )
    commit(db, conflict_detail="Deployment name already exists for this application")
    enriched = list_deployments_enriched(db, project_id, application_id=row.application_id)
    return next(d for d in enriched if d["id"] == row.id)


@router.delete("/projects/{project_id}/deployments/{deployment_id}", status_code=204)
def delete_deployment(
    project_id: str,
    deployment_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment"),
):
    row = _project_scoped_found(db, Deployment, deployment_id, project_id)
    name = row.name
    db.delete(row)
    audit_action(
        db,
        actor,
        "deployment.delete",
        "deployment",
        deployment_id,
        project_id=project_id,
        details={"name": name},
    )
    commit(db)
    return Response(status_code=204)


@router.post("/projects/{project_id}/deployments/{deployment_id}/components", status_code=201)
def post_assign_deployment_component(
    project_id: str,
    deployment_id: str,
    body: DeploymentComponentAssignRequest,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment"),
):
    dep = _project_scoped_found(db, Deployment, deployment_id, project_id)
    with integrity_conflict_guard(db, "Component already assigned to deployment with this role"):
        assign = assign_component_to_deployment(db, project_id, dep, body)
        audit_action(
            db,
            actor,
            "deployment.component.assign",
            "deployment",
            dep.id,
            project_id=project_id,
            details={"component_uid": assign.component_uid, "role": assign.role},
        )
        db.commit()
    return {
        "id": assign.id,
        "deployment_id": assign.deployment_id,
        "component_uid": assign.component_uid,
        "role": assign.role,
        "notes": assign.notes,
        "created_at": assign.created_at,
    }


@router.delete("/projects/{project_id}/deployments/{deployment_id}/components/{assignment_id}", status_code=204)
def delete_deployment_component_assignment(
    project_id: str,
    deployment_id: str,
    assignment_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="deployment"),
):
    row = _project_scoped_found(db, DeploymentComponentAssignment, assignment_id, project_id)
    if row.deployment_id != deployment_id:
        raise HTTPException(status_code=404, detail="Assignment not found in deployment")
    cuid = row.component_uid
    db.delete(row)
    audit_action(
        db,
        actor,
        "deployment.component.unassign",
        "deployment",
        deployment_id,
        project_id=project_id,
        details={"component_uid": cuid},
    )
    commit(db)
    return Response(status_code=204)


@router.get("/projects/{project_id}/application-environments")
def get_application_environments(
    project_id: str,
    system_id: str | None = Query(default=None),
    application_id: str | None = Query(default=None),
    stage_key: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("model:read", resource_type="project"),
):
    return build_application_environments_view(
        db, project_id, system_id=system_id, application_id=application_id, stage_key=stage_key
    )


# ================= DOM-03: Locations =================


@router.get("/projects/{project_id}/locations")
def get_locations(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    rows = db.scalars(select(Location).where(Location.project_id == project_id).order_by(Location.key))
    return [serialize_location(r) for r in rows]


@router.post("/projects/{project_id}/locations", status_code=201)
def post_location(
    project_id: str,
    body: LocationCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="location"),
):
    with integrity_conflict_guard(db, "Location key already exists in project"):
        row = create_location(db, project_id, body)
        audit_action(
            db,
            actor,
            "location.create",
            "location",
            row.id,
            project_id=project_id,
            details={"key": row.key, "name": row.name, "location_kind": row.location_kind},
        )
        db.commit()
    return serialize_location(row)


@router.put("/projects/{project_id}/locations/{location_id}")
def put_location(
    project_id: str,
    location_id: str,
    body: LocationUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="location"),
):
    row = _project_scoped_found(db, Location, location_id, project_id)
    update_location(db, row, body)
    audit_action(
        db,
        actor,
        "location.update",
        "location",
        row.id,
        project_id=project_id,
        details={"key": row.key, "name": row.name},
    )
    commit(db)
    return serialize_location(row)


@router.delete("/projects/{project_id}/locations/{location_id}", status_code=204)
def delete_location(
    project_id: str,
    location_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="location"),
):
    row = _project_scoped_found(db, Location, location_id, project_id)
    key = row.key
    for m in db.scalars(
        select(ComponentDimensionMembership).where(
            ComponentDimensionMembership.project_id == project_id,
            ComponentDimensionMembership.dimension_kind == "location",
            ComponentDimensionMembership.dimension_id == location_id,
        )
    ):
        db.delete(m)
    db.delete(row)
    audit_action(
        db,
        actor,
        "location.delete",
        "location",
        location_id,
        project_id=project_id,
        details={"key": key},
    )
    commit(db)
    return Response(status_code=204)


# ================= DOM-03: Resource Groups =================


@router.get("/projects/{project_id}/resource-groups")
def get_resource_groups(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("project:read", resource_type="project"),
):
    rows = db.scalars(
        select(ResourceGroup).where(ResourceGroup.project_id == project_id).order_by(ResourceGroup.name)
    )
    return [serialize_resource_group(r) for r in rows]


@router.post("/projects/{project_id}/resource-groups", status_code=201)
def post_resource_group(
    project_id: str,
    body: ResourceGroupCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="resource_group"),
):
    with integrity_conflict_guard(db, "Resource group name already exists in project"):
        row = create_resource_group(db, project_id, body)
        audit_action(
            db,
            actor,
            "resource_group.create",
            "resource_group",
            row.id,
            project_id=project_id,
            details={"name": row.name, "group_kind": row.group_kind},
        )
        db.commit()
    return serialize_resource_group(row)


@router.put("/projects/{project_id}/resource-groups/{group_id}")
def put_resource_group(
    project_id: str,
    group_id: str,
    body: ResourceGroupUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="resource_group"),
):
    row = _project_scoped_found(db, ResourceGroup, group_id, project_id)
    update_resource_group(row, body)
    audit_action(
        db,
        actor,
        "resource_group.update",
        "resource_group",
        row.id,
        project_id=project_id,
        details={"name": row.name},
    )
    commit(db, conflict_detail="Resource group name already exists in project")
    return serialize_resource_group(row)


@router.delete("/projects/{project_id}/resource-groups/{group_id}", status_code=204)
def delete_resource_group(
    project_id: str,
    group_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="resource_group"),
):
    row = _project_scoped_found(db, ResourceGroup, group_id, project_id)
    name = row.name
    for m in db.scalars(
        select(ComponentDimensionMembership).where(
            ComponentDimensionMembership.project_id == project_id,
            ComponentDimensionMembership.dimension_kind == "resource_group",
            ComponentDimensionMembership.dimension_id == group_id,
        )
    ):
        db.delete(m)
    db.delete(row)
    audit_action(
        db,
        actor,
        "resource_group.delete",
        "resource_group",
        group_id,
        project_id=project_id,
        details={"name": name},
    )
    commit(db)
    return Response(status_code=204)


# ================= DOM-03: Security Zones =================


@router.get("/projects/{project_id}/security-zones")
def get_security_zones(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("security:read", resource_type="security_zone"),
):
    rows = db.scalars(select(SecurityZone).where(SecurityZone.project_id == project_id).order_by(SecurityZone.key))
    return [serialize_security_zone(r) for r in rows]


@router.post("/projects/{project_id}/security-zones", status_code=201)
def post_security_zone(
    project_id: str,
    body: SecurityZoneCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="security_zone"),
):
    with integrity_conflict_guard(db, "Security zone key already exists in project"):
        row = create_security_zone(db, project_id, body)
        audit_action(
            db,
            actor,
            "security_zone.create",
            "security_zone",
            row.id,
            project_id=project_id,
            details={
                "key": row.key,
                "trust_boundary_type": row.trust_boundary_type,
                "isolation_status": row.isolation_status,
            },
        )
        db.commit()
    return serialize_security_zone(row)


@router.put("/projects/{project_id}/security-zones/{zone_id}")
def put_security_zone(
    project_id: str,
    zone_id: str,
    body: SecurityZoneUpdate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="security_zone"),
):
    row = _project_scoped_found(db, SecurityZone, zone_id, project_id)
    update_security_zone(row, body)
    db.flush()
    _resync_project_auto_trust_boundaries(db, project_id)
    audit_action(
        db,
        actor,
        "security_zone.update",
        "security_zone",
        row.id,
        project_id=project_id,
        details={"key": row.key, "isolation_status": row.isolation_status},
    )
    commit(db)
    return serialize_security_zone(row)


@router.delete("/projects/{project_id}/security-zones/{zone_id}", status_code=204)
def delete_security_zone(
    project_id: str,
    zone_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="security_zone"),
):
    row = _project_scoped_found(db, SecurityZone, zone_id, project_id)
    key = row.key
    for m in db.scalars(
        select(ComponentDimensionMembership).where(
            ComponentDimensionMembership.project_id == project_id,
            ComponentDimensionMembership.dimension_kind == "security_zone",
            ComponentDimensionMembership.dimension_id == zone_id,
        )
    ):
        db.delete(m)
    db.delete(row)
    db.flush()
    _resync_project_auto_trust_boundaries(db, project_id)
    audit_action(
        db,
        actor,
        "security_zone.delete",
        "security_zone",
        zone_id,
        project_id=project_id,
        details={"key": key},
    )
    commit(db)
    return Response(status_code=204)


# ================= DOM-03: Dimension Memberships, Platforms & 3-Valued SecurityContext =================


@router.get("/projects/{project_id}/dimension-memberships")
def get_dimension_memberships(
    project_id: str,
    component_uid: str | None = Query(default=None),
    dimension_kind: str | None = Query(default=None),
    dimension_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: Actor = require_project_access("model:read", resource_type="project"),
):
    return list_dimension_memberships(
        db,
        project_id,
        component_uid=component_uid,
        dimension_kind=dimension_kind,
        dimension_id=dimension_id,
    )


@router.post("/projects/{project_id}/dimension-memberships", status_code=201)
def post_dimension_membership(
    project_id: str,
    body: DimensionMembershipCreate,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="dimension_membership"),
):
    with integrity_conflict_guard(db, "Component already assigned to this dimension"):
        row = create_dimension_membership(db, project_id, body)
        if row.dimension_kind == "security_zone":
            _resync_project_auto_trust_boundaries(db, project_id)
        audit_action(
            db,
            actor,
            "dimension_membership.create",
            "dimension_membership",
            row.id,
            project_id=project_id,
            details={
                "component_uid": row.component_uid,
                "dimension_kind": row.dimension_kind,
                "dimension_id": row.dimension_id,
                "assertion_status": row.assertion_status,
            },
        )
        db.commit()
    return serialize_membership(row)


@router.delete("/projects/{project_id}/dimension-memberships/{membership_id}", status_code=204)
def delete_dimension_membership(
    project_id: str,
    membership_id: str,
    db: Session = Depends(get_db),
    actor: Actor = require_project_access("model:write", resource_type="dimension_membership"),
):
    row = _project_scoped_found(db, ComponentDimensionMembership, membership_id, project_id)
    dim_kind = row.dimension_kind
    details = {"component_uid": row.component_uid, "dimension_kind": dim_kind, "dimension_id": row.dimension_id}
    db.delete(row)
    db.flush()
    if dim_kind == "security_zone":
        _resync_project_auto_trust_boundaries(db, project_id)
    audit_action(
        db,
        actor,
        "dimension_membership.delete",
        "dimension_membership",
        membership_id,
        project_id=project_id,
        details=details,
    )
    commit(db)
    return Response(status_code=204)


@router.get("/twins/{twin_id}/platforms")
def get_twin_platforms(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    twin, _project_id = require_twin_permission(db, actor, twin_id, "model:read")
    return list_twin_platforms(db, twin)


@router.get("/twins/{twin_id}/security-context")
def get_twin_security_context(
    twin_id: str,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_current_actor),
):
    twin, _project_id = require_twin_permission(db, actor, twin_id, "security:read")
    return build_twin_security_context(db, twin)
