"""DOM-02: Logical organization service (System, Application, Deployment, DeploymentStage, Application Environment view)."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.domain_model_schemas import (
    ApplicationCreate,
    ApplicationUpdate,
    DeploymentComponentAssignRequest,
    DeploymentCreate,
    DeploymentStageCreate,
    DeploymentStageUpdate,
    DeploymentUpdate,
    SystemCreate,
    SystemUpdate,
)
from app.domain.validation import InvalidModel
from app.persistence.models import (
    Application,
    Deployment,
    DeploymentComponentAssignment,
    DeploymentStage,
    Location,
    ProjectComponentIdentity,
    SecurityZone,
    System,
    utcnow,
)

DEFAULT_DEPLOYMENT_STAGES: tuple[tuple[str, str, int, str], ...] = (
    ("dev", "DEV", 10, "Srodowisko deweloperskie"),
    ("test", "TEST", 20, "Srodowisko testowe"),
    ("integration", "Integration", 30, "Srodowisko integracyjne"),
    ("uat", "UAT", 40, "Testy akceptacyjne uzytkownika"),
    ("staging", "Staging", 50, "Srodowisko przedprodukcyjne"),
    ("prod", "PROD", 60, "Srodowisko produkcyjne"),
    ("dr", "DR", 70, "Disaster Recovery"),
    ("sandbox", "Sandbox", 80, "Srodowisko eksperymentalne"),
)


def serialize_stage(row: DeploymentStage) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "description": row.description,
        "sort_order": row.sort_order,
        "is_default": bool(row.is_default),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_system(row: System) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "name": row.name,
        "description": row.description,
        "owner": row.owner,
        "criticality": row.criticality,
        "metadata": row.metadata_json or {},
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_application(row: Application) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "system_id": row.system_id,
        "name": row.name,
        "description": row.description,
        "owner": row.owner,
        "criticality": row.criticality,
        "metadata": row.metadata_json or {},
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def seed_default_deployment_stages(db: Session, project_id: str) -> list[DeploymentStage]:
    """Idempotently seed standard Deployment Stage dictionary entries for a project."""
    existing = {
        row.key: row
        for row in db.scalars(
            select(DeploymentStage).where(DeploymentStage.project_id == project_id)
        )
    }
    now = utcnow()
    for key, name, order, desc in DEFAULT_DEPLOYMENT_STAGES:
        if key not in existing:
            row = DeploymentStage(
                project_id=project_id,
                key=key,
                name=name,
                description=desc,
                sort_order=order,
                is_default=True,
                created_at=now,
                updated_at=now,
            )
            db.add(row)
            existing[key] = row
    db.flush()
    return sorted(existing.values(), key=lambda r: (r.sort_order, r.key))


def list_deployment_stages(db: Session, project_id: str, *, include_defaults: bool = False) -> list[dict[str, Any]]:
    """Read-only listing of project deployment stages. Never writes to DB on GET (INFRA-194)."""
    rows = list(
        db.scalars(
            select(DeploymentStage)
            .where(DeploymentStage.project_id == project_id)
            .order_by(DeploymentStage.sort_order, DeploymentStage.key)
        )
    )
    if rows or not include_defaults:
        return [serialize_stage(r) for r in rows]
    return [
        {
            "id": None,
            "project_id": project_id,
            "key": key,
            "name": name,
            "description": desc,
            "sort_order": order,
            "is_default": True,
            "created_at": None,
            "updated_at": None,
            "persisted": False,
        }
        for key, name, order, desc in DEFAULT_DEPLOYMENT_STAGES
    ]


def create_deployment_stage(db: Session, project_id: str, body: DeploymentStageCreate) -> DeploymentStage:
    now = utcnow()
    row = DeploymentStage(
        project_id=project_id,
        key=body.key,
        name=body.name,
        description=body.description,
        sort_order=body.sort_order,
        is_default=False,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_deployment_stage(row: DeploymentStage, body: DeploymentStageUpdate) -> DeploymentStage:
    # `key` is immutable per ADR DOM-01; only name, description, sort_order are editable.
    row.name = body.name
    row.description = body.description
    row.sort_order = body.sort_order
    row.updated_at = utcnow()
    return row


def create_system(db: Session, project_id: str, body: SystemCreate) -> System:
    now = utcnow()
    row = System(
        project_id=project_id,
        name=body.name,
        description=body.description,
        owner=body.owner,
        criticality=body.criticality,
        metadata_json=dict(body.metadata),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_system(row: System, body: SystemUpdate) -> System:
    row.name = body.name
    row.description = body.description
    row.owner = body.owner
    row.criticality = body.criticality
    row.metadata_json = dict(body.metadata)
    row.updated_at = utcnow()
    return row


def _require_project_system(db: Session, project_id: str, system_id: str | None) -> System | None:
    if system_id is None:
        return None
    sys_row = db.get(System, system_id)
    if not sys_row or sys_row.project_id != project_id:
        raise InvalidModel(f"System '{system_id}' nie istnieje w projekcie '{project_id}'.")
    return sys_row


def create_application(db: Session, project_id: str, body: ApplicationCreate) -> Application:
    _require_project_system(db, project_id, body.system_id)
    now = utcnow()
    row = Application(
        project_id=project_id,
        system_id=body.system_id,
        name=body.name,
        description=body.description,
        owner=body.owner,
        criticality=body.criticality,
        metadata_json=dict(body.metadata),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_application(db: Session, row: Application, body: ApplicationUpdate) -> Application:
    _require_project_system(db, row.project_id, body.system_id)
    row.system_id = body.system_id
    row.name = body.name
    row.description = body.description
    row.owner = body.owner
    row.criticality = body.criticality
    row.metadata_json = dict(body.metadata)
    row.updated_at = utcnow()
    return row


def _validate_deployment_refs(
    db: Session,
    project_id: str,
    *,
    application_id: str | None = None,
    stage_id: str | None = None,
    location_id: str | None = None,
    security_zone_id: str | None = None,
) -> None:
    if application_id is not None:
        app_row = db.get(Application, application_id)
        if not app_row or app_row.project_id != project_id:
            raise InvalidModel(f"Aplikacja '{application_id}' nie istnieje w projekcie '{project_id}'.")
    if stage_id is not None:
        st_row = db.get(DeploymentStage, stage_id)
        if not st_row or st_row.project_id != project_id:
            raise InvalidModel(f"Etap wdrozenia '{stage_id}' nie istnieje w projekcie '{project_id}'.")
    if location_id is not None:
        loc_row = db.get(Location, location_id)
        if not loc_row or loc_row.project_id != project_id:
            raise InvalidModel(f"Lokalizacja '{location_id}' nie istnieje w projekcie '{project_id}'.")
    if security_zone_id is not None:
        zone_row = db.get(SecurityZone, security_zone_id)
        if not zone_row or zone_row.project_id != project_id:
            raise InvalidModel(f"Strefa bezpieczenstwa '{security_zone_id}' nie istnieje w projekcie '{project_id}'.")


def create_deployment(db: Session, project_id: str, body: DeploymentCreate) -> Deployment:
    _validate_deployment_refs(
        db,
        project_id,
        application_id=body.application_id,
        stage_id=body.stage_id,
        location_id=body.location_id,
        security_zone_id=body.security_zone_id,
    )
    now = utcnow()
    row = Deployment(
        project_id=project_id,
        application_id=body.application_id,
        stage_id=body.stage_id,
        location_id=body.location_id,
        security_zone_id=body.security_zone_id,
        name=body.name,
        description=body.description,
        parameters=dict(body.parameters),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_deployment(db: Session, row: Deployment, body: DeploymentUpdate) -> Deployment:
    _validate_deployment_refs(
        db,
        row.project_id,
        stage_id=body.stage_id,
        location_id=body.location_id,
        security_zone_id=body.security_zone_id,
    )
    if body.stage_id is not None:
        row.stage_id = body.stage_id
    row.name = body.name
    row.location_id = body.location_id
    row.security_zone_id = body.security_zone_id
    row.description = body.description
    row.parameters = dict(body.parameters)
    row.updated_at = utcnow()
    return row


def assign_component_to_deployment(
    db: Session,
    project_id: str,
    deployment: Deployment,
    body: DeploymentComponentAssignRequest,
) -> DeploymentComponentAssignment:
    ident = db.get(ProjectComponentIdentity, body.component_uid)
    if not ident or ident.project_id != project_id:
        raise InvalidModel(
            f"Komponent '{body.component_uid}' nie nalezy do projektu '{project_id}'."
        )
    # Auto-recognize k8s_deployment runtime workload mapping if caller kept default role
    effective_role = body.role
    if ident.type_key == "k8s_deployment" and body.role == "runtime_platform":
        effective_role = "k8s_workload"
    row = DeploymentComponentAssignment(
        project_id=project_id,
        deployment_id=deployment.id,
        component_uid=ident.uid,
        role=effective_role,
        notes=body.notes,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def list_deployments_enriched(
    db: Session,
    project_id: str,
    *,
    application_id: str | None = None,
    stage_key: str | None = None,
) -> list[dict[str, Any]]:
    stages_by_id = {
        s.id: s
        for s in db.scalars(select(DeploymentStage).where(DeploymentStage.project_id == project_id))
    }
    apps_by_id = {
        a.id: a
        for a in db.scalars(select(Application).where(Application.project_id == project_id))
    }
    systems_by_id = {
        s.id: s
        for s in db.scalars(select(System).where(System.project_id == project_id))
    }
    locs_by_id = {
        loc.id: loc
        for loc in db.scalars(select(Location).where(Location.project_id == project_id))
    }
    zones_by_id = {
        z.id: z
        for z in db.scalars(select(SecurityZone).where(SecurityZone.project_id == project_id))
    }
    idents_by_uid = {
        i.uid: i
        for i in db.scalars(
            select(ProjectComponentIdentity).where(ProjectComponentIdentity.project_id == project_id)
        )
    }

    stmt = select(Deployment).where(Deployment.project_id == project_id).order_by(Deployment.name, Deployment.id)
    if application_id:
        stmt = stmt.where(Deployment.application_id == application_id)
    deployments = list(db.scalars(stmt))

    assignments = list(
        db.scalars(
            select(DeploymentComponentAssignment)
            .where(DeploymentComponentAssignment.project_id == project_id)
            .order_by(DeploymentComponentAssignment.created_at)
        )
    )
    assign_by_dep: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in assignments:
        ident = idents_by_uid.get(a.component_uid)
        assign_by_dep[a.deployment_id].append(
            {
                "id": a.id,
                "component_uid": a.component_uid,
                "canonical_key": ident.canonical_key if ident else None,
                "component_name": ident.name if ident else None,
                "type_key": ident.type_key if ident else None,
                "is_shared": bool(ident.is_shared) if ident else False,
                "is_k8s_deployment": bool(ident and ident.type_key == "k8s_deployment"),
                "role": a.role,
                "notes": a.notes,
                "created_at": a.created_at,
            }
        )

    out: list[dict[str, Any]] = []
    for dep in deployments:
        st = stages_by_id.get(dep.stage_id) if dep.stage_id else None
        if stage_key and (not st or st.key != stage_key):
            continue
        app_row = apps_by_id.get(dep.application_id)
        sys_row = systems_by_id.get(app_row.system_id) if (app_row and app_row.system_id) else None
        loc_row = locs_by_id.get(dep.location_id) if dep.location_id else None
        zone_row = zones_by_id.get(dep.security_zone_id) if dep.security_zone_id else None
        dep_assigns = assign_by_dep.get(dep.id, [])
        k8s_refs = [x for x in dep_assigns if x["is_k8s_deployment"] or x["role"] == "k8s_workload"]
        out.append(
            {
                "id": dep.id,
                "project_id": dep.project_id,
                "name": dep.name,
                "description": dep.description,
                "application_id": dep.application_id,
                "application_name": app_row.name if app_row else None,
                "system_id": sys_row.id if sys_row else None,
                "system_name": sys_row.name if sys_row else None,
                "stage_id": dep.stage_id,
                "stage_key": st.key if st else None,
                "stage_name": st.name if st else None,
                "location_id": dep.location_id,
                "location_name": loc_row.name if loc_row else None,
                "security_zone_id": dep.security_zone_id,
                "security_zone_name": zone_row.name if zone_row else None,
                "parameters": dep.parameters or {},
                "component_assignments": dep_assigns,
                "unique_component_uids": sorted({x["component_uid"] for x in dep_assigns}),
                "k8s_workloads": k8s_refs,
                "created_at": dep.created_at,
                "updated_at": dep.updated_at,
            }
        )
    return out


def build_application_environments_view(
    db: Session,
    project_id: str,
    *,
    system_id: str | None = None,
    application_id: str | None = None,
    stage_key: str | None = None,
) -> list[dict[str, Any]]:
    """Logical Application Environment view: groups Deployments by (Application, DeploymentStage) without owning resources."""
    enriched = list_deployments_enriched(
        db, project_id, application_id=application_id, stage_key=stage_key
    )
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for dep in enriched:
        if system_id and dep["system_id"] != system_id:
            continue
        gkey = (dep["application_id"], dep["stage_key"] or "__unresolved__")
        bucket = grouped.get(gkey)
        if bucket is None:
            bucket = {
                "scope_kind": "application_environment",
                "application_id": dep["application_id"],
                "application_name": dep["application_name"],
                "system_id": dep["system_id"],
                "system_name": dep["system_name"],
                "stage_id": dep["stage_id"],
                "stage_key": dep["stage_key"],
                "stage_name": dep["stage_name"],
                "deployments": [],
                "unique_component_uids": set(),
                "locations": set(),
                "security_zones": set(),
            }
            grouped[gkey] = bucket
        bucket["deployments"].append(
            {
                "id": dep["id"],
                "name": dep["name"],
                "location_name": dep["location_name"],
                "security_zone_name": dep["security_zone_name"],
                "component_count": len(dep["unique_component_uids"]),
            }
        )
        bucket["unique_component_uids"].update(dep["unique_component_uids"])
        if dep["location_name"]:
            bucket["locations"].add(dep["location_name"])
        if dep["security_zone_name"]:
            bucket["security_zones"].add(dep["security_zone_name"])

    result: list[dict[str, Any]] = []
    for bucket in grouped.values():
        uids = sorted(bucket["unique_component_uids"])
        result.append(
            {
                "scope_kind": bucket["scope_kind"],
                "application_id": bucket["application_id"],
                "application_name": bucket["application_name"],
                "system_id": bucket["system_id"],
                "system_name": bucket["system_name"],
                "stage_id": bucket["stage_id"],
                "stage_key": bucket["stage_key"],
                "stage_name": bucket["stage_name"],
                "deployment_count": len(bucket["deployments"]),
                "deployments": bucket["deployments"],
                "unique_component_uids": uids,
                "unique_component_count": len(uids),
                "locations": sorted(bucket["locations"]),
                "security_zones": sorted(bucket["security_zones"]),
            }
        )
    return sorted(
        result,
        key=lambda x: ((x["system_name"] or ""), (x["application_name"] or ""), (x["stage_key"] or "")),
    )
