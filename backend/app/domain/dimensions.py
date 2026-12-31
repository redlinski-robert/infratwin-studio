"""DOM-03: Infrastructure Platform profiles, Location, ResourceGroup, SecurityZone, Memberships, and 3-valued SecurityContext (SEC-01)."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.domain_model_schemas import (
    DimensionMembershipCreate,
    LocationCreate,
    LocationUpdate,
    ResourceGroupCreate,
    ResourceGroupUpdate,
    SecurityZoneCreate,
    SecurityZoneUpdate,
)
from app.domain.repository import read_model
from app.domain.schemas import Edge, Model, Node
from app.domain.validation import InvalidModel
from app.persistence.models import (
    ComponentDimensionMembership,
    ComponentType,
    Location,
    ProjectComponentIdentity,
    ResourceGroup,
    SecurityZone,
    TrustBoundary,
    Twin,
    utcnow,
)

# Three-valued security attributes tracked per component and per relationship (SEC-01 + SIM-SEM 3VL)
COMPONENT_BOOL_SECURITY_FIELDS: tuple[str, ...] = (
    "exposed_public",
    "tls_enabled",
    "auth_required",
    "mfa_enabled",
    "encryption_at_rest",
    "waf_protected",
    "audit_logging",
)
COMPONENT_ENUM_SECURITY_FIELDS: tuple[str, ...] = (
    "network_zone",
    "patch_level",
    "data_classification",
    "regulatory_regime",
)
RELATIONSHIP_SECURITY_FIELDS: tuple[str, ...] = (
    "encryption_in_transit",
    "auth_mechanism",
    "data_classification",
    "protocol",
    "port",
    "access_scope",
)

_MANAGED_CLOUD_KEYS = frozenset(
    {
        "aws_rds",
        "aws_s3",
        "aws_eks",
        "aws_lambda",
        "azure_sql",
        "azure_aks",
        "gcp_cloud_sql",
        "gcp_gke",
        "managed_database",
        "object_storage",
        "s3",
        "cdn",
        "serverless_faas",
        "cloud_managed_db",
        "cloud_storage",
    }
)
_HYPERVISOR_KEYS = frozenset({"proxmox", "vmware_esxi", "vmware_workstation", "hyperv", "kvm", "hypervisor"})
_CONTAINER_HOST_KEYS = frozenset({"docker", "docker_host", "docker_compose", "podman", "container_host"})
_KUBERNETES_KEYS = frozenset({"kubernetes", "k8s_cluster", "k8s_node", "openshift", "aws_eks", "azure_aks", "gcp_gke"})
_OS_KEYS = frozenset({"windows_server", "ubuntu", "debian", "almalinux", "linux_server"})
_BARE_METAL_KEYS = frozenset({"physical_server", "bare_metal", "server_basic"})
_CLOUD_IAAS_KEYS = frozenset({"cloud_vm", "cloud_instance", "aws_ec2", "azure_vm", "gcp_compute", "vm", "virtual_machine"})


def classify_infrastructure_platform(
    type_key: str,
    category: str,
    resource_role: str,
    properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Vendor-agnostic Infrastructure Platform classifier over the existing ComponentType catalog."""
    tk = (type_key or "").lower()
    cat = category or ""
    props = properties or {}
    provider = str(props.get("cloud_provider") or props.get("provider") or "").strip()

    if cat == "Blueprint Resource":
        kind = "blueprint_resource"
    elif cat == "Business":
        kind = "business"
    elif tk in _KUBERNETES_KEYS or "k8s" in tk or "kubernetes" in tk:
        kind = "kubernetes"
    elif tk in _MANAGED_CLOUD_KEYS or "managed" in tk or "serverless" in tk or "faas" in tk or "rds" in tk or "s3" in tk:
        kind = "managed_cloud"
    elif tk in _HYPERVISOR_KEYS:
        kind = "hypervisor"
    elif tk in _CONTAINER_HOST_KEYS:
        kind = "container_host"
    elif cat == "Operating system" or tk in _OS_KEYS:
        kind = "operating_system"
    elif tk in _CLOUD_IAAS_KEYS or (provider and cat == "Compute"):
        kind = "cloud_iaas"
    elif tk in _BARE_METAL_KEYS or (cat == "Compute" and resource_role == "provider"):
        kind = "bare_metal"
    elif cat == "Storage":
        kind = "storage_platform"
    elif cat in ("Network", "Security"):
        kind = "network_fabric"
    else:
        kind = "workload"

    is_execution_platform = kind in (
        "bare_metal",
        "hypervisor",
        "operating_system",
        "container_host",
        "kubernetes",
        "cloud_iaas",
        "managed_cloud",
        "storage_platform",
    ) or resource_role == "provider"

    return {
        "platform_kind": kind,
        "is_execution_platform": is_execution_platform,
        "requires_physical_host": kind not in ("managed_cloud", "cloud_iaas", "bare_metal"),
        "provider": provider or ("cloud" if kind in ("managed_cloud", "cloud_iaas") else "on_prem_or_agnostic"),
    }


def serialize_location(row: Location) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "parent_id": row.parent_id,
        "key": row.key,
        "name": row.name,
        "location_kind": row.location_kind,
        "provider": row.provider,
        "description": row.description,
        "metadata": row.metadata_json or {},
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_resource_group(row: ResourceGroup) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "name": row.name,
        "group_kind": row.group_kind,
        "owner": row.owner,
        "description": row.description,
        "metadata": row.metadata_json or {},
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_security_zone(row: SecurityZone) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "zone_kind": row.zone_kind,
        "trust_boundary_type": row.trust_boundary_type,
        "isolation_status": row.isolation_status,
        "isolation_evidence_ref": row.isolation_evidence_ref,
        "description": row.description,
        "metadata": row.metadata_json or {},
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def serialize_membership(row: ComponentDimensionMembership) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "component_uid": row.component_uid,
        "dimension_kind": row.dimension_kind,
        "dimension_id": row.dimension_id,
        "assertion_status": row.assertion_status,
        "source": row.source,
        "created_at": row.created_at,
    }


def _validate_location_parent(
    db: Session,
    project_id: str,
    parent_id: str | None,
    *,
    self_id: str | None = None,
) -> None:
    if parent_id is None:
        return
    if self_id and parent_id == self_id:
        raise InvalidModel("Lokalizacja nie moze byc swoim wlasnym rodzicem.")
    parent = db.get(Location, parent_id)
    if not parent or parent.project_id != project_id:
        raise InvalidModel(f"Nadrzedna lokalizacja '{parent_id}' nie istnieje w projekcie '{project_id}'.")
    # Guard against parent cycles
    seen = {self_id} if self_id else set()
    cur: Location | None = parent
    while cur is not None:
        if cur.id in seen:
            raise InvalidModel("Wykryto cykl w hierarchii lokalizacji (Location.parent_id).")
        seen.add(cur.id)
        cur = db.get(Location, cur.parent_id) if cur.parent_id else None


def create_location(db: Session, project_id: str, body: LocationCreate) -> Location:
    _validate_location_parent(db, project_id, body.parent_id)
    now = utcnow()
    row = Location(
        project_id=project_id,
        parent_id=body.parent_id,
        key=body.key,
        name=body.name,
        location_kind=body.location_kind,
        provider=body.provider,
        description=body.description,
        metadata_json=dict(body.metadata),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_location(db: Session, row: Location, body: LocationUpdate) -> Location:
    _validate_location_parent(db, row.project_id, body.parent_id, self_id=row.id)
    row.parent_id = body.parent_id
    row.name = body.name
    row.location_kind = body.location_kind
    row.provider = body.provider
    row.description = body.description
    row.metadata_json = dict(body.metadata)
    row.updated_at = utcnow()
    return row


def create_resource_group(db: Session, project_id: str, body: ResourceGroupCreate) -> ResourceGroup:
    now = utcnow()
    row = ResourceGroup(
        project_id=project_id,
        name=body.name,
        group_kind=body.group_kind,
        owner=body.owner,
        description=body.description,
        metadata_json=dict(body.metadata),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_resource_group(row: ResourceGroup, body: ResourceGroupUpdate) -> ResourceGroup:
    row.name = body.name
    row.group_kind = body.group_kind
    row.owner = body.owner
    row.description = body.description
    row.metadata_json = dict(body.metadata)
    row.updated_at = utcnow()
    return row


def create_security_zone(db: Session, project_id: str, body: SecurityZoneCreate) -> SecurityZone:
    now = utcnow()
    row = SecurityZone(
        project_id=project_id,
        key=body.key,
        name=body.name,
        zone_kind=body.zone_kind,
        trust_boundary_type=body.trust_boundary_type,
        isolation_status=body.isolation_status,
        isolation_evidence_ref=body.isolation_evidence_ref,
        description=body.description,
        metadata_json=dict(body.metadata),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_security_zone(row: SecurityZone, body: SecurityZoneUpdate) -> SecurityZone:
    row.name = body.name
    row.zone_kind = body.zone_kind
    row.trust_boundary_type = body.trust_boundary_type
    row.isolation_status = body.isolation_status
    row.isolation_evidence_ref = body.isolation_evidence_ref
    row.description = body.description
    row.metadata_json = dict(body.metadata)
    row.updated_at = utcnow()
    return row


def create_dimension_membership(
    db: Session,
    project_id: str,
    body: DimensionMembershipCreate,
) -> ComponentDimensionMembership:
    ident = db.get(ProjectComponentIdentity, body.component_uid)
    if not ident or ident.project_id != project_id:
        raise InvalidModel(
            f"Komponent '{body.component_uid}' nie nalezy do projektu '{project_id}'."
        )
    target_cls = {
        "location": Location,
        "resource_group": ResourceGroup,
        "security_zone": SecurityZone,
    }[body.dimension_kind]
    target = db.get(target_cls, body.dimension_id)
    if not target or target.project_id != project_id:
        raise InvalidModel(
            f"Wymiar {body.dimension_kind} '{body.dimension_id}' nie istnieje w projekcie '{project_id}'."
        )
    row = ComponentDimensionMembership(
        project_id=project_id,
        component_uid=ident.uid,
        dimension_kind=body.dimension_kind,
        dimension_id=body.dimension_id,
        assertion_status=body.assertion_status,
        source=body.source,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def list_dimension_memberships(
    db: Session,
    project_id: str,
    *,
    component_uid: str | None = None,
    dimension_kind: str | None = None,
    dimension_id: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(ComponentDimensionMembership).where(
        ComponentDimensionMembership.project_id == project_id
    )
    if component_uid:
        stmt = stmt.where(ComponentDimensionMembership.component_uid == component_uid)
    if dimension_kind:
        stmt = stmt.where(ComponentDimensionMembership.dimension_kind == dimension_kind)
    if dimension_id:
        stmt = stmt.where(ComponentDimensionMembership.dimension_id == dimension_id)
    rows = list(db.scalars(stmt.order_by(ComponentDimensionMembership.created_at)))
    return [serialize_membership(r) for r in rows]


def list_twin_platforms(db: Session, twin: Twin) -> dict[str, Any]:
    """Derive vendor-agnostic Infrastructure Platform inventory directly from existing Component catalog."""
    model = read_model(db, twin.id)
    types = {
        (ct.key, ct.version): ct
        for ct in db.scalars(select(ComponentType))
    }
    hosted_counts: dict[str, int] = defaultdict(int)
    for rel in model.relationships:
        if rel.type_key == "HOSTED_ON":
            hosted_counts[rel.target] += 1

    memberships = list(
        db.scalars(
            select(ComponentDimensionMembership).where(
                ComponentDimensionMembership.project_id == twin.project_id
            )
        )
    )
    locs_by_id = {
        loc.id: loc
        for loc in db.scalars(select(Location).where(Location.project_id == twin.project_id))
    }
    locs_by_uid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for m in memberships:
        if m.dimension_kind == "location" and m.dimension_id in locs_by_id:
            loc = locs_by_id[m.dimension_id]
            locs_by_uid[m.component_uid].append(
                {"id": loc.id, "key": loc.key, "name": loc.name, "location_kind": loc.location_kind}
            )

    platforms: list[dict[str, Any]] = []
    for node in model.components:
        ct = types.get((node.type_key, node.type_version))
        cat = ct.category if ct else ""
        role = ct.resource_role if ct else "consumer"
        profile = classify_infrastructure_platform(node.type_key, cat, role, node.properties)
        if not profile["is_execution_platform"]:
            continue
        platforms.append(
            {
                "component_id": node.id,
                "component_uid": node.component_uid,
                "name": node.name,
                "type_key": node.type_key,
                "category": cat,
                "resource_role": role,
                "hosted_component_count": hosted_counts.get(node.id, 0),
                "locations": locs_by_uid.get(node.component_uid or "", []),
                **profile,
            }
        )
    return {
        "twin_id": twin.id,
        "project_id": twin.project_id,
        "platform_count": len(platforms),
        "platforms": platforms,
    }


def _bool_3vl_attr(props: dict[str, Any], key: str, *, observed_keys: set[str] | None = None) -> dict[str, Any]:
    """Three-valued boolean attribute: NEVER defaults missing to False."""
    if key not in props or props[key] is None:
        return {"value": None, "state": "unknown", "provenance": "missing"}
    val = props[key]
    if isinstance(val, bool):
        prov = "observed" if (observed_keys and key in observed_keys) else "declared"
        return {"value": val, "state": "true" if val else "false", "provenance": prov}
    return {"value": None, "state": "unknown", "provenance": "missing"}


def _enum_3vl_attr(props: dict[str, Any], key: str, *, observed_keys: set[str] | None = None) -> dict[str, Any]:
    val = props.get(key)
    if val is None or (isinstance(val, str) and not val.strip()):
        return {"value": None, "state": "unknown", "provenance": "missing"}
    prov = "observed" if (observed_keys and key in observed_keys) else "declared"
    if isinstance(val, str) and val.strip().lower() == "unknown":
        return {"value": "unknown", "state": "unknown", "provenance": prov}
    return {"value": val, "state": "known", "provenance": prov}


def evaluate_node_security_context(
    node: Node,
    *,
    zones: list[dict[str, Any]] | None = None,
    resource_groups: list[dict[str, Any]] | None = None,
    locations: list[dict[str, Any]] | None = None,
    trust_boundaries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build 3-valued SecurityContext for a single component without guessing missing fields."""
    props = node.properties or {}
    has_discovery = isinstance(props.get("discovery_source"), dict)
    observed_keys = {"version"} if has_discovery else set()

    attributes: dict[str, dict[str, Any]] = {}
    missing_fields: list[str] = []
    for field in COMPONENT_BOOL_SECURITY_FIELDS:
        entry = _bool_3vl_attr(props, field, observed_keys=observed_keys)
        attributes[field] = entry
        if entry["state"] == "unknown":
            missing_fields.append(field)
    for field in COMPONENT_ENUM_SECURITY_FIELDS:
        entry = _enum_3vl_attr(props, field, observed_keys=observed_keys)
        attributes[field] = entry
        if entry["state"] == "unknown":
            missing_fields.append(field)

    return {
        "component_id": node.id,
        "component_uid": node.component_uid,
        "name": node.name,
        "type_key": node.type_key,
        "attributes": attributes,
        "missing_security_fields": missing_fields,
        "completeness": "complete" if not missing_fields else "incomplete",
        "security_zones": zones or [],
        "trust_boundaries": trust_boundaries or [],
        "locations": locations or [],
        "resource_groups": resource_groups or [],
    }


def evaluate_edge_security_context(edge: Edge) -> dict[str, Any]:
    """Build 3-valued SecurityContext for a typed relationship without guessing missing fields."""
    props = edge.properties or {}
    attributes: dict[str, dict[str, Any]] = {}
    missing_fields: list[str] = []
    for field in RELATIONSHIP_SECURITY_FIELDS:
        entry = _enum_3vl_attr(props, field)
        attributes[field] = entry
        if entry["state"] == "unknown":
            missing_fields.append(field)
    return {
        "relationship_id": edge.id,
        "source": edge.source,
        "target": edge.target,
        "type_key": edge.type_key,
        "attributes": attributes,
        "missing_security_fields": missing_fields,
        "completeness": "complete" if not missing_fields else "incomplete",
    }


def build_twin_security_context(db: Session, twin: Twin, model: Model | None = None) -> dict[str, Any]:
    """Resolve full 3-valued SecurityContext (SEC-01) for a twin, linking SecurityZones and TrustBoundaries."""
    active_model = model if model is not None else read_model(db, twin.id)
    memberships = list(
        db.scalars(
            select(ComponentDimensionMembership).where(
                ComponentDimensionMembership.project_id == twin.project_id
            )
        )
    )
    zones_by_id = {
        z.id: z for z in db.scalars(select(SecurityZone).where(SecurityZone.project_id == twin.project_id))
    }
    groups_by_id = {
        g.id: g for g in db.scalars(select(ResourceGroup).where(ResourceGroup.project_id == twin.project_id))
    }
    locs_by_id = {
        loc.id: loc for loc in db.scalars(select(Location).where(Location.project_id == twin.project_id))
    }
    boundaries = list(
        db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == twin.id).order_by(TrustBoundary.code))
    )
    tb_by_comp: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for tb in boundaries:
        for cid in tb.member_component_ids or []:
            tb_by_comp[cid].append(
                {
                    "id": tb.id,
                    "code": tb.code,
                    "name": tb.name,
                    "boundary_type": tb.boundary_type,
                    "zone_key": tb.zone_key,
                    "auto_derived": bool(tb.auto_derived),
                }
            )

    zones_by_uid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    groups_by_uid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    locs_by_uid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for m in memberships:
        if m.dimension_kind == "security_zone" and m.dimension_id in zones_by_id:
            z = zones_by_id[m.dimension_id]
            zones_by_uid[m.component_uid].append(
                {
                    "id": z.id,
                    "key": z.key,
                    "name": z.name,
                    "zone_kind": z.zone_kind,
                    "trust_boundary_type": z.trust_boundary_type,
                    "isolation_status": z.isolation_status,
                    "isolation_evidence_ref": z.isolation_evidence_ref,
                    "membership_status": m.assertion_status,
                    "source": m.source,
                }
            )
        elif m.dimension_kind == "resource_group" and m.dimension_id in groups_by_id:
            g = groups_by_id[m.dimension_id]
            groups_by_uid[m.component_uid].append(
                {
                    "id": g.id,
                    "name": g.name,
                    "group_kind": g.group_kind,
                    "owner": g.owner,
                }
            )
        elif m.dimension_kind == "location" and m.dimension_id in locs_by_id:
            loc = locs_by_id[m.dimension_id]
            locs_by_uid[m.component_uid].append(
                {
                    "id": loc.id,
                    "key": loc.key,
                    "name": loc.name,
                    "location_kind": loc.location_kind,
                }
            )

    comp_contexts = [
        evaluate_node_security_context(
            node,
            zones=zones_by_uid.get(node.component_uid or "", []),
            resource_groups=groups_by_uid.get(node.component_uid or "", []),
            locations=locs_by_uid.get(node.component_uid or "", []),
            trust_boundaries=tb_by_comp.get(node.id, []),
        )
        for node in active_model.components
    ]
    edge_contexts = [evaluate_edge_security_context(edge) for edge in active_model.relationships]
    unknown_field_counts: dict[str, int] = defaultdict(int)
    for cc in comp_contexts:
        for f in cc["missing_security_fields"]:
            unknown_field_counts[f] += 1

    return {
        "twin_id": twin.id,
        "project_id": twin.project_id,
        "semantics": {
            "missing_value_policy": "three_valued_unknown",
            "isolation_note": (
                "Przypisanie do SecurityZone jest deklaracja modelu; dowody skutecznosci izolacji "
                "sa sledzone niezaleznie przez isolation_status i isolation_evidence_ref."
            ),
            "failure_domain_note": (
                "Czlonkostwo w ResourceGroup i SecurityZone nie implikuje automatycznej propagacji awarii."
            ),
        },
        "components": comp_contexts,
        "relationships": edge_contexts,
        "unknown_fields_summary": dict(sorted(unknown_field_counts.items())),
    }
