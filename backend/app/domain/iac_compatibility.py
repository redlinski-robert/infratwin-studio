"""Deterministic IaC Scope Resolver, Compatibility Matrix, and Semantic Dependency Resolver.

Implements the single backend source of truth for:
- Deployment Scope Resolution (component, group, application, environment, host, vm, compose_project, project)
- Cross-format Compatibility Evaluation (SUPPORTED, CONDITIONALLY_SUPPORTED, UNSUPPORTED,
  INSUFFICIENT_CONFIGURATION, EXTERNAL_DEPENDENCY)
- Semantic Relationship Classification (startup vs application vs network vs auth vs hosting vs backup vs external)
- Startup Dependency Cycle Detection (deterministic DFS)
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.iac_catalog import (
    CONTAINER_IMAGE_REGISTRY,
    TERRAFORM_RESOURCE_CATALOG,
    ComponentClass,
    ComponentClassification,
    CompatibilityStatus,
    DeploymentMode,
    ResolvedImage,
    classify_model_components,
    resolve_component_image,
    validate_cpu_value,
    validate_memory_value,
)
from app.domain.schemas import Edge, Model, Node
from app.domain.semantics.relationship_contracts import (
    RelationshipCategory,
    RelationshipContractError,
    get_relationship_contract,
)
from app.persistence.models import (
    Application,
    ComponentDimensionMembership,
    ComponentType,
    Deployment,
    DeploymentComponentAssignment,
    DeploymentStage,
    ResourceGroup,
)

SUPPORTED_EXPORT_FORMATS: tuple[str, ...] = (
    "docker_compose",
    "kubernetes",
    "terraform",
    "component_config",
)

_NON_DOCKER_SUBNET_HINTS = re.compile(
    r"(?:^|[^a-z0-9])(vlan|dmz|wan|lan|corp|physical|mgmt|management|hypervisor|proxmox|esxi|vpc|onprem)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)

_NON_DOCKER_NETWORK_KINDS = frozenset({"vlan", "physical", "hypervisor", "cloud_vpc", "dmz", "internal"})
_DOCKER_NETWORK_KINDS = frozenset({"docker_bridge", "docker_external", "docker_overlay"})
_NATIVE_PROXY_KEYS = frozenset({"nginx", "proxy_basic", "caddy", "haproxy", "apache_httpd", "traefik", "load_balancer"})


@dataclass(frozen=True)
class ResolvedScope:
    scope_type: str
    scope_id: str | None
    scope_label: str
    selected_ids: tuple[str, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ComponentFormatAssessment:
    component_id: str
    format: str
    status: CompatibilityStatus
    included_in_compatible_only: bool
    reasons: tuple[str, ...] = ()
    missing_requirements: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    resolved_image: ResolvedImage | None = None
    terraform_provider: str | None = None
    terraform_resource_type: str | None = None
    terraform_mode: str | None = None
    kubernetes_kind: str | None = None
    recommended_formats: tuple[str, ...] = ()


@dataclass(frozen=True)
class SemanticDependency:
    edge_id: str
    source_id: str
    source_name: str
    target_id: str
    target_name: str
    target_type_key: str
    target_class: str
    relationship_type: str
    dependency_category: str
    is_runtime_startup: bool
    is_external: bool
    boundary_crossing: bool
    reason: str


@dataclass(frozen=True)
class EvaluationSummary:
    format: str
    scope: ResolvedScope
    classifications: dict[str, ComponentClassification]
    assessments: dict[str, ComponentFormatAssessment]
    matrix: dict[str, dict[str, str]]
    included_ids: tuple[str, ...]
    skipped_ids: tuple[str, ...]
    insufficient_config_ids: tuple[str, ...]
    external_dependencies: tuple[SemanticDependency, ...]
    all_dependencies: tuple[SemanticDependency, ...]
    startup_edges_by_boundary: dict[str, dict[str, list[str]]]
    startup_cycles: tuple[tuple[str, ...], ...] = ()
    boundaries: dict[str, list[str]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 1. Deployment Scope Resolver (batched DB queries, zero N+1)
# ---------------------------------------------------------------------------

def _resolve_db_scoped_uids(
    db: Session | None,
    project_id: str | None,
    scope_type: str,
    scope_id: str | None,
) -> set[str]:
    """Optionally resolve component_uids from logical_org / dimensions tables in O(1) queries."""
    if db is None or not project_id or not scope_id:
        return set()

    if scope_type == "group":
        group = db.scalar(
            select(ResourceGroup).where(
                ResourceGroup.project_id == project_id,
                (ResourceGroup.id == scope_id) | (ResourceGroup.name == scope_id),
            )
        )
        if not group:
            return set()
        return set(
            db.scalars(
                select(ComponentDimensionMembership.component_uid).where(
                    ComponentDimensionMembership.project_id == project_id,
                    ComponentDimensionMembership.dimension_kind == "resource_group",
                    ComponentDimensionMembership.dimension_id == group.id,
                )
            )
        )

    if scope_type == "application":
        app_row = db.scalar(
            select(Application).where(
                Application.project_id == project_id,
                (Application.id == scope_id) | (Application.name == scope_id),
            )
        )
        if not app_row:
            return set()
        dep_ids = list(
            db.scalars(
                select(Deployment.id).where(
                    Deployment.project_id == project_id,
                    Deployment.application_id == app_row.id,
                )
            )
        )
        if not dep_ids:
            return set()
        return set(
            db.scalars(
                select(DeploymentComponentAssignment.component_uid).where(
                    DeploymentComponentAssignment.project_id == project_id,
                    DeploymentComponentAssignment.deployment_id.in_(dep_ids),
                )
            )
        )

    if scope_type == "environment":
        stage = db.scalar(
            select(DeploymentStage).where(
                DeploymentStage.project_id == project_id,
                (DeploymentStage.id == scope_id) | (DeploymentStage.key == scope_id) | (DeploymentStage.name == scope_id),
            )
        )
        if not stage:
            return set()
        dep_ids = list(
            db.scalars(
                select(Deployment.id).where(
                    Deployment.project_id == project_id,
                    Deployment.stage_id == stage.id,
                )
            )
        )
        if not dep_ids:
            return set()
        return set(
            db.scalars(
                select(DeploymentComponentAssignment.component_uid).where(
                    DeploymentComponentAssignment.project_id == project_id,
                    DeploymentComponentAssignment.deployment_id.in_(dep_ids),
                )
            )
        )

    return set()


def _build_incident_edges_by_node(model: Model) -> dict[str, list[Edge]]:
    adj: dict[str, list[Edge]] = defaultdict(list)
    for e in model.relationships:
        adj[e.source].append(e)
        if e.target != e.source:
            adj[e.target].append(e)
    return adj


def _is_docker_network_node(
    node: Node,
    cls: ComponentClassification,
    model: Model,
    classifications: dict[str, ComponentClassification],
    edges_by_node: dict[str, list[Edge]] | None = None,
) -> bool:
    if cls.component_class != ComponentClass.NETWORK:
        return False
    return _subnet_compose_assessment(
        node, cls, model, classifications, edges_by_node=edges_by_node
    ).included_in_compatible_only


def resolve_export_scope(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    classifications: dict[str, ComponentClassification],
    *,
    fmt: str = "docker_compose",
    scope_type: str = "project",
    scope_id: str | None = None,
    component_id: str | None = None,
    component_ids: list[str] | None = None,
    project_id: str | None = None,
    db: Session | None = None,
    edges_by_node: dict[str, list[Edge]] | None = None,
) -> ResolvedScope:
    """Resolve the deterministic set of components in scope, independent of UI view filters."""
    nodes_by_id = {n.id: n for n in model.components}
    if edges_by_node is None:
        edges_by_node = _build_incident_edges_by_node(model)
    warnings: list[str] = []

    eff_scope_type = scope_type
    eff_scope_id = scope_id
    if component_id and scope_type == "project":
        eff_scope_type = "component"
        eff_scope_id = component_id
    elif component_ids and scope_type == "project":
        eff_scope_type = "group"

    if eff_scope_type == "component":
        target = eff_scope_id or component_id
        if not target or target not in nodes_by_id:
            return ResolvedScope("component", target, f"Komponent: {target or 'brak'}", (), (f"Nie znaleziono komponentu '{target}' w modelu.",))
        target_cls = classifications[target]
        selected: list[str] = [target]
        # If exporting a container runtime or K8s cluster node directly in its native format, scope to its hosted workloads
        if fmt == "docker_compose" and target_cls.component_class == ComponentClass.CONTAINER_RUNTIME:
            hosted = [
                n.id
                for n in model.components
                if target in classifications[n.id].host_chain
            ]
            if hosted:
                hosted_set = set(hosted)
                attached = [
                    e.target
                    for e in model.relationships
                    if e.source in hosted_set
                    and e.target in nodes_by_id
                    and (
                        _is_docker_network_node(
                            nodes_by_id[e.target],
                            classifications[e.target],
                            model,
                            classifications,
                            edges_by_node=edges_by_node,
                        )
                        or classifications[e.target].deployment_mode == DeploymentMode.STORAGE_VOLUME
                    )
                ]
                selected = [*hosted, *attached]
        elif fmt == "kubernetes" and target_cls.component_class == ComponentClass.KUBERNETES_CLUSTER:
            hosted = [
                n.id
                for n in model.components
                if target in classifications[n.id].host_chain
            ]
            if hosted:
                selected = hosted
        return ResolvedScope(
            "component",
            target,
            f"Komponent: {nodes_by_id[target].name}",
            tuple(dict.fromkeys(selected)),
            tuple(warnings),
        )

    if eff_scope_type in ("host", "vm"):
        host_node = None
        if eff_scope_id:
            host_node = nodes_by_id.get(eff_scope_id) or next(
                (n for n in model.components if n.name == eff_scope_id), None
            )
        if not host_node:
            return ResolvedScope(
                eff_scope_type,
                eff_scope_id,
                f"Host/VM: {eff_scope_id or 'brak'}",
                (),
                (f"Nie znaleziono hosta/VM '{eff_scope_id}' w modelu.",),
            )
        hosted_ids = [
            n.id
            for n in model.components
            if host_node.id in classifications[n.id].host_chain
        ]
        # Also include container networks/volumes attached to hosted workloads
        hosted_set = set(hosted_ids)
        attached_support: list[str] = []
        for e in model.relationships:
            if e.source in hosted_set and e.target in nodes_by_id:
                t_cls = classifications[e.target]
                if _is_docker_network_node(
                    nodes_by_id[e.target],
                    t_cls,
                    model,
                    classifications,
                    edges_by_node=edges_by_node,
                ) or (
                    t_cls.component_class == ComponentClass.STORAGE and t_cls.deployment_mode == DeploymentMode.STORAGE_VOLUME
                ):
                    attached_support.append(e.target)
        # Include the host itself only when format targets infrastructure provisioning (e.g. Terraform),
        # or keep workloads + attached resources for Compose/K8s so strict mode on a VM exports its containers cleanly
        if fmt == "terraform":
            selected = [host_node.id, *hosted_ids, *attached_support]
        else:
            selected = [*hosted_ids, *attached_support]
        if not selected:
            warnings.append(f"Host/VM '{host_node.name}' nie hostuje żadnych komponentów.")
        return ResolvedScope(
            eff_scope_type,
            host_node.id,
            f"{'VM' if eff_scope_type == 'vm' else 'Host'}: {host_node.name}",
            tuple(dict.fromkeys(selected)),
            tuple(warnings),
        )

    if eff_scope_type == "compose_project":
        if not eff_scope_id:
            return ResolvedScope("compose_project", None, "Projekt Compose: (brak)", (), ("Nie podano nazwy projektu Compose (`scope_id`).",))
        matched = [
            n.id
            for n in model.components
            if (classifications[n.id].deployment_spec.get("compose_project") == eff_scope_id)
            or (classifications[n.id].deployment_boundary_id == f"compose:{eff_scope_id}")
            or (classifications[n.id].deployment_boundary_id == f"host:{eff_scope_id}")
        ]
        matched_set = set(matched)
        support = [
            e.target
            for e in model.relationships
            if e.source in matched_set
            and e.target in nodes_by_id
            and (
                _is_docker_network_node(
                    nodes_by_id[e.target],
                    classifications[e.target],
                    model,
                    classifications,
                    edges_by_node=edges_by_node,
                )
                or classifications[e.target].deployment_mode == DeploymentMode.STORAGE_VOLUME
            )
        ]
        selected = [*matched, *support]
        if not selected:
            warnings.append(f"Brak komponentów przypisanych do projektu Compose '{eff_scope_id}'.")
        return ResolvedScope(
            "compose_project",
            eff_scope_id,
            f"Projekt Compose: {eff_scope_id}",
            tuple(dict.fromkeys(selected)),
            tuple(warnings),
        )

    if eff_scope_type in ("group", "application", "environment"):
        matched_ids: list[str] = []
        if eff_scope_type == "group" and component_ids:
            for cid in component_ids:
                if cid in nodes_by_id:
                    matched_ids.append(cid)
                else:
                    warnings.append(f"Pominięto nieistniejący component_id '{cid}' z zakresu grupy.")
        if not matched_ids and eff_scope_id:
            spec_field = {
                "group": "group_name",
                "application": "application_name",
                "environment": "environment_name",
            }[eff_scope_type]
            for n in model.components:
                if classifications[n.id].deployment_spec.get(spec_field) == eff_scope_id:
                    matched_ids.append(n.id)
            db_uids = _resolve_db_scoped_uids(db, project_id, eff_scope_type, eff_scope_id)
            if db_uids:
                for n in model.components:
                    if n.component_uid and n.component_uid in db_uids:
                        matched_ids.append(n.id)
        if not matched_ids:
            warnings.append(f"Brak komponentów pasujących do zakresu {eff_scope_type}='{eff_scope_id or ''}'.")
        label_prefix = {"group": "Grupa", "application": "Aplikacja", "environment": "Środowisko"}[eff_scope_type]
        return ResolvedScope(
            eff_scope_type,
            eff_scope_id,
            f"{label_prefix}: {eff_scope_id or f'{len(matched_ids)} komponentów'}",
            tuple(dict.fromkeys(matched_ids)),
            tuple(warnings),
        )

    # Default: full project model scope
    selected_all: list[str] = []
    for n in model.components:
        cls = classifications[n.id]
        if cls.is_internal:
            if fmt == "kubernetes" and n.type_key in ("k8s_namespace", "k8s_deployment", "k8s_pod", "k8s_service"):
                selected_all.append(n.id)
            continue
        selected_all.append(n.id)
    return ResolvedScope(
        "project",
        project_id,
        "Cały projekt infrastrukturalny",
        tuple(selected_all),
        tuple(warnings),
    )


# ---------------------------------------------------------------------------
# 2. Compatibility Evaluation Matrix (Backend Single Source of Truth)
# ---------------------------------------------------------------------------

def _validate_container_resource_fields(node: Node, cls: ComponentClassification) -> tuple[list[str], list[str]]:
    """Validate explicit container resource limits/reservations without mixing host/cluster capacity."""
    errors: list[str] = []
    warnings: list[str] = []
    dep_spec = cls.deployment_spec
    props = node.properties or {}

    for block_name in ("resource_limits", "resource_reservations"):
        block = dep_spec.get(block_name)
        if isinstance(block, dict):
            _, cpu_err = validate_cpu_value(block.get("cpus"))
            if cpu_err:
                errors.append(f"{block_name}.cpus: {cpu_err}")
            _, mem_err = validate_memory_value(block.get("memory"))
            if mem_err:
                errors.append(f"{block_name}.memory: {mem_err}")

    if "cpu_cores" in props and props["cpu_cores"] is not None:
        _, cpu_err = validate_cpu_value(props["cpu_cores"])
        if cpu_err:
            errors.append(f"cpu_cores: {cpu_err}")
    if "memory_gb" in props and props["memory_gb"] is not None:
        _, mem_err = validate_memory_value(props["memory_gb"])
        if mem_err:
            errors.append(f"memory_gb: {mem_err}")

    return errors, warnings


def _subnet_compose_assessment(
    node: Node,
    cls: ComponentClassification,
    model: Model,
    classifications: dict[str, ComponentClassification],
    *,
    edges_by_node: dict[str, list[Edge]] | None = None,
) -> ComponentFormatAssessment:
    props = node.properties or {}
    dep_spec = cls.deployment_spec
    net_kind = dep_spec.get("network_kind") or props.get("network_kind")
    external_net = dep_spec.get("external_network")
    if external_net is None:
        external_net = props.get("external_network")

    if node.type_key == "proxmox_network":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=("Sieć SDN hypervisora Proxmox nie może być odwzorowana jako sieć Docker Compose.",),
            recommended_formats=("terraform",),
        )

    if isinstance(net_kind, str) and net_kind in _NON_DOCKER_NETWORK_KINDS:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Sieć '{node.name}' ma rodzaj '{net_kind}' (infrastruktura sieciowa / VLAN / DMZ / VPC), "
                "więc nie jest automatycznie mapowana na sieć Docker bridge.",
            ),
            recommended_formats=("terraform",),
        )

    if external_net is True or (isinstance(net_kind, str) and net_kind in _DOCKER_NETWORK_KINDS):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            reasons=("Skonfigurowana sieć kontenerowa Docker Compose.",),
            recommended_formats=("docker_compose", "terraform"),
        )

    # Unspecified network_kind: inspect naming/description and connected endpoints (O(deg(node)) via edges_by_node)
    text_blob = f"{node.name} {props.get('description', '')}"
    incident = edges_by_node.get(node.id, []) if edges_by_node is not None else model.relationships
    connected_targets = [
        classifications[e.source if e.target == node.id else e.target]
        for e in incident
        if (e.target == node.id and e.source in classifications)
        or (e.source == node.id and e.target in classifications)
    ]
    connected_to_container = any(
        c.container_capable and c.deployment_mode in (DeploymentMode.CONTAINER, DeploymentMode.UNSPECIFIED)
        for c in connected_targets
    )
    connected_to_non_container_infra = any(
        not c.container_capable
        and c.component_class
        in (
            ComponentClass.PHYSICAL_SERVER,
            ComponentClass.HYPERVISOR,
            ComponentClass.HYPERVISOR_CLUSTER,
            ComponentClass.VIRTUAL_MACHINE,
            ComponentClass.FIREWALL,
            ComponentClass.NETWORK_APPLIANCE,
            ComponentClass.IDENTITY_SERVICE,
            ComponentClass.BACKUP_SERVICE,
        )
        for c in connected_targets
    )

    if _NON_DOCKER_SUBNET_HINTS.search(text_blob) or (connected_to_non_container_infra and not connected_to_container):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Sieć '{node.name}' reprezentuje segment infrastruktury (LAN/VLAN/DMZ/hypervisor), a nie sieć Docker bridge. "
                "Ustaw `network_kind: docker_bridge` lub `external_network: true`, jeśli ma zostać użyta w Compose.",
            ),
            recommended_formats=("terraform",),
        )

    if connected_to_container:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.CONDITIONALLY_SUPPORTED,
            included_in_compatible_only=True,
            assumptions=(
                f"Sieć '{node.name}' nie ma jawnego `network_kind`; odwzorowano ją warunkowo jako sieć Docker bridge na podstawie podłączonych usług kontenerowych.",
            ),
            recommended_formats=("docker_compose", "terraform"),
        )

    return ComponentFormatAssessment(
        component_id=node.id,
        format="docker_compose",
        status=CompatibilityStatus.UNSUPPORTED,
        included_in_compatible_only=False,
        reasons=(
            f"Sieć '{node.name}' nie jest powiązana z żadnym kontenerem w zakresie Compose i nie ma ustawionego `network_kind: docker_bridge`.",
        ),
        recommended_formats=("terraform",),
    )


def evaluate_component_for_compose(
    node: Node,
    cls: ComponentClassification,
    model: Model,
    classifications: dict[str, ComponentClassification],
    *,
    edges_by_node: dict[str, list[Edge]] | None = None,
) -> ComponentFormatAssessment:
    # 1. Networks
    if cls.component_class == ComponentClass.NETWORK:
        return _subnet_compose_assessment(node, cls, model, classifications, edges_by_node=edges_by_node)

    # 2. Docker named volumes
    if cls.component_class == ComponentClass.STORAGE and cls.deployment_mode == DeploymentMode.STORAGE_VOLUME:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            reasons=("Wolumen trwały Docker Compose (`volumes:`).",),
            recommended_formats=("docker_compose", "terraform"),
        )

    # 3. Structural / non-containerizable infrastructure classes
    non_compose_reasons: dict[ComponentClass, tuple[str, tuple[str, ...]]] = {
        ComponentClass.BUSINESS_PROCESS: (
            "Proces biznesowy jest bytem logicznym i nie podlega wdrożeniu w Docker Compose.",
            (),
        ),
        ComponentClass.ENDPOINT_OT: (
            "Urządzenie końcowe / OT nie może być wdrożone jako usługa Docker Compose.",
            (),
        ),
        ComponentClass.BLUEPRINT_RESOURCE: (
            "Zasób wewnętrzny (blueprint resource) nie jest samodzielnym kontenerem Compose — konfiguruj go w obrębie komponentu nadrzędnego.",
            ("component_config", "kubernetes"),
        ),
        ComponentClass.PHYSICAL_SERVER: (
            "Serwer fizyczny (bare metal) jest warstwą sprzętową, nie usługą Docker Compose.",
            (),
        ),
        ComponentClass.HYPERVISOR: (
            f"Hypervisor ({cls.product_label}) zarządza maszynami wirtualnymi i nie może zostać wdrożony jako kontener Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.HYPERVISOR_CLUSTER: (
            f"Klaster hypervisorów ({cls.product_label}) stanowi infrastrukturę wirtualizacji i nie może być reprezentowany jako kontener Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.VIRTUAL_MACHINE: (
            f"Maszyna wirtualna / kontener systemowy ({cls.product_label}) wymaga hypervisora lub chmury IaaS, nie Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.OPERATING_SYSTEM: (
            f"System operacyjny ({cls.product_label}) jest środowiskiem hostującym, nie usługą Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.CONTAINER_RUNTIME: (
            f"Środowisko uruchomieniowe ({cls.product_label}) stanowi hosta docelowego dla projektu Compose, a nie usługę w sekcji `services:`.",
            ("terraform",),
        ),
        ComponentClass.KUBERNETES_CLUSTER: (
            f"Klaster Kubernetes ({cls.product_label}) jest platformą orkiestracji, nie kontenerem Docker Compose.",
            ("kubernetes", "terraform"),
        ),
        ComponentClass.FIREWALL: (
            f"Zapora sieciowa / appliance ({cls.product_label}) wymaga dedykowanego sprzętu lub hypervisora i nie może być wdrożona jako kontener Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.NETWORK_APPLIANCE: (
            f"Urządzenie sieciowe / appliance ({cls.product_label}) nie jest przeznaczone do wdrożenia w Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.BACKUP_SERVICE: (
            f"System kopii zapasowych ({cls.product_label}) nie jest obsługiwany jako kontener w Docker Compose.",
            ("terraform",),
        ),
        ComponentClass.EXTERNAL_SERVICE: (
            f"Usługa zewnętrzna ({cls.product_label}) znajduje się poza środowiskiem Compose i może występować wyłącznie jako zależność zewnętrzna.",
            ("terraform",),
        ),
        ComponentClass.MANAGED_CLOUD_SERVICE: (
            f"Zarządzana usługa chmurowa ({cls.product_label}) nie jest uruchamiana lokalnie jako kontener Docker Compose.",
            ("terraform",),
        ),
    }
    if cls.component_class in non_compose_reasons:
        reason, recs = non_compose_reasons[cls.component_class]
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(reason,),
            recommended_formats=recs,
        )

    # 4. Non-containerizable products (e.g. Active Directory DS, Microsoft Exchange, SAP ERP, Ceph, NAS)
    if not cls.container_capable:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Produkt '{cls.product_label}' ({cls.type_key}) wymaga dedykowanego systemu operacyjnego lub środowiska nieobsługiwanego przez Docker Compose.",
            ),
            recommended_formats=("terraform",),
        )

    # 5. Deployment mode separation (e.g., PostgreSQL as OS service / VM / Managed Cloud vs Container)
    if cls.deployment_mode in (
        DeploymentMode.OS_SERVICE,
        DeploymentMode.VM_WORKLOAD,
        DeploymentMode.BARE_METAL,
        DeploymentMode.APPLIANCE,
        DeploymentMode.VIRTUAL_APPLIANCE,
    ):
        host_note = f" (host: {cls.host_name})" if cls.host_name else ""
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' ({cls.product_label}) jest wdrożony w trybie '{cls.deployment_mode.value}'{host_note}, "
                "a nie jako kontener. Ustaw `deployment_mode: container` lub przypnij hosta Docker, aby generować usługę Compose.",
            ),
            recommended_formats=("terraform", "component_config"),
        )

    if cls.deployment_mode == DeploymentMode.KUBERNETES_WORKLOAD:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' jest przypisany do środowiska Kubernetes (`kubernetes_workload`), a nie Docker Compose.",
            ),
            recommended_formats=("kubernetes", "terraform"),
        )

    if cls.deployment_mode in (DeploymentMode.MANAGED_CLOUD, DeploymentMode.EXTERNAL_SERVICE):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' działa jako '{cls.deployment_mode.value}' i nie jest wdrażany jako lokalny kontener Compose.",
            ),
            recommended_formats=("terraform",),
        )

    # 6. Validate image reference & resource units
    resolved_img = resolve_component_image(cls, node)
    res_errors, res_warnings = _validate_container_resource_fields(node, cls)
    missing: list[str] = []
    reasons: list[str] = []
    if not resolved_img.valid:
        reasons.extend(resolved_img.errors)
        if cls.custom_app_workload:
            missing.append("deployment_spec.container_image lub deployment_spec.build_context")
        elif cls.type_key not in CONTAINER_IMAGE_REGISTRY:
            missing.append("deployment_spec.container_image (z przypiętym tagiem)")
        else:
            missing.append("version (poprawny tag OCI bez spacji i bez ':latest') lub deployment_spec.container_image")
    if res_errors:
        reasons.extend(res_errors)
        missing.append("poprawne jednostki CPU/RAM")

    if reasons:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            reasons=tuple(reasons),
            missing_requirements=tuple(missing),
            warnings=tuple(res_warnings) + resolved_img.warnings,
            resolved_image=resolved_img,
            recommended_formats=("docker_compose", "kubernetes"),
        )

    # 7. SUPPORTED (explicit container or hosted on Docker/Podman) vs CONDITIONALLY_SUPPORTED (unspecified deployment mode)
    if cls.deployment_mode == DeploymentMode.CONTAINER:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="docker_compose",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            reasons=("Komponent kontenerowy z poprawnie zweryfikowaną składnią obrazu i parametrów.",),
            warnings=tuple(res_warnings) + resolved_img.warnings,
            resolved_image=resolved_img,
            recommended_formats=("docker_compose", "kubernetes", "terraform"),
        )

    host_hint = f" na hoście '{cls.host_name}'" if cls.host_name else ""
    return ComponentFormatAssessment(
        component_id=node.id,
        format="docker_compose",
        status=CompatibilityStatus.CONDITIONALLY_SUPPORTED,
        included_in_compatible_only=True,
        reasons=(f"Produkt '{cls.product_label}' obsługuje wdrożenie kontenerowe, lecz sposób wdrożenia nie został jawnie zadeklarowany.",),
        assumptions=(
            f"Dla '{node.name}' ({cls.type_key}) brak jawnego `deployment_mode` ani hosta Docker{host_hint}; "
            "wygenerowano usługę Compose przy założeniu wdrożenia kontenerowego.",
        ),
        warnings=tuple(res_warnings) + resolved_img.warnings,
        resolved_image=resolved_img,
        recommended_formats=("docker_compose", "kubernetes", "terraform"),
    )


def evaluate_component_for_kubernetes(
    node: Node,
    cls: ComponentClassification,
) -> ComponentFormatAssessment:
    props = node.properties or {}
    dep_spec = cls.deployment_spec

    # First-class K8s internal resources
    if cls.type_key == "k8s_namespace":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            kubernetes_kind="Namespace",
            recommended_formats=("kubernetes",),
        )
    if cls.type_key == "k8s_service":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            kubernetes_kind="Ingress" if props.get("service_type") == "Ingress" else "Service",
            recommended_formats=("kubernetes",),
        )

    # ExternalName service if explicitly requested or external_service with external_host
    if dep_spec.get("kubernetes_kind") == "ExternalName" or (
        cls.deployment_mode == DeploymentMode.EXTERNAL_SERVICE
        and (dep_spec.get("external_host") or dep_spec.get("external_endpoint"))
    ):
        ext_host = dep_spec.get("external_host") or dep_spec.get("external_endpoint")
        if ext_host:
            return ComponentFormatAssessment(
                component_id=node.id,
                format="kubernetes",
                status=CompatibilityStatus.SUPPORTED,
                included_in_compatible_only=True,
                kubernetes_kind="ExternalName",
                recommended_formats=("kubernetes",),
            )
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            reasons=("Service typu ExternalName wymaga podania `deployment_spec.external_host`.",),
            missing_requirements=("deployment_spec.external_host",),
            kubernetes_kind="ExternalName",
        )

    if cls.component_class in (
        ComponentClass.BUSINESS_PROCESS,
        ComponentClass.ENDPOINT_OT,
        ComponentClass.PHYSICAL_SERVER,
        ComponentClass.HYPERVISOR,
        ComponentClass.HYPERVISOR_CLUSTER,
        ComponentClass.VIRTUAL_MACHINE,
        ComponentClass.OPERATING_SYSTEM,
        ComponentClass.CONTAINER_RUNTIME,
        ComponentClass.KUBERNETES_CLUSTER,
        ComponentClass.FIREWALL,
        ComponentClass.NETWORK_APPLIANCE,
        ComponentClass.NETWORK,
        ComponentClass.BACKUP_SERVICE,
        ComponentClass.EXTERNAL_SERVICE,
        ComponentClass.MANAGED_CLOUD_SERVICE,
    ) or (cls.component_class == ComponentClass.BLUEPRINT_RESOURCE and cls.type_key not in ("k8s_deployment", "k8s_pod")):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' ({cls.component_class.value}) nie jest workloadem Kubernetes "
                "(generator nie mapuje infrastruktury fizycznej, VM, appliance ani usług zewnętrznych na Deployment).",
            ),
            recommended_formats=("terraform",) if cls.component_class not in (ComponentClass.BUSINESS_PROCESS, ComponentClass.ENDPOINT_OT) else (),
        )

    if not cls.container_capable:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(f"Produkt '{cls.product_label}' ({cls.type_key}) nie jest obsługiwany jako kontener Kubernetes.",),
            recommended_formats=("terraform",),
        )

    if cls.deployment_mode in (
        DeploymentMode.OS_SERVICE,
        DeploymentMode.VM_WORKLOAD,
        DeploymentMode.BARE_METAL,
        DeploymentMode.APPLIANCE,
        DeploymentMode.VIRTUAL_APPLIANCE,
        DeploymentMode.MANAGED_CLOUD,
        DeploymentMode.EXTERNAL_SERVICE,
    ):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' działa w trybie '{cls.deployment_mode.value}', nie jako workload Kubernetes.",
            ),
            recommended_formats=("terraform", "component_config"),
        )

    resolved_img = resolve_component_image(cls, node)
    res_errors, res_warnings = _validate_container_resource_fields(node, cls)
    if not resolved_img.valid or res_errors:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            reasons=tuple([*resolved_img.errors, *res_errors]),
            missing_requirements=("poprawny obraz kontenera z przypiętym tagiem / poprawne jednostki zasobów",),
            warnings=tuple(res_warnings) + resolved_img.warnings,
            resolved_image=resolved_img,
        )

    spec = CONTAINER_IMAGE_REGISTRY.get(cls.type_key)
    k8s_kind = dep_spec.get("kubernetes_kind") or props.get("workload_kind")
    if not k8s_kind:
        if (spec and spec.stateful) or cls.component_class in (
            ComponentClass.DATABASE,
            ComponentClass.MESSAGING,
            ComponentClass.STORAGE,
            ComponentClass.CACHE,
        ):
            k8s_kind = "StatefulSet"
        else:
            k8s_kind = "Deployment"

    if cls.deployment_mode == DeploymentMode.KUBERNETES_WORKLOAD:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="kubernetes",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            kubernetes_kind=k8s_kind,
            warnings=tuple(res_warnings) + resolved_img.warnings,
            resolved_image=resolved_img,
            recommended_formats=("kubernetes", "terraform"),
        )

    return ComponentFormatAssessment(
        component_id=node.id,
        format="kubernetes",
        status=CompatibilityStatus.CONDITIONALLY_SUPPORTED,
        included_in_compatible_only=True,
        kubernetes_kind=k8s_kind,
        assumptions=(
            f"Komponent '{node.name}' ma tryb '{cls.deployment_mode.value}'; wygenerowano manifest Kubernetes ({k8s_kind}) warunkowo.",
        ),
        warnings=tuple(res_warnings) + resolved_img.warnings,
        resolved_image=resolved_img,
        recommended_formats=("kubernetes", "docker_compose"),
    )


def evaluate_component_for_terraform(
    node: Node,
    cls: ComponentClassification,
    model: Model,
    classifications: dict[str, ComponentClassification],
    *,
    edges_by_node: dict[str, list[Edge]] | None = None,
) -> ComponentFormatAssessment:
    props = node.properties or {}
    dep_spec = cls.deployment_spec
    tf_mode = dep_spec.get("terraform_mode") or "resource"
    explicit_provider = dep_spec.get("terraform_provider") or props.get("cloud_provider")
    explicit_res_type = dep_spec.get("terraform_resource_type")

    # 1. Explicit external / module / data overrides
    if tf_mode == "external":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.EXTERNAL_DEPENDENCY,
            included_in_compatible_only=False,
            terraform_mode="external",
            reasons=("Komponent oznaczony jawnie jako zewnętrzna zależność poza zarządzaniem Terraform.",),
        )

    if tf_mode == "module":
        mod_src = dep_spec.get("terraform_module_source")
        if mod_src:
            return ComponentFormatAssessment(
                component_id=node.id,
                format="terraform",
                status=CompatibilityStatus.SUPPORTED,
                included_in_compatible_only=True,
                terraform_provider=str(explicit_provider) if explicit_provider else None,
                terraform_mode="module",
                reasons=(f"Wywołanie modułu Terraform: {mod_src}.",),
            )
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            terraform_mode="module",
            reasons=("Tryb `terraform_mode: module` wymaga podania `deployment_spec.terraform_module_source`.",),
            missing_requirements=("deployment_spec.terraform_module_source",),
        )

    if tf_mode == "data":
        if explicit_res_type:
            return ComponentFormatAssessment(
                component_id=node.id,
                format="terraform",
                status=CompatibilityStatus.SUPPORTED,
                included_in_compatible_only=True,
                terraform_provider=str(explicit_provider) if explicit_provider else None,
                terraform_resource_type=str(explicit_res_type),
                terraform_mode="data",
                reasons=(f"Źródło danych Terraform (`data \"{explicit_res_type}\"`).",),
            )
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            terraform_mode="data",
            reasons=("Tryb `terraform_mode: data` wymaga podania `deployment_spec.terraform_resource_type`.",),
            missing_requirements=("deployment_spec.terraform_resource_type",),
        )

    # 2. Non-Terraform classes
    if cls.component_class in (
        ComponentClass.BUSINESS_PROCESS,
        ComponentClass.ENDPOINT_OT,
        ComponentClass.BLUEPRINT_RESOURCE,
        ComponentClass.PHYSICAL_SERVER,
        ComponentClass.OPERATING_SYSTEM,
        ComponentClass.CONTAINER_RUNTIME,
        ComponentClass.KUBERNETES_CLUSTER,
    ):
        if cls.type_key != "managed_k8s":
            return ComponentFormatAssessment(
                component_id=node.id,
                format="terraform",
                status=CompatibilityStatus.UNSUPPORTED,
                included_in_compatible_only=False,
                reasons=(
                    f"Komponent '{node.name}' ({cls.component_class.value}) nie posiada bezpośredniego zasobu provisioningowego w wbudowanych adapterach Terraform.",
                ),
            )

    if cls.component_class in (ComponentClass.HYPERVISOR, ComponentClass.HYPERVISOR_CLUSTER):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Klaster / host hypervisora ({cls.product_label}) stanowi dostawcę (provider target) dla Terraform, "
                "a nie zasób tworzony jako kontener. Użyj `terraform_mode: data` lub konfiguruj zasoby VM na tym klastrze.",
            ),
        )

    # 3. Docker named volumes
    if cls.component_class == ComponentClass.STORAGE and cls.deployment_mode == DeploymentMode.STORAGE_VOLUME:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            terraform_provider="docker",
            terraform_resource_type="docker_volume",
            terraform_mode="resource",
            reasons=("Wolumen Docker (`docker_volume`).",),
        )

    # 4. Networks (subnet)
    if cls.type_key == "subnet":
        net_kind = dep_spec.get("network_kind") or props.get("network_kind")
        if explicit_provider == "aws" or net_kind == "cloud_vpc":
            if not props.get("cidr"):
                return ComponentFormatAssessment(
                    component_id=node.id,
                    format="terraform",
                    status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
                    included_in_compatible_only=False,
                    terraform_provider="aws",
                    terraform_resource_type="aws_subnet",
                    terraform_mode="resource",
                    reasons=("Zasób `aws_subnet` wymaga podania `cidr`.",),
                    missing_requirements=("cidr",),
                )
            return ComponentFormatAssessment(
                component_id=node.id,
                format="terraform",
                status=CompatibilityStatus.SUPPORTED,
                included_in_compatible_only=True,
                terraform_provider="aws",
                terraform_resource_type="aws_subnet",
                terraform_mode="resource",
            )
        # Docker Compose network -> docker_network
        compose_eval = _subnet_compose_assessment(
            node, cls, model, classifications, edges_by_node=edges_by_node
        )
        if compose_eval.included_in_compatible_only:
            return ComponentFormatAssessment(
                component_id=node.id,
                format="terraform",
                status=compose_eval.status,
                included_in_compatible_only=True,
                terraform_provider="docker",
                terraform_resource_type="docker_network",
                terraform_mode="resource",
                assumptions=compose_eval.assumptions,
            )
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Sieć '{node.name}' nie ma określonego docelowego providera Terraform (np. `terraform_provider: aws` lub `network_kind: docker_bridge`).",
            ),
        )

    # 5. Catalog Terraform infrastructure / cloud / hypervisor adapters
    adapter = TERRAFORM_RESOURCE_CATALOG.get(cls.type_key)
    if adapter is not None:
        host_is_proxmox = any(
            classifications[hid].type_key == "proxmox"
            for hid in cls.host_chain
            if hid in classifications
        )
        provider_matched = (
            (explicit_provider and str(explicit_provider).lower() == adapter.provider)
            or (adapter.provider == "proxmox" and host_is_proxmox)
            or (not adapter.requires_explicit_provider)
        )
        if not provider_matched:
            return ComponentFormatAssessment(
                component_id=node.id,
                format="terraform",
                status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
                included_in_compatible_only=False,
                reasons=(adapter.conditional_reason,),
                missing_requirements=(f"deployment_spec.terraform_provider='{adapter.provider}'",),
            )
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.CONDITIONALLY_SUPPORTED,
            included_in_compatible_only=True,
            terraform_provider=adapter.provider,
            terraform_resource_type=adapter.resource_type,
            terraform_mode="resource",
            assumptions=(adapter.conditional_reason,),
        )

    # 5b. Managed cloud databases (e.g. PostgreSQL/MySQL deployed as managed_cloud -> AWS RDS)
    if cls.deployment_mode == DeploymentMode.MANAGED_CLOUD and cls.type_key in (
        "postgresql",
        "mysql",
        "mariadb",
        "database_basic",
    ):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.CONDITIONALLY_SUPPORTED,
            included_in_compatible_only=True,
            terraform_provider="aws",
            terraform_resource_type="aws_db_instance",
            terraform_mode="resource",
            assumptions=(
                f"Baza danych '{node.name}' ({cls.type_key}) w trybie `managed_cloud` została odwzorowana jako `aws_db_instance` (provider hashicorp/aws).",
            ),
        )

    # 6. Non-containerizable Windows/enterprise/appliance components without a provider adapter
    if not cls.container_capable:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Produkt '{cls.product_label}' ({cls.type_key}) nie ma natywnego adaptera zasobów w Terraform "
                "(wymaga zarządzania konfiguracją systemu/urządzenia lub jawnego `terraform_mode: module/data`).",
            ),
        )

    # 7. Container-capable workloads -> Terraform docker provider ONLY when containerized or unspecified
    if cls.deployment_mode == DeploymentMode.KUBERNETES_WORKLOAD and explicit_provider != "docker":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' jest workloadem Kubernetes (`kubernetes_workload`) — nie powinien być mapowany na lokalny `docker_container` w Terraform. "
                "Wygeneruj manifesty Kubernetes YAML lub użyj jawnego `terraform_mode: module`.",
            ),
            recommended_formats=("kubernetes",),
        )

    if cls.deployment_mode in (
        DeploymentMode.OS_SERVICE,
        DeploymentMode.VM_WORKLOAD,
        DeploymentMode.BARE_METAL,
        DeploymentMode.APPLIANCE,
        DeploymentMode.VIRTUAL_APPLIANCE,
    ):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.UNSUPPORTED,
            included_in_compatible_only=False,
            reasons=(
                f"Komponent '{node.name}' działa jako '{cls.deployment_mode.value}' — Terraform nie powinien reprezentować go jako `docker_container`. "
                "Skonfiguruj `terraform_mode: module` lub użyj zarządzania konfiguracją OS.",
            ),
        )

    resolved_img = resolve_component_image(cls, node)
    if not resolved_img.valid:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            terraform_provider="docker",
            terraform_resource_type="docker_container",
            terraform_mode="resource",
            reasons=resolved_img.errors,
            missing_requirements=("poprawny obraz kontenera (`deployment_spec.container_image` lub poprawna `version`)",),
            resolved_image=resolved_img,
        )
    if not resolved_img.reference:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.INSUFFICIENT_CONFIGURATION,
            included_in_compatible_only=False,
            terraform_provider="docker",
            terraform_resource_type="docker_container",
            terraform_mode="resource",
            reasons=(
                f"Komponent '{node.name}' definiuje wyłącznie `build_context` bez gotowego obrazu OCI — zasób Terraform `docker_container` wymaga `deployment_spec.container_image` lub `version`.",
            ),
            missing_requirements=("gotowy obraz kontenera (`deployment_spec.container_image` lub `version`)",),
            resolved_image=resolved_img,
        )

    if cls.deployment_mode == DeploymentMode.CONTAINER or explicit_provider == "docker":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="terraform",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            terraform_provider="docker",
            terraform_resource_type="docker_container",
            terraform_mode="resource",
            warnings=resolved_img.warnings,
            resolved_image=resolved_img,
        )

    return ComponentFormatAssessment(
        component_id=node.id,
        format="terraform",
        status=CompatibilityStatus.CONDITIONALLY_SUPPORTED,
        included_in_compatible_only=True,
        terraform_provider="docker",
        terraform_resource_type="docker_container",
        terraform_mode="resource",
        assumptions=(
            f"Dla '{node.name}' założono provider `kreuzwerker/docker` (`docker_container`) z powodu braku jawnego providera Terraform.",
        ),
        warnings=resolved_img.warnings,
        resolved_image=resolved_img,
    )


def evaluate_component_for_native_config(
    node: Node,
    cls: ComponentClassification,
) -> ComponentFormatAssessment:
    if cls.type_key in ("rabbitmq", "queue_basic"):
        return ComponentFormatAssessment(
            component_id=node.id,
            format="component_config",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            reasons=("Natywny eksport RabbitMQ definitions.json.",),
        )
    if cls.category == "Database" or cls.type_key == "database_basic":
        return ComponentFormatAssessment(
            component_id=node.id,
            format="component_config",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            reasons=("Natywny eksport SQL bootstrap (init.sql).",),
        )
    if cls.type_key in _NATIVE_PROXY_KEYS:
        return ComponentFormatAssessment(
            component_id=node.id,
            format="component_config",
            status=CompatibilityStatus.SUPPORTED,
            included_in_compatible_only=True,
            reasons=("Natywna konfiguracja reverse proxy (.conf).",),
        )
    return ComponentFormatAssessment(
        component_id=node.id,
        format="component_config",
        status=CompatibilityStatus.UNSUPPORTED,
        included_in_compatible_only=False,
        reasons=(f"Brak dedykowanego generatora natywnej konfiguracji dla '{cls.product_label}' ({cls.type_key}).",),
    )


# ---------------------------------------------------------------------------
# 3. Semantic Dependency Classification & Cycle Detection
# ---------------------------------------------------------------------------

def _classify_dependency_edge(
    edge: Edge,
    src_cls: ComponentClassification,
    tgt_cls: ComponentClassification,
    *,
    target_included: bool,
    same_boundary: bool,
) -> SemanticDependency:
    try:
        contract = get_relationship_contract(edge.type_key)
        cat = contract.category
        canonical_key = contract.key
    except RelationshipContractError:
        cat = RelationshipCategory.FUNCTIONAL
        canonical_key = edge.type_key

    boundary_crossing = not same_boundary
    is_external = not target_included or boundary_crossing

    if canonical_key in ("POWERED_BY", "COOLED_BY") or tgt_cls.component_class in (
        ComponentClass.PHYSICAL_SERVER,
        ComponentClass.HYPERVISOR,
        ComponentClass.HYPERVISOR_CLUSTER,
    ):
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="physical_infrastructure" if canonical_key in ("POWERED_BY", "COOLED_BY") else "hosting",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Relacja infrastruktury fizycznej / hostowania (nie stanowi `depends_on` w Compose).",
        )

    if canonical_key in ("HOSTED_ON", "DEPLOYED_ON", "CONTAINS", "LOCATED_IN"):
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="hosting",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Relacja hostowania / zawierania (wyznacza granicę wdrożenia, a nie `depends_on`).",
        )

    if canonical_key in ("PART_OF", "REPLICATES_TO", "FAILOVER_TO", "SHARES_RESOURCE_WITH"):
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="cluster_membership",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Relacja klastrowa / replikacji / failover (nie jest prostą zależnością startową `depends_on`).",
        )

    if canonical_key == "BACKED_UP_BY" or tgt_cls.component_class == ComponentClass.BACKUP_SERVICE:
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="backup",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Zależność od systemu backupowego (nie blokuje startu usługi i nie trafia do `depends_on`).",
        )

    if canonical_key in ("MONITORED_BY", "MANAGED_BY", "PROTECTED_BY"):
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="monitoring_management",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Relacja monitoringu / zarządzania / kontroli bezpieczeństwa (nie stanowi `depends_on`).",
        )

    if canonical_key in ("BELONGS_TO_ZONE",) or tgt_cls.component_class in (
        ComponentClass.NETWORK,
        ComponentClass.FIREWALL,
        ComponentClass.NETWORK_APPLIANCE,
    ):
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="network",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Zależność sieciowa / strefowa (odwzorowywana przez `networks:` lub raport zewnętrzny, nigdy `depends_on`).",
        )

    if canonical_key == "AUTHENTICATES_VIA" or tgt_cls.component_class == ComponentClass.IDENTITY_SERVICE:
        fail_closed = (edge.properties or {}).get("fail_closed")
        is_startup = (
            target_included
            and same_boundary
            and tgt_cls.container_capable
            and fail_closed is not False
            and canonical_key in ("AUTHENTICATES_VIA", "REQUIRES", "STARTS_AFTER")
        )
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="authentication",
            is_runtime_startup=is_startup,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason=(
                "Zależność uwierzytelniania wobec zewnętrznego dostawcy tożsamości (poza bieżącym projektem)."
                if is_external
                else "Zależność uwierzytelniania wewnątrz tej samej granicy wdrożenia."
            ),
        )

    if tgt_cls.component_class == ComponentClass.STORAGE and tgt_cls.deployment_mode == DeploymentMode.STORAGE_VOLUME:
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="storage_volume",
            is_runtime_startup=False,
            is_external=False,
            boundary_crossing=False,
            reason="Wolumen trwały (odwzorowywany w `volumes:`, nie w `depends_on`).",
        )

    if canonical_key == "OPTIONAL" or (edge.properties or {}).get("dependency_mode") == "soft":
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="application",
            is_runtime_startup=False,
            is_external=is_external,
            boundary_crossing=boundary_crossing,
            reason="Opcjonalna / miękka zależność aplikacyjna (nie wymusza kolejności startu `depends_on`).",
        )

    if not target_included or boundary_crossing:
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="external_service",
            is_runtime_startup=False,
            is_external=True,
            boundary_crossing=boundary_crossing,
            reason=(
                f"Zależność od komponentu '{tgt_cls.name}' znajdującego się w innej granicy wdrożenia lub poza eksportowanym formatem."
            ),
        )

    # Same-boundary runtime startup vs application dependency
    if canonical_key == "STARTS_AFTER":
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="runtime_startup",
            is_runtime_startup=True,
            is_external=False,
            boundary_crossing=False,
            reason="Jawna zależność kolejności uruchomienia (`STARTS_AFTER`) wewnątrz tego samego stosu.",
        )

    if canonical_key in ("REQUIRES", "READS_WRITES", "READS_FROM", "WRITES_TO"):
        return SemanticDependency(
            edge_id=edge.id,
            source_id=edge.source,
            source_name=src_cls.name,
            target_id=edge.target,
            target_name=tgt_cls.name,
            target_type_key=tgt_cls.type_key,
            target_class=tgt_cls.component_class.value,
            relationship_type=canonical_key,
            dependency_category="runtime_startup",
            is_runtime_startup=True,
            is_external=False,
            boundary_crossing=False,
            reason=f"Twarda zależność uruchomieniowa/danych ({canonical_key}) pomiędzy usługami tej samej granicy wdrożenia.",
        )

    # CALLS_API / ROUTES_TO / CONNECTS_TO between two services in the same stack
    is_proxy_upstream = canonical_key == "ROUTES_TO" and src_cls.type_key in _NATIVE_PROXY_KEYS
    return SemanticDependency(
        edge_id=edge.id,
        source_id=edge.source,
        source_name=src_cls.name,
        target_id=edge.target,
        target_name=tgt_cls.name,
        target_type_key=tgt_cls.type_key,
        target_class=tgt_cls.component_class.value,
        relationship_type=canonical_key,
        dependency_category="application",
        is_runtime_startup=is_proxy_upstream,
        is_external=False,
        boundary_crossing=False,
        reason=(
            "Upstream reverse proxy w obrębie tego samego projektu Compose."
            if is_proxy_upstream
            else f"Zależność aplikacyjna/komunikacyjna ({canonical_key}, kategoria: {cat.value})."
        ),
    )


def detect_startup_cycles(adj: dict[str, list[str]]) -> list[tuple[str, ...]]:
    """Deterministically detect directed cycles in a startup dependency graph (iterative DFS, recursion-safe)."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited
    cycles: list[tuple[str, ...]] = []
    seen_canonical: set[tuple[str, ...]] = set()

    for start in sorted(adj.keys()):
        if state.get(start, 0) != 0:
            continue
        path: list[str] = [start]
        path_index: dict[str, int] = {start: 0}
        state[start] = 1
        frames: list[tuple[str, list[str], int]] = [(start, sorted(set(adj.get(start, []))), 0)]

        while frames:
            cur, nbrs, idx = frames[-1]
            if idx >= len(nbrs):
                frames.pop()
                path.pop()
                path_index.pop(cur, None)
                state[cur] = 2
                continue
            frames[-1] = (cur, nbrs, idx + 1)
            nxt = nbrs[idx]
            st = state.get(nxt, 0)
            if st == 1 and nxt in path_index:
                cyc = tuple([*path[path_index[nxt] :], nxt])
                body = cyc[:-1]
                min_pos = body.index(min(body))
                canon = body[min_pos:] + body[:min_pos]
                if canon not in seen_canonical:
                    seen_canonical.add(canon)
                    cycles.append(cyc)
            elif st == 0:
                state[nxt] = 1
                path_index[nxt] = len(path)
                path.append(nxt)
                frames.append((nxt, sorted(set(adj.get(nxt, []))), 0))

    return cycles


# ---------------------------------------------------------------------------
# 4. Full Model Compatibility Evaluation Facade
# ---------------------------------------------------------------------------

def evaluate_model_compatibility(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    *,
    fmt: str = "docker_compose",
    scope_type: str = "project",
    scope_id: str | None = None,
    component_id: str | None = None,
    component_ids: list[str] | None = None,
    project_id: str | None = None,
    db: Session | None = None,
) -> EvaluationSummary:
    """Evaluate compatibility, boundaries, semantic dependencies, and startup cycles for a model & scope."""
    nodes_by_id = {n.id: n for n in model.components}
    edges_by_node = _build_incident_edges_by_node(model)
    classifications = classify_model_components(model, types)
    scope = resolve_export_scope(
        model,
        types,
        classifications,
        fmt=fmt,
        scope_type=scope_type,
        scope_id=scope_id,
        component_id=component_id,
        component_ids=component_ids,
        project_id=project_id,
        db=db,
        edges_by_node=edges_by_node,
    )

    # Evaluate every selected component across ALL supported formats for the compatibility matrix
    assessments_by_fmt: dict[str, dict[str, ComponentFormatAssessment]] = {
        f: {} for f in SUPPORTED_EXPORT_FORMATS
    }
    matrix: dict[str, dict[str, str]] = {}

    for cid in scope.selected_ids:
        node = nodes_by_id[cid]
        cls = classifications[cid]
        a_compose = evaluate_component_for_compose(node, cls, model, classifications, edges_by_node=edges_by_node)
        a_k8s = evaluate_component_for_kubernetes(node, cls)
        a_tf = evaluate_component_for_terraform(node, cls, model, classifications, edges_by_node=edges_by_node)
        a_cfg = evaluate_component_for_native_config(node, cls)

        assessments_by_fmt["docker_compose"][cid] = a_compose
        assessments_by_fmt["kubernetes"][cid] = a_k8s
        assessments_by_fmt["terraform"][cid] = a_tf
        assessments_by_fmt["component_config"][cid] = a_cfg

        matrix[cid] = {
            "docker_compose": a_compose.status.value,
            "kubernetes": a_k8s.status.value,
            "terraform": a_tf.status.value,
            "component_config": a_cfg.status.value,
            "ansible": CompatibilityStatus.UNSUPPORTED.value,
        }

    target_assessments = dict(assessments_by_fmt[fmt])
    included_ids = tuple(
        cid for cid in scope.selected_ids if target_assessments[cid].included_in_compatible_only
    )
    included_set = set(included_ids)

    # Group included service/workload components by deployment boundary
    boundaries: dict[str, list[str]] = defaultdict(list)
    for cid in included_ids:
        cls = classifications[cid]
        if fmt == "docker_compose" and (
            cls.component_class == ComponentClass.NETWORK
            or cls.deployment_mode == DeploymentMode.STORAGE_VOLUME
        ):
            # Support resources (networks/volumes) attach to boundaries that reference them
            continue
        boundaries[cls.deployment_boundary_id].append(cid)

    # Resolve semantic dependencies for included components
    all_deps: list[SemanticDependency] = []
    ext_deps: list[SemanticDependency] = []
    startup_by_boundary: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    referenced_external_targets: set[str] = set()

    for edge in model.relationships:
        if edge.source not in nodes_by_id or edge.target not in nodes_by_id:
            continue
        src_in = edge.source in included_set
        tgt_in = edge.target in included_set
        if not src_in and not tgt_in:
            continue
        src_cls = classifications[edge.source]
        tgt_cls = classifications[edge.target]

        if src_in:
            same_boundary = tgt_in and (
                src_cls.deployment_boundary_id == tgt_cls.deployment_boundary_id
                or fmt != "docker_compose"
            )
            dep = _classify_dependency_edge(
                edge,
                src_cls,
                tgt_cls,
                target_included=tgt_in,
                same_boundary=same_boundary,
            )
            all_deps.append(dep)
            if dep.is_external and dep.dependency_category not in ("hosting", "physical_infrastructure"):
                ext_deps.append(dep)
                referenced_external_targets.add(edge.target)
            if dep.is_runtime_startup and tgt_in and same_boundary:
                b_id = src_cls.deployment_boundary_id if fmt == "docker_compose" else "default"
                startup_by_boundary[b_id][edge.source].append(edge.target)
        elif tgt_in:
            # Incoming external edge into an included service (e.g., FortiGate ROUTES_TO Odoo)
            if edge.type_key in ("ROUTES_TO", "CALLS_API", "CONNECTS_TO", "PROTECTED_BY", "MONITORED_BY"):
                dep = SemanticDependency(
                    edge_id=edge.id,
                    source_id=edge.source,
                    source_name=src_cls.name,
                    target_id=edge.target,
                    target_name=tgt_cls.name,
                    target_type_key=tgt_cls.type_key,
                    target_class=tgt_cls.component_class.value,
                    relationship_type=edge.type_key,
                    dependency_category="external_ingress" if edge.type_key in ("ROUTES_TO", "CALLS_API") else "external_service",
                    is_runtime_startup=False,
                    is_external=True,
                    boundary_crossing=True,
                    reason=f"Komponent zewnętrzny '{src_cls.name}' ({src_cls.type_key}) komunikuje się z usługą '{tgt_cls.name}' przez relację {edge.type_key}.",
                )
                all_deps.append(dep)
                ext_deps.append(dep)
                referenced_external_targets.add(edge.source)

    # Upgrade EXTERNAL_SERVICE / MANAGED_CLOUD_SERVICE in scope to EXTERNAL_DEPENDENCY when depended on
    for cid in scope.selected_ids:
        a = target_assessments[cid]
        cls = classifications[cid]
        if (
            not a.included_in_compatible_only
            and a.status == CompatibilityStatus.UNSUPPORTED
            and cid in referenced_external_targets
            and (
                cls.is_external
                or cls.component_class
                in (
                    ComponentClass.EXTERNAL_SERVICE,
                    ComponentClass.MANAGED_CLOUD_SERVICE,
                    ComponentClass.IDENTITY_SERVICE,
                    ComponentClass.BACKUP_SERVICE,
                    ComponentClass.FIREWALL,
                )
            )
        ):
            target_assessments[cid] = ComponentFormatAssessment(
                component_id=a.component_id,
                format=a.format,
                status=CompatibilityStatus.EXTERNAL_DEPENDENCY,
                included_in_compatible_only=False,
                reasons=(
                    *a.reasons,
                    "Używane przez uwzględnione komponenty jako zależność zewnętrzna (zachowano w raporcie bez generowania lokalnego kontenera/zasobu).",
                ),
                missing_requirements=a.missing_requirements,
                assumptions=a.assumptions,
                warnings=a.warnings,
                resolved_image=a.resolved_image,
                terraform_provider=a.terraform_provider,
                terraform_resource_type=a.terraform_resource_type,
                terraform_mode=a.terraform_mode,
                kubernetes_kind=a.kubernetes_kind,
                recommended_formats=a.recommended_formats,
            )
            matrix[cid][fmt] = CompatibilityStatus.EXTERNAL_DEPENDENCY.value

    # Detect startup dependency cycles per boundary
    all_cycles: list[tuple[str, ...]] = []
    normalized_startup: dict[str, dict[str, list[str]]] = {}
    for b_id, adj in sorted(startup_by_boundary.items()):
        clean_adj = {k: sorted(set(v)) for k, v in adj.items()}
        normalized_startup[b_id] = clean_adj
        all_cycles.extend(detect_startup_cycles(clean_adj))

    insufficient_ids = tuple(
        cid
        for cid in scope.selected_ids
        if target_assessments[cid].status == CompatibilityStatus.INSUFFICIENT_CONFIGURATION
    )
    skipped_ids = tuple(
        cid for cid in scope.selected_ids if not target_assessments[cid].included_in_compatible_only
    )

    return EvaluationSummary(
        format=fmt,
        scope=scope,
        classifications=classifications,
        assessments=target_assessments,
        matrix=matrix,
        included_ids=included_ids,
        skipped_ids=skipped_ids,
        insufficient_config_ids=insufficient_ids,
        external_dependencies=tuple(ext_deps),
        all_dependencies=tuple(all_deps),
        startup_edges_by_boundary=normalized_startup,
        startup_cycles=tuple(all_cycles),
        boundaries={k: sorted(v) for k, v in sorted(boundaries.items())},
    )


def serialize_evaluation(summary: EvaluationSummary) -> dict[str, Any]:
    """Serialize EvaluationSummary to deterministic API JSON response for `/api/v1/iac/evaluate`."""
    components_out: list[dict[str, Any]] = []
    counts: dict[str, int] = {st.value: 0 for st in CompatibilityStatus}

    for cid in summary.scope.selected_ids:
        cls = summary.classifications[cid]
        assess = summary.assessments[cid]
        counts[assess.status.value] = counts.get(assess.status.value, 0) + 1
        components_out.append(
            {
                "id": cls.component_id,
                "component_uid": cls.component_uid,
                "name": cls.name,
                "type_key": cls.type_key,
                "product_label": cls.product_label,
                "category": cls.category,
                "component_class": cls.component_class.value,
                "deployment_mode": cls.deployment_mode.value,
                "deployment_mode_explicit": cls.deployment_mode_explicit,
                "runtime_environment": cls.runtime_environment,
                "version": cls.version,
                "host_id": cls.host_id,
                "host_name": cls.host_name,
                "deployment_boundary_id": cls.deployment_boundary_id,
                "deployment_boundary_label": cls.deployment_boundary_label,
                "status": assess.status.value,
                "included_in_compatible_only": assess.included_in_compatible_only,
                "reasons": list(assess.reasons),
                "missing_requirements": list(assess.missing_requirements),
                "assumptions": list(assess.assumptions),
                "warnings": list(assess.warnings),
                "recommended_formats": list(assess.recommended_formats),
                "resolved_image": assess.resolved_image.reference if assess.resolved_image else None,
                "image_source": (
                    assess.resolved_image.source_trust.value
                    if assess.resolved_image and assess.resolved_image.source_trust
                    else None
                ),
                "terraform_provider": assess.terraform_provider,
                "terraform_resource_type": assess.terraform_resource_type,
                "kubernetes_kind": assess.kubernetes_kind,
                "format_matrix": summary.matrix[cid],
            }
        )

    blocking_strict_ids = [
        cid
        for cid in summary.scope.selected_ids
        if not summary.assessments[cid].included_in_compatible_only
        and not (
            summary.classifications[cid].deployment_mode == DeploymentMode.EXTERNAL_SERVICE
            and summary.classifications[cid].deployment_mode_explicit
        )
        and summary.assessments[cid].terraform_mode != "external"
    ]

    return {
        "format": summary.format,
        "scope": {
            "scope_type": summary.scope.scope_type,
            "scope_id": summary.scope.scope_id,
            "scope_label": summary.scope.scope_label,
            "resolved_component_count": len(summary.scope.selected_ids),
            "warnings": list(summary.scope.warnings),
            "deployment_boundaries": [
                {"id": bid, "component_ids": cids} for bid, cids in summary.boundaries.items()
            ],
        },
        "counts": counts,
        "can_generate_strict": (
            len(summary.included_ids) > 0
            and len(blocking_strict_ids) == 0
            and len(summary.startup_cycles) == 0
        ),
        "can_generate_compatible_only": len(summary.included_ids) > 0,
        "components": components_out,
        "external_dependencies": [
            {
                "edge_id": d.edge_id,
                "source_id": d.source_id,
                "source_name": d.source_name,
                "target_id": d.target_id,
                "target_name": d.target_name,
                "target_type_key": d.target_type_key,
                "target_class": d.target_class,
                "relationship_type": d.relationship_type,
                "dependency_category": d.dependency_category,
                "boundary_crossing": d.boundary_crossing,
                "reason": d.reason,
            }
            for d in summary.external_dependencies
        ],
        "startup_cycles": [list(c) for c in summary.startup_cycles],
        "format_notes": {
            "ansible": "Generator Ansible nie jest obecnie zaimplementowany (dostępne jest wyłącznie discovery z ansible_facts).",
        },
    }
