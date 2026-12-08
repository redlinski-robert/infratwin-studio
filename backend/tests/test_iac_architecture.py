"""Comprehensive IaC architecture, semantics, regression, CLI validation, and performance tests.

Covers:
1. Unit tests: infrastructure vs deployment model separation, 5-state compatibility matrix,
   OCI image/tag validation, semantic dependency classification, healthcheck + cycle detection,
   host vs container resource separation, network segmentation, port conflict detection, secrets hygiene,
   Kubernetes / Terraform / Native Config semantic rules.
2. Exact Section 14 corporate mixed-infrastructure regression fixture (10 mandatory checks).
3. Multi-host / multi-VM deployment boundary isolation & round-trip import/export fidelity.
4. External CLI validation (`docker compose config`) without starting containers or pulling images.
5. Performance, memory (`tracemalloc`), SQL O(1) query-count, and byte-for-byte determinism tests
   across small (10), medium (100), and large (500) models.
6. HTTP API integration tests (`/api/v1/registry/components`, `/api/v1/iac/evaluate`, `/api/v1/iac/export`).
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest
import yaml
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.domain.attack_sim import simulate_attack
from app.domain.failure_sim import simulate_failure
from app.domain.iac import evaluate_iac, export_iac, import_iac
from app.domain.iac_catalog import (
    ComponentClass,
    CompatibilityStatus,
    DeploymentMode,
    ImageSourceKind,
    classify_model_components,
    validate_cpu_value,
    validate_image_reference,
    validate_memory_value,
)
from app.domain.schemas import (
    AttackSimulationRequest,
    Edge,
    FailureSimulationRequest,
    IacEvaluateRequest,
    IacExportRequest,
    IacImportRequest,
    Model,
    Node,
    Position,
)
from app.domain.validation import validate_model
from app.persistence.db import Base
from app.registry.loader import seed


@pytest.fixture(scope="module")
def sync_db() -> Session:
    """Fast isolated in-memory SQLite session seeded with the full component registry (no TestClient/asyncio)."""
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()
    seed(db)
    yield db
    db.close()
    eng.dispose()


def _node(
    nid: str,
    name: str,
    type_key: str,
    *,
    props: dict[str, Any] | None = None,
    x: float = 0.0,
    y: float = 0.0,
) -> Node:
    return Node(
        id=nid,
        name=name,
        type_key=type_key,
        type_version=1,
        properties=props or {},
        layout=Position(x=x, y=y),
    )


def _edge(
    eid: str,
    src: str,
    tgt: str,
    type_key: str,
    *,
    props: dict[str, Any] | None = None,
) -> Edge:
    return Edge(
        id=eid,
        source=src,
        target=tgt,
        type_key=type_key,
        properties=props or {},
    )


def _build_corporate_mixed_fixture(*, omit_pg_version: bool = False) -> Model:
    """Exact Section 14 corporate mixed-infrastructure regression fixture."""
    pg_props: dict[str, Any] = {
        "deployment_mode": "container",
        "network_zone": "data_restricted",
        "encryption_at_rest": True,
        "deployment_spec": {
            "deployment_mode": "container",
            "compose_project": "erp-stack",
            "resource_limits": {"cpus": "2", "memory": "4G"},
            "resource_reservations": {"cpus": "0.5", "memory": "1G"},
        },
    }
    if not omit_pg_version:
        pg_props["version"] = "16.4"

    return Model(
        schema_version="0.1",
        components=[
            _node(
                "pve-cluster",
                "Proxmox VE Cluster",
                "proxmox",
                props={"version": "8.3", "cpu_cores": 64, "memory_gb": 256, "storage_gb": 8000},
            ),
            _node(
                "pve-node-1",
                "pve-node-01",
                "physical_server",
                props={"cpu_cores": 32, "memory_gb": 128, "storage_gb": 4000},
            ),
            _node(
                "pve-node-2",
                "pve-node-02",
                "physical_server",
                props={"cpu_cores": 32, "memory_gb": 128, "storage_gb": 4000},
            ),
            _node(
                "ad-dc1",
                "Active Directory DS",
                "active_directory",
                props={"version": "2016", "cpu_cores": 4, "memory_gb": 16, "network_zone": "app_internal"},
            ),
            _node(
                "docker-erp-01",
                "docker-erp-01",
                "docker",
                props={"version": "27.3", "network_zone": "app_internal"},
            ),
            _node(
                "odoo-erp",
                "Odoo ERP",
                "odoo_erp",
                props={
                    "version": "18.0",
                    "deployment_mode": "container",
                    "network_zone": "app_internal",
                    "deployment_spec": {
                        "deployment_mode": "container",
                        "compose_project": "erp-stack",
                        "ports": ["8069:8069"],
                        "resource_limits": {"cpus": "2", "memory": "4G"},
                    },
                },
            ),
            _node("erp-postgres", "PostgreSQL ERP", "postgresql", props=pg_props),
            _node(
                "exchange-01",
                "Exchange Server",
                "exchange_server",
                props={"version": "2019 CU13", "cpu_cores": 16, "memory_gb": 64, "network_zone": "app_internal"},
            ),
            _node(
                "fortigate-edge",
                "FortiGate Edge",
                "fortigate",
                props={"version": "7.0.12", "exposed_public": True, "network_zone": "public_dmz"},
            ),
            _node(
                "veeam-01",
                "Veeam Backup",
                "veeam_backup",
                props={"version": "12.1", "storage_gb": 20000, "network_zone": "management"},
            ),
            _node(
                "vlan-internal",
                "VLAN Internal",
                "subnet",
                props={"cidr": "10.10.0.0/24", "network_zone": "app_internal", "network_kind": "vlan"},
            ),
            _node(
                "vlan-dmz",
                "DMZ Network",
                "subnet",
                props={"cidr": "10.20.0.0/24", "network_zone": "public_dmz", "network_kind": "dmz", "exposed_public": True},
            ),
        ],
        relationships=[
            _edge("e-n1", "pve-node-1", "pve-cluster", "PART_OF"),
            _edge("e-n2", "pve-node-2", "pve-cluster", "PART_OF"),
            _edge("e-ad-host", "ad-dc1", "pve-cluster", "HOSTED_ON"),
            _edge("e-ex-host", "exchange-01", "pve-cluster", "HOSTED_ON"),
            _edge("e-dk-host", "docker-erp-01", "pve-cluster", "HOSTED_ON"),
            _edge("e-odoo-host", "odoo-erp", "docker-erp-01", "DEPLOYED_ON"),
            _edge("e-pg-host", "erp-postgres", "docker-erp-01", "DEPLOYED_ON"),
            _edge("e-odoo-pg", "odoo-erp", "erp-postgres", "READS_WRITES"),
            _edge("e-odoo-ad", "odoo-erp", "ad-dc1", "AUTHENTICATES_VIA"),
            _edge("e-ex-ad", "exchange-01", "ad-dc1", "AUTHENTICATES_VIA"),
            _edge("e-pg-bkp", "erp-postgres", "veeam-01", "BACKED_UP_BY"),
            _edge("e-odoo-fw", "odoo-erp", "fortigate-edge", "PROTECTED_BY"),
            _edge("e-odoo-vlan", "odoo-erp", "vlan-internal", "CONNECTS_TO"),
            _edge("e-fw-dmz", "fortigate-edge", "vlan-dmz", "ROUTES_TO"),
        ],
    )


def _find_docker_compose_cmd() -> list[str] | None:
    """Locate docker-compose binary or `docker compose` CLI without starting containers."""
    candidates: list[Path] = []
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "Programs" / "DockerDesktop" / "resources" / "cli-plugins" / "docker-compose.exe")
    candidates.extend(
        [
            Path.home() / "AppData" / "Local" / "Programs" / "DockerDesktop" / "resources" / "cli-plugins" / "docker-compose.exe",
            Path(r"C:\Program Files\Docker\Docker\resources\cli-plugins\docker-compose.exe"),
        ]
    )
    for p in candidates:
        if p.is_file():
            return [str(p)]
    which_dc = shutil.which("docker-compose")
    if which_dc:
        return [which_dc]
    which_d = shutil.which("docker")
    if which_d:
        try:
            proc = subprocess.run([which_d, "compose", "version"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                return [which_d, "compose"]
        except OSError:
            pass
    return None


# ============================================================================
# 1. UNIT TESTS
# ============================================================================


def test_component_classification_and_deployment_mode_separation(sync_db: Session):
    """Same product (PostgreSQL / Odoo) produces different compatibility depending on deployment_mode."""
    m = Model(
        schema_version="0.1",
        components=[
            _node("pg-cnt", "pg-container", "postgresql", props={"version": "16.4", "deployment_mode": "container"}),
            _node("pg-os", "pg-systemd", "postgresql", props={"version": "16.4", "deployment_mode": "os_service"}),
            _node("pg-cloud", "pg-managed", "postgresql", props={"version": "16.4", "deployment_mode": "managed_cloud"}),
            _node("odoo-cnt", "odoo-container", "odoo_erp", props={"version": "18.0", "deployment_mode": "container"}),
            _node("odoo-vm", "odoo-vm", "odoo_erp", props={"version": "18.0", "deployment_mode": "vm_workload"}),
            _node("srv-1", "bare-metal-01", "physical_server", props={"cpu_cores": 32, "memory_gb": 128}),
            _node("pve-1", "pve-cluster", "proxmox", props={"version": "8.3"}),
            _node("vm-1", "vm-linux", "virtual_machine", props={"cpu_cores": 4, "memory_gb": 16}),
            _node("dk-1", "docker-host", "docker", props={"version": "27.3"}),
            _node("fw-1", "fortigate", "fortigate", props={"version": "7.0.12"}),
            _node("bkp-1", "veeam", "veeam_backup", props={"version": "12.1"}),
            _node("iam-1", "ad-dc", "active_directory", props={"version": "2016"}),
            _node("rds-1", "cloud-rds", "aws_rds", props={"version": "16.4"}),
            _node("saas-1", "ext-saas", "microservice", props={"deployment_mode": "external_service"}),
        ],
        relationships=[],
    )
    types = validate_model(sync_db, m)
    cls_map = classify_model_components(m, types)

    assert cls_map["pg-cnt"].component_class == ComponentClass.DATABASE
    assert cls_map["pg-cnt"].deployment_mode == DeploymentMode.CONTAINER
    assert cls_map["pg-os"].deployment_mode == DeploymentMode.OS_SERVICE
    assert cls_map["pg-cloud"].deployment_mode == DeploymentMode.MANAGED_CLOUD
    assert cls_map["srv-1"].component_class == ComponentClass.PHYSICAL_SERVER
    assert cls_map["pve-1"].component_class == ComponentClass.HYPERVISOR_CLUSTER
    assert cls_map["vm-1"].component_class == ComponentClass.VIRTUAL_MACHINE
    assert cls_map["dk-1"].component_class == ComponentClass.CONTAINER_RUNTIME
    assert cls_map["fw-1"].component_class == ComponentClass.FIREWALL
    assert cls_map["bkp-1"].component_class == ComponentClass.BACKUP_SERVICE
    assert cls_map["iam-1"].component_class == ComponentClass.IDENTITY_SERVICE
    assert cls_map["rds-1"].component_class == ComponentClass.MANAGED_CLOUD_SERVICE
    assert cls_map["saas-1"].component_class == ComponentClass.EXTERNAL_SERVICE

    ev_compose = evaluate_iac(sync_db, IacEvaluateRequest(model=m, format="docker_compose"))
    by_id = {c["id"]: c for c in ev_compose["components"]}
    assert by_id["pg-cnt"]["status"] == "SUPPORTED"
    assert by_id["pg-cnt"]["resolved_image"] == "postgres:16.4"
    assert by_id["pg-os"]["status"] == "UNSUPPORTED"
    assert by_id["pg-cloud"]["status"] == "UNSUPPORTED"
    assert by_id["odoo-cnt"]["status"] == "SUPPORTED"
    assert by_id["odoo-vm"]["status"] == "UNSUPPORTED"

    ev_tf = evaluate_iac(sync_db, IacEvaluateRequest(model=m, format="terraform"))
    tf_by_id = {c["id"]: c for c in ev_tf["components"]}
    assert tf_by_id["pg-cloud"]["status"] in ("SUPPORTED", "CONDITIONALLY_SUPPORTED")
    assert tf_by_id["pg-cloud"]["terraform_resource_type"] == "aws_db_instance"
    assert tf_by_id["pg-cnt"]["terraform_resource_type"] == "docker_container"


def test_compatibility_matrix_all_five_states(sync_db: Session):
    """Deterministically emits all 5 CompatibilityStatus states plus honest Ansible status."""
    m = Model(
        schema_version="0.1",
        components=[
            _node("c-sup", "pg-container", "postgresql", props={"version": "16.4", "deployment_mode": "container"}),
            _node("c-cond", "edge-nginx", "nginx", props={"version": "1.27-alpine"}),
            _node("c-unsup", "pve-01", "proxmox", props={"version": "8.3"}),
            _node("c-insuff-ver", "pg-no-ver", "postgresql", props={"deployment_mode": "container"}),
            _node("c-insuff-app", "custom-api", "fastapi", props={"deployment_mode": "container"}),
            _node("c-insuff-latest", "redis-latest", "redis", props={"version": "latest", "deployment_mode": "container"}),
            _node("c-ext", "ext-payment", "microservice", props={"deployment_mode": "external_service"}),
        ],
        relationships=[
            _edge("e-ext", "c-cond", "c-ext", "CALLS_API"),
        ],
    )
    ev = evaluate_iac(sync_db, IacEvaluateRequest(model=m, format="docker_compose"))
    by_id = {c["id"]: c for c in ev["components"]}

    assert by_id["c-sup"]["status"] == CompatibilityStatus.SUPPORTED.value
    assert by_id["c-cond"]["status"] == CompatibilityStatus.CONDITIONALLY_SUPPORTED.value
    assert by_id["c-unsup"]["status"] == CompatibilityStatus.UNSUPPORTED.value
    assert by_id["c-insuff-ver"]["status"] == CompatibilityStatus.INSUFFICIENT_CONFIGURATION.value
    assert by_id["c-insuff-app"]["status"] == CompatibilityStatus.INSUFFICIENT_CONFIGURATION.value
    assert by_id["c-insuff-latest"]["status"] == CompatibilityStatus.INSUFFICIENT_CONFIGURATION.value
    assert by_id["c-ext"]["status"] == CompatibilityStatus.EXTERNAL_DEPENDENCY.value

    # Matrix reports Ansible honestly as UNSUPPORTED
    assert by_id["c-sup"]["format_matrix"]["ansible"] == CompatibilityStatus.UNSUPPORTED.value
    assert "ansible" in ev["format_notes"]


def test_image_and_tag_validation():
    """Validates OCI syntax, trust tiers, digest pins, and rejects spaces or automatic :latest."""
    ok_official = validate_image_reference("postgres:16.4", explicit_source_trust=ImageSourceKind.OFFICIAL)
    assert ok_official.valid is True
    assert ok_official.source_trust == ImageSourceKind.OFFICIAL
    assert ok_official.tag == "16.4"

    ok_digest = validate_image_reference(
        "ghcr.io/company/custom-api@sha256:" + "a" * 64,
        explicit_source_trust=ImageSourceKind.CUSTOM,
    )
    assert ok_digest.valid is True
    assert ok_digest.source_trust == ImageSourceKind.CUSTOM

    bad_space = validate_image_reference("exchange_server:2019 CU13")
    assert bad_space.valid is False
    assert any("tag" in e.lower() or "składni" in e.lower() or "obraz" in e.lower() for e in bad_space.errors)

    latest_ref = validate_image_reference("nginx:latest")
    assert any("latest" in w.lower() for w in latest_ref.warnings)

    bad_untagged = validate_image_reference("postgres")
    assert bad_untagged.valid is False


def test_semantic_dependency_mapping_healthcheck_and_cycle_detection(sync_db: Session):
    """Distinguishes startup depends_on (+service_healthy) from external/non-startup edges and detects cycles."""
    m = Model(
        schema_version="0.1",
        components=[
            _node("api", "order-api", "odoo_erp", props={"version": "18.0", "deployment_mode": "container"}),
            _node("db", "orders-db", "postgresql", props={"version": "16.4", "deployment_mode": "container"}),
            _node("ad", "corp-ad", "active_directory", props={"version": "2016"}),
            _node("veeam", "corp-veeam", "veeam_backup", props={"version": "12.1"}),
        ],
        relationships=[
            _edge("e1", "api", "db", "READS_WRITES"),
            _edge("e2", "api", "ad", "AUTHENTICATES_VIA"),
            _edge("e3", "db", "veeam", "BACKED_UP_BY"),
        ],
    )
    res = export_iac(sync_db, IacExportRequest(model=m, format="docker_compose", mode="compatible_only"))
    parsed = yaml.safe_load(res["code"])
    assert set(parsed["services"].keys()) == {"order-api", "orders-db"}
    # Startup dependency uses service_healthy because PostgreSQL has verified healthcheck
    assert parsed["services"]["order-api"]["depends_on"] == {"orders-db": {"condition": "service_healthy"}}
    assert "healthcheck" in parsed["services"]["orders-db"]
    # External deps preserved semantically
    ext_cats = {(d["source_id"], d["target_id"], d["dependency_category"]) for d in res["report"]["external_dependencies"]}
    assert ("api", "ad", "authentication") in ext_cats
    assert ("db", "veeam", "backup") in ext_cats

    # Cyclic startup dependency: A -> B -> A
    cyclic = Model(
        schema_version="0.1",
        components=[
            _node("a", "svc-a", "nginx", props={"version": "1.27-alpine", "deployment_mode": "container"}),
            _node("b", "svc-b", "haproxy", props={"version": "3.0-alpine", "deployment_mode": "container"}),
        ],
        relationships=[
            _edge("c1", "a", "b", "STARTS_AFTER"),
            _edge("c2", "b", "a", "STARTS_AFTER"),
        ],
    )
    strict_res = export_iac(sync_db, IacExportRequest(model=cyclic, format="docker_compose", mode="strict"))
    assert strict_res["status"] == "blocked"
    assert strict_res["code"] == ""
    assert any(e["code"] == "CYCLIC_STARTUP_DEPENDENCY" for e in strict_res["report"]["errors"])

    compat_res = export_iac(sync_db, IacExportRequest(model=cyclic, format="docker_compose", mode="compatible_only"))
    assert compat_res["status"] == "generated"
    assert any(e["code"] == "CYCLIC_STARTUP_DEPENDENCY" for e in compat_res["report"]["errors"])


def test_resource_mapping_and_unit_validation(sync_db: Session):
    """Validates CPU/memory units and ensures host/cluster capacity never leaks into container limits."""
    assert validate_cpu_value("500m") == ("0.5", None)
    assert validate_cpu_value(2) == ("2", None)
    assert validate_cpu_value(-1)[1] is not None
    assert validate_cpu_value("bad")[1] is not None
    assert validate_memory_value("2G", target="docker_compose") == ("2G", None)
    assert validate_memory_value("2Gi", target="kubernetes") == ("2Gi", None)
    assert validate_memory_value("512Mi", target="docker_compose") == ("512M", None)
    assert validate_memory_value("invalid_mem")[1] is not None

    m = Model(
        schema_version="0.1",
        components=[
            _node("pve", "pve-big", "proxmox", props={"version": "8.3", "cpu_cores": 96, "memory_gb": 512}),
            _node(
                "pg-ok",
                "pg-limited",
                "postgresql",
                props={
                    "version": "16.4",
                    "deployment_mode": "container",
                    "cpu_cores": 64,  # Host/sizing field should NOT silently become container limit without container spec!
                    "memory_gb": 256,
                    "deployment_spec": {
                        "deployment_mode": "container",
                        "resource_limits": {"cpus": "2", "memory": "4G"},
                        "resource_reservations": {"cpus": "0.5", "memory": "1G"},
                    },
                },
            ),
            _node(
                "pg-bad-unit",
                "pg-bad",
                "postgresql",
                props={
                    "version": "16.4",
                    "deployment_mode": "container",
                    "deployment_spec": {
                        "deployment_mode": "container",
                        "resource_limits": {"cpus": "not-a-cpu", "memory": "999ZZ"},
                    },
                },
            ),
        ],
        relationships=[],
    )
    res = export_iac(sync_db, IacExportRequest(model=m, format="docker_compose", mode="compatible_only"))
    parsed = yaml.safe_load(res["code"])
    assert set(parsed["services"].keys()) == {"pg-limited"}
    limits = parsed["services"]["pg-limited"]["deploy"]["resources"]["limits"]
    assert limits["cpus"] == "2"
    assert limits["memory"] == "4G"
    assert "64" not in str(limits)
    assert "256" not in str(limits)
    assert any(c["id"] == "pg-bad-unit" and c["compatibility_status"] == "INSUFFICIENT_CONFIGURATION" for c in res["report"]["requires_configuration"])


def test_network_segmentation_port_conflicts_and_secrets(sync_db: Session):
    """VLAN/DMZ subnets are not Docker bridges, external Docker nets work, DB stays internal, port conflicts & secrets caught."""
    secret_val = "SuperSecretProdToken_998877!"
    m = Model(
        schema_version="0.1",
        components=[
            _node("vlan", "corp-vlan", "subnet", props={"cidr": "10.0.0.0/24", "network_kind": "vlan"}),
            _node("ext-net", "shared-mesh", "subnet", props={"network_kind": "docker_external", "external_network": True}),
            _node(
                "web1",
                "web-a",
                "nginx",
                props={
                    "version": "1.27-alpine",
                    "deployment_mode": "container",
                    "exposed_public": True,
                    "deployment_spec": {
                        "deployment_mode": "container",
                        "ports": ["8080:80"],
                        "environment": {"API_SECRET_TOKEN": secret_val, "APP_ENV": "staging"},
                    },
                },
            ),
            _node(
                "web2",
                "web-b",
                "nginx",
                props={
                    "version": "1.27-alpine",
                    "deployment_mode": "container",
                    "exposed_public": True,
                    "deployment_spec": {
                        "deployment_mode": "container",
                        "ports": ["8080:80"],
                    },
                },
            ),
            _node("db", "db-core", "postgresql", props={"version": "16.4", "deployment_mode": "container"}),
        ],
        relationships=[
            _edge("e1", "web1", "vlan", "CONNECTS_TO"),
            _edge("e2", "web1", "ext-net", "CONNECTS_TO"),
            _edge("e3", "web1", "db", "READS_WRITES"),
        ],
    )
    res = export_iac(sync_db, IacExportRequest(model=m, format="docker_compose", mode="compatible_only"))
    parsed = yaml.safe_load(res["code"])
    # VLAN NOT turned into Docker bridge; external Docker net IS external: true
    assert "corp-vlan" not in parsed.get("networks", {})
    assert parsed["networks"]["shared-mesh"] == {"external": True}
    # DB has no public host ports and sits on internal data_internal network
    assert "ports" not in parsed["services"]["db-core"]
    assert "data_internal" in parsed["services"]["db-core"]["networks"]
    assert parsed["networks"]["data_internal"].get("internal") is True
    # Plaintext secret NEVER leaks in YAML or report
    assert secret_val not in res["code"]
    assert secret_val not in json.dumps(res["report"])
    # Host port conflict detected by semantic validator
    assert any(e["code"] == "PORT_CONFLICT" for e in res["report"]["errors"])
    assert res["report"]["validation"]["semantic_valid"] is False
    assert res["report"]["validation"]["production_ready"] is False

    # Strict mode blocks on host port conflict
    strict_res = export_iac(sync_db, IacExportRequest(model=m, format="docker_compose", mode="strict"))
    assert strict_res["status"] == "blocked"


def test_kubernetes_terraform_and_native_config_semantic_correctness(sync_db: Session):
    """Verifies K8s StatefulSet/Deployment/ExternalName, Terraform real providers, and Native Config accuracy."""
    m = Model(
        schema_version="0.1",
        components=[
            _node("pve", "pve-01", "proxmox", props={"version": "8.3"}),
            _node("vm1", "app-vm-01", "virtual_machine", props={"cpu_cores": 4, "memory_gb": 8, "storage_gb": 80}),
            _node("k8s", "eks-prod", "managed_k8s", props={"version": "1.31", "deployment_spec": {"terraform_provider": "aws"}}),
            _node("web", "edge-nginx", "nginx", props={"version": "1.27-alpine", "deployment_mode": "kubernetes_workload", "exposed_public": True}),
            _node("pg", "orders-pg", "postgresql", props={"version": "16.4", "deployment_mode": "kubernetes_workload"}),
            _node(
                "ext-pay",
                "stripe-api",
                "microservice",
                props={"deployment_mode": "external_service", "deployment_spec": {"deployment_mode": "external_service", "external_host": "api.stripe.com"}},
            ),
            _node("fg", "fortigate-01", "fortigate", props={"version": "7.0.12"}),
            _node("rmq", "broker-rmq", "rabbitmq", props={"version": "3.13.7"}),
            _node("rds", "prod-rds", "aws_rds", props={"version": "16.4", "storage_gb": 100}),
        ],
        relationships=[
            _edge("r1", "vm1", "pve", "HOSTED_ON"),
            _edge("r2", "web", "k8s", "HOSTED_ON"),
            _edge("r3", "pg", "k8s", "HOSTED_ON"),
            _edge("r4", "web", "pg", "READS_WRITES"),
        ],
    )

    # Kubernetes: StatefulSet for postgres, Deployment for nginx, ExternalName for stripe-api; NEVER Proxmox/FortiGate/VM
    k8s_res = export_iac(sync_db, IacExportRequest(model=m, format="kubernetes", mode="compatible_only"))
    docs = [d for d in yaml.safe_load_all(k8s_res["code"]) if isinstance(d, dict)]
    kinds_by_name = {(d["metadata"]["name"], d["kind"]) for d in docs}
    assert ("orders-pg", "StatefulSet") in kinds_by_name
    assert ("edge-nginx", "Deployment") in kinds_by_name
    assert ("stripe-api", "Service") in kinds_by_name
    assert not any("proxmox" in d["metadata"]["name"] or "fortigate" in d["metadata"]["name"] or "pve" in d["metadata"]["name"] for d in docs)
    assert k8s_res["report"]["validation"]["syntax_valid"] is True
    assert k8s_res["report"]["validation"]["semantic_valid"] is True
    assert k8s_res["report"]["validation"]["production_ready"] is False

    # Terraform: real providers only (bpg/proxmox for VM on Proxmox, aws for EKS/RDS, never docker_container for k8s workloads)
    tf_res = export_iac(sync_db, IacExportRequest(model=m, format="terraform", mode="compatible_only"))
    assert 'resource "proxmox_virtual_environment_vm"' in tf_res["code"]
    assert 'resource "aws_db_instance"' in tf_res["code"]
    assert 'resource "aws_eks_cluster"' in tf_res["code"]
    assert 'resource "docker_container" "edge_nginx"' not in tf_res["code"]
    assert 'bpg/proxmox' in tf_res["code"]
    assert 'sensitive   = true' in tf_res["code"]
    assert tf_res["report"]["validation"]["syntax_valid"] is True
    assert tf_res["report"]["validation"]["semantic_valid"] is True

    # Native config: FortiGate must NOT emit fake Nginx config!
    fg_cfg = export_iac(sync_db, IacExportRequest(model=m, format="component_config", component_id="fg"))
    assert fg_cfg["status"] == "no_compatible_components"
    assert "server {" not in fg_cfg["code"]

    # RabbitMQ native config DOES emit valid JSON definitions
    rmq_cfg = export_iac(sync_db, IacExportRequest(model=m, format="component_config", component_id="rmq"))
    assert rmq_cfg["status"] == "generated"
    assert json.loads(rmq_cfg["code"])["vhosts"]


# ============================================================================
# 2. EXACT SECTION 14 REGRESSION FIXTURE
# ============================================================================


def test_regression_corporate_mixed_infrastructure_exact_fixture(sync_db: Session):
    """Exact Section 14 corporate mixed-infrastructure regression test (all 10 checks)."""
    fixture = _build_corporate_mixed_fixture(omit_pg_version=False)
    snapshot_before = copy.deepcopy(fixture.model_dump())

    # Compatible-only export on entire corporate model
    res = export_iac(sync_db, IacExportRequest(model=fixture, format="docker_compose", mode="compatible_only"))
    assert res["status"] == "partial"
    assert res["report"]["validation"]["syntax_valid"] is True
    assert res["report"]["validation"]["semantic_valid"] is True
    assert res["report"]["validation"]["production_ready"] is False

    parsed = yaml.safe_load(res["code"])
    services = parsed["services"]

    # Check 1: NO Compose services for Proxmox, nodes, AD, Exchange, FortiGate, Veeam, VLAN/DMZ
    assert set(services.keys()) == {"odoo-erp", "postgresql-erp"}
    skipped_ids = {c["id"] for c in res["report"]["skipped_components"]}
    for forbidden in ("pve-cluster", "pve-node-1", "pve-node-2", "ad-dc1", "exchange-01", "fortigate-edge", "veeam-01", "vlan-internal", "vlan-dmz", "docker-erp-01"):
        assert forbidden in skipped_ids

    # Check 2: Valid Odoo 18.0 & PostgreSQL 16.4 services
    assert services["odoo-erp"]["image"] == "odoo:18.0"
    assert services["postgresql-erp"]["image"] == "postgres:16.4"
    assert services["odoo-erp"]["depends_on"] == {"postgresql-erp": {"condition": "service_healthy"}}
    assert "healthcheck" in services["postgresql-erp"]

    # Check 3: Missing required parameters -> INSUFFICIENT_CONFIGURATION + strict blocks
    incomplete = _build_corporate_mixed_fixture(omit_pg_version=True)
    inc_res = export_iac(sync_db, IacExportRequest(model=incomplete, format="docker_compose", mode="compatible_only"))
    assert any(c["id"] == "erp-postgres" for c in inc_res["report"]["requires_configuration"])
    inc_strict = export_iac(
        sync_db,
        IacExportRequest(model=incomplete, format="docker_compose", mode="strict", scope_type="host", scope_id="docker-erp-01"),
    )
    assert inc_strict["status"] == "blocked"
    assert inc_strict["code"] == ""

    # Check 4: External dependencies present in report
    ext_targets = {d["target_id"] for d in res["report"]["external_dependencies"]}
    assert "ad-dc1" in ext_targets
    assert "veeam-01" in ext_targets
    assert "fortigate-edge" in ext_targets
    assert "vlan-internal" in ext_targets

    # Check 5: Zero dangling depends_on
    for svc_def in services.values():
        deps = svc_def.get("depends_on") or {}
        dep_names = list(deps.keys()) if isinstance(deps, dict) else list(deps)
        for dep in dep_names:
            assert dep in services

    # Check 6: Exchange NEVER generates invalid tag with space
    assert "2019 CU13" not in res["code"]
    assert "exchange" not in res["code"].lower()

    # Check 7: Proxmox cluster capacity (64 CPU / 256 GB / 262144M) NEVER leaks into container limits
    assert "262144" not in res["code"]
    assert '"64"' not in res["code"]
    assert services["odoo-erp"]["deploy"]["resources"]["limits"] == {"cpus": "2", "memory": "4G"}
    assert services["postgresql-erp"]["deploy"]["resources"]["limits"] == {"cpus": "2", "memory": "4G"}

    # Check 8: Zero fabricated images
    for svc_def in services.values():
        assert svc_def["image"] in ("odoo:18.0", "postgres:16.4")

    # Check 9: Source model unmodified
    assert fixture.model_dump() == snapshot_before

    # Check 10: Attack & failure simulations still run cleanly on this fixture
    atk = simulate_attack(sync_db, AttackSimulationRequest(model=fixture))
    assert "summary" in atk
    fail = simulate_failure(sync_db, FailureSimulationRequest(model=fixture, failed_component_ids=["pve-cluster"]))
    assert fail["summary"]["direct_failed_count"] >= 1
    assert fail["summary"]["cascade_failed_count"] >= 1

    # Strict mode: whole mixed project blocks, whereas scoped Docker host succeeds cleanly!
    strict_all = export_iac(sync_db, IacExportRequest(model=fixture, format="docker_compose", mode="strict"))
    assert strict_all["status"] == "blocked"
    assert strict_all["code"] == ""

    strict_host = export_iac(
        sync_db,
        IacExportRequest(model=fixture, format="docker_compose", mode="strict", scope_type="host", scope_id="docker-erp-01"),
    )
    assert strict_host["status"] == "generated"
    assert set(yaml.safe_load(strict_host["code"])["services"].keys()) == {"odoo-erp", "postgresql-erp"}


# ============================================================================
# 3. MULTI-HOST BOUNDARIES & ROUND-TRIP FIDELITY
# ============================================================================


def test_multi_host_separate_compose_boundaries_and_cross_boundary_deps(sync_db: Session):
    """Containers hosted on separate VMs/Docker hosts emit separate Compose files, never merged into one."""
    m = Model(
        schema_version="0.1",
        components=[
            _node("vm-web", "vm-web-01", "virtual_machine", props={"cpu_cores": 4, "memory_gb": 8}),
            _node("vm-db", "vm-db-01", "virtual_machine", props={"cpu_cores": 8, "memory_gb": 32}),
            _node("nginx", "edge-web", "nginx", props={"version": "1.27-alpine", "deployment_mode": "container", "exposed_public": True}),
            _node("pg", "core-db", "postgresql", props={"version": "16.4", "deployment_mode": "container"}),
        ],
        relationships=[
            _edge("h1", "nginx", "vm-web", "HOSTED_ON"),
            _edge("h2", "pg", "vm-db", "HOSTED_ON"),
            _edge("c1", "nginx", "pg", "READS_WRITES"),
        ],
    )
    res = export_iac(sync_db, IacExportRequest(model=m, format="docker_compose", mode="compatible_only"))
    assert len(res["artifacts"]) == 2
    paths = {a["path"] for a in res["artifacts"]}
    assert any("vm-web" in p for p in paths)
    assert any("vm-db" in p for p in paths)

    for art in res["artifacts"]:
        doc = yaml.safe_load(art["content"])
        assert len(doc["services"]) == 1
        # Zero dangling cross-boundary depends_on
        for svc_def in doc["services"].values():
            assert "depends_on" not in svc_def
        assert art["validation"]["syntax_valid"] is True
        assert art["validation"]["semantic_valid"] is True

    # Cross-boundary edge explicitly tracked in external_dependencies
    assert any(d["source_id"] == "nginx" and d["target_id"] == "pg" and d["boundary_crossing"] is True for d in res["report"]["external_dependencies"])


def test_roundtrip_compose_kubernetes_terraform_no_fabrication(sync_db: Session):
    """Import -> export -> re-import preserves deployment_spec, never fabricates hypervisors or :latest."""
    sample_compose = """
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "443:443"
    depends_on:
      - db
    networks:
      - app_net
  db:
    image: postgres:16.4-alpine
    environment:
      - POSTGRES_DB=shop
      - POSTGRES_PASSWORD=hardcoded_secret_should_redact
    volumes:
      - pg_data:/var/lib/postgresql/data
    deploy:
      resources:
        limits:
          cpus: "2"
          memory: 2G
    networks:
      - app_net
networks:
  app_net:
    driver: bridge
volumes:
  pg_data:
"""
    imp = import_iac(sync_db, IacImportRequest(format="auto", content=sample_compose, include_networks=True))
    assert imp["format"] == "docker_compose"
    model_1 = Model.model_validate(imp["model"])
    # No fabricated hypervisors or VMs
    assert not any(c.type_key in ("proxmox", "vmware_esxi", "physical_server", "virtual_machine") for c in model_1.components)
    # Secrets redacted during import
    assert "hardcoded_secret_should_redact" not in json.dumps(imp["model"])
    # Exact images preserved in deployment_spec
    by_name = {c.name: c for c in model_1.components}
    assert by_name["web"].properties["deployment_spec"]["container_image"] == "nginx:1.27-alpine"
    assert by_name["db"].properties["deployment_spec"]["container_image"] == "postgres:16.4-alpine"

    # Re-export Compose -> valid, deterministic, no :latest
    exp = export_iac(sync_db, IacExportRequest(model=model_1, format="docker_compose", mode="compatible_only"))
    assert exp["report"]["validation"]["syntax_valid"] is True
    assert exp["report"]["validation"]["semantic_valid"] is True
    assert ":latest" not in exp["code"]
    assert "nginx:1.27-alpine" in exp["code"]
    assert "postgres:16.4-alpine" in exp["code"]

    # Re-import exported YAML cleanly
    re_imp = import_iac(sync_db, IacImportRequest(format="docker_compose", content=exp["code"], include_networks=True))
    validate_model(sync_db, Model.model_validate(re_imp["model"]))


# ============================================================================
# 4. EXTERNAL CLI TOOL VALIDATION (`docker compose config`)
# ============================================================================


def test_cli_docker_compose_config_validation(sync_db: Session, tmp_path: Path):
    """Validates generated Compose YAML with real `docker compose config` (never runs `up` or `pull`)."""
    cmd = _find_docker_compose_cmd()
    if cmd is None:
        pytest.skip("docker-compose / docker compose CLI unavailable in environment")

    fixture = _build_corporate_mixed_fixture(omit_pg_version=False)
    res = export_iac(sync_db, IacExportRequest(model=fixture, format="docker_compose", mode="compatible_only"))
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(res["code"], encoding="utf-8")

    env = {
        **os.environ,
        "POSTGRES_PASSWORD": "synthetic_ci_validation_password",
        "ODOO_DB_PASSWORD": "synthetic_ci_validation_password",
    }
    proc = subprocess.run(
        [*cmd, "-f", str(compose_file), "config"],
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
    )
    assert proc.returncode == 0, f"docker compose config failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "odoo:18.0" in proc.stdout
    assert "postgres:16.4" in proc.stdout
    assert "proxmox" not in proc.stdout.lower()
    assert "exchange" not in proc.stdout.lower()


# ============================================================================
# 5. PERFORMANCE, MEMORY, SQL QUERY COUNT & DETERMINISM GATE
# ============================================================================


def _build_scaled_mixed_model(total_nodes: int) -> Model:
    comps: list[Node] = []
    edges: list[Edge] = []
    n_hosts = max(2, total_nodes // 25)
    for h in range(n_hosts):
        comps.append(_node(f"pve-{h}", f"pve-cluster-{h}", "proxmox", props={"version": "8.3", "cpu_cores": 64, "memory_gb": 256}))
        comps.append(_node(f"dk-{h}", f"docker-host-{h}", "docker", props={"version": "27.3"}))
        edges.append(_edge(f"eh-{h}", f"dk-{h}", f"pve-{h}", "HOSTED_ON"))

    remaining = max(2, total_nodes - len(comps))
    for i in range(remaining):
        host_idx = i % n_hosts
        mod = i % 5
        if mod == 0:
            comps.append(_node(f"pg-{i}", f"pg-db-{i}", "postgresql", props={"version": "16.4", "deployment_mode": "container"}))
            edges.append(_edge(f"epg-{i}", f"pg-{i}", f"dk-{host_idx}", "DEPLOYED_ON"))
        elif mod == 1:
            comps.append(_node(f"web-{i}", f"web-svc-{i}", "nginx", props={"version": "1.27-alpine", "deployment_mode": "container"}))
            edges.append(_edge(f"eweb-{i}", f"web-{i}", f"dk-{host_idx}", "DEPLOYED_ON"))
            if i > 0 and (i - 1) % 5 == 0:
                edges.append(_edge(f"edep-{i}", f"web-{i}", f"pg-{i - 1}", "READS_WRITES"))
        elif mod == 2:
            comps.append(_node(f"rd-{i}", f"redis-{i}", "redis", props={"version": "7.4-alpine", "deployment_mode": "container"}))
            edges.append(_edge(f"erd-{i}", f"rd-{i}", f"dk-{host_idx}", "DEPLOYED_ON"))
        elif mod == 3:
            comps.append(_node(f"ad-{i}", f"ad-dc-{i}", "active_directory", props={"version": "2016"}))
            edges.append(_edge(f"ead-{i}", f"ad-{i}", f"pve-{host_idx}", "HOSTED_ON"))
        else:
            comps.append(_node(f"fw-{i}", f"fortigate-{i}", "fortigate", props={"version": "7.0.12"}))

    return Model(schema_version="0.1", components=comps, relationships=edges)


@pytest.mark.perf_gate
def test_perf_memory_sql_and_determinism_small_medium_large(sync_db: Session):
    """Benchmarks latency, peak memory, SQL query count (O(1), zero N+1), and determinism for 10/100/500 nodes."""
    sql_counts: list[int] = []

    def _on_sql(_conn, _cursor, _statement, _parameters, _context, _executemany):
        sql_counts[-1] += 1

    event.listen(sync_db.bind, "before_cursor_execute", _on_sql)
    try:
        budgets = [(10, 1.0), (100, 2.5), (500, 8.0)]
        for size, max_sec in budgets:
            model = _build_scaled_mixed_model(size)
            sql_counts.append(0)

            tracemalloc.start()
            t0 = time.perf_counter()
            r1 = export_iac(sync_db, IacExportRequest(model=model, format="docker_compose", mode="compatible_only"))
            elapsed = time.perf_counter() - t0
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            r2 = export_iac(sync_db, IacExportRequest(model=model, format="docker_compose", mode="compatible_only"))
            assert r1 == r2, f"Non-deterministic IaC export output for size={size}"
            assert elapsed < max_sec, f"IaC export for {size} nodes took {elapsed:.3f}s (budget {max_sec}s)"
            assert peak_bytes < 120 * 1024 * 1024, f"Peak memory too high: {peak_bytes}"
            assert r1["report"]["validation"]["syntax_valid"] is True
            assert r1["report"]["validation"]["semantic_valid"] is True

        # SQL queries stay O(1) across 10 -> 100 -> 500 nodes (no N+1 per component!)
        assert max(sql_counts) <= 10, f"Unexpected N+1 SQL queries detected: {sql_counts}"
    finally:
        event.remove(sync_db.bind, "before_cursor_execute", _on_sql)


# ============================================================================
# 6. HTTP API INTEGRATION TESTS (`TestClient`)
# ============================================================================


def test_api_iac_evaluate_export_scopes_and_registry_profile(client):
    """End-to-end HTTP test for registry `iac_profile`, `/api/v1/iac/evaluate`, `/api/v1/iac/export`, and environment scope."""
    # 1. Registry exposes backend single-source-of-truth `iac_profile`
    reg = client.get("/api/v1/registry/components")
    assert reg.status_code == 200
    by_key = {t["key"]: t for t in reg.json()}
    assert by_key["postgresql"]["iac_profile"]["container_capable"] is True
    assert by_key["proxmox"]["iac_profile"]["container_capable"] is False
    assert by_key["active_directory"]["iac_profile"]["container_capable"] is False
    assert by_key["exchange_server"]["iac_profile"]["container_capable"] is False
    assert by_key["fortigate"]["iac_profile"]["container_capable"] is False
    assert by_key["veeam_backup"]["iac_profile"]["container_capable"] is False
    assert by_key["physical_server"]["iac_profile"]["tab_visible"] is False

    # 2. Evaluate corporate mixed fixture via HTTP
    fixture_dict = _build_corporate_mixed_fixture(omit_pg_version=False).model_dump()
    ev = client.post("/api/v1/iac/evaluate", json={"model": fixture_dict, "format": "docker_compose"})
    assert ev.status_code == 200
    ev_body = ev.json()
    assert ev_body["counts"]["SUPPORTED"] == 2
    assert ev_body["can_generate_strict"] is False
    assert ev_body["can_generate_compatible_only"] is True
    assert "ansible" in ev_body["format_notes"]

    # 3. Export in strict mode -> blocked
    ex_strict = client.post(
        "/api/v1/iac/export",
        json={"model": fixture_dict, "format": "docker_compose", "mode": "strict"},
    )
    assert ex_strict.status_code == 200
    assert ex_strict.json()["status"] == "blocked"
    assert ex_strict.json()["code"] == ""

    # 4. Export scoped to Docker host in strict mode -> generated + validated
    ex_host = client.post(
        "/api/v1/iac/export",
        json={
            "model": fixture_dict,
            "format": "docker_compose",
            "mode": "strict",
            "scope_type": "host",
            "scope_id": "docker-erp-01",
        },
    )
    assert ex_host.status_code == 200
    ex_host_body = ex_host.json()
    assert ex_host_body["status"] == "generated"
    assert ex_host_body["report"]["validation"]["syntax_valid"] is True
    assert ex_host_body["report"]["validation"]["semantic_valid"] is True
    assert ex_host_body["report"]["validation"]["production_ready"] is False

    # 5. Multi-environment scope via deployment_spec.environment
    env_model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "pg-prod",
                "name": "pg-prod",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "version": "16.4",
                    "deployment_mode": "container",
                    "deployment_spec": {"deployment_mode": "container", "environment_name": "prod"},
                },
                "layout": {"x": 0, "y": 0},
            },
            {
                "id": "pg-dev",
                "name": "pg-dev",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "version": "16.4",
                    "deployment_mode": "container",
                    "deployment_spec": {"deployment_mode": "container", "environment_name": "dev"},
                },
                "layout": {"x": 200, "y": 0},
            },
        ],
        "relationships": [],
    }
    ex_env = client.post(
        "/api/v1/iac/export",
        json={"model": env_model, "format": "docker_compose", "mode": "strict", "scope_type": "environment", "scope_id": "prod"},
    )
    assert ex_env.status_code == 200
    env_body = ex_env.json()
    assert env_body["status"] == "generated"
    assert [c["id"] for c in env_body["report"]["included_components"]] == ["pg-prod"]


# ============================================================================
# 7. CODE REVIEW HARDENING REGRESSION TESTS
# ============================================================================


def test_review_hardening_edge_cases(sync_db: Session):
    """Regression suite for code review findings: unnamed VLAN strict host scope, boundary slug collision,
    capacity-sizing isolation, MySQL RDS engine, TF string ports, TF duplicate resource names, TF secret scan, Nginx conf injection."""
    from app.domain.iac_validation import validate_terraform_artifact

    # 1. Unnamed VLAN subnet (by name hint without explicit network_kind) must NOT break strict host scope
    m_vlan = Model(
        schema_version="0.1",
        components=[
            _node("dk", "docker-01", "docker", props={"version": "27.3"}),
            _node("app", "web-app", "nginx", props={"version": "1.27-alpine", "deployment_mode": "container"}),
            _node("vlan", "VLAN-10-corp", "subnet", props={"cidr": "10.10.10.0/24"}),
        ],
        relationships=[
            _edge("h1", "app", "dk", "DEPLOYED_ON"),
            _edge("n1", "app", "vlan", "CONNECTS_TO"),
        ],
    )
    res_strict = export_iac(
        sync_db,
        IacExportRequest(model=m_vlan, format="docker_compose", mode="strict", scope_type="host", scope_id="dk"),
    )
    assert res_strict["status"] == "generated"
    assert "vlan-10-corp" not in res_strict["code"].lower()

    # 2. Boundary slug collision (`compose:app` vs `host:app`) produces distinct artifact paths
    m_col = Model(
        schema_version="0.1",
        components=[
            _node("app", "app-vm", "virtual_machine", props={"cpu_cores": 4, "memory_gb": 8}),
            _node("s1", "svc-one", "nginx", props={"version": "1.27-alpine", "deployment_mode": "container", "deployment_spec": {"compose_project": "app"}}),
            _node("s2", "svc-two", "redis", props={"version": "7.4-alpine", "deployment_mode": "container"}),
        ],
        relationships=[_edge("h2", "s2", "app", "HOSTED_ON")],
    )
    res_col = export_iac(sync_db, IacExportRequest(model=m_col, format="docker_compose", mode="compatible_only"))
    assert len(res_col["artifacts"]) == 2
    assert len({a["path"] for a in res_col["artifacts"]}) == 2

    # 3. Capacity sizing `cpu_cores`/`memory_gb` WITHOUT `deployment_spec.resource_limits` must NOT emit arbitrary container limits
    m_cap = Model(
        schema_version="0.1",
        components=[
            _node("pg", "pg-sizing-only", "postgresql", props={"version": "16.4", "deployment_mode": "container", "cpu_cores": 32, "memory_gb": 128}),
        ],
        relationships=[],
    )
    res_cap = export_iac(sync_db, IacExportRequest(model=m_cap, format="docker_compose", mode="strict"))
    parsed_cap = yaml.safe_load(res_cap["code"])
    assert "deploy" not in parsed_cap["services"]["pg-sizing-only"]

    # 4. Terraform MySQL managed_cloud engine + string ports + DB exposed_public restricted to 127.0.0.1
    m_tf = Model(
        schema_version="0.1",
        components=[
            _node("my-cloud", "orders-mysql", "mysql", props={"version": "8.0", "deployment_mode": "managed_cloud"}),
            _node(
                "pg-cnt",
                "pg-local",
                "postgresql",
                props={
                    "version": "16.4",
                    "deployment_mode": "container",
                    "exposed_public": True,
                    "deployment_spec": {"deployment_mode": "container", "ports": ["5432:5432"]},
                },
            ),
        ],
        relationships=[],
    )
    res_tf = export_iac(sync_db, IacExportRequest(model=m_tf, format="terraform", mode="compatible_only"))
    assert 'engine              = "mysql"' in res_tf["code"]
    assert 'ip       = "127.0.0.1"' in res_tf["code"]
    assert 'ip       = "0.0.0.0"' not in res_tf["code"]

    # 5. Terraform validator catches plaintext secrets and rejects fake module fallback on missing resources
    bad_tf = 'module "x" {\n  source = "./m"\n}\nresource "aws_s3_bucket" "b" {\n  bucket = "test"\n  password = "LeakedPlaintextValue123"\n  depends_on = [aws_subnet.x]\n}\n'
    val_tf = validate_terraform_artifact(bad_tf)
    codes = {e["code"] for e in val_tf["errors"]}
    assert "TF_DANGLING_DEPENDS_ON" in codes
    assert "PLAINTEXT_SECRET_IN_IAC" in codes

    # 6. Terraform importer handles duplicate resource names across different types without crashing validate_model
    dup_tf = 'resource "aws_subnet" "main" {\n  cidr_block = "10.0.0.0/24"\n}\nresource "aws_db_instance" "main" {\n  engine = "postgres"\n  engine_version = "16.4"\n  subnet_id = aws_subnet.main.id\n}\n'
    imp_dup = import_iac(sync_db, IacImportRequest(format="terraform", content=dup_tf))
    assert len(imp_dup["model"]["components"]) == 2
    assert len({c["id"] for c in imp_dup["model"]["components"]}) == 2
    assert len({c["name"] for c in imp_dup["model"]["components"]}) == 2

    # 7. Native Nginx .conf sanitizes malicious blueprint route labels (prevents directive injection / brace break)
    m_ngx = Model(
        schema_version="0.1",
        components=[
            _node(
                "ngx",
                "edge-ngx",
                "nginx",
                props={
                    "version": "1.27-alpine",
                    "logical_blueprint": {
                        "preset": "web_proxy",
                        "groups": ["default"],
                        "nodes": [
                            {"id": "r1", "kind": "route", "label": "/api { return 200 'pwn'; }\n#evil", "group": "default", "x": 0, "y": 0, "config": {}}
                        ],
                        "wires": [],
                        "variables": [],
                    },
                },
            )
        ],
        relationships=[],
    )
    res_ngx = export_iac(sync_db, IacExportRequest(model=m_ngx, format="component_config", component_id="ngx"))
    assert res_ngx["report"]["validation"]["syntax_valid"] is True
    assert "return 200" not in res_ngx["code"]


def test_terraform_catalog_emitted_contract_and_disabled_types(sync_db: Session):
    """Every catalog Terraform adapter must emit real HCL; disabled types & build-only containers must not silently drop."""
    from app.domain.iac import _EMITTED_TERRAFORM_RESOURCE_TYPES
    from app.domain.iac_catalog import TERRAFORM_RESOURCE_CATALOG

    # Contract: zero silent-drop entries in TERRAFORM_RESOURCE_CATALOG
    missing_emitters = {
        tk: spec.resource_type
        for tk, spec in TERRAFORM_RESOURCE_CATALOG.items()
        if spec.resource_type not in _EMITTED_TERRAFORM_RESOURCE_TYPES
    }
    assert missing_emitters == {}, f"Terraform catalog entries lack HCL emitters: {missing_emitters}"

    # Temporarily disabled types evaluate honestly as UNSUPPORTED even with explicit terraform_provider
    m_disabled = Model(
        schema_version="0.1",
        components=[
            _node("fg", "fg1", "fortigate", props={"version": "7.0", "deployment_spec": {"terraform_provider": "fortios"}}),
            _node("fn", "fn1", "serverless_faas", props={"version": "1.0", "deployment_spec": {"terraform_provider": "aws"}}),
            _node("cf", "cf1", "cloudflare_waf", props={"version": "1.0", "deployment_spec": {"terraform_provider": "cloudflare"}}),
            _node("pn", "pn1", "proxmox_network", props={"deployment_spec": {"terraform_provider": "proxmox"}}),
        ],
        relationships=[],
    )
    ev_tf = evaluate_iac(sync_db, IacEvaluateRequest(model=m_disabled, format="terraform"))
    by_id = {c["id"]: c for c in ev_tf["components"]}
    for cid in ("fg", "fn", "cf", "pn"):
        assert by_id[cid]["status"] == CompatibilityStatus.UNSUPPORTED.value
        assert by_id[cid]["included_in_compatible_only"] is False

    # Container with build_context only (no OCI image) must NOT silently enter Terraform included_components
    m_build = Model(
        schema_version="0.1",
        components=[
            _node(
                "app1",
                "app-build",
                "fastapi",
                props={
                    "version": "0.115",
                    "deployment_mode": "container",
                    "deployment_spec": {"deployment_mode": "container", "build_context": "./app"},
                },
            )
        ],
        relationships=[],
    )
    ev_build = evaluate_iac(sync_db, IacEvaluateRequest(model=m_build, format="terraform"))
    assert ev_build["components"][0]["status"] == CompatibilityStatus.INSUFFICIENT_CONFIGURATION.value
    assert ev_build["components"][0]["included_in_compatible_only"] is False


def test_iac_hcl_and_sql_injection_hardening(sync_db: Session):
    """Rejects HCL block breakout in deployment_spec and strips newlines from SQL/conf comment lines."""
    from app.domain.validation import InvalidModel

    # 1. Malicious terraform_resource_type is rejected by validate_model
    m_bad_tf = Model(
        schema_version="0.1",
        components=[
            _node(
                "ext",
                "ext1",
                "aws_rds",
                props={
                    "version": "16.4",
                    "deployment_spec": {
                        "terraform_mode": "data",
                        "terraform_provider": "aws",
                        "terraform_resource_type": 'aws_db_instance" "x" {}\nresource "local_file" "pwn',
                    },
                },
            )
        ],
        relationships=[],
    )
    with pytest.raises(InvalidModel, match="deployment_spec"):
        validate_model(sync_db, m_bad_tf)

    # 2. Malicious terraform_provider is rejected by validate_model
    m_bad_prov = Model(
        schema_version="0.1",
        components=[
            _node(
                "ext2",
                "ext2",
                "aws_rds",
                props={
                    "version": "16.4",
                    "deployment_spec": {"terraform_provider": 'aws" {}'},
                },
            )
        ],
        relationships=[],
    )
    with pytest.raises(InvalidModel, match="terraform_provider"):
        validate_model(sync_db, m_bad_prov)

    # 3. SQL comment newline injection in blueprint database label is neutralized
    m_sql = Model(
        schema_version="0.1",
        components=[
            _node(
                "pg",
                "pg1",
                "postgresql",
                props={
                    "version": "16.4",
                    "logical_blueprint": {
                        "preset": "postgres_db",
                        "groups": ["default"],
                        "nodes": [
                            {
                                "id": "d1",
                                "kind": "database",
                                "label": "app\nDROP TABLE users; --",
                                "group": "default",
                                "x": 0,
                                "y": 0,
                                "config": {},
                            }
                        ],
                        "wires": [],
                        "variables": [],
                    },
                },
            )
        ],
        relationships=[],
    )
    res_sql = export_iac(sync_db, IacExportRequest(model=m_sql, format="component_config", component_id="pg"))
    assert "\nDROP TABLE" not in res_sql["code"]
    assert res_sql["report"]["validation"]["syntax_valid"] is True


def test_api_iac_rbac_enforcement_and_audit_project_id(client, monkeypatch):
    """Enforces RBAC on /iac/import, /iac/evaluate, /iac/export even without project_id and records project_id in AuditLog."""
    from sqlalchemy import select

    from app.core.auth import hash_password
    from app.db import SessionLocal
    from app.persistence.models import AuditLog, ProjectMembership, User

    proj = client.post("/api/v1/projects", json={"name": "IacRbacProj", "description": ""}).json()
    pid = proj["id"]

    with SessionLocal() as db:
        for role in ("viewer", "architect"):
            u = User(
                username=f"iac_rbac_{role}",
                display_name=role.title(),
                password_hash=hash_password("StrongPass123!"),
                global_role="member",
            )
            db.add(u)
            db.flush()
            db.add(ProjectMembership(project_id=pid, user_id=u.id, role=role))
        db.commit()

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    hdrs: dict[str, dict[str, str]] = {}
    for role in ("viewer", "architect"):
        r = client.post(
            "/api/v1/auth/login",
            json={"username": f"iac_rbac_{role}", "password": "StrongPass123!"},
        )
        assert r.status_code == 200, r.text
        hdrs[role] = {"Authorization": f"Bearer {r.json()['access_token']}"}

    model_dict = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "pg-1",
                "name": "pg-1",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"version": "16.4", "deployment_mode": "container"},
                "layout": {"x": 0, "y": 0},
            }
        ],
        "relationships": [],
    }
    sample_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n"

    # Viewer can evaluate (read-only) both with and without project_id
    assert (
        client.post("/api/v1/iac/evaluate", json={"model": model_dict, "format": "docker_compose", "project_id": pid}, headers=hdrs["viewer"]).status_code
        == 200
    )
    assert (
        client.post("/api/v1/iac/evaluate", json={"model": model_dict, "format": "docker_compose"}, headers=hdrs["viewer"]).status_code
        == 200
    )

    # Viewer is blocked (403) from export and import both WITH and WITHOUT project_id
    assert (
        client.post("/api/v1/iac/export", json={"model": model_dict, "format": "docker_compose", "project_id": pid}, headers=hdrs["viewer"]).status_code
        == 403
    )
    assert (
        client.post("/api/v1/iac/export", json={"model": model_dict, "format": "docker_compose"}, headers=hdrs["viewer"]).status_code
        == 403
    )
    assert (
        client.post("/api/v1/iac/import", json={"format": "docker_compose", "content": sample_compose, "project_id": pid}, headers=hdrs["viewer"]).status_code
        == 403
    )
    assert (
        client.post("/api/v1/iac/import", json={"format": "docker_compose", "content": sample_compose}, headers=hdrs["viewer"]).status_code
        == 403
    )

    # Architect can import and export; export writes project-scoped AuditLog entry
    assert (
        client.post("/api/v1/iac/import", json={"format": "docker_compose", "content": sample_compose, "project_id": pid}, headers=hdrs["architect"]).status_code
        == 200
    )
    ex = client.post(
        "/api/v1/iac/export",
        json={"model": model_dict, "format": "docker_compose", "project_id": pid},
        headers=hdrs["architect"],
    )
    assert ex.status_code == 200, ex.text

    with SessionLocal() as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "iac.export", AuditLog.project_id == pid)
        ).all()
        assert len(rows) >= 1


def test_deployment_spec_lists_k8s_mapping_multi_config_and_enum_parity(sync_db: Session):
    """Regression suite for P1-2, P2-2, P2-3, P2-4: strict port/secret validation, K8s spec mapping, multi component_config, enum parity."""
    from sqlalchemy import select

    from app.domain.validation import ALLOWED_DEPLOYMENT_MODES, ALLOWED_NETWORK_KINDS, InvalidModel
    from app.persistence.models import ComponentType

    # P1-2: malformed port & unknown secret key fail validation cleanly (never unhandled ValueError)
    m_bad_port = Model(
        schema_version="0.1",
        components=[
            _node(
                "w",
                "w1",
                "nginx",
                props={
                    "version": "1.27-alpine",
                    "deployment_mode": "container",
                    "deployment_spec": {"ports": [{"container_port": "not_an_int"}]},
                },
            )
        ],
        relationships=[],
    )
    with pytest.raises(InvalidModel, match="container_port"):
        validate_model(sync_db, m_bad_port)

    m_bad_sec = Model(
        schema_version="0.1",
        components=[
            _node(
                "w2",
                "w2",
                "nginx",
                props={
                    "version": "1.27-alpine",
                    "deployment_mode": "container",
                    "deployment_spec": {"secrets": [{"source": "db_pass", "evil_key": "x"}]},
                },
            )
        ],
        relationships=[],
    )
    with pytest.raises(InvalidModel, match="unsupported keys"):
        validate_model(sync_db, m_bad_sec)

    # P2-2: component_config with component_id=None emits artifacts for ALL compatible components
    m_multi = Model(
        schema_version="0.1",
        components=[
            _node("pg1", "pg1", "postgresql", props={"version": "16.4"}),
            _node("rmq1", "rmq1", "rabbitmq", props={"version": "3.13.7"}),
        ],
        relationships=[],
    )
    r_multi = export_iac(sync_db, IacExportRequest(model=m_multi, format="component_config", mode="compatible_only"))
    assert len(r_multi["artifacts"]) == 2
    assert {a["path"] for a in r_multi["artifacts"]} == {"pg1-init.sql", "rmq1-definitions.json"}
    assert all(c["artifact_path"] is not None for c in r_multi["report"]["included_components"])

    # P2-3: Kubernetes export maps ports, env (with secretKeyRef redaction), command, entrypoint, and volumes
    m_k8s = Model(
        schema_version="0.1",
        components=[
            _node(
                "app",
                "billing-api",
                "nginx",
                props={
                    "version": "1.27-alpine",
                    "deployment_mode": "kubernetes_workload",
                    "deployment_spec": {
                        "deployment_mode": "kubernetes_workload",
                        "ports": [{"container_port": 8080}, {"container_port": 9090}],
                        "entrypoint": ["/usr/bin/env"],
                        "command": ["nginx", "-g", "daemon off;"],
                        "environment": {"APP_ENV": "prod", "DB_PASSWORD": "PlaintextShouldNeverLeak99!"},
                        "volumes": ["app_cache:/var/cache/nginx:ro"],
                    },
                },
            )
        ],
        relationships=[],
    )
    r_k8s = export_iac(sync_db, IacExportRequest(model=m_k8s, format="kubernetes", mode="compatible_only"))
    assert "PlaintextShouldNeverLeak99!" not in r_k8s["code"]
    assert r_k8s["report"]["validation"]["syntax_valid"] is True
    assert r_k8s["report"]["validation"]["semantic_valid"] is True
    docs = [d for d in yaml.safe_load_all(r_k8s["code"]) if isinstance(d, dict)]
    dep = next(d for d in docs if d["kind"] == "Deployment")
    cnt = dep["spec"]["template"]["spec"]["containers"][0]
    assert [p["containerPort"] for p in cnt["ports"]] == [8080, 9090]
    assert cnt["command"] == ["/usr/bin/env"]
    assert cnt["args"] == ["nginx", "-g", "daemon off;"]
    env_by_name = {e["name"]: e for e in cnt["env"]}
    assert env_by_name["APP_ENV"] == {"name": "APP_ENV", "value": "prod"}
    assert "valueFrom" in env_by_name["DB_PASSWORD"] and "secretKeyRef" in env_by_name["DB_PASSWORD"]["valueFrom"]
    assert any(vm["mountPath"] == "/var/cache/nginx" and vm.get("readOnly") is True for vm in cnt["volumeMounts"])
    assert len(dep["spec"]["template"]["spec"]["volumes"]) == 1

    # P2-4: Registry JSON Schema enums match validation.py constants
    pg_ct = sync_db.scalar(select(ComponentType).where(ComponentType.key == "postgresql"))
    sub_ct = sync_db.scalar(select(ComponentType).where(ComponentType.key == "subnet"))
    assert set(pg_ct.schema["properties"]["deployment_mode"]["enum"]) == set(ALLOWED_DEPLOYMENT_MODES)
    assert set(sub_ct.schema["properties"]["network_kind"]["enum"]) == set(ALLOWED_NETWORK_KINDS)



