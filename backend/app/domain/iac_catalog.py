"""Declarative IaC taxonomy, verified container image registry, Terraform provider catalog, and component classifier.

Single source of truth shared across:
- Compatibility evaluation (`/api/v1/iac/evaluate`)
- Registry metadata (`/api/v1/registry/components` -> `iac_profile`)
- Docker Compose, Kubernetes, Terraform, and Native Component Config exporters & importers

Design guarantees:
- Reuses `classify_infrastructure_platform` (DOM-03), `resolve_profile_name` (SIM-SEM), and `hierarchy` helpers.
- Separates Infrastructure Model (what a component IS) from Deployment Model (how & where it is deployed).
- Never fabricates container image names by turning arbitrary product keys into `<type_key>:<version>`.
- Never auto-appends `:latest` tags and never claims online image registry existence.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any

from app.domain.dimensions import classify_infrastructure_platform
from app.domain.hierarchy import get_ancestor_chain, is_internal_node
from app.domain.schemas import Model, Node
from app.domain.semantics.component_contracts import resolve_profile_name
from app.persistence.models import ComponentType


class ComponentClass(str, Enum):
    PHYSICAL_SERVER = "physical_server"
    HYPERVISOR = "hypervisor"
    HYPERVISOR_CLUSTER = "hypervisor_cluster"
    VIRTUAL_MACHINE = "virtual_machine"
    OPERATING_SYSTEM = "operating_system"
    CONTAINER_RUNTIME = "container_runtime"
    KUBERNETES_CLUSTER = "kubernetes_cluster"
    CONTAINER = "container"
    APPLICATION = "application"
    DATABASE = "database"
    CACHE = "cache"
    MESSAGING = "messaging"
    NETWORK_APPLIANCE = "network_appliance"
    FIREWALL = "firewall"
    NETWORK = "network"
    STORAGE = "storage"
    BACKUP_SERVICE = "backup_service"
    IDENTITY_SERVICE = "identity_service"
    OBSERVABILITY = "observability"
    EXTERNAL_SERVICE = "external_service"
    MANAGED_CLOUD_SERVICE = "managed_cloud_service"
    BUSINESS_PROCESS = "business_process"
    ENDPOINT_OT = "endpoint_ot"
    BLUEPRINT_RESOURCE = "blueprint_resource"


class DeploymentMode(str, Enum):
    CONTAINER = "container"
    KUBERNETES_WORKLOAD = "kubernetes_workload"
    OS_SERVICE = "os_service"
    VM_WORKLOAD = "vm_workload"
    VIRTUAL_MACHINE = "virtual_machine"
    BARE_METAL = "bare_metal"
    HYPERVISOR = "hypervisor"
    HYPERVISOR_CLUSTER = "hypervisor_cluster"
    APPLIANCE = "appliance"
    VIRTUAL_APPLIANCE = "virtual_appliance"
    MANAGED_CLOUD = "managed_cloud"
    EXTERNAL_SERVICE = "external_service"
    NETWORK_SEGMENT = "network_segment"
    STORAGE_VOLUME = "storage_volume"
    LOGICAL_ONLY = "logical_only"
    UNSPECIFIED = "unspecified"


class CompatibilityStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    CONDITIONALLY_SUPPORTED = "CONDITIONALLY_SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    INSUFFICIENT_CONFIGURATION = "INSUFFICIENT_CONFIGURATION"
    EXTERNAL_DEPENDENCY = "EXTERNAL_DEPENDENCY"


class ImageSourceKind(str, Enum):
    OFFICIAL = "official"
    VERIFIED_THIRD_PARTY = "verified_third_party"
    CUSTOM = "custom"


@dataclass(frozen=True)
class ContainerImageSpec:
    """Declarative metadata for a product that genuinely has a known container image."""

    repository: str
    source_trust: ImageSourceKind
    default_ports: tuple[int, ...] = ()
    data_mount_path: str | None = None
    healthcheck: dict[str, Any] | None = None
    stateful: bool = False
    required_secret_env: tuple[str, ...] = ()
    default_env: tuple[tuple[str, str], ...] = ()
    default_user: str | None = None


@dataclass(frozen=True)
class TerraformAdapterSpec:
    """Declarative mapping from a component technology/class to a real Terraform provider resource."""

    provider: str
    provider_source: str
    provider_version: str
    resource_type: str
    supported_modes: tuple[str, ...] = ("resource", "data", "module")
    requires_explicit_provider: bool = False
    conditional_reason: str = ""


@dataclass(frozen=True)
class ResolvedImage:
    reference: str | None
    repository: str | None
    tag: str | None
    digest: str | None
    source_trust: ImageSourceKind | None
    valid: bool
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class ComponentClassification:
    component_id: str
    component_uid: str | None
    name: str
    type_key: str
    product_label: str
    category: str
    resource_role: str
    component_class: ComponentClass
    deployment_mode: DeploymentMode
    deployment_mode_explicit: bool
    runtime_environment: str
    version: str | None
    host_id: str | None
    host_name: str | None
    host_type_key: str | None
    host_chain: tuple[str, ...]
    deployment_boundary_id: str
    deployment_boundary_label: str
    container_capable: bool
    custom_app_workload: bool
    is_internal: bool
    is_external: bool
    deployment_spec: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Verified Container Image Registry (ONLY real official / trusted images)
# ---------------------------------------------------------------------------
# Products intentionally ABSENT from this registry include:
# - Non-containerizable infrastructure/OS/appliances: proxmox, vmware_esxi,
#   physical_server, virtual_machine, active_directory, exchange_server,
#   fortigate, paloalto_panos, cisco_asa, pfsense, veeam_backup, sap_erp,
#   core_switch, mikrotik_routeros, f5_bigip, citrix_netscaler, windows_server
# - Custom application runtimes (fastapi, react, nextjs, django_app, spring_boot,
#   golang_service, nodejs_express, php_laravel, dotnet_api, backend, frontend,
#   worker, microservice, app_basic) which require an explicit user image or build context.

CONTAINER_IMAGE_REGISTRY: dict[str, ContainerImageSpec] = {
    # Databases
    "postgresql": ContainerImageSpec(
        repository="postgres",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(5432,),
        data_mount_path="/var/lib/postgresql/data",
        healthcheck={
            "test": ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-postgres}"],
            "interval": "10s",
            "timeout": "5s",
            "retries": 5,
            "start_period": "15s",
        },
        stateful=True,
        required_secret_env=("POSTGRES_PASSWORD",),
    ),
    "mysql": ContainerImageSpec(
        repository="mysql",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(3306,),
        data_mount_path="/var/lib/mysql",
        healthcheck={
            "test": ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1"],
            "interval": "10s",
            "timeout": "5s",
            "retries": 5,
        },
        stateful=True,
        required_secret_env=("MYSQL_ROOT_PASSWORD",),
    ),
    "mariadb": ContainerImageSpec(
        repository="mariadb",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(3306,),
        data_mount_path="/var/lib/mysql",
        healthcheck={
            "test": ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"],
            "interval": "10s",
            "timeout": "5s",
            "retries": 5,
        },
        stateful=True,
        required_secret_env=("MARIADB_ROOT_PASSWORD",),
    ),
    "mssql": ContainerImageSpec(
        repository="mcr.microsoft.com/mssql/server",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(1433,),
        data_mount_path="/var/opt/mssql",
        stateful=True,
        required_secret_env=("MSSQL_SA_PASSWORD",),
        default_env=(("ACCEPT_EULA", "Y"),),
    ),
    "mongodb": ContainerImageSpec(
        repository="mongo",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(27017,),
        data_mount_path="/data/db",
        healthcheck={
            "test": ["CMD", "mongosh", "--eval", "db.adminCommand('ping')"],
            "interval": "15s",
            "timeout": "5s",
            "retries": 5,
        },
        stateful=True,
        required_secret_env=("MONGO_INITDB_ROOT_PASSWORD",),
    ),
    "neo4j": ContainerImageSpec(
        repository="neo4j",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(7687, 7474),
        data_mount_path="/data",
        stateful=True,
        required_secret_env=("NEO4J_AUTH",),
    ),
    "cassandra": ContainerImageSpec(
        repository="cassandra",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(9042,),
        data_mount_path="/var/lib/cassandra",
        stateful=True,
    ),
    "influxdb": ContainerImageSpec(
        repository="influxdb",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(8086,),
        data_mount_path="/var/lib/influxdb2",
        stateful=True,
    ),
    # Caches
    "redis": ContainerImageSpec(
        repository="redis",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(6379,),
        data_mount_path="/data",
        healthcheck={
            "test": ["CMD", "redis-cli", "ping"],
            "interval": "10s",
            "timeout": "3s",
            "retries": 5,
        },
        stateful=True,
    ),
    "memcached": ContainerImageSpec(
        repository="memcached",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(11211,),
        stateful=False,
    ),
    # Messaging
    "rabbitmq": ContainerImageSpec(
        repository="rabbitmq",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(5672,),
        data_mount_path="/var/lib/rabbitmq",
        healthcheck={
            "test": ["CMD", "rabbitmq-diagnostics", "-q", "ping"],
            "interval": "15s",
            "timeout": "5s",
            "retries": 5,
            "start_period": "20s",
        },
        stateful=True,
        required_secret_env=("RABBITMQ_DEFAULT_PASS",),
    ),
    "kafka": ContainerImageSpec(
        repository="apache/kafka",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(9092,),
        data_mount_path="/var/lib/kafka/data",
        stateful=True,
    ),
    "nats": ContainerImageSpec(
        repository="nats",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(4222,),
        data_mount_path="/data",
        stateful=True,
    ),
    # Software reverse proxies / API gateways / web servers
    "nginx": ContainerImageSpec(
        repository="nginx",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(80, 443),
        healthcheck={
            "test": ["CMD-SHELL", "nginx -t"],
            "interval": "15s",
            "timeout": "5s",
            "retries": 3,
        },
    ),
    "caddy": ContainerImageSpec(
        repository="caddy",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(80, 443),
        data_mount_path="/data",
    ),
    "haproxy": ContainerImageSpec(
        repository="haproxy",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(443, 80),
    ),
    "traefik": ContainerImageSpec(
        repository="traefik",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(443, 80),
    ),
    "load_balancer": ContainerImageSpec(
        repository="traefik",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(443, 80),
    ),
    "apache_httpd": ContainerImageSpec(
        repository="httpd",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(80, 443),
    ),
    "kong_gateway": ContainerImageSpec(
        repository="kong",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(8000, 8443),
    ),
    "envoy_proxy": ContainerImageSpec(
        repository="envoyproxy/envoy",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080, 8443),
    ),
    "waf": ContainerImageSpec(
        repository="owasp/modsecurity-crs",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080, 8443),
    ),
    "bind_dns": ContainerImageSpec(
        repository="coredns/coredns",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(53,),
    ),
    # Identity / Secrets (container-capable products only; NOT active_directory or okta_entra_id)
    "keycloak": ContainerImageSpec(
        repository="quay.io/keycloak/keycloak",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080,),
        required_secret_env=("KEYCLOAK_ADMIN_PASSWORD",),
    ),
    "hashicorp_vault": ContainerImageSpec(
        repository="hashicorp/vault",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8200,),
        data_mount_path="/vault/file",
        stateful=True,
    ),
    # Enterprise / Web apps with official images (NOT exchange_server, NOT sap_erp)
    "odoo_erp": ContainerImageSpec(
        repository="odoo",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(8069,),
        data_mount_path="/var/lib/odoo",
        healthcheck={
            "test": ["CMD-SHELL", "curl -fsS http://127.0.0.1:8069/web/health || exit 1"],
            "interval": "30s",
            "timeout": "10s",
            "retries": 5,
            "start_period": "30s",
        },
        stateful=True,
        required_secret_env=("PASSWORD",),
    ),
    "nextcloud": ContainerImageSpec(
        repository="nextcloud",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(80,),
        data_mount_path="/var/www/html",
        stateful=True,
    ),
    "wordpress": ContainerImageSpec(
        repository="wordpress",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(80,),
        data_mount_path="/var/www/html",
        stateful=True,
    ),
    "jira_confluence": ContainerImageSpec(
        repository="atlassian/jira-software",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080,),
        data_mount_path="/var/atlassian/application-data/jira",
        stateful=True,
    ),
    # Storage (software containerizable only; NOT veeam_backup, NOT nfs_nas, NOT ceph_storage cluster)
    "minio": ContainerImageSpec(
        repository="minio/minio",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(9000, 9001),
        data_mount_path="/data",
        stateful=True,
        required_secret_env=("MINIO_ROOT_PASSWORD",),
    ),
    # Observability
    "prometheus": ContainerImageSpec(
        repository="prom/prometheus",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(9090,),
        data_mount_path="/prometheus",
        stateful=True,
    ),
    "grafana": ContainerImageSpec(
        repository="grafana/grafana",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(3000,),
        data_mount_path="/var/lib/grafana",
        stateful=True,
        required_secret_env=("GF_SECURITY_ADMIN_PASSWORD",),
    ),
    "loki_logging": ContainerImageSpec(
        repository="grafana/loki",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(3100,),
        data_mount_path="/loki",
        stateful=True,
    ),
    "zabbix": ContainerImageSpec(
        repository="zabbix/zabbix-server-pgsql",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(10051,),
        stateful=True,
    ),
    "wazuh": ContainerImageSpec(
        repository="wazuh/wazuh-manager",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(1514, 1515),
        data_mount_path="/var/ossec/data",
        stateful=True,
    ),
    # AI & Analytics
    "qdrant": ContainerImageSpec(
        repository="qdrant/qdrant",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(6333,),
        data_mount_path="/qdrant/storage",
        stateful=True,
    ),
    "clickhouse": ContainerImageSpec(
        repository="clickhouse/clickhouse-server",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8123, 9000),
        data_mount_path="/var/lib/clickhouse",
        stateful=True,
    ),
    "elasticsearch": ContainerImageSpec(
        repository="docker.elastic.co/elasticsearch/elasticsearch",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(9200,),
        data_mount_path="/usr/share/elasticsearch/data",
        stateful=True,
    ),
    "metabase_bi": ContainerImageSpec(
        repository="metabase/metabase",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(3000,),
    ),
    "airflow": ContainerImageSpec(
        repository="apache/airflow",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(8080,),
    ),
    "vllm_inference": ContainerImageSpec(
        repository="vllm/vllm-openai",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8000,),
    ),
    # DevOps & CI/CD
    "gitlab": ContainerImageSpec(
        repository="gitlab/gitlab-ce",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(80, 443),
        data_mount_path="/var/opt/gitlab",
        stateful=True,
    ),
    "jenkins": ContainerImageSpec(
        repository="jenkins/jenkins",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080,),
        data_mount_path="/var/jenkins_home",
        stateful=True,
    ),
    "argocd": ContainerImageSpec(
        repository="quay.io/argoproj/argocd",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080,),
    ),
    "sonarqube": ContainerImageSpec(
        repository="sonarqube",
        source_trust=ImageSourceKind.OFFICIAL,
        default_ports=(9000,),
        data_mount_path="/opt/sonarqube/data",
        stateful=True,
    ),
    "harbor": ContainerImageSpec(
        repository="goharbor/harbor-core",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8080,),
    ),
    "nexus_artifactory": ContainerImageSpec(
        repository="sonatype/nexus3",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(8081,),
        data_mount_path="/nexus-data",
        stateful=True,
    ),
    "wireguard": ContainerImageSpec(
        repository="lscr.io/linuxserver/wireguard",
        source_trust=ImageSourceKind.VERIFIED_THIRD_PARTY,
        default_ports=(51820,),
    ),
}

# Custom application workloads that CAN run in containers / K8s, but REQUIRE a user-supplied image or build context
CUSTOM_APP_WORKLOAD_TYPES: frozenset[str] = frozenset(
    {
        "fastapi",
        "backend",
        "microservice",
        "worker",
        "frontend",
        "react",
        "nextjs",
        "django_app",
        "nodejs_express",
        "golang_service",
        "php_laravel",
        "spring_boot",
        "dotnet_api",
        "app_basic",
    }
)

# Generic abstract Basic types that require concrete product/image configuration before container export
GENERIC_ABSTRACT_TYPES: frozenset[str] = frozenset(
    {
        "database_basic",
        "cache_basic",
        "queue_basic",
        "proxy_basic",
        "waf_basic",
        "iam_basic",
        "siem_basic",
    }
)

# Products that structurally CANNOT be deployed as Docker Compose / Kubernetes containers
NON_CONTAINERIZABLE_TYPES: frozenset[str] = frozenset(
    {
        # Physical & virtualization infrastructure
        "physical_server",
        "server_basic",
        "proxmox",
        "vmware_esxi",
        "vmware_workstation",
        "hyperv",
        "virtual_machine",
        "cloud_instance",
        "proxmox_lxc",
        # Operating systems
        "ubuntu",
        "debian",
        "almalinux",
        "windows_server",
        # Container platforms themselves (hosts/orchestrators, not services inside Compose)
        "docker",
        "podman",
        "kubernetes",
        "managed_k8s",
        # Windows / monolithic enterprise suites
        "active_directory",
        "exchange_server",
        "sap_erp",
        "veeam_backup",
        # Hardware / virtual network & security appliances
        "fortigate",
        "paloalto_panos",
        "cisco_asa",
        "pfsense",
        "citrix_netscaler",
        "f5_bigip",
        "mikrotik_routeros",
        "core_switch",
        "switch_basic",
        "firewall",
        "firewall_basic",
        "vpn",
        "vpn_basic",
        # Cloud managed / external SaaS
        "aws_rds",
        "cloudflare_waf",
        "okta_entra_id",
        "crowdstrike_edr",
        "serverless_faas",
        # Infrastructure storage / hypervisor networks
        "proxmox_network",
        "proxmox_storage",
        "ceph_storage",
        "nfs_nas",
        "storage",
        "storage_basic",
        "object_storage",
        "backup_storage",
        # Endpoints / OT
        "iot_gateway",
        "workstation_fleet",
    }
)

# Default ports for custom app workloads (used only when explicit ports are omitted)
WORKLOAD_DEFAULT_PORTS: dict[str, int] = {
    "fastapi": 8000,
    "django_app": 8000,
    "backend": 8080,
    "microservice": 8080,
    "golang_service": 8080,
    "spring_boot": 8080,
    "dotnet_api": 8080,
    "nodejs_express": 3000,
    "nextjs": 3000,
    "frontend": 80,
    "react": 80,
    "php_laravel": 8000,
    "app_basic": 8080,
    "database_basic": 5432,
    "cache_basic": 6379,
    "queue_basic": 5672,
    "proxy_basic": 443,
    "waf_basic": 443,
    "iam_basic": 8080,
}

# ---------------------------------------------------------------------------
# Verified Terraform Provider Adapters
# ---------------------------------------------------------------------------

TERRAFORM_PROVIDER_VERSIONS: dict[str, tuple[str, str]] = {
    "docker": ("kreuzwerker/docker", "~> 3.0"),
    "aws": ("hashicorp/aws", "~> 5.0"),
    "proxmox": ("bpg/proxmox", "~> 0.66"),
    "kubernetes": ("hashicorp/kubernetes", "~> 2.30"),
    "fortios": ("fortinetdev/fortios", "~> 1.21"),
    "cloudflare": ("cloudflare/cloudflare", "~> 4.0"),
}

TERRAFORM_RESOURCE_CATALOG: dict[str, TerraformAdapterSpec] = {
    "aws_rds": TerraformAdapterSpec(
        provider="aws",
        provider_source="hashicorp/aws",
        provider_version="~> 5.0",
        resource_type="aws_db_instance",
        conditional_reason="Requires AWS provider configuration and database engine parameters.",
    ),
    "object_storage": TerraformAdapterSpec(
        provider="aws",
        provider_source="hashicorp/aws",
        provider_version="~> 5.0",
        resource_type="aws_s3_bucket",
        requires_explicit_provider=False,
        conditional_reason="Assumes AWS S3 provider unless another cloud provider is specified.",
    ),
    "backup_storage": TerraformAdapterSpec(
        provider="aws",
        provider_source="hashicorp/aws",
        provider_version="~> 5.0",
        resource_type="aws_s3_bucket",
        requires_explicit_provider=True,
        conditional_reason="Backup storage requires explicit cloud provider (e.g. terraform_provider='aws').",
    ),
    "managed_k8s": TerraformAdapterSpec(
        provider="aws",
        provider_source="hashicorp/aws",
        provider_version="~> 5.0",
        resource_type="aws_eks_cluster",
        requires_explicit_provider=True,
        conditional_reason="Managed Kubernetes requires explicit provider (aws/azurerm/google) and VPC/IAM inputs.",
    ),
    "cloud_instance": TerraformAdapterSpec(
        provider="aws",
        provider_source="hashicorp/aws",
        provider_version="~> 5.0",
        resource_type="aws_instance",
        requires_explicit_provider=True,
        conditional_reason="Cloud VM requires explicit provider and AMI/instance_type configuration.",
    ),
    "virtual_machine": TerraformAdapterSpec(
        provider="proxmox",
        provider_source="bpg/proxmox",
        provider_version="~> 0.66",
        resource_type="proxmox_virtual_environment_vm",
        requires_explicit_provider=True,
        conditional_reason="Virtual Machine requires explicit hypervisor/cloud provider (e.g. hosted on Proxmox or terraform_provider='proxmox').",
    ),
    "proxmox_lxc": TerraformAdapterSpec(
        provider="proxmox",
        provider_source="bpg/proxmox",
        provider_version="~> 0.66",
        resource_type="proxmox_virtual_environment_container",
        requires_explicit_provider=False,
        conditional_reason="Uses bpg/proxmox provider for Proxmox LXC provisioning.",
    ),
    # Temporarily disabled until dedicated HCL resource emitters are implemented in `app.domain.iac`:
    # - serverless_faas (`aws_lambda_function`)
    # - proxmox_network (`proxmox_virtual_environment_network_linux_bridge`)
    # - fortigate (`fortios_firewall_policy`)
    # - cloudflare_waf (`cloudflare_ruleset`)
    # Components of these types can still be targeted via explicit `terraform_mode: "module"` or `"data"`.
}

# ---------------------------------------------------------------------------
# Strict OCI Image Reference, Tag & Resource Unit Validation
# ---------------------------------------------------------------------------

_OCI_REGISTRY_RE = re.compile(
    r"^(?:localhost|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?::\d{1,5})?$"
)
_OCI_PATH_SEG_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*$")
_OCI_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMPOSE_MEM_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([bBkKmMgG])$")
_K8S_MEM_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*(Ki|Mi|Gi|Ti|K|M|G|T)?$")
_CPU_RE = re.compile(r"^(\d+(?:\.\d+)?)(m)?$")


def validate_oci_tag(tag: str) -> tuple[bool, str | None]:
    """Validate an OCI image tag strictly (rejects spaces, quotes, control chars, shell/HCL tokens)."""
    if not tag:
        return False, "Tag obrazu kontenera nie może być pusty."
    if any(ch.isspace() for ch in tag):
        return False, f"Tag obrazu '{tag}' zawiera niedozwolone białe znaki (spacje)."
    if not _OCI_TAG_RE.match(tag):
        return False, f"Tag obrazu '{tag}' narusza składnię OCI ([A-Za-z0-9_][A-Za-z0-9._-]{{0,127}})."
    return True, None


def validate_image_reference(
    raw_image: str,
    *,
    explicit_source_trust: ImageSourceKind | None = None,
) -> ResolvedImage:
    """Parse and strictly validate an OCI image reference (repo[:tag][@sha256:...]).

    Never performs network requests or `docker pull`, and never claims registry existence.
    """
    ref = (raw_image or "").strip()
    if not ref:
        return ResolvedImage(None, None, None, None, None, False, (), ("Brak nazwy obrazu kontenera.",))
    if any(ch.isspace() for ch in ref) or "#" in ref or any(ord(ch) < 32 for ch in ref):
        return ResolvedImage(
            ref,
            None,
            None,
            None,
            None,
            False,
            (),
            (f"Nieprawidłowa składnia referencji obrazu '{ref}' (niedozwolone spacje, komentarze lub znaki sterujące).",),
        )

    digest: str | None = None
    body = ref
    if "@" in body:
        body, digest = body.split("@", 1)
        if not _OCI_DIGEST_RE.match(digest):
            return ResolvedImage(
                ref,
                None,
                None,
                digest,
                None,
                False,
                (),
                (f"Nieprawidłowy digest obrazu '{digest}' (wymagany format sha256:<64 hex>).",),
            )

    tag: str | None = None
    last_slash = body.rfind("/")
    last_colon = body.rfind(":")
    if last_colon > last_slash:
        repo = body[:last_colon]
        tag = body[last_colon + 1 :]
    else:
        repo = body

    if not repo:
        return ResolvedImage(ref, None, tag, digest, None, False, (), ("Brak ścieżki repozytorium obrazu.",))

    segments = repo.split("/")
    first_seg = segments[0]
    has_registry = ("." in first_seg or ":" in first_seg or first_seg == "localhost") and len(segments) > 1
    path_segments = segments[1:] if has_registry else segments
    if has_registry and not _OCI_REGISTRY_RE.match(first_seg):
        return ResolvedImage(
            ref,
            repo,
            tag,
            digest,
            None,
            False,
            (),
            (f"Nieprawidłowa nazwa rejestru OCI '{first_seg}'.",),
        )
    if not path_segments or any(not _OCI_PATH_SEG_RE.match(seg) for seg in path_segments):
        return ResolvedImage(
            ref,
            repo,
            tag,
            digest,
            None,
            False,
            (),
            (f"Nieprawidłowa ścieżka repozytorium obrazu '{repo}' (dozwolone wyłącznie małe litery, cyfry i ._-).",),
        )

    errors: list[str] = []
    warnings: list[str] = []
    if tag is not None:
        tag_ok, tag_err = validate_oci_tag(tag)
        if not tag_ok and tag_err:
            errors.append(tag_err)
        elif tag == "latest":
            warnings.append(
                f"Obraz '{ref}' używa zmiennego tagu ':latest' — zalecane jest przypięcie konkretnej wersji lub digestu @sha256."
            )
    elif digest is None:
        errors.append(
            f"Obraz '{ref}' nie posiada jawnego tagu wersji ani digestu @sha256 (automatyczne ':latest' jest zabronione)."
        )

    # Infer trust tier if not supplied
    source_trust = explicit_source_trust
    if source_trust is None:
        if not has_registry and len(path_segments) == 1:
            source_trust = ImageSourceKind.OFFICIAL
        else:
            known_repos = {spec.repository: spec.source_trust for spec in CONTAINER_IMAGE_REGISTRY.values()}
            source_trust = known_repos.get(repo, ImageSourceKind.CUSTOM)

    return ResolvedImage(
        reference=ref,
        repository=repo,
        tag=tag,
        digest=digest,
        source_trust=source_trust,
        valid=len(errors) == 0,
        warnings=tuple(warnings),
        errors=tuple(errors),
    )


def resolve_component_image(
    classification: ComponentClassification,
    node: Node,
) -> ResolvedImage:
    """Resolve and validate the container image for a component without fabricating images or `:latest`."""
    props = node.properties or {}
    dep_spec = classification.deployment_spec

    explicit_image = dep_spec.get("container_image") or props.get("image")
    explicit_trust_raw = dep_spec.get("image_source")
    explicit_trust = ImageSourceKind(explicit_trust_raw) if explicit_trust_raw in {e.value for e in ImageSourceKind} else None

    if isinstance(explicit_image, str) and explicit_image.strip():
        return validate_image_reference(explicit_image.strip(), explicit_source_trust=explicit_trust)

    if isinstance(dep_spec.get("build_context"), str) and dep_spec["build_context"].strip():
        # Local Dockerfile build context explicitly supplied by user (no fabricated image name)
        return ResolvedImage(
            reference=None,
            repository=None,
            tag=None,
            digest=None,
            source_trust=ImageSourceKind.CUSTOM,
            valid=True,
            warnings=(),
            errors=(),
        )

    spec = CONTAINER_IMAGE_REGISTRY.get(classification.type_key)
    if spec is None:
        if classification.custom_app_workload or classification.type_key in GENERIC_ABSTRACT_TYPES:
            return ResolvedImage(
                reference=None,
                repository=None,
                tag=None,
                digest=None,
                source_trust=None,
                valid=False,
                warnings=(),
                errors=(
                    f"Komponent '{node.name}' ({classification.type_key}) wymaga jawnego obrazu kontenera "
                    "`deployment_spec.container_image` (z przypiętym tagiem) lub `deployment_spec.build_context`."
                ,),
            )
        return ResolvedImage(
            reference=None,
            repository=None,
            tag=None,
            digest=None,
            source_trust=None,
            valid=False,
            warnings=(),
            errors=(
                f"Brak zaufanego mapowania obrazu kontenerowego w katalogu dla produktu '{classification.type_key}'. "
                "Podaj jawny `deployment_spec.container_image` albo zmień format docelowy.",
            ),
        )

    raw_version = classification.version
    if not raw_version or not raw_version.strip():
        return ResolvedImage(
            reference=None,
            repository=spec.repository,
            tag=None,
            digest=None,
            source_trust=spec.source_trust,
            valid=False,
            warnings=(),
            errors=(
                f"Komponent '{node.name}' ({classification.type_key}) nie ma określonej wersji (`version`) ani jawnego obrazu "
                "`deployment_spec.container_image` — generator nie stosuje automatycznie tagu ':latest'.",
            ),
        )

    ver = raw_version.strip()
    if ver.lower() == "latest":
        return ResolvedImage(
            reference=f"{spec.repository}:latest",
            repository=spec.repository,
            tag="latest",
            digest=None,
            source_trust=spec.source_trust,
            valid=False,
            warnings=(),
            errors=(
                f"Komponent '{node.name}' ma wersję 'latest' — określ konkretną przypiętą wersję lub jawny obraz z tagiem/digestem.",
            ),
        )

    # Preserve rabbitmq management plugin tag if explicitly enabled in runtime_stack
    tag = ver
    if classification.type_key == "rabbitmq":
        rstack = props.get("runtime_stack") if isinstance(props.get("runtime_stack"), list) else []
        has_mgmt = any(
            isinstance(item, dict) and item.get("key") == "rabbitmq_management" and item.get("enabled", True)
            for item in rstack
        )
        if has_mgmt and "management" not in tag:
            tag = f"{tag}-management"

    return validate_image_reference(
        f"{spec.repository}:{tag}",
        explicit_source_trust=explicit_trust or spec.source_trust,
    )


def validate_cpu_value(raw: Any) -> tuple[str | None, str | None]:
    """Validate CPU resource quantity and return normalized Compose decimal string or error."""
    if raw is None:
        return None, None
    if isinstance(raw, bool):
        return None, "Wartość CPU nie może być typu logicznego (boolean)."
    if isinstance(raw, (int, float)):
        if raw <= 0:
            return None, f"Limit CPU musi być dodatni (otrzymano {raw})."
        return f"{raw:g}", None
    if isinstance(raw, str):
        s = raw.strip()
        m = _CPU_RE.match(s)
        if not m:
            return None, f"Nieprawidłowa jednostka CPU '{raw}' (oczekiwano liczby dodatniej lub millicores np. '500m')."
        val = float(m.group(1))
        if m.group(2) == "m":
            val = val / 1000.0
        if val <= 0:
            return None, f"Limit CPU musi być dodatni (otrzymano '{raw}')."
        return f"{val:g}", None
    return None, f"Nieobsługiwany typ wartości CPU: {type(raw).__name__}."


def validate_memory_value(raw: Any, *, target: str = "docker_compose") -> tuple[str | None, str | None]:
    """Validate memory resource quantity and return normalized unit string for Compose (`M`/`G`) or K8s (`Mi`/`Gi`)."""
    if raw is None:
        return None, None
    if isinstance(raw, bool):
        return None, "Wartość pamięci RAM nie może być typu logicznego (boolean)."
    if isinstance(raw, (int, float)):
        if raw <= 0:
            return None, f"Limit pamięci musi być dodatni (otrzymano {raw})."
        mb = int(round(float(raw) * 1024))
        if mb <= 0:
            return None, f"Limit pamięci jest zbyt mały ({raw} GB)."
        return (f"{mb}Mi" if target == "kubernetes" else f"{mb}M"), None
    if isinstance(raw, str):
        s = raw.strip()
        m_c = _COMPOSE_MEM_RE.match(s)
        if m_c:
            val = float(m_c.group(1))
            unit = m_c.group(2).upper()
            if val <= 0:
                return None, f"Limit pamięci musi być dodatni (otrzymano '{raw}')."
            if target == "kubernetes":
                k_unit = {"B": "", "K": "Ki", "M": "Mi", "G": "Gi"}[unit]
                return f"{val:g}{k_unit}", None
            return f"{val:g}{unit}", None
        m_k = _K8S_MEM_RE.match(s)
        if m_k and m_k.group(2):
            val = float(m_k.group(1))
            ku = m_k.group(2)
            if val <= 0:
                return None, f"Limit pamięci musi być dodatni (otrzymano '{raw}')."
            if target == "kubernetes":
                return f"{val:g}{ku}", None
            c_map = {"Ki": "K", "Mi": "M", "Gi": "G", "Ti": "G", "K": "K", "M": "M", "G": "G", "T": "G"}
            if ku in ("Ti", "T"):
                val *= 1024
            return f"{val:g}{c_map[ku]}", None
        return None, f"Nieprawidłowa jednostka pamięci '{raw}' (użyj np. '512M', '2G', '2Gi')."
    return None, f"Nieobsługiwany typ wartości pamięci: {type(raw).__name__}."


# ---------------------------------------------------------------------------
# Component Classification Engine (reusing DOM-03, SIM-SEM & hierarchy)
# ---------------------------------------------------------------------------

_FIREWALL_KEYS: frozenset[str] = frozenset(
    {"fortigate", "paloalto_panos", "cisco_asa", "pfsense", "firewall", "firewall_basic"}
)
_NETWORK_APPLIANCE_KEYS: frozenset[str] = frozenset(
    {"citrix_netscaler", "f5_bigip", "mikrotik_routeros", "core_switch", "switch_basic", "vpn", "vpn_basic", "bgp_router"}
)
_BACKUP_KEYS: frozenset[str] = frozenset({"veeam_backup", "backup_storage"})
_EXTERNAL_SAAS_KEYS: frozenset[str] = frozenset({"cloudflare_waf", "okta_entra_id", "crowdstrike_edr"})
_MANAGED_CLOUD_TYPES: frozenset[str] = frozenset({"aws_rds", "managed_k8s", "serverless_faas", "object_storage"})


def _resolve_component_class(
    node: Node,
    ctype: ComponentType,
    platform_info: dict[str, Any],
    dep_spec: dict[str, Any],
    explicit_mode: DeploymentMode | None,
) -> ComponentClass:
    tk = node.type_key
    cat = ctype.category
    scope = getattr(ctype, "presentation_scope", "main_graph") or "main_graph"

    if scope == "blueprint_only" or cat == "Blueprint Resource":
        return ComponentClass.BLUEPRINT_RESOURCE
    if cat == "Business":
        return ComponentClass.BUSINESS_PROCESS
    if cat == "Endpoints & OT":
        return ComponentClass.ENDPOINT_OT
    if cat == "Operating system":
        return ComponentClass.OPERATING_SYSTEM

    # Explicit external / managed cloud overrides
    if explicit_mode == DeploymentMode.EXTERNAL_SERVICE:
        return ComponentClass.EXTERNAL_SERVICE
    if explicit_mode == DeploymentMode.MANAGED_CLOUD:
        return ComponentClass.MANAGED_CLOUD_SERVICE

    if tk in _EXTERNAL_SAAS_KEYS:
        return ComponentClass.EXTERNAL_SERVICE
    if tk in _MANAGED_CLOUD_TYPES:
        return ComponentClass.MANAGED_CLOUD_SERVICE

    # Hypervisors & hypervisor clusters
    if platform_info["platform_kind"] == "hypervisor" or tk in ("proxmox", "vmware_esxi", "vmware_workstation", "hyperv"):
        if explicit_mode == DeploymentMode.HYPERVISOR_CLUSTER or "cluster" in node.name.lower():
            return ComponentClass.HYPERVISOR_CLUSTER
        return ComponentClass.HYPERVISOR

    # Physical servers, facilities & VMs
    if tk in ("physical_server", "server_basic", "datacenter_facility", "power_feed", "ups_pdu"):
        return ComponentClass.PHYSICAL_SERVER
    if tk in ("virtual_machine", "cloud_instance", "proxmox_lxc"):
        return ComponentClass.VIRTUAL_MACHINE

    # Container runtimes & K8s clusters
    if platform_info["platform_kind"] == "container_host" or tk in ("docker", "podman"):
        return ComponentClass.CONTAINER_RUNTIME
    if tk == "kubernetes":
        return ComponentClass.KUBERNETES_CLUSTER

    # Networks
    if tk in ("subnet", "proxmox_network", "backbone_network"):
        return ComponentClass.NETWORK

    # Firewalls & network appliances
    if tk in _FIREWALL_KEYS:
        return ComponentClass.FIREWALL
    if tk in _NETWORK_APPLIANCE_KEYS:
        return ComponentClass.NETWORK_APPLIANCE

    # Backup services
    if tk in _BACKUP_KEYS:
        return ComponentClass.BACKUP_SERVICE

    # Identity services
    profile = resolve_profile_name(tk, cat, ctype.resource_role, scope)
    if profile == "identity":
        return ComponentClass.IDENTITY_SERVICE
    if profile == "database":
        return ComponentClass.DATABASE
    if profile == "cache":
        return ComponentClass.CACHE
    if profile == "messaging":
        return ComponentClass.MESSAGING
    if profile == "storage":
        return ComponentClass.STORAGE
    if profile == "observability":
        return ComponentClass.OBSERVABILITY

    if explicit_mode == DeploymentMode.CONTAINER:
        return ComponentClass.CONTAINER
    return ComponentClass.APPLICATION


def _resolve_hosting_graph(model: Model) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Extract direct host mapping (`HOSTED_ON` / `DEPLOYED_ON` / `parent_id`) from the infrastructure graph."""
    direct_host: dict[str, str] = {}
    deployed_targets: dict[str, list[str]] = {}
    nodes_by_id = {n.id: n for n in model.components}

    for edge in model.relationships:
        if edge.source not in nodes_by_id or edge.target not in nodes_by_id:
            continue
        if edge.type_key == "HOSTED_ON":
            direct_host[edge.source] = edge.target
        elif edge.type_key == "DEPLOYED_ON":
            deployed_targets.setdefault(edge.source, []).append(edge.target)

    # Fallback to parent_id when no explicit HOSTED_ON is present
    for node in model.components:
        if node.id not in direct_host and node.parent_id and node.parent_id in nodes_by_id:
            direct_host[node.id] = node.parent_id

    return direct_host, deployed_targets


def _walk_host_chain(node_id: str, direct_host: dict[str, str], deployed_targets: dict[str, list[str]]) -> tuple[str, ...]:
    chain: list[str] = []
    seen = {node_id}
    cur = direct_host.get(node_id) or (deployed_targets.get(node_id) or [None])[0]
    while cur and cur not in seen:
        chain.append(cur)
        seen.add(cur)
        cur = direct_host.get(cur) or (deployed_targets.get(cur) or [None])[0]
    return tuple(chain)


def classify_model_components(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
) -> dict[str, ComponentClassification]:
    """Deterministically classify every component in `model`, separating infrastructure role from deployment mode."""
    nodes_by_id = {n.id: n for n in model.components}
    direct_host, deployed_targets = _resolve_hosting_graph(model)
    result: dict[str, ComponentClassification] = {}

    for node in model.components:
        ctype = types[(node.type_key, node.type_version)]
        props = node.properties or {}
        dep_spec = dict(props.get("deployment_spec") or {}) if isinstance(props.get("deployment_spec"), dict) else {}

        raw_mode = dep_spec.get("deployment_mode") or props.get("deployment_mode")
        explicit_mode: DeploymentMode | None = None
        if isinstance(raw_mode, str) and raw_mode in {m.value for m in DeploymentMode}:
            explicit_mode = DeploymentMode(raw_mode)

        platform_info = classify_infrastructure_platform(
            node.type_key,
            ctype.category,
            ctype.resource_role,
            props,
        )
        comp_class = _resolve_component_class(node, ctype, platform_info, dep_spec, explicit_mode)
        internal = is_internal_node(node, types)
        host_chain = _walk_host_chain(node.id, direct_host, deployed_targets)
        if not host_chain and node.parent_id:
            host_chain = tuple(get_ancestor_chain(node.id, nodes_by_id))

        direct_host_id = host_chain[0] if host_chain else None
        direct_host_node = nodes_by_id.get(direct_host_id) if direct_host_id else None
        direct_host_type_key = direct_host_node.type_key if direct_host_node else None

        # Determine hosting platform kinds along ancestor chain
        chain_types = [nodes_by_id[hid].type_key for hid in host_chain if hid in nodes_by_id]
        hosted_on_docker = any(tk in ("docker", "podman") for tk in chain_types)
        hosted_on_k8s = any(tk in ("kubernetes", "managed_k8s", "k8s_namespace") for tk in chain_types)
        hosted_on_hypervisor = any(tk in ("proxmox", "vmware_esxi", "vmware_workstation", "hyperv") for tk in chain_types)
        hosted_on_vm = any(tk in ("virtual_machine", "cloud_instance", "proxmox_lxc") for tk in chain_types)
        hosted_on_bare_metal = any(tk in ("physical_server", "server_basic") for tk in chain_types)

        container_capable = (
            node.type_key not in NON_CONTAINERIZABLE_TYPES
            and comp_class
            not in (
                ComponentClass.PHYSICAL_SERVER,
                ComponentClass.HYPERVISOR,
                ComponentClass.HYPERVISOR_CLUSTER,
                ComponentClass.VIRTUAL_MACHINE,
                ComponentClass.OPERATING_SYSTEM,
                ComponentClass.CONTAINER_RUNTIME,
                ComponentClass.KUBERNETES_CLUSTER,
                ComponentClass.FIREWALL,
                ComponentClass.NETWORK_APPLIANCE,
                ComponentClass.BACKUP_SERVICE,
                ComponentClass.EXTERNAL_SERVICE,
                ComponentClass.MANAGED_CLOUD_SERVICE,
                ComponentClass.BUSINESS_PROCESS,
                ComponentClass.ENDPOINT_OT,
            )
            and (not internal or node.type_key in ("k8s_deployment", "k8s_pod"))
        )
        # Active Directory is strictly Windows Domain Services even though profile is "identity"
        if node.type_key == "active_directory":
            container_capable = False

        # Resolve effective deployment mode (explicit > hosting graph > inherent class default)
        if explicit_mode is not None:
            eff_mode = explicit_mode
            mode_explicit = True
        elif comp_class == ComponentClass.BUSINESS_PROCESS:
            eff_mode = DeploymentMode.LOGICAL_ONLY
            mode_explicit = False
        elif comp_class == ComponentClass.PHYSICAL_SERVER:
            eff_mode = DeploymentMode.BARE_METAL
            mode_explicit = False
        elif comp_class == ComponentClass.HYPERVISOR_CLUSTER:
            eff_mode = DeploymentMode.HYPERVISOR_CLUSTER
            mode_explicit = False
        elif comp_class == ComponentClass.HYPERVISOR:
            eff_mode = DeploymentMode.HYPERVISOR
            mode_explicit = False
        elif comp_class == ComponentClass.VIRTUAL_MACHINE:
            eff_mode = DeploymentMode.VIRTUAL_MACHINE
            mode_explicit = False
        elif comp_class == ComponentClass.OPERATING_SYSTEM:
            eff_mode = DeploymentMode.OS_SERVICE
            mode_explicit = False
        elif comp_class in (ComponentClass.CONTAINER_RUNTIME, ComponentClass.KUBERNETES_CLUSTER):
            eff_mode = DeploymentMode.OS_SERVICE if comp_class == ComponentClass.CONTAINER_RUNTIME else DeploymentMode.MANAGED_CLOUD if node.type_key == "managed_k8s" else DeploymentMode.VM_WORKLOAD
            mode_explicit = False
        elif comp_class == ComponentClass.NETWORK:
            eff_mode = DeploymentMode.NETWORK_SEGMENT
            mode_explicit = False
        elif comp_class in (ComponentClass.FIREWALL, ComponentClass.NETWORK_APPLIANCE):
            eff_mode = DeploymentMode.VIRTUAL_APPLIANCE if hosted_on_hypervisor else DeploymentMode.APPLIANCE
            mode_explicit = False
        elif comp_class == ComponentClass.MANAGED_CLOUD_SERVICE:
            eff_mode = DeploymentMode.MANAGED_CLOUD
            mode_explicit = False
        elif comp_class == ComponentClass.EXTERNAL_SERVICE:
            eff_mode = DeploymentMode.EXTERNAL_SERVICE
            mode_explicit = False
        elif comp_class == ComponentClass.BACKUP_SERVICE:
            eff_mode = DeploymentMode.MANAGED_CLOUD if node.type_key == "backup_storage" else DeploymentMode.OS_SERVICE
            mode_explicit = False
        elif node.type_key in ("active_directory", "exchange_server", "sap_erp", "veeam_backup"):
            eff_mode = DeploymentMode.VM_WORKLOAD if (hosted_on_hypervisor or hosted_on_vm) else DeploymentMode.OS_SERVICE
            mode_explicit = False
        elif comp_class == ComponentClass.STORAGE and node.type_key in ("storage", "storage_basic", "nfs_nas", "ceph_storage", "proxmox_storage"):
            eff_mode = DeploymentMode.STORAGE_VOLUME if node.type_key == "storage" and dep_spec.get("volume_name") else DeploymentMode.OS_SERVICE
            mode_explicit = False
        elif comp_class == ComponentClass.BLUEPRINT_RESOURCE:
            if node.type_key in ("k8s_deployment", "k8s_pod"):
                eff_mode = DeploymentMode.KUBERNETES_WORKLOAD
            else:
                eff_mode = DeploymentMode.LOGICAL_ONLY
            mode_explicit = False
        elif hosted_on_docker:
            eff_mode = DeploymentMode.CONTAINER
            mode_explicit = False
        elif hosted_on_k8s:
            eff_mode = DeploymentMode.KUBERNETES_WORKLOAD
            mode_explicit = False
        elif hosted_on_hypervisor and not hosted_on_vm:
            # Hosted directly on a hypervisor (e.g., Proxmox) without a container runtime -> VM/OS workload, not container!
            eff_mode = DeploymentMode.VM_WORKLOAD
            mode_explicit = False
        elif hosted_on_vm:
            # Hosted on a VM without an explicit container runtime -> unspecified (evaluated conditionally with explicit assumption)
            eff_mode = DeploymentMode.UNSPECIFIED
            mode_explicit = False
        elif hosted_on_bare_metal:
            eff_mode = DeploymentMode.OS_SERVICE
            mode_explicit = False
        else:
            eff_mode = DeploymentMode.UNSPECIFIED
            mode_explicit = False

        # Resolve runtime environment
        raw_rt = dep_spec.get("runtime_environment")
        if isinstance(raw_rt, str) and raw_rt.strip():
            runtime_env = raw_rt.strip()
        elif hosted_on_docker:
            runtime_env = next((tk for tk in chain_types if tk in ("docker", "podman")), "docker")
        elif hosted_on_k8s:
            runtime_env = "kubernetes"
        elif eff_mode == DeploymentMode.CONTAINER:
            runtime_env = "docker_compose"
        elif eff_mode == DeploymentMode.KUBERNETES_WORKLOAD:
            runtime_env = "kubernetes"
        elif eff_mode in (DeploymentMode.MANAGED_CLOUD, DeploymentMode.EXTERNAL_SERVICE):
            runtime_env = str(props.get("cloud_provider") or props.get("provider") or "external")
        elif hosted_on_hypervisor:
            runtime_env = next((tk for tk in chain_types if tk in ("proxmox", "vmware_esxi", "vmware_workstation", "hyperv")), "hypervisor")
        elif node.type_key in ("active_directory", "exchange_server", "veeam_backup", "windows_server", "hyperv"):
            runtime_env = "windows"
        elif hosted_on_vm:
            runtime_env = "virtual_machine"
        elif hosted_on_bare_metal:
            runtime_env = "bare_metal"
        else:
            runtime_env = "unspecified"

        # Resolve deployment boundary (ensures containers on different Docker hosts or VMs NEVER merge into one Compose file!)
        compose_project = dep_spec.get("compose_project")
        if isinstance(compose_project, str) and compose_project.strip():
            boundary_id = f"compose:{compose_project.strip()}"
            boundary_label = f"Compose project: {compose_project.strip()}"
        else:
            # Find nearest execution boundary host in chain: docker/podman > k8s > vm > physical_server
            boundary_node: Node | None = None
            for hid in host_chain:
                hnode = nodes_by_id.get(hid)
                if not hnode:
                    continue
                if hnode.type_key in ("docker", "podman", "kubernetes", "managed_k8s", "virtual_machine", "cloud_instance", "physical_server"):
                    boundary_node = hnode
                    break
            if boundary_node is not None:
                boundary_id = f"host:{boundary_node.id}"
                boundary_label = f"{boundary_node.name} ({boundary_node.type_key})"
            else:
                boundary_id = "default"
                boundary_label = "Domyślny zakres wdrożenia"

        raw_ver = props.get("version")
        version_str = str(raw_ver).strip() if raw_ver is not None and str(raw_ver).strip() else None

        is_external = (
            comp_class in (ComponentClass.EXTERNAL_SERVICE, ComponentClass.MANAGED_CLOUD_SERVICE)
            or eff_mode in (DeploymentMode.EXTERNAL_SERVICE, DeploymentMode.MANAGED_CLOUD)
        )

        result[node.id] = ComponentClassification(
            component_id=node.id,
            component_uid=node.component_uid,
            name=node.name,
            type_key=node.type_key,
            product_label=ctype.label,
            category=ctype.category,
            resource_role=ctype.resource_role,
            component_class=comp_class,
            deployment_mode=eff_mode,
            deployment_mode_explicit=mode_explicit,
            runtime_environment=runtime_env,
            version=version_str,
            host_id=direct_host_id,
            host_name=direct_host_node.name if direct_host_node else None,
            host_type_key=direct_host_type_key,
            host_chain=host_chain,
            deployment_boundary_id=boundary_id,
            deployment_boundary_label=boundary_label,
            container_capable=container_capable,
            custom_app_workload=node.type_key in CUSTOM_APP_WORKLOAD_TYPES,
            is_internal=internal,
            is_external=is_external,
            deployment_spec=dep_spec,
        )

    return result


# ---------------------------------------------------------------------------
# Backend Single Source of Truth for Registry-Level Component IaC Profile
# ---------------------------------------------------------------------------

def _native_config_label(type_key: str, category: str) -> str | None:
    if type_key in ("rabbitmq", "queue_basic"):
        return "RabbitMQ definitions.json"
    if category == "Database" or type_key == "database_basic":
        return "SQL bootstrap (init.sql)"
    if type_key in ("nginx", "proxy_basic", "caddy", "haproxy", "apache_httpd", "traefik", "load_balancer"):
        return "Konfiguracja Reverse Proxy (.conf)"
    return None


def get_type_iac_profile(ctype: ComponentType) -> dict[str, Any]:
    """Return authoritative backend IaC capability profile for a ComponentType (exposed via `/registry/components`).

    Replaces duplicated static component lists on the frontend.
    """
    tk = ctype.key
    cat = ctype.category
    scope = getattr(ctype, "presentation_scope", "main_graph") or "main_graph"

    # Non-IaC entities: Business processes, OT endpoints, blueprint sub-resources, bare-metal & L2/L3 hardware
    if (
        cat in ("Business", "Endpoints & OT", "Blueprint Resource")
        or scope == "blueprint_only"
        or tk in ("physical_server", "server_basic", "core_switch", "switch_basic", "mikrotik_routeros")
    ):
        return {
            "tab_visible": False,
            "container_capable": False,
            "import_formats": [],
            "allow_auto_detect": False,
            "default_import_format": "auto",
            "export_formats": [],
            "default_export_format": "terraform",
            "native_config_supported": False,
            "native_config_label": None,
            "default_image_repository": None,
            "image_source_trust": None,
        }

    # RabbitMQ
    if tk in ("rabbitmq", "queue_basic"):
        img = CONTAINER_IMAGE_REGISTRY.get(tk)
        return {
            "tab_visible": True,
            "container_capable": True,
            "import_formats": ["rabbitmq_definitions", "docker_compose", "kubernetes", "terraform"],
            "allow_auto_detect": True,
            "default_import_format": "auto",
            "export_formats": ["component_config", "docker_compose", "kubernetes", "terraform"],
            "default_export_format": "component_config",
            "native_config_supported": True,
            "native_config_label": _native_config_label(tk, cat),
            "default_image_repository": img.repository if img else None,
            "image_source_trust": img.source_trust.value if img else None,
        }

    # Kubernetes platforms
    if tk in ("kubernetes", "managed_k8s"):
        return {
            "tab_visible": True,
            "container_capable": False,
            "import_formats": ["kubernetes", "terraform"],
            "allow_auto_detect": True,
            "default_import_format": "auto",
            "export_formats": ["kubernetes", "terraform"],
            "default_export_format": "kubernetes",
            "native_config_supported": False,
            "native_config_label": None,
            "default_image_repository": None,
            "image_source_trust": None,
        }

    # Docker / Podman container hosts
    if tk in ("docker", "podman"):
        return {
            "tab_visible": True,
            "container_capable": False,
            "import_formats": ["docker_compose", "terraform"],
            "allow_auto_detect": True,
            "default_import_format": "auto",
            "export_formats": ["docker_compose", "terraform"],
            "default_export_format": "docker_compose",
            "native_config_supported": False,
            "native_config_label": None,
            "default_image_repository": None,
            "image_source_trust": None,
        }

    # Non-containerizable infrastructure, hypervisors, VMs, OS, appliances, Windows/monolithic suites, managed cloud
    if tk in NON_CONTAINERIZABLE_TYPES or cat in ("Compute", "Operating system") or tk == "subnet":
        tf_supported = tk in TERRAFORM_RESOURCE_CATALOG or tk in ("subnet", "proxmox", "vmware_esxi")
        # Windows enterprise apps (AD DS, Exchange, Veeam, SAP) and hypervisors are NOT Compose/K8s targets!
        return {
            "tab_visible": tf_supported or tk in ("active_directory", "exchange_server", "veeam_backup", "sap_erp"),
            "container_capable": False,
            "import_formats": ["terraform"] if tf_supported else [],
            "allow_auto_detect": False,
            "default_import_format": "terraform",
            "export_formats": ["terraform"],
            "default_export_format": "terraform",
            "native_config_supported": False,
            "native_config_label": None,
            "default_image_repository": None,
            "image_source_trust": None,
        }

    # Container-capable software services (PostgreSQL, Odoo, Nginx, Redis, Kafka, FastAPI, etc.)
    img = CONTAINER_IMAGE_REGISTRY.get(tk)
    native_label = _native_config_label(tk, cat)
    export_formats = ["docker_compose", "kubernetes", "terraform"]
    if native_label:
        export_formats.append("component_config")
    return {
        "tab_visible": True,
        "container_capable": True,
        "import_formats": ["docker_compose", "kubernetes", "terraform"],
        "allow_auto_detect": True,
        "default_import_format": "auto",
        "export_formats": export_formats,
        "default_export_format": "docker_compose",
        "native_config_supported": native_label is not None,
        "native_config_label": native_label,
        "default_image_repository": img.repository if img else None,
        "image_source_trust": img.source_trust.value if img else None,
    }
