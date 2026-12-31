"""Multi-source Vulnerability Intelligence Database (CISA KEV, NIST NVD API v2, OSV.dev) & Model Scanner."""
from __future__ import annotations

import logging
import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import APP_VERSION, NVD_API_KEY, VULN_FETCH_TIMEOUT_SEC
from app.core.security import validate_safe_http_url
from app.domain.schemas import Model, VulnerabilityCreate, VulnerabilitySyncRequest
from app.domain.validation import validate_model
from app.persistence.models import Vulnerability, VulnerabilitySyncRun
from app.domain.hierarchy import compute_parent_rollups, is_internal_node, resolve_stack_reference_node
from app.domain.misconfigurations import get_misconfigs_by_codes_db
from app.domain.semantics.catalog_contract import SimulationSupportStatus
from app.domain.sim_engine.misconfigurations import get_misconfiguration_definition
from app.domain.sim_engine.vulnerabilities import (
    VersionMatchStatus,
    classify_legacy_impact_types,
    evaluate_version_match,
    get_vulnerability_definition,
    is_availability_only_impact,
)
from app.registry.versions import find_version_spec

log = logging.getLogger("infratwin.vulnerabilities")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API_URL = "https://api.osv.dev/v1/query"

USER_AGENT = f"InfraTwin-Studio/{APP_VERSION} (+https://github.com/redlinski-robert/infratwin-studio)"

# Product intelligence mapping: InfraTwin component type_key -> real feed identifiers
PRODUCT_CATALOG: dict[str, dict[str, Any]] = {
    "postgresql": {
        "nvd_keyword": "postgresql",
        "osv": {"ecosystem": "Debian", "name": "postgresql-15"},
        "kev_terms": ["postgresql"],
        "vendor": "PostgreSQL Global Development Group",
        "product_name": "PostgreSQL",
    },
    "mysql": {
        "nvd_keyword": "mysql server",
        "osv": {"ecosystem": "Debian", "name": "mariadb"},
        "kev_terms": ["mysql"],
        "vendor": "Oracle",
        "product_name": "MySQL",
    },
    "mssql": {
        "nvd_keyword": "microsoft sql server",
        "osv": None,
        "kev_terms": ["sql server"],
        "vendor": "Microsoft",
        "product_name": "SQL Server",
    },
    "oracle": {
        "nvd_keyword": "oracle database",
        "osv": None,
        "kev_terms": ["oracle database", "oracle weblogic"],
        "vendor": "Oracle",
        "product_name": "Oracle Database",
    },
    "neo4j": {
        "nvd_keyword": "neo4j",
        "osv": {"ecosystem": "Maven", "name": "org.neo4j:neo4j"},
        "kev_terms": ["neo4j"],
        "vendor": "Neo4j",
        "product_name": "Neo4j Graph Database",
    },
    "mongodb": {
        "nvd_keyword": "mongodb server",
        "osv": {"ecosystem": "Debian", "name": "mongodb"},
        "kev_terms": ["mongodb"],
        "vendor": "MongoDB",
        "product_name": "MongoDB",
    },
    "redis": {
        "nvd_keyword": "redis",
        "osv": {"ecosystem": "Debian", "name": "redis"},
        "kev_terms": ["redis"],
        "vendor": "Redis",
        "product_name": "Redis",
    },
    "nginx": {
        "nvd_keyword": "nginx",
        "osv": {"ecosystem": "Debian", "name": "nginx"},
        "kev_terms": ["nginx"],
        "vendor": "F5 / NGINX",
        "product_name": "NGINX",
    },
    "caddy": {
        "nvd_keyword": "caddy server",
        "osv": {"ecosystem": "Go", "name": "github.com/caddyserver/caddy/v2"},
        "kev_terms": ["caddy"],
        "vendor": "Caddy",
        "product_name": "Caddy Server",
    },
    "haproxy": {
        "nvd_keyword": "haproxy",
        "osv": {"ecosystem": "Debian", "name": "haproxy"},
        "kev_terms": ["haproxy"],
        "vendor": "HAProxy Technologies",
        "product_name": "HAProxy",
    },
    "fastapi": {
        "nvd_keyword": "fastapi starlette",
        "osv": {"ecosystem": "PyPI", "name": "starlette"},
        "kev_terms": ["fastapi", "starlette"],
        "vendor": "Tiangolo / Encode",
        "product_name": "FastAPI / Starlette",
    },
    "react": {
        "nvd_keyword": "react-dom",
        "osv": {"ecosystem": "npm", "name": "react-dom"},
        "kev_terms": ["react"],
        "vendor": "Meta",
        "product_name": "React",
    },
    "rabbitmq": {
        "nvd_keyword": "rabbitmq",
        "osv": {"ecosystem": "Debian", "name": "rabbitmq-server"},
        "kev_terms": ["rabbitmq"],
        "vendor": "Broadcom / VMware",
        "product_name": "RabbitMQ",
    },
    "kafka": {
        "nvd_keyword": "apache kafka",
        "osv": {"ecosystem": "Maven", "name": "org.apache.kafka:kafka-clients"},
        "kev_terms": ["apache kafka", "kafka"],
        "vendor": "Apache",
        "product_name": "Apache Kafka",
    },
    "ubuntu": {
        "nvd_keyword": "ubuntu linux kernel",
        "osv": {"ecosystem": "Ubuntu", "name": "linux"},
        "kev_terms": ["ubuntu", "linux kernel"],
        "vendor": "Canonical",
        "product_name": "Ubuntu Linux",
    },
    "debian": {
        "nvd_keyword": "debian openssh",
        "osv": {"ecosystem": "Debian", "name": "openssh"},
        "kev_terms": ["debian", "openssh"],
        "vendor": "Debian",
        "product_name": "Debian Linux",
    },
    "windows_server": {
        "nvd_keyword": "windows server",
        "osv": None,
        "kev_terms": ["windows server", "microsoft windows"],
        "vendor": "Microsoft",
        "product_name": "Windows Server",
    },
    "docker": {
        "nvd_keyword": "docker runc",
        "osv": {"ecosystem": "Go", "name": "github.com/opencontainers/runc"},
        "kev_terms": ["docker", "runc"],
        "vendor": "Docker / OCI",
        "product_name": "Docker / runc",
    },
    "kubernetes": {
        "nvd_keyword": "kubernetes",
        "osv": {"ecosystem": "Go", "name": "k8s.io/kubernetes"},
        "kev_terms": ["kubernetes", "ingress-nginx"],
        "vendor": "CNCF",
        "product_name": "Kubernetes",
    },
    "grafana": {
        "nvd_keyword": "grafana",
        "osv": {"ecosystem": "Go", "name": "github.com/grafana/grafana"},
        "kev_terms": ["grafana"],
        "vendor": "Grafana Labs",
        "product_name": "Grafana",
    },
    "prometheus": {
        "nvd_keyword": "prometheus",
        "osv": {"ecosystem": "Go", "name": "github.com/prometheus/prometheus"},
        "kev_terms": ["prometheus"],
        "vendor": "CNCF",
        "product_name": "Prometheus",
    },
    "zabbix": {
        "nvd_keyword": "zabbix",
        "osv": {"ecosystem": "Debian", "name": "zabbix"},
        "kev_terms": ["zabbix"],
        "vendor": "Zabbix",
        "product_name": "Zabbix",
    },
    "vpn": {
        "nvd_keyword": "fortios ssl vpn",
        "osv": None,
        "kev_terms": ["vpn", "fortios", "ivanti", "palo alto", "globalprotect"],
        "vendor": "VPN Gateway Vendors",
        "product_name": "SSL/IPSec VPN Gateway",
    },
    "firewall": {
        "nvd_keyword": "pan-os firewall",
        "osv": None,
        "kev_terms": ["firewall", "pan-os", "fortigate", "cisco asa"],
        "vendor": "Network Security Vendors",
        "product_name": "Next-Gen Firewall",
    },
    "waf": {
        "nvd_keyword": "modsecurity waf",
        "osv": None,
        "kev_terms": ["waf", "big-ip", "modsecurity", "citrix netscaler"],
        "vendor": "WAF Vendors",
        "product_name": "Web Application Firewall",
    },
    "fortigate": {
        "nvd_keyword": "fortinet fortios",
        "osv": None,
        "kev_terms": ["fortinet", "fortios", "fortigate"],
        "vendor": "Fortinet",
        "product_name": "FortiGate / FortiOS",
    },
    "paloalto_panos": {
        "nvd_keyword": "palo alto pan-os",
        "osv": None,
        "kev_terms": ["palo alto", "pan-os", "globalprotect"],
        "vendor": "Palo Alto Networks",
        "product_name": "PAN-OS NGFW",
    },
    "pfsense": {
        "nvd_keyword": "pfsense",
        "osv": None,
        "kev_terms": ["pfsense", "opnsense"],
        "vendor": "Netgate / pfSense",
        "product_name": "pfSense / OPNsense",
    },
    "keycloak": {
        "nvd_keyword": "keycloak",
        "osv": {"ecosystem": "Maven", "name": "org.keycloak:keycloak-core"},
        "kev_terms": ["keycloak"],
        "vendor": "Red Hat / CNCF",
        "product_name": "Keycloak IAM",
    },
    "active_directory": {
        "nvd_keyword": "windows active directory",
        "osv": None,
        "kev_terms": ["active directory", "netlogon", "kerberos"],
        "vendor": "Microsoft",
        "product_name": "Active Directory",
    },
    "hashicorp_vault": {
        "nvd_keyword": "hashicorp vault",
        "osv": {"ecosystem": "Go", "name": "github.com/hashicorp/vault"},
        "kev_terms": ["hashicorp vault"],
        "vendor": "HashiCorp",
        "product_name": "HashiCorp Vault",
    },
    "wazuh": {
        "nvd_keyword": "wazuh",
        "osv": None,
        "kev_terms": ["wazuh"],
        "vendor": "Wazuh",
        "product_name": "Wazuh SIEM/XDR",
    },
    "elasticsearch": {
        "nvd_keyword": "elasticsearch",
        "osv": {"ecosystem": "Maven", "name": "org.elasticsearch:elasticsearch"},
        "kev_terms": ["elasticsearch", "kibana"],
        "vendor": "Elastic",
        "product_name": "Elasticsearch",
    },
    "clickhouse": {
        "nvd_keyword": "clickhouse",
        "osv": None,
        "kev_terms": ["clickhouse"],
        "vendor": "ClickHouse",
        "product_name": "ClickHouse",
    },
    "minio": {
        "nvd_keyword": "minio",
        "osv": {"ecosystem": "Go", "name": "github.com/minio/minio"},
        "kev_terms": ["minio"],
        "vendor": "MinIO",
        "product_name": "MinIO Object Storage",
    },
    "vllm_inference": {
        "nvd_keyword": "ollama",
        "osv": {"ecosystem": "Go", "name": "github.com/ollama/ollama"},
        "kev_terms": ["ollama", "vllm"],
        "vendor": "Ollama / vLLM",
        "product_name": "LLM Inference Server",
    },
    "airflow": {
        "nvd_keyword": "apache airflow",
        "osv": {"ecosystem": "PyPI", "name": "apache-airflow"},
        "kev_terms": ["apache airflow", "airflow"],
        "vendor": "Apache",
        "product_name": "Apache Airflow",
    },
    "gitlab": {
        "nvd_keyword": "gitlab",
        "osv": None,
        "kev_terms": ["gitlab"],
        "vendor": "GitLab",
        "product_name": "GitLab CE/EE",
    },
    "jenkins": {
        "nvd_keyword": "jenkins",
        "osv": {"ecosystem": "Maven", "name": "org.jenkins-ci.main:jenkins-core"},
        "kev_terms": ["jenkins"],
        "vendor": "Jenkins",
        "product_name": "Jenkins CI/CD",
    },
    "harbor": {
        "nvd_keyword": "goharbor harbor",
        "osv": {"ecosystem": "Go", "name": "github.com/goharbor/harbor"},
        "kev_terms": ["harbor"],
        "vendor": "CNCF",
        "product_name": "Harbor Registry",
    },
    "proxmox": {
        "nvd_keyword": "proxmox",
        "osv": None,
        "kev_terms": ["proxmox"],
        "vendor": "Proxmox",
        "product_name": "Proxmox VE",
    },
    "vmware_esxi": {
        "nvd_keyword": "vmware esxi",
        "osv": None,
        "kev_terms": ["vmware esxi", "esxi", "vcenter"],
        "vendor": "VMware / Broadcom",
        "product_name": "VMware ESXi",
    },
    "vmware_workstation": {
        "nvd_keyword": "vmware workstation",
        "osv": None,
        "kev_terms": ["vmware workstation"],
        "vendor": "VMware / Broadcom",
        "product_name": "VMware Workstation",
    },
    "hyperv": {
        "nvd_keyword": "microsoft hyper-v",
        "osv": None,
        "kev_terms": ["hyper-v"],
        "vendor": "Microsoft",
        "product_name": "Microsoft Hyper-V",
    },
    # Embedded runtime stack subcomponents (SBOM / Runtime)
    "linux_kernel": {
        "nvd_keyword": "linux kernel",
        "osv": {"ecosystem": "Debian", "name": "linux"},
        "kev_terms": ["linux kernel"],
        "vendor": "Linux Kernel Organization",
        "product_name": "Linux Kernel",
    },
    "qemu": {
        "nvd_keyword": "qemu",
        "osv": {"ecosystem": "Debian", "name": "qemu"},
        "kev_terms": ["qemu"],
        "vendor": "QEMU",
        "product_name": "QEMU",
    },
    "glibc": {
        "nvd_keyword": "gnu c library glibc",
        "osv": {"ecosystem": "Debian", "name": "glibc"},
        "kev_terms": ["glibc"],
        "vendor": "GNU",
        "product_name": "GNU C Library (glibc)",
    },
    "etcd": {
        "nvd_keyword": "etcd",
        "osv": {"ecosystem": "Go", "name": "go.etcd.io/etcd/v3"},
        "kev_terms": ["etcd"],
        "vendor": "CNCF",
        "product_name": "etcd",
    },
    "containerd": {
        "nvd_keyword": "containerd",
        "osv": {"ecosystem": "Go", "name": "github.com/containerd/containerd"},
        "kev_terms": ["containerd"],
        "vendor": "CNCF",
        "product_name": "containerd",
    },
    "runc": {
        "nvd_keyword": "opencontainers runc",
        "osv": {"ecosystem": "Go", "name": "github.com/opencontainers/runc"},
        "kev_terms": ["runc"],
        "vendor": "OCI",
        "product_name": "runc",
    },
    "corosync": {
        "nvd_keyword": "corosync",
        "osv": {"ecosystem": "Debian", "name": "corosync"},
        "kev_terms": ["corosync"],
        "vendor": "ClusterLabs",
        "product_name": "Corosync Cluster Engine",
    },
    "powershell": {
        "nvd_keyword": "microsoft powershell",
        "osv": None,
        "kev_terms": ["powershell"],
        "vendor": "Microsoft",
        "product_name": "PowerShell",
    },
    "openssh": {
        "nvd_keyword": "openssh",
        "osv": {"ecosystem": "Debian", "name": "openssh"},
        "kev_terms": ["openssh"],
        "vendor": "OpenBSD",
        "product_name": "OpenSSH",
    },
    "almalinux": {
        "nvd_keyword": "almalinux",
        "osv": {"ecosystem": "AlmaLinux", "name": "kernel"},
        "kev_terms": ["almalinux", "red hat enterprise linux"],
        "vendor": "AlmaLinux OS Foundation",
        "product_name": "AlmaLinux",
    },
    "erlang_otp": {
        "nvd_keyword": "erlang otp",
        "osv": {"ecosystem": "Debian", "name": "erlang"},
        "kev_terms": ["erlang"],
        "vendor": "Ericsson / Erlang",
        "product_name": "Erlang/OTP Runtime",
    },
    "openssl": {
        "nvd_keyword": "openssl",
        "osv": {"ecosystem": "Debian", "name": "openssl"},
        "kev_terms": ["openssl"],
        "vendor": "OpenSSL Project",
        "product_name": "OpenSSL",
    },
    "rabbitmq_management": {
        "nvd_keyword": "rabbitmq management",
        "osv": {"ecosystem": "Debian", "name": "rabbitmq-server"},
        "kev_terms": ["rabbitmq"],
        "vendor": "Broadcom / VMware",
        "product_name": "RabbitMQ Management UI Plugin",
    },
    "openjdk": {
        "nvd_keyword": "openjdk",
        "osv": {"ecosystem": "Debian", "name": "openjdk-17"},
        "kev_terms": ["openjdk", "java se"],
        "vendor": "Oracle / OpenJDK",
        "product_name": "OpenJDK / JVM",
    },
    "python_runtime": {
        "nvd_keyword": "cpython python",
        "osv": {"ecosystem": "Debian", "name": "python3.11"},
        "kev_terms": ["python"],
        "vendor": "Python Software Foundation",
        "product_name": "Python Runtime (CPython)",
    },
    "nodejs_runtime": {
        "nvd_keyword": "node.js",
        "osv": {"ecosystem": "Debian", "name": "nodejs"},
        "kev_terms": ["node.js", "nodejs"],
        "vendor": "OpenJS Foundation",
        "product_name": "Node.js Runtime (V8)",
    },
    "kong_gateway": {
        "nvd_keyword": "kong gateway",
        "osv": None,
        "kev_terms": ["kong"],
        "vendor": "Kong",
        "product_name": "Kong API Gateway",
    },
    "traefik": {
        "nvd_keyword": "traefik",
        "osv": {"ecosystem": "Go", "name": "github.com/traefik/traefik/v3"},
        "kev_terms": ["traefik"],
        "vendor": "Traefik Labs",
        "product_name": "Traefik Proxy",
    },
    "apache_httpd": {
        "nvd_keyword": "apache http server",
        "osv": {"ecosystem": "Debian", "name": "apache2"},
        "kev_terms": ["apache http server", "httpd"],
        "vendor": "Apache",
        "product_name": "Apache HTTP Server",
    },
    "nextjs": {
        "nvd_keyword": "vercel next.js",
        "osv": {"ecosystem": "npm", "name": "next"},
        "kev_terms": ["next.js", "nextjs"],
        "vendor": "Vercel",
        "product_name": "Next.js",
    },
    "spring_boot": {
        "nvd_keyword": "spring framework",
        "osv": {"ecosystem": "Maven", "name": "org.springframework.boot:spring-boot"},
        "kev_terms": ["spring framework", "spring boot"],
        "vendor": "VMware / Broadcom",
        "product_name": "Spring Boot",
    },
    "dotnet_api": {
        "nvd_keyword": "asp.net core",
        "osv": {"ecosystem": "NuGet", "name": "Microsoft.AspNetCore.App"},
        "kev_terms": [".net", "asp.net"],
        "vendor": "Microsoft",
        "product_name": ".NET / ASP.NET Core",
    },
    "wordpress": {
        "nvd_keyword": "wordpress",
        "osv": None,
        "kev_terms": ["wordpress"],
        "vendor": "WordPress",
        "product_name": "WordPress CMS",
    },
    "cisco_asa": {
        "nvd_keyword": "cisco adaptive security appliance",
        "osv": None,
        "kev_terms": ["cisco asa", "adaptive security appliance", "firepower"],
        "vendor": "Cisco",
        "product_name": "Cisco ASA / FTD",
    },
    "citrix_netscaler": {
        "nvd_keyword": "citrix netscaler adc",
        "osv": None,
        "kev_terms": ["netscaler", "citrix adc"],
        "vendor": "Citrix / Cloud Software Group",
        "product_name": "Citrix NetScaler ADC",
    },
    "f5_bigip": {
        "nvd_keyword": "f5 big-ip",
        "osv": None,
        "kev_terms": ["big-ip", "f5"],
        "vendor": "F5",
        "product_name": "F5 BIG-IP",
    },
    "mikrotik_routeros": {
        "nvd_keyword": "mikrotik routeros",
        "osv": None,
        "kev_terms": ["mikrotik", "routeros"],
        "vendor": "MikroTik",
        "product_name": "MikroTik RouterOS",
    },
    "bind_dns": {
        "nvd_keyword": "isc bind",
        "osv": {"ecosystem": "Debian", "name": "bind9"},
        "kev_terms": ["isc bind", "bind9"],
        "vendor": "ISC",
        "product_name": "ISC BIND DNS",
    },
    "veeam_backup": {
        "nvd_keyword": "veeam backup",
        "osv": None,
        "kev_terms": ["veeam"],
        "vendor": "Veeam",
        "product_name": "Veeam Backup & Replication",
    },
    "exchange_server": {
        "nvd_keyword": "microsoft exchange server",
        "osv": None,
        "kev_terms": ["exchange server"],
        "vendor": "Microsoft",
        "product_name": "Microsoft Exchange Server",
    },
    "jira_confluence": {
        "nvd_keyword": "atlassian confluence",
        "osv": None,
        "kev_terms": ["confluence", "jira"],
        "vendor": "Atlassian",
        "product_name": "Atlassian Confluence / Jira",
    },
    "metabase_bi": {
        "nvd_keyword": "metabase",
        "osv": None,
        "kev_terms": ["metabase"],
        "vendor": "Metabase",
        "product_name": "Metabase BI",
    },
    "magento_shop": {
        "nvd_keyword": "adobe commerce magento",
        "osv": None,
        "kev_terms": ["magento", "adobe commerce"],
        "vendor": "Adobe",
        "product_name": "Magento / Adobe Commerce",
    },
    "nexus_artifactory": {
        "nvd_keyword": "sonatype nexus",
        "osv": None,
        "kev_terms": ["sonatype nexus", "jfrog"],
        "vendor": "Sonatype",
        "product_name": "Sonatype Nexus",
    },
    "splunk": {
        "nvd_keyword": "splunk enterprise",
        "osv": None,
        "kev_terms": ["splunk"],
        "vendor": "Splunk / Cisco",
        "product_name": "Splunk Enterprise",
    },
    "mariadb": {
        "nvd_keyword": "mariadb",
        "osv": {"ecosystem": "Debian", "name": "mariadb"},
        "kev_terms": ["mariadb"],
        "vendor": "MariaDB",
        "product_name": "MariaDB",
    },
    "django_app": {
        "nvd_keyword": "django",
        "osv": {"ecosystem": "PyPI", "name": "django"},
        "kev_terms": ["django"],
        "vendor": "Django Software Foundation",
        "product_name": "Django",
    },
}

# Basic generic blocks: 0 CVEs by default; when inherit_category_cves=True, inherit typical class CVEs
BASIC_CLASS_CVE_MAP: dict[str, list[str]] = {
    "firewall_basic": ["firewall", "fortigate", "paloalto_panos", "pfsense", "cisco_asa"],
    "waf_basic": ["waf", "citrix_netscaler", "f5_bigip"],
    "vpn_basic": ["vpn", "fortigate", "cisco_asa"],
    "proxy_basic": ["nginx", "haproxy", "traefik", "apache_httpd"],
    "database_basic": ["postgresql", "mysql", "mariadb"],
    "server_basic": ["ubuntu", "debian", "vmware_esxi"],
    "app_basic": ["backend", "fastapi", "nextjs"],
    "cache_basic": ["redis"],
    "queue_basic": ["rabbitmq", "kafka"],
    "storage_basic": ["minio", "veeam_backup"],
    "iam_basic": ["keycloak", "active_directory"],
    "siem_basic": ["splunk", "zabbix"],
    "switch_basic": ["mikrotik_routeros", "cisco_asa"],
}

# Real, documented, authoritative baseline CVEs (seeded on startup so offline/initial use is rich immediately)
CURATED_VULNERABILITIES: list[dict[str, Any]] = [
    {
        "cve_id": "CVE-2025-1094",
        "sources": ["NVD", "CISA_KEV"],
        "title": "PostgreSQL libpq Improper Neutralization of Quoting Syntax (SQL Injection)",
        "description": "Nieprawidłowa walidacja kodowania UTF-8 w funkcjach escapowania PostgreSQL umożliwia wstrzyknięcie kodu SQL i wykonanie poleceń w kontekście bazy.",
        "product_key": "postgresql",
        "vendor": "PostgreSQL",
        "product_name": "PostgreSQL",
        "affected_versions": "<17.3",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-149",
        "impact_types": ["data_exfiltration", "rce", "sqli"],
        "remediation": "Zaktualizuj PostgreSQL do wersji 17.3 / 16.7 / 15.11 lub nowszej i wymuś ścisłą walidację wejścia.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-1094", "https://www.postgresql.org/support/security/CVE-2025-1094/"],
        "published_at": "2025-02-13",
    },
    {
        "cve_id": "CVE-2024-10979",
        "sources": ["NVD"],
        "title": "PostgreSQL PL/Perl Environment Variable Manipulation (RCE)",
        "description": "Nieuprawniony użytkownik bazy może modyfikować zmienne środowiskowe procesu serwera PostgreSQL poprzez PL/Perl, prowadząc do zdalnego wykonania kodu.",
        "product_key": "postgresql",
        "vendor": "PostgreSQL",
        "product_name": "PostgreSQL",
        "affected_versions": "<17.1",
        "cvss_score": 8.8,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-15",
        "impact_types": ["rce", "privilege_escalation", "data_exfiltration"],
        "remediation": "Zaktualizuj PostgreSQL do >= 17.1 i ogranicz uprawnienia do tworzenia funkcji PL/Perl.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-10979"],
        "published_at": "2024-11-14",
    },
    {
        "cve_id": "CVE-2024-7347",
        "sources": ["NVD", "OSV"],
        "title": "NGINX ngx_http_mp4_module Buffer Over-Read / Worker Crash",
        "description": "Specjalnie spreparowany plik multimedialny może wywołać odczyt poza granicami bufora w workerze NGINX, powodując DoS lub wyciek pamięci.",
        "product_key": "nginx",
        "vendor": "F5 / NGINX",
        "product_name": "NGINX",
        "affected_versions": "<1.27.1",
        "cvss_score": 6.5,
        "severity": "MEDIUM",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-125",
        "impact_types": ["dos", "data_exfiltration"],
        "remediation": "Zaktualizuj NGINX do wersji >= 1.27.1 lub wyłącz nieużywane moduły HTTP.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-7347"],
        "published_at": "2024-08-14",
    },
    {
        "cve_id": "CVE-2023-44487",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "HTTP/2 Rapid Reset DDoS Vulnerability (NGINX / HAProxy / Caddy)",
        "description": "Protokół HTTP/2 umożliwia natychmiastowe anulowanie strumieni (RST_STREAM), co pozwala na masowe przeciążenie serwerów proxy i aplikacji (DoS).",
        "product_key": "nginx",
        "vendor": "F5 / NGINX",
        "product_name": "NGINX",
        "affected_versions": "<1.25.3",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-400",
        "impact_types": ["dos"],
        "remediation": "Zaktualizuj NGINX i włącz limity `keepalive_requests` oraz ochronę WAF/rate-limiting.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
        "published_at": "2023-10-10",
    },
    {
        "cve_id": "CVE-2024-21494",
        "sources": ["NVD", "OSV"],
        "title": "Caddy Reverse Proxy Header / Path Handling Bypass",
        "description": "Nieprawidłowa normalizacja ścieżek i nagłówków w konfiguracjach reverse proxy Caddy może umożliwiać obejście reguł kontroli dostępu lub SSRF.",
        "product_key": "caddy",
        "vendor": "Caddy",
        "product_name": "Caddy Server",
        "affected_versions": "<2.9.1",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-287",
        "impact_types": ["auth_bypass", "ssrf"],
        "remediation": "Zaktualizuj Caddy do najnowszej wersji 2.9.x+ oraz zweryfikuj reguły matcherów i nagłówków X-Forwarded-*.",
        "references": ["https://osv.dev/list?ecosystem=Go&q=github.com/caddyserver/caddy"],
        "published_at": "2024-10-02",
    },
    {
        "cve_id": "CVE-2023-40225",
        "sources": ["NVD", "OSV"],
        "title": "HAProxy Empty Content-Length Header Request Smuggling",
        "description": "Błąd parsowania pustego nagłówka Content-Length w HAProxy umożliwia HTTP Request Smuggling i obejście zabezpieczeń backendu.",
        "product_key": "haproxy",
        "vendor": "HAProxy",
        "product_name": "HAProxy",
        "affected_versions": "<2.8.2",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-444",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj HAProxy do wersji >= 2.8.2 / 3.0+ i włącz ścisłą walidację HTTP.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-40225"],
        "published_at": "2023-08-11",
    },
    {
        "cve_id": "CVE-2024-47874",
        "sources": ["NVD", "OSV"],
        "title": "Starlette / FastAPI Multipart Form DoS (Memory Exhaustion)",
        "description": "FastAPI oparte na Starlette traktuje pola multipart/form-data bez limitu rozmiaru, pozwalając zdalnemu atakującemu na wyczerpanie pamięci RAM aplikacji.",
        "product_key": "fastapi",
        "vendor": "Encode / Tiangolo",
        "product_name": "FastAPI / Starlette",
        "affected_versions": "<0.115.3",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-770",
        "impact_types": ["dos"],
        "remediation": "Zaktualizuj Starlette >= 0.40.0 oraz FastAPI >= 0.115.3 i ustaw limity rozmiaru żądań na reverse proxy/WAF.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-47874"],
        "published_at": "2024-10-15",
    },
    {
        "cve_id": "CVE-2024-31449",
        "sources": ["NVD", "OSV"],
        "title": "Redis Lua bit Library Stack Buffer Overflow (RCE)",
        "description": "Uwierzytelniony atakujący może wykonać spreparowany skrypt Lua wywołujący przepełnienie stosu w Redis i zdalne wykonanie kodu (RCE).",
        "product_key": "redis",
        "vendor": "Redis",
        "product_name": "Redis",
        "affected_versions": "<7.4.1",
        "cvss_score": 8.8,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": True,
        "cwe_id": "CWE-787",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Redis >= 7.4.1, włącz ACL/uwierzytelnianie, szyfrowanie TLS oraz zablokuj dostęp sieciowy z niezaufanych podsieci.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-31449"],
        "published_at": "2024-10-03",
    },
    {
        "cve_id": "CVE-2022-0543",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "Redis Lua Sandbox Escape (Remote Code Execution)",
        "description": "Krytyczna ucieczka z piaskownicy Lua w pakietach Redis pozwala na dowolne wykonanie poleceń systemowych na serwerze.",
        "product_key": "redis",
        "vendor": "Redis / Debian",
        "product_name": "Redis",
        "affected_versions": "<7.0",
        "cvss_score": 10.0,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-862",
        "impact_types": ["rce", "privilege_escalation", "data_exfiltration"],
        "remediation": "Zaktualizuj Redis i system operacyjny, wymuś hasło/ACL i odizoluj port 6379.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-0543"],
        "published_at": "2022-02-18",
    },
    {
        "cve_id": "CVE-2024-45507",
        "sources": ["NVD"],
        "title": "Neo4j Cypher / APOC SSRF & Arbitrary File Read",
        "description": "Niewłaściwa konfiguracja procedur rozszerzających lub parsowania zapytań w Neo4j umożliwia odczyt lokalnych plików i SSRF w sieci wewnętrznej.",
        "product_key": "neo4j",
        "vendor": "Neo4j",
        "product_name": "Neo4j",
        "affected_versions": "<5.26.2",
        "cvss_score": 7.7,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-918",
        "impact_types": ["data_exfiltration", "ssrf"],
        "remediation": "Zaktualizuj Neo4j, ogranicz procedury APOC (dbms.security.procedures.allowlist) i wyłącz import lokalnych plików.",
        "references": ["https://neo4j.com/security/"],
        "published_at": "2024-09-18",
    },
    {
        "cve_id": "CVE-2024-7553",
        "sources": ["NVD"],
        "title": "MongoDB Server Improper Privilege / Auth Bypass under Specific Config",
        "description": "Błąd w weryfikacji uprawnień sesji MongoDB może prowadzić do eskalacji uprawnień i nieautoryzowanego odczytu kolekcji.",
        "product_key": "mongodb",
        "vendor": "MongoDB",
        "product_name": "MongoDB",
        "affected_versions": "<7.0.14",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "theoretical",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-287",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj MongoDB do >= 7.0.14 / 8.0+ oraz wymuś SCRAM-SHA-256 i TLS.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-7553"],
        "published_at": "2024-08-22",
    },
    {
        "cve_id": "CVE-2024-21096",
        "sources": ["NVD"],
        "title": "Oracle MySQL Server Client / Optimizer Vulnerability",
        "description": "Podatność w MySQL Server umożliwiająca nieuprawniony dostęp do części danych lub wywołanie niedostępności usługi bazodanowej.",
        "product_key": "mysql",
        "vendor": "Oracle",
        "product_name": "MySQL Server",
        "affected_versions": "<8.0.37",
        "cvss_score": 7.2,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-20",
        "impact_types": ["data_exfiltration", "dos"],
        "remediation": "Zainstaluj poprawki Oracle CPU (MySQL >= 8.0.37 / 8.4).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21096"],
        "published_at": "2024-04-16",
    },
    {
        "cve_id": "CVE-2024-38063",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Windows TCP/IP IPv6 Remote Code Execution Vulnerability",
        "description": "Krytyczna podatność zero-click w stosie TCP/IP Windows Server pozwala na zdalne wykonanie kodu (RCE) poprzez spreparowane pakiety IPv6.",
        "product_key": "windows_server",
        "vendor": "Microsoft",
        "product_name": "Windows Server",
        "affected_versions": "*",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-190",
        "impact_types": ["rce", "privilege_escalation"],
        "remediation": "Zainstaluj aktualizacje bezpieczeństwa Microsoft z sierpnia 2024+ lub wyłącz IPv6 na interfejsach zewnętrznych.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-38063"],
        "published_at": "2024-08-13",
    },
    {
        "cve_id": "CVE-2024-6387",
        "sources": ["NVD", "OSV"],
        "title": "OpenSSH regreSSHion Unauthenticated Remote Code Execution (Linux / Ubuntu / Debian)",
        "description": "Wyścig sygnałów (signal handler race condition) w serwerze OpenSSH (sshd) na systemach glibc Linux pozwala na zdalne wykonanie kodu jako root bez uwierzytelnienia.",
        "product_key": "ubuntu",
        "vendor": "OpenSSH / Canonical",
        "product_name": "Ubuntu / OpenSSH",
        "affected_versions": "*",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": True,
        "cwe_id": "CWE-362",
        "impact_types": ["rce", "privilege_escalation"],
        "remediation": "Zaktualizuj pakiet `openssh-server` (>= 9.8p1 lub poprawiony pakiet Ubuntu/Debian) i ogranicz dostęp SSH do VPN/strefy management.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-6387"],
        "published_at": "2024-07-01",
    },
    {
        "cve_id": "CVE-2024-1086",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "Linux Kernel netfilter nf_tables Use-After-Free Local Privilege Escalation",
        "description": "Aktywnie wykorzystywana podatność w podsystemie netfilter jądra Linux (Ubuntu/Debian/AlmaLinux) pozwala na eskalację uprawnień do roota i ucieczkę z kontenera.",
        "product_key": "debian",
        "vendor": "Linux Kernel",
        "product_name": "Linux Kernel / Debian",
        "affected_versions": "*",
        "cvss_score": 7.8,
        "severity": "HIGH",
        "attack_vector": "LOCAL",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-416",
        "impact_types": ["privilege_escalation", "rce"],
        "remediation": "Zaktualizuj jądro Linux do załatanej wersji dystrybucyjnej oraz ogranicz user namespaces dla nieuprzywilejowanych procesów.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1086"],
        "published_at": "2024-01-31",
    },
    {
        "cve_id": "CVE-2024-21626",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "runc / Docker Container Breakout via Leaked File Descriptor (Leaky Vessels)",
        "description": "Wyciek deskryptora pliku w runc umożliwia ucieczkę z kontenera Docker/Podman na system hosta i pełne przejęcie maszyny.",
        "product_key": "docker",
        "vendor": "OCI / Docker",
        "product_name": "Docker / runc",
        "affected_versions": "<25.0.2",
        "cvss_score": 8.6,
        "severity": "HIGH",
        "attack_vector": "LOCAL",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-668",
        "impact_types": ["privilege_escalation", "rce"],
        "remediation": "Zaktualizuj Docker Engine >= 25.0.2 / runc >= 1.1.12 i stosuj profile seccomp/AppArmor.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21626"],
        "published_at": "2024-01-31",
    },
    {
        "cve_id": "CVE-2025-1974",
        "sources": ["NVD", "OSV"],
        "title": "Kubernetes ingress-nginx Admission Controller Unauthenticated RCE (IngressNightmare)",
        "description": "Krytyczna podatność wstrzykiwania konfiguracji w ingress-nginx pozwala na zdalne wykonanie kodu i przejęcie sekretów całego klastra Kubernetes.",
        "product_key": "kubernetes",
        "vendor": "CNCF / Kubernetes",
        "product_name": "Kubernetes / ingress-nginx",
        "affected_versions": "*",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": True,
        "cwe_id": "CWE-94",
        "impact_types": ["rce", "privilege_escalation", "data_exfiltration"],
        "remediation": "Zaktualizuj ingress-nginx >= 1.12.1 / 1.11.5 i ogranicz dostęp sieciowy do webhooka admission controller.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-1974"],
        "published_at": "2025-03-24",
    },
    {
        "cve_id": "CVE-2024-9264",
        "sources": ["NVD", "OSV"],
        "title": "Grafana SQL Expressions Command Injection & Local File Inclusion",
        "description": "Błąd walidacji zapytań SQL Expressions w Grafana umożliwia uwierzytelnionemu użytkownikowi zdalne wykonanie poleceń (RCE) i odczyt plików.",
        "product_key": "grafana",
        "vendor": "Grafana Labs",
        "product_name": "Grafana",
        "affected_versions": "<11.2.2",
        "cvss_score": 9.9,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-78",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Grafana >= 11.2.2 / 11.1.7 oraz usuń binarkę duckdb jeśli nie jest wymagana.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-9264"],
        "published_at": "2024-10-17",
    },
    {
        "cve_id": "CVE-2024-42327",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Zabbix Server SQL Injection in CUser.get API",
        "description": "Krytyczna podatność SQL Injection w API Zabbix pozwala użytkownikowi o niskich uprawnieniach na przejęcie konta administratora i zdalne wykonanie kodu na monitorowanych hostach.",
        "product_key": "zabbix",
        "vendor": "Zabbix",
        "product_name": "Zabbix",
        "affected_versions": "<7.0.6",
        "cvss_score": 9.9,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-89",
        "impact_types": ["sqli", "privilege_escalation", "rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Zabbix do >= 7.0.6 / 6.4.21 / 6.0.36 i włącz MFA.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-42327"],
        "published_at": "2024-11-27",
    },
    {
        "cve_id": "CVE-2024-21762",
        "sources": ["NVD", "CISA_KEV"],
        "title": "SSL VPN Gateway Out-of-Bounds Write Unauthenticated RCE",
        "description": "Aktywnie wykorzystywana w kampaniach ransomware podatność zapisu poza buforem w bramie SSL VPN pozwala na pełne przejęcie bramy bez logowania.",
        "product_key": "vpn",
        "vendor": "Enterprise VPN",
        "product_name": "SSL VPN Gateway",
        "affected_versions": "*",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-787",
        "impact_types": ["rce", "auth_bypass", "privilege_escalation"],
        "remediation": "Natychmiast zaktualizuj firmware bramy VPN, wymuś MFA i zweryfikuj logi pod kątem przejętych sesji.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21762"],
        "published_at": "2024-02-09",
    },
    {
        "cve_id": "CVE-2024-3400",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Next-Gen Firewall Command Injection (CVSS 10.0)",
        "description": "Krytyczna podatność wstrzykiwania poleceń (command injection) w interfejsie bramy brzegowej umożliwia nieautoryzowane wykonanie kodu jako root.",
        "product_key": "firewall",
        "vendor": "Enterprise Firewall",
        "product_name": "Next-Gen Firewall",
        "affected_versions": "*",
        "cvss_score": 10.0,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-77",
        "impact_types": ["rce", "auth_bypass"],
        "remediation": "Wdróż poprawkę producenta i odizoluj interfejs zarządzania firewallem od Internetu.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-3400"],
        "published_at": "2024-04-12",
    },
    {
        "cve_id": "CVE-2023-4966",
        "sources": ["NVD", "CISA_KEV"],
        "title": "WAF / ADC Gateway Sensitive Information Disclosure (Citrix Bleed)",
        "description": "Wyciek tokenów sesyjnych z pamięci bramy brzegowej/WAF pozwala atakującemu na przejęcie uwierzytelnionych sesji z pominięciem MFA.",
        "product_key": "waf",
        "vendor": "ADC / WAF",
        "product_name": "WAF / Edge Gateway",
        "affected_versions": "*",
        "cvss_score": 9.4,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-119",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj oprogramowanie WAF/ADC oraz unieważnij wszystkie aktywne sesje użytkowników.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-4966"],
        "published_at": "2023-10-10",
    },
    {
        "cve_id": "CVE-2023-46118",
        "sources": ["NVD", "OSV"],
        "title": "RabbitMQ HTTP API Unbounded Payload DoS",
        "description": "Przesłanie nadmiarowo dużego ładunku HTTP API w RabbitMQ może wywołać awarię węzła brokera wiadomości (DoS).",
        "product_key": "rabbitmq",
        "vendor": "VMware / Broadcom",
        "product_name": "RabbitMQ",
        "affected_versions": "<3.12.8",
        "cvss_score": 6.5,
        "severity": "MEDIUM",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-770",
        "impact_types": ["dos"],
        "remediation": "Zaktualizuj RabbitMQ >= 3.12.8 / 4.0+ i zablokuj publiczny dostęp do portu zarządzania 15672.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-46118"],
        "published_at": "2023-10-30",
    },
    {
        "cve_id": "CVE-2023-25194",
        "sources": ["NVD", "OSV"],
        "title": "Apache Kafka Connect JNDI Injection (RCE)",
        "description": "Atakujący z dostępem do konfiguracji konektora Kafka Connect może wstrzyknąć parametry SASL JAAS prowadzące do JNDI Injection i zdalnego wykonania kodu.",
        "product_key": "kafka",
        "vendor": "Apache",
        "product_name": "Apache Kafka",
        "affected_versions": "<3.4.0",
        "cvss_score": 8.8,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-502",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Apache Kafka >= 3.4.0 i włącz autoryzację ACL na wszystkich brokerach.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-25194"],
        "published_at": "2023-02-07",
    },
    {
        "cve_id": "CVE-2024-45230",
        "sources": ["NVD", "OSV"],
        "title": "Frontend / SPA XSS & Dependency Prototype Pollution",
        "description": "Niebezpieczna obsługa niezaufanych parametrów URL lub przestarzałych bibliotek SPA umożliwia ataki XSS i kradzież tokenów sesyjnych użytkowników.",
        "product_key": "react",
        "vendor": "Frontend Ecosystem",
        "product_name": "React / SPA",
        "affected_versions": "<18.3.2",
        "cvss_score": 6.1,
        "severity": "MEDIUM",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-79",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Wdróż ścisłą politykę Content-Security-Policy (CSP), flagi HttpOnly na cookies i aktualizuj zależności npm.",
        "references": ["https://osv.dev/list?ecosystem=npm&q=react"],
        "published_at": "2024-09-05",
    },
    {
        "cve_id": "CVE-2023-39417",
        "sources": ["NVD", "OSV"],
        "title": "PostgreSQL Extension Script SQL Injection (Legacy <15.4 / <14.9 / <12.16)",
        "description": "Podatność wstrzykiwania SQL w skryptach rozszerzeń PostgreSQL w starszych wydaniach linii 12-14 pozwala na eskalację uprawnień do superusera.",
        "product_key": "postgresql",
        "vendor": "PostgreSQL",
        "product_name": "PostgreSQL",
        "affected_versions": "<15.4",
        "cvss_score": 8.8,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-89",
        "impact_types": ["sqli", "privilege_escalation", "data_exfiltration"],
        "remediation": "Zaktualizuj PostgreSQL do wspieranej linii 16.x lub 17.4+.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-39417"],
        "published_at": "2023-08-10",
    },
    {
        "cve_id": "CVE-2022-41741",
        "sources": ["NVD", "OSV"],
        "title": "NGINX ngx_http_mp4_module Memory Corruption (Legacy <1.23.2)",
        "description": "Korupcja pamięci w starszych wersjach NGINX (np. 1.20.x EOL) prowadząca do awarii workera lub potencjalnego wykonania kodu.",
        "product_key": "nginx",
        "vendor": "F5 / NGINX",
        "product_name": "NGINX",
        "affected_versions": "<1.23.2",
        "cvss_score": 7.8,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-787",
        "impact_types": ["rce", "dos"],
        "remediation": "Zaktualizuj NGINX do >= 1.27.4.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-41741"],
        "published_at": "2022-10-19",
    },
    {
        "cve_id": "CVE-2023-4911",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "glibc ld.so Buffer Overflow (Looney Tunables - Ubuntu/Debian Legacy)",
        "description": "Lokalna eskalacja uprawnień do roota poprzez przepełnienie bufora w dynamicznym linkerze glibc (GLIBC_TUNABLES) na niezałatanych dystrybucjach Linux.",
        "product_key": "ubuntu",
        "vendor": "GNU / Canonical",
        "product_name": "Ubuntu Linux / glibc",
        "affected_versions": "<24.04",
        "cvss_score": 7.8,
        "severity": "HIGH",
        "attack_vector": "LOCAL",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-787",
        "impact_types": ["privilege_escalation", "rce"],
        "remediation": "Zaktualizuj pakiet libc6 / system do Ubuntu 24.04.2 LTS.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-4911"],
        "published_at": "2023-10-03",
    },
    {
        "cve_id": "CVE-2023-38545",
        "sources": ["NVD", "OSV"],
        "title": "libcurl SOCKS5 Heap Buffer Overflow (Backend / Worker Services)",
        "description": "Krytyczne przepełnienie sterty w bibliotece curl/libcurl używanej przez usługi backendowe i workery przy obsłudze przekierowań HTTP/SOCKS5.",
        "product_key": "backend",
        "vendor": "cURL",
        "product_name": "Backend Runtime / libcurl",
        "affected_versions": "*",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-787",
        "impact_types": ["rce", "dos"],
        "remediation": "Zaktualizuj obrazy bazowe kontenerów i bibliotekę libcurl >= 8.4.0.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-38545"],
        "published_at": "2023-10-11",
    },
    {
        "cve_id": "CVE-2024-23897",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "Jenkins CLI Arbitrary File Read Leading to Remote Code Execution",
        "description": "Krytyczna podatność parsera args4j w Jenkins CLI pozwala nieautoryzowanemu atakującemu na odczyt dowolnych plików (w tym kluczy i sekretów) oraz zdalne wykonanie kodu.",
        "product_key": "jenkins",
        "vendor": "Jenkins",
        "product_name": "Jenkins CI/CD",
        "affected_versions": "<2.442",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-22",
        "impact_types": ["rce", "data_exfiltration", "auth_bypass"],
        "remediation": "Zaktualizuj Jenkins do >= 2.442 / 2.479 LTS i wyłącz dostęp anonimowy.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-23897"],
        "published_at": "2024-01-24",
    },
    {
        "cve_id": "CVE-2023-7028",
        "sources": ["NVD", "CISA_KEV"],
        "title": "GitLab Account Takeover via Password Reset Email Injection (CVSS 10.0)",
        "description": "Krytyczny błąd w mechanizmie resetu hasła GitLab pozwala na wysłanie tokenu resetu na niezweryfikowany adres e-mail atakującego i pełne przejęcie konta (w tym administratora).",
        "product_key": "gitlab",
        "vendor": "GitLab",
        "product_name": "GitLab CE/EE",
        "affected_versions": "<16.7.2",
        "cvss_score": 10.0,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-640",
        "impact_types": ["auth_bypass", "privilege_escalation", "data_exfiltration"],
        "remediation": "Zaktualizuj GitLab >= 16.7.2 / 17.7+ i wymuś 2FA/MFA na wszystkich kontach.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-7028"],
        "published_at": "2024-01-11",
    },
    {
        "cve_id": "CVE-2024-37085",
        "sources": ["NVD", "CISA_KEV"],
        "title": "VMware ESXi Active Directory Authentication Bypass (Ransomware)",
        "description": "Aktywnie wykorzystywana przez grupy ransomware podatność pozwala na pełne przejęcie uprawnień administracyjnych na hypervisorze VMware ESXi podłączonym do AD.",
        "product_key": "vmware_esxi",
        "vendor": "VMware / Broadcom",
        "product_name": "VMware ESXi",
        "affected_versions": "<8.0.3",
        "cvss_score": 8.8,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-287",
        "impact_types": ["auth_bypass", "privilege_escalation", "rce"],
        "remediation": "Zaktualizuj VMware ESXi do 8.0 Update 3b+ i usuń integrację z domyślną grupą ESX Admins.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-37085"],
        "published_at": "2024-06-25",
    },
    {
        "cve_id": "CVE-2024-55591",
        "sources": ["NVD", "CISA_KEV"],
        "title": "FortiGate / FortiOS Authentication Bypass (Super-Admin Takeover)",
        "description": "Krytyczna podatność obejścia uwierzytelniania w module Node.js WebSocket FortiOS umożliwia zdalne przejęcie pełnych uprawnień super-admina na firewallu FortiGate.",
        "product_key": "fortigate",
        "vendor": "Fortinet",
        "product_name": "FortiGate / FortiOS",
        "affected_versions": "<7.2.9",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-288",
        "impact_types": ["auth_bypass", "rce", "privilege_escalation"],
        "remediation": "Zaktualizuj FortiOS do >= 7.4.5 / 7.2.9 i wyłącz dostęp HTTP/HTTPS do interfejsu zarządzania z WAN.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-55591"],
        "published_at": "2025-01-14",
    },
    {
        "cve_id": "CVE-2024-0012",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Palo Alto PAN-OS Management Web Interface Authentication Bypass",
        "description": "Aktywnie wykorzystywana podatność w interfejsie zarządzania PAN-OS pozwala nieautoryzowanemu atakującemu na uzyskanie uprawnień administratora firewalla.",
        "product_key": "paloalto_panos",
        "vendor": "Palo Alto Networks",
        "product_name": "PAN-OS NGFW",
        "affected_versions": "<11.2.4",
        "cvss_score": 9.3,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-306",
        "impact_types": ["auth_bypass", "rce"],
        "remediation": "Zaktualizuj PAN-OS >= 11.2.4-h1 i odizoluj interfejs zarządzania do wydzielonej sieci management.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-0012"],
        "published_at": "2024-11-18",
    },
    {
        "cve_id": "CVE-2023-42325",
        "sources": ["NVD"],
        "title": "pfSense WebGUI Reflected XSS & Command Execution Chain",
        "description": "Podatność XSS w interfejsie zarządzania pfSense przed 2.7.2 umożliwiająca przejęcie sesji administratora firewalla.",
        "product_key": "pfsense",
        "vendor": "Netgate",
        "product_name": "pfSense",
        "affected_versions": "<2.7.2",
        "cvss_score": 7.4,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-79",
        "impact_types": ["auth_bypass", "rce"],
        "remediation": "Zaktualizuj pfSense do >= 2.7.2 i ogranicz dostęp do WebGUI wyłącznie z sieci zarządzania.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-42325"],
        "published_at": "2023-11-28",
    },
    {
        "cve_id": "CVE-2025-29927",
        "sources": ["NVD", "OSV"],
        "title": "Next.js Middleware Authorization Bypass via x-middleware-subrequest",
        "description": "Krytyczna podatność w Next.js pozwalająca całkowicie ominąć mechanizmy autoryzacji i kontroli dostępu zaimplementowane w Next.js Middleware.",
        "product_key": "nextjs",
        "vendor": "Vercel",
        "product_name": "Next.js",
        "affected_versions": "<15.2.3",
        "cvss_score": 9.1,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-285",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj Next.js >= 15.2.3 / 14.2.25 i blokuj nagłówek x-middleware-subrequest na WAF/proxy.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-29927"],
        "published_at": "2025-03-21",
    },
    {
        "cve_id": "CVE-2023-28432",
        "sources": ["NVD", "OSV"],
        "title": "MinIO Information Disclosure of Root Credentials & Env Variables",
        "description": "W starszych klastrach MinIO endpoint /minio/bootstrap/v1/verify zwraca wszystkie zmienne środowiskowe (w tym MINIO_ROOT_PASSWORD) bez uwierzytelnienia.",
        "product_key": "minio",
        "vendor": "MinIO",
        "product_name": "MinIO",
        "affected_versions": "<2023.04",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": True,
        "cwe_id": "CWE-200",
        "impact_types": ["data_exfiltration", "auth_bypass"],
        "remediation": "Zaktualizuj MinIO >= RELEASE.2023-03-20T20-16-18Z (zalecane 2024.11+) i zrotuj wszystkie klucze S3.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-28432"],
        "published_at": "2023-03-22",
    },
    {
        "cve_id": "CVE-2024-38476",
        "sources": ["NVD", "OSV"],
        "title": "Apache HTTP Server Backend Output Confusion & SSRF / Source Disclosure",
        "description": "Podatność w mod_proxy / mod_rewrite Apache HTTPD może ujawnić kod źródłowy skryptów lub umożliwić SSRF i wykonanie kodu na backendzie.",
        "product_key": "apache_httpd",
        "vendor": "Apache",
        "product_name": "Apache HTTP Server",
        "affected_versions": "<2.4.60",
        "cvss_score": 9.1,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-829",
        "impact_types": ["ssrf", "data_exfiltration", "rce"],
        "remediation": "Zaktualizuj Apache HTTP Server do >= 2.4.62.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-38476"],
        "published_at": "2024-07-01",
    },
    {
        "cve_id": "CVE-2024-8883",
        "sources": ["NVD", "OSV"],
        "title": "Keycloak OIDC Open Redirect & Session Token Theft",
        "description": "Błąd walidacji redirect_uri w starszych wydaniach Keycloak może prowadzić do kradzieży tokenów OAuth/OIDC i przejęcia sesji SSO.",
        "product_key": "keycloak",
        "vendor": "Red Hat / CNCF",
        "product_name": "Keycloak",
        "affected_versions": "<26.0.0",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-601",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj Keycloak do >= 26.0.7 i używaj ścisłych list dozwolonych redirect URI bez wildcardów.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-8883"],
        "published_at": "2024-10-08",
    },
    {
        "cve_id": "CVE-2024-37032",
        "sources": ["NVD", "OSV"],
        "title": "Ollama LLM Server Path Traversal & Remote Code Execution (Probllama)",
        "description": "Niechroniony interfejs API starszych wersji Ollama (domyślnie bez uwierzytelniania) jest podatny na Path Traversal prowadzący do RCE i kradzieży modeli/danych.",
        "product_key": "vllm_inference",
        "vendor": "Ollama",
        "product_name": "Ollama / LLM Server",
        "affected_versions": "<0.4.0",
        "cvss_score": 9.0,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-22",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj serwer inferencji LLM (Ollama >= 0.4 / vLLM >= 0.6.4) i wymuś uwierzytelnianie przed wystawieniem API.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-37032"],
        "published_at": "2024-06-24",
    },
    {
        "cve_id": "CVE-2024-45034",
        "sources": ["NVD", "OSV"],
        "title": "Apache Airflow DAG Authoring Arbitrary Code / Privilege Escalation",
        "description": "Błąd izolacji i walidacji parametrów w starszych wersjach Apache Airflow umożliwia nieautoryzowane wykonanie kodu na workerach ETL.",
        "product_key": "airflow",
        "vendor": "Apache",
        "product_name": "Apache Airflow",
        "affected_versions": "<2.10.1",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-94",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Apache Airflow do >= 2.10.4 i odizoluj interfejs webowy za VPN/SSO.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-45034"],
        "published_at": "2024-09-12",
    },
    {
        "cve_id": "CVE-2022-22965",
        "sources": ["NVD", "CISA_KEV", "OSV"],
        "title": "Spring Framework RCE via Data Binding (Spring4Shell)",
        "description": "Krytyczna podatność zdalnego wykonania kodu w starszych aplikacjach Spring Boot / Spring Framework.",
        "product_key": "spring_boot",
        "vendor": "VMware / Broadcom",
        "product_name": "Spring Boot",
        "affected_versions": "<3.0.0",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-94",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zmigruj aplikację do Spring Boot 3.4+ (Java 21).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],
        "published_at": "2022-04-01",
    },
    {
        "cve_id": "CVE-2024-27956",
        "sources": ["NVD"],
        "title": "WordPress Ecosystem Unauthenticated SQL Injection & Admin Creation",
        "description": "Krytyczna podatność SQL Injection w starszych instalacjach i wtyczkach WordPress umożliwiająca utworzenie konta administratora i eksfiltrację bazy.",
        "product_key": "wordpress",
        "vendor": "WordPress",
        "product_name": "WordPress CMS",
        "affected_versions": "<6.5.0",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-89",
        "impact_types": ["sqli", "auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj WordPress >= 6.7.1 oraz wszystkie wtyczki i włącz WAF.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-27956"],
        "published_at": "2024-03-29",
    },
    {
        "cve_id": "CVE-2024-23444",
        "sources": ["NVD"],
        "title": "Elasticsearch Document-Level Security / Information Disclosure",
        "description": "Błąd w regułach bezpieczeństwa na poziomie dokumentów w starszych wersjach Elasticsearch może ujawnić chronione indeksy.",
        "product_key": "elasticsearch",
        "vendor": "Elastic",
        "product_name": "Elasticsearch",
        "affected_versions": "<8.14.0",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "theoretical",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-200",
        "impact_types": ["data_exfiltration"],
        "remediation": "Zaktualizuj Elasticsearch >= 8.17.0 i włącz pełne uwierzytelnianie TLS + RBAC.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-23444"],
        "published_at": "2024-06-14",
    },
    {
        "cve_id": "CVE-2024-20353",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Cisco ASA / FTD Web Services Denial of Service & ArcaneDoor Chain",
        "description": "Aktywnie wykorzystywana w kampanii ArcaneDoor podatność w interfejsie WebVPN/HTTPS urządzeń Cisco ASA i FTD.",
        "product_key": "cisco_asa",
        "vendor": "Cisco",
        "product_name": "Cisco ASA / FTD",
        "affected_versions": "<9.20",
        "cvss_score": 8.6,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-835",
        "impact_types": ["dos", "rce", "auth_bypass"],
        "remediation": "Zaktualizuj oprogramowanie Cisco ASA/FTD do 9.22+ zgodnie z biuletynem Cisco.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-20353"],
        "published_at": "2024-04-24",
    },
    {
        "cve_id": "CVE-2024-40711",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Veeam Backup & Replication Unauthenticated Deserialization RCE",
        "description": "Krytyczna podatność deserializacji w Veeam B&R wykorzystywana przez grupy ransomware do przejęcia serwera kopii zapasowych i usunięcia backupów.",
        "product_key": "veeam_backup",
        "vendor": "Veeam",
        "product_name": "Veeam Backup & Replication",
        "affected_versions": "<12.2",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-502",
        "impact_types": ["rce", "data_exfiltration", "dos"],
        "remediation": "Zaktualizuj Veeam B&R do wersji >= 12.2 i zastosuj niemodyfikowalne repozytorium (Immutable Backup).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-40711"],
        "published_at": "2024-09-04",
    },
    {
        "cve_id": "CVE-2024-21410",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Microsoft Exchange Server NTLM Credential Relay Privilege Escalation",
        "description": "Aktywnie wykorzystywana podatność w Exchange Server pozwalająca na przejęcie poświadczeń NTLM i dostęp do skrzynek pocztowych.",
        "product_key": "exchange_server",
        "vendor": "Microsoft",
        "product_name": "Microsoft Exchange Server",
        "affected_versions": "<2019.15",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-287",
        "impact_types": ["auth_bypass", "privilege_escalation", "data_exfiltration"],
        "remediation": "Zainstaluj Exchange 2019 CU14/CU15+ i włącz Extended Protection for Authentication.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21410"],
        "published_at": "2024-02-13",
    },
    {
        "cve_id": "CVE-2023-22527",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Atlassian Confluence Data Center & Server OGNL Template Injection RCE",
        "description": "Krytyczna podatność wstrzykiwania szablonów OGNL (CVSS 10.0) w starszych instalacjach Confluence umożliwiająca zdalne wykonanie kodu bez logowania.",
        "product_key": "jira_confluence",
        "vendor": "Atlassian",
        "product_name": "Atlassian Confluence",
        "affected_versions": "<8.5.4",
        "cvss_score": 10.0,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-94",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Confluence do >= 8.5.4 / 9.2 LTS i ogranicz dostęp spoza VPN.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-22527"],
        "published_at": "2024-01-16",
    },
    {
        "cve_id": "CVE-2023-38646",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Metabase Pre-Auth Remote Code Execution via Setup Token",
        "description": "Krytyczna podatność pozwalająca nieautoryzowanemu atakującemu na wykonanie dowolnego kodu na serwerze Metabase z uprawnieniami dostępu do podłączonych baz BI.",
        "product_key": "metabase_bi",
        "vendor": "Metabase",
        "product_name": "Metabase",
        "affected_versions": "<0.46.7",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-94",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Metabase >= 0.52 i zrotuj hasła baz podłączonych do BI.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-38646"],
        "published_at": "2023-07-22",
    },
    {
        "cve_id": "CVE-2024-34102",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Magento / Adobe Commerce XXE Arbitrary File Read & RCE (CosmicSting)",
        "description": "Masowo wykorzystywana podatność XXE (CosmicSting) w sklepach Magento pozwalająca na odczyt klucza szyfrowania i przejęcie sklepu oraz danych płatniczych.",
        "product_key": "magento_shop",
        "vendor": "Adobe",
        "product_name": "Magento / Adobe Commerce",
        "affected_versions": "<2.4.7",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-611",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj Magento do >= 2.4.7-p3 i zrotuj klucze kryptograficzne (crypt/key).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-34102"],
        "published_at": "2024-06-11",
    },
    {
        "cve_id": "CVE-2023-46747",
        "sources": ["NVD", "CISA_KEV"],
        "title": "F5 BIG-IP Configuration Utility Authentication Bypass & RCE",
        "description": "Krytyczne obejście uwierzytelniania w panelu zarządzania F5 BIG-IP prowadzące do pełnego wykonania kodu na urządzeniu brzegowym.",
        "product_key": "f5_bigip",
        "vendor": "F5",
        "product_name": "F5 BIG-IP",
        "affected_versions": "<17.1.1",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": False,
        "cwe_id": "CWE-287",
        "impact_types": ["auth_bypass", "rce"],
        "remediation": "Zaktualizuj F5 BIG-IP do >= 17.1.2 i zablokuj dostęp do interfejsu zarządzania z sieci niezaufanych.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-46747"],
        "published_at": "2023-10-26",
    },
    {
        "cve_id": "CVE-2024-4956",
        "sources": ["NVD"],
        "title": "Sonatype Nexus Repository 3 Path Traversal (Unauthenticated File Read)",
        "description": "Podatność Path Traversal w Nexus Repository 3 umożliwia nieautoryzowany odczyt plików systemowych i konfiguracji z serwera artefaktów.",
        "product_key": "nexus_artifactory",
        "vendor": "Sonatype",
        "product_name": "Sonatype Nexus",
        "affected_versions": "<3.69.0",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-22",
        "impact_types": ["data_exfiltration"],
        "remediation": "Zaktualizuj Sonatype Nexus >= 3.75.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-4956"],
        "published_at": "2024-05-16",
    },
    # Runtime stack subcomponent CVEs (Erlang/OTP, OpenSSL, RabbitMQ Management, OpenJDK, Python, Node.js)
    {
        "cve_id": "CVE-2025-32433",
        "sources": ["NVD", "CISA_KEV"],
        "title": "Erlang/OTP SSH Pre-Authentication Remote Code Execution",
        "description": "Krytyczna podatność RCE bez uwierzytelniania w implementacji SSH w Erlang/OTP (dotyka również węzłów RabbitMQ z włączonym SSH / starszym OTP).",
        "product_key": "erlang_otp",
        "vendor": "Erlang/OTP",
        "product_name": "Erlang/OTP",
        "affected_versions": "< 27.3.3",
        "cvss_score": 10.0,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-306",
        "impact_types": ["rce", "auth_bypass"],
        "remediation": "Zaktualizuj podkomponent Erlang/OTP do wersji >= 27.3.3 (lub 26.2.5.11 / 25.3.2.20) i ogranicz dostęp do portów administracyjnych.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-32433"],
        "published_at": "2025-04-16",
    },
    {
        "cve_id": "CVE-2022-37026",
        "sources": ["NVD"],
        "title": "Erlang/OTP TLS Client Authentication Bypass",
        "description": "Obejście weryfikacji certyfikatu klienta TLS w module ssl Erlang/OTP przed 25.1.",
        "product_key": "erlang_otp",
        "vendor": "Erlang/OTP",
        "product_name": "Erlang/OTP",
        "affected_versions": "< 25.1",
        "cvss_score": 9.8,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-287",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj Erlang/OTP do >= 26.2 lub >= 27.3.3.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-37026"],
        "published_at": "2022-09-21",
    },
    {
        "cve_id": "CVE-2021-32719",
        "sources": ["NVD", "OSV"],
        "title": "RabbitMQ Management UI Stored/Reflected XSS & Session Hijacking",
        "description": "Podatność XSS w panelu webowym wtyczki RabbitMQ Management UI (:15672) pozwalająca na przejęcie sesji administratora brokera.",
        "product_key": "rabbitmq_management",
        "vendor": "Broadcom / VMware",
        "product_name": "RabbitMQ Management Plugin",
        "affected_versions": "< 3.12.8",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-79",
        "impact_types": ["auth_bypass", "data_exfiltration"],
        "remediation": "Zaktualizuj RabbitMQ Management Plugin >= 3.12.8 / 3.13+ lub wyłącz wtyczkę Management na publicznym interfejsie.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-32719"],
        "published_at": "2021-06-29",
    },
    {
        "cve_id": "CVE-2024-5535",
        "sources": ["NVD", "OSV"],
        "title": "OpenSSL SSL_select_next_proto Buffer Overread",
        "description": "Odczyt poza granicą bufora w OpenSSL podczas negocjacji ALPN/NPN prowadzący do wycieku pamięci lub crashu procesu.",
        "product_key": "openssl",
        "vendor": "OpenSSL Project",
        "product_name": "OpenSSL",
        "affected_versions": "< 3.0.15",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-125",
        "impact_types": ["data_exfiltration", "dos"],
        "remediation": "Zaktualizuj podkomponent OpenSSL do >= 3.0.15 / 3.2.3 / 3.3.2.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-5535"],
        "published_at": "2024-06-27",
    },
    {
        "cve_id": "CVE-2023-0286",
        "sources": ["NVD", "OSV"],
        "title": "OpenSSL X.400 Address Type Confusion (X.509)",
        "description": "Błąd parsowania certyfikatów X.509 w starszych wersjach OpenSSL pozwalający na odczyt pamięci lub obejście CRL.",
        "product_key": "openssl",
        "vendor": "OpenSSL Project",
        "product_name": "OpenSSL",
        "affected_versions": "< 3.0.8",
        "cvss_score": 7.4,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-843",
        "impact_types": ["data_exfiltration", "dos"],
        "remediation": "Zaktualizuj bibliotekę OpenSSL >= 3.0.15.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-0286"],
        "published_at": "2023-02-07",
    },
    {
        "cve_id": "CVE-2024-21147",
        "sources": ["NVD", "OSV"],
        "title": "OpenJDK Hotspot C2 Compiler Sandbox / Memory Corruption",
        "description": "Podatność w kompilatorze JIT OpenJDK umożliwiająca obejście ograniczeń i nieautoryzowany dostęp do danych.",
        "product_key": "openjdk",
        "vendor": "Oracle / OpenJDK",
        "product_name": "OpenJDK",
        "affected_versions": "< 21.0.4",
        "cvss_score": 7.4,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "theoretical",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-119",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Zaktualizuj OpenJDK do 21.0.5+ lub 17.0.13+.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21147"],
        "published_at": "2024-07-16",
    },
    {
        "cve_id": "CVE-2024-6232",
        "sources": ["NVD", "OSV"],
        "title": "CPython tarfile Regular Expression Denial of Service",
        "description": "Podatność ReDoS w standardowej bibliotece Python (tarfile) powodująca przeciążenie CPU.",
        "product_key": "python_runtime",
        "vendor": "PSF",
        "product_name": "Python Runtime",
        "affected_versions": "< 3.12.6",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-1333",
        "impact_types": ["dos"],
        "remediation": "Zaktualizuj środowisko Python do >= 3.12.7 / 3.13.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-6232"],
        "published_at": "2024-09-03",
    },
    {
        "cve_id": "CVE-2024-22019",
        "sources": ["NVD", "OSV"],
        "title": "Node.js HTTP Chunked Reading DoS",
        "description": "Wyczerpanie CPU i pamięci w serwerach HTTP opartych na Node.js poprzez spreparowane nagłówki chunked.",
        "product_key": "nodejs_runtime",
        "vendor": "OpenJS",
        "product_name": "Node.js",
        "affected_versions": "< 20.12.0",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "attack_vector": "NETWORK",
        "exploit_maturity": "poc_public",
        "cisa_kev": False,
        "ransomware_use": False,
        "cwe_id": "CWE-400",
        "impact_types": ["dos"],
        "remediation": "Zaktualizuj Node.js do LTS >= 20.18 / 22.x.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-22019"],
        "published_at": "2024-02-14",
    },
]


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


_KNOWN_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_BLOCKING_INSPECTION_MODES = frozenset({"block_prevention", "block", "prevent", "enforce"})
_WAF_OR_FW_NODE_TYPES = frozenset(
    {
        "waf",
        "waf_basic",
        "cloudflare_waf",
        "firewall",
        "firewall_basic",
        "fortigate",
        "paloalto_panos",
        "pfsense",
        "cisco_asa",
    }
)


def _parse_optional_cvss(raw: Any) -> float | None:
    """Parse optional CVSS numeric score rejecting booleans, NaN/Inf, and non-numeric strings."""
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val):
        return None
    return round(min(10.0, max(0.0, val)), 1)


def _infer_impacts(text: str, cwe_id: str | None = None) -> list[str]:
    low = (text or "").lower()
    impacts: list[str] = []
    if any(
        k in low
        for k in (
            "remote code execution",
            "arbitrary code",
            "command injection",
            "execute arbitrary",
            "buffer overflow",
            "use-after-free",
        )
    ):
        impacts.append("rce")
    if any(k in low for k in ("sql injection", "sqli")):
        impacts.append("sqli")
    if any(
        k in low
        for k in (
            "privilege escalation",
            "elevate privilege",
            "sandbox escape",
            "container escape",
        )
    ) or re.search(r"\broot\b", low):
        impacts.append("privilege_escalation")
    if any(
        k in low
        for k in (
            "authentication bypass",
            "bypass auth",
            "improper authentication",
            "session hijack",
            "token forgery",
            "forged token",
        )
    ):
        impacts.append("auth_bypass")
    if any(
        k in low
        for k in (
            "information disclosure",
            "sensitive data",
            "exfiltrat",
            "arbitrary file read",
            "data leak",
            "information leak",
            "credential leak",
            "unauthorized access",
            "read data",
        )
    ):
        impacts.append("data_exfiltration")
    if any(k in low for k in ("ssrf", "server-side request forgery")):
        impacts.append("ssrf")
    if (
        any(
            k in low
            for k in (
                "denial of service",
                "crash",
                "exhaust",
                "infinite loop",
                "memory leak",
                "resource consumption",
                "service disruption",
            )
        )
        or re.search(r"\bdos\b", low)
    ):
        impacts.append("dos")
    if not impacts and cwe_id:
        cwe_norm = str(cwe_id).strip().upper()
        if cwe_norm in ("CWE-89", "CWE-78", "CWE-94", "CWE-787", "CWE-416"):
            impacts.append("rce")
        elif cwe_norm in ("CWE-287", "CWE-862"):
            impacts.append("auth_bypass")
        elif cwe_norm in ("CWE-400", "CWE-770", "CWE-835", "CWE-674"):
            impacts.append("dos")
    # Unknown impact stays [] -> DETECTION_ONLY (never fabricate data_exfiltration!)
    return sorted(set(impacts))


def _upsert_vuln(db: Session, item: dict[str, Any]) -> bool:
    """Insert or merge a vulnerability record by cve_id. Returns True if created/updated.

    Hard invariant (SIM-VULN-07):
    Missing CVSS scores remain None (unknown); never fabricate synthetic CVSS floats.
    """
    cve_id = str(item["cve_id"]).strip().upper()
    existing = db.get(Vulnerability, cve_id)
    incoming_sources = list(item.get("sources") or [])
    parsed_score = _parse_optional_cvss(item.get("cvss_score"))
    raw_sev = str(item.get("severity") or "").strip().upper()
    explicit_sev = raw_sev if raw_sev in _KNOWN_SEVERITIES else None

    if existing:
        merged_sources = sorted(set(list(existing.sources or []) + incoming_sources))
        existing.sources = merged_sources
        if item.get("cisa_kev"):
            existing.cisa_kev = True
            existing.exploit_maturity = "kev_active"
        if item.get("ransomware_use"):
            existing.ransomware_use = True
        if parsed_score is not None and (
            existing.cvss_score is None or existing.cvss_score <= 0 or "NVD" in incoming_sources
        ):
            existing.cvss_score = parsed_score
            existing.severity = explicit_sev or _severity_from_cvss(parsed_score)
        elif explicit_sev and existing.severity not in _KNOWN_SEVERITIES:
            existing.severity = explicit_sev
        if item.get("description") and len(item["description"]) > len(existing.description or ""):
            existing.description = item["description"][:4000]
        if item.get("remediation") and not existing.remediation:
            existing.remediation = item["remediation"][:4000]
        if item.get("references"):
            existing.references = list(dict.fromkeys(list(existing.references or []) + list(item["references"])))[:12]
        if item.get("impact_types"):
            existing.impact_types = sorted(set(list(existing.impact_types or []) + list(item["impact_types"])))
        existing.updated_at = datetime.now(timezone.utc)
        return True

    severity = explicit_sev or (_severity_from_cvss(parsed_score) if parsed_score is not None else "UNKNOWN")
    raw_impacts = item.get("impact_types")
    impact_types = list(raw_impacts) if raw_impacts is not None else []
    vuln = Vulnerability(
        cve_id=cve_id,
        sources=sorted(set(incoming_sources or ["MANUAL"])),
        title=str(item.get("title") or cve_id)[:300],
        description=str(item.get("description") or "")[:4000],
        product_key=str(item.get("product_key") or "backend")[:100],
        vendor=str(item.get("vendor") or "")[:120],
        product_name=str(item.get("product_name") or item.get("product_key") or "")[:120],
        affected_versions=str(item.get("affected_versions") or "*")[:255],
        cvss_score=parsed_score,
        severity=severity,
        attack_vector=str(item.get("attack_vector") or "NETWORK").upper(),
        exploit_maturity=str(item.get("exploit_maturity") or ("kev_active" if item.get("cisa_kev") else "poc_public")),
        cisa_kev=bool(item.get("cisa_kev", False)),
        ransomware_use=bool(item.get("ransomware_use", False)),
        cwe_id=item.get("cwe_id"),
        impact_types=impact_types,
        remediation=str(item.get("remediation") or "")[:4000],
        references=list(item.get("references") or [])[:12],
        published_at=item.get("published_at"),
    )
    db.add(vuln)
    return True


def seed_vulnerabilities(db: Session) -> int:
    """Seed baseline curated authoritative CVEs if missing."""
    added = 0
    for item in CURATED_VULNERABILITIES:
        if not db.get(Vulnerability, item["cve_id"]):
            _upsert_vuln(db, item)
            added += 1
    if added:
        db.commit()
    return added


def _fetch_cisa_kev(client: httpx.Client, target_products: list[str], max_per_product: int) -> tuple[list[dict], int]:
    resp = client.get(CISA_KEV_URL, headers={"User-Agent": USER_AGENT})
    resp.raise_for_status()
    payload = resp.json()
    vulns = payload.get("vulnerabilities") or []
    matched: list[dict] = []
    per_product_count: dict[str, int] = defaultdict(int)

    # Sort newest first so we import the freshest actively exploited CVEs
    vulns_sorted = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)

    for v in vulns_sorted:
        hay = f"{v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')}".lower()
        for pkey in target_products:
            spec = PRODUCT_CATALOG.get(pkey)
            if not spec:
                continue
            if per_product_count[pkey] >= max_per_product:
                continue
            if any(term in hay for term in spec.get("kev_terms", [])):
                cve_id = v.get("cveID", "").strip()
                if not cve_id:
                    continue
                ransomware = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
                desc = v.get("shortDescription") or v.get("vulnerabilityName") or ""
                matched.append(
                    {
                        "cve_id": cve_id,
                        "sources": ["CISA_KEV"],
                        "title": v.get("vulnerabilityName") or f"{v.get('product', pkey)} ({cve_id})",
                        "description": desc,
                        "product_key": pkey,
                        "vendor": v.get("vendorProject", spec["vendor"]),
                        "product_name": v.get("product", spec["product_name"]),
                        "affected_versions": "*",
                        "cvss_score": None,
                        "severity": "UNKNOWN",
                        "attack_vector": "NETWORK",
                        "exploit_maturity": "kev_active",
                        "cisa_kev": True,
                        "ransomware_use": ransomware,
                        "cwe_id": (v.get("cwes") or [None])[0] if isinstance(v.get("cwes"), list) else None,
                        "impact_types": _infer_impacts(desc),
                        "remediation": v.get("requiredAction") or "Zastosuj pilne poprawki producenta zgodnie z zaleceniem CISA KEV.",
                        "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                        "published_at": v.get("dateAdded"),
                    }
                )
                per_product_count[pkey] += 1
                break
    return matched, len(vulns)


def _fetch_nvd(client: httpx.Client, target_products: list[str], max_per_product: int) -> tuple[list[dict], int]:
    headers = {"User-Agent": USER_AGENT}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    results: list[dict] = []
    total_fetched = 0
    # Respect public NVD rate limits by limiting products per single sync call if no API key
    query_products = target_products[: (12 if NVD_API_KEY else 5)]
    for pkey in query_products:
        spec = PRODUCT_CATALOG.get(pkey)
        if not spec or not spec.get("nvd_keyword"):
            continue
        resp = client.get(
            NVD_API_URL,
            params={
                "keywordSearch": spec["nvd_keyword"],
                "resultsPerPage": min(max_per_product, 15),
            },
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()
        items = data.get("vulnerabilities") or []
        total_fetched += len(items)
        for wrapper in items:
            cve = wrapper.get("cve") or {}
            cve_id = cve.get("id")
            if not cve_id:
                continue
            descs = cve.get("descriptions") or []
            en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            metrics = cve.get("metrics") or {}
            score: float | None = None
            severity = "UNKNOWN"
            attack_vector = "NETWORK"
            for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
                m_list = metrics.get(metric_key)
                if m_list:
                    cvss_data = m_list[0].get("cvssData") or {}
                    raw_base = cvss_data.get("baseScore")
                    parsed_base = _parse_optional_cvss(raw_base)
                    if parsed_base is not None:
                        score = parsed_base
                        severity = str(cvss_data.get("baseSeverity") or _severity_from_cvss(score)).upper()
                    elif cvss_data.get("baseSeverity"):
                        severity = str(cvss_data["baseSeverity"]).upper()
                    attack_vector = str(cvss_data.get("attackVector") or "NETWORK").upper()
                    break
            cwe_id = None
            weaknesses = cve.get("weaknesses") or []
            if weaknesses:
                w_descs = weaknesses[0].get("description") or []
                if w_descs:
                    cwe_id = w_descs[0].get("value")
            refs = [r.get("url") for r in (cve.get("references") or []) if r.get("url")][:6]
            # Extract real affected version range from NVD CPE configurations when available
            affected_ver = "*"
            for cfg in (cve.get("configurations") or []):
                for nd in (cfg.get("nodes") or []):
                    for cm in (nd.get("cpeMatch") or []):
                        if not cm.get("vulnerable", True):
                            continue
                        parts: list[str] = []
                        if cm.get("versionStartIncluding"):
                            parts.append(f">={cm['versionStartIncluding']}")
                        elif cm.get("versionStartExcluding"):
                            parts.append(f">{cm['versionStartExcluding']}")
                        if cm.get("versionEndExcluding"):
                            parts.append(f"<{cm['versionEndExcluding']}")
                        elif cm.get("versionEndIncluding"):
                            parts.append(f"<={cm['versionEndIncluding']}")
                        if parts:
                            affected_ver = ", ".join(parts)
                            break
                    if affected_ver != "*":
                        break
                if affected_ver != "*":
                    break
            results.append(
                {
                    "cve_id": cve_id,
                    "sources": ["NVD"],
                    "title": f"{spec['product_name']}: {en_desc[:120]}..." if len(en_desc) > 120 else (en_desc or cve_id),
                    "description": en_desc,
                    "product_key": pkey,
                    "vendor": spec["vendor"],
                    "product_name": spec["product_name"],
                    "affected_versions": affected_ver,
                    "cvss_score": score,
                    "severity": severity,
                    "attack_vector": attack_vector if attack_vector in ("NETWORK", "ADJACENT", "LOCAL", "PHYSICAL") else "NETWORK",
                    "exploit_maturity": "poc_public" if (score is not None and score >= 8.0) else "theoretical",
                    "cisa_kev": False,
                    "ransomware_use": False,
                    "cwe_id": cwe_id if cwe_id and cwe_id.startswith("CWE-") else None,
                    "impact_types": _infer_impacts(en_desc, cwe_id),
                    "remediation": f"Zweryfikuj wersję {spec['product_name']} i zastosuj zalecane aktualizacje bezpieczeństwa z biuletynu NVD.",
                    "references": refs or [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                    "published_at": (cve.get("published") or "")[:10] or None,
                }
            )
    return results, total_fetched


def _fetch_osv(client: httpx.Client, target_products: list[str], max_per_product: int) -> tuple[list[dict], int]:
    results: list[dict] = []
    total_fetched = 0
    for pkey in target_products:
        spec = PRODUCT_CATALOG.get(pkey)
        osv_pkg = spec.get("osv") if spec else None
        if not osv_pkg:
            continue
        resp = client.post(
            OSV_API_URL,
            json={"package": osv_pkg},
            headers={"User-Agent": USER_AGENT},
        )
        resp.raise_for_status()
        vulns = (resp.json().get("vulns") or [])
        total_fetched += len(vulns)
        # Take newest advisories first
        vulns_sorted = sorted(vulns, key=lambda v: v.get("published") or v.get("modified") or "", reverse=True)
        for v in vulns_sorted[:max_per_product]:
            aliases = v.get("aliases") or []
            cve_alias = next((a for a in aliases if str(a).startswith("CVE-")), None)
            vuln_id = cve_alias or v.get("id")
            if not vuln_id:
                continue
            summary = v.get("summary") or (v.get("details") or "")[:160] or vuln_id
            details = v.get("details") or summary
            score: float | None = None
            sev_str: str | None = None
            db_spec = v.get("database_specific") or {}
            if isinstance(db_spec.get("severity"), str):
                sev_str = db_spec["severity"].upper()
                if sev_str == "MODERATE":
                    sev_str = "MEDIUM"
            # Never fabricate numeric CVSS scores from qualitative OSV severity labels (SIM-VULN-07).
            score = _parse_optional_cvss(db_spec.get("cvss_score"))
            affected_str = "*"
            for aff in (v.get("affected") or []):
                for rng in (aff.get("ranges") or []):
                    intro = None
                    fixed = None
                    for ev in (rng.get("events") or []):
                        if ev.get("introduced") and ev["introduced"] != "0":
                            intro = ev["introduced"]
                        if ev.get("fixed"):
                            fixed = ev["fixed"]
                            break
                    if fixed:
                        affected_str = f">={intro}, <{fixed}" if intro else f"<{fixed}"
                        break
                if affected_str != "*":
                    break
            refs = [r.get("url") for r in (v.get("references") or []) if r.get("url")][:6]
            results.append(
                {
                    "cve_id": vuln_id,
                    "sources": ["OSV"],
                    "title": f"{spec['product_name']}: {summary[:140]}",
                    "description": details[:3000],
                    "product_key": pkey,
                    "vendor": spec["vendor"],
                    "product_name": spec["product_name"],
                    "affected_versions": affected_str,
                    "cvss_score": score,
                    "severity": (
                        sev_str
                        if sev_str in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                        else (_severity_from_cvss(score) if score is not None else "UNKNOWN")
                    ),
                    "attack_vector": "NETWORK",
                    "exploit_maturity": "poc_public" if (score is not None and score >= 7.5) else "theoretical",
                    "cisa_kev": False,
                    "ransomware_use": False,
                    "cwe_id": (db_spec.get("cwe_ids") or [None])[0] if isinstance(db_spec.get("cwe_ids"), list) else None,
                    "impact_types": _infer_impacts(f"{summary} {details}"),
                    "remediation": f"Zaktualizuj pakiet {osv_pkg['name']} ({osv_pkg['ecosystem']}) do załatanej wersji ({affected_str}).",
                    "references": refs or [f"https://osv.dev/vulnerability/{v.get('id')}"],
                    "published_at": (v.get("published") or "")[:10] or None,
                }
            )
    return results, total_fetched


def sync_vulnerabilities(db: Session, req: VulnerabilitySyncRequest) -> dict:
    """Pull real vulnerability records from CISA KEV, NIST NVD API v2.0, and OSV.dev."""
    target_products = [p for p in req.product_keys if p in PRODUCT_CATALOG] if req.product_keys else list(PRODUCT_CATALOG.keys())
    run = VulnerabilitySyncRun(
        sources_requested=list(req.sources),
        source_stats={},
        errors=[],
        status="running",
    )
    db.add(run)
    db.flush()

    source_stats: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    total_upserted = 0

    with httpx.Client(timeout=VULN_FETCH_TIMEOUT_SEC, follow_redirects=True) as client:
        for src in req.sources:
            try:
                if src == "CISA_KEV":
                    items, fetched = _fetch_cisa_kev(client, target_products, req.max_per_product)
                elif src == "NVD":
                    items, fetched = _fetch_nvd(client, target_products, req.max_per_product)
                elif src == "OSV":
                    items, fetched = _fetch_osv(client, target_products, req.max_per_product)
                else:
                    continue

                upserted = 0
                for item in items:
                    if _upsert_vuln(db, item):
                        upserted += 1
                total_upserted += upserted
                source_stats[src] = {"status": "ok", "fetched": fetched, "upserted": upserted}
            except Exception as exc:
                log.warning("Vulnerability sync failed for %s: %s", src, exc)
                err_msg = f"{src}: {type(exc).__name__}: {str(exc)[:220]}"
                errors.append(err_msg)
                source_stats[src] = {"status": "error", "fetched": 0, "upserted": 0, "error": err_msg}

    run.finished_at = datetime.now(timezone.utc)
    run.source_stats = source_stats
    run.total_upserted = total_upserted
    run.errors = errors
    if errors and total_upserted == 0:
        run.status = "failed"
    elif errors:
        run.status = "partial"
    else:
        run.status = "completed"
    db.commit()
    db.refresh(run)
    return sync_run_view(run)


def vuln_view(v: Vulnerability) -> dict:
    formal_def = get_vulnerability_definition(v.cve_id)
    impacts = list(v.impact_types or [])
    if formal_def is not None:
        sim_support = formal_def.simulation_support.value
        sim_limitation = (
            formal_def.limitations[0]
            if formal_def.simulation_support
            in (SimulationSupportStatus.DETECTION_ONLY, SimulationSupportStatus.NOT_SUPPORTED)
            and formal_def.limitations
            else None
        )
        effect_classes = [cls.value for cls in formal_def.effect_classes()]
        dos_only = formal_def.is_availability_only()
    else:
        effect_classes = [cls.value for cls in classify_legacy_impact_types(impacts)]
        sim_support = (
            SimulationSupportStatus.SIMULATION_SUPPORTED.value
            if effect_classes
            else SimulationSupportStatus.DETECTION_ONLY.value
        )
        sim_limitation = (
            "DETECTION_ONLY: No verified formal transition effects registered for this CVE."
            if sim_support == SimulationSupportStatus.DETECTION_ONLY.value
            else None
        )
        dos_only = is_availability_only_impact(impacts)

    return {
        "cve_id": v.cve_id,
        "sources": list(v.sources or []),
        "title": v.title,
        "description": v.description,
        "product_key": v.product_key,
        "vendor": v.vendor,
        "product_name": v.product_name,
        "affected_versions": v.affected_versions,
        "cvss_score": v.cvss_score,
        "cvss_status": "known" if v.cvss_score is not None else "unknown",
        "severity": v.severity,
        "attack_vector": v.attack_vector,
        "exploit_maturity": v.exploit_maturity,
        "cisa_kev": v.cisa_kev,
        "ransomware_use": v.ransomware_use,
        "cwe_id": v.cwe_id,
        "impact_types": impacts,
        "effect_classes": effect_classes,
        "is_dos_only": dos_only,
        "simulation_support": sim_support,
        "simulation_limitation": sim_limitation,
        "remediation": v.remediation,
        "references": list(v.references or []),
        "published_at": v.published_at,
        "updated_at": v.updated_at.isoformat() if v.updated_at else None,
    }


def sync_run_view(r: VulnerabilitySyncRun) -> dict:
    return {
        "id": r.id,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        "status": r.status,
        "sources_requested": list(r.sources_requested or []),
        "source_stats": dict(r.source_stats or {}),
        "total_upserted": r.total_upserted,
        "errors": list(r.errors or []),
    }


def create_manual_vulnerability(db: Session, body: VulnerabilityCreate) -> dict:
    from fastapi import HTTPException

    data = body.model_dump()
    clean_refs: list[str] = []
    for ref in data.get("references") or []:
        if not isinstance(ref, str) or not ref.strip():
            continue
        try:
            clean_refs.append(validate_safe_http_url(ref, field_name="references", max_length=1000))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    data["references"] = clean_refs
    data["sources"] = ["MANUAL"]
    _upsert_vuln(db, data)
    db.commit()
    v = db.get(Vulnerability, body.cve_id.strip().upper())
    return vuln_view(v)


def _version_matches(
    component_version: str | None,
    affected_versions: str,
    patch_level: str | None,
    *,
    version_spec: dict[str, Any] | None = None,
    published_at: str | None = None,
    allow_category_inheritance: bool = False,
) -> tuple[bool, str]:
    """Compare component version + release lifecycle against affected_versions constraint.

    Hard invariant (SIM-VULN-02):
    Missing or unparseable component version returns (False, "version_unknown") instead of a
    confirmed match; callers needing 3-state semantics should inspect evaluate_version_match().
    """
    res = evaluate_version_match(
        component_version,
        affected_versions,
        patch_level,
        version_spec=version_spec,
        published_at=published_at,
        allow_category_inheritance=allow_category_inheritance,
    )
    return (res.status == VersionMatchStatus.CONFIRMED), res.reason


def _component_product_keys(node) -> set[str]:
    cve_prod = str(node.properties.get("cve_product") or "").strip().lower()
    # Basic generic blocks (e.g. firewall_basic, waf_basic) have NO vulnerabilities by default
    # unless user explicitly enables inherit_category_cves or sets cve_product!
    if node.type_key in BASIC_CLASS_CVE_MAP:
        keys: set[str] = set()
        if cve_prod:
            keys.add(cve_prod)
        if node.properties.get("inherit_category_cves") is True:
            keys.update(BASIC_CLASS_CVE_MAP[node.type_key])
        return keys

    keys = {node.type_key}
    if cve_prod:
        keys.add(cve_prod)
    ver_low = str(node.properties.get("version") or "").lower()
    img_low = str(node.properties.get("image") or "").lower()
    combined = f"{ver_low} {img_low}"
    for os_key in (
        "ubuntu",
        "debian",
        "windows_server",
        "docker",
        "kubernetes",
        "nginx",
        "haproxy",
        "postgresql",
        "mysql",
        "redis",
        "rabbitmq",
        "kafka",
        "keycloak",
        "grafana",
        "prometheus",
        "jenkins",
        "gitlab",
        "harbor",
        "elasticsearch",
        "fastapi",
    ):
        token = os_key.replace("_", " ")
        if token in combined or os_key in combined:
            keys.add(os_key)
    if "postgres" in combined:
        keys.add("postgresql")
    if "windows" in combined:
        keys.add("windows_server")
    if node.type_key in ("worker", "microservice"):
        keys.add("backend")
    if node.type_key == "frontend":
        keys.add("react")
    if node.type_key == "load_balancer":
        keys.add("haproxy")
    return keys


def detect_misconfigurations_with_unknowns(
    model: Model, types: dict, db: Session | None = None
) -> tuple[list[dict], list[dict]]:
    """Identify confirmed misconfigurations and INDETERMINATE / needs_verification unknown parameters (SIM-MIS-01..06).

    Hard invariants:
    - Detection of a misconfiguration NEVER implies direct_compromise or component failure.
    - Missing parameters (waf_protected, backup_enabled, monitoring_enabled) yield INDETERMINATE /
      needs_verification entries rather than falsely confirmed misconfigurations.
    """
    nodes = {n.id: n for n in model.components}
    # Only PROTECTED_BY edges in explicit blocking mode count as preventive protection (INFRA-100/101)
    protected_ids = {
        e.source
        for e in model.relationships
        if e.type_key == "PROTECTED_BY"
        and str((e.properties or {}).get("inspection_mode") or "").strip().lower()
        in _BLOCKING_INSPECTION_MODES
    }
    monitored_ids = {e.source for e in model.relationships if e.type_key == "MONITORED_BY"}
    backed_up_ids = {e.source for e in model.relationships if e.type_key == "BACKED_UP_BY"}

    findings: list[dict] = []
    indeterminate: list[dict] = []
    seen_confirmed_keys: set[tuple[str, str]] = set()

    # Pre-fetch all user-selected active_misconfigs specs in a single batch query (eliminates N+1, INFRA-386)
    active_misconfig_codes: set[str] = set()
    for node in model.components:
        active_mis = (node.properties or {}).get("active_misconfigs")
        if isinstance(active_mis, list):
            for code in active_mis:
                if isinstance(code, str) and code:
                    active_misconfig_codes.add(code)
    misconfig_specs_by_code = (
        get_misconfigs_by_codes_db(db, active_misconfig_codes) if active_misconfig_codes else {}
    )

    def _enrich_formal(code: str) -> dict[str, Any]:
        formal = get_misconfiguration_definition(code)
        return {
            "formal_rule_id": formal.id if formal else None,
            "impact_classes": [cls.value for cls in formal.impact_classes()] if formal else [],
            "direct_compromise": False,
        }

    def add(cid: str, code: str, severity: str, title: str, detail: str, exploit_bonus: float, impact_types: list[str]):
        if (cid, code) in seen_confirmed_keys:
            return
        seen_confirmed_keys.add((cid, code))
        n = nodes[cid]
        par = nodes.get(n.parent_id) if n.parent_id else None
        findings.append(
            {
                "id": f"MISCFG-{code}-{cid}",
                "component_id": cid,
                "component_name": n.name,
                "parent_id": n.parent_id,
                "parent_name": par.name if par else None,
                "is_internal": bool(n.parent_id),
                "code": code,
                "severity": severity,
                "title": title,
                "detail": detail,
                "exploit_bonus": exploit_bonus,
                "impact_types": impact_types,
                "match_status": "CONFIRMED",
                "verification_status": "confirmed",
                "missing_inputs": [],
                **_enrich_formal(code),
            }
        )

    def add_indeterminate(
        cid: str,
        code: str,
        severity: str,
        title: str,
        detail: str,
        missing_inputs: list[str],
    ):
        n = nodes[cid]
        par = nodes.get(n.parent_id) if n.parent_id else None
        indeterminate.append(
            {
                "id": f"MISCFG-IND-{code}-{cid}",
                "component_id": cid,
                "component_name": n.name,
                "parent_id": n.parent_id,
                "parent_name": par.name if par else None,
                "is_internal": bool(n.parent_id),
                "code": code,
                "severity": severity,
                "title": title,
                "detail": detail,
                "match_status": "INDETERMINATE",
                "verification_status": "needs_verification",
                "missing_inputs": missing_inputs,
                **_enrich_formal(code),
            }
        )

    for node in model.components:
        ctype = types[(node.type_key, node.type_version)]
        p = node.properties
        cat = ctype.category
        exposed = p.get("exposed_public") is True or p.get("network_zone") == "public_dmz"
        data_cls = p.get("data_classification")
        sensitive_data = data_cls in ("confidential", "pii_rodo", "financial_pci", "classified")

        if exposed and cat in ("Database", "Cache", "Messaging", "Storage"):
            add(
                node.id,
                "PUBLIC_DATA_STORE",
                "CRITICAL",
                "Publicznie wystawiony magazyn danych / broker",
                f"{node.name} ({ctype.label}) jest eksponowany publicznie, co umożliwia bezpośrednie ataki na dane.",
                0.45,
                ["data_exfiltration", "auth_bypass", "rce"],
            )

        if p.get("auth_required") is False and cat in ("Database", "Cache", "Application", "Messaging", "Observability", "Blueprint Resource"):
            add(
                node.id,
                "NO_AUTH",
                "CRITICAL",
                "Brak wymaganego uwierzytelniania",
                f"{node.name} dopuszcza połączenia bez uwierzytelniania - trywialne przejęcie sesji lub danych.",
                0.40,
                ["auth_bypass", "data_exfiltration"],
            )

        if p.get("tls_enabled") is False and cat in ("Database", "Cache", "Application", "Network", "Messaging", "Blueprint Resource"):
            add(
                node.id,
                "NO_TLS",
                "HIGH",
                "Brak szyfrowania transmisji (TLS)",
                f"Ruch do {node.name} odbywa się otwartym tekstem - ryzyko podsłuchu poświadczeń i MITM.",
                0.22,
                ["data_exfiltration", "auth_bypass"],
            )

        if exposed and node.id not in protected_ids and node.type_key not in _WAF_OR_FW_NODE_TYPES:
            if p.get("waf_protected") is False:
                add(
                    node.id,
                    "PUBLIC_NO_WAF",
                    "HIGH",
                    "Ekspozycja publiczna bez ochrony WAF / Firewall",
                    f"{node.name} odbiera ruch z Internetu bez aktywnej warstwy WAF/IPS (waf_protected=false i brak relacji PROTECTED_BY).",
                    0.25,
                    ["rce", "sqli", "dos"],
                )
            elif p.get("waf_protected") is None:
                add_indeterminate(
                    node.id,
                    "PUBLIC_NO_WAF",
                    "HIGH",
                    "Niezweryfikowana ochrona WAF dla komponentu publicznego",
                    f"{node.name} jest eksponowany publicznie, lecz parametr waf_protected nie zostal podany.",
                    ["component.properties.waf_protected"],
                )

        if p.get("mfa_enabled") is False and (exposed or sensitive_data or node.type_key in ("vpn", "fastapi", "backend", "grafana", "zabbix")):
            add(
                node.id,
                "NO_MFA",
                "MEDIUM",
                "Brak uwierzytelniania wieloskładnikowego (MFA)",
                f"{node.name} nie wymusza MFA - zwiększone ryzyko przejęcia kont i ruchu bocznego.",
                0.15,
                ["auth_bypass"],
            )

        if p.get("encryption_at_rest") is False and (sensitive_data or cat in ("Database", "Storage")):
            add(
                node.id,
                "NO_ENCRYPTION_AT_REST",
                "HIGH",
                "Brak szyfrowania danych w spoczynku (Encryption at Rest)",
                f"Dane na {node.name} są niezaszyfrowane - przejęcie wolumenu/kopii oznacza natychmiastowy pełny wyciek.",
                0.15,
                ["data_exfiltration"],
            )

        patch_level = p.get("patch_level")
        if patch_level == "eol":
            add(
                node.id,
                "EOL_SOFTWARE",
                "CRITICAL",
                "Oprogramowanie po zakończeniu wsparcia (EOL)",
                f"{node.name} działa na niewspieranej wersji bez łatek bezpieczeństwa.",
                0.38,
                ["rce", "privilege_escalation"],
            )
        elif patch_level == "outdated":
            add(
                node.id,
                "OUTDATED_PATCHES",
                "HIGH",
                "Nieaktualne poprawki bezpieczeństwa",
                f"{node.name} posiada zaległości w łataniu podatności (patch_level=outdated).",
                0.22,
                ["rce", "data_exfiltration"],
            )

        if (
            cat in ("Database", "Storage")
            and node.type_key not in ("backup_storage", "veeam_backup")
            and node.id not in backed_up_ids
        ):
            if p.get("backup_enabled") is False:
                add(
                    node.id,
                    "NO_BACKUP",
                    "HIGH",
                    "Brak kopii zapasowych magazynu danych",
                    f"{node.name} nie ma aktywnego backupu ani relacji BACKED_UP_BY (backup_enabled=false).",
                    0.12,
                    ["dos"],
                )
            elif p.get("backup_enabled") is None:
                add_indeterminate(
                    node.id,
                    "NO_BACKUP",
                    "HIGH",
                    "Niezweryfikowany status kopii zapasowych magazynu danych",
                    f"{node.name} nie ma zadeklarowanego parametru backup_enabled ani relacji BACKED_UP_BY.",
                    ["component.properties.backup_enabled"],
                )

        if (sensitive_data or exposed) and node.id not in monitored_ids:
            if p.get("monitoring_enabled") is False:
                add(
                    node.id,
                    "NO_MONITORING",
                    "MEDIUM",
                    "Brak monitoringu bezpieczenstwa / SIEM",
                    f"{node.name} ma jawnie wylaczony monitoring (monitoring_enabled=false) bez relacji MONITORED_BY.",
                    0.10,
                    ["data_exfiltration"],
                )
            elif p.get("monitoring_enabled") is None:
                add_indeterminate(
                    node.id,
                    "NO_MONITORING",
                    "MEDIUM",
                    "Niezweryfikowany monitoring bezpieczenstwa / SIEM",
                    f"{node.name} nie ma potwierdzonego parametru monitoring_enabled ani relacji MONITORED_BY.",
                    ["component.properties.monitoring_enabled"],
                )

        # Runtime / Technology stack subcomponents checks (EOL & exposed plugins)
        runtime_stack = p.get("runtime_stack")
        if isinstance(runtime_stack, list):
            for item in runtime_stack:
                if not isinstance(item, dict) or item.get("enabled") is False:
                    continue
                # Referenced components are evaluated once on their own node; never duplicate findings.
                if item.get("representation") == "reference":
                    continue
                sub_key = str(item.get("product_key") or item.get("key") or "")
                sub_name = str(item.get("name") or sub_key or "Podkomponent")
                sub_ver = str(item.get("product_version") or item.get("version") or "")
                sub_patch = item.get("patch_level")
                if sub_patch == "eol":
                    add(
                        node.id,
                        "RUNTIME_SUBCOMPONENT_EOL",
                        "HIGH",
                        f"Niewspierany podkomponent stosu: {sub_name}",
                        f"Wewnątrz {node.name} działa podkomponent {sub_name} {sub_ver} o statusie EOL bez poprawek bezpieczeństwa.",
                        0.28,
                        ["rce", "privilege_escalation"],
                    )
                if sub_key == "rabbitmq_management" and exposed and node.id not in protected_ids:
                    if p.get("waf_protected") is False:
                        add(
                            node.id,
                            "BP_EXPOSED_MGMT_PLUGIN",
                            "HIGH",
                            "Włączony Management UI Plugin (:15672) na eksponowanym brokerze",
                            f"{node.name} ma aktywny plugin Management UI przy ekspozycji publicznej bez WAF (waf_protected=false).",
                            0.24,
                            ["auth_bypass", "dos"],
                        )
                    elif p.get("waf_protected") is None:
                        add_indeterminate(
                            node.id,
                            "BP_EXPOSED_MGMT_PLUGIN",
                            "HIGH",
                            "Niezweryfikowana ochrona WAF dla Management UI (:15672)",
                            f"{node.name} ma aktywny Management UI przy ekspozycji publicznej bez potwierdzonego waf_protected ani PROTECTED_BY.",
                            ["component.properties.waf_protected"],
                        )

        # Logical Blueprint security checks (e.g. RabbitMQ guest user, shared vhost)
        bp = p.get("logical_blueprint")
        if isinstance(bp, dict):
            vars_list = bp.get("variables") if isinstance(bp.get("variables"), list) else []
            vars_map = {str(v.get("name")): v.get("value") for v in vars_list if isinstance(v, dict)}
            if vars_map.get("guest_user_enabled") is True:
                add(
                    node.id,
                    "BP_DEFAULT_GUEST_USER",
                    "CRITICAL",
                    "Aktywne domyślne konto guest/guest w Blueprincie",
                    f"Wewnątrz {node.name} włączono domyślne konto guest - krytyczne ryzyko nieautoryzowanego dostępu do kolejek.",
                    0.42,
                    ["auth_bypass", "data_exfiltration"],
                )
            if vars_map.get("strict_vhost_isolation") is False:
                add(
                    node.id,
                    "BP_SHARED_VHOST_LATERAL",
                    "MEDIUM",
                    "Brak ścisłej izolacji vhostów / przestrzeni nazw",
                    f"Wewnątrz {node.name} wyłączono izolację vhostów - skompromitowany producent może odczytywać lub zatruwać kolejki innych usług.",
                    0.18,
                    ["data_exfiltration", "auth_bypass"],
                )

        # First-class internal blueprint resource security checks (driven by resource properties)
        if p.get("privileged") is True:
            add(
                node.id,
                "PRIVILEGED_CONTAINER",
                "CRITICAL",
                "Kontener uprzywilejowany (privileged=true)",
                f"Zasób wewnętrzny {node.name} działa w trybie privileged - trywialna ucieczka do węzła hosta / klastra.",
                0.42,
                ["privilege_escalation", "rce"],
            )
        if p.get("host_network") is True:
            add(
                node.id,
                "HOST_NETWORK_EXPOSURE",
                "HIGH",
                "Współdzielona sieć hosta (hostNetwork=true)",
                f"{node.name} korzysta z sieci hosta - ominięcie izolacji NetworkPolicy i dostęp do lokalnych usług węzła.",
                0.28,
                ["privilege_escalation", "auth_bypass"],
            )
        if p.get("run_as_non_root") is False:
            add(
                node.id,
                "CONTAINER_RUN_AS_ROOT",
                "MEDIUM",
                "Kontener uruchamiany jako root (run_as_non_root=false)",
                f"{node.name} nie wymusza użytkownika non-root - zwiększone ryzyko eskalacji po RCE.",
                0.18,
                ["privilege_escalation"],
            )
        if p.get("network_policy_enabled") is False:
            add(
                node.id,
                "K8S_NO_NETWORK_POLICY",
                "MEDIUM",
                "Brak izolacji NetworkPolicy w przestrzeni nazw",
                f"Namespace {node.name} nie wymusza NetworkPolicy - swobodny ruch boczny między podami.",
                0.18,
                ["data_exfiltration", "auth_bypass"],
            )
        if p.get("superuser") is True:
            if p.get("can_login") is True:
                add(
                    node.id,
                    "DB_SUPERUSER_LOGIN",
                    "HIGH",
                    "Rola bazodanowa z uprawnieniami SUPERUSER i logowaniem",
                    f"Rola {node.name} posiada pełne uprawnienia SUPERUSER oraz aktywne logowanie (can_login=true).",
                    0.34,
                    ["privilege_escalation", "data_exfiltration"],
                )
            elif p.get("can_login") is None:
                add_indeterminate(
                    node.id,
                    "DB_SUPERUSER_LOGIN",
                    "HIGH",
                    "Niezweryfikowane prawo logowania roli SUPERUSER",
                    f"Rola {node.name} ma superuser=true, ale parametr can_login nie zostal okreslony.",
                    ["component.properties.can_login"],
                )
        if p.get("ssl_only") is False:
            add(
                node.id,
                "DB_ROLE_NO_SSL",
                "HIGH",
                "Rola DB dopuszcza połączenia bez SSL/TLS",
                f"Rola {node.name} nie wymusza szyfrowania SSL/TLS - ryzyko podsłuchu poświadczeń.",
                0.22,
                ["auth_bypass", "data_exfiltration"],
            )
        if p.get("anonymous_access") is True:
            add(
                node.id,
                "ARTIFACT_ANONYMOUS_ACCESS",
                "HIGH",
                "Włączony anonimowy dostęp do repozytorium artefaktów",
                f"Repozytorium {node.name} dopuszcza nieautoryzowany dostęp (anonymous_access=true) - ryzyko wycieku pakietów/obrazów.",
                0.28,
                ["auth_bypass", "data_exfiltration"],
            )
        if p.get("xray_scan_enabled") is False:
            add(
                node.id,
                "ARTIFACT_NO_VULN_SCAN",
                "MEDIUM",
                "Wyłączone skanowanie bezpieczeństwa artefaktów (Xray / SCA)",
                f"Repozytorium {node.name} nie skanuje paczek pod kątem podatności - ryzyko ataku supply-chain.",
                0.20,
                ["rce", "supply_chain"],
            )
        if p.get("verify_tls") is False:
            add(
                node.id,
                "UPSTREAM_NO_TLS_VERIFY",
                "HIGH",
                "Wyłączona weryfikacja certyfikatu TLS dla upstream",
                f"Zdalne repozytorium {node.name} nie weryfikuje certyfikatu TLS - podatność na MITM i zatrucie paczek.",
                0.26,
                ["rce", "auth_bypass"],
            )
        if p.get("guest_user_enabled") is True:
            add(
                node.id,
                "BP_DEFAULT_GUEST_USER",
                "CRITICAL",
                "Aktywne domyślne konto guest/guest",
                f"Polityka {node.name} dopuszcza domyślne konto guest - krytyczne ryzyko nieautoryzowanego dostępu do brokera.",
                0.42,
                ["auth_bypass", "data_exfiltration"],
            )
        if p.get("strict_isolation") is False:
            add(
                node.id,
                "BP_SHARED_VHOST_LATERAL",
                "MEDIUM",
                "Brak ścisłej izolacji vhosta",
                f"Virtual Host {node.name} ma wyłączoną izolację uprawnień - ryzyko ruchu bocznego między usługami.",
                0.18,
                ["data_exfiltration", "auth_bypass"],
            )
        if p.get("queue_type") == "classic":
            dlx_val = p.get("dead_letter_exchange")
            if dlx_val is None:
                add_indeterminate(
                    node.id,
                    "BP_CLASSIC_QUEUE_NO_DLX",
                    "MEDIUM",
                    "Niezweryfikowany Dead-Letter Exchange (DLX) dla kolejki classic",
                    f"Kolejka {node.name} ma typ classic, ale parametr dead_letter_exchange nie zostal podany.",
                    ["component.properties.dead_letter_exchange"],
                )
            elif not str(dlx_val).strip():
                add(
                    node.id,
                    "BP_CLASSIC_QUEUE_NO_DLX",
                    "MEDIUM",
                    "Kolejka classic bez Dead-Letter Exchange (DLX)",
                    f"Kolejka {node.name} używa typu classic z pustym dead_letter_exchange (brak DLX).",
                    0.12,
                    ["dos"],
                )

        # User-selected documented misconfigurations (from the component's "Błędy konfiguracyjne" tab)
        active_mis = p.get("active_misconfigs")
        if isinstance(active_mis, list):
            for code in active_mis:
                if not isinstance(code, str):
                    continue
                spec = misconfig_specs_by_code.get(code)
                if not spec:
                    continue
                add(
                    node.id,
                    spec["code"],
                    spec["severity"],
                    spec["title"],
                    f"{spec['detail']} [Źródło: {spec['source_ref']}] - Naprawa: {spec['remediation']}",
                    float(spec["exploit_bonus"]),
                    list(spec["impact_types"]),
                )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["component_name"]))
    indeterminate.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["component_name"]))
    return findings, indeterminate


def detect_misconfigurations(model: Model, types: dict, db: Session | None = None) -> list[dict]:
    """Return confirmed misconfigurations (backwards-compatible wrapper)."""
    confirmed, _ = detect_misconfigurations_with_unknowns(model, types, db=db)
    return confirmed


def match_model_vulnerabilities(db: Session, model: Model) -> dict:
    """Match all vulnerabilities in DB against the given infrastructure model + detect misconfigurations.

    Hard invariants (SIM-VULN-02,08):
    - Components with unknown/missing version or patch_level produce INDETERMINATE / needs_verification
      entries in `indeterminate_vulnerabilities` instead of confirmed `vulnerabilities`.
    - DETECTION_ONLY vulnerabilities remain visible in detection output with explicit simulation_limitation.
    """
    types = validate_model(db, model)
    all_vulns = list(
        db.scalars(select(Vulnerability).order_by(Vulnerability.cvss_score.desc().nulls_last()))
    )
    by_product: dict[str, list[Vulnerability]] = defaultdict(list)
    for v in all_vulns:
        by_product[v.product_key].append(v)

    component_matches: list[dict] = []
    unique_cves: dict[str, dict] = {}
    unique_indeterminate_cves: dict[str, dict] = {}
    kev_count = 0
    critical_count = 0
    high_count = 0

    def _cvss_sort_key(item: dict) -> float:
        score = item.get("cvss_score")
        return float(score) if score is not None else -1.0

    nodes_by_id = {n.id: n for n in model.components}
    nodes_by_uid = {n.component_uid: n for n in model.components if n.component_uid}
    for node in model.components:
        pkeys = _component_product_keys(node)
        comp_ver = str(node.properties.get("version") or "").strip() or None
        patch_level = node.properties.get("patch_level")
        ver_spec = find_version_spec(node.type_key, comp_ver)
        matched_list: list[dict] = []
        indeterminate_list: list[dict] = []
        seen_ids: set[str] = set()
        seen_indeterminate_ids: set[str] = set()

        is_basic_inherited = (
            node.type_key in BASIC_CLASS_CVE_MAP
            and node.properties.get("inherit_category_cves") is True
        )
        explicit_cve_product = str(node.properties.get("cve_product") or "").strip().lower()
        for pk in sorted(pkeys):
            is_pk_inherited = is_basic_inherited and not (explicit_cve_product and pk == explicit_cve_product)
            pk_spec = None if is_pk_inherited else (ver_spec if pk == node.type_key else find_version_spec(pk, comp_ver))
            for v in by_product.get(pk, ()):
                if v.cve_id in seen_ids:
                    continue
                match_res = evaluate_version_match(
                    None if is_pk_inherited else comp_ver,
                    v.affected_versions,
                    patch_level,
                    version_spec=None if is_pk_inherited else (pk_spec or ver_spec),
                    published_at=v.published_at,
                    allow_category_inheritance=is_pk_inherited,
                )
                if match_res.status == VersionMatchStatus.CONFIRMED:
                    seen_ids.add(v.cve_id)
                    entry = {
                        **vuln_view(v),
                        "match_status": match_res.status.value,
                        "applicability_status": match_res.status.value,
                        "verification_status": match_res.verification_status,
                        "match_reason": match_res.reason,
                        "missing_inputs": list(match_res.missing_inputs),
                        "patch_level_conflict": match_res.patch_level_conflict,
                        "is_category_candidate": False,
                        "matched_product_key": pk,
                        "vulnerability_source": "component",
                    }
                    matched_list.append(entry)
                    if v.cve_id not in unique_cves:
                        unique_cves[v.cve_id] = entry
                        if v.cisa_kev:
                            kev_count += 1
                        if v.severity == "CRITICAL":
                            critical_count += 1
                        elif v.severity == "HIGH":
                            high_count += 1
                elif match_res.status == VersionMatchStatus.INDETERMINATE and v.cve_id not in seen_indeterminate_ids:
                    seen_indeterminate_ids.add(v.cve_id)
                    ind_entry = {
                        **vuln_view(v),
                        "match_status": match_res.status.value,
                        "applicability_status": match_res.status.value,
                        "verification_status": match_res.verification_status,
                        "match_reason": match_res.reason,
                        "missing_inputs": list(match_res.missing_inputs),
                        "patch_level_conflict": match_res.patch_level_conflict,
                        "is_category_candidate": is_pk_inherited,
                        "matched_product_key": pk,
                        "vulnerability_source": "component",
                    }
                    indeterminate_list.append(ind_entry)
                    unique_indeterminate_cves.setdefault(v.cve_id, ind_entry)

        # Match CVEs for enabled embedded subcomponents in `runtime_stack`.
        # Referenced items (`representation == "reference"`) are linked as dependency metadata
        # rather than rescanned, preventing CVE duplication across referencing components.
        referenced_stack_dependencies: list[dict] = []
        runtime_stack = node.properties.get("runtime_stack")
        if isinstance(runtime_stack, list):
            for sub in runtime_stack:
                if not isinstance(sub, dict) or sub.get("enabled") is False:
                    continue
                if sub.get("representation") == "reference":
                    ref_id = sub.get("component_ref")
                    ref_node = resolve_stack_reference_node(ref_id, nodes_by_id, nodes_by_uid)
                    if ref_node is not None:
                        referenced_stack_dependencies.append(
                            {
                                "stack_item_id": sub.get("id"),
                                "component_ref": ref_node.id,
                                "component_name": ref_node.name,
                                "type_key": ref_node.type_key,
                                "role": sub.get("role"),
                                "relation_kind": sub.get("relation_kind") or "uses",
                            }
                        )
                    continue
                sub_pk = str(sub.get("cve_product") or sub.get("product_key") or sub.get("key") or "").strip().lower()
                if not sub_pk:
                    continue
                sub_ver = str(sub.get("product_version") or sub.get("version") or "").strip() or None
                sub_patch = sub.get("patch_level")
                sub_name = str(sub.get("name") or sub_pk)
                for v in by_product.get(sub_pk, ()):
                    if v.cve_id in seen_ids:
                        continue
                    match_res = evaluate_version_match(
                        sub_ver,
                        v.affected_versions,
                        sub_patch,
                        version_spec=None,
                        published_at=v.published_at,
                    )
                    if match_res.status == VersionMatchStatus.CONFIRMED:
                        seen_ids.add(v.cve_id)
                        entry = {
                            **vuln_view(v),
                            "match_status": match_res.status.value,
                            "applicability_status": match_res.status.value,
                            "verification_status": match_res.verification_status,
                            "match_reason": f"Stos technologiczny: {sub_name} {sub_ver or ''} ({match_res.reason})".strip(),
                            "missing_inputs": list(match_res.missing_inputs),
                            "patch_level_conflict": match_res.patch_level_conflict,
                            "is_category_candidate": False,
                            "matched_product_key": sub_pk,
                            "vulnerability_source": "embedded_stack",
                            "stack_item_id": sub.get("id"),
                            "stack_item_name": sub_name,
                            "stack_item_role": sub.get("role"),
                            "stack_product_key": sub.get("product_key") or sub.get("key"),
                        }
                        matched_list.append(entry)
                        if v.cve_id not in unique_cves:
                            unique_cves[v.cve_id] = entry
                            if v.cisa_kev:
                                kev_count += 1
                            if v.severity == "CRITICAL":
                                critical_count += 1
                            elif v.severity == "HIGH":
                                high_count += 1
                    elif match_res.status == VersionMatchStatus.INDETERMINATE and v.cve_id not in seen_indeterminate_ids:
                        seen_indeterminate_ids.add(v.cve_id)
                        ind_entry = {
                            **vuln_view(v),
                            "match_status": match_res.status.value,
                            "applicability_status": match_res.status.value,
                            "verification_status": match_res.verification_status,
                            "match_reason": f"Stos technologiczny: {sub_name} ({match_res.reason})",
                            "missing_inputs": list(match_res.missing_inputs),
                            "patch_level_conflict": match_res.patch_level_conflict,
                            "is_category_candidate": False,
                            "matched_product_key": sub_pk,
                            "vulnerability_source": "embedded_stack",
                            "stack_item_id": sub.get("id"),
                            "stack_item_name": sub_name,
                            "stack_item_role": sub.get("role"),
                            "stack_product_key": sub.get("product_key") or sub.get("key"),
                        }
                        indeterminate_list.append(ind_entry)
                        unique_indeterminate_cves.setdefault(v.cve_id, ind_entry)

        indeterminate_list = [x for x in indeterminate_list if x["cve_id"] not in seen_ids]
        matched_list.sort(key=lambda x: (-int(x["cisa_kev"]), -_cvss_sort_key(x), x["cve_id"]))
        indeterminate_list.sort(key=lambda x: (-int(x["cisa_kev"]), -_cvss_sort_key(x), x["cve_id"]))
        known_scores = [float(m["cvss_score"]) for m in matched_list if m.get("cvss_score") is not None]
        par_node = nodes_by_id.get(node.parent_id) if node.parent_id else None
        component_matches.append(
            {
                "component_id": node.id,
                "component_name": node.name,
                "type_key": node.type_key,
                "parent_id": node.parent_id,
                "parent_name": par_node.name if par_node else None,
                "is_internal": is_internal_node(node, types),
                "version": comp_ver,
                "patch_level": patch_level,
                "exposed_public": bool(node.properties.get("exposed_public") or node.properties.get("network_zone") == "public_dmz"),
                "vulnerability_count": len(matched_list),
                "indeterminate_vulnerability_count": len(indeterminate_list),
                "max_cvss": max(known_scores) if known_scores else None,
                "vulnerabilities": matched_list,
                "indeterminate_vulnerabilities": indeterminate_list,
                "referenced_stack_dependencies": referenced_stack_dependencies,
            }
        )

    for confirmed_cid in unique_cves:
        unique_indeterminate_cves.pop(confirmed_cid, None)

    misconfigs, indeterminate_misconfigs = detect_misconfigurations_with_unknowns(model, types, db=db)
    parent_rollups = compute_parent_rollups(
        model,
        types,
        vuln_scan={"components": component_matches, "misconfigurations": misconfigs},
    )
    for cm in component_matches:
        ru = parent_rollups.get(cm["component_id"])
        if ru:
            cm["propagated_from_children"] = {
                "child_count": ru["total_descendant_count"],
                "cve_count": ru["propagated_cve_count"],
                "cve_max_severity": ru["propagated_cve_max_severity"],
                "cve_sources": ru["propagated_cve_sources"],
                "misconfig_count": ru["propagated_misconfig_count"],
                "misconfig_sources": ru["propagated_misconfig_sources"],
            }

    # Legacy 0-100 posture indicator retained strictly as explicitly tagged HEURISTIC / UNVALIDATED metadata.
    penalty = (
        critical_count * 12
        + high_count * 6
        + kev_count * 8
        + sum(10 if m["severity"] == "CRITICAL" else 5 if m["severity"] == "HIGH" else 2 for m in misconfigs)
    )
    posture_score = max(0, min(100, 100 - penalty))

    return {
        "summary": {
            "total_matched_cves": len(unique_cves),
            "indeterminate_cves": len(unique_indeterminate_cves),
            "critical_cves": critical_count,
            "high_cves": high_count,
            "cisa_kev_cves": kev_count,
            "misconfiguration_count": len(misconfigs),
            "indeterminate_misconfiguration_count": len(indeterminate_misconfigs),
            "vulnerable_components": sum(1 for c in component_matches if c["vulnerability_count"] > 0),
            "indeterminate_components": sum(1 for c in component_matches if c["indeterminate_vulnerability_count"] > 0),
            "security_posture_score": posture_score,
            "security_posture_score_meta": {
                "classification": "HEURISTIC / UNVALIDATED",
                "legacy_indicator": True,
                "note": "Legacy summary indicator; never used as deterministic transition probability.",
            },
        },
        "components": sorted(
            component_matches,
            key=lambda c: (
                -(c["max_cvss"] if c["max_cvss"] is not None else -1.0),
                -c["vulnerability_count"],
                c["component_name"],
            ),
        ),
        "misconfigurations": misconfigs,
        "indeterminate_misconfigurations": indeterminate_misconfigs,
        "parent_rollups": parent_rollups,
    }
