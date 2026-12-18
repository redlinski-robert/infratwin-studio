"""Component & Relationship Registry loader (external YAML definitions + fallback builtins)."""
import logging
from pathlib import Path
import yaml
from sqlalchemy.orm import Session
from app.core.config import REGISTRY_DIR
from app.domain.validation import ALLOWED_DEPLOYMENT_MODES, ALLOWED_NETWORK_KINDS
from app.persistence.models import ComponentType, RelationshipType

log = logging.getLogger("infratwin.registry")


def _num(
    title: str,
    unit: str | None = None,
    integer: bool = False,
    default=None,
    maximum=None,
    profile: str = "resource",
    description: str | None = None,
):
    out: dict = {"type": "integer" if integer else "number", "title": title, "minimum": 0, "x-profile": profile}
    if unit:
        out["x-unit"] = unit
    if default is not None:
        out["default"] = default
    if maximum is not None:
        out["maximum"] = maximum
    if description:
        out["description"] = description
    return out


def _string(title: str, default: str | None = None, profile: str = "identity", description: str | None = None):
    out: dict = {"type": "string", "title": title, "x-profile": profile}
    if default is not None:
        out["default"] = default
    if description:
        out["description"] = description
    return out


def _boolean(title: str, default: bool | None = False, profile: str = "availability", description: str | None = None):
    out: dict = {"type": "boolean", "title": title, "x-profile": profile}
    if default is not None:
        out["default"] = default
    if description:
        out["description"] = description
    return out


def _enum(title: str, values: list[str], profile: str = "configuration", description: str | None = None):
    out: dict = {"type": "string", "title": title, "enum": values, "x-profile": profile}
    if description:
        out["description"] = description
    return out


def _schema(props: dict) -> dict:
    return {"type": "object", "properties": props, "additionalProperties": False}


def _common_security_and_risk_props() -> dict:
    """Security posture, availability recovery, financial loss, data breach & legal penalty properties."""
    return {
        # Security posture
        "tls_enabled": _boolean("Szyfrowanie TLS", default=None, profile="security"),
        "exposed_public": _boolean("Ekspozycja publiczna (Internet)", default=None, profile="security"),
        "auth_required": _boolean("Wymagane uwierzytelnianie", default=None, profile="security"),
        "mfa_enabled": _boolean("Uwierzytelnianie MFA", default=None, profile="security"),
        "encryption_at_rest": _boolean("Szyfrowanie danych w spoczynku", default=None, profile="security"),
        "waf_protected": _boolean("Ochrona WAF / IPS", default=None, profile="security"),
        "audit_logging": _boolean("Logowanie audytowe (pgaudit / audit log)", default=None, profile="security"),
        "monitoring_enabled": _boolean("Monitoring / SIEM aktywny", default=None, profile="security"),
        "backup_enabled": _boolean("Backup aktywny", default=None, profile="availability"),
        "patch_level": _enum(
            "Poziom aktualizacji (łatek)",
            ["up_to_date", "minor_lag", "outdated", "eol"],
            profile="security",
        ),
        "network_zone": _enum(
            "Strefa sieciowa",
            ["public_dmz", "app_internal", "data_restricted", "management"],
            profile="security",
        ),
        "cve_product": _string(
            "Produkt CPE / CVE",
            profile="security",
            description="Opcjonalny klucz produktu do dopasowania podatności (np. postgresql, nginx, openssl)",
        ),
        "inherit_category_cves": _boolean(
            "Dziedzicz typowe podatności klasy",
            default=None,
            profile="security",
            description="Dla klocków Basic (np. Firewall Basic): włącz, aby uwzględniać typowe podatności CVE tej klasy sprzętu/usługi",
        ),
        # Availability / MTTR & failure propagation parameters
        "mttr_hours": _num(
            "Średni czas naprawy (MTTR)",
            "h",
            profile="availability",
            description="Szacowany czas przywrócenia sprawności po awarii lub incydencie",
        ),
        "failure_domain": _string(
            "Domena awarii (Failure Domain)",
            profile="availability",
            description="Identyfikator fizycznej lub logicznej domeny awarii (np. rack-a, az-eu-1, power-feed-a)",
        ),
        "degradation_threshold": {
            **_num(
                "Próg degradacji (LTM / Weighted)",
                maximum=1.0,
                profile="availability",
                description="Skumulowany wpływ zależności powodujący degradację komponentu (przedział 0..1, <= próg awarii)",
            ),
            "minimum": 0.0,
        },
        "failure_threshold": {
            **_num(
                "Próg pełnej awarii (LTM / Weighted)",
                maximum=1.0,
                profile="availability",
                description="Skumulowany wpływ zależności powodujący pełną awarię komponentu (przedział 0..1)",
            ),
            "minimum": 0.0,
        },
        "quorum_size": {
            **_num(
                "Wymagane quorum",
                integer=True,
                profile="availability",
                description="Minimalna liczba sprawnych węzłów lub replik wymagana do utrzymania quorum",
            ),
            "minimum": 1,
        },
        "min_healthy_targets": {
            **_num(
                "Min. liczba sprawnych backendów",
                integer=True,
                profile="availability",
                description="Minimalna liczba sprawnych celów ROUTES_TO wymagana do utrzymania pełnej ciągłości",
            ),
            "minimum": 1,
        },
        # Risk, Financial Losses, Data Breach & Legal Penalties
        "downtime_cost_per_hour_pln": _num(
            "Koszt godziny przestoju",
            "PLN/h",
            profile="risk",
            description="Bezpośrednia strata operacyjna / biznesowa za każdą godzinę niedostępności",
        ),
        "sla_penalty_per_hour_pln": _num(
            "Kary umowne SLA",
            "PLN/h",
            profile="risk",
            description="Kary umowne naliczane przez klientów za godzinę przekroczenia SLA",
        ),
        "replacement_cost_pln": _num(
            "Koszt odtworzenia / wymiany",
            "PLN",
            profile="risk",
            description="Koszt wymiany sprzętu, licencji lub odbudowy po zniszczeniu / ransomware",
        ),
        "incident_response_cost_pln": _num(
            "Koszt reakcji na incydent (DFIR)",
            "PLN",
            profile="risk",
            description="Koszt zespołu powłamaniowego, audytu, prawników i komunikacji kryzysowej",
        ),
        "data_classification": _enum(
            "Klasyfikacja danych",
            ["public", "internal", "confidential", "pii_rodo", "financial_pci", "classified"],
            profile="risk",
            description="Wrażliwość danych przetwarzanych lub przechowywanych na komponencie",
        ),
        "records_count": _num(
            "Liczba rekordów danych",
            "rek.",
            integer=True,
            profile="risk",
            description="Liczba rekordów (klientów, transakcji, dokumentów) narażonych na wyciek",
        ),
        "cost_per_leaked_record_pln": _num(
            "Strata za 1 wyciekły rekord",
            "PLN/rek.",
            profile="risk",
            description="Koszt powiadomień, odszkodowań i odpływu klientów (puste = wyliczenie wg klasyfikacji)",
        ),
        "reputational_loss_pln": _num(
            "Straty wizerunkowe / utrata klientów",
            "PLN",
            profile="risk",
        ),
        "regulatory_regime": _enum(
            "Reżim regulacyjny (kary prawne)",
            ["none", "rodo_gdpr", "nis2", "dora", "pci_dss", "ksc_pl", "rodo_nis2"],
            profile="risk",
            description="Przepisy prawne regulujące ten komponent (podstawa estymacji kar)",
        ),
        "annual_revenue_pln": _num(
            "Powiązany obrót roczny",
            "PLN",
            profile="risk",
            description="Podstawa do wyliczenia ustawowego pułapu kar procentowych (RODO 4%, NIS2 2%)",
        ),
        "legal_penalty_max_pln": _num(
            "Potencjalna kara prawna (własna / maks.)",
            "PLN",
            profile="risk",
            description="Ręcznie określona lub maksymalna spodziewana kara regulacyjna dla tego zasobu",
        ),
    }


def _common_props_for_component(
    key: str,
    category: str,
    resource_role: str = "consumer",
    presentation_scope: str = "main_graph",
) -> dict:
    """Return only domain-appropriate shared properties for a given component key/category.

    Avoids injecting nonsensical technical fields (like patch_level, TLS, WAF or CPE/CVE)
    into Business processes, logical subnets, stateless frontends, hardware providers,
    or internal blueprint resources.
    """
    all_fields = {
        "version": _string("Wersja", profile="identity"),
        "description": _string("Opis", profile="identity"),
        "deployment_mode": _enum(
            "Sposób wdrożenia",
            list(ALLOWED_DEPLOYMENT_MODES),
            profile="configuration",
            description="Określa faktyczny sposób wdrożenia produktu niezależnie od jego nazwy (np. kontener vs usługa systemowa vs chmura zarządzana)",
        ),
        "monthly_cost_pln": _num("Bezpośredni koszt miesięczny", "PLN", profile="economic"),
        "setup_cost_pln": _num("Koszt jednorazowy (CAPEX)", "PLN", profile="economic"),
        **_common_security_and_risk_props(),
    }

    def pick(*names: str) -> dict:
        return {n: all_fields[n] for n in names if n in all_fields}

    # 0. Internal blueprint resources: lean domain-relevant metadata, data-breach & risk fields
    if presentation_scope == "blueprint_only" or category == "Blueprint Resource":
        if key in ("pg_database", "pg_schema", "pg_table"):
            return pick(
                "description",
                "audit_logging",
                "failure_domain",
                "degradation_threshold",
                "failure_threshold",
                "data_classification",
                "records_count",
                "cost_per_leaked_record_pln",
                "downtime_cost_per_hour_pln",
                "regulatory_regime",
            )
        if key in ("k8s_deployment", "k8s_pod"):
            return pick(
                "version",
                "description",
                "cve_product",
                "patch_level",
                "exposed_public",
                "tls_enabled",
                "auth_required",
                "monitoring_enabled",
                "failure_domain",
                "degradation_threshold",
                "failure_threshold",
                "downtime_cost_per_hour_pln",
                "data_classification",
                "records_count",
                "regulatory_regime",
            )
        if key in ("k8s_service", "artifactory_repo_local", "artifactory_repo_remote", "artifactory_repo_virtual"):
            return pick(
                "description",
                "exposed_public",
                "tls_enabled",
                "auth_required",
                "monitoring_enabled",
                "failure_domain",
                "degradation_threshold",
                "failure_threshold",
                "downtime_cost_per_hour_pln",
                "data_classification",
                "regulatory_regime",
            )
        return pick(
            "description",
            "failure_domain",
            "degradation_threshold",
            "failure_threshold",
            "downtime_cost_per_hour_pln",
            "data_classification",
            "records_count",
            "regulatory_regime",
        )

    # 1. Business processes: purely business, financial, regulatory & data-impact properties
    if category == "Business":
        return pick(
            "description",
            "failure_domain",
            "degradation_threshold",
            "failure_threshold",
            "monthly_cost_pln",
            "setup_cost_pln",
            "downtime_cost_per_hour_pln",
            "sla_penalty_per_hour_pln",
            "incident_response_cost_pln",
            "data_classification",
            "records_count",
            "cost_per_leaked_record_pln",
            "reputational_loss_pln",
            "regulatory_regime",
            "annual_revenue_pln",
            "legal_penalty_max_pln",
        )

    # 2. Logical network segment (Subnet / VLAN)
    if key == "subnet":
        return pick(
            "description",
            "failure_domain",
            "degradation_threshold",
            "failure_threshold",
            "monthly_cost_pln",
            "setup_cost_pln",
            "network_zone",
            "exposed_public",
            "downtime_cost_per_hour_pln",
            "sla_penalty_per_hour_pln",
            "regulatory_regime",
        )

    # Common financial / legal impact shared by technical IT components
    it_financial = (
        "deployment_mode",
        "monthly_cost_pln",
        "setup_cost_pln",
        "mttr_hours",
        "failure_domain",
        "degradation_threshold",
        "failure_threshold",
        "quorum_size",
        "min_healthy_targets",
        "monitoring_enabled",
        "downtime_cost_per_hour_pln",
        "sla_penalty_per_hour_pln",
        "replacement_cost_pln",
        "incident_response_cost_pln",
        "reputational_loss_pln",
        "regulatory_regime",
        "annual_revenue_pln",
        "legal_penalty_max_pln",
    )
    data_breach = ("data_classification", "records_count", "cost_per_leaked_record_pln")

    # 3. Generic Basic building blocks (the ONLY category with inherit_category_cves)
    if category == "Basic":
        if key in ("firewall_basic", "vpn_basic", "switch_basic"):
            extra_sec = ("tls_enabled", "exposed_public", "auth_required", "mfa_enabled", "patch_level", "network_zone", "cve_product", "inherit_category_cves")
            return pick("version", "description", *it_financial, *extra_sec)
        if key in ("waf_basic", "proxy_basic"):
            extra_sec = ("tls_enabled", "exposed_public", "auth_required", "mfa_enabled", "waf_protected", "patch_level", "network_zone", "cve_product", "inherit_category_cves")
            return pick("version", "description", *it_financial, *extra_sec)
        if key == "server_basic":
            extra_sec = ("tls_enabled", "exposed_public", "auth_required", "mfa_enabled", "encryption_at_rest", "patch_level", "network_zone", "cve_product", "inherit_category_cves")
            return pick("version", "description", *it_financial, *extra_sec)
        if key in ("database_basic", "storage_basic", "cache_basic"):
            extra_sec = ("tls_enabled", "exposed_public", "auth_required", "mfa_enabled", "encryption_at_rest", "audit_logging", "backup_enabled", "patch_level", "network_zone", "cve_product", "inherit_category_cves")
            return pick("version", "description", *it_financial, *data_breach, *extra_sec)
        # app_basic, queue_basic, iam_basic, siem_basic
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "waf_protected",
            "audit_logging",
            "patch_level",
            "network_zone",
            "cve_product",
            "inherit_category_cves",
        )

    # 4. Compute (physical servers, VMs, hypervisors, cloud instances, FaaS)
    if category == "Compute":
        if key == "serverless_faas":
            return pick(
                "version",
                "description",
                *it_financial,
                *data_breach,
                "tls_enabled",
                "exposed_public",
                "auth_required",
                "waf_protected",
                "patch_level",
                "network_zone",
                "cve_product",
            )
        return pick(
            "version",
            "description",
            *it_financial,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 5. Operating systems
    if category == "Operating system":
        return pick(
            "version",
            "description",
            "monthly_cost_pln",
            "setup_cost_pln",
            "mttr_hours",
            "failure_domain",
            "degradation_threshold",
            "failure_threshold",
            "monitoring_enabled",
            "downtime_cost_per_hour_pln",
            "sla_penalty_per_hour_pln",
            "replacement_cost_pln",
            "incident_response_cost_pln",
            "regulatory_regime",
            "annual_revenue_pln",
            "legal_penalty_max_pln",
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 6. Container / Orchestration Platforms
    if category == "Platform":
        return pick(
            "version",
            "description",
            *it_financial,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 7. Storage & Backups
    if category == "Storage":
        if key in ("storage", "object_storage", "backup_storage"):
            # Abstract / cloud storage tiers: no OS patch_level or CPE/CVE software product
            return pick(
                "description",
                *it_financial,
                *data_breach,
                "tls_enabled",
                "exposed_public",
                "auth_required",
                "encryption_at_rest",
                "backup_enabled",
                "network_zone",
            )
        # Concrete storage platforms (MinIO, Ceph, Veeam)
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "backup_enabled",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 8. Databases & Caches (no HTTP WAF; full data breach + encryption_at_rest)
    if category == "Database":
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "audit_logging",
            "backup_enabled",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    if category == "Cache":
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "encryption_at_rest",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 9. Messaging / Brokers
    if category == "Messaging":
        extras = ("waf_protected",) if key == "rabbitmq" else ()
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "patch_level",
            "network_zone",
            "cve_product",
            *extras,
        )

    # 10. Network components (edge/proxy vs L3/L4 infra)
    if category == "Network":
        if key in ("firewall", "core_switch", "mikrotik_routeros", "bind_dns"):
            return pick(
                "version",
                "description",
                *it_financial,
                "tls_enabled",
                "exposed_public",
                "auth_required",
                "mfa_enabled",
                "patch_level",
                "network_zone",
                "cve_product",
            )
        # Reverse proxies, API gateways, L7 load balancers, WAF
        return pick(
            "version",
            "description",
            *it_financial,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "waf_protected",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 11. Security appliances & platforms
    if category == "Security":
        if key in ("siem", "wazuh", "splunk"):
            return pick(
                "version",
                "description",
                *it_financial,
                *data_breach,
                "tls_enabled",
                "exposed_public",
                "auth_required",
                "mfa_enabled",
                "encryption_at_rest",
                "patch_level",
                "network_zone",
                "cve_product",
            )
        extras = ("waf_protected",) if key in ("cloudflare_waf", "paloalto_panos") else ()
        return pick(
            "version",
            "description",
            *it_financial,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "patch_level",
            "network_zone",
            "cve_product",
            *extras,
        )

    # 12. Applications (stateless frontend / worker / backend API)
    if category == "Application":
        if key in ("react", "nextjs", "frontend"):
            return pick(
                "version",
                "description",
                *it_financial,
                "tls_enabled",
                "exposed_public",
                "auth_required",
                "mfa_enabled",
                "waf_protected",
                "patch_level",
                "network_zone",
                "cve_product",
            )
        if key == "worker":
            return pick(
                "version",
                "description",
                *it_financial,
                *data_breach,
                "tls_enabled",
                "auth_required",
                "patch_level",
                "network_zone",
                "cve_product",
            )
        extras = ("encryption_at_rest",) if key == "wordpress" else ()
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "waf_protected",
            "patch_level",
            "network_zone",
            "cve_product",
            *extras,
        )

    # 13. Endpoints & OT (no WAF)
    if category == "Endpoints & OT":
        return pick(
            "version",
            "description",
            *it_financial,
            *data_breach,
            "tls_enabled",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "patch_level",
            "network_zone",
            "cve_product",
        )

    # 14. Default (Enterprise Apps, Identity & IAM, AI & Analytics, DevOps & CI/CD, Observability)
    return pick(
        "version",
        "description",
        *it_financial,
        *data_breach,
        "tls_enabled",
        "exposed_public",
        "auth_required",
        "mfa_enabled",
        "encryption_at_rest",
        "waf_protected",
        "audit_logging",
        "patch_level",
        "network_zone",
        "cve_product",
    )


def _build_default_catalog() -> tuple[list[dict], dict[str, dict]]:
    resource = {
        "cpu_cores": _num("vCPU", integer=True, profile="resource"),
        "memory_gb": _num("RAM", "GB", profile="resource"),
        "storage_gb": _num("Przestrzeń dyskowa", "GB", profile="resource"),
    }
    app_props = {
        "requests_per_second": _num("Żądania/s", "req/s", profile="workload"),
        "latency_p95_ms": _num("P95 latency", "ms", profile="workload"),
        "replica_count": _num("Liczba instancji", integer=True, default=1, profile="availability"),
    }
    database_props = {
        "data_size_gb": _num("Rozmiar danych", "GB", profile="workload"),
        "monthly_growth_gb": _num("Przyrost danych/miesiąc", "GB/mies.", profile="workload"),
        "max_connections": _num("Limit połączeń", integer=True, profile="configuration"),
        "queries_per_second": _num("Zapytania/s", "qps", profile="workload"),
        "read_ratio": _num("Udział odczytów", maximum=1, profile="workload"),
        "backup_enabled": _boolean("Backup aktywny", profile="availability"),
        "rpo_minutes": _num("RPO", "min", profile="availability"),
        "rto_minutes": _num("RTO", "min", profile="availability"),
        "replica_count": _num("Liczba replik", integer=True, default=1, profile="availability"),
    }
    network_props = {
        "bandwidth_mbps": _num("Przepustowość", "Mbps", profile="network"),
        "latency_ms": _num("Opóźnienie", "ms", profile="network"),
    }
    security_defaults = {
        "tls_enabled": _boolean("Szyfrowanie TLS", default=True, profile="security"),
        "exposed_public": _boolean("Ekspozycja publiczna (Internet)", default=False, profile="security"),
    }

    components: list[dict] = []

    BUILTIN_HIERARCHY_META: dict[str, dict] = {
        "physical_server": {
            "presentation_scope": "both",
            "blueprint_domain": "compute_host",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "proxmox",
                    "vmware_esxi",
                    "hyperv",
                    "windows_server",
                    "ubuntu",
                    "debian",
                    "almalinux",
                    "os_network_interface",
                    "os_volume_mount",
                ],
            },
        },
        "virtual_machine": {
            "presentation_scope": "both",
            "blueprint_domain": "virtual_machine",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "windows_server",
                    "ubuntu",
                    "debian",
                    "almalinux",
                    "os_network_interface",
                    "os_volume_mount",
                    "hyperv_vhd",
                    "hyperv_checkpoint",
                    "proxmox_snapshot",
                ],
            },
        },
        "windows_server": {
            "presentation_scope": "both",
            "blueprint_domain": "windows_server",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "os_service",
                    "os_user_group",
                    "os_network_interface",
                    "os_volume_mount",
                    "os_scheduled_task",
                    "windows_server_role",
                    "vmware_workstation",
                    "docker",
                ],
                "role_extensions": {
                    "ad_ds": {
                        "allowed_child_types": ["active_directory", "ad_domain", "ad_ou", "ad_gpo", "ad_user_group"],
                    },
                    "dns": {
                        "allowed_child_types": ["bind_dns"],
                    },
                    "dhcp": {
                        "allowed_child_types": ["os_service"],
                    },
                    "iis": {
                        "allowed_child_types": ["os_service"],
                    },
                    "hyper_v": {
                        "allowed_child_types": ["hyperv", "virtual_machine", "hyperv_vswitch", "hyperv_vhd", "hyperv_checkpoint"],
                    },
                    "file_services": {
                        "allowed_child_types": ["os_volume_mount"],
                    },
                },
            },
        },
        "ubuntu": {
            "presentation_scope": "both",
            "blueprint_domain": "linux_os",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "os_service",
                    "os_user_group",
                    "os_network_interface",
                    "os_volume_mount",
                    "os_scheduled_task",
                    "docker",
                    "podman",
                    "vmware_workstation",
                ],
            },
        },
        "debian": {
            "presentation_scope": "both",
            "blueprint_domain": "linux_os",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "os_service",
                    "os_user_group",
                    "os_network_interface",
                    "os_volume_mount",
                    "os_scheduled_task",
                    "docker",
                    "podman",
                    "vmware_workstation",
                ],
            },
        },
        "almalinux": {
            "presentation_scope": "both",
            "blueprint_domain": "linux_os",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "os_service",
                    "os_user_group",
                    "os_network_interface",
                    "os_volume_mount",
                    "os_scheduled_task",
                    "docker",
                    "podman",
                    "vmware_workstation",
                ],
            },
        },
        "docker": {
            "presentation_scope": "both",
            "blueprint_domain": "docker",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "docker_container",
                    "docker_network",
                    "docker_volume",
                    "docker_image",
                    "docker_compose_app",
                    "rabbitmq",
                    "postgresql",
                    "redis",
                    "nginx",
                    "fastapi",
                    "backend",
                    "microservice",
                ],
            },
        },
        "podman": {
            "presentation_scope": "both",
            "blueprint_domain": "docker",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "docker_container",
                    "docker_network",
                    "docker_volume",
                    "docker_image",
                ],
            },
        },
        "rabbitmq": {
            "presentation_scope": "main_graph",
            "blueprint_domain": "rabbitmq",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "rabbitmq_vhost",
                    "rabbitmq_exchange",
                    "rabbitmq_queue",
                    "rabbitmq_stream",
                    "rabbitmq_binding",
                    "rabbitmq_policy",
                    "rabbitmq_permission",
                ],
                "group_field": "vhost",
                "default_group": "/prod",
            },
        },
        "postgresql": {
            "presentation_scope": "main_graph",
            "blueprint_domain": "postgresql",
            "hierarchy_rules": {
                "allowed_child_types": ["pg_database", "pg_schema", "pg_table", "pg_role"],
                "group_field": "database_name",
                "default_group": "app_db",
            },
        },
        "kubernetes": {
            "presentation_scope": "main_graph",
            "blueprint_domain": "kubernetes",
            "hierarchy_rules": {
                "allowed_child_types": [
                    "k8s_node",
                    "k8s_namespace",
                    "k8s_deployment",
                    "k8s_pod",
                    "k8s_service",
                    "k8s_persistent_volume",
                ],
                "group_field": "namespace",
                "default_group": "default",
            },
        },
    }

    def add(key: str, label: str, category: str, role: str, props: dict):
        meta = BUILTIN_HIERARCHY_META.get(key, {})
        scope = meta.get("presentation_scope", "main_graph")
        common = _common_props_for_component(key, category, role, scope)
        components.append(
            {
                "key": key,
                "version": 1,
                "label": label,
                "category": category,
                "resource_role": role,
                "presentation_scope": scope,
                "blueprint_domain": meta.get("blueprint_domain"),
                "hierarchy_rules": meta.get("hierarchy_rules", {}),
                "schema": _schema({**common, **props}),
            }
        )

    for key, label in [
        ("physical_server", "Serwer fizyczny"),
        ("virtual_machine", "Maszyna wirtualna"),
        ("cloud_instance", "Instancja chmurowa"),
    ]:
        add(key, label, "Compute", "provider", {**resource, "location": _string("Lokalizacja / DC", profile="identity")})

    for key, label in [
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("almalinux", "AlmaLinux"),
        ("windows_server", "Windows Server"),
    ]:
        add(key, label, "Operating system", "logical", {"eol_date": _string("Data EOL (YYYY-MM)", profile="lifecycle")})

    for key, label in [
        ("postgresql", "PostgreSQL"),
        ("mysql", "MySQL"),
        ("mssql", "Microsoft SQL Server"),
        ("oracle", "Oracle Database"),
        ("neo4j", "Neo4j"),
        ("mongodb", "MongoDB"),
    ]:
        add(key, label, "Database", "consumer", {**resource, **database_props, **security_defaults})

    add(
        "redis",
        "Redis",
        "Cache",
        "consumer",
        {
            **resource,
            "data_size_gb": _num("Rozmiar danych", "GB", profile="workload"),
            "max_memory_gb": _num("Limit pamięci", "GB", profile="configuration"),
            "operations_per_second": _num("Operacje/s", "ops/s", profile="workload"),
            "replica_count": _num("Liczba replik", integer=True, default=1, profile="availability"),
        },
    )

    for key, label in [
        ("fastapi", "FastAPI"),
        ("react", "React"),
        ("backend", "Backend"),
        ("worker", "Worker"),
        ("frontend", "Frontend"),
        ("microservice", "Mikroserwis"),
    ]:
        add(key, label, "Application", "consumer", {**resource, **app_props, **security_defaults})

    for key, label in [
        ("nginx", "Nginx"),
        ("caddy", "Caddy"),
        ("haproxy", "HAProxy"),
        ("firewall", "Firewall"),
        ("load_balancer", "Load balancer"),
        ("waf", "WAF"),
    ]:
        add(key, label, "Network", "consumer", {**resource, **network_props, **security_defaults})

    add(
        "subnet",
        "Podsieć",
        "Network",
        "logical",
        {
            "cidr": _string("CIDR", profile="network"),
            "network_kind": _enum(
                "Rodzaj sieci",
                list(ALLOWED_NETWORK_KINDS),
                profile="network",
                description="Odróżnia sieci kontenerowe Docker od fizycznych VLAN, DMZ, sieci hypervisora i chmurowych VPC",
            ),
            "external_network": _boolean(
                "Sieć zewnętrzna (external)",
                default=None,
                profile="network",
                description="Dla sieci kontenerowych: oznacza istniejącą sieć external: true",
            ),
            **network_props,
        },
    )

    for key, label in [
        ("docker", "Docker runtime"),
        ("podman", "Podman runtime"),
        ("kubernetes", "Kubernetes cluster"),
    ]:
        add(key, label, "Platform", "logical", {"node_count": _num("Liczba węzłów", integer=True, profile="configuration")})

    add("storage", "Block Storage", "Storage", "provider", {"storage_gb": _num("Pojemność", "GB", profile="resource"), "iops": _num("IOPS", profile="workload")})
    add("object_storage", "Object Storage (S3)", "Storage", "provider", {"storage_gb": _num("Pojemność", "GB", profile="resource"), "redundancy": _enum("Redundancja", ["LRS", "ZRS", "GRS"], profile="availability")})
    add("backup_storage", "Backup Storage", "Storage", "provider", {"storage_gb": _num("Pojemność", "GB", profile="resource"), "retention_days": _num("Retencja", "dni", integer=True, profile="availability")})

    add("rabbitmq", "RabbitMQ", "Messaging", "consumer", {**resource, "messages_per_second": _num("Wiadomości/s", "msg/s", profile="workload"), "replica_count": _num("Liczba węzłów", integer=True, default=1, profile="availability")})
    add("kafka", "Apache Kafka", "Messaging", "consumer", {**resource, "messages_per_second": _num("Wiadomości/s", "msg/s", profile="workload"), "retention_hours": _num("Retencja", "h", integer=True, profile="configuration"), "replica_count": _num("Liczba brokerów", integer=True, default=1, profile="availability")})

    add("siem", "SIEM", "Security", "consumer", {**resource, "events_per_second": _num("Zdarzenia/s", "EPS", profile="workload")})
    add("vpn", "VPN Gateway", "Security", "consumer", {**resource, **network_props, "max_tunnels": _num("Maks. tuneli", integer=True, profile="configuration")})

    add(
        "business_service",
        "Proces biznesowy (ogólny)",
        "Business",
        "logical",
        {
            "business_owner": _string("Właściciel biznesowy / Dział", profile="business"),
            "criticality": _enum("Krytyczność", ["low", "medium", "high", "critical"], profile="business"),
            "revenue_per_hour_pln": _num("Przychód generowany na godzinę", "PLN/h", profile="business"),
            "downtime_cost_per_hour_pln": _num("Koszt godziny niedostępności", "PLN/h", profile="business"),
            "sla_target_pct": _num("Docelowe SLA", "%", maximum=100, profile="business"),
            "rto_target_minutes": _num("Wymagane RTO biznesowe", "min", integer=True, profile="business"),
            "rpo_target_minutes": _num("Wymagane RPO biznesowe", "min", integer=True, profile="business"),
            "max_tolerable_downtime_hours": _num("Maks. dopuszczalny przestój (MTD)", "h", profile="business"),
            "operating_window": _enum("Okno działania", ["24x7", "extended_16x6", "business_hours_8x5", "batch_periodic"], profile="business"),
            "peak_multiplier": _num("Mnożnik szczytu / sezonowości", profile="workload"),
            "transactions_per_hour": _num("Transakcje / zlecenia na godzinę", "tx/h", profile="workload"),
            "avg_record_kb": _num("Śr. rozmiar danych na transakcję", "KB", profile="workload"),
            "team_size_dependent": _num("Zależny zespół (osoby)", integer=True, profile="business"),
            "avg_employee_hourly_cost_pln": _num("Koszt roboczogodziny pracownika", "PLN/h", profile="economic"),
        },
    )

    propagation_edge_props = {
        "dependency_weight": {
            **_num(
                "Waga zależności (0..1)",
                maximum=1.0,
                profile="availability",
                description="Siła wpływu zależności dla modeli Weighted Cascade i Linear Threshold (przedział 0..1)",
            ),
            "minimum": 0.0,
        },
        "dependency_group": _string(
            "Grupa zależności (AND/OR/K-of-N)",
            profile="availability",
            description="Identyfikator logicznej grupy zależności na komponencie źródłowym",
        ),
        "dependency_operator": _enum(
            "Operator zależności",
            ["AND", "OR", "K_OF_N", "QUORUM", "ACTIVE_STANDBY"],
            profile="availability",
            description="Reguła logiczna dla grupy zależności (AND, OR, K_OF_N, QUORUM, ACTIVE_STANDBY)",
        ),
        "minimum_required": {
            **_num(
                "Minimalna liczba sprawnych (K w K-of-N)",
                integer=True,
                profile="availability",
                description="Minimalna liczba sprawnych zależności w grupie K-of-N lub Quorum",
            ),
            "minimum": 1,
        },
    }
    base_edge = {
        "description": _string("Opis", profile="identity"),
        "dependency_mode": _enum(
            "Charakter zależności",
            ["hard", "soft", "async_buffered"],
            profile="availability",
            description="hard = pełna awaria kaskadowa; soft/async_buffered = degradacja lub buforowanie przy awarii celu",
        ),
        "failure_impact": _enum("Skutek awarii celu", ["none", "degraded", "unavailable", "unknown"], profile="availability"),
        **propagation_edge_props,
    }
    net_common = {
        "protocol": _string("Protokół", profile="network", description="np. HTTPS, gRPC, AMQPS, PostgreSQL, Redis, Kafka, TCP"),
        "port": {**_num("Port", integer=True, maximum=65535, profile="network"), "minimum": 1},
        "latency_ms": _num("Latencja", "ms", profile="network"),
        "bandwidth_mbps": _num("Przepustowość", "Mbps", profile="network"),
        "encryption_in_transit": _enum(
            "Szyfrowanie w tranzycie",
            ["none", "tls_1_2", "tls_1_3", "mtls", "ipsec_vpn"],
            profile="security",
        ),
        "auth_mechanism": _enum(
            "Uwierzytelnianie na połączeniu",
            ["none", "api_key", "basic", "jwt_oauth2", "mtls_cert", "scram_sha256", "kerberos", "iam_role"],
            profile="security",
        ),
        "data_classification": _enum(
            "Klasyfikacja danych w przepływie",
            ["public", "internal", "confidential", "pii_rodo", "financial_pci", "classified"],
            profile="security",
        ),
    }
    traffic_common = {
        "timeout_ms": _num("Timeout", "ms", profile="configuration"),
        "retry_count": _num("Ponowienia (Retry)", integer=True, profile="configuration"),
        "requests_per_second": _num("Natężenie ruchu", "req/s", profile="workload"),
    }

    api_routing_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "load_balancing": _enum(
                "Algorytm równoważenia",
                ["none", "round_robin", "least_conn", "ip_hash", "failover_priority"],
                profile="configuration",
            ),
        }
    )
    routes_to_schema = _schema({
        **api_routing_schema["properties"],
        "rabbitmq_routes": {
            "type": "array",
            "title": "Routing RabbitMQ",
            "maxItems": 10000,
            "uniqueItems": True,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind", "routing_key"],
                "properties": {
                    "kind": {"enum": ["binding", "dead_letter"]},
                    "routing_key": {"type": ["string", "null"], "maxLength": 255},
                },
            },
        },
    })
    data_flow_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "access_scope": _enum(
                "Zakres dostępu",
                ["read_only", "read_write", "append_only", "admin_ddl"],
                profile="security",
            ),
            "delivery_guarantee": _enum(
                "Gwarancja dostarczenia",
                ["best_effort", "at_least_once", "at_most_once", "exactly_once"],
                profile="availability",
            ),
            "connection_pool_size": _num("Rozmiar puli połączeń", integer=True, profile="configuration"),
        }
    )
    replication_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "replication_mode": _enum("Tryb replikacji", ["sync", "semi_sync", "async"], profile="availability"),
            "rpo_seconds": _num("RPO replikacji", "s", profile="availability"),
            "replication_lag_ms": _num("Opóźnienie replikacji (lag)", "ms", profile="availability"),
            "max_rpo_ms": _num("Maks. dopuszczalny lag RPO", "ms", profile="availability"),
            "replication_state": _enum(
                "Stan replikacji",
                ["in_sync", "lagging", "split_brain", "broken"],
                profile="availability",
            ),
            "failover_mode": _enum("Tryb przełączania (Failover)", ["automatic", "quorum_raft", "manual"], profile="availability"),
            "healthcheck_interval_sec": _num("Interwał healthcheck", "s", profile="configuration"),
            "fencing_enabled": _boolean("Ochrona przed split-brain (Fencing/STONITH)", default=None, profile="availability"),
        }
    )
    backup_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "backup_schedule": _enum("Harmonogram kopii", ["continuous_wal", "hourly", "daily", "weekly"], profile="availability"),
            "retention_days": _num("Retencja kopii", "dni", integer=True, profile="availability"),
            "immutable_worm": _boolean("Niezmienność WORM / Object Lock", default=None, profile="security"),
            "air_gapped": _boolean("Izolacja offline / Air-Gap", default=None, profile="security"),
            "encrypted_backup": _boolean("Szyfrowanie kopii (AES-256)", default=None, profile="security"),
        }
    )
    protection_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "inspection_mode": _enum("Tryb ochrony", ["block_prevention", "detect_only", "rate_limit_only"], profile="security"),
            "ruleset_profile": _enum(
                "Profil reguł",
                ["owasp_crs_strict", "owasp_crs_basic", "ips_signatures", "ddos_l7", "custom"],
                profile="security",
            ),
            "tls_inspection": _boolean("Inspekcja TLS / SSL offloading", default=None, profile="security"),
            "rate_limit_rps": _num("Limit żądań (WAF/IPS)", "req/s", profile="configuration"),
        }
    )
    monitoring_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "telemetry_type": _enum(
                "Rodzaj telemetrii",
                ["logs", "metrics", "traces", "logs_metrics_traces", "security_siem"],
                profile="configuration",
            ),
            "scrape_interval_sec": _num("Interwał zbierania", "s", profile="configuration"),
            "pii_redaction": _boolean("Maskowanie PII w logach", default=None, profile="security"),
        }
    )
    auth_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "mfa_enforced": _boolean("Wymuszaj MFA / WebAuthn", default=None, profile="security"),
            "token_ttl_minutes": _num("Czas życia tokenu (TTL)", "min", integer=True, profile="security"),
            "fail_closed": _boolean("Fail-Closed przy awarii IdP", default=None, profile="availability"),
        }
    )
    structural_schema = _schema(
        {
            "description": _string("Opis", profile="identity"),
            "isolation_level": _enum(
                "Poziom izolacji",
                ["shared_os", "container_cgroups", "vm_hypervisor", "dedicated_baremetal"],
                profile="security",
            ),
            "resource_limits_enforced": _boolean("Wymuszone limity CPU/RAM", default=None, profile="configuration"),
            "non_root_runtime": _boolean("Uruchamianie bez uprawnień roota", default=None, profile="security"),
            **propagation_edge_props,
        }
    )
    starts_after_schema = _schema(
        {
            **base_edge,
            **net_common,
            **traffic_common,
            "healthcheck_required": _boolean("Wymagaj gotowości (Healthcheck)", default=None, profile="availability"),
        }
    )

    membership_schema = _schema(
        {
            "description": _string("Opis", profile="identity"),
            "verification_status": _enum(
                "Status przypisania",
                ["declared", "verified", "unknown"],
                profile="security",
            ),
        }
    )
    utility_schema = _schema(
        {
            "description": _string("Opis", profile="identity"),
            "redundant_feed": _boolean("Zasilanie/chłodzenie redundantne (A+B)", default=None, profile="availability"),
            "capacity_share_pct": _num("Udział pojemności", "%", maximum=100, profile="resource"),
            **propagation_edge_props,
        }
    )
    sharing_schema = _schema(
        {
            "description": _string("Opis", profile="identity"),
            "allocation_weight_pct": _num("Udział alokacji zasobu", "%", maximum=100, profile="economic"),
            "isolation_level": _enum(
                "Poziom izolacji współdzielenia",
                ["shared_pool", "quota_enforced", "dedicated_slice"],
                profile="security",
            ),
            **propagation_edge_props,
        }
    )
    management_schema = _schema(
        {
            **base_edge,
            **net_common,
            "management_mode": _enum(
                "Tryb zarządzania",
                ["declarative_gitops", "push_automation", "orchestrator", "manual_admin"],
                profile="configuration",
            ),
            "fail_safe_data_plane": _boolean("Ciągłość warstwy danych przy awarii panelu", default=True, profile="availability"),
        }
    )

    relationships = {
        "HOSTED_ON": structural_schema,
        "CONTAINS": structural_schema,
        "PART_OF": structural_schema,
        "DEPLOYED_ON": structural_schema,
        "POWERED_BY": utility_schema,
        "COOLED_BY": utility_schema,
        "LOCATED_IN": membership_schema,
        "BELONGS_TO_ZONE": membership_schema,
        "INSTANCE_OF": membership_schema,
        "SHARES_RESOURCE_WITH": sharing_schema,
        "REQUIRES": api_routing_schema,
        "OPTIONAL": api_routing_schema,
        "BASED_ON": membership_schema,
        "USES": api_routing_schema,
        "PROVIDES": membership_schema,
        "CALLS_API": api_routing_schema,
        "CONNECTS_TO": api_routing_schema,
        "ROUTES_TO": routes_to_schema,
        "PUBLISHES_TO": data_flow_schema,
        "CONSUMES_FROM": data_flow_schema,
        "READS_FROM": data_flow_schema,
        "WRITES_TO": data_flow_schema,
        "READS_WRITES": data_flow_schema,
        "REPLICATES_TO": replication_schema,
        "FAILOVER_TO": replication_schema,
        "BACKED_UP_BY": backup_schema,
        "PROTECTED_BY": protection_schema,
        "MONITORED_BY": monitoring_schema,
        "MANAGED_BY": management_schema,
        "AUTHENTICATES_VIA": auth_schema,
        "STARTS_AFTER": starts_after_schema,
    }
    return components, relationships


def _load_yaml_components(directory: Path) -> list[dict]:
    items: list[dict] = []
    comp_dir = directory / "components"
    if not comp_dir.is_dir():
        return items
    for path in sorted(comp_dir.rglob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(doc, list):
                items.extend(doc)
            elif isinstance(doc, dict) and "key" in doc:
                items.append(doc)
        except Exception as exc:
            log.warning("Failed to load registry file %s: %s", path, exc)
    return items


def seed(db: Session) -> None:
    builtins, relations = _build_default_catalog()
    yaml_extras = _load_yaml_components(REGISTRY_DIR)

    # YAML files override or extend built-in entries by (key, version)
    by_key = {(t["key"], t["version"]): t for t in builtins}
    for item in yaml_extras:
        schema = dict(item.get("schema") or {})
        props = dict(schema.get("properties") or {})
        scope = str(item.get("presentation_scope") or "main_graph")
        common_extra = _common_props_for_component(
            item["key"],
            item.get("category", "Custom"),
            item.get("resource_role", "consumer"),
            scope,
        )
        merged_props = {**common_extra, **props}
        schema["properties"] = merged_props
        item = {
            **item,
            "presentation_scope": scope,
            "blueprint_domain": item.get("blueprint_domain"),
            "hierarchy_rules": dict(item.get("hierarchy_rules") or {}),
            "schema": schema,
        }
        by_key[(item["key"], int(item.get("version", 1)))] = item

    for (key, version), spec in by_key.items():
        existing = db.get(ComponentType, (key, version))
        scope = spec.get("presentation_scope") or "main_graph"
        bp_domain = spec.get("blueprint_domain")
        h_rules = spec.get("hierarchy_rules") or {}
        if not existing:
            db.add(
                ComponentType(
                    key=key,
                    version=version,
                    label=spec["label"],
                    category=spec["category"],
                    resource_role=spec.get("resource_role", "consumer"),
                    presentation_scope=scope,
                    blueprint_domain=bp_domain,
                    hierarchy_rules=h_rules,
                    schema=spec["schema"],
                )
            )
        else:
            existing.label = spec["label"]
            existing.category = spec["category"]
            existing.resource_role = spec.get("resource_role", "consumer")
            existing.presentation_scope = scope
            existing.blueprint_domain = bp_domain
            existing.hierarchy_rules = h_rules
            existing.schema = spec["schema"]

    for rel_key, rel_schema in relations.items():
        existing_rel = db.get(RelationshipType, rel_key)
        if not existing_rel:
            db.add(
                RelationshipType(
                    key=rel_key,
                    label=rel_key.replace("_", " ").title(),
                    schema=rel_schema,
                )
            )
        else:
            existing_rel.schema = rel_schema

    db.commit()
