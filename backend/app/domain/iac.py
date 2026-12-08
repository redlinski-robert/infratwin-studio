"""Bidirectional Infrastructure-as-Code (IaC) Import & Export engine.

Supports:
- Import: Docker Compose (services, networks, subnets, ports, volumes, depends_on, env URLs),
          Kubernetes YAML (Deployment/StatefulSet/Service/Ingress/NetworkPolicy),
          Terraform HCL (resources, subnets, depends_on, references),
          RabbitMQ definitions.json (vhosts, exchanges, queues, bindings).
- Export: Docker Compose, Kubernetes YAML, Terraform HCL, and native Component Config
          (RabbitMQ definitions.json, PostgreSQL init.sql, Nginx nginx.conf, Kafka topics, Redis conf).
"""
from __future__ import annotations

import json
import re
import shlex
import uuid
from collections import defaultdict
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.secrets import _is_secret_key_name, redact_secrets, redact_text_secrets
from app.domain.discovery_inventory import preview_inventory, preview_inventory_routes
from app.domain.hierarchy import classify_and_attach_resources
from app.domain.iac_catalog import (
    CONTAINER_IMAGE_REGISTRY,
    TERRAFORM_PROVIDER_VERSIONS,
    WORKLOAD_DEFAULT_PORTS,
    ComponentClass,
    CompatibilityStatus,
    DeploymentMode,
    validate_cpu_value,
    validate_memory_value,
)
from app.domain.iac_compatibility import (
    EvaluationSummary,
    evaluate_model_compatibility,
    serialize_evaluation,
)
from app.domain.iac_validation import (
    validate_docker_compose_artifact,
    validate_kubernetes_artifact,
    validate_native_config_artifact,
    validate_terraform_artifact,
)
from app.domain.rabbitmq_topology import export_rabbitmq_topology, has_rabbitmq_topology, normalize_rabbitmq_topology
from app.domain.schemas import (
    DiscoveryProbeRequest,
    IacEvaluateRequest,
    IacExportRequest,
    IacImportRequest,
    Model,
    Node,
)
from app.domain.validation import InvalidModel, validate_model
from app.persistence.models import ComponentType

GENERATOR_VERSION = "2.0.0"

# Image/keyword -> InfraTwin component type_key mapping (for IaC importers)
IMAGE_TYPE_PATTERNS: list[tuple[str, str]] = [
    ("rabbitmq", "rabbitmq"),
    ("postgres", "postgresql"),
    ("postgis", "postgresql"),
    ("timescale", "postgresql"),
    ("mariadb", "mariadb"),
    ("mysql", "mysql"),
    ("mssql", "mssql"),
    ("sqlserver", "mssql"),
    ("oracle", "oracle"),
    ("mongo", "mongodb"),
    ("neo4j", "neo4j"),
    ("cassandra", "cassandra"),
    ("influxdb", "influxdb"),
    ("qdrant", "qdrant"),
    ("redis", "redis"),
    ("valkey", "redis"),
    ("memcached", "memcached"),
    ("kafka", "kafka"),
    ("redpanda", "kafka"),
    ("nats", "nats"),
    ("nginx", "nginx"),
    ("openresty", "nginx"),
    ("httpd", "apache_httpd"),
    ("apache", "apache_httpd"),
    ("caddy", "caddy"),
    ("haproxy", "haproxy"),
    ("traefik", "traefik"),
    ("kong", "kong_gateway"),
    ("envoy", "envoy_proxy"),
    ("modsecurity", "waf"),
    ("keycloak", "keycloak"),
    ("vault", "hashicorp_vault"),
    ("odoo", "odoo_erp"),
    ("nextcloud", "nextcloud"),
    ("wordpress", "wordpress"),
    ("jira", "jira_confluence"),
    ("minio", "minio"),
    ("ceph", "ceph_storage"),
    ("prometheus", "prometheus"),
    ("grafana", "grafana"),
    ("loki", "loki_logging"),
    ("zabbix", "zabbix"),
    ("wazuh", "wazuh"),
    ("elasticsearch", "elasticsearch"),
    ("opensearch", "elasticsearch"),
    ("clickhouse", "clickhouse"),
    ("metabase", "metabase_bi"),
    ("sonarqube", "sonarqube"),
    ("gitlab", "gitlab"),
    ("jenkins", "jenkins"),
    ("argocd", "argocd"),
    ("harbor", "harbor"),
    ("nexus", "nexus_artifactory"),
    ("airflow", "airflow"),
    ("ollama", "vllm_inference"),
    ("vllm", "vllm_inference"),
    ("wireguard", "wireguard"),
    ("openvpn", "vpn"),
    ("fastapi", "fastapi"),
    ("uvicorn", "fastapi"),
    ("gunicorn", "backend"),
    ("python", "fastapi"),
    ("next", "nextjs"),
    ("react", "react"),
    ("node", "backend"),
    ("frontend", "frontend"),
    ("worker", "worker"),
    ("celery", "worker"),
]

# Derived default container port lookup (single source of truth from iac_catalog)
TYPE_DEFAULT_PORT: dict[str, int] = {
    **WORKLOAD_DEFAULT_PORTS,
    **{k: spec.default_ports[0] for k, spec in CONTAINER_IMAGE_REGISTRY.items() if spec.default_ports},
}


def _slug(text: str, max_len: int = 60) -> str:
    s = re.sub(r"[^a-zA-Z0-9_.-]+", "-", text.strip()).strip("-")
    return (s or "comp")[:max_len]


def _parse_image(image: str, service_name: str, available_types: dict[str, ComponentType]) -> tuple[str, str | None, list[str]]:
    """Returns (type_key, version, image_tags_flags)."""
    raw = (image or "").strip()
    flags: list[str] = []
    version: str | None = None
    repo = raw
    if ":" in raw and "/" not in raw.split(":")[-1]:
        repo, tag = raw.rsplit(":", 1)
        if "management" in tag.lower():
            flags.append("management")
        m = re.match(r"^v?(\d+(?:\.\d+){0,2})", tag)
        if m:
            version = m.group(1)
        elif tag not in ("latest", "alpine", "slim"):
            version = tag[:24]

    hay = f"{repo} {service_name}".lower()
    chosen = "microservice"
    for needle, tkey in IMAGE_TYPE_PATTERNS:
        if needle in hay and tkey in available_types:
            chosen = tkey
            break
    if chosen not in available_types:
        chosen = next(iter(available_types.keys()), "microservice")
    return chosen, version, flags


def _parse_mem_gb(raw: Any) -> float | None:
    if isinstance(raw, (int, float)):
        return round(float(raw), 2)
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    m = re.match(r"^(\d+(?:\.\d+)?)\s*([kmgt]i?b?|[kmgt])?$", s)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "g")[0]
    if unit == "m":
        return round(max(0.1, num / 1024.0), 2)
    if unit == "k":
        return round(max(0.1, num / (1024.0 * 1024.0)), 2)
    if unit == "t":
        return round(num * 1024.0, 2)
    return round(num, 2)


def _parse_cpu(raw: Any) -> int | None:
    if isinstance(raw, (int, float)):
        return max(1, int(round(float(raw))))
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if s.endswith("m"):
        try:
            return max(1, int(round(float(s[:-1]) / 1000.0)))
        except ValueError:
            return None
    try:
        return max(1, int(round(float(s))))
    except ValueError:
        return None


def _parse_env_dict(env_raw: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(env_raw, dict):
        for k, v in env_raw.items():
            out[str(k)] = "" if v is None else str(v)
    elif isinstance(env_raw, list):
        for item in env_raw:
            if isinstance(item, str):
                if "=" in item:
                    k, v = item.split("=", 1)
                    out[k.strip()] = v.strip()
                else:
                    out[item.strip()] = ""
    return out


def _filter_props_for_type(ctype: ComponentType, raw_props: dict[str, Any]) -> dict[str, Any]:
    allowed = set((ctype.schema or {}).get("properties", {}).keys())
    clean: dict[str, Any] = {}
    for k, v in raw_props.items():
        if v is None:
            continue
        if k in ("runtime_stack", "logical_blueprint", "deployment_spec") or k in allowed:
            clean[k] = v
    return clean


def _pick_rel_type(src_cat: str, tgt_cat: str) -> str:
    if src_cat == "Network" and tgt_cat in ("Application", "Network", "Identity & IAM", "Enterprise Apps"):
        return "ROUTES_TO"
    if tgt_cat in ("Database", "Cache"):
        return "READS_WRITES"
    if tgt_cat == "Messaging":
        return "WRITES_TO"
    if tgt_cat == "Storage":
        return "BACKED_UP_BY"
    if tgt_cat == "Observability":
        return "MONITORED_BY"
    if tgt_cat == "Security":
        return "PROTECTED_BY"
    if tgt_cat == "Application":
        return "CALLS_API"
    return "REQUIRES"


def _assign_layered_layout(components: list[dict], type_by_key: dict[str, ComponentType]) -> None:
    layer_order = {
        "Business": 0,
        "Network": 1,
        "Security": 1,
        "Identity & IAM": 2,
        "Application": 2,
        "Enterprise Apps": 2,
        "AI & Analytics": 2,
        "DevOps & CI/CD": 2,
        "Messaging": 3,
        "Cache": 3,
        "Database": 3,
        "Observability": 3,
        "Storage": 4,
        "Compute": 4,
        "Platform": 4,
        "Operating system": 4,
    }
    buckets: dict[int, list[dict]] = defaultdict(list)
    for c in components:
        ct = type_by_key.get(c["type_key"])
        cat = ct.category if ct else "Application"
        # Put logical subnets at the bottom layer for visual clarity
        lvl = 4 if c["type_key"] == "subnet" else layer_order.get(cat, 2)
        buckets[lvl].append(c)

    for lvl in sorted(buckets.keys()):
        row = buckets[lvl]
        for idx, comp in enumerate(row):
            comp["layout"] = {"x": 80 + idx * 290, "y": 60 + lvl * 210}


def _parse_docker_compose(
    content: str,
    available_types: dict[str, ComponentType],
    include_networks: bool = True,
) -> tuple[dict, list[str], dict[str, Any]]:
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise InvalidModel(f"Błąd składni YAML (Docker Compose): {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
        raise InvalidModel("Plik Docker Compose musi zawierać sekcję `services:`.")

    warnings: list[str] = []
    components: list[dict] = []
    relationships: list[dict] = []
    svc_id_map: dict[str, str] = {}
    svc_cat_map: dict[str, str] = {}
    svc_port_map: dict[str, int] = {}
    net_id_map: dict[str, str] = {}
    net_internal_map: dict[str, bool] = {}
    vol_id_map: dict[str, str] = {}
    used_names: set[str] = set()

    def unique_name(base: str) -> str:
        name = base.strip()[:110] or "service"
        if name not in used_names:
            used_names.add(name)
            return name
        i = 2
        while f"{name}-{i}" in used_names:
            i += 1
        out = f"{name}-{i}"
        used_names.add(out)
        return out

    # 1. Top-level networks -> container network nodes preserving external/internal/IPAM semantics
    top_networks = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    for net_name, net_cfg in top_networks.items():
        cfg = net_cfg if isinstance(net_cfg, dict) else {}
        is_internal = bool(cfg.get("internal", False))
        is_external = bool(cfg.get("external", False))
        net_internal_map[str(net_name)] = is_internal
        cidr = None
        ipam = cfg.get("ipam") if isinstance(cfg.get("ipam"), dict) else {}
        ipam_cfgs = ipam.get("config") if isinstance(ipam.get("config"), list) else []
        if ipam_cfgs and isinstance(ipam_cfgs[0], dict) and ipam_cfgs[0].get("subnet"):
            cidr = str(ipam_cfgs[0]["subnet"])

        if include_networks and "subnet" in available_types:
            nid = f"net-{_slug(str(net_name))}"
            net_id_map[str(net_name)] = nid
            net_kind = "docker_external" if is_external else "docker_bridge"
            net_props = _filter_props_for_type(
                available_types["subnet"],
                {
                    "cidr": cidr,
                    "network_zone": "data_restricted" if is_internal else "app_internal",
                    "network_kind": net_kind,
                    "external_network": is_external,
                    "description": (
                        f"Sieć Docker Compose `{net_name}`"
                        + (" (external: true)" if is_external else "")
                        + (" (internal: true)" if is_internal else "")
                    ),
                    "deployment_spec": {
                        "deployment_mode": "network_segment",
                        "runtime_environment": "docker_compose",
                        "network_kind": net_kind,
                        "external_network": is_external,
                        "network_name": str(cfg.get("name") or net_name),
                    },
                },
            )
            components.append(
                {
                    "id": nid,
                    "name": unique_name(f"net-{net_name}"),
                    "type_key": "subnet",
                    "type_version": 1,
                    "properties": net_props,
                    "layout": {"x": 0, "y": 0},
                }
            )

    # 2. Top-level named volumes -> Storage volume nodes (without fabricating hypervisors or arbitrary capacity)
    top_volumes = doc.get("volumes") if isinstance(doc.get("volumes"), dict) else {}
    for vol_name in top_volumes.keys():
        if "storage" in available_types:
            vid = f"vol-{_slug(str(vol_name))}"
            vol_id_map[str(vol_name)] = vid
            vol_props = _filter_props_for_type(
                available_types["storage"],
                {
                    "description": f"Wolumen Docker Compose `{vol_name}`",
                    "deployment_spec": {
                        "deployment_mode": "storage_volume",
                        "runtime_environment": "docker_compose",
                        "volume_name": str(vol_name),
                    },
                },
            )
            components.append(
                {
                    "id": vid,
                    "name": unique_name(f"vol-{vol_name}"),
                    "type_key": "storage",
                    "type_version": 1,
                    "properties": vol_props,
                    "layout": {"x": 0, "y": 0},
                }
            )

    # 3. Services -> InfraTwin components
    services: dict[str, Any] = doc["services"]
    svc_raw_deps: list[tuple[str, str, int | None]] = []
    svc_nets: list[tuple[str, str]] = []
    svc_vols: list[tuple[str, str]] = []

    for svc_name, svc_cfg in services.items():
        cfg = svc_cfg if isinstance(svc_cfg, dict) else {}
        image = str(cfg.get("image") or "")
        tkey, ver, img_flags = _parse_image(image, str(svc_name), available_types)
        ctype = available_types[tkey]
        cid = f"svc-{_slug(str(svc_name))}"
        svc_id_map[str(svc_name)] = cid
        svc_cat_map[str(svc_name)] = ctype.category

        env = _parse_env_dict(cfg.get("environment"))

        # Ports & public exposure detection (preserving exact port specs for faithful round-trip)
        ports_raw = cfg.get("ports") if isinstance(cfg.get("ports"), list) else []
        parsed_port_specs: list[dict[str, Any]] = []
        exposed_public = False
        tls_enabled = False
        first_container_port: int | None = None
        for p_entry in ports_raw:
            if isinstance(p_entry, (int, str)):
                raw_p = str(p_entry).strip()
                proto = "tcp"
                if "/" in raw_p:
                    raw_p, proto = raw_p.rsplit("/", 1)
                parts = raw_p.split(":")
                host_ip: str | None = None
                hport: int | None = None
                cport: int | None = None
                if len(parts) == 3:
                    host_ip, pub, cont = parts
                    if host_ip not in ("127.0.0.1", "localhost", "::1"):
                        exposed_public = True
                    hport = int(pub) if pub.isdigit() else None
                    cport = int(cont) if cont.isdigit() else None
                elif len(parts) == 2:
                    exposed_public = True
                    hport = int(parts[0]) if parts[0].isdigit() else None
                    cport = int(parts[1]) if parts[1].isdigit() else None
                else:
                    exposed_public = True
                    cport = int(parts[0]) if parts[0].isdigit() else None
                    hport = cport
                if cport is not None:
                    parsed_port_specs.append(
                        {
                            **({"host_ip": host_ip} if host_ip else {}),
                            **({"host_port": hport} if hport is not None else {}),
                            "container_port": cport,
                            "protocol": proto,
                            "publish": True,
                        }
                    )
                if cport and first_container_port is None:
                    first_container_port = cport
                if cport in (443, 8443, 5671, 6380, 993):
                    tls_enabled = True
            elif isinstance(p_entry, dict):
                host_ip = str(p_entry.get("host_ip") or "0.0.0.0")  # noqa: S104
                if host_ip not in ("127.0.0.1", "localhost", "::1"):
                    exposed_public = True
                tgt = p_entry.get("target")
                pub = p_entry.get("published")
                if isinstance(tgt, int):
                    parsed_port_specs.append(
                        {
                            "host_ip": host_ip,
                            **({"host_port": int(pub)} if isinstance(pub, (int, str)) and str(pub).isdigit() else {}),
                            "container_port": tgt,
                            "protocol": str(p_entry.get("protocol") or "tcp"),
                            "publish": True,
                        }
                    )
                    if first_container_port is None:
                        first_container_port = tgt
                    if tgt in (443, 8443, 5671, 6380):
                        tls_enabled = True

        svc_port_map[str(svc_name)] = first_container_port or TYPE_DEFAULT_PORT.get(tkey, 8080)

        # Attached networks
        raw_nets = cfg.get("networks")
        attached_nets: list[str] = []
        if isinstance(raw_nets, list):
            attached_nets = [str(n) for n in raw_nets]
        elif isinstance(raw_nets, dict):
            attached_nets = [str(n) for n in raw_nets.keys()]
        for nname in attached_nets:
            svc_nets.append((str(svc_name), nname))

        all_internal_nets = bool(attached_nets) and all(net_internal_map.get(n, False) for n in attached_nets)
        if exposed_public:
            zone = "public_dmz"
        elif all_internal_nets or ctype.category in ("Database", "Cache", "Storage"):
            zone = "data_restricted"
        else:
            zone = "app_internal"

        if any("TLS" in k.upper() or "SSL" in k.upper() for k in env.keys()):
            tls_enabled = True
        auth_required = any(
            any(tok in k.upper() for tok in ("PASSWORD", "PASS", "SECRET", "TOKEN", "AUTH", "USER"))
            for k in env.keys()
        )

        # Deploy limits & reservations (only preserve what was actually declared in Compose!)
        deploy = cfg.get("deploy") if isinstance(cfg.get("deploy"), dict) else {}
        resources = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
        limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
        reservations = resources.get("reservations") if isinstance(resources.get("reservations"), dict) else {}
        raw_cpu = limits.get("cpus") or cfg.get("cpus")
        raw_mem = limits.get("memory") or cfg.get("mem_limit")
        cpu_cores = _parse_cpu(raw_cpu)
        memory_gb = _parse_mem_gb(raw_mem)
        replicas = int(deploy.get("replicas")) if deploy.get("replicas") is not None else None

        # Sanitize imported environment variables so plaintext secrets never enter deployment_spec
        sanitized_env: dict[str, str] = {}
        redacted_env_keys: list[str] = []
        for ek, ev in env.items():
            if _is_secret_key_name(ek) and ev and not (ev.startswith("${") and ev.endswith("}")):
                sanitized_env[ek] = f"${{{ek}}}"
                redacted_env_keys.append(ek)
            else:
                sanitized_env[ek] = redact_text_secrets(ev)
        if redacted_env_keys:
            warnings.append(
                f"Usługa '{svc_name}': zastąpiono jawne wartości sekretów w zmiennych ({', '.join(sorted(redacted_env_keys))}) zmiennymi `${{VAR}}`."
            )

        # Parse volume mounts for round-trip preservation
        parsed_vols: list[dict[str, Any]] = []
        for v_entry in (cfg.get("volumes") if isinstance(cfg.get("volumes"), list) else []):
            if isinstance(v_entry, str) and ":" in v_entry:
                vparts = v_entry.split(":")
                vsrc = vparts[0].strip()
                vtgt = vparts[1].strip()
                ro = len(vparts) > 2 and "ro" in vparts[2].split(",")
                vtype = "bind" if vsrc.startswith(("/", ".", "~")) else "volume"
                parsed_vols.append({"source": vsrc, "target": vtgt, "type": vtype, "read_only": ro})
            elif isinstance(v_entry, dict) and v_entry.get("target"):
                parsed_vols.append(
                    {
                        "source": str(v_entry.get("source") or ""),
                        "target": str(v_entry["target"]),
                        "type": str(v_entry.get("type") or "volume"),
                        "read_only": bool(v_entry.get("read_only", False)),
                    }
                )

        if not image and not cfg.get("build"):
            warnings.append(f"Usługa '{svc_name}' nie ma zadeklarowanego pola `image` ani `build`.")
        elif image and (":" not in image.split("/")[-1] and "@" not in image):
            warnings.append(f"Usługa '{svc_name}': obraz '{image}' nie zawiera przypiętego tagu wersji ani digestu.")

        dep_spec: dict[str, Any] = {
            "deployment_mode": "container",
            "runtime_environment": "docker_compose",
        }
        if image:
            dep_spec["container_image"] = image
        if isinstance(cfg.get("build"), str):
            dep_spec["build_context"] = cfg["build"]
        elif isinstance(cfg.get("build"), dict) and isinstance(cfg["build"].get("context"), str):
            dep_spec["build_context"] = cfg["build"]["context"]
        if parsed_port_specs:
            dep_spec["ports"] = parsed_port_specs
        if sanitized_env:
            dep_spec["environment"] = sanitized_env
        if parsed_vols:
            dep_spec["volumes"] = parsed_vols
        if isinstance(cfg.get("restart"), str) and cfg["restart"] in ("no", "always", "on-failure", "unless-stopped"):
            dep_spec["restart_policy"] = cfg["restart"]
        if isinstance(cfg.get("healthcheck"), dict):
            dep_spec["healthcheck"] = dict(cfg["healthcheck"])
        if isinstance(cfg.get("user"), str) and cfg["user"].strip():
            dep_spec["user"] = cfg["user"].strip()
        if isinstance(cfg.get("read_only"), bool):
            dep_spec["read_only"] = cfg["read_only"]
        if isinstance(cfg.get("env_file"), list):
            dep_spec["env_file"] = [str(x) for x in cfg["env_file"]]
        elif isinstance(cfg.get("env_file"), str):
            dep_spec["env_file"] = [cfg["env_file"]]
        if raw_cpu is not None or raw_mem is not None:
            dep_spec["resource_limits"] = {
                **({"cpus": str(raw_cpu)} if raw_cpu is not None else {}),
                **({"memory": str(raw_mem)} if raw_mem is not None else {}),
            }
        if reservations.get("cpus") is not None or reservations.get("memory") is not None:
            dep_spec["resource_reservations"] = {
                **({"cpus": str(reservations["cpus"])} if reservations.get("cpus") is not None else {}),
                **({"memory": str(reservations["memory"])} if reservations.get("memory") is not None else {}),
            }

        raw_props: dict[str, Any] = {
            "version": ver,
            "deployment_mode": "container",
            "cpu_cores": cpu_cores,
            "memory_gb": memory_gb,
            "replica_count": replicas,
            "exposed_public": exposed_public,
            "tls_enabled": tls_enabled,
            "auth_required": auth_required if auth_required else None,
            "network_zone": zone,
            "description": f"Zaimportowano z Docker Compose (image: {image or 'build'})",
            "deployment_spec": dep_spec,
        }

        # Populate tailored runtime_stack & logical_blueprint from Docker Compose details
        if tkey == "rabbitmq":
            mgmt_on = "management" in img_flags or any("15672" in str(p) for p in ports_raw)
            is_v4 = bool(ver and ver.startswith("4."))
            raw_props["runtime_stack"] = [
                {
                    "id": "rt-erlang",
                    "key": "erlang_otp",
                    "name": "Erlang/OTP Runtime",
                    "role": "runtime",
                    "version": "27.3.3" if is_v4 else "26.2.5",
                    "enabled": True,
                    "patch_level": "up_to_date" if is_v4 else "minor_lag",
                    "cve_product": "erlang_otp",
                    "port": 4369,
                },
                {
                    "id": "rt-meta",
                    "key": "khepri" if is_v4 else "mnesia",
                    "name": "Khepri (Raft Metadata Store)" if is_v4 else "Mnesia (Metadata DB)",
                    "role": "metadata_db",
                    "version": "0.16" if is_v4 else "4.23",
                    "enabled": True,
                    "patch_level": "up_to_date",
                },
                {
                    "id": "rt-openssl",
                    "key": "openssl",
                    "name": "OpenSSL (TLS / Crypto)",
                    "role": "crypto",
                    "version": "3.0.15",
                    "enabled": True,
                    "patch_level": "up_to_date",
                    "cve_product": "openssl",
                },
                {
                    "id": "rt-mgmt",
                    "key": "rabbitmq_management",
                    "name": "Management UI & HTTP API Plugin",
                    "role": "plugin",
                    "version": ver or "3.13.7",
                    "enabled": mgmt_on,
                    "patch_level": "up_to_date",
                    "cve_product": "rabbitmq_management",
                    "port": 15672,
                },
            ]
            vhost = env.get("RABBITMQ_DEFAULT_VHOST") or "/prod"
            guest_on = env.get("RABBITMQ_DEFAULT_USER", "").lower() == "guest"
            raw_props["logical_blueprint"] = {
                "preset": "rabbitmq",
                "groups": [vhost],
                "nodes": [
                    {
                        "id": "ex-main",
                        "kind": "exchange",
                        "label": "app.events",
                        "group": vhost,
                        "x": 240,
                        "y": 75,
                        "config": {"exchange_type": "topic", "durable": True, "auto_delete": False},
                    },
                    {
                        "id": "q-main",
                        "kind": "queue",
                        "label": "work.q",
                        "group": vhost,
                        "x": 520,
                        "y": 75,
                        "config": {"queue_type": "quorum", "durable": True, "max_length": 100000, "ttl_ms": 86400000},
                    },
                ],
                "wires": [
                    {"id": "w-ex-q", "source": "ex-main", "target": "q-main", "pinType": "message", "label": "#"},
                ],
                "variables": [
                    {"id": "v-ch", "name": "channel_max", "category": "channel", "value": 2047},
                    {"id": "v-guest", "name": "guest_user_enabled", "category": "security", "value": guest_on},
                    {"id": "v-iso", "name": "strict_vhost_isolation", "category": "vhost", "value": True},
                ],
            }
        elif tkey == "postgresql" and (env.get("POSTGRES_DB") or env.get("POSTGRES_USER")):
            db_name = env.get("POSTGRES_DB") or "app_db"
            db_user = env.get("POSTGRES_USER") or "app_user"
            raw_props["logical_blueprint"] = {
                "preset": "database",
                "groups": [db_name],
                "nodes": [
                    {
                        "id": "role-main",
                        "kind": "role",
                        "label": db_user,
                        "group": db_name,
                        "x": 240,
                        "y": 80,
                        "config": {"superuser": db_user == "postgres", "read_only": False, "ssl_only": tls_enabled},
                    },
                    {
                        "id": "db-schema",
                        "kind": "database",
                        "label": f"{db_name}.public",
                        "group": db_name,
                        "x": 520,
                        "y": 80,
                        "config": {"row_level_security": True, "encrypted_tablespace": False},
                    },
                ],
                "wires": [
                    {"id": "w-r-db", "source": "role-main", "target": "db-schema", "pinType": "auth", "label": "ALL"},
                ],
                "variables": [
                    {"id": "v-iso", "name": "strict_vhost_isolation", "category": "security", "value": True},
                ],
            }

        components.append(
            {
                "id": cid,
                "name": unique_name(str(svc_name)),
                "type_key": tkey,
                "type_version": 1,
                "parent_id": None,
                "properties": _filter_props_for_type(ctype, raw_props),
                "layout": {"x": 0, "y": 0},
            }
        )

        # Also materialize first-class hierarchical child resources for RabbitMQ & PostgreSQL services
        if tkey == "rabbitmq" and "rabbitmq_vhost" in available_types and "rabbitmq_queue" in available_types:
            vhost_name = env.get("RABBITMQ_DEFAULT_VHOST") or "/prod"
            vh_id = f"{cid}-vh"[:80]
            ex_id = f"{cid}-ex-main"[:80]
            q_id = f"{cid}-q-main"[:80]
            components.extend(
                [
                    {
                        "id": vh_id,
                        "name": f"vhost:{vhost_name}",
                        "type_key": "rabbitmq_vhost",
                        "type_version": 1,
                        "parent_id": cid,
                        "properties": _filter_props_for_type(
                            available_types["rabbitmq_vhost"],
                            {"vhost": vhost_name, "strict_isolation": True},
                        ),
                        "layout": {"x": 120, "y": 80},
                    },
                    {
                        "id": ex_id,
                        "name": "app.events",
                        "type_key": "rabbitmq_exchange",
                        "type_version": 1,
                        "parent_id": cid,
                        "properties": _filter_props_for_type(
                            available_types["rabbitmq_exchange"],
                            {"vhost": vhost_name, "exchange_type": "topic", "durable": True, "auto_delete": False},
                        ),
                        "layout": {"x": 280, "y": 80},
                    },
                    {
                        "id": q_id,
                        "name": "work.q",
                        "type_key": "rabbitmq_queue",
                        "type_version": 1,
                        "parent_id": cid,
                        "properties": _filter_props_for_type(
                            available_types["rabbitmq_queue"],
                            {"vhost": vhost_name, "queue_type": "quorum", "durable": True, "max_length": 100000, "ttl_ms": 86400000},
                        ),
                        "layout": {"x": 540, "y": 80},
                    },
                ]
            )
            relationships.append(
                {
                    "id": f"rel-{uuid.uuid4().hex[:8]}",
                    "source": ex_id,
                    "target": q_id,
                    "type_key": "ROUTES_TO",
                    "properties": {"description": "Binding routing_key=#"},
                }
            )
        elif tkey == "postgresql" and (env.get("POSTGRES_DB") or env.get("POSTGRES_USER")) and "pg_database" in available_types:
            db_name = env.get("POSTGRES_DB") or "app_db"
            db_user = env.get("POSTGRES_USER") or "app_user"
            db_id = f"{cid}-db"[:80]
            role_id = f"{cid}-role"[:80]
            components.append(
                {
                    "id": db_id,
                    "name": db_name,
                    "type_key": "pg_database",
                    "type_version": 1,
                    "parent_id": cid,
                    "properties": _filter_props_for_type(
                        available_types["pg_database"],
                        {"database_name": db_name, "owner": db_user, "encoding": "UTF8", "backup_enabled": True},
                    ),
                    "layout": {"x": 420, "y": 90},
                }
            )
            if "pg_role" in available_types:
                components.append(
                    {
                        "id": role_id,
                        "name": db_user,
                        "type_key": "pg_role",
                        "type_version": 1,
                        "parent_id": cid,
                        "properties": _filter_props_for_type(
                            available_types["pg_role"],
                            {"database_name": db_name, "superuser": db_user == "postgres", "can_login": True, "ssl_only": tls_enabled},
                        ),
                        "layout": {"x": 180, "y": 90},
                    }
                )
                relationships.append(
                    {
                        "id": f"rel-{uuid.uuid4().hex[:8]}",
                        "source": role_id,
                        "target": db_id,
                        "type_key": "AUTHENTICATES_VIA",
                        "properties": {"description": f"Uprawnienia roli {db_user} do bazy {db_name}"},
                    }
                )

        # Dependencies from `depends_on`
        deps = cfg.get("depends_on")
        if isinstance(deps, list):
            for d in deps:
                svc_raw_deps.append((str(svc_name), str(d), None))
        elif isinstance(deps, dict):
            for d in deps.keys():
                svc_raw_deps.append((str(svc_name), str(d), None))

        # Dependencies inferred from environment URLs (e.g. @db:5432, @rabbitmq:5672, @redis:6379)
        for env_val in env.values():
            for other_svc in services.keys():
                if other_svc == svc_name:
                    continue
                if re.search(rf"(?://|@|=|,|:){re.escape(str(other_svc))}(?::(\d+)|/|$|\s)", env_val):
                    pm = re.search(rf"{re.escape(str(other_svc))}:(\d+)", env_val)
                    svc_raw_deps.append((str(svc_name), str(other_svc), int(pm.group(1)) if pm else None))

        # Named volume attachments
        vols = cfg.get("volumes") if isinstance(cfg.get("volumes"), list) else []
        for v_entry in vols:
            if isinstance(v_entry, str) and ":" in v_entry:
                vsrc = v_entry.split(":", 1)[0].strip()
                if vsrc in vol_id_map:
                    svc_vols.append((str(svc_name), vsrc))
            elif isinstance(v_entry, dict) and str(v_entry.get("source") or "") in vol_id_map:
                svc_vols.append((str(svc_name), str(v_entry["source"])))

    # Deduplicate and build edges
    seen_triples: set[tuple[str, str, str]] = set()

    def add_rel(src_id: str, tgt_id: str, rtype: str, port: int | None = None, desc: str | None = None):
        if src_id == tgt_id or (src_id, tgt_id, rtype) in seen_triples:
            return
        seen_triples.add((src_id, tgt_id, rtype))
        props: dict[str, Any] = {}
        if port and 1 <= port <= 65535 and rtype not in ("HOSTED_ON", "PART_OF", "CONTAINS"):
            props["port"] = port
        if desc:
            props["description"] = desc
        relationships.append(
            {
                "id": f"rel-{uuid.uuid4().hex[:8]}",
                "source": src_id,
                "target": tgt_id,
                "type_key": rtype,
                "properties": props,
            }
        )

    for src_svc, tgt_svc, explicit_port in svc_raw_deps:
        if src_svc not in svc_id_map or tgt_svc not in svc_id_map:
            continue
        rtype = _pick_rel_type(svc_cat_map[src_svc], svc_cat_map[tgt_svc])
        add_rel(
            svc_id_map[src_svc],
            svc_id_map[tgt_svc],
            rtype,
            port=explicit_port or svc_port_map.get(tgt_svc),
            desc="Zależność z Docker Compose (depends_on / env)",
        )

    for svc_name, net_name in svc_nets:
        if svc_name in svc_id_map and net_name in net_id_map:
            add_rel(
                svc_id_map[svc_name],
                net_id_map[net_name],
                "CONNECTS_TO",
                desc=f"Sieć Docker: {net_name}",
            )

    for svc_name, vol_name in svc_vols:
        if svc_name in svc_id_map and vol_name in vol_id_map:
            add_rel(
                svc_id_map[svc_name],
                vol_id_map[vol_name],
                "READS_WRITES",
                desc=f"Wolumen Docker: {vol_name}",
            )

    _assign_layered_layout(components, available_types)
    summary = {
        "detected_format": "docker_compose",
        "services_count": len(svc_id_map),
        "networks_count": len(net_id_map),
        "volumes_count": len(vol_id_map),
        "relationships_count": len(relationships),
    }
    return {"schema_version": "0.1", "components": components, "relationships": relationships}, warnings, summary


def _parse_kubernetes(
    content: str,
    available_types: dict[str, ComponentType],
) -> tuple[dict, list[str], dict[str, Any]]:
    try:
        raw_docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict) and d.get("kind")]
    except yaml.YAMLError as exc:
        raise InvalidModel(f"Błąd składni YAML (Kubernetes): {exc}") from exc

    # Unwrap Kubernetes List objects (`kubectl get all -o yaml/json`)
    docs: list[dict] = []
    for d in raw_docs:
        if d.get("kind") == "List" and isinstance(d.get("items"), list):
            docs.extend(it for it in d["items"] if isinstance(it, dict) and it.get("kind"))
        else:
            docs.append(d)

    if not docs:
        raise InvalidModel("Nie znaleziono żadnych manifestów Kubernetes (brak pola `kind:`).")

    components: list[dict] = []
    relationships: list[dict] = []
    warnings: list[str] = []
    used_names_by_parent: dict[str | None, set[str]] = defaultdict(set)

    def unique_scoped_name(parent_id: str | None, base: str) -> str:
        n = base.strip()[:110] or "k8s-obj"
        used = used_names_by_parent[parent_id]
        if n not in used:
            used.add(n)
            return n
        i = 2
        while f"{n}-{i}" in used:
            i += 1
        used.add(f"{n}-{i}")
        return f"{n}-{i}"

    # 1. Create top-level Kubernetes Cluster node on the main graph
    cluster_id = "k8s-cluster"
    k8s_type = available_types.get("kubernetes")
    components.append(
        {
            "id": cluster_id,
            "name": unique_scoped_name(None, "kubernetes-cluster"),
            "type_key": "kubernetes",
            "type_version": 1,
            "parent_id": None,
            "properties": _filter_props_for_type(
                k8s_type,
                {
                    "node_count": 3,
                    "description": f"Klaster Kubernetes zaimportowany z {len(docs)} manifestów YAML",
                },
            )
            if k8s_type
            else {},
            "layout": {"x": 220, "y": 140},
        }
    )

    netpol_namespaces: set[str] = set()
    ns_id_map: dict[str, str] = {}
    workload_id_by_ns_name: dict[tuple[str, str], str] = {}
    service_id_by_ns_name: dict[tuple[str, str], str] = {}
    service_selectors: list[tuple[str, str, str, int | None]] = []
    ingress_targets: list[tuple[str, str, str, int | None]] = []
    exposed_workloads: set[tuple[str, str]] = set()

    def ensure_namespace(ns_name: str, extra_desc: str | None = None) -> str:
        if ns_name in ns_id_map:
            return ns_id_map[ns_name]
        if "k8s_namespace" not in available_types:
            return cluster_id
        nid = f"k8s-ns-{_slug(ns_name)}"[:80]
        ns_id_map[ns_name] = nid
        components.append(
            {
                "id": nid,
                "name": unique_scoped_name(cluster_id, ns_name),
                "type_key": "k8s_namespace",
                "type_version": 1,
                "parent_id": cluster_id,
                "properties": _filter_props_for_type(
                    available_types["k8s_namespace"],
                    {
                        "namespace": ns_name,
                        "network_policy_enabled": ns_name in netpol_namespaces,
                        "description": extra_desc or f"Namespace Kubernetes `{ns_name}`",
                    },
                ),
                "layout": {"x": 80, "y": 60 + len(ns_id_map) * 140},
            }
        )
        return nid

    # Pass 1: NetworkPolicy & explicit Namespace manifests
    for d in docs:
        kind = str(d.get("kind"))
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        if kind == "NetworkPolicy":
            netpol_namespaces.add(str(meta.get("namespace") or "default"))
    for d in docs:
        if str(d.get("kind")) == "Namespace":
            meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
            ns_name = str(meta.get("name") or "default")
            ensure_namespace(ns_name, f"Namespace zadeklarowany w manifeście ({ns_name})")

    # Pass 2: Ingress & Service manifests -> k8s_service internal resources
    svc_idx = 0
    for d in docs:
        kind = str(d.get("kind"))
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        ns = str(meta.get("namespace") or "default")
        spec = d.get("spec") if isinstance(d.get("spec"), dict) else {}

        if kind == "Ingress" and "k8s_service" in available_types:
            svc_idx += 1
            ing_name = str(meta.get("name") or f"ingress-{svc_idx}")
            ns_parent = ensure_namespace(ns)
            cid = f"k8s-ing-{_slug(ns, 16)}-{_slug(ing_name, 36)}"[:80]
            rules = spec.get("rules") if isinstance(spec.get("rules"), list) else []
            for r in rules:
                http = r.get("http") if isinstance(r, dict) and isinstance(r.get("http"), dict) else {}
                for path in http.get("paths") or []:
                    backend = path.get("backend") if isinstance(path, dict) else {}
                    svc = backend.get("service") if isinstance(backend, dict) else {}
                    svc_name = svc.get("name") if isinstance(svc, dict) else backend.get("serviceName")
                    svc_port = (
                        svc.get("port", {}).get("number")
                        if isinstance(svc, dict) and isinstance(svc.get("port"), dict)
                        else None
                    )
                    if svc_name:
                        exposed_workloads.add((ns, str(svc_name)))
                        ingress_targets.append((cid, ns, str(svc_name), svc_port))
            components.append(
                {
                    "id": cid,
                    "name": unique_scoped_name(ns_parent, f"ingress/{ing_name}"),
                    "type_key": "k8s_service",
                    "type_version": 1,
                    "parent_id": ns_parent,
                    "properties": _filter_props_for_type(
                        available_types["k8s_service"],
                        {
                            "namespace": ns,
                            "service_type": "Ingress",
                            "port": 443 if spec.get("tls") else 80,
                            "exposed_public": True,
                            "tls_enabled": bool(spec.get("tls")),
                            "description": f"Kubernetes Ingress ({ns}/{ing_name})",
                        },
                    ),
                    "layout": {"x": 260, "y": 60 + svc_idx * 110},
                }
            )
            service_id_by_ns_name[(ns, ing_name)] = cid

        elif kind == "Service" and "k8s_service" in available_types:
            svc_idx += 1
            sname = str(meta.get("name") or f"svc-{svc_idx}")
            ns_parent = ensure_namespace(ns)
            cid = f"k8s-svc-{_slug(ns, 16)}-{_slug(sname, 36)}"[:80]
            stype = str(spec.get("type") or "ClusterIP")
            if stype not in ("ClusterIP", "NodePort", "LoadBalancer", "Ingress"):
                stype = "ClusterIP"
            ports = spec.get("ports") if isinstance(spec.get("ports"), list) else []
            p0 = ports[0] if ports and isinstance(ports[0], dict) else {}
            port_num = p0.get("port") if isinstance(p0.get("port"), int) else 80
            tgt_port = p0.get("targetPort") if isinstance(p0.get("targetPort"), int) else port_num
            sel = spec.get("selector") if isinstance(spec.get("selector"), dict) else {}
            target_app = str(sel.get("app") or sel.get("app.kubernetes.io/name") or sname)
            exposed = stype in ("LoadBalancer", "NodePort") or (ns, sname) in exposed_workloads
            if exposed:
                exposed_workloads.add((ns, target_app))
            components.append(
                {
                    "id": cid,
                    "name": unique_scoped_name(ns_parent, f"svc/{sname}"),
                    "type_key": "k8s_service",
                    "type_version": 1,
                    "parent_id": ns_parent,
                    "properties": _filter_props_for_type(
                        available_types["k8s_service"],
                        {
                            "namespace": ns,
                            "service_type": stype,
                            "port": port_num,
                            "target_port": tgt_port,
                            "exposed_public": exposed,
                            "tls_enabled": port_num in (443, 8443),
                            "description": f"Kubernetes Service ({ns}/{sname}, type={stype})",
                        },
                    ),
                    "layout": {"x": 280, "y": 60 + svc_idx * 110},
                }
            )
            service_id_by_ns_name[(ns, sname)] = cid
            service_selectors.append((cid, ns, target_app, port_num))

    # Pass 3: Workloads (Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod) -> k8s_deployment / k8s_pod
    wl_idx = 0
    for d in docs:
        kind = str(d.get("kind"))
        if kind not in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"):
            continue
        wl_idx += 1
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        name = str(meta.get("name") or f"workload-{wl_idx}")
        ns = str(meta.get("namespace") or "default")
        ns_parent = ensure_namespace(ns)
        spec = d.get("spec") if isinstance(d.get("spec"), dict) else {}
        replicas = int(spec.get("replicas") or 1)
        if kind == "Pod":
            pod_spec = spec
        elif kind == "CronJob":
            job_tpl = spec.get("jobTemplate") if isinstance(spec.get("jobTemplate"), dict) else {}
            pod_spec = (
                job_tpl.get("spec", {}).get("template", {}).get("spec", {})
                if isinstance(job_tpl.get("spec"), dict)
                and isinstance(job_tpl["spec"].get("template"), dict)
                and isinstance(job_tpl["spec"]["template"].get("spec"), dict)
                else {}
            )
        else:
            pod_spec = (
                spec.get("template", {}).get("spec", {})
                if isinstance(spec.get("template"), dict) and isinstance(spec["template"].get("spec"), dict)
                else {}
            )
        containers = pod_spec.get("containers") if isinstance(pod_spec.get("containers"), list) else []
        c0 = containers[0] if containers and isinstance(containers[0], dict) else {}
        image = str(c0.get("image") or "")
        _inferred_key, ver, _flags = _parse_image(image, name, available_types)
        limits = (
            c0.get("resources", {}).get("limits", {})
            if isinstance(c0.get("resources"), dict) and isinstance(c0["resources"].get("limits"), dict)
            else {}
        )
        sec_ctx = c0.get("securityContext") if isinstance(c0.get("securityContext"), dict) else {}
        pod_sec_ctx = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
        non_root = bool(sec_ctx.get("runAsNonRoot", pod_sec_ctx.get("runAsNonRoot", True)))
        ro_fs = bool(sec_ctx.get("readOnlyRootFilesystem", False))
        privileged = bool(sec_ctx.get("privileged", False))

        target_tkey = "k8s_pod" if (kind == "Pod" and "k8s_pod" in available_types) else "k8s_deployment"
        if target_tkey not in available_types:
            target_tkey = _inferred_key
        ctype = available_types[target_tkey]
        cid = f"k8s-{_slug(ns, 16)}-{_slug(name, 40)}"[:80]
        workload_id_by_ns_name[(ns, name)] = cid

        k8s_dep_spec: dict[str, Any] = {
            "deployment_mode": "kubernetes_workload",
            "runtime_environment": "kubernetes",
            "kubernetes_kind": kind if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob") else "Deployment",
            "kubernetes_namespace": ns,
        }
        if image:
            k8s_dep_spec["container_image"] = image
        if limits.get("cpu") is not None or limits.get("memory") is not None:
            k8s_dep_spec["resource_limits"] = {
                **({"cpus": str(limits["cpu"])} if limits.get("cpu") is not None else {}),
                **({"memory": str(limits["memory"])} if limits.get("memory") is not None else {}),
            }

        raw_props: dict[str, Any] = {
            "version": ver,
            "namespace": ns,
            "image": image,
            "cve_product": _inferred_key if _inferred_key != "microservice" else None,
            "cpu_cores": _parse_cpu(limits.get("cpu")),
            "memory_gb": _parse_mem_gb(limits.get("memory")),
            "replica_count": replicas,
            "workload_kind": kind if kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob") else "Deployment",
            "run_as_non_root": non_root,
            "read_only_root_fs": ro_fs,
            "privileged": privileged,
            "host_network": bool(pod_spec.get("hostNetwork", False)),
            "service_account": str(pod_spec.get("serviceAccountName") or "default"),
            "exposed_public": (ns, name) in exposed_workloads,
            "description": f"Kubernetes {kind} ({ns}/{name}, image: {image})",
            "deployment_spec": k8s_dep_spec,
        }
        components.append(
            {
                "id": cid,
                "name": unique_scoped_name(ns_parent, name),
                "type_key": target_tkey,
                "type_version": 1,
                "parent_id": ns_parent,
                "properties": _filter_props_for_type(ctype, raw_props),
                "layout": {"x": 540, "y": 60 + wl_idx * 120},
            }
        )

    # Pass 4: Wire Ingress -> Service/Deployment & Service -> Deployment
    seen: set[tuple[str, str, str]] = set()

    def add_k8s_rel(src_id: str | None, tgt_id: str | None, port: int | None):
        if not src_id or not tgt_id or src_id == tgt_id or (src_id, tgt_id, "ROUTES_TO") in seen:
            return
        seen.add((src_id, tgt_id, "ROUTES_TO"))
        relationships.append(
            {
                "id": f"rel-{uuid.uuid4().hex[:8]}",
                "source": src_id,
                "target": tgt_id,
                "type_key": "ROUTES_TO",
                "properties": {"port": port} if isinstance(port, int) and 1 <= port <= 65535 else {},
            }
        )

    for ing_id, ns, svc_name, port in ingress_targets:
        tgt = service_id_by_ns_name.get((ns, svc_name)) or workload_id_by_ns_name.get((ns, svc_name))
        add_k8s_rel(ing_id, tgt, port)

    for svc_id, ns, app_name, port in service_selectors:
        tgt = workload_id_by_ns_name.get((ns, app_name))
        add_k8s_rel(svc_id, tgt, port)

    components, relationships, hier_notes = classify_and_attach_resources(components, relationships, available_types)
    warnings.extend(hier_notes)
    main_nodes = [c for c in components if not c.get("parent_id")]
    _assign_layered_layout(main_nodes, available_types)

    return (
        {"schema_version": "0.1", "components": components, "relationships": relationships},
        warnings,
        {
            "detected_format": "kubernetes",
            "manifests_count": len(docs),
            "components_count": len(components),
            "main_components_count": len(main_nodes),
            "internal_resources_count": len(components) - len(main_nodes),
            "namespaces_count": len(ns_id_map),
        },
    )


def _parse_terraform(
    content: str,
    available_types: dict[str, ComponentType],
) -> tuple[dict, list[str], dict[str, Any]]:
    tf_map = {
        "aws_instance": ("cloud_instance", "aws", "virtual_machine"),
        "google_compute_instance": ("cloud_instance", "google", "virtual_machine"),
        "azurerm_linux_virtual_machine": ("virtual_machine", "azurerm", "virtual_machine"),
        "proxmox_virtual_environment_vm": ("virtual_machine", "proxmox", "virtual_machine"),
        "proxmox_virtual_environment_container": ("proxmox_lxc", "proxmox", "virtual_machine"),
        "proxmox_virtual_environment_network_linux_bridge": ("proxmox_network", "proxmox", "network_segment"),
        "aws_db_instance": ("aws_rds", "aws", "managed_cloud"),
        "azurerm_postgresql_flexible_server": ("aws_rds", "azurerm", "managed_cloud"),
        "aws_elasticache_cluster": ("redis", "aws", "managed_cloud"),
        "aws_lb": ("load_balancer", "aws", "managed_cloud"),
        "aws_alb": ("load_balancer", "aws", "managed_cloud"),
        "aws_wafv2_web_acl": ("waf", "aws", "managed_cloud"),
        "aws_s3_bucket": ("object_storage", "aws", "managed_cloud"),
        "aws_subnet": ("subnet", "aws", "network_segment"),
        "aws_vpc": ("subnet", "aws", "network_segment"),
        "aws_security_group": ("firewall", "aws", "appliance"),
        "aws_mq_broker": ("rabbitmq", "aws", "managed_cloud"),
        "aws_msk_cluster": ("kafka", "aws", "managed_cloud"),
        "aws_eks_cluster": ("managed_k8s", "aws", "managed_cloud"),
        "aws_lambda_function": ("serverless_faas", "aws", "managed_cloud"),
        "fortios_firewall_policy": ("fortigate", "fortios", "virtual_appliance"),
        "cloudflare_ruleset": ("cloudflare_waf", "cloudflare", "external_service"),
        "docker_network": ("subnet", "docker", "network_segment"),
        "docker_volume": ("storage", "docker", "storage_volume"),
        "docker_container": ("microservice", "docker", "container"),
    }
    pattern = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
    matches = list(pattern.finditer(content))
    if not matches:
        raise InvalidModel("Nie znaleziono bloków `resource \"...\" \"...\" { ... }` w pliku Terraform HCL.")

    components: list[dict] = []
    relationships: list[dict] = []
    warnings: list[str] = []
    ref_to_id: dict[str, str] = {}
    docker_images_by_ref: dict[str, str] = {}
    blocks: list[tuple[str, str, str, str]] = []
    used_tf_cids: set[str] = set()
    used_tf_names: set[str] = set()

    for idx, m in enumerate(matches):
        res_type, res_name = m.group(1), m.group(2)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(content)
        body = content[start:end]
        if res_type == "docker_image":
            name_m = re.search(r'name\s*=\s*"([^"]+)"', body)
            if name_m:
                docker_images_by_ref[f"docker_image.{res_name}.image_id"] = name_m.group(1)
                docker_images_by_ref[f"docker_image.{res_name}.latest"] = name_m.group(1)
            continue
        cid = _unique_key(f"tf-{_slug(res_name)}", used_tf_cids)
        ref_to_id[f"{res_type}.{res_name}"] = cid
        blocks.append((cid, res_type, res_name, body))

    for cid, res_type, res_name, body in blocks:
        mapped = tf_map.get(res_type)
        if mapped is None:
            tkey, provider, dep_mode = "microservice", res_type.split("_", 1)[0], "unspecified"
            warnings.append(
                f"Nieznany typ zasobu Terraform '{res_type}.{res_name}' — zaimportowano generycznie jako '{tkey}' z zachowaniem metadanych Terraform."
            )
        else:
            tkey, provider, dep_mode = mapped

        resolved_image_ref: str | None = None
        parsed_ver: str | None = None
        if res_type == "aws_db_instance":
            eng_m = re.search(r'engine\s*=\s*"([^"]+)"', body)
            if eng_m:
                eng = eng_m.group(1).lower()
                if "mysql" in eng or "mariadb" in eng:
                    tkey = "mysql" if "aws_rds" not in available_types else "aws_rds"
                elif "oracle" in eng:
                    tkey = "oracle" if "aws_rds" not in available_types else "aws_rds"
                elif "sqlserver" in eng:
                    tkey = "mssql" if "aws_rds" not in available_types else "aws_rds"
        elif res_type == "docker_container":
            img_m = re.search(r'image\s*=\s*(?:"([^"]+)"|([a-zA-Z0-9_.-]+))', body)
            if img_m:
                raw_img = img_m.group(1) or docker_images_by_ref.get(img_m.group(2) or "", "")
                if raw_img:
                    resolved_image_ref = raw_img
                    tkey, parsed_ver, _ = _parse_image(raw_img, res_name, available_types)

        if tkey not in available_types:
            tkey = "microservice"
        ctype = available_types[tkey]

        ver_m = re.search(r'engine_version\s*=\s*"([^"]+)"', body)
        cidr_m = re.search(r'(?:cidr_block|subnet)\s*=\s*"([^"]+)"', body)
        pub = bool(re.search(r'publicly_accessible\s*=\s*true|0\.0\.0\.0/0|ip\s*=\s*"0\.0\.0\.0"', body))
        enc = bool(re.search(r'storage_encrypted\s*=\s*true|encrypted\s*=\s*true', body))

        tf_dep_spec: dict[str, Any] = {
            "deployment_mode": dep_mode if dep_mode != "unspecified" else "os_service",
            "terraform_provider": provider,
            "terraform_resource_type": res_type,
            "terraform_mode": "resource",
        }
        if resolved_image_ref:
            tf_dep_spec["container_image"] = resolved_image_ref
            tf_dep_spec["runtime_environment"] = "docker"
        if res_type == "docker_network":
            tf_dep_spec["network_kind"] = "docker_bridge"
            tf_dep_spec["network_name"] = res_name
        elif res_type in ("aws_subnet", "aws_vpc"):
            tf_dep_spec["network_kind"] = "cloud_vpc"
        elif res_type == "docker_volume":
            tf_dep_spec["volume_name"] = res_name

        components.append(
            {
                "id": cid,
                "name": _unique_key(f"{res_name}", used_tf_names),
                "type_key": tkey,
                "type_version": 1,
                "properties": _filter_props_for_type(
                    ctype,
                    {
                        "version": ver_m.group(1) if ver_m else parsed_ver,
                        "deployment_mode": dep_mode if dep_mode not in ("unspecified", "network_segment", "storage_volume") else None,
                        "cidr": cidr_m.group(1) if cidr_m else None,
                        "network_kind": tf_dep_spec.get("network_kind"),
                        "exposed_public": pub,
                        "encryption_at_rest": enc if enc else None,
                        "network_zone": "public_dmz" if pub else ("data_restricted" if ctype.category == "Database" else "app_internal"),
                        "description": f"Terraform resource `{res_type}.{res_name}`",
                        "deployment_spec": tf_dep_spec,
                    },
                ),
                "layout": {"x": 0, "y": 0},
            }
        )

    # Infer edges from cross-references in HCL bodies
    seen: set[tuple[str, str, str]] = set()
    comp_map = {c["id"]: c for c in components}
    for cid, _res_type, _res_name, body in blocks:
        for ref, tgt_id in ref_to_id.items():
            if tgt_id != cid and re.search(rf"(?<![A-Za-z0-9_]){re.escape(ref)}(?![A-Za-z0-9_])", body):
                src_cat = available_types[comp_map[cid]["type_key"]].category
                tgt_cat = available_types[comp_map[tgt_id]["type_key"]].category
                rtype = "CONNECTS_TO" if comp_map[tgt_id]["type_key"] == "subnet" else _pick_rel_type(src_cat, tgt_cat)
                if (cid, tgt_id, rtype) not in seen:
                    seen.add((cid, tgt_id, rtype))
                    relationships.append(
                        {
                            "id": f"rel-{uuid.uuid4().hex[:8]}",
                            "source": cid,
                            "target": tgt_id,
                            "type_key": rtype,
                            "properties": {"description": f"Referencja Terraform → {ref}"},
                        }
                    )

    _assign_layered_layout(components, available_types)
    return (
        {"schema_version": "0.1", "components": components, "relationships": relationships},
        warnings,
        {"detected_format": "terraform", "resources_count": len(components), "relationships_count": len(relationships)},
    )


def parse_rabbitmq_definitions_to_blueprint(content: str) -> dict:
    """Parse real RabbitMQ `definitions.json` export directly into a LogicalBlueprint."""
    try:
        doc = json.loads(content)
    except json.JSONDecodeError as exc:
        raise InvalidModel(f"Nieprawidłowy JSON (RabbitMQ definitions.json): {exc}") from exc
    if not isinstance(doc, dict):
        raise InvalidModel("Plik definitions.json musi być obiektem JSON.")

    vhosts = [str(v.get("name")) for v in (doc.get("vhosts") or []) if isinstance(v, dict) and v.get("name")]
    if not vhosts:
        vhosts = ["/"]

    nodes: list[dict] = []
    wires: list[dict] = []
    ex_id_map: dict[tuple[str, str], str] = {}
    q_id_map: dict[tuple[str, str], str] = {}

    for idx, ex in enumerate(doc.get("exchanges") or []):
        if not isinstance(ex, dict) or not ex.get("name"):
            continue
        vh = str(ex.get("vhost") or vhosts[0])
        if vh not in vhosts:
            vhosts.append(vh)
        eid = f"ex-{idx + 1}"
        ex_id_map[(vh, str(ex["name"]))] = eid
        nodes.append(
            {
                "id": eid,
                "kind": "dlx" if "dlx" in str(ex["name"]).lower() or "dead" in str(ex["name"]).lower() else "exchange",
                "label": str(ex["name"]),
                "group": vh,
                "x": 220,
                "y": 50 + idx * 120,
                "config": {
                    "exchange_type": str(ex.get("type") or "topic"),
                    "durable": bool(ex.get("durable", True)),
                    "auto_delete": bool(ex.get("auto_delete", False)),
                },
            }
        )

    for idx, q in enumerate(doc.get("queues") or []):
        if not isinstance(q, dict) or not q.get("name"):
            continue
        vh = str(q.get("vhost") or vhosts[0])
        if vh not in vhosts:
            vhosts.append(vh)
        args = q.get("arguments") if isinstance(q.get("arguments"), dict) else {}
        qid = f"q-{idx + 1}"
        q_id_map[(vh, str(q["name"]))] = qid
        nodes.append(
            {
                "id": qid,
                "kind": "queue",
                "label": str(q["name"]),
                "group": vh,
                "x": 520,
                "y": 50 + idx * 120,
                "config": {
                    "queue_type": str(args.get("x-queue-type") or "classic"),
                    "durable": bool(q.get("durable", True)),
                    "max_length": args["x-max-length"] if type(args.get("x-max-length")) is int else 100000,
                    "ttl_ms": args["x-message-ttl"] if type(args.get("x-message-ttl")) is int else 86400000,
                },
            }
        )
        dlx_name = args.get("x-dead-letter-exchange")
        if dlx_name and (vh, str(dlx_name)) in ex_id_map:
            wires.append(
                {
                    "id": f"w-dlx-{idx + 1}",
                    "source": qid,
                    "target": ex_id_map[(vh, str(dlx_name))],
                    "pinType": "dlx",
                    "label": str(args.get("x-dead-letter-routing-key") or "x-dead-letter"),
                }
            )

    for idx, b in enumerate(doc.get("bindings") or []):
        if not isinstance(b, dict):
            continue
        vh = str(b.get("vhost") or vhosts[0])
        src = ex_id_map.get((vh, str(b.get("source") or "")))
        dst = (
            q_id_map.get((vh, str(b.get("destination") or "")))
            if b.get("destination_type", "queue") == "queue"
            else ex_id_map.get((vh, str(b.get("destination") or "")))
        )
        if src and dst:
            wires.append(
                {
                    "id": f"w-bind-{idx + 1}",
                    "source": src,
                    "target": dst,
                    "pinType": "message",
                    "label": str(b.get("routing_key") or "#"),
                }
            )

    users = doc.get("users") if isinstance(doc.get("users"), list) else []
    guest_present = any(isinstance(u, dict) and str(u.get("name", "")).lower() == "guest" for u in users)

    return {
        "preset": "rabbitmq",
        "groups": vhosts,
        "nodes": nodes,
        "wires": wires,
        "variables": [
            {"id": "v-ch", "name": "channel_max", "category": "channel", "value": 2047},
            {"id": "v-pref", "name": "prefetch_count", "category": "channel", "value": 32},
            {"id": "v-guest", "name": "guest_user_enabled", "category": "security", "value": guest_present},
            {"id": "v-iso", "name": "strict_vhost_isolation", "category": "vhost", "value": len(vhosts) > 1},
        ],
    }


def parse_rabbitmq_definitions_to_children(
    content: str,
    available_types: dict[str, ComponentType],
    parent_id: str | None = None,
) -> tuple[list[dict], list[dict]]:
    """Parse RabbitMQ definitions.json into first-class hierarchical child components & binding relationships."""
    bp = parse_rabbitmq_definitions_to_blueprint(content)
    children: list[dict] = []
    rels: list[dict] = []
    used_names: set[str] = set()

    def uname(base: str) -> str:
        n = base.strip()[:110] or "rmq-obj"
        if n not in used_names:
            used_names.add(n)
            return n
        i = 2
        while f"{n}-{i}" in used_names:
            i += 1
        used_names.add(f"{n}-{i}")
        return f"{n}-{i}"

    # Vhosts
    if "rabbitmq_vhost" in available_types:
        for idx, vh in enumerate(bp.get("groups") or []):
            children.append(
                {
                    "id": f"rmq-vh-{idx + 1}-{_slug(str(vh), 24)}"[:80],
                    "name": uname(f"vhost:{vh}"),
                    "type_key": "rabbitmq_vhost",
                    "type_version": 1,
                    "parent_id": parent_id,
                    "properties": _filter_props_for_type(
                        available_types["rabbitmq_vhost"],
                        {"vhost": str(vh), "strict_isolation": len(bp.get("groups") or []) > 1},
                    ),
                    "layout": {"x": 80, "y": 50 + idx * 110},
                }
            )

    bp_id_to_comp_id: dict[str, str] = {}
    for idx, bn in enumerate(bp.get("nodes") or []):
        kind = str(bn.get("kind") or "")
        tkey = "rabbitmq_queue" if kind == "queue" else "rabbitmq_exchange"
        if tkey not in available_types:
            continue
        cid = f"rmq-{_slug(str(bn.get('id') or idx), 24)}-{_slug(str(bn.get('label') or 'obj'), 28)}"[:80]
        bp_id_to_comp_id[str(bn["id"])] = cid
        cfg = dict(bn.get("config") or {})
        cfg["vhost"] = str(bn.get("group") or "/")
        children.append(
            {
                "id": cid,
                "name": uname(f"{bn.get('group', '/')}/{bn.get('label', 'obj')}" if len(bp.get("groups") or []) > 1 else str(bn.get("label") or "obj")),
                "type_key": tkey,
                "type_version": 1,
                "parent_id": parent_id,
                "properties": _filter_props_for_type(available_types[tkey], cfg),
                "layout": {"x": float(bn.get("x") or 260), "y": float(bn.get("y") or (50 + idx * 110))},
            }
        )

    seen_triples: set[tuple[str, str, str]] = set()
    for w in bp.get("wires") or []:
        src = bp_id_to_comp_id.get(str(w.get("source") or ""))
        tgt = bp_id_to_comp_id.get(str(w.get("target") or ""))
        if not src or not tgt or src == tgt or (src, tgt, "ROUTES_TO") in seen_triples:
            continue
        seen_triples.add((src, tgt, "ROUTES_TO"))
        lbl = str(w.get("label") or "#")
        rels.append(
            {
                "id": f"rel-{uuid.uuid4().hex[:8]}",
                "source": src,
                "target": tgt,
                "type_key": "ROUTES_TO",
                "properties": {"description": f"RabbitMQ {w.get('pinType', 'binding')}: {lbl}"},
            }
        )
    return children, rels


def detect_iac_format(content: str) -> str:
    stripped = content.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if has_rabbitmq_topology(obj):
                return "rabbitmq_definitions"
        except json.JSONDecodeError:
            pass
    if re.search(r'^\s*resource\s+"[^"]+"\s+"[^"]+"\s*\{', stripped, re.MULTILINE):
        return "terraform"
    if re.search(r"^\s*apiVersion\s*:", stripped, re.MULTILINE) and re.search(r"^\s*kind\s*:", stripped, re.MULTILINE):
        return "kubernetes"
    if re.search(r"^\s*services\s*:", stripped, re.MULTILINE):
        return "docker_compose"
    raise InvalidModel("Nie udało się rozpoznać formatu IaC. Wybierz jawnie Docker Compose, Kubernetes YAML, Terraform HCL lub RabbitMQ definitions.json.")


def import_iac(db: Session, req: IacImportRequest) -> dict:
    available_types = {t.key: t for t in db.scalars(select(ComponentType).where(ComponentType.version == 1))}
    fmt = detect_iac_format(req.content) if req.format == "auto" else req.format

    if fmt == "rabbitmq_definitions":
        try:
            definitions = json.loads(req.content)
        except json.JSONDecodeError as exc:
            raise InvalidModel("Nieprawidłowy JSON definicji RabbitMQ.") from exc
        if not has_rabbitmq_topology(definitions):
            raise InvalidModel("Plik musi zawierać definicje topologii RabbitMQ.")
        topology = normalize_rabbitmq_topology(definitions)
        bp = parse_rabbitmq_definitions_to_blueprint(req.content)
        version = definitions.get("rabbit_version") or definitions.get("product_version")
        comp = {
            "id": "svc-rabbitmq",
            "name": "rabbitmq-imported",
            "type_key": "rabbitmq",
            "type_version": 1,
            "parent_id": None,
            "properties": {"version": version} if isinstance(version, str) and version else {},
            "layout": {"x": 200, "y": 140},
        }
        request = DiscoveryProbeRequest(
            component_id=comp["id"],
            component_type_key="rabbitmq",
            component_layout=comp["layout"],
            connector="rabbitmq_api",
        )
        rmq_children, changes, _ = preview_inventory(request, topology.resources, available_types)
        rmq_rels, _ = preview_inventory_routes(topology.routes, rmq_children, changes, [])
        parsed_model = {"schema_version": "0.1", "components": [comp, *rmq_children], "relationships": rmq_rels}
        validate_model(db, Model.model_validate(parsed_model))
        return {
            "format": "rabbitmq_definitions",
            "model": parsed_model,
            "logical_blueprint": bp,
            "warnings": topology.warnings,
            "summary": {
                "detected_format": "rabbitmq_definitions",
                "vhosts": sum(resource.type_key == "rabbitmq_vhost" for resource in topology.resources),
                "objects": sum(resource.type_key != "rabbitmq_vhost" for resource in topology.resources),
                "bindings": sum(len(route.entries) for route in topology.routes),
                "internal_resources": len(rmq_children),
            },
        }

    if fmt == "docker_compose":
        parsed_model, warnings, summary = _parse_docker_compose(
            req.content, available_types, include_networks=req.include_networks
        )
    elif fmt == "kubernetes":
        parsed_model, warnings, summary = _parse_kubernetes(req.content, available_types)
    elif fmt == "terraform":
        parsed_model, warnings, summary = _parse_terraform(req.content, available_types)
    else:
        raise InvalidModel(f"Nieobsługiwany format IaC: {fmt}")

    # Guarantee the imported model is 100% valid against InfraTwin schema rules
    validate_model(db, Model.model_validate(parsed_model))
    return {
        "format": fmt,
        "model": parsed_model,
        "warnings": warnings,
        "summary": summary,
    }


def _k8s_name(raw: str, max_len: int = 63) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", raw.strip().lower()).strip("-")
    s = re.sub(r"-{2,}", "-", s)
    return (s[:max_len].strip("-")) or "workload"


def _hcl_ident(raw: str, max_len: int = 64) -> str:
    s = re.sub(r"[^a-zA-Z0-9_]+", "_", raw.strip().lower()).strip("_")
    if not s or not (s[0].isalpha() or s[0] == "_"):
        s = f"res_{s}"
    return s[:max_len]


def _hcl_str(val: Any) -> str:
    # Escape quotes, backslashes, control chars, and Terraform `${` / `%{` template interpolation.
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(val or "")).strip()
    s = s.replace("${", "$${").replace("%{", "%%{")
    return json.dumps(s, ensure_ascii=False)


def _sanitize_comment(val: Any) -> str:
    """Strip newlines and control characters so comment lines cannot break out into executable statements."""
    return re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(val or "")).strip()


def _safe_int(
    raw: Any,
    default: int | None = None,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int | None:
    """Parse integer defensively without crashing on malformed user inputs."""
    if raw is None or isinstance(raw, bool):
        return default
    try:
        val = int(round(float(raw))) if isinstance(raw, float) else int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    if min_val is not None and val < min_val:
        return default
    if max_val is not None and val > max_val:
        return default
    return val


def _sanitize_k8s_env(
    raw_env: dict[str, Any],
    kname: str,
    warnings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Map deployment_spec.environment to Kubernetes env list, redirecting secrets to secretKeyRef."""
    out: list[dict[str, Any]] = []
    for k, v in sorted(raw_env.items()):
        ks = str(k).strip()
        if not ks:
            continue
        vs = "" if v is None else str(v)
        if _is_secret_key_name(ks):
            if vs and not (vs.startswith("${") and vs.endswith("}")):
                warnings.append(
                    {
                        "code": "SECRET_REDACTED_TO_PLACEHOLDER",
                        "severity": "warning",
                        "component_id": kname,
                        "message": f"Zastąpiono jawną wartość sekretu '{ks}' w kontenerze '{kname}' referencją `secretKeyRef`.",
                    }
                )
            out.append(
                {
                    "name": ks,
                    "valueFrom": {
                        "secretKeyRef": {
                            "name": f"{kname}-secrets",
                            "key": ks,
                        }
                    },
                }
            )
        else:
            out.append({"name": ks, "value": redact_text_secrets(vs)})
    return out


def _parse_k8s_ports(dep_spec: dict[str, Any], default_port: int) -> list[int]:
    """Extract deduplicated container ports from deployment_spec.ports (or fallback to default_port)."""
    explicit = dep_spec.get("ports") if isinstance(dep_spec.get("ports"), list) else []
    ports: list[int] = []
    for pe in explicit:
        cport: int | None = None
        if isinstance(pe, dict):
            cport = _safe_int(pe.get("container_port"), min_val=1, max_val=65535)
        elif isinstance(pe, int) and not isinstance(pe, bool):
            cport = _safe_int(pe, min_val=1, max_val=65535)
        elif isinstance(pe, str):
            raw_p = pe.strip().split("/", 1)[0]
            tail = raw_p.split(":")[-1]
            cport = _safe_int(tail, min_val=1, max_val=65535)
        if cport is not None and cport not in ports:
            ports.append(cport)
    return ports or [default_port]


def _normalize_k8s_argv(raw: Any) -> list[str] | None:
    if isinstance(raw, list):
        items = [str(x) for x in raw if x is not None]
        return items or None
    if isinstance(raw, str) and raw.strip():
        try:
            parts = shlex.split(raw)
            return parts or None
        except ValueError:
            return [raw]
    return None


_EMITTED_TERRAFORM_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "docker_network",
        "docker_volume",
        "docker_container",
        "aws_subnet",
        "aws_db_instance",
        "aws_s3_bucket",
        "aws_instance",
        "aws_eks_cluster",
        "proxmox_virtual_environment_vm",
        "proxmox_virtual_environment_container",
    }
)


def _unique_key(base: str, used: set[str]) -> str:
    if base not in used:
        used.add(base)
        return base
    i = 2
    while f"{base}-{i}" in used:
        i += 1
    out = f"{base}-{i}"
    used.add(out)
    return out


def _unique_hcl_ident(base: str, used: set[str]) -> str:
    if base not in used:
        used.add(base)
        return base
    i = 2
    while f"{base}_{i}" in used:
        i += 1
    out = f"{base}_{i}"
    used.add(out)
    return out


def _sanitize_compose_env(
    raw_env: dict[str, Any],
    svc_key: str,
    warnings: list[dict[str, Any]],
) -> dict[str, str]:
    clean: dict[str, str] = {}
    for k, v in sorted(raw_env.items()):
        ks = str(k).strip()
        if not ks:
            continue
        vs = "" if v is None else str(v)
        if _is_secret_key_name(ks) and vs and not (vs.startswith("${") and vs.endswith("}")):
            clean[ks] = f"${{{ks}:?set {ks}}}"
            warnings.append(
                {
                    "code": "SECRET_REDACTED_TO_PLACEHOLDER",
                    "severity": "warning",
                    "component_id": svc_key,
                    "message": f"Zastąpiono jawną wartość sekretu '{ks}' w usłudze '{svc_key}' zmienną środowiskową `${{{ks}:?set {ks}}}`.",
                }
            )
        else:
            clean[ks] = redact_text_secrets(vs)
    return clean


def _break_startup_cycles(adj: dict[str, list[str]]) -> tuple[dict[str, list[str]], list[tuple[str, str]]]:
    """Deterministically remove back-edges from a startup graph (iterative DFS, recursion-safe)."""
    pruned: dict[str, list[str]] = {k: list(v) for k, v in adj.items()}
    removed: list[tuple[str, str]] = []
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited

    for start in sorted(pruned.keys()):
        if state.get(start, 0) != 0:
            continue
        state[start] = 1
        frames: list[tuple[str, list[str], int, list[str]]] = [
            (start, sorted(pruned.get(start, [])), 0, [])
        ]
        while frames:
            u, nbrs, idx, kept = frames[-1]
            if idx >= len(nbrs):
                pruned[u] = kept
                state[u] = 2
                frames.pop()
                continue
            frames[-1] = (u, nbrs, idx + 1, kept)
            v = nbrs[idx]
            st = state.get(v, 0)
            if st == 1:
                removed.append((u, v))
                continue
            kept.append(v)
            if st == 0:
                state[v] = 1
                frames.append((v, sorted(pruned.get(v, [])), 0, []))
    return pruned, removed


def _generate_docker_compose_artifacts(
    model: Model,
    eval_summary: EvaluationSummary,
    *,
    component_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    """Generate one validated, self-contained Docker Compose artifact per deployment boundary."""
    nodes_map = {n.id: n for n in model.components}
    outgoing_by_src: dict[str, list[Any]] = defaultdict(list)
    for rel in model.relationships:
        outgoing_by_src[rel.source].append(rel)
    included_set = set(eval_summary.included_ids)
    extra_warnings: list[dict[str, Any]] = []
    extra_errors: list[dict[str, Any]] = []
    extra_assumptions: list[dict[str, Any]] = []
    artifact_by_comp: dict[str, str] = {}

    # Compatible container networks & volumes in scope
    compatible_net_nodes: dict[str, Node] = {}
    compatible_vol_nodes: dict[str, Node] = {}
    for cid in eval_summary.included_ids:
        cls = eval_summary.classifications[cid]
        if cls.component_class == ComponentClass.NETWORK:
            compatible_net_nodes[cid] = nodes_map[cid]
        elif cls.component_class == ComponentClass.STORAGE and cls.deployment_mode == DeploymentMode.STORAGE_VOLUME:
            compatible_vol_nodes[cid] = nodes_map[cid]

    artifacts: list[dict[str, Any]] = []
    boundary_items = [(bid, cids) for bid, cids in eval_summary.boundaries.items() if cids]
    multi_boundary = len(boundary_items) > 1
    used_boundary_slugs: set[str] = set()

    for boundary_id, comp_ids in boundary_items:
        services: dict[str, Any] = {}
        networks: dict[str, Any] = {}
        volumes: dict[str, Any] = {}
        top_secrets: dict[str, Any] = {}
        top_configs: dict[str, Any] = {}

        used_svc_keys: set[str] = set()
        svc_key_by_id: dict[str, str] = {}
        for cid in sorted(comp_ids, key=lambda x: (nodes_map[x].name.lower(), x)):
            svc_key_by_id[cid] = _unique_key(_slug(nodes_map[cid].name).lower(), used_svc_keys)

        # Build Compose filename & path for this boundary (collision-safe across compose:X / host:X)
        if multi_boundary:
            b_slug = _unique_key(_slug(boundary_id.split(":", 1)[-1]).lower(), used_boundary_slugs)
            art_path = f"compose/{b_slug}/docker-compose.yml"
            art_filename = f"{b_slug}-compose.yml"
        else:
            art_filename = f"{_slug(component_id)}-compose.yml" if component_id else "docker-compose.yml"
            art_path = art_filename

        first_cls = eval_summary.classifications[comp_ids[0]]
        boundary_label = first_cls.deployment_boundary_label

        # Ensure deterministic zone network helper (never creates unused orphan networks)
        def ensure_zone_net(
            zone_key: str,
            *,
            internal: bool,
            _nets: dict[str, dict[str, Any]] = networks,
        ) -> str:
            if zone_key not in _nets:
                net_def: dict[str, Any] = {"driver": "bridge"}
                if internal:
                    net_def["internal"] = True
                _nets[zone_key] = net_def
            return zone_key

        # Precompute healthchecks per service so `depends_on` can safely decide `service_healthy` vs `service_started`
        healthcheck_by_id: dict[str, dict[str, Any]] = {}
        for cid in comp_ids:
            cls = eval_summary.classifications[cid]
            spec = CONTAINER_IMAGE_REGISTRY.get(cls.type_key)
            hc = cls.deployment_spec.get("healthcheck")
            if isinstance(hc, dict) and hc.get("test"):
                healthcheck_by_id[cid] = dict(hc)
            elif spec and spec.healthcheck:
                healthcheck_by_id[cid] = dict(spec.healthcheck)

        # Resolve acyclic intra-boundary startup dependencies
        raw_startup_adj = eval_summary.startup_edges_by_boundary.get(boundary_id, {})
        pruned_startup_adj, broken_cycle_edges = _break_startup_cycles(raw_startup_adj)
        for src_c, tgt_c in broken_cycle_edges:
            extra_errors.append(
                {
                    "code": "CYCLIC_STARTUP_DEPENDENCY",
                    "severity": "error",
                    "component_id": src_c,
                    "message": (
                        f"Wykryto cykliczną zależność uruchomieniową między '{nodes_map[src_c].name}' "
                        f"a '{nodes_map[tgt_c].name}' — usunięto krawędź cykliczną z `depends_on` w trybie compatible_only."
                    ),
                }
            )

        # Build each service in deterministic order
        for cid in sorted(comp_ids, key=lambda x: svc_key_by_id[x]):
            node = nodes_map[cid]
            cls = eval_summary.classifications[cid]
            assess = eval_summary.assessments[cid]
            spec = CONTAINER_IMAGE_REGISTRY.get(cls.type_key)
            dep_spec = cls.deployment_spec
            p = node.properties or {}
            svc_key = svc_key_by_id[cid]
            artifact_by_comp[cid] = art_path

            svc: dict[str, Any] = {}
            if assess.resolved_image and assess.resolved_image.reference:
                svc["image"] = assess.resolved_image.reference
            elif dep_spec.get("build_context"):
                svc["build"] = str(dep_spec["build_context"])

            svc["restart"] = str(dep_spec.get("restart_policy") or "unless-stopped")

            if dep_spec.get("user"):
                svc["user"] = str(dep_spec["user"])
            elif spec and spec.default_user:
                svc["user"] = spec.default_user
            if dep_spec.get("read_only") is True:
                svc["read_only"] = True
            if dep_spec.get("command") is not None:
                svc["command"] = dep_spec["command"]
            if dep_spec.get("entrypoint") is not None:
                svc["entrypoint"] = dep_spec["entrypoint"]

            # Ports & exposure (never publicly expose databases or unrequested ports!)
            ports_out: list[str] = []
            expose_out: list[str] = []
            is_data_tier = cls.component_class in (ComponentClass.DATABASE, ComponentClass.CACHE, ComponentClass.STORAGE)
            explicit_ports = dep_spec.get("ports") if isinstance(dep_spec.get("ports"), list) else []
            if explicit_ports:
                for pe in explicit_ports:
                    if isinstance(pe, dict) and pe.get("container_port") is not None:
                        cport = _safe_int(pe.get("container_port"), min_val=1, max_val=65535)
                        if cport is None:
                            continue
                        proto = str(pe.get("protocol") or "tcp").lower()
                        proto_suffix = "" if proto == "tcp" else f"/{proto}"
                        if pe.get("publish", True):
                            hport = _safe_int(pe.get("host_port"), default=cport, min_val=1, max_val=65535)
                            hip = pe.get("host_ip")
                            if hip:
                                ports_out.append(f"{hip}:{hport}:{cport}{proto_suffix}")
                            else:
                                ports_out.append(f"{hport}:{cport}{proto_suffix}")
                        else:
                            expose_out.append(f"{cport}{proto_suffix}")
                    elif isinstance(pe, (int, str)) and not isinstance(pe, bool):
                        ports_out.append(str(pe))
            else:
                default_port = TYPE_DEFAULT_PORT.get(node.type_key)
                if default_port:
                    if p.get("exposed_public") is True:
                        if is_data_tier:
                            extra_warnings.append(
                                {
                                    "code": "DATABASE_PUBLIC_EXPOSURE",
                                    "severity": "warning",
                                    "component_id": cid,
                                    "message": f"Komponent bazodanowy '{node.name}' ma flagę `exposed_public: true`; ograniczono publikację do 127.0.0.1 w Compose dla bezpieczeństwa.",
                                }
                            )
                            ports_out.append(f"127.0.0.1:{default_port}:{default_port}")
                        else:
                            ports_out.append(f"{default_port}:{default_port}")
                    else:
                        expose_out.append(str(default_port))
                if node.type_key == "rabbitmq":
                    rstack = p.get("runtime_stack") if isinstance(p.get("runtime_stack"), list) else []
                    if any(
                        isinstance(i, dict) and i.get("key") == "rabbitmq_management" and i.get("enabled", True)
                        for i in rstack
                    ):
                        ports_out.append("127.0.0.1:15672:15672")
            if ports_out:
                svc["ports"] = ports_out
            if expose_out:
                svc["expose"] = sorted(set(expose_out))

            # Environment (preserving explicit user env without silent overwrite; zero plaintext secrets!)
            user_env = dep_spec.get("environment") if isinstance(dep_spec.get("environment"), dict) else {}
            env: dict[str, str] = _sanitize_compose_env(user_env, svc_key, extra_warnings)
            bp = p.get("logical_blueprint") if isinstance(p.get("logical_blueprint"), dict) else None

            if spec:
                for dk, dv in spec.default_env:
                    env.setdefault(dk, dv)
            if node.type_key == "rabbitmq":
                if bp and isinstance(bp.get("groups"), list) and bp["groups"]:
                    env.setdefault("RABBITMQ_DEFAULT_VHOST", str(bp["groups"][0]))
                vars_map = (
                    {str(v.get("name")): v.get("value") for v in (bp.get("variables") or []) if isinstance(v, dict)}
                    if bp
                    else {}
                )
                if vars_map.get("guest_user_enabled") is False:
                    env.setdefault("RABBITMQ_DEFAULT_USER", "app_admin")
                    env.setdefault("RABBITMQ_DEFAULT_PASS", "${RABBITMQ_DEFAULT_PASS:?set RABBITMQ_DEFAULT_PASS}")
            elif node.type_key == "postgresql":
                db_name = (
                    str(bp["groups"][0])
                    if (bp and isinstance(bp.get("groups"), list) and bp["groups"])
                    else "app_db"
                )
                if "POSTGRES_DB" not in env:
                    env["POSTGRES_DB"] = db_name
                    extra_assumptions.append(
                        {
                            "code": "DEFAULT_DB_NAME",
                            "component_id": cid,
                            "message": f"Dla '{node.name}' przyjęto domyślną nazwę bazy `POSTGRES_DB={db_name}`.",
                        }
                    )
                env.setdefault("POSTGRES_USER", "app_user")
                env.setdefault("POSTGRES_PASSWORD", "${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}")
            elif node.type_key == "odoo_erp":
                # Wire Odoo to an in-boundary PostgreSQL service if connected
                pg_target_id = next(
                    (
                        e.target
                        for e in outgoing_by_src.get(cid, ())
                        if e.target in svc_key_by_id
                        and nodes_map[e.target].type_key == "postgresql"
                    ),
                    None,
                )
                if pg_target_id:
                    env.setdefault("HOST", svc_key_by_id[pg_target_id])
                    env.setdefault("PORT", "5432")
                env.setdefault("USER", "${ODOO_DB_USER:-odoo}")
                env.setdefault("PASSWORD", "${ODOO_DB_PASSWORD:?set ODOO_DB_PASSWORD}")
            elif spec and spec.required_secret_env:
                for sec_var in spec.required_secret_env:
                    env.setdefault(sec_var, f"${{{sec_var}:?set {sec_var}}}")

            if env:
                svc["environment"] = dict(sorted(env.items()))

            if isinstance(dep_spec.get("env_file"), list) and dep_spec["env_file"]:
                svc["env_file"] = [str(x) for x in dep_spec["env_file"]]

            _SAFE_REF_KEYS = ("source", "target", "uid", "gid", "mode")
            if isinstance(dep_spec.get("secrets"), list) and dep_spec["secrets"]:
                svc_sec_list: list[Any] = []
                for sec_item in dep_spec["secrets"]:
                    if isinstance(sec_item, str) and sec_item.strip():
                        sname = sec_item.strip()
                        svc_sec_list.append(sname)
                        top_secrets.setdefault(sname, {"file": f"./secrets/{_slug(sname)}.txt"})
                    elif isinstance(sec_item, dict) and isinstance(sec_item.get("source"), str) and sec_item["source"].strip():
                        sname = sec_item["source"].strip()
                        safe_sec = {k: sec_item[k] for k in _SAFE_REF_KEYS if k in sec_item and sec_item[k] is not None}
                        safe_sec["source"] = sname
                        svc_sec_list.append(safe_sec)
                        top_secrets.setdefault(sname, {"file": f"./secrets/{_slug(sname)}.txt"})
                if svc_sec_list:
                    svc["secrets"] = svc_sec_list

            if isinstance(dep_spec.get("configs"), list) and dep_spec["configs"]:
                svc_cfg_list: list[Any] = []
                for cfg_item in dep_spec["configs"]:
                    if isinstance(cfg_item, str) and cfg_item.strip():
                        cname = cfg_item.strip()
                        svc_cfg_list.append(cname)
                        top_configs.setdefault(cname, {"file": f"./configs/{_slug(cname)}"})
                    elif isinstance(cfg_item, dict) and isinstance(cfg_item.get("source"), str) and cfg_item["source"].strip():
                        cname = cfg_item["source"].strip()
                        safe_cfg = {k: cfg_item[k] for k in _SAFE_REF_KEYS if k in cfg_item and cfg_item[k] is not None}
                        safe_cfg["source"] = cname
                        svc_cfg_list.append(safe_cfg)
                        top_configs.setdefault(cname, {"file": f"./configs/{_slug(cname)}"})
                if svc_cfg_list:
                    svc["configs"] = svc_cfg_list

            # Networks (ONLY compatible container networks; NEVER place databases in public_dmz automatically!)
            attached_nets: list[str] = []
            for e in outgoing_by_src.get(cid, ()):
                if e.target not in compatible_net_nodes:
                    continue
                net_node = compatible_net_nodes[e.target]
                net_cls = eval_summary.classifications[net_node.id]
                net_props = net_node.properties or {}
                net_dep = net_cls.deployment_spec
                net_key = _slug(str(net_dep.get("network_name") or net_node.name)).lower()
                is_ext_net = bool(
                    net_dep.get("external_network")
                    if net_dep.get("external_network") is not None
                    else net_props.get("external_network", False)
                )
                if is_ext_net:
                    networks[net_key] = {"external": True}
                else:
                    net_def: dict[str, Any] = {"driver": "bridge"}
                    if str(net_props.get("network_zone") or "") == "data_restricted":
                        net_def["internal"] = True
                    if net_props.get("cidr"):
                        net_def["ipam"] = {"config": [{"subnet": str(net_props["cidr"])}]}
                    networks[net_key] = net_def
                attached_nets.append(net_key)

            if not attached_nets:
                if is_data_tier:
                    attached_nets.append(ensure_zone_net("data_internal", internal=True))
                elif p.get("exposed_public") is True:
                    attached_nets.append(ensure_zone_net("edge_public", internal=False))
                    attached_nets.append(ensure_zone_net("app_internal", internal=False))
                else:
                    attached_nets.append(ensure_zone_net("app_internal", internal=False))
                    # If this app connects to an internal data-tier service in the same boundary, share data_internal
                    if any(
                        e.target in svc_key_by_id
                        and eval_summary.classifications[e.target].component_class
                        in (ComponentClass.DATABASE, ComponentClass.CACHE, ComponentClass.STORAGE)
                        for e in outgoing_by_src.get(cid, ())
                    ):
                        attached_nets.append(ensure_zone_net("data_internal", internal=True))
            svc["networks"] = sorted(set(attached_nets))

            # Persistent volumes & bind mounts
            svc_vols: list[str] = []
            mounted_targets: set[str] = set()
            for v_entry in (dep_spec.get("volumes") if isinstance(dep_spec.get("volumes"), list) else []):
                if isinstance(v_entry, dict) and v_entry.get("target"):
                    vsrc = str(v_entry.get("source") or v_entry.get("name") or f"{svc_key}_data")
                    vtgt = str(v_entry["target"])
                    vtype = str(v_entry.get("type") or ("bind" if vsrc.startswith(("/", ".", "~")) else "volume"))
                    ro_suf = ":ro" if v_entry.get("read_only") else ""
                    if vtype == "volume":
                        vkey = _slug(vsrc).lower()
                        volumes.setdefault(vkey, {})
                        svc_vols.append(f"{vkey}:{vtgt}{ro_suf}")
                    else:
                        svc_vols.append(f"{vsrc}:{vtgt}{ro_suf}")
                    mounted_targets.add(vtgt)
                elif isinstance(v_entry, str) and ":" in v_entry:
                    vsrc = v_entry.split(":", 1)[0].strip()
                    vtgt = v_entry.split(":", 2)[1].strip()
                    if vsrc and not vsrc.startswith(("/", ".", "~")):
                        volumes.setdefault(vsrc, {})
                    svc_vols.append(v_entry)
                    mounted_targets.add(vtgt)

            for e in outgoing_by_src.get(cid, ()):
                if e.target in compatible_vol_nodes:
                    vnode = compatible_vol_nodes[e.target]
                    vname = str(eval_summary.classifications[vnode.id].deployment_spec.get("volume_name") or vnode.name)
                    vkey = _slug(vname).lower()
                    mount_path = (spec.data_mount_path if spec and spec.data_mount_path else "/var/lib/data")
                    if mount_path not in mounted_targets:
                        volumes.setdefault(vkey, {})
                        svc_vols.append(f"{vkey}:{mount_path}")
                        mounted_targets.add(mount_path)

            if spec and spec.stateful and spec.data_mount_path and spec.data_mount_path not in mounted_targets:
                auto_vol = f"{svc_key}_data"
                volumes.setdefault(auto_vol, {})
                svc_vols.append(f"{auto_vol}:{spec.data_mount_path}")
                extra_assumptions.append(
                    {
                        "code": "DEFAULT_PERSISTENT_VOLUME",
                        "component_id": cid,
                        "message": f"Dla usługi stanowej '{node.name}' dodano wolumen trwały '{auto_vol}:{spec.data_mount_path}'.",
                    }
                )
            if svc_vols:
                svc["volumes"] = sorted(set(svc_vols))

            # Healthcheck
            if cid in healthcheck_by_id:
                svc["healthcheck"] = healthcheck_by_id[cid]

            # Semantic intra-boundary depends_on (zero dangling refs, zero cycles, healthcheck-aware!)
            dep_targets = [
                t for t in pruned_startup_adj.get(cid, []) if t in svc_key_by_id and t != cid and t in included_set
            ]
            if dep_targets:
                depends_block: dict[str, dict[str, str]] = {}
                for t_id in sorted(set(dep_targets), key=lambda x: svc_key_by_id[x]):
                    cond = "service_healthy" if t_id in healthcheck_by_id else "service_started"
                    depends_block[svc_key_by_id[t_id]] = {"condition": cond}
                svc["depends_on"] = depends_block

            # Container resource limits & reservations (strictly from explicit deployment_spec, NEVER capacity sizing or host/cluster resources!)
            deploy_block: dict[str, Any] = {}
            if isinstance(p.get("replica_count"), int) and p["replica_count"] > 1:
                deploy_block["replicas"] = int(p["replica_count"])

            res_block: dict[str, Any] = {}
            explicit_limits = dep_spec.get("resource_limits") if isinstance(dep_spec.get("resource_limits"), dict) else {}
            explicit_reserv = (
                dep_spec.get("resource_reservations") if isinstance(dep_spec.get("resource_reservations"), dict) else {}
            )
            lim_out: dict[str, str] = {}
            cpu_norm, _ = validate_cpu_value(explicit_limits.get("cpus"))
            mem_norm, _ = validate_memory_value(explicit_limits.get("memory"), target="docker_compose")
            if cpu_norm:
                lim_out["cpus"] = cpu_norm
            if mem_norm:
                lim_out["memory"] = mem_norm
            if lim_out:
                res_block["limits"] = lim_out

            rsv_out: dict[str, str] = {}
            rcpu_norm, _ = validate_cpu_value(explicit_reserv.get("cpus"))
            rmem_norm, _ = validate_memory_value(explicit_reserv.get("memory"), target="docker_compose")
            if rcpu_norm:
                rsv_out["cpus"] = rcpu_norm
            if rmem_norm:
                rsv_out["memory"] = rmem_norm
            if rsv_out:
                res_block["reservations"] = rsv_out

            if res_block:
                deploy_block["resources"] = res_block
            if deploy_block:
                svc["deploy"] = deploy_block

            services[svc_key] = svc

        doc_out: dict[str, Any] = {"services": services}
        if networks:
            doc_out["networks"] = dict(sorted(networks.items()))
        if volumes:
            doc_out["volumes"] = dict(sorted(volumes.items()))
        if top_secrets:
            doc_out["secrets"] = dict(sorted(top_secrets.items()))
        if top_configs:
            doc_out["configs"] = dict(sorted(top_configs.items()))

        rendered = redact_text_secrets(yaml.safe_dump(doc_out, sort_keys=False, allow_unicode=True))
        val = validate_docker_compose_artifact(rendered)
        extra_errors.extend(val["errors"])
        extra_warnings.extend(val["warnings"])

        artifacts.append(
            {
                "path": art_path,
                "filename": art_filename,
                "format": "docker_compose",
                "language": "yaml",
                "boundary_id": boundary_id,
                "boundary_label": boundary_label,
                "scope_label": eval_summary.scope.scope_label,
                "component_ids": sorted(comp_ids),
                "service_count": len(services),
                "content": rendered,
                "validation": val,
            }
        )

    return artifacts, extra_warnings, extra_errors, extra_assumptions, artifact_by_comp


def _generate_kubernetes_artifacts(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    eval_summary: EvaluationSummary,
    *,
    component_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    nodes_map = {n.id: n for n in model.components}
    outgoing_by_src: dict[str, list[Any]] = defaultdict(list)
    for rel in model.relationships:
        outgoing_by_src[rel.source].append(rel)
    extra_warnings: list[dict[str, Any]] = []
    extra_errors: list[dict[str, Any]] = []
    extra_assumptions: list[dict[str, Any]] = []
    artifact_by_comp: dict[str, str] = {}

    if not eval_summary.included_ids:
        return [], extra_warnings, extra_errors, extra_assumptions, artifact_by_comp

    fname = f"{_slug(component_id)}-k8s.yaml" if component_id else "kubernetes-manifests.yaml"
    docs: list[dict[str, Any]] = []
    emitted_namespaces: set[str] = set()
    used_names: set[str] = set()

    for cid in sorted(eval_summary.included_ids, key=lambda x: (nodes_map[x].name.lower(), x)):
        node = nodes_map[cid]
        cls = eval_summary.classifications[cid]
        assess = eval_summary.assessments[cid]
        p = node.properties or {}
        dep_spec = cls.deployment_spec
        artifact_by_comp[cid] = fname

        ns = str(dep_spec.get("kubernetes_namespace") or p.get("namespace") or "default").strip() or "default"
        ns_clean = _k8s_name(ns)
        if ns_clean != "default" and ns_clean not in emitted_namespaces:
            emitted_namespaces.add(ns_clean)
            docs.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns_clean}})

        if node.type_key == "k8s_namespace":
            if ns_clean not in emitted_namespaces:
                emitted_namespaces.add(ns_clean)
                docs.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns_clean}})
            continue

        kname = _unique_key(_k8s_name(node.name), used_names)

        if assess.kubernetes_kind == "ExternalName":
            ext_host = str(dep_spec.get("external_host") or dep_spec.get("external_endpoint"))
            docs.append(
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": kname, "namespace": ns_clean},
                    "spec": {"type": "ExternalName", "externalName": ext_host},
                }
            )
            continue

        if node.type_key == "k8s_service":
            stype = str(p.get("service_type") or "ClusterIP")
            port = _safe_int(p.get("port"), default=80, min_val=1, max_val=65535) or 80
            if stype == "Ingress":
                docs.append(
                    {
                        "apiVersion": "networking.k8s.io/v1",
                        "kind": "Ingress",
                        "metadata": {"name": kname, "namespace": ns_clean},
                        "spec": {
                            "rules": [
                                {
                                    "http": {
                                        "paths": [
                                            {
                                                "path": "/",
                                                "pathType": "Prefix",
                                                "backend": {"service": {"name": kname, "port": {"number": port}}},
                                            }
                                        ]
                                    }
                                }
                            ]
                        },
                    }
                )
            else:
                docs.append(
                    {
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {"name": kname, "namespace": ns_clean},
                        "spec": {
                            "type": stype if stype in ("ClusterIP", "NodePort", "LoadBalancer") else "ClusterIP",
                            "selector": {"app": kname},
                            "ports": [{"port": port, "targetPort": _safe_int(p.get("target_port"), default=port, min_val=1, max_val=65535) or port}],
                        },
                    }
                )
            continue

        kind = assess.kubernetes_kind or "Deployment"
        img = assess.resolved_image.reference if assess.resolved_image and assess.resolved_image.reference else None
        if not img:
            continue
        spec_cat = CONTAINER_IMAGE_REGISTRY.get(node.type_key)
        default_port = TYPE_DEFAULT_PORT.get(node.type_key, 8080)
        k8s_ports = _parse_k8s_ports(dep_spec, default_port)
        port = k8s_ports[0]
        replicas = _safe_int(p.get("replica_count"), default=1, min_val=1, max_val=1000) or 1

        container: dict[str, Any] = {
            "name": kname,
            "image": img,
            "ports": [{"containerPort": cp} for cp in k8s_ports],
        }
        k8s_entrypoint = _normalize_k8s_argv(dep_spec.get("entrypoint"))
        if k8s_entrypoint:
            container["command"] = k8s_entrypoint
        k8s_command = _normalize_k8s_argv(dep_spec.get("command"))
        if k8s_command:
            container["args"] = k8s_command
        user_env = dep_spec.get("environment") if isinstance(dep_spec.get("environment"), dict) else {}
        if user_env:
            k8s_env = _sanitize_k8s_env(user_env, kname, extra_warnings)
            if k8s_env:
                container["env"] = k8s_env

        # Only emit container resources when explicitly present in deployment_spec (no capacity-sizing bleed!)
        lim: dict[str, str] = {}
        explicit_limits = dep_spec.get("resource_limits") if isinstance(dep_spec.get("resource_limits"), dict) else {}
        cpu_norm, _ = validate_cpu_value(explicit_limits.get("cpus"))
        mem_norm, _ = validate_memory_value(explicit_limits.get("memory"), target="kubernetes")
        if cpu_norm:
            lim["cpu"] = cpu_norm
        if mem_norm:
            lim["memory"] = mem_norm
        if lim:
            container["resources"] = {"limits": lim}

        sec_ctx: dict[str, Any] = {}
        if p.get("run_as_non_root") is True:
            sec_ctx["runAsNonRoot"] = True
        if p.get("read_only_root_fs") is True or dep_spec.get("read_only") is True:
            sec_ctx["readOnlyRootFilesystem"] = True
        if sec_ctx:
            container["securityContext"] = sec_ctx

        pod_volumes: list[dict[str, Any]] = []
        vol_mounts: list[dict[str, Any]] = []
        seen_mount_paths: set[str] = set()
        if kind == "StatefulSet" and spec_cat and spec_cat.data_mount_path:
            vol_mounts.append({"name": "data", "mountPath": spec_cat.data_mount_path})
            seen_mount_paths.add(spec_cat.data_mount_path)
        if isinstance(dep_spec.get("volumes"), list):
            for vidx, v_item in enumerate(dep_spec["volumes"]):
                v_src = ""
                v_target = ""
                v_ro = False
                if isinstance(v_item, str) and ":" in v_item:
                    vparts = v_item.split(":")
                    v_src = vparts[0].strip()
                    v_target = vparts[1].strip()
                    v_ro = len(vparts) >= 3 and "ro" in vparts[2].split(",")
                elif isinstance(v_item, dict):
                    v_src = str(v_item.get("source") or v_item.get("name") or "").strip()
                    v_target = str(v_item.get("target") or v_item.get("mount_path") or "").strip()
                    v_ro = bool(v_item.get("read_only", False))
                if not v_target or v_target in seen_mount_paths:
                    continue
                seen_mount_paths.add(v_target)
                vname = _k8s_name(f"vol-{vidx}-{v_src or 'data'}")
                mount_entry: dict[str, Any] = {"name": vname, "mountPath": v_target}
                if v_ro:
                    mount_entry["readOnly"] = True
                vol_mounts.append(mount_entry)
                if v_src and not v_src.startswith(("/", ".")):
                    pod_volumes.append({"name": vname, "persistentVolumeClaim": {"claimName": _k8s_name(v_src)}})
                else:
                    pod_volumes.append({"name": vname, "emptyDir": {}})
        if vol_mounts:
            container["volumeMounts"] = vol_mounts

        pod_spec_dict: dict[str, Any] = {"containers": [container]}
        if pod_volumes:
            pod_spec_dict["volumes"] = pod_volumes

        pod_template: dict[str, Any] = {
            "metadata": {"labels": {"app": kname}},
            "spec": pod_spec_dict,
        }

        if kind == "Job":
            docs.append(
                {
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "metadata": {"name": kname, "namespace": ns_clean},
                    "spec": {
                        "template": {
                            "metadata": {"labels": {"app": kname}},
                            "spec": {"restartPolicy": "OnFailure", "containers": [container]},
                        }
                    },
                }
            )
            continue

        if kind == "CronJob":
            docs.append(
                {
                    "apiVersion": "batch/v1",
                    "kind": "CronJob",
                    "metadata": {"name": kname, "namespace": ns_clean},
                    "spec": {
                        "schedule": "0 * * * *",
                        "jobTemplate": {
                            "spec": {
                                "template": {
                                    "metadata": {"labels": {"app": kname}},
                                    "spec": {"restartPolicy": "OnFailure", "containers": [container]},
                                }
                            }
                        },
                    },
                }
            )
            continue

        wl_spec: dict[str, Any] = {
            "selector": {"matchLabels": {"app": kname}},
            "template": pod_template,
        }
        if kind != "DaemonSet":
            wl_spec["replicas"] = replicas
        if kind == "StatefulSet":
            wl_spec["serviceName"] = kname
            pvc_size = str(dep_spec.get("pvc_size") or (f"{int(round(float(p['storage_gb'])))}Gi" if isinstance(p.get("storage_gb"), (int, float)) and p["storage_gb"] > 0 else "10Gi"))
            if spec_cat and spec_cat.data_mount_path:
                wl_spec["volumeClaimTemplates"] = [
                    {
                        "metadata": {"name": "data"},
                        "spec": {
                            "accessModes": ["ReadWriteOnce"],
                            "resources": {"requests": {"storage": pvc_size}},
                        },
                    }
                ]

        docs.append(
            {
                "apiVersion": "apps/v1",
                "kind": kind,
                "metadata": {
                    "name": kname,
                    "namespace": ns_clean,
                    "labels": {"app": kname, "infratwin.category": _k8s_name(types[(node.type_key, node.type_version)].category)},
                },
                "spec": wl_spec,
            }
        )

        svc_ports = (
            [{"name": f"port-{cp}", "port": cp, "targetPort": cp} for cp in k8s_ports]
            if len(k8s_ports) > 1
            else [{"port": port, "targetPort": port}]
        )
        svc_spec: dict[str, Any] = {
            "selector": {"app": kname},
            "ports": svc_ports,
        }
        if kind == "StatefulSet":
            svc_spec["clusterIP"] = "None"
        docs.append(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": kname, "namespace": ns_clean},
                "spec": svc_spec,
            }
        )

        is_data_tier = cls.component_class in (ComponentClass.DATABASE, ComponentClass.CACHE, ComponentClass.STORAGE)
        if p.get("exposed_public") is True:
            if is_data_tier:
                extra_warnings.append(
                    {
                        "code": "DATABASE_PUBLIC_EXPOSURE",
                        "severity": "warning",
                        "component_id": cid,
                        "message": f"Komponent danych '{node.name}' ma flagę `exposed_public: true`; nie wygenerowano publicznego obiektu HTTP Ingress w Kubernetes.",
                    }
                )
            else:
                docs.append(
                    {
                        "apiVersion": "networking.k8s.io/v1",
                        "kind": "Ingress",
                        "metadata": {"name": f"{kname}-ingress", "namespace": ns_clean},
                        "spec": {
                            "rules": [
                                {
                                    "http": {
                                        "paths": [
                                            {
                                                "path": "/",
                                                "pathType": "Prefix",
                                                "backend": {"service": {"name": kname, "port": {"number": port}}},
                                            }
                                        ]
                                    }
                                }
                            ]
                        },
                    }
                )

        if str(p.get("network_zone") or "") == "data_restricted":
            docs.append(
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "NetworkPolicy",
                    "metadata": {"name": f"{kname}-restrict", "namespace": ns_clean},
                    "spec": {
                        "podSelector": {"matchLabels": {"app": kname}},
                        "policyTypes": ["Ingress"],
                        "ingress": [{"from": [{"podSelector": {}}]}],
                    },
                }
            )

    if not docs:
        return [], extra_warnings, extra_errors, extra_assumptions, artifact_by_comp

    rendered = redact_text_secrets(yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True))
    val = validate_kubernetes_artifact(rendered)
    extra_errors.extend(val["errors"])
    extra_warnings.extend(val["warnings"])
    artifacts = [
        {
            "path": fname,
            "filename": fname,
            "format": "kubernetes",
            "language": "yaml",
            "boundary_id": "kubernetes",
            "boundary_label": "Kubernetes Manifests",
            "scope_label": eval_summary.scope.scope_label,
            "component_ids": sorted(artifact_by_comp.keys()),
            "service_count": len(artifact_by_comp),
            "content": rendered,
            "validation": val,
        }
    ]
    return artifacts, extra_warnings, extra_errors, extra_assumptions, artifact_by_comp


def _generate_terraform_artifacts(
    model: Model,
    eval_summary: EvaluationSummary,
    *,
    component_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    nodes_map = {n.id: n for n in model.components}
    outgoing_by_src: dict[str, list[Any]] = defaultdict(list)
    for rel in model.relationships:
        outgoing_by_src[rel.source].append(rel)
    extra_warnings: list[dict[str, Any]] = []
    extra_errors: list[dict[str, Any]] = []
    extra_assumptions: list[dict[str, Any]] = []
    artifact_by_comp: dict[str, str] = {}

    fname = f"{_slug(component_id)}.tf" if component_id else "main.tf"
    used_providers: set[str] = set()
    used_idents: set[str] = set()
    tf_ref_by_id: dict[str, str] = {}
    ident_by_id: dict[str, str] = {}
    variables: dict[str, tuple[str, bool, str]] = {}  # var_name -> (type, sensitive, description)

    ordered_included = sorted(eval_summary.included_ids, key=lambda x: (nodes_map[x].name.lower(), x))
    for cid in ordered_included:
        assess = eval_summary.assessments[cid]
        ident = _unique_hcl_ident(_hcl_ident(nodes_map[cid].name), used_idents)
        ident_by_id[cid] = ident
        if assess.terraform_mode == "module":
            tf_ref_by_id[cid] = f"module.{ident}"
            if assess.terraform_provider and assess.terraform_provider in TERRAFORM_PROVIDER_VERSIONS:
                used_providers.add(assess.terraform_provider)
        elif assess.terraform_mode == "data" and assess.terraform_resource_type:
            safe_data_type = _hcl_ident(assess.terraform_resource_type, max_len=128)
            tf_ref_by_id[cid] = f"data.{safe_data_type}.{ident}"
            if assess.terraform_provider and assess.terraform_provider in TERRAFORM_PROVIDER_VERSIONS:
                used_providers.add(assess.terraform_provider)
        elif assess.terraform_resource_type in _EMITTED_TERRAFORM_RESOURCE_TYPES:
            if assess.terraform_resource_type == "docker_container" and not (
                assess.resolved_image and assess.resolved_image.reference
            ):
                continue
            tf_ref_by_id[cid] = f"{assess.terraform_resource_type}.{ident}"
            if assess.terraform_provider and assess.terraform_provider in TERRAFORM_PROVIDER_VERSIONS:
                used_providers.add(assess.terraform_provider)

    body_lines: list[str] = []
    for cid in ordered_included:
        if cid not in tf_ref_by_id:
            continue
        node = nodes_map[cid]
        cls = eval_summary.classifications[cid]
        assess = eval_summary.assessments[cid]
        p = node.properties or {}
        dep_spec = cls.deployment_spec
        ident = ident_by_id[cid]
        artifact_by_comp[cid] = fname

        # Module mode
        if assess.terraform_mode == "module":
            body_lines.extend(
                [
                    f'module "{ident}" {{',
                    f"  source = {_hcl_str(dep_spec.get('terraform_module_source'))}",
                    f"  name   = {_hcl_str(node.name)}",
                    "}",
                    "",
                ]
            )
            continue

        # Data source mode
        if assess.terraform_mode == "data" and assess.terraform_resource_type:
            safe_data_type = _hcl_ident(assess.terraform_resource_type, max_len=128)
            body_lines.extend(
                [
                    f'data "{safe_data_type}" "{ident}" {{',
                    f"  name = {_hcl_str(node.name)}",
                    "}",
                    "",
                ]
            )
            continue

        rtype = assess.terraform_resource_type
        if rtype == "docker_network":
            cidr = p.get("cidr")
            internal = "true" if str(p.get("network_zone") or "") == "data_restricted" else "false"
            body_lines.append(f'resource "docker_network" "{ident}" {{')
            body_lines.append(f"  name     = {_hcl_str(dep_spec.get('network_name') or node.name)}")
            body_lines.append(f"  internal = {internal}")
            if cidr:
                body_lines.extend(
                    [
                        "  ipam_config {",
                        f"    subnet = {_hcl_str(cidr)}",
                        "  }",
                    ]
                )
            body_lines.extend(["}", ""])
        elif rtype == "docker_volume":
            body_lines.extend(
                [
                    f'resource "docker_volume" "{ident}" {{',
                    f"  name = {_hcl_str(dep_spec.get('volume_name') or node.name)}",
                    "}",
                    "",
                ]
            )
        elif rtype == "docker_container" and assess.resolved_image and assess.resolved_image.reference:
            img_ident = f"{ident}_image"
            body_lines.extend(
                [
                    f'resource "docker_image" "{img_ident}" {{',
                    f"  name         = {_hcl_str(assess.resolved_image.reference)}",
                    "  keep_locally = true",
                    "}",
                    "",
                ]
            )
            body_lines.append(f'resource "docker_container" "{ident}" {{')
            body_lines.append(f"  name  = {_hcl_str(node.name)}")
            body_lines.append(f"  image = docker_image.{img_ident}.image_id")
            body_lines.append(f'  restart = {_hcl_str(dep_spec.get("restart_policy") or "unless-stopped")}')

            # Ports (supports both dict and Compose-style string entries; restricts data-tier accidental public bind)
            is_data_tier = cls.component_class in (ComponentClass.DATABASE, ComponentClass.CACHE, ComponentClass.STORAGE)
            explicit_ports = dep_spec.get("ports") if isinstance(dep_spec.get("ports"), list) else []
            if explicit_ports:
                for pe in explicit_ports:
                    if isinstance(pe, dict) and pe.get("container_port") is not None and pe.get("publish", True):
                        cport = _safe_int(pe.get("container_port"), min_val=1, max_val=65535)
                        if cport is None:
                            continue
                        hport = _safe_int(pe.get("host_port"), default=cport, min_val=1, max_val=65535)
                        hip = str(pe.get("host_ip") or "127.0.0.1")
                        body_lines.extend(
                            [
                                "  ports {",
                                f"    internal = {cport}",
                                f"    external = {hport}",
                                f"    ip       = {_hcl_str(hip)}",
                                "  }",
                            ]
                        )
                    elif isinstance(pe, str):
                        raw_p = pe.strip().split("/", 1)[0]
                        parts = raw_p.split(":")
                        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                            hip, hport_s, cport_s = parts
                        elif len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                            hip, hport_s, cport_s = "127.0.0.1" if is_data_tier else "0.0.0.0", parts[0], parts[1]  # noqa: S104
                        else:
                            continue
                        body_lines.extend(
                            [
                                "  ports {",
                                f"    internal = {int(cport_s)}",
                                f"    external = {int(hport_s)}",
                                f"    ip       = {_hcl_str(hip)}",
                                "  }",
                            ]
                        )
            elif p.get("exposed_public") is True:
                port = TYPE_DEFAULT_PORT.get(node.type_key, 8080)
                bind_ip = "127.0.0.1" if is_data_tier else "0.0.0.0"  # noqa: S104
                if is_data_tier:
                    extra_warnings.append(
                        {
                            "code": "DATABASE_PUBLIC_EXPOSURE",
                            "severity": "warning",
                            "component_id": cid,
                            "message": f"Komponent danych '{node.name}' ma flagę `exposed_public: true`; ograniczono bindowanie portu w Terraform do 127.0.0.1.",
                        }
                    )
                body_lines.extend(
                    [
                        "  ports {",
                        f"    internal = {port}",
                        f"    external = {port}",
                        f"    ip       = {_hcl_str(bind_ip)}",
                        "  }",
                    ]
                )

            # Attached docker networks
            for e in outgoing_by_src.get(cid, ()):
                if e.target in tf_ref_by_id and eval_summary.assessments[e.target].terraform_resource_type == "docker_network":
                    body_lines.extend(
                        [
                            "  networks_advanced {",
                            f"    name = {tf_ref_by_id[e.target]}.name",
                            "  }",
                        ]
                    )

            # Dependencies strictly within included TF resources
            deps_refs = sorted(
                {
                    tf_ref_by_id[e.target]
                    for e in outgoing_by_src.get(cid, ())
                    if e.target in tf_ref_by_id
                    and e.target != cid
                    and e.type_key in ("REQUIRES", "READS_WRITES", "READS_FROM", "WRITES_TO", "STARTS_AFTER")
                }
            )
            if deps_refs:
                body_lines.append(f"  depends_on = [{', '.join(deps_refs)}]")
            body_lines.extend(["}", ""])
        elif rtype == "aws_subnet":
            variables["vpc_id"] = ("string", False, "Target AWS VPC ID")
            body_lines.extend(
                [
                    f'resource "aws_subnet" "{ident}" {{',
                    "  vpc_id     = var.vpc_id",
                    f"  cidr_block = {_hcl_str(p.get('cidr'))}",
                    "  tags = {",
                    f"    Name = {_hcl_str(node.name)}",
                    "  }",
                    "}",
                    "",
                ]
            )
        elif rtype == "aws_db_instance":
            pw_var = f"{ident}_master_password"
            variables[pw_var] = ("string", True, f"Master password for {node.name} (supply via TF_VAR or secret manager)")
            storage_gb = int(round(float(p.get("storage_gb") or 50)))
            ver_str = str(p.get("version") or "")
            ver_match = re.search(r"(\d+(?:\.\d+)?)", ver_str)
            engine = (
                "mariadb"
                if node.type_key == "mariadb" or "mariadb" in ver_str.lower()
                else ("mysql" if node.type_key == "mysql" or "mysql" in ver_str.lower() else "postgres")
            )
            body_lines.append(f'resource "aws_db_instance" "{ident}" {{')
            body_lines.append(f"  identifier          = {_hcl_str(_k8s_name(node.name))}")
            body_lines.append(f"  engine              = {_hcl_str(engine)}")
            if ver_match:
                body_lines.append(f"  engine_version      = {_hcl_str(ver_match.group(1))}")
            body_lines.append('  instance_class      = "db.t4g.medium"')
            body_lines.append(f"  allocated_storage   = {max(20, storage_gb)}")
            body_lines.append('  username            = "dbadmin"')
            body_lines.append(f"  password            = var.{pw_var}")
            body_lines.append(f"  storage_encrypted   = {'true' if p.get('encryption_at_rest', True) else 'false'}")
            body_lines.append(f"  publicly_accessible = {'true' if p.get('exposed_public') else 'false'}")
            body_lines.append("  skip_final_snapshot = false")
            body_lines.extend(["}", ""])
        elif rtype == "aws_s3_bucket":
            body_lines.extend(
                [
                    f'resource "aws_s3_bucket" "{ident}" {{',
                    f"  bucket = {_hcl_str(_k8s_name(node.name))}",
                    "}",
                    "",
                ]
            )
        elif rtype == "aws_instance":
            variables["ami_id"] = ("string", False, "AMI ID for EC2 instance provisioning")
            body_lines.extend(
                [
                    f'resource "aws_instance" "{ident}" {{',
                    "  ami           = var.ami_id",
                    f'  instance_type = {_hcl_str(p.get("version") if p.get("version") and "." in str(p.get("version")) else "t3.medium")}',
                    "  tags = {",
                    f"    Name = {_hcl_str(node.name)}",
                    "  }",
                    "}",
                    "",
                ]
            )
        elif rtype == "aws_eks_cluster":
            variables["eks_role_arn"] = ("string", False, "IAM Role ARN for EKS cluster")
            variables["eks_subnet_ids"] = ("list(string)", False, "Subnet IDs for EKS cluster")
            body_lines.extend(
                [
                    f'resource "aws_eks_cluster" "{ident}" {{',
                    f"  name     = {_hcl_str(_k8s_name(node.name))}",
                    "  role_arn = var.eks_role_arn",
                    "  vpc_config {",
                    "    subnet_ids = var.eks_subnet_ids",
                    "  }",
                    "}",
                    "",
                ]
            )
        elif rtype == "proxmox_virtual_environment_vm":
            variables["proxmox_node_name"] = ("string", False, "Target Proxmox VE node name")
            body_lines.append(f'resource "proxmox_virtual_environment_vm" "{ident}" {{')
            body_lines.append(f"  name      = {_hcl_str(node.name)}")
            body_lines.append("  node_name = var.proxmox_node_name")
            if isinstance(p.get("cpu_cores"), (int, float)) and p["cpu_cores"] > 0:
                body_lines.extend(["  cpu {", f"    cores = {int(round(float(p['cpu_cores'])))}", "  }"])
            if isinstance(p.get("memory_gb"), (int, float)) and p["memory_gb"] > 0:
                body_lines.extend(["  memory {", f"    dedicated = {int(round(float(p['memory_gb']) * 1024))}", "  }"])
            body_lines.extend(["}", ""])
        elif rtype == "proxmox_virtual_environment_container":
            variables["proxmox_node_name"] = ("string", False, "Target Proxmox VE node name")
            body_lines.append(f'resource "proxmox_virtual_environment_container" "{ident}" {{')
            body_lines.append("  node_name = var.proxmox_node_name")
            if isinstance(p.get("cpu_cores"), (int, float)) and p["cpu_cores"] > 0:
                body_lines.extend(["  cpu {", f"    cores = {int(round(float(p['cpu_cores'])))}", "  }"])
            if isinstance(p.get("memory_gb"), (int, float)) and p["memory_gb"] > 0:
                body_lines.extend(["  memory {", f"    dedicated = {int(round(float(p['memory_gb']) * 1024))}", "  }"])
            body_lines.extend(["}", ""])

    # Record unmanaged/skipped components safely in HCL `locals` (always passed through _hcl_str!)
    unmanaged_ids = list(eval_summary.skipped_ids)
    locals_lines: list[str] = []
    if unmanaged_ids and (ordered_included or len(eval_summary.scope.selected_ids) > 0):
        locals_lines.append("locals {")
        locals_lines.append("  infratwin_unmanaged_components = {")
        for ucid in sorted(unmanaged_ids, key=lambda x: (nodes_map[x].name.lower(), x)):
            unode = nodes_map[ucid]
            uass = eval_summary.assessments[ucid]
            locals_lines.append(f"    {_hcl_str(ucid)} = {{")
            locals_lines.append(f"      name   = {_hcl_str(unode.name)}")
            locals_lines.append(f"      type   = {_hcl_str(unode.type_key)}")
            locals_lines.append(f"      status = {_hcl_str(uass.status.value)}")
            locals_lines.append("    }")
        locals_lines.append("  }")
        locals_lines.append("}")
        locals_lines.append("")

    if not body_lines and not locals_lines:
        return [], extra_warnings, extra_errors, extra_assumptions, artifact_by_comp

    header_lines: list[str] = ["# Generated by InfraTwin Studio - Terraform HCL"]
    if used_providers:
        header_lines.append("terraform {")
        header_lines.append("  required_providers {")
        for prov in sorted(used_providers):
            src, ver = TERRAFORM_PROVIDER_VERSIONS[prov]
            header_lines.append(f'    {prov} = {{ source = "{src}", version = "{ver}" }}')
        header_lines.append("  }")
        header_lines.append("}")
        header_lines.append("")

    var_lines: list[str] = []
    for vname in sorted(variables.keys()):
        vtype, sensitive, desc = variables[vname]
        var_lines.append(f'variable "{vname}" {{')
        var_lines.append(f"  type        = {vtype}")
        var_lines.append(f"  description = {_hcl_str(desc)}")
        if sensitive:
            var_lines.append("  sensitive   = true")
        var_lines.append("}")
        var_lines.append("")

    rendered = redact_text_secrets("\n".join([*header_lines, *var_lines, *body_lines, *locals_lines]))
    val = validate_terraform_artifact(rendered)
    extra_errors.extend(val["errors"])
    extra_warnings.extend(val["warnings"])

    artifacts = [
        {
            "path": fname,
            "filename": fname,
            "format": "terraform",
            "language": "hcl",
            "boundary_id": "terraform",
            "boundary_label": "Terraform HCL Module",
            "scope_label": eval_summary.scope.scope_label,
            "component_ids": sorted(artifact_by_comp.keys()),
            "service_count": len(artifact_by_comp),
            "content": rendered,
            "validation": val,
        }
    ]
    return artifacts, extra_warnings, extra_errors, extra_assumptions, artifact_by_comp


def _generate_component_config_artifacts(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    eval_summary: EvaluationSummary,
    *,
    component_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    nodes_map = {n.id: n for n in model.components}
    outgoing_by_src: dict[str, list[Any]] = defaultdict(list)
    for rel in model.relationships:
        outgoing_by_src[rel.source].append(rel)
    extra_warnings: list[dict[str, Any]] = []
    extra_errors: list[dict[str, Any]] = []
    extra_assumptions: list[dict[str, Any]] = []
    artifact_by_comp: dict[str, str] = {}

    if component_id:
        target_ids = [component_id] if (component_id in eval_summary.included_ids and component_id in nodes_map) else []
    else:
        target_ids = sorted(
            (cid for cid in eval_summary.included_ids if cid in nodes_map),
            key=lambda x: (nodes_map[x].name.lower(), x),
        )
    if not target_ids:
        return [], extra_warnings, extra_errors, extra_assumptions, artifact_by_comp

    artifacts: list[dict[str, Any]] = []
    used_fnames: set[str] = set()
    for target_id in target_ids:
        node = nodes_map[target_id]
        p = node.properties or {}
        bp = p.get("logical_blueprint") if isinstance(p.get("logical_blueprint"), dict) else {}
        rstack = p.get("runtime_stack") if isinstance(p.get("runtime_stack"), list) else []
        bp_nodes = bp.get("nodes") if isinstance(bp.get("nodes"), list) else []
        bp_wires = bp.get("wires") if isinstance(bp.get("wires"), list) else []
        bp_groups = bp.get("groups") if isinstance(bp.get("groups"), list) else ["default"]

        if node.type_key in ("rabbitmq", "queue_basic"):
            definitions = export_rabbitmq_topology(model, node)
            if definitions is not None:
                content = json.dumps(definitions, indent=2, ensure_ascii=False)
                base_fname = f"{_slug(node.name)}-definitions"
                ext = ".json"
                lang = "json"
            else:
                node_by_id = {str(x.get("id")): x for x in bp_nodes if isinstance(x, dict)}
                exchanges = [
                    {
                        "name": str(x.get("label")),
                        "vhost": str(x.get("group") or "/"),
                        "type": str((x.get("config") or {}).get("exchange_type") or "topic"),
                        "durable": bool((x.get("config") or {}).get("durable", True)),
                        "auto_delete": bool((x.get("config") or {}).get("auto_delete", False)),
                    }
                    for x in bp_nodes
                    if isinstance(x, dict) and x.get("kind") in ("exchange", "dlx")
                ]
                queues = []
                for x in bp_nodes:
                    if not isinstance(x, dict) or x.get("kind") != "queue":
                        continue
                    cfg = x.get("config") if isinstance(x.get("config"), dict) else {}
                    dlx_wire = next(
                        (w for w in bp_wires if isinstance(w, dict) and w.get("source") == x.get("id") and w.get("pinType") == "dlx"),
                        None,
                    )
                    args: dict[str, Any] = {"x-queue-type": str(cfg.get("queue_type") or "quorum")}
                    max_len = _safe_int(cfg.get("max_length"), min_val=1)
                    if max_len is not None:
                        args["x-max-length"] = max_len
                    ttl_ms = _safe_int(cfg.get("ttl_ms"), min_val=1)
                    if ttl_ms is not None:
                        args["x-message-ttl"] = ttl_ms
                    if dlx_wire and str(dlx_wire.get("target")) in node_by_id:
                        args["x-dead-letter-exchange"] = str(node_by_id[str(dlx_wire["target"])].get("label"))
                    queues.append(
                        {
                            "name": str(x.get("label")),
                            "vhost": str(x.get("group") or "/"),
                            "durable": bool(cfg.get("durable", True)),
                            "arguments": args,
                        }
                    )
                bindings = []
                for w in bp_wires:
                    if not isinstance(w, dict) or w.get("pinType") == "dlx":
                        continue
                    src = node_by_id.get(str(w.get("source")))
                    dst = node_by_id.get(str(w.get("target")))
                    if src and dst and src.get("kind") in ("exchange", "dlx") and dst.get("kind") in ("queue", "exchange", "dlx"):
                        bindings.append(
                            {
                                "source": str(src.get("label")),
                                "vhost": str(src.get("group") or "/"),
                                "destination": str(dst.get("label")),
                                "destination_type": "queue" if dst.get("kind") == "queue" else "exchange",
                                "routing_key": str(w.get("label") or "#"),
                            }
                        )
                defs = {
                    "rabbit_version": str(p.get("version") or "3.13"),
                    "vhosts": [{"name": str(g)} for g in bp_groups],
                    "exchanges": exchanges,
                    "queues": queues,
                    "bindings": bindings,
                }
                content = json.dumps(defs, indent=2, ensure_ascii=False)
                base_fname = f"{_slug(node.name)}-definitions"
                ext = ".json"
                lang = "json"
        elif types[(node.type_key, node.type_version)].category == "Database" or node.type_key == "database_basic":
            lines = [
                f"-- InfraTwin Studio SQL Bootstrap for {_sanitize_comment(node.name)} "
                f"({_sanitize_comment(node.type_key)} {_sanitize_comment(p.get('version') or '')})"
            ]
            for g in bp_groups:
                lines.append(f"CREATE DATABASE {re.sub(r'[^a-zA-Z0-9_]', '_', str(g))};")
            for x in bp_nodes:
                if not isinstance(x, dict):
                    continue
                if x.get("kind") == "role":
                    cfg = x.get("config") or {}
                    opts = "SUPERUSER" if cfg.get("superuser") else "NOSUPERUSER LOGIN"
                    lines.append(f"CREATE ROLE {re.sub(r'[^a-zA-Z0-9_]', '_', str(x.get('label')))} WITH {opts};")
                elif x.get("kind") == "database":
                    rls = bool((x.get("config") or {}).get("row_level_security", True))
                    lines.append(f"-- Schema / obiekt: {_sanitize_comment(x.get('label'))} (RLS: {rls})")
            for s in rstack:
                if isinstance(s, dict) and s.get("role") == "extension" and s.get("enabled"):
                    lines.append(f"CREATE EXTENSION IF NOT EXISTS {re.sub(r'[^a-zA-Z0-9_]', '_', str(s.get('key')))};")
            content = "\n".join(lines) + "\n"
            base_fname = f"{_slug(node.name)}-init"
            ext = ".sql"
            lang = "sql"
        else:
            # HTTP Reverse Proxy (.conf) — strictly only for supported proxy components!
            lines = [
                f"# InfraTwin Studio Reverse Proxy Config - {_sanitize_comment(node.name)} "
                f"({_sanitize_comment(node.type_key)})"
            ]
            lines.append("server {")
            lines.append(f"    listen {'443 ssl http2' if p.get('tls_enabled', True) else '80'};")
            lines.append(f"    server_name {_slug(node.name).lower()}.local;")
            for x in bp_nodes:
                if isinstance(x, dict) and x.get("kind") in ("route", "fw_rule"):
                    safe_loc = re.sub(r"[\s{};\x00-\x1f\x7f]+", "", str(x.get("label") or "/")) or "/"
                    lines.append(f"    location {safe_loc} {{")
                    lines.append("        proxy_pass http://upstream_backend;")
                    lines.append("    }")
            lines.append("}")
            content = "\n".join(lines) + "\n"
            base_fname = _slug(node.name)
            ext = ".conf"
            lang = "conf"

        fname = f"{_unique_key(base_fname, used_fnames)}{ext}"
        content = redact_text_secrets(content)
        val = validate_native_config_artifact(content, fname)
        extra_errors.extend(val["errors"])
        artifact_by_comp[target_id] = fname
        artifacts.append(
            {
                "path": fname,
                "filename": fname,
                "format": "component_config",
                "language": lang,
                "boundary_id": f"component:{target_id}",
                "boundary_label": node.name,
                "scope_label": eval_summary.scope.scope_label,
                "component_ids": [target_id],
                "service_count": 1,
                "content": content,
                "validation": val,
            }
        )
    return artifacts, extra_warnings, extra_errors, extra_assumptions, artifact_by_comp


def _build_generation_report(
    eval_summary: EvaluationSummary,
    *,
    mode: str,
    status: str,
    artifacts: list[dict[str, Any]],
    artifact_by_comp: dict[str, str],
    extra_warnings: list[dict[str, Any]],
    extra_errors: list[dict[str, Any]],
    extra_assumptions: list[dict[str, Any]],
) -> dict[str, Any]:
    included_items: list[dict[str, Any]] = []
    skipped_items: list[dict[str, Any]] = []
    req_cfg_items: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = [
        {"code": "SCOPE_WARNING", "severity": "warning", "component_id": None, "message": w}
        for w in eval_summary.scope.warnings
    ]
    errors: list[dict[str, Any]] = list(extra_errors)
    assumptions: list[dict[str, Any]] = list(extra_assumptions)

    for cid in eval_summary.scope.selected_ids:
        cls = eval_summary.classifications[cid]
        assess = eval_summary.assessments[cid]
        for w in assess.warnings:
            warnings.append({"code": "COMPATIBILITY_WARNING", "severity": "warning", "component_id": cid, "message": w})
        for a in assess.assumptions:
            assumptions.append({"code": "COMPATIBILITY_ASSUMPTION", "component_id": cid, "message": a})

        if assess.included_in_compatible_only and status != "blocked":
            included_items.append(
                {
                    "id": cls.component_id,
                    "component_uid": cls.component_uid,
                    "name": cls.name,
                    "type_key": cls.type_key,
                    "component_class": cls.component_class.value,
                    "deployment_mode": cls.deployment_mode.value,
                    "runtime_environment": cls.runtime_environment,
                    "compatibility_status": assess.status.value,
                    "boundary_id": cls.deployment_boundary_id,
                    "artifact_path": artifact_by_comp.get(cid),
                    "image": assess.resolved_image.reference if assess.resolved_image else None,
                    "image_source": (
                        assess.resolved_image.source_trust.value
                        if assess.resolved_image and assess.resolved_image.source_trust
                        else None
                    ),
                    "resource_kind": assess.kubernetes_kind or assess.terraform_resource_type,
                }
            )
        else:
            entry = {
                "id": cls.component_id,
                "component_uid": cls.component_uid,
                "name": cls.name,
                "type_key": cls.type_key,
                "component_class": cls.component_class.value,
                "deployment_mode": cls.deployment_mode.value,
                "compatibility_status": assess.status.value,
                "reasons": list(assess.reasons),
                "recommended_formats": list(assess.recommended_formats),
            }
            if assess.status == CompatibilityStatus.INSUFFICIENT_CONFIGURATION:
                req_cfg_items.append(
                    {
                        **entry,
                        "missing_requirements": list(assess.missing_requirements),
                    }
                )
            if not assess.included_in_compatible_only:
                skipped_items.append(entry)

    warnings.extend(extra_warnings)

    all_syntax_ok = bool(artifacts) and all(a["validation"]["syntax_valid"] for a in artifacts)
    all_semantic_ok = bool(artifacts) and all(a["validation"]["semantic_valid"] for a in artifacts) and len(errors) == 0
    if status == "blocked":
        all_syntax_ok = False
        all_semantic_ok = False

    val_checks: list[dict[str, Any]] = []
    for a in artifacts:
        for ch in a["validation"].get("checks", []):
            val_checks.append({"artifact": a["path"], **ch})

    readiness_note = (
        "Generowanie zostało zatrzymane w trybie Strict z powodu niekompatybilnych lub nieskonfigurowanych komponentów w wybranym zakresie."
        if status == "blocked"
        else (
            "Brak kompatybilnych komponentów do wygenerowania w wybranym formacie."
            if status == "no_compatible_components"
            else (
                "Artefakty przeszły lokalną walidację składniową i semantyczną. "
                "Poprawność składni NIE oznacza gotowości produkcyjnej — wymagane są sekrety runtime, weryfikacja obrazów w rejestrze i przegląd zabezpieczeń."
                if all_semantic_ok
                else "Wygenerowane artefakty zawierają błędy walidacji wymagające usunięcia przed użyciem."
            )
        )
    )

    return redact_secrets(
        {
            "format": eval_summary.format,
            "mode": mode,
            "status": status,
            "generator_version": GENERATOR_VERSION,
            "scope": {
                "scope_type": eval_summary.scope.scope_type,
                "scope_id": eval_summary.scope.scope_id,
                "scope_label": eval_summary.scope.scope_label,
                "resolved_component_count": len(eval_summary.scope.selected_ids),
                "deployment_boundaries": [
                    {"id": bid, "component_ids": cids} for bid, cids in eval_summary.boundaries.items()
                ],
            },
            "included_components": included_items,
            "skipped_components": skipped_items,
            "requires_configuration": req_cfg_items,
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
                for d in eval_summary.external_dependencies
            ],
            "warnings": warnings,
            "errors": errors,
            "artifacts": [
                {
                    "path": a["path"],
                    "filename": a["filename"],
                    "format": a["format"],
                    "language": a["language"],
                    "boundary_id": a["boundary_id"],
                    "boundary_label": a["boundary_label"],
                    "component_ids": a["component_ids"],
                    "service_count": a["service_count"],
                    "syntax_valid": a["validation"]["syntax_valid"],
                    "semantic_valid": a["validation"]["semantic_valid"],
                }
                for a in artifacts
            ],
            "validation": {
                "syntax_valid": all_syntax_ok,
                "semantic_valid": all_semantic_ok,
                "production_ready": False,
                "readiness_note": readiness_note,
                "checks": val_checks,
            },
            "assumptions": assumptions,
            "compatibility_matrix": eval_summary.matrix,
        }
    )


def evaluate_iac(db: Session, req: IacEvaluateRequest) -> dict[str, Any]:
    """Deterministically evaluate model compatibility without modifying the model."""
    types = validate_model(db, req.model)
    summary = evaluate_model_compatibility(
        req.model,
        types,
        fmt=req.format,
        scope_type=req.scope_type,
        scope_id=req.scope_id,
        component_id=req.component_id,
        component_ids=req.component_ids,
        project_id=req.project_id,
        db=db,
    )
    return redact_secrets(serialize_evaluation(summary))


def export_iac(db: Session, req: IacExportRequest) -> dict[str, Any]:
    """Generate validated IaC artifact(s) + structured generation report without mutating the source model."""
    types = validate_model(db, req.model)
    eval_summary = evaluate_model_compatibility(
        req.model,
        types,
        fmt=req.format,
        scope_type=req.scope_type,
        scope_id=req.scope_id,
        component_id=req.component_id,
        component_ids=req.component_ids,
        project_id=req.project_id,
        db=db,
    )

    default_fname = {
        "docker_compose": f"{_slug(req.component_id)}-compose.yml" if req.component_id else "docker-compose.yml",
        "kubernetes": f"{_slug(req.component_id)}-k8s.yaml" if req.component_id else "kubernetes-manifests.yaml",
        "terraform": f"{_slug(req.component_id)}.tf" if req.component_id else "main.tf",
        "component_config": f"{_slug(req.component_id)}-config.txt" if req.component_id else "config.txt",
    }.get(req.format)
    if default_fname is None:
        raise InvalidModel(f"Nieobsługiwany format eksportu IaC: {req.format}")
    default_lang = {"docker_compose": "yaml", "kubernetes": "yaml", "terraform": "hcl", "component_config": "yaml"}[req.format]

    # Strict mode enforcement: halt generation if any non-explicitly-external component in scope is unsupported/unconfigured or cyclic
    strict_errors: list[dict[str, Any]] = []
    if req.mode == "strict":
        for cid in eval_summary.scope.selected_ids:
            assess = eval_summary.assessments[cid]
            cls = eval_summary.classifications[cid]
            if assess.included_in_compatible_only:
                continue
            if cls.deployment_mode == DeploymentMode.EXTERNAL_SERVICE and cls.deployment_mode_explicit:
                continue
            if assess.terraform_mode == "external":
                continue
            reason_txt = " ".join(assess.reasons) or f"Komponent ma status {assess.status.value}."
            strict_errors.append(
                {
                    "code": f"STRICT_{assess.status.value}",
                    "severity": "error",
                    "component_id": cid,
                    "message": f"[Strict] Komponent '{cls.name}' ({cls.type_key}) blokuje generowanie {req.format}: {reason_txt}",
                }
            )
        for cyc in eval_summary.startup_cycles:
            strict_errors.append(
                {
                    "code": "CYCLIC_STARTUP_DEPENDENCY",
                    "severity": "error",
                    "component_id": cyc[0],
                    "message": f"[Strict] Wykryto cykliczną zależność uruchomieniową: {' -> '.join(cyc)}.",
                }
            )
        if not eval_summary.included_ids and not strict_errors:
            strict_errors.append(
                {
                    "code": "STRICT_EMPTY_SCOPE",
                    "severity": "error",
                    "component_id": None,
                    "message": f"[Strict] Brak kompatybilnych komponentów w wybranym zakresie dla formatu '{req.format}'.",
                }
            )

        if strict_errors:
            report = _build_generation_report(
                eval_summary,
                mode=req.mode,
                status="blocked",
                artifacts=[],
                artifact_by_comp={},
                extra_warnings=[],
                extra_errors=strict_errors,
                extra_assumptions=[],
            )
            return {
                "format": req.format,
                "mode": req.mode,
                "status": "blocked",
                "filename": default_fname,
                "language": default_lang,
                "code": "",
                "artifacts": [],
                "report": report,
            }

    # Format-specific artifact generation
    if req.format == "docker_compose":
        artifacts, extra_w, extra_e, extra_a, art_by_comp = _generate_docker_compose_artifacts(
            req.model, eval_summary, component_id=req.component_id
        )
    elif req.format == "kubernetes":
        artifacts, extra_w, extra_e, extra_a, art_by_comp = _generate_kubernetes_artifacts(
            req.model, types, eval_summary, component_id=req.component_id
        )
    elif req.format == "terraform":
        artifacts, extra_w, extra_e, extra_a, art_by_comp = _generate_terraform_artifacts(
            req.model, eval_summary, component_id=req.component_id
        )
    elif req.format == "component_config":
        artifacts, extra_w, extra_e, extra_a, art_by_comp = _generate_component_config_artifacts(
            req.model, types, eval_summary, component_id=req.component_id
        )
    else:
        raise InvalidModel(f"Nieobsługiwany format eksportu IaC: {req.format}")

    # Strict mode also blocks on post-generation semantic validation errors (e.g. host port conflicts)
    if req.mode == "strict" and extra_e:
        report = _build_generation_report(
            eval_summary,
            mode=req.mode,
            status="blocked",
            artifacts=[],
            artifact_by_comp={},
            extra_warnings=extra_w,
            extra_errors=extra_e,
            extra_assumptions=extra_a,
        )
        return {
            "format": req.format,
            "mode": req.mode,
            "status": "blocked",
            "filename": default_fname,
            "language": default_lang,
            "code": "",
            "artifacts": [],
            "report": report,
        }

    if not artifacts:
        status = "no_compatible_components"
        code = ""
        fname = default_fname
        lang = default_lang
    else:
        has_skipped = len(eval_summary.skipped_ids) > 0
        status = "partial" if has_skipped else "generated"
        primary = artifacts[0]
        code = primary["content"]
        fname = primary["filename"]
        lang = primary["language"]

    report = _build_generation_report(
        eval_summary,
        mode=req.mode,
        status=status,
        artifacts=artifacts,
        artifact_by_comp=art_by_comp,
        extra_warnings=extra_w,
        extra_errors=extra_e,
        extra_assumptions=extra_a,
    )
    return {
        "format": req.format,
        "mode": req.mode,
        "status": status,
        "filename": fname,
        "language": lang,
        "code": code,
        "artifacts": artifacts,
        "report": report,
    }
