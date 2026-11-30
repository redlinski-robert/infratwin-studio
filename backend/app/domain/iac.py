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
import uuid
from collections import defaultdict
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.discovery_inventory import preview_inventory, preview_inventory_routes
from app.domain.hierarchy import classify_and_attach_resources, is_internal_node
from app.domain.rabbitmq_topology import export_rabbitmq_topology, has_rabbitmq_topology, normalize_rabbitmq_topology
from app.domain.schemas import DiscoveryProbeRequest, IacExportRequest, IacImportRequest, Model
from app.domain.validation import InvalidModel, validate_model
from app.persistence.models import ComponentType

# Image/keyword -> InfraTwin component type_key mapping
IMAGE_TYPE_PATTERNS: list[tuple[str, str]] = [
    ("rabbitmq", "rabbitmq"),
    ("postgres", "postgresql"),
    ("postgis", "postgresql"),
    ("timescale", "postgresql"),
    ("mysql", "mysql"),
    ("mariadb", "mysql"),
    ("mssql", "mssql"),
    ("sqlserver", "mssql"),
    ("oracle", "oracle"),
    ("mongo", "mongodb"),
    ("neo4j", "neo4j"),
    ("redis", "redis"),
    ("valkey", "redis"),
    ("memcached", "redis"),
    ("kafka", "kafka"),
    ("redpanda", "kafka"),
    ("nginx", "nginx"),
    ("openresty", "nginx"),
    ("caddy", "caddy"),
    ("haproxy", "haproxy"),
    ("traefik", "load_balancer"),
    ("envoy", "load_balancer"),
    ("modsecurity", "waf"),
    ("keycloak", "keycloak"),
    ("vault", "hashicorp_vault"),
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
    ("gitlab", "gitlab"),
    ("jenkins", "jenkins"),
    ("argocd", "argocd"),
    ("harbor", "harbor"),
    ("nexus", "sonatype_nexus"),
    ("airflow", "airflow"),
    ("ollama", "vllm_inference"),
    ("vllm", "vllm_inference"),
    ("wireguard", "vpn"),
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

TYPE_DEFAULT_IMAGE: dict[str, str] = {
    "rabbitmq": "rabbitmq",
    "queue_basic": "rabbitmq",
    "postgresql": "postgres",
    "database_basic": "postgres",
    "mysql": "mysql",
    "mssql": "mcr.microsoft.com/mssql/server",
    "mongodb": "mongo",
    "neo4j": "neo4j",
    "redis": "redis",
    "cache_basic": "redis",
    "kafka": "bitnami/kafka",
    "nginx": "nginx",
    "proxy_basic": "nginx",
    "caddy": "caddy",
    "haproxy": "haproxy",
    "load_balancer": "traefik",
    "waf": "owasp/modsecurity-crs",
    "waf_basic": "owasp/modsecurity-crs",
    "keycloak": "quay.io/keycloak/keycloak",
    "iam_basic": "quay.io/keycloak/keycloak",
    "hashicorp_vault": "hashicorp/vault",
    "minio": "minio/minio",
    "object_storage": "minio/minio",
    "storage": "minio/minio",
    "prometheus": "prom/prometheus",
    "grafana": "grafana/grafana",
    "loki_logging": "grafana/loki",
    "zabbix": "zabbix/zabbix-server-pgsql",
    "wazuh": "wazuh/wazuh-manager",
    "elasticsearch": "docker.elastic.co/elasticsearch/elasticsearch",
    "clickhouse": "clickhouse/clickhouse-server",
    "gitlab": "gitlab/gitlab-ce",
    "jenkins": "jenkins/jenkins",
    "argocd": "quay.io/argoproj/argocd",
    "airflow": "apache/airflow",
    "vllm_inference": "vllm/vllm-openai",
    "fastapi": "python:3.12-slim # FastAPI",
    "backend": "node:20-alpine # Backend",
    "microservice": "python:3.12-slim # Microservice",
    "worker": "python:3.12-slim # Worker",
    "frontend": "nginx:1.27-alpine # Frontend",
    "react": "nginx:1.27-alpine # React SPA",
    "nextjs": "node:20-alpine # Next.js",
}

TYPE_DEFAULT_PORT: dict[str, int] = {
    "rabbitmq": 5672,
    "queue_basic": 5672,
    "postgresql": 5432,
    "database_basic": 5432,
    "mysql": 3306,
    "mssql": 1433,
    "mongodb": 27017,
    "neo4j": 7687,
    "redis": 6379,
    "cache_basic": 6379,
    "kafka": 9092,
    "nginx": 443,
    "caddy": 443,
    "haproxy": 443,
    "load_balancer": 443,
    "waf": 443,
    "keycloak": 8080,
    "hashicorp_vault": 8200,
    "minio": 9000,
    "prometheus": 9090,
    "grafana": 3000,
    "elasticsearch": 9200,
    "clickhouse": 8123,
    "fastapi": 8000,
    "backend": 8080,
    "microservice": 8080,
    "frontend": 80,
    "react": 80,
    "nextjs": 3000,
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
        if k in ("runtime_stack", "logical_blueprint") or k in allowed:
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

    # 1. Top-level networks -> subnet logical nodes + internal/DMZ metadata
    top_networks = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    for net_name, net_cfg in top_networks.items():
        cfg = net_cfg if isinstance(net_cfg, dict) else {}
        is_internal = bool(cfg.get("internal", False))
        net_internal_map[str(net_name)] = is_internal
        cidr = None
        ipam = cfg.get("ipam") if isinstance(cfg.get("ipam"), dict) else {}
        ipam_cfgs = ipam.get("config") if isinstance(ipam.get("config"), list) else []
        if ipam_cfgs and isinstance(ipam_cfgs[0], dict) and ipam_cfgs[0].get("subnet"):
            cidr = str(ipam_cfgs[0]["subnet"])

        if include_networks and "subnet" in available_types:
            nid = f"net-{_slug(str(net_name))}"
            net_id_map[str(net_name)] = nid
            net_props = _filter_props_for_type(
                available_types["subnet"],
                {
                    "cidr": cidr or ("10.20.0.0/24" if is_internal else "172.20.0.0/24"),
                    "network_zone": "data_restricted" if is_internal else "app_internal",
                    "description": f"Sieć Docker Compose `{net_name}`" + (" (internal: true)" if is_internal else ""),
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

    # 2. Top-level named volumes -> Storage provider nodes
    top_volumes = doc.get("volumes") if isinstance(doc.get("volumes"), dict) else {}
    for vol_name in top_volumes.keys():
        if "storage" in available_types:
            vid = f"vol-{_slug(str(vol_name))}"
            vol_id_map[str(vol_name)] = vid
            vol_props = _filter_props_for_type(
                available_types["storage"],
                {
                    "storage_gb": 100,
                    "description": f"Wolumen Docker Compose `{vol_name}`",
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

        # Ports & public exposure detection
        ports_raw = cfg.get("ports") if isinstance(cfg.get("ports"), list) else []
        exposed_public = False
        tls_enabled = False
        first_container_port: int | None = None
        for p_entry in ports_raw:
            if isinstance(p_entry, (int, str)):
                ps = str(p_entry).split("/")[0]
                parts = ps.split(":")
                if len(parts) == 3:
                    host_ip, _pub, cont = parts
                    if host_ip not in ("127.0.0.1", "localhost", "::1"):
                        exposed_public = True
                    cport = int(cont) if cont.isdigit() else None
                elif len(parts) == 2:
                    exposed_public = True
                    cport = int(parts[1]) if parts[1].isdigit() else None
                else:
                    exposed_public = True
                    cport = int(parts[0]) if parts[0].isdigit() else None
                if cport and first_container_port is None:
                    first_container_port = cport
                if cport in (443, 8443, 5671, 6380, 993):
                    tls_enabled = True
            elif isinstance(p_entry, dict):
                host_ip = str(p_entry.get("host_ip") or "0.0.0.0")  # noqa: S104
                if host_ip not in ("127.0.0.1", "localhost", "::1"):
                    exposed_public = True
                tgt = p_entry.get("target")
                if isinstance(tgt, int):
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

        # Deploy limits & replicas
        deploy = cfg.get("deploy") if isinstance(cfg.get("deploy"), dict) else {}
        resources = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
        limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
        cpu_cores = _parse_cpu(limits.get("cpus") or cfg.get("cpus")) or 2
        memory_gb = _parse_mem_gb(limits.get("memory") or cfg.get("mem_limit")) or 2
        replicas = int(deploy.get("replicas") or 1)

        raw_props: dict[str, Any] = {
            "version": ver or "latest",
            "cpu_cores": cpu_cores,
            "memory_gb": memory_gb,
            "replica_count": replicas,
            "exposed_public": exposed_public,
            "tls_enabled": tls_enabled,
            "auth_required": auth_required if auth_required else None,
            "network_zone": zone,
            "description": f"Zaimportowano z Docker Compose (image: {image or 'build'})",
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

    # Pass 3: Workloads (Deployment, StatefulSet, DaemonSet, CronJob, Pod) -> k8s_deployment / k8s_pod
    wl_idx = 0
    for d in docs:
        kind = str(d.get("kind"))
        if kind not in ("Deployment", "StatefulSet", "DaemonSet", "CronJob", "Pod"):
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

        raw_props: dict[str, Any] = {
            "version": ver or "latest",
            "namespace": ns,
            "image": image,
            "cve_product": _inferred_key if _inferred_key != "microservice" else None,
            "cpu_cores": _parse_cpu(limits.get("cpu")) or 1,
            "memory_gb": _parse_mem_gb(limits.get("memory")) or 1,
            "replica_count": replicas,
            "workload_kind": kind if kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob") else "Deployment",
            "run_as_non_root": non_root,
            "read_only_root_fs": ro_fs,
            "privileged": privileged,
            "host_network": bool(pod_spec.get("hostNetwork", False)),
            "service_account": str(pod_spec.get("serviceAccountName") or "default"),
            "exposed_public": (ns, name) in exposed_workloads,
            "description": f"Kubernetes {kind} ({ns}/{name}, image: {image})",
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
        "aws_instance": "cloud_instance",
        "google_compute_instance": "cloud_instance",
        "azurerm_linux_virtual_machine": "virtual_machine",
        "aws_db_instance": "postgresql",
        "azurerm_postgresql_flexible_server": "postgresql",
        "aws_elasticache_cluster": "redis",
        "aws_lb": "load_balancer",
        "aws_alb": "load_balancer",
        "aws_wafv2_web_acl": "waf",
        "aws_s3_bucket": "object_storage",
        "aws_subnet": "subnet",
        "aws_vpc": "subnet",
        "aws_security_group": "firewall",
        "aws_mq_broker": "rabbitmq",
        "aws_msk_cluster": "kafka",
        "aws_eks_cluster": "kubernetes",
        "docker_network": "subnet",
        "docker_container": "microservice",
    }
    pattern = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
    matches = list(pattern.finditer(content))
    if not matches:
        raise InvalidModel("Nie znaleziono bloków `resource \"...\" \"...\" { ... }` w pliku Terraform HCL.")

    components: list[dict] = []
    relationships: list[dict] = []
    warnings: list[str] = []
    ref_to_id: dict[str, str] = {}
    blocks: list[tuple[str, str, str, str]] = []

    for idx, m in enumerate(matches):
        res_type, res_name = m.group(1), m.group(2)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(content)
        body = content[start:end]
        cid = f"tf-{_slug(res_name)}"
        ref_to_id[f"{res_type}.{res_name}"] = cid
        blocks.append((cid, res_type, res_name, body))

    for cid, res_type, res_name, body in blocks:
        tkey = tf_map.get(res_type, "microservice")
        if res_type == "aws_db_instance":
            eng_m = re.search(r'engine\s*=\s*"([^"]+)"', body)
            if eng_m:
                eng = eng_m.group(1).lower()
                if "mysql" in eng or "mariadb" in eng:
                    tkey = "mysql"
                elif "oracle" in eng:
                    tkey = "oracle"
                elif "sqlserver" in eng:
                    tkey = "mssql"
        elif res_type == "docker_container":
            img_m = re.search(r'image\s*=\s*"([^"]+)"', body)
            if img_m:
                tkey, _, _ = _parse_image(img_m.group(1), res_name, available_types)

        if tkey not in available_types:
            tkey = "microservice"
        ctype = available_types[tkey]

        ver_m = re.search(r'engine_version\s*=\s*"([^"]+)"', body)
        cidr_m = re.search(r'cidr_block\s*=\s*"([^"]+)"', body)
        pub = bool(re.search(r'publicly_accessible\s*=\s*true|0\.0\.0\.0/0', body))
        enc = bool(re.search(r'storage_encrypted\s*=\s*true|encrypted\s*=\s*true', body))

        components.append(
            {
                "id": cid,
                "name": f"{res_name}",
                "type_key": tkey,
                "type_version": 1,
                "properties": _filter_props_for_type(
                    ctype,
                    {
                        "version": ver_m.group(1) if ver_m else None,
                        "cidr": cidr_m.group(1) if cidr_m else None,
                        "exposed_public": pub,
                        "encryption_at_rest": enc if enc else None,
                        "network_zone": "public_dmz" if pub else ("data_restricted" if ctype.category == "Database" else "app_internal"),
                        "description": f"Terraform resource `{res_type}.{res_name}`",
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
            if tgt_id != cid and ref in body:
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


def _export_docker_compose(model: Model, types: dict, target_id: str | None) -> str:
    nodes_map = {n.id: n for n in model.components}
    selected = [nodes_map[target_id]] if target_id and target_id in nodes_map else list(model.components)
    selected_ids = {n.id for n in selected}

    services: dict[str, Any] = {}
    networks: dict[str, Any] = {}
    volumes: dict[str, Any] = {}

    # Identify subnets & storage providers connected to selected components
    for n in model.components:
        if n.type_key == "subnet":
            net_key = _slug(n.name)
            zone = str(n.properties.get("network_zone") or "app_internal")
            net_def: dict[str, Any] = {"driver": "bridge"}
            if zone == "data_restricted":
                net_def["internal"] = True
            if n.properties.get("cidr"):
                net_def["ipam"] = {"config": [{"subnet": str(n.properties["cidr"])}]}
            networks[net_key] = net_def

    # Ensure zone networks exist if no explicit subnets
    def ensure_zone_net(zone: str) -> str:
        net_key = f"net_{zone}"
        if net_key not in networks:
            networks[net_key] = {"driver": "bridge", **({"internal": True} if zone == "data_restricted" else {})}
        return net_key

    for n in selected:
        if target_id is None and is_internal_node(n, types):
            continue
        if n.type_key in ("subnet", "business_service", "storage", "object_storage", "backup_storage"):
            continue
        p = n.properties
        svc_key = _slug(n.name).lower()
        ver = str(p.get("version") or "latest")
        base_img = TYPE_DEFAULT_IMAGE.get(n.type_key, n.type_key)
        if "#" in base_img:
            img_str = base_img.split("#")[0].strip()
        else:
            rstack = p.get("runtime_stack") if isinstance(p.get("runtime_stack"), list) else []
            has_rmq_mgmt = n.type_key == "rabbitmq" and any(
                isinstance(i, dict) and i.get("key") == "rabbitmq_management" and i.get("enabled", True)
                for i in rstack
            )
            tag = f"{ver}-management" if has_rmq_mgmt and "management" not in ver else ver
            img_str = f"{base_img}:{tag}"

        svc: dict[str, Any] = {"image": img_str, "restart": "unless-stopped"}

        # Ports
        default_port = TYPE_DEFAULT_PORT.get(n.type_key)
        ports: list[str] = []
        if default_port:
            if p.get("exposed_public") is True:
                ports.append(f"{default_port}:{default_port}")
            else:
                ports.append(f"127.0.0.1:{default_port}:{default_port}")
        if n.type_key == "rabbitmq":
            rstack = p.get("runtime_stack") if isinstance(p.get("runtime_stack"), list) else []
            if any(isinstance(i, dict) and i.get("key") == "rabbitmq_management" and i.get("enabled", True) for i in rstack):
                ports.append("127.0.0.1:15672:15672")
        if ports:
            svc["ports"] = ports

        # Environment derived from properties & logical_blueprint
        env: dict[str, str] = {}
        bp = p.get("logical_blueprint") if isinstance(p.get("logical_blueprint"), dict) else None
        if n.type_key == "rabbitmq":
            if bp and isinstance(bp.get("groups"), list) and bp["groups"]:
                env["RABBITMQ_DEFAULT_VHOST"] = str(bp["groups"][0])
            vars_map = {str(v.get("name")): v.get("value") for v in (bp.get("variables") or []) if isinstance(v, dict)} if bp else {}
            if vars_map.get("guest_user_enabled") is False:
                env["RABBITMQ_DEFAULT_USER"] = "app_admin"
                env["RABBITMQ_DEFAULT_PASS"] = "${RABBITMQ_PASS}"  # noqa: S105
        elif n.type_key == "postgresql":
            db_name = str(bp["groups"][0]) if (bp and isinstance(bp.get("groups"), list) and bp["groups"]) else "app_db"
            env["POSTGRES_DB"] = db_name
            env["POSTGRES_USER"] = "app_user"
            env["POSTGRES_PASSWORD"] = "${POSTGRES_PASSWORD}"  # noqa: S105
        if p.get("tls_enabled") is True:
            env["TLS_ENABLED"] = "true"
        if env:
            svc["environment"] = env

        # Attached networks
        attached_nets: list[str] = []
        deps: list[str] = []
        vols: list[str] = []
        for e in model.relationships:
            if e.source != n.id:
                continue
            tgt = nodes_map.get(e.target)
            if not tgt:
                continue
            if tgt.type_key == "subnet":
                attached_nets.append(_slug(tgt.name))
            elif tgt.type_key in ("storage", "backup_storage"):
                vk = _slug(tgt.name).lower()
                volumes[vk] = {}
                vols.append(f"{vk}:/var/lib/data")
            elif e.type_key in ("REQUIRES", "READS_WRITES", "READS_FROM", "WRITES_TO", "CALLS_API", "ROUTES_TO"):
                if target_id is None or tgt.id in selected_ids:
                    if tgt.type_key not in ("business_service", "subnet"):
                        deps.append(_slug(tgt.name).lower())

        if not attached_nets:
            zone = str(p.get("network_zone") or ("public_dmz" if p.get("exposed_public") else "app_internal"))
            attached_nets.append(ensure_zone_net(zone))
        svc["networks"] = sorted(set(attached_nets))
        if deps:
            svc["depends_on"] = sorted(set(deps))
        if vols:
            svc["volumes"] = sorted(set(vols))

        # Resource limits
        limits: dict[str, str] = {}
        if isinstance(p.get("cpu_cores"), (int, float)):
            limits["cpus"] = str(p["cpu_cores"])
        if isinstance(p.get("memory_gb"), (int, float)):
            limits["memory"] = f"{int(round(float(p['memory_gb']) * 1024))}M"
        deploy: dict[str, Any] = {}
        if isinstance(p.get("replica_count"), (int, float)) and int(p["replica_count"]) > 1:
            deploy["replicas"] = int(p["replica_count"])
        if limits:
            deploy["resources"] = {"limits": limits}
        if deploy:
            svc["deploy"] = deploy

        services[svc_key] = svc

    out: dict[str, Any] = {"services": services}
    if networks:
        out["networks"] = networks
    if volumes:
        out["volumes"] = volumes
    return yaml.safe_dump(out, sort_keys=False, allow_unicode=True)


def _export_kubernetes(model: Model, types: dict, target_id: str | None) -> str:
    nodes_map = {n.id: n for n in model.components}
    selected = [nodes_map[target_id]] if target_id and target_id in nodes_map else list(model.components)
    docs: list[dict] = []

    for n in selected:
        if target_id is None and is_internal_node(n, types) and n.type_key != "k8s_deployment":
            continue
        if n.type_key in ("subnet", "business_service"):
            continue
        p = n.properties
        ctype = types[(n.type_key, n.type_version)]
        kname = _slug(n.name).lower()
        ver = str(p.get("version") or "latest")
        base_img = TYPE_DEFAULT_IMAGE.get(n.type_key, n.type_key).split("#")[0].strip()
        img = f"{base_img}:{ver}" if ":" not in base_img else base_img
        port = TYPE_DEFAULT_PORT.get(n.type_key, 8080)
        replicas = int(p.get("replica_count") or 1)
        kind = "StatefulSet" if ctype.category in ("Database", "Messaging", "Storage", "Cache") else "Deployment"

        docs.append(
            {
                "apiVersion": "apps/v1",
                "kind": kind,
                "metadata": {"name": kname, "labels": {"app": kname, "infratwin.category": _slug(ctype.category).lower()}},
                "spec": {
                    "replicas": replicas,
                    "selector": {"matchLabels": {"app": kname}},
                    "template": {
                        "metadata": {"labels": {"app": kname}},
                        "spec": {
                            "containers": [
                                {
                                    "name": kname,
                                    "image": img,
                                    "ports": [{"containerPort": port}],
                                    "resources": {
                                        "limits": {
                                            "cpu": str(p.get("cpu_cores") or 2),
                                            "memory": f"{int(round(float(p.get('memory_gb') or 2) * 1024))}Mi",
                                        }
                                    },
                                }
                            ]
                        },
                    },
                },
            }
        )
        docs.append(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": kname},
                "spec": {
                    "selector": {"app": kname},
                    "ports": [{"port": port, "targetPort": port}],
                },
            }
        )
        if p.get("exposed_public") is True:
            docs.append(
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "Ingress",
                    "metadata": {"name": f"{kname}-ingress"},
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
                    "metadata": {"name": f"{kname}-restrict"},
                    "spec": {
                        "podSelector": {"matchLabels": {"app": kname}},
                        "policyTypes": ["Ingress"],
                        "ingress": [{"from": [{"podSelector": {}}]}],
                    },
                }
            )

    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True)


def _export_terraform(model: Model, types: dict, target_id: str | None) -> str:
    nodes_map = {n.id: n for n in model.components}
    selected = [nodes_map[target_id]] if target_id and target_id in nodes_map else list(model.components)
    lines: list[str] = [
        "# Generated by InfraTwin Studio — Terraform HCL",
        'terraform {',
        '  required_providers {',
        '    docker = { source = "kreuzwerker/docker", version = "~> 3.0" }',
        '  }',
        '}',
        "",
    ]
    def _hcl_str(val: Any) -> str:
        # Escape quotes, backslashes, newlines, and Terraform `${` / `%{` template interpolation!
        s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(val or "")).strip()
        s = s.replace("${", "$${").replace("%{", "%%{")
        return json.dumps(s, ensure_ascii=False)

    for n in selected:
        if target_id is None and is_internal_node(n, types):
            continue
        if n.type_key == "business_service":
            continue
        p = n.properties
        tf_name = re.sub(r"[^a-zA-Z0-9_]", "_", n.name).lower() or "node"
        if n.type_key == "subnet":
            cidr = str(p.get("cidr") or "10.20.0.0/24")
            internal = "true" if p.get("network_zone") == "data_restricted" else "false"
            lines.extend(
                [
                    f'resource "docker_network" "{tf_name}" {{',
                    f"  name     = {_hcl_str(n.name)}",
                    f"  internal = {internal}",
                    "  ipam_config {",
                    f"    subnet = {_hcl_str(cidr)}",
                    "  }",
                    "}",
                    "",
                ]
            )
            continue
        ver = str(p.get("version") or "latest")
        base_img = TYPE_DEFAULT_IMAGE.get(n.type_key, n.type_key).split("#")[0].strip()
        img = f"{base_img}:{ver}" if ":" not in base_img else base_img
        port = TYPE_DEFAULT_PORT.get(n.type_key, 8080)
        lines.extend(
            [
                f'resource "docker_container" "{tf_name}" {{',
                f"  name  = {_hcl_str(n.name)}",
                f"  image = {_hcl_str(img)}",
                "  ports {",
                f"    internal = {port}",
                f"    external = {port}",
                f'    ip       = "{"0.0.0.0" if p.get("exposed_public") else "127.0.0.1"}"',  # noqa: S104
                "  }",
                "}",
                "",
            ]
        )
    return "\n".join(lines)


def _export_component_config(model: Model, types: dict, target_id: str | None) -> tuple[str, str]:
    """Generates native component configuration (definitions.json, init.sql, nginx.conf, etc.)."""
    nodes_map = {n.id: n for n in model.components}
    node = nodes_map.get(target_id) if target_id else (model.components[0] if model.components else None)
    if not node:
        return "# Brak wybranego komponentu\n", "config.txt"

    p = node.properties
    bp = p.get("logical_blueprint") if isinstance(p.get("logical_blueprint"), dict) else {}
    rstack = p.get("runtime_stack") if isinstance(p.get("runtime_stack"), list) else []
    bp_nodes = bp.get("nodes") if isinstance(bp.get("nodes"), list) else []
    bp_wires = bp.get("wires") if isinstance(bp.get("wires"), list) else []
    bp_groups = bp.get("groups") if isinstance(bp.get("groups"), list) else ["default"]

    if node.type_key in ("rabbitmq", "queue_basic"):
        definitions = export_rabbitmq_topology(model, node)
        if definitions is not None:
            return json.dumps(definitions, indent=2, ensure_ascii=False), f"{_slug(node.name)}-definitions.json"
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
            dlx_wire = next((w for w in bp_wires if isinstance(w, dict) and w.get("source") == x.get("id") and w.get("pinType") == "dlx"), None)
            args: dict[str, Any] = {"x-queue-type": str(cfg.get("queue_type") or "quorum")}
            if cfg.get("max_length"):
                args["x-max-length"] = int(cfg["max_length"])
            if cfg.get("ttl_ms"):
                args["x-message-ttl"] = int(cfg["ttl_ms"])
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
        return json.dumps(defs, indent=2, ensure_ascii=False), f"{_slug(node.name)}-definitions.json"

    ctype = types[(node.type_key, node.type_version)]
    if ctype.category == "Database":
        lines = [f"-- InfraTwin Studio SQL Bootstrap for {node.name} ({node.type_key} {p.get('version') or ''})"]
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
                lines.append(f"-- Schema / obiekt: {x.get('label')} (RLS: {(x.get('config') or {}).get('row_level_security', True)})")
        for s in rstack:
            if isinstance(s, dict) and s.get("role") == "extension" and s.get("enabled"):
                lines.append(f"CREATE EXTENSION IF NOT EXISTS {re.sub(r'[^a-zA-Z0-9_]', '_', str(s.get('key')))};")
        return "\n".join(lines) + "\n", f"{_slug(node.name)}-init.sql"

    if ctype.category in ("Network", "Security"):
        lines = [f"# InfraTwin Studio Network/Proxy Config — {node.name} ({node.type_key})"]
        lines.append("server {")
        lines.append(f"    listen {'443 ssl http2' if p.get('tls_enabled', True) else '80'};")
        lines.append(f"    server_name {_slug(node.name).lower()}.local;")
        for x in bp_nodes:
            if isinstance(x, dict) and x.get("kind") in ("route", "fw_rule"):
                lines.append(f"    location {x.get('label')} {{")
                lines.append("        proxy_pass http://upstream_backend;")
                lines.append("    }")
        lines.append("}")
        return "\n".join(lines) + "\n", f"{_slug(node.name)}.conf"

    return yaml.safe_dump(
        {
            "component": node.name,
            "type": node.type_key,
            "version": p.get("version"),
            "runtime_stack": rstack,
            "logical_blueprint": bp,
        },
        sort_keys=False,
        allow_unicode=True,
    ), f"{_slug(node.name)}-config.yaml"


def export_iac(db: Session, req: IacExportRequest) -> dict:
    types = validate_model(db, req.model)
    target_id = req.component_id

    if req.format == "docker_compose":
        code = _export_docker_compose(req.model, types, target_id)
        fname = f"{_slug(target_id)}-compose.yml" if target_id else "docker-compose.yml"
        lang = "yaml"
    elif req.format == "kubernetes":
        code = _export_kubernetes(req.model, types, target_id)
        fname = f"{_slug(target_id)}-k8s.yaml" if target_id else "kubernetes-manifests.yaml"
        lang = "yaml"
    elif req.format == "terraform":
        code = _export_terraform(req.model, types, target_id)
        fname = f"{_slug(target_id)}.tf" if target_id else "main.tf"
        lang = "hcl"
    elif req.format == "component_config":
        code, fname = _export_component_config(req.model, types, target_id)
        lang = "json" if fname.endswith(".json") else "sql" if fname.endswith(".sql") else "yaml"
    else:
        raise InvalidModel(f"Nieobsługiwany format eksportu IaC: {req.format}")

    return {
        "format": req.format,
        "filename": fname,
        "language": lang,
        "code": code,
    }
