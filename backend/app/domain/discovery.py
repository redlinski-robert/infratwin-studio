"""System Discovery & Non-Destructive Diff Checklist Engine.

Supports pulling or ingesting live telemetry/config from:
- Ansible Facts (`ansible -m setup` JSON) & Ansible Inventory (JSON / INI)
- RabbitMQ Management HTTP API (`/api/overview` + `/api/definitions`) or JSON dump
- Proxmox VE API (`/api2/json/cluster/resources`) or JSON export
- Kubernetes API (`/apis/apps/v1/...`, `kubectl get -o json/yaml`)
- Docker Engine API / `docker inspect` JSON
- Prometheus API (`/api/v1/status/buildinfo`, `/api/v1/targets`)
- Generic REST / JSON Health & Inventory API (Elasticsearch, Grafana, GitLab, Vault, NetBox, custom)

Guarantees non-destructive merge semantics:
- Items that already exist with identical values are marked `unchanged`.
- Missing items are proposed as `add` (default_selected=True).
- Differences against existing values are proposed as `conflict` (default_selected=False)
  so existing configuration stays intact unless the user explicitly checks the change in the checklist.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any, cast
from urllib.parse import urlsplit

import httpx
import yaml
from sqlalchemy.orm import Session

from app.core.config import APP_VERSION
from app.core.security import reject_control_chars, validate_outbound_url
from app.domain.discovery_ansible import extract_ansible_discovery
from app.domain.discovery_inventory import InventoryResource, InventoryRoute, preview_inventory, preview_inventory_routes
from app.domain.discovery_proxmox import ProxmoxDiscovery, extract_proxmox_discovery, proxmox_inventory_url
from app.domain.iac import parse_rabbitmq_definitions_to_blueprint, parse_rabbitmq_definitions_to_children
from app.domain.rabbitmq_topology import has_rabbitmq_topology, normalize_rabbitmq_topology
from app.domain.schemas import DiscoveryInput, DiscoveryProbeRequest
from app.domain.validation import InvalidModel
from app.persistence.models import ComponentType
from sqlalchemy import select

DISCOVERY_TIMEOUT_SEC = 8.0


@dataclass
class RabbitMQRead:
    overview: dict
    definitions: dict | None
    warnings: list[str] = field(default_factory=list)


def _fmt_val(v: Any) -> str:
    if v is None or v == "":
        return "brak"
    if isinstance(v, bool):
        return "Tak" if v else "Nie"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False)[:120]
    return str(v)


def _extract_rabbitmq_data(overview: dict, definitions: dict | None) -> tuple[dict[str, Any], list[dict], str]:
    props: dict[str, Any] = {}
    stack: list[dict] = []

    ov = overview
    defs = definitions or {}
    rmq_ver = ov.get("rabbitmq_version") or defs.get("rabbit_version") or defs.get("product_version")
    if rmq_ver:
        props["version"] = str(rmq_ver)

    erl_ver = ov.get("erlang_version")
    if erl_ver:
        ev = str(erl_ver)
        stack.append(
            {
                "id": "rt-erlang",
                "key": "erlang_otp",
                "product_key": "erlang_otp",
                "name": "Erlang/OTP Runtime",
                "role": "runtime",
                "representation": "embedded",
                "relation_kind": "bundled",
                "origin": "discovered",
                "version": ev,
                "product_version": ev,
                "enabled": True,
                "patch_level": "outdated" if ev.startswith(("24.", "25.", "26.")) else "unknown",
                "cve_product": "erlang_otp",
                "port": 4369,
            }
        )

    mgmt_ver = ov.get("management_version")
    if mgmt_ver:
        mv = str(mgmt_ver)
        stack.append(
            {
                "id": "rt-mgmt",
                "key": "rabbitmq_management",
                "product_key": "rabbitmq_management",
                "name": "Management UI & HTTP API Plugin",
                "role": "plugin",
                "representation": "embedded",
                "relation_kind": "bundled",
                "origin": "discovered",
                "version": mv,
                "product_version": mv,
                "enabled": True,
                "patch_level": "outdated" if mv.startswith(("3.11", "3.12")) else "unknown",
                "cve_product": "rabbitmq_management",
                "port": 15672,
            }
        )

    # Detect listeners TLS
    listeners = ov.get("listeners")
    if isinstance(listeners, list):
        has_tls = any(isinstance(l, dict) and "ssl" in str(l.get("protocol", "")).lower() for l in listeners)
        props["tls_enabled"] = has_tls

    if isinstance(ov.get("message_stats"), dict):
        pub_det = ov["message_stats"].get("publish_details")
        if isinstance(pub_det, dict) and isinstance(pub_det.get("rate"), (int, float)):
            props["messages_per_second"] = round(float(pub_det["rate"]), 1)

    summary = f"RabbitMQ {rmq_ver}" if rmq_ver else "RabbitMQ"
    return props, stack, summary


def _extract_docker_inspect(payload_text: str) -> tuple[dict[str, Any], list[dict], dict | None, str]:
    try:
        doc = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise InvalidModel(f"Nieprawidłowy JSON (`docker inspect`): {exc}") from exc

    obj = doc[0] if isinstance(doc, list) and doc else doc
    if not isinstance(obj, dict):
        raise InvalidModel("Oczekiwano obiektu lub tablicy z `docker inspect`.")

    props: dict[str, Any] = {}
    stack: list[dict] = []
    cfg = obj.get("Config") if isinstance(obj.get("Config"), dict) else {}
    host_cfg = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), dict) else {}
    net_cfg = obj.get("NetworkSettings") if isinstance(obj.get("NetworkSettings"), dict) else {}

    img = str(cfg.get("Image") or "")
    if ":" in img:
        tag = img.rsplit(":", 1)[1]
        m = re.match(r"^v?(\d+(?:\.\d+){0,2})", tag)
        if m:
            props["version"] = m.group(1)

    mem_bytes = host_cfg.get("Memory")
    if isinstance(mem_bytes, (int, float)) and mem_bytes > 0:
        props["memory_gb"] = round(float(mem_bytes) / (1024.0 ** 3), 2)
    nano_cpus = host_cfg.get("NanoCpus")
    if isinstance(nano_cpus, (int, float)) and nano_cpus > 0:
        props["cpu_cores"] = max(1, int(round(float(nano_cpus) / 1e9)))

    ports = net_cfg.get("Ports") if isinstance(net_cfg.get("Ports"), dict) else {}
    exposed_pub = False
    for bindings in ports.values():
        if isinstance(bindings, list):
            for b in bindings:
                if isinstance(b, dict) and str(b.get("HostIp") or "0.0.0.0") not in ("127.0.0.1", "::1", "localhost"):  # noqa: S104
                    exposed_pub = True
    props["exposed_public"] = exposed_pub
    props["network_zone"] = "public_dmz" if exposed_pub else "app_internal"

    cname = str(obj.get("Name") or img or "container").lstrip("/")
    return props, stack, None, f"Docker Inspect ({cname})"


def _slug(val: str, max_len: int = 36) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.:-]+", "-", val.strip().lower()).strip("-")
    return cleaned[:max_len] or "res"


def _extract_postgresql_metadata(
    doc: Any,
    parent_id: str | None = None,
) -> tuple[dict[str, Any], list[dict], dict | None, list[dict], list[dict], str]:
    """Parse PostgreSQL catalog/inventory JSON (databases, schemas, tables, roles, grants)."""
    if not isinstance(doc, dict):
        raise InvalidModel("Oczekiwano obiektu JSON z metadanymi PostgreSQL (databases, schemas, tables, roles).")

    props: dict[str, Any] = {}
    stack: list[dict] = []
    children: list[dict] = []
    rels: list[dict] = []

    if doc.get("version"):
        props["version"] = str(doc["version"])
    if isinstance(doc.get("max_connections"), int):
        props["max_connections"] = doc["max_connections"]
    if isinstance(doc.get("ssl"), bool):
        props["tls_enabled"] = doc["ssl"]

    db_id_by_name: dict[str, str] = {}
    schema_id_by_key: dict[tuple[str, str], str] = {}
    role_id_by_name: dict[str, str] = {}

    for idx, d in enumerate(doc.get("databases") or []):
        if isinstance(d, str):
            d = {"name": d}
        if not isinstance(d, dict) or not d.get("name"):
            continue
        dname = str(d["name"])
        did = f"pg-db-{_slug(dname, 36)}"[:80]
        db_id_by_name[dname] = did
        children.append(
            {
                "id": did,
                "name": dname,
                "type_key": "pg_database",
                "type_version": 1,
                "parent_id": parent_id,
                "properties": {
                    "database_name": dname,
                    "owner": str(d.get("owner") or "postgres"),
                    "encoding": str(d.get("encoding") or "UTF8"),
                    "data_size_gb": float(d["data_size_gb"]) if isinstance(d.get("data_size_gb"), (int, float)) else 0.0,
                    "backup_enabled": bool(d.get("backup_enabled", True)),
                    "encryption_at_rest": bool(d.get("encryption_at_rest", True)),
                    **({"data_classification": d["data_classification"]} if d.get("data_classification") in ("public", "internal", "confidential", "pii_rodo", "financial_pci", "classified") else {}),
                },
                "layout": {"x": 200, "y": 60 + idx * 120},
            }
        )

    for idx, sc in enumerate(doc.get("schemas") or []):
        if not isinstance(sc, dict) or not sc.get("name"):
            continue
        sname = str(sc["name"])
        dname = str(sc.get("database") or sc.get("database_name") or (next(iter(db_id_by_name.keys()), "app_db")))
        sc_parent = db_id_by_name.get(dname) or parent_id
        sid = f"pg-sch-{_slug(dname, 20)}-{_slug(sname, 24)}"[:80]
        schema_id_by_key[(dname, sname)] = sid
        children.append(
            {
                "id": sid,
                "name": sname if sc_parent != parent_id else f"{dname}.{sname}",
                "type_key": "pg_schema",
                "type_version": 1,
                "parent_id": sc_parent,
                "properties": {
                    "database_name": dname,
                    "owner": str(sc.get("owner") or "postgres"),
                    "row_level_security": bool(sc.get("row_level_security", True)),
                    "public_create_revoked": bool(sc.get("public_create_revoked", True)),
                },
                "layout": {"x": 420, "y": 60 + idx * 110},
            }
        )

    for idx, tb in enumerate(doc.get("tables") or []):
        if not isinstance(tb, dict) or not tb.get("name"):
            continue
        tname = str(tb["name"])
        dname = str(tb.get("database") or tb.get("database_name") or (next(iter(db_id_by_name.keys()), "app_db")))
        sname = str(tb.get("schema") or tb.get("schema_name") or "public")
        tb_parent = schema_id_by_key.get((dname, sname)) or db_id_by_name.get(dname) or parent_id
        tid = f"pg-tbl-{_slug(dname, 14)}-{_slug(sname, 14)}-{_slug(tname, 24)}"[:80]
        tprops: dict[str, Any] = {
            "database_name": dname,
            "schema_name": sname,
            "row_level_security": bool(tb.get("row_level_security", False)),
            "encrypted_columns": bool(tb.get("encrypted_columns", False)),
            "partitioned": bool(tb.get("partitioned", False)),
        }
        if isinstance(tb.get("data_size_gb"), (int, float)):
            tprops["data_size_gb"] = float(tb["data_size_gb"])
        if isinstance(tb.get("records_count"), int):
            tprops["records_count"] = tb["records_count"]
        if tb.get("data_classification") in ("public", "internal", "confidential", "pii_rodo", "financial_pci", "classified"):
            tprops["data_classification"] = tb["data_classification"]
        children.append(
            {
                "id": tid,
                "name": tname if tb_parent != parent_id else f"{dname}.{sname}.{tname}",
                "type_key": "pg_table",
                "type_version": 1,
                "parent_id": tb_parent,
                "properties": tprops,
                "layout": {"x": 660, "y": 60 + idx * 105},
            }
        )

    for idx, rl in enumerate(doc.get("roles") or []):
        if not isinstance(rl, dict) or not rl.get("name"):
            continue
        rname = str(rl["name"])
        dname = str(rl.get("database") or rl.get("database_name") or (next(iter(db_id_by_name.keys()), "app_db")))
        rid = f"pg-role-{_slug(rname, 36)}"[:80]
        role_id_by_name[rname] = rid
        children.append(
            {
                "id": rid,
                "name": rname,
                "type_key": "pg_role",
                "type_version": 1,
                "parent_id": parent_id,
                "properties": {
                    "database_name": dname,
                    "superuser": bool(rl.get("superuser", False)),
                    "can_login": bool(rl.get("can_login", True)),
                    "read_only": bool(rl.get("read_only", False)),
                    "ssl_only": bool(rl.get("ssl_only", True)),
                },
                "layout": {"x": 80, "y": 60 + idx * 105},
            }
        )
        if dname in db_id_by_name:
            rels.append(
                {
                    "id": f"rel-pg-role-{idx + 1}",
                    "source": rid,
                    "target": db_id_by_name[dname],
                    "type_key": "AUTHENTICATES_VIA",
                    "properties": {"description": f"Dostęp roli {rname} do bazy {dname}"},
                }
            )

    summary = f"PostgreSQL Catalog Metadata ({len(db_id_by_name)} baz, {len(role_id_by_name)} ról, {len(children)} zasobów)"
    return props, stack, None, children, rels, summary


def _extract_artifactory_data(
    version_doc: Any,
    repos_doc: Any,
    parent_id: str | None = None,
) -> tuple[dict[str, Any], list[dict], dict | None, list[dict], list[dict], str]:
    """Parse JFrog Artifactory `/api/system/version` & `/api/repositories` into child repo resources."""
    props: dict[str, Any] = {}
    stack: list[dict] = []
    children: list[dict] = []
    rels: list[dict] = []

    if isinstance(version_doc, dict) and version_doc.get("version"):
        props["version"] = str(version_doc["version"])

    raw_repos = repos_doc
    if isinstance(repos_doc, dict) and isinstance(repos_doc.get("repositories"), list):
        if repos_doc.get("version") and "version" not in props:
            props["version"] = str(repos_doc["version"])
        raw_repos = repos_doc["repositories"]
    if not isinstance(raw_repos, list):
        raise InvalidModel("Oczekiwano listy repozytoriów Artifactory (np. z `/api/repositories` lub klucza `repositories`).")

    repo_id_by_key: dict[str, str] = {}
    virtual_members: list[tuple[str, list[str]]] = []

    for idx, r in enumerate(raw_repos):
        if not isinstance(r, dict) or not (r.get("key") or r.get("name")):
            continue
        rkey = str(r.get("key") or r.get("name"))
        rtype = str(r.get("type") or r.get("rclass") or "LOCAL").upper()
        pkg = str(r.get("packageType") or r.get("package_type") or "generic").lower()
        if pkg not in ("docker", "maven", "npm", "pypi", "helm", "nuget", "generic"):
            pkg = "generic"

        if rtype == "REMOTE":
            tkey = "artifactory_repo_remote"
            rprops: dict[str, Any] = {
                "package_type": pkg,
                "upstream_url": str(r.get("url") or r.get("upstream_url") or ""),
                "verify_tls": bool(r.get("verify_tls", True)),
                "xray_scan_enabled": bool(r.get("xrayIndex", r.get("xray_scan_enabled", True))),
                "anonymous_access": bool(r.get("anonymous_access", False)),
                "description": str(r.get("description") or f"Zdalne repozytorium proxy ({pkg})"),
            }
            pos_x = 560
        elif rtype == "VIRTUAL":
            tkey = "artifactory_repo_virtual"
            rprops = {
                "package_type": pkg,
                "default_deployment_repo": str(r.get("defaultDeploymentRepo") or r.get("default_deployment_repo") or ""),
                "anonymous_access": bool(r.get("anonymous_access", False)),
                "description": str(r.get("description") or f"Wirtualne repozytorium agregujące ({pkg})"),
            }
            pos_x = 120
        else:
            tkey = "artifactory_repo_local"
            rprops = {
                "package_type": pkg,
                "xray_scan_enabled": bool(r.get("xrayIndex", r.get("xray_scan_enabled", True))),
                "immutable_releases": bool(r.get("immutable_releases", True)),
                "anonymous_access": bool(r.get("anonymous_access", False)),
                "description": str(r.get("description") or f"Lokalne repozytorium artefaktów ({pkg})"),
            }
            if isinstance(r.get("storage_gb"), (int, float)):
                rprops["storage_gb"] = float(r["storage_gb"])
            pos_x = 340

        cid = f"art-repo-{_slug(rkey, 42)}"[:80]
        repo_id_by_key[rkey] = cid
        children.append(
            {
                "id": cid,
                "name": rkey,
                "type_key": tkey,
                "type_version": 1,
                "parent_id": parent_id,
                "properties": rprops,
                "layout": {"x": pos_x, "y": 60 + idx * 105},
            }
        )
        if rtype == "VIRTUAL" and isinstance(r.get("repositories"), list):
            virtual_members.append((cid, [str(x) for x in r["repositories"]]))

    rel_idx = 0
    for vcid, members in virtual_members:
        for mkey in members:
            tgt = repo_id_by_key.get(mkey)
            if tgt and tgt != vcid:
                rel_idx += 1
                rels.append(
                    {
                        "id": f"rel-art-v-{rel_idx}",
                        "source": vcid,
                        "target": tgt,
                        "type_key": "ROUTES_TO",
                        "properties": {"description": f"Agregacja repozytorium wirtualnego → {mkey}"},
                    }
                )

    summary = f"Artifactory API ({len(children)} repozytoriów, {len(rels)} powiązań)"
    return props, stack, None, children, rels, summary


def _extract_kubernetes_children(
    docs: list[dict],
    parent_id: str | None = None,
) -> tuple[list[dict], list[dict]]:
    """Extract first-class K8s child components & relationships from one or more K8s manifests."""
    children: list[dict] = []
    rels: list[dict] = []
    ns_ids: dict[str, str] = {}
    wl_ids: dict[tuple[str, str], str] = {}
    svc_ids: dict[tuple[str, str], str] = {}
    svc_selectors: list[tuple[str, str, str, int | None]] = []
    ing_targets: list[tuple[str, str, str, int | None]] = []
    netpol_ns = {
        str((d.get("metadata") or {}).get("namespace") or "default")
        for d in docs
        if d.get("kind") == "NetworkPolicy"
    }

    def ensure_ns(ns: str) -> str:
        if ns in ns_ids:
            return ns_ids[ns]
        nid = f"k8s-ns-{_slug(ns, 36)}"[:80]
        ns_ids[ns] = nid
        children.append(
            {
                "id": nid,
                "name": ns,
                "type_key": "k8s_namespace",
                "type_version": 1,
                "parent_id": parent_id,
                "properties": {"namespace": ns, "network_policy_enabled": ns in netpol_ns},
                "layout": {"x": 80, "y": 50 + len(ns_ids) * 120},
            }
        )
        return nid

    for idx, d in enumerate(docs):
        kind = str(d.get("kind") or "")
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        spec = d.get("spec") if isinstance(d.get("spec"), dict) else {}
        ns = str(meta.get("namespace") or "default")
        name = str(meta.get("name") or f"obj-{idx + 1}")

        if kind == "Namespace":
            ensure_ns(name)
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob", "Pod"):
            ns_parent = ensure_ns(ns)
            pod_spec = spec if kind == "Pod" else (
                spec.get("template", {}).get("spec", {})
                if isinstance(spec.get("template"), dict) and isinstance(spec["template"].get("spec"), dict)
                else {}
            )
            containers = pod_spec.get("containers") if isinstance(pod_spec.get("containers"), list) else []
            c0 = containers[0] if containers and isinstance(containers[0], dict) else {}
            img = str(c0.get("image") or "")
            ver = ""
            if ":" in img:
                m = re.match(r"^v?(\d+(?:\.\d+){0,2})", img.rsplit(":", 1)[1])
                if m:
                    ver = m.group(1)
            sec = c0.get("securityContext") if isinstance(c0.get("securityContext"), dict) else {}
            cid = f"k8s-{_slug(ns, 16)}-{_slug(name, 36)}"[:80]
            wl_ids[(ns, name)] = cid
            tkey = "k8s_pod" if kind == "Pod" else "k8s_deployment"
            cprops: dict[str, Any] = {
                "namespace": ns,
                "image": img,
                "version": ver or "latest",
                "run_as_non_root": bool(sec.get("runAsNonRoot", True)),
                "privileged": bool(sec.get("privileged", False)),
            }
            if tkey == "k8s_deployment":
                cprops["workload_kind"] = kind
                cprops["replica_count"] = int(spec.get("replicas") or 1)
                cprops["read_only_root_fs"] = bool(sec.get("readOnlyRootFilesystem", False))
            else:
                cprops["host_network"] = bool(pod_spec.get("hostNetwork", False))
            children.append(
                {
                    "id": cid,
                    "name": name,
                    "type_key": tkey,
                    "type_version": 1,
                    "parent_id": ns_parent,
                    "properties": cprops,
                    "layout": {"x": 520, "y": 50 + idx * 110},
                }
            )
        elif kind in ("Service", "Ingress"):
            ns_parent = ensure_ns(ns)
            cid = f"k8s-svc-{_slug(ns, 16)}-{_slug(name, 34)}"[:80]
            svc_ids[(ns, name)] = cid
            if kind == "Ingress":
                rules = spec.get("rules") if isinstance(spec.get("rules"), list) else []
                for r in rules:
                    http = r.get("http") if isinstance(r, dict) and isinstance(r.get("http"), dict) else {}
                    for path in http.get("paths") or []:
                        b = path.get("backend") if isinstance(path, dict) else {}
                        sv = b.get("service") if isinstance(b, dict) else {}
                        sn = sv.get("name") if isinstance(sv, dict) else b.get("serviceName")
                        if sn:
                            ing_targets.append((cid, ns, str(sn), None))
                sprops = {
                    "namespace": ns,
                    "service_type": "Ingress",
                    "port": 443 if spec.get("tls") else 80,
                    "exposed_public": True,
                    "tls_enabled": bool(spec.get("tls")),
                }
            else:
                stype = str(spec.get("type") or "ClusterIP")
                if stype not in ("ClusterIP", "NodePort", "LoadBalancer", "Ingress"):
                    stype = "ClusterIP"
                ports = spec.get("ports") if isinstance(spec.get("ports"), list) else []
                p0 = ports[0] if ports and isinstance(ports[0], dict) else {}
                pnum = p0.get("port") if isinstance(p0.get("port"), int) else 80
                sel = spec.get("selector") if isinstance(spec.get("selector"), dict) else {}
                app_lbl = str(sel.get("app") or sel.get("app.kubernetes.io/name") or name)
                svc_selectors.append((cid, ns, app_lbl, pnum))
                sprops = {
                    "namespace": ns,
                    "service_type": stype,
                    "port": pnum,
                    "exposed_public": stype in ("LoadBalancer", "NodePort"),
                    "tls_enabled": pnum in (443, 8443),
                }
            children.append(
                {
                    "id": cid,
                    "name": f"{'ingress' if kind == 'Ingress' else 'svc'}/{name}",
                    "type_key": "k8s_service",
                    "type_version": 1,
                    "parent_id": ns_parent,
                    "properties": sprops,
                    "layout": {"x": 280, "y": 50 + idx * 110},
                }
            )

    seen_rel: set[tuple[str, str]] = set()
    ridx = 0
    for src, ns, tgt_name, port in [*ing_targets, *svc_selectors]:
        tgt = svc_ids.get((ns, tgt_name)) or wl_ids.get((ns, tgt_name))
        if tgt and tgt != src and (src, tgt) not in seen_rel:
            seen_rel.add((src, tgt))
            ridx += 1
            rels.append(
                {
                    "id": f"rel-k8s-{ridx}",
                    "source": src,
                    "target": tgt,
                    "type_key": "ROUTES_TO",
                    "properties": {"port": port} if port else {},
                }
            )
    return children, rels


def _extract_kubernetes_data(doc: Any) -> tuple[dict[str, Any], list[dict], dict | None, str]:
    props: dict[str, Any] = {}
    stack: list[dict] = []
    bp: dict | None = None
    if not isinstance(doc, dict):
        raise InvalidModel("Oczekiwano obiektu JSON/YAML z Kubernetes API.")

    kind = str(doc.get("kind") or "")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    ns = str(meta.get("namespace") or "default")

    if doc.get("gitVersion"):
        props["version"] = str(doc["gitVersion"]).lstrip("v")
    if isinstance(spec.get("replicas"), int):
        props["replica_count"] = spec["replicas"]

    containers = (
        spec.get("template", {}).get("spec", {}).get("containers", [])
        if isinstance(spec.get("template"), dict) and isinstance(spec["template"].get("spec"), dict)
        else []
    )
    if isinstance(containers, list) and containers and isinstance(containers[0], dict):
        c0 = containers[0]
        img = str(c0.get("image") or "")
        if ":" in img:
            m = re.match(r"^v?(\d+(?:\.\d+){0,2})", img.rsplit(":", 1)[1])
            if m:
                props["version"] = m.group(1)
        limits = c0.get("resources", {}).get("limits", {}) if isinstance(c0.get("resources"), dict) else {}
        if isinstance(limits, dict):
            cpu_s = str(limits.get("cpu") or "")
            if cpu_s.endswith("m"):
                props["cpu_cores"] = max(1, int(round(float(cpu_s[:-1]) / 1000.0)))
            elif cpu_s:
                try:
                    props["cpu_cores"] = max(1, int(round(float(cpu_s))))
                except ValueError:
                    pass
            mem_s = str(limits.get("memory") or "").lower()
            mm = re.match(r"^(\d+(?:\.\d+)?)\s*([mgt])", mem_s)
            if mm:
                val = float(mm.group(1))
                props["memory_gb"] = round(val / 1024.0 if mm.group(2) == "m" else val, 2)

        sec_ctx = c0.get("securityContext") if isinstance(c0.get("securityContext"), dict) else {}
        bp = {
            "preset": "platform",
            "groups": [ns],
            "nodes": [
                {
                    "id": f"k8s-wl-{meta.get('name', 'app')}",
                    "kind": "policy",
                    "label": f"{kind or 'Workload'}: {meta.get('name', 'app')}",
                    "group": ns,
                    "x": 280,
                    "y": 90,
                    "config": {
                        "replicas": int(spec.get("replicas") or 1),
                        "non_root": bool(sec_ctx.get("runAsNonRoot", False)),
                        "read_only_fs": bool(sec_ctx.get("readOnlyRootFilesystem", False)),
                    },
                }
            ],
            "wires": [],
            "variables": [],
        }

    return props, stack, bp, f"Kubernetes API ({kind or 'cluster'} {meta.get('name') or ''})".strip()


def _extract_generic_rest_json(doc: Any) -> tuple[dict[str, Any], list[dict], dict | None, str]:
    props: dict[str, Any] = {}
    stack: list[dict] = []
    if not isinstance(doc, dict):
        raise InvalidModel("Oczekiwano odpowiedzi w formacie obiektu JSON.")

    # Direct or nested version (Elasticsearch, Grafana, Prometheus, GitLab, Vault, etc.)
    ver = doc.get("version")
    if isinstance(ver, dict):
        if ver.get("number"):
            props["version"] = str(ver["number"])
        if ver.get("lucene_version"):
            stack.append(
                {
                    "id": "rt-lucene-api",
                    "key": "lucene_engine",
                    "product_key": "lucene_engine",
                    "name": "Apache Lucene Indexing Engine",
                    "role": "library",
                    "representation": "embedded",
                    "relation_kind": "bundled",
                    "origin": "discovered",
                    "version": str(ver["lucene_version"]),
                    "product_version": str(ver["lucene_version"]),
                    "enabled": True,
                    "patch_level": "unknown",
                }
            )
    elif isinstance(ver, str) and ver:
        props["version"] = ver
    elif isinstance(doc.get("data"), dict) and doc["data"].get("version"):
        props["version"] = str(doc["data"]["version"])
        if doc["data"].get("goVersion"):
            stack.append(
                {
                    "id": "rt-go-api",
                    "key": "go_runtime",
                    "product_key": "go_runtime",
                    "name": "Go Runtime",
                    "role": "runtime",
                    "representation": "embedded",
                    "relation_kind": "bundled",
                    "origin": "discovered",
                    "version": str(doc["data"]["goVersion"]).lstrip("go"),
                    "product_version": str(doc["data"]["goVersion"]).lstrip("go"),
                    "enabled": True,
                    "patch_level": "unknown",
                }
            )

    for num_key in ("cpu_cores", "memory_gb", "storage_gb", "replica_count", "records_count", "data_size_gb"):
        if isinstance(doc.get(num_key), (int, float)):
            props[num_key] = doc[num_key]
    for bool_key in ("tls_enabled", "exposed_public", "auth_required", "mfa_enabled", "encryption_at_rest", "backup_enabled"):
        if isinstance(doc.get(bool_key), bool):
            props[bool_key] = doc[bool_key]

    return props, stack, None, "REST / JSON API"


MAX_DISCOVERY_RESPONSE_BYTES = 5 * 1024 * 1024


def _read_bounded_json(resp: httpx.Response, url: str) -> Any:
    if len(resp.content) > MAX_DISCOVERY_RESPONSE_BYTES:
        raise InvalidModel(f"Odpowiedź z {url} przekracza bezpieczny limit 5 MB.")
    return resp.json()


def _stream_json(client: httpx.Client, url: str, headers: dict, auth) -> Any:
    with client.stream("GET", url, headers=headers, auth=auth) as response:
        response.raise_for_status()
        content = bytearray()
        for chunk in response.iter_bytes():
            content.extend(chunk)
            if len(content) > MAX_DISCOVERY_RESPONSE_BYTES:
                raise InvalidModel("Przekroczono limit 5 MB.")
    return json.loads(content)


def _read_rabbitmq_api(client: httpx.Client, url: str, headers: dict, auth) -> RabbitMQRead:
    parts = urlsplit(url)
    if parts.query or parts.fragment:
        raise InvalidModel("Podaj adres panelu RabbitMQ bez parametrów zapytania i fragmentu.")
    base = url.rstrip("/")
    for suffix in ("/api/overview", "/api/definitions", "/api"):
        if base.endswith(suffix):
            base = base.removesuffix(suffix)
            break

    warnings: list[str] = []

    def read(path: str, label: str) -> dict | None:
        endpoint = f"{base}/api/{path}"
        try:
            data = _stream_json(client, endpoint, headers, auth)
            if isinstance(data, dict):
                return data
            raise InvalidModel("Odpowiedź musi zawierać obiekt JSON.")
        except httpx.HTTPStatusError as exc:
            warnings.append(f"Nie udało się pobrać {label} RabbitMQ (HTTP {exc.response.status_code}).")
        except (httpx.HTTPError, ValueError):
            warnings.append(f"Nie udało się odczytać {label} RabbitMQ. Sprawdź adres, połączenie lub limit danych.")
        return None

    overview = read("overview", "informacji o instancji")
    definitions = read("definitions", "definicji topologii")
    if not has_rabbitmq_topology(definitions):
        if overview is None:
            raise InvalidModel(" ".join(warnings) or "RabbitMQ nie zwrócił obsługiwanych danych.")
        definitions = None
        warnings.append("Podgląd częściowy. Udało się odczytać dane instancji RabbitMQ.")
    elif overview is None:
        warnings.append("Podgląd częściowy. Udało się odczytać topologię RabbitMQ.")
    return RabbitMQRead(overview or {}, definitions, warnings)


def _fetch_live_api(connector: str, req: DiscoveryInput) -> ProxmoxDiscovery | RabbitMQRead | tuple[dict[str, Any], list[dict], dict | None, str]:
    raw_url = (req.endpoint_url or "").strip()
    if not raw_url:
        raise InvalidModel("Podaj adres URL endpointu API (np. http://host:15672).")
    try:
        url = validate_outbound_url(raw_url, field_name="endpoint_url", allow_private=True, block_internal_stack=True)
        if connector == "proxmox_api":
            url = proxmox_inventory_url(url)
        if req.username:
            reject_control_chars(req.username, "username")
        if req.password:
            reject_control_chars(req.password, "password")
        if req.bearer_token:
            reject_control_chars(req.bearer_token, "bearer_token")
    except ValueError as exc:
        raise InvalidModel(str(exc)) from exc

    headers = {"User-Agent": f"InfraTwin-Studio-Discovery/{APP_VERSION}", "Accept": "application/json"}
    auth = None
    if req.auth_type == "basic" and req.username:
        auth = (req.username, req.password or "")
    elif req.auth_type == "bearer" and req.bearer_token:
        headers["Authorization"] = f"Bearer {req.bearer_token}"
    elif req.auth_type == "api_key" and req.bearer_token:
        if connector == "proxmox_api":
            headers["Authorization"] = f"PVEAPIToken={req.bearer_token}"
        else:
            headers["X-API-Key"] = req.bearer_token
            headers["Authorization"] = req.bearer_token

    try:
        with httpx.Client(timeout=DISCOVERY_TIMEOUT_SEC, verify=req.verify_tls, follow_redirects=False) as client:
            if connector == "proxmox_api":
                return extract_proxmox_discovery(_stream_json(client, url, headers, auth))
            if connector == "rabbitmq_api":
                return _read_rabbitmq_api(client, url, headers, auth)

            if connector == "artifactory_api":
                base = url.rstrip("/")
                ver_doc = None
                try:
                    vresp = client.get(f"{base}/api/system/version", headers=headers, auth=auth)
                    if vresp.status_code == 200:
                        ver_doc = _read_bounded_json(vresp, f"{base}/api/system/version")
                except Exception:
                    ver_doc = None
                rresp = client.get(f"{base}/api/repositories", headers=headers, auth=auth)
                rresp.raise_for_status()
                repos_doc = _read_bounded_json(rresp, f"{base}/api/repositories")
                return ver_doc, repos_doc, None, "Artifactory Live API"

            resp = client.get(url, headers=headers, auth=auth)
            resp.raise_for_status()
            doc = _read_bounded_json(resp, url)
            if connector == "kubernetes_api":
                return _extract_kubernetes_data(doc)
            if connector == "docker_api":
                return _extract_docker_inspect(json.dumps(doc))
            return _extract_generic_rest_json(doc)
    except InvalidModel:
        raise
    except httpx.HTTPStatusError as exc:
        raise InvalidModel(f"Endpoint API zwrócił błąd HTTP {exc.response.status_code} ({url}). Sprawdź uprawnienia lub ścieżkę.") from exc
    except httpx.RequestError as exc:
        raise InvalidModel(f"Nie można połączyć się z {url}: {exc}") from exc
    except httpx.InvalidURL as exc:
        raise InvalidModel("Nieprawidłowy adres API.") from exc
    except ValueError as exc:
        raise InvalidModel(f"Odpowiedź z {url} nie jest poprawnym JSON: {exc}") from exc


def read_proxmox_discovery(req: DiscoveryInput) -> ProxmoxDiscovery:
    if req.mode == "live_api":
        return cast(ProxmoxDiscovery, _fetch_live_api("proxmox_api", req))
    try:
        doc = json.loads(req.payload or "")
    except json.JSONDecodeError as exc:
        raise InvalidModel(f"Nieprawidłowy JSON Proxmox: {exc}") from exc
    return extract_proxmox_discovery(doc)


def _build_non_destructive_diff(
    ctype: ComponentType,
    cur_props: dict[str, Any],
    cur_stack: list[dict],
    cur_bp: dict | None,
    disc_props: dict[str, Any],
    disc_stack: list[dict],
    disc_bp: dict | None,
    disc_children: list[dict] | None = None,
    disc_child_rels: list[dict] | None = None,
    cur_children: list[dict] | None = None,
    cur_child_rels: list[dict] | None = None,
) -> list[dict]:
    """Compute a granular checklist of changes preserving existing data by default."""
    allowed_fields = (ctype.schema or {}).get("properties", {})
    changes: list[dict] = []
    idx = 0

    def next_id(prefix: str) -> str:
        nonlocal idx
        idx += 1
        return f"{prefix}-{idx}"

    # 1. Scalar component properties
    for k, new_val in disc_props.items():
        if k not in allowed_fields or new_val is None:
            continue
        field_title = str(allowed_fields[k].get("title") or k)
        cur_val = cur_props.get(k)
        has_cur = cur_val is not None and cur_val != ""

        if has_cur and str(cur_val) == str(new_val):
            changes.append(
                {
                    "id": next_id("prop"),
                    "scope": "property",
                    "status": "unchanged",
                    "label": field_title,
                    "field_key": k,
                    "current_display": _fmt_val(cur_val),
                    "discovered_display": _fmt_val(new_val),
                    "payload": {k: new_val},
                    "default_selected": False,
                    "impact_note": "Wartość w modelu jest zgodna z systemem.",
                }
            )
        elif not has_cur:
            changes.append(
                {
                    "id": next_id("prop"),
                    "scope": "property",
                    "status": "add",
                    "label": field_title,
                    "field_key": k,
                    "current_display": "brak",
                    "discovered_display": _fmt_val(new_val),
                    "payload": {k: new_val},
                    "default_selected": True,
                    "impact_note": "Uzupełnia puste pole w komponencie (bez nadpisywania).",
                }
            )
        else:
            changes.append(
                {
                    "id": next_id("prop"),
                    "scope": "property",
                    "status": "conflict",
                    "label": field_title,
                    "field_key": k,
                    "current_display": _fmt_val(cur_val),
                    "discovered_display": _fmt_val(new_val),
                    "payload": {k: new_val},
                    "default_selected": False,
                    "impact_note": "Pole ma już wartość - domyślnie zostaje obecna; zaznacz, aby nadpisać.",
                }
            )

    # 2. Runtime stack subcomponents (matched by key)
    cur_stack_by_key = {str(s.get("key")): s for s in cur_stack if isinstance(s, dict) and s.get("key")}
    for sub in disc_stack:
        skey = str(sub.get("key") or "")
        if not skey:
            continue
        existing = cur_stack_by_key.get(skey)
        disc_desc = f"v{sub.get('version', '?')} ({sub.get('patch_level') or 'unknown'}, {'aktywny' if sub.get('enabled', True) else 'wyłączony'})"
        if not existing:
            changes.append(
                {
                    "id": next_id("stack"),
                    "scope": "runtime_stack",
                    "status": "add",
                    "label": f"Stos: {sub.get('name', skey)}",
                    "field_key": skey,
                    "current_display": "brak w stosie",
                    "discovered_display": disc_desc,
                    "payload": sub,
                    "default_selected": True,
                    "impact_note": "Dodaje wykryty silnik/plugin do stosu (może ujawnić nowe CVE).",
                }
            )
        else:
            cur_desc = f"v{existing.get('version', '?')} ({existing.get('patch_level') or 'unknown'}, {'aktywny' if existing.get('enabled', True) else 'wyłączony'})"
            same = (
                str(existing.get("version")) == str(sub.get("version"))
                and bool(existing.get("enabled", True)) == bool(sub.get("enabled", True))
            )
            changes.append(
                {
                    "id": next_id("stack"),
                    "scope": "runtime_stack",
                    "status": "unchanged" if same else "conflict",
                    "label": f"Stos: {sub.get('name', skey)}",
                    "field_key": skey,
                    "current_display": cur_desc,
                    "discovered_display": disc_desc,
                    "payload": {**existing, "version": sub.get("version"), "patch_level": sub.get("patch_level"), "enabled": sub.get("enabled", True)},
                    "default_selected": False,
                    "impact_note": "Zgodne z systemem." if same else "Różna wersja/stan w systemie - zaznacz, aby zaktualizować podkomponent.",
                }
            )

    # 3. Logical objects (groups/vhosts, nodes, wires, variables) - strictly additive / opt-in conflict
    if disc_bp and isinstance(disc_bp, dict):
        cur_groups = set((cur_bp or {}).get("groups") or [])
        for g in disc_bp.get("groups") or []:
            if g in cur_groups:
                changes.append(
                    {
                        "id": next_id("grp"),
                        "scope": "logical_group",
                        "status": "unchanged",
                        "label": f"Grupa / Vhost: {g}",
                        "field_key": str(g),
                        "current_display": str(g),
                        "discovered_display": str(g),
                        "payload": {"group": str(g)},
                        "default_selected": False,
                        "impact_note": "Grupa już istnieje.",
                    }
                )
            else:
                changes.append(
                    {
                        "id": next_id("grp"),
                        "scope": "logical_group",
                        "status": "add",
                        "label": f"Nowa grupa / Vhost: {g}",
                        "field_key": str(g),
                        "current_display": "brak",
                        "discovered_display": str(g),
                        "payload": {"group": str(g)},
                        "default_selected": True,
                        "impact_note": "Dodaje nową przestrzeń / vhost bez usuwania istniejących.",
                    }
                )

        cur_nodes = (cur_bp or {}).get("nodes") or []
        cur_node_by_sig = {
            (str(n.get("kind")), str(n.get("group")), str(n.get("label"))): n
            for n in cur_nodes
            if isinstance(n, dict)
        }
        for dn in disc_bp.get("nodes") or []:
            if not isinstance(dn, dict):
                continue
            sig = (str(dn.get("kind")), str(dn.get("group")), str(dn.get("label")))
            ex = cur_node_by_sig.get(sig)
            cfg_str = ", ".join(f"{k}={v}" for k, v in (dn.get("config") or {}).items())
            if not ex:
                changes.append(
                    {
                        "id": next_id("node"),
                        "scope": "logical_node",
                        "status": "add",
                        "label": f"Obiekt ({dn.get('kind')}): {dn.get('label')} [{dn.get('group')}]",
                        "field_key": str(dn.get("label")),
                        "current_display": "brak",
                        "discovered_display": cfg_str or str(dn.get("kind")),
                        "payload": dn,
                        "default_selected": True,
                        "impact_note": "Nowy obiekt wykryty w systemie.",
                    }
                )
            else:
                ex_cfg_str = ", ".join(f"{k}={v}" for k, v in (ex.get("config") or {}).items())
                same = (ex.get("config") or {}) == (dn.get("config") or {})
                changes.append(
                    {
                        "id": next_id("node"),
                        "scope": "logical_node",
                        "status": "unchanged" if same else "conflict",
                        "label": f"Obiekt ({dn.get('kind')}): {dn.get('label')} [{dn.get('group')}]",
                        "field_key": str(dn.get("label")),
                        "current_display": ex_cfg_str or "istnieje",
                        "discovered_display": cfg_str or str(dn.get("kind")),
                        "payload": {**ex, "config": dn.get("config") or {}},
                        "default_selected": False,
                        "impact_note": "Konfiguracja zgodna." if same else "Inne parametry obiektu w systemie - zaznacz, aby zaktualizować.",
                    }
                )

        # Wires (matched by source_label -> target_label)
        disc_node_labels = {str(n.get("id")): str(n.get("label")) for n in (disc_bp.get("nodes") or []) if isinstance(n, dict)}
        cur_node_labels = {str(n.get("id")): str(n.get("label")) for n in cur_nodes if isinstance(n, dict)}
        cur_wire_sigs = {
            (cur_node_labels.get(str(w.get("source")), str(w.get("source"))), cur_node_labels.get(str(w.get("target")), str(w.get("target"))), str(w.get("pinType")))
            for w in ((cur_bp or {}).get("wires") or [])
            if isinstance(w, dict)
        }
        for dw in disc_bp.get("wires") or []:
            if not isinstance(dw, dict):
                continue
            src_lbl = disc_node_labels.get(str(dw.get("source")), str(dw.get("source")))
            tgt_lbl = disc_node_labels.get(str(dw.get("target")), str(dw.get("target")))
            wsig = (src_lbl, tgt_lbl, str(dw.get("pinType")))
            if wsig not in cur_wire_sigs:
                changes.append(
                    {
                        "id": next_id("wire"),
                        "scope": "logical_wire",
                        "status": "add",
                        "label": f"Połączenie: {src_lbl} → {tgt_lbl}",
                        "field_key": f"{src_lbl}->{tgt_lbl}",
                        "current_display": "brak",
                        "discovered_display": f"{dw.get('pinType')} ({dw.get('label') or '#'})",
                        "payload": {**dw, "_source_label": src_lbl, "_target_label": tgt_lbl},
                        "default_selected": True,
                        "impact_note": "Dodaje wykryty binding / regułę routingu.",
                    }
                )

        # Variables
        cur_vars = {str(v.get("name")): v for v in ((cur_bp or {}).get("variables") or []) if isinstance(v, dict)}
        for dv in disc_bp.get("variables") or []:
            if not isinstance(dv, dict):
                continue
            vname = str(dv.get("name") or "")
            ex_v = cur_vars.get(vname)
            if not ex_v:
                changes.append(
                    {
                        "id": next_id("var"),
                        "scope": "logical_variable",
                        "status": "add",
                        "label": f"Zmienna: {vname}",
                        "field_key": vname,
                        "current_display": "brak",
                        "discovered_display": _fmt_val(dv.get("value")),
                        "payload": dv,
                        "default_selected": True,
                        "impact_note": "Dodaje wykrytą zmienną / politykę.",
                    }
                )
            elif ex_v.get("value") != dv.get("value"):
                changes.append(
                    {
                        "id": next_id("var"),
                        "scope": "logical_variable",
                        "status": "conflict",
                        "label": f"Zmienna: {vname}",
                        "field_key": vname,
                        "current_display": _fmt_val(ex_v.get("value")),
                        "discovered_display": _fmt_val(dv.get("value")),
                        "payload": {**ex_v, "value": dv.get("value")},
                        "default_selected": False,
                        "impact_note": "Różna wartość w systemie - zaznacz, aby zaktualizować.",
                    }
                )

    # 4. First-class hierarchical child components & internal relationships
    if disc_children:
        cur_ch_by_sig = {
            (str(c.get("type_key")), str(c.get("name"))): c
            for c in (cur_children or [])
            if isinstance(c, dict)
        }
        disc_id_to_name = {str(c.get("id")): str(c.get("name")) for c in disc_children if isinstance(c, dict)}
        for dc in disc_children:
            sig = (str(dc.get("type_key")), str(dc.get("name")))
            ex = cur_ch_by_sig.get(sig)
            d_props = dc.get("properties") or {}
            d_str = ", ".join(f"{k}={v}" for k, v in list(d_props.items())[:5]) or str(dc.get("type_key"))
            if not ex:
                changes.append(
                    {
                        "id": next_id("child"),
                        "scope": "child_component",
                        "status": "add",
                        "label": f"Zasób wewnętrzny ({dc.get('type_key')}): {dc.get('name')}",
                        "field_key": f"{dc.get('type_key')}:{dc.get('name')}",
                        "current_display": "brak w blueprincie",
                        "discovered_display": d_str,
                        "payload": dc,
                        "default_selected": True,
                        "impact_note": "Tworzy pełnoprawny zasób wewnętrzny w hierarchii blueprintu.",
                    }
                )
            else:
                ex_props = ex.get("properties") or {}
                same = all(ex_props.get(k) == v for k, v in d_props.items())
                ex_str = ", ".join(f"{k}={v}" for k, v in list(ex_props.items())[:5]) or "istnieje"
                changes.append(
                    {
                        "id": next_id("child"),
                        "scope": "child_component",
                        "status": "unchanged" if same else "conflict",
                        "label": f"Zasób wewnętrzny ({dc.get('type_key')}): {dc.get('name')}",
                        "field_key": f"{dc.get('type_key')}:{dc.get('name')}",
                        "current_display": ex_str,
                        "discovered_display": d_str,
                        "payload": {**dc, "id": ex.get("id", dc.get("id")), "properties": {**ex_props, **d_props}},
                        "default_selected": False,
                        "impact_note": "Zgodne z systemem." if same else "Różna konfiguracja zasobu wewnętrznego - zaznacz, aby zaktualizować.",
                    }
                )

        cur_rel_sigs = {
            (str(r.get("source")), str(r.get("target")), str(r.get("type_key")))
            for r in (cur_child_rels or [])
            if isinstance(r, dict)
        }
        for dr in disc_child_rels or []:
            src_name = disc_id_to_name.get(str(dr.get("source")), str(dr.get("source")))
            tgt_name = disc_id_to_name.get(str(dr.get("target")), str(dr.get("target")))
            rsig = (str(dr.get("source")), str(dr.get("target")), str(dr.get("type_key")))
            if rsig not in cur_rel_sigs:
                changes.append(
                    {
                        "id": next_id("crel"),
                        "scope": "child_relationship",
                        "status": "add",
                        "label": f"Relacja zasobów: {src_name} --[{dr.get('type_key')}]--> {tgt_name}",
                        "field_key": f"{src_name}->{tgt_name}:{dr.get('type_key')}",
                        "current_display": "brak",
                        "discovered_display": str((dr.get("properties") or {}).get("description") or dr.get("type_key")),
                        "payload": {**dr, "_source_name": src_name, "_target_name": tgt_name},
                        "default_selected": True,
                        "impact_note": "Dodaje relację między zasobami wewnętrznymi blueprintu.",
                    }
                )

    return changes


def probe_component_discovery(db: Session, req: DiscoveryProbeRequest) -> dict:
    ctype = db.get(ComponentType, (req.component_type_key, req.component_type_version))
    if not ctype:
        raise InvalidModel(f"Nieznany typ komponentu: {req.component_type_key}@{req.component_type_version}")

    available_types = {t.key: t for t in db.scalars(select(ComponentType).where(ComponentType.version == 1))}
    inventory: list[InventoryResource] = []
    inventory_routes: list[InventoryRoute] = []
    warnings: list[str] = []
    proxmox: ProxmoxDiscovery | None = None
    rabbitmq: RabbitMQRead | None = None
    disc_children: list[dict] = []
    disc_child_rels: list[dict] = []

    if req.connector == "proxmox_api":
        proxmox = read_proxmox_discovery(req)
    elif req.mode == "live_api":
        live_result = _fetch_live_api(req.connector, req)
        if isinstance(live_result, RabbitMQRead):
            rabbitmq = live_result
        elif req.connector == "artifactory_api":
            vdoc, rdoc, _, _ = live_result
            disc_props, disc_stack, disc_bp, disc_children, disc_child_rels, source_summary = _extract_artifactory_data(
                vdoc, rdoc, parent_id=req.component_id
            )
        else:
            disc_props, disc_stack, disc_bp, source_summary = live_result
    else:
        payload = (req.payload or "").strip()
        if not payload:
            raise InvalidModel("Wklej dane z systemu (np. wynik `ansible -m setup`, JSON API lub `docker inspect`).")
        if req.connector == "ansible_facts":
            disc_props, disc_stack, inventory, source_summary = extract_ansible_discovery(payload)
            disc_bp = None
        elif req.connector == "rabbitmq_api":
            try:
                doc = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise InvalidModel(f"Nieprawidłowy JSON RabbitMQ: {exc}") from exc
            if not isinstance(doc, dict):
                raise InvalidModel("Dane RabbitMQ muszą być obiektem JSON.")
            if "overview" in doc or "definitions" in doc:
                overview, definitions = doc.get("overview"), doc.get("definitions")
                if any(value is not None and not isinstance(value, dict) for value in (overview, definitions)):
                    raise InvalidModel("Pola overview i definitions muszą być obiektami JSON.")
                rabbitmq = RabbitMQRead(overview or {}, definitions)
            else:
                rabbitmq = RabbitMQRead(doc, doc)
        elif req.connector == "postgresql_metadata":
            try:
                doc = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise InvalidModel(f"Nieprawidłowy JSON PostgreSQL: {exc}") from exc
            disc_props, disc_stack, disc_bp, disc_children, disc_child_rels, source_summary = _extract_postgresql_metadata(
                doc, parent_id=req.component_id
            )
        elif req.connector == "artifactory_api":
            try:
                doc = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise InvalidModel(f"Nieprawidłowy JSON Artifactory: {exc}") from exc
            disc_props, disc_stack, disc_bp, disc_children, disc_child_rels, source_summary = _extract_artifactory_data(
                doc if isinstance(doc, dict) else None, doc, parent_id=req.component_id
            )
        elif req.connector == "docker_api":
            disc_props, disc_stack, disc_bp, source_summary = _extract_docker_inspect(payload)
        elif req.connector == "kubernetes_api":
            try:
                raw_docs = [d for d in yaml.safe_load_all(payload) if isinstance(d, dict)]
            except yaml.YAMLError as exc:
                raise InvalidModel(f"Nieprawidłowy YAML/JSON Kubernetes: {exc}") from exc
            docs: list[dict] = []
            for rd in raw_docs:
                if rd.get("kind") == "List" and isinstance(rd.get("items"), list):
                    docs.extend(it for it in rd["items"] if isinstance(it, dict))
                else:
                    docs.append(rd)
            if not docs:
                raise InvalidModel("Oczekiwano obiektu lub listy manifestów Kubernetes JSON/YAML.")
            disc_props, disc_stack, disc_bp, source_summary = _extract_kubernetes_data(docs[0])
            disc_children, disc_child_rels = _extract_kubernetes_children(docs, parent_id=req.component_id)
            if len(docs) > 1:
                source_summary = f"Kubernetes API ({len(docs)} manifestów, {len(disc_children)} zasobów)"
        else:
            try:
                doc = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise InvalidModel(f"Nieprawidłowy JSON odpowiedzi API: {exc}") from exc
            disc_props, disc_stack, disc_bp, source_summary = _extract_generic_rest_json(doc)

    if proxmox is not None:
        disc_props, disc_stack, disc_bp = proxmox.properties, proxmox.runtime_stack, None
        inventory, source_summary = proxmox.resources, proxmox.summary
        warnings.extend(proxmox.warnings)
    if rabbitmq is not None:
        disc_props, disc_stack, source_summary = _extract_rabbitmq_data(rabbitmq.overview, rabbitmq.definitions)
        disc_bp = None
        warnings.extend(rabbitmq.warnings)
        if has_rabbitmq_topology(rabbitmq.definitions):
            if req.component_id and req.component_type_key == "rabbitmq":
                topology = normalize_rabbitmq_topology(rabbitmq.definitions)
                inventory, inventory_routes = topology.resources, topology.routes
                warnings.extend(topology.warnings)
            else:
                # Retain the logical preview for older callers without a concrete RabbitMQ instance.
                serialized = json.dumps(rabbitmq.definitions)
                disc_bp = parse_rabbitmq_definitions_to_blueprint(serialized)
                if not req.component_id:
                    disc_children, disc_child_rels = parse_rabbitmq_definitions_to_children(serialized, available_types)
    changes = _build_non_destructive_diff(
        ctype=ctype,
        cur_props=req.current_properties,
        cur_stack=req.current_runtime_stack,
        cur_bp=req.current_logical_blueprint,
        disc_props=disc_props,
        disc_stack=disc_stack,
        disc_bp=disc_bp,
        disc_children=disc_children,
        disc_child_rels=disc_child_rels,
        cur_children=req.current_children,
        cur_child_rels=req.current_child_relationships,
    )

    proxmox_link_targets = []
    if inventory:
        disc_children, resource_changes, proxmox_link_targets = preview_inventory(req, inventory, available_types)
        changes.extend(resource_changes)
        if inventory_routes:
            disc_child_rels, route_changes = preview_inventory_routes(
                inventory_routes, disc_children, resource_changes, req.current_child_relationships,
                partial=bool(warnings),
            )
            changes.extend(route_changes)

    stats = {
        "total": len(changes),
        "added": sum(1 for c in changes if c["status"] == "add"),
        "conflicts": sum(1 for c in changes if c["status"] == "conflict"),
        "unchanged": sum(1 for c in changes if c["status"] == "unchanged"),
    }
    return {
        "connector": req.connector,
        "source_summary": source_summary,
        "warnings": warnings,
        "stats": stats,
        "changes": changes,
        "discovered_children": disc_children,
        "discovered_relationships": disc_child_rels,
        "proxmox_link_targets": proxmox_link_targets,
    }
