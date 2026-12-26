"""AI Infrastructure Architect Assistant (Local Deterministic Architect + Optional Gemini / OpenAI / Ollama LLM).

Allows users to add components, connect relationships, edit properties/versions/risks/misconfigs,
harden infrastructure, or remove elements via natural Polish/English prompts while guaranteeing
100% schema-valid InfraTwin models.
"""
from __future__ import annotations

import copy
import json
import re
import uuid
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import APP_VERSION
from app.core.security import (
    reject_control_chars,
    validate_llm_model_name,
    validate_outbound_url,
    validate_safe_http_url,
)
from app.domain.schemas import AiAssistRequest, AiResolveManualRequest, Model
from app.domain.validation import InvalidModel, validate_model
from app.persistence.models import ComponentType, RelationshipType
from app.registry.manuals import (
    get_candidate_manual_urls,
)
from app.registry.misconfigs import get_misconfig_by_code
from app.registry.versions import find_version_spec, get_versions_for_type

# Natural-language Polish & English aliases -> InfraTwin component type_key
COMPONENT_SYNONYMS: list[tuple[str, str]] = [
    ("rabbitmq", "rabbitmq"),
    ("rabbit", "rabbitmq"),
    ("rmq", "rabbitmq"),
    ("kolejk", "rabbitmq"),
    ("broker", "rabbitmq"),
    ("kafka", "kafka"),
    ("nats", "nats"),
    ("postgresql", "postgresql"),
    ("postgres", "postgresql"),
    ("psql", "postgresql"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("mssql", "mssql"),
    ("sql server", "mssql"),
    ("oracle", "oracle"),
    ("mongodb", "mongodb"),
    ("mongo", "mongodb"),
    ("neo4j", "neo4j"),
    ("clickhouse", "clickhouse"),
    ("elasticsearch", "elasticsearch"),
    ("elastic", "elasticsearch"),
    ("redis", "redis"),
    ("memcached", "memcached"),
    ("cache", "redis"),
    ("fortigate", "fortigate"),
    ("fortinet", "fortigate"),
    ("palo alto", "paloalto_panos"),
    ("pan-os", "paloalto_panos"),
    ("pfsense", "pfsense"),
    ("cisco asa", "cisco_asa"),
    ("firewall basic", "firewall_basic"),
    ("firewall", "firewall"),
    ("zapora", "firewall"),
    ("cloudflare", "cloudflare_waf"),
    ("waf basic", "waf_basic"),
    ("waf", "waf"),
    ("wireguard", "wireguard"),
    ("vpn", "vpn"),
    ("nginx", "nginx"),
    ("caddy", "caddy"),
    ("haproxy", "haproxy"),
    ("load balancer", "load_balancer"),
    ("balancer", "load_balancer"),
    ("proxy", "nginx"),
    ("keycloak", "keycloak"),
    ("active directory", "active_directory"),
    ("vault", "hashicorp_vault"),
    ("okta", "okta_entra_id"),
    ("entra", "okta_entra_id"),
    ("iam", "keycloak"),
    ("veeam", "veeam_backup"),
    ("backup", "backup_storage"),
    ("kopia zapasow", "backup_storage"),
    ("minio", "minio"),
    ("ceph", "ceph_storage"),
    ("object storage", "object_storage"),
    ("s3", "object_storage"),
    ("storage", "storage"),
    ("nas", "nfs_nas"),
    ("nfs", "nfs_nas"),
    ("wazuh", "wazuh"),
    ("splunk", "splunk"),
    ("siem", "siem"),
    ("prometheus", "prometheus"),
    ("grafana", "grafana"),
    ("zabbix", "zabbix"),
    ("loki", "loki_logging"),
    ("gitlab", "gitlab"),
    ("jenkins", "jenkins"),
    ("argocd", "argocd"),
    ("harbor", "harbor"),
    ("kubernetes", "kubernetes"),
    ("k8s", "kubernetes"),
    ("docker", "docker"),
    ("e-commerce", "bp_ecommerce_sales"),
    ("ecommerce", "bp_ecommerce_sales"),
    ("sprzedaż online", "bp_ecommerce_sales"),
    ("sprzedaz online", "bp_ecommerce_sales"),
    ("sklep internetowy", "bp_ecommerce_sales"),
    ("płatności", "bp_payments_billing"),
    ("platnosci", "bp_payments_billing"),
    ("billing", "bp_payments_billing"),
    ("fakturowanie", "bp_invoicing_ksef"),
    ("ksef", "bp_invoicing_ksef"),
    ("księgowość", "bp_invoicing_ksef"),
    ("obsługa klienta", "bp_customer_support"),
    ("obsluga klienta", "bp_customer_support"),
    ("helpdesk", "bp_customer_support"),
    ("kadry", "bp_hr_payroll"),
    ("płace", "bp_hr_payroll"),
    ("payroll", "bp_hr_payroll"),
    ("logistyka", "bp_logistics_wms"),
    ("magazyn", "bp_logistics_wms"),
    ("wms", "bp_logistics_wms"),
    ("produkcja", "bp_manufacturing_ot"),
    ("scada", "bp_manufacturing_ot"),
    ("bankowość", "bp_banking_core"),
    ("bankowosc", "bp_banking_core"),
    ("pacjent", "bp_healthcare_his"),
    ("portal b2b", "bp_b2b_api_portal"),
    ("raportowanie", "bp_bi_reporting"),
    ("analityka bi", "bp_bi_reporting"),
    ("onboarding", "bp_onboarding_kyc"),
    ("kyc", "bp_onboarding_kyc"),
    ("proces biznesowy", "business_service"),
    ("proxmox", "proxmox"),
    ("esxi", "vmware_esxi"),
    ("vmware", "vmware_esxi"),
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("windows server", "windows_server"),
    ("serwer fizyczn", "physical_server"),
    ("maszyna wirtualn", "virtual_machine"),
    ("vm", "virtual_machine"),
    ("instancja chmurow", "cloud_instance"),
    ("fastapi", "fastapi"),
    ("django", "django_app"),
    ("next.js", "nextjs"),
    ("nextjs", "nextjs"),
    ("react", "react"),
    ("frontend", "frontend"),
    ("worker", "worker"),
    ("mikroserwis", "microservice"),
    ("microservice", "microservice"),
    ("backend", "backend"),
    ("api", "fastapi"),
    ("vllm", "vllm_inference"),
    ("ollama", "vllm_inference"),
    ("llm", "vllm_inference"),
    ("airflow", "airflow"),
    ("exchange", "exchange_server"),
    ("sap", "sap_erp"),
    ("nextcloud", "nextcloud"),
    ("proces biznesow", "business_service"),
    ("baza danych", "postgresql"),
    ("bazę danych", "postgresql"),
    ("bazy danych", "postgresql"),
    ("bazę", "postgresql"),
    ("baza", "postgresql"),
    ("podsieć", "subnet"),
    ("subnet", "subnet"),
]

MISCONFIG_PROMPT_HINTS: list[tuple[str, str]] = [
    ("guest", "RMQ_GUEST_DEFAULT"),
    ("loopback", "RMQ_LOOPBACK_USERS_DISABLED"),
    ("erlang.cookie", "RMQ_WEAK_ERLANG_COOKIE"),
    ("pg_hba", "PG_HBA_TRUST_OR_MD5"),
    ("trust", "PG_HBA_TRUST_OR_MD5"),
    ("superuser", "PG_APP_AS_SUPERUSER"),
    ("xp_cmdshell", "MSSQL_XP_CMDSHELL_ENABLED"),
    ("protected-mode", "REDIS_NO_AUTH_PROTECTED_OFF"),
    ("requirepass", "REDIS_NO_AUTH_PROTECTED_OFF"),
    ("docker.sock", "DOCKER_SOCK_EXPOSED"),
    ("privileged", "K8S_PRIVILEGED_PODS"),
    ("kerberoast", "AD_KERBEROASTING_RC4"),
    ("rdp", "WIN_RDP_OPEN_NO_NLA"),
    ("debug", "APP_DEBUG_SWAGGER_EXPOSED"),
    ("cors", "APP_CORS_WILDCARD_CREDS"),
    ("open relay", "MAIL_OPEN_RELAY_NO_DMARC"),
    ("detectiononly", "WAF_DETECTION_ONLY"),
    ("public bucket", "S3_PUBLIC_BUCKET_POLICY"),
]


def _filter_props(ctype: ComponentType, raw: dict[str, Any]) -> dict[str, Any]:
    allowed = set((ctype.schema or {}).get("properties", {}).keys())
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if v is None:
            continue
        if k in ("runtime_stack", "logical_blueprint", "active_misconfigs", "enabled_roles") or k in allowed:
            out[k] = v
    return out


def _unique_name(base: str, used: set[str]) -> str:
    clean = re.sub(r"\s+", "-", base.strip())[:60] or "comp"
    if clean not in used:
        used.add(clean)
        return clean
    idx = 2
    while f"{clean}-{idx}" in used:
        idx += 1
    out = f"{clean}-{idx}"
    used.add(out)
    return out


def _extract_numeric_props(text: str) -> dict[str, Any]:
    low = text.lower()
    props: dict[str, Any] = {}

    m = re.search(r"(\d+)\s*(?:v?cpu|rdzen|cores?)", low)
    if m:
        props["cpu_cores"] = max(1, int(m.group(1)))

    m = re.search(r"(\d+(?:[.,]\d+)?)\s*gb\s*(?:ram|pamięc|pamiec)", low) or re.search(
        r"(?:ram|pamięc|pamiec)\s*(?:na|=|:|do)?\s*(\d+(?:[.,]\d+)?)\s*gb", low
    )
    if m:
        props["memory_gb"] = float(m.group(1).replace(",", "."))

    m = re.search(r"(\d+(?:[.,]\d+)?)\s*gb\s*(?:dysk|storage|przestrzen)", low) or re.search(
        r"(?:dysk|storage)\s*(?:na|=|:|do)?\s*(\d+(?:[.,]\d+)?)\s*gb", low
    )
    if m:
        props["storage_gb"] = float(m.group(1).replace(",", "."))

    m = re.search(r"(\d+)\s*(?:replik|instancj|węzł|wezl|nodes?)", low)
    if m:
        props["replica_count"] = max(1, int(m.group(1)))

    m = re.search(r"(\d[\d\s]*)\s*(?:pln|zł|zl)\s*/\s*h", low)
    if m:
        props["downtime_cost_per_hour_pln"] = float(m.group(1).replace(" ", ""))

    m = re.search(r"(\d[\d\s]*)\s*(?:rekord|records?)", low)
    if m:
        props["records_count"] = int(m.group(1).replace(" ", ""))

    m = re.search(r"(?:koszt\s*miesięczn|koszt\s*miesieczn|monthly)\D*(\d[\d\s]*)\s*(?:pln|zł|zl)?", low)
    if m:
        props["monthly_cost_pln"] = float(m.group(1).replace(" ", ""))

    # Explicit version extraction (e.g. "wersji 17.4", "v3.13", "rabbitmq 3.13.7")
    vm = re.search(r"(?:wersj[aieę]|version|v)\s*[:=]?\s*(\d+\.\d+(?:\.\d+)?)", low)
    if vm:
        props["version"] = vm.group(1)

    return props


def _extract_security_and_risk_props(text: str) -> dict[str, Any]:
    low = text.lower()
    props: dict[str, Any] = {}

    if any(k in low for k in ("publiczn", "z internetu", "exposed", "wystawion")):
        if any(k in low for k in ("nie publiczn", "bez ekspozycji", "ukryj", "wewnętrzn", "wewnetrzn")):
            props["exposed_public"] = False
            props["network_zone"] = "app_internal"
        else:
            props["exposed_public"] = True
            props["network_zone"] = "public_dmz"

    if "bez tls" in low or "wyłącz tls" in low or "wylacz tls" in low:
        props["tls_enabled"] = False
    elif "tls" in low or "https" in low or "ssl" in low:
        props["tls_enabled"] = True

    if "bez mfa" in low or "wyłącz mfa" in low:
        props["mfa_enabled"] = False
    elif "mfa" in low or "2fa" in low:
        props["mfa_enabled"] = True

    if "bez waf" in low:
        props["waf_protected"] = False
    elif "chronion" in low and "waf" in low:
        props["waf_protected"] = True

    if "bez hasła" in low or "bez uwierzyteln" in low or "bez auth" in low:
        props["auth_required"] = False
    elif "uwierzyteln" in low or "auth_required" in low:
        props["auth_required"] = True

    if "bez szyfrowania" in low:
        props["encryption_at_rest"] = False
    elif "szyfrowan" in low or "encrypted" in low:
        props["encryption_at_rest"] = True

    if "bez backup" in low:
        props["backup_enabled"] = False
    elif "włącz backup" in low or "wlacz backup" in low or "z backupem" in low:
        props["backup_enabled"] = True

    if "eol" in low:
        props["patch_level"] = "eol"
    elif "nieaktualn" in low or "outdated" in low:
        props["patch_level"] = "outdated"
    elif "zaktualizuj" in low or "aktualn" in low or "up_to_date" in low:
        props["patch_level"] = "up_to_date"

    if "rodo" in low or "gdpr" in low or "pii" in low:
        props["data_classification"] = "pii_rodo"
        props["regulatory_regime"] = "rodo_nis2" if "nis2" in low else "rodo_gdpr"
    elif "pci" in low or "kartow" in low or "płatnicz" in low:
        props["data_classification"] = "financial_pci"
        props["regulatory_regime"] = "pci_dss"
    elif "dora" in low:
        props["regulatory_regime"] = "dora"
    elif "nis2" in low:
        props["regulatory_regime"] = "nis2"

    return props


def _find_mentioned_types(text: str, available_types: dict[str, ComponentType]) -> list[str]:
    low = text.lower()
    found: list[tuple[int, str]] = []
    used_spans: list[tuple[int, int]] = []
    # Match longer phrases first to avoid substring collisions (e.g. "firewall basic" before "firewall")
    for phrase, tkey in sorted(COMPONENT_SYNONYMS, key=lambda x: -len(x[0])):
        if tkey not in available_types:
            continue
        for m in re.finditer(rf"(?<![a-z0-9_]){re.escape(phrase)}", low):
            span = (m.start(), m.end())
            if any(not (span[1] <= s[0] or span[0] >= s[1]) for s in used_spans):
                continue
            used_spans.append(span)
            found.append((m.start(), tkey))
            break
    found.sort(key=lambda x: x[0])
    # Deduplicate preserving order
    out: list[str] = []
    for _, tk in found:
        if tk not in out:
            out.append(tk)
    return out


def _pick_rel_between(src_cat: str, tgt_cat: str, src_key: str, tgt_key: str) -> str:
    if tgt_key in ("waf", "waf_basic", "firewall", "firewall_basic", "fortigate", "paloalto_panos", "cloudflare_waf"):
        return "PROTECTED_BY"
    if tgt_cat == "Observability" or tgt_key in ("siem", "wazuh", "splunk", "prometheus", "grafana", "zabbix", "siem_basic"):
        return "MONITORED_BY"
    if tgt_key in ("veeam_backup", "backup_storage"):
        return "BACKED_UP_BY"
    if src_cat == "Business":
        return "REQUIRES"
    if src_cat == "Network" and tgt_cat in ("Application", "Network", "Identity & IAM", "Enterprise Apps"):
        return "ROUTES_TO"
    if tgt_cat in ("Database", "Cache"):
        return "READS_WRITES"
    if tgt_cat == "Messaging":
        return "WRITES_TO"
    if tgt_cat == "Compute":
        return "HOSTED_ON"
    if tgt_cat == "Application":
        return "CALLS_API"
    return "REQUIRES"


def _add_edge_safe(model_dict: dict, src: str, tgt: str, rtype: str, desc: str = "") -> dict | None:
    if src == tgt:
        return None
    for e in model_dict["relationships"]:
        if e["source"] == src and e["target"] == tgt and e["type_key"] == rtype:
            return None
    edge = {
        "id": f"rel-{uuid.uuid4().hex[:8]}",
        "source": src,
        "target": tgt,
        "type_key": rtype,
        "properties": {"description": desc} if desc else {},
    }
    model_dict["relationships"].append(edge)
    return edge


# ================= Logical Objects (Internal Blueprint) AI Engine =================

LOGICAL_KEYWORDS = (
    "obiekt logiczn",
    "obiekty logiczn",
    "exchange",
    "kolejk",
    "queue",
    "vhost",
    "dlx",
    "dlq",
    "dead-letter",
    "dead letter",
    "binding",
    "channel pool",
    "prefetch",
    "topic",
    "consumer group",
    "consumer_group",
    "keyspace",
    "schemat",
    "schema",
    "pgbouncer",
    "pooler",
    "reguł",
    "regul",
    "strefa",
    "strefę",
    "strefe",
    "tunel vpn",
    "listener",
    "upstream",
    "ścieżk",
    "sciezk",
    "trasę",
    "trase",
    "route",
    "realm",
    "klient oidc",
    "oidc",
    "saml",
    "pipeline",
    "indeks",
    "index",
    "bucket",
    "harmonogram",
    "endpoint",
    "workload",
    "networkpolicy",
    "network policy",
    "netpol",
    "rolę ",
    "role ",
    "rola ",
    "użytkownika acl",
)


def _infer_blueprint_preset(type_key: str, category: str) -> str:
    if type_key in ("rabbitmq", "queue_basic"):
        return "rabbitmq"
    if type_key == "kafka":
        return "kafka"
    if category == "Cache" or type_key in ("redis", "cache_basic"):
        return "cache"
    if category == "Database" or type_key == "database_basic":
        return "database"
    if type_key in ("firewall", "fortigate", "paloalto_panos", "pfsense", "cisco_asa", "firewall_basic", "vpn", "vpn_basic"):
        return "firewall"
    if category == "Identity & IAM" or type_key in ("keycloak", "active_directory", "hashicorp_vault", "iam_basic"):
        return "iam"
    if category == "Observability" or type_key in ("siem", "wazuh", "splunk", "prometheus", "grafana", "loki_logging", "zabbix", "elasticsearch", "siem_basic"):
        return "observability"
    if category == "DevOps & CI/CD" or type_key in ("gitlab", "jenkins", "argocd", "harbor", "sonatype_nexus"):
        return "devops"
    if category == "Storage" or type_key in ("minio", "ceph_storage", "veeam_backup", "nfs_nas", "storage_basic"):
        return "storage"
    if category == "AI & Analytics" or type_key in ("vllm_inference", "airflow", "clickhouse"):
        return "ai_analytics"
    if category in ("Network", "Security"):
        return "web_proxy"
    if category in ("Application", "Enterprise Apps"):
        return "application"
    if category in ("Platform", "Compute", "Operating system"):
        return "platform"
    return "generic"


def _ensure_logical_blueprint(comp: dict, ct: ComponentType, active_group: str | None = None) -> dict:
    preset = _infer_blueprint_preset(comp["type_key"], ct.category)
    default_grp = "/prod" if preset == "rabbitmq" else ("public" if preset == "database" else "default")
    bp = comp["properties"].get("logical_blueprint")
    if not isinstance(bp, dict):
        bp = {
            "preset": preset,
            "groups": [active_group or default_grp],
            "nodes": [],
            "wires": [],
            "variables": [],
        }
        comp["properties"]["logical_blueprint"] = bp
    else:
        bp.setdefault("preset", preset)
        bp.setdefault("groups", [active_group or default_grp])
        bp.setdefault("nodes", [])
        bp.setdefault("wires", [])
        bp.setdefault("variables", [])
        if not bp["groups"]:
            bp["groups"].append(active_group or default_grp)
    if active_group and active_group not in bp["groups"]:
        bp["groups"].append(active_group)
    return bp


def _is_logical_objects_prompt(low: str, active_context: str | None) -> bool:
    if any(kw in low for kw in LOGICAL_KEYWORDS):
        return True
    if active_context == "logical_objects":
        # Inside the Logical Objects tab, assume creation/deletion/wiring requests refer to logical objects
        # unless the user explicitly asks to add a whole top-level infrastructure component
        if re.search(r"\b(dodaj|utwórz|utworz|stwórz|stworz|połącz|polacz|usuń|usun|wygeneruj|zbuduj|add|create|remove)\b", low):
            return True
    return False


def _extract_named_token(prompt: str, pattern: str, fallback: str) -> str:
    m = re.search(pattern, prompt, re.IGNORECASE)
    if m:
        candidate = m.group(1).strip(" .,;:\"'`()[]")
        if candidate and candidate.lower() not in (
            "typu", "type", "topic", "direct", "fanout", "headers", "quorum", "classic", "stream",
            "z", "do", "dla", "na", "w", "i", "oraz", "o", "nazwie", "lub", "kluczem", "zobacz",
        ):
            return candidate
    return fallback


def _add_bp_wire_safe(bp: dict, src: str, tgt: str, pin_type: str, label: str | None = None) -> bool:
    if src == tgt:
        return False
    for w in bp["wires"]:
        if w.get("source") == src and w.get("target") == tgt and w.get("pinType") == pin_type:
            return False
    wire: dict[str, Any] = {
        "id": f"w-{uuid.uuid4().hex[:6]}",
        "source": src,
        "target": tgt,
        "pinType": pin_type,
    }
    if label:
        wire["label"] = label
    bp["wires"].append(wire)
    return True


def _handle_logical_objects_prompt(
    req: AiAssistRequest,
    next_model: dict,
    available_types: dict[str, ComponentType],
) -> tuple[dict, list[dict], str] | None:
    prompt = req.prompt.strip()
    low = prompt.lower()
    if not _is_logical_objects_prompt(low, req.active_context):
        return None

    nodes_by_id = {c["id"]: c for c in next_model["components"]}
    target_comp: dict | None = None
    if req.selected_component_id and req.selected_component_id in nodes_by_id:
        target_comp = nodes_by_id[req.selected_component_id]
    if not target_comp:
        for c in next_model["components"]:
            if c["name"].lower() in low:
                target_comp = c
                break
    if not target_comp:
        mentioned = _find_mentioned_types(prompt, available_types)
        for tk in mentioned:
            found = next((c for c in next_model["components"] if c["type_key"] == tk), None)
            if found:
                target_comp = found
                break
    # Fallback: match component type by logical object hint (e.g. "exchange"/"kolejka" -> RabbitMQ)
    if not target_comp:
        if any(k in low for k in ("exchange", "kolejk", "queue", "vhost", "dlx", "dlq", "binding")):
            target_comp = next((c for c in next_model["components"] if c["type_key"] in ("rabbitmq", "queue_basic")), None)
        elif any(k in low for k in ("topic", "consumer group")):
            target_comp = next((c for c in next_model["components"] if c["type_key"] == "kafka"), None)
        elif any(k in low for k in ("pgbouncer", "pooler", "schema", "schemat")):
            target_comp = next((c for c in next_model["components"] if available_types.get(c["type_key"]) and available_types[c["type_key"]].category == "Database"), None)
        elif any(k in low for k in ("listener", "upstream", "route", "ścieżk", "sciezk")):
            target_comp = next((c for c in next_model["components"] if c["type_key"] in ("nginx", "haproxy", "caddy", "waf", "load_balancer")), None)
        elif any(k in low for k in ("keyspace", "acl")):
            target_comp = next((c for c in next_model["components"] if c["type_key"] in ("redis", "memcached")), None)

    if not target_comp:
        if req.active_context == "logical_objects":
            raise InvalidModel("Zaznacz komponent, w którym mam utworzyć obiekty logiczne, lub podaj jego nazwę w poleceniu.")
        return None

    ct = available_types[target_comp["type_key"]]
    bp = _ensure_logical_blueprint(target_comp, ct, req.active_group)
    preset = bp["preset"]
    group = req.active_group if req.active_group in bp["groups"] else bp["groups"][0]
    actions: list[dict] = []

    # Handle deletion of logical object(s)
    if re.search(r"\b(usuń|usun|skasuj|delete|remove)\b", low) and not re.search(r"\b(dodaj|utwórz|utworz|stwórz|stworz|add|create)\b", low):
        to_rem = [n for n in bp["nodes"] if n.get("label", "").lower() in low]
        if to_rem:
            rem_ids = {n["id"] for n in to_rem}
            bp["nodes"] = [n for n in bp["nodes"] if n["id"] not in rem_ids]
            bp["wires"] = [w for w in bp["wires"] if w.get("source") not in rem_ids and w.get("target") not in rem_ids]
            for n in to_rem:
                actions.append(
                    {
                        "kind": "remove_component",
                        "target": f"{target_comp['name']}:{n['label']}",
                        "summary": f"Usunięto obiekt logiczny „{n['label']}” z {target_comp['name']}",
                    }
                )
            return next_model, actions, f"Usunięto **{len(to_rem)}** obiekt(y) logiczne w komponencie **{target_comp['name']}**."

    # 1. Check if user requested creating/switching a group or vhost
    vhost_m = re.search(r"(?:vhost|przestrze[ńn]|grupa|grup[ęey]|namespace)\s+([/a-zA-Z0-9_.\-]+)", prompt, re.IGNORECASE)
    if vhost_m:
        gname = vhost_m.group(1).strip(" .,;:")
        if preset == "rabbitmq" and not gname.startswith("/"):
            gname = "/" + gname
        group = gname
        if gname not in bp["groups"]:
            bp["groups"].append(gname)
            actions.append(
                {
                    "kind": "add_component",
                    "target": f"{target_comp['name']}:{gname}",
                    "summary": f"Utworzono grupę/vhost „{gname}” w {target_comp['name']}",
                }
            )

    existing_in_group = [n for n in bp["nodes"] if n.get("group") == group]
    next_y = max((int(n.get("y", 40)) for n in existing_in_group), default=20) + (115 if existing_in_group else 40)

    def add_logical_node(kind: str, label: str, col_idx: int, config: dict[str, Any]) -> dict:
        existing_labels = {str(n.get("label", "")) for n in bp["nodes"] if n.get("group") == group}
        final_lbl = label
        suffix = 2
        while final_lbl in existing_labels:
            final_lbl = f"{label}-{suffix}"
            suffix += 1
        nd = {
            "id": f"bp-{uuid.uuid4().hex[:6]}",
            "kind": kind,
            "label": final_lbl,
            "group": group,
            "x": 210 + col_idx * 255,
            "y": next_y,
            "config": config,
        }
        bp["nodes"].append(nd)
        actions.append(
            {
                "kind": "add_component",
                "target": f"{target_comp['name']}:{final_lbl}",
                "summary": f"Dodano obiekt logiczny [{kind}] „{final_lbl}” ({group}) w {target_comp['name']}",
            }
        )
        return nd

    routing_key = None
    rk_m = re.search(r"(?:klucz(?:em)?|routing[\s_-]?key|wzorec|pattern)\s+[\"'„]?([a-zA-Z0-9_.*#/\-]+)[\"'”]?", prompt, re.IGNORECASE)
    if rk_m:
        routing_key = rk_m.group(1)

    created: dict[str, dict] = {}

    if preset == "rabbitmq":
        want_ex = any(k in low for k in ("exchange", "przepływ", "przeplyw", "zestaw", "domyśln", "domysln"))
        want_q = any(k in low for k in ("kolejk", "queue", "przepływ", "przeplyw", "zestaw", "domyśln", "domysln"))
        want_dlx = any(k in low for k in ("dlx", "dlq", "dead-letter", "dead letter"))
        want_ch = any(k in low for k in ("channel", "kanał", "kanal", "prefetch"))
        if not (want_ex or want_q or want_dlx or want_ch) and not vhost_m:
            want_ex = want_q = True

        if want_ex:
            ex_type = "topic"
            for et in ("direct", "fanout", "headers", "topic"):
                if et in low:
                    ex_type = et
                    break
            ex_lbl = _extract_named_token(
                prompt,
                r"exchange(?:\s+o\s+nazwie)?\s+[\"'„]?([a-zA-Z0-9_.\-/]+)[\"'”]?",
                "events.topic",
            )
            created["exchange"] = add_logical_node(
                "exchange",
                ex_lbl,
                0,
                {"exchange_type": ex_type, "durable": True, "auto_delete": False},
            )
        if want_q:
            q_type = "classic" if "classic" in low else ("stream" if "stream" in low else "quorum")
            q_lbl = _extract_named_token(
                prompt,
                r"(?:kolejk[aęi]|queue)(?:\s+o\s+nazwie)?\s+[\"'„]?([a-zA-Z0-9_.\-/]+)[\"'”]?",
                "orders.q",
            )
            created["queue"] = add_logical_node(
                "queue",
                q_lbl,
                1,
                {"queue_type": q_type, "durable": True, "max_length": 100000},
            )
        if want_dlx:
            dlx_lbl = _extract_named_token(
                prompt,
                r"(?:dlx|dlq|dead[\s-]letter)(?:\s+o\s+nazwie)?\s+[\"'„]?([a-zA-Z0-9_.\-/]+)[\"'”]?",
                f"{created['queue']['label']}.dlq" if "queue" in created else "dead-letter.dlq",
            )
            created["dlx"] = add_logical_node(
                "dlx",
                dlx_lbl,
                2,
                {"ttl_ms": 86400000, "alert_on_dlq": True},
            )
        if want_ch:
            ch_lbl = _extract_named_token(
                prompt,
                r"(?:channel[\s_]?pool|kanał|kanal)(?:\s+o\s+nazwie)?\s+[\"'„]?([a-zA-Z0-9_.\-/]+)[\"'”]?",
                "channel.pool.app",
            )
            created["channel_pool"] = add_logical_node(
                "channel_pool",
                ch_lbl,
                0,
                {"channel_max": 2047, "prefetch_count": 32, "publisher_confirms": True},
            )

        # Auto-wire exchange -> queue -> dlx
        ex_node = created.get("exchange") or next((n for n in reversed(existing_in_group) if n.get("kind") == "exchange"), None)
        q_node = created.get("queue") or next((n for n in reversed(existing_in_group) if n.get("kind") == "queue"), None)
        if "queue" in created and ex_node and ex_node["id"] != created["queue"]["id"]:
            rk = routing_key or f"{created['queue']['label'].split('.')[0]}.#"
            if _add_bp_wire_safe(bp, ex_node["id"], created["queue"]["id"], "message", rk):
                actions.append({"kind": "add_relationship", "target": f"{ex_node['label']} → {created['queue']['label']}", "summary": f"Połączono {ex_node['label']} --({rk})--> {created['queue']['label']}"})
        if "dlx" in created and q_node and q_node["id"] != created["dlx"]["id"]:
            if _add_bp_wire_safe(bp, q_node["id"], created["dlx"]["id"], "dlx", "x-dead-letter"):
                actions.append({"kind": "add_relationship", "target": f"{q_node['label']} → {created['dlx']['label']}", "summary": f"Połączono {q_node['label']} --(DLX)--> {created['dlx']['label']}"})

    elif preset == "kafka":
        want_topic = any(k in low for k in ("topic", "temat", "przepływ", "zestaw")) or not any(k in low for k in ("consumer", "dlx", "dlt", "dead"))
        want_cg = any(k in low for k in ("consumer", "konsument", "grup", "przepływ", "zestaw"))
        want_dlt = any(k in low for k in ("dlt", "dlx", "dlq", "dead-letter", "dead letter"))
        if want_topic:
            t_lbl = _extract_named_token(prompt, r"(?:topic|temat)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "events.v1")
            pm = re.search(r"(\d+)\s*partycj", low)
            created["topic"] = add_logical_node("topic", t_lbl, 0, {"partitions": int(pm.group(1)) if pm else 6, "replication_factor": 3, "retention_hours": 168})
        if want_cg:
            cg_lbl = _extract_named_token(prompt, r"(?:consumer[\s_-]?group|grup[aę]\s+konsument[óo]w)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "workers-cg")
            created["cg"] = add_logical_node("consumer_group", cg_lbl, 1, {"auto_commit": False, "max_poll_records": 500})
        if want_dlt:
            dlt_lbl = _extract_named_token(prompt, r"(?:dlt|dlx|dlq)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "events.dlt")
            created["dlx"] = add_logical_node("dlx", dlt_lbl, 2, {"partitions": 3, "retention_hours": 720})
        t_node = created.get("topic") or next((n for n in reversed(existing_in_group) if n.get("kind") == "topic"), None)
        if t_node and "cg" in created and _add_bp_wire_safe(bp, t_node["id"], created["cg"]["id"], "message", "subscribe"):
            actions.append({"kind": "add_relationship", "target": f"{t_node['label']} → {created['cg']['label']}", "summary": f"Połączono {t_node['label']} --> {created['cg']['label']}"})
        if t_node and "dlx" in created and _add_bp_wire_safe(bp, t_node["id"], created["dlx"]["id"], "dlx", "DLT"):
            actions.append({"kind": "add_relationship", "target": f"{t_node['label']} → {created['dlx']['label']}", "summary": f"Połączono {t_node['label']} --(DLT)--> {created['dlx']['label']}"})

    elif preset == "database":
        want_role = any(k in low for k in ("rol", "użytkown", "uzytkown", "user", "przepływ", "zestaw"))
        want_db = any(k in low for k in ("baz", "schema", "schemat", "tabel", "przepływ", "zestaw"))
        want_pool = any(k in low for k in ("pool", "pgbouncer", "retencj"))
        if not (want_role or want_db or want_pool) and not vhost_m:
            want_role = want_db = True
        if want_role:
            r_lbl = _extract_named_token(prompt, r"(?:rol[aęi]|użytkownik[a]?|user)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "app_ro_role" if ("odczyt" in low or "read" in low or " ro" in low) else "app_rw_role")
            created["role"] = add_logical_node("role", r_lbl, 0, {"superuser": "superuser" in low or "admin" in low, "read_only": ("odczyt" in low or "read_only" in low or " ro" in low), "ssl_only": True})
        if want_db:
            db_lbl = _extract_named_token(prompt, r"(?:baz[aęy]|schema(?:t)?|tabel[aęi])\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "orders_schema")
            created["database"] = add_logical_node("database", db_lbl, 1, {"row_level_security": True, "encrypted_tablespace": True})
        if want_pool:
            p_lbl = _extract_named_token(prompt, r"(?:pooler|pgbouncer|pula|pool)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "pgbouncer.pool")
            created["policy"] = add_logical_node("policy", p_lbl, 0, {"pool_mode": "transaction", "max_client_conn": 500})
        db_node = created.get("database") or next((n for n in reversed(existing_in_group) if n.get("kind") == "database"), None)
        if db_node and "role" in created and _add_bp_wire_safe(bp, created["role"]["id"], db_node["id"], "auth", "GRANT"):
            actions.append({"kind": "add_relationship", "target": f"{created['role']['label']} → {db_node['label']}", "summary": f"Połączono {created['role']['label']} --(GRANT)--> {db_node['label']}"})
        if db_node and "policy" in created and _add_bp_wire_safe(bp, created["policy"]["id"], db_node["id"], "policy", "pool"):
            actions.append({"kind": "add_relationship", "target": f"{created['policy']['label']} → {db_node['label']}", "summary": f"Połączono {created['policy']['label']} --(pool)--> {db_node['label']}"})

    elif preset == "web_proxy":
        want_l = any(k in low for k in ("listener", "vhost", "https", "port", "przepływ", "zestaw"))
        want_r = any(k in low for k in ("route", "tras", "upstream", "ścieżk", "sciezk", "/api", "przepływ", "zestaw"))
        want_p = any(k in low for k in ("waf", "reguł", "regul", "acl", "rate", "polityk"))
        if not (want_l or want_r or want_p) and not vhost_m:
            want_l = want_r = True
        if want_p:
            p_lbl = _extract_named_token(prompt, r"(?:reguł[aę]|waf|polityk[aę])\s+[\"'„]?([a-zA-Z0-9_.\-/]+)[\"'”]?", "OWASP CRS Strict")
            created["policy"] = add_logical_node("policy", p_lbl, 0, {"block_mode": True, "bot_protection": True})
        if want_l:
            l_lbl = _extract_named_token(prompt, r"(?:listener|vhost)\s+[\"'„]?([a-zA-Z0-9_.\-/:]+)[\"'”]?", "https://api.domena.pl:443")
            created["listener"] = add_logical_node("listener", l_lbl, 1 if want_p else 0, {"tls_min": "TLS1.3", "http2": True, "rate_limit_rps": 200})
        if want_r:
            r_lbl = _extract_named_token(prompt, r"(?:route|tras[aę]|upstream|ścieżk[aę]|sciezk[aę])\s+[\"'„]?([a-zA-Z0-9_.\-/*]+)[\"'”]?", "/api/v1/*")
            created["route"] = add_logical_node("route", r_lbl, 2 if want_p else 1, {"healthcheck": True, "timeout_ms": 5000, "strip_prefix": False})
        l_node = created.get("listener") or next((n for n in reversed(existing_in_group) if n.get("kind") == "listener"), None)
        if "policy" in created and l_node and _add_bp_wire_safe(bp, created["policy"]["id"], l_node["id"], "policy", "inspect"):
            actions.append({"kind": "add_relationship", "target": f"{created['policy']['label']} → {l_node['label']}", "summary": f"Połączono {created['policy']['label']} --> {l_node['label']}"})
        if l_node and "route" in created and _add_bp_wire_safe(bp, l_node["id"], created["route"]["id"], "route", "proxy_pass"):
            actions.append({"kind": "add_relationship", "target": f"{l_node['label']} → {created['route']['label']}", "summary": f"Połączono {l_node['label']} --(proxy_pass)--> {created['route']['label']}"})

    elif preset == "firewall":
        want_z = any(k in low for k in ("stref", "zone", "dmz", "lan", "wan"))
        want_f = any(k in low for k in ("reguł", "regul", "acl", "allow", "deny", "ips"))
        want_v = any(k in low for k in ("vpn", "tunel", "ipsec", "wireguard"))
        if not (want_z or want_f or want_v) and not vhost_m:
            want_z = want_f = True
        if want_z:
            z_lbl = _extract_named_token(prompt, r"(?:stref[aęy]|zone)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "ZONE_DMZ")
            created["zone"] = add_logical_node("zone", z_lbl, 0, {"trust_level": "dmz", "anti_spoofing": True})
        if want_f:
            f_lbl = _extract_named_token(prompt, r"(?:reguł[aęy]|rule|acl)\s+[\"'„]?([a-zA-Z0-9_.\- ]{2,28})[\"'”]?", "ALLOW HTTPS 443")
            created["fw_rule"] = add_logical_node("fw_rule", f_lbl, 1, {"action": "deny" if "deny" in low or "blokuj" in low else "allow", "ips_inspect": True, "log_traffic": True})
        if want_v:
            v_lbl = _extract_named_token(prompt, r"(?:tunel|vpn)\s+[\"'„]?([a-zA-Z0-9_.\-]+)[\"'”]?", "IPSec-SiteB")
            created["vpn_tunnel"] = add_logical_node("vpn_tunnel", v_lbl, 2, {"protocol": "WireGuard" if "wireguard" in low else "IKEv2/IPSec", "mfa_enforced": True})
        z_node = created.get("zone") or next((n for n in reversed(existing_in_group) if n.get("kind") == "zone"), None)
        if z_node and "fw_rule" in created and _add_bp_wire_safe(bp, z_node["id"], created["fw_rule"]["id"], "policy", "filter"):
            actions.append({"kind": "add_relationship", "target": f"{z_node['label']} → {created['fw_rule']['label']}", "summary": f"Połączono {z_node['label']} --> {created['fw_rule']['label']}"})

    elif preset == "cache":
        want_k = any(k in low for k in ("keyspace", "klucz", "sesj", "cache", "db"))
        want_s = any(k in low for k in ("stream", "pubsub", "kanał", "kanal"))
        want_a = any(k in low for k in ("acl", "rol", "użytkown"))
        if not (want_k or want_s or want_a) and not vhost_m:
            want_k = want_a = True
        if want_a:
            a_lbl = _extract_named_token(prompt, r"(?:acl|rol[aę]|użytkownik[a]?)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "acl:app_worker")
            created["role"] = add_logical_node("role", a_lbl, 0, {"superuser": False, "disable_flushall": True})
        if want_k:
            k_lbl = _extract_named_token(prompt, r"(?:keyspace|przestrze[ńn])\s+[\"'„]?([a-zA-Z0-9_.\-:*]+)[\"'”]?", "db0:sessions:*")
            created["keyspace"] = add_logical_node("keyspace", k_lbl, 1, {"eviction_policy": "allkeys-lru", "ttl_sec": 3600, "persistence": "aof"})
        if want_s:
            s_lbl = _extract_named_token(prompt, r"(?:stream|pubsub|kanał)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "stream:events")
            created["channel_pool"] = add_logical_node("channel_pool", s_lbl, 2, {"max_len": 50000, "consumer_groups": 2})
        if "role" in created and "keyspace" in created and _add_bp_wire_safe(bp, created["role"]["id"], created["keyspace"]["id"], "auth", "ACL"):
            actions.append({"kind": "add_relationship", "target": f"{created['role']['label']} → {created['keyspace']['label']}", "summary": f"Połączono {created['role']['label']} --(ACL)--> {created['keyspace']['label']}"})

    elif preset == "iam":
        want_idp = any(k in low for k in ("realm", "domen", "idp"))
        want_cl = any(k in low for k in ("klient", "oidc", "saml", "secret", "client"))
        want_r = any(k in low for k in ("rol", "grup", "gpo"))
        if not (want_idp or want_cl or want_r) and not vhost_m:
            want_idp = want_cl = True
        if want_idp:
            i_lbl = _extract_named_token(prompt, r"(?:realm|domen[aę]|idp)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "realm:corp-prod")
            created["idp"] = add_logical_node("idp", i_lbl, 0, {"mfa_required": True, "password_policy": "strong", "brute_force_lock": True})
        if want_cl:
            c_lbl = _extract_named_token(prompt, r"(?:klient[a]?|oidc|saml|client)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "oidc:portal-app")
            created["client_app"] = add_logical_node("client_app", c_lbl, 1, {"protocol": "SAML2" if "saml" in low else "OIDC", "pkce_required": True, "token_ttl_min": 15})
        if want_r:
            r_lbl = _extract_named_token(prompt, r"(?:rol[aę]|grup[aę]|gpo)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "role:app_operator")
            created["role"] = add_logical_node("role", r_lbl, 2, {"superuser": False, "jit_access": True})
        i_node = created.get("idp") or next((n for n in reversed(existing_in_group) if n.get("kind") == "idp"), None)
        if i_node and "client_app" in created and _add_bp_wire_safe(bp, i_node["id"], created["client_app"]["id"], "auth", "OIDC/SSO"):
            actions.append({"kind": "add_relationship", "target": f"{i_node['label']} → {created['client_app']['label']}", "summary": f"Połączono {i_node['label']} --> {created['client_app']['label']}"})

    elif preset == "storage":
        want_b = any(k in low for k in ("bucket", "wolumen", "share", "s3")) or "harmonogram" not in low
        want_p = any(k in low for k in ("harmonogram", "backup", "lifecycle", "polityk", "3-2-1"))
        if want_b:
            b_lbl = _extract_named_token(prompt, r"(?:bucket|wolumen|share)\s+[\"'„]?([a-zA-Z0-9_.\-/:]+)[\"'”]?", "s3://prod-backups")
            created["bucket"] = add_logical_node("bucket", b_lbl, 0, {"versioning": True, "worm_immutability": True, "public_read": False})
        if want_p:
            p_lbl = _extract_named_token(prompt, r"(?:harmonogram|job|polityk[aę])\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "job:nightly-3-2-1")
            created["policy"] = add_logical_node("policy", p_lbl, 1, {"rpo_hours": 1, "retention_days": 30, "offsite_copy": True})
        if "bucket" in created and "policy" in created and _add_bp_wire_safe(bp, created["policy"]["id"], created["bucket"]["id"], "policy", "3-2-1"):
            actions.append({"kind": "add_relationship", "target": f"{created['policy']['label']} → {created['bucket']['label']}", "summary": f"Połączono {created['policy']['label']} --> {created['bucket']['label']}"})

    elif preset == "observability":
        want_p = any(k in low for k in ("pipeline", "ingest", "collector"))
        want_i = any(k in low for k in ("index", "indeks", "tsdb", "retencj"))
        want_a = any(k in low for k in ("alert", "korelacj", "reguł", "regul"))
        if not (want_p or want_i or want_a) and not vhost_m:
            want_p = want_i = True
        if want_p:
            p_lbl = _extract_named_token(prompt, r"(?:pipeline|ingest)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "ingest:security-logs")
            created["pipeline"] = add_logical_node("pipeline", p_lbl, 0, {"tls_ingest": True, "pii_redaction": True})
        if want_i:
            i_lbl = _extract_named_token(prompt, r"(?:index|indeks)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "logs-prod-90d")
            created["index"] = add_logical_node("index", i_lbl, 1, {"retention_days": 90, "replicas": 1})
        if want_a:
            a_lbl = _extract_named_token(prompt, r"(?:alert|reguł[aę])\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "alert:brute-force-siem")
            created["policy"] = add_logical_node("policy", a_lbl, 2, {"severity": "high", "auto_response": False})
        if "pipeline" in created and "index" in created and _add_bp_wire_safe(bp, created["pipeline"]["id"], created["index"]["id"], "data", "index"):
            actions.append({"kind": "add_relationship", "target": f"{created['pipeline']['label']} → {created['index']['label']}", "summary": f"Połączono {created['pipeline']['label']} --> {created['index']['label']}"})

    elif preset == "devops":
        want_r = any(k in low for k in ("repo", "registry"))
        want_p = any(k in low for k in ("pipeline", "ci", "cd", "deploy", "runner"))
        want_t = any(k in low for k in ("token", "rbac", "rol"))
        if not (want_r or want_p or want_t) and not vhost_m:
            want_r = want_p = True
        if want_r:
            r_lbl = _extract_named_token(prompt, r"(?:repo(?:zytorium)?|registry)\s+[\"'„]?([a-zA-Z0-9_.\-/:]+)[\"'”]?", "repo:core-platform")
            created["repo"] = add_logical_node("repo", r_lbl, 0, {"branch_protection": True, "signed_commits": True, "vuln_scan": True})
        if want_p:
            p_lbl = _extract_named_token(prompt, r"(?:pipeline|runner)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "pipeline:deploy-prod")
            created["pipeline"] = add_logical_node("pipeline", p_lbl, 1, {"isolated_runner": True, "manual_approval": True})
        if want_t:
            t_lbl = _extract_named_token(prompt, r"(?:token|rbac|rol[aę])\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "token:ci-readonly")
            created["role"] = add_logical_node("role", t_lbl, 2, {"superuser": False, "expiry_days": 90})
        if "repo" in created and "pipeline" in created and _add_bp_wire_safe(bp, created["repo"]["id"], created["pipeline"]["id"], "route", "trigger"):
            actions.append({"kind": "add_relationship", "target": f"{created['repo']['label']} → {created['pipeline']['label']}", "summary": f"Połączono {created['repo']['label']} --> {created['pipeline']['label']}"})

    elif preset == "platform":
        want_w = any(k in low for k in ("workload", "deployment", "pod", "vm")) or "netpol" not in low
        want_n = any(k in low for k in ("networkpolicy", "network policy", "netpol", "rbac", "vlan"))
        if want_w:
            w_lbl = _extract_named_token(prompt, r"(?:workload|deployment|pod)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "workload:prod-app")
            created["policy"] = add_logical_node("policy", w_lbl, 0, {"replicas": 3, "non_root": True, "read_only_fs": True})
        if want_n:
            n_lbl = _extract_named_token(prompt, r"(?:networkpolicy|netpol|rbac)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "netpol:deny-all-ingress")
            created["role"] = add_logical_node("role", n_lbl, 1, {"default_deny": True, "egress_restricted": True})
        if "role" in created and "policy" in created and _add_bp_wire_safe(bp, created["role"]["id"], created["policy"]["id"], "auth", "enforce"):
            actions.append({"kind": "add_relationship", "target": f"{created['role']['label']} → {created['policy']['label']}", "summary": f"Połączono {created['role']['label']} --> {created['policy']['label']}"})

    else:
        # application / ai_analytics / generic
        want_ep = any(k in low for k in ("endpoint", "route", "api", "kontroler", "model")) or "worker" not in low
        want_w = any(k in low for k in ("worker", "moduł", "modul", "polityk", "pipeline", "dag", "etl"))
        if want_ep:
            e_lbl = _extract_named_token(prompt, r"(?:endpoint|route|moduł|modul)\s+[\"'„]?([a-zA-Z0-9_.\-/:]+)[\"'”]?", "POST /api/orders")
            created["route"] = add_logical_node("model_ep" if preset == "ai_analytics" else "route", e_lbl, 0, {"auth_guard": True, "rate_limited": True})
        if want_w:
            w_lbl = _extract_named_token(prompt, r"(?:worker|moduł|modul|polityk[aę]|pipeline|dag)\s+[\"'„]?([a-zA-Z0-9_.\-:]+)[\"'”]?", "OrderProcessor")
            created["policy"] = add_logical_node("pipeline" if preset == "ai_analytics" else "policy", w_lbl, 1, {"concurrency": 8, "idempotent": True})
        if "route" in created and "policy" in created and _add_bp_wire_safe(bp, created["route"]["id"], created["policy"]["id"], "route", "dispatch"):
            actions.append({"kind": "add_relationship", "target": f"{created['route']['label']} → {created['policy']['label']}", "summary": f"Połączono {created['route']['label']} --> {created['policy']['label']}"})

    if not actions:
        return None

    return (
        next_model,
        actions,
        f"Zaktualizowano **Obiekty logiczne** w komponencie **{target_comp['name']}** (grupa `{group}`): wykonano **{len(actions)}** operacji.",
    )


def _local_ai_architect(
    db: Session,
    req: AiAssistRequest,
    available_types: dict[str, ComponentType],
) -> tuple[dict, list[dict], str]:
    """Deterministic Polish/English Infrastructure Architect engine (zero external dependency)."""
    prompt = req.prompt.strip()
    low = prompt.lower()
    next_model = copy.deepcopy(req.model.model_dump())
    actions: list[dict] = []

    used_names = {c["name"] for c in next_model["components"]}
    nodes_by_id = {c["id"]: c for c in next_model["components"]}

    def max_coords() -> tuple[int, int]:
        if not next_model["components"]:
            return (120, 120)
        mx = max(int(c.get("layout", {}).get("x", 0)) for c in next_model["components"])
        my = min(int(c.get("layout", {}).get("y", 100)) for c in next_model["components"])
        return (mx + 280, max(80, my))

    # 0. Check if user is creating/modifying/removing Logical Objects inside a component
    logical_res = _handle_logical_objects_prompt(req, next_model, available_types)
    if logical_res is not None:
        return logical_res

    # 1. Detect bulk hardening intent
    if any(k in low for k in ("utwardź", "utwardz", "hardening", "zabezpiecz cał", "zabezpiecz cal", "wyczyść błędy", "wyczysc bledy")):
        changed_count = 0
        for comp in next_model["components"]:
            ct = available_types.get(comp["type_key"])
            if not ct or ct.category == "Business":
                continue
            allowed = set((ct.schema or {}).get("properties", {}).keys())
            edits: dict[str, Any] = {}
            for k, val in (
                ("tls_enabled", True),
                ("auth_required", True),
                ("mfa_enabled", True),
                ("encryption_at_rest", True),
                ("patch_level", "up_to_date"),
                ("backup_enabled", True),
            ):
                if k in allowed and comp["properties"].get(k) != val:
                    comp["properties"][k] = val
                    edits[k] = val
            if comp["properties"].get("active_misconfigs"):
                comp["properties"]["active_misconfigs"] = []
                edits["active_misconfigs"] = []
            if isinstance(comp["properties"].get("logical_blueprint"), dict):
                for v in comp["properties"]["logical_blueprint"].get("variables") or []:
                    if isinstance(v, dict) and v.get("name") == "guest_user_enabled" and v.get("value") is True:
                        v["value"] = False
                        edits["guest_user_enabled"] = False
            if edits:
                changed_count += 1
                actions.append(
                    {
                        "kind": "update_component",
                        "target": comp["name"],
                        "summary": f"Utwardzono {comp['name']}: {', '.join(edits.keys())}",
                    }
                )
        reply = (
            f"Przeprowadziłem utwardzenie (hardening) **{changed_count}** komponentów: włączono TLS, uwierzytelnianie, MFA, szyfrowanie danych, aktualny poziom łatek oraz wyczyszczono aktywne błędy konfiguracyjne."
            if changed_count
            else "Wszystkie komponenty w modelu są już utwardzone zgodnie z podstawowymi regułami."
        )
        return next_model, actions, reply

    # 2. Detect explicit DELETE / REMOVE intent
    if re.search(r"\b(usuń|usun|skasuj|delete|remove)\b", low) and not re.search(r"\b(błąd|blad|błędy|bledy|guest)\b", low):
        targets = [c for c in next_model["components"] if c["name"].lower() in low]
        if not targets:
            mentioned = _find_mentioned_types(prompt, available_types)
            targets = [c for c in next_model["components"] if c["type_key"] in mentioned]
        if targets:
            rem_ids = {c["id"] for c in targets}
            next_model["components"] = [c for c in next_model["components"] if c["id"] not in rem_ids]
            next_model["relationships"] = [
                e for e in next_model["relationships"] if e["source"] not in rem_ids and e["target"] not in rem_ids
            ]
            for c in targets:
                actions.append({"kind": "remove_component", "target": c["name"], "summary": f"Usunięto komponent {c['name']}"})
            return next_model, actions, f"Usunięto **{len(targets)}** komponent(y) wraz z powiązanymi relacjami."

    # 3. Detect HA replica / backup addition for existing databases/services
    if any(k in low for k in ("dodaj replik", "dodaj failover", "dodaj backup", "kopię zapasow", "kopie zapasow")) and not re.search(r"zbuduj|nową architektur", low):
        dbs = [
            c
            for c in next_model["components"]
            if available_types.get(c["type_key"]) and available_types[c["type_key"]].category in ("Database", "Messaging", "Cache")
        ]
        if any(k in low for k in ("dodaj backup", "kopię zapasow", "kopie zapasow", "veeam")):
            bkey = "veeam_backup" if "veeam" in low and "veeam_backup" in available_types else "backup_storage"
            btype = available_types[bkey]
            bx, by = max_coords()
            bname = _unique_name("Backup-DR", used_names)
            bnode = {
                "id": f"ai-{uuid.uuid4().hex[:8]}",
                "name": bname,
                "type_key": bkey,
                "type_version": 1,
                "properties": _filter_props(btype, {"storage_gb": 2000, "encryption_at_rest": True, "network_zone": "data_restricted"}),
                "layout": {"x": bx, "y": by},
            }
            next_model["components"].append(bnode)
            actions.append({"kind": "add_component", "target": bname, "summary": f"Dodano {btype.label} ({bname})"})
            for db_node in dbs:
                if _add_edge_safe(next_model, db_node["id"], bnode["id"], "BACKED_UP_BY", "Backup dodany przez AI"):
                    actions.append({"kind": "add_relationship", "target": f"{db_node['name']} → {bname}", "summary": f"Połączono {db_node['name']} --BACKED_UP_BY--> {bname}"})
        if "dodaj replik" in low or "dodaj failover" in low:
            for db_node in dbs:
                rname = _unique_name(f"{db_node['name']}-Replica", used_names)
                rnode = {
                    "id": f"ai-{uuid.uuid4().hex[:8]}",
                    "name": rname,
                    "type_key": db_node["type_key"],
                    "type_version": db_node["type_version"],
                    "properties": copy.deepcopy(db_node["properties"]),
                    "layout": {"x": int(db_node["layout"]["x"]) + 260, "y": int(db_node["layout"]["y"]) + 40},
                }
                next_model["components"].append(rnode)
                actions.append({"kind": "add_component", "target": rname, "summary": f"Dodano węzeł zapasowy {rname}"})
                rel_k = "REPLICATES_TO" if available_types[db_node["type_key"]].category == "Database" else "FAILOVER_TO"
                if _add_edge_safe(next_model, db_node["id"], rnode["id"], rel_k, "Redundancja HA dodana przez AI"):
                    actions.append({"kind": "add_relationship", "target": f"{db_node['name']} → {rname}", "summary": f"Połączono {db_node['name']} --{rel_k}--> {rname}"})
        if actions:
            return next_model, actions, f"Wzmocniono odporność modelu: wykonano **{len(actions)}** operacji (repliki HA / backup)."

    # 4. Determine whether user is EDITING an existing component vs ADDING new component(s)
    is_edit_verb = bool(
        re.search(
            r"\b(zmień|zmien|ustaw|zwiększ|zwieksz|zmniejsz|zaktualizuj|edytuj|włącz|wlacz|wyłącz|wylacz|zmigruj|update|edit|set|enable|disable)\b",
            low,
        )
    )
    is_add_verb = bool(re.search(r"\b(dodaj|utwórz|utworz|stwórz|stworz|zbuduj|postaw|dołącz|dolacz|add|create|build)\b", low))

    mentioned_types = _find_mentioned_types(prompt, available_types)
    num_props = _extract_numeric_props(prompt)
    sec_props = _extract_security_and_risk_props(prompt)
    combined_props = {**num_props, **sec_props}

    # Check if prompt references specific existing components by name or selected_component_id
    explicit_existing = [c for c in next_model["components"] if c["name"].lower() in low]
    if not explicit_existing and req.selected_component_id and req.selected_component_id in nodes_by_id and is_edit_verb and not is_add_verb:
        explicit_existing = [nodes_by_id[req.selected_component_id]]

    # Case A: Edit existing components
    if is_edit_verb and not is_add_verb:
        targets = explicit_existing or [c for c in next_model["components"] if c["type_key"] in mentioned_types]
        if not targets and any(k in low for k in ("wszystki", "cały", "caly")):
            targets = list(next_model["components"])
        if not targets:
            raise InvalidModel(
                "Nie znalazłem komponentu do edycji. Podaj jego nazwę lub typ (np. „Zmień pamięć w PostgreSQL na 32 GB” albo „Zaktualizuj RabbitMQ do wersji 4.0”)."
            )

        # Check misconfiguration toggles
        mis_to_add = [code for needle, code in MISCONFIG_PROMPT_HINTS if needle in low]
        for comp in targets:
            ct = available_types[comp["type_key"]]
            patch = _filter_props(ct, combined_props)
            # If version changed, sync patch_level from version catalog
            if "version" in patch:
                vspec = find_version_spec(comp["type_key"], str(patch["version"]))
                if vspec and "patch_level" not in patch:
                    patch["patch_level"] = vspec["patch_level"]

            changed_keys: list[str] = []
            for k, v in patch.items():
                comp["properties"][k] = v
                changed_keys.append(f"{k}={v}")

            # Handle Mnesia -> Khepri migration in runtime_stack
            if "khepri" in low and isinstance(comp["properties"].get("runtime_stack"), list):
                for s in comp["properties"]["runtime_stack"]:
                    if isinstance(s, dict) and s.get("key") == "mnesia":
                        s["key"] = "khepri"
                        s["name"] = "Khepri (Raft Metadata Store)"
                        s["version"] = "0.16"
                        changed_keys.append("runtime_stack: Mnesia→Khepri")

            # Handle misconfig toggles
            if mis_to_add:
                cur_mis = list(comp["properties"].get("active_misconfigs") or [])
                for code in mis_to_add:
                    if get_misconfig_by_code(code):
                        if any(w in low for w in ("wyłącz", "wylacz", "usuń", "usun", "disable")):
                            if code in cur_mis:
                                cur_mis.remove(code)
                                changed_keys.append(f"-{code}")
                        elif code not in cur_mis:
                            cur_mis.append(code)
                            changed_keys.append(f"+{code}")
                comp["properties"]["active_misconfigs"] = cur_mis

            if changed_keys:
                actions.append(
                    {
                        "kind": "update_component",
                        "target": comp["name"],
                        "summary": f"Zaktualizowano {comp['name']}: {', '.join(changed_keys)}",
                    }
                )

        if not actions:
            raise InvalidModel(
                "Rozpoznałem komponenty, ale nie wykryłem konkretnych parametrów do zmiany (np. `16 GB RAM`, `8 vCPU`, `wersja 17.4`, `RODO`, `50000 rekordów`, `włącz TLS`, `guest/guest`)."
            )
        return next_model, actions, f"Zaktualizowano **{len(actions)}** komponent(y) zgodnie z poleceniem."

    # Case B: Add new component(s) and auto-wire relationships
    if not mentioned_types:
        raise InvalidModel(
            "Nie rozpoznałem typu komponentu do dodania. Przykłady: „Dodaj RabbitMQ 3.13 i podepnij do API”, „Dodaj WAF + Nginx + FastAPI + PostgreSQL”, „Zmień RAM w bazie na 32 GB”."
        )

    # Separate types that should be added vs existing components mentioned as connection targets
    connect_targets: list[dict] = []
    types_to_add: list[str] = []
    connect_cue = re.search(r"\b(podepnij|połącz|polacz|przed|za|do|dla|chroniący|chroniacy|monitorujący|monitorujacy)\b", low)
    cue_pos = connect_cue.start() if connect_cue else len(low)

    for tk in mentioned_types:
        # Check if this type appears only AFTER "podepnij do / przed / dla" AND already exists in the model
        existing_of_type = [c for c in next_model["components"] if c["type_key"] == tk]
        first_pos = len(low)
        for phrase, ptk in COMPONENT_SYNONYMS:
            if ptk == tk:
                idx = low.find(phrase)
                if idx >= 0:
                    first_pos = min(first_pos, idx)
        if existing_of_type and first_pos > cue_pos and len(mentioned_types) > 1:
            connect_targets.extend(existing_of_type)
        else:
            types_to_add.append(tk)

    if not types_to_add:
        types_to_add = mentioned_types[:1]

    base_x, base_y = max_coords()
    created_nodes: list[dict] = []
    for idx, tk in enumerate(types_to_add):
        ct = available_types[tk]
        # Start with schema defaults + latest version requirements
        props: dict[str, Any] = {}
        for pk, fdef in (ct.schema or {}).get("properties", {}).items():
            if "default" in fdef:
                props[pk] = fdef["default"]
        versions = get_versions_for_type(tk)
        chosen_ver = None
        if "version" in combined_props:
            chosen_ver = find_version_spec(tk, str(combined_props["version"]))
        if not chosen_ver and versions:
            chosen_ver = next((v for v in versions if v["lifecycle"] == "latest"), versions[0])
        if chosen_ver:
            props["version"] = chosen_ver["version"]
            props["patch_level"] = chosen_ver["patch_level"]
            for rk, rv in (chosen_ver.get("requirements") or {}).items():
                props[rk] = rv
        # Apply user-requested overrides (only on single-component add or matching props)
        if len(types_to_add) == 1:
            props.update(combined_props)
        else:
            props.update(sec_props)

        # Apply mentioned misconfigs if any
        mis_to_add = [code for needle, code in MISCONFIG_PROMPT_HINTS if needle in low and get_misconfig_by_code(code)]
        if mis_to_add and len(types_to_add) == 1:
            props["active_misconfigs"] = mis_to_add

        # Custom instance name if user wrote e.g. `o nazwie "Orders-DB"`
        custom_nm = None
        if len(types_to_add) == 1:
            nm_m = re.search(r'(?:o nazwie|nazwij|nazwa)\s+["„]?([a-zA-Z0-9_.\- ]{2,40})["”]?', prompt, re.IGNORECASE)
            if nm_m:
                custom_nm = nm_m.group(1).strip()

        name = _unique_name(custom_nm or ct.label, used_names)
        new_node = {
            "id": f"ai-{uuid.uuid4().hex[:8]}",
            "name": name,
            "type_key": tk,
            "type_version": ct.version,
            "properties": _filter_props(ct, props),
            "layout": {"x": base_x + (idx % 3) * 270, "y": base_y + (idx // 3) * 190},
        }
        next_model["components"].append(new_node)
        created_nodes.append(new_node)
        ver_lbl = f" v{new_node['properties'].get('version')}" if new_node["properties"].get("version") else ""
        actions.append(
            {
                "kind": "add_component",
                "target": name,
                "summary": f"Dodano {ct.label}{ver_lbl} ({name})",
            }
        )

    # Wire newly created chain together cleanly (e.g. WAF -> Nginx -> FastAPI -> PostgreSQL)
    if len(created_nodes) >= 2:
        for i in range(len(created_nodes) - 1):
            a, b = created_nodes[i], created_nodes[i + 1]
            cat_a = available_types[a["type_key"]].category
            cat_b = available_types[b["type_key"]].category
            # If WAF/Firewall is listed BEFORE proxy/app, wire proxy/app PROTECTED_BY WAF!
            if a["type_key"] in ("waf", "waf_basic", "firewall", "firewall_basic", "fortigate", "paloalto_panos", "cloudflare_waf"):
                if _add_edge_safe(next_model, b["id"], a["id"], "PROTECTED_BY", "Ochrona brzegowa (AI)"):
                    actions.append({"kind": "add_relationship", "target": f"{b['name']} → {a['name']}", "summary": f"Połączono {b['name']} --PROTECTED_BY--> {a['name']}"})
            else:
                rk = _pick_rel_between(cat_a, cat_b, a["type_key"], b["type_key"])
                if _add_edge_safe(next_model, a["id"], b["id"], rk, "Relacja dodana przez AI"):
                    actions.append({"kind": "add_relationship", "target": f"{a['name']} → {b['name']}", "summary": f"Połączono {a['name']} --{rk}--> {b['name']}"})

    # Wire to explicitly mentioned existing targets (e.g. "Dodaj RabbitMQ i podepnij do API")
    if connect_targets:
        primary_new = created_nodes[0]
        p_cat = available_types[primary_new["type_key"]].category
        for ex in connect_targets:
            ex_cat = available_types[ex["type_key"]].category
            if primary_new["type_key"] in ("waf", "waf_basic", "firewall", "firewall_basic", "fortigate", "paloalto_panos", "cloudflare_waf"):
                src, tgt, rk = ex, primary_new, "PROTECTED_BY"
            elif p_cat in ("Database", "Cache", "Messaging", "Storage", "Observability"):
                src, tgt = ex, primary_new
                rk = _pick_rel_between(ex_cat, p_cat, ex["type_key"], primary_new["type_key"])
            else:
                src, tgt = primary_new, ex
                rk = _pick_rel_between(p_cat, ex_cat, primary_new["type_key"], ex["type_key"])
            if _add_edge_safe(next_model, src["id"], tgt["id"], rk, "Połączenie z istniejącym komponentem (AI)"):
                actions.append(
                    {
                        "kind": "add_relationship",
                        "target": f"{src['name']} → {tgt['name']}",
                        "summary": f"Połączono {src['name']} --{rk}--> {tgt['name']}",
                    }
                )

    reply = f"Przygotowałem plan zmian: dodano **{len(created_nodes)}** komponent(y) i utworzono **{sum(1 for a in actions if a['kind'] == 'add_relationship')}** relacji."
    return next_model, actions, reply


def _apply_llm_plan(
    req: AiAssistRequest,
    plan: dict[str, Any],
    available_types: dict[str, ComponentType],
    valid_rel_keys: set[str],
) -> tuple[dict, list[dict], str]:
    """Safely apply a structured JSON action plan returned by an external LLM."""
    next_model = copy.deepcopy(req.model.model_dump())
    actions: list[dict] = []
    used_names = {c["name"] for c in next_model["components"]}
    name_to_id = {c["name"].lower(): c["id"] for c in next_model["components"]}
    id_to_node = {c["id"]: c for c in next_model["components"]}

    max_x = max((int(c.get("layout", {}).get("x", 0)) for c in next_model["components"]), default=100)

    for idx, item in enumerate(plan.get("add_components") or []):
        if not isinstance(item, dict):
            continue
        tk = str(item.get("type_key") or "").strip()
        if tk not in available_types:
            continue
        ct = available_types[tk]
        nm = _unique_name(str(item.get("name") or ct.label), used_names)
        nid = f"ai-{uuid.uuid4().hex[:8]}"
        props = _filter_props(ct, item.get("properties") if isinstance(item.get("properties"), dict) else {})
        node = {
            "id": nid,
            "name": nm,
            "type_key": tk,
            "type_version": ct.version,
            "properties": props,
            "layout": {"x": max_x + 260 + (idx % 3) * 250, "y": 100 + (idx // 3) * 180},
        }
        next_model["components"].append(node)
        name_to_id[nm.lower()] = nid
        id_to_node[nid] = node
        actions.append({"kind": "add_component", "target": nm, "summary": f"Dodano {ct.label} ({nm})"})

    for item in plan.get("update_components") or []:
        if not isinstance(item, dict):
            continue
        ref = str(item.get("id") or item.get("name") or "").strip()
        target = id_to_node.get(ref) or id_to_node.get(name_to_id.get(ref.lower(), ""))
        if not target:
            continue
        ct = available_types[target["type_key"]]
        if isinstance(item.get("new_name"), str) and item["new_name"].strip() and item["new_name"].strip() not in used_names:
            target["name"] = item["new_name"].strip()
            used_names.add(target["name"])
        patch = _filter_props(ct, item.get("properties") if isinstance(item.get("properties"), dict) else {})
        target["properties"].update(patch)
        actions.append({"kind": "update_component", "target": target["name"], "summary": f"Zaktualizowano {target['name']} ({', '.join(patch.keys())})"})

    for item in plan.get("add_relationships") or []:
        if not isinstance(item, dict):
            continue
        sref = str(item.get("source") or "").strip()
        tref = str(item.get("target") or "").strip()
        rk = str(item.get("type_key") or "REQUIRES").strip().upper()
        if rk not in valid_rel_keys:
            rk = "REQUIRES"
        sid = sref if sref in id_to_node else name_to_id.get(sref.lower())
        tid = tref if tref in id_to_node else name_to_id.get(tref.lower())
        if sid and tid and _add_edge_safe(next_model, sid, tid, rk, "Relacja AI"):
            actions.append(
                {
                    "kind": "add_relationship",
                    "target": f"{id_to_node[sid]['name']} → {id_to_node[tid]['name']}",
                    "summary": f"Połączono {id_to_node[sid]['name']} --{rk}--> {id_to_node[tid]['name']}",
                }
            )

    for ref in plan.get("remove_components") or []:
        r = str(ref).strip()
        rid = r if r in id_to_node else name_to_id.get(r.lower())
        if rid and rid in id_to_node:
            nm = id_to_node[rid]["name"]
            next_model["components"] = [c for c in next_model["components"] if c["id"] != rid]
            next_model["relationships"] = [e for e in next_model["relationships"] if e["source"] != rid and e["target"] != rid]
            actions.append({"kind": "remove_component", "target": nm, "summary": f"Usunięto {nm}"})

    for item in plan.get("logical_objects") or []:
        if not isinstance(item, dict):
            continue
        cref = str(item.get("component") or req.selected_component_id or "").strip()
        target = id_to_node.get(cref) or id_to_node.get(name_to_id.get(cref.lower(), ""))
        if not target:
            continue
        ct = available_types[target["type_key"]]
        grp = str(item.get("group") or req.active_group or "").strip() or None
        bp = _ensure_logical_blueprint(target, ct, grp)
        active_g = grp if grp in bp["groups"] else bp["groups"][0]
        lbl_to_id = {str(n.get("label", "")).lower(): n["id"] for n in bp["nodes"] if n.get("group") == active_g}
        base_y = max((int(n.get("y", 40)) for n in bp["nodes"] if n.get("group") == active_g), default=20) + 115
        for nidx, nitem in enumerate(item.get("add_nodes") or []):
            if not isinstance(nitem, dict):
                continue
            lbl = str(nitem.get("label") or f"obj-{nidx + 1}").strip()
            kind = str(nitem.get("kind") or "route").strip()
            cfg = nitem.get("config") if isinstance(nitem.get("config"), dict) else {}
            nd = {
                "id": f"bp-{uuid.uuid4().hex[:6]}",
                "kind": kind,
                "label": lbl,
                "group": active_g,
                "x": 210 + (nidx % 3) * 255,
                "y": base_y + (nidx // 3) * 115,
                "config": cfg,
            }
            bp["nodes"].append(nd)
            lbl_to_id[lbl.lower()] = nd["id"]
            actions.append({"kind": "add_component", "target": f"{target['name']}:{lbl}", "summary": f"Dodano obiekt logiczny [{kind}] „{lbl}” w {target['name']}"})
        for witem in item.get("add_wires") or []:
            if not isinstance(witem, dict):
                continue
            s_id = lbl_to_id.get(str(witem.get("source") or "").strip().lower())
            t_id = lbl_to_id.get(str(witem.get("target") or "").strip().lower())
            ptype = str(witem.get("pinType") or "message").strip()
            if s_id and t_id and _add_bp_wire_safe(bp, s_id, t_id, ptype, witem.get("label")):
                actions.append({"kind": "add_relationship", "target": f"{witem.get('source')} → {witem.get('target')}", "summary": f"Połączono obiekty logiczne {witem.get('source')} → {witem.get('target')}"})

    reply = str(plan.get("reply") or f"Wykonano {len(actions)} operacji na modelu.")
    return next_model, actions, reply


def _call_external_llm(
    req: AiAssistRequest,
    available_types: dict[str, ComponentType],
    valid_rel_keys: set[str],
) -> dict[str, Any]:
    type_list = ", ".join(sorted(available_types.keys()))
    rel_list = ", ".join(sorted(valid_rel_keys))
    compact_model = {
        "components": [
            {"id": c.id, "name": c.name, "type_key": c.type_key, "properties": {k: v for k, v in c.properties.items() if k not in ("runtime_stack", "logical_blueprint")}}
            for c in req.model.components
        ],
        "relationships": [{"source": e.source, "target": e.target, "type_key": e.type_key} for e in req.model.relationships],
    }
    sys_prompt = (
        "You are InfraTwin Studio AI Architect. Respond ONLY with a valid JSON object (no markdown fences) matching:\n"
        '{"reply":"short Polish explanation","add_components":[{"name":"...","type_key":"...","properties":{}}],'
        '"update_components":[{"name":"existing name or id","properties":{}}],'
        '"add_relationships":[{"source":"name or id","target":"name or id","type_key":"..."}],'
        '"remove_components":["name or id"],'
        '"logical_objects":[{"component":"existing name or id","group":"/prod","add_nodes":[{"kind":"exchange|queue|dlx|topic|role|database|route|listener|policy|bucket","label":"...","config":{}}],"add_wires":[{"source":"node label","target":"node label","pinType":"message|dlx|data|route|auth|policy","label":"optional"}]}]}\n'
        f"Valid type_key values: {type_list}\n"
        f"Valid relationship type_key values: {rel_list}\n"
        f"Active UI context: {req.active_context or 'editor'}, selected_component_id: {req.selected_component_id}, active_group: {req.active_group}\n"
        f"Current model: {json.dumps(compact_model, ensure_ascii=False)}"
    )

    try:
        with httpx.Client(timeout=25.0, follow_redirects=False) as client:
            if req.provider == "gemini":
                if not req.api_key:
                    raise InvalidModel("Podaj klucz API Google Gemini lub przełącz tryb na Wbudowany Asystent AI.")
                try:
                    api_key = reject_control_chars(req.api_key.strip(), "api_key")
                    model_name = validate_llm_model_name(req.llm_model or "gemini-2.5-flash")
                except ValueError as exc:
                    raise InvalidModel(str(exc)) from exc
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
                resp = client.post(
                    url,
                    headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                    json={
                        "system_instruction": {"parts": [{"text": sys_prompt}]},
                        "contents": [{"role": "user", "parts": [{"text": req.prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
                    },
                )
                resp.raise_for_status()
                raw_txt = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
            else:
                # OpenAI / Ollama / OpenRouter compatible /chat/completions
                try:
                    base = validate_outbound_url(
                        (req.base_url or "https://api.openai.com/v1").rstrip("/"),
                        field_name="base_url",
                        allow_private=True,
                        block_internal_stack=True,
                    ).rstrip("/")
                    headers = {"Content-Type": "application/json"}
                    if req.api_key:
                        headers["Authorization"] = f"Bearer {reject_control_chars(req.api_key.strip(), 'api_key')}"
                except ValueError as exc:
                    raise InvalidModel(str(exc)) from exc
                resp = client.post(
                    f"{base}/chat/completions",
                    headers=headers,
                    json={
                        "model": req.llm_model or "gpt-4o-mini",
                        "temperature": 0.2,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": sys_prompt},
                            {"role": "user", "content": req.prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                raw_txt = resp.json()["choices"][0]["message"]["content"]
    except httpx.HTTPStatusError as exc:
        raise InvalidModel(f"Błąd zewnętrznego LLM (HTTP {exc.response.status_code}). Sprawdź klucz API / model lub użyj trybu wbudowanego.") from exc
    except httpx.RequestError as exc:
        raise InvalidModel(f"Nie udało się połączyć z endpointem LLM: {exc}") from exc

    cleaned = raw_txt.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise InvalidModel(f"Zewnętrzny LLM zwrócił niepoprawny JSON: {exc}") from exc


def run_ai_assistant(db: Session, req: AiAssistRequest) -> dict:
    available_types = {t.key: t for t in db.scalars(select(ComponentType).where(ComponentType.version == 1))}
    valid_rel_keys = {r.key for r in db.scalars(select(RelationshipType))}

    if req.provider == "local":
        next_model, actions, reply = _local_ai_architect(db, req, available_types)
    else:
        plan = _call_external_llm(req, available_types, valid_rel_keys)
        next_model, actions, reply = _apply_llm_plan(req, plan, available_types, valid_rel_keys)

    # Guarantee the resulting model is 100% schema- and graph-valid
    validate_model(db, Model.model_validate(next_model))
    return {
        "provider": req.provider,
        "reply": reply,
        "actions": actions,
        "model": next_model,
    }


_SEARCH_ENGINE_HOSTS = {
    "duckduckgo.com": "duckduckgo",
    "html.duckduckgo.com": "duckduckgo",
    "lite.duckduckgo.com": "duckduckgo",
    "bing.com": "bing",
    "search.yahoo.com": "yahoo",
    "search.brave.com": "brave",
}


def _manual_search_engine(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").removeprefix("www.").rstrip(".")
    except ValueError:
        return None
    path = parsed.path.rstrip("/")
    if re.fullmatch(r"google\.(?:com|[a-z]{2}|(?:co|com)\.[a-z]{2})", host):
        return "google" if path in ("", "/search", "/webhp") else None
    return _SEARCH_ENGINE_HOSTS.get(host) if path in ("", "/search", "/html", "/lite") else None


def _is_search_engine_url(url: str) -> bool:
    return _manual_search_engine(url) is not None


def _probe_doc_url_status(url: str) -> bool | None:
    """Best-effort live HTTP reachability check for official doc URLs.

    Returns True (reachable / bot-protected 403), False (definite 404/410 gone), or None (offline/timeout/pytest).
    """
    import os

    if os.getenv("PYTEST_CURRENT_TEST"):
        return None
    try:
        safe = validate_outbound_url(url, field_name="url", allow_private=False, block_internal_stack=True)
    except ValueError:
        return False
    try:
        with httpx.Client(
            timeout=2.2,
            follow_redirects=True,
            headers={"User-Agent": f"InfraTwin-Studio/{APP_VERSION}"},
        ) as c:
            resp = c.head(safe)
            if resp.status_code in (405, 501):
                resp = c.get(safe)
            if resp.status_code in (404, 410):
                return False
            if 200 <= resp.status_code < 400 or resp.status_code == 403:
                return True
            return None
    except httpx.HTTPError:
        return None


def _resolve_direct_manual(req: AiResolveManualRequest) -> dict | None:
    broken = (req.broken_url or "").strip()
    broken_norm = broken.rstrip("/")
    broken_is_search = bool(broken and _is_search_engine_url(broken))

    candidates = get_candidate_manual_urls(
        target_kind=req.target_kind,
        type_key=req.type_key,
        category=req.category,
        version=req.version,
        misconfig_code=req.misconfig_code,
        source_ref=req.source_ref,
    )

    llm_error_note = ""

    # Step 1: If external LLM is configured, ask it FIRST for a direct official doc URL (never a search engine!)
    if req.provider != "local":
        target_desc = (
            f"component '{req.label}' (type_key='{req.type_key}', version='{req.version or 'latest'}', category='{req.category or ''}')"
            if req.target_kind == "component"
            else (
                f"security misconfiguration '{req.misconfig_code}: {req.misconfig_title or ''}' "
                f"for component '{req.label}' (type_key='{req.type_key}', version='{req.version or 'latest'}', ref='{req.source_ref or ''}')"
            )
        )
        avoid_clause = (
            f" The previous URL '{broken}' did NOT work (or was a search page), so provide a DIFFERENT, currently valid direct official vendor/CIS/OWASP/NIST documentation URL."
            if broken
            else ""
        )
        sys_prompt = (
            "You are an infrastructure documentation assistant. Return ONLY a valid JSON object (no markdown fences) with:\n"
            '{"url":"https://...","title":"short Polish title","note":"1-sentence Polish explanation"}\n'
            "Strict Rules:\n"
            "1. URL MUST be a direct official vendor documentation, CIS Benchmark, NIST, RFC, GitHub docs, or OWASP page starting with https://.\n"
            "2. NEVER return search engine URLs (no duckduckgo.com, google.com, bing.com, yahoo.com)."
        )
        user_prompt = f"Find the best direct official documentation URL for {target_desc}.{avoid_clause}"

        try:
            with httpx.Client(timeout=20.0, follow_redirects=False) as client:
                if req.provider == "gemini":
                    if not req.api_key:
                        raise InvalidModel("Podaj klucz API Google Gemini w ustawieniach Asystenta AI (⚙) lub przełącz na tryb wbudowany.")
                    try:
                        api_key = reject_control_chars(req.api_key.strip(), "api_key")
                        model_name = validate_llm_model_name(req.llm_model or "gemini-2.5-flash")
                    except ValueError as exc:
                        raise InvalidModel(str(exc)) from exc
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
                    resp = client.post(
                        url,
                        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                        json={
                            "system_instruction": {"parts": [{"text": sys_prompt}]},
                            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
                        },
                    )
                    resp.raise_for_status()
                    raw_txt = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                else:
                    try:
                        base = validate_outbound_url(
                            (req.base_url or "https://api.openai.com/v1").rstrip("/"),
                            field_name="base_url",
                            allow_private=True,
                            block_internal_stack=True,
                        ).rstrip("/")
                        headers = {"Content-Type": "application/json"}
                        if req.api_key:
                            headers["Authorization"] = f"Bearer {reject_control_chars(req.api_key.strip(), 'api_key')}"
                    except ValueError as exc:
                        raise InvalidModel(str(exc)) from exc
                    resp = client.post(
                        f"{base}/chat/completions",
                        headers=headers,
                        json={
                            "model": req.llm_model or "gpt-4o-mini",
                            "temperature": 0.1,
                            "response_format": {"type": "json_object"},
                            "messages": [
                                {"role": "system", "content": sys_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                    resp.raise_for_status()
                    raw_txt = resp.json()["choices"][0]["message"]["content"]

            cleaned = raw_txt.strip()
            if cleaned.startswith("```"):
                cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL)
            parsed = json.loads(cleaned)
            found_url = validate_safe_http_url(str(parsed.get("url") or ""), field_name="url", max_length=1000)

            if (
                not _is_search_engine_url(found_url)
                and (broken_is_search or found_url.rstrip("/") != broken_norm)
                and _probe_doc_url_status(found_url) is not False
            ):
                return {
                    "provider": req.provider,
                    "url": found_url,
                    "title": str(parsed.get("title") or f"Dokumentacja {req.label}"),
                    "note": str(parsed.get("note") or f"Dobrano bezpośrednią oficjalną dokumentację przez {req.provider}."),
                }
            llm_error_note = "Zewnętrzny LLM nie zwrócił aktywnego bezpośredniego linku dokumentacji - dobrano adres z katalogu oficjalnych manuali. "
        except InvalidModel:
            raise
        except Exception:
            llm_error_note = "Zewnętrzny LLM był chwilowo niedostępny - dobrano adres z katalogu oficjalnych manuali. "

    # Step 2: Direct curated official documentation candidates (skip broken_url unless broken_url was DuckDuckGo!)
    for cand_url, cand_desc in candidates:
        if not broken_is_search and broken_norm and cand_url.rstrip("/") == broken_norm:
            continue
        reachable = _probe_doc_url_status(cand_url)
        if reachable is False:
            continue
        status_hint = " (zweryfikowano dostępność HTTP)" if reachable is True else ""
        return {
            "provider": req.provider if req.provider != "local" else "local",
            "url": cand_url,
            "title": req.misconfig_title or f"Dokumentacja {req.label}",
            "note": f"{llm_error_note}Dobrano bezpośredni link ({cand_desc}){status_hint}.",
        }

    return None


_MANUAL_SEARCH_ENGINES = {
    "google": ("Google", "https://www.google.com/search?q="),
    "duckduckgo": ("DuckDuckGo", "https://duckduckgo.com/?q="),
    "bing": ("Bing", "https://www.bing.com/search?q="),
}

_MANUAL_SEARCH_DOMAINS = {
    "owasp": ("OWASP", "owasp.org"),
    "nist": ("NIST", "csrc.nist.gov"),
    "cis": ("CIS Benchmarks", "cisecurity.org"),
    "wikipedia": ("Wikipedia", "wikipedia.org"),
}


def manual_source_key(url: str, source_order: list[str]) -> str:
    """Classify saved URLs using the same source keys as the manual resolver."""
    if not url:
        return ""
    engine = _manual_search_engine(url)
    if engine is None:
        return "product_docs"

    term = parse_qs(urlparse(url).query).get("q", [""])[0]
    site = re.search(r"(?:^|\s)site:([a-z0-9.-]+)\s*$", term, re.IGNORECASE)
    if site is None:
        return engine
    domain = site[1].lower().removeprefix("www.").rstrip(".")
    for source in source_order:
        if source not in _MANUAL_SEARCH_DOMAINS and not source.startswith("site:"):
            continue
        _, source_domain = _MANUAL_SEARCH_DOMAINS.get(source, ("", source.removeprefix("site:")))
        if source_domain.removeprefix("www.") == domain:
            return source
    return f"site:{domain}"


def _manual_search_links(req: AiResolveManualRequest, sources: list[str]) -> dict[str, dict[str, str]]:
    from urllib.parse import quote_plus

    terms = [req.label]
    if req.version:
        terms.append(req.version)
    if req.misconfig_title and req.misconfig_title != req.label:
        terms.append(req.misconfig_title)

    links = {}
    for source in sources:
        if source == "product_docs":
            continue
        if source in _MANUAL_SEARCH_ENGINES:
            label, base_url = _MANUAL_SEARCH_ENGINES[source]
            qualifier = "official documentation"
        else:
            domain = source.removeprefix("site:")
            label, domain = _MANUAL_SEARCH_DOMAINS.get(source, (domain, domain))
            _, base_url = _MANUAL_SEARCH_ENGINES["google"]
            qualifier = f"site:{domain}"
        links[source] = {"label": label, "url": base_url + quote_plus(" ".join([*terms, qualifier]))}
    return links


class ManualSourceUnavailable(InvalidModel):
    """The selected sources yielded no documentation URL."""


def resolve_manual_with_ai(req: AiResolveManualRequest) -> dict:
    sources = list(dict.fromkeys(req.source_order))
    supplementary = _manual_search_links(req, sources)
    for source in sources:
        if source == "product_docs":
            result = _resolve_direct_manual(req)
            if result:
                return {**result, "supplementary_sources": list(supplementary.values())}
            continue

        link = supplementary[source]
        return {
            "provider": req.provider,
            "url": link["url"],
            "title": req.misconfig_title or f"Wyszukiwanie dokumentacji: {req.label}",
            "note": f"Źródło uzupełniające · {link['label']}.",
            "supplementary_sources": list(supplementary.values()),
        }

    raise ManualSourceUnavailable("Nie znaleziono dokumentacji w wybranych źródłach.")
