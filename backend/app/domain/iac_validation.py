"""Deterministic Syntax & Semantic Validators for Generated IaC Artifacts.

Explicitly separates:
- `syntax_valid`: structural/parser validity (YAML, JSON, HCL)
- `semantic_valid`: domain & spec validity (OCI image syntax, zero dangling refs, zero startup cycles,
  zero host port conflicts, valid units, required K8s/TF fields, zero plaintext secrets)
- `production_ready`: NEVER derived solely from syntax validity; always reports verification boundaries honestly
  (e.g., offline generation does not run `docker pull`, `terraform apply`, or live cluster checks).
"""
from __future__ import annotations

import json
import re
from typing import Any

import yaml

from app.core.secrets import _is_secret_key_name
from app.domain.iac_catalog import (
    validate_cpu_value,
    validate_image_reference,
    validate_memory_value,
)
from app.domain.iac_compatibility import detect_startup_cycles

_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-?].*)?\}$")
_K8S_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
_ALLOWED_K8S_API_VERSIONS = frozenset({"v1", "apps/v1", "batch/v1", "networking.k8s.io/v1"})
_KNOWN_TF_RESOURCE_PREFIXES = (
    "docker_",
    "aws_",
    "azurerm_",
    "google_",
    "proxmox_",
    "kubernetes_",
    "fortios_",
    "cloudflare_",
)
_HCL_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_-]*$")


def _is_plaintext_secret_env(key: str, value: Any) -> bool:
    if not _is_secret_key_name(key):
        return False
    if value is None:
        return False
    s = str(value).strip()
    if not s:
        return False
    if _ENV_PLACEHOLDER_RE.match(s) or s == "[REDACTED]":
        return False
    return True


def _parse_compose_port_binding(entry: Any) -> tuple[str, int, str] | None:
    """Return `(host_ip, host_port, protocol)` for a published Compose port entry, or None if not bound to host."""
    if isinstance(entry, dict):
        pub = entry.get("published")
        if pub is None:
            return None
        try:
            host_port = int(str(pub))
        except ValueError:
            return None
        host_ip = str(entry.get("host_ip") or "0.0.0.0")  # noqa: S104
        proto = str(entry.get("protocol") or "tcp").lower()
        return host_ip, host_port, proto

    if isinstance(entry, (int, str)):
        raw = str(entry).strip()
        proto = "tcp"
        if "/" in raw:
            raw, proto = raw.rsplit("/", 1)
            proto = proto.lower()
        parts = raw.split(":")
        if len(parts) == 3:
            host_ip, pub, _cont = parts
            if pub.isdigit():
                return host_ip, int(pub), proto
        elif len(parts) == 2:
            pub, _cont = parts
            if pub.isdigit():
                return "0.0.0.0", int(pub), proto  # noqa: S104
    return None


def validate_docker_compose_artifact(content: str) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    def add_err(code: str, msg: str, service: str | None = None) -> None:
        errors.append({"code": code, "severity": "error", "component_id": service, "message": msg})

    def add_warn(code: str, msg: str, service: str | None = None) -> None:
        warnings.append({"code": code, "severity": "warning", "component_id": service, "message": msg})

    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        add_err("YAML_SYNTAX_ERROR", f"Błąd składni YAML Docker Compose: {exc}")
        return {
            "syntax_valid": False,
            "semantic_valid": False,
            "production_ready": False,
            "readiness_note": "Artefakt zawiera błąd składni YAML.",
            "checks": [{"name": "yaml_parse", "passed": False}],
            "errors": errors,
            "warnings": warnings,
        }

    syntax_valid = isinstance(doc, dict) and isinstance(doc.get("services"), dict)
    checks.append({"name": "yaml_parse", "passed": syntax_valid})
    if not syntax_valid:
        add_err("COMPOSE_STRUCTURE_ERROR", "Dokument Docker Compose musi być obiektem zawierającym sekcję `services:`.")
        return {
            "syntax_valid": False,
            "semantic_valid": False,
            "production_ready": False,
            "readiness_note": "Brak poprawnej struktury Docker Compose.",
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }

    services: dict[str, Any] = doc["services"]
    top_networks = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    top_volumes = doc.get("volumes") if isinstance(doc.get("volumes"), dict) else {}
    top_secrets = doc.get("secrets") if isinstance(doc.get("secrets"), dict) else {}
    top_configs = doc.get("configs") if isinstance(doc.get("configs"), dict) else {}

    depends_adj: dict[str, list[str]] = {}
    bound_ports: dict[tuple[int, str], list[tuple[str, str]]] = {}

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            add_err("COMPOSE_SERVICE_TYPE", f"Usługa '{svc_name}' musi być mapowaniem YAML.", svc_name)
            continue

        # 1. Image or build validation
        img = svc_cfg.get("image")
        bld = svc_cfg.get("build")
        if img is not None:
            res_img = validate_image_reference(str(img))
            if not res_img.valid:
                for e in res_img.errors:
                    add_err("INVALID_IMAGE_REFERENCE", f"[{svc_name}] {e}", svc_name)
            for w in res_img.warnings:
                add_warn("IMAGE_TAG_WARNING", f"[{svc_name}] {w}", svc_name)
        elif bld is None:
            add_err("MISSING_IMAGE_OR_BUILD", f"Usługa '{svc_name}' nie posiada ani `image`, ani `build`.", svc_name)

        # 2. depends_on integrity & healthcheck consistency
        deps = svc_cfg.get("depends_on")
        dep_targets: list[str] = []
        if isinstance(deps, list):
            for d in deps:
                ds = str(d)
                dep_targets.append(ds)
                if ds not in services:
                    add_err("DANGLING_DEPENDS_ON", f"Usługa '{svc_name}' wskazuje w `depends_on` na nieistniejącą usługę '{ds}'.", svc_name)
        elif isinstance(deps, dict):
            for d, dcfg in deps.items():
                ds = str(d)
                dep_targets.append(ds)
                if ds not in services:
                    add_err("DANGLING_DEPENDS_ON", f"Usługa '{svc_name}' wskazuje w `depends_on` na nieistniejącą usługę '{ds}'.", svc_name)
                elif isinstance(dcfg, dict) and dcfg.get("condition") == "service_healthy":
                    tgt_cfg = services.get(ds)
                    if not isinstance(tgt_cfg, dict) or not tgt_cfg.get("healthcheck"):
                        add_err(
                            "HEALTHY_WITHOUT_HEALTHCHECK",
                            f"Usługa '{svc_name}' wymaga `condition: service_healthy` od '{ds}', która nie ma zdefiniowanego `healthcheck`.",
                            svc_name,
                        )
        depends_adj[svc_name] = dep_targets

        # 3. Network references
        svc_nets = svc_cfg.get("networks")
        net_names: list[str] = []
        if isinstance(svc_nets, list):
            net_names = [str(n) for n in svc_nets]
        elif isinstance(svc_nets, dict):
            net_names = [str(n) for n in svc_nets.keys()]
        for nname in net_names:
            if nname not in top_networks:
                add_err("DANGLING_NETWORK_REF", f"Usługa '{svc_name}' odwołuje się do niezdefiniowanej sieci '{nname}'.", svc_name)

        # 4. Volume references (named volumes must exist in top-level volumes:)
        svc_vols = svc_cfg.get("volumes") if isinstance(svc_cfg.get("volumes"), list) else []
        for v in svc_vols:
            vsrc: str | None = None
            is_named = False
            if isinstance(v, str) and ":" in v:
                vsrc = v.split(":", 1)[0].strip()
                is_named = bool(vsrc) and not vsrc.startswith(("/", ".", "~")) and "\\" not in vsrc
            elif isinstance(v, dict) and v.get("type", "volume") == "volume" and v.get("source"):
                vsrc = str(v["source"])
                is_named = True
            if is_named and vsrc and vsrc not in top_volumes:
                add_err("DANGLING_VOLUME_REF", f"Usługa '{svc_name}' używa wolumenu '{vsrc}' niezdefiniowanego w sekcji `volumes:`.", svc_name)

        # 5. Secrets & configs references
        for sec_entry in (svc_cfg.get("secrets") or []):
            sname = sec_entry if isinstance(sec_entry, str) else (sec_entry.get("source") if isinstance(sec_entry, dict) else None)
            if sname and sname not in top_secrets:
                add_err("DANGLING_SECRET_REF", f"Usługa '{svc_name}' odwołuje się do niezdefiniowanego sekretu '{sname}'.", svc_name)
        for cfg_entry in (svc_cfg.get("configs") or []):
            cname = cfg_entry if isinstance(cfg_entry, str) else (cfg_entry.get("source") if isinstance(cfg_entry, dict) else None)
            if cname and cname not in top_configs:
                add_err("DANGLING_CONFIG_REF", f"Usługa '{svc_name}' odwołuje się do niezdefiniowanej konfiguracji '{cname}'.", svc_name)

        # 6. Host port conflict check
        for p_entry in (svc_cfg.get("ports") or []):
            parsed_port = _parse_compose_port_binding(p_entry)
            if parsed_port is None:
                continue
            hip, hport, proto = parsed_port
            existing = bound_ports.setdefault((hport, proto), [])
            for prev_svc, prev_ip in existing:
                if prev_ip == hip or prev_ip == "0.0.0.0" or hip == "0.0.0.0":  # noqa: S104
                    add_err(
                        "PORT_CONFLICT",
                        f"Konflikt portu hosta {hport}/{proto} pomiędzy usługami '{prev_svc}' ({prev_ip}) i '{svc_name}' ({hip}).",
                        svc_name,
                    )
            existing.append((svc_name, hip))

        # 7. Resource unit validation
        deploy = svc_cfg.get("deploy") if isinstance(svc_cfg.get("deploy"), dict) else {}
        resources = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
        for rblock_name in ("limits", "reservations"):
            rblock = resources.get(rblock_name)
            if isinstance(rblock, dict):
                _, cpu_err = validate_cpu_value(rblock.get("cpus"))
                if cpu_err:
                    add_err("INVALID_RESOURCE_UNIT", f"[{svc_name}] deploy.resources.{rblock_name}.cpus: {cpu_err}", svc_name)
                _, mem_err = validate_memory_value(rblock.get("memory"), target="docker_compose")
                if mem_err:
                    add_err("INVALID_RESOURCE_UNIT", f"[{svc_name}] deploy.resources.{rblock_name}.memory: {mem_err}", svc_name)

        # 8. Plaintext secret check in environment
        env = svc_cfg.get("environment")
        env_pairs: list[tuple[str, Any]] = []
        if isinstance(env, dict):
            env_pairs = [(str(k), v) for k, v in env.items()]
        elif isinstance(env, list):
            for item in env:
                if isinstance(item, str) and "=" in item:
                    k, v = item.split("=", 1)
                    env_pairs.append((k.strip(), v.strip()))
        for ek, ev in env_pairs:
            if _is_plaintext_secret_env(ek, ev):
                add_err(
                    "PLAINTEXT_SECRET_IN_IAC",
                    f"Usługa '{svc_name}' zawiera jawny sekret w zmiennej środowiskowej '{ek}'. Użyj `${{{ek}}}` lub Docker secrets.",
                    svc_name,
                )

    # 9. Startup cycle check
    cycles = detect_startup_cycles(depends_adj)
    for cyc in cycles:
        add_err("CYCLIC_STARTUP_DEPENDENCY", f"Wykryto cykliczną zależność `depends_on`: {' -> '.join(cyc)}.")

    # 10. Network configuration consistency (`external: true` must not also define `ipam` or `driver`)
    for nname, ncfg in top_networks.items():
        if isinstance(ncfg, dict) and ncfg.get("external") is True:
            if "driver" in ncfg or "ipam" in ncfg:
                add_err(
                    "EXTERNAL_NETWORK_CONFLICT",
                    f"Sieć '{nname}' ma `external: true` i nie powinna jednocześnie deklarować `driver` ani `ipam`.",
                )

    semantic_valid = len(errors) == 0
    checks.extend(
        [
            {"name": "image_syntax", "passed": not any(e["code"] == "INVALID_IMAGE_REFERENCE" for e in errors)},
            {"name": "depends_on_integrity", "passed": not any(e["code"] in ("DANGLING_DEPENDS_ON", "CYCLIC_STARTUP_DEPENDENCY", "HEALTHY_WITHOUT_HEALTHCHECK") for e in errors)},
            {"name": "network_and_volume_refs", "passed": not any(e["code"] in ("DANGLING_NETWORK_REF", "DANGLING_VOLUME_REF", "EXTERNAL_NETWORK_CONFLICT") for e in errors)},
            {"name": "port_conflicts", "passed": not any(e["code"] == "PORT_CONFLICT" for e in errors)},
            {"name": "secret_hygiene", "passed": not any(e["code"] == "PLAINTEXT_SECRET_IN_IAC" for e in errors)},
            {"name": "registry_image_existence", "passed": None, "status": "NOT_CHECKED", "note": "Generator offline nie wykonuje `docker pull` ani weryfikacji zdalnego rejestru."},
        ]
    )

    return {
        "syntax_valid": syntax_valid,
        "semantic_valid": semantic_valid,
        "production_ready": False,
        "readiness_note": (
            "Poprawność składniowa i semantyczna została zweryfikowana lokalnie. "
            "Artefakt NIE jest automatycznie uznany za gotowy produkcyjnie (wymaga dostarczenia sekretów, "
            "weryfikacji dostępności obrazów w rejestrze oraz przeglądu polityk sieciowych i kopii zapasowych)."
            if semantic_valid
            else "Wykryto błędy semantyczne w wygenerowanym artefakcie Docker Compose."
        ),
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def validate_kubernetes_artifact(content: str) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    def add_err(code: str, msg: str, comp: str | None = None) -> None:
        errors.append({"code": code, "severity": "error", "component_id": comp, "message": msg})

    try:
        docs = [d for d in yaml.safe_load_all(content) if d is not None]
    except yaml.YAMLError as exc:
        add_err("YAML_SYNTAX_ERROR", f"Błąd składni YAML (Kubernetes): {exc}")
        return {
            "syntax_valid": False,
            "semantic_valid": False,
            "production_ready": False,
            "readiness_note": "Artefakt Kubernetes zawiera błąd składni YAML.",
            "checks": [{"name": "yaml_parse", "passed": False}],
            "errors": errors,
            "warnings": warnings,
        }

    syntax_valid = all(isinstance(d, dict) for d in docs)
    checks.append({"name": "yaml_parse", "passed": syntax_valid})

    for idx, doc in enumerate(docs):
        if not isinstance(doc, dict):
            add_err("K8S_DOC_TYPE", f"Manifest #{idx + 1} nie jest obiektem YAML.")
            continue
        api_ver = str(doc.get("apiVersion") or "")
        kind = str(doc.get("kind") or "")
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        name = str(meta.get("name") or "")
        if api_ver not in _ALLOWED_K8S_API_VERSIONS:
            add_err("K8S_UNSUPPORTED_APIVERSION", f"Nieobsługiwana lub fikcyjna wersja API '{api_ver}' dla {kind}/{name}.", name)
        if not name or not _K8S_DNS_LABEL_RE.match(name):
            add_err("K8S_INVALID_NAME", f"Nazwa zasobu Kubernetes '{name}' narusza RFC-1123.", name)
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        if kind == "StatefulSet" and not spec.get("serviceName"):
            add_err("K8S_STATEFULSET_MISSING_SERVICENAME", f"StatefulSet '{name}' wymaga pola `spec.serviceName`.", name)
        if kind in ("Deployment", "StatefulSet", "DaemonSet"):
            sel = (spec.get("selector") or {}).get("matchLabels") or {}
            tpl_labels = ((spec.get("template") or {}).get("metadata") or {}).get("labels") or {}
            for lk, lv in sel.items():
                if tpl_labels.get(lk) != lv:
                    add_err("K8S_SELECTOR_MISMATCH", f"{kind} '{name}': selector.matchLabels nie pasuje do template.metadata.labels.", name)
            pod_spec = (spec.get("template") or {}).get("spec") or {}
            for c in pod_spec.get("containers") or []:
                if isinstance(c, dict):
                    res_img = validate_image_reference(str(c.get("image") or ""))
                    if not res_img.valid:
                        for e in res_img.errors:
                            add_err("INVALID_IMAGE_REFERENCE", f"[{kind}/{name}] {e}", name)
                    for env_item in c.get("env") or []:
                        if isinstance(env_item, dict) and "value" in env_item:
                            if _is_plaintext_secret_env(str(env_item.get("name") or ""), env_item.get("value")):
                                add_err("PLAINTEXT_SECRET_IN_IAC", f"[{kind}/{name}] Jawny sekret w env '{env_item.get('name')}'.", name)

    semantic_valid = syntax_valid and len(errors) == 0
    checks.extend(
        [
            {"name": "k8s_schema_rules", "passed": semantic_valid},
            {"name": "cluster_apply_dry_run", "passed": None, "status": "NOT_CHECKED", "note": "Generator nie uruchamia `kubectl apply`."},
        ]
    )
    return {
        "syntax_valid": syntax_valid,
        "semantic_valid": semantic_valid,
        "production_ready": False,
        "readiness_note": (
            "Manifesty Kubernetes są poprawne składniowo i semantycznie w ramach walidacji statycznej; "
            "przed wdrożeniem wymagają konfiguracji Secretów, StorageClass, RBAC i sond gotowości w docelowym klastrze."
            if semantic_valid
            else "Wykryto błędy semantyczne w manifestach Kubernetes."
        ),
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def _check_hcl_balance(content: str) -> bool:
    brace = 0
    bracket = 0
    in_str = False
    escaped = False
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == "#" or (ch == "/" and i + 1 < n and content[i + 1] == "/"):
                while i < n and content[i] != "\n":
                    i += 1
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                brace += 1
            elif ch == "}":
                brace -= 1
                if brace < 0:
                    return False
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket -= 1
                if bracket < 0:
                    return False
        i += 1
    return not in_str and brace == 0 and bracket == 0


def validate_terraform_artifact(content: str) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    def add_err(code: str, msg: str, comp: str | None = None) -> None:
        errors.append({"code": code, "severity": "error", "component_id": comp, "message": msg})

    balanced = _check_hcl_balance(content)
    checks.append({"name": "hcl_brace_balance", "passed": balanced})
    if not balanced:
        add_err("HCL_SYNTAX_ERROR", "Niezbalansowane nawiasy lub nie zamknięte literały w kodzie Terraform HCL.")

    declared_blocks: set[str] = set()
    res_pattern = re.compile(r'^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
    for m in res_pattern.finditer(content):
        kind, rtype, rname = m.group(1), m.group(2), m.group(3)
        if not _HCL_IDENT_RE.match(rname):
            add_err("HCL_INVALID_IDENTIFIER", f"Nieprawidłowy identyfikator HCL '{rname}' dla {kind} {rtype}.", rname)
        if kind == "resource" and not rtype.startswith(_KNOWN_TF_RESOURCE_PREFIXES):
            add_err("TF_UNKNOWN_RESOURCE_TYPE", f"Nieznany lub niezweryfikowany typ zasobu Terraform '{rtype}'.", rname)
        key = f"{kind}.{rtype}.{rname}"
        if key in declared_blocks:
            add_err("TF_DUPLICATE_RESOURCE", f"Zduplikowana deklaracja {kind} \"{rtype}\" \"{rname}\".", rname)
        declared_blocks.add(key)

    mod_pattern = re.compile(r'^\s*module\s+"([^"]+)"\s*\{', re.MULTILINE)
    for m in mod_pattern.finditer(content):
        mname = m.group(1)
        if not _HCL_IDENT_RE.match(mname):
            add_err("HCL_INVALID_IDENTIFIER", f"Nieprawidłowa nazwa modułu HCL '{mname}'.", mname)
        declared_blocks.add(f"module.{mname}")

    # Verify depends_on references exist in declared blocks
    dep_list_pattern = re.compile(r"depends_on\s*=\s*\[([^\]]*)\]", re.MULTILINE | re.DOTALL)
    for m in dep_list_pattern.finditer(content):
        for raw_ref in m.group(1).split(","):
            ref = raw_ref.strip()
            if not ref:
                continue
            parts = ref.split(".")
            if len(parts) == 2:
                if parts[0] == "module":
                    if f"module.{parts[1]}" not in declared_blocks:
                        add_err("TF_DANGLING_DEPENDS_ON", f"Odwołanie `depends_on` do nieistniejącego modułu '{ref}'.")
                elif f"resource.{parts[0]}.{parts[1]}" not in declared_blocks:
                    add_err("TF_DANGLING_DEPENDS_ON", f"Odwołanie `depends_on` do nieistniejącego zasobu '{ref}'.")
            elif len(parts) == 3 and parts[0] == "data":
                if f"data.{parts[1]}.{parts[2]}" not in declared_blocks:
                    add_err("TF_DANGLING_DEPENDS_ON", f"Odwołanie `depends_on` do nieistniejącego data source '{ref}'.")

    # Plaintext secret hygiene scan in HCL attribute assignments
    tf_secret_assign = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"\n]+)"', re.MULTILINE)
    for m in tf_secret_assign.finditer(content):
        attr_key, attr_val = m.group(1), m.group(2).strip()
        if _is_secret_key_name(attr_key) and attr_val and attr_val != "[REDACTED]" and not _ENV_PLACEHOLDER_RE.match(attr_val):
            add_err(
                "PLAINTEXT_SECRET_IN_IAC",
                f"Wykryto jawny sekret w atrybucie Terraform '{attr_key}'. Użyj zmiennej `var.*` z `sensitive = true`.",
            )

    semantic_valid = balanced and len(errors) == 0
    checks.extend(
        [
            {"name": "terraform_resource_types", "passed": not any(e["code"] == "TF_UNKNOWN_RESOURCE_TYPE" for e in errors)},
            {"name": "terraform_refs", "passed": not any(e["code"] == "TF_DANGLING_DEPENDS_ON" for e in errors)},
            {"name": "secret_hygiene", "passed": not any(e["code"] == "PLAINTEXT_SECRET_IN_IAC" for e in errors)},
            {"name": "terraform_apply", "passed": None, "status": "NOT_CHECKED", "note": "Generator nie uruchamia `terraform apply` ani pobierania providerów."},
        ]
    )
    return {
        "syntax_valid": balanced,
        "semantic_valid": semantic_valid,
        "production_ready": False,
        "readiness_note": (
            "Kod Terraform HCL przeszedł walidację statyczną; przed wdrożeniem uruchom `terraform fmt`, `terraform validate` "
            "oraz `terraform plan` z docelowymi zmiennymi i backendem stanu."
            if semantic_valid
            else "Wykryto błędy w wygenerowanym kodzie Terraform HCL."
        ),
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def validate_native_config_artifact(content: str, filename: str) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    syntax_valid = True
    if filename.endswith(".json"):
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            syntax_valid = False
            errors.append({"code": "JSON_SYNTAX_ERROR", "severity": "error", "component_id": None, "message": str(exc)})
    elif filename.endswith((".yaml", ".yml")):
        try:
            yaml.safe_load(content)
        except yaml.YAMLError as exc:
            syntax_valid = False
            errors.append({"code": "YAML_SYNTAX_ERROR", "severity": "error", "component_id": None, "message": str(exc)})
    elif filename.endswith(".conf"):
        if content.count("{") != content.count("}"):
            syntax_valid = False
            errors.append({"code": "CONF_SYNTAX_ERROR", "severity": "error", "component_id": None, "message": "Niezbalansowane nawiasy `{}` w konfiguracji."})

    return {
        "syntax_valid": syntax_valid,
        "semantic_valid": syntax_valid and len(errors) == 0,
        "production_ready": False,
        "readiness_note": "Konfiguracja natywna wygenerowana deterministycznie; wymaga weryfikacji przed wdrożeniem.",
        "checks": [{"name": "native_syntax", "passed": syntax_valid}],
        "errors": errors,
        "warnings": [],
    }
