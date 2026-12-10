"""Normalize supported Ansible exports without executing playbooks or inventory scripts."""
from collections import defaultdict
from ipaddress import ip_address
import json
from math import isfinite
import re
import shlex
from typing import Any

import yaml

from app.domain.discovery_inventory import InventoryResource
from app.domain.validation import InvalidModel

_SETUP_HEADER = re.compile(r"(?m)^([^\s|]+)\s*\|\s*SUCCESS\s*=>\s*(?=\{)")
_INI_NUMERIC = {"cpu_cores": int, "memory_gb": float, "storage_gb": float, "replica_count": int}


def _valid_number(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= 10**30 and isfinite(value)


def _address(facts: dict) -> str:
    candidates = [facts.get("ansible_host")]
    for key in ("ansible_default_ipv4", "ansible_default_ipv6"):
        value = facts.get(key)
        if isinstance(value, dict):
            candidates.append(value.get("address"))
    for value in candidates:
        if isinstance(value, str) and value.strip() and not any(char.isspace() or not char.isprintable() for char in value):
            return value[:253]
    return ""


def _facts_properties(facts: dict) -> tuple[dict, list[dict]]:
    props: dict[str, Any] = {}
    stack: list[dict] = []
    nested = facts.get("ansible_facts")
    if isinstance(nested, dict):
        aliases = {f"ansible_{k}": v for k, v in nested.items() if isinstance(k, str) and not k.startswith("ansible_")}
        facts = {**facts, **aliases, **nested}
    for key in ("storage_gb", "replica_count", "location", "network_zone"):
        if isinstance(facts.get(key), str) and key in ("location", "network_zone"):
            props[key] = facts[key]
        elif _valid_number(facts.get(key)) and key in ("storage_gb", "replica_count"):
            props[key] = int(facts[key]) if key == "replica_count" else facts[key]

    vcpus = facts.get("ansible_processor_vcpus") or facts.get("ansible_processor_cores") or facts.get("cpu_cores")
    if _valid_number(vcpus) and vcpus > 0:
        props["cpu_cores"] = int(round(vcpus))

    mem_mb = facts.get("ansible_memtotal_mb")
    if _valid_number(mem_mb) and mem_mb > 0:
        props["memory_gb"] = round(float(mem_mb) / 1024.0, 1)
    elif _valid_number(facts.get("memory_gb")):
        props["memory_gb"] = float(facts["memory_gb"])

    # Sum disk sizes from ansible_mounts or ansible_devices
    mounts = facts.get("ansible_mounts")
    if isinstance(mounts, list) and mounts:
        total_bytes = sum(
            float(m.get("size_total", 0))
            for m in mounts
            if isinstance(m, dict) and _valid_number(m.get("size_total"))
        )
        if total_bytes > 0:
            props["storage_gb"] = round(total_bytes / (1024.0 ** 3), 1)

    distro = facts.get("ansible_distribution")
    distro_ver = facts.get("ansible_distribution_version")
    if distro and distro_ver:
        props["version"] = f"{distro_ver}"
        props["description"] = f"Ansible setup: {distro} {distro_ver} (kernel {facts.get('ansible_kernel', '?')})"
    elif facts.get("version"):
        props["version"] = str(facts["version"])

    # Runtime stack items detected from Ansible facts
    py_ver = facts.get("ansible_python_version")
    if isinstance(py_ver, str) and py_ver:
        stack.append(
            {
                "id": "rt-py-ansible",
                "key": "python_runtime",
                "product_key": "python_runtime",
                "name": "Python Runtime (CPython)",
                "role": "runtime",
                "representation": "embedded",
                "relation_kind": "installed",
                "origin": "discovered",
                "version": py_ver,
                "product_version": py_ver,
                "enabled": True,
                "patch_level": "outdated" if py_ver.startswith(("3.8", "3.9", "3.10")) else "unknown",
                "cve_product": "python_runtime",
            }
        )
    if facts.get("openssl_version"):
        ov = str(facts["openssl_version"])
        stack.append(
            {
                "id": "rt-openssl-ansible",
                "key": "openssl",
                "product_key": "openssl",
                "name": "OpenSSL (TLS / Crypto)",
                "role": "crypto",
                "representation": "embedded",
                "relation_kind": "installed",
                "origin": "discovered",
                "version": ov,
                "product_version": ov,
                "enabled": True,
                "patch_level": "eol" if ov.startswith("1.") else "unknown",
                "cve_product": "openssl",
            }
        )
    if facts.get("erlang_version"):
        ev = str(facts["erlang_version"])
        stack.append(
            {
                "id": "rt-erlang-ansible",
                "key": "erlang_otp",
                "product_key": "erlang_otp",
                "name": "Erlang/OTP Runtime",
                "role": "runtime",
                "representation": "embedded",
                "relation_kind": "installed",
                "origin": "discovered",
                "version": ev,
                "product_version": ev,
                "enabled": True,
                "patch_level": "outdated" if ev.startswith(("24.", "25.")) else "unknown",
                "cve_product": "erlang_otp",
            }
        )

    address = _address(facts)
    if address:
        props["inventory_address"] = address
    return props, stack


def _ini_inventory(text: str) -> dict:
    groups: dict = defaultdict(lambda: {"hosts": {}})
    section = "ungrouped"
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section.endswith(":vars"):
            continue
        try:
            columns = shlex.split(line, comments=True)
        except ValueError as exc:
            raise InvalidModel("Nieprawidłowy wiersz inwentarza Ansible INI.") from exc
        if not columns:
            continue
        if section.endswith(":children"):
            groups[section.removesuffix(":children")].setdefault("children", []).append(columns[0])
            continue
        host = columns[0]
        if not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
            raise InvalidModel("Nieobsługiwana nazwa hosta w Ansible INI. Wyeksportuj inventory jako JSON.")
        values = groups[section]["hosts"].setdefault(host, {})
        for token in columns[1:]:
            key, _, value = token.partition("=")
            if key in _INI_NUMERIC:
                try:
                    values[key] = _INI_NUMERIC[key](value)
                except ValueError:
                    continue
            elif key in ("version", "location", "network_zone", "ansible_host"):
                values[key] = value
    return groups


def _inventory_hosts(doc: dict) -> tuple[dict[str, dict], dict[str, set[str]]] | None:
    meta = doc.get("_meta")
    hostvars = meta.get("hostvars") if isinstance(meta, dict) else None
    groups = [
        (name, group) for name, group in doc.items()
        if name != "_meta" and isinstance(group, dict) and ("hosts" in group or "children" in group)
    ]
    if not groups and not isinstance(hostvars, dict):
        return None

    hosts: dict[str, dict] = {}
    host_groups: dict[str, set[str]] = defaultdict(set)
    group_parents: dict[str, set[str]] = defaultdict(set)
    seen_groups = set()
    while groups:
        group_name, group = groups.pop()
        marker = (group_name, id(group))
        if marker in seen_groups:
            continue
        seen_groups.add(marker)
        members = group.get("hosts")
        if isinstance(members, list):
            members = {host: {} for host in members if isinstance(host, str)}
        if isinstance(members, dict):
            for host, values in members.items():
                if isinstance(host, str) and host.strip():
                    host_groups[host].add(str(group_name))
                    hosts.setdefault(host, {}).update(values if isinstance(values, dict) else {})
        children = group.get("children")
        if isinstance(children, dict):
            groups.extend((name, child) for name, child in children.items() if isinstance(child, dict))
        if isinstance(children, (list, dict)):
            for child in children:
                if isinstance(child, str):
                    group_parents[child].add(str(group_name))

    if isinstance(hostvars, dict):
        for host, values in hostvars.items():
            if isinstance(host, str) and host.strip() and isinstance(values, dict):
                hosts.setdefault(host, {}).update(values)

    for memberships in host_groups.values():
        pending = list(memberships)
        while pending:
            additional = group_parents[pending.pop()] - memberships
            pending.extend(additional)
            memberships.update(additional)
        memberships.discard("all")
    return hosts, host_groups


def extract_ansible_discovery(payload: str) -> tuple[dict, list[dict], list[InventoryResource], str]:
    headers = list(_SETUP_HEADER.finditer(payload))
    if headers and headers[0].start() == 0:
        try:
            hosts = {
                header[1]: json.loads(payload[header.end():headers[index + 1].start() if index + 1 < len(headers) else len(payload)])
                for index, header in enumerate(headers)
            }
        except json.JSONDecodeError as exc:
            raise InvalidModel("Wynik Ansible setup musi zawierać poprawny JSON dla każdego hosta.") from exc
        if len(hosts) != len(headers) or any(not isinstance(value, dict) for value in hosts.values()):
            raise InvalidModel("Wynik Ansible setup zawiera nieprawidłowy lub powtórzony rekord hosta.")
        doc = next(iter(hosts.values())) if len(hosts) == 1 else {"_meta": {"hostvars": hosts}}
    else:
        try:
            doc = json.loads(payload)
        except json.JSONDecodeError:
            try:
                doc = yaml.safe_load(payload)
            except yaml.YAMLError:
                doc = None
            if not isinstance(doc, dict):
                doc = _ini_inventory(payload)

    if not isinstance(doc, dict) or not doc:
        raise InvalidModel("Oczekiwano faktów Ansible lub inwentarza z hostami.")
    inventory = _inventory_hosts(doc)
    if inventory is None:
        props, stack = _facts_properties(doc)
        if "inventory_address" in props:
            try:
                is_public = ip_address(props["inventory_address"]).is_global
            except ValueError:
                pass
            else:
                props["exposed_public"] = is_public
                props["network_zone"] = "public_dmz" if is_public else "app_internal"
        facts = doc.get("ansible_facts") if isinstance(doc.get("ansible_facts"), dict) else doc
        label = facts.get("ansible_fqdn") or facts.get("ansible_hostname") or "host"
        return props, stack, [], f"Ansible Facts ({label})"

    hosts, memberships = inventory
    if not hosts:
        raise InvalidModel("Inwentarz Ansible nie zawiera hostów.")
    resources = []
    for host, facts in sorted(hosts.items()):
        props, stack = _facts_properties(facts)
        if memberships[host]:
            props["inventory_groups"] = ", ".join(sorted(memberships[host]))
        if stack:
            props["runtime_stack"] = stack
        resources.append(InventoryResource(host, host.strip()[:120], "server_basic", props))
    return {}, [], resources, f"Ansible Inventory ({len(resources)} hostów)"
