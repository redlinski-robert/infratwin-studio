"""Normalize Proxmox resource listings for both file and API import."""
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.domain.discovery_inventory import InventoryResource, PROXMOX_GUEST_TYPES
from app.domain.validation import InvalidModel

_TYPE_KEYS = {
    "node": "physical_server",
    **PROXMOX_GUEST_TYPES,
    "storage": "proxmox_storage",
    "sdn": "proxmox_network",
    "network": "proxmox_network",
}


@dataclass
class ProxmoxDiscovery:
    summary: str
    properties: dict = field(default_factory=dict)
    runtime_stack: list[dict] = field(default_factory=list)
    resources: list[InventoryResource] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def proxmox_inventory_url(url: str) -> str:
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    if not path or path.endswith("/api2/json"):
        api_path = path or "/api2/json"
        return parts._replace(path=f"{api_path}/cluster/resources", fragment="").geturl()
    return url


def _capacity(row: dict) -> dict:
    props: dict[str, Any] = {}
    for key, prop_name in (("maxcpu", "cpu_cores"), ("maxmem", "memory_gb"), ("maxdisk", "storage_gb")):
        value = row.get(key)
        if type(value) not in (int, float) or not 0 < value <= 2**63:
            continue
        props[prop_name] = int(value) if prop_name == "cpu_cores" else round(value / (1024 ** 3), 2)
    return props


def _version_and_stack(row: dict) -> tuple[dict, list[dict]]:
    props = {}
    stack = []
    version = row.get("version") or row.get("release")
    if isinstance(version, str) and version:
        props["version"] = version
        if row.get("repoid") or row.get("release"):
            stack.append({
                "id": "rt-kvm-pve",
                "key": "kvm_hypervisor",
                "product_key": "kvm",
                "name": "KVM / QEMU Hypervisor (PVE)",
                "role": "hypervisor",
                "representation": "embedded",
                "relation_kind": "bundled",
                "origin": "discovered",
                "version": version,
                "product_version": version,
                "enabled": True,
                "patch_level": "unknown",
            })
    return props, stack


def _resource(row: dict) -> InventoryResource | None:
    kind = row.get("type")
    node = row.get("node")
    node = node if isinstance(node, str) and node else None
    if kind is None and node and "vmid" not in row and "storage" not in row:
        kind = "node"  # Also support the /nodes export.
    if not isinstance(kind, str) or kind not in _TYPE_KEYS:
        return None
    props = _capacity(row) if kind in ("node", "qemu", "lxc") else {}
    parent = f"node/{node}" if node else None
    if kind == "node" and node:
        version, stack = _version_and_stack(row)
        props.update(version)
        if stack:
            props["runtime_stack"] = stack
        return InventoryResource(f"node/{node}", node[:120], _TYPE_KEYS[kind], props)
    if kind in ("qemu", "lxc"):
        vmid = row.get("vmid")
        if type(vmid) is not int or not 0 < vmid < 10**9:
            return None
        name = row.get("name")
        name = name.strip() if isinstance(name, str) else ""
        return InventoryResource(f"{kind}/{vmid}", (name or f"{kind.upper()} {vmid}")[:120], _TYPE_KEYS[kind], props, parent)
    if kind == "storage":
        name = row.get("storage")
        props = _capacity({"maxdisk": row.get("maxdisk")})
    elif kind in ("sdn", "network"):
        name = row.get("sdn") or row.get("network")
    else:
        return None
    external_id = row.get("id")
    if isinstance(external_id, str) and external_id and isinstance(name, str) and name.strip():
        return InventoryResource(external_id, name.strip()[:120], _TYPE_KEYS[kind], props, parent)
    return None


def extract_proxmox_discovery(doc: Any) -> ProxmoxDiscovery:
    data = doc.get("data", doc) if isinstance(doc, dict) else doc
    if isinstance(data, dict):
        properties, runtime_stack = _version_and_stack(data)
        properties.update(_capacity(data))
        if not properties:
            raise InvalidModel("Oczekiwano listy zasobów Proxmox lub danych wersji węzła.")
        return ProxmoxDiscovery("Proxmox VE · dane węzła", properties, runtime_stack)
    if not isinstance(data, list):
        raise InvalidModel("Oczekiwano listy zasobów Proxmox z /cluster/resources.")

    resources = []
    for row in data:
        resource = _resource(row) if isinstance(row, dict) else None
        if resource is not None:
            resources.append(resource)
    # Parents are listed first in the preview. External IDs are stable across response ordering.
    resources.sort(key=lambda resource: (resource.parent_external_id is not None, resource.external_id))
    warnings = []
    if len(data) != len(resources):
        warnings.append(f"Pominięte wpisy o nieobsługiwanym typie lub bez identyfikatora: {len(data) - len(resources)}.")
    ids = {resource.external_id for resource in resources}
    missing_parents = {r.parent_external_id for r in resources if r.parent_external_id and r.parent_external_id not in ids}
    if missing_parents:
        warnings.append("Odczyt nie objął części hostów nadrzędnych. Sprawdź zakres odczytu i uprawnienia tokena.")
    if not resources:
        warnings.append("Odczyt nie zawiera zasobów do dodania. Sprawdź zakres odczytu i uprawnienia tokena.")
    return ProxmoxDiscovery(f"Proxmox VE · zasoby z odczytu ({len(resources)})", resources=resources, warnings=warnings)
