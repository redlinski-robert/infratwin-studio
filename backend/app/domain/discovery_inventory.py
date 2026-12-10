"""Prepare and apply additions and updates to a model draft from inventory adapters."""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any

from sqlalchemy.orm import Session

from app.domain.schemas import DiscoveryInventoryApplyRequest, DiscoveryProbeRequest, DiscoverySource, Edge, Model, Node, ProxmoxInventoryLink
from app.domain.validation import InvalidModel, validate_model, validate_properties
from app.persistence.models import ComponentType

PROXMOX_GUEST_TYPES = {"qemu": "virtual_machine", "lxc": "proxmox_lxc"}


@dataclass(frozen=True)
class InventoryResource:
    external_id: str
    name: str
    type_key: str
    properties: dict[str, Any]
    parent_external_id: str | None = None


@dataclass(frozen=True)
class InventoryRoute:
    source_external_id: str
    target_external_id: str
    entries: list[dict]


def _in_scope(node: Node, component_id: str, nodes: dict[str, Node]) -> bool:
    seen = {node.id}
    parent_id = node.parent_id
    while parent_id and parent_id not in seen:
        if parent_id == component_id:
            return True
        seen.add(parent_id)
        parent = nodes.get(parent_id)
        parent_id = parent.parent_id if parent else None
    return False


def _is_proxmox_link_target(node: Node, scope_id: str, nodes: dict[str, Node]) -> bool:
    if node.type_key not in PROXMOX_GUEST_TYPES.values() or "discovery_source" in node.properties:
        return False
    seen = {node.id}
    parent_id = node.parent_id
    while parent_id is not None:
        if parent_id == scope_id:
            return True
        parent = nodes.get(parent_id)
        if not parent or parent.id in seen or parent.type_key == "proxmox":
            return False
        seen.add(parent.id)
        parent_id = parent.parent_id
    return True


def _link_existing_rabbitmq_resources(
    scope_id: str,
    resources: list[InventoryResource],
    current: list[Node],
    by_source: dict[str, Node],
) -> None:
    nodes = {node.id: node for node in current}
    candidates: dict[tuple[str, str], list[Node]] = defaultdict(list)
    for node in current:
        vhost = node.properties.get("vhost")
        if isinstance(vhost, str) and not node.properties.get("discovery_source") and _in_scope(node, scope_id, nodes):
            candidates[(node.type_key, vhost)].append(node)

    claimed_ids = {node.id for node in by_source.values()}
    for resource in resources:
        if resource.external_id in by_source:
            continue
        vhost = resource.properties["vhost"]
        source_name = resource.properties.get("rabbitmq_name", resource.name)
        # Older file imports flattened the hierarchy and prefixed labels with the vhost.
        names = {resource.name, source_name, source_name[:110], f"{vhost}/{source_name}"[:110]}
        if resource.type_key == "rabbitmq_vhost":
            names.add(f"vhost:{vhost}"[:110])
        matches = [
            node for node in candidates[(resource.type_key, vhost)]
            if node.properties.get("rabbitmq_name", node.name) in names
        ]
        if len(matches) > 1 or any(node.id in claimed_ids for node in matches):
            raise InvalidModel(f"Kilka wpisów może odpowiadać zasobowi „{resource.name}” w vhoście „{vhost}”. Sprawdź je w topologii.")
        if matches:
            by_source[resource.external_id] = matches[0]
            claimed_ids.add(matches[0].id)


def _available_name(name: str, occupied: set[str]) -> str:
    if name not in occupied:
        return name
    index = 2
    while True:
        suffix = f" ({index})"
        candidate = name[:120 - len(suffix)].rstrip() + suffix
        if candidate not in occupied:
            return candidate
        index += 1


def _merge_properties(current: dict, observed: dict) -> dict:
    merged = {**current, **observed}
    if "runtime_stack" in observed:
        preserved_refs: list[dict] = []
        stack: dict[str, dict] = {}
        key_aliases: dict[str, str] = {}
        for item in current.get("runtime_stack") or []:
            if not isinstance(item, dict):
                continue
            if item.get("representation") == "reference":
                preserved_refs.append(item)
                continue
            skey = str(item.get("product_key") or item.get("key") or item.get("id") or "")
            if skey:
                stack[skey] = item
                raw_k = str(item.get("key") or "")
                if raw_k:
                    key_aliases[raw_k] = skey
        for item in observed["runtime_stack"]:
            if not isinstance(item, dict):
                continue
            obs_pkey = str(item.get("product_key") or "")
            obs_key = str(item.get("key") or "")
            skey = obs_pkey or obs_key or str(item.get("id") or "")
            if not skey:
                continue
            lookup_key = skey if skey in stack else key_aliases.get(obs_key, skey)
            previous = stack.get(lookup_key)
            if previous:
                obs_ver = item.get("version")
                updated = {
                    **previous,
                    "version": obs_ver,
                    "patch_level": item.get("patch_level"),
                }
                if "product_version" in item or "product_version" in previous:
                    updated["product_version"] = item.get("product_version", obs_ver)
                if obs_pkey and not updated.get("product_key"):
                    updated["product_key"] = obs_pkey
                if item.get("origin") and not updated.get("origin"):
                    updated["origin"] = item["origin"]
                stack[lookup_key] = updated
            else:
                stack[skey] = item
                if obs_key:
                    key_aliases[obs_key] = skey
        merged["runtime_stack"] = [*stack.values(), *preserved_refs]
    return merged


def _display_properties(properties: dict, keys: list[str], fields: dict) -> str:
    parts = []
    for key in keys:
        value = properties.get(key)
        if key == "runtime_stack" and value is not None:
            value = ", ".join(
                f"{item.get('name') or item.get('product_key') or item.get('key', '')} {item.get('version') or ''}".strip()
                for item in value
                if isinstance(item, dict)
            )
        spec = fields.get(key, {})
        label = "Stos technologiczny" if key == "runtime_stack" else spec.get("title", key)
        unit = spec.get("x-unit")
        display = str(value) if value is not None else "-"
        if unit and value is not None:
            display += f" {unit}"
        parts.append(f"{label} {display}")
    return " · ".join(parts) or "-"


def preview_inventory(
    req: DiscoveryProbeRequest,
    resources: list[InventoryResource],
    available_types: dict[str, ComponentType],
) -> tuple[list[dict], list[dict], list[dict]]:
    """Match resources by adapter identity and produce explicit before/after patches."""
    if not req.component_id:
        raise InvalidModel("Wybierz komponent, do którego ma trafić inwentaryzacja.")
    resource_ids = {resource.external_id for resource in resources}
    if len(resource_ids) != len(resources):
        raise InvalidModel("Inwentaryzacja zawiera powtórzone identyfikatory zasobów.")
    if len(resources) > 1999:
        raise InvalidModel("Inwentaryzacja przekracza limit 1999 zasobów na odczyt.")

    if req.connector == "proxmox_api" and req.component_type_key != "proxmox":
        raise InvalidModel("Dla spisu zasobów Proxmox wybierz komponent typu Proxmox VE.")
    if req.connector == "rabbitmq_api" and req.component_type_key != "rabbitmq":
        raise InvalidModel("Dla topologii RabbitMQ wybierz komponent typu RabbitMQ.")
    current_components = req.current_components
    if current_components is None:
        current_components = [Node.model_validate(item) for item in req.current_children]
    current_by_external_id: dict[str, Node] = {}
    existing_names: dict[str | None, set[str]] = defaultdict(set)
    for item in current_components:
        existing_names[item.parent_id].add(item.name)
        source = item.properties.get("discovery_source")
        if not isinstance(source, dict):
            continue
        if source.get("connector") != req.connector or source.get("scope_id") != req.component_id:
            continue
        external_id = source.get("external_id")
        if not isinstance(external_id, str):
            raise InvalidModel("Zapisane źródło zasobu nie ma poprawnego identyfikatora.")
        if external_id in current_by_external_id:
            raise InvalidModel(f"Kilka zasobów w modelu wskazuje na ten sam identyfikator: {external_id}.")
        current_by_external_id[external_id] = item

    if req.connector == "rabbitmq_api":
        _link_existing_rabbitmq_resources(req.component_id, resources, current_components, current_by_external_id)

    link_targets: list[dict] = []
    link_names: set[tuple[str, str]] = set()
    if req.connector == "proxmox_api":
        unmatched_types = {
            resource.type_key for resource in resources if resource.external_id not in current_by_external_id
        }
        nodes = {node.id: node for node in current_components}
        for node in current_components:
            if node.type_key not in unmatched_types or not _is_proxmox_link_target(node, req.component_id, nodes):
                continue
            ctype = available_types.get(node.type_key)
            fields = ctype.schema.get("properties", {}) if ctype else {}
            keys = [key for key in ("cpu_cores", "memory_gb", "storage_gb") if key in node.properties]
            parent = nodes.get(node.parent_id)
            link_targets.append({
                "component": node.model_dump(), "parent_name": parent.name if parent else None,
                "configuration": _display_properties(node.properties, keys, fields),
            })
            link_names.add((node.type_key, node.name.casefold()))

    sources = {
        resource.external_id: DiscoverySource(
            connector=req.connector, scope_id=req.component_id, external_id=resource.external_id
        )
        for resource in resources
    }
    by_external_id = {external_id: node.id for external_id, node in current_by_external_id.items()}
    for external_id, source in sources.items():
        by_external_id.setdefault(external_id, f"disc-{sha256(source.model_dump_json().encode()).hexdigest()}")

    labels = {by_external_id[resource.external_id]: resource.name for resource in resources}
    labels.update({item.id: item.name for item in current_components})
    occupied = {parent: set(names) for parent, names in existing_names.items()}
    positions = {(item.layout.x, item.layout.y) for item in current_components}
    next_slot = 0
    children = []
    changes = []
    for resource in resources:
        external_id = resource.external_id
        current = current_by_external_id.get(external_id)
        if current and current.type_key != resource.type_key:
            raise InvalidModel(f"Zasób {current.name} ma inny typ niż w źródle. Sprawdź powiązanie przed importem.")

        parent_id = None if req.connector == "ansible_facts" else req.component_id
        if req.connector == "ansible_facts" and current is not None:
            # Ansible groups organize inventory. They do not describe physical placement.
            parent_id = current.parent_id
        elif resource.parent_external_id:
            # A partial response can include a guest without its host. Keep its known placement.
            parent_id = by_external_id.get(resource.parent_external_id) or (current.parent_id if current else None) or req.component_id

        base_name = current.name if current else resource.name
        same_parent = current is not None and current.parent_id == parent_id
        name_conflict = current is None and base_name in existing_names[parent_id]
        possible_link = current is None and (resource.type_key, base_name.casefold()) in link_names
        used_names = occupied.setdefault(parent_id, set())
        name = base_name if same_parent else _available_name(base_name, used_names)
        used_names.add(name)
        properties = _merge_properties(current.properties if current else {}, resource.properties)
        properties["discovery_source"] = sources[external_id].model_dump()

        if current:
            layout = current.layout
        else:
            while True:
                x = req.component_layout.x + (1 + next_slot % 3) * 340
                y = req.component_layout.y + next_slot // 3 * 175
                next_slot += 1
                if (x, y) not in positions:
                    break
            layout = {"x": x, "y": y}

        after = Node(
            id=by_external_id[external_id],
            component_uid=current.component_uid if current else None,
            name=name,
            type_key=resource.type_key,
            type_version=current.type_version if current else 1,
            parent_id=parent_id,
            properties=properties,
            layout=layout,
        )
        ctype = available_types.get(after.type_key)
        if ctype is None:
            raise InvalidModel(f"Brak typu zasobu {after.type_key} w katalogu.")
        if not current or current.type_version == ctype.version:
            validate_properties(ctype.schema, after.properties, after.name)
        before_json = current.model_dump() if current else None
        after_json = after.model_dump()
        children.append(after_json)
        status = "add"
        if current == after:
            status = "unchanged"
        elif current or name_conflict or possible_link:
            status = "conflict"
        required_to_link = current is not None and not current.properties.get("discovery_source")
        previous_props = current.properties if current else {}
        keys = [key for key in resource.properties if previous_props.get(key) != properties.get(key)]
        fields = ctype.schema.get("properties", {})
        before_display = _display_properties(previous_props, keys, fields) if current else "Brak w modelu"
        after_display = _display_properties(properties, keys, fields)
        if current and not same_parent:
            before_display = f"Nadrzędny: {labels.get(current.parent_id, current.parent_id)} · {before_display}"
            after_display = f"Nadrzędny: {labels.get(parent_id, parent_id)} · {after_display}"
        if current and after.name != current.name:
            before_display = f"Nazwa {current.name} · {before_display}"
            after_display = f"Nazwa {after.name} · {after_display}"
        if name_conflict:
            before_display = f"Istnieje zasób o nazwie {base_name}"
            if req.connector != "proxmox_api":
                after_display = f"Dodaj jako {name} · {after_display}"
        elif possible_link:
            before_display = f"W modelu jest zasób o nazwie {base_name}"
        if required_to_link:
            after_display = f"Powiąż zasób z odczytem · {after_display}"
        label = f"{name} · {ctype.label}"
        if req.connector == "rabbitmq_api" and after.type_key != "rabbitmq_vhost":
            label += f" · {properties['vhost']}"
        notes = {
            "unchanged": "Zgodne z danymi źródłowymi.",
            "conflict": "Zaznacz pozycję, aby zatwierdzić różnicę.",
            "add": "Dodaje zasób do modelu.",
        }
        if possible_link:
            notes["conflict"] = "Wybierz powiązanie albo zatwierdź dodanie osobnego zasobu."
        changes.append({
            "id": after.id,
            "scope": "inventory_resource",
            "status": status,
            "label": label,
            "field_key": external_id,
            "current_display": before_display,
            "discovered_display": after_display,
            "payload": {"before": before_json, "after": after_json},
            "default_selected": status == "add",
            "impact_note": notes[status],
        })
    new_ids = {change["id"] for change in changes if change["payload"]["before"] is None}
    selections = {change["id"]: change for change in changes}
    for change in changes:
        parent_id = change["payload"]["after"]["parent_id"]
        if parent_id in new_ids and not selections[parent_id]["default_selected"]:
            change["default_selected"] = False
            change["impact_note"] = "Wybierz także zasób nadrzędny."
    return children, changes, link_targets


def _route_summary(entries: list[dict]) -> str:
    labels = []
    for entry in entries:
        key = entry["routing_key"]
        if key is None:
            key = "klucz oryginalny"
        elif not key:
            key = "pusty klucz"
        labels.append(f"DLX · {key}" if entry["kind"] == "dead_letter" else key)
    return ", ".join(labels) or "Brak danych o kluczach"


def preview_inventory_routes(
    routes: list[InventoryRoute],
    children: list[dict],
    resource_changes: list[dict],
    current_relationships: list[dict],
    *,
    partial: bool = False,
) -> tuple[list[dict], list[dict]]:
    if len(routes) > 10000:
        raise InvalidModel("Odczyt przekracza limit 10000 relacji.")
    by_external_id = {child["properties"]["discovery_source"]["external_id"]: child for child in children}
    changes_by_id = {change["id"]: change for change in resource_changes}
    existing = {}
    for raw in current_relationships:
        edge = Edge.model_validate(raw)
        if edge.type_key == "ROUTES_TO":
            existing[(edge.source, edge.target)] = edge
    discovered, changes = [], []
    for route in routes:
        source, target = (by_external_id[key] for key in (route.source_external_id, route.target_external_id))
        src_id, dst_id = source["id"], target["id"]
        before = existing.get((src_id, dst_id))
        properties = before.properties.copy() if before else {}
        old_entries = properties.get("rabbitmq_routes", [])
        entries = route.entries
        if partial:
            entries = list(old_entries)
            entries.extend(entry for entry in route.entries if entry not in old_entries)
        properties["rabbitmq_routes"] = entries
        edge_id = before.id if before else f"route-{sha256(json.dumps([src_id, dst_id]).encode()).hexdigest()}"
        after = Edge(
            id=edge_id,
            relationship_uid=before.relationship_uid if before else None,
            source=src_id,
            target=dst_id,
            type_key="ROUTES_TO",
            properties=properties,
        )
        discovered.append(after.model_dump())
        ready = all(
            changes_by_id[node_id]["default_selected"]
            or (changes_by_id[node_id]["payload"]["before"] or {}).get("properties", {}).get("discovery_source")
            for node_id in (src_id, dst_id)
        )
        status = "unchanged" if after == before else "conflict" if before else "add"
        changes.append({
            "id": f"route-change:{edge_id}",
            "scope": "inventory_relationship",
            "status": status,
            "label": f"{source['name']} → {target['name']} · {source['properties']['vhost']}",
            "field_key": edge_id,
            "current_display": _route_summary(old_entries) if before else "Brak w modelu",
            "discovered_display": _route_summary(entries),
            "payload": {"before": before.model_dump() if before else None, "after": after.model_dump()},
            "default_selected": status == "add" and ready,
            "impact_note": "Trasa wiadomości w obrębie vhosta." if ready else "Wybierz także zasoby po obu stronach relacji.",
        })
    return discovered, changes


def apply_inventory(db: Session, req: DiscoveryInventoryApplyRequest) -> Model:
    """Apply the approved preview to a draft and validate it through the normal model contract."""
    nodes = {node.id: node for node in req.model.components}
    if len(nodes) != len(req.model.components):
        raise InvalidModel("Model zawiera powtórzone identyfikatory zasobów.")
    if req.component_id not in nodes:
        raise InvalidModel("Zakres importu nie istnieje w bieżącym modelu.")
    if not req.changes and not req.relationship_changes and not req.proxmox_links:
        raise InvalidModel("Zaznacz zmiany do zastosowania.")
    changed_ids = set()
    nested_ids = set()
    for change in req.changes:
        before, after = change.before, change.after
        if after.id == req.component_id or after.id in changed_ids:
            raise InvalidModel("Lista zatwierdzonych zasobów zawiera nieprawidłowy identyfikator.")
        if nodes.get(after.id) != before:
            raise InvalidModel("Model zmienił się od podglądu. Uruchom odczyt ponownie.")
        source = DiscoverySource.model_validate(after.properties.get("discovery_source"))
        if source.scope_id != req.component_id:
            raise InvalidModel("Zasób należy do innego zakresu importu.")
        root_type = {"proxmox_api": "proxmox", "rabbitmq_api": "rabbitmq"}.get(source.connector)
        if root_type:
            if nodes[req.component_id].type_key != root_type:
                raise InvalidModel("Typ komponentu nie odpowiada źródłu importu.")
            nested_ids.add(after.id)
        elif after.parent_id != (before.parent_id if before else None):
            raise InvalidModel("Import Ansible nie zmienia hierarchii hostów.")
        if before:
            existing_source = before.properties.get("discovery_source")
            can_link = (
                existing_source is None and source.connector == "rabbitmq_api"
                and before.properties.get("vhost") == after.properties.get("vhost")
                and _in_scope(before, req.component_id, nodes)
            )
            if ((existing_source != source.model_dump() and not can_link)
                    or before.type_key != after.type_key or before.type_version != after.type_version
                    or (before.component_uid and after.component_uid != before.component_uid)):
                raise InvalidModel("Import nie może zmieniać tożsamości zasobu.")
        nodes[after.id] = after
        changed_ids.add(after.id)

    for node_id in nested_ids:
        if not _in_scope(nodes[node_id], req.component_id, nodes):
            raise InvalidModel(f"Wybierz też zasób nadrzędny dla {nodes[node_id].name}.")

    if req.proxmox_links:
        _apply_proxmox_links(req.component_id, nodes, req.proxmox_links)

    if len(nodes) > 2000:
        raise InvalidModel("Po zastosowaniu zmian model przekroczyłby limit 2000 komponentów.")
    relationships = _apply_inventory_routes(req, nodes) if req.relationship_changes else req.model.relationships
    model = req.model.model_copy(update={"components": list(nodes.values()), "relationships": relationships})
    validate_model(db, model)
    return model


def _apply_proxmox_links(scope_id: str, nodes: dict[str, Node], links: list[ProxmoxInventoryLink]) -> None:
    if nodes[scope_id].type_key != "proxmox":
        raise InvalidModel("Powiązanie gościa wymaga zakresu Proxmox VE.")

    claimed = set()
    for node in nodes.values():
        source = node.properties.get("discovery_source")
        if isinstance(source, dict) and source.get("connector") == "proxmox_api" and source.get("scope_id") == scope_id:
            claimed.add(DiscoverySource.model_validate(source).external_id)

    for link in links:
        target = nodes.get(link.before.id)
        if target is None or target != link.before:
            raise InvalidModel("Zasób zmienił się od podglądu. Uruchom odczyt ponownie.")
        expected_type = PROXMOX_GUEST_TYPES[link.external_id.split("/", 1)[0]]
        if target.type_key != expected_type or not _is_proxmox_link_target(target, scope_id, nodes):
            raise InvalidModel("Wybierz niepowiązaną VM lub LXC zgodnego typu i zakresu.")
        if link.external_id in claimed:
            raise InvalidModel(f"Zasób Proxmox {link.external_id} jest już powiązany w tym zakresie.")
        source = DiscoverySource(connector="proxmox_api", scope_id=scope_id, external_id=link.external_id)
        nodes[target.id] = target.model_copy(update={
            "properties": {**target.properties, "discovery_source": source.model_dump()},
        })
        claimed.add(link.external_id)


def _apply_inventory_routes(req: DiscoveryInventoryApplyRequest, nodes: dict[str, Node]) -> list[Edge]:
    if nodes[req.component_id].type_key != "rabbitmq":
        raise InvalidModel("Relacje routingu wymagają zakresu RabbitMQ.")
    relationships = {edge.id: edge for edge in req.model.relationships}
    if len(relationships) != len(req.model.relationships):
        raise InvalidModel("Model zawiera powtórzone identyfikatory relacji.")
    changed_ids = set()
    for change in req.relationship_changes:
        before, after = change.before, change.after
        if after.id in changed_ids or relationships.get(after.id) != before:
            raise InvalidModel("Relacje zmieniły się od podglądu. Uruchom odczyt ponownie.")
        if after.type_key != "ROUTES_TO" or (before and (
            before.source != after.source or before.target != after.target or before.type_key != after.type_key
            or (before.relationship_uid and after.relationship_uid != before.relationship_uid)
        )):
            raise InvalidModel("Import routingu wymaga relacji ROUTES_TO o tych samych końcach i tożsamości.")
        source, target = nodes.get(after.source), nodes.get(after.target)
        for node in (source, target):
            marker = node.properties.get("discovery_source") if node else None
            if (not isinstance(marker, dict) or marker.get("scope_id") != req.component_id
                    or marker.get("connector") != "rabbitmq_api" or not _in_scope(node, req.component_id, nodes)):
                raise InvalidModel("Wybierz także oba zasoby tej relacji w importowanej topologii.")
        if source.properties.get("vhost") != target.properties.get("vhost"):
            raise InvalidModel("Routing RabbitMQ łączy zasoby należące do tego samego vhosta.")
        relationships[after.id] = after
        changed_ids.add(after.id)
    if len(relationships) > 10000:
        raise InvalidModel("Po zastosowaniu zmian model przekroczyłby limit 10000 relacji.")
    return list(relationships.values())
