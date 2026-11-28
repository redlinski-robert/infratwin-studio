"""Translate RabbitMQ definitions into the resources and routes of a model."""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any

from app.domain.discovery_inventory import InventoryResource, InventoryRoute
from app.domain.hierarchy import get_descendants
from app.domain.schemas import Model, Node
from app.domain.validation import InvalidModel

_COLLECTIONS = ("vhosts", "exchanges", "queues", "policies", "bindings")
_QUEUE_TYPES = ("classic", "quorum", "stream")
_EXCHANGE_TYPES = ("direct", "fanout", "headers", "topic")
_PREDECLARED_EXCHANGES = {
    "": "direct", "amq.match": "headers",
    **{f"amq.{kind}": kind for kind in _EXCHANGE_TYPES},
}
_POLICY_TARGETS = ("all", "exchanges", "queues", "classic_queues", "quorum_queues", "streams")
_LIMIT_KEYS = {"x-max-length": "max_length", "x-message-ttl": "ttl_ms"}
_POLICY_LIMIT_KEYS = {"max-length": "max_length", "message-ttl": "ttl_ms"}
_POLICY_ROUTE_KEYS = {
    "dead-letter-exchange": "dead_letter_exchange",
    "dead-letter-routing-key": "routing_key",
    "alternate-exchange": "alternate_exchange",
}


@dataclass(frozen=True)
class RabbitMQTopology:
    resources: list[InventoryResource]
    routes: list[InventoryRoute]
    warnings: list[str]


def has_rabbitmq_topology(value: Any) -> bool:
    return isinstance(value, dict) and any(key in value for key in _COLLECTIONS)


def _text(value: Any, *, allow_empty: bool = False, limit: int = 255) -> str | None:
    if isinstance(value, str) and len(value) <= limit and (value.isprintable() or (allow_empty and value == "")):
        return value
    return None


def _external_id(kind: str, vhost: str, name: str = "") -> str:
    token = sha256(json.dumps([vhost, name]).encode()).hexdigest()
    return f"rabbitmq:{kind}:{token}"


def _limits(args: dict, fields: dict[str, str]) -> dict[str, int]:
    return {
        field: args[key]
        for key, field in fields.items()
        if type(args.get(key)) is int and 0 <= args[key] < 2**63
    }


def normalize_rabbitmq_topology(definitions: dict) -> RabbitMQTopology:
    """Normalize only the modeled fields. Definitions can also contain credentials."""
    collections: dict[str, list[dict]] = {}
    ignored = 0
    for key in _COLLECTIONS:
        entries = definitions.get(key, [])
        if not isinstance(entries, list):
            raise InvalidModel(f"Sekcja {key} w definicjach RabbitMQ musi być listą.")
        collections[key] = [entry for entry in entries if isinstance(entry, dict)]
        ignored += len(entries) - len(collections[key])

    vhosts: dict[str, dict] = {}
    for entry in collections["vhosts"]:
        name = _text(entry.get("name"))
        if name is None:
            ignored += 1
            continue
        props = {"vhost": name}
        metadata = entry.get("metadata")
        default = entry.get("default_queue_type")
        if default is None and isinstance(metadata, dict):
            default = metadata.get("default_queue_type")
        if default in _QUEUE_TYPES:
            props["default_queue_type"] = default
        description = _text(entry.get("description"), limit=2000)
        if description:
            props["description"] = description
        vhosts[name] = props
    for key in ("exchanges", "queues", "policies", "bindings"):
        for entry in collections[key]:
            name = _text(entry.get("vhost"))
            if name is not None:
                vhosts.setdefault(name, {"vhost": name})

    default_vhost = next(iter(vhosts), "/") if len(vhosts) <= 1 else None
    vhost_inferred = not vhosts and any(collections[key] for key in ("queues", "exchanges", "policies"))
    resources: dict[str, InventoryResource] = {}
    queue_dead_letters: list[tuple[str, str, str, str | None]] = []
    unsupported_conditions = 0
    for kind in ("exchange", "queue", "policy"):
        for entry in collections[f"{kind}s" if kind != "policy" else "policies"]:
            vhost = _text(entry["vhost"]) if "vhost" in entry else default_vhost
            name = _text(entry.get("name"), allow_empty=kind == "exchange")
            if vhost is None or name is None:
                ignored += 1
                continue
            vhosts.setdefault(vhost, {"vhost": vhost})
            external_id = _external_id(kind, vhost, name)
            if external_id in resources:
                raise InvalidModel(f"Definicje RabbitMQ zawierają powtórzony zasób „{name}” w vhoście „{vhost}”.")
            args = entry["arguments"] if isinstance(entry.get("arguments"), dict) else {}
            props: dict[str, Any] = {"vhost": vhost, "rabbitmq_name": name}
            for flag in ("durable", "auto_delete"):
                if kind != "policy" and isinstance(entry.get(flag), bool):
                    props[flag] = entry[flag]
            if kind == "exchange":
                if entry.get("type") in _EXCHANGE_TYPES:
                    props["exchange_type"] = entry["type"]
                elif entry.get("type"):
                    unsupported_conditions += 1
                alternate = _text(args.get("alternate-exchange"), allow_empty=True)
                if alternate is not None:
                    props["alternate_exchange"] = alternate
            elif kind == "queue":
                queue_type = args.get("x-queue-type") or entry.get("type") or vhosts[vhost].get("default_queue_type")
                if queue_type in _QUEUE_TYPES:
                    props["queue_type"] = queue_type
                props.update(_limits(args, _LIMIT_KEYS))
                dlx = _text(args.get("x-dead-letter-exchange"), allow_empty=True)
                key = _text(args.get("x-dead-letter-routing-key"), allow_empty=True)
                if dlx is not None:
                    props["dead_letter_exchange"] = dlx
                    queue_dead_letters.append((external_id, vhost, dlx, key))
            else:
                pattern = _text(entry.get("pattern"), allow_empty=True, limit=2000)
                if pattern is not None:
                    props["pattern"] = pattern
                if entry.get("apply-to") in _POLICY_TARGETS:
                    props["apply_to"] = entry["apply-to"]
                priority = entry.get("priority")
                if type(priority) is int and -(2**31) <= priority < 2**31:
                    props["priority"] = priority
                definition = entry.get("definition")
                if isinstance(definition, dict):
                    props.update(_limits(definition, _POLICY_LIMIT_KEYS))
                    for field, prop in _POLICY_ROUTE_KEYS.items():
                        value = _text(definition.get(field), allow_empty=True)
                        if value is not None:
                            props[prop] = value
                    if definition.keys() - _POLICY_LIMIT_KEYS.keys() - _POLICY_ROUTE_KEYS.keys():
                        unsupported_conditions += 1

            resources[external_id] = InventoryResource(
                external_id, name.strip()[:120] or ("Domyślny exchange" if not name else "Nazwa zawiera tylko spacje"),
                f"rabbitmq_{kind}", props,
                _external_id("vhost", vhost),
            )

    routes_by_ends: dict[tuple[str, str], set[tuple[str, str | None]]] = defaultdict(set)

    def resolve_exchange(vhost: str, name: str) -> str:
        external_id = _external_id("exchange", vhost, name)
        if external_id not in resources and name in _PREDECLARED_EXCHANGES:
            vhosts.setdefault(vhost, {"vhost": vhost})
            resources[external_id] = InventoryResource(
                external_id, name or "Domyślny exchange", "rabbitmq_exchange",
                {"vhost": vhost, "rabbitmq_name": name, "exchange_type": _PREDECLARED_EXCHANGES[name]},
                _external_id("vhost", vhost),
            )
        return external_id

    for entry in collections["bindings"]:
        vhost = _text(entry["vhost"]) if "vhost" in entry else default_vhost
        source = _text(entry.get("source"), allow_empty=True)
        destination = _text(entry.get("destination"), allow_empty=True)
        destination_kind = entry.get("destination_type", "queue")
        routing_key = _text(entry.get("routing_key", ""), allow_empty=True)
        if None in (vhost, source, destination, routing_key) or destination_kind not in ("queue", "exchange"):
            ignored += 1
            continue
        if entry.get("arguments"):
            # Header criteria have not been modeled. Avoid claiming a key-only binding.
            unsupported_conditions += 1
            continue
        dst = (_external_id("queue", vhost, destination) if destination_kind == "queue"
               else resolve_exchange(vhost, destination))
        if dst not in resources:
            ignored += 1
            continue
        src = resolve_exchange(vhost, source)
        if src not in resources or src == dst:
            ignored += 1
            continue
        routes_by_ends[(src, dst)].add(("binding", routing_key))

    for src, vhost, exchange, key in queue_dead_letters:
        dst = resolve_exchange(vhost, exchange)
        if dst not in resources:
            ignored += 1
            continue
        routes_by_ends[(src, dst)].add(("dead_letter", key))

    parents = [
        InventoryResource(_external_id("vhost", vhost), vhost.strip()[:120] or "/", "rabbitmq_vhost", props)
        for vhost, props in sorted(vhosts.items())
    ]
    children = sorted(resources.values(), key=lambda r: (r.properties["vhost"], r.type_key, r.name, r.external_id))
    routes = [
        InventoryRoute(src, dst, [
            {"kind": kind, "routing_key": routing_key}
            for kind, routing_key in sorted(values, key=lambda pair: (pair[0], pair[1] is not None, pair[1] or ""))
        ])
        for (src, dst), values in sorted(routes_by_ends.items())
    ]
    warnings = []
    if vhost_inferred:
        warnings.append("Definicje nie podają nazwy vhosta. Podgląd przypisuje zasoby do vhosta /.")
    if ignored:
        warnings.append(f"Pominięto {ignored} wpisów RabbitMQ z niepełną definicją lub nierozpoznanymi końcami relacji.")
    if unsupported_conditions:
        warnings.append(f"Częściowy odczyt konfiguracji RabbitMQ. Pominięto nieobsługiwane warunki w {unsupported_conditions} wpisach.")
    return RabbitMQTopology(parents + children, routes, warnings)


def export_rabbitmq_topology(model: Model, root: Node) -> dict | None:
    """Export the modeled subset of definitions from an imported topology."""
    nodes = get_descendants(root.id, {node.id: node for node in model.components})
    if not any(
        isinstance(source := node.properties.get("discovery_source"), dict)
        and source.get("connector") == "rabbitmq_api" for node in nodes
    ):
        return None

    result: dict[str, Any] = {key: [] for key in _COLLECTIONS}
    if version := root.properties.get("version"):
        result["rabbit_version"] = version
    vhosts = {}
    endpoints: dict[str, tuple[str, str, str]] = {}
    queue_arguments: dict[str, dict] = {}
    for node in nodes:
        props = node.properties
        vhost = props.get("vhost") or "/"
        if node.type_key == "rabbitmq_vhost":
            vhost_config = {"name": vhost}
            if queue_type := props.get("default_queue_type"):
                vhost_config["default_queue_type"] = queue_type
            vhosts[vhost] = vhost_config
            continue
        if node.type_key not in ("rabbitmq_exchange", "rabbitmq_queue", "rabbitmq_policy"):
            continue
        vhosts.setdefault(vhost, {"name": vhost})
        name = props.get("rabbitmq_name", node.name)
        item = {"name": name, "vhost": vhost}
        kind = node.type_key.removeprefix("rabbitmq_")
        if kind == "policy":
            definition = {
                key: props[field]
                for key, field in {**_POLICY_LIMIT_KEYS, **_POLICY_ROUTE_KEYS}.items()
                if field in props
            }
            if definition:
                result["policies"].append({
                    **item,
                    "pattern": props.get("pattern", ".*"),
                    "apply-to": props.get("apply_to", "all"),
                    "priority": props.get("priority", 0),
                    "definition": definition,
                })
            continue

        endpoints[node.id] = (kind, vhost, name)
        item.update({
            "durable": props.get("durable", True),
            "auto_delete": props.get("auto_delete", False),
        })
        if kind == "exchange":
            if name in _PREDECLARED_EXCHANGES:
                continue
            if "exchange_type" in props:
                item["type"] = props["exchange_type"]
            if "alternate_exchange" in props:
                item["arguments"] = {"alternate-exchange": props["alternate_exchange"]}
            result["exchanges"].append(item)
        else:
            fields = {**_LIMIT_KEYS, "x-queue-type": "queue_type", "x-dead-letter-exchange": "dead_letter_exchange"}
            args = {key: props[field] for key, field in fields.items() if field in props}
            item["arguments"] = args
            queue_arguments[node.id] = args
            result["queues"].append(item)

    for edge in model.relationships:
        source, target = endpoints.get(edge.source), endpoints.get(edge.target)
        routes = edge.properties.get("rabbitmq_routes")
        if not source or not target or source[1] != target[1] or not isinstance(routes, list):
            continue
        source_kind, vhost, source_name = source
        target_kind, _, target_name = target
        for route in routes:
            key = route["routing_key"]
            if route["kind"] == "dead_letter" and source_kind == "queue" and target_kind == "exchange":
                args = queue_arguments[edge.source]
                args["x-dead-letter-exchange"] = target_name
                if key is not None:
                    args["x-dead-letter-routing-key"] = key
            elif route["kind"] == "binding" and source_kind == "exchange" and source_name:
                result["bindings"].append({
                    "source": source_name,
                    "vhost": vhost,
                    "destination": target_name,
                    "destination_type": target_kind,
                    "routing_key": key if key is not None else "",
                })
    result["vhosts"] = [vhosts[name] for name in sorted(vhosts)]
    return result
