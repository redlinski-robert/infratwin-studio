"""Built-in 11 Infrastructure Layers registry loader and deterministic ComponentType mapper (INFRA-154, INFRA-198, INFRA-200)."""
from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.core.config import REGISTRY_DIR

_BUILTIN_LAYERS_PATH = REGISTRY_DIR / "views" / "builtin_layers.yaml"


@lru_cache(maxsize=1)
def _load_builtin_registry_raw() -> dict[str, Any]:
    path = _BUILTIN_LAYERS_PATH
    if not path.is_file():
        # Fallback relative to this module for test runners launched from arbitrary CWD
        path = Path(__file__).resolve().parents[2] / "registry" / "views" / "builtin_layers.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("layers"), list):
        raise RuntimeError(f"Invalid built-in layers registry file: {path}")
    return doc


@lru_cache(maxsize=1)
def _get_builtin_index() -> dict[str, Any]:
    """Compiled read-only lookup tables cached once per process for O(1) per-component mapping."""
    doc = _load_builtin_registry_raw()
    version = int(doc.get("version", 1))
    schema_version = str(doc.get("schema_version", "1.0"))
    default_fallback_layer = str(doc.get("default_fallback_layer", "applications_services"))
    raw_layers = sorted(doc["layers"], key=lambda item: (int(item.get("order", 999)), str(item["key"])))

    layers: list[dict[str, Any]] = []
    layer_by_key: dict[str, dict[str, Any]] = {}
    primary_type_map: dict[str, str] = {}
    secondary_type_map: dict[str, list[str]] = {}
    category_map: dict[str, str] = {}
    trigger_layers: list[tuple[str, dict[str, Any], tuple[tuple[str, Any], ...]]] = []

    for layer in raw_layers:
        lkey = str(layer["key"])
        normalized = {
            "key": lkey,
            "name": str(layer["name"]),
            "name_pl": str(layer.get("name_pl") or layer["name"]),
            "description": str(layer.get("description") or ""),
            "icon": str(layer.get("icon") or "layers"),
            "color": str(layer.get("color") or "#60a5fa"),
            "order": int(layer.get("order", 999)),
            "default_visibility": str(layer.get("default_visibility") or "visible"),
            "is_builtin": True,
            "readonly": True,
            "version": version,
            "primary_type_keys": list(layer.get("primary_type_keys") or []),
            "secondary_type_keys": list(layer.get("secondary_type_keys") or []),
            "fallback_categories": list(layer.get("fallback_categories") or []),
            "property_triggers": list(layer.get("property_triggers") or []),
        }
        layers.append(normalized)
        layer_by_key[lkey] = normalized
        for tkey in normalized["primary_type_keys"]:
            primary_type_map[str(tkey)] = lkey
        for tkey in normalized["secondary_type_keys"]:
            secondary_type_map.setdefault(str(tkey), []).append(lkey)
        for cat in normalized["fallback_categories"]:
            category_map.setdefault(str(cat), lkey)
        triggers = tuple(
            (str(t["field"]), t.get("equals"))
            for t in normalized["property_triggers"]
            if isinstance(t, dict) and t.get("field")
        )
        if triggers:
            trigger_layers.append((lkey, normalized, triggers))

    for tk in secondary_type_map:
        secondary_type_map[tk] = sorted(set(secondary_type_map[tk]))

    return {
        "version": version,
        "schema_version": schema_version,
        "default_fallback_layer": default_fallback_layer,
        "layers": tuple(layers),
        "layer_by_key": layer_by_key,
        "builtin_keys": frozenset(layer_by_key.keys()),
        "primary_type_map": primary_type_map,
        "secondary_type_map": secondary_type_map,
        "category_map": category_map,
        "trigger_layers": tuple(trigger_layers),
    }


def get_builtin_layers_metadata() -> dict[str, Any]:
    """Return full read-only metadata for the 11 built-in layers + deterministic lookup tables."""
    idx = _get_builtin_index()
    return {
        "version": idx["version"],
        "schema_version": idx["schema_version"],
        "default_fallback_layer": idx["default_fallback_layer"],
        "layers": [deepcopy(item) for item in idx["layers"]],
        "primary_type_map": dict(idx["primary_type_map"]),
        "secondary_type_map": {k: list(v) for k, v in idx["secondary_type_map"].items()},
        "category_map": dict(idx["category_map"]),
    }


def get_builtin_layer(layer_key: str) -> dict[str, Any] | None:
    layer = _get_builtin_index()["layer_by_key"].get(layer_key)
    return deepcopy(layer) if layer is not None else None


def is_builtin_layer_key(layer_key: str) -> bool:
    return layer_key in _get_builtin_index()["builtin_keys"]


def _strict_trigger_match(actual: Any, expected: Any) -> bool:
    """Strict JS-compatible equality: avoids Python's `1 == True` / `0 == False` coercion."""
    if isinstance(expected, bool) or isinstance(actual, bool):
        return type(actual) is type(expected) and actual == expected
    return actual == expected


def _format_trigger_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def resolve_component_builtin_layers(
    type_key: str,
    category: str | None = None,
    properties: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Deterministically map a component (type_key + category + properties) to 1..N built-in layers in O(1)."""
    idx = _get_builtin_index()
    layer_by_key = idx["layer_by_key"]
    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    primary_key = idx["primary_type_map"].get(type_key)
    primary_source = "explicit_type_key"
    if not primary_key and category:
        primary_key = idx["category_map"].get(category)
        primary_source = "category_fallback"
    if not primary_key:
        primary_key = idx["default_fallback_layer"]
        primary_source = "default_fallback"

    primary_def = layer_by_key.get(primary_key)
    if primary_def is not None:
        seen.add(primary_key)
        results.append(
            {
                "layer_key": primary_key,
                "layer_name": primary_def["name"],
                "layer_name_pl": primary_def["name_pl"],
                "role": "primary",
                "match_source": primary_source,
            }
        )

    for sec_key in idx["secondary_type_map"].get(type_key, ()):
        if sec_key not in seen:
            sec_def = layer_by_key.get(sec_key)
            if sec_def is not None:
                seen.add(sec_key)
                results.append(
                    {
                        "layer_key": sec_key,
                        "layer_name": sec_def["name"],
                        "layer_name_pl": sec_def["name_pl"],
                        "role": "secondary",
                        "match_source": "secondary_type_key",
                    }
                )

    if properties:
        for lkey, layer_def, triggers in idx["trigger_layers"]:
            if lkey in seen:
                continue
            for field, expected in triggers:
                if field in properties and _strict_trigger_match(properties[field], expected):
                    seen.add(lkey)
                    results.append(
                        {
                            "layer_key": lkey,
                            "layer_name": layer_def["name"],
                            "layer_name_pl": layer_def["name_pl"],
                            "role": "secondary",
                            "match_source": f"property:{field}={_format_trigger_value(expected)}",
                        }
                    )
                    break

    return results


def build_clone_rules_for_builtin_layer(layer: dict[str, Any]) -> dict[str, Any]:
    """Build valid declarative AST rules (compliant with validate_layer_rules_ast) when cloning a built-in layer."""
    all_keys = sorted(set(layer.get("primary_type_keys") or []) | set(layer.get("secondary_type_keys") or []))
    clauses: list[dict[str, Any]] = []
    if all_keys:
        clauses.append({"field": "type_key", "op": "in", "value": all_keys})
    cats = sorted(set(layer.get("fallback_categories") or []))
    if cats:
        clauses.append({"field": "category", "op": "in", "value": cats})
    for trig in layer.get("property_triggers") or []:
        field = trig.get("field")
        if field:
            clauses.append({"field": f"properties.{field}", "op": "eq", "value": trig.get("equals")})
    if not clauses:
        return {}
    if len(clauses) == 1:
        return clauses[0]
    return {"any": clauses}


def audit_catalog_layer_coverage(component_types: list[Any]) -> dict[str, Any]:
    """Verify 100% deterministic coverage of all ComponentTypes in the catalog."""
    mapped: dict[str, list[str]] = {}
    fallback_default: list[str] = []
    for ct in component_types:
        key = getattr(ct, "key", ct["key"] if isinstance(ct, dict) else "")
        cat = getattr(ct, "category", ct.get("category") if isinstance(ct, dict) else None)
        assigned = resolve_component_builtin_layers(key, cat)
        mapped[key] = [a["layer_key"] for a in assigned]
        if assigned and assigned[0]["match_source"] == "default_fallback":
            fallback_default.append(key)
    return {
        "total_component_types": len(component_types),
        "mapped_count": len(mapped),
        "unmapped_count": sum(1 for v in mapped.values() if not v),
        "default_fallback_keys": sorted(fallback_default),
        "mapping": mapped,
    }
