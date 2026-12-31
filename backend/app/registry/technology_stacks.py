"""Declarative Technology Catalog & Product Technology Stack Profile Engine (Backend Single Source of Truth).

Loads and validates `backend/registry/technology_catalog.yaml` (plus any inline `technology_profile`
blocks declared inside `backend/registry/components/*.yaml`) once and caches the result in memory.

Hard invariants:
- Strictly declarative YAML parsed with `yaml.safe_load` (no executable code).
- Never fabricates default technologies for unknown products (returns an empty stack with
  `profile_status="incomplete"` instead of misleading fallbacks such as KVM/QEMU or OpenSSL).
- Never fabricates concrete versions or `patch_level="up_to_date"` without verified data; default
  template items carry `version=None` and `patch_level="unknown"`.
- Distinguishes catalog_version, product version, embedded stack version, and data schema_version.
"""
from __future__ import annotations

import logging
import re
import threading
from pathlib import Path
from typing import Any

import yaml

from app.domain.schemas import (
    ALLOWED_STACK_PATCH_LEVELS,
    ALLOWED_STACK_RELATION_KINDS,
    ALLOWED_STACK_REPRESENTATIONS,
    ALLOWED_STACK_ROLES,
)

log = logging.getLogger("infratwin.technology_stacks")

_ALLOWED_ROLES_SET = frozenset(ALLOWED_STACK_ROLES)
_ALLOWED_RELS_SET = frozenset(ALLOWED_STACK_RELATION_KINDS)
_ALLOWED_REPRS_SET = frozenset(ALLOWED_STACK_REPRESENTATIONS)
_ALLOWED_PATCHES_SET = frozenset(ALLOWED_STACK_PATCH_LEVELS)

_REGISTRY_ROOT = (Path(__file__).resolve().parents[2] / "registry").resolve()
_MAX_VERSION_SEGMENT_DIGITS = 12
_CLAUSE_RE = re.compile(r"^(<=|<|>=|>|==|=)\s*[vV]?(\d{1,12}(?:\.\d{1,12}){0,3})$")

_CACHE_LOCK = threading.Lock()
_CATALOG_CACHE: dict[str, Any] | None = None
_INLINE_PROFILES_CACHE: dict[str, dict[str, Any]] | None = None


def clear_technology_catalog_cache() -> None:
    """Reset in-memory technology catalog cache (primarily for tests or hot reloads)."""
    global _CATALOG_CACHE, _INLINE_PROFILES_CACHE
    with _CACHE_LOCK:
        _CATALOG_CACHE = None
        _INLINE_PROFILES_CACHE = None


def _parse_version_tuple(raw: str | None) -> tuple[int, ...] | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    n = len(text)
    i = 0
    while i < n and not ("0" <= text[i] <= "9"):
        i += 1
    if i >= n:
        return None
    parts: list[int] = []
    while i < n and len(parts) < 4:
        start = i
        while i < n and ("0" <= text[i] <= "9"):
            i += 1
        if i - start > _MAX_VERSION_SEGMENT_DIGITS:
            return None
        parts.append(int(text[start:i]))
        if len(parts) < 4 and i + 1 < n and text[i] == "." and ("0" <= text[i + 1] <= "9"):
            i += 1
        else:
            break
    return tuple(parts)


def _cmp_tuples(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    max_len = max(len(a), len(b))
    pa = a + (0,) * (max_len - len(a))
    pb = b + (0,) * (max_len - len(b))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def version_satisfies_constraint(version_str: str | None, constraint: str | None) -> bool | None:
    """Evaluate simple deterministic comparator constraints (`>=4.0`, `<4.0`, `>=26.0`).

    Returns `None` when `version_str` is unknown/unparseable or constraint cannot be evaluated.
    """
    if not constraint or not isinstance(constraint, str):
        return True
    parsed = _parse_version_tuple(version_str)
    if parsed is None:
        return None
    clauses = [c.strip() for c in constraint.split(",") if c.strip()]
    if not clauses:
        return True
    for clause in clauses:
        m = _CLAUSE_RE.match(clause)
        if not m:
            return None
        op, bound_s = m.groups()
        bound = tuple(int(p) for p in bound_s.split("."))
        cmp_val = _cmp_tuples(parsed, bound)
        if op == "<" and not (cmp_val < 0):
            return False
        if op == "<=" and not (cmp_val <= 0):
            return False
        if op == ">" and not (cmp_val > 0):
            return False
        if op == ">=" and not (cmp_val >= 0):
            return False
        if op in ("=", "==") and cmp_val != 0:
            return False
    return True


def _validate_stack_spec(
    spec: dict[str, Any],
    technologies: dict[str, dict[str, Any]],
    where: str,
) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise ValueError(f"{where}: stack entry must be a mapping")
    pkey = str(spec.get("product_key") or spec.get("key") or "").strip()
    if not pkey:
        raise ValueError(f"{where}: stack entry requires product_key")
    tech = technologies.get(pkey, {})
    role = str(spec.get("role") or tech.get("default_role") or "library")
    if role not in _ALLOWED_ROLES_SET:
        raise ValueError(f"{where}: unsupported stack role '{role}'")
    rel_kind = str(spec.get("relation_kind") or "bundled")
    if rel_kind not in _ALLOWED_RELS_SET:
        raise ValueError(f"{where}: unsupported relation_kind '{rel_kind}'")
    if role == "protocol" and rel_kind == "installed":
        raise ValueError(f"{where}: protocol '{pkey}' cannot use relation_kind='installed'")
    if tech.get("installable") is False and rel_kind == "installed":
        raise ValueError(f"{where}: non-installable technology '{pkey}' cannot use relation_kind='installed'")
    representation = str(spec.get("representation") or "embedded")
    if representation not in _ALLOWED_REPRS_SET:
        raise ValueError(f"{where}: unsupported representation '{representation}'")
    return {
        "product_key": pkey,
        "name": str(spec.get("name") or tech.get("name") or pkey),
        "role": role,
        "representation": representation,
        "relation_kind": rel_kind,
        "required": bool(spec.get("required", True)),
        "enabled": bool(spec.get("enabled", True)),
        "when_product_version": spec.get("when_product_version"),
        "version_constraint": spec.get("version_constraint"),
        "cve_product": spec.get("cve_product") or tech.get("cve_product"),
        "port": spec.get("port") if spec.get("port") is not None else tech.get("default_port"),
        "failure_note": spec.get("failure_note") or tech.get("failure_note"),
        "notes": spec.get("notes"),
        "capabilities": list(spec.get("capabilities") or tech.get("capabilities") or []),
    }


def _load_inline_component_profiles() -> dict[str, dict[str, Any]]:
    """Collect any inline `technology_profile` blocks declared directly inside `components/*.yaml`."""
    profiles: dict[str, dict[str, Any]] = {}
    comp_dir = (_REGISTRY_ROOT / "components").resolve()
    if not comp_dir.is_relative_to(_REGISTRY_ROOT) or not comp_dir.is_dir():
        return profiles
    for path in sorted(comp_dir.rglob("*.yaml")):
        resolved = path.resolve()
        if not resolved.is_relative_to(comp_dir) or not resolved.is_file():
            continue
        try:
            doc = yaml.safe_load(resolved.read_text(encoding="utf-8"))
        except Exception as exc:
            log.warning("Failed scanning inline technology_profile in %s: %s", resolved.name, exc)
            continue
        entries = doc if isinstance(doc, list) else ([doc] if isinstance(doc, dict) else [])
        for entry in entries:
            if not isinstance(entry, dict) or "key" not in entry:
                continue
            inline_tp = entry.get("technology_profile")
            if isinstance(inline_tp, dict):
                profiles[str(entry["key"])] = inline_tp
    return profiles


def _load_and_validate_catalog() -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    catalog_path = (_REGISTRY_ROOT / "technology_catalog.yaml").resolve()
    if not catalog_path.is_relative_to(_REGISTRY_ROOT) or not catalog_path.is_file():
        empty = {
            "schema_version": "1.0",
            "catalog_version": 1,
            "roles": {},
            "relation_kinds": {},
            "technologies": {},
            "product_profiles": {},
        }
        return empty, {}

    raw = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{catalog_path}: root document must be a YAML mapping")

    roles = raw.get("roles") or {}
    for rk in roles:
        if rk not in _ALLOWED_ROLES_SET:
            raise ValueError(f"{catalog_path}: unsupported role '{rk}'")

    rel_kinds = raw.get("relation_kinds") or {}
    for rlk in rel_kinds:
        if rlk not in _ALLOWED_RELS_SET:
            raise ValueError(f"{catalog_path}: unsupported relation_kind '{rlk}'")

    technologies: dict[str, dict[str, Any]] = {}
    for tkey, tspec in (raw.get("technologies") or {}).items():
        if not isinstance(tspec, dict):
            raise ValueError(f"{catalog_path}: technology '{tkey}' must be a mapping")
        def_role = str(tspec.get("default_role") or "library")
        if def_role not in _ALLOWED_ROLES_SET:
            raise ValueError(f"{catalog_path}: technology '{tkey}' has invalid default_role '{def_role}'")
        known_versions: list[dict[str, Any]] = []
        for kv in tspec.get("known_versions") or []:
            if not isinstance(kv, dict) or not kv.get("version"):
                continue
            pl = str(kv.get("patch_level") or "unknown")
            if pl not in _ALLOWED_PATCHES_SET:
                raise ValueError(f"{catalog_path}: technology '{tkey}' has invalid patch_level '{pl}'")
            known_versions.append(
                {
                    "version": str(kv["version"]),
                    "patch_level": pl,
                    "note": str(kv.get("note") or ""),
                }
            )
        technologies[str(tkey)] = {
            "product_key": str(tkey),
            "name": str(tspec.get("name") or tkey),
            "default_role": def_role,
            "category": str(tspec.get("category") or "Technology"),
            "standalone_component_type": tspec.get("standalone_component_type"),
            "cve_product": tspec.get("cve_product"),
            "default_port": tspec.get("default_port"),
            "installable": bool(tspec.get("installable", def_role != "protocol")),
            "known_versions": known_versions,
            "failure_note": tspec.get("failure_note"),
            "capabilities": list(tspec.get("capabilities") or []),
        }

    inline_profiles = _load_inline_component_profiles()
    raw_profiles = {**(raw.get("product_profiles") or {}), **inline_profiles}
    validated_profiles: dict[str, dict[str, Any]] = {}
    for pkey, pspec in raw_profiles.items():
        if not isinstance(pspec, dict):
            continue
        def_stack = [
            _validate_stack_spec(item, technologies, f"product_profiles.{pkey}.default_stack[{i}]")
            for i, item in enumerate(pspec.get("default_stack") or [])
        ]
        opt_stack = [
            _validate_stack_spec(item, technologies, f"product_profiles.{pkey}.optional_stack[{i}]")
            for i, item in enumerate(pspec.get("optional_stack") or [])
        ]
        opt_roles: dict[str, dict[str, Any]] = {}
        for rkey, rspec in (pspec.get("optional_roles") or {}).items():
            if not isinstance(rspec, dict):
                continue
            opt_roles[str(rkey)] = {
                "key": str(rkey),
                "label_pl": str(rspec.get("label_pl") or rkey),
                "label_en": str(rspec.get("label_en") or rkey),
                "capabilities": list(rspec.get("capabilities") or []),
                "additional_child_types": list(rspec.get("additional_child_types") or []),
                "additional_stack_items": [
                    _validate_stack_spec(
                        item, technologies, f"product_profiles.{pkey}.optional_roles.{rkey}[{i}]"
                    )
                    for i, item in enumerate(rspec.get("additional_stack_items") or [])
                ],
            }
        validated_profiles[str(pkey)] = {
            "product_key": str(pkey),
            "category": pspec.get("category"),
            "compatible_component_types": list(pspec.get("compatible_component_types") or [str(pkey)]),
            "capabilities": list(pspec.get("capabilities") or []),
            "requires_host_os": bool(pspec.get("requires_host_os", False)),
            "recommended_host_types": list(pspec.get("recommended_host_types") or []),
            "managed_resources": list(pspec.get("managed_resources") or []),
            "default_stack": def_stack,
            "optional_stack": opt_stack,
            "optional_roles": opt_roles,
            "version_compatibility_rules": list(pspec.get("version_compatibility_rules") or []),
        }

    catalog = {
        "schema_version": str(raw.get("schema_version") or "1.0"),
        "catalog_version": int(raw.get("catalog_version") or 1),
        "roles": roles,
        "relation_kinds": rel_kinds,
        "technologies": technologies,
        "product_profiles": validated_profiles,
    }
    return catalog, inline_profiles


def _get_loaded_catalog() -> dict[str, Any]:
    global _CATALOG_CACHE, _INLINE_PROFILES_CACHE
    with _CACHE_LOCK:
        if _CATALOG_CACHE is None:
            _CATALOG_CACHE, _INLINE_PROFILES_CACHE = _load_and_validate_catalog()
        return _CATALOG_CACHE


def get_technology_catalog() -> dict[str, Any]:
    """Return the full validated backend technology catalog for API consumers."""
    cat = _get_loaded_catalog()
    return {
        "schema_version": cat["schema_version"],
        "catalog_version": cat["catalog_version"],
        "roles": cat["roles"],
        "relation_kinds": cat["relation_kinds"],
        "technologies": list(cat["technologies"].values()),
    }


def get_technology_entry(product_key: str) -> dict[str, Any] | None:
    """Look up a single technology definition by canonical product_key."""
    return _get_loaded_catalog()["technologies"].get(product_key)


def get_technology_profile_for_type(
    ctype_or_key: Any,
    *,
    category: str | None = None,
    hierarchy_rules: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return authoritative backend `technology_profile` for a ComponentType (exposed on `/registry/components`).

    Never returns misleading fallback stacks (like KVM/QEMU or OpenSSL) for unknown component types.
    """
    if isinstance(ctype_or_key, str):
        type_key = ctype_or_key
        eff_cat = category
        eff_hrules = hierarchy_rules or {}
        type_catalog_ver = 1
    else:
        type_key = str(getattr(ctype_or_key, "key", ""))
        eff_cat = category or getattr(ctype_or_key, "category", None)
        eff_hrules = hierarchy_rules if hierarchy_rules is not None else (getattr(ctype_or_key, "hierarchy_rules", None) or {})
        type_catalog_ver = int(getattr(ctype_or_key, "version", 1) or 1)

    cat = _get_loaded_catalog()
    profile = cat["product_profiles"].get(type_key)
    allowed_children = list(eff_hrules.get("allowed_child_types") or [])

    if profile is None:
        return {
            "product_key": type_key,
            "catalog_version": cat["catalog_version"],
            "component_type_version": type_catalog_ver,
            "category": eff_cat,
            "profile_status": "incomplete",
            "incomplete_reason": (
                f"Brak zadeklarowanego profilu technologicznego dla '{type_key}' w katalogu backendu — "
                "stos pozostaje pusty zamiast generować niezweryfikowane założenia."
            ),
            "compatible_component_types": [type_key] if type_key else [],
            "capabilities": [],
            "requires_host_os": False,
            "recommended_host_types": [],
            "managed_resources": allowed_children,
            "default_stack": [],
            "optional_stack": [],
            "optional_roles": [],
            "version_compatibility_rules": [],
        }

    managed = list(dict.fromkeys([*profile["managed_resources"], *allowed_children]))
    return {
        "product_key": type_key,
        "catalog_version": cat["catalog_version"],
        "component_type_version": type_catalog_ver,
        "category": eff_cat or profile.get("category"),
        "profile_status": "complete",
        "incomplete_reason": None,
        "compatible_component_types": list(profile["compatible_component_types"]),
        "capabilities": list(profile["capabilities"]),
        "requires_host_os": bool(profile["requires_host_os"]),
        "recommended_host_types": list(profile["recommended_host_types"]),
        "managed_resources": managed,
        "default_stack": list(profile["default_stack"]),
        "optional_stack": list(profile["optional_stack"]),
        "optional_roles": list(profile["optional_roles"].values()),
        "version_compatibility_rules": list(profile["version_compatibility_rules"]),
    }


def _spec_to_runtime_stack_item(spec: dict[str, Any], catalog_version: int) -> dict[str, Any]:
    pkey = spec["product_key"]
    item: dict[str, Any] = {
        "id": f"stack-{pkey}",
        "key": pkey,
        "product_key": pkey,
        "name": spec["name"],
        "role": spec["role"],
        "version": None,
        "product_version": None,
        "catalog_version": catalog_version,
        "representation": spec.get("representation", "embedded"),
        "component_ref": None,
        "relation_kind": spec.get("relation_kind", "bundled"),
        "origin": "template",
        "required": bool(spec.get("required", True)),
        "enabled": bool(spec.get("enabled", True)),
        "patch_level": "unknown",
    }
    if spec.get("cve_product"):
        item["cve_product"] = spec["cve_product"]
    if spec.get("port") is not None:
        item["port"] = int(spec["port"])
    if spec.get("version_constraint"):
        item["version_constraint"] = spec["version_constraint"]
    if spec.get("failure_note"):
        item["failure_note"] = spec["failure_note"]
    if spec.get("notes"):
        item["notes"] = spec["notes"]
    if spec.get("capabilities"):
        item["capabilities"] = list(spec["capabilities"])
    return item


def resolve_default_technology_stack(
    type_key: str,
    *,
    product_version: str | None = None,
    enabled_roles: list[str] | None = None,
    include_optional: bool = True,
) -> dict[str, Any]:
    """Deterministically resolve the default Technology Stack for a product without fabricating versions.

    - Unknown products return `profile_status="incomplete"` and `items=[]`.
    - Conditional entries (`when_product_version`, e.g. RabbitMQ 4.x -> Khepri vs 3.x -> Mnesia) are
      selected only when `product_version` matches; when `product_version` is unknown, conditional
      entries are not assumed as confirmed defaults (unless user explicitly adds/enables one) and
      are surfaced in `conditional_notes`.
    """
    profile = get_technology_profile_for_type(type_key)
    cat_ver = int(profile["catalog_version"])
    if profile["profile_status"] != "complete":
        return {
            "product_key": type_key,
            "product_version": product_version,
            "catalog_version": cat_ver,
            "profile_status": "incomplete",
            "incomplete_reason": profile["incomplete_reason"],
            "items": [],
            "conditional_notes": [],
            "capabilities": [],
            "additional_child_types": [],
        }

    items: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    conditional_notes: list[str] = []

    def _add_if_matches(spec: dict[str, Any]) -> None:
        pkey = spec["product_key"]
        if pkey in seen_keys:
            return
        cond = spec.get("when_product_version")
        if cond:
            matched = version_satisfies_constraint(product_version, cond)
            if matched is False:
                return
            if matched is None:
                conditional_notes.append(
                    f"{spec['name']} zależy od wersji produktu ({cond}); podaj wersję '{type_key}', aby rozstrzygnąć wybór."
                )
                return
        seen_keys.add(pkey)
        items.append(_spec_to_runtime_stack_item(spec, cat_ver))

    for spec in profile["default_stack"]:
        _add_if_matches(spec)
    if include_optional:
        for spec in profile["optional_stack"]:
            _add_if_matches(spec)

    capabilities = list(profile["capabilities"])
    additional_children: list[str] = []
    role_map = {r["key"]: r for r in profile["optional_roles"]}
    for rkey in enabled_roles or []:
        rspec = role_map.get(rkey)
        if not rspec:
            continue
        capabilities.extend(rspec.get("capabilities") or [])
        additional_children.extend(rspec.get("additional_child_types") or [])
        for r_item in rspec.get("additional_stack_items") or []:
            _add_if_matches(r_item)

    return {
        "product_key": type_key,
        "product_version": product_version,
        "catalog_version": cat_ver,
        "profile_status": "complete",
        "incomplete_reason": None,
        "items": items,
        "conditional_notes": conditional_notes,
        "capabilities": list(dict.fromkeys(capabilities)),
        "additional_child_types": list(dict.fromkeys(additional_children)),
    }


def evaluate_stack_compatibility(
    type_key: str,
    product_version: str | None,
    runtime_stack: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate backend version compatibility rules between a product and its Technology Stack."""
    profile = get_technology_profile_for_type(type_key)
    rules = profile.get("version_compatibility_rules") or []
    if not rules or not isinstance(runtime_stack, list):
        return []

    diagnostics: list[dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        prod_cond = rule.get("product_version")
        if prod_cond and version_satisfies_constraint(product_version, prod_cond) is not True:
            continue
        target_pk = str(rule.get("stack_product_key") or "").strip()
        req_ver = str(rule.get("required_stack_version") or "").strip()
        if not target_pk or not req_ver:
            continue
        for item in runtime_stack:
            if not isinstance(item, dict) or item.get("enabled") is False:
                continue
            item_pk = str(item.get("product_key") or item.get("key") or "").strip()
            if item_pk != target_pk:
                continue
            item_ver = item.get("product_version") or item.get("version")
            sat = version_satisfies_constraint(str(item_ver) if item_ver else None, req_ver)
            if sat is False:
                diagnostics.append(
                    {
                        "severity": str(rule.get("severity") or "error"),
                        "code": "STACK_VERSION_INCOMPATIBLE",
                        "stack_item_id": item.get("id"),
                        "stack_product_key": item_pk,
                        "message": (
                            f"{rule.get('message') or 'Niezgodność wersji stosu'} "
                            f"(wykryto {item.get('name') or item_pk} {item_ver}, wymagane {req_ver})."
                        ),
                    }
                )
    return diagnostics
