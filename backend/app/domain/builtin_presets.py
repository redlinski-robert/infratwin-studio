"""VIEW-MS-C2 (INFRA-175): Built-in 11 View Presets Registry & Clone Builder.

Single source of truth loaded from `backend/registry/views/builtin_presets.yaml` with @lru_cache O(1) lookups.
Guarantees:
- All 11 built-in presets reference ONLY verified layer keys from `builtin_layers.yaml`
  and ONLY verified overlay keys from `builtin_overlays.yaml`
- Reserved built-in preset keys cannot be overwritten via POST /views or /views/import
- Built-in presets can be cloned into customizable user/project ViewDefinition entries without altering the original
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.domain.builtin_layers import is_builtin_layer_key
from app.domain.builtin_overlays import is_builtin_overlay_key

_REGISTRY_PATH = Path(__file__).resolve().parents[2] / "registry" / "views" / "builtin_presets.yaml"
_VALID_VISIBILITY_MODES = {"visible", "ghost", "hidden"}
_VALID_EDGE_MODES = {"all", "internal", "cross_layer", "selected_types", "selected_components", "none"}


@lru_cache(maxsize=1)
def _load_raw_builtin_presets() -> dict[str, Any]:
    raw = yaml.safe_load(_REGISTRY_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("presets"), list):
        raise RuntimeError(f"Invalid built-in presets registry at {_REGISTRY_PATH}")
    return raw


@lru_cache(maxsize=1)
def _get_builtin_presets_index() -> dict[str, Any]:
    raw = _load_raw_builtin_presets()
    presets: list[dict[str, Any]] = []
    by_key: dict[str, dict[str, Any]] = {}
    for entry in sorted(raw["presets"], key=lambda item: int(item.get("order", 999))):
        key = str(entry["key"])
        lv = {str(k): str(v) for k, v in (entry.get("layer_visibility") or {}).items()}
        mf = entry.get("master_filter") or {}
        norm = {
            "key": key,
            "name": str(entry["name"]),
            "name_pl": str(entry.get("name_pl") or entry["name"]),
            "description": str(entry.get("description") or ""),
            "role": str(entry.get("role") or "General"),
            "perspective": str(entry.get("perspective") or "architecture"),
            "view_mode": str(entry.get("view_mode") or "live"),
            "icon": str(entry.get("icon") or "layout-grid"),
            "color": str(entry.get("color") or "#38bdf8"),
            "order": int(entry.get("order", 999)),
            "version": int(entry.get("version", 1)),
            "is_builtin": True,
            "readonly": True,
            "edge_mode": str(entry.get("edge_mode") or "all"),
            "layout_preference": str(entry.get("layout_preference") or "manual"),
            "show_legend": bool(entry.get("show_legend", True)),
            "active_overlay_key": entry.get("active_overlay_key"),
            "layer_visibility": lv,
            "master_filter": {
                "only_warnings": bool(mf.get("only_warnings", False)),
                "only_with_cves": bool(mf.get("only_with_cves", False)),
            },
        }
        presets.append(norm)
        by_key[key] = norm

    return {
        "version": int(raw.get("version", 1)),
        "schema_version": str(raw.get("schema_version", "1.0")),
        "presets": presets,
        "by_key": by_key,
    }


def validate_builtin_presets_integrity() -> list[str]:
    """Verify every built-in preset references only existing built-in layers, overlays, and valid modes."""
    errors: list[str] = []
    idx = _get_builtin_presets_index()
    for preset in idx["presets"]:
        pk = preset["key"]
        ov_key = preset["active_overlay_key"]
        if ov_key is not None and not is_builtin_overlay_key(str(ov_key)):
            errors.append(f"Preset '{pk}' references unknown built-in overlay '{ov_key}'")
        if preset["edge_mode"] not in _VALID_EDGE_MODES:
            errors.append(f"Preset '{pk}' has invalid edge_mode '{preset['edge_mode']}'")
        for lk, vis in preset["layer_visibility"].items():
            if not is_builtin_layer_key(lk):
                errors.append(f"Preset '{pk}' references unknown built-in layer '{lk}'")
            if vis not in _VALID_VISIBILITY_MODES:
                errors.append(f"Preset '{pk}' has invalid visibility '{vis}' for layer '{lk}'")
    return errors


def get_builtin_presets_metadata() -> dict[str, Any]:
    idx = _get_builtin_presets_index()
    return {
        "version": idx["version"],
        "schema_version": idx["schema_version"],
        "presets": idx["presets"],
    }


def get_builtin_preset(key: str) -> dict[str, Any] | None:
    return _get_builtin_presets_index()["by_key"].get(key)


def is_builtin_preset_key(key: str) -> bool:
    return key in _get_builtin_presets_index()["by_key"]


def build_clone_view_payload_for_builtin_preset(preset: dict[str, Any]) -> dict[str, Any]:
    """Build valid ViewCreate config/perspective/view_mode payload from a built-in preset."""
    return {
        "view_mode": preset["view_mode"],
        "perspective": preset["perspective"],
        "description": preset["description"],
        "config": {
            "cloned_from_preset_key": preset["key"],
            "cloned_from_version": preset["version"],
            "role": preset["role"],
            "layer_visibility": dict(preset["layer_visibility"]),
            "active_overlay_key": preset["active_overlay_key"],
            "edge_mode": preset["edge_mode"],
            "layout_preference": preset["layout_preference"],
            "show_legend": preset["show_legend"],
            "master_filter": dict(preset["master_filter"]),
        },
    }
