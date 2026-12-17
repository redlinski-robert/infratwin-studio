"""Formal deterministic Visibility, Opacity, Lock Layer, ExplainVisibility & Cross-Layer Edge resolver (INFRA-155, INFRA-156, INFRA-157, INFRA-196).

Guarantees:
- 100% pure & side-effect free: NEVER mutates components, relationships, twin.revision, or graph_revisions.
- Strictly permutation-invariant over layer order: sorting layers in any permutation yields identical results.
- Namespace separation: built-in layers and custom layers (keyed by layer_id) NEVER collide or shadow each other;
  within a single custom layer, `exclude` deterministically overrides `include` regardless of row order.
- Precedence hierarchy:
  1. Temporary Reveal (component or layer) -> visible
  2. Component override hide / Master view filter / Strict layer exclusion -> hidden
  3. Solo / Focus mode -> focused layers visible; non-focused layers ghost / hidden / ghost_readonly
  4. Multi-layer set policy (default union: visible > ghost > hidden; optional intersection: hidden > ghost > visible)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from app.domain.builtin_layers import is_builtin_layer_key, resolve_component_builtin_layers

LayerVisMode = Literal["visible", "ghost", "hidden"]
SoloOthersMode = Literal["ghost", "hidden", "ghost_readonly"]
MultiLayerPolicy = Literal["union", "intersection"]
MultiLayerLockPolicy = Literal["any_locked", "all_locked"]
EdgeVisibilityMode = Literal[
    "all",
    "internal",
    "cross_layer",
    "selected_types",
    "selected_components",
    "none",
]

_UNION_RANK: dict[str, int] = {"visible": 3, "ghost": 2, "hidden": 1}
_INTERSECTION_RANK: dict[str, int] = {"hidden": 3, "ghost": 2, "visible": 1}


@dataclass(frozen=True)
class LayerLockConfig:
    layout: bool = False
    config: bool = False
    edit: bool = False


@dataclass(frozen=True)
class MasterFilterConfig:
    search_query: str = ""
    categories: tuple[str, ...] = ()
    type_keys: tuple[str, ...] = ()
    only_warnings: bool = False
    only_with_cves: bool = False


@dataclass(frozen=True)
class VisibilityConfig:
    layer_visibility: dict[str, LayerVisMode] = field(default_factory=dict)
    layer_opacity: dict[str, float] = field(default_factory=dict)
    strict_exclude_layers: set[str] = field(default_factory=set)
    layer_locks: dict[str, LayerLockConfig] = field(default_factory=dict)
    solo_layer_keys: set[str] = field(default_factory=set)
    solo_others_mode: SoloOthersMode = "ghost"
    multi_layer_policy: MultiLayerPolicy = "union"
    multi_layer_lock_policy: MultiLayerLockPolicy = "any_locked"
    global_ghost_opacity: float = 0.28
    component_opacity: float = 1.0
    edge_opacity: float = 1.0
    label_opacity: float = 1.0
    dim_unselected: bool = False
    unselected_opacity: float = 0.35
    selected_component_ids: set[str] = field(default_factory=set)
    override_hidden_component_ids: set[str] = field(default_factory=set)
    temp_revealed_component_ids: set[str] = field(default_factory=set)
    temp_revealed_layer_keys: set[str] = field(default_factory=set)
    master_filter: MasterFilterConfig = field(default_factory=MasterFilterConfig)
    warning_component_ids: set[str] = field(default_factory=set)
    cve_component_ids: set[str] = field(default_factory=set)


def _clamp_opacity(value: float) -> float:
    return round(max(0.0, min(1.0, float(value))), 4)


def _lookup_layer_setting(mapping: dict[str, Any], layer_id: str | None, layer_key: str, default: Any = None) -> Any:
    if layer_id and layer_id in mapping:
        return mapping[layer_id]
    # Defense-in-depth for legacy custom layers: never let a custom layer inherit settings from a built-in key
    if layer_id and is_builtin_layer_key(layer_key):
        return default
    if layer_key in mapping:
        return mapping[layer_key]
    return default


def _matches_layer_set(target_set: set[str], layer_id: str | None, layer_key: str) -> bool:
    if layer_id and layer_id in target_set:
        return True
    if layer_id and is_builtin_layer_key(layer_key):
        return False
    return layer_key in target_set


def _matches_master_filter(
    comp_id: str,
    name: str,
    type_key: str,
    category: str | None,
    cfg: VisibilityConfig,
) -> tuple[bool, str | None]:
    mf = cfg.master_filter
    if mf.search_query:
        q = mf.search_query.strip().lower()
        if q and q not in name.lower() and q not in type_key.lower() and q not in (category or "").lower():
            return False, f"Nadrzedny filtr wyszukiwania '{mf.search_query.strip()}' wykluczyl komponent."
    if mf.categories and (category or "") not in mf.categories:
        return False, f"Nadrzedny filtr kategorii ({', '.join(sorted(mf.categories))}) wykluczyl komponent."
    if mf.type_keys and type_key not in mf.type_keys:
        return False, f"Nadrzedny filtr typu komponentu ({', '.join(sorted(mf.type_keys))}) wykluczyl komponent."
    if mf.only_warnings and comp_id not in cfg.warning_component_ids:
        return False, "Nadrzedny filtr 'Tylko z ostrzezeniami' wykluczyl komponent."
    if mf.only_with_cves and comp_id not in cfg.cve_component_ids:
        return False, "Nadrzedny filtr 'Tylko z podatnosciami CVE' wykluczyl komponent."
    return True, None


def resolve_component_visibility(
    *,
    component_id: str,
    component_uid: str | None,
    name: str,
    type_key: str,
    category: str | None,
    properties: dict[str, Any] | None,
    cfg: VisibilityConfig,
    extra_layer_memberships: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Deterministically resolve visibility, opacity, locks, and explain trace for one component."""
    builtin_layers = resolve_component_builtin_layers(type_key, category, properties)
    # Separate namespace: built-in layers keyed by builtin:<key>, custom layers keyed by custom:<layer_id>
    by_ref: dict[str, dict[str, Any]] = {}
    for item in builtin_layers:
        lkey = str(item["layer_key"])
        by_ref[f"builtin:{lkey}"] = {
            **item,
            "layer_id": None,
            "layer_ref": f"builtin:{lkey}",
        }

    # Resolve custom memberships deterministically: exclude ALWAYS wins over include for the same layer_id
    excluded_custom_ids: set[str] = set()
    included_custom: dict[str, dict[str, Any]] = {}
    for extra in extra_layer_memberships or []:
        lid = str(extra.get("layer_id") or extra["layer_key"])
        lkey = str(extra["layer_key"])
        if extra.get("mode") == "exclude":
            excluded_custom_ids.add(lid)
        else:
            included_custom[lid] = {
                "layer_id": lid,
                "layer_ref": f"custom:{lid}",
                "layer_key": lkey,
                "layer_name": str(extra.get("layer_name") or lkey),
                "layer_name_pl": str(extra.get("layer_name_pl") or extra.get("layer_name") or lkey),
                "role": "custom",
                "match_source": str(extra.get("match_source") or "explicit_membership"),
            }

    for lid in sorted(included_custom.keys()):
        if lid in excluded_custom_ids:
            continue
        by_ref[f"custom:{lid}"] = included_custom[lid]

    # Canonical deterministic sort guarantees 100% permutation invariance regardless of DB or input ordering
    ordered_entries = sorted(
        by_ref.values(),
        key=lambda m: (str(m["layer_key"]), str(m.get("layer_id") or "")),
    )

    member_details: list[dict[str, Any]] = []
    for meta in ordered_entries:
        lkey = str(meta["layer_key"])
        lid = meta.get("layer_id")
        lmode: LayerVisMode = _lookup_layer_setting(cfg.layer_visibility, lid, lkey, "visible")
        lock: LayerLockConfig = _lookup_layer_setting(cfg.layer_locks, lid, lkey, LayerLockConfig())
        member_details.append(
            {
                "layer_id": lid,
                "layer_ref": meta["layer_ref"],
                "layer_key": lkey,
                "layer_name": meta["layer_name"],
                "layer_name_pl": meta["layer_name_pl"],
                "role": meta["role"],
                "match_source": meta["match_source"],
                "configured_mode": lmode,
                "strict_exclude": _matches_layer_set(cfg.strict_exclude_layers, lid, lkey),
                "lock_layout": lock.layout,
                "lock_config": lock.config,
                "lock_edit": lock.edit,
            }
        )

    # ---- Lock Layer resolution (strictly view-level guard, never replaces RBAC) ----
    layout_lock_layers = [m["layer_key"] for m in member_details if m["lock_layout"]]
    edit_lock_layers = [m["layer_key"] for m in member_details if m["lock_edit"]]
    if not member_details:
        layout_locked = False
        edit_locked = False
    elif cfg.multi_layer_lock_policy == "all_locked":
        layout_locked = len(layout_lock_layers) == len(member_details)
        edit_locked = len(edit_lock_layers) == len(member_details)
    else:
        layout_locked = len(layout_lock_layers) > 0
        edit_locked = len(edit_lock_layers) > 0

    # ---- Visibility precedence evaluation ----
    effective_vis: LayerVisMode = "visible"
    winning_rule = "default_visible"
    reason_code = "default_visible"
    reason_text = "Komponent jest widoczny domyslnie."
    temp_revealed = False
    solo_readonly = False

    revealed_layers = [
        m["layer_key"]
        for m in member_details
        if _matches_layer_set(cfg.temp_revealed_layer_keys, m["layer_id"], m["layer_key"])
    ]

    # 1. Temporary Reveal (highest priority)
    if component_id in cfg.temp_revealed_component_ids:
        effective_vis = "visible"
        temp_revealed = True
        winning_rule = "temporary_reveal_component"
        reason_code = "temporary_reveal"
        reason_text = "Komponent zostal tymczasowo ujawniony przez uzytkownika."
    elif revealed_layers:
        effective_vis = "visible"
        temp_revealed = True
        winning_rule = "temporary_reveal_layer"
        reason_code = "temporary_reveal"
        reason_text = f"Warstwa {', '.join(revealed_layers)} zostala tymczasowo ujawniona."
    else:
        # 2. Override hide / Master view filter / Strict layer exclusion
        filter_ok, filter_reason = _matches_master_filter(component_id, name, type_key, category, cfg)
        strict_hidden_layers = [
            m["layer_key"] for m in member_details if m["strict_exclude"] and m["configured_mode"] == "hidden"
        ]
        if component_id in cfg.override_hidden_component_ids:
            effective_vis = "hidden"
            winning_rule = "component_override_hidden"
            reason_code = "component_override_hidden"
            reason_text = "Komponent zostal recznie ukryty nadrzednym wyjatkiem widoku."
        elif not filter_ok:
            effective_vis = "hidden"
            winning_rule = "master_view_filter"
            reason_code = "master_view_filter"
            reason_text = filter_reason or "Nadrzedny filtr widoku wykluczyl komponent."
        elif strict_hidden_layers:
            effective_vis = "hidden"
            winning_rule = "strict_layer_exclusion"
            reason_code = "strict_layer_exclusion"
            reason_text = (
                f"Tryb scislego wykluczenia na ukrytej warstwie ({', '.join(strict_hidden_layers)}) ukryl komponent."
            )
        # 3. Solo / Focus Mode
        elif cfg.solo_layer_keys:
            matched_solo = [
                m["layer_key"]
                for m in member_details
                if _matches_layer_set(cfg.solo_layer_keys, m["layer_id"], m["layer_key"])
            ]
            if matched_solo:
                effective_vis = "visible"
                winning_rule = "solo_focus_match"
                reason_code = "solo_focus_match"
                reason_text = f"Tryb Solo aktywny dla warstw: {', '.join(matched_solo)}."
            else:
                if cfg.solo_others_mode == "hidden":
                    effective_vis = "hidden"
                    reason_text = "Tryb Solo ukrywa komponenty spoza wybranych warstw."
                elif cfg.solo_others_mode == "ghost_readonly":
                    effective_vis = "ghost"
                    solo_readonly = True
                    layout_locked = True
                    edit_locked = True
                    reason_text = "Tryb Solo przygasza komponenty spoza wybranych warstw w trybie tylko do odczytu."
                else:
                    effective_vis = "ghost"
                    reason_text = "Tryb Solo przygasza (Ghost) komponenty spoza wybranych warstw."
                winning_rule = "solo_non_focused"
                reason_code = "solo_non_focused"
        # 4. Multi-layer set policy (permutation-invariant)
        elif not member_details:
            effective_vis = "visible"
            winning_rule = "unassigned_default_visible"
            reason_code = "unassigned_default_visible"
            reason_text = "Komponent nie nalezy do zadnej ograniczonej warstwy i pozostaje widoczny."
        else:
            modes = [m["configured_mode"] for m in member_details]
            if cfg.multi_layer_policy == "intersection":
                effective_vis = max(modes, key=lambda m: _INTERSECTION_RANK[m])  # type: ignore[assignment]
                deciding = [m["layer_key"] for m in member_details if m["configured_mode"] == effective_vis]
                winning_rule = "multi_layer_intersection"
                reason_code = f"intersection_{effective_vis}"
                reason_text = (
                    f"Polityka przeciecia warstw (Hidden > Ghost > Visible) wybrala stan '{effective_vis}' "
                    f"na podstawie warstw: {', '.join(deciding)}."
                )
            else:
                effective_vis = max(modes, key=lambda m: _UNION_RANK[m])  # type: ignore[assignment]
                deciding = [m["layer_key"] for m in member_details if m["configured_mode"] == effective_vis]
                winning_rule = "multi_layer_union"
                reason_code = f"union_{effective_vis}"
                reason_text = (
                    f"Polityka sumy warstw (Visible > Ghost > Hidden) wybrala stan '{effective_vis}' "
                    f"na podstawie warstw: {', '.join(deciding)}."
                )

    # ---- Opacity computation ----
    if effective_vis == "hidden":
        node_opacity = 0.0
        eff_label_opacity = 0.0
    elif effective_vis == "ghost":
        ghost_candidates = [
            float(val)
            for m in member_details
            if m["configured_mode"] == "ghost"
            and (val := _lookup_layer_setting(cfg.layer_opacity, m["layer_id"], m["layer_key"], None)) is not None
        ]
        base_ghost = max(ghost_candidates) if ghost_candidates else cfg.global_ghost_opacity
        node_opacity = _clamp_opacity(base_ghost * cfg.component_opacity)
        eff_label_opacity = _clamp_opacity(max(base_ghost, 0.45) * cfg.label_opacity)
    else:
        vis_opacities = [
            float(val)
            for m in member_details
            if (val := _lookup_layer_setting(cfg.layer_opacity, m["layer_id"], m["layer_key"], None)) is not None
        ]
        base_vis = max(vis_opacities) if vis_opacities else 1.0
        if cfg.dim_unselected and cfg.selected_component_ids and component_id not in cfg.selected_component_ids:
            base_vis = min(base_vis, cfg.unselected_opacity)
        node_opacity = _clamp_opacity(base_vis * cfg.component_opacity)
        eff_label_opacity = _clamp_opacity(base_vis * cfg.label_opacity)

    return {
        "component_id": component_id,
        "component_uid": component_uid,
        "effective_visibility": effective_vis,
        "node_opacity": node_opacity,
        "label_opacity": eff_label_opacity,
        "temp_revealed": temp_revealed,
        "solo_readonly": solo_readonly,
        "winning_rule": winning_rule,
        "reason_code": reason_code,
        "reason_text": reason_text,
        "member_layers": member_details,
        "locks": {
            "layout_locked": layout_locked,
            "edit_locked": edit_locked,
            "locked_layout_by_layers": layout_lock_layers,
            "locked_edit_by_layers": edit_lock_layers,
            "lock_note": "Lock Layer chroni przed przypadkowa edycja w tym widoku; nie zastepuje RBAC backendu.",
        },
    }


def resolve_cross_layer_edges(
    *,
    relationships: list[dict[str, Any]],
    resolved_nodes: dict[str, dict[str, Any]],
    node_meta: dict[str, dict[str, Any]],
    edge_mode: EdgeVisibilityMode = "all",
    selected_edge_types: set[str] | None = None,
    selected_component_ids: set[str] | None = None,
    edge_opacity: float = 1.0,
    ghost_opacity: float = 0.28,
) -> dict[str, Any]:
    """Deterministically classify edges (visible / ghost / cross-layer) and compute per-node hidden dependency indicators."""
    sel_types = selected_edge_types or set()
    sel_nodes = selected_component_ids or set()
    visible_edges: list[dict[str, Any]] = []
    hidden_deps_by_node: dict[str, list[dict[str, Any]]] = {}

    for rel in relationships:
        src = str(rel["source"])
        tgt = str(rel["target"])
        rel_type = str(rel["type_key"])
        src_res = resolved_nodes.get(src)
        tgt_res = resolved_nodes.get(tgt)
        if not src_res or not tgt_res:
            continue

        src_layers = {m["layer_ref"] for m in src_res["member_layers"]}
        tgt_layers = {m["layer_ref"] for m in tgt_res["member_layers"]}
        shared_layers = src_layers & tgt_layers
        is_cross_layer = bool(src_layers and tgt_layers and not shared_layers)

        src_vis = src_res["effective_visibility"]
        tgt_vis = tgt_res["effective_visibility"]

        # Track hidden dependencies whenever exactly one endpoint is hidden and the other is visible or ghost
        if src_vis != "hidden" and tgt_vis == "hidden":
            tgt_info = node_meta.get(tgt, {})
            hidden_deps_by_node.setdefault(src, []).append(
                {
                    "relationship_id": rel["id"],
                    "relationship_uid": rel.get("relationship_uid"),
                    "type_key": rel_type,
                    "direction": "outgoing",
                    "hidden_component_id": tgt,
                    "hidden_component_name": tgt_info.get("name", tgt),
                    "hidden_component_type": tgt_info.get("type_key", ""),
                    "hidden_layer_keys": sorted({m["layer_key"] for m in tgt_res["member_layers"]}),
                }
            )
            continue
        if tgt_vis != "hidden" and src_vis == "hidden":
            src_info = node_meta.get(src, {})
            hidden_deps_by_node.setdefault(tgt, []).append(
                {
                    "relationship_id": rel["id"],
                    "relationship_uid": rel.get("relationship_uid"),
                    "type_key": rel_type,
                    "direction": "incoming",
                    "hidden_component_id": src,
                    "hidden_component_name": src_info.get("name", src),
                    "hidden_component_type": src_info.get("type_key", ""),
                    "hidden_layer_keys": sorted({m["layer_key"] for m in src_res["member_layers"]}),
                }
            )
            continue
        if src_vis == "hidden" and tgt_vis == "hidden":
            continue

        # Edge mode filter
        if edge_mode == "none":
            continue
        if edge_mode == "internal" and is_cross_layer:
            continue
        if edge_mode == "cross_layer" and not is_cross_layer:
            continue
        if edge_mode == "selected_types" and sel_types and rel_type not in sel_types:
            continue
        if edge_mode == "selected_components" and sel_nodes and src not in sel_nodes and tgt not in sel_nodes:
            continue

        is_ghost_edge = src_vis == "ghost" or tgt_vis == "ghost"
        if src_vis == "visible" and tgt_vis == "ghost" or src_vis == "ghost" and tgt_vis == "visible":
            # Keep connections between Visible and Ghost clearly readable
            eff_opacity = _clamp_opacity(max(ghost_opacity + 0.27, 0.55) * edge_opacity)
        elif is_ghost_edge:
            eff_opacity = _clamp_opacity(ghost_opacity * edge_opacity)
        else:
            eff_opacity = _clamp_opacity(edge_opacity)

        visible_edges.append(
            {
                "id": rel["id"],
                "relationship_uid": rel.get("relationship_uid"),
                "source": src,
                "target": tgt,
                "type_key": rel_type,
                "is_cross_layer": is_cross_layer,
                "is_ghost": is_ghost_edge,
                "opacity": eff_opacity,
            }
        )

    return {
        "visible_edges": visible_edges,
        "hidden_dependencies_by_node": hidden_deps_by_node,
    }
