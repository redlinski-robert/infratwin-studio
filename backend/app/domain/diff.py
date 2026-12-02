"""Diff engine for comparing two InfraTwin models or two entire environments."""
from __future__ import annotations

from typing import Any

from app.domain.schemas import Model

# Presentation-only metadata excluded from domain-level Infrastructure Diff (VIEW-ARCH-04 / INFRA-151)
_VISUAL_NODE_PROPERTY_KEYS = frozenset({"custom_ports"})
_VISUAL_EDGE_PROPERTY_KEYS = frozenset({"source_handle", "target_handle"})


def _strip_visual_props(props: dict[str, Any] | None, excluded: frozenset[str]) -> dict[str, Any]:
    if not props:
        return {}
    return {k: v for k, v in props.items() if k not in excluded}


def model_totals(m: Model) -> dict[str, Any]:
    def sum_prop(key: str) -> float:
        return round(sum(float(n.properties.get(key, 0) or 0) for n in m.components), 2)

    return {
        "components": len(m.components),
        "relationships": len(m.relationships),
        "monthly_cost_pln": sum_prop("monthly_cost_pln"),
        "setup_cost_pln": sum_prop("setup_cost_pln"),
        "cpu_cores": sum_prop("cpu_cores"),
        "memory_gb": sum_prop("memory_gb"),
        "storage_gb": sum_prop("storage_gb"),
    }


def diff_models(base: Model, target: Model) -> dict:
    base_nodes = {n.id: n for n in base.components}
    target_nodes = {n.id: n for n in target.components}

    # 1. Pair components: durable component_uid match first (INFRA-60/INFRA-153), then exact local ID, then top-down heuristics
    paired: list[tuple[str, str]] = []
    matched_base: set[str] = set()
    matched_target: set[str] = set()
    base_canon: dict[str, str] = {}
    target_canon: dict[str, str] = {}

    target_by_uid = {
        n.component_uid: n.id
        for n in target.components
        if getattr(n, "component_uid", None)
    }
    for bn in sorted(base.components, key=lambda x: x.id):
        buid = getattr(bn, "component_uid", None)
        if buid and buid in target_by_uid:
            tid = target_by_uid[buid]
            if bn.id not in matched_base and tid not in matched_target:
                paired.append((bn.id, tid))
                matched_base.add(bn.id)
                matched_target.add(tid)
                canon = f"uid:{buid}"
                base_canon[bn.id] = canon
                target_canon[tid] = canon

    for nid in sorted((set(base_nodes) - matched_base) & (set(target_nodes) - matched_target)):
        paired.append((nid, nid))
        matched_base.add(nid)
        matched_target.add(nid)
        canon = f"pair:{nid}"
        base_canon[nid] = canon
        target_canon[nid] = canon

    def _parent_key(node, canon_map: dict[str, str], nodes_map: dict) -> str:
        if not node.parent_id:
            return "root"
        if node.parent_id in canon_map:
            return canon_map[node.parent_id]
        pnode = nodes_map.get(node.parent_id)
        return f"pname:{pnode.name.strip().lower()}" if pnode else f"pid:{node.parent_id}"

    # Iterative top-down matching (roots first, then children whose parents are already matched)
    for _pass in range(6):
        progressed = False
        unmatched_base = [n for nid, n in base_nodes.items() if nid not in matched_base]
        unmatched_target = [n for nid, n in target_nodes.items() if nid not in matched_target]
        if not unmatched_base or not unmatched_target:
            break

        by_sig: dict[tuple[str, str, str], list[str]] = {}
        for tn in unmatched_target:
            sig = (_parent_key(tn, target_canon, target_nodes), tn.name.strip().lower(), tn.type_key)
            by_sig.setdefault(sig, []).append(tn.id)

        for bn in unmatched_base:
            sig = (_parent_key(bn, base_canon, base_nodes), bn.name.strip().lower(), bn.type_key)
            cands = [tid for tid in by_sig.get(sig, []) if tid not in matched_target]
            if len(cands) == 1:
                tid = cands[0]
                paired.append((bn.id, tid))
                matched_base.add(bn.id)
                matched_target.add(tid)
                canon = f"pair:{bn.id}"
                base_canon[bn.id] = canon
                target_canon[tid] = canon
                progressed = True
        if not progressed:
            break

    # Tertiary match by unique (parent_key, name.lower()) (e.g. type upgraded between DEV & PROD)
    rem_base = [n for nid, n in base_nodes.items() if nid not in matched_base]
    rem_target = [n for nid, n in target_nodes.items() if nid not in matched_target]
    by_name: dict[tuple[str, str], list[str]] = {}
    for tn in rem_target:
        by_name.setdefault((_parent_key(tn, target_canon, target_nodes), tn.name.strip().lower()), []).append(tn.id)
    for bn in rem_base:
        cands = [
            tid
            for tid in by_name.get((_parent_key(bn, base_canon, base_nodes), bn.name.strip().lower()), [])
            if tid not in matched_target
        ]
        if len(cands) == 1:
            tid = cands[0]
            paired.append((bn.id, tid))
            matched_base.add(bn.id)
            matched_target.add(tid)
            canon = f"pair:{bn.id}"
            base_canon[bn.id] = canon
            target_canon[tid] = canon

    def _node_meta(n, nodes_map: dict) -> dict:
        par = nodes_map.get(n.parent_id) if n.parent_id else None
        return {
            "id": n.id,
            "name": n.name,
            "type_key": n.type_key,
            "parent_id": n.parent_id,
            "parent_name": par.name if par else None,
            "is_internal": bool(n.parent_id),
        }

    added_nodes = [
        _node_meta(n, target_nodes)
        for nid, n in target_nodes.items()
        if nid not in matched_target
    ]
    removed_nodes = [
        _node_meta(n, base_nodes)
        for nid, n in base_nodes.items()
        if nid not in matched_base
    ]

    for nid in base_nodes:
        base_canon.setdefault(nid, f"base:{nid}")
    for nid in target_nodes:
        target_canon.setdefault(nid, f"target:{nid}")

    modified_nodes = []
    presentation_modified_nodes = []
    for bid, tid in sorted(paired, key=lambda pair: target_nodes[pair[1]].name.lower()):
        bn, tn = base_nodes[bid], target_nodes[tid]
        changes = []
        if bn.name != tn.name:
            changes.append({"field": "name", "before": bn.name, "after": tn.name})
        if bn.type_key != tn.type_key or bn.type_version != tn.type_version:
            changes.append(
                {
                    "field": "type",
                    "before": f"{bn.type_key}@{bn.type_version}",
                    "after": f"{tn.type_key}@{tn.type_version}",
                }
            )
        b_par_canon = base_canon.get(bn.parent_id) if bn.parent_id else None
        t_par_canon = target_canon.get(tn.parent_id) if tn.parent_id else None
        if b_par_canon != t_par_canon:
            b_par_name = base_nodes[bn.parent_id].name if bn.parent_id and bn.parent_id in base_nodes else bn.parent_id
            t_par_name = target_nodes[tn.parent_id].name if tn.parent_id and tn.parent_id in target_nodes else tn.parent_id
            changes.append({"field": "parent_id", "before": b_par_name, "after": t_par_name})
        b_props = _strip_visual_props(bn.properties, _VISUAL_NODE_PROPERTY_KEYS)
        t_props = _strip_visual_props(tn.properties, _VISUAL_NODE_PROPERTY_KEYS)
        all_keys = sorted(set(b_props) | set(t_props))
        for k in all_keys:
            bv = b_props.get(k)
            tv = t_props.get(k)
            if bv != tv:
                changes.append({"field": f"properties.{k}", "before": bv, "after": tv})
        if changes:
            modified_nodes.append({**_node_meta(tn, target_nodes), "changes": changes})

        vis_changes = []
        if (bn.layout or {}) != (tn.layout or {}):
            vis_changes.append({"field": "layout", "before": bn.layout, "after": tn.layout})
        for vk in sorted(_VISUAL_NODE_PROPERTY_KEYS):
            bv = (bn.properties or {}).get(vk)
            tv = (tn.properties or {}).get(vk)
            if bv != tv:
                vis_changes.append({"field": f"properties.{vk}", "before": bv, "after": tv})
        if vis_changes:
            presentation_modified_nodes.append({**_node_meta(tn, target_nodes), "changes": vis_changes})

    base_edges = {
        (base_canon.get(e.source, e.source), base_canon.get(e.target, e.target), e.type_key): e
        for e in base.relationships
    }
    target_edges = {
        (target_canon.get(e.source, e.source), target_canon.get(e.target, e.target), e.type_key): e
        for e in target.relationships
    }

    def _edge_view(e, nodes_map):
        sn = nodes_map.get(e.source)
        tn = nodes_map.get(e.target)
        sp = nodes_map.get(sn.parent_id) if sn and sn.parent_id else None
        tp = nodes_map.get(tn.parent_id) if tn and tn.parent_id else None
        return {
            "id": e.id,
            "source": e.source,
            "source_name": sn.name if sn else e.source,
            "source_parent_name": sp.name if sp else None,
            "target": e.target,
            "target_name": tn.name if tn else e.target,
            "target_parent_name": tp.name if tp else None,
            "is_cross_blueprint": bool(
                sn and tn and (sn.parent_id or tn.parent_id) and (sn.parent_id != tn.parent_id)
            ),
            "type_key": e.type_key,
        }

    added_edges = [
        _edge_view(e, target_nodes)
        for sig, e in target_edges.items()
        if sig not in base_edges
    ]
    removed_edges = [
        _edge_view(e, base_nodes)
        for sig, e in base_edges.items()
        if sig not in target_edges
    ]
    modified_edges = []
    presentation_modified_edges = []
    for sig in sorted(set(base_edges) & set(target_edges)):
        be, te = base_edges[sig], target_edges[sig]
        be_props = _strip_visual_props(be.properties, _VISUAL_EDGE_PROPERTY_KEYS)
        te_props = _strip_visual_props(te.properties, _VISUAL_EDGE_PROPERTY_KEYS)
        if be_props != te_props:
            changes = []
            for k in sorted(set(be_props) | set(te_props)):
                if be_props.get(k) != te_props.get(k):
                    changes.append(
                        {"field": k, "before": be_props.get(k), "after": te_props.get(k)}
                    )
            modified_edges.append(
                {
                    **_edge_view(te, target_nodes),
                    "changes": changes,
                }
            )
        edge_vis_changes = []
        for vk in sorted(_VISUAL_EDGE_PROPERTY_KEYS):
            bv = (be.properties or {}).get(vk)
            tv = (te.properties or {}).get(vk)
            if bv != tv:
                edge_vis_changes.append({"field": vk, "before": bv, "after": tv})
        if edge_vis_changes:
            presentation_modified_edges.append(
                {
                    **_edge_view(te, target_nodes),
                    "changes": edge_vis_changes,
                }
            )

    base_t = model_totals(base)
    target_t = model_totals(target)

    return {
        "summary": {
            "components_added": len(added_nodes),
            "components_removed": len(removed_nodes),
            "components_modified": len(modified_nodes),
            "relationships_added": len(added_edges),
            "relationships_removed": len(removed_edges),
            "relationships_modified": len(modified_edges),
        },
        "deltas": {
            "monthly_cost_pln": round(target_t["monthly_cost_pln"] - base_t["monthly_cost_pln"], 2),
            "setup_cost_pln": round(target_t["setup_cost_pln"] - base_t["setup_cost_pln"], 2),
            "cpu_cores": round(target_t["cpu_cores"] - base_t["cpu_cores"], 2),
            "memory_gb": round(target_t["memory_gb"] - base_t["memory_gb"], 2),
            "storage_gb": round(target_t["storage_gb"] - base_t["storage_gb"], 2),
        },
        "components": {
            "added": added_nodes,
            "removed": removed_nodes,
            "modified": modified_nodes,
        },
        "relationships": {
            "added": added_edges,
            "removed": removed_edges,
            "modified": modified_edges,
        },
        "presentation_changes": {
            "components": presentation_modified_nodes,
            "relationships": presentation_modified_edges,
            "count": len(presentation_modified_nodes) + len(presentation_modified_edges),
        },
    }


def diff_environments(
    base_env: dict[str, Any],
    target_env: dict[str, Any],
    base_twins: list[tuple[dict[str, Any], Model]],
    target_twins: list[tuple[dict[str, Any], Model]],
) -> dict[str, Any]:
    """Compare two entire environments by pairing variants (by name or single-variant fallback)."""
    base_by_name = {t["name"].strip().lower(): (t, m) for t, m in base_twins}
    target_by_name = {t["name"].strip().lower(): (t, m) for t, m in target_twins}

    paired_variants: list[dict[str, Any]] = []
    used_base_ids: set[str] = set()
    used_target_ids: set[str] = set()

    # Exact case-insensitive name match
    for key in sorted(set(base_by_name) & set(target_by_name)):
        bt, bm = base_by_name[key]
        tt, tm = target_by_name[key]
        used_base_ids.add(bt["id"])
        used_target_ids.add(tt["id"])
        paired_variants.append(
            {
                "name": tt["name"],
                "base_twin": bt,
                "target_twin": tt,
                "paired_by": "name",
                "diff": diff_models(bm, tm),
            }
        )

    # Single-variant fallback when both environments have 1 unmatched variant each
    rem_base = [(t, m) for t, m in base_twins if t["id"] not in used_base_ids]
    rem_target = [(t, m) for t, m in target_twins if t["id"] not in used_target_ids]
    if not paired_variants and len(rem_base) == 1 and len(rem_target) == 1:
        bt, bm = rem_base[0]
        tt, tm = rem_target[0]
        used_base_ids.add(bt["id"])
        used_target_ids.add(tt["id"])
        paired_variants.append(
            {
                "name": f"{bt['name']} → {tt['name']}",
                "base_twin": bt,
                "target_twin": tt,
                "paired_by": "single_variant",
                "diff": diff_models(bm, tm),
            }
        )

    only_in_base = [
        {
            **t,
            "totals": model_totals(m),
        }
        for t, m in base_twins
        if t["id"] not in used_base_ids
    ]
    only_in_target = [
        {
            **t,
            "totals": model_totals(m),
        }
        for t, m in target_twins
        if t["id"] not in used_target_ids
    ]

    def _agg_totals(items: list[tuple[dict[str, Any], Model]]) -> dict[str, Any]:
        acc = {
            "variants": len(items),
            "components": 0,
            "relationships": 0,
            "monthly_cost_pln": 0.0,
            "setup_cost_pln": 0.0,
            "cpu_cores": 0.0,
            "memory_gb": 0.0,
            "storage_gb": 0.0,
        }
        for _, m in items:
            t = model_totals(m)
            acc["components"] += t["components"]
            acc["relationships"] += t["relationships"]
            acc["monthly_cost_pln"] = round(acc["monthly_cost_pln"] + t["monthly_cost_pln"], 2)
            acc["setup_cost_pln"] = round(acc["setup_cost_pln"] + t["setup_cost_pln"], 2)
            acc["cpu_cores"] = round(acc["cpu_cores"] + t["cpu_cores"], 2)
            acc["memory_gb"] = round(acc["memory_gb"] + t["memory_gb"], 2)
            acc["storage_gb"] = round(acc["storage_gb"] + t["storage_gb"], 2)
        return acc

    base_totals = _agg_totals(base_twins)
    target_totals = _agg_totals(target_twins)

    comp_added = sum(p["diff"]["summary"]["components_added"] for p in paired_variants) + sum(
        v["totals"]["components"] for v in only_in_target
    )
    comp_removed = sum(p["diff"]["summary"]["components_removed"] for p in paired_variants) + sum(
        v["totals"]["components"] for v in only_in_base
    )
    comp_modified = sum(p["diff"]["summary"]["components_modified"] for p in paired_variants)
    rel_added = sum(p["diff"]["summary"]["relationships_added"] for p in paired_variants) + sum(
        v["totals"]["relationships"] for v in only_in_target
    )
    rel_removed = sum(p["diff"]["summary"]["relationships_removed"] for p in paired_variants) + sum(
        v["totals"]["relationships"] for v in only_in_base
    )
    rel_modified = sum(p["diff"]["summary"]["relationships_modified"] for p in paired_variants)

    return {
        "base_environment": base_env,
        "target_environment": target_env,
        "base_totals": base_totals,
        "target_totals": target_totals,
        "summary": {
            "variants_paired": len(paired_variants),
            "variants_only_in_base": len(only_in_base),
            "variants_only_in_target": len(only_in_target),
            "components_added": comp_added,
            "components_removed": comp_removed,
            "components_modified": comp_modified,
            "relationships_added": rel_added,
            "relationships_removed": rel_removed,
            "relationships_modified": rel_modified,
        },
        "deltas": {
            "monthly_cost_pln": round(target_totals["monthly_cost_pln"] - base_totals["monthly_cost_pln"], 2),
            "setup_cost_pln": round(target_totals["setup_cost_pln"] - base_totals["setup_cost_pln"], 2),
            "cpu_cores": round(target_totals["cpu_cores"] - base_totals["cpu_cores"], 2),
            "memory_gb": round(target_totals["memory_gb"] - base_totals["memory_gb"], 2),
            "storage_gb": round(target_totals["storage_gb"] - base_totals["storage_gb"], 2),
        },
        "paired_variants": paired_variants,
        "only_in_base": only_in_base,
        "only_in_target": only_in_target,
    }
