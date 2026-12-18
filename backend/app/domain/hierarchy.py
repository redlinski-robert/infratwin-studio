"""Generic hierarchical component engine: classification, legacy blueprint bridging, rollups & cross-blueprint edges.

All rules are driven declaratively by ComponentType metadata (`presentation_scope`,
`blueprint_domain`, `hierarchy_rules`) rather than per-technology hardcoded branches.
"""
from __future__ import annotations

import re
import uuid
from collections import Counter, defaultdict, deque
from typing import Any

from app.domain.schemas import Edge, Model, Node
from app.persistence.models import ComponentType

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
HEALTH_RANK = {
    "healthy": 0,
    "protected_failover": 1,
    "degraded": 2,
    "failed_cascade": 3,
    "failed": 3,
    "failed_direct": 4,
}


def get_presentation_scope(ctype: ComponentType | None) -> str:
    if ctype is None:
        return "main_graph"
    return getattr(ctype, "presentation_scope", None) or "main_graph"


def get_blueprint_domain(ctype: ComponentType | None) -> str | None:
    if ctype is None:
        return None
    return getattr(ctype, "blueprint_domain", None)


def get_hierarchy_rules(ctype: ComponentType | None) -> dict[str, Any]:
    if ctype is None:
        return {}
    rules = getattr(ctype, "hierarchy_rules", None)
    return dict(rules) if isinstance(rules, dict) else {}


def is_internal_node(node: Node, types: dict[tuple[str, int], ComponentType]) -> bool:
    scope = get_presentation_scope(types.get((node.type_key, node.type_version)))
    return scope == "blueprint_only" or (node.parent_id is not None and scope != "both")


def resolve_stack_reference_node(
    ref: Any,
    nodes_by_id: dict[str, Node],
    nodes_by_uid: dict[str, Node] | None = None,
) -> Node | None:
    """Resolve a Technology Stack `component_ref` consistently by component ID or durable component_uid."""
    if not isinstance(ref, str):
        return None
    ref_key = ref.strip()
    if not ref_key:
        return None
    target = nodes_by_id.get(ref_key)
    if target is not None:
        return target
    if nodes_by_uid is not None:
        return nodes_by_uid.get(ref_key)
    return None


def get_ancestor_chain(node_id: str, nodes: dict[str, Node]) -> list[str]:
    """Return ancestor IDs from immediate parent up to root, safely guarding against cycles."""
    chain: list[str] = []
    seen: set[str] = {node_id}
    cur = nodes.get(node_id)
    while cur and cur.parent_id and cur.parent_id in nodes and cur.parent_id not in seen:
        pid = cur.parent_id
        chain.append(pid)
        seen.add(pid)
        cur = nodes.get(pid)
    return chain


def get_root_ancestor_id(node_id: str, nodes: dict[str, Node]) -> str:
    chain = get_ancestor_chain(node_id, nodes)
    return chain[-1] if chain else node_id


def _main_graph_representative(node: Node, nodes: dict[str, Node], types: dict[tuple[str, int], ComponentType]) -> str:
    if not is_internal_node(node, types):
        return node.id
    chain = get_ancestor_chain(node.id, nodes)
    return next((parent_id for parent_id in chain if not is_internal_node(nodes[parent_id], types)), chain[-1] if chain else node.id)


def get_descendants(parent_id: str, nodes: dict[str, Node]) -> list[Node]:
    """Return all direct and transitive child nodes belonging to `parent_id`."""
    children_by_parent: dict[str, list[Node]] = defaultdict(list)
    for n in nodes.values():
        if n.parent_id:
            children_by_parent[n.parent_id].append(n)
    out: list[Node] = []
    seen: set[str] = {parent_id}
    stack = list(children_by_parent.get(parent_id, ()))
    while stack:
        cur = stack.pop(0)
        if cur.id in seen:
            continue
        seen.add(cur.id)
        out.append(cur)
        stack.extend(children_by_parent.get(cur.id, ()))
    return out


def _slug(val: str, max_len: int = 40) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.:-]+", "-", val.strip().lower()).strip("-")
    return (cleaned[:max_len] or "item")


def _filter_schema_props(ctype: ComponentType, raw_props: dict[str, Any]) -> dict[str, Any]:
    allowed = (ctype.schema or {}).get("properties", {})
    out: dict[str, Any] = {}
    for k, v in raw_props.items():
        if k not in allowed or v is None:
            continue
        spec = allowed[k]
        ftype = spec.get("type")
        if ftype == "integer":
            try:
                iv = int(round(float(v)))
                if "minimum" in spec and iv < spec["minimum"]:
                    iv = int(spec["minimum"])
                if "maximum" in spec and iv > spec["maximum"]:
                    iv = int(spec["maximum"])
                out[k] = iv
            except (TypeError, ValueError):
                pass
        elif ftype == "number":
            try:
                fv = float(v)
                if "minimum" in spec and fv < spec["minimum"]:
                    fv = float(spec["minimum"])
                out[k] = round(fv, 3)
            except (TypeError, ValueError):
                pass
        elif ftype == "boolean":
            if isinstance(v, bool):
                out[k] = v
            elif isinstance(v, str):
                out[k] = v.strip().lower() in ("true", "1", "yes", "tak")
        elif ftype == "string":
            sv = str(v)
            if "enum" in spec:
                if sv in spec["enum"]:
                    out[k] = sv
            else:
                out[k] = sv
    return out


def classify_and_attach_resources(
    components: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
    available_types: dict[str, ComponentType],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Declaratively assign imported `blueprint_only` resources to matching parent components.

    Reads `presentation_scope`, `blueprint_domain`, and `hierarchy_rules` (`allowed_parent_types`,
    `default_parent_type`) from `available_types`. Never hardcodes technology names.
    """
    notes: list[str] = []
    by_id: dict[str, dict[str, Any]] = {str(c["id"]): c for c in components}
    created_parents: list[dict[str, Any]] = []

    def find_or_create_parent(child: dict[str, Any], child_type: ComponentType) -> str | None:
        rules = get_hierarchy_rules(child_type)
        allowed_parents: list[str] = list(rules.get("allowed_parent_types") or [])
        default_parent_type = rules.get("default_parent_type") or (allowed_parents[0] if allowed_parents else None)
        domain = get_blueprint_domain(child_type)

        # 1. Explicit hint from importer (`_parent_hint_id` or `_parent_hint_name`)
        hint_id = child.get("_parent_hint_id")
        if hint_id and str(hint_id) in by_id:
            return str(hint_id)

        # 2. Match existing top-level or container component whose type is in allowed_parent_types
        candidates = [
            c
            for c in [*created_parents, *components]
            if c["id"] != child["id"]
            and (
                (allowed_parents and c["type_key"] in allowed_parents)
                or (
                    not allowed_parents
                    and domain
                    and get_blueprint_domain(available_types.get(c["type_key"])) == domain
                    and get_presentation_scope(available_types.get(c["type_key"])) != "blueprint_only"
                )
            )
        ]
        # Prefer top-level main_graph parents when matching generically
        main_cands = [
            c
            for c in candidates
            if get_presentation_scope(available_types.get(c["type_key"])) != "blueprint_only"
        ]
        if main_cands:
            return str(main_cands[0]["id"])
        if candidates:
            return str(candidates[0]["id"])

        # 3. Auto-create parent component using declarative `default_parent_type`
        if default_parent_type and default_parent_type in available_types:
            ptype = available_types[default_parent_type]
            pid = f"auto-{_slug(default_parent_type, 24)}-{uuid.uuid4().hex[:6]}"
            existing_root_names = {
                str(c["name"]) for c in [*created_parents, *components] if not c.get("parent_id")
            }
            base_name = f"{ptype.label} (Auto)"
            pname = base_name
            idx = 2
            while pname in existing_root_names:
                pname = f"{base_name} {idx}"
                idx += 1
            parent_obj = {
                "id": pid,
                "name": pname,
                "type_key": default_parent_type,
                "type_version": ptype.version,
                "parent_id": None,
                "properties": _filter_schema_props(
                    ptype,
                    {
                        "description": f"Automatycznie utworzony komponent nadrzędny ({ptype.label}) dla importowanych zasobów wewnętrznych."
                    },
                ),
                "layout": {"x": 160, "y": 140},
            }
            created_parents.append(parent_obj)
            by_id[pid] = parent_obj
            notes.append(
                f"Automatycznie utworzono komponent nadrzędny „{pname}” ({default_parent_type}) dla zasobów domeny {domain or child_type.key}."
            )
            return pid
        return None

    for comp in components:
        ctype = available_types.get(str(comp.get("type_key")))
        if not ctype:
            continue
        scope = get_presentation_scope(ctype)
        cur_parent = comp.get("parent_id")
        if cur_parent and str(cur_parent) in by_id:
            continue
        if scope == "blueprint_only":
            pid = find_or_create_parent(comp, ctype)
            if pid:
                comp["parent_id"] = pid
        comp.pop("_parent_hint_id", None)

    all_components = [*created_parents, *components]
    # Clean any stray private hints
    for comp in all_components:
        comp.pop("_parent_hint_id", None)
    return all_components, relationships, notes


# Declarative legacy-kind -> ComponentType key mapping for backwards-compatibility bridge
_LEGACY_KIND_TO_TYPE: dict[tuple[str, str], str] = {
    ("rabbitmq", "vhost"): "rabbitmq_vhost",
    ("rabbitmq", "exchange"): "rabbitmq_exchange",
    ("rabbitmq", "queue"): "rabbitmq_queue",
    ("rabbitmq", "policy"): "rabbitmq_policy",
    ("postgresql", "database"): "pg_database",
    ("postgresql", "schema"): "pg_schema",
    ("postgresql", "table"): "pg_table",
    ("postgresql", "role"): "pg_role",
    ("database", "database"): "pg_database",
    ("database", "schema"): "pg_schema",
    ("database", "table"): "pg_table",
    ("database", "role"): "pg_role",
    ("kubernetes", "namespace"): "k8s_namespace",
    ("kubernetes", "deployment"): "k8s_deployment",
    ("kubernetes", "workload"): "k8s_deployment",
    ("kubernetes", "policy"): "k8s_deployment",
    ("kubernetes", "pod"): "k8s_pod",
    ("kubernetes", "service"): "k8s_service",
    ("kubernetes", "ingress"): "k8s_service",
    ("platform", "namespace"): "k8s_namespace",
    ("platform", "deployment"): "k8s_deployment",
    ("platform", "workload"): "k8s_deployment",
    ("platform", "pod"): "k8s_pod",
    ("platform", "service"): "k8s_service",
    ("artifactory", "repo_local"): "artifactory_repo_local",
    ("artifactory", "registry"): "artifactory_repo_local",
    ("artifactory", "repo_remote"): "artifactory_repo_remote",
    ("artifactory", "repo_virtual"): "artifactory_repo_virtual",
    ("devops", "registry"): "artifactory_repo_local",
}

_PIN_TO_REL_TYPE: dict[str, str] = {
    "message": "ROUTES_TO",
    "dlx": "ROUTES_TO",
    "route": "ROUTES_TO",
    "data": "READS_WRITES",
    "auth": "AUTHENTICATES_VIA",
    "policy": "REQUIRES",
}


def bridge_legacy_logical_blueprints(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
) -> tuple[Model, dict[str, int]]:
    """Idempotently migrate `properties.logical_blueprint` nodes & wires into first-class child components.

    Existing models with legacy `logical_blueprint` continue to work seamlessly while gaining
    first-class child components, cross-blueprint edges, graph projection, and granular diffing.
    """
    types_by_key: dict[str, ComponentType] = {k: t for (k, _v), t in types.items()}
    new_components: list[Node] = list(model.components)
    new_edges: list[Edge] = list(model.relationships)
    existing_ids = {n.id for n in new_components}
    existing_names_by_parent: dict[str | None, set[str]] = defaultdict(set)
    for n in new_components:
        existing_names_by_parent[n.parent_id].add(n.name)

    existing_edge_triples = {(e.source, e.target, e.type_key) for e in new_edges}
    existing_edge_ids = {e.id for e in new_edges}

    created_nodes_count = 0
    created_edges_count = 0
    parents_migrated = 0

    for parent in list(model.components):
        bp = parent.properties.get("logical_blueprint")
        if not isinstance(bp, dict):
            continue
        bp_nodes = bp.get("nodes")
        if not isinstance(bp_nodes, list) or not bp_nodes:
            continue

        parent_type = types.get((parent.type_key, parent.type_version))
        domain = get_blueprint_domain(parent_type) or str(bp.get("preset") or "")
        if not domain:
            continue

        # Check whether any kind in this blueprint maps to a registered ComponentType
        legacy_id_to_comp_id: dict[str, str] = {}
        migrated_any = False

        # Ensure group containers if appropriate (e.g. vhost for rabbitmq)
        for idx, bn in enumerate(bp_nodes):
            if not isinstance(bn, dict):
                continue
            kind = str(bn.get("kind") or "").strip().lower()
            target_tkey = _LEGACY_KIND_TO_TYPE.get((domain, kind)) or _LEGACY_KIND_TO_TYPE.get(
                (str(bp.get("preset") or ""), kind)
            )
            if not target_tkey or target_tkey not in types_by_key:
                continue
            child_ctype = types_by_key[target_tkey]
            # Verify parent is allowed by declarative rules
            rules = get_hierarchy_rules(child_ctype)
            allowed_parents = rules.get("allowed_parent_types") or []
            if allowed_parents and parent.type_key not in allowed_parents:
                continue

            legacy_nid = str(bn.get("id") or f"n{idx}")
            cid = f"{parent.id[:32]}--{_slug(legacy_nid, 40)}"[:80]
            legacy_id_to_comp_id[legacy_nid] = cid

            if cid in existing_ids:
                migrated_any = True
                continue

            raw_label = str(bn.get("label") or f"{child_ctype.label}-{idx + 1}").strip()[:115]
            cname = raw_label
            suffix = 2
            while cname in existing_names_by_parent[parent.id]:
                cname = f"{raw_label[:110]}-{suffix}"
                suffix += 1
            existing_names_by_parent[parent.id].add(cname)

            raw_cfg = dict(bn.get("config") or {}) if isinstance(bn.get("config"), dict) else {}
            group_val = str(bn.get("group") or "").strip()
            group_field = rules.get("group_field")
            if group_field and group_val and group_field not in raw_cfg:
                raw_cfg[group_field] = group_val
            if "description" not in raw_cfg:
                raw_cfg["description"] = f"Zmigrowano z blueprintu komponentu {parent.name}"

            clean_props = _filter_schema_props(child_ctype, raw_cfg)
            pos_x = float(bn.get("x") or (180 + (idx % 4) * 240))
            pos_y = float(bn.get("y") or (90 + (idx // 4) * 140))

            new_components.append(
                Node(
                    id=cid,
                    name=cname,
                    type_key=target_tkey,
                    type_version=child_ctype.version,
                    parent_id=parent.id,
                    properties=clean_props,
                    layout={"x": pos_x, "y": pos_y},
                )
            )
            existing_ids.add(cid)
            created_nodes_count += 1
            migrated_any = True

        # Migrate wires between bridged nodes into first-class relationships
        bp_wires = bp.get("wires") if isinstance(bp.get("wires"), list) else []
        for widx, wire in enumerate(bp_wires):
            if not isinstance(wire, dict):
                continue
            src = legacy_id_to_comp_id.get(str(wire.get("source") or ""))
            tgt = legacy_id_to_comp_id.get(str(wire.get("target") or ""))
            if not src or not tgt or src == tgt:
                continue
            pin_type = str(wire.get("pinType") or "route")
            rel_type = _PIN_TO_REL_TYPE.get(pin_type, "ROUTES_TO")
            if (src, tgt, rel_type) in existing_edge_triples:
                continue
            eid = f"rel-bp-{_slug(str(wire.get('id') or f'{widx}'), 24)}-{uuid.uuid4().hex[:6]}"[:80]
            while eid in existing_edge_ids:
                eid = f"rel-bp-{uuid.uuid4().hex[:10]}"
            wlabel = str(wire.get("label") or "").strip()
            eprops = {"description": f"Routing / binding: {wlabel}" if wlabel else f"Połączenie blueprint ({pin_type})"}
            new_edges.append(
                Edge(
                    id=eid,
                    source=src,
                    target=tgt,
                    type_key=rel_type,
                    properties=eprops,
                )
            )
            existing_edge_ids.add(eid)
            existing_edge_triples.add((src, tgt, rel_type))
            created_edges_count += 1

        if migrated_any:
            parents_migrated += 1

    return (
        Model(
            schema_version=model.schema_version,
            components=new_components,
            relationships=new_edges,
        ),
        {
            "parents_migrated": parents_migrated,
            "components_created": created_nodes_count,
            "relationships_created": created_edges_count,
        },
    )


def compute_virtual_main_edges(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
) -> list[dict[str, Any]]:
    """Aggregate cross-blueprint and main↔internal relationships into virtual edges on the main graph."""
    nodes = {n.id: n for n in model.components}
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for edge in model.relationships:
        src_node = nodes.get(edge.source)
        tgt_node = nodes.get(edge.target)
        if not src_node or not tgt_node:
            continue
        src_int = is_internal_node(src_node, types)
        tgt_int = is_internal_node(tgt_node, types)
        if not src_int and not tgt_int:
            # Already a direct main-graph edge
            continue
        root_src = _main_graph_representative(src_node, nodes, types)
        root_tgt = _main_graph_representative(tgt_node, nodes, types)
        if root_src == root_tgt:
            # Purely internal edge inside the same parent blueprint
            continue
        grouped[(root_src, root_tgt)].append(
            {
                "id": edge.id,
                "source": edge.source,
                "source_name": src_node.name,
                "source_type": src_node.type_key,
                "source_internal": src_int,
                "target": edge.target,
                "target_name": tgt_node.name,
                "target_type": tgt_node.type_key,
                "target_internal": tgt_int,
                "type_key": edge.type_key,
            }
        )

    virtual_edges: list[dict[str, Any]] = []
    for (root_src, root_tgt), items in sorted(grouped.items()):
        rel_counts = Counter(item["type_key"] for item in items)
        primary_type = rel_counts.most_common(1)[0][0]
        virtual_edges.append(
            {
                "id": f"virtual-{root_src}--{root_tgt}",
                "source": root_src,
                "source_name": nodes[root_src].name,
                "target": root_tgt,
                "target_name": nodes[root_tgt].name,
                "primary_type_key": primary_type,
                "type_keys": sorted(rel_counts.keys()),
                "underlying_count": len(items),
                "underlying_edges": items,
            }
        )
    return virtual_edges


def compute_parent_rollups(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    issues: list[dict[str, Any]] | None = None,
    vuln_scan: dict[str, Any] | None = None,
    failure_states: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Aggregate child resource counts, CVEs, misconfigs, warnings & failure states upward to parents."""
    nodes = {n.id: n for n in model.components}
    direct_children: dict[str, list[Node]] = defaultdict(list)
    for n in model.components:
        if n.parent_id and n.parent_id in nodes:
            direct_children[n.parent_id].append(n)

    # Index issues, CVEs and misconfigs by component_id
    issues_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for iss in issues or []:
        cid = iss.get("component_id")
        if cid:
            issues_by_node[str(cid)].append(iss)

    cves_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    misconfigs_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    if vuln_scan:
        for comp in vuln_scan.get("components") or []:
            cves_by_node[str(comp["component_id"])] = list(comp.get("vulnerabilities") or [])
        for mis in vuln_scan.get("misconfigurations") or []:
            misconfigs_by_node[str(mis["component_id"])].append(mis)

    # Count cross-blueprint / external edges touching descendants of each parent
    cross_edges_by_parent: dict[str, int] = defaultdict(int)
    for e in model.relationships:
        if e.source not in nodes or e.target not in nodes:
            continue
        rsrc = get_root_ancestor_id(e.source, nodes)
        rtgt = get_root_ancestor_id(e.target, nodes)
        if rsrc != rtgt:
            if nodes[e.source].parent_id:
                for anc in get_ancestor_chain(e.source, nodes):
                    cross_edges_by_parent[anc] += 1
            if nodes[e.target].parent_id:
                for anc in get_ancestor_chain(e.target, nodes):
                    cross_edges_by_parent[anc] += 1

    rollups: dict[str, dict[str, Any]] = {}
    if not direct_children:
        return rollups

    def _descendants_from_index(pid: str) -> list[Node]:
        out: list[Node] = []
        seen: set[str] = {pid}
        q: deque[Node] = deque(direct_children.get(pid, ()))
        while q:
            cur = q.popleft()
            if cur.id in seen:
                continue
            seen.add(cur.id)
            out.append(cur)
            q.extend(direct_children.get(cur.id, ()))
        return out

    for parent_id in direct_children:
        node = nodes[parent_id]
        descendants = _descendants_from_index(parent_id)
        if not descendants:
            continue

        by_type: Counter[str] = Counter()
        prop_cves: list[dict[str, Any]] = []
        prop_cve_ids: set[str] = set()
        prop_cve_sources: set[str] = set()
        max_cve_sev: str | None = None
        prop_misconfigs: int = 0
        prop_misconfig_sources: set[str] = set()
        prop_warnings = 0
        prop_errors = 0
        worst_health = "healthy"
        degraded_children: list[str] = []

        for ch in descendants:
            by_type[ch.type_key] += 1
            ch_type = types.get((ch.type_key, ch.type_version))
            rules = get_hierarchy_rules(ch_type)

            if rules.get("propagate_vulns_to_parent", True):
                for v in cves_by_node.get(ch.id, ()):
                    cve_id = str(v.get("cve_id") or "")
                    if cve_id and cve_id not in prop_cve_ids:
                        prop_cve_ids.add(cve_id)
                        prop_cves.append(v)
                    prop_cve_sources.add(ch.name)
                    sev = str(v.get("severity") or "MEDIUM").upper()
                    if not max_cve_sev or SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(max_cve_sev, 0):
                        max_cve_sev = sev

            if rules.get("propagate_misconfigs_to_parent", True):
                ch_mis = misconfigs_by_node.get(ch.id, ())
                if ch_mis:
                    prop_misconfigs += len(ch_mis)
                    prop_misconfig_sources.add(ch.name)

            for iss in issues_by_node.get(ch.id, ()):
                sev = iss.get("severity")
                if sev == "error":
                    prop_errors += 1
                elif sev == "warning":
                    prop_warnings += 1

            if failure_states:
                ch_st = failure_states.get(ch.id, "healthy")
                if ch_st in ("failed_direct", "failed_cascade", "degraded"):
                    prop_mode = str(rules.get("propagate_failure_to_parent") or "degraded")
                    if prop_mode != "none":
                        eff = "failed" if (prop_mode == "failed" and ch_st != "degraded") else "degraded"
                        if HEALTH_RANK.get(eff, 0) > HEALTH_RANK.get(worst_health, 0):
                            worst_health = eff
                        degraded_children.append(ch.name)

        rollups[parent_id] = {
            "component_id": parent_id,
            "component_name": node.name,
            "blueprint_domain": get_blueprint_domain(types.get((node.type_key, node.type_version))),
            "direct_child_count": len(direct_children.get(parent_id, ())),
            "total_descendant_count": len(descendants),
            "child_counts_by_type": dict(by_type),
            "propagated_cve_count": len(prop_cves),
            "propagated_cve_max_severity": max_cve_sev,
            "propagated_cve_sources": sorted(prop_cve_sources)[:10],
            "propagated_misconfig_count": prop_misconfigs,
            "propagated_misconfig_sources": sorted(prop_misconfig_sources)[:10],
            "propagated_warning_count": prop_warnings,
            "propagated_error_count": prop_errors,
            "propagated_health": worst_health,
            "affected_children": degraded_children[:10],
            "cross_blueprint_edge_count": cross_edges_by_parent.get(parent_id, 0),
        }

    return rollups


def build_component_subtree(
    model: Model,
    types: dict[tuple[str, int], ComponentType],
    component_id: str,
    issues: list[dict[str, Any]] | None = None,
    vuln_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a parent component, all its descendants, internal edges, external cross-blueprint edges & rollup."""
    nodes = {n.id: n for n in model.components}
    root = nodes[component_id]
    descendants = get_descendants(component_id, nodes)
    subtree_ids = {component_id, *(d.id for d in descendants)}

    internal_edges = []
    external_edges = []
    for e in model.relationships:
        src_in = e.source in subtree_ids
        tgt_in = e.target in subtree_ids
        if src_in and tgt_in:
            internal_edges.append(e.model_dump())
        elif src_in or tgt_in:
            other_id = e.target if src_in else e.source
            other_node = nodes.get(other_id)
            other_root_id = get_root_ancestor_id(other_id, nodes) if other_node else other_id
            other_root = nodes.get(other_root_id)
            external_edges.append(
                {
                    **e.model_dump(),
                    "direction": "outgoing" if src_in else "incoming",
                    "local_component_id": e.source if src_in else e.target,
                    "local_component_name": nodes[e.source if src_in else e.target].name,
                    "remote_component_id": other_id,
                    "remote_component_name": other_node.name if other_node else other_id,
                    "remote_component_type": other_node.type_key if other_node else "",
                    "remote_parent_id": other_node.parent_id if other_node else None,
                    "remote_root_id": other_root_id,
                    "remote_root_name": other_root.name if other_root else other_root_id,
                    "is_cross_blueprint": bool(other_node and other_node.parent_id),
                }
            )

    root_type = types.get((root.type_key, root.type_version))
    rollups = compute_parent_rollups(model, types, issues=issues, vuln_scan=vuln_scan)
    return {
        "component": root.model_dump(),
        "blueprint_domain": get_blueprint_domain(root_type),
        "hierarchy_rules": get_hierarchy_rules(root_type),
        "children": [d.model_dump() for d in descendants],
        "internal_relationships": internal_edges,
        "external_relationships": external_edges,
        "rollup": rollups.get(component_id),
    }
