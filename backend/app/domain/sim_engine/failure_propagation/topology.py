"""Immutable shared failure topology indexing, cycle SCC detection, and config precedence resolution.

Constructed ONCE per model + type catalog and shared across propagation runs and multi-model
comparisons without mutating the original `Model` or duplicating the graph per strategy.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import hashlib
import json
import math
from typing import TYPE_CHECKING, Any

from app.domain.semantics.relationship_contracts import (
    EventClass,
    PropagationOutcome,
    evaluate_edge_propagation,
)
from app.domain.sim_engine.failure_modes import FailureModeDefinition
from app.domain.sim_engine.failure_propagation.models import (
    ALLOWED_DEPENDENCY_OPERATORS,
    DEFAULT_RELATION_TYPE_WEIGHTS,
    NON_AVAILABILITY_PROPAGATING_REL_TYPES,
    STRUCTURAL_HARD_REL_TYPES,
    ConfigValueOrigin,
    DependencyGroupRuleInput,
    ResolvedPropagationParams,
)
from app.domain.sim_engine.propagation import AVAILABILITY_PROPAGATION_REL_KINDS

if TYPE_CHECKING:
    from app.domain.schemas import Edge, Model, Node

_STRUCTURAL_CASCADE_EDGES = STRUCTURAL_HARD_REL_TYPES
CRITICAL_DEP_EDGES = AVAILABILITY_PROPAGATION_REL_KINDS - _STRUCTURAL_CASCADE_EDGES
SOFT_DEP_EDGES = frozenset({"OPTIONAL", "USES", "SHARES_RESOURCE_WITH"})
LEGACY_SOFT_DEP_EDGES = frozenset({"OPTIONAL"})

_STORAGE_KEYWORDS = ("storage", "san", "nas", "nfs", "ceph", "iscsi", "volume", "disk", "s3", "minio", "gluster")
_NETWORK_KEYWORDS = ("switch", "router", "firewall", "subnet", "vpn", "load_balancer", "gateway", "proxy", "dns")

_RESILIENCE_FUNCTION_KEYS = frozenset(
    {
        "circuit_breaker",
        "graceful_degradation",
        "response_cache",
        "read_replica_fallback",
        "dlx_routing",
    }
)


@dataclass(frozen=True, slots=True)
class IndexedCausalEdge:
    """Normalized directed causal edge: `cause_id` (provider) failure propagates to `victim_id` (dependent)."""

    edge_id: str
    source_id: str  # Original stored edge source
    target_id: str  # Original stored edge target
    cause_id: str  # Provider whose failure causes impact
    victim_id: str  # Dependent impacted by provider's failure
    type_key: str
    properties: dict[str, Any]
    is_structural: bool
    is_stack_ref: bool = False
    is_legacy_bfs_edge: bool = True
    resilience_fn_names: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ResolvedDependencyGroupSpec:
    """Normalized boolean dependency group bound to a consumer component."""

    group_id: str
    consumer_id: str
    operator: str  # AND | OR | K_OF_N | QUORUM | ACTIVE_STANDBY
    member_ids: tuple[str, ...]
    edge_ids: tuple[str, ...] = ()
    minimum_required: int | None = None
    quorum_size: int | None = None
    standby_ids: tuple[str, ...] = ()
    required: bool = True
    allow_degraded_member: bool = True
    weight: float | None = None
    origin: str = "explicit"  # explicit_edge | explicit_component | scenario_override | implicit_routes_to


@dataclass(frozen=True, slots=True)
class SharedFailureTopology:
    """Immutable, canonically sorted, pre-indexed infrastructure graph shared across strategies."""

    initial_state_id: str
    node_ids: tuple[str, ...]
    nodes: dict[str, Node]
    types: dict[tuple[str, int], Any]
    node_categories: dict[str, str]
    # Structural & hierarchy maps (cause -> victims)
    hosted_children: dict[str, tuple[str, ...]]
    hosted_edge_id: dict[tuple[str, str], str]
    host_of: dict[str, str]
    physical_dep_children: dict[str, tuple[tuple[str, str, str], ...]]
    parent_children: dict[str, tuple[str, ...]]
    parent_of: dict[str, str]
    propagate_to_parent_mode: dict[str, str]
    # Functional/communication causal maps (provider -> edges, dependent -> edges)
    incoming_deps: dict[str, tuple[IndexedCausalEdge, ...]]  # keyed by cause_id (provider)
    outgoing_deps_by_victim: dict[str, tuple[IndexedCausalEdge, ...]]  # keyed by victim_id (dependent)
    structural_providers_of: dict[str, tuple[tuple[str, str | None, str], ...]]  # victim -> [(provider, edge_id, kind)]
    outgoing_routes: dict[str, tuple[Edge, ...]]
    # Resilience & recovery maps
    failover_edges: dict[str, tuple[Edge, ...]]
    replication_edges: dict[str, tuple[Edge, ...]]
    backup_targets: dict[str, tuple[str, ...]]
    reverse_resilience_dependents: dict[str, tuple[str, ...]]
    # Failure domain & shared-fate maps
    explicit_failure_domains: dict[str, tuple[str, ...]]
    failure_domains_of: dict[str, frozenset[str]]
    storage_deps_of: dict[str, tuple[str, ...]]
    network_deps_of: dict[str, tuple[str, ...]]
    # Cycle analysis (Tarjan SCC)
    cyclic_node_ids: frozenset[str]
    # Model-declared dependency groups (before scenario overrides)
    model_dependency_groups: dict[str, tuple[ResolvedDependencyGroupSpec, ...]]
    # All edges by ID (for fast lookups)
    edges_by_id: dict[str, Edge]
    # Count of explicit weight / threshold declarations in the infrastructure model
    explicit_weight_edge_count: int = 0
    explicit_threshold_node_count: int = 0


def _compute_initial_state_id(model: Model) -> str:
    """Compute a deterministic SHA-256 fingerprint of the initial topology state."""
    payload = {
        "schema_version": model.schema_version,
        "components": [
            {
                "id": c.id,
                "uid": c.component_uid,
                "type_key": c.type_key,
                "type_version": c.type_version,
                "parent_id": c.parent_id,
                "properties": c.properties,
            }
            for c in sorted(model.components, key=lambda n: n.id)
        ],
        "relationships": [
            {
                "id": e.id,
                "source": e.source,
                "target": e.target,
                "type_key": e.type_key,
                "properties": e.properties,
            }
            for e in sorted(model.relationships, key=lambda r: (r.source, r.target, r.type_key, r.id))
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _extract_resilience_fn_names(props: dict[str, Any]) -> tuple[str, ...]:
    raw_fns = props.get("functions")
    if not isinstance(raw_fns, list):
        return ()
    names: list[str] = []
    for fn in raw_fns:
        if not isinstance(fn, dict) or fn.get("enabled") is False:
            continue
        if fn.get("key") in _RESILIENCE_FUNCTION_KEYS:
            names.append(str(fn.get("name") or fn.get("key")))
    return tuple(names)


def _is_storage_node(node: Node, category: str) -> bool:
    if category == "Storage":
        return True
    tk = node.type_key.lower()
    return any(kw in tk for kw in _STORAGE_KEYWORDS)


def _is_network_node(node: Node, category: str) -> bool:
    if category == "Network":
        return True
    tk = node.type_key.lower()
    return any(kw in tk for kw in _NETWORK_KEYWORDS)


def _compute_cyclic_nodes_tarjan(node_ids: tuple[str, ...], adj: dict[str, set[str]]) -> frozenset[str]:
    """Iterative Tarjan's Strongly Connected Components in O(V+E) without Python recursion limits."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    cyclic: set[str] = set()

    for start in node_ids:
        if start in indices:
            continue
        # Call stack frames: (node, iterator over sorted neighbors, parent_node)
        call_stack: list[tuple[str, list[str], int]] = [(start, sorted(adj.get(start, ())), 0)]
        indices[start] = index_counter
        lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, neighbors, idx = call_stack[-1]
            if idx < len(neighbors):
                call_stack[-1] = (v, neighbors, idx + 1)
                w = neighbors[idx]
                if w not in indices:
                    indices[w] = index_counter
                    lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, sorted(adj.get(w, ())), 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if lowlink[v] == indices[v]:
                    scc: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.discard(w)
                        scc.append(w)
                        if w == v:
                            break
                    if len(scc) >= 2:
                        cyclic.update(scc)
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]

    return frozenset(cyclic)


def _extract_model_dependency_groups(
    nodes: dict[str, Node],
    sorted_rels: list[Edge],
) -> dict[str, tuple[ResolvedDependencyGroupSpec, ...]]:
    """Extract explicit boolean dependency groups from edge & component properties."""
    from app.domain.validation import InvalidModel

    by_consumer: dict[str, list[ResolvedDependencyGroupSpec]] = defaultdict(list)
    seen_group_ids: dict[str, set[str]] = defaultdict(set)

    # 1. Edge-declared groups: properties.dependency_group (+ dependency_operator, minimum_required)
    edge_buckets: dict[tuple[str, str], list[Edge]] = defaultdict(list)
    for e in sorted_rels:
        raw_grp = e.properties.get("dependency_group")
        if isinstance(raw_grp, str) and raw_grp.strip():
            edge_buckets[(e.source, raw_grp.strip())].append(e)

    for (consumer_id, grp_name), grp_edges in sorted(edge_buckets.items()):
        operator = "AND"
        min_req: int | None = None
        quorum_sz: int | None = None
        required = True
        weight: float | None = None
        members: list[str] = []
        edge_ids: list[str] = []
        for e in grp_edges:
            members.append(e.target)
            edge_ids.append(e.id)
            raw_op = e.properties.get("dependency_operator")
            if isinstance(raw_op, str) and raw_op.strip().upper() in ALLOWED_DEPENDENCY_OPERATORS:
                operator = raw_op.strip().upper()
            raw_min = e.properties.get("minimum_required")
            if isinstance(raw_min, int) and not isinstance(raw_min, bool) and raw_min >= 1:
                min_req = raw_min
            raw_q = e.properties.get("quorum_size")
            if isinstance(raw_q, int) and not isinstance(raw_q, bool) and raw_q >= 1:
                quorum_sz = raw_q
            if e.properties.get("dependency_mode") == "soft" or e.type_key == "OPTIONAL":
                required = False
            raw_w = e.properties.get("dependency_weight")
            if isinstance(raw_w, (int, float)) and not isinstance(raw_w, bool) and math.isfinite(float(raw_w)):
                weight = max(weight or 0.0, float(raw_w))

        unique_members = tuple(dict.fromkeys(members))
        if operator == "K_OF_N":
            if min_req is None:
                min_req = 1
            elif min_req > len(unique_members):
                raise InvalidModel(
                    f"Component '{consumer_id}' dependency_group '{grp_name}': "
                    f"minimum_required ({min_req}) exceeds member count ({len(unique_members)})."
                )
        if operator == "QUORUM" and quorum_sz is not None and quorum_sz > len(unique_members):
            raise InvalidModel(
                f"Component '{consumer_id}' dependency_group '{grp_name}': "
                f"quorum_size ({quorum_sz}) exceeds member count ({len(unique_members)})."
            )

        spec = ResolvedDependencyGroupSpec(
            group_id=grp_name,
            consumer_id=consumer_id,
            operator=operator,
            member_ids=unique_members,
            edge_ids=tuple(edge_ids),
            minimum_required=min_req,
            quorum_size=quorum_sz,
            required=required,
            weight=weight,
            origin="explicit_edge",
        )
        by_consumer[consumer_id].append(spec)
        seen_group_ids[consumer_id].add(grp_name)

    # 2. Component-declared groups: properties.dependency_groups (list of structured dicts)
    for cid in sorted(nodes.keys()):
        raw_groups = nodes[cid].properties.get("dependency_groups")
        if not isinstance(raw_groups, list):
            continue
        for idx, g_item in enumerate(raw_groups):
            if not isinstance(g_item, dict):
                continue
            gid = str(g_item.get("group_id") or f"group-{idx + 1}").strip()
            if gid in seen_group_ids[cid]:
                continue
            raw_op = str(g_item.get("operator") or "AND").strip().upper()
            if raw_op not in ALLOWED_DEPENDENCY_OPERATORS:
                raise InvalidModel(
                    f"Component '{cid}' dependency_groups[{idx}] has unsupported operator '{raw_op}'."
                )
            raw_members = g_item.get("member_ids")
            if not isinstance(raw_members, list) or not raw_members:
                raise InvalidModel(f"Component '{cid}' dependency_groups[{idx}] requires non-empty member_ids.")
            members = tuple(dict.fromkeys(str(m) for m in raw_members if str(m) in nodes))
            if not members:
                continue
            min_req = g_item.get("minimum_required")
            if min_req is not None:
                if isinstance(min_req, bool) or not isinstance(min_req, int) or min_req < 1:
                    raise InvalidModel(
                        f"Component '{cid}' dependency_groups[{idx}].minimum_required must be a positive integer."
                    )
            if raw_op == "K_OF_N":
                if min_req is None or min_req > len(members):
                    raise InvalidModel(
                        f"Component '{cid}' dependency_groups[{idx}] K_OF_N requires 1 <= minimum_required <= {len(members)}."
                    )
            quorum_sz = g_item.get("quorum_size")
            if quorum_sz is not None:
                if isinstance(quorum_sz, bool) or not isinstance(quorum_sz, int) or quorum_sz < 1 or quorum_sz > len(members):
                    raise InvalidModel(
                        f"Component '{cid}' dependency_groups[{idx}].quorum_size must be in 1..{len(members)}."
                    )
            standby_raw = g_item.get("standby_ids")
            standby_ids = (
                tuple(dict.fromkeys(str(s) for s in standby_raw if str(s) in nodes))
                if isinstance(standby_raw, list)
                else ()
            )
            raw_w = g_item.get("weight")
            w_val: float | None = None
            if raw_w is not None:
                if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)) or not math.isfinite(float(raw_w)):
                    raise InvalidModel(f"Component '{cid}' dependency_groups[{idx}].weight must be finite.")
                w_val = float(raw_w)
                if w_val < 0.0 or w_val > 1.0:
                    raise InvalidModel(f"Component '{cid}' dependency_groups[{idx}].weight must be in [0, 1].")

            by_consumer[cid].append(
                ResolvedDependencyGroupSpec(
                    group_id=gid,
                    consumer_id=cid,
                    operator=raw_op,
                    member_ids=members,
                    minimum_required=min_req,
                    quorum_size=quorum_sz,
                    standby_ids=standby_ids,
                    required=bool(g_item.get("required", True)),
                    allow_degraded_member=bool(g_item.get("allow_degraded_member", True)),
                    weight=w_val,
                    origin="explicit_component",
                )
            )
            seen_group_ids[cid].add(gid)

    return {cid: tuple(groups) for cid, groups in by_consumer.items()}


def build_shared_topology(
    model: Model,
    types: dict[tuple[str, int], Any],
    *,
    compute_digest: bool = True,
) -> SharedFailureTopology:
    """Build an immutable, canonically ordered SharedFailureTopology without mutating `model`."""
    from app.domain.hierarchy import get_hierarchy_rules, resolve_stack_reference_node
    from app.domain.validation import InvalidModel

    nodes = {n.id: n for n in model.components}
    node_ids = tuple(sorted(nodes.keys()))

    node_categories: dict[str, str] = {}
    parent_children_mut: dict[str, list[str]] = defaultdict(list)
    parent_of: dict[str, str] = {}
    propagate_to_parent_mode: dict[str, str] = {}
    explicit_fd_mut: dict[str, list[str]] = defaultdict(list)
    domains_mut: dict[str, set[str]] = defaultdict(set)
    explicit_thr_count = 0

    for cid in node_ids:
        n = nodes[cid]
        ctype = types.get((n.type_key, n.type_version))
        cat = str(getattr(ctype, "category", "Custom") or "Custom")
        node_categories[cid] = cat
        propagate_to_parent_mode[cid] = str(
            get_hierarchy_rules(ctype).get("propagate_failure_to_parent") or "degraded"
        )

        # Validate per-node thresholds if explicitly configured
        raw_dt = n.properties.get("degradation_threshold")
        raw_ft = n.properties.get("failure_threshold")
        if raw_dt is not None or raw_ft is not None:
            explicit_thr_count += 1
        if raw_dt is not None:
            if isinstance(raw_dt, bool) or not isinstance(raw_dt, (int, float)) or not math.isfinite(float(raw_dt)):
                raise InvalidModel(f"Component '{n.name}': degradation_threshold must be a finite number.")
            if not (0.0 <= float(raw_dt) <= 1.0):
                raise InvalidModel(f"Component '{n.name}': degradation_threshold must be within [0, 1].")
        if raw_ft is not None:
            if isinstance(raw_ft, bool) or not isinstance(raw_ft, (int, float)) or not math.isfinite(float(raw_ft)):
                raise InvalidModel(f"Component '{n.name}': failure_threshold must be a finite number.")
            if not (0.0 < float(raw_ft) <= 1.0):
                raise InvalidModel(f"Component '{n.name}': failure_threshold must be within (0, 1].")
        if raw_dt is not None and raw_ft is not None and float(raw_dt) > float(raw_ft):
            raise InvalidModel(
                f"Component '{n.name}': degradation_threshold ({raw_dt}) cannot exceed failure_threshold ({raw_ft})."
            )

        if n.parent_id and n.parent_id in nodes:
            parent_children_mut[n.parent_id].append(cid)
            parent_of[cid] = n.parent_id

        raw_fd = n.properties.get("failure_domain")
        if isinstance(raw_fd, str) and raw_fd.strip():
            fd_name = raw_fd.strip()
            explicit_fd_mut[fd_name].append(cid)
            domains_mut[cid].add(f"fd:{fd_name}")
        raw_fds = n.properties.get("failure_domains")
        if isinstance(raw_fds, list):
            for fd_item in raw_fds:
                if isinstance(fd_item, str) and fd_item.strip():
                    fd_name = fd_item.strip()
                    explicit_fd_mut[fd_name].append(cid)
                    domains_mut[cid].add(f"fd:{fd_name}")

    hosted_children_mut: dict[str, list[str]] = defaultdict(list)
    hosted_edge_id: dict[tuple[str, str], str] = {}
    host_of: dict[str, str] = {}
    physical_dep_children_mut: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    incoming_deps_mut: dict[str, list[IndexedCausalEdge]] = defaultdict(list)
    outgoing_deps_by_victim_mut: dict[str, list[IndexedCausalEdge]] = defaultdict(list)
    structural_providers_mut: dict[str, list[tuple[str, str | None, str]]] = defaultdict(list)
    outgoing_routes_mut: dict[str, list[Edge]] = defaultdict(list)
    failover_edges_mut: dict[str, list[Edge]] = defaultdict(list)
    replication_edges_mut: dict[str, list[Edge]] = defaultdict(list)
    backup_targets_mut: dict[str, list[str]] = defaultdict(list)
    reverse_resilience_mut: dict[str, set[str]] = defaultdict(set)
    storage_deps_mut: dict[str, list[str]] = defaultdict(list)
    network_deps_mut: dict[str, list[str]] = defaultdict(list)
    edges_by_id: dict[str, Edge] = {}
    causal_adj: dict[str, set[str]] = defaultdict(set)
    explicit_weight_edge_count = 0

    sorted_rels = sorted(model.relationships, key=lambda e: (e.source, e.target, e.type_key, e.id))
    for e in sorted_rels:
        if e.source not in nodes or e.target not in nodes:
            continue
        edges_by_id[e.id] = e
        raw_w = e.properties.get("dependency_weight")
        if raw_w is not None:
            if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)) or not math.isfinite(float(raw_w)):
                raise InvalidModel(f"Relationship '{e.id}': dependency_weight must be a finite number.")
            if not (0.0 <= float(raw_w) <= 1.0):
                raise InvalidModel(f"Relationship '{e.id}': dependency_weight must be within [0, 1].")
            explicit_weight_edge_count += 1

        if e.type_key == "HOSTED_ON":
            hosted_children_mut[e.target].append(e.source)
            host_of[e.source] = e.target
            hosted_edge_id.setdefault((e.source, e.target), e.id)
            structural_providers_mut[e.source].append((e.target, e.id, "HOSTED_ON"))
            reverse_resilience_mut[e.target].add(e.source)
            causal_adj[e.target].add(e.source)
        elif e.type_key in ("POWERED_BY", "COOLED_BY"):
            physical_dep_children_mut[e.target].append((e.source, e.id, e.type_key))
            structural_providers_mut[e.source].append((e.target, e.id, e.type_key))
            domains_mut[e.source].add(f"phys:{e.type_key}:{e.target}")
            domains_mut[e.target].add(f"phys:{e.type_key}:{e.target}")
            reverse_resilience_mut[e.target].add(e.source)
            causal_adj[e.target].add(e.source)
        elif e.type_key == "CONTAINS":
            physical_dep_children_mut[e.source].append((e.target, e.id, e.type_key))
            structural_providers_mut[e.target].append((e.source, e.id, e.type_key))
            domains_mut[e.target].add(f"phys:CONTAINS:{e.source}")
            domains_mut[e.source].add(f"phys:CONTAINS:{e.source}")
            reverse_resilience_mut[e.source].add(e.target)
            causal_adj[e.source].add(e.target)
        elif e.type_key == "PART_OF":
            physical_dep_children_mut[e.target].append((e.source, e.id, e.type_key))
            structural_providers_mut[e.source].append((e.target, e.id, e.type_key))
            domains_mut[e.source].add(f"phys:PART_OF:{e.target}")
            domains_mut[e.target].add(f"phys:PART_OF:{e.target}")
            reverse_resilience_mut[e.target].add(e.source)
            causal_adj[e.target].add(e.source)
        elif e.type_key == "FAILOVER_TO":
            failover_edges_mut[e.source].append(e)
            reverse_resilience_mut[e.target].add(e.source)
        elif e.type_key == "REPLICATES_TO":
            replication_edges_mut[e.source].append(e)
            reverse_resilience_mut[e.target].add(e.source)
        elif e.type_key == "BACKED_UP_BY":
            backup_targets_mut[e.source].append(e.target)
        elif e.type_key == "MANAGED_BY" and e.properties.get("fail_safe_data_plane") is False:
            ce = IndexedCausalEdge(
                edge_id=e.id,
                source_id=e.source,
                target_id=e.target,
                cause_id=e.target,
                victim_id=e.source,
                type_key=e.type_key,
                properties=e.properties,
                is_structural=False,
                is_stack_ref=False,
                is_legacy_bfs_edge=True,
                resilience_fn_names=_extract_resilience_fn_names(e.properties),
            )
            incoming_deps_mut[e.target].append(ce)
            outgoing_deps_by_victim_mut[e.source].append(ce)
            causal_adj[e.target].add(e.source)
        elif e.type_key in CRITICAL_DEP_EDGES or e.type_key in SOFT_DEP_EDGES:
            is_legacy = e.type_key in CRITICAL_DEP_EDGES or e.type_key in LEGACY_SOFT_DEP_EDGES
            ce = IndexedCausalEdge(
                edge_id=e.id,
                source_id=e.source,
                target_id=e.target,
                cause_id=e.target,
                victim_id=e.source,
                type_key=e.type_key,
                properties=e.properties,
                is_structural=False,
                is_stack_ref=False,
                is_legacy_bfs_edge=is_legacy,
                resilience_fn_names=_extract_resilience_fn_names(e.properties),
            )
            incoming_deps_mut[e.target].append(ce)
            outgoing_deps_by_victim_mut[e.source].append(ce)
            causal_adj[e.target].add(e.source)
            if e.type_key == "ROUTES_TO":
                outgoing_routes_mut[e.source].append(e)
            # Track shared storage / shared network dependencies for common-cause resilience checks
            if e.type_key in ("REQUIRES", "READS_WRITES", "WRITES_TO", "READS_FROM") and _is_storage_node(
                nodes[e.target], node_categories[e.target]
            ):
                storage_deps_mut[e.source].append(e.target)
                domains_mut[e.source].add(f"storage:{e.target}")
                reverse_resilience_mut[e.target].add(e.source)
            if e.type_key in ("REQUIRES", "CONNECTS_TO", "ROUTES_TO") and _is_network_node(
                nodes[e.target], node_categories[e.target]
            ):
                network_deps_mut[e.source].append(e.target)
                domains_mut[e.source].add(f"net:{e.target}")
                reverse_resilience_mut[e.target].add(e.source)

    # Wire parent_id into structural_providers_of and causal_adj
    for child_id, par_id in parent_of.items():
        structural_providers_mut[child_id].append((par_id, None, "PARENT_OF"))
        reverse_resilience_mut[par_id].add(child_id)
        causal_adj[par_id].add(child_id)

    # Transitive host ancestry into failure domains (e.g. App -> VM -> PhysicalHost shares PhysicalHost!)
    for cid in node_ids:
        cur = cid
        seen_anc: set[str] = {cid}
        while True:
            nxt = host_of.get(cur) or parent_of.get(cur)
            if not nxt or nxt in seen_anc or nxt not in nodes:
                break
            seen_anc.add(nxt)
            domains_mut[cid].add(f"host:{nxt}")
            domains_mut[nxt].add(f"host:{nxt}")
            cur = nxt

    # Synthesize virtual in-memory dependencies from enabled, required Technology Stack references
    nodes_by_uid = {n.component_uid: n for n in model.components if n.component_uid}
    for cid in node_ids:
        n = nodes[cid]
        rstack = n.properties.get("runtime_stack")
        if not isinstance(rstack, list):
            continue
        for idx, item in enumerate(rstack):
            if not isinstance(item, dict) or item.get("enabled") is False:
                continue
            if item.get("representation") != "reference":
                continue
            target_node = resolve_stack_reference_node(item.get("component_ref"), nodes, nodes_by_uid)
            if target_node is None or target_node.id == cid:
                continue
            ref_id = target_node.id
            rel_kind = str(item.get("relation_kind") or "uses")
            role = str(item.get("role") or "")
            is_required = item.get("required")
            if is_required is False:
                continue
            if role == "plugin" and is_required is not True:
                continue
            if rel_kind in ("runs_on", "requires", "based_on"):
                dep_mode = "hard"
            elif rel_kind == "uses" and is_required is True:
                dep_mode = "soft"
            else:
                continue
            item_id = str(item.get("id") or f"idx-{idx}")
            virt_props = {
                "dependency_mode": dep_mode,
                "_from_stack_ref": True,
                "_stack_relation_kind": rel_kind,
                "_stack_item_name": str(item.get("name") or item.get("product_key") or item.get("key") or "stack"),
            }
            ce = IndexedCausalEdge(
                edge_id=f"stack-ref:{cid}:{item_id}",
                source_id=cid,
                target_id=ref_id,
                cause_id=ref_id,
                victim_id=cid,
                type_key="REQUIRES",
                properties=virt_props,
                is_structural=False,
                is_stack_ref=True,
                is_legacy_bfs_edge=True,
            )
            incoming_deps_mut[ref_id].append(ce)
            outgoing_deps_by_victim_mut[cid].append(ce)
            causal_adj[ref_id].add(cid)

    # Also register reverse resilience wakeups for primaries whose standby has upstream dependencies
    for primary_id, fo_list in failover_edges_mut.items():
        for fe in fo_list:
            stby = fe.target
            for prov, _, _ in structural_providers_mut.get(stby, ()):
                reverse_resilience_mut[prov].add(primary_id)
            for dep_e in outgoing_deps_by_victim_mut.get(stby, ()):
                reverse_resilience_mut[dep_e.cause_id].add(primary_id)
    for primary_id, rep_list in replication_edges_mut.items():
        for re_edge in rep_list:
            rep = re_edge.target
            for prov, _, _ in structural_providers_mut.get(rep, ()):
                reverse_resilience_mut[prov].add(primary_id)

    cyclic_nodes = _compute_cyclic_nodes_tarjan(node_ids, causal_adj)
    model_dep_groups = _extract_model_dependency_groups(nodes, sorted_rels)

    initial_state_id = _compute_initial_state_id(model) if compute_digest else "benchmark-ephemeral"

    return SharedFailureTopology(
        initial_state_id=initial_state_id,
        node_ids=node_ids,
        nodes=nodes,
        types=types,
        node_categories=node_categories,
        hosted_children={k: tuple(v) for k, v in hosted_children_mut.items()},
        hosted_edge_id=hosted_edge_id,
        host_of=host_of,
        physical_dep_children={k: tuple(v) for k, v in physical_dep_children_mut.items()},
        parent_children={k: tuple(v) for k, v in parent_children_mut.items()},
        parent_of=parent_of,
        propagate_to_parent_mode=propagate_to_parent_mode,
        incoming_deps={k: tuple(v) for k, v in incoming_deps_mut.items()},
        outgoing_deps_by_victim={k: tuple(v) for k, v in outgoing_deps_by_victim_mut.items()},
        structural_providers_of={k: tuple(v) for k, v in structural_providers_mut.items()},
        outgoing_routes={k: tuple(v) for k, v in outgoing_routes_mut.items()},
        failover_edges={k: tuple(v) for k, v in failover_edges_mut.items()},
        replication_edges={k: tuple(v) for k, v in replication_edges_mut.items()},
        backup_targets={k: tuple(v) for k, v in backup_targets_mut.items()},
        reverse_resilience_dependents={k: tuple(sorted(v)) for k, v in reverse_resilience_mut.items()},
        explicit_failure_domains={k: tuple(sorted(set(v))) for k, v in explicit_fd_mut.items()},
        failure_domains_of={k: frozenset(v) for k, v in domains_mut.items()},
        storage_deps_of={k: tuple(sorted(set(v))) for k, v in storage_deps_mut.items()},
        network_deps_of={k: tuple(sorted(set(v))) for k, v in network_deps_mut.items()},
        cyclic_node_ids=cyclic_nodes,
        model_dependency_groups=model_dep_groups,
        edges_by_id=edges_by_id,
        explicit_weight_edge_count=explicit_weight_edge_count,
        explicit_threshold_node_count=explicit_thr_count,
    )


def resolve_edge_weight(
    edge_id: str | None,
    rel_type: str,
    edge_props: dict[str, Any],
    params: ResolvedPropagationParams,
    *,
    is_structural: bool = False,
) -> tuple[float, ConfigValueOrigin]:
    """Resolve effective dependency weight honoring configuration hierarchy:

    1. Explicit relation property (`edge.properties["dependency_weight"]`)
    2. Scenario-specific override (`params.edge_weight_overrides[edge_id]`, then `params.relation_type_weights[rel_type]`)
    3. Relation type semantic defaults (`DEFAULT_RELATION_TYPE_WEIGHTS` + edge mode/fail_closed semantics)
    4. Global simulation default (`params.default_dependency_weight`)
    """
    raw_explicit = edge_props.get("dependency_weight")
    if (
        raw_explicit is not None
        and not isinstance(raw_explicit, bool)
        and isinstance(raw_explicit, (int, float))
        and math.isfinite(float(raw_explicit))
    ):
        return max(0.0, min(1.0, float(raw_explicit))), "explicit_property"

    if edge_id is not None and edge_id in params.edge_weight_overrides:
        return params.edge_weight_overrides[edge_id], "scenario_override"

    if rel_type in params.relation_type_weights:
        return params.relation_type_weights[rel_type], "scenario_override"

    if is_structural or rel_type in STRUCTURAL_HARD_REL_TYPES:
        return 1.0, "relation_type_default"

    if rel_type == "MANAGED_BY":
        if edge_props.get("fail_safe_data_plane") is False:
            return 1.0, "relation_type_default"
        return 0.0, "relation_type_default"

    if rel_type in NON_AVAILABILITY_PROPAGATING_REL_TYPES:
        return 0.0, "relation_type_default"

    # Respect AUTHENTICATES_VIA fail_closed semantics when no explicit weight was set
    if rel_type == "AUTHENTICATES_VIA":
        dec = evaluate_edge_propagation("AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, edge_props)
        if dec.outcome == PropagationOutcome.PROPAGATES:
            return 1.0, "relation_type_default"
        if dec.outcome == PropagationOutcome.DEGRADES_ONLY:
            return 0.5, "relation_type_default"
        return DEFAULT_RELATION_TYPE_WEIGHTS["AUTHENTICATES_VIA"], "relation_type_default"

    # If user explicitly supplied a scenario-level default_dependency_weight, apply it to non-structural
    # functional edges that lack explicit property or per-relation overrides.
    if params.has_explicit_default_weight:
        if rel_type == "OPTIONAL":
            return min(params.default_dependency_weight, DEFAULT_RELATION_TYPE_WEIGHTS["OPTIONAL"]), "scenario_override"
        return params.default_dependency_weight, "scenario_override"

    # Soft dependency mode / resilience guards reduce default impact when no explicit weight was configured
    dep_mode = edge_props.get("dependency_mode")
    if dep_mode in ("soft", "async_buffered") or edge_props.get("failure_impact") == "degraded":
        return min(0.5, DEFAULT_RELATION_TYPE_WEIGHTS.get(rel_type, params.default_dependency_weight)), "relation_type_default"

    if rel_type in DEFAULT_RELATION_TYPE_WEIGHTS:
        if params.model_id == "linear_threshold" and rel_type in (
            "REQUIRES",
            "READS_WRITES",
            "WRITES_TO",
            "READS_FROM",
            "CALLS_API",
            "ROUTES_TO",
            "CONNECTS_TO",
            "PUBLISHES_TO",
            "CONSUMES_FROM",
        ):
            return params.default_dependency_weight, "global_default"
        return DEFAULT_RELATION_TYPE_WEIGHTS[rel_type], "relation_type_default"

    return params.default_dependency_weight, "global_default"


def resolve_component_thresholds(
    comp_id: str,
    topology: SharedFailureTopology,
    params: ResolvedPropagationParams,
) -> tuple[float, ConfigValueOrigin, float, ConfigValueOrigin]:
    """Resolve (degradation_threshold, origin, failure_threshold, origin) via config hierarchy:

    Explicit component property > Scenario-specific override > Component type default > Global simulation default.
    """
    node = topology.nodes[comp_id]
    ctype = topology.types.get((node.type_key, node.type_version))
    ctype_schema = getattr(ctype, "schema", None) if ctype is not None else None
    schema_props = ctype_schema.get("properties", {}) if isinstance(ctype_schema, dict) else {}

    # Degradation threshold
    deg_val: float
    deg_origin: ConfigValueOrigin
    raw_deg = node.properties.get("degradation_threshold")
    scen_ov = params.component_thresholds.get(comp_id)
    type_def_deg = (
        schema_props.get("degradation_threshold", {}).get("default")
        if isinstance(schema_props.get("degradation_threshold"), dict)
        else None
    )
    if raw_deg is not None and not isinstance(raw_deg, bool) and isinstance(raw_deg, (int, float)):
        deg_val = float(raw_deg)
        deg_origin = "explicit_property"
    elif scen_ov is not None and scen_ov[0] is not None:
        deg_val = float(scen_ov[0])
        deg_origin = "scenario_override"
    elif type_def_deg is not None and not isinstance(type_def_deg, bool) and isinstance(type_def_deg, (int, float)):
        deg_val = float(type_def_deg)
        deg_origin = "type_default"
    else:
        deg_val = params.degradation_threshold if params.model_id == "linear_threshold" else params.min_degradation_threshold
        deg_origin = "global_default"

    # Failure threshold
    fail_val: float
    fail_origin: ConfigValueOrigin
    raw_fail = node.properties.get("failure_threshold")
    type_def_fail = (
        schema_props.get("failure_threshold", {}).get("default")
        if isinstance(schema_props.get("failure_threshold"), dict)
        else None
    )
    if raw_fail is not None and not isinstance(raw_fail, bool) and isinstance(raw_fail, (int, float)):
        fail_val = float(raw_fail)
        fail_origin = "explicit_property"
    elif scen_ov is not None and scen_ov[1] is not None:
        fail_val = float(scen_ov[1])
        fail_origin = "scenario_override"
    elif type_def_fail is not None and not isinstance(type_def_fail, bool) and isinstance(type_def_fail, (int, float)):
        fail_val = float(type_def_fail)
        fail_origin = "type_default"
    else:
        fail_val = params.failure_threshold
        fail_origin = "global_default"

    if deg_val > fail_val:
        from app.domain.validation import InvalidModel

        raise InvalidModel(
            f"Component '{node.name}': effective degradation_threshold ({deg_val}) exceeds "
            f"effective failure_threshold ({fail_val})."
        )
    return deg_val, deg_origin, fail_val, fail_origin


@dataclass(slots=True)
class PropagationRunContext:
    """Isolated per-execution state and scenario parameters passed to any FailurePropagationStrategy."""

    direct_failure_ids: tuple[str, ...]
    failure_mode_def: FailureModeDefinition
    ha_works: bool
    failover_works: bool
    replication_works: bool
    degraded_impact_pct: int
    params: ResolvedPropagationParams
    scenario_dependency_groups: tuple[DependencyGroupRuleInput, ...] = ()
    # Merged dependency groups per consumer (model + scenario overrides, computed once per run)
    effective_dependency_groups: dict[str, tuple[ResolvedDependencyGroupSpec, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        pass


def build_run_context(
    topology: SharedFailureTopology,
    *,
    direct_failure_ids: tuple[str, ...],
    failure_mode_def: FailureModeDefinition,
    ha_works: bool,
    failover_works: bool,
    replication_works: bool,
    degraded_impact_pct: int,
    params: ResolvedPropagationParams,
    scenario_dependency_groups: tuple[DependencyGroupRuleInput, ...] = (),
) -> PropagationRunContext:
    """Create a fresh isolated PropagationRunContext without mutating `topology`."""
    merged: dict[str, list[ResolvedDependencyGroupSpec]] = {
        cid: list(groups) for cid, groups in topology.model_dependency_groups.items()
    }
    for sg in scenario_dependency_groups:
        if sg.consumer_id not in topology.nodes:
            continue
        members = tuple(m for m in sg.member_ids if m in topology.nodes)
        if not members:
            continue
        standbys = tuple(s for s in sg.standby_ids if s in topology.nodes)
        existing_list = [g for g in merged.get(sg.consumer_id, []) if g.group_id != sg.group_id]
        existing_list.append(
            ResolvedDependencyGroupSpec(
                group_id=sg.group_id,
                consumer_id=sg.consumer_id,
                operator=sg.operator,
                member_ids=members,
                minimum_required=sg.minimum_required,
                quorum_size=sg.quorum_size,
                standby_ids=standbys,
                required=sg.required,
                allow_degraded_member=sg.allow_degraded_member,
                weight=sg.weight,
                origin="scenario_override",
            )
        )
        merged[sg.consumer_id] = existing_list

    return PropagationRunContext(
        direct_failure_ids=direct_failure_ids,
        failure_mode_def=failure_mode_def,
        ha_works=ha_works,
        failover_works=failover_works,
        replication_works=replication_works,
        degraded_impact_pct=degraded_impact_pct,
        params=params,
        scenario_dependency_groups=scenario_dependency_groups,
        effective_dependency_groups={cid: tuple(gs) for cid, gs in merged.items()},
    )
