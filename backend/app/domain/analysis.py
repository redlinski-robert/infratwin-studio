"""Resource, cost, 12-month storage growth, compatibility, and SPOF analyzer."""
from collections import defaultdict
from sqlalchemy.orm import Session
from app.domain.hierarchy import (
    compute_parent_rollups,
    compute_virtual_main_edges,
    get_blueprint_domain,
    is_internal_node,
    resolve_stack_reference_node,
)
from app.domain.schemas import Model
from app.domain.sim_engine.propagation import AVAILABILITY_PROPAGATION_REL_KINDS
from app.domain.validation import validate_model
from app.registry.technology_stacks import (
    evaluate_stack_compatibility,
    get_technology_profile_for_type,
)
from app.registry.versions import find_version_spec

RESOURCE_METRICS = ("cpu_cores", "memory_gb", "storage_gb")
# Derived directly from RelationshipContract registry (INFRA-109 / INFRA-61)
CRITICAL_EDGE_TYPES = AVAILABILITY_PROPAGATION_REL_KINDS - {"CONTAINS", "PART_OF", "AUTHENTICATES_VIA"}
REDUNDANCY_EDGE_TYPES = {"FAILOVER_TO", "REPLICATES_TO"}


def _is_declared_numeric(value) -> bool:
    return value is not None and not isinstance(value, bool) and isinstance(value, (int, float))


def _sum_metric(group, metric: str) -> dict:
    known_values = [n.properties[metric] for n in group if _is_declared_numeric(n.properties.get(metric))]
    return {
        "known_sum": round(sum(known_values), 4),
        "unknown_count": sum(not _is_declared_numeric(n.properties.get(metric)) for n in group),
    }


def _host_depth(node_id: str, host_map: dict[str, str]) -> int:
    depth = 0
    cur = node_id
    seen: set[str] = {cur}
    while cur in host_map:
        nxt = host_map[cur]
        if nxt in seen:
            break
        seen.add(nxt)
        cur = nxt
        depth += 1
    return depth


def analyze(db: Session, model: Model) -> dict:
    types = validate_model(db, model)
    nodes = {n.id: n for n in model.components}
    host_map = {e.source: e.target for e in model.relationships if e.type_key == "HOSTED_ON"}
    effective_host_map = dict(host_map)
    for n in nodes.values():
        if n.id not in effective_host_map and n.parent_id and n.parent_id in nodes:
            parent_ct = types[(nodes[n.parent_id].type_key, nodes[n.parent_id].type_version)]
            if parent_ct.resource_role == "provider":
                effective_host_map[n.id] = n.parent_id

    providers = [
        n for n in nodes.values() if types[(n.type_key, n.type_version)].resource_role == "provider"
    ]
    roots = [n for n in providers if n.id not in effective_host_map]
    consumers = [
        n for n in nodes.values() if types[(n.type_key, n.type_version)].resource_role == "consumer"
    ]
    unhosted_consumers = [
        n for n in consumers if n.id not in effective_host_map and not n.parent_id
    ]

    warnings: list[str] = []
    issues: list[dict] = []

    def add_issue(severity: str, code: str, message: str, component_id: str | None = None):
        issues.append(
            {
                "severity": severity,
                "code": code,
                "component_id": component_id,
                "message": message,
            }
        )
        if severity in ("error", "warning"):
            warnings.append(message)

    # 0. Pre-compute Business Process dependency graph, workload (TPS) & data-growth demand
    # so provider utilization, 12-month storage growth, and aggregate capacity checks reflect business drivers!
    BUSINESS_DEP_EDGES = {
        "REQUIRES",
        "ROUTES_TO",
        "CALLS_API",
        "CONNECTS_TO",
        "READS_FROM",
        "WRITES_TO",
        "READS_WRITES",
        "HOSTED_ON",
        "AUTHENTICATES_VIA",
        "PROTECTED_BY",
    }
    WINDOW_HOURS_PER_MONTH = {
        "24x7": 720.0,
        "extended_16x6": 416.0,
        "business_hours_8x5": 176.0,
        "batch_periodic": 60.0,
    }
    outgoing_biz_map: dict[str, list[str]] = defaultdict(list)
    for edge in model.relationships:
        if edge.type_key in BUSINESS_DEP_EDGES:
            outgoing_biz_map[edge.source].append(edge.target)

    business_nodes = [
        n for n in nodes.values() if types[(n.type_key, n.type_version)].category == "Business"
    ]
    biz_support_sets: dict[str, set[str]] = {}
    it_shared_count: dict[str, int] = defaultdict(int)
    it_driving_processes: dict[str, list[str]] = defaultdict(list)
    it_aggregate_avg_tps: dict[str, float] = defaultdict(float)
    it_aggregate_peak_tps: dict[str, float] = defaultdict(float)
    biz_growth_by_node: dict[str, float] = defaultdict(float)
    biz_growth_peak_by_node: dict[str, float] = defaultdict(float)
    biz_growth_sources: dict[str, list[dict]] = defaultdict(list)
    biz_metrics_cache: dict[str, dict] = {}

    for bnode in business_nodes:
        bp = bnode.properties
        seen: set[str] = set()
        stack_b = list(outgoing_biz_map.get(bnode.id, ()))
        while stack_b:
            cur = stack_b.pop()
            if cur in seen or cur == bnode.id:
                continue
            seen.add(cur)
            stack_b.extend(outgoing_biz_map.get(cur, ()))
        it_sup = {
            cid
            for cid in seen
            if types[(nodes[cid].type_key, nodes[cid].type_version)].category != "Business"
        }
        biz_support_sets[bnode.id] = it_sup

        tx_per_h = float(bp.get("transactions_per_hour") or 0.0)
        avg_kb = float(bp.get("avg_record_kb") or 0.0)
        peak_mult = max(1.0, float(bp.get("peak_multiplier") or 1.0))
        win = str(bp.get("operating_window") or "24x7")
        win_h = WINDOW_HOURS_PER_MONTH.get(win, 720.0)
        avg_tps = round(tx_per_h / 3600.0, 2) if tx_per_h > 0 else 0.0
        peak_tps = round(avg_tps * peak_mult, 2) if tx_per_h > 0 else 0.0
        est_monthly_gb = round((tx_per_h * win_h * avg_kb) / (1024.0 * 1024.0), 2) if (tx_per_h > 0 and avg_kb > 0) else 0.0
        # Assume seasonal peaks apply to ~25% of the year on average for peak growth projection
        est_monthly_peak_gb = round(est_monthly_gb * (1.0 + 0.25 * (peak_mult - 1.0)), 2)

        biz_metrics_cache[bnode.id] = {
            "avg_tps": avg_tps,
            "peak_tps": peak_tps,
            "peak_mult": peak_mult,
            "est_monthly_gb": est_monthly_gb,
            "est_monthly_peak_gb": est_monthly_peak_gb,
        }

        for cid in it_sup:
            it_shared_count[cid] += 1
            it_driving_processes[cid].append(bnode.name)
            it_aggregate_avg_tps[cid] = round(it_aggregate_avg_tps[cid] + avg_tps, 2)
            it_aggregate_peak_tps[cid] = round(it_aggregate_peak_tps[cid] + peak_tps, 2)

        # Distribute business data growth across supporting primary data stores (Database / Storage excluding backup vaults)
        if est_monthly_gb > 0:
            data_targets = [
                cid
                for cid in sorted(it_sup)
                if types[(nodes[cid].type_key, nodes[cid].type_version)].category == "Database"
                or (
                    types[(nodes[cid].type_key, nodes[cid].type_version)].category == "Storage"
                    and nodes[cid].type_key not in ("backup_storage", "veeam_backup")
                )
            ]
            if data_targets:
                share_gb = round(est_monthly_gb / len(data_targets), 2)
                share_peak_gb = round(est_monthly_peak_gb / len(data_targets), 2)
                for cid in data_targets:
                    biz_growth_by_node[cid] = round(biz_growth_by_node[cid] + share_gb, 2)
                    biz_growth_peak_by_node[cid] = round(biz_growth_peak_by_node[cid] + share_peak_gb, 2)
                    biz_growth_sources[cid].append(
                        {"id": bnode.id, "name": bnode.name, "gb_per_month": share_gb}
                    )

    # 1. Provider capacity & utilization analysis (with transparent per-metric rollup for
    # intermediate providers without declared capacity, preventing double-counting across tiers)
    hosted_children_by_provider: dict[str, list] = defaultdict(list)
    for n in nodes.values():
        host_id = effective_host_map.get(n.id)
        if host_id and types[(n.type_key, n.type_version)].resource_role != "logical":
            hosted_children_by_provider[host_id].append(n)

    def _effective_allocation_for_provider(prov_id: str, metric: str) -> tuple[dict, list[str]]:
        known_sum = 0.0
        unknown_count = 0
        seen_units: set[str] = set()
        visited_providers: set[str] = {prov_id}
        passthrough_ids: list[str] = []
        seen_passthrough: set[str] = set()

        def _visit(current_provider_id: str) -> None:
            nonlocal known_sum, unknown_count
            for child in hosted_children_by_provider.get(current_provider_id, ()):
                if child.id in seen_units:
                    continue
                child_ct = types[(child.type_key, child.type_version)]
                child_val = child.properties.get(metric)
                has_val = _is_declared_numeric(child_val)
                if child_ct.resource_role == "provider" and not has_val:
                    # Transparent pass-through provider for this metric: do not double-count,
                    # descend into its hosted children when present.
                    grandchildren = hosted_children_by_provider.get(child.id, ())
                    if grandchildren and child.id not in visited_providers:
                        visited_providers.add(child.id)
                        if child.id not in seen_passthrough:
                            seen_passthrough.add(child.id)
                            passthrough_ids.append(child.id)
                        _visit(child.id)
                    else:
                        schema_props = (child_ct.schema or {}).get("properties") or {}
                        if metric in schema_props:
                            seen_units.add(child.id)
                            unknown_count += 1
                    continue
                # Consumer or opaque provider with declared capacity: stop here (no double-count).
                seen_units.add(child.id)
                if has_val:
                    known_sum += float(child_val)
                else:
                    unknown_count += 1

        _visit(prov_id)
        return (
            {"known_sum": round(known_sum, 4), "unknown_count": unknown_count},
            sorted(passthrough_ids),
        )

    provider_reports: list[dict] = []
    for prov in providers:
        children = hosted_children_by_provider.get(prov.id, [])
        direct_allocation = {m: _sum_metric(children, m) for m in RESOURCE_METRICS}
        effective_allocation: dict[str, dict] = {}
        rolled_up_through: dict[str, list[str]] = {}
        has_declared_capacity: dict[str, bool] = {}
        utilization_pct: dict[str, float | None] = {}
        for metric in RESOURCE_METRICS:
            eff_alloc, passthrough = _effective_allocation_for_provider(prov.id, metric)
            effective_allocation[metric] = eff_alloc
            rolled_up_through[metric] = passthrough
            cap = prov.properties.get(metric)
            cap_declared = _is_declared_numeric(cap)
            has_declared_capacity[metric] = cap_declared
            if cap_declared and cap > 0:
                pct = round((eff_alloc["known_sum"] / cap) * 100.0, 1)
                utilization_pct[metric] = pct
                if eff_alloc["known_sum"] > cap:
                    add_issue(
                        "error",
                        "OVERALLOCATION",
                        f"{prov.name}: {metric} declared allocations ({eff_alloc['known_sum']}) exceed capacity ({cap})",
                        prov.id,
                    )
                elif pct >= 85.0:
                    add_issue(
                        "warning",
                        "HIGH_UTILIZATION",
                        f"{prov.name}: {metric} utilization is high ({pct}%)",
                        prov.id,
                    )
            else:
                utilization_pct[metric] = None
                if cap_declared and cap == 0 and eff_alloc["known_sum"] > 0:
                    add_issue(
                        "error",
                        "OVERALLOCATION",
                        f"{prov.name}: {metric} declared allocations exceed zero capacity",
                        prov.id,
                    )

        host_biz_names = sorted(
            set(it_driving_processes.get(prov.id, []))
            | {bn for ch in children for bn in it_driving_processes.get(ch.id, [])}
        )
        host_peak_tps = round(
            max(
                [it_aggregate_peak_tps.get(prov.id, 0.0)]
                + [it_aggregate_peak_tps.get(ch.id, 0.0) for ch in children],
                default=0.0,
            ),
            2,
        )
        provider_reports.append(
            {
                "id": prov.id,
                "name": prov.name,
                "type_key": prov.type_key,
                "capacity": {m: prov.properties.get(m) for m in RESOURCE_METRICS},
                "has_declared_capacity": has_declared_capacity,
                "direct_allocations": direct_allocation,
                "effective_allocations": effective_allocation,
                "rolled_up_through": rolled_up_through,
                "utilization_pct": utilization_pct,
                "hosted_count": len(children),
                "hosted_names": [c.name for c in children],
                "business_process_count": len(host_biz_names),
                "business_process_names": host_biz_names,
                "aggregate_peak_tps": host_peak_tps,
            }
        )

    # 2. Storage vs data size & 12-month growth projection (declared component growth + connected business processes)
    storage_growth: list[dict] = []
    total_storage_deficit_12m_gb = 0.0
    total_expansion_cost_12m_pln = 0.0
    for node in nodes.values():
        props = node.properties
        raw_data_size = props.get("data_size_gb")
        storage = props.get("storage_gb")
        base_growth = float(props.get("monthly_growth_gb") or 0.0)
        biz_growth = round(biz_growth_by_node.get(node.id, 0.0), 2)
        biz_peak_growth = round(biz_growth_peak_by_node.get(node.id, 0.0), 2)
        eff_growth = round(base_growth + biz_growth, 2)
        eff_peak_growth = round(base_growth + biz_peak_growth, 2)

        if raw_data_size is not None and storage is not None and raw_data_size > storage:
            add_issue(
                "error",
                "DATA_EXCEEDS_STORAGE",
                f"{node.name}: database size ({raw_data_size} GB) exceeds storage ({storage} GB)",
                node.id,
            )

        data_size = float(raw_data_size) if raw_data_size is not None else (0.0 if biz_growth > 0 else None)
        if data_size is not None and eff_growth > 0:
            size_6m = round(data_size + eff_growth * 6, 2)
            size_12m = round(data_size + eff_growth * 12, 2)
            size_12m_peak = round(data_size + eff_peak_growth * 12, 2)
            months_until_full = None
            deficit_12m_gb = 0.0
            est_expansion_cost = 0.0
            src_list = biz_growth_sources.get(node.id, [])
            if storage is not None and storage > data_size:
                months_until_full = round((storage - data_size) / eff_growth, 1)
                if size_12m > storage:
                    deficit_12m_gb = round(size_12m - storage, 2)
                    # Conservative cloud/enterprise SSD expansion estimate (~0.20 PLN/GB/mo * 12m = 2.4 PLN/GB/yr)
                    est_expansion_cost = round(deficit_12m_gb * 2.4, 2)
                    total_storage_deficit_12m_gb = round(total_storage_deficit_12m_gb + deficit_12m_gb, 2)
                    total_expansion_cost_12m_pln = round(total_expansion_cost_12m_pln + est_expansion_cost, 2)
                if months_until_full <= 12:
                    biz_hint = (
                        f" (w tym +{biz_growth} GB/mies. z procesów: {', '.join(s['name'] for s in src_list)})"
                        if biz_growth > 0
                        else ""
                    )
                    add_issue(
                        "warning",
                        "STORAGE_EXHAUSTION_SOON",
                        f"{node.name}: projected to fill storage ({storage} GB) in {months_until_full} months at +{eff_growth} GB/mo{biz_hint}",
                        node.id,
                    )
            storage_growth.append(
                {
                    "id": node.id,
                    "name": node.name,
                    "current_gb": data_size,
                    "storage_gb": storage,
                    "base_monthly_growth_gb": round(base_growth, 2),
                    "business_monthly_growth_gb": biz_growth,
                    "monthly_growth_gb": eff_growth,
                    "projected_6m_gb": size_6m,
                    "projected_12m_gb": size_12m,
                    "projected_12m_peak_gb": size_12m_peak,
                    "months_until_full": months_until_full,
                    "deficit_12m_gb": deficit_12m_gb,
                    "estimated_expansion_cost_12m_pln": est_expansion_cost,
                    "driving_processes": src_list,
                }
            )

    # 3. Unhosted consumers info/warning
    if unhosted_consumers and providers:
        for u in unhosted_consumers:
            add_issue(
                "info",
                "UNHOSTED_CONSUMER",
                f"{u.name}: component is not assigned to any host (HOSTED_ON)",
                u.id,
            )

    # 4. Database backup hygiene
    backed_up_ids = {e.source for e in model.relationships if e.type_key == "BACKED_UP_BY"}
    for node in nodes.values():
        ctype = types[(node.type_key, node.type_version)]
        if ctype.category == "Database":
            backup_flag = node.properties.get("backup_enabled")
            if backup_flag is False and node.id not in backed_up_ids:
                add_issue(
                    "warning",
                    "MISSING_BACKUP",
                    f"{node.name}: database has backup disabled and no BACKED_UP_BY relationship",
                    node.id,
                )

    # 5. Single Point of Failure (SPOF) & common-cause failure domain analysis (INFRA-105)
    incoming_critical: dict[str, set[str]] = defaultdict(set)
    outgoing_routes_map: dict[str, set[str]] = defaultdict(set)
    directed_backups: dict[str, set[str]] = defaultdict(set)
    has_redundancy: set[str] = set()
    node_failure_domains: dict[str, set[str]] = defaultdict(set)

    for node in nodes.values():
        raw_fd = node.properties.get("failure_domain")
        if isinstance(raw_fd, str) and raw_fd.strip():
            node_failure_domains[node.id].add(f"fd.{raw_fd.strip()}")
        raw_fds = node.properties.get("failure_domains")
        if isinstance(raw_fds, list):
            for fd_item in raw_fds:
                if isinstance(fd_item, str) and fd_item.strip():
                    node_failure_domains[node.id].add(f"fd.{fd_item.strip()}")
        eff_host = effective_host_map.get(node.id)
        if eff_host:
            node_failure_domains[node.id].add(f"fd.host.{eff_host}")
            node_failure_domains[eff_host].add(f"fd.host.{eff_host}")

    nodes_by_uid = {n.component_uid: n for n in nodes.values() if n.component_uid}
    for node in nodes.values():
        rstack = node.properties.get("runtime_stack")
        if not isinstance(rstack, list):
            continue
        for item in rstack:
            if not isinstance(item, dict) or item.get("enabled") is False:
                continue
            if item.get("representation") != "reference":
                continue
            if item.get("required") is False:
                continue
            if item.get("role") == "plugin" and item.get("required") is not True:
                continue
            rel_kind = str(item.get("relation_kind") or "uses")
            if rel_kind not in ("runs_on", "requires", "based_on"):
                continue
            ref_node = resolve_stack_reference_node(item.get("component_ref"), nodes, nodes_by_uid)
            if ref_node is not None and ref_node.id != node.id:
                incoming_critical[ref_node.id].add(node.id)

    for edge in model.relationships:
        if edge.type_key == "HOSTED_ON":
            node_failure_domains[edge.source].add(f"fd.host.{edge.target}")
            node_failure_domains[edge.target].add(f"fd.host.{edge.target}")
        elif edge.type_key in ("POWERED_BY", "COOLED_BY"):
            dom = f"fd.{edge.type_key.lower()}.{edge.target}"
            node_failure_domains[edge.source].add(dom)
            node_failure_domains[edge.target].add(dom)
        if edge.type_key in CRITICAL_EDGE_TYPES or (
            edge.type_key == "AUTHENTICATES_VIA" and edge.properties.get("fail_closed") is not False
        ):
            incoming_critical[edge.target].add(edge.source)
            if edge.type_key == "ROUTES_TO":
                outgoing_routes_map[edge.source].add(edge.target)
        if edge.type_key in REDUNDANCY_EDGE_TYPES:
            # Directed primary -> standby redundancy (INFRA-105)
            directed_backups[edge.source].add(edge.target)
            has_redundancy.add(edge.source)

    spof_candidates: list[dict] = []
    for nid in sorted(incoming_critical.keys()):
        dependents = incoming_critical[nid]
        node = nodes[nid]

        # Exclude dependents protected by multi-backend ROUTES_TO unless all backends share a failure domain
        unprotected_deps: set[str] = set()
        for dep_id in dependents:
            siblings = outgoing_routes_map.get(dep_id, set())
            if len(siblings) >= 2 and nid in siblings:
                common_doms = set.intersection(*(node_failure_domains.get(s, set()) for s in siblings))
                if not common_doms:
                    continue
            unprotected_deps.add(dep_id)

        if not unprotected_deps:
            continue

        replicas = node.properties.get("replica_count", 1)
        has_multi_replica = isinstance(replicas, (int, float)) and not isinstance(replicas, bool) and replicas >= 2
        backups = directed_backups.get(nid, set())

        shared_domain: str | None = None
        is_effectively_redundant = False
        if backups:
            for peer_id in sorted(backups):
                overlap = node_failure_domains.get(nid, set()) & node_failure_domains.get(peer_id, set())
                if not overlap:
                    is_effectively_redundant = True
                    break
                shared_domain = sorted(overlap)[0]
        elif has_multi_replica:
            # Multi-replica on a single host (HOSTED_ON or hierarchical provider parent) is still a host-level common-cause risk
            if nid not in effective_host_map:
                is_effectively_redundant = True
            else:
                shared_domain = f"fd.host.{effective_host_map[nid]}"

        if not is_effectively_redundant:
            spof_kind = (
                "common_cause_domain"
                if shared_domain is not None
                else ("shared_fan_in" if len(unprotected_deps) >= 2 else "single_dependency")
            )
            spof_candidates.append(
                {
                    "id": nid,
                    "name": node.name,
                    "type_key": node.type_key,
                    "dependent_count": len(unprotected_deps),
                    "dependents": sorted(nodes[d].name for d in unprotected_deps),
                    "spof_kind": spof_kind,
                    "shared_failure_domain": shared_domain,
                }
            )
            detail_msg = (
                f"{node.name}: common-cause SPOF on shared failure domain '{shared_domain}' ({len(unprotected_deps)} dependents)"
                if shared_domain is not None
                else f"{node.name}: single point of failure ({len(unprotected_deps)} dependents, no failover/replication)"
            )
            add_issue(
                "info",
                "SPOF_CANDIDATE",
                detail_msg,
                nid,
            )

    # 6. Port conflicts on the same host
    host_ports: dict[tuple[str, int], set[str]] = defaultdict(set)
    for edge in model.relationships:
        port = edge.properties.get("port")
        target_host = effective_host_map.get(edge.target)
        if isinstance(port, int) and target_host:
            host_ports[(target_host, port)].add(edge.target)
    for (hid, port), target_ids in host_ports.items():
        if len(target_ids) > 1:
            names_str = ", ".join(sorted(nodes[tid].name for tid in target_ids))
            add_issue(
                "warning",
                "PORT_CONFLICT",
                f"{nodes[hid].name}: port {port} referenced on multiple hosted components ({names_str})",
                hid,
            )

    # 6b. Version lifecycle (EOL) and version-specific minimum resource requirements
    version_checks: list[dict] = []
    for node in nodes.values():
        ver = node.properties.get("version")
        spec = find_version_spec(node.type_key, str(ver) if ver else None)
        if not spec:
            continue
        deficits: list[str] = []
        if spec["lifecycle"] == "eol":
            add_issue(
                "warning",
                "VERSION_EOL",
                f"{node.name}: wersja {spec['version']} jest po zakończeniu wsparcia (EOL {spec.get('eol_date') or ''}) - zalecana aktualizacja",
                node.id,
            )
            deficits.append("EOL")
        min_req = spec.get("min_requirements") or {}
        for metric, min_val in min_req.items():
            cur_val = node.properties.get(metric)
            if isinstance(cur_val, (int, float)) and cur_val < min_val:
                add_issue(
                    "warning",
                    f"BELOW_VERSION_MIN_{metric.upper()}",
                    f"{node.name} (v{spec['version']}): {metric} ({cur_val}) poniżej minimalnego wymagania wersji ({min_val})",
                    node.id,
                )
                deficits.append(f"{metric} < {min_val}")
        version_checks.append(
            {
                "id": node.id,
                "name": node.name,
                "type_key": node.type_key,
                "version": spec["version"],
                "lifecycle": spec["lifecycle"],
                "eol_date": spec.get("eol_date"),
                "min_requirements": min_req,
                "recommended_requirements": spec.get("requirements") or {},
                "deficits": deficits,
            }
        )

    # 6c. Technology stack & Logical Blueprint diagnostics
    for node in nodes.values():
        rstack = node.properties.get("runtime_stack")
        if isinstance(rstack, list):
            replicas = node.properties.get("replica_count", 1)
            for item in rstack:
                if not isinstance(item, dict) or item.get("enabled") is False:
                    continue
                # Skip referenced components (already validated on target component)
                if item.get("representation") == "reference":
                    continue
                item_key = str(item.get("product_key") or item.get("key") or "")
                item_ver = item.get("product_version") or item.get("version") or "nieznana wersja"
                if item.get("patch_level") == "eol":
                    add_issue(
                        "warning",
                        "RUNTIME_SUBCOMPONENT_EOL",
                        f"{node.name}: podkomponent stosu {item.get('name') or item_key} ({item_ver}) jest w statusie EOL",
                        node.id,
                    )
                if item_key == "mnesia" and isinstance(replicas, (int, float)) and replicas >= 2:
                    add_issue(
                        "info",
                        "MNESIA_SPLIT_BRAIN_RISK",
                        f"{node.name}: klaster używa Mnesia ({int(replicas)} węzły) - podatność na split-brain przy partycji sieci; rozważ migrację na Khepri (Raft)",
                        node.id,
                    )
            for compat_issue in evaluate_stack_compatibility(
                node.type_key,
                str(node.properties.get("version") or "") or None,
                rstack,
            ):
                add_issue(
                    str(compat_issue.get("severity") or "warning"),
                    str(compat_issue.get("code") or "STACK_VERSION_INCOMPATIBLE"),
                    f"{node.name}: {compat_issue.get('message', '')}",
                    node.id,
                )
        # Host-OS requirement advisory (e.g. Type-2 hypervisors like VMware Workstation)
        tprofile = get_technology_profile_for_type(types[(node.type_key, node.type_version)])
        if tprofile.get("requires_host_os"):
            has_host_os = False
            host_candidate_id = effective_host_map.get(node.id) or node.parent_id
            if host_candidate_id and host_candidate_id in nodes:
                host_ct = types[(nodes[host_candidate_id].type_key, nodes[host_candidate_id].type_version)]
                if host_ct.category == "Operating system" or nodes[host_candidate_id].type_key in (
                    "windows_server",
                    "ubuntu",
                    "debian",
                    "almalinux",
                    "workstation_fleet",
                ):
                    has_host_os = True
            if not has_host_os and isinstance(rstack, list):
                has_host_os = any(
                    isinstance(i, dict)
                    and i.get("enabled") is not False
                    and (i.get("role") == "operating_system" or i.get("relation_kind") == "runs_on")
                    for i in rstack
                )
            if not has_host_os:
                add_issue(
                    "info",
                    "HOST_OS_UNSPECIFIED",
                    f"{node.name}: platforma wymaga systemu operacyjnego hosta (dodaj relację HOSTED_ON, rodzica OS lub referencję w stosie technologicznym)",
                    node.id,
                )
        bp = node.properties.get("logical_blueprint")
        if isinstance(bp, dict):
            bp_nodes = bp.get("nodes") if isinstance(bp.get("nodes"), list) else []
            bp_wires = bp.get("wires") if isinstance(bp.get("wires"), list) else []
            outgoing_bp = {w.get("source") for w in bp_wires if isinstance(w, dict)}
            dlx_sources = {w.get("source") for w in bp_wires if isinstance(w, dict) and w.get("pinType") == "dlx"}
            for bn in bp_nodes:
                if not isinstance(bn, dict):
                    continue
                if bn.get("kind") == "exchange" and bn.get("id") not in outgoing_bp:
                    add_issue(
                        "warning",
                        "BP_UNROUTABLE_EXCHANGE",
                        f"{node.name}: Exchange „{bn.get('label')}” nie ma żadnego bindingu wyjściowego (wiadomości będą tracone)",
                        node.id,
                    )
                cfg = bn.get("config") if isinstance(bn.get("config"), dict) else {}
                if bn.get("kind") == "queue" and cfg.get("queue_type") == "classic" and bn.get("id") not in dlx_sources:
                    add_issue(
                        "info",
                        "BP_CLASSIC_QUEUE_NO_DLX",
                        f"{node.name}: kolejka „{bn.get('label')}” jest typu classic bez DLX - ryzyko utraty wiadomości w locie",
                        node.id,
                    )

    # 7. Cost breakdown by category
    cost_by_category_map: dict[str, dict] = defaultdict(
        lambda: {"category": "", "component_count": 0, "monthly_cost_pln": 0.0, "setup_cost_pln": 0.0}
    )
    for node in nodes.values():
        cat = types[(node.type_key, node.type_version)].category
        entry = cost_by_category_map[cat]
        entry["category"] = cat
        entry["component_count"] += 1
        entry["monthly_cost_pln"] = round(
            entry["monthly_cost_pln"] + float(node.properties.get("monthly_cost_pln", 0) or 0), 2
        )
        entry["setup_cost_pln"] = round(
            entry["setup_cost_pln"] + float(node.properties.get("setup_cost_pln", 0) or 0), 2
        )

    # 7b. Business Process Impact Analysis (Showback IT cost allocation, workload/data demand, SLA/RTO/RPO & compliance gaps)
    # Check aggregate multi-process load against each supporting Application/Database capacity
    for cid, agg_peak in it_aggregate_peak_tps.items():
        if agg_peak <= 0:
            continue
        sn = nodes[cid]
        st = types[(sn.type_key, sn.type_version)]
        sp = sn.properties
        cap_rps = sp.get("requests_per_second") if st.category == "Application" else (
            sp.get("queries_per_second") if st.category == "Database" else None
        )
        if isinstance(cap_rps, (int, float)) and 0 < float(cap_rps) < agg_peak and len(it_driving_processes[cid]) >= 2:
            add_issue(
                "warning",
                "BUSINESS_AGGREGATE_LOAD_EXCEEDS_CAPACITY",
                f"{sn.name}: łączny szczytowy ruch z {len(it_driving_processes[cid])} procesów ({agg_peak} TPS: {', '.join(it_driving_processes[cid])}) przekracza wydajność ({cap_rps} req/s)",
                cid,
            )

    business_reports: list[dict] = []
    for bnode in business_nodes:
        bp = bnode.properties
        sup_ids = sorted(biz_support_sets.get(bnode.id, set()))
        bm = biz_metrics_cache[bnode.id]
        direct_monthly = float(bp.get("monthly_cost_pln") or 0.0)
        allocated_it_monthly = round(
            sum(
                float(nodes[cid].properties.get("monthly_cost_pln") or 0.0) / max(1, it_shared_count[cid])
                for cid in sup_ids
            ),
            2,
        )
        total_process_monthly = round(direct_monthly + allocated_it_monthly, 2)

        rev_per_h = float(bp.get("revenue_per_hour_pln") or 0.0)
        dt_decl = float(bp.get("downtime_cost_per_hour_pln") or 0.0)
        base_dt_per_h = dt_decl if dt_decl > 0 else rev_per_h
        team_sz = int(bp.get("team_size_dependent") or 0)
        emp_rate = float(bp.get("avg_employee_hourly_cost_pln") or (120.0 if team_sz > 0 else 0.0))
        team_idle_per_h = round(team_sz * emp_rate, 2)
        eff_dt_per_h = round(base_dt_per_h + team_idle_per_h, 2)
        peak_mult = bm["peak_mult"]
        peak_dt_per_h = round(base_dt_per_h * peak_mult + team_idle_per_h, 2)

        sla_pct = bp.get("sla_target_pct")
        sla_budget_min = (
            round(((100.0 - float(sla_pct)) / 100.0) * 30.0 * 24.0 * 60.0, 1)
            if isinstance(sla_pct, (int, float)) and 0 < float(sla_pct) <= 100
            else None
        )
        rto_target = bp.get("rto_target_minutes")
        rpo_target = bp.get("rpo_target_minutes")
        mtd_hours = bp.get("max_tolerable_downtime_hours")
        crit = str(bp.get("criticality") or "medium")
        biz_regime = str(bp.get("regulatory_regime") or "none")

        avg_tps = bm["avg_tps"]
        peak_tps = bm["peak_tps"]
        est_monthly_gb = bm["est_monthly_gb"]

        gaps: list[str] = []
        require_ha = crit == "critical" or (isinstance(sla_pct, (int, float)) and float(sla_pct) >= 99.9)
        for cid in sup_ids:
            sn = nodes[cid]
            st = types[(sn.type_key, sn.type_version)]
            sp = sn.properties
            if st.category in ("Observability", "Storage") and sn.type_key in ("veeam_backup", "backup_storage", "prometheus", "grafana", "wazuh", "siem"):
                continue

            replicas = sp.get("replica_count", 1)
            has_ha = (isinstance(replicas, (int, float)) and replicas >= 2) or (cid in has_redundancy)
            if require_ha and not has_ha and st.resource_role != "logical":
                msg = f"{sn.name}: brak HA/Failover dla procesu „{bnode.name}” (SLA {sla_pct or 'krytyczny'}%)"
                gaps.append(msg)
                add_issue("warning", "BUSINESS_SLA_SPOF", msg, cid)

            if isinstance(rto_target, (int, float)) and not has_ha:
                comp_rto = sp.get("rto_minutes")
                comp_mttr = sp.get("mttr_hours")
                eff_rto_min = (
                    float(comp_rto)
                    if isinstance(comp_rto, (int, float))
                    else (float(comp_mttr) * 60.0 if isinstance(comp_mttr, (int, float)) else None)
                )
                if eff_rto_min is not None and eff_rto_min > float(rto_target):
                    msg = f"{sn.name}: czas odtworzenia ({int(round(eff_rto_min))} min) przekracza cel RTO procesu „{bnode.name}” ({int(rto_target)} min)"
                    gaps.append(msg)
                    add_issue("warning", "BUSINESS_RTO_GAP", msg, cid)

            if st.category == "Database" and isinstance(rpo_target, (int, float)):
                comp_rpo = sp.get("rpo_minutes")
                if isinstance(comp_rpo, (int, float)) and float(comp_rpo) > float(rpo_target):
                    msg = f"{sn.name}: RPO bazy ({int(comp_rpo)} min) jest gorsze niż wymaganie procesu „{bnode.name}” ({int(rpo_target)} min)"
                    gaps.append(msg)
                    add_issue("warning", "BUSINESS_RPO_GAP", msg, cid)
                elif sp.get("backup_enabled") is False and cid not in backed_up_ids:
                    msg = f"{sn.name}: brak backupu dla bazy obsługującej proces „{bnode.name}” (cel RPO {int(rpo_target)} min)"
                    gaps.append(msg)
                    add_issue("warning", "BUSINESS_RPO_GAP", msg, cid)

            if biz_regime != "none":
                if sp.get("tls_enabled") is False or (st.category == "Database" and sp.get("encryption_at_rest") is False):
                    msg = f"{sn.name}: brak szyfrowania w komponencie wspierającym regulowany proces „{bnode.name}” ({biz_regime.upper()})"
                    gaps.append(msg)
                    add_issue("warning", "BUSINESS_COMPLIANCE_EXPOSURE", msg, cid)

            if peak_tps > 0:
                cap_rps = sp.get("requests_per_second") if st.category == "Application" else sp.get("queries_per_second")
                if isinstance(cap_rps, (int, float)) and 0 < float(cap_rps) < peak_tps:
                    msg = f"{sn.name}: zadeklarowana wydajność ({cap_rps} req/s) jest niższa niż szczytowe obciążenie procesu „{bnode.name}” ({peak_tps} TPS)"
                    gaps.append(msg)
                    add_issue("warning", "BUSINESS_LOAD_EXCEEDS_CAPACITY", msg, cid)

        business_reports.append(
            {
                "id": bnode.id,
                "name": bnode.name,
                "type_key": bnode.type_key,
                "type_label": types[(bnode.type_key, bnode.type_version)].label,
                "business_owner": bp.get("business_owner") or "",
                "criticality": crit,
                "regulatory_regime": biz_regime,
                "sla_target_pct": sla_pct,
                "monthly_sla_budget_min": sla_budget_min,
                "rto_target_minutes": rto_target,
                "rpo_target_minutes": rpo_target,
                "max_tolerable_downtime_hours": mtd_hours,
                "supporting_it_count": len(sup_ids),
                "supporting_it_names": [nodes[cid].name for cid in sup_ids],
                "direct_monthly_cost_pln": round(direct_monthly, 2),
                "allocated_it_monthly_cost_pln": allocated_it_monthly,
                "total_process_monthly_cost_pln": total_process_monthly,
                "effective_downtime_per_hour_pln": eff_dt_per_h,
                "team_idle_cost_per_hour_pln": team_idle_per_h,
                "peak_downtime_per_hour_pln": peak_dt_per_h,
                "peak_multiplier": peak_mult,
                "avg_tps": avg_tps,
                "peak_tps": peak_tps,
                "estimated_monthly_data_gb": est_monthly_gb,
                "gaps_count": len(gaps),
                "gaps": gaps[:8],
            }
        )

    # 6d. First-class internal blueprint resource diagnostics
    outgoing_by_src: dict[str, list] = defaultdict(list)
    for edge in model.relationships:
        outgoing_by_src[edge.source].append(edge)

    for node in nodes.values():
        if not is_internal_node(node, types):
            continue
        p = node.properties
        if node.type_key == "rabbitmq_exchange" and not outgoing_by_src.get(node.id):
            add_issue(
                "warning",
                "BP_UNROUTABLE_EXCHANGE",
                f"{node.name}: Exchange nie ma żadnego bindingu wyjściowego (wiadomości będą tracone)",
                node.id,
            )
        elif node.type_key == "rabbitmq_queue" and p.get("queue_type") == "classic" and not p.get("dead_letter_exchange"):
            add_issue(
                "info",
                "BP_CLASSIC_QUEUE_NO_DLX",
                f"{node.name}: kolejka typu classic bez DLX - ryzyko utraty wiadomości w locie",
                node.id,
            )
        elif node.type_key == "pg_database" and p.get("backup_enabled") is False and node.id not in backed_up_ids:
            add_issue(
                "warning",
                "MISSING_BACKUP",
                f"{node.name}: wewnętrzna baza PostgreSQL ma wyłączony backup",
                node.id,
            )
        elif node.type_key == "artifactory_repo_virtual" and not outgoing_by_src.get(node.id):
            add_issue(
                "warning",
                "EMPTY_VIRTUAL_REPO",
                f"{node.name}: wirtualne repozytorium Artifactory nie agreguje żadnego repozytorium lokalnego ani zdalnego",
                node.id,
            )

    virtual_main_edges = compute_virtual_main_edges(model, types)
    parent_rollups = compute_parent_rollups(model, types, issues=issues)
    main_count = sum(1 for n in nodes.values() if not is_internal_node(n, types))
    internal_count = len(nodes) - main_count
    domains_present = sorted(
        {
            d
            for n in nodes.values()
            for d in (get_blueprint_domain(types.get((n.type_key, n.type_version))),)
            if d
        }
    )

    monthly_cost = _sum_metric(list(nodes.values()), "monthly_cost_pln")
    setup_cost = _sum_metric(list(nodes.values()), "setup_cost_pln")
    annual_tco_pln = round(monthly_cost["known_sum"] * 12 + setup_cost["known_sum"], 2)

    max_depth = max((_host_depth(nid, effective_host_map) for nid in nodes), default=0)

    return {
        "root_provider_capacity": {m: _sum_metric(roots, m) for m in RESOURCE_METRICS},
        "unhosted_consumer_demand": {
            m: _sum_metric(unhosted_consumers, m) for m in RESOURCE_METRICS
        },
        "monthly_cost_pln": monthly_cost,
        "setup_cost_pln": setup_cost,
        "annual_tco_pln": annual_tco_pln,
        "cost_by_category": sorted(
            cost_by_category_map.values(),
            key=lambda x: (-x["monthly_cost_pln"], x["category"]),
        ),
        "providers": provider_reports,
        "storage_growth_12m": storage_growth,
        "business_processes": sorted(
            business_reports,
            key=lambda x: (-x["effective_downtime_per_hour_pln"], -x["total_process_monthly_cost_pln"], x["name"]),
        ),
        "business_summary": {
            "process_count": len(business_reports),
            "total_downtime_per_hour_pln": round(sum(b["effective_downtime_per_hour_pln"] for b in business_reports), 2),
            "total_peak_downtime_per_hour_pln": round(sum(b["peak_downtime_per_hour_pln"] for b in business_reports), 2),
            "total_business_growth_gb_per_month": round(sum(b["estimated_monthly_data_gb"] for b in business_reports), 2),
            "total_storage_deficit_12m_gb": total_storage_deficit_12m_gb,
            "estimated_storage_expansion_cost_12m_pln": total_expansion_cost_12m_pln,
        },
        "spof_candidates": sorted(spof_candidates, key=lambda x: -x["dependent_count"]),
        "version_checks": version_checks,
        "graph_metrics": {
            "component_count": len(nodes),
            "main_component_count": main_count,
            "internal_resource_count": internal_count,
            "relationship_count": len(model.relationships),
            "virtual_main_edge_count": len(virtual_main_edges),
            "provider_count": len(providers),
            "consumer_count": len(consumers),
            "max_hosting_depth": max_depth,
        },
        "hierarchy_summary": {
            "main_component_count": main_count,
            "internal_resource_count": internal_count,
            "virtual_main_edge_count": len(virtual_main_edges),
            "cross_blueprint_edge_count": sum(ve["underlying_count"] for ve in virtual_main_edges),
            "domains_present": domains_present,
        },
        "parent_rollups": parent_rollups,
        "virtual_main_edges": virtual_main_edges,
        "compatibility_issues": issues,
        "warnings": warnings,
        "note": (
            "Declared direct additive costs only; resource values per node are totals, "
            "not multiplied by replica count. Unknown values are not zero. "
            "Shared/overcommitted resources require later modelling."
        ),
    }
