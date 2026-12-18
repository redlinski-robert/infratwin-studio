"""Repeatable scale & topology benchmarks for InfraTwin Failure Propagation Models (Section 17).

Compares:
- `deterministic_bfs` (Deterministic Cascade BFS)
- `weighted_cascade` (Weighted Dependency Cascade)
- `linear_threshold` (Linear Threshold Cascade)

Across graph sizes (100, 1_000, 10_000, and optionally 100_000 components) and topologies:
- `sparse`
- `dense`
- `hierarchical`
- `multilayer`
- `cyclic`
- `clustered_redundant`

Separately measures:
- topology preparation time (in-memory indexing, isolated from DB queries)
- pure propagation algorithm execution time
- full simulation assembly time (including financial/impact contract)
- peak memory allocation (`tracemalloc`)
- iteration count & evaluated edges count
- JSON serialization time and payload size

Usage:
    python scripts/benchmark_failure_propagation.py
    python scripts/benchmark_failure_propagation.py --include-100k --json-out ../docs/experiments/benchmarks/failure-propagation-benchmarks.json
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gc
import json
import os
from pathlib import Path
import platform
import random
import sys
import time
import tracemalloc
from types import SimpleNamespace
from typing import Any

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.domain.schemas import Edge, FailureSimulationRequest, Model, Node  # noqa: E402
from app.domain.sim_engine.failure_modes import get_failure_mode  # noqa: E402
from app.domain.sim_engine.failure_propagation import (  # noqa: E402
    DEFAULT_FAILURE_PROPAGATION_REGISTRY,
    FailurePropagationParamsInput,
    build_run_context,
    build_shared_topology,
    resolve_propagation_params,
)
from app.domain.failure_sim import _assemble_failure_result  # noqa: E402


def _ctype(key: str, category: str, resource_role: str = "consumer") -> Any:
    return SimpleNamespace(
        key=key,
        version=1,
        label=key,
        category=category,
        resource_role=resource_role,
        presentation_scope="main_graph",
        hierarchy_rules={},
        schema={"type": "object", "properties": {}, "additionalProperties": False},
    )


BENCH_TYPES: dict[tuple[str, int], Any] = {
    ("physical_server", 1): _ctype("physical_server", "Compute", "provider"),
    ("vm", 1): _ctype("vm", "Compute", "provider"),
    ("postgresql", 1): _ctype("postgresql", "Database", "consumer"),
    ("redis", 1): _ctype("redis", "Cache", "consumer"),
    ("backend", 1): _ctype("backend", "Application", "consumer"),
    ("nginx", 1): _ctype("nginx", "Network", "consumer"),
    ("business_service", 1): _ctype("business_service", "Business", "logical"),
}


def _fast_node(cid: str, type_key: str, props: dict[str, Any] | None = None) -> Node:
    return Node.model_construct(
        id=cid,
        component_uid=None,
        name=cid,
        type_key=type_key,
        type_version=1,
        parent_id=None,
        layout={"x": 0.0, "y": 0.0},
        properties=props or {},
    )


def _fast_edge(eid: str, src: str, tgt: str, type_key: str, props: dict[str, Any] | None = None) -> Edge:
    return Edge.model_construct(
        id=eid,
        relationship_uid=None,
        source=src,
        target=tgt,
        type_key=type_key,
        properties=props or {},
    )


def generate_benchmark_model(
    *,
    num_components: int,
    topology_kind: str,
    seed: int = 42,
) -> tuple[Model, list[str]]:
    """Deterministically generate synthetic infrastructure models for each topology class."""
    rng = random.Random(seed)  # noqa: S311 - deterministic synthetic benchmark generator
    nodes: list[Node] = []
    edges: list[Edge] = []
    eid = 0

    def add_e(src: str, tgt: str, tkey: str, props: dict[str, Any] | None = None) -> None:
        nonlocal eid
        eid += 1
        edges.append(_fast_edge(f"e-{eid}", src, tgt, tkey, props))

    if topology_kind == "sparse":
        # Sparse DAG (~1.5 edges/node)
        for i in range(num_components):
            tkey = "postgresql" if i < max(2, num_components // 20) else ("business_service" if i >= num_components - max(1, num_components // 25) else "backend")
            nodes.append(_fast_node(f"n-{i:06d}", tkey, {"downtime_cost_per_hour_pln": 500}))
        for i in range(1, num_components):
            parent = rng.randrange(max(0, i - 16), i)
            w = round(rng.uniform(0.35, 0.95), 2)
            add_e(f"n-{i:06d}", f"n-{parent:06d}", "CALLS_API", {"dependency_weight": w})
            if i % 2 == 0 and i >= 2:
                parent2 = rng.randrange(max(0, i - 32), i)
                if parent2 != parent:
                    add_e(f"n-{i:06d}", f"n-{parent2:06d}", "CALLS_API", {"dependency_weight": round(rng.uniform(0.2, 0.6), 2)})
        roots = ["n-000000"]

    elif topology_kind == "dense":
        # Higher density (~6 edges/node) across layered windows
        window = 24
        for i in range(num_components):
            tkey = "postgresql" if i < 8 else ("business_service" if i >= num_components - max(2, num_components // 20) else "backend")
            nodes.append(_fast_node(f"n-{i:06d}", tkey, {"degradation_threshold": 0.25, "failure_threshold": 0.65}))
        for i in range(1, num_components):
            lo = max(0, i - window)
            k = min(6, i - lo)
            targets = rng.sample(range(lo, i), k)
            for tgt in targets:
                add_e(f"n-{i:06d}", f"n-{tgt:06d}", "CALLS_API", {"dependency_weight": round(rng.uniform(0.15, 0.55), 2)})
        roots = ["n-000000", "n-000001"] if num_components >= 2 else ["n-000000"]

    elif topology_kind == "hierarchical":
        # Physical servers -> VMs (HOSTED_ON) -> Services (HOSTED_ON) -> Business (REQUIRES)
        n_hosts = max(2, num_components // 20)
        n_vms = max(2, num_components // 5)
        n_biz = max(1, num_components // 10)
        n_apps = max(1, num_components - n_hosts - n_vms - n_biz)
        host_ids = [f"h-{i:06d}" for i in range(n_hosts)]
        vm_ids = [f"vm-{i:06d}" for i in range(n_vms)]
        app_ids = [f"app-{i:06d}" for i in range(n_apps)]
        biz_ids = [f"biz-{i:06d}" for i in range(n_biz)]

        for hid in host_ids:
            nodes.append(_fast_node(hid, "physical_server", {"failure_domain": f"rack-{hid[-2:]}"}))
        for idx, vid in enumerate(vm_ids):
            nodes.append(_fast_node(vid, "vm"))
            add_e(vid, host_ids[idx % n_hosts], "HOSTED_ON")
        for idx, aid in enumerate(app_ids):
            nodes.append(_fast_node(aid, "backend"))
            add_e(aid, vm_ids[idx % n_vms], "HOSTED_ON")
        for idx, bid in enumerate(biz_ids):
            nodes.append(_fast_node(bid, "business_service", {"revenue_per_hour_pln": 4000}))
            add_e(bid, app_ids[idx % n_apps], "REQUIRES", {"dependency_weight": 0.9})
            if n_apps > 1:
                add_e(bid, app_ids[(idx + 1) % n_apps], "CALLS_API", {"dependency_weight": 0.4})
        roots = [host_ids[0]]

    elif topology_kind == "multilayer":
        # 5 explicit tiers: Compute -> DB/Cache -> Core API -> Edge Proxy -> Business
        tier_sizes = [
            max(2, int(num_components * 0.10)),
            max(2, int(num_components * 0.15)),
            max(2, int(num_components * 0.40)),
            max(2, int(num_components * 0.20)),
        ]
        tier_sizes.append(max(1, num_components - sum(tier_sizes)))
        tier_types = ["physical_server", "postgresql", "backend", "nginx", "business_service"]
        tiers: list[list[str]] = []
        for t_idx, (sz, tkey) in enumerate(zip(tier_sizes, tier_types, strict=True)):
            ids = [f"L{t_idx}-{i:06d}" for i in range(sz)]
            tiers.append(ids)
            for nid in ids:
                nodes.append(_fast_node(nid, tkey))
        for t_idx in range(1, len(tiers)):
            prev_tier = tiers[t_idx - 1]
            cur_tier = tiers[t_idx]
            rel_t = "HOSTED_ON" if t_idx == 1 else ("READS_WRITES" if t_idx == 2 else ("ROUTES_TO" if t_idx == 3 else "REQUIRES"))
            for i, cid in enumerate(cur_tier):
                primary_t = prev_tier[i % len(prev_tier)]
                add_e(cid, primary_t, rel_t, {"dependency_weight": 0.85 if rel_t != "HOSTED_ON" else 1.0})
                if rel_t != "HOSTED_ON" and len(prev_tier) > 1:
                    alt_t = prev_tier[(i + 1) % len(prev_tier)]
                    add_e(cid, alt_t, "CALLS_API", {"dependency_weight": 0.35})
        roots = [tiers[1][0]]

    elif topology_kind == "cyclic":
        # Layered graph + deterministic 3-node feedback cycles in every block of 10 nodes
        for i in range(num_components):
            nodes.append(_fast_node(f"c-{i:06d}", "postgresql" if i == 0 else "backend"))
        for i in range(1, num_components):
            add_e(f"c-{i:06d}", f"c-{i - 1:06d}", "CALLS_API", {"dependency_weight": 0.7})
            if i % 5 == 0 and i >= 3:
                # Feedback edge creating a cycle of length 3
                add_e(f"c-{i - 2:06d}", f"c-{i:06d}", "CALLS_API", {"dependency_weight": 0.45})
        roots = ["c-000000"]

    elif topology_kind == "clustered_redundant":
        # Triplet clusters with 2-of-3 K_OF_N groups + primary/standby FAILOVER_TO pairs
        n_groups = max(2, num_components // 5)
        used = 0
        first_primary: str | None = None
        for g in range(n_groups):
            if used + 5 > num_components:
                break
            p_id = f"g{g:05d}-prim"
            s_id = f"g{g:05d}-stby"
            w1 = f"g{g:05d}-w1"
            w2 = f"g{g:05d}-w2"
            app = f"g{g:05d}-app"
            if first_primary is None:
                first_primary = p_id
            nodes.extend(
                [
                    _fast_node(p_id, "postgresql", {"failure_domain": f"az-a-{g}"}),
                    _fast_node(s_id, "postgresql", {"failure_domain": f"az-b-{g}"}),
                    _fast_node(w1, "backend"),
                    _fast_node(w2, "backend"),
                    _fast_node(app, "business_service"),
                ]
            )
            add_e(p_id, s_id, "FAILOVER_TO", {"failover_mode": "automatic", "fencing_enabled": True})
            add_e(w1, p_id, "READS_WRITES", {"dependency_weight": 0.8})
            add_e(w2, p_id, "READS_WRITES", {"dependency_weight": 0.8})
            add_e(app, w1, "REQUIRES", {"dependency_group": f"pool-{g}", "dependency_operator": "OR"})
            add_e(app, w2, "REQUIRES", {"dependency_group": f"pool-{g}", "dependency_operator": "OR"})
            if g > 0:
                add_e(f"g{g:05d}-app", f"g{g - 1:05d}-app", "CALLS_API", {"dependency_weight": 0.4})
            used += 5
        while used < num_components:
            nid = f"extra-{used:06d}"
            nodes.append(_fast_node(nid, "backend"))
            if first_primary:
                add_e(nid, first_primary, "CALLS_API", {"dependency_weight": 0.5})
            used += 1
        roots = [first_primary or nodes[0].id]
    else:
        raise ValueError(f"Unknown topology_kind: {topology_kind}")

    model = Model.model_construct(schema_version="0.1", components=nodes, relationships=edges)
    return model, roots


def benchmark_scenario(
    *,
    num_components: int,
    topology_kind: str,
    seed: int = 42,
    include_full_assembly: bool = True,
) -> list[dict[str, Any]]:
    model, roots = generate_benchmark_model(
        num_components=num_components,
        topology_kind=topology_kind,
        seed=seed,
    )
    mode_def = get_failure_mode("crash_outage")
    mode_info = mode_def.to_legacy_meta()

    # 1. Measure shared immutable topology preparation ONCE (unbiased wall-clock, isolated from DB)
    gc.collect()
    t_prep0 = time.perf_counter()
    topology = build_shared_topology(model, BENCH_TYPES, compute_digest=(num_components <= 20_000))
    prep_ms = (time.perf_counter() - t_prep0) * 1000.0

    # Dedicated peak-memory probe for topology prep (kept separate from wall-clock timing)
    gc.collect()
    tracemalloc.start()
    _topo_mem = build_shared_topology(model, BENCH_TYPES, compute_digest=False)
    _, prep_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    del _topo_mem

    rows: list[dict[str, Any]] = []
    model_ids = ("deterministic_bfs", "weighted_cascade", "linear_threshold")

    for mid in model_ids:
        params_in = FailurePropagationParamsInput(
            max_iterations=100,
            aggregation_method="maximum",
            failure_threshold=0.85 if mid == "weighted_cascade" else 0.60,
            degradation_threshold=0.20,
            min_degradation_threshold=0.05,
        )
        resolved = resolve_propagation_params(mid, params_in)
        ctx = build_run_context(
            topology,
            direct_failure_ids=tuple(roots),
            failure_mode_def=mode_def,
            ha_works=True,
            failover_works=True,
            replication_works=True,
            degraded_impact_pct=35,
            params=resolved,
        )
        strategy = DEFAULT_FAILURE_PROPAGATION_REGISTRY.get(mid)

        # Unbiased wall-clock timing pass (no tracemalloc distortion)
        gc.collect()
        t0 = time.perf_counter()
        strat_out = strategy.propagate(topology, ctx)
        prop_ms = (time.perf_counter() - t0) * 1000.0

        ser_ms = 0.0
        ser_bytes = 0
        total_ms = prep_ms + prop_ms

        if include_full_assembly:
            req = FailureSimulationRequest.model_construct(
                model=model,
                failed_component_ids=roots,
                failure_mode="crash_outage",
                duration_hours=4.0,
                ha_works=True,
                failover_works=True,
                replication_works=True,
                degraded_impact_pct=35,
                cost_model="ponemon_ibm",
                propagation_model=mid,
                propagation_params=params_in,
                dependency_groups=[],
                source_degradation=None,
                compatibility_mode="standard",
            )
            t_asm0 = time.perf_counter()
            assembled = _assemble_failure_result(
                model=model,
                topology=topology,
                req=req,
                strat_out=strat_out,
                ha_works=True,
                failover_works=True,
                replication_works=True,
                mode_info=mode_info,
            )
            asm_ms = (time.perf_counter() - t_asm0) * 1000.0
            total_ms = prep_ms + prop_ms + asm_ms

            t_ser0 = time.perf_counter()
            raw_json = json.dumps(assembled, allow_nan=False, separators=(",", ":"))
            ser_ms = (time.perf_counter() - t_ser0) * 1000.0
            ser_bytes = len(raw_json.encode("utf-8"))
            del assembled, raw_json
        else:
            t_ser0 = time.perf_counter()
            summary_payload = {
                "model": mid,
                "convergence": strat_out.convergence.to_dict(),
                "counts": {
                    st: sum(1 for v in strat_out.state.values() if v == st)
                    for st in ("failed_direct", "failed_cascade", "degraded", "protected_failover", "healthy", "indeterminate")
                },
            }
            raw_json = json.dumps(summary_payload, allow_nan=False, separators=(",", ":"))
            ser_ms = (time.perf_counter() - t_ser0) * 1000.0
            ser_bytes = len(raw_json.encode("utf-8"))
            del raw_json

        # Dedicated peak-memory pass for pure propagation kernel
        gc.collect()
        tracemalloc.start()
        _mem_out = strategy.propagate(topology, ctx)
        _, run_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        del _mem_out

        row = {
            "topology": topology_kind,
            "components": num_components,
            "relationships": len(model.relationships),
            "propagation_model": mid,
            "prep_time_ms": round(prep_ms, 3),
            "propagation_time_ms": round(prop_ms, 3),
            "total_sim_time_ms": round(total_ms, 3),
            "serialization_time_ms": round(ser_ms, 3),
            "serialized_bytes": ser_bytes,
            "prep_peak_memory_mb": round(prep_peak_bytes / (1024 * 1024), 3),
            "run_peak_memory_mb": round(run_peak_bytes / (1024 * 1024), 3),
            "iterations": strat_out.convergence.iterations_executed,
            "converged": strat_out.convergence.converged,
            "termination_status": strat_out.convergence.termination_status,
            "evaluated_edges": strat_out.evaluated_edges_count,
            "failed_direct": sum(1 for v in strat_out.state.values() if v == "failed_direct"),
            "failed_cascade": sum(1 for v in strat_out.state.values() if v == "failed_cascade"),
            "degraded": sum(1 for v in strat_out.state.values() if v == "degraded"),
            "protected": sum(1 for v in strat_out.state.values() if v == "protected_failover"),
            "full_assembly_measured": include_full_assembly,
        }
        print(
            f"[done] {topology_kind:<20} n={num_components:>7} e={len(model.relationships):>7} "
            f"model={mid:<18} prep={row['prep_time_ms']:>8.2f}ms prop={row['propagation_time_ms']:>8.2f}ms "
            f"total={row['total_sim_time_ms']:>9.2f}ms ser={row['serialization_time_ms']:>7.2f}ms "
            f"peak={row['run_peak_memory_mb']:>6.2f}MB iter={row['iterations']}",
            flush=True,
        )
        rows.append(row)
    return rows


def _write_json_report(raw_path: str, payload: dict[str, Any]) -> Path:
    """Write benchmark JSON strictly within the repository root (CodeQL path-injection safe)."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("--json-out must be a non-empty valid file path.")
    repo_root = os.path.normpath(os.path.realpath(str(_BACKEND_ROOT.parent)))
    repo_prefix = repo_root if repo_root.endswith(os.sep) else repo_root + os.sep
    cwd = os.path.normpath(os.path.realpath(os.getcwd()))
    target_path = os.path.normpath(os.path.realpath(os.path.join(cwd, raw_path)))
    if not target_path.startswith(repo_prefix):
        raise ValueError(f"--json-out must resolve inside the repository root ({repo_root}).")
    if target_path == repo_root:
        raise ValueError("--json-out must point to a file path, not a directory.")
    parent_dir = os.path.normpath(os.path.dirname(target_path))
    if parent_dir != repo_root:
        if not parent_dir.startswith(repo_prefix):
            raise ValueError(f"--json-out parent directory must stay within {repo_root}.")
        os.makedirs(parent_dir, exist_ok=True)
    with open(target_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return Path(target_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark InfraTwin Failure Propagation Models.")
    parser.add_argument("--include-100k", action="store_true", help="Also run 100,000-component sparse/hierarchical stress suite.")
    parser.add_argument("--json-out", type=str, default=None, help="Path inside repository to save JSON benchmark report.")
    args = parser.parse_args()

    all_topologies = ("sparse", "dense", "hierarchical", "multilayer", "cyclic", "clustered_redundant")
    results: list[dict[str, Any]] = []

    # 100 and 1,000 components across ALL 6 topologies
    for size in (100, 1_000):
        for idx, topo_kind in enumerate(all_topologies):
            rows = benchmark_scenario(
                num_components=size,
                topology_kind=topo_kind,
                seed=100 + size + idx,
                include_full_assembly=True,
            )
            results.extend(rows)

    # 10,000 components across all 6 topologies
    for idx, topo_kind in enumerate(("sparse", "hierarchical", "multilayer", "cyclic", "clustered_redundant", "dense")):
        rows = benchmark_scenario(
            num_components=10_000,
            topology_kind=topo_kind,
            seed=500 + idx,
            include_full_assembly=True,
        )
        results.extend(rows)

    # 100,000 components (topology prep + pure propagation kernel on sparse & hierarchical)
    if args.include_100k:
        for idx, topo_kind in enumerate(("sparse", "hierarchical")):
            rows = benchmark_scenario(
                num_components=100_000,
                topology_kind=topo_kind,
                seed=900 + idx,
                include_full_assembly=False,
            )
            results.extend(rows)

    env_meta = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }

    print(
        f"{'Topology':<20} {'Nodes':>7} {'Edges':>7} {'Model':<18} "
        f"{'Prep(ms)':>9} {'Prop(ms)':>9} {'Total(ms)':>10} {'Ser(ms)':>8} "
        f"{'PeakMB':>7} {'Iter':>4} {'EvalE':>7}"
    )
    for r in results:
        print(
            f"{r['topology']:<20} {r['components']:>7} {r['relationships']:>7} {r['propagation_model']:<18} "
            f"{r['prep_time_ms']:>9.2f} {r['propagation_time_ms']:>9.2f} {r['total_sim_time_ms']:>10.2f} "
            f"{r['serialization_time_ms']:>8.2f} {r['run_peak_memory_mb']:>7.2f} "
            f"{r['iterations']:>4} {r['evaluated_edges']:>7}"
        )

    payload = {
        "environment": env_meta,
        "benchmark_count": len(results),
        "results": results,
    }
    if args.json_out:
        out_path = _write_json_report(args.json_out, payload)
        print(f"\nSaved real benchmark report to {out_path}")


if __name__ == "__main__":
    main()
