"""Synthetic scale, density, lazy-criteria, and exhaustive-oracle benchmarks for Multi-Criteria Attack Path Analysis.

Usage:
    python scripts/benchmark_attack_paths.py
    python scripts/benchmark_attack_paths.py --json-out results/benchmark.json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace
from typing import Any

# Ensure backend root is importable when invoked as `python scripts/benchmark_attack_paths.py`
_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.domain.schemas import Edge, Model, Node  # noqa: E402
from app.domain.sim_engine.attack_paths import (  # noqa: E402
    CandidateSearchOptions,
    analyze_attack_paths,
    build_attack_adjacency,
)
from app.domain.sim_engine.ranking import CustomWeightConfig  # noqa: E402


def _ctype(key: str, category: str) -> Any:
    return SimpleNamespace(
        key=key,
        version=1,
        category=category,
        presentation_scope="main_graph",
        resource_role="consumer" if category != "Database" else "provider",
    )


TYPES_MAP: dict[tuple[str, int], Any] = {
    ("nginx", 1): _ctype("nginx", "Network"),
    ("fastapi", 1): _ctype("fastapi", "Application"),
    ("postgresql", 1): _ctype("postgresql", "Database"),
    ("business_service", 1): _ctype("business_service", "Business"),
    ("wazuh", 1): _ctype("wazuh", "Observability"),
}


def build_synthetic_topology(
    *,
    num_components: int,
    density: str = "medium",
    num_entries: int | None = None,
    seed: int = 42,
) -> tuple[Model, dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Generate a deterministic layered enterprise topology with configurable size, density, and entry count.

    Uses Model.model_construct for N > 2000 so engine scalability can be benchmarked beyond the REST schema cap (2000).
    """
    rng = random.Random(seed)  # noqa: S311 - deterministic synthetic benchmark generator
    density_mult = {"sparse": 1.6, "medium": 2.8, "dense": 5.0}[density]

    n_entries = num_entries if num_entries is not None else max(2, min(20, max(2, num_components // 40)))
    n_entries = min(n_entries, max(1, num_components // 5))
    n_biz = max(1, num_components // 20)
    n_obs = max(1, num_components // 50)
    n_db = max(2, num_components // 10)
    remaining = max(2, num_components - n_entries - n_biz - n_obs - n_db)
    n_tier1 = max(1, remaining // 2)
    n_tier2 = max(1, remaining - n_tier1)

    nodes: list[Node] = []
    findings: dict[str, list[dict[str, Any]]] = {}
    misconfigs: list[dict[str, Any]] = []

    entry_ids: list[str] = []
    tier1_ids: list[str] = []
    tier2_ids: list[str] = []
    db_ids: list[str] = []
    biz_ids: list[str] = []
    obs_ids: list[str] = []

    def _add_node(nid: str, name: str, tkey: str, props: dict[str, Any], inh: float, res: float) -> None:
        nodes.append(Node(id=nid, name=name, type_key=tkey, properties=props))
        findings[nid] = [
            {
                "code": f"TH-{nid}",
                "status": "confirmed",
                "inherent_risk_score": inh,
                "residual_risk_score": res,
            }
        ]

    for i in range(n_entries):
        nid = f"entry-{i:04d}"
        entry_ids.append(nid)
        _add_node(
            nid,
            f"Gateway-{i}",
            "nginx",
            {
                "exposed_public": True,
                "network_zone": "public_dmz",
                "tls_enabled": (i % 3 == 0),
                "auth_required": False,
                "mttr_hours": round(rng.uniform(1.0, 4.0), 1),
                "downtime_cost_per_hour_pln": round(rng.uniform(4000, 15000), 0),
                "replacement_cost_pln": round(rng.uniform(8000, 25000), 0),
            },
            inh=round(rng.uniform(12.0, 20.0), 1),
            res=round(rng.uniform(8.0, 18.0), 1),
        )
        misconfigs.append(
            {
                "component_id": nid,
                "code": "MISCONF-NO-AUTH",
                "severity": "HIGH",
                "exploit_class": "auth_bypass",
                "impact_types": ["auth_bypass", "unauthorized_access"],
            }
        )

    for i in range(n_tier1):
        nid = f"app1-{i:05d}"
        tier1_ids.append(nid)
        _add_node(
            nid,
            f"EdgeAPI-{i}",
            "fastapi",
            {
                "network_zone": "app_tier",
                "tls_enabled": (i % 2 == 0),
                "auth_required": (i % 4 == 0),
                "mttr_hours": round(rng.uniform(1.5, 6.0), 1),
                "downtime_cost_per_hour_pln": round(rng.uniform(5000, 25000), 0),
                "replacement_cost_pln": round(rng.uniform(15000, 45000), 0),
            },
            inh=round(rng.uniform(6.0, 18.0), 1),
            res=round(rng.uniform(4.0, 16.0), 1),
        )

    for i in range(n_tier2):
        nid = f"app2-{i:05d}"
        tier2_ids.append(nid)
        _add_node(
            nid,
            f"CoreSvc-{i}",
            "fastapi",
            {
                "network_zone": "core_internal",
                "tls_enabled": (i % 3 == 0),
                "auth_required": (i % 5 == 0),
                "mttr_hours": round(rng.uniform(2.0, 10.0), 1),
                "downtime_cost_per_hour_pln": round(rng.uniform(10000, 45000), 0),
                "replacement_cost_pln": round(rng.uniform(30000, 90000), 0),
            },
            inh=round(rng.uniform(10.0, 22.0), 1),
            res=round(rng.uniform(6.0, 20.0), 1),
        )

    for i in range(n_db):
        nid = f"db-{i:05d}"
        db_ids.append(nid)
        is_pii = (i % 3 == 0)
        _add_node(
            nid,
            f"DataStore-{i}",
            "postgresql",
            {
                "network_zone": "data_restricted",
                "data_classification": "pii_rodo" if is_pii else "internal",
                "regulatory_regime": "rodo_gdpr" if is_pii else "none",
                "annual_revenue_pln": 40_000_000.0 if is_pii else 5_000_000.0,
                "records_count": int(rng.uniform(20_000, 250_000)) if is_pii else int(rng.uniform(500, 8_000)),
                "encryption_at_rest": (i % 4 == 0),
                "tls_enabled": False,
                "auth_required": False,
                "mttr_hours": round(rng.uniform(4.0, 18.0), 1),
                "downtime_cost_per_hour_pln": round(rng.uniform(15000, 50000), 0),
                "replacement_cost_pln": round(rng.uniform(50000, 220000), 0),
                "incident_response_cost_pln": round(rng.uniform(15000, 60000), 0),
            },
            inh=round(rng.uniform(14.0, 25.0), 1),
            res=round(rng.uniform(10.0, 24.0), 1),
        )

    for i in range(n_biz):
        nid = f"biz-{i:04d}"
        biz_ids.append(nid)
        nodes.append(
            Node(
                id=nid,
                name=f"BusinessService-{i}",
                type_key="business_service",
                properties={
                    "downtime_cost_per_hour_pln": round(rng.uniform(25000, 120000), 0),
                    "annual_revenue_pln": round(rng.uniform(10_000_000, 80_000_000), 0),
                },
            )
        )

    for i in range(n_obs):
        nid = f"siem-{i:04d}"
        obs_ids.append(nid)
        nodes.append(Node(id=nid, name=f"SIEM-{i}", type_key="wazuh", properties={"network_zone": "management"}))

    edges: list[Edge] = []
    edge_idx = 0

    def _add_edge(src: str, tgt: str, tkey: str, props: dict[str, Any] | None = None) -> None:
        nonlocal edge_idx
        edge_idx += 1
        edges.append(Edge(id=f"e-{edge_idx:06d}", source=src, target=tgt, type_key=tkey, properties=props or {}))

    # Backbone forward connectivity across layers so every entry has viable paths
    fanout = max(1, int(round(density_mult)))
    for i, eid in enumerate(entry_ids):
        for k in range(min(len(tier1_ids), max(2, fanout))):
            tgt = tier1_ids[(i * fanout + k) % len(tier1_ids)]
            _add_edge(eid, tgt, "CALLS_API" if k % 2 == 0 else "ROUTES_TO", {"auth_mechanism": "none"})
        # Add an occasional parallel edge to stress edge-aware deduplication
        if i % 3 == 0:
            _add_edge(eid, tier1_ids[i % len(tier1_ids)], "ROUTES_TO", {"auth_mechanism": "none"})

    for i, a1 in enumerate(tier1_ids):
        for k in range(min(len(tier2_ids), max(1, fanout))):
            tgt = tier2_ids[(i + k * 7) % len(tier2_ids)]
            _add_edge(a1, tgt, "CALLS_API", {"auth_mechanism": "none"})
        # Occasional short-hop direct DB edge
        if i % 5 == 0:
            _add_edge(a1, db_ids[i % len(db_ids)], "READS_FROM", {"auth_mechanism": "none", "access_scope": "read_only"})

    for i, a2 in enumerate(tier2_ids):
        for k in range(min(len(db_ids), max(1, min(3, fanout)))):
            tgt = db_ids[(i + k * 3) % len(db_ids)]
            _add_edge(a2, tgt, "READS_WRITES", {"auth_mechanism": "none", "encryption_in_transit": "none"})
        # Occasional lateral peer cycle within tier2 (tests cycle protection)
        if len(tier2_ids) > 2 and i % 4 == 0:
            peer = tier2_ids[(i + 1) % len(tier2_ids)]
            _add_edge(a2, peer, "CALLS_API", {"auth_mechanism": "none", "failure_impact": "none"})

    # Business dependencies on tier2 hubs
    for i, bid in enumerate(biz_ids):
        hub = tier2_ids[(i * 5) % len(tier2_ids)]
        _add_edge(bid, hub, "REQUIRES", {})

    # Non-propagating monitoring edges
    for i, eid in enumerate(entry_ids):
        _add_edge(eid, obs_ids[i % len(obs_ids)], "MONITORED_BY", {})

    # Extra random cross-edges to hit target density
    target_edges = int(num_components * density_mult)
    pool_src = tier1_ids + tier2_ids
    pool_tgt = tier1_ids + tier2_ids + db_ids
    while len(edges) < target_edges and pool_src and pool_tgt:
        s = rng.choice(pool_src)
        t = rng.choice(pool_tgt)
        if s != t:
            ekey = "READS_WRITES" if t.startswith("db-") else "CALLS_API"
            _add_edge(s, t, ekey, {"auth_mechanism": "none", "failure_impact": "none"})

    if len(nodes) <= 2000:
        model = Model(schema_version="0.1", components=nodes, relationships=edges)
    else:
        model = Model.model_construct(schema_version="0.1", components=nodes, relationships=edges)

    vuln_scan = {"components": [], "misconfigurations": misconfigs}
    return model, findings, vuln_scan


def run_single_benchmark(
    *,
    label: str,
    model: Model,
    findings: dict[str, list[dict[str, Any]]],
    vuln_scan: dict[str, Any],
    criteria: list[str],
    custom_weights: CustomWeightConfig | None = None,
    options: CandidateSearchOptions | None = None,
) -> dict[str, Any]:
    opts = options or CandidateSearchOptions(
        max_depth=5,
        max_expansions=2000,
        max_candidates=250,
        max_slack_hops=1,
        max_visits_per_node=8,
    )
    tracemalloc.start()
    t0 = time.perf_counter()
    res = analyze_attack_paths(
        model=model,
        types=TYPES_MAP,
        criteria=criteria,
        top_k=5,
        search_options=opts,
        custom_weights=custom_weights,
        has_threat_assessment=True,
        findings_by_comp=findings,
        vuln_scan=vuln_scan,
        include_structural_attack_hops=False,
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    _cur_bytes, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    m = res.metadata
    return {
        "label": label,
        "components": len(model.components),
        "relationships": len(model.relationships),
        "entries": m.entry_count,
        "targets": m.target_count,
        "criteria_count": len(criteria),
        "expansions": m.expansions,
        "candidates": m.candidate_count,
        "evaluated": m.evaluated_count,
        "search_complete": m.search_complete,
        "termination_reason": m.termination_reason,
        "candidate_gen_ms": round(m.candidate_generation_ms, 2),
        "eval_ms": round(m.evaluation_ms, 2),
        "ranking_ms": round(m.ranking_ms, 2),
        "total_ms": wall_ms,
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 2),
    }


def _exhaustive_simple_paths(
    adj: dict[str, list[tuple[str, str, str, dict[str, Any]]]],
    entries: list[str],
    targets: set[str],
    max_depth: int,
) -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    found: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()

    def dfs(cur: str, npath: tuple[str, ...], epath: tuple[str, ...]) -> None:
        if cur in targets and len(npath) > 1:
            found.add((npath, epath))
        if len(epath) >= max_depth:
            return
        for tgt, eid, _rtype, _props in adj.get(cur, ()):
            if tgt in npath:
                continue
            dfs(tgt, (*npath, tgt), (*epath, eid))

    for e in entries:
        dfs(e, (e,), ())
    return sorted(found)


def run_small_graph_oracle_comparison() -> list[dict[str, Any]]:
    """Compare bounded search against exhaustive simple-path enumeration on 4 small synthetic graphs."""
    rows: list[dict[str, Any]] = []
    criteria = ["shortest_path", "residual_risk", "blast_radius", "worst_case_financial_loss"]

    for idx, (n_comp, density, seed) in enumerate(
        [(16, "sparse", 101), (18, "medium", 102), (22, "sparse", 103), (24, "medium", 104)],
        start=1,
    ):
        model, findings, vuln_scan = build_synthetic_topology(
            num_components=n_comp,
            density=density,
            num_entries=2,
            seed=seed,
        )
        # Keep only lateral-propagating edges for exact DFS oracle
        adj, _nt, _pm = build_attack_adjacency(model, TYPES_MAP, include_structural_attack_hops=False)
        filtered_adj: dict[str, list[tuple[str, str, str, dict[str, Any]]]] = {
            src: [e for e in edges if e[2] != "MONITORED_BY"]
            for src, edges in adj.items()
        }
        entries = [c.id for c in model.components if (c.properties or {}).get("exposed_public") is True]
        targets = {c.id for c in model.components if c.type_key == "postgresql"}

        exhaustive_sigs = set(_exhaustive_simple_paths(filtered_adj, entries, targets, max_depth=4))

        # Full oracle ranking (maximum engine bounds up to max_depth=4)
        oracle_res = analyze_attack_paths(
            model=model,
            types=TYPES_MAP,
            criteria=criteria,
            top_k=5,
            search_options=CandidateSearchOptions(
                max_depth=4,
                max_expansions=50_000,
                max_candidates=2_000,
                max_slack_hops=4,
                max_visits_per_node=64,
            ),
            has_threat_assessment=True,
            findings_by_comp=findings,
            vuln_scan=vuln_scan,
            include_structural_attack_hops=False,
        )

        # Default bounded search (production budget)
        bounded_res = analyze_attack_paths(
            model=model,
            types=TYPES_MAP,
            criteria=criteria,
            top_k=5,
            search_options=CandidateSearchOptions(
                max_depth=4,
                max_expansions=2000,
                max_candidates=250,
                max_slack_hops=1,
                max_visits_per_node=8,
            ),
            has_threat_assessment=True,
            findings_by_comp=findings,
            vuln_scan=vuln_scan,
            include_structural_attack_hops=False,
        )

        oracle_count = len(exhaustive_sigs)
        bounded_count = bounded_res.metadata.candidate_count
        recall_pct = round((bounded_count / oracle_count) * 100.0, 1) if oracle_count else 100.0

        top1_matches = 0
        top5_overlap_sum = 0.0
        for cid in criteria:
            o_ids = [item.path_id for item in oracle_res.rankings[cid].items]
            b_ids = [item.path_id for item in bounded_res.rankings[cid].items]
            if o_ids and b_ids and o_ids[0] == b_ids[0]:
                top1_matches += 1
            denom = max(1, len(o_ids))
            top5_overlap_sum += len(set(o_ids) & set(b_ids)) / denom

        rows.append(
            {
                "graph": f"small-{idx} ({n_comp}n, {density})",
                "exhaustive_paths": oracle_count,
                "oracle_engine_paths": oracle_res.metadata.candidate_count,
                "bounded_candidates": bounded_count,
                "candidate_recall_pct": recall_pct,
                "bounded_complete": bounded_res.metadata.search_complete,
                "top1_match_rate": f"{top1_matches}/{len(criteria)}",
                "top5_mean_overlap_pct": round((top5_overlap_sum / len(criteria)) * 100.0, 1),
            }
        )
    return rows


def _write_json_report(raw_path: str, payload: dict[str, Any]) -> Path:
    """Write benchmark JSON report strictly within the current working directory."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("--json-out must be a non-empty valid file path.")
    base_dir = os.path.normpath(os.path.realpath(os.getcwd()))
    base_prefix = base_dir if base_dir.endswith(os.sep) else base_dir + os.sep
    target_path = os.path.normpath(os.path.realpath(os.path.join(base_dir, raw_path)))
    if not target_path.startswith(base_prefix):
        raise ValueError(f"--json-out must resolve inside the working directory ({base_dir}).")
    if target_path == base_dir:
        raise ValueError("--json-out must point to a file path, not the working directory.")
    parent_dir = os.path.normpath(os.path.dirname(target_path))
    if parent_dir != base_dir:
        if not parent_dir.startswith(base_prefix):
            raise ValueError(f"--json-out parent directory must stay within {base_dir}.")
        os.makedirs(parent_dir, exist_ok=True)
    with open(target_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return Path(target_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Multi-Criteria Attack Path Analysis.")
    parser.add_argument(
        "--json-out",
        type=str,
        default=None,
        help="Optional path (within the working directory) to save raw JSON results.",
    )
    args = parser.parse_args()

    default_criteria = [
        "residual_risk",
        "shortest_path",
        "modelled_success_score",
        "blast_radius",
        "worst_case_financial_loss",
    ]
    full_criteria = [
        "shortest_path",
        "path_complexity",
        "residual_risk",
        "inherent_risk",
        "average_path_risk",
        "maximum_path_risk",
        "modelled_success_score",
        "misconfiguration_exposure",
        "control_coverage_gap",
        "blast_radius",
        "availability_impact",
        "confidentiality_impact",
        "integrity_impact",
        "data_exposure",
        "business_impact",
        "recovery_time",
        "worst_case_financial_loss",
        "recovery_cost",
        "downtime_cost",
        "overall_risk",
    ]
    custom_w = CustomWeightConfig(
        name="Benchmark Composite",
        weights={
            "residual_risk": 0.30,
            "business_impact": 0.25,
            "availability_impact": 0.20,
            "worst_case_financial_loss": 0.15,
            "recovery_time": 0.10,
        },
    )

    # Suite A: Scale x Density (100, 1000, 5000, 10000 components)
    scale_rows: list[dict[str, Any]] = []
    scale_configs = [
        (100, "sparse", 11),
        (100, "medium", 12),
        (100, "dense", 13),
        (1000, "sparse", 21),
        (1000, "medium", 22),
        (1000, "dense", 23),
        (5000, "sparse", 31),
        (5000, "medium", 32),
        (10000, "sparse", 41),
        (10000, "medium", 42),
    ]
    for n_comp, density, seed in scale_configs:
        model, findings, vuln_scan = build_synthetic_topology(num_components=n_comp, density=density, seed=seed)
        row = run_single_benchmark(
            label=f"{n_comp}n / {density}",
            model=model,
            findings=findings,
            vuln_scan=vuln_scan,
            criteria=default_criteria,
        )
        scale_rows.append(row)

    # Suite B: Entry Point Count Impact (1000 components, medium density)
    entry_rows: list[dict[str, Any]] = []
    for n_entries in (1, 5, 20, 50):
        model, findings, vuln_scan = build_synthetic_topology(
            num_components=1000,
            density="medium",
            num_entries=n_entries,
            seed=50 + n_entries,
        )
        entry_rows.append(
            run_single_benchmark(
                label=f"1000n / {n_entries} entries",
                model=model,
                findings=findings,
                vuln_scan=vuln_scan,
                criteria=default_criteria,
            )
        )

    # Suite C: Selected Criteria Count Impact (lazy evaluation on 1000-node medium model)
    m1k, f1k, v1k = build_synthetic_topology(num_components=1000, density="medium", seed=99)
    criteria_rows: list[dict[str, Any]] = [
        run_single_benchmark(
            label="1 criterion (shortest_path)",
            model=m1k,
            findings=f1k,
            vuln_scan=v1k,
            criteria=["shortest_path"],
        ),
        run_single_benchmark(
            label="3 light criteria (topo+risk)",
            model=m1k,
            findings=f1k,
            vuln_scan=v1k,
            criteria=["shortest_path", "path_complexity", "residual_risk"],
        ),
        run_single_benchmark(
            label="5 default criteria",
            model=m1k,
            findings=f1k,
            vuln_scan=v1k,
            criteria=default_criteria,
        ),
        run_single_benchmark(
            label="21 criteria (+custom weights)",
            model=m1k,
            findings=f1k,
            vuln_scan=v1k,
            criteria=full_criteria,
            custom_weights=custom_w,
        ),
    ]

    # Suite D: Exhaustive Oracle Quality Verification on Small Graphs
    oracle_rows = run_small_graph_oracle_comparison()

    payload = {
        "scale_density": scale_rows,
        "entry_count_impact": entry_rows,
        "criteria_count_impact": criteria_rows,
        "small_graph_oracle": oracle_rows,
    }

    print("\n=== SUITE A: Scale x Density (5 default criteria, max_expansions=2000, max_candidates=250) ===")
    print(
        f"{'Scenario':<18} {'Nodes':>6} {'Edges':>6} {'Ent':>4} {'Exp':>5} {'Cand':>5} "
        f"{'Search(ms)':>10} {'Eval(ms)':>9} {'Rank(ms)':>9} {'Total(ms)':>10} {'PeakMB':>7} {'Status'}"
    )
    for r in scale_rows:
        print(
            f"{r['label']:<18} {r['components']:>6} {r['relationships']:>6} {r['entries']:>4} "
            f"{r['expansions']:>5} {r['candidates']:>5} {r['candidate_gen_ms']:>10.2f} "
            f"{r['eval_ms']:>9.2f} {r['ranking_ms']:>9.2f} {r['total_ms']:>10.2f} "
            f"{r['peak_memory_mb']:>7.2f} {r['termination_reason']}"
        )

    print("\n=== SUITE B: Entry Count Impact (1000 nodes, medium density) ===")
    for r in entry_rows:
        print(
            f"{r['label']:<22} edges={r['relationships']} exp={r['expansions']} cand={r['candidates']} "
            f"search={r['candidate_gen_ms']:.2f}ms eval={r['eval_ms']:.2f}ms rank={r['ranking_ms']:.2f}ms "
            f"total={r['total_ms']:.2f}ms peak={r['peak_memory_mb']:.2f}MB ({r['termination_reason']})"
        )

    print("\n=== SUITE C: Criteria Count / Lazy Evaluation Impact (1000 nodes, medium density) ===")
    for r in criteria_rows:
        print(
            f"{r['label']:<32} cand={r['candidates']} search={r['candidate_gen_ms']:.2f}ms "
            f"eval={r['eval_ms']:.2f}ms rank={r['ranking_ms']:.2f}ms total={r['total_ms']:.2f}ms "
            f"peak={r['peak_memory_mb']:.2f}MB"
        )

    print("\n=== SUITE D: Small-Graph Quality vs Exhaustive Simple-Path Enumeration (max_depth=4) ===")
    for r in oracle_rows:
        print(
            f"{r['graph']:<24} exhaustive={r['exhaustive_paths']:>4} oracle_eng={r['oracle_engine_paths']:>4} "
            f"bounded={r['bounded_candidates']:>4} recall={r['candidate_recall_pct']:>5.1f}% "
            f"top1={r['top1_match_rate']} top5_overlap={r['top5_mean_overlap_pct']:>5.1f}% complete={r['bounded_complete']}"
        )

    if args.json_out:
        out_path = _write_json_report(args.json_out, payload)
        print(f"\nSaved JSON report to {out_path}")


if __name__ == "__main__":
    main()
