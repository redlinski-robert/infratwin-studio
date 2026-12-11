"""Reproducible V2 Performance Benchmark Suite (Section 24).

Separately measures:
1. Full Simulation Compute (Experiment A Adaptive Actors + Experiment B Topology Sculpting)
2. Blueprint Evaluation latency (isolated loop)
3. Multi-Population Actor Modeling scaling (100 / 1 000 / 10 000 / 100 000 actors)
4. Heatmap V2 metric synthesis
5. Sculpt Mode V2 live hover preview latency

Outputs JSON + CSV into `docs/experiments/benchmarks/playground-v2-benchmarks.{json,csv}`.
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.domain.sim_engine.playground.engine_v2 import (  # noqa: E402
    build_adaptive_actor_experiment,
    build_interactive_sculpting_experiment,
    run_playground_v2,
)
from app.domain.sim_engine.playground.functions import (  # noqa: E402
    BlueprintEvalContext,
    FunctionDefinition,
    compile_function_definition,
    evaluate_blueprint_plan,
)
from app.domain.sim_engine.playground.timeline import (  # noqa: E402
    SculptV2BrushConfig,
    SculptV2Request,
    preview_sculpt_v2,
)


def main() -> None:
    out_dir = ROOT / "docs" / "experiments" / "benchmarks"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Reference Experiment A (Adaptive Actors) & Experiment B (Interactive Topology Sculpting)
    exp_a = build_adaptive_actor_experiment(seed=42, duration_sec=120)
    res_a = run_playground_v2(exp_a)

    exp_b = build_interactive_sculpting_experiment(seed=42, duration_sec=120)
    res_b = run_playground_v2(exp_b)

    # 2. Isolated Blueprint Evaluation microbenchmark (500 ticks)
    bp = exp_a.blueprints[0]
    fn_map = {f.id: f for f in exp_a.custom_functions}
    curve_map = {c.id: c for c in exp_a.curves}
    noise_map = {n.id: n for n in exp_a.noise_library}
    bp_plan = compile_function_definition(
        FunctionDefinition(id=bp.id, name=bp.name, version=bp.version, kind="blueprint", blueprint_spec=bp),
        custom_functions=fn_map,
    )
    bp_samples: list[float] = []
    mem: dict = {}
    for i in range(500):
        t0 = time.perf_counter()
        evaluate_blueprint_plan(
            bp_plan,
            BlueprintEvalContext(time_sec=float(i % 120), actor_vars={"persistence": 0.84, "frustration": 0.2}),
            state_memory=mem,
            noise_library=noise_map,
            curve_library=curve_map,
            custom_functions=fn_map,
        )
        bp_samples.append((time.perf_counter() - t0) * 1000.0)

    # 3. Isolated Sculpt V2 Live Hover Preview microbenchmark (200 hover frames)
    sculpt_req = SculptV2Request(
        anchor_component_id="app_1",
        brush=SculptV2BrushConfig(tool="degrade", target_property="capacity_rps", operation_mode="multiply", magnitude=0.6),
    )
    sculpt_samples: list[float] = []
    for _ in range(200):
        t0 = time.perf_counter()
        preview_sculpt_v2(exp_a.model, sculpt_req)
        sculpt_samples.append((time.perf_counter() - t0) * 1000.0)

    # 4. Multi-Population Cohort Scaling (100 / 1 000 / 10 000 / 100 000 total actors)
    scaling_rows: list[dict] = []
    for total_pop in (100, 1_000, 10_000, 100_000):
        scaled_pops = (
            exp_a.populations[0].model_copy(update={"population_size": int(total_pop * 0.6), "base_request_rate_rps": total_pop * 0.055}),
            exp_a.populations[1].model_copy(update={"population_size": int(total_pop * 0.2), "base_request_rate_rps": total_pop * 0.028}),
            exp_a.populations[2].model_copy(update={"population_size": int(total_pop * 0.2), "base_request_rate_rps": total_pop * 0.032}),
        )
        sc = exp_a.model_copy(update={"populations": scaled_pops})
        wall_runs: list[float] = []
        last_res = None
        for _ in range(3):
            t0 = time.perf_counter()
            last_res = run_playground_v2(sc)
            wall_runs.append((time.perf_counter() - t0) * 1000.0)
        tracemalloc.start()
        run_playground_v2(sc)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert last_res is not None
        scaling_rows.append(
            {
                "total_actors": total_pop,
                "median_wall_ms": round(statistics.median(wall_runs), 3),
                "compile_ms": last_res.performance.compile_ms,
                "blueprint_eval_ms": last_res.performance.blueprint_eval_ms,
                "actor_model_ms": last_res.performance.actor_model_ms,
                "topology_queue_ms": last_res.performance.topology_queue_ms,
                "heatmap_metrics_ms": last_res.performance.heatmap_metrics_ms,
                "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
                "total_original": last_res.summary.total_original_requests,
                "total_retries": last_res.summary.total_retry_requests,
                "total_switches": last_res.summary.total_target_switches,
                "conservation_ok": last_res.summary.request_conservation_ok and last_res.summary.attempt_conservation_ok,
            }
        )

    payload = {
        "experiment_a": {
            "summary": res_a.summary.model_dump(mode="json"),
            "performance": res_a.performance.model_dump(mode="json"),
        },
        "experiment_b": {
            "summary": res_b.summary.model_dump(mode="json"),
            "performance": res_b.performance.model_dump(mode="json"),
        },
        "microbenchmarks_ms": {
            "blueprint_eval_median_ms": round(statistics.median(bp_samples), 4),
            "blueprint_eval_p95_ms": round(sorted(bp_samples)[int(0.95 * len(bp_samples))], 4),
            "sculpt_preview_median_ms": round(statistics.median(sculpt_samples), 4),
            "sculpt_preview_p95_ms": round(sorted(sculpt_samples)[int(0.95 * len(sculpt_samples))], 4),
        },
        "multi_population_scaling": scaling_rows,
    }
    (out_dir / "playground-v2-benchmarks.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    with (out_dir / "playground-v2-benchmarks.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(scaling_rows[0].keys()))
        w.writeheader()
        w.writerows(scaling_rows)

    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
