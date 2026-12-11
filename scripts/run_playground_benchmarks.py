"""Reproducible compute scaling & Retry Storm comparison benchmark + SVG chart generator.

Strictly separates simulation compute performance (Python SimulationEngine / CohortActorRuntime)
from rendering/particle performance.
"""
from __future__ import annotations

import csv
import json
import math
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.domain.sim_engine.playground import (  # noqa: E402
    RetryStormParams,
    SimulationGranularity,
    run_retry_storm_experiment,
)

OUT_DIR = REPO_ROOT / "docs" / "experiments" / "benchmarks"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _svg_line_chart(
    *,
    title: str,
    subtitle: str,
    y_label: str,
    series: list[tuple[str, str, list[float]]],
    markers: list[tuple[int, str]],
    x_max: int = 119,
) -> str:
    w, h = 860, 340
    pl, pr, pt, pb = 66, 26, 56, 62
    cw, ch = w - pl - pr, h - pt - pb
    max_y = max(1.0, max((max(vals) if vals else 0.0) for _, _, vals in series))
    # Round max_y nicely
    mag = 10 ** max(0, int(math.floor(math.log10(max_y))))
    max_y = math.ceil(max_y / (mag * 0.5)) * (mag * 0.5)

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" style="background:#0b1017;font-family:Inter,Segoe UI,Arial,sans-serif">',
        f'<text x="{pl}" y="26" fill="#f8fafc" font-size="15" font-weight="700">{_escape(title)}</text>',
        f'<text x="{pl}" y="44" fill="#8ea3bc" font-size="11">{_escape(subtitle)}</text>',
    ]

    # Horizontal grid
    for i in range(5):
        frac = i / 4.0
        y = pt + ch - frac * ch
        val = max_y * frac
        lines.append(f'<line x1="{pl}" y1="{y:.1f}" x2="{pl + cw}" y2="{y:.1f}" stroke="#1e2d44" stroke-width="1"/>')
        lines.append(f'<text x="{pl - 8}" y="{y + 4:.1f}" fill="#8ea3bc" font-size="10" text-anchor="end">{val:.0f}</text>')

    # Event vertical markers (T=15, T=30, T=75)
    for t_sec, mlabel in markers:
        mx = pl + (t_sec / max(1, x_max)) * cw
        lines.append(f'<line x1="{mx:.1f}" y1="{pt}" x2="{mx:.1f}" y2="{pt + ch}" stroke="#475569" stroke-dasharray="4 4" stroke-width="1.2"/>')
        lines.append(f'<text x="{mx + 4:.1f}" y="{pt + 13}" fill="#cbd5e1" font-size="10">{_escape(mlabel)}</text>')

    # X-axis ticks
    for t_tick in range(0, x_max + 2, 15):
        tx = pl + (min(t_tick, x_max) / max(1, x_max)) * cw
        lines.append(f'<text x="{tx:.1f}" y="{pt + ch + 18}" fill="#8ea3bc" font-size="10" text-anchor="middle">T={t_tick}s</text>')

    # Y-axis label
    lines.append(
        f'<text x="16" y="{pt + ch / 2:.1f}" fill="#cbd5e1" font-size="11" text-anchor="middle" '
        f'transform="rotate(-90 16 {pt + ch / 2:.1f})">{_escape(y_label)}</text>'
    )

    # Polylines
    for label, color, vals in series:
        pts = " ".join(
            f"{pl + (idx / max(1, len(vals) - 1)) * cw:.1f},{pt + ch - (min(max_y, max(0.0, v)) / max_y) * ch:.1f}"
            for idx, v in enumerate(vals)
        )
        lines.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.2" points="{pts}"/>')

    # Legend
    lx = pl
    ly = h - 18
    for label, color, _ in series:
        lines.append(f'<rect x="{lx}" y="{ly - 9}" width="12" height="4" rx="2" fill="{color}"/>')
        lines.append(f'<text x="{lx + 16}" y="{ly - 4}" fill="#e2eaf4" font-size="11">{_escape(label)}</text>')
        lx += len(label) * 7.2 + 34

    lines.append("</svg>")
    return "\n".join(lines)


def _svg_scaling_chart(rows: list[dict]) -> str:
    w, h = 820, 310
    pl, pr, pt, pb = 70, 70, 56, 56
    cw, ch = w - pl - pr, h - pt - pb
    max_ms = max(20.0, max(r["median_wall_ms"] for r in rows) * 1.25)
    max_mb = max(2.0, max(r["peak_memory_mb"] for r in rows) * 1.3)

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" style="background:#0b1017;font-family:Inter,Segoe UI,Arial,sans-serif">',
        f'<text x="{pl}" y="26" fill="#f8fafc" font-size="15" font-weight="700">Actor Population Scaling (Cohort Runtime: 100 – 100 000 actors)</text>',
        f'<text x="{pl}" y="44" fill="#8ea3bc" font-size="11">120s Retry Storm Scenario B · O(cohorts × ticks) flat compute complexity</text>',
    ]
    for i in range(5):
        frac = i / 4.0
        y = pt + ch - frac * ch
        lines.append(f'<line x1="{pl}" y1="{y:.1f}" x2="{pl + cw}" y2="{y:.1f}" stroke="#1e2d44" stroke-width="1"/>')
        lines.append(f'<text x="{pl - 8}" y="{y + 4:.1f}" fill="#38bdf8" font-size="10" text-anchor="end">{max_ms * frac:.1f} ms</text>')
        lines.append(f'<text x="{pl + cw + 8}" y="{y + 4:.1f}" fill="#34d399" font-size="10" text-anchor="start">{max_mb * frac:.2f} MB</text>')

    slot_w = cw / max(1, len(rows))
    for idx, row in enumerate(rows):
        cx = pl + slot_w * (idx + 0.5)
        bw = min(46.0, slot_w * 0.28)
        h_ms = (row["median_wall_ms"] / max_ms) * ch
        h_mb = (row["peak_memory_mb"] / max_mb) * ch
        lines.append(f'<rect x="{cx - bw - 3:.1f}" y="{pt + ch - h_ms:.1f}" width="{bw:.1f}" height="{h_ms:.1f}" rx="3" fill="#38bdf8"/>')
        lines.append(f'<text x="{cx - bw * 0.5 - 3:.1f}" y="{pt + ch - h_ms - 5:.1f}" fill="#bae6fd" font-size="10" text-anchor="middle">{row["median_wall_ms"]:.1f}ms</text>')
        lines.append(f'<rect x="{cx + 3:.1f}" y="{pt + ch - h_mb:.1f}" width="{bw:.1f}" height="{h_mb:.1f}" rx="3" fill="#34d399"/>')
        lines.append(f'<text x="{cx + bw * 0.5 + 3:.1f}" y="{pt + ch - h_mb - 5:.1f}" fill="#6ee7b7" font-size="10" text-anchor="middle">{row["peak_memory_mb"]:.2f}MB</text>')
        lines.append(f'<text x="{cx:.1f}" y="{pt + ch + 18}" fill="#e2eaf4" font-size="11" font-weight="600" text-anchor="middle">{row["population"]:,} actors</text>')

    lines.append(f'<rect x="{pl}" y="{h - 22}" width="12" height="8" rx="2" fill="#38bdf8"/>')
    lines.append(f'<text x="{pl + 16}" y="{h - 15}" fill="#e2eaf4" font-size="11">Median Simulation Wall Time (ms)</text>')
    lines.append(f'<rect x="{pl + 235}" y="{h - 22}" width="12" height="8" rx="2" fill="#34d399"/>')
    lines.append(f'<text x="{pl + 251}" y="{h - 15}" fill="#e2eaf4" font-size="11">Peak Python Heap Delta (MB)</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def main() -> None:
    # 1. Reference Retry Storm Experiment (seed=42, 1000 actors, 120s)
    ref_params = RetryStormParams(seed=42)
    ref_res = run_retry_storm_experiment(ref_params)
    sa = ref_res.scenario_a_normal
    sb = ref_res.scenario_b_fixed_retry
    sc = ref_res.scenario_c_exp_backoff_jitter

    markers = [(15, "T=15s Disturbance"), (30, "T=30s app_2 Failure"), (75, "T=75s Recovery")]

    svg_req = _svg_line_chart(
        title="Retry Storm Reference Experiment (Seed=42, N=1000) – Retries & Failed Attempts",
        subtitle="Comparison of Scenario A (Normal), B (Fixed Interval Retry), C (Exponential Backoff + Jitter + Max Retries)",
        y_label="Requests / s",
        series=[
            ("A: Normal Failed RPS", "#34d399", [float(f.failed_requests) for f in sa.frames]),
            ("B: Fixed Retry RPS", "#f43f5e", [float(f.retry_requests) for f in sb.frames]),
            ("B: Fixed Failed RPS", "#fb7185", [float(f.failed_requests) for f in sb.frames]),
            ("C: Exp Backoff+Jitter Retry RPS", "#f59e0b", [float(f.retry_requests) for f in sc.frames]),
            ("C: Exp Backoff+Jitter Failed RPS", "#38bdf8", [float(f.failed_requests) for f in sc.frames]),
        ],
        markers=markers,
    )
    (OUT_DIR / "playground-retry-storm-requests.svg").write_text(svg_req, encoding="utf-8")

    svg_lat = _svg_line_chart(
        title="Retry Storm Reference Experiment – p95 Latency & Error Rate",
        subtitle="Queueing delay and timeout pressure during T=30..75s single-instance capacity shortfall (100 rps vs 75 rps)",
        y_label="p95 Latency (ms)",
        series=[
            ("A: Normal p95 Latency (ms)", "#34d399", [float(f.p95_latency_ms) for f in sa.frames]),
            ("B: Fixed Retry p95 Latency (ms)", "#f43f5e", [float(f.p95_latency_ms) for f in sb.frames]),
            ("C: Exp Backoff+Jitter p95 Latency (ms)", "#f59e0b", [float(f.p95_latency_ms) for f in sc.frames]),
        ],
        markers=markers,
    )
    (OUT_DIR / "playground-retry-storm-latency.svg").write_text(svg_lat, encoding="utf-8")

    # 2. Compute Scaling Benchmark (100, 1 000, 10 000, 100 000 actors) – strictly separated from rendering!
    populations = [100, 1_000, 10_000, 100_000]
    scaling_rows: list[dict] = []
    for pop in populations:
        scale = pop / 1000.0
        p = RetryStormParams(
            population_size=pop,
            duration_sec=120,
            base_rps=max(10.0, 100.0 * scale),
            app_capacity_rps=max(7.5, 75.0 * scale),
            db_capacity_rps=max(26.0, 260.0 * scale),
            queue_limit=max(50, int(150 * scale)),
            seed=42,
            granularity=SimulationGranularity.COHORT,
        )
        # Warm-up
        run_retry_storm_experiment(p)

        # Clean wall-clock timing (5 repetitions, NO tracemalloc distortion)
        times_ms: list[float] = []
        last_b = None
        for _ in range(5):
            t0 = time.perf_counter()
            r = run_retry_storm_experiment(p)
            times_ms.append((time.perf_counter() - t0) * 1000.0 / 3.0)  # per-scenario wall time
            last_b = r.scenario_b_fixed_retry

        # Separate peak memory measurement
        tracemalloc.start()
        try:
            _ = run_retry_storm_experiment(p)
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert last_b is not None
        scaling_rows.append(
            {
                "population": pop,
                "granularity": "cohort",
                "median_wall_ms": round(statistics.median(times_ms), 3),
                "p95_wall_ms": round(max(times_ms), 3),
                "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
                "events_processed": last_b.summary.events_processed,
                "total_original_requests": last_b.summary.total_original_requests,
                "total_retry_requests": last_b.summary.total_retry_requests,
                "conservation_ok": last_b.summary.request_conservation_ok and last_b.summary.attempt_conservation_ok,
            }
        )

    svg_scale = _svg_scaling_chart(scaling_rows)
    (OUT_DIR / "playground-actor-scaling.svg").write_text(svg_scale, encoding="utf-8")

    payload = {
        "experiment": "retry_storm_reference",
        "params": ref_params.model_dump(mode="json"),
        "scenarios": {
            "A_normal": sa.summary.model_dump(mode="json"),
            "B_fixed_retry": sb.summary.model_dump(mode="json"),
            "C_exp_backoff_jitter": sc.summary.model_dump(mode="json"),
        },
        "compute_scaling": scaling_rows,
    }
    (OUT_DIR / "playground-benchmarks.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    with (OUT_DIR / "playground-benchmarks.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(scaling_rows[0].keys()))
        writer.writeheader()
        writer.writerows(scaling_rows)

    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
