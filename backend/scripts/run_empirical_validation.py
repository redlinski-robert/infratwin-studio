"""CLI entrypoint for offline reproducible Empirical Validation benchmarks (ADR-015).

Usage:
    python scripts/run_empirical_validation.py [--case <case_id>] [--out-json report.json] [--out-md report.md] [--verify-determinism] [--fail-on-hard-regression]

Note:
    By default this CLI is an empirical fidelity reporter and exits 0 even if simulation predictions
    diverge from historical incidents (`MISMATCH` / `PARTIAL_MATCH`). Use `--fail-on-hard-regression`
    only for explicitly approved deterministic regression invariants (`hard_regression_gate: true`).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.domain.empirical.loader import load_all_case_studies  # noqa: E402
from app.domain.empirical.reporting import build_suite_report, render_suite_markdown  # noqa: E402
from app.domain.empirical.runner import EmpiricalValidationRunner  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run InfraTwin Studio Empirical Validation benchmarks offline.")
    parser.add_argument("--case", action="append", default=[], help="Optional specific case_id(s) to run.")
    parser.add_argument("--case-dir", type=Path, default=None, help="Override backend/case_studies directory.")
    parser.add_argument("--out-json", type=Path, default=None, help="Write reproducible JSON report to path.")
    parser.add_argument("--out-md", type=Path, default=None, help="Write Markdown summary report to path.")
    parser.add_argument("--no-sensitivity", action="store_true", help="Skip sensitivity analysis sweeps.")
    parser.add_argument(
        "--verify-determinism",
        action="store_true",
        help="Re-run every engine run twice and assert bit-identical extracted outputs.",
    )
    parser.add_argument(
        "--fail-on-hard-regression",
        action="store_true",
        help="Exit with code 1 if any explicitly approved hard_regression_gate check fails.",
    )
    args = parser.parse_args(argv)

    bundles = load_all_case_studies(args.case_dir)
    if args.case:
        wanted = set(args.case)
        bundles = [b for b in bundles if b.metadata.id in wanted]
        missing = wanted - {b.metadata.id for b in bundles}
        if missing:
            print(f"ERROR: Unknown case_id(s): {sorted(missing)}", file=sys.stderr)
            return 2

    runner = EmpiricalValidationRunner()
    reports = [
        runner.run_case(
            bundle,
            include_sensitivity=not args.no_sensitivity,
            verify_determinism_repeat=args.verify_determinism,
        )
        for bundle in bundles
    ]
    suite = build_suite_report(reports)
    md = render_suite_markdown(suite)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(
            json.dumps(suite.model_dump(mode="json"), indent=2, sort_keys=True),
            encoding="utf-8",
        )
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8")

    print(md)
    if args.fail_on_hard_regression and not suite.all_hard_regression_gates_passed:
        print("ERROR: One or more approved hard regression gates failed.", file=sys.stderr)
        return 1
    if not suite.all_source_models_unmutated or not suite.all_deterministic:
        print("ERROR: Non-mutation or determinism invariant failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
