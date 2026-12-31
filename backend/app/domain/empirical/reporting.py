"""Reproducible JSON & Markdown reporting for Empirical Validation suites (ADR-015)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Sequence

from pydantic import Field

from app.core.config import APP_VERSION
from app.domain.base_schemas import FrozenStrictModel
from app.domain.empirical.runner import CaseValidationReport
from app.domain.empirical.schemas import EmpiricalCheckStatus
from app.domain.sim_engine.compute_contracts import COMPUTE_ENGINE_VERSION


class EmpiricalBenchmarkSuiteReport(FrozenStrictModel):
    """Top-level reproducible suite report across one or more historical case studies."""

    suite_version: str = "1.0.0"
    app_version: str = APP_VERSION
    compute_engine_version: str = COMPUTE_ENGINE_VERSION
    executed_at_utc: str
    suite_digest: str = Field(min_length=64, max_length=64)
    case_count: int = Field(ge=0)
    all_source_models_unmutated: bool
    all_deterministic: bool
    all_hard_regression_gates_passed: bool
    aggregate_status_counts: dict[str, int]
    cases: tuple[CaseValidationReport, ...] = ()


def build_suite_report(case_reports: Sequence[CaseValidationReport]) -> EmpiricalBenchmarkSuiteReport:
    """Assemble a deterministic suite report without fabricating an opaque compliance score."""
    counts = {st.value: 0 for st in EmpiricalCheckStatus}
    for cr in case_reports:
        for k, v in cr.status_counts.items():
            counts[k] = counts.get(k, 0) + v

    stable_payload = {
        "suite_version": "1.0.0",
        "app_version": APP_VERSION,
        "compute_engine_version": COMPUTE_ENGINE_VERSION,
        "case_digests": [
            {
                "case_id": c.case_id,
                "case_version": c.case_version,
                "bundle_digest": c.bundle_digest,
                "report_digest": c.report_digest,
            }
            for c in sorted(case_reports, key=lambda x: x.case_id)
        ],
    }
    suite_digest = hashlib.sha256(
        json.dumps(stable_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return EmpiricalBenchmarkSuiteReport(
        executed_at_utc=datetime.now(timezone.utc).isoformat(),
        suite_digest=suite_digest,
        case_count=len(case_reports),
        all_source_models_unmutated=all(c.source_model_unmutated for c in case_reports),
        all_deterministic=all(c.deterministic_verified for c in case_reports),
        all_hard_regression_gates_passed=all(c.hard_regression_gates_passed for c in case_reports),
        aggregate_status_counts=counts,
        cases=tuple(case_reports),
    )


def render_suite_markdown(report: EmpiricalBenchmarkSuiteReport) -> str:
    """Render a transparent Markdown benchmark report preserving per-check status granularity."""
    lines: list[str] = [
        "# InfraTwin Studio – Empirical Validation Benchmark Report",
        "",
        f"- **App Version:** `{report.app_version}`",
        f"- **Compute Engine Version:** `{report.compute_engine_version}`",
        f"- **Suite Digest (SHA-256):** `{report.suite_digest}`",
        f"- **Executed At (UTC):** `{report.executed_at_utc}`",
        f"- **Cases Evaluated:** `{report.case_count}`",
        f"- **Source Models Unmutated:** `{report.all_source_models_unmutated}`",
        f"- **Deterministic Verified:** `{report.all_deterministic}`",
        f"- **Hard Regression Gates Passed:** `{report.all_hard_regression_gates_passed}`",
        "",
        "## Status Breakdown (No Arbitrary Aggregate Score)",
        "",
        "| Status | Count |",
        "|---|---:|",
    ]
    for st in EmpiricalCheckStatus:
        lines.append(f"| `{st.value}` | {report.aggregate_status_counts.get(st.value, 0)} |")

    lines.extend(["", "## Per-Case Results", ""])
    for case in report.cases:
        lines.extend(
            [
                f"### {case.title} (`{case.case_id}` v{case.case_version})",
                "",
                f"- **Organization / Date:** {case.organization} ({case.incident_date})",
                f"- **Reconstruction Scope / Completeness:** `{case.reconstruction_scope}` / `{case.completeness_status}`",
                f"- **Engine Support Status:** `{case.engine_support_status}`",
                f"- **Validation Coverage:** `{case.validation_coverage_pct}%` | **Bundle Digest:** `{case.bundle_digest[:16]}...`",
                f"- **Status Counts:** `MATCH={case.status_counts.get('MATCH', 0)}`, "
                f"`PARTIAL_MATCH={case.status_counts.get('PARTIAL_MATCH', 0)}`, "
                f"`MISMATCH={case.status_counts.get('MISMATCH', 0)}`, "
                f"`INSUFFICIENT_DATA={case.status_counts.get('INSUFFICIENT_DATA', 0)}`, "
                f"`UNSUPPORTED={case.status_counts.get('UNSUPPORTED', 0)}`, "
                f"`NOT_EVALUATED={case.status_counts.get('NOT_EVALUATED', 0)}`",
                "",
                "| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for chk in case.checks:
            assump_flag = "yes" if chk.depends_on_assumptions else "no"
            summary_txt = chk.rationale.replace("|", "/").replace("\n", " ")
            lines.append(
                f"| `{chk.check_id}` | `{chk.variant_id}` | `{chk.metric_type}` | "
                f"`{chk.status.value}` | `{chk.reason_code}` | {assump_flag} | {summary_txt} |"
            )

        if case.sensitivity:
            inv = case.sensitivity.get("empirically_invariant_check_ids", [])
            sens = case.sensitivity.get("assumption_sensitive_check_ids", [])
            lines.extend(
                [
                    "",
                    f"**Sensitivity Analysis:** {case.sensitivity.get('methodology_note', '')}",
                    f"- Empirically invariant checks: `{', '.join(inv) if inv else 'none'}`",
                    f"- Assumption-sensitive checks: `{', '.join(sens) if sens else 'none'}`",
                ]
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
