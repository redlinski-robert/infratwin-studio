#!/usr/bin/env python3
"""Dependency-aware Test Impact Analysis and fail-closed CI Gate evaluator (ADR-009).

Uses Python 3.12 stdlib only (zero third-party runtime dependencies).
Subcommands:
  - `analyze`: inspects changed files, dependency diffs (distinguishing production,
    test_framework, security_tool, and infrastructure updates), and PR labels to determine
    mandatory CI jobs without running expensive suites unnecessarily.
  - `evaluate-gate`: evaluates `toJSON(needs)` against `required_jobs`; strictly rejects
    `SKIPPED` for any job mandatory for the detected change scope.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _ci_yaml import load_yaml_file  # noqa: E402
from check_dependency_consistency import normalize_pkg_name  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parents[1]

DIFF_FILE_HEADER_RE = re.compile(r"^\+\+\+ b/(.+)$")
PIP_DIFF_PKG_RE = re.compile(r"^[+-]([A-Za-z0-9_.-]+)(?:==|>=|<=|>|<|~=|\s|\[)")
NPM_DIFF_PKG_RE = re.compile(r'^[+-]\s*"(?:node_modules/)?((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)"\s*:')
WORKFLOW_ACTION_DIFF_RE = re.compile(r"^[+-]\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")


@dataclasses.dataclass(frozen=True)
class ImpactPlan:
    event_name: str
    changed_files: tuple[str, ...]
    changed_categories: tuple[str, ...]
    changed_dependencies: tuple[str, ...]
    run_db_integration: bool
    run_e2e_impact: bool
    e2e_mode: str  # "none" | "smoke" | "full"
    run_api_fuzz: bool
    run_dast_zap: bool
    run_cosign_verify: bool
    required_jobs: tuple[str, ...]
    reasons: tuple[str, ...]


GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


def _validate_git_ref(ref: str, label: str) -> str:
    if not GIT_REF_RE.fullmatch(ref) or ".." in ref:
        raise ValueError(f"Invalid Git ref for {label}: {ref!r}")
    return ref


def _git_diff_files_and_patch(repo_root: Path, base_ref: str, head_ref: str = "HEAD") -> tuple[list[str], str]:
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git CLI not found in PATH")
    clean_base = _validate_git_ref(base_ref, "base_ref")
    clean_head = _validate_git_ref(head_ref, "head_ref")
    diff_range = f"{clean_base}...{clean_head}"
    names_res = subprocess.run(  # noqa: S603
        [git_bin, "diff", "--name-only", diff_range, "--"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if names_res.returncode != 0:
        raise RuntimeError(f"git diff --name-only failed: {names_res.stderr.strip()}")
    files = [line.strip() for line in names_res.stdout.splitlines() if line.strip()]

    patch_res = subprocess.run(  # noqa: S603
        [git_bin, "diff", "-U0", diff_range, "--"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if patch_res.returncode != 0:
        raise RuntimeError(f"git diff patch failed: {patch_res.stderr.strip()}")
    return files, patch_res.stdout


def _split_patch_by_file(diff_text: str) -> dict[str, list[str]]:
    by_file: dict[str, list[str]] = {}
    current: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current = None
            continue
        m_hdr = DIFF_FILE_HEADER_RE.match(line)
        if m_hdr:
            current = m_hdr.group(1).strip()
            by_file.setdefault(current, [])
            continue
        if current is None or line.startswith(("--- ", "+++ ", "@@ ")):
            continue
        if line.startswith(("+", "-")):
            by_file[current].append(line)
    return by_file


def _extract_changed_pip_packages(diff_lines: list[str]) -> set[str]:
    pkgs: set[str] = set()
    for line in diff_lines:
        if "--hash=" in line or line[1:].lstrip().startswith("#"):
            continue
        m = PIP_DIFF_PKG_RE.match(line)
        if m:
            pkgs.add(normalize_pkg_name(m.group(1)))
    return pkgs


def _extract_changed_npm_packages(diff_lines: list[str]) -> set[str]:
    pkgs: set[str] = set()
    ignored_keys = {
        "name",
        "version",
        "private",
        "type",
        "lockfileVersion",
        "requires",
        "resolved",
        "integrity",
        "dev",
        "license",
        "optional",
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "engines",
        "bin",
        "funding",
        "os",
        "cpu",
        "scripts",
        "packages",
    }
    for line in diff_lines:
        m = NPM_DIFF_PKG_RE.match(line)
        if m:
            key = m.group(1)
            if key not in ignored_keys:
                pkgs.add(key)
    return pkgs


def analyze_impact(
    *,
    event_name: str,
    changed_files: list[str],
    diff_text: str = "",
    labels: list[str] | None = None,
    contracts_path: Path | None = None,
) -> ImpactPlan:
    """Compute mandatory CI jobs and dynamic impact flags from changed files, diffs, and labels."""
    cpath = contracts_path or (SCRIPT_DIR / "dependency_contracts.yml")
    contracts = load_yaml_file(cpath)
    ti_cfg = contracts.get("test_impact") or {}
    baseline_jobs = list(ti_cfg.get("baseline_always_required_jobs") or [])
    dep_cats = ti_cfg.get("dependency_categories") or {}

    be_test_tools = {normalize_pkg_name(p) for p in dep_cats.get("backend_test_tools") or []}
    be_fuzz_tools = {normalize_pkg_name(p) for p in dep_cats.get("backend_fuzz_tools") or []}
    fe_test_tools = set(dep_cats.get("frontend_test_tools") or [])

    clean_files = sorted(
        {re.sub(r"^(?:\./)+", "", f.strip().replace("\\", "/")) for f in changed_files if f.strip()}
    )
    label_set = {lbl.strip().lower() for lbl in (labels or []) if lbl.strip()}

    # Non-PR events (`push` on main, `workflow_dispatch`): run full baseline + DB integration;
    # full E2E, RBAC, ZAP, Schemathesis, and Cosign execute in `integration-and-supply-chain.yml`.
    if event_name != "pull_request":
        req = [*baseline_jobs, "db-migrations-integration"]
        return ImpactPlan(
            event_name=event_name,
            changed_files=tuple(clean_files),
            changed_categories=("full_branch_verification",),
            changed_dependencies=(),
            run_db_integration=True,
            run_e2e_impact=False,
            e2e_mode="none",
            run_api_fuzz=False,
            run_dast_zap=False,
            run_cosign_verify=False,
            required_jobs=tuple(dict.fromkeys(req)),
            reasons=(
                f"Non-PR event '{event_name}': run all baseline CI jobs + PostgreSQL 17 integration "
                "(full E2E/DAST/fuzz/Cosign enforced by integration-and-supply-chain.yml).",
            ),
        )

    patch_by_file = _split_patch_by_file(diff_text)

    # Pre-aggregate paired manifest+lockfile package diffs so companion lockfiles don't force
    # fail-safe over-triggering when a granular manifest diff proves a test-only bump.
    fe_manifest_files = {"frontend/package.json", "frontend/package-lock.json"}
    fe_pkg_diff_union = _extract_changed_npm_packages(
        patch_by_file.get("frontend/package.json", []) + patch_by_file.get("frontend/package-lock.json", [])
    )
    be_dev_files = {"backend/requirements-dev.txt", "backend/requirements-dev-lock.txt"}
    be_dev_pkg_diff_union = _extract_changed_pip_packages(
        patch_by_file.get("backend/requirements-dev.txt", []) + patch_by_file.get("backend/requirements-dev-lock.txt", [])
    )
    handled_fe_manifests = False
    handled_be_dev = False

    categories: set[str] = set()
    changed_deps: set[str] = set()
    reasons: list[str] = []

    run_db = False
    run_e2e = False
    e2e_mode = "none"
    run_fuzz = False
    run_zap = False
    run_cosign = False

    def _upgrade_e2e(mode: str, reason: str) -> None:
        nonlocal run_e2e, e2e_mode
        run_e2e = True
        if mode == "full" or e2e_mode == "none":
            e2e_mode = mode
        reasons.append(reason)

    for rel in clean_files:
        flines = patch_by_file.get(rel, [])
        flines_joined = "\n".join(flines)

        # 1. Playwright / E2E suite changes
        if rel.startswith("tests/e2e/") or rel == "scripts/ci/run_rbac_e2e.py":
            categories.add("test_framework")
            changed_deps.add("playwright")
            _upgrade_e2e("full", f"Playwright/E2E change in '{rel}' -> full E2E + RBAC suite required.")
            continue

        # 2. Backend production code, migrations, Dockerfile, prod manifests/lockfiles
        if (
            rel.startswith("backend/app/")
            or rel.startswith("backend/migrations/")
            or rel == "backend/alembic.ini"
            or rel == "backend/Dockerfile"
            or rel in ("backend/requirements.txt", "backend/requirements-lock.txt")
        ):
            categories.add("production")
            run_db = True
            if rel in ("backend/requirements.txt", "backend/requirements-lock.txt"):
                pkgs = _extract_changed_pip_packages(flines)
                changed_deps.update(pkgs or {"backend-prod-deps"})
                reasons.append(
                    f"Backend production dependency update in '{rel}' ({', '.join(sorted(pkgs)) or 'lockfile'}) -> "
                    "backend-fast + db-migrations-integration + container-build-scan."
                )
            elif rel == "backend/Dockerfile":
                changed_deps.add("python")
                reasons.append("Backend Dockerfile/Python base update -> backend-fast + db-migrations-integration + container scan.")
            else:
                reasons.append(f"Backend code/migration change in '{rel}' -> db-migrations-integration required.")
            continue

        # 3. Backend dev dependencies (distinguish ruff vs pytest vs hypothesis vs prod overlap)
        if rel in be_dev_files:
            if handled_be_dev:
                continue
            handled_be_dev = True
            pkgs = be_dev_pkg_diff_union
            changed_deps.update(pkgs or {"backend-dev-deps"})
            if not pkgs:
                # Unknown diff (e.g., changed-files-only mode): fail-safe to backend integration
                categories.add("test_framework")
                run_db = True
                reasons.append(f"Changed '{rel}' without granular diff -> db-migrations-integration required (fail-safe).")
            else:
                non_test = pkgs - be_test_tools - be_fuzz_tools
                if pkgs & be_fuzz_tools:
                    categories.add("test_framework")
                    run_fuzz = True
                    reasons.append(
                        f"Hypothesis/fuzz dependency update ({', '.join(sorted(pkgs & be_fuzz_tools))}) in '{rel}' -> "
                        "backend-fast + Schemathesis api-fuzz-impact required."
                    )
                if "pytest" in pkgs or "pytest-cov" in pkgs:
                    categories.add("test_framework")
                    run_db = True
                    reasons.append(
                        f"Pytest framework update in '{rel}' -> backend-fast + db-migrations-integration required."
                    )
                if "ruff" in pkgs:
                    categories.add("test_framework")
                    reasons.append(f"Ruff update in '{rel}' -> backend-fast lint gate required.")
                if non_test:
                    categories.add("production")
                    run_db = True
                    reasons.append(
                        f"Shared/production backend packages ({', '.join(sorted(non_test))}) in '{rel}' -> "
                        "db-migrations-integration required."
                    )
            continue

        if rel.startswith("backend/tests_integration/") or rel.startswith("backend/tests_reference/"):
            categories.add("test_framework")
            run_db = True
            reasons.append(f"Backend integration/reference test change in '{rel}' -> db-migrations-integration required.")
            continue

        if rel.startswith("backend/"):
            categories.add("test_framework")
            reasons.append(f"Backend test/config change in '{rel}' -> backend-fast required.")
            continue

        # 4. Frontend dependencies & runtime
        if rel in fe_manifest_files:
            if handled_fe_manifests:
                continue
            handled_fe_manifests = True
            pkgs = fe_pkg_diff_union
            changed_deps.update(pkgs or {"frontend-deps"})
            if not pkgs:
                categories.add("production")
                _upgrade_e2e("smoke", f"Changed '{rel}' without granular diff -> frontend build + E2E smoke required (fail-safe).")
            else:
                prod_or_build = pkgs - fe_test_tools
                test_only = pkgs & fe_test_tools
                if test_only:
                    categories.add("test_framework")
                    reasons.append(
                        f"Frontend test framework update ({', '.join(sorted(test_only))}) in '{rel}' -> frontend-fast (Vitest) required."
                    )
                if prod_or_build:
                    categories.add("production")
                    _upgrade_e2e(
                        "smoke",
                        f"Frontend production/build dependency update ({', '.join(sorted(prod_or_build))}) in '{rel}' -> "
                        "frontend-fast + build + E2E smoke required.",
                    )
            continue

        if rel == "frontend/Dockerfile":
            categories.add("production")
            categories.add("infrastructure")
            changed_deps.update({"node", "caddy"})
            _upgrade_e2e("smoke", "frontend/Dockerfile (Node/Caddy base) changed -> container scan + E2E smoke required.")
            if not flines or "caddy" in flines_joined.lower():
                run_zap = True
                reasons.append("Caddy runtime image in frontend/Dockerfile changed -> OWASP ZAP Baseline DAST required.")
            continue

        if rel == "frontend/Caddyfile":
            categories.add("production")
            changed_deps.add("caddy")
            _upgrade_e2e("smoke", "frontend/Caddyfile changed -> E2E smoke required.")
            run_zap = True
            reasons.append("frontend/Caddyfile security headers/proxy changed -> OWASP ZAP Baseline DAST required.")
            continue

        if rel.startswith("frontend/src/") or rel in ("frontend/vite.config.ts", "frontend/tsconfig.json", "frontend/index.html"):
            categories.add("production")
            reasons.append(f"Frontend source/build config change in '{rel}' -> frontend-fast + container build.")
            continue

        if rel.startswith("frontend/"):
            categories.add("test_framework")
            reasons.append(f"Frontend test/config change in '{rel}' -> frontend-fast required.")
            continue

        # 5. Compose stacks (PostgreSQL / test / fuzz)
        if rel in ("compose.yaml", "compose.test.yml"):
            categories.add("infrastructure")
            changed_deps.add("postgres")
            run_db = True
            _upgrade_e2e("smoke", f"'{rel}' changed (PostgreSQL/stack) -> db-migrations-integration + E2E smoke + DB hygiene required.")
            continue

        if rel == "compose.fuzz.yml":
            categories.add("infrastructure")
            changed_deps.update({"postgres", "schemathesis"})
            run_db = True
            run_fuzz = True
            reasons.append("compose.fuzz.yml changed -> db-migrations-integration + Schemathesis api-fuzz-impact required.")
            continue

        # 6. Schemathesis & CI scripts
        if rel in ("scripts/ci/schemathesis.Dockerfile", "scripts/ci/run_schemathesis.py"):
            categories.add("test_framework")
            changed_deps.add("schemathesis")
            run_fuzz = True
            reasons.append(f"Schemathesis config/runner '{rel}' changed -> api-fuzz-impact required.")
            continue

        if rel == "scripts/ci/check_db_hygiene.py":
            categories.add("infrastructure")
            _upgrade_e2e("smoke", "scripts/ci/check_db_hygiene.py changed -> E2E smoke + DB hygiene check required.")
            continue

        if rel == "scripts/ci/release_gate.py":
            categories.add("infrastructure")
            changed_deps.add("cosign")
            run_cosign = True
            reasons.append("scripts/ci/release_gate.py changed -> backend-fast release tests + cosign-verify-impact required.")
            continue

        if rel == "scripts/ci/dependency_contracts.yml":
            categories.add("infrastructure")
            if "playwright" in flines_joined:
                changed_deps.add("playwright")
                _upgrade_e2e("full", "Playwright contract changed in dependency_contracts.yml -> full E2E required.")
            if "postgres" in flines_joined:
                changed_deps.add("postgres")
                run_db = True
                reasons.append("PostgreSQL contract changed in dependency_contracts.yml -> db-migrations-integration required.")
            if "zaproxy" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("zaproxy")
                run_zap = True
                reasons.append("OWASP ZAP contract changed in dependency_contracts.yml -> dast-zap-impact required.")
            if "schemathesis" in flines_joined or "hypothesis" in flines_joined:
                changed_deps.add("schemathesis")
                run_fuzz = True
                reasons.append("Schemathesis/Hypothesis contract changed -> api-fuzz-impact required.")
            if "cosign" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("cosign")
                run_cosign = True
                reasons.append("Cosign contract changed -> cosign-verify-impact required.")
            if not flines:
                reasons.append("dependency_contracts.yml changed -> pipeline-hygiene + backend-fast contract tests required.")
            continue

        if rel.startswith("scripts/ci/"):
            categories.add("infrastructure")
            reasons.append(f"CI script '{rel}' changed -> pipeline-hygiene + backend-fast unit tests required.")
            continue

        # 7. Security scanner configs
        if rel.startswith(".github/security/"):
            categories.add("security_tool")
            if "trivy" in rel:
                changed_deps.add("trivy")
                reasons.append(f"Trivy config '{rel}' changed -> sast-and-pr-sca + container-build-scan required.")
            elif "semgrep" in rel:
                changed_deps.add("semgrep")
                reasons.append(f"Semgrep rules '{rel}' changed -> sast-and-pr-sca required.")
            elif "gitleaks" in rel:
                changed_deps.add("gitleaks")
                reasons.append(f"Gitleaks policy '{rel}' changed -> secrets-scan required.")
            elif "hadolint" in rel:
                changed_deps.add("hadolint")
                reasons.append(f"Hadolint config '{rel}' changed -> pipeline-hygiene required.")
            continue

        # 8. GitHub Workflows & Dependabot
        if rel == ".github/dependabot.yml":
            categories.add("infrastructure")
            reasons.append(".github/dependabot.yml changed -> pipeline-hygiene policy validation required.")
            continue

        if rel.startswith(".github/workflows/"):
            categories.add("infrastructure")
            # Inspect granular diff to avoid running unrelated heavy jobs on a single-action/single-tool bump
            changed_actions = {m.group(1) for ln in flines if (m := WORKFLOW_ACTION_DIFF_RE.match(ln))}
            if changed_actions:
                changed_deps.update(changed_actions)

            if "sigstore/cosign-installer" in flines_joined or "cosign " in flines_joined:
                categories.add("security_tool")
                changed_deps.add("cosign")
                run_cosign = True
                reasons.append(f"Cosign reference changed in '{rel}' -> cosign-verify-impact required.")
            if "mcr.microsoft.com/playwright" in flines_joined:
                categories.add("test_framework")
                changed_deps.add("playwright")
                _upgrade_e2e("full", f"Playwright image reference changed in '{rel}' -> full E2E required.")
            if "ghcr.io/zaproxy/zaproxy" in flines_joined or "zap-baseline.py" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("zaproxy")
                run_zap = True
                reasons.append(f"OWASP ZAP reference changed in '{rel}' -> dast-zap-impact required.")
            if "postgres:" in flines_joined:
                changed_deps.add("postgres")
                run_db = True
                reasons.append(f"PostgreSQL image changed in '{rel}' -> db-migrations-integration required.")
            if "run_schemathesis.py" in flines_joined or "schemathesis" in flines_joined:
                changed_deps.add("schemathesis")
                run_fuzz = True
                reasons.append(f"Schemathesis step changed in '{rel}' -> api-fuzz-impact required.")
            if "aquasec/trivy" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("trivy")
                reasons.append(f"Trivy image changed in '{rel}' -> sast-and-pr-sca + container-build-scan required.")
            if "semgrep/semgrep" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("semgrep")
                reasons.append(f"Semgrep image changed in '{rel}' -> sast-and-pr-sca required.")
            if "zricethezav/gitleaks" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("gitleaks")
                reasons.append(f"Gitleaks image changed in '{rel}' -> secrets-scan required.")
            if "github/codeql-action" in flines_joined:
                categories.add("security_tool")
                changed_deps.add("codeql")
                reasons.append(f"CodeQL action changed in '{rel}' -> pipeline-hygiene + sast-and-pr-sca required.")

            # Workflow-structural fallback when diff touches non-tool logic or diff is unavailable
            specific_only = bool(flines) and any(
                k in flines_joined
                for k in (
                    "sigstore/cosign-installer",
                    "mcr.microsoft.com/playwright",
                    "ghcr.io/zaproxy/zaproxy",
                    "aquasec/trivy",
                    "semgrep/semgrep",
                    "zricethezav/gitleaks",
                    "github/codeql-action",
                    "actions/checkout",
                    "actions/setup-python",
                    "actions/setup-node",
                    "actions/upload-artifact",
                    "actions/download-artifact",
                    "docker/login-action",
                    "docker/setup-buildx-action",
                    "docker/build-push-action",
                    "dependabot/fetch-metadata",
                )
            )
            if rel == ".github/workflows/ci.yml":
                run_db = True
                reasons.append(".github/workflows/ci.yml changed -> pipeline-hygiene + db-migrations-integration required.")
            elif rel == ".github/workflows/release-cd.yml":
                run_cosign = True
                reasons.append(".github/workflows/release-cd.yml changed -> release tests + cosign-verify-impact required.")
            elif rel == ".github/workflows/integration-and-supply-chain.yml" and not specific_only:
                _upgrade_e2e("full", "integration-and-supply-chain.yml logic changed -> E2E + fuzz + DAST verification required.")
                run_fuzz = True
                run_zap = True
            else:
                reasons.append(f"Workflow '{rel}' changed -> pipeline-hygiene (actionlint/zizmor/consistency) required.")

    # Additive-only `full-qa` label: NEVER removes dependency-required checks!
    if "full-qa" in label_set:
        run_db = True
        _upgrade_e2e("full", "PR label 'full-qa' adds full E2E + RBAC verification (strictly additive).")
        run_fuzz = True
        run_zap = True
        run_cosign = True
        reasons.append("PR label 'full-qa' adds DB integration, Schemathesis fuzz, ZAP DAST, and Cosign verification.")

    req_jobs = list(baseline_jobs)
    if run_db:
        req_jobs.append("db-migrations-integration")
    if run_e2e:
        req_jobs.append("e2e-impact")
    if run_fuzz:
        req_jobs.append("api-fuzz-impact")
    if run_zap:
        req_jobs.append("dast-zap-impact")
    if run_cosign:
        req_jobs.append("cosign-verify-impact")

    if not reasons:
        reasons.append("No high-impact runtime/dependency changes detected -> baseline fast CI checks only.")

    return ImpactPlan(
        event_name=event_name,
        changed_files=tuple(clean_files),
        changed_categories=tuple(sorted(categories)),
        changed_dependencies=tuple(sorted(changed_deps)),
        run_db_integration=run_db,
        run_e2e_impact=run_e2e,
        e2e_mode=e2e_mode,
        run_api_fuzz=run_fuzz,
        run_dast_zap=run_zap,
        run_cosign_verify=run_cosign,
        required_jobs=tuple(dict.fromkeys(req_jobs)),
        reasons=tuple(dict.fromkeys(reasons)),
    )


@dataclasses.dataclass(frozen=True)
class GateEvaluation:
    passed: bool
    failures: tuple[str, ...]
    rows: tuple[tuple[str, str, bool, str], ...]  # (job, result, required, verdict)


def evaluate_ci_gate(needs: dict[str, dict[str, Any]], required_jobs: list[str]) -> GateEvaluation:
    """Fail-closed CI Gate evaluation: NEVER allows SKIPPED on any mandatory job."""
    failures: list[str] = []
    rows: list[tuple[str, str, bool, str]] = []

    if not isinstance(needs, dict) or not needs:
        return GateEvaluation(False, ("NEEDS_JSON is empty or invalid.",), ())
    if not isinstance(required_jobs, list) or not required_jobs:
        return GateEvaluation(
            False,
            ("required_jobs list is empty or missing from detect-changes (fail-closed).",),
            (),
        )

    detect_info = needs.get("detect-changes") or {}
    if detect_info.get("result") != "success":
        failures.append(f"detect-changes={detect_info.get('result', 'missing')} (mandatory scope detector failed)")

    req_set = set(required_jobs)
    for req_job in sorted(req_set):
        if req_job not in needs:
            failures.append(f"{req_job}=missing (required by Test Impact Analysis but absent from CI Gate needs)")

    for name, info in sorted(needs.items()):
        result = str((info or {}).get("result", "unknown"))
        is_req = name in req_set
        if result == "success":
            verdict = "PASS"
        elif result == "skipped":
            if is_req:
                verdict = "FAIL (mandatory job SKIPPED)"
                failures.append(f"{name}=skipped (mandatory for change scope)")
            else:
                verdict = "SKIPPED (not required for change scope)"
        else:
            verdict = f"FAIL ({result})"
            failures.append(f"{name}={result}")
        rows.append((name, result, is_req, verdict))

    return GateEvaluation(
        passed=(len(failures) == 0),
        failures=tuple(dict.fromkeys(failures)),
        rows=tuple(rows),
    )


def _format_impact_markdown(plan: ImpactPlan) -> str:
    lines = [
        "## Test Impact Analysis",
        "",
        f"- Event: `{plan.event_name}`",
        f"- Changed files: `{len(plan.changed_files)}`",
        f"- Categories: `{', '.join(plan.changed_categories) or 'none'}`",
        f"- Detected dependencies: `{', '.join(plan.changed_dependencies) or 'none'}`",
        f"- Required jobs (SKIPPED forbidden): `{', '.join(plan.required_jobs)}`",
        f"- Dynamic flags: `db={plan.run_db_integration}`, `e2e={plan.run_e2e_impact} ({plan.e2e_mode})`, "
        f"`fuzz={plan.run_api_fuzz}`, `zap={plan.run_dast_zap}`, `cosign={plan.run_cosign_verify}`",
        "",
        "### Impact Reasons",
    ]
    for r in plan.reasons:
        lines.append(f"- {r}")
    return "\n".join(lines) + "\n"


def _format_gate_markdown(ev: GateEvaluation) -> str:
    lines = [
        f"## CI Gate Summary: {'PASS' if ev.passed else 'FAIL'}",
        "",
        "| Job | Result | Required | Verdict |",
        "|---|---|---|---|",
    ]
    for job, result, is_req, verdict in ev.rows:
        lines.append(f"| `{job}` | `{result}` | `{'yes' if is_req else 'no'}` | {verdict} |")
    if ev.failures:
        lines.extend(["", "### Failures"])
        for fail in ev.failures:
            lines.append(f"- `{fail}`")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="InfraTwin Studio Test Impact Analysis & CI Gate evaluator.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze changed files and dependency diffs to select required CI jobs.")
    p_an.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_an.add_argument("--contracts", type=Path, default=None)
    p_an.add_argument("--event-name", default=os.environ.get("EVENT_NAME", "pull_request"))
    p_an.add_argument("--base-ref", default="")
    p_an.add_argument("--head-ref", default="HEAD")
    p_an.add_argument("--changed-files", default="", help="Newline- or comma-separated list of changed files.")
    p_an.add_argument("--diff-file", type=Path, default=None)
    p_an.add_argument("--labels-json", default=os.environ.get("PR_LABELS_JSON", "[]"))
    p_an.add_argument("--github-output", action="store_true")
    p_an.add_argument("--json-out", type=Path, default=None)
    p_an.add_argument("--summary-file", type=Path, default=None)

    p_gate = sub.add_parser("evaluate-gate", help="Evaluate CI Gate job results against required jobs.")
    p_gate.add_argument("--needs-json", default=os.environ.get("NEEDS_JSON", ""))
    p_gate.add_argument("--required-jobs-json", default=os.environ.get("REQUIRED_JOBS_JSON", ""))
    p_gate.add_argument("--summary-file", type=Path, default=None)

    args = parser.parse_args(argv)

    if args.command == "analyze":
        labels_raw = json.loads(args.labels_json or "[]")
        labels = [str(x) for x in labels_raw] if isinstance(labels_raw, list) else []

        if args.event_name != "pull_request":
            files: list[str] = []
            diff_text = ""
        elif args.changed_files:
            files = [f.strip() for f in re.split(r"[\n,]", args.changed_files) if f.strip()]
            diff_text = args.diff_file.read_text(encoding="utf-8") if args.diff_file and args.diff_file.is_file() else ""
        else:
            base = args.base_ref or f"origin/{os.environ.get('BASE_REF', 'main')}"
            files, diff_text = _git_diff_files_and_patch(args.repo_root.resolve(), base, args.head_ref)

        plan = analyze_impact(
            event_name=args.event_name,
            changed_files=files,
            diff_text=diff_text,
            labels=labels,
            contracts_path=args.contracts.resolve() if args.contracts else None,
        )

        if args.github_output:
            out_lines = [
                f"backend={'true' if plan.run_db_integration else 'false'}",
                f"run_db_integration={'true' if plan.run_db_integration else 'false'}",
                f"run_e2e_impact={'true' if plan.run_e2e_impact else 'false'}",
                f"e2e_mode={plan.e2e_mode}",
                f"run_api_fuzz={'true' if plan.run_api_fuzz else 'false'}",
                f"run_dast_zap={'true' if plan.run_dast_zap else 'false'}",
                f"run_cosign_verify={'true' if plan.run_cosign_verify else 'false'}",
                f"required_jobs={json.dumps(list(plan.required_jobs), separators=(',', ':'))}",
            ]
            sys.stdout.write("\n".join(out_lines) + "\n")

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(dataclasses.asdict(plan), indent=2) + "\n", encoding="utf-8")

        summary_target = args.summary_file or (
            Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
        )
        if summary_target is not None:
            summary_target.parent.mkdir(parents=True, exist_ok=True)
            with summary_target.open("a", encoding="utf-8") as fh:
                fh.write(_format_impact_markdown(plan))

        if not args.github_output:
            sys.stdout.write(json.dumps(dataclasses.asdict(plan), indent=2) + "\n")
        return 0

    if args.command == "evaluate-gate":
        try:
            needs = json.loads(args.needs_json or "{}")
        except json.JSONDecodeError as exc:
            print(f"CI Gate failed: malformed NEEDS_JSON: {exc}", file=sys.stderr)
            return 1
        try:
            req_jobs = json.loads(args.required_jobs_json or "[]")
        except json.JSONDecodeError as exc:
            print(f"CI Gate failed: malformed REQUIRED_JOBS_JSON: {exc}", file=sys.stderr)
            return 1

        ev = evaluate_ci_gate(needs, req_jobs)
        summary_target = args.summary_file or (
            Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
        )
        if summary_target is not None:
            summary_target.parent.mkdir(parents=True, exist_ok=True)
            with summary_target.open("a", encoding="utf-8") as fh:
                fh.write(_format_gate_markdown(ev))

        if not ev.passed:
            print("CI Gate FAILED: " + "; ".join(ev.failures), file=sys.stderr)
            return 1
        print("CI Gate PASSED.")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
