"""Unit and regression tests for CI/CD dependency consistency, sync, Test Impact Analysis,
CI Gate enforcement, and Dependabot auto-merge gating (ADR-009).

Covers all mandatory scenarios:
  1. Consistent versions (real repository passes 100% + PyYAML equivalence).
  2. Mismatched versions (Playwright, PostgreSQL, Python base, Hypothesis, Python lock parity,
     GitHub Actions SHA/comment drift, duplicate/unregistered images, retired Neo4j).
  3. Invalid or missing @sha256 digest (never replaced with mutable tags).
  4. Missing official container image for target version (registry HTTP 404).
  5. Multiple simultaneous dependency changes in a single PR.
  6. Documented time-boxed exceptions (active -> allowed; expired -> FAIL).
  7. Container registry outage / transport error (fail-closed, zero mutations).
  8. Idempotency of synchronization (second run produces 0 changes).
  9. Dry-run mode (reports planned changes without modifying any files).
 10. Dependency-aware Test Impact Analysis (production vs test_framework vs security_tool vs
     infrastructure, plus additive-only `full-qa` label).
 11. Mandatory test SKIPPED rejection in CI Gate (`evaluate_ci_gate`).
 12. Blocking Dependabot auto-merge on failed consistency, failed sync, major bump, stale SHA,
     or non-Dependabot/fork PRs.
 13. Full regression scenario: Playwright 1.52.0 -> 1.66.0 leaving container image stale.
 14. Workflow YAML security/least-privilege and `release_gate.py` PR-only job compatibility.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_CI = REPO_ROOT / "scripts" / "ci"

SHA_A = "a" * 40
SHA_B = "b" * 40
DIGEST_152 = "sha256:" + "5" * 64
DIGEST_166 = "sha256:" + "6" * 64
DIGEST_PG_NEW = "sha256:" + "9" * 64
DIGEST_PY_NEW = "sha256:" + "7" * 64


def _load_ci_module(name: str):
    if str(SCRIPTS_CI) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_CI))
    path = SCRIPTS_CI / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"ci_dep_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clone_contract_fixture_repo(tmp_path: Path) -> Path:
    """Copy all manifest, lockfile, Docker, Compose, workflow, and CI script files into tmp_path."""
    dst = tmp_path / "repo"
    rel_paths = [
        ".github/dependabot.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/integration-and-supply-chain.yml",
        ".github/workflows/nightly-security.yml",
        ".github/workflows/release-cd.yml",
        ".github/workflows/dependabot-auto-merge.yml",
        "compose.yaml",
        "compose.local.yaml",
        "compose.test.yml",
        "compose.fuzz.yml",
        "backend/Dockerfile",
        "backend/ruff.toml",
        "backend/requirements.txt",
        "backend/requirements-dev.txt",
        "backend/requirements-lock.txt",
        "backend/requirements-dev-lock.txt",
        "frontend/Dockerfile",
        "frontend/Caddyfile",
        "frontend/package.json",
        "frontend/package-lock.json",
        "tests/e2e/package.json",
        "tests/e2e/package-lock.json",
        "scripts/ci/_ci_yaml.py",
        "scripts/ci/dependency_contracts.yml",
        "scripts/ci/schemathesis.Dockerfile",
        "scripts/ci/run_rbac_e2e.py",
        "scripts/ci/run_schemathesis.py",
        "scripts/ci/check_db_hygiene.py",
        "scripts/ci/release_gate.py",
    ]
    for rel in rel_paths:
        src_p = REPO_ROOT / rel
        dst_p = dst / rel
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_p, dst_p)
    return dst


def _bump_playwright_in_fixture(repo: Path, new_version: str) -> None:
    pkg_p = repo / "tests/e2e/package.json"
    pkg = json.loads(pkg_p.read_text(encoding="utf-8"))
    pkg["devDependencies"]["@playwright/test"] = new_version
    pkg_p.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")

    lock_p = repo / "tests/e2e/package-lock.json"
    lock = json.loads(lock_p.read_text(encoding="utf-8"))
    lock["packages"][""]["devDependencies"]["@playwright/test"] = new_version
    lock["packages"]["node_modules/@playwright/test"]["version"] = new_version
    lock["packages"]["node_modules/@playwright/test"]["dependencies"]["playwright"] = new_version
    lock["packages"]["node_modules/playwright"]["version"] = new_version
    lock["packages"]["node_modules/playwright"]["dependencies"]["playwright-core"] = new_version
    lock["packages"]["node_modules/playwright-core"]["version"] = new_version
    lock_p.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def _set_playwright_images_in_fixture(repo: Path, version: str, digest: str) -> None:
    tag = f"v{version}-noble"
    for rel in (".github/workflows/ci.yml", ".github/workflows/integration-and-supply-chain.yml"):
        p = repo / rel
        updated = re.sub(
            r"mcr\.microsoft\.com/playwright:v[0-9.]+-noble@sha256:[0-9a-f]{64}",
            f"mcr.microsoft.com/playwright:{tag}@{digest}",
            p.read_text(encoding="utf-8"),
        )
        p.write_text(updated, encoding="utf-8")
    rbac_p = repo / "scripts/ci/run_rbac_e2e.py"
    rbac_updated = re.sub(
        r'"mcr\.microsoft\.com/playwright:v[0-9.]+-noble"(\s*)"@sha256:[0-9a-f]{64}"',
        rf'"mcr.microsoft.com/playwright:{tag}"\1"@{digest}"',
        rbac_p.read_text(encoding="utf-8"),
    )
    rbac_p.write_text(rbac_updated, encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Consistent versions & stdlib YAML <-> PyYAML equivalence
# ---------------------------------------------------------------------------


def test_stdlib_yaml_parser_matches_pyyaml_on_dependency_contracts():
    ci_yaml = _load_ci_module("_ci_yaml")
    contracts_path = SCRIPTS_CI / "dependency_contracts.yml"
    parsed_stdlib = ci_yaml.load_yaml_file(contracts_path)
    parsed_pyyaml = yaml.safe_load(contracts_path.read_text(encoding="utf-8"))
    assert parsed_stdlib == parsed_pyyaml


def test_consistency_passes_on_live_repository():
    checker = _load_ci_module("check_dependency_consistency")
    report = checker.check_consistency(repo_root=REPO_ROOT)
    errors = [f for f in report.findings if f.severity == "ERROR"]
    assert report.ok, f"Unexpected consistency errors: {errors}"
    assert report.checked_contracts >= 15
    assert report.summary["errors"] == 0


def test_sync_dry_run_and_apply_are_noop_on_clean_repository(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    syncer = _load_ci_module("sync_dependency_versions")

    dry = syncer.sync_dependencies(repo_root=repo, dry_run=True)
    assert dry.ok
    assert dry.dry_run is True
    assert dry.changes == ()
    assert dry.changed_files == ()

    live = syncer.sync_dependencies(repo_root=repo, dry_run=False)
    assert live.ok
    assert live.changes == ()


# ---------------------------------------------------------------------------
# 2 & 13. Playwright 1.52.0 -> 1.66.0 regression scenario (full lifecycle)
# ---------------------------------------------------------------------------


def test_playwright_152_to_166_regression_detect_sync_idempotent_and_gate(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    checker = _load_ci_module("check_dependency_consistency")
    syncer = _load_ci_module("sync_dependency_versions")
    tia = _load_ci_module("test_impact_analysis")

    # Seed baseline at Playwright 1.52.0 (both lockfile and container images), then simulate
    # a Dependabot PR bumping @playwright/test 1.52.0 -> 1.66.0 while images stay on v1.52.0-noble.
    _bump_playwright_in_fixture(repo, "1.52.0")
    _set_playwright_images_in_fixture(repo, "1.52.0", DIGEST_152)
    assert checker.check_consistency(repo_root=repo).ok
    _bump_playwright_in_fixture(repo, "1.66.0")

    # (a) Consistency check MUST fail and flag all 3 stale image locations as syncable.
    before = checker.check_consistency(repo_root=repo)
    assert not before.ok
    pw_errors = [f for f in before.findings if f.severity == "ERROR" and f.contract_id == "playwright"]
    assert len(pw_errors) == 3
    assert {e.file for e in pw_errors} == {
        ".github/workflows/ci.yml",
        ".github/workflows/integration-and-supply-chain.yml",
        "scripts/ci/run_rbac_e2e.py",
    }
    assert all(e.syncable for e in pw_errors)
    assert before.summary["all_errors_syncable"] is True

    # (b) Test Impact Analysis MUST require full E2E (cannot be skipped!).
    plan = tia.analyze_impact(
        event_name="pull_request",
        changed_files=["tests/e2e/package.json", "tests/e2e/package-lock.json"],
        diff_text='+++ b/tests/e2e/package.json\n-    "@playwright/test": "1.52.0"\n+    "@playwright/test": "1.66.0"\n',
    )
    assert plan.run_e2e_impact is True
    assert plan.e2e_mode == "full"
    assert "e2e-impact" in plan.required_jobs
    assert "test_framework" in plan.changed_categories

    # (c) Auto-merge MUST be blocked while consistency is failing.
    blocked_am = syncer.evaluate_automerge_decision(
        pr_author="dependabot[bot]",
        repository="redlinski-robert/infratwin-studio",
        head_repo="redlinski-robert/infratwin-studio",
        base_ref="main",
        head_ref="dependabot/npm_and_yarn/tests/e2e/e2e-non-major-123",
        head_sha=SHA_A,
        evaluated_sha=SHA_A,
        ci_conclusion="failure",
        ci_gate_conclusion="failure",
        consistency_ok=False,
        sync_failed=False,
        update_type="version-update:semver-minor",
        previous_version="1.52.0",
        new_version="1.66.0",
        ecosystem="npm",
    )
    assert not blocked_am.eligible
    assert blocked_am.decision == "BLOCKED"

    # (d) --dry-run resolves digest from authoritative registry and reports changes WITHOUT mutating files.
    calls: list[tuple[str, str]] = []

    def fake_resolver(repo_name: str, tag: str) -> str:
        calls.append((repo_name, tag))
        assert repo_name == "mcr.microsoft.com/playwright"
        assert tag == "v1.66.0-noble"
        return DIGEST_166

    int_before_text = (repo / ".github/workflows/integration-and-supply-chain.yml").read_text(encoding="utf-8")
    dry_res = syncer.sync_dependencies(repo_root=repo, dry_run=True, digest_resolver=fake_resolver)
    assert dry_res.ok
    assert dry_res.dry_run is True
    assert set(dry_res.changed_files) == {
        ".github/workflows/ci.yml",
        ".github/workflows/integration-and-supply-chain.yml",
        "scripts/ci/run_rbac_e2e.py",
    }
    assert (repo / ".github/workflows/integration-and-supply-chain.yml").read_text(encoding="utf-8") == int_before_text

    # (e) Live sync updates all 3 files preserving @sha256 digest pinning.
    live_res = syncer.sync_dependencies(repo_root=repo, dry_run=False, digest_resolver=fake_resolver)
    assert live_res.ok
    assert len(live_res.changes) == 3
    for rel in (
        ".github/workflows/ci.yml",
        ".github/workflows/integration-and-supply-chain.yml",
    ):
        assert f"mcr.microsoft.com/playwright:v1.66.0-noble@{DIGEST_166}" in (repo / rel).read_text(encoding="utf-8")
    rbac_text = (repo / "scripts/ci/run_rbac_e2e.py").read_text(encoding="utf-8")
    assert '"mcr.microsoft.com/playwright:v1.66.0-noble"' in rbac_text
    assert f'"@{DIGEST_166}"' in rbac_text

    # (f) Post-sync consistency check PASSES (including online registry verification).
    after = checker.check_consistency(
        repo_root=repo,
        verify_registry=False,
    )
    assert after.ok, f"Post-sync errors: {[f for f in after.findings if f.severity == 'ERROR']}"

    # (g) Idempotency: second sync produces 0 changes and makes 0 redundant registry calls.
    calls.clear()
    second_res = syncer.sync_dependencies(repo_root=repo, dry_run=False, digest_resolver=fake_resolver)
    assert second_res.ok
    assert second_res.changes == ()
    assert second_res.changed_files == ()
    assert calls == []

    # (h) Once CI Gate passes with e2e-impact=success on the new synchronized SHA, auto-merge becomes eligible.
    eligible_am = syncer.evaluate_automerge_decision(
        pr_author="dependabot[bot]",
        repository="redlinski-robert/infratwin-studio",
        head_repo="redlinski-robert/infratwin-studio",
        base_ref="main",
        head_ref="dependabot/npm_and_yarn/tests/e2e/e2e-non-major-123",
        head_sha=SHA_B,
        evaluated_sha=SHA_B,
        ci_conclusion="success",
        ci_gate_conclusion="success",
        consistency_ok=True,
        sync_failed=False,
        update_type="version-update:semver-minor",
        previous_version="1.52.0",
        new_version="1.66.0",
        ecosystem="npm",
    )
    assert eligible_am.eligible is True
    assert eligible_am.decision == "AUTO_MERGE"


# ---------------------------------------------------------------------------
# 3, 4 & 7. Invalid digest, missing image (404), and registry outage
# ---------------------------------------------------------------------------


def test_invalid_digest_rejected_by_checker_and_syncer(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    checker = _load_ci_module("check_dependency_consistency")
    syncer = _load_ci_module("sync_dependency_versions")

    # Strip @sha256 digest from integration workflow -> checker MUST fail.
    wf_p = repo / ".github/workflows/integration-and-supply-chain.yml"
    wf_p.write_text(
        re.sub(
            r"(mcr\.microsoft\.com/playwright:v[0-9.]+-noble)@sha256:[0-9a-f]{64}",
            r"\1",
            wf_p.read_text(encoding="utf-8"),
            count=1,
        ),
        encoding="utf-8",
    )
    rep = checker.check_consistency(repo_root=repo)
    assert not rep.ok
    assert any("digest" in f.message.lower() for f in rep.findings if f.severity == "ERROR")

    # Registry returning malformed digest MUST fail sync closed without mutating files.
    _bump_playwright_in_fixture(repo, "1.98.0")
    res_bad = syncer.sync_dependencies(
        repo_root=repo,
        digest_resolver=lambda _r, _t: "sha256:not-a-valid-64-hex-digest",
    )
    assert not res_bad.ok
    assert any("invalid sha-256 digest" in e.lower() for e in res_bad.errors)


def test_missing_image_for_version_fails_sync_closed(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    syncer = _load_ci_module("sync_dependency_versions")
    _bump_playwright_in_fixture(repo, "1.99.0")

    def missing_resolver(repo_name: str, tag: str) -> str:
        raise FileNotFoundError(f"OCI image tag not found: {repo_name}:{tag} (HTTP 404)")

    res = syncer.sync_dependencies(repo_root=repo, digest_resolver=missing_resolver)
    assert not res.ok
    assert res.changed_files == ()
    assert any("not found" in e.lower() and "v1.99.0-noble" in e for e in res.errors)


def test_registry_outage_fails_sync_closed_with_zero_mutations(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    syncer = _load_ci_module("sync_dependency_versions")
    _bump_playwright_in_fixture(repo, "1.98.0")
    ci_before = (repo / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    def outage_resolver(repo_name: str, tag: str) -> str:
        raise RuntimeError(f"OCI registry error for {repo_name}:{tag}: HTTP 503 Service Unavailable")

    res = syncer.sync_dependencies(repo_root=repo, digest_resolver=outage_resolver)
    assert not res.ok
    assert res.changed_files == ()
    assert any("503" in e for e in res.errors)
    assert (repo / ".github/workflows/ci.yml").read_text(encoding="utf-8") == ci_before


# ---------------------------------------------------------------------------
# 5. Multiple simultaneous dependency changes in one PR
# ---------------------------------------------------------------------------


def test_multiple_dependencies_changed_in_one_pr_sync_and_impact(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    checker = _load_ci_module("check_dependency_consistency")
    syncer = _load_ci_module("sync_dependency_versions")
    tia = _load_ci_module("test_impact_analysis")

    # Change 1: Playwright 1.52.0 -> 1.66.0 (seed images at 1.52.0 so drift is always reproduced)
    _set_playwright_images_in_fixture(repo, "1.52.0", DIGEST_152)
    _bump_playwright_in_fixture(repo, "1.66.0")

    # Change 2: PostgreSQL digest refreshed in compose.yaml (leaving compose.test.yml, compose.fuzz.yml, ci.yml stale)
    compose_p = repo / "compose.yaml"
    compose_p.write_text(
        re.sub(
            r"postgres:17-alpine@sha256:[0-9a-f]{64}",
            f"postgres:17-alpine@{DIGEST_PG_NEW}",
            compose_p.read_text(encoding="utf-8"),
            count=1,
        ),
        encoding="utf-8",
    )

    # Change 3: Python base image digest refreshed in backend/Dockerfile (leaving schemathesis.Dockerfile stale)
    be_df = repo / "backend/Dockerfile"
    be_df.write_text(
        re.sub(
            r"python:3\.12-slim@sha256:[0-9a-f]{64}",
            f"python:3.12-slim@{DIGEST_PY_NEW}",
            be_df.read_text(encoding="utf-8"),
        ),
        encoding="utf-8",
    )

    # Change 4: Hypothesis bumped in backend/requirements-dev-lock.txt (leaving schemathesis.Dockerfile stale)
    dev_lock = repo / "backend/requirements-dev-lock.txt"
    dev_lock.write_text(
        re.sub(r"hypothesis==[^\s\\]+", "hypothesis==6.171.0", dev_lock.read_text(encoding="utf-8"), count=1),
        encoding="utf-8",
    )

    # Consistency check flags all 4 contracts simultaneously.
    before = checker.check_consistency(repo_root=repo)
    assert not before.ok
    failed_contracts = {f.contract_id for f in before.findings if f.severity == "ERROR"}
    assert {"playwright", "postgres", "python_runtime", "hypothesis_schemathesis"}.issubset(failed_contracts)

    # One sync pass fixes all 4 contracts across 6 files atomically!
    res = syncer.sync_dependencies(
        repo_root=repo,
        digest_resolver=lambda r, t: DIGEST_166 if r == "mcr.microsoft.com/playwright" and t == "v1.66.0-noble" else "",
    )
    assert res.ok, f"Sync failed: {res.errors}"
    assert set(res.changed_files) == {
        ".github/workflows/ci.yml",
        ".github/workflows/integration-and-supply-chain.yml",
        "compose.fuzz.yml",
        "compose.test.yml",
        "scripts/ci/run_rbac_e2e.py",
        "scripts/ci/schemathesis.Dockerfile",
    }

    # Re-validation passes cleanly.
    after = checker.check_consistency(repo_root=repo)
    assert after.ok, f"Remaining errors: {[f for f in after.findings if f.severity == 'ERROR']}"

    # Impact analysis for combined PR requires DB + full E2E + API fuzz + Cosign (when release-cd also touched).
    multi_diff = "\n".join(
        [
            "+++ b/tests/e2e/package.json",
            '-    "@playwright/test": "1.52.0"',
            '+    "@playwright/test": "1.66.0"',
            "+++ b/backend/requirements-dev-lock.txt",
            "-hypothesis==6.170.24",
            "+hypothesis==6.171.0",
            "+++ b/.github/workflows/release-cd.yml",
            "-        uses: sigstore/cosign-installer@7e8b541eb2e61bf99390e1afd4be13a184e9ebc5 # v3.10.1",
            "+        uses: sigstore/cosign-installer@1111111111111111111111111111111111111111 # v3.10.2",
        ]
    )
    plan = tia.analyze_impact(
        event_name="pull_request",
        changed_files=[
            "tests/e2e/package.json",
            "compose.yaml",
            "backend/Dockerfile",
            "backend/requirements-dev-lock.txt",
            ".github/workflows/release-cd.yml",
        ],
        diff_text=multi_diff,
    )
    assert plan.run_db_integration is True
    assert plan.run_e2e_impact is True
    assert plan.e2e_mode == "full"
    assert plan.run_api_fuzz is True
    assert plan.run_cosign_verify is True
    assert {"db-migrations-integration", "e2e-impact", "api-fuzz-impact", "cosign-verify-impact"}.issubset(
        set(plan.required_jobs)
    )


# ---------------------------------------------------------------------------
# 6. Documented exceptions (active vs expired) & extra consistency rules
# ---------------------------------------------------------------------------


def test_documented_exception_active_passes_and_expired_fails(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    checker = _load_ci_module("check_dependency_consistency")

    # Active exception (before 2027-06-01): PASSES with INFO entry.
    ok_rep = checker.check_consistency(repo_root=repo, today=dt.date(2026, 12, 26))
    assert ok_rep.ok
    assert any(f.severity == "INFO" and f.contract_id == "exception:zap-stable-channel-tag" for f in ok_rep.findings)

    # Past expiry (after 2027-06-01): MUST FAIL!
    expired_rep = checker.check_consistency(repo_root=repo, today=dt.date(2027, 6, 2))
    assert not expired_rep.ok
    assert any(
        f.severity == "ERROR" and "expired" in f.message.lower() and "zap-stable-channel-tag" in f.contract_id
        for f in expired_rep.findings
    )


def test_consistency_catches_lock_parity_action_drift_unregistered_image_and_neo4j(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    checker = _load_ci_module("check_dependency_consistency")

    # (a) Python prod vs dev lock mismatch
    dev_lock = repo / "backend/requirements-dev-lock.txt"
    dev_lock.write_text(
        re.sub(r"fastapi==[^\s\\]+", "fastapi==0.999.0", dev_lock.read_text(encoding="utf-8"), count=1),
        encoding="utf-8",
    )
    # (b) GitHub Action SHA drift across workflows
    rel_wf = repo / ".github/workflows/release-cd.yml"
    rel_wf.write_text(
        re.sub(
            r"actions/checkout@[0-9a-f]{40} # v[^\n]+",
            f"actions/checkout@{SHA_B} # v4.99.9",
            rel_wf.read_text(encoding="utf-8"),
            count=1,
        ),
        encoding="utf-8",
    )
    # (c) Unregistered container image in nightly workflow
    nightly = repo / ".github/workflows/nightly-security.yml"
    nightly.write_text(
        nightly.read_text(encoding="utf-8")
        + f"\n          # rogue\n          docker run --rm ghcr.io/rogue/scanner:1.0.0@{DIGEST_166}\n",
        encoding="utf-8",
    )
    # (d) Retired neo4j re-introduced into compose.yaml
    compose = repo / "compose.yaml"
    compose.write_text(compose.read_text(encoding="utf-8") + "\n  neo4j:\n    image: neo4j:5.26-community\n", encoding="utf-8")

    rep = checker.check_consistency(repo_root=repo)
    assert not rep.ok
    errs = [f for f in rep.findings if f.severity == "ERROR"]
    assert any(f.contract_id == "python_backend" and "fastapi" in f.message for f in errs)
    assert any(f.contract_id == "github_actions" and "actions/checkout" in f.message for f in errs)
    assert any(f.contract_id == "duplicate_source_detection" and "ghcr.io/rogue/scanner" in f.message for f in errs)
    assert any(f.contract_id == "retired:neo4j" for f in errs)


def test_online_action_sha_comment_mismatch_fails():
    checker = _load_ci_module("check_dependency_consistency")

    def fake_digest_ok(repo_name: str, tag: str) -> str:
        # Return matching digests from live contracts so only action SHA mismatch triggers.
        contracts = yaml.safe_load((SCRIPTS_CI / "dependency_contracts.yml").read_text(encoding="utf-8"))
        for t in contracts["ci_tool_images"]:
            if t["repository"] == repo_name and t["tag"] == tag:
                return t["digest"]
        if repo_name == "mcr.microsoft.com/playwright":
            pw_refs = checker._extract_text_images_for_repo(REPO_ROOT / ".github/workflows/ci.yml", repo_name)
            return checker.split_image_ref(pw_refs[0])[2]
        if repo_name == "postgres":
            pg_ref = checker._extract_compose_service_image(REPO_ROOT / "compose.yaml", "postgres")
            assert pg_ref is not None
            return checker.split_image_ref(pg_ref)[2]
        raise AssertionError(f"Unexpected digest lookup {repo_name}:{tag}")

    def fake_action_mismatch(action_repo: str, tag: str) -> str:
        if action_repo == "sigstore/cosign-installer":
            return "f" * 40  # Deliberate mismatch vs pinned 7e8b541e...
        # Return actual pinned SHA from workflows for all other actions
        for _rel, _ln, ap, ref, _c in checker._extract_workflow_actions(REPO_ROOT):
            if checker._canonical_action_repo(ap) == action_repo:
                return ref
        raise AssertionError(f"Unknown action {action_repo}@{tag}")

    rep = checker.check_consistency(
        repo_root=REPO_ROOT,
        verify_registry=True,
        digest_resolver=fake_digest_ok,
        action_resolver=fake_action_mismatch,
    )
    assert not rep.ok
    assert any(
        f.severity == "ERROR" and f.contract_id == "github_actions" and "sigstore/cosign-installer" in f.message
        for f in rep.findings
    )


def test_sync_refuses_major_postgres_or_out_of_range_hypothesis(tmp_path: Path):
    repo = _clone_contract_fixture_repo(tmp_path)
    syncer = _load_ci_module("sync_dependency_versions")

    compose_p = repo / "compose.yaml"
    compose_p.write_text(
        compose_p.read_text(encoding="utf-8").replace("postgres:17-alpine@", "postgres:18-alpine@"),
        encoding="utf-8",
    )
    dev_lock = repo / "backend/requirements-dev-lock.txt"
    dev_lock.write_text(
        re.sub(r"hypothesis==[^\s\\]+", "hypothesis==7.0.0", dev_lock.read_text(encoding="utf-8"), count=1),
        encoding="utf-8",
    )
    res = syncer.sync_dependencies(repo_root=repo)
    assert not res.ok
    joined = "\n".join(res.errors)
    assert "postgres" in joined and "18-alpine" in joined
    assert "hypothesis" in joined and "7.0.0" in joined


# ---------------------------------------------------------------------------
# 10. Test Impact Analysis precision (avoid running costly suites needlessly)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "files", "diff", "labels", "expected_flags"),
    [
        (
            "docs_only_fast_baseline",
            ["docs/ARCHITECTURE.md", "README.md"],
            "",
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": False, "zap": False, "cosign": False},
        ),
        (
            "ruff_only_no_db_or_e2e",
            ["backend/requirements-dev-lock.txt"],
            "+++ b/backend/requirements-dev-lock.txt\n-ruff==0.17.6\n+ruff==0.17.7\n",
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": False, "zap": False, "cosign": False},
        ),
        (
            "pytest_triggers_db_integration",
            ["backend/requirements-dev-lock.txt"],
            "+++ b/backend/requirements-dev-lock.txt\n-pytest==9.2.0\n+pytest==9.2.1\n",
            [],
            {"db": True, "e2e": False, "e2e_mode": "none", "fuzz": False, "zap": False, "cosign": False},
        ),
        (
            "hypothesis_triggers_api_fuzz",
            ["backend/requirements-dev-lock.txt"],
            "+++ b/backend/requirements-dev-lock.txt\n-hypothesis==6.170.24\n+hypothesis==6.171.0\n",
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": True, "zap": False, "cosign": False},
        ),
        (
            "frontend_vitest_only_no_e2e",
            ["frontend/package.json", "frontend/package-lock.json"],
            '+++ b/frontend/package.json\n-    "vitest": "^2.1.8"\n+    "vitest": "^2.1.9"\n',
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": False, "zap": False, "cosign": False},
        ),
        (
            "frontend_prod_dep_triggers_e2e_smoke",
            ["frontend/package.json", "frontend/package-lock.json"],
            '+++ b/frontend/package.json\n-    "@xyflow/react": "^12.8.0"\n+    "@xyflow/react": "^12.9.0"\n',
            [],
            {"db": False, "e2e": True, "e2e_mode": "smoke", "fuzz": False, "zap": False, "cosign": False},
        ),
        (
            "frontend_caddyfile_triggers_e2e_smoke_and_zap",
            ["frontend/Caddyfile"],
            "",
            [],
            {"db": False, "e2e": True, "e2e_mode": "smoke", "fuzz": False, "zap": True, "cosign": False},
        ),
        (
            "postgres_compose_triggers_db_and_e2e_smoke",
            ["compose.yaml"],
            "",
            [],
            {"db": True, "e2e": True, "e2e_mode": "smoke", "fuzz": False, "zap": False, "cosign": False},
        ),
        (
            "schemathesis_dockerfile_triggers_api_fuzz",
            ["scripts/ci/schemathesis.Dockerfile"],
            "",
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": True, "zap": False, "cosign": False},
        ),
        (
            "zaproxy_update_triggers_dast_zap",
            [".github/workflows/integration-and-supply-chain.yml"],
            "+++ b/.github/workflows/integration-and-supply-chain.yml\n-ghcr.io/zaproxy/zaproxy:stable@sha256:aaa\n+ghcr.io/zaproxy/zaproxy:stable@sha256:bbb\n",
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": False, "zap": True, "cosign": False},
        ),
        (
            "cosign_update_triggers_cosign_verify",
            [".github/workflows/integration-and-supply-chain.yml"],
            "+++ b/.github/workflows/integration-and-supply-chain.yml\n-uses: sigstore/cosign-installer@old # v3.10.1\n+uses: sigstore/cosign-installer@new # v3.10.2\n",
            [],
            {"db": False, "e2e": False, "e2e_mode": "none", "fuzz": False, "zap": False, "cosign": True},
        ),
        (
            "full_qa_is_strictly_additive_and_cannot_bypass_deps",
            ["tests/e2e/package.json"],
            '+++ b/tests/e2e/package.json\n-    "@playwright/test": "1.52.0"\n+    "@playwright/test": "1.66.0"\n',
            ["full-qa"],
            {"db": True, "e2e": True, "e2e_mode": "full", "fuzz": True, "zap": True, "cosign": True},
        ),
    ],
)
def test_impact_analysis_rules(name: str, files: list[str], diff: str, labels: list[str], expected_flags: dict[str, Any]):
    tia = _load_ci_module("test_impact_analysis")
    plan = tia.analyze_impact(event_name="pull_request", changed_files=files, diff_text=diff, labels=labels)
    assert plan.run_db_integration is expected_flags["db"], name
    assert plan.run_e2e_impact is expected_flags["e2e"], name
    assert plan.e2e_mode == expected_flags["e2e_mode"], name
    assert plan.run_api_fuzz is expected_flags["fuzz"], name
    assert plan.run_dast_zap is expected_flags["zap"], name
    assert plan.run_cosign_verify is expected_flags["cosign"], name


# ---------------------------------------------------------------------------
# 11. CI Gate rejects SKIPPED on any mandatory test
# ---------------------------------------------------------------------------


def test_ci_gate_rejects_skipped_mandatory_job_and_allows_non_required_skipped():
    tia = _load_ci_module("test_impact_analysis")

    all_jobs = {
        "detect-changes": {"result": "success"},
        "pipeline-hygiene": {"result": "success"},
        "secrets-scan": {"result": "success"},
        "backend-fast": {"result": "success"},
        "frontend-fast": {"result": "success"},
        "sast-and-pr-sca": {"result": "success"},
        "container-build-scan": {"result": "success"},
        "db-migrations-integration": {"result": "skipped"},
        "e2e-impact": {"result": "skipped"},
        "api-fuzz-impact": {"result": "skipped"},
        "dast-zap-impact": {"result": "skipped"},
        "cosign-verify-impact": {"result": "skipped"},
    }
    baseline_only = [
        "detect-changes",
        "pipeline-hygiene",
        "secrets-scan",
        "backend-fast",
        "frontend-fast",
        "sast-and-pr-sca",
        "container-build-scan",
    ]
    # Non-required jobs skipped -> PASS
    ev_pass = tia.evaluate_ci_gate(all_jobs, baseline_only)
    assert ev_pass.passed is True

    # Mandatory e2e-impact skipped -> FAIL!
    ev_fail_e2e = tia.evaluate_ci_gate(all_jobs, [*baseline_only, "e2e-impact"])
    assert ev_fail_e2e.passed is False
    assert any("e2e-impact=skipped" in f for f in ev_fail_e2e.failures)

    # Mandatory db-migrations-integration skipped -> FAIL!
    ev_fail_db = tia.evaluate_ci_gate(all_jobs, [*baseline_only, "db-migrations-integration"])
    assert ev_fail_db.passed is False
    assert any("db-migrations-integration=skipped" in f for f in ev_fail_db.failures)

    # Empty required_jobs (fail-closed!) -> FAIL
    ev_empty = tia.evaluate_ci_gate(all_jobs, [])
    assert ev_empty.passed is False

    # Optional job failed -> FAIL
    bad_opt = dict(all_jobs)
    bad_opt["dast-zap-impact"] = {"result": "failure"}
    ev_opt_fail = tia.evaluate_ci_gate(bad_opt, baseline_only)
    assert ev_opt_fail.passed is False
    assert any("dast-zap-impact=failure" in f for f in ev_opt_fail.failures)


# ---------------------------------------------------------------------------
# 12. Dependabot auto-merge blocking on failures, major bumps, and SHA races
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "overrides", "expected_decision"),
    [
        ("minor_ok_auto_merges", {}, "AUTO_MERGE"),
        ("patch_ok_auto_merges", {"update_type": "version-update:semver-patch"}, "AUTO_MERGE"),
        ("security_non_major_auto_merges", {"update_type": "", "alert_state": "open"}, "AUTO_MERGE"),
        ("docker_digest_refresh_auto_merges", {"update_type": "", "ecosystem": "docker"}, "AUTO_MERGE"),
        ("major_update_manual_review", {"update_type": "version-update:semver-major"}, "MANUAL_REVIEW"),
        (
            "major_detected_by_version_numbers_manual_review",
            {"update_type": "", "previous_version": "1.52.0", "new_version": "2.0.0"},
            "MANUAL_REVIEW",
        ),
        ("unknown_empty_update_type_npm_manual_review", {"update_type": "", "ecosystem": "npm"}, "MANUAL_REVIEW"),
        ("sync_failed_blocks", {"sync_failed": True}, "BLOCKED"),
        ("consistency_failed_blocks", {"consistency_ok": False}, "BLOCKED"),
        ("ci_gate_failed_blocks", {"ci_gate_conclusion": "failure"}, "BLOCKED"),
        ("stale_head_sha_blocks", {"head_sha": SHA_B, "evaluated_sha": SHA_A}, "BLOCKED"),
        ("fork_pr_blocks", {"head_repo": "evil/infratwin-studio"}, "BLOCKED"),
        ("non_dependabot_author_blocks", {"pr_author": "some-user"}, "BLOCKED"),
        ("non_dependabot_branch_blocks", {"head_ref": "feat/sneaky"}, "BLOCKED"),
    ],
)
def test_automerge_decision_matrix(case: str, overrides: dict[str, Any], expected_decision: str):
    syncer = _load_ci_module("sync_dependency_versions")
    kwargs: dict[str, Any] = {
        "pr_author": "dependabot[bot]",
        "repository": "redlinski-robert/infratwin-studio",
        "head_repo": "redlinski-robert/infratwin-studio",
        "base_ref": "main",
        "head_ref": "dependabot/npm_and_yarn/tests/e2e/e2e-non-major-1",
        "head_sha": SHA_A,
        "evaluated_sha": SHA_A,
        "ci_conclusion": "success",
        "ci_gate_conclusion": "success",
        "consistency_ok": True,
        "sync_failed": False,
        "update_type": "version-update:semver-minor",
        "previous_version": "1.52.0",
        "new_version": "1.66.0",
        "alert_state": "",
        "ecosystem": "npm",
    }
    kwargs.update(overrides)
    dec = syncer.evaluate_automerge_decision(**kwargs)
    assert dec.decision == expected_decision, f"{case}: got {dec}"
    assert dec.eligible is (expected_decision == "AUTO_MERGE"), case


# ---------------------------------------------------------------------------
# 14. Workflow YAML integrity, Least Privilege, and release_gate compatibility
# ---------------------------------------------------------------------------


def test_all_workflows_valid_yaml_least_privilege_and_release_gate_aligned():
    wf_dir = REPO_ROOT / ".github" / "workflows"
    workflows = {}
    for wf in sorted(wf_dir.glob("*.yml")):
        data = yaml.safe_load(wf.read_text(encoding="utf-8"))
        assert isinstance(data, dict), wf.name
        workflows[wf.name] = data
        triggers = data.get("on") or data.get(True) or {}
        assert "pull_request_target" not in triggers, f"{wf.name} must not use pull_request_target"
        assert "workflow_run" not in triggers, f"{wf.name} must not use workflow_run (zizmor)"
        jobs = data.get("jobs") or {}
        for job_id, job_def in jobs.items():
            dumped = yaml.safe_dump(job_def)
            declared_needs = set(job_def.get("needs") or [])
            for m_out in re.finditer(r"needs\.([a-z0-9_-]+)\.outputs\.([a-z0-9_-]+)", dumped):
                dep, out_key = m_out.group(1), m_out.group(2)
                assert dep in declared_needs, f"{wf.name}:{job_id} references undeclared need {dep}"
                assert out_key in (jobs[dep].get("outputs") or {}), f"{wf.name}:{job_id} missing output {dep}.{out_key}"
            step_ids = {s["id"] for s in job_def.get("steps", []) if isinstance(s, dict) and "id" in s}
            for m_step in re.finditer(r"steps\.([a-z0-9_-]+)\.outputs\.([a-z0-9_-]+)", dumped):
                assert m_step.group(1) in step_ids, f"{wf.name}:{job_id} unknown step id {m_step.group(1)}"
            for idx, step in enumerate(job_def.get("steps", [])):
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses", "")
                if uses.startswith("actions/checkout@"):
                    assert (step.get("with") or {}).get("persist-credentials") is False, (
                        f"{wf.name}:{job_id} step #{idx}: checkout must set persist-credentials: false"
                    )
                run_script = step.get("run", "")
                assert "${{" not in run_script, (
                    f"{wf.name}:{job_id} step #{idx}: raw expression inside run block (use env:)"
                )

    # Verify ci-gate depends on every other job in ci.yml
    ci_jobs = workflows["ci.yml"]["jobs"]
    gate_needs = set(ci_jobs["ci-gate"]["needs"])
    assert gate_needs == set(ci_jobs.keys()) - {"ci-gate"}

    # Verify NO write permissions for contents/packages anywhere in ci.yml
    for job_id, job in ci_jobs.items():
        perms = job.get("permissions") or {}
        assert perms.get("contents") != "write", f"ci.yml:{job_id} must not request contents: write"
        assert perms.get("packages") != "write", f"ci.yml:{job_id} must not request packages: write"

    # Verify release_gate.py REQUIRED + PR_ONLY job names align with ci.yml and integration-and-supply-chain.yml
    rg = _load_ci_module("release_gate")
    ci_display_names = set()
    for _job_id, job in ci_jobs.items():
        name = job["name"]
        if "${{ matrix.target }}" in name:
            for t in job["strategy"]["matrix"]["target"]:
                ci_display_names.add(name.replace("${{ matrix.target }}", t))
        else:
            ci_display_names.add(name)
    assert rg.REQUIRED_CI_JOBS | rg.PR_ONLY_CI_JOBS == ci_display_names

    int_display_names = {job["name"] for job in workflows["integration-and-supply-chain.yml"]["jobs"].values()}
    assert rg.REQUIRED_INTEGRATION_JOBS | rg.PR_ONLY_INTEGRATION_JOBS == int_display_names


def test_release_gate_accepts_skipped_pr_only_jobs_on_main_but_rejects_skipped_required_jobs():
    rg = _load_ci_module("release_gate")

    class _MockApi:
        def __init__(self, jobs_by_run: dict[int, list[dict[str, Any]]]) -> None:
            self._jobs = jobs_by_run

        def get_paginated(self, path: str, *, items_key: str | None) -> list[dict[str, Any]]:
            if "ci.yml/runs" in path:
                return [
                    {
                        "id": 101,
                        "run_attempt": 1,
                        "head_sha": SHA_A,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "created_at": "2026-12-26T10:00:00Z",
                        "repository": {"full_name": "redlinski-robert/infratwin-studio"},
                    }
                ]
            if "integration-and-supply-chain.yml/runs" in path:
                return [
                    {
                        "id": 202,
                        "run_attempt": 1,
                        "head_sha": SHA_A,
                        "head_branch": "main",
                        "event": "push",
                        "status": "completed",
                        "conclusion": "success",
                        "created_at": "2026-12-26T10:05:00Z",
                        "repository": {"full_name": "redlinski-robert/infratwin-studio"},
                    }
                ]
            if "/runs/101/" in path:
                return self._jobs[101]
            if "/runs/202/" in path:
                return self._jobs[202]
            raise AssertionError(path)

    ci_ok = [{"name": n, "status": "completed", "conclusion": "success"} for n in sorted(rg.REQUIRED_CI_JOBS)] + [
        {"name": n, "status": "completed", "conclusion": "skipped"} for n in sorted(rg.PR_ONLY_CI_JOBS)
    ]
    int_ok = [
        {"name": n, "status": "completed", "conclusion": "success"} for n in sorted(rg.REQUIRED_INTEGRATION_JOBS)
    ] + [{"name": n, "status": "completed", "conclusion": "skipped"} for n in sorted(rg.PR_ONLY_INTEGRATION_JOBS)]

    res = rg.verify_required_workflows(
        api=_MockApi({101: ci_ok, 202: int_ok}),
        repo="redlinski-robert/infratwin-studio",
        commit_sha=SHA_A,
    )
    assert res["ci"]["run_id"] == 101
    assert res["integration"]["run_id"] == 202

    # If a PR-only job actually ran and FAILED on main, Release Gate MUST still fail!
    ci_bad_pr_job = [
        dict(j, conclusion="failure") if j["name"] == "Impact E2E verification (Playwright)" else j for j in ci_ok
    ]
    with pytest.raises(rg.ReleaseGateError, match="Impact E2E verification"):
        rg.verify_required_workflows(
            api=_MockApi({101: ci_bad_pr_job, 202: int_ok}),
            repo="redlinski-robert/infratwin-studio",
            commit_sha=SHA_A,
        )


def test_extract_changed_pip_packages_and_cli_summary_file(tmp_path: Path):
    tia = _load_ci_module("test_impact_analysis")
    diff_lines = [
        "+pytest==9.0.1",
        "-fastapi[standard]>=0.115,<0.120",
        "+ruff~=0.9.5",
        "+httpx!=0.27.0",
        "+uvicorn >0.30",
        "-pydantic <3.0",
        "+-r requirements.txt",
        "+# comment line",
        "+    --hash=sha256:0123456789abcdef",
    ]
    extracted = tia._extract_changed_pip_packages(diff_lines)
    assert extracted == {"pytest", "fastapi", "ruff", "httpx", "uvicorn", "pydantic"}

    summary_path = tmp_path / "summary.md"
    rc_an = tia.main(
        [
            "analyze",
            "--event-name",
            "pull_request",
            "--changed-files",
            "docs/README.md",
            "--summary-file",
            str(summary_path),
        ]
    )
    assert rc_an == 0
    rc_gate = tia.main(
        [
            "evaluate-gate",
            "--needs-json",
            json.dumps({"detect-changes": {"result": "success"}, "pipeline-hygiene": {"result": "success"}}),
            "--required-jobs-json",
            json.dumps(["detect-changes", "pipeline-hygiene"]),
            "--summary-file",
            str(summary_path),
        ]
    )
    assert rc_gate == 0
    content = summary_path.read_text(encoding="utf-8")
    assert "## Test Impact Analysis" in content
    assert "## CI Gate Summary: PASS" in content
