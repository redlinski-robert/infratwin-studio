"""Regression and security tests for InfraTwin Studio Release CD pipeline (ADR-009).

Covers all 12 mandatory release scenarios plus workflow-YAML contract checks:
  1. Valid Release Candidate (RC) path (`verify -> promote-staging -> [prod skipped] -> publish Pre-release`).
  2. Valid Stable Release path (`verify -> promote-staging -> promote-production [manual approval] -> publish Stable`).
  3. Missing Git tag on remote (`origin`) + mandatory `gh release create --verify-tag`.
  4. Invalid SemVer tags (leading zeros, missing patch, empty identifiers, build metadata, injection).
  5. Tag pointing to a commit outside `origin/main` history (+ unauthorized `workflow_dispatch` branch).
  6. Missing/failed/PR-only/skipped-job `ci.yml` (`CI Gate`) for the exact target SHA (+ API fail-closed).
  7. Failed/missing/skipped-job `integration-and-supply-chain.yml` for the exact target SHA.
  8. Invalid/missing Cosign signatures, SLSA Provenance, CycloneDX SBOM attestations, or OCI commit labels.
  9. Failed `promote-staging` blocks both `promote-production` and `publish-github-release`.
 10. Missing/rejected `production` approval blocks `publish-github-release` for stable releases.
 11. Safe idempotent re-run for an existing verified release without overwriting content (and fail-closed on mismatch).
 12. Blocking attempts to overwrite an existing versioned GHCR image tag with a different digest.
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest
import yaml

GIT_BIN = shutil.which("git") or "git"

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_CI = REPO_ROOT / "scripts" / "ci"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

REPO = "redlinski-robert/infratwin-studio"
SHA_MAIN = "a" * 40
SHA_OTHER = "b" * 40
BE_DIGEST_A = "sha256:" + "1" * 64
FE_DIGEST_A = "sha256:" + "2" * 64
BE_DIGEST_B = "sha256:" + "3" * 64
FE_DIGEST_B = "sha256:" + "4" * 64
BE_NAME = "ghcr.io/redlinski-robert/infratwin-backend"
FE_NAME = "ghcr.io/redlinski-robert/infratwin-frontend"


def _load_ci_module(name: str):
    path = SCRIPTS_CI / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"ci_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_workflow(filename: str) -> dict[str, Any]:
    raw = (WORKFLOWS_DIR / filename).read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    assert isinstance(data, dict)
    return data


def _eval_gha_job_if(
    expr: str | None,
    *,
    needs: dict[str, dict[str, Any]],
    cancelled: bool = False,
) -> bool:
    """Evaluate a GitHub Actions job `if:` expression faithfully (including implicit `success()`)."""
    if expr is None:
        return (not cancelled) and all(info["result"] == "success" for info in needs.values())

    e = " ".join(expr.split())
    has_status_fn = any(fn in e for fn in ("success()", "failure()", "always()", "cancelled()"))
    implicit_success = (not cancelled) and all(info["result"] == "success" for info in needs.values())

    def _lookup_need(match: re.Match[str]) -> str:
        job_id = match.group(1)
        field = match.group(2)
        subkey = match.group(3)
        if field == "result":
            return repr(needs[job_id]["result"])
        assert field == "outputs" and subkey is not None
        return repr(needs[job_id].get("outputs", {}).get(subkey, ""))

    py_expr = re.sub(
        r"needs\.([a-zA-Z0-9_-]+)\.(result|outputs)(?:\.([a-zA-Z0-9_-]+))?",
        _lookup_need,
        e,
    )
    py_expr = py_expr.replace("&&", " and ").replace("||", " or ")
    py_expr = py_expr.replace("!cancelled()", repr(not cancelled))
    py_expr = py_expr.replace("cancelled()", repr(cancelled))
    py_expr = py_expr.replace("success()", repr(implicit_success))
    py_expr = py_expr.replace("always()", "True")
    py_expr = py_expr.replace("failure()", repr(any(info["result"] == "failure" for info in needs.values())))

    # Strictly validate characters before evaluation (test-only parser over repository workflow YAML).
    assert re.fullmatch(r"[A-Za-z0-9_'\"=!<>\s().,_-]+", py_expr), f"Unexpected expression tokens: {py_expr}"
    val = bool(eval(py_expr, {"__builtins__": {}}, {}))  # noqa: S307
    if not has_status_fn:
        return implicit_success and val
    return val


class FakeGitHubApi:
    """Deterministic in-memory mock matching `release_gate.GitHubApiClient` interface."""

    def __init__(
        self,
        *,
        paginated: dict[str, list[dict[str, Any]]] | None = None,
        optional_json: dict[str, Any | None] | None = None,
        downloads: dict[str, bytes] | None = None,
        error_paths: dict[str, Exception] | None = None,
    ) -> None:
        self.paginated = paginated or {}
        self.optional_json = optional_json or {}
        self.downloads = downloads or {}
        self.error_paths = error_paths or {}
        self.calls: list[str] = []

    def _check_error(self, path: str) -> None:
        for prefix, exc in self.error_paths.items():
            if path.startswith(prefix):
                raise exc

    def get_paginated(self, path: str, *, items_key: str | None) -> list[dict[str, Any]]:
        self.calls.append(f"PAGINATED:{path}")
        self._check_error(path)
        if path in self.paginated:
            return list(self.paginated[path])
        return []

    def get_json_optional(self, path: str) -> Any | None:
        self.calls.append(f"OPTIONAL:{path}")
        self._check_error(path)
        return self.optional_json.get(path)

    def download_bytes(self, path: str) -> bytes:
        self.calls.append(f"DOWNLOAD:{path}")
        self._check_error(path)
        if path not in self.downloads:
            raise AssertionError(f"Unexpected download path: {path}")
        return self.downloads[path]


def _git(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [GIT_BIN, *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def _make_git_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """Create a real local Git repository with a `main` commit (`origin/main`) and an unmerged branch commit."""
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    _git("init", "--initial-branch=main", cwd=work)
    _git("config", "user.name", "Release Test", cwd=work)
    _git("config", "user.email", "release-test@example.invalid", cwd=work)

    (work / "README.md").write_text("main commit 1\n", encoding="utf-8")
    _git("add", "README.md", cwd=work)
    _git("commit", "-m", "init main", cwd=work)
    main_sha = _git("rev-parse", "HEAD", cwd=work).stdout.strip()
    _git("update-ref", "refs/remotes/origin/main", main_sha, cwd=work)

    _git("checkout", "-b", "feat/unmerged", cwd=work)
    (work / "feature.txt").write_text("not on main\n", encoding="utf-8")
    _git("add", "feature.txt", cwd=work)
    _git("commit", "-m", "unmerged feature", cwd=work)
    feature_sha = _git("rev-parse", "HEAD", cwd=work).stdout.strip()

    _git("checkout", "main", cwd=work)
    return work, main_sha, feature_sha


def _make_passing_workflows_api(mod, commit_sha: str) -> FakeGitHubApi:
    ci_runs_path = f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha={commit_sha}&per_page=100"
    ci_jobs_path = f"repos/{REPO}/actions/runs/1001/attempts/1/jobs?per_page=100"
    int_runs_path = (
        f"repos/{REPO}/actions/workflows/integration-and-supply-chain.yml/runs?head_sha={commit_sha}&per_page=100"
    )
    int_jobs_path = f"repos/{REPO}/actions/runs/2001/attempts/1/jobs?per_page=100"

    return FakeGitHubApi(
        paginated={
            ci_runs_path: [
                {
                    "id": 1001,
                    "run_attempt": 1,
                    "head_sha": commit_sha,
                    "head_branch": "main",
                    "event": "push",
                    "status": "completed",
                    "conclusion": "success",
                    "created_at": "2026-12-23T10:00:00Z",
                    "repository": {"full_name": REPO},
                    "html_url": f"https://github.com/{REPO}/actions/runs/1001",
                }
            ],
            ci_jobs_path: [
                {"name": name, "status": "completed", "conclusion": "success"}
                for name in sorted(mod.REQUIRED_CI_JOBS)
            ],
            int_runs_path: [
                {
                    "id": 2001,
                    "run_attempt": 1,
                    "head_sha": commit_sha,
                    "head_branch": "main",
                    "event": "push",
                    "status": "completed",
                    "conclusion": "success",
                    "created_at": "2026-12-23T10:05:00Z",
                    "repository": {"full_name": REPO},
                    "html_url": f"https://github.com/{REPO}/actions/runs/2001",
                }
            ],
            int_jobs_path: [
                {"name": name, "status": "completed", "conclusion": "success"}
                for name in sorted(mod.REQUIRED_INTEGRATION_JOBS)
            ],
        }
    )


def _create_bundle(tmp_path: Path, release_tag: str, *, is_prerelease: bool, commit_sha: str = SHA_MAIN) -> Path:
    bundle = tmp_path / "bundle"
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / f"infratwin-backend-{release_tag}.cdx.json").write_text('{"bomFormat":"CycloneDX"}\n', encoding="utf-8")
    (bundle / f"infratwin-frontend-{release_tag}.cdx.json").write_text('{"bomFormat":"CycloneDX"}\n', encoding="utf-8")
    (bundle / "compose.release.yml").write_text("services: {}\n", encoding="utf-8")
    manifest = {
        "release_tag": release_tag,
        "source_commit_sha": commit_sha,
        "is_prerelease": is_prerelease,
        "backend": f"{BE_NAME}@{BE_DIGEST_A}",
        "frontend": f"{FE_NAME}@{FE_DIGEST_A}",
    }
    (bundle / "release-digests.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (bundle / "SHA256SUMS").write_text("deadbeef  release-digests.json\n", encoding="utf-8")
    return bundle


# ============================================================================
# WORKFLOW YAML CONTRACT & SYNCHRONIZATION TESTS
# ============================================================================


def test_release_cd_workflow_structure_permissions_and_inputs():
    wf = _load_workflow("release-cd.yml")
    on_cfg = wf.get("on") or wf.get(True)
    assert isinstance(on_cfg, dict)

    # Manual dispatch keeps only `release_tag`; forbidden overrides removed.
    dispatch_inputs = on_cfg["workflow_dispatch"]["inputs"]
    assert set(dispatch_inputs.keys()) == {"release_tag"}
    assert dispatch_inputs["release_tag"]["required"] is True
    assert "source_sha" not in dispatch_inputs
    assert "promote_production" not in dispatch_inputs

    # Least-privilege permissions: empty top-level + minimal per-job scopes.
    assert wf["permissions"] == {}
    jobs = wf["jobs"]
    assert jobs["verify-release-candidate"]["permissions"] == {
        "contents": "read",
        "actions": "read",
        "packages": "read",
        "attestations": "read",
    }
    assert jobs["promote-staging"]["permissions"] == {"contents": "read", "packages": "write"}
    assert jobs["promote-production"]["permissions"] == {
        "contents": "read",
        "packages": "write",
        "attestations": "read",
    }
    assert jobs["publish-github-release"]["permissions"] == {"contents": "write", "id-token": "write"}

    # Distinct concurrency groups: per-tag run + serialized staging & production channels.
    assert "release-cd-run-" in wf["concurrency"]["group"]
    assert wf["concurrency"]["cancel-in-progress"] is False
    assert jobs["promote-staging"]["concurrency"] == {
        "group": "release-cd-channel-staging",
        "cancel-in-progress": False,
    }
    assert jobs["promote-production"]["concurrency"] == {
        "group": "release-cd-channel-production",
        "cancel-in-progress": False,
    }

    # Exact environment assignments and dependencies.
    assert jobs["promote-staging"]["environment"] == "staging"
    assert jobs["promote-production"]["environment"] == "production"
    assert jobs["promote-production"]["needs"] == ["verify-release-candidate", "promote-staging"]
    assert jobs["publish-github-release"]["needs"] == [
        "verify-release-candidate",
        "promote-staging",
        "promote-production",
    ]

    # Every checkout uses persist-credentials: false and every action is 40-char SHA pinned.
    for job_name, job in jobs.items():
        for step in job["steps"]:
            uses = step.get("uses")
            if uses:
                _, sha = uses.rsplit("@", 1)
                assert re.fullmatch(r"[0-9a-f]{40}", sha), f"{job_name}: unpinned action {uses}"
                if uses.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False


def test_required_workflow_job_names_stay_synced_with_ci_and_integration_workflows():
    mod = _load_ci_module("release_gate")

    ci_wf = _load_workflow("ci.yml")
    expected_ci: set[str] = set()
    for job in ci_wf["jobs"].values():
        name = job["name"]
        if "${{ matrix.target }}" in name:
            for target in job["strategy"]["matrix"]["target"]:
                expected_ci.add(name.replace("${{ matrix.target }}", target))
        else:
            expected_ci.add(name)
    assert mod.REQUIRED_CI_JOBS.isdisjoint(mod.PR_ONLY_CI_JOBS)
    assert (mod.REQUIRED_CI_JOBS | mod.PR_ONLY_CI_JOBS) == frozenset(expected_ci)

    int_wf = _load_workflow("integration-and-supply-chain.yml")
    expected_int = {job["name"] for job in int_wf["jobs"].values()}
    assert mod.REQUIRED_INTEGRATION_JOBS.isdisjoint(mod.PR_ONLY_INTEGRATION_JOBS)
    assert (mod.REQUIRED_INTEGRATION_JOBS | mod.PR_ONLY_INTEGRATION_JOBS) == frozenset(expected_int)


def test_release_cd_workflow_outputs_step_ids_and_template_injection_safety():
    wf = _load_workflow("release-cd.yml")
    jobs = wf["jobs"]

    for job_id, job_def in jobs.items():
        dumped = yaml.safe_dump(job_def)
        declared_needs = set(job_def.get("needs") or [])
        for match in re.finditer(r"needs\.([a-z0-9_-]+)\.outputs\.([a-z0-9_-]+)", dumped):
            dep, out_key = match.group(1), match.group(2)
            assert dep in declared_needs, f"{job_id}: references needs.{dep} not declared in needs"
            assert out_key in (jobs[dep].get("outputs") or {}), f"{job_id}: missing output {dep}.{out_key}"

        step_ids = {step["id"] for step in job_def.get("steps", []) if "id" in step}
        for match in re.finditer(r"steps\.([a-z0-9_-]+)\.outputs\.([a-z0-9_-]+)", dumped):
            sid = match.group(1)
            assert sid in step_ids, f"{job_id}: references unknown step id {sid}"

        for idx, step in enumerate(job_def.get("steps", [])):
            run_script = step.get("run", "")
            assert "${{" not in run_script, f"{job_id} step #{idx}: raw expression inside run block (use env:)"

    # Verify every step output referenced in verify-release-candidate is emitted by scripts/ci/release_gate.py.
    gate_src = (SCRIPTS_CI / "release_gate.py").read_text(encoding="utf-8")
    for out_key in (
        "release_tag",
        "is_prerelease",
        "source_commit_sha",
        "short_sha",
        "backend_name",
        "frontend_name",
        "bundle_artifact_name",
        "backend_ref",
        "frontend_ref",
        "backend_digest",
        "frontend_digest",
    ):
        assert f'"{out_key}"' in gate_src, f"release_gate.py does not emit expected output key {out_key!r}"


# ============================================================================
# SCENARIOS 1, 2, 9, 10: WORKFLOW GRAPH EVALUATION (RC, STABLE, STAGING FAIL, PROD UNAPPROVED)
# ============================================================================


def test_scenario_1_valid_rc_workflow_graph_and_staging_promotion():
    wf = _load_workflow("release-cd.yml")
    prod_if = wf["jobs"]["promote-production"]["if"]
    pub_if = wf["jobs"]["publish-github-release"]["if"]

    # RC succeeds verify & staging -> promote-production MUST be skipped, publish MUST run.
    prod_runs = _eval_gha_job_if(
        prod_if,
        needs={
            "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": "true"}},
            "promote-staging": {"result": "success", "outputs": {}},
        },
    )
    assert prod_runs is False

    pub_runs = _eval_gha_job_if(
        pub_if,
        needs={
            "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": "true"}},
            "promote-staging": {"result": "success", "outputs": {}},
            "promote-production": {"result": "skipped", "outputs": {}},
        },
    )
    assert pub_runs is True

    # Promote-staging tags `:staging` and `:v0.3.0-rc.1`, NEVER `:latest`.
    mod = _load_ci_module("release_gate")
    tag_store: dict[str, str] = {}

    def runner(cmd: list[str], cwd: Path | None):
        if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            ref = cmd[4]
            if ref in tag_store:
                return mod.CommandResult(0, f"Digest: {tag_store[ref]}\n", "")
            return mod.CommandResult(1, "", f"ERROR: {ref}: not found")
        if cmd[:4] == ["docker", "buildx", "imagetools", "create"]:
            target = cmd[6]
            src = cmd[7]
            tag_store[target] = src.split("@", 1)[1]
            return mod.CommandResult(0, "", "")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    res = mod.promote_staging_tags(
        backend_name=BE_NAME,
        frontend_name=FE_NAME,
        backend_digest=BE_DIGEST_A,
        frontend_digest=FE_DIGEST_A,
        release_tag="v0.3.0-rc.1",
        is_prerelease=True,
        runner=runner,
    )
    assert res["backend_version_tag"] == "created"
    assert res["frontend_version_tag"] == "created"
    assert tag_store == {
        f"{BE_NAME}:staging": BE_DIGEST_A,
        f"{FE_NAME}:staging": FE_DIGEST_A,
        f"{BE_NAME}:v0.3.0-rc.1": BE_DIGEST_A,
        f"{FE_NAME}:v0.3.0-rc.1": FE_DIGEST_A,
    }
    assert f"{BE_NAME}:latest" not in tag_store
    assert f"{FE_NAME}:latest" not in tag_store

    # Defense-in-depth: promote_production_tags refuses RC even if invoked directly.
    with pytest.raises(mod.ReleaseGateError, match="prerelease"):
        mod.promote_production_tags(
            backend_name=BE_NAME,
            frontend_name=FE_NAME,
            backend_digest=BE_DIGEST_A,
            frontend_digest=FE_DIGEST_A,
            release_tag="v0.3.0-rc.1",
            is_prerelease=True,
            runner=runner,
        )


def test_scenario_2_valid_stable_workflow_graph_and_promotions():
    wf = _load_workflow("release-cd.yml")
    prod_if = wf["jobs"]["promote-production"]["if"]
    pub_if = wf["jobs"]["publish-github-release"]["if"]

    prod_runs = _eval_gha_job_if(
        prod_if,
        needs={
            "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": "false"}},
            "promote-staging": {"result": "success", "outputs": {}},
        },
    )
    assert prod_runs is True

    pub_runs = _eval_gha_job_if(
        pub_if,
        needs={
            "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": "false"}},
            "promote-staging": {"result": "success", "outputs": {}},
            "promote-production": {"result": "success", "outputs": {}},
        },
    )
    assert pub_runs is True

    mod = _load_ci_module("release_gate")
    tag_store: dict[str, str] = {}

    def runner(cmd: list[str], cwd: Path | None):
        if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            ref = cmd[4]
            if ref in tag_store:
                return mod.CommandResult(0, f"Digest: {tag_store[ref]}\n", "")
            return mod.CommandResult(1, "", f"ERROR: {ref}: manifest unknown")
        if cmd[:4] == ["docker", "buildx", "imagetools", "create"]:
            target = cmd[6]
            src = cmd[7]
            tag_store[target] = src.split("@", 1)[1]
            return mod.CommandResult(0, "", "")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    # Staging for stable tags ONLY `:staging`, NOT `:v0.3.0` and NOT `:latest`.
    stg_res = mod.promote_staging_tags(
        backend_name=BE_NAME,
        frontend_name=FE_NAME,
        backend_digest=BE_DIGEST_A,
        frontend_digest=FE_DIGEST_A,
        release_tag="v0.3.0",
        is_prerelease=False,
        runner=runner,
    )
    assert stg_res["backend_version_tag"] == "not_applicable"
    assert set(tag_store.keys()) == {f"{BE_NAME}:staging", f"{FE_NAME}:staging"}

    # Production for stable tags `:v0.3.0` and `:latest`.
    prod_res = mod.promote_production_tags(
        backend_name=BE_NAME,
        frontend_name=FE_NAME,
        backend_digest=BE_DIGEST_A,
        frontend_digest=FE_DIGEST_A,
        release_tag="v0.3.0",
        is_prerelease=False,
        runner=runner,
    )
    assert prod_res["backend_version_tag"] == "created"
    assert prod_res["frontend_version_tag"] == "created"
    assert tag_store[f"{BE_NAME}:v0.3.0"] == BE_DIGEST_A
    assert tag_store[f"{FE_NAME}:v0.3.0"] == FE_DIGEST_A
    assert tag_store[f"{BE_NAME}:latest"] == BE_DIGEST_A
    assert tag_store[f"{FE_NAME}:latest"] == FE_DIGEST_A


def test_scenario_9_failed_staging_blocks_production_and_release():
    wf = _load_workflow("release-cd.yml")
    prod_if = wf["jobs"]["promote-production"]["if"]
    pub_if = wf["jobs"]["publish-github-release"]["if"]

    for is_pre in ("true", "false"):
        assert (
            _eval_gha_job_if(
                prod_if,
                needs={
                    "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": is_pre}},
                    "promote-staging": {"result": "failure", "outputs": {}},
                },
            )
            is False
        )
        assert (
            _eval_gha_job_if(
                pub_if,
                needs={
                    "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": is_pre}},
                    "promote-staging": {"result": "failure", "outputs": {}},
                    "promote-production": {"result": "skipped", "outputs": {}},
                },
            )
            is False
        )


@pytest.mark.parametrize("prod_result", ["failure", "cancelled", "skipped"])
def test_scenario_10_unapproved_or_failed_production_blocks_stable_release(prod_result: str):
    wf = _load_workflow("release-cd.yml")
    pub_if = wf["jobs"]["publish-github-release"]["if"]

    pub_runs = _eval_gha_job_if(
        pub_if,
        needs={
            "verify-release-candidate": {"result": "success", "outputs": {"is_prerelease": "false"}},
            "promote-staging": {"result": "success", "outputs": {}},
            "promote-production": {"result": prod_result, "outputs": {}},
        },
        cancelled=(prod_result == "cancelled"),
    )
    assert pub_runs is False


# ============================================================================
# SCENARIOS 3, 4, 5: SEMVER, GIT TAG EXISTENCE, ANNOTATED TAGS, MAIN ANCESTRY, BRANCH GUARD
# ============================================================================


@pytest.mark.parametrize(
    "bad_tag",
    [
        "",
        "0.3.0",
        "v01.2.3",
        "v1.02.3",
        "v1.2.03",
        "v1.2",
        "v1.2.3.4",
        "v1.2.3-",
        "v1.2.3-rc.01",
        "v1.2.3-rc..1",
        "v1.2.3-.rc.1",
        "v1.2.3-rc.1.",
        "v1.2.3+build.1",
        "v1.2.3;rm -rf /",
        " v1.2.3",
        "v1.2.3 ",
        "v1.2.3-" + "a" * 130,
    ],
)
def test_scenario_4_invalid_semver_rejected(bad_tag: str):
    mod = _load_ci_module("release_gate")
    with pytest.raises(mod.ReleaseGateError):
        mod.validate_semver_tag(bad_tag)


@pytest.mark.parametrize(
    ("good_tag", "expected_prerelease"),
    [
        ("v0.3.0", False),
        ("v1.0.0", False),
        ("v2.10.3-rc.1", True),
        ("v0.3.0-alpha.0", True),
        ("v1.2.3-beta-1.2", True),
    ],
)
def test_valid_semver_accepted(good_tag: str, expected_prerelease: bool):
    mod = _load_ci_module("release_gate")
    tag, is_pre = mod.validate_semver_tag(good_tag)
    assert tag == good_tag
    assert is_pre is expected_prerelease


def test_scenario_3_and_5_git_tag_existence_annotated_deref_and_main_ancestry(tmp_path: Path):
    mod = _load_ci_module("release_gate")
    work, main_sha, feature_sha = _make_git_repo(tmp_path)
    remote_tags: set[str] = set()
    seen_git_cmds: list[list[str]] = []

    def git_runner(cmd: list[str], cwd: Path | None):
        seen_git_cmds.append(cmd)
        assert cwd is not None
        subcmd = cmd[1]
        if subcmd == "ls-remote":
            # Produce exact `git ls-remote --tags origin` output from real Git tag objects pushed to `remote_tags`.
            show = subprocess.run(
                [GIT_BIN, "show-ref", "--tags", "-d"],
                cwd=cwd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            requested = set(cmd[cmd.index("--") + 1 :])
            lines = []
            for line in show.stdout.splitlines():
                sha, ref = line.split()
                tag_name = ref.removeprefix("refs/tags/").removesuffix("^{}")
                if tag_name in remote_tags and ref in requested:
                    lines.append(f"{sha}\t{ref}")
            return mod.CommandResult(0, "\n".join(lines) + ("\n" if lines else ""), "")
        if subcmd == "fetch":
            return mod.CommandResult(0, "", "")
        proc = subprocess.run(
            [GIT_BIN, *cmd[1:]],
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        return mod.CommandResult(proc.returncode, proc.stdout, proc.stderr)

    # Scenario 3: Missing Git tag on remote fails closed (even if a local-only tag exists!).
    _git("tag", "v0.9.9", main_sha, cwd=work)
    with pytest.raises(mod.ReleaseGateError, match="does not exist in remote repository"):
        mod.verify_git_tag_and_main_ancestry(
            release_tag="v0.9.9",
            event_name="workflow_dispatch",
            github_sha=main_sha,
            repo_dir=work,
            runner=git_runner,
        )

    # Lightweight tag pushed to remote on main -> succeeds.
    _git("tag", "v0.3.0-rc.1", main_sha, cwd=work)
    remote_tags.add("v0.3.0-rc.1")
    resolved_lw = mod.verify_git_tag_and_main_ancestry(
        release_tag="v0.3.0-rc.1",
        event_name="push",
        github_sha=main_sha,
        repo_dir=work,
        runner=git_runner,
    )
    assert resolved_lw == main_sha

    # Annotated tag pushed to remote on main -> dereferences to commit SHA (even when push github.sha is tag object SHA!).
    _git("tag", "-a", "v0.3.0", "-m", "Stable v0.3.0", main_sha, cwd=work)
    remote_tags.add("v0.3.0")
    tag_obj_sha = _git("rev-parse", "refs/tags/v0.3.0", cwd=work).stdout.strip()
    assert tag_obj_sha != main_sha

    resolved_ann_tag_sha = mod.verify_git_tag_and_main_ancestry(
        release_tag="v0.3.0",
        event_name="push",
        github_sha=tag_obj_sha,
        repo_dir=work,
        runner=git_runner,
    )
    assert resolved_ann_tag_sha == main_sha

    resolved_ann_dispatch = mod.verify_git_tag_and_main_ancestry(
        release_tag="v0.3.0",
        event_name="workflow_dispatch",
        github_sha="",
        repo_dir=work,
        runner=git_runner,
    )
    assert resolved_ann_dispatch == main_sha

    # Tag retargeting TOCTOU on push (github.sha doesn't match tag target) -> rejected.
    with pytest.raises(mod.ReleaseGateError, match="does not match triggering push SHA"):
        mod.verify_git_tag_and_main_ancestry(
            release_tag="v0.3.0",
            event_name="push",
            github_sha=feature_sha,
            repo_dir=work,
            runner=git_runner,
        )

    # Scenario 5: Tag pointing to a commit NOT on origin/main -> fails closed.
    _git("tag", "-a", "v0.3.1-rc.1", "-m", "Off main", feature_sha, cwd=work)
    remote_tags.add("v0.3.1-rc.1")
    with pytest.raises(mod.ReleaseGateError, match="NOT in origin/main history"):
        mod.verify_git_tag_and_main_ancestry(
            release_tag="v0.3.1-rc.1",
            event_name="workflow_dispatch",
            github_sha="",
            repo_dir=work,
            runner=git_runner,
        )

    # Shallow clone rejected fail-closed.
    def shallow_runner(cmd: list[str], cwd: Path | None):
        return mod.CommandResult(0, "true\n", "")

    with pytest.raises(mod.ReleaseGateError, match="Shallow Git clone"):
        mod.verify_git_tag_and_main_ancestry(
            release_tag="v0.3.0",
            event_name="workflow_dispatch",
            github_sha="",
            repo_dir=work,
            runner=shallow_runner,
        )


def test_scenario_5_unauthorized_workflow_dispatch_branch_blocked():
    mod = _load_ci_module("release_gate")
    with pytest.raises(mod.ReleaseGateError, match="Unauthorized workflow_dispatch ref"):
        mod.resolve_trigger_coordinates(
            event_name="workflow_dispatch",
            github_ref="refs/heads/feat/rogue-branch",
            ref_name="feat/rogue-branch",
            input_tag="v0.3.0",
            repo_owner="redlinski-robert",
        )

    # Authorized main dispatch succeeds.
    coords = mod.resolve_trigger_coordinates(
        event_name="workflow_dispatch",
        github_ref="refs/heads/main",
        ref_name="main",
        input_tag="v0.3.0-rc.1",
        repo_owner="redlinski-robert",
        run_attempt="2",
    )
    assert coords["release_tag"] == "v0.3.0-rc.1"
    assert coords["is_prerelease"] == "true"
    assert coords["bundle_artifact_name"] == "release-bundle-v0.3.0-rc.1-attempt-2"


# ============================================================================
# SCENARIOS 6 & 7: CI GATE & INTEGRATION/SUPPLY-CHAIN API VERIFICATION
# ============================================================================


def test_scenarios_6_and_7_passing_ci_and_integration_gates():
    mod = _load_ci_module("release_gate")
    api = _make_passing_workflows_api(mod, SHA_MAIN)
    res = mod.verify_required_workflows(api=api, repo=REPO, commit_sha=SHA_MAIN)
    assert res["ci"]["run_id"] == 1001
    assert res["integration"]["run_id"] == 2001


def test_scenario_6_ci_gate_rejects_missing_pr_only_wrong_sha_skipped_jobs_and_api_errors():
    mod = _load_ci_module("release_gate")
    ci_runs_path = f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha={SHA_MAIN}&per_page=100"
    ci_jobs_path = f"repos/{REPO}/actions/runs/1001/attempts/1/jobs?per_page=100"

    # 6a. Missing CI runs entirely.
    with pytest.raises(mod.ReleaseGateError, match="no eligible 'ci.yml' run"):
        mod.verify_required_workflows(api=FakeGitHubApi(), repo=REPO, commit_sha=SHA_MAIN)

    # 6b. Green PR run for the same SHA MUST be rejected.
    pr_only_api = FakeGitHubApi(
        paginated={
            ci_runs_path: [
                {
                    "id": 1001,
                    "run_attempt": 1,
                    "head_sha": SHA_MAIN,
                    "head_branch": "feat/pr",
                    "event": "pull_request",
                    "status": "completed",
                    "conclusion": "success",
                    "created_at": "2026-12-23T10:00:00Z",
                    "repository": {"full_name": REPO},
                }
            ]
        }
    )
    with pytest.raises(mod.ReleaseGateError, match="pull_request"):
        mod.verify_workflow_gate(
            api=pr_only_api,
            repo=REPO,
            commit_sha=SHA_MAIN,
            workflow_file="ci.yml",
            required_jobs=mod.REQUIRED_CI_JOBS,
        )

    # 6c. Run for a different commit SHA MUST be rejected.
    wrong_sha_api = FakeGitHubApi(
        paginated={
            ci_runs_path: [
                {
                    "id": 1001,
                    "run_attempt": 1,
                    "head_sha": SHA_OTHER,
                    "head_branch": "main",
                    "event": "push",
                    "status": "completed",
                    "conclusion": "success",
                    "created_at": "2026-12-23T10:00:00Z",
                }
            ]
        }
    )
    with pytest.raises(mod.ReleaseGateError, match="no eligible 'ci.yml' run"):
        mod.verify_workflow_gate(
            api=wrong_sha_api,
            repo=REPO,
            commit_sha=SHA_MAIN,
            workflow_file="ci.yml",
            required_jobs=mod.REQUIRED_CI_JOBS,
        )

    # 6d. Required job skipped (e.g. db-migrations-integration skipped) -> rejected.
    skipped_api = _make_passing_workflows_api(mod, SHA_MAIN)
    for job in skipped_api.paginated[ci_jobs_path]:
        if job["name"] == "PostgreSQL 17 migrations and integration (pg_native)":
            job["conclusion"] = "skipped"
    with pytest.raises(mod.ReleaseGateError, match="non-successful or skipped jobs"):
        mod.verify_workflow_gate(
            api=skipped_api,
            repo=REPO,
            commit_sha=SHA_MAIN,
            workflow_file="ci.yml",
            required_jobs=mod.REQUIRED_CI_JOBS,
        )

    # 6e. Missing CI Gate job -> rejected.
    no_gate_api = _make_passing_workflows_api(mod, SHA_MAIN)
    no_gate_api.paginated[ci_jobs_path] = [
        j for j in no_gate_api.paginated[ci_jobs_path] if j["name"] != "CI Gate"
    ]
    with pytest.raises(mod.ReleaseGateError, match="missing required jobs: CI Gate"):
        mod.verify_workflow_gate(
            api=no_gate_api,
            repo=REPO,
            commit_sha=SHA_MAIN,
            workflow_file="ci.yml",
            required_jobs=mod.REQUIRED_CI_JOBS,
        )

    # 6f. Newer failed run supersedes older passing run -> rejected (fail-closed).
    newer_fail_api = _make_passing_workflows_api(mod, SHA_MAIN)
    newer_fail_api.paginated[ci_runs_path].append(
        {
            "id": 1002,
            "run_attempt": 1,
            "head_sha": SHA_MAIN,
            "head_branch": "main",
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "failure",
            "created_at": "2026-12-23T11:00:00Z",
            "repository": {"full_name": REPO},
        }
    )
    with pytest.raises(mod.ReleaseGateError, match="conclusion='failure'"):
        mod.verify_workflow_gate(
            api=newer_fail_api,
            repo=REPO,
            commit_sha=SHA_MAIN,
            workflow_file="ci.yml",
            required_jobs=mod.REQUIRED_CI_JOBS,
        )

    # 6g. GitHub API error -> fail-closed.
    err_api = FakeGitHubApi(error_paths={"repos/": mod.ReleaseGateError("HTTP 503 Service Unavailable")})
    with pytest.raises(mod.ReleaseGateError, match="503"):
        mod.verify_required_workflows(api=err_api, repo=REPO, commit_sha=SHA_MAIN)


def test_scenario_7_failed_or_skipped_integration_and_supply_chain_blocks_release():
    mod = _load_ci_module("release_gate")
    int_runs_path = (
        f"repos/{REPO}/actions/workflows/integration-and-supply-chain.yml/runs?head_sha={SHA_MAIN}&per_page=100"
    )
    int_jobs_path = f"repos/{REPO}/actions/runs/2001/attempts/1/jobs?per_page=100"

    # 7a. Integration workflow failed.
    failed_int_api = _make_passing_workflows_api(mod, SHA_MAIN)
    failed_int_api.paginated[int_runs_path][0]["conclusion"] = "failure"
    with pytest.raises(mod.ReleaseGateError, match="integration-and-supply-chain.yml"):
        mod.verify_required_workflows(api=failed_int_api, repo=REPO, commit_sha=SHA_MAIN)

    # 7b. RBAC security E2E job skipped -> rejected.
    skipped_rbac_api = _make_passing_workflows_api(mod, SHA_MAIN)
    for job in skipped_rbac_api.paginated[int_jobs_path]:
        if job["name"] == "RBAC security E2E (IDOR/BOLA isolation)":
            job["conclusion"] = "skipped"
    with pytest.raises(mod.ReleaseGateError, match="RBAC security E2E"):
        mod.verify_required_workflows(api=skipped_rbac_api, repo=REPO, commit_sha=SHA_MAIN)


# ============================================================================
# SCENARIO 8: COSIGN SIGNATURES, SLSA PROVENANCE, CYCLONEDX SBOM & OCI LABELS
# ============================================================================


def test_scenario_8_attestation_signature_and_oci_label_verification():
    mod = _load_ci_module("release_gate")
    refs = [f"{BE_NAME}@{BE_DIGEST_A}", f"{FE_NAME}@{FE_DIGEST_A}"]
    seen_cmds: list[list[str]] = []

    def ok_runner(cmd: list[str], cwd: Path | None):
        seen_cmds.append(cmd)
        return mod.CommandResult(0, "Verified OK\n", "")

    mod.verify_signatures_and_attestations(
        repo=REPO,
        source_commit_sha=SHA_MAIN,
        image_refs=refs,
        runner=ok_runner,
    )
    assert len(seen_cmds) == 6
    cosign_cmds = [c for c in seen_cmds if c[0] == "cosign"]
    assert len(cosign_cmds) == 2
    for cmd in cosign_cmds:
        assert "--certificate-github-workflow-sha" in cmd
        assert SHA_MAIN in cmd
        assert "--certificate-github-workflow-ref" in cmd
        assert "refs/heads/main" in cmd

    # Missing Cosign signature -> fails closed.
    def fail_cosign(cmd: list[str], cwd: Path | None):
        if cmd[0] == "cosign":
            return mod.CommandResult(1, "", "no matching signatures")
        return mod.CommandResult(0, "", "")

    with pytest.raises(mod.ReleaseGateError, match="Cosign signature verification failed"):
        mod.verify_signatures_and_attestations(
            repo=REPO, source_commit_sha=SHA_MAIN, image_refs=refs, runner=fail_cosign
        )

    # Missing CycloneDX SBOM attestation -> fails closed.
    def fail_sbom_att(cmd: list[str], cwd: Path | None):
        if "--predicate-type" in cmd:
            return mod.CommandResult(1, "", "no attestations found for predicate https://cyclonedx.org/bom")
        return mod.CommandResult(0, "", "")

    with pytest.raises(mod.ReleaseGateError, match="CycloneDX SBOM attestation verification failed"):
        mod.verify_signatures_and_attestations(
            repo=REPO, source_commit_sha=SHA_MAIN, image_refs=refs, runner=fail_sbom_att
        )

    # OCI label commit mismatch -> fails closed.
    def bad_label_runner(cmd: list[str], cwd: Path | None):
        payload = {
            "org.opencontainers.image.revision": SHA_OTHER,
            "org.opencontainers.image.source": f"https://github.com/{REPO}",
        }
        return mod.CommandResult(0, json.dumps(payload), "")

    with pytest.raises(mod.ReleaseGateError, match="org.opencontainers.image.revision mismatch"):
        mod.verify_pulled_image_labels(
            repo=REPO, source_commit_sha=SHA_MAIN, image_refs=refs, runner=bad_label_runner
        )


# ============================================================================
# SCENARIO 11: SAFE RE-RUN FOR EXISTING RELEASE (NO OVERWRITE) & --verify-tag
# ============================================================================


def test_scenario_11_publish_release_uses_verify_tag_and_idempotent_rerun_does_not_overwrite(tmp_path: Path):
    mod = _load_ci_module("release_gate")
    release_tag = "v0.3.0"
    bundle = _create_bundle(tmp_path, release_tag, is_prerelease=False)

    # 11a. First publish (release does not exist): signs SHA256SUMS and runs `gh release create --verify-tag`.
    executed_cmds: list[list[str]] = []

    def create_runner(cmd: list[str], cwd: Path | None):
        executed_cmds.append(cmd)
        if cmd[0] == "cosign" and cmd[1] == "sign-blob":
            assert cwd is not None
            (cwd / "SHA256SUMS.sigstore.json").write_text('{"bundle":"ok"}\n', encoding="utf-8")
        return mod.CommandResult(0, "https://github.com/example/release\n", "")

    empty_api = FakeGitHubApi(optional_json={}, paginated={f"repos/{REPO}/releases?per_page=100": []})
    outcome = mod.publish_github_release(
        api=empty_api,
        repo=REPO,
        release_tag=release_tag,
        is_prerelease=False,
        source_commit_sha=SHA_MAIN,
        backend_ref=f"{BE_NAME}@{BE_DIGEST_A}",
        frontend_ref=f"{FE_NAME}@{FE_DIGEST_A}",
        bundle_dir=bundle,
        runner=create_runner,
    )
    assert outcome == "created"
    gh_cmds = [c for c in executed_cmds if c[0] == "gh"]
    assert len(gh_cmds) == 1
    assert "--verify-tag" in gh_cmds[0]
    assert "--target" not in gh_cmds[0]
    assert "--prerelease" not in gh_cmds[0]
    assert "--clobber" not in gh_cmds[0]

    # 11b. Safe idempotent re-run when identical release already exists -> zero mutations, no cosign/gh calls!
    existing_assets = [
        {"id": 500 + idx, "name": name}
        for idx, name in enumerate(mod.expected_release_assets(release_tag))
    ]
    digests_asset_id = next(a["id"] for a in existing_assets if a["name"] == "release-digests.json")
    existing_api = FakeGitHubApi(
        optional_json={
            f"repos/{REPO}/releases/tags/{release_tag}": {
                "id": 99,
                "tag_name": release_tag,
                "draft": False,
                "prerelease": False,
                "assets": existing_assets,
            }
        },
        downloads={
            f"repos/{REPO}/releases/assets/{digests_asset_id}": (bundle / "release-digests.json").read_bytes()
        },
    )
    rerun_cmds: list[list[str]] = []

    def fail_if_called(cmd: list[str], cwd: Path | None):
        rerun_cmds.append(cmd)
        raise AssertionError(f"Should not invoke CLI on identical existing release: {cmd}")

    rerun_outcome = mod.publish_github_release(
        api=existing_api,
        repo=REPO,
        release_tag=release_tag,
        is_prerelease=False,
        source_commit_sha=SHA_MAIN,
        backend_ref=f"{BE_NAME}@{BE_DIGEST_A}",
        frontend_ref=f"{FE_NAME}@{FE_DIGEST_A}",
        bundle_dir=bundle,
        runner=fail_if_called,
    )
    assert rerun_outcome == "existing_verified"
    assert rerun_cmds == []

    # 11c. Existing release with DIFFERENT digest -> FAIL-CLOSED (refuses to overwrite!).
    mismatched_manifest = json.dumps(
        {
            "release_tag": release_tag,
            "source_commit_sha": SHA_MAIN,
            "is_prerelease": False,
            "backend": f"{BE_NAME}@{BE_DIGEST_B}",
            "frontend": f"{FE_NAME}@{FE_DIGEST_A}",
        }
    ).encode("utf-8")
    mismatch_api = FakeGitHubApi(
        optional_json=existing_api.optional_json,
        downloads={f"repos/{REPO}/releases/assets/{digests_asset_id}": mismatched_manifest},
    )
    with pytest.raises(mod.ReleaseGateError, match="references different digests"):
        mod.publish_github_release(
            api=mismatch_api,
            repo=REPO,
            release_tag=release_tag,
            is_prerelease=False,
            source_commit_sha=SHA_MAIN,
            backend_ref=f"{BE_NAME}@{BE_DIGEST_A}",
            frontend_ref=f"{FE_NAME}@{FE_DIGEST_A}",
            bundle_dir=bundle,
            runner=fail_if_called,
        )

    # 11d. Existing release missing a required asset -> FAIL-CLOSED (no silent partial clobber).
    incomplete_api = FakeGitHubApi(
        optional_json={
            f"repos/{REPO}/releases/tags/{release_tag}": {
                "id": 99,
                "tag_name": release_tag,
                "draft": False,
                "prerelease": False,
                "assets": existing_assets[:-1],
            }
        }
    )
    with pytest.raises(mod.ReleaseGateError, match="incomplete"):
        mod.publish_github_release(
            api=incomplete_api,
            repo=REPO,
            release_tag=release_tag,
            is_prerelease=False,
            source_commit_sha=SHA_MAIN,
            backend_ref=f"{BE_NAME}@{BE_DIGEST_A}",
            frontend_ref=f"{FE_NAME}@{FE_DIGEST_A}",
            bundle_dir=bundle,
            runner=fail_if_called,
        )


# ============================================================================
# SCENARIO 12: PROTECTING IMMUTABLE VERSIONED GHCR TAGS FROM DIGEST OVERWRITE
# ============================================================================


def test_scenario_12_blocks_overwriting_versioned_ghcr_tag_with_different_digest():
    mod = _load_ci_module("release_gate")

    # 12a. Early candidate check fails if `:v0.3.0` already exists with a different digest.
    registry = {
        f"{BE_NAME}:sha-{SHA_MAIN[:12]}": BE_DIGEST_B,
        f"{FE_NAME}:sha-{SHA_MAIN[:12]}": FE_DIGEST_B,
        f"{BE_NAME}:v0.3.0": BE_DIGEST_A,
    }
    mutations: list[list[str]] = []

    def registry_runner(cmd: list[str], cwd: Path | None):
        if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            ref = cmd[4]
            if ref in registry:
                return mod.CommandResult(0, f"Digest: {registry[ref]}\n", "")
            return mod.CommandResult(1, "", f"ERROR: {ref}: not found")
        if cmd[:4] == ["docker", "buildx", "imagetools", "create"]:
            mutations.append(cmd)
            return mod.CommandResult(0, "", "")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with pytest.raises(mod.ReleaseGateError, match="Refusing to overwrite immutable versioned tag"):
        mod.resolve_and_check_candidates(
            backend_name=BE_NAME,
            frontend_name=FE_NAME,
            short_sha=SHA_MAIN[:12],
            release_tag="v0.3.0",
            runner=registry_runner,
        )
    assert mutations == []

    # 12b. Production promotion checks BOTH backend and frontend BEFORE mutating `:v0.3.0` or `:latest`!
    registry_fe_conflict = {
        f"{FE_NAME}:v0.3.0": FE_DIGEST_A,
    }

    def fe_conflict_runner(cmd: list[str], cwd: Path | None):
        if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            ref = cmd[4]
            if ref in registry_fe_conflict:
                return mod.CommandResult(0, f"Digest: {registry_fe_conflict[ref]}\n", "")
            return mod.CommandResult(1, "", f"ERROR: {ref}: not found")
        if cmd[:4] == ["docker", "buildx", "imagetools", "create"]:
            mutations.append(cmd)
            return mod.CommandResult(0, "", "")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with pytest.raises(mod.ReleaseGateError, match="Refusing to overwrite immutable versioned tag"):
        mod.promote_production_tags(
            backend_name=BE_NAME,
            frontend_name=FE_NAME,
            backend_digest=BE_DIGEST_B,
            frontend_digest=FE_DIGEST_B,
            release_tag="v0.3.0",
            is_prerelease=False,
            runner=fe_conflict_runner,
        )
    assert mutations == []

    # 12c. Same digest on retry is allowed idempotently without rewriting the versioned tag.
    registry_same = {
        f"{BE_NAME}:v0.3.0-rc.1": BE_DIGEST_A,
        f"{FE_NAME}:v0.3.0-rc.1": FE_DIGEST_A,
    }
    created_targets: list[str] = []

    def same_digest_runner(cmd: list[str], cwd: Path | None):
        if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            ref = cmd[4]
            if ref in registry_same:
                return mod.CommandResult(0, f"Digest: {registry_same[ref]}\n", "")
            return mod.CommandResult(1, "", f"ERROR: {ref}: not found")
        if cmd[:4] == ["docker", "buildx", "imagetools", "create"]:
            target = cmd[6]
            created_targets.append(target)
            registry_same[target] = cmd[7].split("@", 1)[1]
            return mod.CommandResult(0, "", "")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    stg_retry = mod.promote_staging_tags(
        backend_name=BE_NAME,
        frontend_name=FE_NAME,
        backend_digest=BE_DIGEST_A,
        frontend_digest=FE_DIGEST_A,
        release_tag="v0.3.0-rc.1",
        is_prerelease=True,
        runner=same_digest_runner,
    )
    assert stg_retry["backend_version_tag"] == "unchanged"
    assert stg_retry["frontend_version_tag"] == "unchanged"
    assert created_targets == [f"{BE_NAME}:staging", f"{FE_NAME}:staging"]

    # 12d. Ambiguous/auth registry error fails closed (never assumed absent).
    def auth_err_runner(cmd: list[str], cwd: Path | None):
        return mod.CommandResult(1, "", "ERROR: unauthorized: not found token denied")

    with pytest.raises(mod.ReleaseGateError, match="Failed to inspect GHCR image"):
        mod.assert_versioned_tag_immutable(BE_NAME, "v0.3.0", BE_DIGEST_A, runner=auth_err_runner)


def test_github_api_client_rejects_missing_token_and_non_https():
    mod = _load_ci_module("release_gate")
    with pytest.raises(mod.ReleaseGateError, match="token"):
        mod.GitHubApiClient(token="")
    with pytest.raises(mod.ReleaseGateError, match="Unsupported GitHub API URL"):
        mod.GitHubApiClient(token="ghs_test", api_url="http://api.github.com")
    with pytest.raises(mod.ReleaseGateError, match="Unsupported GitHub API URL"):
        mod.GitHubApiClient(token="ghs_test", api_url="https://evil.example.com")

    client = mod.GitHubApiClient(token="ghs_test")
    # Relative API paths reject traversal, absolute URLs, and disallowed characters.
    for bad_path in (
        "https://evil.example.com/repos/a/b",
        "//evil.example.com/repos/a/b",
        "repos/a/b/../../admin",
        "/repos/a/b",
        "repos/a/b\nX-Injected: 1",
    ):
        with pytest.raises(mod.ReleaseGateError):
            client._build_url(bad_path)

    # Redirect handler strips Authorization across hosts and rejects http:// redirects.
    handler = mod._SafeHttpsRedirectHandler()
    req = mod.urllib.request.Request(
        "https://api.github.com/repos/a/b/releases/assets/1",
        headers={"Authorization": "Bearer secret-token"},
    )
    redirected = handler.redirect_request(
        req, None, 302, "Found", {}, "https://objects.githubusercontent.com/signed-blob"
    )
    assert redirected is not None
    assert "Authorization" not in redirected.headers
    assert "Authorization" not in redirected.unredirected_hdrs

    with pytest.raises(mod.ReleaseGateError, match="non-HTTPS redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://objects.githubusercontent.com/insecure")

    # Verify URLError handling path cleanly converts network error into ReleaseGateError.
    def fake_open(_req, timeout=20.0):
        raise urllib.error.URLError("network down")

    client._opener.open = fake_open  # type: ignore[method-assign]
    with pytest.raises(mod.ReleaseGateError, match="GitHub API request failed"):
        client.get_json_optional("repos/a/b/releases/tags/v0.3.0")

    # Verify integer pagination never follows an arbitrary host from Link header.
    seen_paths: list[str] = []

    def fake_get_json_with_headers(rel_path: str):
        seen_paths.append(rel_path)
        if len(seen_paths) == 1:
            return (
                {"jobs": [{"id": 1}]},
                {"link": '<https://evil.example.com/pwn?page=2>; rel="next"'},
            )
        return ({"jobs": [{"id": 2}]}, {})

    client.get_json_with_headers = fake_get_json_with_headers  # type: ignore[method-assign]
    items = client.get_paginated("repos/a/b/actions/runs/1/jobs?per_page=100", items_key="jobs")
    assert items == [{"id": 1}, {"id": 2}]
    assert seen_paths == [
        "repos/a/b/actions/runs/1/jobs?per_page=100",
        "repos/a/b/actions/runs/1/jobs?per_page=100&page=2",
    ]

    # Verify format_github_outputs rejects newlines and formats cleanly.
    assert mod.format_github_outputs({"release_tag": "v0.3.0"}) == "release_tag=v0.3.0\n"
    with pytest.raises(mod.ReleaseGateError, match="Unsafe newline"):
        mod.format_github_outputs({"release_tag": "v0.3.0\nfoo=bar"})


def test_publish_release_prepends_curated_release_notes_when_present(tmp_path: Path):
    mod = _load_ci_module("release_gate")
    release_tag = "v0.3.0-rc.1"
    bundle = _create_bundle(tmp_path, release_tag, is_prerelease=True)

    repo_dir = tmp_path / "repo"
    notes_dir = repo_dir / "docs" / "releases"
    notes_dir.mkdir(parents=True)
    (notes_dir / f"{release_tag}.md").write_text(
        "# InfraTwin Studio v0.3.0-rc.1\n\n## Znane ograniczenia\n- Test RC limitation\n",
        encoding="utf-8",
    )

    def create_runner(cmd: list[str], cwd: Path | None):
        if cmd[0] == "cosign" and cmd[1] == "sign-blob":
            assert cwd is not None
            (cwd / "SHA256SUMS.sigstore.json").write_text('{"bundle":"ok"}\n', encoding="utf-8")
        return mod.CommandResult(0, "https://github.com/example/release\n", "")

    empty_api = FakeGitHubApi(optional_json={}, paginated={f"repos/{REPO}/releases?per_page=100": []})
    outcome = mod.publish_github_release(
        api=empty_api,
        repo=REPO,
        release_tag=release_tag,
        is_prerelease=True,
        source_commit_sha=SHA_MAIN,
        backend_ref=f"{BE_NAME}@{BE_DIGEST_A}",
        frontend_ref=f"{FE_NAME}@{FE_DIGEST_A}",
        bundle_dir=bundle,
        repo_dir=repo_dir,
        runner=create_runner,
    )
    assert outcome == "created"
    rendered = (bundle / "release-notes.md").read_text(encoding="utf-8")
    assert rendered.startswith("# InfraTwin Studio v0.3.0-rc.1")
    assert "## Znane ograniczenia" in rendered
    assert "## Release Provenance" in rendered
    assert rendered.index("## Znane ograniczenia") < rendered.index("## Release Provenance")

    # Missing file for another tag falls back cleanly to None without error.
    assert mod.resolve_curated_release_notes(repo_dir, "v0.9.9") is None
    # Real repository curated notes for v0.3.0-rc.1 resolve cleanly.
    repo_notes = mod.resolve_curated_release_notes(REPO_ROOT, "v0.3.0-rc.1")
    assert repo_notes is not None
    assert "Znane ograniczenia" in repo_notes

