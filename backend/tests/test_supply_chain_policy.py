"""Unit tests for CI/CD supply-chain and Dependabot policy validation."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_CI = REPO_ROOT / "scripts" / "ci"


def _load_script_module(name: str):
    path = SCRIPTS_CI / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"ci_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_supply_chain_policy_passes_on_repository():
    mod = _load_script_module("check_supply_chain_policy")
    assert mod.main() == 0


def test_dependabot_policy_rejects_short_cooldown_and_invalid_docker_semver(tmp_path: Path):
    mod = _load_script_module("check_supply_chain_policy")
    bad = tmp_path / "dependabot.yml"
    bad.write_text(
        """version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/frontend"
    cooldown:
      default-days: 3
      semver-major-days: 7
      semver-minor-days: 2
      semver-patch-days: 1
  - package-ecosystem: "docker"
    directory: "/backend"
    cooldown:
      default-days: 7
      semver-major-days: 30
""",
        encoding="utf-8",
    )
    errors: list[str] = []
    mod.check_dependabot_policy(errors, dependabot_path=bad)
    joined = "\n".join(errors)
    assert "default-days=3" in joined
    assert "semver-major-days=7" in joined
    assert "must not use semver-*-days" in joined


def test_dependabot_policy_rejects_missing_file_and_invalid_version(tmp_path: Path):
    mod = _load_script_module("check_supply_chain_policy")
    missing_errors: list[str] = []
    mod.check_dependabot_policy(missing_errors, dependabot_path=tmp_path / "missing.yml")
    assert any("missing Dependabot configuration" in err for err in missing_errors)

    bad_ver = tmp_path / "bad-version.yml"
    bad_ver.write_text("version: 1\nupdates: []\n", encoding="utf-8")
    ver_errors: list[str] = []
    mod.check_dependabot_policy(ver_errors, dependabot_path=bad_ver)
    assert any("version: 2" in err for err in ver_errors)


def test_release_pipeline_policy_rejects_forbidden_inputs_rebuild_and_broken_gates(tmp_path: Path):
    mod = _load_script_module("check_supply_chain_policy")
    bad_rel = tmp_path / "release-cd.yml"
    bad_rel.write_text(
        """name: Bad Release
on:
  workflow_dispatch:
    inputs:
      release_tag:
        required: true
      source_sha:
        required: false
      promote_production:
        required: false
permissions: {}
jobs:
  verify-release-candidate:
    runs-on: ubuntu-latest
    steps:
      - run: docker build .
  promote-staging:
    runs-on: ubuntu-latest
    steps:
      - run: echo staging
  promote-production:
    runs-on: ubuntu-latest
    steps:
      - run: echo prod
  publish-github-release:
    needs: [verify-release-candidate, promote-production]
    if: success()
    runs-on: ubuntu-latest
    steps:
      - run: echo publish
""",
        encoding="utf-8",
    )
    errors: list[str] = []
    mod.check_release_pipeline_policy(errors, release_workflow_path=bad_rel)
    joined = "\n".join(errors)
    assert "source_sha" in joined
    assert "promote_production" in joined
    assert "must not rebuild" in joined
    assert "actions: read" in joined
    assert "is_prerelease == 'false'" in joined
    assert "environment: production" in joined
    assert "bare 'if: success()'" in joined

