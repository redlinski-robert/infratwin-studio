"""Contract tests verifying unified application version identifiers across the repository."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.core.config import APP_VERSION
from app.domain.vulnerabilities import USER_AGENT as VULN_USER_AGENT

REPO_ROOT = Path(__file__).resolve().parents[2]

SEMVER_NO_V_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
)


@pytest.mark.contract
def test_app_version_matches_strict_semver_and_all_manifests():
    assert SEMVER_NO_V_RE.fullmatch(APP_VERSION), f"APP_VERSION must be strict SemVer 2.0.0: {APP_VERSION!r}"

    for rel in (
        "frontend/package.json",
        "frontend/package-lock.json",
        "tests/e2e/package.json",
        "tests/e2e/package-lock.json",
    ):
        data = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert data["version"] == APP_VERSION, f"{rel} root version mismatch: {data['version']!r} != {APP_VERSION!r}"
        if "packages" in data and "" in data["packages"]:
            root_pkg_ver = data["packages"][""]["version"]
            assert root_pkg_ver == APP_VERSION, (
                f"{rel} packages[''].version mismatch: {root_pkg_ver!r} != {APP_VERSION!r}"
            )


@pytest.mark.contract
def test_docs_and_release_notes_match_app_version():
    readme_first_line = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()[0]
    assert f"v{APP_VERSION}" in readme_first_line, (
        f"README.md heading should reference v{APP_VERSION}: {readme_first_line!r}"
    )

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{APP_VERSION}]" in changelog, f"CHANGELOG.md missing section for [{APP_VERSION}]"

    release_notes_path = REPO_ROOT / "docs" / "releases" / f"v{APP_VERSION}.md"
    assert release_notes_path.is_file(), f"Missing curated release notes file: {release_notes_path}"
    release_notes = release_notes_path.read_text(encoding="utf-8")
    assert f"v{APP_VERSION}" in release_notes
    assert "Znane ograniczenia" in release_notes


@pytest.mark.contract
def test_backend_user_agents_and_http_endpoints_use_app_version(client):
    assert f"InfraTwin-Studio/{APP_VERSION}" in VULN_USER_AGENT

    for rel in (
        "backend/app/domain/ai_assistant.py",
        "backend/app/domain/discovery.py",
        "backend/app/domain/manuals_db.py",
        "backend/app/domain/vulnerabilities.py",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert not re.search(r"InfraTwin-Studio(?:-[A-Za-z]+)?/0\.[123]\b", text), (
            f"Stale hardcoded User-Agent version found in {rel}"
        )

    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    assert openapi.json()["info"]["version"] == APP_VERSION

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["version"] == APP_VERSION
