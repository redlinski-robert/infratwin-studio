#!/usr/bin/env python3
"""Deterministic CI/CD and supply-chain policy validator for InfraTwin Studio.

Runs without external dependencies (Python 3.12 stdlib only).
Checks:
  1. GitHub Actions workflows: top-level permissions, 40-char SHA action pinning,
     @sha256 container image pinning, no pull_request_target, no remote-pipe scripts,
     no direct ${{ github.event.* }} shell injection in run blocks.
  2. Dockerfiles: @sha256 base image pinning, pip --require-hashes, npm ci (not npm install),
     no remote-pipe scripts.
  3. Dependency lockfiles: hashed Python lockfiles, no --extra-index-url/--trusted-host,
     npm lockfileVersion >= 3.
  4. Time-boxed VEX exceptions in .github/security/trivyignore.yaml (non-expired expired_at).
  5. Frontend Caddyfile hardening: forbid HTML/template parsing directives ('templates', 'browse').
  6. Dependabot policy (.github/dependabot.yml): version 2, cooldown >= 7d per ecosystem,
     no invalid semver-*-days on non-SemVer ecosystems (docker/docker-compose/github-actions).
  7. Release CD hardening policy (.github/workflows/release-cd.yml): no source_sha /
     promote_production dispatch overrides, stable-only production gate, dual-path GitHub
     Release gate, serialized channel concurrency, no image rebuilds, and release_gate.py wiring.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SERVICE_IMAGE_RE = re.compile(r"^\s*image:\s*['\"]?([^\s'\"]+)")
DOCKER_RUN_IMG_RE = re.compile(
    r"(?<![/\w.-])(?:ghcr\.io|mcr\.microsoft\.com|docker\.io|aquasec|semgrep|zricethezav|hadolint|rhysd)/[^\s'\"\\]+"
)
REMOTE_PIPE_RE = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b|Invoke-Expression|\biex\b", re.I)
EVENT_INJECT_RE = re.compile(r"\$\{\{[^}]*\bgithub\.(?:event\.|head_ref\b|ref_name\b)[^}]*\}\}")
PIP_HASH_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}\b")
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)
EXPIRED_AT_RE = re.compile(r"^\s*expired_at:\s*['\"]?(\d{4}-\d{2}-\d{2})['\"]?\s*$")
CADDY_FORBIDDEN_DIRECTIVE_RE = re.compile(
    r"^\s*(?:templates|browse)(?:\s|\{|$)|^\s*file_server\b[^\n]*\bbrowse\b"
)
BROAD_COPY_RE = re.compile(r"^\s*COPY\s+(?:--\S+\s+)*\.(?:/|\s)", re.I)


def check_workflows(errors: list[str]) -> None:
    wf_dir = REPO_ROOT / ".github" / "workflows"
    workflows = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
    if not workflows:
        errors.append("No GitHub Actions workflows found in .github/workflows/")
        return

    for wf in workflows:
        rel = wf.relative_to(REPO_ROOT).as_posix()
        text = wf.read_text(encoding="utf-8")
        lines = text.splitlines()

        if not re.search(r"^permissions:\s*$", text, re.M) and not re.search(r"^permissions:\s+\S+", text, re.M):
            errors.append(f"{rel}: missing top-level 'permissions:' declaration")
        if re.search(r"^permissions:\s*write-all\b", text, re.M):
            errors.append(f"{rel}: forbidden top-level 'permissions: write-all'")
        if re.search(r"^\s*pull_request_target\s*:", text, re.M):
            errors.append(f"{rel}: forbidden 'pull_request_target' trigger")

        in_run_block = False
        run_indent = 0
        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)

            if REMOTE_PIPE_RE.search(line):
                errors.append(f"{rel}:{idx}: remote-pipe command detected")

            # Track run: blocks to catch direct ${{ github.event.* / head_ref / ref_name }} shell interpolation
            m_run_block = re.match(r"^(\s*-?\s*)run:\s*[|>][+-]?\d*(?:\s+#.*)?$", line)
            if m_run_block:
                in_run_block = True
                run_indent = len(m_run_block.group(1))
            elif re.match(r"^\s*-?\s*run:\s+\S", line):
                if EVENT_INJECT_RE.search(line):
                    errors.append(f"{rel}:{idx}: direct untrusted github.* interpolation in run step (use env:)")
                in_run_block = False
            elif in_run_block:
                if stripped and not stripped.startswith("#") and indent <= run_indent:
                    in_run_block = False
                elif EVENT_INJECT_RE.search(line):
                    errors.append(f"{rel}:{idx}: direct untrusted github.* interpolation in run block (use env:)")

            # Check external GitHub Action SHA pinning (and docker:// digest pinning)
            if not in_run_block:
                m_uses = USES_RE.match(line)
                if m_uses:
                    ref_full = m_uses.group(1).strip("'\"")
                    if ref_full.startswith("docker://"):
                        if not DIGEST_RE.search(ref_full):
                            errors.append(f"{rel}:{idx}: docker action '{ref_full}' must be pinned with @sha256:")
                    elif not ref_full.startswith("./"):
                        if "@" not in ref_full:
                            errors.append(f"{rel}:{idx}: unpinned action '{ref_full}'")
                        else:
                            _, ref = ref_full.rsplit("@", 1)
                            if not SHA40_RE.match(ref):
                                errors.append(f"{rel}:{idx}: action '{ref_full}' is not pinned to a 40-char commit SHA")

            # Check service container image pinning (YAML keys only, outside run: heredocs)
            if not in_run_block:
                m_img = SERVICE_IMAGE_RE.match(line)
                if m_img:
                    img = m_img.group(1)
                    if "${{" not in img and not DIGEST_RE.search(img):
                        errors.append(f"{rel}:{idx}: service image '{img}' must be pinned with @sha256:")

            # Check explicit external docker tool images referenced in workflow steps
            if not stripped.startswith("#"):
                for match in DOCKER_RUN_IMG_RE.finditer(line):
                    img = match.group(0).rstrip("'\"),;")
                    # Ignore GHCR destination repo prefixes or dynamic variables
                    if "${{" in img or "$" in img or img.endswith("/"):
                        continue
                    if not DIGEST_RE.search(img):
                        errors.append(f"{rel}:{idx}: external image '{img}' must be pinned with @sha256:")


def check_dockerfiles(errors: list[str]) -> None:
    dockerfiles = [
        (REPO_ROOT / "backend" / "Dockerfile", True),
        (REPO_ROOT / "frontend" / "Dockerfile", True),
        (REPO_ROOT / "scripts" / "ci" / "schemathesis.Dockerfile", False),
    ]
    for df, require_pip_hashes in dockerfiles:
        rel = df.relative_to(REPO_ROOT).as_posix()
        if not df.is_file():
            errors.append(f"{rel}: missing Dockerfile")
            continue
        text = df.read_text(encoding="utf-8")
        stages: set[str] = set()
        for idx, line in enumerate(text.splitlines(), start=1):
            if REMOTE_PIPE_RE.search(line):
                errors.append(f"{rel}:{idx}: remote-pipe command in Dockerfile")
            m_from = FROM_RE.match(line)
            if m_from:
                base, stage_name = m_from.group(1), m_from.group(2)
                if stage_name:
                    stages.add(stage_name.lower())
                if base.lower() not in stages and base.lower() != "scratch":
                    if not DIGEST_RE.search(base):
                        errors.append(f"{rel}:{idx}: base image '{base}' must be pinned with @sha256:")
            if re.search(r"\bnpm\s+install\b", line):
                errors.append(f"{rel}:{idx}: use 'npm ci --ignore-scripts' instead of 'npm install'")
            if require_pip_hashes and re.search(r"\bpip\s+install\b", line) and "--require-hashes" not in line:
                errors.append(f"{rel}:{idx}: pip install must enforce '--require-hashes'")
            if rel == "backend/Dockerfile" and BROAD_COPY_RE.match(line):
                errors.append(
                    f"{rel}:{idx}: broad 'COPY . .' is forbidden in backend/Dockerfile "
                    "(use explicit runtime allowlist copies so tests/dev files never enter production images)"
                )

    backend_ignore = REPO_ROOT / "backend" / ".dockerignore"
    if not backend_ignore.is_file():
        errors.append("backend/.dockerignore: missing .dockerignore")
    else:
        ignored_entries = {
            line.strip().rstrip("/")
            for line in backend_ignore.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for required_exclude in ("tests", "tests_integration", "tests_reference", "scripts"):
            if required_exclude not in ignored_entries:
                errors.append(f"backend/.dockerignore: must exclude '{required_exclude}'")


def check_compose_files(errors: list[str]) -> None:
    for compose_rel in ("compose.yaml", "compose.test.yml", "compose.fuzz.yml"):
        p = REPO_ROOT / compose_rel
        if not p.is_file():
            continue
        for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            m_img = SERVICE_IMAGE_RE.match(line)
            if m_img:
                img = m_img.group(1)
                if "${" not in img and not DIGEST_RE.search(img):
                    errors.append(f"{compose_rel}:{idx}: Compose image '{img}' must be pinned with @sha256:")


def check_lockfiles(errors: list[str]) -> None:
    for lock_rel in ("backend/requirements-lock.txt", "backend/requirements-dev-lock.txt"):
        p = REPO_ROOT / lock_rel
        if not p.is_file():
            errors.append(f"{lock_rel}: missing hashed Python lockfile")
            continue
        logical_entries: list[str] = []
        buf = ""
        for raw_line in p.read_text(encoding="utf-8").splitlines():
            # Strip inline comments preceded by whitespace
            line = re.sub(r"(?:^|\s)#.*$", "", raw_line).strip()
            if not line:
                if buf:
                    logical_entries.append(buf.strip())
                    buf = ""
                continue
            if line.endswith("\\"):
                buf += " " + line[:-1].strip()
            else:
                buf += " " + line
                logical_entries.append(buf.strip())
                buf = ""
        if buf:
            logical_entries.append(buf.strip())
        pkg_entries: list[str] = []
        for entry in logical_entries:
            if not entry:
                continue
            if re.match(r"^(?:-r|--requirement|-c|--constraint|-e|--editable)\b", entry):
                errors.append(f"{lock_rel}: forbidden indirect/editable directive '{entry.split()[0]}' in hashed lockfile")
                continue
            if entry.startswith("-"):
                continue
            pkg_entries.append(entry)
        if not pkg_entries:
            errors.append(f"{lock_rel}: no package entries found")
            continue
        for entry in pkg_entries:
            if not PIP_HASH_RE.search(entry):
                pkg_name = entry.split()[0]
                errors.append(f"{lock_rel}: package '{pkg_name}' is missing valid '--hash=sha256:<64-hex>'")

    for req in sorted((REPO_ROOT / "backend").glob("requirements*")):
        rel = req.relative_to(REPO_ROOT).as_posix()
        content = req.read_text(encoding="utf-8")
        if re.search(r"--extra-index-url|--trusted-host", content):
            errors.append(f"{rel}: forbidden --extra-index-url or --trusted-host directive")

    for npm_lock_rel in ("frontend/package-lock.json", "tests/e2e/package-lock.json"):
        p = REPO_ROOT / npm_lock_rel
        if not p.is_file():
            errors.append(f"{npm_lock_rel}: missing npm lockfile")
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        version = data.get("lockfileVersion", 0)
        if not isinstance(version, int) or version < 3:
            errors.append(f"{npm_lock_rel}: lockfileVersion must be >= 3 (found {version})")


def check_trivy_exceptions(errors: list[str]) -> None:
    ignore_path = REPO_ROOT / ".github" / "security" / "trivyignore.yaml"
    if not ignore_path.is_file():
        return
    today = dt.date.today()
    entry_count = 0
    expiry_count = 0
    for idx, line in enumerate(ignore_path.read_text(encoding="utf-8").splitlines(), start=1):
        if re.match(r"^\s*-\s+id:\s+\S+", line):
            entry_count += 1
        m_exp = EXPIRED_AT_RE.match(line)
        if m_exp:
            expiry_count += 1
            exp_date = dt.date.fromisoformat(m_exp.group(1))
            if exp_date < today:
                errors.append(f".github/security/trivyignore.yaml:{idx}: expired exception ({exp_date} < {today})")
    if entry_count != expiry_count:
        errors.append(
            f".github/security/trivyignore.yaml: every exception must declare 'expired_at' "
            f"(entries={entry_count}, expired_at={expiry_count})"
        )


def check_caddyfile(errors: list[str], caddyfile_path: Path | None = None) -> None:
    path = caddyfile_path or (REPO_ROOT / "frontend" / "Caddyfile")
    if not path.is_file():
        errors.append("frontend/Caddyfile: missing Caddyfile")
        return
    rel = path.relative_to(REPO_ROOT).as_posix() if path.is_relative_to(REPO_ROOT) else path.name
    for idx, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        # Caddy treats '#' at line start or after whitespace as a comment.
        line = re.sub(r"(?:^|\s)#.*$", "", raw_line)
        if CADDY_FORBIDDEN_DIRECTIVE_RE.search(line):
            errors.append(
                f"{rel}:{idx}: forbidden Caddy HTML/template directive ('templates'/'browse' "
                "disabled to keep Caddy strictly static SPA + reverse_proxy)"
            )


def check_dependabot_policy(errors: list[str], dependabot_path: Path | None = None) -> None:
    path = dependabot_path or (REPO_ROOT / ".github" / "dependabot.yml")
    if not path.is_file():
        errors.append(".github/dependabot.yml: missing Dependabot configuration")
        return
    rel = path.relative_to(REPO_ROOT).as_posix() if path.is_relative_to(REPO_ROOT) else path.name
    text = path.read_text(encoding="utf-8")
    if not re.search(r"^version:\s*2\s*$", text, re.M):
        errors.append(f"{rel}: must declare 'version: 2'")

    # Parse per-ecosystem blocks starting at `  - package-ecosystem:`
    blocks: list[tuple[str, list[str]]] = []
    current_eco: str | None = None
    current_lines: list[str] = []
    for raw_line in text.splitlines():
        m_eco = re.match(r"^\s*-\s+package-ecosystem:\s*['\"]?([a-z0-9_-]+)['\"]?", raw_line)
        if m_eco:
            if current_eco is not None:
                blocks.append((current_eco, current_lines))
            current_eco = m_eco.group(1)
            current_lines = [raw_line]
        elif current_eco is not None:
            current_lines.append(raw_line)
    if current_eco is not None:
        blocks.append((current_eco, current_lines))

    if not blocks:
        errors.append(f"{rel}: no package-ecosystem entries found under updates:")
        return

    non_semver_ecosystems = {"docker", "docker-compose", "github-actions"}
    semver_ecosystems = {"npm", "pip", "uv"}

    for idx, (eco, blines) in enumerate(blocks, start=1):
        btext = "\n".join(blines)
        if eco == "docker":
            for req_dir in ("/backend", "/frontend", "/scripts/ci"):
                if f'"{req_dir}"' not in btext and f"'{req_dir}'" not in btext and f"- {req_dir}" not in btext:
                    errors.append(
                        f"{rel}: docker update block #{idx} must cover directory '{req_dir}' "
                        "(prevents base image drift across backend, frontend, and schemathesis Dockerfiles)"
                    )
        m_def = re.search(r"^\s+default-days:\s*(\d+)\s*$", btext, re.M)
        if not m_def:
            errors.append(f"{rel}: update block #{idx} ({eco}) must declare cooldown 'default-days' (>= 7)")
        elif int(m_def.group(1)) < 7:
            errors.append(
                f"{rel}: update block #{idx} ({eco}) has default-days={m_def.group(1)} (< 7 minimum baseline)"
            )

        if eco in non_semver_ecosystems:
            if re.search(r"^\s+semver-(?:major|minor|patch)-days:", btext, re.M):
                errors.append(
                    f"{rel}: update block #{idx} ({eco}) must not use semver-*-days "
                    "(unsupported for non-SemVer ecosystems; use default-days)"
                )
        elif eco in semver_ecosystems:
            for key, min_days in (
                ("semver-major-days", 14),
                ("semver-minor-days", 7),
                ("semver-patch-days", 7),
            ):
                m_val = re.search(rf"^\s+{key}:\s*(\d+)\s*$", btext, re.M)
                if not m_val:
                    errors.append(f"{rel}: update block #{idx} ({eco}) missing cooldown '{key}'")
                elif int(m_val.group(1)) < min_days:
                    errors.append(
                        f"{rel}: update block #{idx} ({eco}) has {key}={m_val.group(1)} (< {min_days})"
                    )


def check_release_pipeline_policy(errors: list[str], release_workflow_path: Path | None = None) -> None:
    path = release_workflow_path or (REPO_ROOT / ".github" / "workflows" / "release-cd.yml")
    if not path.is_file():
        errors.append(".github/workflows/release-cd.yml: missing release-cd workflow")
        return
    rel = path.relative_to(REPO_ROOT).as_posix() if path.is_relative_to(REPO_ROOT) else path.name
    text = path.read_text(encoding="utf-8")

    # 1. Forbidden manual dispatch override parameters
    for forbidden_input in ("source_sha", "promote_production"):
        if re.search(rf"^\s+{forbidden_input}\s*:", text, re.M):
            errors.append(
                f"{rel}: forbidden workflow_dispatch input '{forbidden_input}' "
                "(existing Git tag must be the single source of truth)"
            )
    if not re.search(r"^\s+release_tag\s*:", text, re.M):
        errors.append(f"{rel}: workflow_dispatch must declare required 'release_tag' input")

    # 2. Build Once, Promote Many (never rebuild container images in release-cd)
    if re.search(r"docker/build-push-action|\bdocker\s+(?:buildx\s+)?build\b", text):
        errors.append(f"{rel}: release-cd must not rebuild container images (Build Once, Promote Many)")

    # 3. Mandatory Release Gate and minimal actions: read permission
    if not re.search(r"^\s+actions:\s*read\s*$", text, re.M):
        errors.append(f"{rel}: verify-release-candidate must declare minimal 'actions: read' for Release Gate")
    if "scripts/ci/release_gate.py verify-gate" not in text:
        errors.append(f"{rel}: missing mandatory Release Gate invocation ('scripts/ci/release_gate.py verify-gate')")
    if "scripts/ci/release_gate.py publish-release" not in text and "--verify-tag" not in text:
        errors.append(f"{rel}: GitHub Release publication must enforce '--verify-tag'")

    # 4. Production job gated exclusively on stable releases with environment: production
    m_prod = re.search(r"^  promote-production:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text, re.M | re.S)
    if not m_prod:
        errors.append(f"{rel}: missing 'promote-production' job")
    else:
        prod_block = m_prod.group(1)
        if "needs.verify-release-candidate.outputs.is_prerelease == 'false'" not in prod_block:
            errors.append(f"{rel}: promote-production must be gated exclusively on is_prerelease == 'false'")
        if not re.search(r"^\s+environment:\s*production\s*$", prod_block, re.M):
            errors.append(f"{rel}: promote-production must target 'environment: production'")
        if "concurrency:" not in prod_block:
            errors.append(f"{rel}: promote-production must declare serialized channel concurrency")

    # 5. Staging promotion must serialize shared :staging channel updates
    m_stg = re.search(r"^  promote-staging:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text, re.M | re.S)
    if not m_stg:
        errors.append(f"{rel}: missing 'promote-staging' job")
    else:
        stg_block = m_stg.group(1)
        if "concurrency:" not in stg_block:
            errors.append(f"{rel}: promote-staging must declare serialized channel concurrency")

    # 6. publish-github-release must account for both RC (prod skipped) and Stable (prod success)
    m_pub = re.search(r"^  publish-github-release:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)", text, re.M | re.S)
    if not m_pub:
        errors.append(f"{rel}: missing 'publish-github-release' job")
    else:
        pub_block = m_pub.group(1)
        for req_need in ("verify-release-candidate", "promote-staging", "promote-production"):
            if req_need not in pub_block:
                errors.append(f"{rel}: publish-github-release must depend on '{req_need}'")
        if re.search(r"^\s+if:\s*success\(\)\s*$", pub_block, re.M):
            errors.append(f"{rel}: publish-github-release must not use bare 'if: success()' (breaks RC pre-releases)")
        if "needs.promote-production.result == 'skipped'" not in pub_block:
            errors.append(f"{rel}: publish-github-release must support RC path (promote-production == skipped)")
        if "needs.promote-production.result == 'success'" not in pub_block:
            errors.append(f"{rel}: publish-github-release must require promote-production == success for stable")


def check_pr_least_privilege_policy(errors: list[str]) -> None:
    """Ensure PR CI never requests publish/write repo permissions and auto-merge stays fail-closed."""
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    if ci_path.is_file():
        ci_text = ci_path.read_text(encoding="utf-8")
        if re.search(r"^\s+packages:\s*write\b", ci_text, re.M):
            errors.append(".github/workflows/ci.yml: PR CI workflow must not declare 'packages: write'")
        if re.search(r"^\s+contents:\s*write\b", ci_text, re.M):
            errors.append(".github/workflows/ci.yml: PR CI workflow must not declare 'contents: write'")
        if "scripts/ci/check_dependency_consistency.py" not in ci_text:
            errors.append(".github/workflows/ci.yml: missing dependency consistency contract check")
        if "scripts/ci/test_impact_analysis.py" not in ci_text:
            errors.append(".github/workflows/ci.yml: missing Test Impact Analysis & CI Gate evaluator")

    int_path = REPO_ROOT / ".github" / "workflows" / "integration-and-supply-chain.yml"
    if int_path.is_file():
        int_text = int_path.read_text(encoding="utf-8")
        m_bpc = re.search(r"^  build-publish-candidates:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)", int_text, re.M | re.S)
        if m_bpc and "github.event_name != 'pull_request'" not in m_bpc.group(1):
            errors.append(
                ".github/workflows/integration-and-supply-chain.yml: build-publish-candidates (packages: write) "
                "must be restricted to non-PR runs (github.event_name != 'pull_request')"
            )

    am_path = REPO_ROOT / ".github" / "workflows" / "dependabot-auto-merge.yml"
    if am_path.is_file():
        am_text = am_path.read_text(encoding="utf-8")
        if re.search(r"^\s*workflow_run\s*:", am_text, re.M):
            errors.append(".github/workflows/dependabot-auto-merge.yml: avoid 'workflow_run' trigger (zizmor dangerous-triggers)")
        if "--match-head-commit" not in am_text:
            errors.append(".github/workflows/dependabot-auto-merge.yml: gh pr merge must enforce '--match-head-commit'")
        if "head.repo.full_name == github.repository" not in am_text:
            errors.append(
                ".github/workflows/dependabot-auto-merge.yml: must verify 'head.repo.full_name == github.repository'"
            )


def main() -> int:
    errors: list[str] = []
    check_workflows(errors)
    check_dockerfiles(errors)
    check_compose_files(errors)
    check_lockfiles(errors)
    check_trivy_exceptions(errors)
    check_caddyfile(errors)
    check_dependabot_policy(errors)
    check_release_pipeline_policy(errors)
    check_pr_least_privilege_policy(errors)

    if errors:
        print("Supply-chain policy check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("Supply-chain policy check PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
