#!/usr/bin/env python3
"""Fail-closed Release Gate and immutable promotion helper for InfraTwin Studio.

Uses Python 3.12 stdlib only (zero third-party runtime dependencies).
Provides deterministic, unit-testable enforcement for `.github/workflows/release-cd.yml`:
  - Trigger and branch authorization (`workflow_dispatch` restricted to `refs/heads/main`).
  - Strict OCI-compatible SemVer 2.0.0 tag validation.
  - Remote Git tag existence, annotated/lightweight tag dereferencing, and `origin/main` ancestry.
  - GitHub Actions API verification (`ci.yml` incl. `CI Gate` and `integration-and-supply-chain.yml`)
    requiring completed `success` runs on `main` (never PR runs, never skipped required jobs).
  - Immutable GHCR `@sha256:` digest resolution and protection against overwriting versioned tags.
  - Keyless Cosign + GitHub SLSA Provenance + CycloneDX SBOM + OCI label verification bound to SHA.
  - Idempotent, no-overwrite GitHub Release creation with mandatory `gh release create --verify-tag`.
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
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

SEMVER_TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
)
MAX_OCI_TAG_LENGTH = 128
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHORT_SHA_RE = re.compile(r"^[0-9a-f]{12}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_LINE_RE = re.compile(r"^\s*Digest:\s*(sha256:[0-9a-f]{64})\s*$", re.M)
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
IMAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*[a-z0-9]$")
IMAGE_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*[a-z0-9]@sha256:[0-9a-f]{64}$")
RUN_ATTEMPT_RE = re.compile(r"^[1-9][0-9]*$")
REL_API_PATH_RE = re.compile(r"^[A-Za-z0-9._/%?&=:-]+$")
LINK_NEXT_RE = re.compile(r'<[^>]+>;\s*rel="next"')

AUTHORIZED_DISPATCH_REF = "refs/heads/main"
TARGET_MAIN_BRANCH = "main"
ALLOWED_GATE_EVENTS = frozenset({"push", "workflow_dispatch"})
ALLOWED_TRIGGER_EVENTS: dict[str, str] = {
    "push": "push",
    "workflow_dispatch": "workflow_dispatch",
}
ALLOWED_GITHUB_API_URLS: dict[str, str] = {
    "https://api.github.com": "https://api.github.com",
}
ALLOWED_BINARIES: dict[str, str] = {
    "git": "git",
    "docker": "docker",
    "cosign": "cosign",
    "gh": "gh",
}
SIGNER_WORKFLOW_PATH = ".github/workflows/integration-and-supply-chain.yml"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
CYCLONEDX_PREDICATE_TYPE = "https://cyclonedx.org/bom"

REQUIRED_CI_WORKFLOW = "ci.yml"
REQUIRED_CI_JOBS = frozenset(
    {
        "Detect changed scopes",
        "Pipeline, Dockerfile and supply-chain hygiene",
        "Secrets scan (Gitleaks)",
        "Backend lint, unit, security and perf tests",
        "Frontend typecheck, unit tests and build",
        "SAST (Semgrep) and SCA (Trivy + Dependency Review)",
        "PostgreSQL 17 migrations and integration (pg_native)",
        "Container build and Trivy scan (backend)",
        "Container build and Trivy scan (frontend)",
        "CI Gate",
    }
)
# PR-only impact jobs in `ci.yml` are allowed to be `skipped` on `main` runs because their
# full equivalents are strictly required (`completed/success`) in `integration-and-supply-chain.yml`.
PR_ONLY_CI_JOBS = frozenset(
    {
        "Impact E2E verification (Playwright)",
        "Impact API fuzz smoke (Schemathesis)",
        "Impact DAST baseline (OWASP ZAP)",
        "Impact Cosign sign and verify test artifact",
    }
)

REQUIRED_INTEGRATION_WORKFLOW = "integration-and-supply-chain.yml"
REQUIRED_INTEGRATION_JOBS = frozenset(
    {
        "Build immutable candidate images",
        "Reference oracles, Playwright E2E and OWASP ZAP Baseline",
        "RBAC security E2E (IDOR/BOLA isolation)",
        "OpenAPI 3.1 fuzz smoke (Schemathesis)",
        "Generate CycloneDX SBOM, SLSA Provenance, Cosign signatures and promote main tag",
    }
)
PR_ONLY_INTEGRATION_JOBS = frozenset(
    {
        "Prepare PR full-qa verification (read-only)",
    }
)
ALLOWED_WORKFLOW_FILES: dict[str, str] = {
    REQUIRED_CI_WORKFLOW: REQUIRED_CI_WORKFLOW,
    REQUIRED_INTEGRATION_WORKFLOW: REQUIRED_INTEGRATION_WORKFLOW,
}

# Constant character allowlists used to reconstruct validated identifiers from literal characters.
_HEX_CHARS: dict[str, str] = {c: c for c in "0123456789abcdef"}
_DIGIT_CHARS: dict[str, str] = {c: c for c in "0123456789"}
_SEMVER_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
}
_OWNER_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
}
_REPO_SEGMENT_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
}
_IMAGE_NAME_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyz0123456789._/-"
}
_IMAGE_TAG_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
}
_REL_API_PATH_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/%?&=:-"
}

NOT_FOUND_MARKERS = ("not found", "manifest unknown", "name unknown")
REGISTRY_ERROR_MARKERS = (
    "unauthorized",
    "denied",
    "forbidden",
    "authentication required",
    "401",
    "403",
    "429",
    "500",
    "502",
    "503",
    "504",
    "timeout",
    "timed out",
    "connection refused",
    "no such host",
    "i/o timeout",
    "tls",
    "too many requests",
)


class ReleaseGateError(RuntimeError):
    """Raised whenever any fail-closed release gate or immutability check fails."""


@dataclasses.dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[list[str], Path | None], CommandResult]


def _rebuild_from_allowlist(value: str, char_map: dict[str, str], label: str) -> str:
    """Reconstruct a validated identifier strictly from hardcoded constant characters."""
    out: list[str] = []
    for ch in value:
        mapped = char_map.get(ch)
        if mapped is None:
            raise ReleaseGateError(f"Disallowed character in {label}: {ch!r}")
        out.append(mapped)
    return "".join(out)


def _default_runner(cmd: list[str], cwd: Path | None = None) -> CommandResult:
    if not cmd:
        raise ReleaseGateError("Refusing to execute empty command.")
    proc = subprocess.run(  # noqa: S603
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return CommandResult(proc.returncode, proc.stdout, proc.stderr)


def _require_bin(name: str) -> str:
    allowed = ALLOWED_BINARIES.get(name)
    if allowed is None:
        raise ReleaseGateError(f"Executable {name!r} is not in the Release Gate binary allowlist.")
    resolved = shutil.which(allowed)
    if not resolved:
        raise ReleaseGateError(f"Required CLI binary '{allowed}' was not found in PATH.")
    return resolved


def expected_release_assets(release_tag: str) -> tuple[str, ...]:
    clean_tag, _ = validate_semver_tag(release_tag)
    return (
        f"infratwin-backend-{clean_tag}.cdx.json",
        f"infratwin-frontend-{clean_tag}.cdx.json",
        "compose.release.yml",
        "release-digests.json",
        "SHA256SUMS",
        "SHA256SUMS.sigstore.json",
    )


def validate_semver_tag(tag: str) -> tuple[str, bool]:
    """Validate strict OCI-compatible SemVer 2.0.0 tag (`vMAJOR.MINOR.PATCH[-prerelease]`)."""
    if not tag or tag != tag.strip():
        raise ReleaseGateError(f"Invalid SemVer release tag (empty or padded): {tag!r}")
    if len(tag) > MAX_OCI_TAG_LENGTH:
        raise ReleaseGateError(
            f"Invalid SemVer release tag (exceeds OCI max length {MAX_OCI_TAG_LENGTH}): {tag!r}"
        )
    if not SEMVER_TAG_RE.fullmatch(tag):
        raise ReleaseGateError(
            f"Invalid SemVer 2.0.0 release tag: {tag!r}. Expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-prerelease."
        )
    clean_tag = _rebuild_from_allowlist(tag, _SEMVER_CHARS, "SemVer release tag")
    return clean_tag, ("-" in clean_tag)


def validate_sha40(value: str, label: str = "commit SHA") -> str:
    if not SHA40_RE.fullmatch(value):
        raise ReleaseGateError(f"Invalid 40-character {label}: {value!r}")
    return _rebuild_from_allowlist(value, _HEX_CHARS, label)


def validate_short_sha(value: str) -> str:
    if not SHORT_SHA_RE.fullmatch(value):
        raise ReleaseGateError(f"Invalid 12-char short SHA: {value!r}")
    return _rebuild_from_allowlist(value, _HEX_CHARS, "short SHA")


def validate_digest(value: str, label: str = "image digest") -> str:
    if not DIGEST_RE.fullmatch(value):
        raise ReleaseGateError(f"Invalid immutable {label}: {value!r}")
    hex_part = _rebuild_from_allowlist(value[len("sha256:") :], _HEX_CHARS, label)
    return f"sha256:{hex_part}"


def split_and_validate_repo(repo: str) -> tuple[str, str]:
    if not REPO_RE.fullmatch(repo):
        raise ReleaseGateError(f"Invalid GitHub repository identifier: {repo!r}")
    raw_owner, raw_name = repo.split("/", 1)
    if raw_owner in (".", "..") or raw_name in (".", "..") or ".." in raw_owner or ".." in raw_name:
        raise ReleaseGateError(f"Unsafe path segment in repository identifier: {repo!r}")
    owner = _rebuild_from_allowlist(raw_owner, _REPO_SEGMENT_CHARS, "repository owner")
    name = _rebuild_from_allowlist(raw_name, _REPO_SEGMENT_CHARS, "repository name")
    return owner, name


def validate_repo(repo: str) -> str:
    owner, name = split_and_validate_repo(repo)
    return f"{owner}/{name}"


def validate_owner(repo_owner: str) -> str:
    if not OWNER_RE.fullmatch(repo_owner):
        raise ReleaseGateError(f"Invalid repository owner: {repo_owner!r}")
    return _rebuild_from_allowlist(repo_owner, _OWNER_CHARS, "repository owner")


def validate_image_name(name: str) -> str:
    if not IMAGE_NAME_RE.fullmatch(name) or ".." in name:
        raise ReleaseGateError(f"Invalid container image repository name: {name!r}")
    return _rebuild_from_allowlist(name, _IMAGE_NAME_CHARS, "container image name")


def validate_image_tag(tag: str) -> str:
    if not IMAGE_TAG_RE.fullmatch(tag):
        raise ReleaseGateError(f"Invalid container image tag: {tag!r}")
    return _rebuild_from_allowlist(tag, _IMAGE_TAG_CHARS, "container image tag")


def validate_image_ref(ref: str) -> str:
    if not IMAGE_REF_RE.fullmatch(ref):
        raise ReleaseGateError(f"Invalid digest-pinned container image reference: {ref!r}")
    img_name, digest = ref.split("@", 1)
    return f"{validate_image_name(img_name)}@{validate_digest(digest)}"


def validate_inspectable_image_ref(ref: str) -> str:
    """Validate either a digest-pinned (`name@sha256:...`) or tagged (`name:tag`) image reference."""
    if "@" in ref:
        return validate_image_ref(ref)
    if ":" not in ref:
        raise ReleaseGateError(f"Container image reference must include an explicit tag or @sha256 digest: {ref!r}")
    img_name, tag = ref.rsplit(":", 1)
    return f"{validate_image_name(img_name)}:{validate_image_tag(tag)}"


def parse_bool_flag(raw: str, label: str = "is_prerelease") -> bool:
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise ReleaseGateError(f"Invalid boolean string for {label}: {raw!r} (expected 'true' or 'false').")


def resolve_trigger_coordinates(
    *,
    event_name: str,
    github_ref: str,
    ref_name: str,
    input_tag: str,
    repo_owner: str,
    run_attempt: str = "1",
) -> dict[str, str]:
    """Validate workflow trigger, branch authorization, and release coordinates."""
    allowed_event = ALLOWED_TRIGGER_EVENTS.get(event_name)
    if allowed_event is None:
        raise ReleaseGateError(f"Unsupported trigger event {event_name!r} for release-cd workflow.")

    if allowed_event == "workflow_dispatch":
        if github_ref != AUTHORIZED_DISPATCH_REF:
            raise ReleaseGateError(
                f"Unauthorized workflow_dispatch ref {github_ref!r}: "
                f"manual release runs are restricted to '{AUTHORIZED_DISPATCH_REF}'."
            )
        raw_tag = input_tag
    else:
        expected_prefix = "refs/tags/"
        if not github_ref.startswith(expected_prefix):
            raise ReleaseGateError(f"Push trigger must target a Git tag ref; got {github_ref!r}.")
        tag_from_ref = github_ref[len(expected_prefix) :]
        if ref_name and ref_name != tag_from_ref:
            raise ReleaseGateError(
                f"Mismatched push ref coordinates: github.ref={github_ref!r}, github.ref_name={ref_name!r}."
            )
        raw_tag = tag_from_ref

    release_tag, is_prerelease = validate_semver_tag(raw_tag)
    clean_owner = validate_owner(repo_owner)
    owner_lower = clean_owner.lower()

    attempt_raw = run_attempt or "1"
    if not RUN_ATTEMPT_RE.fullmatch(attempt_raw):
        raise ReleaseGateError(f"Invalid run attempt value: {attempt_raw!r}")
    attempt = _rebuild_from_allowlist(attempt_raw, _DIGIT_CHARS, "run attempt")

    return {
        "release_tag": release_tag,
        "is_prerelease": "true" if is_prerelease else "false",
        "owner_lower": owner_lower,
        "backend_name": f"ghcr.io/{owner_lower}/infratwin-backend",
        "frontend_name": f"ghcr.io/{owner_lower}/infratwin-frontend",
        "bundle_artifact_name": f"release-bundle-{release_tag}-attempt-{attempt}",
    }


def parse_ls_remote_tag(stdout: str, release_tag: str) -> tuple[str, str]:
    """Resolve `(direct_sha, peeled_commit_sha)` for a lightweight or annotated tag from `git ls-remote`."""
    clean_tag, _ = validate_semver_tag(release_tag)
    direct_ref = f"refs/tags/{clean_tag}"
    peeled_ref = f"refs/tags/{clean_tag}^{{}}"
    refs: dict[str, str] = {}
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ReleaseGateError(f"Unexpected git ls-remote output line: {raw_line!r}")
        sha, ref = parts
        if ref in (direct_ref, peeled_ref):
            if ref in refs:
                raise ReleaseGateError(f"Duplicate git ls-remote entry for {ref!r}.")
            refs[ref] = sha

    direct_sha = refs.get(direct_ref)
    peeled_sha = refs.get(peeled_ref)
    if not direct_sha:
        raise ReleaseGateError(f"Git tag '{clean_tag}' does not exist in remote repository 'origin'.")
    valid_direct = validate_sha40(direct_sha, label=f"remote tag '{clean_tag}' ref SHA")
    valid_peeled = (
        validate_sha40(peeled_sha, label=f"remote annotated tag '{clean_tag}' peeled SHA")
        if peeled_sha
        else valid_direct
    )
    return valid_direct, valid_peeled


def verify_git_tag_and_main_ancestry(
    *,
    release_tag: str,
    event_name: str,
    github_sha: str,
    repo_dir: Path,
    runner: CommandRunner | None = None,
) -> str:
    """Verify remote tag existence, dereference annotated tags, and require `origin/main` ancestry."""
    clean_tag, _ = validate_semver_tag(release_tag)
    allowed_event = ALLOWED_TRIGGER_EVENTS.get(event_name)
    if allowed_event is None:
        raise ReleaseGateError(f"Unsupported trigger event {event_name!r} for Git tag verification.")

    run = runner or _default_runner
    git_bin = _require_bin("git") if runner is None else "git"

    shallow = run([git_bin, "rev-parse", "--is-shallow-repository"], repo_dir)
    if shallow.returncode != 0:
        raise ReleaseGateError(f"Failed to check Git repository depth: {shallow.stderr.strip()}")
    if shallow.stdout.strip().lower() != "false":
        raise ReleaseGateError(
            "Shallow Git clone detected; full commit history (fetch-depth: 0) is required for origin/main ancestry check."
        )

    ls_remote = run(
        [
            git_bin,
            "ls-remote",
            "--tags",
            "origin",
            "--",
            f"refs/tags/{clean_tag}",
            f"refs/tags/{clean_tag}^{{}}",
        ],
        repo_dir,
    )
    if ls_remote.returncode != 0:
        raise ReleaseGateError(
            f"Failed to query remote tag '{clean_tag}' on origin: {ls_remote.stderr.strip()}"
        )
    remote_direct_sha, remote_peeled_sha = parse_ls_remote_tag(ls_remote.stdout, clean_tag)

    fetch_main = run(
        [
            git_bin,
            "fetch",
            "--no-tags",
            "origin",
            f"refs/heads/{TARGET_MAIN_BRANCH}:refs/remotes/origin/{TARGET_MAIN_BRANCH}",
        ],
        repo_dir,
    )
    if fetch_main.returncode != 0:
        raise ReleaseGateError(f"Failed to fetch origin/{TARGET_MAIN_BRANCH}: {fetch_main.stderr.strip()}")

    fetch_tag = run(
        [git_bin, "fetch", "--no-tags", "--force", "origin", f"refs/tags/{clean_tag}:refs/tags/{clean_tag}"],
        repo_dir,
    )
    if fetch_tag.returncode != 0:
        raise ReleaseGateError(f"Failed to fetch remote tag '{clean_tag}': {fetch_tag.stderr.strip()}")

    deref = run([git_bin, "rev-parse", "--verify", f"refs/tags/{clean_tag}^{{commit}}"], repo_dir)
    if deref.returncode != 0:
        raise ReleaseGateError(
            f"Git tag '{clean_tag}' could not be dereferenced to a commit: {deref.stderr.strip()}"
        )
    commit_sha = validate_sha40(deref.stdout.strip(), label=f"dereferenced tag '{clean_tag}' commit SHA")

    if commit_sha != remote_peeled_sha:
        raise ReleaseGateError(
            f"Commit SHA mismatch for tag '{clean_tag}': remote ls-remote resolved {remote_peeled_sha}, "
            f"local dereference resolved {commit_sha}."
        )

    if allowed_event == "push":
        expected_push_sha = validate_sha40(github_sha, label="push event github.sha")
        # For annotated tags, GitHub Actions may set github.sha to either the tag object SHA or the peeled commit SHA.
        if expected_push_sha not in (remote_direct_sha, commit_sha):
            raise ReleaseGateError(
                f"Tag '{clean_tag}' resolves to commit {commit_sha} (ref {remote_direct_sha}), "
                f"which does not match triggering push SHA {expected_push_sha}."
            )
        push_deref = run([git_bin, "rev-parse", "--verify", f"{expected_push_sha}^{{commit}}"], repo_dir)
        if push_deref.returncode != 0 or push_deref.stdout.strip() != commit_sha:
            raise ReleaseGateError(
                f"Triggering push SHA {expected_push_sha} does not resolve to tag '{clean_tag}' commit {commit_sha}."
            )

    ancestor = run(
        [git_bin, "merge-base", "--is-ancestor", commit_sha, f"refs/remotes/origin/{TARGET_MAIN_BRANCH}"],
        repo_dir,
    )
    if ancestor.returncode != 0:
        raise ReleaseGateError(
            f"Commit {commit_sha} pointed to by tag '{clean_tag}' is NOT in origin/{TARGET_MAIN_BRANCH} history."
        )

    return commit_sha


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS redirects only and strip Authorization headers when changing host."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        old_parsed = urllib.parse.urlparse(req.full_url)
        new_parsed = urllib.parse.urlparse(newurl)
        if new_parsed.scheme != "https":
            raise ReleaseGateError(f"Refusing non-HTTPS redirect target: {newurl!r}")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and old_parsed.netloc.lower() != new_parsed.netloc.lower():
            redirected.headers.pop("Authorization", None)
            redirected.unredirected_hdrs.pop("Authorization", None)
        return redirected


class GitHubApiClient:
    """Minimal fail-closed GitHub REST API client pinned to `https://api.github.com`."""

    def __init__(
        self,
        token: str,
        api_url: str = "https://api.github.com",
        *,
        timeout: float = 20.0,
        max_pages: int = 20,
    ) -> None:
        if not token or not token.strip():
            raise ReleaseGateError("GitHub API token (GH_TOKEN) is required for Release Gate checks.")
        normalized_api = api_url.strip().rstrip("/")
        allowed_base = ALLOWED_GITHUB_API_URLS.get(normalized_api)
        if allowed_base is None:
            raise ReleaseGateError(
                f"Unsupported GitHub API URL {api_url!r}; only 'https://api.github.com' is permitted."
            )
        self._token = token.strip()
        self._api_url = allowed_base
        self._timeout = timeout
        self._max_pages = max_pages
        self._opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())

    def _build_url(self, rel_path: str) -> str:
        raw = rel_path.strip()
        if (
            not raw
            or raw.startswith(("http://", "https://", "//", "/"))
            or "://" in raw
            or ".." in raw
            or "\\" in raw
        ):
            raise ReleaseGateError(f"Refusing unsafe GitHub API relative path: {rel_path!r}")
        if not REL_API_PATH_RE.fullmatch(raw):
            raise ReleaseGateError(f"Invalid characters in GitHub API path: {rel_path!r}")
        clean_path = _rebuild_from_allowlist(raw, _REL_API_PATH_CHARS, "GitHub API relative path")
        url = f"{self._api_url}/{clean_path}"
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.netloc.lower() != "api.github.com":
            raise ReleaseGateError(f"Refusing unexpected GitHub API target URL: {url!r}")
        return url

    def _request(self, rel_path: str, *, accept: str) -> tuple[int, dict[str, str], bytes]:
        url = self._build_url(rel_path)
        req = urllib.request.Request(  # noqa: S310
            url,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": accept,
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "infratwin-release-gate",
            },
            method="GET",
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:  # noqa: S310
                status = int(resp.status)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read()
                return status, headers, body
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace").strip()[:300]
            except OSError:
                err_body = ""
            return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}, err_body.encode("utf-8")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ReleaseGateError(f"GitHub API request failed for {url}: {exc}") from exc

    def get_json_with_headers(self, rel_path: str) -> tuple[Any, dict[str, str]]:
        status, headers, body = self._request(rel_path, accept="application/vnd.github+json")
        if status != 200:
            snippet = body.decode("utf-8", errors="replace")
            raise ReleaseGateError(f"GitHub API GET {rel_path} failed with HTTP {status}: {snippet}")
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleaseGateError(f"GitHub API returned invalid JSON for {rel_path}: {exc}") from exc
        return payload, headers

    def get_json_optional(self, path: str) -> Any | None:
        status, _, body = self._request(path, accept="application/vnd.github+json")
        if status == 404:
            return None
        if status != 200:
            snippet = body.decode("utf-8", errors="replace")
            raise ReleaseGateError(f"GitHub API GET {path} failed with HTTP {status}: {snippet}")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleaseGateError(f"GitHub API returned invalid JSON for {path}: {exc}") from exc

    def get_paginated(self, path: str, *, items_key: str | None) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        sep = "&" if "?" in path else "?"
        page = 1
        while True:
            if page > self._max_pages:
                raise ReleaseGateError(
                    f"GitHub API pagination exceeded safety limit ({self._max_pages} pages) for {path}."
                )
            page_path = path if page == 1 else f"{path}{sep}page={page}"
            payload, headers = self.get_json_with_headers(page_path)
            if items_key is None:
                if not isinstance(payload, list):
                    raise ReleaseGateError(f"Expected JSON array from GitHub API {page_path}.")
                page_items = payload
            else:
                if not isinstance(payload, dict) or not isinstance(payload.get(items_key), list):
                    raise ReleaseGateError(
                        f"Expected JSON object with list key {items_key!r} from GitHub API {page_path}."
                    )
                page_items = payload[items_key]
            for item in page_items:
                if not isinstance(item, dict):
                    raise ReleaseGateError(f"Unexpected non-object element in GitHub API response for {page_path}.")
                results.append(item)
            link_header = headers.get("link", "")
            if not LINK_NEXT_RE.search(link_header):
                break
            page += 1
        return results

    def download_bytes(self, path: str) -> bytes:
        status, _, body = self._request(path, accept="application/octet-stream")
        if status != 200:
            snippet = body.decode("utf-8", errors="replace")
            raise ReleaseGateError(f"GitHub API binary download {path} failed with HTTP {status}: {snippet}")
        return body


def verify_workflow_gate(
    *,
    api: GitHubApiClient,
    repo: str,
    commit_sha: str,
    workflow_file: str,
    required_jobs: frozenset[str],
    pr_only_skippable_jobs: frozenset[str] = frozenset(),
    target_branch: str = TARGET_MAIN_BRANCH,
) -> dict[str, Any]:
    """Verify the latest eligible `main` workflow run for `commit_sha` passed with all required jobs."""
    owner, repo_name = split_and_validate_repo(repo)
    clean_repo = f"{owner}/{repo_name}"
    clean_sha = validate_sha40(commit_sha)
    allowed_wf = ALLOWED_WORKFLOW_FILES.get(workflow_file)
    if allowed_wf is None:
        raise ReleaseGateError(f"Workflow {workflow_file!r} is not in the Release Gate allowlist.")

    owner_q = urllib.parse.quote(owner, safe="")
    repo_q = urllib.parse.quote(repo_name, safe="")
    wf_q = urllib.parse.quote(allowed_wf, safe="")
    runs = api.get_paginated(
        f"repos/{owner_q}/{repo_q}/actions/workflows/{wf_q}/runs?head_sha={clean_sha}&per_page=100",
        items_key="workflow_runs",
    )

    eligible: list[dict[str, Any]] = []
    rejected_events: list[str] = []
    for run in runs:
        if run.get("head_sha") != clean_sha:
            continue
        repo_meta = run.get("repository")
        if isinstance(repo_meta, dict):
            full_name = repo_meta.get("full_name")
            if full_name and str(full_name).lower() != clean_repo.lower():
                continue
        event = str(run.get("event") or "")
        head_branch = str(run.get("head_branch") or "")
        if event not in ALLOWED_GATE_EVENTS or head_branch != target_branch:
            rejected_events.append(f"{event or 'unknown'}@{head_branch or 'unknown'}")
            continue
        eligible.append(run)

    if not eligible:
        detail = f" (ignored non-main/PR runs: {', '.join(sorted(set(rejected_events)))})" if rejected_events else ""
        raise ReleaseGateError(
            f"Release Gate failed: no eligible '{allowed_wf}' run on branch '{target_branch}' "
            f"(push/workflow_dispatch) found for commit {clean_sha}{detail}."
        )

    eligible.sort(
        key=lambda r: (str(r.get("created_at") or ""), int(r.get("id") or 0)),
        reverse=True,
    )
    latest = eligible[0]
    run_id = latest.get("id")
    if not isinstance(run_id, int) or run_id <= 0:
        raise ReleaseGateError(f"Invalid workflow run ID returned for '{allowed_wf}': {run_id!r}")

    status = str(latest.get("status") or "")
    conclusion = str(latest.get("conclusion") or "")
    if status != "completed" or conclusion != "success":
        raise ReleaseGateError(
            f"Release Gate failed: latest eligible '{allowed_wf}' run (id={run_id}) for {clean_sha} "
            f"has status={status!r}, conclusion={conclusion!r} (expected completed/success)."
        )

    run_attempt = latest.get("run_attempt")
    if isinstance(run_attempt, int) and run_attempt >= 1:
        jobs_path = f"repos/{owner_q}/{repo_q}/actions/runs/{run_id}/attempts/{run_attempt}/jobs?per_page=100"
    else:
        jobs_path = f"repos/{owner_q}/{repo_q}/actions/runs/{run_id}/jobs?filter=latest&per_page=100"

    jobs = api.get_paginated(jobs_path, items_key="jobs")
    if not jobs:
        raise ReleaseGateError(
            f"Release Gate failed: '{allowed_wf}' run id={run_id} returned zero jobs."
        )

    non_success_jobs: list[str] = []
    seen_jobs: set[str] = set()
    for job in jobs:
        j_name = str(job.get("name") or "")
        j_status = str(job.get("status") or "")
        j_conclusion = str(job.get("conclusion") or "")
        if not j_name:
            raise ReleaseGateError(f"Release Gate failed: unnamed job in '{allowed_wf}' run id={run_id}.")
        seen_jobs.add(j_name)
        if j_status == "completed" and j_conclusion == "skipped" and j_name in pr_only_skippable_jobs and j_name not in required_jobs:
            continue
        if j_status != "completed" or j_conclusion != "success":
            non_success_jobs.append(f"{j_name} ({j_status}/{j_conclusion})")

    if non_success_jobs:
        raise ReleaseGateError(
            f"Release Gate failed: '{allowed_wf}' run id={run_id} has non-successful or skipped jobs: "
            + ", ".join(sorted(non_success_jobs))
        )

    missing_jobs = sorted(required_jobs - seen_jobs)
    if missing_jobs:
        raise ReleaseGateError(
            f"Release Gate failed: '{allowed_wf}' run id={run_id} is missing required jobs: "
            + ", ".join(missing_jobs)
        )

    return {
        "workflow": allowed_wf,
        "run_id": run_id,
        "run_attempt": run_attempt if isinstance(run_attempt, int) else 1,
        "event": str(latest.get("event") or ""),
        "html_url": str(latest.get("html_url") or ""),
        "job_count": len(jobs),
    }


def verify_required_workflows(
    *,
    api: GitHubApiClient,
    repo: str,
    commit_sha: str,
) -> dict[str, dict[str, Any]]:
    ci_summary = verify_workflow_gate(
        api=api,
        repo=repo,
        commit_sha=commit_sha,
        workflow_file=REQUIRED_CI_WORKFLOW,
        required_jobs=REQUIRED_CI_JOBS,
        pr_only_skippable_jobs=PR_ONLY_CI_JOBS,
    )
    integration_summary = verify_workflow_gate(
        api=api,
        repo=repo,
        commit_sha=commit_sha,
        workflow_file=REQUIRED_INTEGRATION_WORKFLOW,
        required_jobs=REQUIRED_INTEGRATION_JOBS,
        pr_only_skippable_jobs=PR_ONLY_INTEGRATION_JOBS,
    )
    return {
        "ci": ci_summary,
        "integration": integration_summary,
    }


def inspect_image_digest(
    image_ref: str,
    *,
    allow_missing: bool = False,
    runner: CommandRunner | None = None,
) -> str | None:
    """Resolve an OCI manifest digest via `docker buildx imagetools inspect` (fail-closed on errors)."""
    clean_ref = validate_inspectable_image_ref(image_ref)
    run = runner or _default_runner
    docker_bin = _require_bin("docker") if runner is None else "docker"
    res = run([docker_bin, "buildx", "imagetools", "inspect", clean_ref], None)
    if res.returncode == 0:
        match = DIGEST_LINE_RE.search(res.stdout)
        if not match:
            raise ReleaseGateError(f"Could not parse @sha256 digest from imagetools output for {clean_ref!r}.")
        return validate_digest(match.group(1), label=f"digest for {clean_ref}")

    combined = f"{res.stderr}\n{res.stdout}".lower()
    if allow_missing:
        has_not_found = any(marker in combined for marker in NOT_FOUND_MARKERS)
        has_transport_or_auth_err = any(marker in combined for marker in REGISTRY_ERROR_MARKERS)
        if has_not_found and not has_transport_or_auth_err:
            return None

    raise ReleaseGateError(
        f"Failed to inspect GHCR image {clean_ref!r} (rc={res.returncode}): "
        f"{(res.stderr or res.stdout).strip()}"
    )


def assert_versioned_tag_immutable(
    image_name: str,
    release_tag: str,
    expected_digest: str,
    *,
    runner: CommandRunner | None = None,
) -> str:
    """Verify that `image_name:release_tag` either does not exist or already points to `expected_digest`.

    Returns:
      - `"absent"`: tag does not exist yet and may be created.
      - `"unchanged"`: tag already exists with the exact same verified digest (safe retry).
    Raises:
      - `ReleaseGateError`: if the tag exists with a different digest or inspection fails.
    """
    clean_name = validate_image_name(image_name)
    clean_tag, _ = validate_semver_tag(release_tag)
    clean_digest = validate_digest(expected_digest)
    tagged_ref = f"{clean_name}:{clean_tag}"
    existing = inspect_image_digest(tagged_ref, allow_missing=True, runner=runner)
    if existing is None:
        return "absent"
    if existing == clean_digest:
        return "unchanged"
    raise ReleaseGateError(
        f"Refusing to overwrite immutable versioned tag '{tagged_ref}': "
        f"registry digest {existing} != verified candidate digest {clean_digest}."
    )


def _create_image_tag(
    *,
    image_name: str,
    target_tag: str,
    source_digest: str,
    verify_result: bool,
    runner: CommandRunner | None = None,
) -> None:
    clean_name = validate_image_name(image_name)
    clean_tag = validate_image_tag(target_tag)
    clean_digest = validate_digest(source_digest)
    run = runner or _default_runner
    docker_bin = _require_bin("docker") if runner is None else "docker"
    source_ref = f"{clean_name}@{clean_digest}"
    target_ref = f"{clean_name}:{clean_tag}"
    res = run(
        [docker_bin, "buildx", "imagetools", "create", "--prefer-index=false", "-t", target_ref, source_ref],
        None,
    )
    if res.returncode != 0:
        raise ReleaseGateError(
            f"Failed to promote immutable digest {source_ref} to tag {target_ref}: "
            f"{(res.stderr or res.stdout).strip()}"
        )
    if verify_result:
        actual = inspect_image_digest(target_ref, allow_missing=False, runner=runner)
        if actual != clean_digest:
            raise ReleaseGateError(
                f"Post-promotion digest verification failed for {target_ref}: expected {clean_digest}, got {actual}."
            )


def resolve_and_check_candidates(
    *,
    backend_name: str,
    frontend_name: str,
    short_sha: str,
    release_tag: str,
    runner: CommandRunner | None = None,
) -> dict[str, str]:
    """Resolve immutable candidate digests for `sha-<short_sha>` and enforce versioned-tag immutability."""
    clean_be = validate_image_name(backend_name)
    clean_fe = validate_image_name(frontend_name)
    clean_tag, _ = validate_semver_tag(release_tag)
    clean_short = validate_short_sha(short_sha)

    backend_digest = inspect_image_digest(f"{clean_be}:sha-{clean_short}", allow_missing=False, runner=runner)
    frontend_digest = inspect_image_digest(f"{clean_fe}:sha-{clean_short}", allow_missing=False, runner=runner)
    if backend_digest is None or frontend_digest is None:
        raise ReleaseGateError(f"Pre-built candidate images for sha-{clean_short} were not found in GHCR.")

    # Fail fast before any promotion or approval if versioned tags already point to a different digest.
    be_state = assert_versioned_tag_immutable(clean_be, clean_tag, backend_digest, runner=runner)
    fe_state = assert_versioned_tag_immutable(clean_fe, clean_tag, frontend_digest, runner=runner)

    return {
        "backend_digest": backend_digest,
        "frontend_digest": frontend_digest,
        "backend_ref": f"{clean_be}@{backend_digest}",
        "frontend_ref": f"{clean_fe}@{frontend_digest}",
        "backend_version_tag_state": be_state,
        "frontend_version_tag_state": fe_state,
    }


def verify_signatures_and_attestations(
    *,
    repo: str,
    source_commit_sha: str,
    image_refs: list[str],
    runner: CommandRunner | None = None,
) -> None:
    """Verify keyless Cosign signatures, SLSA Provenance, and CycloneDX SBOM bound to exact commit SHA."""
    clean_repo = validate_repo(repo)
    clean_sha = validate_sha40(source_commit_sha)
    if not image_refs:
        raise ReleaseGateError("At least one digest-pinned image reference is required for attestation verification.")

    run = runner or _default_runner
    cosign_bin = _require_bin("cosign") if runner is None else "cosign"
    gh_bin = _require_bin("gh") if runner is None else "gh"

    cert_identity = f"https://github.com/{clean_repo}/{SIGNER_WORKFLOW_PATH}@refs/heads/{TARGET_MAIN_BRANCH}"
    signer_workflow = f"{clean_repo}/{SIGNER_WORKFLOW_PATH}"

    for raw_ref in image_refs:
        ref = validate_image_ref(raw_ref)

        cosign_res = run(
            [
                cosign_bin,
                "verify",
                "--certificate-identity",
                cert_identity,
                "--certificate-oidc-issuer",
                OIDC_ISSUER,
                "--certificate-github-workflow-repository",
                clean_repo,
                "--certificate-github-workflow-ref",
                f"refs/heads/{TARGET_MAIN_BRANCH}",
                "--certificate-github-workflow-sha",
                clean_sha,
                ref,
            ],
            None,
        )
        if cosign_res.returncode != 0:
            raise ReleaseGateError(
                f"Cosign signature verification failed for {ref}: {(cosign_res.stderr or cosign_res.stdout).strip()}"
            )

        slsa_res = run(
            [
                gh_bin,
                "attestation",
                "verify",
                f"oci://{ref}",
                "--repo",
                clean_repo,
                "--signer-workflow",
                signer_workflow,
                "--source-ref",
                f"refs/heads/{TARGET_MAIN_BRANCH}",
                "--source-digest",
                clean_sha,
            ],
            None,
        )
        if slsa_res.returncode != 0:
            raise ReleaseGateError(
                f"SLSA Build Provenance attestation verification failed for {ref}: "
                f"{(slsa_res.stderr or slsa_res.stdout).strip()}"
            )

        sbom_res = run(
            [
                gh_bin,
                "attestation",
                "verify",
                f"oci://{ref}",
                "--repo",
                clean_repo,
                "--signer-workflow",
                signer_workflow,
                "--source-ref",
                f"refs/heads/{TARGET_MAIN_BRANCH}",
                "--source-digest",
                clean_sha,
                "--predicate-type",
                CYCLONEDX_PREDICATE_TYPE,
            ],
            None,
        )
        if sbom_res.returncode != 0:
            raise ReleaseGateError(
                f"CycloneDX SBOM attestation verification failed for {ref}: "
                f"{(sbom_res.stderr or sbom_res.stdout).strip()}"
            )


def verify_pulled_image_labels(
    *,
    repo: str,
    source_commit_sha: str,
    image_refs: list[str],
    runner: CommandRunner | None = None,
) -> None:
    """Verify pulled container OCI labels match the exact repository and released commit SHA."""
    clean_repo = validate_repo(repo)
    clean_sha = validate_sha40(source_commit_sha)
    run = runner or _default_runner
    docker_bin = _require_bin("docker") if runner is None else "docker"
    expected_source = f"https://github.com/{clean_repo}"

    for raw_ref in image_refs:
        ref = validate_image_ref(raw_ref)
        res = run([docker_bin, "image", "inspect", "--format", "{{json .Config.Labels}}", ref], None)
        if res.returncode != 0:
            raise ReleaseGateError(
                f"Failed to inspect OCI labels for {ref}: {(res.stderr or res.stdout).strip()}"
            )
        try:
            labels = json.loads(res.stdout.strip() or "{}")
        except json.JSONDecodeError as exc:
            raise ReleaseGateError(f"Invalid JSON labels returned for {ref}: {exc}") from exc
        if not isinstance(labels, dict):
            raise ReleaseGateError(f"Missing OCI labels object on {ref}.")
        actual_rev = str(labels.get("org.opencontainers.image.revision") or "")
        actual_src = str(labels.get("org.opencontainers.image.source") or "")
        if actual_rev != clean_sha:
            raise ReleaseGateError(
                f"OCI label org.opencontainers.image.revision mismatch for {ref}: "
                f"got {actual_rev!r}, expected {clean_sha!r}."
            )
        if actual_src.lower() != expected_source.lower():
            raise ReleaseGateError(
                f"OCI label org.opencontainers.image.source mismatch for {ref}: "
                f"got {actual_src!r}, expected {expected_source!r}."
            )


def promote_staging_tags(
    *,
    backend_name: str,
    frontend_name: str,
    backend_digest: str,
    frontend_digest: str,
    release_tag: str,
    is_prerelease: bool,
    runner: CommandRunner | None = None,
) -> dict[str, str]:
    """Promote verified digests to `:staging` (and immutable `:<release_tag>` for prereleases only)."""
    clean_tag, tag_is_prerelease = validate_semver_tag(release_tag)
    if is_prerelease != tag_is_prerelease:
        raise ReleaseGateError(
            f"Inconsistent is_prerelease={is_prerelease} for release tag {clean_tag!r}."
        )
    clean_be = validate_image_name(backend_name)
    clean_fe = validate_image_name(frontend_name)
    clean_be_digest = validate_digest(backend_digest)
    clean_fe_digest = validate_digest(frontend_digest)

    be_ver_state = "not_applicable"
    fe_ver_state = "not_applicable"
    if is_prerelease:
        # Check both versioned tags BEFORE mutating any tag.
        be_ver_state = assert_versioned_tag_immutable(clean_be, clean_tag, clean_be_digest, runner=runner)
        fe_ver_state = assert_versioned_tag_immutable(clean_fe, clean_tag, clean_fe_digest, runner=runner)

    _create_image_tag(
        image_name=clean_be,
        target_tag="staging",
        source_digest=clean_be_digest,
        verify_result=True,
        runner=runner,
    )
    _create_image_tag(
        image_name=clean_fe,
        target_tag="staging",
        source_digest=clean_fe_digest,
        verify_result=True,
        runner=runner,
    )

    if is_prerelease:
        if be_ver_state == "absent":
            _create_image_tag(
                image_name=clean_be,
                target_tag=clean_tag,
                source_digest=clean_be_digest,
                verify_result=True,
                runner=runner,
            )
            be_ver_state = "created"
        if fe_ver_state == "absent":
            _create_image_tag(
                image_name=clean_fe,
                target_tag=clean_tag,
                source_digest=clean_fe_digest,
                verify_result=True,
                runner=runner,
            )
            fe_ver_state = "created"

    return {
        "channel": "staging",
        "backend_version_tag": be_ver_state,
        "frontend_version_tag": fe_ver_state,
    }


def promote_production_tags(
    *,
    backend_name: str,
    frontend_name: str,
    backend_digest: str,
    frontend_digest: str,
    release_tag: str,
    is_prerelease: bool,
    runner: CommandRunner | None = None,
) -> dict[str, str]:
    """Promote verified stable digests to immutable `:<release_tag>` and floating `:latest`."""
    clean_tag, tag_is_prerelease = validate_semver_tag(release_tag)
    if is_prerelease or tag_is_prerelease:
        raise ReleaseGateError(
            f"Refusing production promotion for prerelease tag {clean_tag!r}; "
            "prereleases may never promote to production or update ':latest'."
        )
    clean_be = validate_image_name(backend_name)
    clean_fe = validate_image_name(frontend_name)
    clean_be_digest = validate_digest(backend_digest)
    clean_fe_digest = validate_digest(frontend_digest)

    # Check immutability of BOTH versioned tags BEFORE mutating any tag (including `:latest`).
    be_ver_state = assert_versioned_tag_immutable(clean_be, clean_tag, clean_be_digest, runner=runner)
    fe_ver_state = assert_versioned_tag_immutable(clean_fe, clean_tag, clean_fe_digest, runner=runner)

    if be_ver_state == "absent":
        _create_image_tag(
            image_name=clean_be,
            target_tag=clean_tag,
            source_digest=clean_be_digest,
            verify_result=True,
            runner=runner,
        )
        be_ver_state = "created"
    if fe_ver_state == "absent":
        _create_image_tag(
            image_name=clean_fe,
            target_tag=clean_tag,
            source_digest=clean_fe_digest,
            verify_result=True,
            runner=runner,
        )
        fe_ver_state = "created"

    _create_image_tag(
        image_name=clean_be,
        target_tag="latest",
        source_digest=clean_be_digest,
        verify_result=True,
        runner=runner,
    )
    _create_image_tag(
        image_name=clean_fe,
        target_tag="latest",
        source_digest=clean_fe_digest,
        verify_result=True,
        runner=runner,
    )

    return {
        "channel": "production",
        "backend_version_tag": be_ver_state,
        "frontend_version_tag": fe_ver_state,
        "latest_updated": "true",
    }


def _verify_existing_release_matches(
    *,
    api: GitHubApiClient,
    owner_q: str,
    repo_q: str,
    existing: dict[str, Any],
    release_tag: str,
    is_prerelease: bool,
    source_commit_sha: str,
    backend_ref: str,
    frontend_ref: str,
) -> None:
    if bool(existing.get("draft")):
        raise ReleaseGateError(
            f"GitHub Release '{release_tag}' exists as a draft; refusing to overwrite or duplicate."
        )
    if bool(existing.get("prerelease")) != is_prerelease:
        raise ReleaseGateError(
            f"Existing GitHub Release '{release_tag}' has prerelease={bool(existing.get('prerelease'))}, "
            f"expected {is_prerelease}."
        )

    assets = existing.get("assets")
    if not isinstance(assets, list):
        raise ReleaseGateError(f"Existing GitHub Release '{release_tag}' has malformed assets list.")
    assets_by_name: dict[str, dict[str, Any]] = {}
    for asset in assets:
        if isinstance(asset, dict) and asset.get("name"):
            assets_by_name[str(asset["name"])] = asset

    required_assets = expected_release_assets(release_tag)
    missing = [name for name in required_assets if name not in assets_by_name]
    if missing:
        raise ReleaseGateError(
            f"Existing GitHub Release '{release_tag}' is incomplete (missing assets: {', '.join(missing)}); "
            "refusing to silently overwrite or partially mutate an existing release."
        )

    digests_asset = assets_by_name["release-digests.json"]
    asset_id = digests_asset.get("id")
    if not isinstance(asset_id, int) or asset_id <= 0:
        raise ReleaseGateError(f"Invalid asset ID for release-digests.json in release '{release_tag}'.")

    raw_bytes = api.download_bytes(f"repos/{owner_q}/{repo_q}/releases/assets/{asset_id}")
    try:
        published = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseGateError(
            f"Existing release-digests.json asset in release '{release_tag}' is not valid JSON: {exc}"
        ) from exc
    if not isinstance(published, dict):
        raise ReleaseGateError(f"Existing release-digests.json in release '{release_tag}' is not a JSON object.")

    if published.get("release_tag") != release_tag:
        raise ReleaseGateError(
            f"Existing release-digests.json tag mismatch: {published.get('release_tag')!r} != {release_tag!r}."
        )
    if published.get("backend") != backend_ref or published.get("frontend") != frontend_ref:
        raise ReleaseGateError(
            f"Existing GitHub Release '{release_tag}' references different digests "
            f"(backend={published.get('backend')!r}, frontend={published.get('frontend')!r}); "
            "refusing to overwrite."
        )
    if "source_commit_sha" in published and published["source_commit_sha"] != source_commit_sha:
        raise ReleaseGateError(
            f"Existing GitHub Release '{release_tag}' commit SHA mismatch: "
            f"{published['source_commit_sha']!r} != {source_commit_sha!r}."
        )
    if "is_prerelease" in published and bool(published["is_prerelease"]) != is_prerelease:
        raise ReleaseGateError(
            f"Existing GitHub Release '{release_tag}' prerelease manifest flag mismatch: "
            f"{published['is_prerelease']!r} != {is_prerelease!r}."
        )


def resolve_curated_release_notes(repo_dir: Path, release_tag: str) -> str | None:
    """Safely load curated release notes from `<repo_dir>/docs/releases/<tag>.md` if present.

    Matches strictly against directory-listed regular `.md` files so tag input is never joined
    directly into a filesystem path.
    """
    clean_tag, _ = validate_semver_tag(release_tag)
    expected_name = f"{clean_tag}.md"
    notes_dir = (repo_dir / "docs" / "releases").resolve()
    if not notes_dir.is_dir():
        return None
    for candidate in sorted(notes_dir.iterdir(), key=lambda p: p.name):
        if candidate.is_file() and not candidate.is_symlink() and candidate.name == expected_name:
            resolved_candidate = candidate.resolve()
            if resolved_candidate.parent != notes_dir:
                continue
            content = resolved_candidate.read_text(encoding="utf-8").strip()
            return content or None
    return None


def publish_github_release(
    *,
    api: GitHubApiClient,
    repo: str,
    release_tag: str,
    is_prerelease: bool,
    source_commit_sha: str,
    backend_ref: str,
    frontend_ref: str,
    bundle_dir: Path,
    repo_dir: Path | None = None,
    runner: CommandRunner | None = None,
) -> str:
    """Publish GitHub Release with `--verify-tag` or safely no-op if an identical verified release exists."""
    owner, repo_name = split_and_validate_repo(repo)
    clean_repo = f"{owner}/{repo_name}"
    clean_tag, tag_is_prerelease = validate_semver_tag(release_tag)
    if is_prerelease != tag_is_prerelease:
        raise ReleaseGateError(f"Inconsistent is_prerelease={is_prerelease} for tag {clean_tag!r}.")
    clean_sha = validate_sha40(source_commit_sha)
    clean_be_ref = validate_image_ref(backend_ref)
    clean_fe_ref = validate_image_ref(frontend_ref)

    pre_sign_files = [name for name in expected_release_assets(clean_tag) if name != "SHA256SUMS.sigstore.json"]
    missing_local = [name for name in pre_sign_files if not (bundle_dir / name).is_file()]
    if missing_local:
        raise ReleaseGateError(
            f"Verified release bundle in '{bundle_dir}' is missing files: {', '.join(missing_local)}."
        )

    bundle_digests = json.loads((bundle_dir / "release-digests.json").read_text(encoding="utf-8"))
    if (
        bundle_digests.get("release_tag") != clean_tag
        or bundle_digests.get("backend") != clean_be_ref
        or bundle_digests.get("frontend") != clean_fe_ref
        or bundle_digests.get("source_commit_sha") != clean_sha
    ):
        raise ReleaseGateError("Downloaded release-digests.json bundle does not match verified job outputs.")

    owner_q = urllib.parse.quote(owner, safe="")
    repo_q = urllib.parse.quote(repo_name, safe="")
    tag_q = urllib.parse.quote(clean_tag, safe="")
    existing = api.get_json_optional(f"repos/{owner_q}/{repo_q}/releases/tags/{tag_q}")
    if existing is not None:
        if not isinstance(existing, dict):
            raise ReleaseGateError(f"Unexpected GitHub Release payload for tag '{clean_tag}'.")
        _verify_existing_release_matches(
            api=api,
            owner_q=owner_q,
            repo_q=repo_q,
            existing=existing,
            release_tag=clean_tag,
            is_prerelease=is_prerelease,
            source_commit_sha=clean_sha,
            backend_ref=clean_be_ref,
            frontend_ref=clean_fe_ref,
        )
        return "existing_verified"

    # Guard against pre-existing draft releases with the same tag name.
    all_releases = api.get_paginated(f"repos/{owner_q}/{repo_q}/releases?per_page=100", items_key=None)
    for rel in all_releases:
        if rel.get("tag_name") == clean_tag:
            raise ReleaseGateError(
                f"A draft or conflicting GitHub Release already exists for tag '{clean_tag}' "
                f"(id={rel.get('id')}, draft={rel.get('draft')}); refusing to overwrite or duplicate."
            )

    run = runner or _default_runner
    cosign_bin = _require_bin("cosign") if runner is None else "cosign"
    gh_bin = _require_bin("gh") if runner is None else "gh"

    sign_res = run(
        [cosign_bin, "sign-blob", "--yes", "--bundle", "SHA256SUMS.sigstore.json", "SHA256SUMS"],
        bundle_dir,
    )
    if sign_res.returncode != 0:
        raise ReleaseGateError(
            f"Failed to sign SHA256SUMS with Cosign: {(sign_res.stderr or sign_res.stdout).strip()}"
        )

    curated_notes = resolve_curated_release_notes(repo_dir, clean_tag) if repo_dir is not None else None
    provenance_notes = (
        f"## Release Provenance\n"
        f"- Tag: `{clean_tag}`\n"
        f"- Verified `main` commit: `{clean_sha}`\n"
        f"- Release type: `{'prerelease' if is_prerelease else 'stable'}`\n\n"
        f"## Immutable Container Digests (GHCR)\n"
        f"- Backend: `{clean_be_ref}`\n"
        f"- Frontend: `{clean_fe_ref}`\n\n"
        f"## Supply Chain Artifacts\n"
        f"- CycloneDX SBOMs (`infratwin-backend-{clean_tag}.cdx.json`, `infratwin-frontend-{clean_tag}.cdx.json`)\n"
        f"- Digest-pinned Compose override (`compose.release.yml`)\n"
        f"- Release digest manifest (`release-digests.json`)\n"
        f"- Signed checksums (`SHA256SUMS`, `SHA256SUMS.sigstore.json`)\n"
    )
    notes_text = f"{curated_notes}\n\n---\n\n{provenance_notes}" if curated_notes else provenance_notes
    (bundle_dir / "release-notes.md").write_text(notes_text, encoding="utf-8")

    cmd = [
        gh_bin,
        "release",
        "create",
        clean_tag,
        "--repo",
        clean_repo,
        "--verify-tag",
        "--title",
        f"InfraTwin Studio {clean_tag}",
        "--notes-file",
        "release-notes.md",
        "--generate-notes",
    ]
    if is_prerelease:
        cmd.append("--prerelease")
    cmd.extend(expected_release_assets(clean_tag))

    create_res = run(cmd, bundle_dir)
    if create_res.returncode != 0:
        raise ReleaseGateError(
            f"gh release create failed for '{clean_tag}': {(create_res.stderr or create_res.stdout).strip()}"
        )
    return "created"


def format_github_outputs(outputs: dict[str, str]) -> str:
    """Format validated key=value pairs for redirection into `$GITHUB_OUTPUT`."""
    lines: list[str] = []
    for key, val in outputs.items():
        if "\n" in key or "\n" in val or "\r" in val:
            raise ReleaseGateError(f"Unsafe newline in GitHub output {key!r}.")
        lines.append(f"{key}={val}\n")
    return "".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="InfraTwin Studio Release Gate and immutable promotion helper.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gate = sub.add_parser("verify-gate", help="Verify trigger, SemVer tag, origin/main ancestry, and CI/Integration runs.")
    p_gate.add_argument("--repo-dir", type=Path, default=Path("."))
    p_gate.add_argument("--github-output", action="store_true", help="Emit key=value outputs to stdout.")

    p_cand = sub.add_parser("resolve-candidates", help="Resolve candidate @sha256 digests and verify versioned tag immutability.")
    p_cand.add_argument("--backend-name", required=True)
    p_cand.add_argument("--frontend-name", required=True)
    p_cand.add_argument("--short-sha", required=True)
    p_cand.add_argument("--release-tag", required=True)
    p_cand.add_argument("--github-output", action="store_true", help="Emit key=value outputs to stdout.")

    p_att = sub.add_parser("verify-attestations", help="Verify Cosign signatures, SLSA provenance, and CycloneDX SBOM attestations.")
    p_att.add_argument("--repo", required=True)
    p_att.add_argument("--source-commit-sha", required=True)
    p_att.add_argument("--image-ref", action="append", required=True)

    p_lbl = sub.add_parser("verify-labels", help="Verify pulled image OCI labels match repo and commit SHA.")
    p_lbl.add_argument("--repo", required=True)
    p_lbl.add_argument("--source-commit-sha", required=True)
    p_lbl.add_argument("--image-ref", action="append", required=True)

    p_stg = sub.add_parser("promote-staging", help="Promote verified digests to GHCR staging channel.")
    p_stg.add_argument("--backend-name", required=True)
    p_stg.add_argument("--frontend-name", required=True)
    p_stg.add_argument("--backend-digest", required=True)
    p_stg.add_argument("--frontend-digest", required=True)
    p_stg.add_argument("--release-tag", required=True)
    p_stg.add_argument("--is-prerelease", required=True)

    p_prod = sub.add_parser("promote-production", help="Promote verified stable digests to GHCR versioned and latest tags.")
    p_prod.add_argument("--backend-name", required=True)
    p_prod.add_argument("--frontend-name", required=True)
    p_prod.add_argument("--backend-digest", required=True)
    p_prod.add_argument("--frontend-digest", required=True)
    p_prod.add_argument("--release-tag", required=True)
    p_prod.add_argument("--is-prerelease", required=True)

    p_pub = sub.add_parser("publish-release", help="Publish GitHub Release with --verify-tag without overwriting existing releases.")
    p_pub.add_argument("--repo", required=True)
    p_pub.add_argument("--release-tag", required=True)
    p_pub.add_argument("--is-prerelease", required=True)
    p_pub.add_argument("--source-commit-sha", required=True)
    p_pub.add_argument("--backend-ref", required=True)
    p_pub.add_argument("--frontend-ref", required=True)
    p_pub.add_argument("--bundle-dir", type=Path, required=True)
    p_pub.add_argument("--repo-dir", type=Path, default=Path("."))

    args = parser.parse_args(argv)

    try:
        if args.command == "verify-gate":
            coords = resolve_trigger_coordinates(
                event_name=os.environ.get("EVENT_NAME", ""),
                github_ref=os.environ.get("GIT_REF", ""),
                ref_name=os.environ.get("REF_NAME", ""),
                input_tag=os.environ.get("INPUT_TAG", ""),
                repo_owner=os.environ.get("REPO_OWNER", ""),
                run_attempt=os.environ.get("RUN_ATTEMPT", "1"),
            )
            commit_sha = verify_git_tag_and_main_ancestry(
                release_tag=coords["release_tag"],
                event_name=os.environ.get("EVENT_NAME", ""),
                github_sha=os.environ.get("GIT_SHA", ""),
                repo_dir=args.repo_dir,
            )
            repo = validate_repo(os.environ.get("REPO", ""))
            api = GitHubApiClient(
                token=os.environ.get("GH_TOKEN", ""),
                api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
            )
            wf_results = verify_required_workflows(api=api, repo=repo, commit_sha=commit_sha)
            coords["source_commit_sha"] = commit_sha
            coords["short_sha"] = commit_sha[:12]
            coords["ci_run_id"] = str(wf_results["ci"]["run_id"])
            coords["integration_run_id"] = str(wf_results["integration"]["run_id"])
            if args.github_output:
                sys.stdout.write(format_github_outputs(coords))
            print(
                f"Release Gate PASSED for {coords['release_tag']} -> {commit_sha} "
                f"(ci run {wf_results['ci']['run_id']}, integration run {wf_results['integration']['run_id']})",
                file=sys.stderr if args.github_output else sys.stdout,
            )
            return 0

        if args.command == "resolve-candidates":
            resolved = resolve_and_check_candidates(
                backend_name=args.backend_name,
                frontend_name=args.frontend_name,
                short_sha=args.short_sha,
                release_tag=args.release_tag,
            )
            if args.github_output:
                sys.stdout.write(format_github_outputs(resolved))
            print(
                f"Resolved verified candidate digests for {args.release_tag}: "
                f"backend={resolved['backend_digest']} ({resolved['backend_version_tag_state']}), "
                f"frontend={resolved['frontend_digest']} ({resolved['frontend_version_tag_state']})",
                file=sys.stderr if args.github_output else sys.stdout,
            )
            return 0

        if args.command == "verify-attestations":
            verify_signatures_and_attestations(
                repo=args.repo,
                source_commit_sha=args.source_commit_sha,
                image_refs=args.image_ref,
            )
            print(f"Verified Cosign signatures, SLSA Provenance, and CycloneDX SBOM for {len(args.image_ref)} images.")
            return 0

        if args.command == "verify-labels":
            verify_pulled_image_labels(
                repo=args.repo,
                source_commit_sha=args.source_commit_sha,
                image_refs=args.image_ref,
            )
            print(f"Verified OCI image labels for {len(args.image_ref)} images.")
            return 0

        if args.command == "promote-staging":
            is_pre = parse_bool_flag(args.is_prerelease)
            res = promote_staging_tags(
                backend_name=args.backend_name,
                frontend_name=args.frontend_name,
                backend_digest=args.backend_digest,
                frontend_digest=args.frontend_digest,
                release_tag=args.release_tag,
                is_prerelease=is_pre,
            )
            print(
                f"## GHCR Staging Promotion ({args.release_tag})\n\n"
                f"- Backend: `{args.backend_name}@{args.backend_digest}` (`:staging`, version tag: `{res['backend_version_tag']}`)\n"
                f"- Frontend: `{args.frontend_name}@{args.frontend_digest}` (`:staging`, version tag: `{res['frontend_version_tag']}`)\n"
                f"- Note: GHCR image promotion only; physical infrastructure deployment is a separate step."
            )
            return 0

        if args.command == "promote-production":
            is_pre = parse_bool_flag(args.is_prerelease)
            res = promote_production_tags(
                backend_name=args.backend_name,
                frontend_name=args.frontend_name,
                backend_digest=args.backend_digest,
                frontend_digest=args.frontend_digest,
                release_tag=args.release_tag,
                is_prerelease=is_pre,
            )
            print(
                f"## GHCR Production Promotion ({args.release_tag})\n\n"
                f"- Backend: `{args.backend_name}@{args.backend_digest}` (`:{args.release_tag}`={res['backend_version_tag']}, `:latest` updated)\n"
                f"- Frontend: `{args.frontend_name}@{args.frontend_digest}` (`:{args.release_tag}`={res['frontend_version_tag']}, `:latest` updated)\n"
                f"- Note: GHCR image promotion only; physical infrastructure deployment uses the digest-pinned `compose.release.yml`."
            )
            return 0

        if args.command == "publish-release":
            is_pre = parse_bool_flag(args.is_prerelease)
            api = GitHubApiClient(
                token=os.environ.get("GH_TOKEN", ""),
                api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
            )
            outcome = publish_github_release(
                api=api,
                repo=args.repo,
                release_tag=args.release_tag,
                is_prerelease=is_pre,
                source_commit_sha=args.source_commit_sha,
                backend_ref=args.backend_ref,
                frontend_ref=args.frontend_ref,
                bundle_dir=args.bundle_dir,
                repo_dir=args.repo_dir,
            )
            if outcome == "existing_verified":
                print(
                    f"## GitHub Release Already Published ({args.release_tag})\n\n"
                    f"- Verified existing GitHub Release matches digests (`{args.backend_ref}`, `{args.frontend_ref}`) "
                    f"and all required supply-chain assets.\n"
                    f"- Preserved intact without overwriting."
                )
            else:
                print(
                    f"## GitHub Release Published ({args.release_tag})\n\n"
                    f"- Type: `{'pre-release' if is_pre else 'stable release'}`\n"
                    f"- Verified tag (`--verify-tag`): `{args.release_tag}` -> `{args.source_commit_sha}`"
                )
            return 0

        return 2
    except ReleaseGateError as exc:
        print(f"RELEASE GATE ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
