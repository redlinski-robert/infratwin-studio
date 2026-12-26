#!/usr/bin/env python3
"""Central declarative dependency consistency validator for InfraTwin Studio (ADR-009).

Runs with Python 3.12 stdlib only (zero external runtime dependencies).
Validates `scripts/ci/dependency_contracts.yml`:
  1. Lockfile integrity, prod<->dev Python lock parity, and manifest range satisfaction.
  2. Coupled contracts (exact versions, package-to-image tag mapping, @sha256 digest pinning,
     compatibility ranges, and runtime minor/major alignment).
  3. Canonical CI container tool pins (detects drift across duplicated workflow references
     and flags unregistered/divergent container images as duplicate sources of truth).
  4. GitHub Actions SHA pinning, `# vX.Y.Z` version comment uniformity across workflows,
     sub-action SHA unity, and cross-action major compatibility ranges.
  5. Time-boxed exceptions with rationale and non-expired ISO-8601 `expires_at`.
  6. Retired dependency guardrails (e.g., ADR-012 Neo4j removal).
  7. Optional online verification (`--verify-registry`) confirming OCI registry tag->digest
     and GitHub Actions tag->commit SHA resolution (fail-closed).
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _ci_yaml import load_yaml_file  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_CONTRACTS_PATH = SCRIPT_DIR / "dependency_contracts.yml"

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SEMVER_CORE_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+].*)?$")
VERSION_COMMENT_RE = re.compile(r"^v(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+][A-Za-z0-9._-]+)?$")

USES_LINE_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)(?:\s*#\s*(.*))?$")
FROM_LINE_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)
IMAGE_REF_SCAN_RE = re.compile(
    r"(?<![/\w.-])((?:[a-z0-9.-]+\.[a-z]{2,}/)?[a-z0-9][a-z0-9._/-]*):([A-Za-z0-9._-]+)(?:@(sha256:[0-9a-f]{64}))?"
)
# Narrower match for bare official images in YAML/Dockerfiles (`postgres:17-alpine@sha256:...`, etc.)
EXPLICIT_IMAGE_KEY_RE = re.compile(r"^\s*image:\s*['\"]?([^\s'\"]+)")
PY_MULTILINE_CONCAT_RE = re.compile(r'(["\'])\s*\n\s*\1')
PIP_LOCK_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)")
PIP_SPEC_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")
DOCKERFILE_PIP_PIN_RE = re.compile(r'["\']?([A-Za-z0-9_.-]+)==([A-Za-z0-9._+-]+)["\']?')
SETUP_PYTHON_VER_RE = re.compile(r"^\s*python-version:\s*['\"]?([0-9]+(?:\.[0-9]+)*)['\"]?")
SETUP_NODE_VER_RE = re.compile(r"^\s*node-version:\s*['\"]?([0-9]+(?:\.[0-9]+)*)['\"]?")
RUFF_TARGET_RE = re.compile(r'^\s*target-version\s*=\s*["\']py(\d)(\d+)["\']')
UV_HEADER_PY_RE = re.compile(r"--python-version\s+([0-9]+\.[0-9]+)")

ALLOWED_REGISTRY_HOSTS_MAP: dict[str, str] = {
    "mcr.microsoft.com": "mcr.microsoft.com",
    "ghcr.io": "ghcr.io",
    "registry-1.docker.io": "registry-1.docker.io",
    "auth.docker.io": "auth.docker.io",
    "index.docker.io": "index.docker.io",
    "api.github.com": "api.github.com",
}
ALLOWED_REGISTRY_HOSTS = frozenset(ALLOWED_REGISTRY_HOSTS_MAP)
_SAFE_PATH_CHARS: dict[str, str] = {
    c: c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-"
}
_HEX_CHARS: dict[str, str] = {c: c for c in "0123456789abcdef"}


def _rebuild_allowlisted(value: str, cmap: dict[str, str], label: str) -> str:
    out: list[str] = []
    for ch in value:
        mapped = cmap.get(ch)
        if mapped is None:
            raise RuntimeError(f"Disallowed character in {label}: {ch!r}")
        out.append(mapped)
    return "".join(out)


@dataclasses.dataclass(frozen=True)
class Finding:
    severity: str  # "ERROR" | "WARN" | "INFO"
    contract_id: str
    message: str
    file: str = ""
    syncable: bool = False


@dataclasses.dataclass(frozen=True)
class ConsistencyReport:
    ok: bool
    checked_contracts: int
    findings: tuple[Finding, ...]
    summary: dict[str, Any]


RegistryDigestResolver = Callable[[str, str], str]
ActionTagShaResolver = Callable[[str, str], str]


def normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def parse_version_tuple(version: str) -> tuple[int, ...]:
    cleaned = version.strip().lstrip("v")
    core = re.split(r"[-+]", cleaned, maxsplit=1)[0]
    parts = [int(p) for p in core.split(".") if p.isdigit()]
    if not parts:
        raise ValueError(f"Unparseable version string: {version!r}")
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def version_satisfies_spec(version: str, spec: str) -> bool:
    """Evaluate PEP 440 / npm SemVer version ranges (`>=`, `<=`, `<`, `>`, `==`, `!=`, `^`, `~`)."""
    spec_s = spec.strip()
    if not spec_s or spec_s == "*":
        return True
    v = parse_version_tuple(version)

    if spec_s.startswith("^"):
        base = parse_version_tuple(spec_s[1:])
        if base[0] > 0:
            upper = (base[0] + 1, 0, 0)
        elif base[1] > 0:
            upper = (0, base[1] + 1, 0)
        else:
            upper = (0, 0, base[2] + 1)
        return base <= v < upper

    if spec_s.startswith("~"):
        raw = spec_s[1:].strip()
        base = parse_version_tuple(raw)
        dot_count = raw.count(".")
        if dot_count == 0:
            upper = (base[0] + 1, 0, 0)
        else:
            upper = (base[0], base[1] + 1, 0)
        return base <= v < upper

    clauses = [c.strip() for c in spec_s.split(",") if c.strip()]
    for clause in clauses:
        m = re.match(r"^(>=|<=|==|!=|<|>)\s*(.+)$", clause)
        if not m:
            # Bare exact version
            if v != parse_version_tuple(clause):
                return False
            continue
        op, rhs_raw = m.group(1), m.group(2).strip()
        rhs = parse_version_tuple(rhs_raw)
        if op == ">=" and not (v >= rhs):
            return False
        if op == "<=" and not (v <= rhs):
            return False
        if op == ">" and not (v > rhs):
            return False
        if op == "<" and not (v < rhs):
            return False
        if op == "==" and not (v == rhs):
            return False
        if op == "!=" and not (v != rhs):
            return False
    return True


def split_image_ref(raw_ref: str) -> tuple[str, str, str | None]:
    """Split `repo:tag@sha256:...` into `(repo, tag, digest_or_none)`."""
    ref = raw_ref.strip().strip("'\"")
    digest: str | None = None
    if "@" in ref:
        head, digest = ref.split("@", 1)
    else:
        head = ref
    if ":" not in head:
        return head, "", digest
    repo, tag = head.rsplit(":", 1)
    return repo, tag, digest


def _is_valid_digest(digest: str | None) -> bool:
    return bool(digest and DIGEST_RE.fullmatch(digest))


def _canonical_action_repo(action_path: str) -> str:
    parts = action_path.split("/")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return action_path


def _parse_pip_lock(path: Path) -> dict[str, str]:
    packages: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        m = PIP_LOCK_LINE_RE.match(raw_line.strip())
        if m:
            packages[normalize_pkg_name(m.group(1))] = m.group(2)
    return packages


def _parse_pip_manifest(path: Path) -> list[tuple[str, str]]:
    reqs: list[tuple[str, str]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = re.sub(r"(?:^|\s)#.*$", "", raw_line).strip()
        if not line or line.startswith("-"):
            continue
        m = PIP_SPEC_RE.match(line)
        if m:
            reqs.append((normalize_pkg_name(m.group(1)), m.group(2).strip()))
    return reqs


def _extract_compose_service_image(path: Path, service_name: str) -> str | None:
    lines = path.read_text(encoding="utf-8").splitlines()
    in_services = False
    in_target = False
    target_indent = -1
    for line in lines:
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if indent == 0:
            in_services = stripped.startswith("services:")
            in_target = False
            continue
        if in_services:
            if in_target and indent <= target_indent:
                in_target = False
            if not in_target and re.match(rf"^{re.escape(service_name)}\s*:\s*$", stripped):
                in_target = True
                target_indent = indent
                continue
            if in_target:
                m = EXPLICIT_IMAGE_KEY_RE.match(line)
                if m:
                    return m.group(1)
    return None


def _extract_workflow_service_image(path: Path, service_name: str) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    found: list[str] = []
    in_services = False
    services_indent = -1
    in_target = False
    target_indent = -1
    for line in lines:
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if in_services and indent <= services_indent:
            in_services = False
            in_target = False
        if not in_services and stripped == "services:":
            in_services = True
            services_indent = indent
            continue
        if in_services:
            if in_target and indent <= target_indent:
                in_target = False
            if not in_target and re.match(rf"^{re.escape(service_name)}\s*:\s*$", stripped):
                in_target = True
                target_indent = indent
                continue
            if in_target:
                m = EXPLICIT_IMAGE_KEY_RE.match(line)
                if m:
                    found.append(m.group(1))
    return found


def _extract_dockerfile_from_images(path: Path) -> list[str]:
    images: list[str] = []
    stages: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        m = FROM_LINE_RE.match(line)
        if not m:
            continue
        base, stage = m.group(1), m.group(2)
        if stage:
            stages.add(stage.lower())
        if base.lower() not in stages and base.lower() != "scratch":
            images.append(base)
    return images


def _extract_text_images_for_repo(path: Path, repository: str, *, python_join: bool = False) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if python_join:
        text = PY_MULTILINE_CONCAT_RE.sub("", text)
    pattern = re.compile(
        rf"(?<![/\w.-])({re.escape(repository)}:[^\s'\"\\,)\]]+)"
    )
    results: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.lstrip()
        if stripped.startswith("#"):
            continue
        for match in pattern.finditer(raw_line):
            ref = match.group(1).rstrip("'\"),;")
            if "${{" in ref or "$" in ref:
                continue
            results.append(ref)
    return results


def _extract_dockerfile_pip_pins(path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    text = path.read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for m in DOCKERFILE_PIP_PIN_RE.finditer(line):
            pins[normalize_pkg_name(m.group(1))] = m.group(2)
    return pins


def _extract_workflow_actions(repo_root: Path) -> list[tuple[str, int, str, str, str]]:
    """Return list of `(rel_path, line_no, action_path, ref, comment)` for external workflow actions."""
    wf_dir = repo_root / ".github" / "workflows"
    out: list[tuple[str, int, str, str, str]] = []
    if not wf_dir.is_dir():
        return out
    for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
        rel = wf.relative_to(repo_root).as_posix()
        in_run = False
        run_indent = 0
        for idx, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            m_run = re.match(r"^(\s*-?\s*)run:\s*[|>][+-]?\d*(?:\s+#.*)?$", line)
            if m_run:
                in_run = True
                run_indent = len(m_run.group(1))
                continue
            if in_run:
                if stripped and not stripped.startswith("#") and indent <= run_indent:
                    in_run = False
                else:
                    continue
            m_uses = USES_LINE_RE.match(line)
            if not m_uses:
                continue
            full_ref = m_uses.group(1).strip("'\"")
            comment = (m_uses.group(2) or "").strip()
            if full_ref.startswith("./") or full_ref.startswith("docker://"):
                continue
            if "@" in full_ref:
                action_path, ref = full_ref.rsplit("@", 1)
            else:
                action_path, ref = full_ref, ""
            out.append((rel, idx, action_path, ref, comment))
    return out


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # type: ignore[override]
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> urllib.request.Request | None:
        old_parsed = urllib.parse.urlparse(req.full_url)
        new_parsed = urllib.parse.urlparse(newurl)
        if new_parsed.scheme != "https":
            raise RuntimeError(f"Refusing non-HTTPS redirect: {newurl!r}")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and old_parsed.netloc.lower() != new_parsed.netloc.lower():
            redirected.headers.pop("Authorization", None)
            redirected.unredirected_hdrs.pop("Authorization", None)
        return redirected


def _split_registry_and_repo(repository: str) -> tuple[str, str]:
    parts = repository.split("/")
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0]):
        return parts[0].lower(), "/".join(parts[1:])
    if "/" not in repository:
        return "registry-1.docker.io", f"library/{repository}"
    return "registry-1.docker.io", repository


def resolve_oci_manifest_digest(repository: str, tag: str, *, timeout: float = 20.0) -> str:
    """Resolve authoritative OCI manifest digest (`sha256:<64hex>`) over HTTPS Distribution v2 API."""
    raw_registry, repo_path = _split_registry_and_repo(repository)
    registry = ALLOWED_REGISTRY_HOSTS_MAP.get(raw_registry)
    if registry is None:
        raise RuntimeError(f"Registry host {raw_registry!r} is not in ALLOWED_REGISTRY_HOSTS.")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", repo_path) or ".." in repo_path:
        raise RuntimeError(f"Invalid OCI repository path: {repo_path!r}")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}", tag):
        raise RuntimeError(f"Invalid OCI tag: {tag!r}")
    clean_repo_path = _rebuild_allowlisted(repo_path, _SAFE_PATH_CHARS, "OCI repository path")
    clean_tag = _rebuild_allowlisted(tag, _SAFE_PATH_CHARS, "OCI tag")

    opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())
    accept = ", ".join(
        [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ]
    )
    manifest_url = f"https://{registry}/v2/{clean_repo_path}/manifests/{clean_tag}"

    def _head(auth_header: str | None) -> tuple[int, dict[str, str]]:
        hdrs = {"Accept": accept, "User-Agent": "infratwin-dependency-guard"}
        if auth_header:
            hdrs["Authorization"] = auth_header
        req = urllib.request.Request(manifest_url, headers=hdrs, method="HEAD")  # noqa: S310
        try:
            with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}

    status, headers = _head(None)
    if status == 401:
        www_auth = headers.get("www-authenticate", "")
        m_realm = re.search(r'realm="([^"]+)"', www_auth)
        if not m_realm:
            raise RuntimeError(f"OCI registry {registry} returned 401 without Bearer realm for {repository}:{tag}")
        parsed_realm = urllib.parse.urlparse(m_realm.group(1))
        realm_host = ALLOWED_REGISTRY_HOSTS_MAP.get(parsed_realm.netloc.lower())
        if parsed_realm.scheme != "https" or realm_host is None or ".." in parsed_realm.path:
            raise RuntimeError(f"Refusing untrusted OCI auth realm: {m_realm.group(1)!r}")
        clean_realm_path = _rebuild_allowlisted(parsed_realm.path or "/", _SAFE_PATH_CHARS, "OCI auth realm path")
        params: dict[str, str] = {}
        m_svc = re.search(r'service="([^"]+)"', www_auth)
        m_scope = re.search(r'scope="([^"]+)"', www_auth)
        if m_svc:
            params["service"] = m_svc.group(1)
        if m_scope:
            params["scope"] = m_scope.group(1)
        query_str = urllib.parse.urlencode(params)
        token_url = f"https://{realm_host}{clean_realm_path}?{query_str}" if query_str else f"https://{realm_host}{clean_realm_path}"
        tok_req = urllib.request.Request(  # noqa: S310
            token_url, headers={"User-Agent": "infratwin-dependency-guard"}, method="GET"
        )
        try:
            with opener.open(tok_req, timeout=timeout) as resp:  # noqa: S310
                tok_data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
            raise RuntimeError(f"Failed acquiring OCI registry token from {realm_host}: {exc}") from exc
        token = tok_data.get("token") or tok_data.get("access_token")
        if not token:
            raise RuntimeError(f"OCI registry auth endpoint {realm_host} returned no token")
        status, headers = _head(f"Bearer {token}")

    if status == 404:
        raise FileNotFoundError(f"OCI image tag not found in registry: {repository}:{tag} (HTTP 404)")
    if status != 200:
        raise RuntimeError(f"OCI registry error for {repository}:{tag}: HTTP {status}")

    digest = headers.get("docker-content-digest", "").strip()
    if not _is_valid_digest(digest):
        raise RuntimeError(f"OCI registry returned invalid Docker-Content-Digest for {repository}:{tag}: {digest!r}")
    return digest


def resolve_github_action_tag_sha(action_repo: str, tag: str, *, timeout: float = 20.0) -> str:
    """Resolve a GitHub Action release tag (`vX.Y.Z`) to its 40-char commit SHA via GitHub API."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", action_repo) or ".." in action_repo:
        raise RuntimeError(f"Invalid GitHub Action repo: {action_repo!r}")
    if not VERSION_COMMENT_RE.fullmatch(tag):
        raise RuntimeError(f"Invalid GitHub Action tag: {tag!r}")
    clean_repo = _rebuild_allowlisted(action_repo, _SAFE_PATH_CHARS, "GitHub Action repo")
    clean_tag = _rebuild_allowlisted(tag, _SAFE_PATH_CHARS, "GitHub Action tag")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())

    def _get_json(rel_api_path: str) -> dict[str, Any]:
        clean_path = _rebuild_allowlisted(rel_api_path, _SAFE_PATH_CHARS, "GitHub API path")
        url = f"https://api.github.com/{clean_path}"
        hdrs = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "infratwin-dependency-guard",
        }
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=hdrs, method="GET")  # noqa: S310
        with opener.open(req, timeout=timeout) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))

    payload = _get_json(f"repos/{clean_repo}/git/ref/tags/{clean_tag}")
    obj = payload.get("object") or {}
    obj_type = obj.get("type")
    sha = str(obj.get("sha") or "")
    if obj_type == "tag":
        if not SHA40_RE.fullmatch(sha):
            raise RuntimeError(f"Invalid annotated tag object SHA for {action_repo}@{tag}: {sha!r}")
        clean_tag_sha = _rebuild_allowlisted(sha, _HEX_CHARS, "annotated tag SHA")
        tag_obj = _get_json(f"repos/{clean_repo}/git/tags/{clean_tag_sha}")
        sha = str((tag_obj.get("object") or {}).get("sha") or "")
    if not SHA40_RE.fullmatch(sha):
        raise RuntimeError(f"Could not resolve commit SHA for {action_repo}@{tag}: got {sha!r}")
    return _rebuild_allowlisted(sha, _HEX_CHARS, "commit SHA")


def _check_exceptions(
    contracts: dict[str, Any], today: dt.date, findings: list[Finding]
) -> dict[str, dict[str, Any]]:
    active: dict[str, dict[str, Any]] = {}
    for exc in contracts.get("exceptions") or []:
        exc_id = str(exc.get("id") or "<unnamed>")
        reason = str(exc.get("reason") or "").strip()
        exp_raw = str(exc.get("expires_at") or "").strip()
        if not reason:
            findings.append(Finding("ERROR", f"exception:{exc_id}", "Exception is missing mandatory 'reason'."))
            continue
        if not exp_raw:
            findings.append(Finding("ERROR", f"exception:{exc_id}", "Exception is missing mandatory 'expires_at'."))
            continue
        try:
            exp_date = dt.date.fromisoformat(exp_raw)
        except ValueError:
            findings.append(
                Finding("ERROR", f"exception:{exc_id}", f"Invalid ISO-8601 'expires_at' date: {exp_raw!r}.")
            )
            continue
        if exp_date < today:
            findings.append(
                Finding(
                    "ERROR",
                    f"exception:{exc_id}",
                    f"Dependency exception expired on {exp_date.isoformat()} (< {today.isoformat()}): {reason}",
                )
            )
            continue
        active[exc_id] = exc
        findings.append(
            Finding("INFO", f"exception:{exc_id}", f"Active documented exception until {exp_raw}: {exc.get('target')}")
        )
    return active


def _check_lockfile_contracts(
    repo_root: Path, contracts: dict[str, Any], findings: list[Finding]
) -> None:
    locks = contracts.get("lockfile_contracts") or {}

    py_cfg = locks.get("python_backend") or {}
    if py_cfg:
        prod_lock_rel = py_cfg["prod_lock"]
        dev_lock_rel = py_cfg["dev_lock"]
        prod_man_rel = py_cfg["prod_manifest"]
        dev_man_rel = py_cfg["dev_manifest"]
        prod_lock_p = repo_root / prod_lock_rel
        dev_lock_p = repo_root / dev_lock_rel
        if not prod_lock_p.is_file() or not dev_lock_p.is_file():
            findings.append(Finding("ERROR", "python_backend", "Missing Python hashed lockfile(s)."))
        else:
            prod_pkgs = _parse_pip_lock(prod_lock_p)
            dev_pkgs = _parse_pip_lock(dev_lock_p)
            if py_cfg.get("require_prod_subset_exact"):
                for pkg, pver in sorted(prod_pkgs.items()):
                    dver = dev_pkgs.get(pkg)
                    if dver is None:
                        findings.append(
                            Finding(
                                "ERROR",
                                "python_backend",
                                f"Production lock package '{pkg}=={pver}' is missing from {dev_lock_rel}.",
                                file=dev_lock_rel,
                            )
                        )
                    elif dver != pver:
                        findings.append(
                            Finding(
                                "ERROR",
                                "python_backend",
                                f"Lockfile parity mismatch for '{pkg}': {prod_lock_rel} has {pver}, "
                                f"but {dev_lock_rel} has {dver}.",
                                file=dev_lock_rel,
                            )
                        )
            if py_cfg.get("require_manifest_ranges_satisfied"):
                for man_rel, lock_pkgs, lock_rel in (
                    (prod_man_rel, prod_pkgs, prod_lock_rel),
                    (dev_man_rel, dev_pkgs, dev_lock_rel),
                ):
                    man_p = repo_root / man_rel
                    if not man_p.is_file():
                        findings.append(Finding("ERROR", "python_backend", f"Missing manifest {man_rel}.", file=man_rel))
                        continue
                    for pkg, spec in _parse_pip_manifest(man_p):
                        locked = lock_pkgs.get(pkg)
                        if locked is None:
                            findings.append(
                                Finding(
                                    "ERROR",
                                    "python_backend",
                                    f"Direct dependency '{pkg}' from {man_rel} is missing in {lock_rel}.",
                                    file=lock_rel,
                                )
                            )
                        elif spec and not version_satisfies_spec(locked, spec):
                            findings.append(
                                Finding(
                                    "ERROR",
                                    "python_backend",
                                    f"Locked '{pkg}=={locked}' in {lock_rel} violates {man_rel} range '{spec}'.",
                                    file=lock_rel,
                                )
                            )

    for npm_id in ("frontend_npm", "e2e_npm"):
        cfg = locks.get(npm_id) or {}
        if not cfg:
            continue
        man_rel = cfg["manifest"]
        lock_rel = cfg["lockfile"]
        man_p = repo_root / man_rel
        lock_p = repo_root / lock_rel
        if not man_p.is_file() or not lock_p.is_file():
            findings.append(Finding("ERROR", npm_id, f"Missing npm manifest or lockfile ({man_rel}, {lock_rel})."))
            continue
        man_data = json.loads(man_p.read_text(encoding="utf-8"))
        lock_data = json.loads(lock_p.read_text(encoding="utf-8"))
        lv = lock_data.get("lockfileVersion", 0)
        if not isinstance(lv, int) or lv < int(cfg.get("min_lockfile_version", 3)):
            findings.append(
                Finding("ERROR", npm_id, f"{lock_rel}: lockfileVersion={lv} (< {cfg.get('min_lockfile_version', 3)}).", file=lock_rel)
            )
        packages = lock_data.get("packages") or {}
        root_entry = packages.get("") or {}
        for sec in ("dependencies", "devDependencies"):
            man_sec = man_data.get(sec) or {}
            lock_sec = root_entry.get(sec) or {}
            for pkg, spec in man_sec.items():
                if lock_sec.get(pkg) != spec:
                    findings.append(
                        Finding(
                            "ERROR",
                            npm_id,
                            f"{lock_rel} root {sec}['{pkg}']={lock_sec.get(pkg)!r} != {man_rel} {spec!r}.",
                            file=lock_rel,
                        )
                    )
                locked_meta = packages.get(f"node_modules/{pkg}") or {}
                locked_ver = locked_meta.get("version")
                if not locked_ver:
                    findings.append(
                        Finding("ERROR", npm_id, f"Package '{pkg}' from {man_rel} missing in {lock_rel}.", file=lock_rel)
                    )
                elif cfg.get("require_manifest_ranges_satisfied") and not version_satisfies_spec(locked_ver, spec):
                    findings.append(
                        Finding(
                            "ERROR",
                            npm_id,
                            f"Locked '{pkg}@{locked_ver}' in {lock_rel} violates {man_rel} spec '{spec}'.",
                            file=lock_rel,
                        )
                    )
        for group in cfg.get("exact_package_groups") or []:
            vers = {
                pkg: (packages.get(f"node_modules/{pkg}") or {}).get("version")
                for pkg in group
            }
            unique = {v for v in vers.values() if v}
            if len(unique) != 1 or any(v is None for v in vers.values()):
                findings.append(
                    Finding(
                        "ERROR",
                        npm_id,
                        f"Packages {group} in {lock_rel} must have identical locked versions (found {vers}).",
                        file=lock_rel,
                    )
                )


def _check_coupled_contracts(
    repo_root: Path,
    contracts: dict[str, Any],
    findings: list[Finding],
    *,
    verify_registry: bool,
    digest_resolver: RegistryDigestResolver,
    registered_image_repos: set[str],
) -> None:
    for contract in contracts.get("coupled_contracts") or []:
        cid = str(contract["id"])
        mode = str(contract["mode"])
        sot = contract["source_of_truth"]
        img_cfg = contract.get("image") or {}
        if img_cfg.get("repository"):
            registered_image_repos.add(str(img_cfg["repository"]))

        if mode == "package_to_image":
            lock_p = repo_root / sot["file"]
            pkg = sot["package"]
            if not lock_p.is_file():
                findings.append(Finding("ERROR", cid, f"Missing source of truth lockfile {sot['file']}.", file=sot["file"]))
                continue
            lock_data = json.loads(lock_p.read_text(encoding="utf-8"))
            pkg_ver = ((lock_data.get("packages") or {}).get(f"node_modules/{pkg}") or {}).get("version")
            if not pkg_ver:
                findings.append(Finding("ERROR", cid, f"Package '{pkg}' not found in {sot['file']}.", file=sot["file"]))
                continue

            repo_name = str(img_cfg["repository"])
            expected_tag = str(img_cfg["tag_template"]).format(version=pkg_ver)
            seen_digests: dict[str, set[str]] = {}
            for tgt in contract.get("targets") or []:
                trel = tgt["file"]
                tp = repo_root / trel
                if not tp.is_file():
                    findings.append(Finding("ERROR", cid, f"Missing target file {trel}.", file=trel))
                    continue
                refs = _extract_text_images_for_repo(
                    tp, tgt["repository"], python_join=(tgt.get("kind") == "python_image_ref")
                )
                if not refs:
                    findings.append(
                        Finding("ERROR", cid, f"No '{tgt['repository']}' image reference found in {trel}.", file=trel)
                    )
                    continue
                for ref in refs:
                    repo_found, tag_found, dig_found = split_image_ref(ref)
                    if tag_found != expected_tag:
                        findings.append(
                            Finding(
                                "ERROR",
                                cid,
                                f"Version drift in {trel}: {pkg} is {pkg_ver} in {sot['file']} "
                                f"(expected '{repo_name}:{expected_tag}'), but found '{repo_found}:{tag_found}'.",
                                file=trel,
                                syncable=bool(contract.get("auto_sync")),
                            )
                        )
                    if img_cfg.get("require_digest") and not _is_valid_digest(dig_found):
                        findings.append(
                            Finding(
                                "ERROR",
                                cid,
                                f"Invalid or missing @sha256 digest for '{ref}' in {trel}.",
                                file=trel,
                                syncable=bool(contract.get("auto_sync")),
                            )
                        )
                    elif dig_found:
                        seen_digests.setdefault(dig_found, set()).add(trel)

            if img_cfg.get("require_identical_digest") and len(seen_digests) > 1:
                findings.append(
                    Finding(
                        "ERROR",
                        cid,
                        f"Divergent @sha256 digests for '{repo_name}' across files: "
                        f"{ {k: sorted(v) for k, v in seen_digests.items()} }",
                        syncable=bool(contract.get("auto_sync")),
                    )
                )

            if verify_registry and seen_digests:
                try:
                    auth_digest = digest_resolver(repo_name, expected_tag)
                except Exception as exc:
                    findings.append(
                        Finding(
                            "ERROR",
                            cid,
                            f"Registry verification failed for '{repo_name}:{expected_tag}': {exc}",
                        )
                    )
                else:
                    if not _is_valid_digest(auth_digest):
                        findings.append(
                            Finding("ERROR", cid, f"Registry returned invalid digest {auth_digest!r} for {repo_name}:{expected_tag}.")
                        )
                    else:
                        for dig, files_set in seen_digests.items():
                            if dig != auth_digest:
                                findings.append(
                                    Finding(
                                        "ERROR",
                                        cid,
                                        f"Digest mismatch vs registry for '{repo_name}:{expected_tag}' in {sorted(files_set)}: "
                                        f"pinned {dig} != authoritative {auth_digest}.",
                                        syncable=bool(contract.get("auto_sync")),
                                    )
                                )

        elif mode == "exact_image":
            sot_p = repo_root / sot["file"]
            sot_ref = _extract_compose_service_image(sot_p, sot["service"]) if sot_p.is_file() else None
            if not sot_ref:
                findings.append(
                    Finding("ERROR", cid, f"Could not read source service '{sot['service']}' image in {sot['file']}.", file=sot["file"])
                )
                continue
            sot_repo, sot_tag, sot_dig = split_image_ref(sot_ref)
            if sot_repo != img_cfg["repository"]:
                findings.append(Finding("ERROR", cid, f"{sot['file']}: expected repo '{img_cfg['repository']}', got '{sot_repo}'.", file=sot["file"]))
            allowed_re = img_cfg.get("allowed_tag_regex")
            if allowed_re and not re.fullmatch(allowed_re, sot_tag):
                findings.append(
                    Finding("ERROR", cid, f"{sot['file']}: tag '{sot_tag}' does not match allowed pattern '{allowed_re}'.", file=sot["file"])
                )
            if img_cfg.get("require_digest") and not _is_valid_digest(sot_dig):
                findings.append(
                    Finding("ERROR", cid, f"{sot['file']}: image '{sot_ref}' is missing valid @sha256 digest.", file=sot["file"])
                )

            for tgt in contract.get("targets") or []:
                trel = tgt["file"]
                tp = repo_root / trel
                if not tp.is_file():
                    findings.append(Finding("ERROR", cid, f"Missing target file {trel}.", file=trel))
                    continue
                if tgt["kind"] == "compose_service_image":
                    tref = _extract_compose_service_image(tp, tgt["service"])
                    trefs = [tref] if tref else []
                else:
                    trefs = _extract_workflow_service_image(tp, tgt["service"])
                if not trefs:
                    findings.append(
                        Finding("ERROR", cid, f"Service '{tgt['service']}' image not found in {trel}.", file=trel)
                    )
                    continue
                for tref in trefs:
                    if tref != sot_ref:
                        findings.append(
                            Finding(
                                "ERROR",
                                cid,
                                f"Image drift in {trel} (service '{tgt['service']}'): found '{tref}', "
                                f"expected '{sot_ref}' from {sot['file']}.",
                                file=trel,
                                syncable=bool(contract.get("auto_sync")),
                            )
                        )
            if verify_registry and _is_valid_digest(sot_dig):
                try:
                    auth_digest = digest_resolver(sot_repo, sot_tag)
                except Exception as exc:
                    findings.append(Finding("ERROR", cid, f"Registry verification failed for '{sot_repo}:{sot_tag}': {exc}"))
                else:
                    if auth_digest != sot_dig:
                        findings.append(
                            Finding(
                                "ERROR",
                                cid,
                                f"Digest mismatch vs registry for '{sot_repo}:{sot_tag}': pinned {sot_dig} != registry {auth_digest}.",
                                file=sot["file"],
                            )
                        )

        elif mode in ("dockerfile_image_and_minor", "dockerfile_major", "dockerfile_only"):
            sot_p = repo_root / sot["file"]
            if not sot_p.is_file():
                findings.append(Finding("ERROR", cid, f"Missing source Dockerfile {sot['file']}.", file=sot["file"]))
                continue
            from_imgs = [
                img for img in _extract_dockerfile_from_images(sot_p)
                if split_image_ref(img)[0] == sot["repository"]
            ]
            if not from_imgs:
                findings.append(
                    Finding("ERROR", cid, f"No FROM '{sot['repository']}' base image found in {sot['file']}.", file=sot["file"])
                )
                continue
            sot_ref = from_imgs[0]
            sot_repo, sot_tag, sot_dig = split_image_ref(sot_ref)
            allowed_re = img_cfg.get("allowed_tag_regex")
            if allowed_re and not re.fullmatch(allowed_re, sot_tag):
                findings.append(
                    Finding("ERROR", cid, f"{sot['file']}: tag '{sot_tag}' violates allowed pattern '{allowed_re}'.", file=sot["file"])
                )
            if img_cfg.get("require_digest") and not _is_valid_digest(sot_dig):
                findings.append(
                    Finding("ERROR", cid, f"{sot['file']}: base image '{sot_ref}' missing valid @sha256 digest.", file=sot["file"])
                )

            m_ver = re.match(r"^(\d+)(?:\.(\d+))?", sot_tag)
            sot_major = m_ver.group(1) if m_ver else ""
            sot_minor = f"{m_ver.group(1)}.{m_ver.group(2)}" if (m_ver and m_ver.group(2)) else sot_major

            for tgt in contract.get("targets") or []:
                trel = tgt["file"]
                tp = repo_root / trel
                if not tp.is_file():
                    findings.append(Finding("ERROR", cid, f"Missing target Dockerfile {trel}.", file=trel))
                    continue
                t_imgs = [
                    img for img in _extract_dockerfile_from_images(tp)
                    if split_image_ref(img)[0] == tgt["repository"]
                ]
                if not t_imgs:
                    findings.append(Finding("ERROR", cid, f"No FROM '{tgt['repository']}' in {trel}.", file=trel))
                    continue
                for t_img in t_imgs:
                    if t_img != sot_ref:
                        findings.append(
                            Finding(
                                "ERROR",
                                cid,
                                f"Base image drift in {trel}: found '{t_img}', expected '{sot_ref}' from {sot['file']}.",
                                file=trel,
                                syncable=bool(contract.get("auto_sync")),
                            )
                        )

            for rvt in contract.get("runtime_version_targets") or []:
                rrel = rvt["file"]
                rp = repo_root / rrel
                if not rp.is_file():
                    findings.append(Finding("ERROR", cid, f"Missing runtime target file {rrel}.", file=rrel))
                    continue
                rkind = rvt["kind"]
                rtext = rp.read_text(encoding="utf-8")
                if rkind == "ruff_target_version":
                    m_rt = re.search(RUFF_TARGET_RE.pattern, rtext, re.M)
                    if not m_rt:
                        findings.append(Finding("ERROR", cid, f"Missing target-version in {rrel}.", file=rrel))
                    else:
                        ruff_ver = f"{m_rt.group(1)}.{m_rt.group(2)}"
                        if ruff_ver != sot_minor:
                            findings.append(
                                Finding(
                                    "ERROR",
                                    cid,
                                    f"Runtime version mismatch in {rrel}: target-version=py{m_rt.group(1)}{m_rt.group(2)} "
                                    f"!= {sot_minor} from {sot['file']}.",
                                    file=rrel,
                                )
                            )
                elif rkind == "uv_lock_python_version":
                    m_uv = UV_HEADER_PY_RE.search("\n".join(rtext.splitlines()[:5]))
                    if not m_uv:
                        findings.append(Finding("WARN", cid, f"No --python-version header found in {rrel}.", file=rrel))
                    elif m_uv.group(1) != sot_minor:
                        findings.append(
                            Finding(
                                "ERROR",
                                cid,
                                f"Lockfile header python version {m_uv.group(1)} in {rrel} != {sot_minor} from {sot['file']}.",
                                file=rrel,
                            )
                        )
                elif rkind == "workflow_setup_python":
                    matches = re.findall(SETUP_PYTHON_VER_RE.pattern, rtext, re.M)
                    if not matches:
                        findings.append(Finding("ERROR", cid, f"No python-version entries found in {rrel}.", file=rrel))
                    for ver in matches:
                        if ver != sot_minor:
                            findings.append(
                                Finding(
                                    "ERROR",
                                    cid,
                                    f"Workflow {rrel} uses python-version '{ver}' != '{sot_minor}' from {sot['file']}.",
                                    file=rrel,
                                )
                            )
                elif rkind == "workflow_setup_node":
                    matches = re.findall(SETUP_NODE_VER_RE.pattern, rtext, re.M)
                    if not matches:
                        findings.append(Finding("ERROR", cid, f"No node-version entries found in {rrel}.", file=rrel))
                    for ver in matches:
                        if ver.split(".", 1)[0] != sot_major:
                            findings.append(
                                Finding(
                                    "ERROR",
                                    cid,
                                    f"Workflow {rrel} uses node-version '{ver}' (major != '{sot_major}' from {sot['file']}).",
                                    file=rrel,
                                )
                            )

        elif mode == "pip_package_exact_and_range":
            sot_p = repo_root / sot["file"]
            if not sot_p.is_file():
                findings.append(Finding("ERROR", cid, f"Missing pip lockfile {sot['file']}.", file=sot["file"]))
                continue
            pkg = normalize_pkg_name(sot["package"])
            sot_ver = _parse_pip_lock(sot_p).get(pkg)
            if not sot_ver:
                findings.append(Finding("ERROR", cid, f"Package '{pkg}' not found in {sot['file']}.", file=sot["file"]))
                continue
            comp_range = str(contract.get("compatible_range") or "")
            if comp_range and not version_satisfies_spec(sot_ver, comp_range):
                findings.append(
                    Finding(
                        "ERROR",
                        cid,
                        f"Locked '{pkg}=={sot_ver}' in {sot['file']} violates compatible range '{comp_range}'.",
                        file=sot["file"],
                    )
                )
            for tgt in contract.get("targets") or []:
                trel = tgt["file"]
                tp = repo_root / trel
                if not tp.is_file():
                    findings.append(Finding("ERROR", cid, f"Missing target file {trel}.", file=trel))
                    continue
                pins = _extract_dockerfile_pip_pins(tp)
                tpkg = normalize_pkg_name(tgt["package"])
                tver = pins.get(tpkg)
                if not tver:
                    findings.append(
                        Finding("ERROR", cid, f"Package pin '{tpkg}==...' missing in {trel}.", file=trel)
                    )
                elif tver != sot_ver:
                    findings.append(
                        Finding(
                            "ERROR",
                            cid,
                            f"Version drift in {trel}: '{tpkg}=={tver}' != '{sot_ver}' from {sot['file']}.",
                            file=trel,
                            syncable=bool(contract.get("auto_sync")),
                        )
                    )
            for cpin in contract.get("companion_pins") or []:
                crel = cpin["file"]
                cp = repo_root / crel
                if not cp.is_file():
                    findings.append(Finding("ERROR", cid, f"Missing companion file {crel}.", file=crel))
                    continue
                pins = _extract_dockerfile_pip_pins(cp)
                cpkg = normalize_pkg_name(cpin["package"])
                cver = pins.get(cpkg)
                if not cver:
                    findings.append(Finding("ERROR", cid, f"Companion pin '{cpkg}==...' missing in {crel}.", file=crel))
                elif not version_satisfies_spec(cver, cpin["compatible_range"]):
                    findings.append(
                        Finding(
                            "ERROR",
                            cid,
                            f"Companion pin '{cpkg}=={cver}' in {crel} violates compatible range '{cpin['compatible_range']}'.",
                            file=crel,
                        )
                    )


def _check_ci_tool_images(
    repo_root: Path,
    contracts: dict[str, Any],
    active_exceptions: dict[str, dict[str, Any]],
    findings: list[Finding],
    *,
    verify_registry: bool,
    digest_resolver: RegistryDigestResolver,
    registered_image_repos: set[str],
) -> None:
    for tool in contracts.get("ci_tool_images") or []:
        tid = f"ci_tool:{tool['id']}"
        repo_name = str(tool["repository"])
        expected_tag = str(tool["tag"])
        expected_digest = str(tool["digest"])
        registered_image_repos.add(repo_name)

        if not _is_valid_digest(expected_digest):
            findings.append(
                Finding("ERROR", tid, f"Contract defines invalid digest {expected_digest!r} for {repo_name}.")
            )
            continue

        # Detect floating channel tags (e.g. :stable, :latest) unless explicitly exempted.
        if expected_tag in ("latest", "stable", "edge", "nightly"):
            exc_id = str(tool.get("channel_tag_exception") or "")
            if not exc_id or exc_id not in active_exceptions:
                findings.append(
                    Finding(
                        "ERROR",
                        tid,
                        f"Channel tag '{repo_name}:{expected_tag}' requires an active documented exception.",
                    )
                )

        expected_full = f"{repo_name}:{expected_tag}@{expected_digest}"
        for rel in tool.get("files") or []:
            p = repo_root / rel
            if not p.is_file():
                findings.append(Finding("ERROR", tid, f"Missing expected workflow file {rel}.", file=rel))
                continue
            refs = _extract_text_images_for_repo(p, repo_name)
            if not refs:
                findings.append(
                    Finding("ERROR", tid, f"Expected image '{repo_name}' not found in {rel}.", file=rel)
                )
                continue
            for ref in refs:
                if ref != expected_full:
                    findings.append(
                        Finding(
                            "ERROR",
                            tid,
                            f"Tool image drift in {rel}: found '{ref}', expected canonical '{expected_full}'.",
                            file=rel,
                            syncable=bool(tool.get("auto_sync")),
                        )
                    )

        if verify_registry:
            try:
                auth_digest = digest_resolver(repo_name, expected_tag)
            except Exception as exc:
                findings.append(
                    Finding("ERROR", tid, f"Registry verification failed for '{repo_name}:{expected_tag}': {exc}")
                )
            else:
                if auth_digest != expected_digest:
                    findings.append(
                        Finding(
                            "ERROR",
                            tid,
                            f"Digest mismatch vs registry for '{repo_name}:{expected_tag}': "
                            f"contract {expected_digest} != registry {auth_digest}.",
                            syncable=bool(tool.get("auto_sync")),
                        )
                    )


def _check_duplicate_and_unregistered_images(
    repo_root: Path,
    registered_image_repos: set[str],
    findings: list[Finding],
) -> None:
    """Detect duplicated divergent image pins or unregistered external container images."""
    scan_paths: list[Path] = []
    wf_dir = repo_root / ".github" / "workflows"
    if wf_dir.is_dir():
        scan_paths.extend(sorted(wf_dir.glob("*.yml")))
        scan_paths.extend(sorted(wf_dir.glob("*.yaml")))
    for rel in (
        "compose.yaml",
        "compose.local.yaml",
        "compose.test.yml",
        "compose.fuzz.yml",
        "backend/Dockerfile",
        "frontend/Dockerfile",
        "scripts/ci/schemathesis.Dockerfile",
    ):
        p = repo_root / rel
        if p.is_file():
            scan_paths.append(p)
    scripts_ci = repo_root / "scripts" / "ci"
    if scripts_ci.is_dir():
        for py in sorted(scripts_ci.glob("*.py")):
            if py.name not in (
                "check_dependency_consistency.py",
                "sync_dependency_versions.py",
                "check_supply_chain_policy.py",
                "test_impact_analysis.py",
                "_ci_yaml.py",
            ):
                scan_paths.append(py)

    observed: dict[str, set[str]] = {}
    for p in scan_paths:
        rel = p.relative_to(repo_root).as_posix()
        text = p.read_text(encoding="utf-8")
        if p.suffix == ".py":
            text = PY_MULTILINE_CONCAT_RE.sub("", text)
        for raw_line in text.splitlines():
            stripped = raw_line.lstrip()
            if stripped.startswith("#"):
                continue
            # Scan explicit FROM / image: / external registry refs with @sha256:
            candidates: list[str] = []
            m_from = FROM_LINE_RE.match(raw_line)
            if m_from and p.name.endswith("Dockerfile"):
                base = m_from.group(1)
                if base.lower() not in ("scratch", "build"):
                    candidates.append(base)
            m_img = EXPLICIT_IMAGE_KEY_RE.match(raw_line)
            if m_img and "${" not in m_img.group(1):
                candidates.append(m_img.group(1))
            for m_ref in re.finditer(
                r"(?<![/\w.-])((?:ghcr\.io|mcr\.microsoft\.com|docker\.io|aquasec|semgrep|zricethezav|hadolint|rhysd)/[^\s'\"\\,)\]]+[:@][^\s'\"\\,)\]]+)",
                raw_line,
            ):
                cand = m_ref.group(1).rstrip("'\"),;")
                if "${" not in cand and "$" not in cand and not cand.endswith("/") and "infratwin-" not in cand:
                    candidates.append(cand)
            for cand in candidates:
                repo_name, tag, digest = split_image_ref(cand)
                if not repo_name or repo_name.startswith("infratwin-"):
                    continue
                if repo_name not in registered_image_repos:
                    findings.append(
                        Finding(
                            "ERROR",
                            "duplicate_source_detection",
                            f"Unregistered container image '{cand}' in {rel} is not declared in dependency_contracts.yml.",
                            file=rel,
                        )
                    )
                observed.setdefault(repo_name, set()).add(f"{tag}@{digest or 'UNPINNED'}")

    for repo_name, variants in sorted(observed.items()):
        if len(variants) > 1:
            findings.append(
                Finding(
                    "ERROR",
                    "duplicate_source_detection",
                    f"Duplicate divergent sources of truth for container image '{repo_name}': {sorted(variants)}",
                )
            )


def _check_github_actions(
    repo_root: Path,
    contracts: dict[str, Any],
    findings: list[Finding],
    *,
    verify_registry: bool,
    action_resolver: ActionTagShaResolver,
) -> None:
    cfg = contracts.get("github_actions") or {}
    entries = _extract_workflow_actions(repo_root)
    if not entries:
        findings.append(Finding("ERROR", "github_actions", "No GitHub Actions found in .github/workflows/."))
        return

    by_repo: dict[str, list[tuple[str, int, str, str, str]]] = {}
    for item in entries:
        rel, lineno, action_path, ref, comment = item
        repo_key = _canonical_action_repo(action_path)
        by_repo.setdefault(repo_key, []).append(item)

        if cfg.get("require_sha40") and not SHA40_RE.fullmatch(ref):
            findings.append(
                Finding(
                    "ERROR",
                    "github_actions",
                    f"{rel}:{lineno}: action '{action_path}@{ref}' must be pinned to a 40-char commit SHA.",
                    file=rel,
                )
            )
        if cfg.get("require_version_comment"):
            if not comment or not VERSION_COMMENT_RE.fullmatch(comment):
                findings.append(
                    Finding(
                        "ERROR",
                        "github_actions",
                        f"{rel}:{lineno}: action '{action_path}@{ref}' must carry a '# vX.Y.Z' version comment (got {comment!r}).",
                        file=rel,
                    )
                )

    repo_versions: dict[str, str] = {}
    for repo_key, items in sorted(by_repo.items()):
        shas = {ref for _, _, _, ref, _ in items}
        comments = {c for _, _, _, _, c in items if c}
        if cfg.get("require_uniform_sha_per_repo") and len(shas) > 1:
            detail = ", ".join(f"{r}:{ln}={sha[:10]}" for r, ln, _, sha, _ in items)
            findings.append(
                Finding(
                    "ERROR",
                    "github_actions",
                    f"Action '{repo_key}' has divergent commit SHAs across workflows ({detail}).",
                    syncable=True,
                )
            )
        if cfg.get("require_uniform_comment_per_repo") and len(comments) > 1:
            findings.append(
                Finding(
                    "ERROR",
                    "github_actions",
                    f"Action '{repo_key}' has divergent version comments across workflows: {sorted(comments)}.",
                    syncable=True,
                )
            )
        if len(comments) == 1:
            ver_tag = next(iter(comments))
            repo_versions[repo_key] = ver_tag
            if verify_registry and len(shas) == 1:
                pinned_sha = next(iter(shas))
                try:
                    resolved_sha = action_resolver(repo_key, ver_tag)
                except Exception as exc:
                    findings.append(
                        Finding(
                            "ERROR",
                            "github_actions",
                            f"Failed verifying GitHub Action tag '{repo_key}@{ver_tag}' against GitHub API: {exc}",
                        )
                    )
                else:
                    if resolved_sha != pinned_sha:
                        findings.append(
                            Finding(
                                "ERROR",
                                "github_actions",
                                f"Action '{repo_key}' version comment '# {ver_tag}' resolves to SHA {resolved_sha}, "
                                f"which does not match pinned SHA {pinned_sha}.",
                            )
                        )

    for group in cfg.get("compatibility_groups") or []:
        gid = f"github_actions:{group['id']}"
        comp_range = str(group["compatible_range"])
        for action_repo in group.get("actions") or []:
            ver_tag = repo_versions.get(action_repo)
            if not ver_tag:
                findings.append(
                    Finding("WARN", gid, f"Action '{action_repo}' in compatibility group '{group['id']}' not present in workflows.")
                )
                continue
            if not version_satisfies_spec(ver_tag, comp_range):
                findings.append(
                    Finding(
                        "ERROR",
                        gid,
                        f"Action '{action_repo}' version '{ver_tag}' violates compatibility range '{comp_range}'.",
                    )
                )


def _check_retired_dependencies(
    repo_root: Path, contracts: dict[str, Any], findings: list[Finding]
) -> None:
    for item in contracts.get("retired_dependencies") or []:
        rid = f"retired:{item['id']}"
        compiled = [re.compile(pat, re.I) for pat in item.get("patterns") or []]
        for rel in item.get("forbidden_in_files") or []:
            p = repo_root / rel
            if not p.is_file():
                continue
            for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
                if line.lstrip().startswith("#"):
                    continue
                if any(rx.search(line) for rx in compiled):
                    findings.append(
                        Finding(
                            "ERROR",
                            rid,
                            f"{rel}:{lineno}: retired dependency '{item['id']}' detected ({item.get('reason', '')}).",
                            file=rel,
                        )
                    )


def check_consistency(
    repo_root: Path = REPO_ROOT,
    contracts_path: Path | None = None,
    *,
    verify_registry: bool = False,
    today: dt.date | None = None,
    digest_resolver: RegistryDigestResolver = resolve_oci_manifest_digest,
    action_resolver: ActionTagShaResolver = resolve_github_action_tag_sha,
) -> ConsistencyReport:
    """Execute all declarative dependency consistency contracts against `repo_root`."""
    cpath = contracts_path or (repo_root / "scripts" / "ci" / "dependency_contracts.yml")
    contracts = load_yaml_file(cpath)
    if not isinstance(contracts, dict) or contracts.get("schema_version") != 1:
        return ConsistencyReport(
            ok=False,
            checked_contracts=0,
            findings=(Finding("ERROR", "schema", f"Invalid or unsupported contract schema in {cpath}."),),
            summary={"errors": 1, "warnings": 0, "syncable_errors": 0},
        )

    findings: list[Finding] = []
    registered_image_repos: set[str] = set()
    ref_today = today or dt.date.today()

    active_exceptions = _check_exceptions(contracts, ref_today, findings)
    _check_lockfile_contracts(repo_root, contracts, findings)
    _check_coupled_contracts(
        repo_root,
        contracts,
        findings,
        verify_registry=verify_registry,
        digest_resolver=digest_resolver,
        registered_image_repos=registered_image_repos,
    )
    _check_ci_tool_images(
        repo_root,
        contracts,
        active_exceptions,
        findings,
        verify_registry=verify_registry,
        digest_resolver=digest_resolver,
        registered_image_repos=registered_image_repos,
    )
    _check_duplicate_and_unregistered_images(repo_root, registered_image_repos, findings)
    _check_github_actions(
        repo_root,
        contracts,
        findings,
        verify_registry=verify_registry,
        action_resolver=action_resolver,
    )
    _check_retired_dependencies(repo_root, contracts, findings)

    errors = [f for f in findings if f.severity == "ERROR"]
    warnings = [f for f in findings if f.severity == "WARN"]
    syncable_errors = [f for f in errors if f.syncable]
    checked_count = (
        len(contracts.get("lockfile_contracts") or {})
        + len(contracts.get("coupled_contracts") or [])
        + len(contracts.get("ci_tool_images") or [])
        + 1  # github_actions
        + len(contracts.get("retired_dependencies") or [])
    )
    return ConsistencyReport(
        ok=(len(errors) == 0),
        checked_contracts=checked_count,
        findings=tuple(findings),
        summary={
            "checked_contracts": checked_count,
            "errors": len(errors),
            "warnings": len(warnings),
            "syncable_errors": len(syncable_errors),
            "all_errors_syncable": bool(errors) and len(syncable_errors) == len(errors),
        },
    )


def format_report(report: ConsistencyReport, fmt: str) -> str:
    if fmt == "json":
        payload = {
            "ok": report.ok,
            "summary": report.summary,
            "findings": [dataclasses.asdict(f) for f in report.findings],
        }
        return json.dumps(payload, indent=2) + "\n"

    if fmt == "markdown":
        status = "PASS" if report.ok else "FAIL"
        lines = [
            f"## Dependency Consistency Check: {status}",
            "",
            f"- Contracts checked: `{report.checked_contracts}`",
            f"- Errors: `{report.summary['errors']}` (auto-syncable: `{report.summary['syncable_errors']}`)",
            f"- Warnings: `{report.summary['warnings']}`",
            "",
        ]
        visible = [f for f in report.findings if f.severity in ("ERROR", "WARN")]
        if visible:
            lines.extend(["| Severity | Contract | File | Syncable | Message |", "|---|---|---|---|---|"])
            for f in visible:
                lines.append(
                    f"| `{f.severity}` | `{f.contract_id}` | `{f.file or '-'}` | `{str(f.syncable).lower()}` | {f.message} |"
                )
        else:
            lines.append("All mandatory dependency contracts are consistent.")
        return "\n".join(lines) + "\n"

    # text
    status = "PASSED" if report.ok else "FAILED"
    lines = [
        f"Dependency consistency check {status} "
        f"(contracts={report.checked_contracts}, errors={report.summary['errors']}, warnings={report.summary['warnings']})."
    ]
    for f in report.findings:
        if f.severity in ("ERROR", "WARN"):
            loc = f" ({f.file})" if f.file else ""
            sync_tag = " [syncable]" if f.syncable else ""
            lines.append(f"  [{f.severity}] {f.contract_id}{loc}{sync_tag}: {f.message}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate InfraTwin Studio CI/CD dependency consistency contracts.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--contracts", type=Path, default=None)
    parser.add_argument("--verify-registry", action="store_true", help="Verify OCI digests and Action SHAs online.")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--summary-file", type=Path, default=None)
    args = parser.parse_args(argv)

    report = check_consistency(
        repo_root=args.repo_root.resolve(),
        contracts_path=args.contracts.resolve() if args.contracts else None,
        verify_registry=args.verify_registry,
    )
    rendered = format_report(report, args.format)
    stream = sys.stdout if report.ok else sys.stderr
    stream.write(rendered)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(format_report(report, "json"), encoding="utf-8")

    if args.summary_file is not None:
        args.summary_file.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_file.open("a", encoding="utf-8") as fh:
            fh.write(format_report(report, "markdown"))

    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
