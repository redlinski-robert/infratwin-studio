#!/usr/bin/env python3
"""Idempotent dependency version and OCI digest synchronizer + Dependabot auto-merge guard.

Uses Python 3.12 stdlib only (zero third-party runtime dependencies).
Capabilities:
  1. Synchronizes coupled dependency references from authoritative sources of truth:
     - Playwright (`tests/e2e/package-lock.json` -> `mcr.microsoft.com/playwright:v<ver>-noble@sha256:...`
       across `ci.yml`, `integration-and-supply-chain.yml`, and `scripts/ci/run_rbac_e2e.py`).
     - PostgreSQL (`compose.yaml` -> `compose.test.yml`, `compose.fuzz.yml`, `ci.yml`).
     - Python runtime base image (`backend/Dockerfile` -> `scripts/ci/schemathesis.Dockerfile`).
     - Hypothesis (`backend/requirements-dev-lock.txt` -> `scripts/ci/schemathesis.Dockerfile`,
       enforcing compatibility range with Schemathesis 3.39.x).
     - Canonical CI tool container images (`trivy`, `semgrep`, `gitleaks`, `zaproxy`,
       `actionlint`, `zizmor`, `hadolint`) from `scripts/ci/dependency_contracts.yml`.
  2. Resolves and verifies immutable `@sha256:` digests against authoritative OCI registries
     (fail-closed on 404 / registry outage / invalid digest; NEVER replaces digests with mutable tags).
  3. Supports `--dry-run`, `--only`, `--verify-registry`, strict idempotency, and atomic staged writes.
  4. Provides `evaluate-automerge` fail-closed decision logic for `dependabot-auto-merge.yml`.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _ci_yaml import load_yaml_file  # noqa: E402
from check_dependency_consistency import (  # noqa: E402
    SHA40_RE,
    RegistryDigestResolver,
    _extract_compose_service_image,
    _extract_dockerfile_from_images,
    _extract_dockerfile_pip_pins,
    _extract_text_images_for_repo,
    _extract_workflow_service_image,
    _is_valid_digest,
    _parse_pip_lock,
    normalize_pkg_name,
    parse_version_tuple,
    resolve_oci_manifest_digest,
    split_image_ref,
    version_satisfies_spec,
)

REPO_ROOT = SCRIPT_DIR.parents[1]

SEMVER_MAJOR_UPDATE = "version-update:semver-major"
ALLOWED_AUTO_MERGE_UPDATE_TYPES = frozenset(
    {
        "version-update:semver-patch",
        "version-update:semver-minor",
        "version-update:digest",
        "digest-update",
    }
)


@dataclasses.dataclass(frozen=True)
class SyncChange:
    contract_id: str
    file: str
    old_value: str
    new_value: str
    replacements: int


@dataclasses.dataclass(frozen=True)
class SyncResult:
    ok: bool
    dry_run: bool
    changes: tuple[SyncChange, ...]
    changed_files: tuple[str, ...]
    errors: tuple[str, ...]


def allowed_sync_files(contracts: dict[str, Any]) -> set[str]:
    """Return the exact set of repository-relative files permitted to be modified by sync."""
    allowed: set[str] = set()
    for c in contracts.get("coupled_contracts") or []:
        if not c.get("auto_sync"):
            continue
        for t in c.get("targets") or []:
            if t.get("file"):
                allowed.add(str(t["file"]))
    for tool in contracts.get("ci_tool_images") or []:
        if not tool.get("auto_sync"):
            continue
        for f in tool.get("files") or []:
            allowed.add(str(f))
    return allowed


def _replace_text_image_refs(text: str, repository: str, new_ref: str) -> tuple[str, int, str]:
    pattern = re.compile(
        rf"(?<![/\w.-])({re.escape(repository)}:[^\s'\"\\,)\]]+)"
    )
    old_seen = ""
    count = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal count, old_seen
        current = match.group(1)
        if "${{" in current or "$" in current:
            return current
        if current == new_ref:
            return current
        if not old_seen:
            old_seen = current
        count += 1
        return new_ref

    new_text = pattern.sub(_sub, text)
    return new_text, count, old_seen


def _replace_python_image_ref(text: str, repository: str, new_tag: str, new_digest: str) -> tuple[str, int, str]:
    """Replace both single-line and two-line Python string literal image pins cleanly."""
    new_full = f"{repository}:{new_tag}@{new_digest}"
    old_seen = ""
    total = 0

    # Pattern 1: two-line split literal (`"repo:tag"\n    "@sha256:..."`)
    split_re = re.compile(
        rf'(["\'])({re.escape(repository)}:[^"\'\s@]+)\1(\s*\n\s*)(["\'])(@sha256:[0-9a-fA-F]+)\4'
    )

    def _sub_split(match: re.Match[str]) -> str:
        nonlocal total, old_seen
        q1, head, ws, q2, dig = match.groups()
        current = f"{head}{dig}"
        if current == new_full:
            return match.group(0)
        if not old_seen:
            old_seen = current
        total += 1
        return f"{q1}{repository}:{new_tag}{q1}{ws}{q2}@{new_digest}{q2}"

    updated = split_re.sub(_sub_split, text)

    # Pattern 2: single-line literal (`"repo:tag@sha256:..."` or unpinned `"repo:tag"`)
    single_re = re.compile(
        rf'(["\'])({re.escape(repository)}:[^"\'\s]+)\1'
    )

    def _sub_single(match: re.Match[str]) -> str:
        nonlocal total, old_seen
        q, ref = match.groups()
        # Skip first half of already-handled split literal
        if "@" not in ref and split_re.search(updated):
            return match.group(0)
        if ref == new_full:
            return match.group(0)
        if not old_seen:
            old_seen = ref
        total += 1
        return f"{q}{new_full}{q}"

    updated = single_re.sub(_sub_single, updated)
    return updated, total, old_seen


def _replace_dockerfile_from(text: str, repository: str, new_ref: str) -> tuple[str, int, str]:
    pattern = re.compile(
        rf"^(\s*FROM\s+(?:--platform=\S+\s+)?)({re.escape(repository)}:\S+)(\s+AS\s+\S+)?\s*$",
        re.I | re.M,
    )
    old_seen = ""
    count = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal count, old_seen
        prefix, current, alias = match.group(1), match.group(2), match.group(3) or ""
        if current == new_ref:
            return match.group(0)
        if not old_seen:
            old_seen = current
        count += 1
        return f"{prefix}{new_ref}{alias}"

    updated = pattern.sub(_sub, text)
    return updated, count, old_seen


def _replace_dockerfile_pip_pin(text: str, package: str, new_version: str) -> tuple[str, int, str]:
    pattern = re.compile(
        rf'(["\']?)({re.escape(package)})==([A-Za-z0-9._+-]+)(\1)',
        re.I,
    )
    old_seen = ""
    count = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal count, old_seen
        q1, pkg_name, cur_ver, q2 = match.groups()
        if cur_ver == new_version:
            return match.group(0)
        if not old_seen:
            old_seen = f"{pkg_name}=={cur_ver}"
        count += 1
        return f"{q1}{pkg_name}=={new_version}{q2}"

    updated = pattern.sub(_sub, text)
    return updated, count, old_seen


def _replace_service_image_in_yaml(text: str, service_name: str, new_ref: str) -> tuple[str, int, str]:
    """Update `image:` line specifically under `<service_name>:` block in Compose or GHA workflow YAML."""
    lines = text.splitlines(keepends=True)
    in_services = False
    services_indent = -1
    in_target = False
    target_indent = -1
    count = 0
    old_seen = ""

    for idx, raw_line in enumerate(lines):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(stripped)
        if in_services and indent <= services_indent:
            in_services = False
            in_target = False
        if not in_services and stripped.rstrip("\r\n") == "services:":
            in_services = True
            services_indent = indent
            continue
        if in_services:
            if in_target and indent <= target_indent:
                in_target = False
            if not in_target and re.match(rf"^{re.escape(service_name)}\s*:\s*$", stripped.rstrip("\r\n")):
                in_target = True
                target_indent = indent
                continue
            if in_target:
                m_img = re.match(r"^(\s*image:\s*)(['\"]?)([^\s'\"\r\n]+)(['\"]?)(\s*(?:#.*)?\r?\n?)$", raw_line)
                if m_img:
                    prefix, q1, current, q2, suffix = m_img.groups()
                    if current != new_ref:
                        if not old_seen:
                            old_seen = current
                        lines[idx] = f"{prefix}{q1}{new_ref}{q2}{suffix}"
                        count += 1
                    in_target = False

    return "".join(lines), count, old_seen


def sync_dependencies(
    repo_root: Path = REPO_ROOT,
    contracts_path: Path | None = None,
    *,
    dry_run: bool = False,
    only: set[str] | None = None,
    verify_registry: bool = False,
    digest_resolver: RegistryDigestResolver = resolve_oci_manifest_digest,
) -> SyncResult:
    """Synchronize all eligible coupled contracts and CI tool pins atomically and idempotently."""
    cpath = contracts_path or (repo_root / "scripts" / "ci" / "dependency_contracts.yml")
    contracts = load_yaml_file(cpath)
    if not isinstance(contracts, dict) or contracts.get("schema_version") != 1:
        return SyncResult(
            ok=False,
            dry_run=dry_run,
            changes=(),
            changed_files=(),
            errors=(f"Invalid dependency contracts schema in {cpath}.",),
        )

    staged: dict[str, str] = {}
    changes: list[SyncChange] = []
    errors: list[str] = []

    def _read_text(rel: str) -> str | None:
        if rel in staged:
            return staged[rel]
        p = repo_root / rel
        if not p.is_file():
            return None
        return p.read_text(encoding="utf-8")

    # 1. Coupled contracts with auto_sync: true
    for contract in contracts.get("coupled_contracts") or []:
        cid = str(contract["id"])
        if only and cid not in only:
            continue
        if not contract.get("auto_sync"):
            continue
        mode = str(contract["mode"])
        sot = contract["source_of_truth"]
        img_cfg = contract.get("image") or {}

        if mode == "package_to_image":
            lock_rel = str(sot["file"])
            man_rel = str(sot.get("manifest") or "")
            pkg = str(sot["package"])
            lock_text = _read_text(lock_rel)
            if lock_text is None:
                errors.append(f"{cid}: missing source lockfile {lock_rel}.")
                continue
            lock_data = json.loads(lock_text)
            pkg_ver = ((lock_data.get("packages") or {}).get(f"node_modules/{pkg}") or {}).get("version")
            if not pkg_ver:
                errors.append(f"{cid}: package '{pkg}' not found in {lock_rel}.")
                continue
            if man_rel:
                man_text = _read_text(man_rel)
                if man_text is not None:
                    man_data = json.loads(man_text)
                    man_spec = (man_data.get("devDependencies") or {}).get(pkg) or (man_data.get("dependencies") or {}).get(pkg)
                    if man_spec and not version_satisfies_spec(pkg_ver, man_spec):
                        errors.append(
                            f"{cid}: locked '{pkg}@{pkg_ver}' in {lock_rel} does not satisfy {man_rel} spec '{man_spec}'."
                        )
                        continue

            repo_name = str(img_cfg["repository"])
            expected_tag = str(img_cfg["tag_template"]).format(version=pkg_ver)

            # Inspect current targets to determine if registry lookup is needed
            target_states: list[tuple[dict[str, Any], str, list[str]]] = []
            needs_sync = False
            observed_matching_digests: set[str] = set()
            missing_target = False
            for tgt in contract.get("targets") or []:
                trel = str(tgt["file"])
                ttext = _read_text(trel)
                if ttext is None:
                    errors.append(f"{cid}: missing target file {trel}.")
                    missing_target = True
                    continue
                refs = _extract_text_images_for_repo(
                    repo_root / trel,
                    tgt["repository"],
                    python_join=(tgt.get("kind") == "python_image_ref"),
                )
                if not refs:
                    errors.append(f"{cid}: no '{tgt['repository']}' reference found in {trel}.")
                    missing_target = True
                    continue
                target_states.append((tgt, ttext, refs))
                for ref in refs:
                    _, t_tag, t_dig = split_image_ref(ref)
                    if t_tag != expected_tag or not _is_valid_digest(t_dig):
                        needs_sync = True
                    elif t_dig:
                        observed_matching_digests.add(t_dig)

            if missing_target:
                continue
            if len(observed_matching_digests) > 1:
                needs_sync = True

            if not needs_sync and not verify_registry:
                continue

            try:
                resolved_digest = digest_resolver(repo_name, expected_tag)
            except FileNotFoundError as exc:
                errors.append(f"{cid}: official image '{repo_name}:{expected_tag}' not found in registry: {exc}")
                continue
            except Exception as exc:
                errors.append(f"{cid}: registry lookup failed for '{repo_name}:{expected_tag}': {exc}")
                continue

            if not _is_valid_digest(resolved_digest):
                errors.append(
                    f"{cid}: registry returned invalid SHA-256 digest {resolved_digest!r} for '{repo_name}:{expected_tag}'."
                )
                continue

            new_full_ref = f"{repo_name}:{expected_tag}@{resolved_digest}"
            for tgt, ttext, _ in target_states:
                trel = str(tgt["file"])
                if tgt.get("kind") == "python_image_ref":
                    updated, cnt, old_val = _replace_python_image_ref(ttext, repo_name, expected_tag, resolved_digest)
                else:
                    updated, cnt, old_val = _replace_text_image_refs(ttext, repo_name, new_full_ref)
                if cnt > 0:
                    staged[trel] = updated
                    changes.append(SyncChange(cid, trel, old_val, new_full_ref, cnt))

        elif mode == "exact_image":
            sot_rel = str(sot["file"])
            sot_p = repo_root / sot_rel
            sot_ref = _extract_compose_service_image(sot_p, sot["service"]) if sot_p.is_file() else None
            if not sot_ref:
                errors.append(f"{cid}: could not read source service '{sot['service']}' in {sot_rel}.")
                continue
            sot_repo, sot_tag, sot_dig = split_image_ref(sot_ref)
            allowed_re = img_cfg.get("allowed_tag_regex")
            if allowed_re and not re.fullmatch(allowed_re, sot_tag):
                errors.append(
                    f"{cid}: source tag '{sot_tag}' in {sot_rel} violates allowed pattern '{allowed_re}' (refusing auto-sync)."
                )
                continue
            if not _is_valid_digest(sot_dig):
                errors.append(
                    f"{cid}: source image '{sot_ref}' in {sot_rel} is missing a valid @sha256 digest (refusing mutable tag sync)."
                )
                continue
            if verify_registry:
                try:
                    auth_digest = digest_resolver(sot_repo, sot_tag)
                except Exception as exc:
                    errors.append(f"{cid}: registry verification failed for '{sot_repo}:{sot_tag}': {exc}")
                    continue
                if auth_digest != sot_dig:
                    errors.append(
                        f"{cid}: source digest mismatch vs registry for '{sot_repo}:{sot_tag}': "
                        f"file={sot_dig} != registry={auth_digest}."
                    )
                    continue

            for tgt in contract.get("targets") or []:
                trel = str(tgt["file"])
                ttext = _read_text(trel)
                if ttext is None:
                    errors.append(f"{cid}: missing target file {trel}.")
                    continue
                if tgt["kind"] == "compose_service_image":
                    cur = _extract_compose_service_image(repo_root / trel, tgt["service"])
                    if cur is None:
                        errors.append(f"{cid}: service '{tgt['service']}' not found in {trel}.")
                        continue
                else:
                    cur_list = _extract_workflow_service_image(repo_root / trel, tgt["service"])
                    if not cur_list:
                        errors.append(f"{cid}: workflow service '{tgt['service']}' not found in {trel}.")
                        continue
                updated, cnt, old_val = _replace_service_image_in_yaml(ttext, tgt["service"], sot_ref)
                if cnt > 0:
                    staged[trel] = updated
                    changes.append(SyncChange(cid, trel, old_val, sot_ref, cnt))

        elif mode == "dockerfile_image_and_minor":
            sot_rel = str(sot["file"])
            sot_p = repo_root / sot_rel
            if not sot_p.is_file():
                errors.append(f"{cid}: missing source Dockerfile {sot_rel}.")
                continue
            from_imgs = [
                img for img in _extract_dockerfile_from_images(sot_p)
                if split_image_ref(img)[0] == sot["repository"]
            ]
            if not from_imgs:
                errors.append(f"{cid}: no FROM '{sot['repository']}' found in {sot_rel}.")
                continue
            sot_ref = from_imgs[0]
            sot_repo, sot_tag, sot_dig = split_image_ref(sot_ref)
            allowed_re = img_cfg.get("allowed_tag_regex")
            if allowed_re and not re.fullmatch(allowed_re, sot_tag):
                errors.append(f"{cid}: base tag '{sot_tag}' violates '{allowed_re}' (refusing auto-sync).")
                continue
            if not _is_valid_digest(sot_dig):
                errors.append(f"{cid}: source base image '{sot_ref}' missing valid @sha256 digest.")
                continue
            if verify_registry:
                try:
                    auth_digest = digest_resolver(sot_repo, sot_tag)
                except Exception as exc:
                    errors.append(f"{cid}: registry verification failed for '{sot_repo}:{sot_tag}': {exc}")
                    continue
                if auth_digest != sot_dig:
                    errors.append(
                        f"{cid}: source digest mismatch vs registry for '{sot_repo}:{sot_tag}': "
                        f"file={sot_dig} != registry={auth_digest}."
                    )
                    continue

            for tgt in contract.get("targets") or []:
                trel = str(tgt["file"])
                ttext = _read_text(trel)
                if ttext is None:
                    errors.append(f"{cid}: missing target Dockerfile {trel}.")
                    continue
                updated, cnt, old_val = _replace_dockerfile_from(ttext, tgt["repository"], sot_ref)
                if cnt > 0:
                    staged[trel] = updated
                    changes.append(SyncChange(cid, trel, old_val, sot_ref, cnt))

        elif mode == "pip_package_exact_and_range":
            sot_rel = str(sot["file"])
            sot_p = repo_root / sot_rel
            if not sot_p.is_file():
                errors.append(f"{cid}: missing pip lockfile {sot_rel}.")
                continue
            pkg = normalize_pkg_name(sot["package"])
            sot_ver = _parse_pip_lock(sot_p).get(pkg)
            if not sot_ver:
                errors.append(f"{cid}: package '{pkg}' not found in {sot_rel}.")
                continue
            comp_range = str(contract.get("compatible_range") or "")
            if comp_range and not version_satisfies_spec(sot_ver, comp_range):
                errors.append(
                    f"{cid}: locked '{pkg}=={sot_ver}' violates compatible range '{comp_range}' (refusing auto-sync)."
                )
                continue
            for tgt in contract.get("targets") or []:
                trel = str(tgt["file"])
                ttext = _read_text(trel)
                if ttext is None:
                    errors.append(f"{cid}: missing target file {trel}.")
                    continue
                pins = _extract_dockerfile_pip_pins(repo_root / trel)
                if normalize_pkg_name(tgt["package"]) not in pins:
                    errors.append(f"{cid}: package pin '{tgt['package']}==...' missing in {trel}.")
                    continue
                updated, cnt, old_val = _replace_dockerfile_pip_pin(ttext, tgt["package"], sot_ver)
                if cnt > 0:
                    staged[trel] = updated
                    changes.append(SyncChange(cid, trel, old_val, f"{tgt['package']}=={sot_ver}", cnt))

    # 2. Canonical CI tool container images
    for tool in contracts.get("ci_tool_images") or []:
        tid = str(tool["id"])
        if only and tid not in only and f"ci_tool:{tid}" not in only:
            continue
        if not tool.get("auto_sync"):
            continue
        repo_name = str(tool["repository"])
        expected_tag = str(tool["tag"])
        expected_digest = str(tool["digest"])
        if not _is_valid_digest(expected_digest):
            errors.append(f"ci_tool:{tid}: invalid digest {expected_digest!r} in dependency_contracts.yml.")
            continue
        if verify_registry:
            try:
                auth_digest = digest_resolver(repo_name, expected_tag)
            except Exception as exc:
                errors.append(f"ci_tool:{tid}: registry verification failed for '{repo_name}:{expected_tag}': {exc}")
                continue
            if auth_digest != expected_digest:
                errors.append(
                    f"ci_tool:{tid}: contract digest {expected_digest} != registry digest {auth_digest} "
                    f"for '{repo_name}:{expected_tag}'."
                )
                continue
        new_ref = f"{repo_name}:{expected_tag}@{expected_digest}"
        for rel in tool.get("files") or []:
            ttext = _read_text(str(rel))
            if ttext is None:
                errors.append(f"ci_tool:{tid}: missing workflow file {rel}.")
                continue
            updated, cnt, old_val = _replace_text_image_refs(ttext, repo_name, new_ref)
            if cnt > 0:
                staged[str(rel)] = updated
                changes.append(SyncChange(f"ci_tool:{tid}", str(rel), old_val, new_ref, cnt))

    if errors:
        return SyncResult(
            ok=False,
            dry_run=dry_run,
            changes=tuple(changes),
            changed_files=(),
            errors=tuple(errors),
        )

    # Atomic staged write (skipped in --dry-run)
    allowed = allowed_sync_files(contracts)
    for rel in sorted(staged):
        if rel not in allowed:
            return SyncResult(
                ok=False,
                dry_run=dry_run,
                changes=tuple(changes),
                changed_files=(),
                errors=(f"Refusing to modify file outside contract allowlist: {rel}",),
            )

    if not dry_run:
        for rel, content in sorted(staged.items()):
            target_path = (repo_root / rel).resolve()
            if not target_path.is_relative_to(repo_root.resolve()):
                return SyncResult(
                    ok=False,
                    dry_run=dry_run,
                    changes=tuple(changes),
                    changed_files=(),
                    errors=(f"Refusing path outside repository root: {rel}",),
                )
            with target_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)

    return SyncResult(
        ok=True,
        dry_run=dry_run,
        changes=tuple(changes),
        changed_files=tuple(sorted(staged)),
        errors=(),
    )


@dataclasses.dataclass(frozen=True)
class AutoMergeDecision:
    eligible: bool
    decision: str  # "AUTO_MERGE" | "MANUAL_REVIEW" | "BLOCKED"
    reasons: tuple[str, ...]


def evaluate_automerge_decision(
    *,
    pr_author: str,
    repository: str,
    head_repo: str,
    base_ref: str,
    head_ref: str,
    head_sha: str,
    evaluated_sha: str,
    ci_conclusion: str,
    ci_gate_conclusion: str,
    consistency_ok: bool,
    sync_failed: bool,
    update_type: str,
    previous_version: str = "",
    new_version: str = "",
    alert_state: str = "",
    ecosystem: str = "",
) -> AutoMergeDecision:
    """Fail-closed eligibility evaluation for Dependabot auto-merge."""
    reasons: list[str] = []

    if pr_author != "dependabot[bot]":
        reasons.append(f"PR author {pr_author!r} is not 'dependabot[bot]'.")
    if not repository or head_repo.lower() != repository.lower():
        reasons.append(f"Head repo {head_repo!r} does not match target repository {repository!r}.")
    if base_ref != "main":
        reasons.append(f"Base ref {base_ref!r} is not 'main'.")
    if not head_ref.startswith("dependabot/"):
        reasons.append(f"Head branch {head_ref!r} does not start with 'dependabot/'.")
    if not SHA40_RE.fullmatch(head_sha) or not SHA40_RE.fullmatch(evaluated_sha):
        reasons.append("Invalid 40-char PR head SHA or evaluated SHA.")
    elif head_sha != evaluated_sha:
        reasons.append(f"PR head SHA changed ({evaluated_sha[:12]} -> {head_sha[:12]}); refusing stale auto-merge.")

    if sync_failed:
        reasons.append("Automated dependency synchronization failed; auto-merge blocked.")
    if not consistency_ok:
        reasons.append("Dependency consistency contract check failed; auto-merge blocked.")
    if ci_conclusion != "success":
        reasons.append(f"CI workflow conclusion is {ci_conclusion!r} (expected 'success').")
    if ci_gate_conclusion != "success":
        reasons.append(f"CI Gate job conclusion is {ci_gate_conclusion!r} (expected 'success').")

    if reasons:
        return AutoMergeDecision(eligible=False, decision="BLOCKED", reasons=tuple(reasons))

    # Version bump policy: NEVER auto-merge major updates (preserve minor, patch, security, digest-refresh).
    if update_type == SEMVER_MAJOR_UPDATE:
        return AutoMergeDecision(
            eligible=False,
            decision="MANUAL_REVIEW",
            reasons=("SemVer major update is never auto-merged (30-day cooldown + manual review required).",),
        )

    # Secondary defense-in-depth major check when explicit previous/new versions are available.
    if previous_version and new_version:
        try:
            prev_v = parse_version_tuple(previous_version)
            new_v = parse_version_tuple(new_version)
            if new_v[0] > prev_v[0]:
                return AutoMergeDecision(
                    eligible=False,
                    decision="MANUAL_REVIEW",
                    reasons=(
                        f"Detected major version bump ({previous_version} -> {new_version}); manual review required.",
                    ),
                )
        except ValueError:
            pass

    is_security = alert_state.strip().lower() in ("open", "fixed", "auto_dismissed", "security")
    eco_lower = ecosystem.strip().lower()
    if update_type in ALLOWED_AUTO_MERGE_UPDATE_TYPES:
        return AutoMergeDecision(
            eligible=True,
            decision="AUTO_MERGE",
            reasons=(f"Eligible Dependabot update ({update_type}) with verified CI Gate on {head_sha[:12]}.",),
        )
    if is_security and update_type != SEMVER_MAJOR_UPDATE:
        return AutoMergeDecision(
            eligible=True,
            decision="AUTO_MERGE",
            reasons=(f"Eligible non-major Dependabot security update on {head_sha[:12]}.",),
        )
    if not update_type and eco_lower in ("docker", "docker-compose"):
        # Digest-only refresh on an already-validated tag (allowed_tag_regex already passed consistency check).
        return AutoMergeDecision(
            eligible=True,
            decision="AUTO_MERGE",
            reasons=(f"Eligible {eco_lower} digest refresh passing pinned tag & CI Gate contracts on {head_sha[:12]}.",),
        )

    return AutoMergeDecision(
        eligible=False,
        decision="MANUAL_REVIEW",
        reasons=(
            f"Unrecognized or non-allowlisted update-type {update_type!r} for ecosystem {ecosystem!r}; "
            "fail-closed to manual review.",
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synchronize coupled CI/CD dependency versions and @sha256 digests.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--contracts", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true", help="Compute planned changes without modifying any file.")
    parser.add_argument("--only", action="append", default=[], help="Limit synchronization to specific contract ID(s).")
    parser.add_argument("--verify-registry", action="store_true", help="Force OCI registry verification of all digests.")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--evaluate-automerge", action="store_true", help="Evaluate fail-closed Dependabot auto-merge eligibility.")
    parser.add_argument("--pr-author", default="")
    parser.add_argument("--repository", default="")
    parser.add_argument("--head-repo", default="")
    parser.add_argument("--base-ref", default="")
    parser.add_argument("--head-ref", default="")
    parser.add_argument("--head-sha", default="")
    parser.add_argument("--evaluated-sha", default="")
    parser.add_argument("--ci-conclusion", default="")
    parser.add_argument("--ci-gate-conclusion", default="")
    parser.add_argument("--consistency-ok", default="false")
    parser.add_argument("--sync-failed", default="true")
    parser.add_argument("--update-type", default="")
    parser.add_argument("--previous-version", default="")
    parser.add_argument("--new-version", default="")
    parser.add_argument("--alert-state", default="")
    parser.add_argument("--ecosystem", default="")
    args = parser.parse_args(argv)

    if args.evaluate_automerge:
        dec = evaluate_automerge_decision(
            pr_author=args.pr_author,
            repository=args.repository,
            head_repo=args.head_repo,
            base_ref=args.base_ref,
            head_ref=args.head_ref,
            head_sha=args.head_sha,
            evaluated_sha=args.evaluated_sha,
            ci_conclusion=args.ci_conclusion,
            ci_gate_conclusion=args.ci_gate_conclusion,
            consistency_ok=(args.consistency_ok.strip().lower() == "true"),
            sync_failed=(args.sync_failed.strip().lower() == "true"),
            update_type=args.update_type,
            previous_version=args.previous_version,
            new_version=args.new_version,
            alert_state=args.alert_state,
            ecosystem=args.ecosystem,
        )
        payload = {
            "eligible": dec.eligible,
            "decision": dec.decision,
            "reasons": list(dec.reasons),
        }
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(payload))
        return 0 if dec.decision in ("AUTO_MERGE", "MANUAL_REVIEW") else 1

    result = sync_dependencies(
        repo_root=args.repo_root.resolve(),
        contracts_path=args.contracts.resolve() if args.contracts else None,
        dry_run=args.dry_run,
        only=set(args.only) if args.only else None,
        verify_registry=args.verify_registry,
    )

    payload = {
        "ok": result.ok,
        "dry_run": result.dry_run,
        "changed_files": list(result.changed_files),
        "changes": [dataclasses.asdict(c) for c in result.changes],
        "errors": list(result.errors),
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if not result.ok:
        print("Dependency synchronization FAILED:", file=sys.stderr)
        for err in result.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    mode_label = "DRY-RUN" if result.dry_run else "APPLIED"
    if not result.changes:
        print(f"Dependency synchronization [{mode_label}]: already up to date (0 changes).")
    else:
        print(f"Dependency synchronization [{mode_label}]: {len(result.changes)} update(s) across {len(result.changed_files)} file(s):")
        for ch in result.changes:
            print(f"  - [{ch.contract_id}] {ch.file}: {ch.old_value} -> {ch.new_value} ({ch.replacements}x)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
