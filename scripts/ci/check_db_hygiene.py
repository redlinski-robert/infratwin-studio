#!/usr/bin/env python3
"""Post-test PostgreSQL data hygiene gate for InfraTwin Studio (ADR-009).

Captures non-sensitive table counts and row IDs/names before test suites run,
and verifies afterward that tests left zero orphaned projects, twins, secrets,
users, catalog mutations, or test-residue entries behind.

Never reads secret ciphertexts or password hashes.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

COUNT_TABLES = (
    "projects",
    "digital_twins",
    "secrets",
    "users",
    "simulation_executions",
    "threat_definitions",
    "control_definitions",
    "vulnerabilities",
    "misconfigurations",
)

RESIDUE_PATTERNS: dict[str, re.Pattern[str]] = {
    "projects": re.compile(r"^(?:PW-|RefOracle-|RBAC-Project-)", re.I),
    "users": re.compile(r"^rbac_(?:admin|alice|bob)$", re.I),
}
VAULT_TEST_LABEL_RE = re.compile(r"^(?:pw-secret-|test-secret-)", re.I)


def _docker_bin() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("docker CLI not found in PATH")
    return docker


def _psql_query(args: argparse.Namespace, sql: str) -> list[str]:
    docker = _docker_bin()
    if args.container:
        cmd = [docker, "exec", args.container]
    else:
        cmd = [
            docker,
            "compose",
            "-p",
            args.compose_project,
            "-f",
            str(args.compose_file),
            "exec",
            "-T",
            args.pg_service,
        ]
    cmd.extend(["psql", "-U", args.pg_user, "-d", args.pg_db, "-v", "ON_ERROR_STOP=1", "-t", "-A", "-F", "|", "-c", sql])
    proc = subprocess.run(  # noqa: S603
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"psql query failed ({proc.returncode}): {proc.stderr.strip()}")
    return [line for line in proc.stdout.splitlines() if line.strip()]


def collect_state(args: argparse.Namespace) -> dict:
    # Single deterministic query per table (COUNT_TABLES is a hardcoded allowlist)
    counts: dict[str, int] = {}
    for table in COUNT_TABLES:
        rows = _psql_query(args, f"SELECT COUNT(*) FROM {table};")  # noqa: S608
        counts[table] = int(rows[0]) if rows else 0

    identities: dict[str, dict[str, str]] = {"projects": {}, "users": {}}
    for line in _psql_query(args, "SELECT id, name FROM projects ORDER BY id;"):
        rid, _, name = line.partition("|")
        identities["projects"][rid] = name
    for line in _psql_query(args, "SELECT id, username FROM users ORDER BY id;"):
        rid, _, username = line.partition("|")
        identities["users"][rid] = username

    # Never persist or log vault row names; retain only opaque row UUIDs and a boolean test-pattern flag.
    vault_rows: dict[str, bool] = {}
    for line in _psql_query(args, "SELECT id, name FROM secrets ORDER BY id;"):
        rid, _, raw_label = line.partition("|")
        vault_rows[rid] = bool(VAULT_TEST_LABEL_RE.search(raw_label))

    return {"counts": counts, "identities": identities, "vault_rows": vault_rows}


def find_residue(state: dict, *, forbid_vault_rows: bool = False) -> list[str]:
    findings: list[str] = []
    identities: dict[str, dict[str, str]] = state.get("identities", {})
    for table, pattern in RESIDUE_PATTERNS.items():
        for rid, label in sorted(identities.get(table, {}).items()):
            if pattern.search(label):
                findings.append(f"{table}: leftover test entry '{label}' (id={rid})")
    vault_rows: dict[str, bool] = state.get("vault_rows", {})
    for rid, is_test_residue in sorted(vault_rows.items()):
        if is_test_residue:
            findings.append(f"vault: leftover test row (id={rid})")
        elif forbid_vault_rows:
            findings.append(f"vault: unexpected row present (id={rid})")
    return findings


def diff_states(baseline: dict, current: dict) -> list[str]:
    errors: list[str] = []
    base_counts: dict[str, int] = baseline.get("counts", {})
    curr_counts: dict[str, int] = current.get("counts", {})
    for table in COUNT_TABLES:
        before = base_counts.get(table, 0)
        after = curr_counts.get(table, 0)
        if after != before:
            errors.append(f"{table}: row count changed after tests (baseline={before}, current={after})")

    base_ids: dict[str, dict[str, str]] = baseline.get("identities", {})
    curr_ids: dict[str, dict[str, str]] = current.get("identities", {})
    for table in ("projects", "users"):
        added = sorted(set(curr_ids.get(table, {})) - set(base_ids.get(table, {})))
        for rid in added:
            errors.append(f"{table}: uncleaned record '{curr_ids[table][rid]}' (id={rid})")

    added_vault = sorted(set(current.get("vault_rows", {})) - set(baseline.get("vault_rows", {})))
    for rid in added_vault:
        errors.append(f"vault: uncleaned row (id={rid})")

    errors.extend(find_residue(current, forbid_vault_rows=False))
    # Deduplicate preserving order
    return list(dict.fromkeys(errors))


def _add_db_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--container", default="", help="Direct Postgres container name (alternative to compose)")
    parser.add_argument("--compose-project", default="infratwin-test")
    parser.add_argument("--compose-file", type=Path, default=REPO_ROOT / "compose.test.yml")
    parser.add_argument("--pg-service", default="postgres-test")
    parser.add_argument("--pg-user", default="infratwin_test")
    parser.add_argument("--pg-db", default="infratwin_test")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="InfraTwin PostgreSQL post-test hygiene gate.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Capture baseline DB counts and entity IDs before tests.")
    _add_db_args(p_snap)
    p_snap.add_argument("--out", type=Path, required=True)

    p_ver = sub.add_parser("verify", help="Verify DB returned to baseline with zero leftover test records.")
    _add_db_args(p_ver)
    p_ver.add_argument("--baseline", type=Path, required=True)

    p_aud = sub.add_parser("audit", help="Audit a running DB for known test residue patterns.")
    _add_db_args(p_aud)
    p_aud.add_argument(
        "--forbid-vault-rows",
        "--forbid-secrets",
        dest="forbid_vault_rows",
        action="store_true",
        help="Fail if any vault rows exist.",
    )

    args = parser.parse_args(argv)

    if args.command == "snapshot":
        state = collect_state(args)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"DB hygiene baseline saved to {args.out}: {state['counts']}")
        return 0

    if args.command == "verify":
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        current = collect_state(args)
        errors = diff_states(baseline, current)
        if errors:
            print("DB hygiene gate FAILED:", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(f"DB hygiene gate PASSED: {current['counts']}")
        return 0

    if args.command == "audit":
        current = collect_state(args)
        findings = find_residue(current, forbid_vault_rows=args.forbid_vault_rows)
        if findings:
            print("DB hygiene audit FAILED:", file=sys.stderr)
            for item in findings:
                print(f"  - {item}", file=sys.stderr)
            return 1
        print(f"DB hygiene audit PASSED: {current['counts']}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
