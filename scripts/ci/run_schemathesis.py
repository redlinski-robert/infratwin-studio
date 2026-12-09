#!/usr/bin/env python3
"""Cross-platform Schemathesis OpenAPI 3.1 fuzz runner (INFRA-82 / ADR-009).

Lifecycle:
  1. Enforce strict safety guard (refuse DEV, QA, STAGING, PROD, or any non-fuzz target URL).
  2. Start ephemeral PostgreSQL 17 + Neo4j 5.26 (tmpfs, zero persistent volumes) + API (INFRATWIN_ENV=fuzz).
  3. Verify live /health/ready reports environment == "fuzz" and fuzz_allowed == true.
  4. Execute Schemathesis inside isolated infratwin-fuzz_fuzz-net with X-InfraTwin-Fuzz: 1.
  5. Unconditionally destroy all infratwin-fuzz containers and networks in finally.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PROJECT_NAME = "infratwin-fuzz"
ALLOWED_TARGET_URL = "http://api-fuzz:8000"
EXTERNAL_PATHS = "|".join(
    [
        r"/api/v1/ai/.*",
        r"/api/v1/vulnerabilities/sync",
        r"/api/v1/discovery/(?:probe|twins/[^/]+/proxmox/[^/]+/observations)",
        r"/api/v1/manuals/(?:check-health|bulk-ai-resolve)",
        r"/api/v1/twins/[^/]+/security/findings/[^/]+/ai-explain",
    ]
)
# Schemathesis 3.39 resolves $ref trees in BaseOpenAPISchema.get_all_operations() BEFORE
# evaluating --exclude-path-regex. Mutually recursive AST schemas (TransitionRule DSL)
# explode memory (OOM / exit 137) during eager $ref resolution, so those path keys must
# be stripped from the fetched OpenAPI document prior to invoking Schemathesis.
# These endpoints remain covered by dedicated backend unit & integration suites.
RECURSIVE_SCHEMA_PATHS = (
    "/api/v1/projects/{project_id}/simulations/execute",
)


def validate_fuzz_target(project_name: str, target_url: str) -> None:
    if project_name != PROJECT_NAME:
        raise ValueError(f"SAFETY GUARD: Refusing fuzz execution on non-fuzz Compose project '{project_name}'.")
    if target_url.rstrip("/") != ALLOWED_TARGET_URL:
        raise ValueError(
            f"SAFETY GUARD: Refusing fuzz execution against '{target_url}'. "
            f"Fuzzing is strictly restricted to the isolated ephemeral stack '{ALLOWED_TARGET_URL}' "
            "(never DEV, QA, STAGING, or PROD)."
        )


def _docker_bin() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("docker CLI not found in PATH")
    return docker


def _run(cmd: list[str], *, env: dict[str, str]) -> int:
    return subprocess.run(cmd, env=env, check=False).returncode  # noqa: S603


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Schemathesis OpenAPI fuzz tests against ephemeral fuzz stack.")
    parser.add_argument("--studio-path", type=Path, default=REPO_ROOT)
    parser.add_argument("--target-url", default=ALLOWED_TARGET_URL)
    parser.add_argument("--junit-path", type=Path, default=None)
    parser.add_argument("--max-examples", type=int, default=5)
    parser.add_argument("--request-timeout-ms", type=int, default=5000)
    parser.add_argument("--backend-image", default="")
    parser.add_argument("--keep-stack-on-failure", action="store_true")
    args = parser.parse_args(argv)

    # Guard 1: strict project & target URL allowlist before touching Docker
    validate_fuzz_target(PROJECT_NAME, args.target_url)

    studio_path = args.studio_path.resolve()
    compose_file = studio_path / "compose.fuzz.yml"
    dockerfile = studio_path / "scripts" / "ci" / "schemathesis.Dockerfile"
    docker = _docker_bin()

    env = os.environ.copy()
    env["INFRATWIN_FUZZ_PG_PASSWORD"] = f"fuzzpg{secrets.token_hex(12)}"
    env["INFRATWIN_FUZZ_NEO4J_PASSWORD"] = f"fuzzneo{secrets.token_hex(12)}"
    env["INFRATWIN_FUZZ_SECRETS_KEY"] = f"fuzzkey{secrets.token_hex(16)}"
    use_prebuilt = bool(args.backend_image)
    if args.backend_image:
        env["INFRATWIN_BACKEND_IMAGE"] = args.backend_image

    compose_base = [docker, "compose", "-p", PROJECT_NAME, "-f", str(compose_file)]

    print("Building Schemathesis runner image (infratwin-qa-schemathesis:latest)...")
    if _run([docker, "build", "-t", "infratwin-qa-schemathesis:latest", "-f", str(dockerfile), str(dockerfile.parent)], env=env) != 0:
        raise RuntimeError("Failed to build Schemathesis image")

    st_exit = 0
    stack_started = False
    try:
        print(f"Cleaning any stale ephemeral '{PROJECT_NAME}' resources...")
        _run([*compose_base, "down", "-v", "--remove-orphans"], env=env)

        print(f"Starting ephemeral '{PROJECT_NAME}' stack (PostgreSQL + Neo4j on tmpfs, INFRATWIN_ENV=fuzz)...")
        stack_started = True
        up_cmd = [*compose_base, "up", "-d", "--no-build" if use_prebuilt else "--build", "--wait"]
        if _run(up_cmd, env=env) != 0:
            raise RuntimeError(f"Failed to start ephemeral '{PROJECT_NAME}' stack")

        # Guard 2: Verify live backend environment identity before sending any fuzzing requests
        print("Verifying live /health/ready environment identity on api-fuzz...")
        preflight = (
            "import json, urllib.request; "
            "d = json.loads(urllib.request.urlopen('http://localhost:8000/health/ready', timeout=5).read()); "
            "assert d.get('status') == 'ok', d; "
            "assert d.get('environment') == 'fuzz', d; "
            "assert d.get('fuzz_allowed') is True, d; "
            "print('PREFLIGHT_OK:', json.dumps(d))"
        )
        if _run([*compose_base, "exec", "-T", "api-fuzz", "python", "-c", preflight], env=env) != 0:
            raise RuntimeError("Live /health/ready fuzz preflight verification failed")

        docker_cmd = [
            docker,
            "run",
            "--rm",
            "--network",
            f"{PROJECT_NAME}_fuzz-net",
            "-e",
            "PYTHONUNBUFFERED=1",
            "-e",
            "HYPOTHESIS_STORAGE_DIRECTORY=/tmp/hyp",
        ]
        st_args = [
            "schemathesis",
            "run",
            "/tmp/openapi.json",
            "--base-url",
            ALLOWED_TARGET_URL,
            "--header",
            "X-InfraTwin-Fuzz: 1",
            "--experimental=openapi-3.1",
            "--checks",
            "not_a_server_error,response_schema_conformance",
            "--hypothesis-database",
            "none",
            "--hypothesis-suppress-health-check",
            "too_slow,filter_too_much,data_too_large",
            "--hypothesis-max-examples",
            str(args.max_examples),
            "--request-timeout",
            str(args.request_timeout_ms),
            "--workers",
            "1",
            "--exclude-path-regex",
            f"^(?:{EXTERNAL_PATHS})$",
        ]

        if args.junit_path is not None:
            junit_path = args.junit_path.resolve()
            junit_path.parent.mkdir(parents=True, exist_ok=True)
            docker_cmd.extend(["-v", f"{junit_path.parent}:/reports"])
            st_args.extend(["--junit-xml", f"/reports/{junit_path.name}"])

        bootstrap = (
            "import json, subprocess, urllib.request; "
            f"s = json.loads(urllib.request.urlopen({f'{ALLOWED_TARGET_URL}/openapi.json'!r}, timeout=15).read()); "
            f"[s.get('paths', {{}}).pop(p, None) for p in {list(RECURSIVE_SCHEMA_PATHS)!r}]; "
            "open('/tmp/openapi.json', 'w', encoding='utf-8').write(json.dumps(s)); "
            f"raise SystemExit(subprocess.run({json.dumps(st_args)}, check=False).returncode)"
        )
        docker_cmd.extend(["--entrypoint", "python", "infratwin-qa-schemathesis:latest", "-c", bootstrap])

        print(f"Running Schemathesis OpenAPI fuzz suite against ephemeral {ALLOWED_TARGET_URL}/openapi.json...")
        st_exit = _run(docker_cmd, env=env)
    finally:
        if stack_started and not (args.keep_stack_on_failure and st_exit != 0):
            print(f"Destroying ephemeral '{PROJECT_NAME}' stack and all temporary tmpfs data...")
            _run([*compose_base, "down", "-v", "--remove-orphans"], env=env)
        elif args.keep_stack_on_failure and st_exit != 0:
            print(
                f"WARNING: Keeping failed '{PROJECT_NAME}' stack for inspection. "
                f"Clean up with: docker compose -p {PROJECT_NAME} -f \"{compose_file}\" down -v --remove-orphans",
                file=sys.stderr,
            )

    if st_exit != 0:
        print(f"Schemathesis detected OpenAPI contract violations or 5xx responses (exit {st_exit})", file=sys.stderr)
        return st_exit
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
