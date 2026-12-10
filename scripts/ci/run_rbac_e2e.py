#!/usr/bin/env python3
"""Cross-platform Playwright RBAC E2E runner (INFRA-5 / ADR-009).

Starts a disposable Compose project in single_user mode, seeds admin/alice/bob
users and projects via API, switches API to INFRATWIN_AUTH_MODE=rbac, verifies
`alembic check`, executes Playwright `specs/rbac.spec.ts`, and unconditionally
destroys all disposable containers and volumes.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAYWRIGHT_IMAGE = (
    "mcr.microsoft.com/playwright:v1.52.0-noble"
    "@sha256:a021500a801bab0611049217ffad6b9697d827205c15babb86a53bc1a61c02d5"
)


def _docker_bin() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("docker CLI not found in PATH")
    return docker


def _run(cmd: list[str], *, env: dict[str, str], capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        cmd,
        env=env,
        capture_output=capture,
        text=True,
        check=False,
    )


def _http_json(method: str, url: str, payload: dict | None = None, timeout: float = 5.0) -> dict:
    if not url.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise ValueError(f"Refusing non-loopback bootstrap URL: {url}")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read().decode("utf-8")
        return json.loads(body) if body else {}


def _wait_bootstrap(base_url: str, attempts: int = 20) -> None:
    for _ in range(attempts):
        try:
            status = _http_json("GET", f"{base_url}/api/v1/access/status", timeout=3.0)
            if status.get("auth_mode") == "single_user":
                return
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Test API did not become ready in single_user mode at {base_url}")


def _create_user(base_url: str, username: str, display_name: str, role: str) -> dict[str, str]:
    password = secrets.token_hex(16)
    user = _http_json(
        "POST",
        f"{base_url}/api/v1/auth/users",
        {"username": username, "display_name": display_name, "password": password, "global_role": role},
    )
    return {"id": str(user["id"]), "username": username, "password": password}


def _create_project(base_url: str, name: str, user_id: str, role: str) -> None:
    project = _http_json("POST", f"{base_url}/api/v1/projects", {"name": name})
    _http_json(
        "PUT",
        f"{base_url}/api/v1/projects/{project['id']}/members",
        {"user_id": user_id, "role": role},
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run disposable Playwright RBAC E2E verification.")
    parser.add_argument("--studio-path", type=Path, default=REPO_ROOT)
    parser.add_argument("--report-dir", type=Path, default=None)
    parser.add_argument("--test-port", type=int, default=0)
    parser.add_argument("--backend-image", default="")
    parser.add_argument("--frontend-image", default="")
    args = parser.parse_args(argv)

    if not 0 <= args.test_port <= 65535:
        raise ValueError(f"Invalid --test-port: {args.test_port}")

    studio_path = args.studio_path.resolve()
    compose_file = studio_path / "compose.test.yml"
    e2e_path = studio_path / "tests" / "e2e"
    docker = _docker_bin()
    project = f"infratwin-test-rbac-{secrets.token_hex(6)}"
    compose_base = [docker, "compose", "-p", project, "-f", str(compose_file)]

    report_dir: Path | None = None
    if args.report_dir is not None:
        report_dir = args.report_dir.resolve()
        report_dir.mkdir(parents=True, exist_ok=True)

    if bool(args.backend_image) != bool(args.frontend_image):
        raise ValueError("Pass both --backend-image and --frontend-image together, or neither.")

    env = os.environ.copy()
    env["INFRATWIN_TEST_PORT"] = str(args.test_port)
    env["INFRATWIN_TEST_AUTH_MODE"] = "single_user"
    env["INFRATWIN_TEST_SECRETS_KEY"] = secrets.token_hex(32)
    env["INFRATWIN_TEST_POSTGRES_PASSWORD"] = f"rbacpg{secrets.token_hex(12)}"
    env["INFRATWIN_TEST_NEO4J_PASSWORD"] = f"rbacneo{secrets.token_hex(12)}"
    use_prebuilt = bool(args.backend_image and args.frontend_image)
    if use_prebuilt:
        env["INFRATWIN_BACKEND_IMAGE"] = args.backend_image
        env["INFRATWIN_FRONTEND_IMAGE"] = args.frontend_image
    else:
        env.pop("INFRATWIN_BACKEND_IMAGE", None)
        env.pop("INFRATWIN_FRONTEND_IMAGE", None)

    test_passed = False
    try:
        print(f"Starting disposable RBAC TEST project {project}")
        up_cmd = [
            *compose_base,
            "up",
            "-d",
            "--no-build" if use_prebuilt else "--build",
            "--wait",
            "--wait-timeout",
            "90",
            "api",
            "frontend-test",
        ]
        if _run(up_cmd, env=env).returncode != 0:
            raise RuntimeError("Failed to start bootstrap TEST stack")

        port_res = _run([*compose_base, "port", "frontend-test", "80"], env=env, capture=True)
        binding = port_res.stdout.strip().splitlines()[-1].strip() if port_res.stdout.strip() else ""
        if port_res.returncode != 0 or not re.fullmatch(r"127\.0\.0\.1:\d+", binding):
            raise RuntimeError(f"Could not resolve loopback port for frontend-test (got: {binding!r})")

        base_url = f"http://{binding}"
        _wait_bootstrap(base_url)

        admin = _create_user(base_url, "rbac_admin", "RBAC Admin", "admin")
        alice = _create_user(base_url, "rbac_alice", "Alice Architect", "member")
        bob = _create_user(base_url, "rbac_bob", "Bob Viewer", "member")
        _create_project(base_url, "RBAC-Project-Alpha", alice["id"], "architect")
        _create_project(base_url, "RBAC-Project-Beta", bob["id"], "viewer")
        env["INFRATWIN_RBAC_FIXTURES"] = json.dumps({"admin": admin, "alice": alice, "bob": bob}, separators=(",", ":"))

        env["INFRATWIN_TEST_AUTH_MODE"] = "rbac"
        if _run([*compose_base, "up", "-d", "--no-build", "--wait", "--wait-timeout", "90", "api"], env=env).returncode != 0:
            raise RuntimeError("Failed to restart TEST API in RBAC mode")

        if _run([*compose_base, "exec", "-T", "api", "alembic", "check"], env=env).returncode != 0:
            raise RuntimeError("Alembic schema check failed")

        pw_cmd = [
            docker,
            "run",
            "--rm",
            "--ipc=host",
            "--network",
            f"{project}_test-net",
            "-v",
            f"{e2e_path}:/source:ro",
            "-v",
            "infratwin_qa_npm_cache:/root/.npm",
            "-e",
            "INFRATWIN_RBAC_FIXTURES",
            "-e",
            "INFRATWIN_BASE_URL=http://frontend-test",
        ]
        report_root = "/pw-reports"
        results_dir = "/tmp/pw-results-rbac"  # noqa: S108
        if report_dir is not None:
            pw_cmd.extend(["-v", f"{report_dir}:/reports"])
            report_root = "/reports"
            results_dir = f"{report_root}/test-results"
        pw_cmd.extend(
            [
                "-e",
                f"PW_RESULTS_DIR={results_dir}",
                "-e",
                f"PW_HTML_REPORT={report_root}/playwright-html-rbac",
                "-e",
                f"PW_JUNIT_REPORT={report_root}/stage2-rbac-e2e-junit.xml",
                PLAYWRIGHT_IMAGE,
                "bash",
                "-lc",
                (
                    "set -e; mkdir -p /tmp/e2e /pw-reports; "
                    "cp /source/package*.json /source/playwright.config.ts /tmp/e2e/; "
                    "cp -r /source/specs /tmp/e2e/; cd /tmp/e2e; "
                    "npm ci --ignore-scripts --no-audit --no-fund; "
                    "npm test -- specs/rbac.spec.ts"
                ),
            ]
        )
        if _run(pw_cmd, env=env).returncode != 0:
            raise RuntimeError("Playwright RBAC verification failed")
        test_passed = True
        return 0
    finally:
        down_cmd = [*compose_base, "down", "--volumes", "--remove-orphans"]
        if not use_prebuilt:
            down_cmd.extend(["--rmi", "local"])
        cleanup = _run(down_cmd, env=env)
        if cleanup.returncode != 0:
            msg = f"Could not clean up disposable RBAC TEST project {project}"
            if test_passed:
                raise RuntimeError(msg)
            print(f"WARNING: {msg}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
