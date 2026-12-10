#!/usr/bin/env python3
"""Portable OWASP ZAP DAST runner for InfraTwin Studio (Baseline + Active OpenAPI API + Deep Full scan).

Lifecycle:
  1. Starts an isolated disposable Compose TEST stack (`compose.test.yml`) with ephemeral
     credentials and loopback port (never touches DEV or persistent QA volumes).
  2. Seeds a realistic synthetic project/environment/twin/model so GET and analysis endpoints
     return populated payloads during scanning.
  3. Exports live `/openapi.json` and converts it into a ZAP-compatible OpenAPI 3.0.3 spec
     (breaking cyclic `$ref` back-edges and translating 3.1 `anyOf` nullables) targeting
     `http://frontend-test` over the internal Docker network.
  4. Executes OWASP ZAP (`ghcr.io/zaproxy/zaproxy:stable@sha256:...`) with shared policy
     `.github/security/zap-rules.tsv`:
       - `baseline`: `zap-baseline.py` against `http://frontend-test`
       - `api`:      `zap-api-scan.py` active DAST against `openapi-zap.json`
       - `full`:     both `baseline` and `api` (default for CI / Full-QA)
       - `deep`:     `api` + `zap-full-scan.py` with AJAX spider (for weekly security monitoring)
  5. Converts ZAP JSON outputs into SARIF 2.1.0 via `zap_json_to_sarif.py` and enforces
     hard failure on any ZAP `FAIL` rule or any High/Critical (`riskcode >= 3`) finding.
  6. Unconditionally destroys all disposable containers, networks, and volumes in `finally`.

Zero external dependencies (Python 3.12 stdlib only).
"""
from __future__ import annotations

import argparse
import copy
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
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ZAP_IMAGE = (
    "ghcr.io/zaproxy/zaproxy:stable"
    "@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
)
DEFAULT_INTERNAL_ORIGIN = "http://frontend-test"


def _collect_schema_refs(node: Any, acc: set[str]) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            acc.add(ref.rsplit("/", 1)[-1])
        for val in node.values():
            _collect_schema_refs(val, acc)
    elif isinstance(node, list):
        for val in node:
            _collect_schema_refs(val, acc)


def _find_cyclic_schemas(defs: dict[str, Any]) -> set[str]:
    edges: dict[str, set[str]] = {}
    for name, body in defs.items():
        acc: set[str] = set()
        _collect_schema_refs(body, acc)
        edges[name] = acc

    cyclic: set[str] = set()
    for start in defs:
        stack = list(edges.get(start, ()))
        seen: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur == start:
                cyclic.add(start)
                break
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(edges.get(cur, ()))
    return cyclic


def _downgrade_schema_node(node: Any, cyclic: set[str]) -> Any:
    if isinstance(node, list):
        return [_downgrade_schema_node(item, cyclic) for item in node]
    if not isinstance(node, dict):
        return node

    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        if ref.rsplit("/", 1)[-1] in cyclic:
            return {"type": "object"}

    out: dict[str, Any] = {}
    for key, val in node.items():
        if key in ("examples", "contentMediaType", "contentEncoding"):
            continue
        if key == "const":
            out["enum"] = [val]
            continue
        if key in ("exclusiveMinimum", "exclusiveMaximum") and isinstance(val, (int, float)):
            base_key = "minimum" if key == "exclusiveMinimum" else "maximum"
            out.setdefault(base_key, val)
            continue
        out[key] = _downgrade_schema_node(val, cyclic)

    # Translate OpenAPI 3.1 nullable pattern: anyOf: [{...}, {"type": "null"}] -> nullable: true
    for union_key in ("anyOf", "oneOf"):
        variants = out.get(union_key)
        if isinstance(variants, list):
            non_null = [v for v in variants if not (isinstance(v, dict) and v == {"type": "null"})]
            has_null = len(non_null) < len(variants)
            if has_null:
                if len(non_null) == 1 and isinstance(non_null[0], dict):
                    merged = dict(non_null[0])
                    out.pop(union_key, None)
                    if "$ref" in merged:
                        out["allOf"] = [merged]
                        out["nullable"] = True
                    else:
                        merged["nullable"] = True
                        for mk, mv in merged.items():
                            out.setdefault(mk, mv)
                elif non_null:
                    out[union_key] = non_null
                    out["nullable"] = True
    return out


def prepare_zap_openapi_spec(
    raw_spec: dict[str, Any],
    *,
    server_url: str = DEFAULT_INTERNAL_ORIGIN,
) -> dict[str, Any]:
    """Convert FastAPI OpenAPI 3.1 spec into a ZAP-safe OpenAPI 3.0.3 spec without cyclic $ref loops."""
    spec = copy.deepcopy(raw_spec)
    spec["openapi"] = "3.0.3"
    spec["servers"] = [{"url": server_url.rstrip("/")}]
    spec.pop("jsonSchemaDialect", None)
    spec.pop("webhooks", None)

    components = spec.get("components")
    if isinstance(components, dict) and isinstance(components.get("schemas"), dict):
        defs = components["schemas"]
        cyclic = _find_cyclic_schemas(defs)
        for name in list(defs.keys()):
            defs[name] = _downgrade_schema_node(defs[name], cyclic)

    if isinstance(spec.get("paths"), dict):
        spec["paths"] = _downgrade_schema_node(spec["paths"], set())

    return spec


def _docker_bin() -> str:
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("docker CLI not found in PATH")
    return docker


def _run(
    cmd: list[str],
    *,
    env: dict[str, str],
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        cmd,
        env=env,
        capture_output=capture,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _http_json(method: str, url: str, payload: dict[str, Any] | None = None, timeout: float = 10.0) -> Any:
    if not url.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise ValueError(f"Refusing non-loopback DAST bootstrap URL: {url}")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read().decode("utf-8", errors="replace")
        return json.loads(body) if body.strip() else {}


def _wait_ready(base_url: str, attempts: int = 30) -> None:
    for _ in range(attempts):
        try:
            body = _http_json("GET", f"{base_url}/health/ready", timeout=3.0)
            if isinstance(body, dict) and body.get("status") == "ok":
                return
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            time.sleep(1.0)
            continue
        time.sleep(1.0)
    raise RuntimeError(f"DAST target stack did not become ready at {base_url}/health/ready")


def _seed_dast_target(base_url: str) -> None:
    """Seed one synthetic project/environment/twin so ZAP scans live domain data."""
    proj = _http_json(
        "POST",
        f"{base_url}/api/v1/projects",
        {"name": f"DAST-Seed-{secrets.token_hex(4)}", "description": "Disposable ZAP DAST seed"},
    )
    env_obj = _http_json("POST", f"{base_url}/api/v1/projects/{proj['id']}/environments", {"name": "TEST"})
    twin = _http_json("POST", f"{base_url}/api/v1/environments/{env_obj['id']}/twins", {"name": "Baseline"})
    tpl = _http_json("GET", f"{base_url}/api/v1/templates/modular-web-app")
    model = tpl["model"]
    _http_json(
        "PUT",
        f"{base_url}/api/v1/twins/{twin['id']}/model",
        {
            "schema_version": model["schema_version"],
            "components": model["components"],
            "relationships": model["relationships"],
            "expected_revision": 0,
        },
    )


def _run_zap_container(
    docker: str,
    network: str,
    report_dir: Path,
    zap_args: list[str],
    *,
    env: dict[str, str],
) -> int:
    cmd = [
        docker,
        "run",
        "--rm",
        "--network",
        network,
        "-v",
        f"{report_dir}:/zap/wrk:rw",
        ZAP_IMAGE,
        *zap_args,
    ]
    res = _run(cmd, env=env)
    return res.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OWASP ZAP DAST scans against a disposable InfraTwin stack.")
    parser.add_argument("--studio-path", type=Path, default=REPO_ROOT)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--mode", choices=("baseline", "api", "full", "deep"), default="full")
    parser.add_argument("--backend-image", default="")
    parser.add_argument("--frontend-image", default="")
    parser.add_argument("--test-port", type=int, default=0)
    parser.add_argument("--fail-on-risk", choices=("none", "high", "medium", "low", "info"), default="high")
    parser.add_argument("--summary-md", type=Path, default=None)
    args = parser.parse_args(argv)

    if not 0 <= args.test_port <= 65535:
        raise ValueError(f"Invalid --test-port: {args.test_port}")
    if bool(args.backend_image) != bool(args.frontend_image):
        raise ValueError("Pass both --backend-image and --frontend-image together, or neither.")

    studio_path = args.studio_path.resolve()
    compose_file = studio_path / "compose.test.yml"
    rules_src = studio_path / ".github" / "security" / "zap-rules.tsv"
    sarif_script = studio_path / "scripts" / "ci" / "zap_json_to_sarif.py"
    if not rules_src.is_file():
        raise FileNotFoundError(f"Missing ZAP rules file: {rules_src}")

    report_dir = args.report_dir.resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(report_dir, 0o777)  # noqa: S103 - ZAP container runs as non-root zap UID and writes into /zap/wrk
    shutil.copy2(rules_src, report_dir / "zap-rules.tsv")

    docker = _docker_bin()
    project = f"infratwin-dast-{secrets.token_hex(6)}"
    compose_base = [docker, "compose", "-p", project, "-f", str(compose_file)]
    network = f"{project}_test-net"

    env = os.environ.copy()
    env["INFRATWIN_TEST_PORT"] = str(args.test_port)
    env["INFRATWIN_TEST_ENV"] = "qa"
    env["INFRATWIN_TEST_AUTH_MODE"] = "single_user"
    env["INFRATWIN_TEST_SECRETS_KEY"] = secrets.token_hex(32)
    env["INFRATWIN_TEST_POSTGRES_PASSWORD"] = f"dastpg{secrets.token_hex(12)}"
    env["INFRATWIN_TEST_NEO4J_PASSWORD"] = f"dastneo{secrets.token_hex(12)}"
    use_prebuilt = bool(args.backend_image and args.frontend_image)
    if use_prebuilt:
        env["INFRATWIN_BACKEND_IMAGE"] = args.backend_image
        env["INFRATWIN_FRONTEND_IMAGE"] = args.frontend_image
    else:
        env.pop("INFRATWIN_BACKEND_IMAGE", None)
        env.pop("INFRATWIN_FRONTEND_IMAGE", None)

    failures: list[str] = []
    stack_started = False
    try:
        print(f"Starting disposable DAST stack ({project}, mode={args.mode})...", flush=True)
        stack_started = True
        up_cmd = [
            *compose_base,
            "up",
            "-d",
            "--no-build" if use_prebuilt else "--build",
            "--wait",
            "--wait-timeout",
            "180",
        ]
        if _run(up_cmd, env=env).returncode != 0:
            raise RuntimeError("Failed to start disposable DAST stack")

        port_res = _run([*compose_base, "port", "frontend-test", "80"], env=env, capture=True)
        binding = port_res.stdout.strip().splitlines()[-1].strip() if port_res.stdout.strip() else ""
        if port_res.returncode != 0 or not re.fullmatch(r"127\.0\.0\.1:\d+", binding):
            raise RuntimeError(f"Could not resolve loopback port for frontend-test (got: {binding!r})")
        base_url = f"http://{binding}"

        _wait_ready(base_url)
        _seed_dast_target(base_url)

        if args.mode in ("baseline", "full"):
            print("Running OWASP ZAP Baseline DAST against Caddy + SPA...", flush=True)
            rc = _run_zap_container(
                docker,
                network,
                report_dir,
                [
                    "zap-baseline.py",
                    "-t",
                    DEFAULT_INTERNAL_ORIGIN,
                    "-c",
                    "zap-rules.tsv",
                    "-I",
                    "-r",
                    "zap-baseline.html",
                    "-J",
                    "zap-baseline.json",
                    "-w",
                    "zap-baseline.md",
                ],
                env=env,
            )
            if rc != 0:
                failures.append(f"zap-baseline exited with code {rc}")

        if args.mode in ("api", "full", "deep"):
            print("Exporting OpenAPI spec and running OWASP ZAP Active API DAST...", flush=True)
            raw_spec = _http_json("GET", f"{base_url}/openapi.json", timeout=15.0)
            zap_spec = prepare_zap_openapi_spec(raw_spec, server_url=DEFAULT_INTERNAL_ORIGIN)
            (report_dir / "openapi-zap.json").write_text(json.dumps(zap_spec, indent=2), encoding="utf-8")

            max_scan_mins = 18 if args.mode == "deep" else 8
            max_rule_mins = 2 if args.mode == "deep" else 1
            rc = _run_zap_container(
                docker,
                network,
                report_dir,
                [
                    "zap-api-scan.py",
                    "-t",
                    "/zap/wrk/openapi-zap.json",
                    "-f",
                    "openapi",
                    "-c",
                    "zap-rules.tsv",
                    "-I",
                    "-T",
                    "10",
                    "-z",
                    f"-config scanner.maxRuleDurationInMins={max_rule_mins} -config scanner.maxScanDurationInMins={max_scan_mins}",
                    "-r",
                    "zap-api.html",
                    "-J",
                    "zap-api.json",
                    "-w",
                    "zap-api.md",
                ],
                env=env,
            )
            if rc != 0:
                failures.append(f"zap-api-scan exited with code {rc}")

        if args.mode == "deep":
            print("Running OWASP ZAP Deep Full Active DAST (with AJAX Spider)...", flush=True)
            rc = _run_zap_container(
                docker,
                network,
                report_dir,
                [
                    "zap-full-scan.py",
                    "-t",
                    DEFAULT_INTERNAL_ORIGIN,
                    "-j",
                    "-m",
                    "3",
                    "-T",
                    "15",
                    "-c",
                    "zap-rules.tsv",
                    "-I",
                    "-z",
                    "-config scanner.maxRuleDurationInMins=2 -config scanner.maxScanDurationInMins=15",
                    "-r",
                    "zap-full.html",
                    "-J",
                    "zap-full.json",
                    "-w",
                    "zap-full.md",
                ],
                env=env,
            )
            if rc != 0:
                failures.append(f"zap-full-scan exited with code {rc}")

        # Convert generated JSON reports to SARIF 2.1.0 and enforce High/Critical gate
        for stem, title in (
            ("zap-baseline", "OWASP ZAP Baseline DAST"),
            ("zap-api", "OWASP ZAP Active OpenAPI DAST"),
            ("zap-full", "OWASP ZAP Deep Full DAST"),
        ):
            json_report = report_dir / f"{stem}.json"
            if not json_report.is_file():
                continue
            sarif_out = report_dir / f"{stem}.sarif"
            cmd = [
                sys.executable,
                str(sarif_script),
                "--input",
                str(json_report),
                "--output",
                str(sarif_out),
                "--tool-name",
                title,
                "--summary-title",
                title,
                "--fail-on-risk",
                args.fail_on_risk,
            ]
            if args.summary_md is not None:
                cmd.extend(["--summary-md", str(args.summary_md)])
            conv = _run(cmd, env=env)
            if conv.returncode != 0:
                failures.append(f"{stem} SARIF/severity gate failed (exit {conv.returncode})")

        if failures:
            print("OWASP ZAP DAST FAILED: " + "; ".join(failures), file=sys.stderr, flush=True)
            return 1
        print("OWASP ZAP DAST PASSED.", flush=True)
        return 0
    finally:
        if stack_started:
            down_cmd = [*compose_base, "down", "--volumes", "--remove-orphans"]
            if not use_prebuilt:
                down_cmd.extend(["--rmi", "local"])
            cleanup = _run(down_cmd, env=env)
            if cleanup.returncode != 0:
                print(f"WARNING: Could not clean up disposable DAST stack {project}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
