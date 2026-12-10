#!/usr/bin/env python3
"""Full-system live container integration suite for InfraTwin Studio.

Starts a disposable 6-container Compose stack (`compose.test.yml`: postgres-test,
neo4j-test, migrate-test, api, graph-worker-test, frontend-test/Caddy) using either
pre-built candidate images or freshly built images, and verifies cross-container
contracts end-to-end:

  1. Container runtime posture: all services healthy, `alembic check` clean inside
     the production `api` image, non-root UID in `api` and `graph-worker-test`.
  2. Caddy reverse proxy & security headers: SPA HTML + CSP + X-Frame-Options +
     X-Content-Type-Options + Referrer-Policy + Permissions-Policy + Cache-Control,
     plus proxied `/health/live`, `/health/ready`, `/openapi.json`, `/api/v1/registry/components`.
  3. Runtime safety guards: fuzz requests (`X-InfraTwin-Fuzz: 1`) blocked with 403
     on non-fuzz stacks; `Cache-Control: no-store` on sensitive endpoints.
  4. Live Outbox -> `graph-worker-test` -> `neo4j-test` projection E2E (IT-SYNC-CONTAINER-001):
     Bruno API contract parity (project/env/twin/save/409 optimistic lock), real
     asynchronous graph-worker projection to Neo4j (`/graph` 200, `/impact` source="neo4j"),
     revision 2 convergence, and cross-container W3C correlation timeline across
     API (`http.access`), PostgreSQL (`audit_log`), and graph-worker (`graph.projection.completed`).
  5. Live Simulation, Vault encryption (no plaintext echo), and Audit Hash-Chain verify.
  6. Container restart & volume persistence: restarts `api` and `graph-worker-test`,
     verifies PostgreSQL + Neo4j data survival, deletes test resources, verifies
     Neo4j cleanup and zero leftover PostgreSQL rows via `check_db_hygiene.py`.

Zero external dependencies (Python 3.12 stdlib only).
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
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parents[2]


class CheckError(RuntimeError):
    """Raised when a full-system container integration assertion fails."""


@dataclass
class CaseResult:
    name: str
    duration_s: float
    error: str | None = None


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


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


def _http_request(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], str]:
    if not url.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise ValueError(f"Refusing non-loopback container integration URL: {url}")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers: dict[str, str] = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            body = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), resp_headers, body


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], Any]:
    status, resp_headers, body = _http_request(
        method, url, payload=payload, headers=headers, timeout=timeout
    )
    parsed = json.loads(body) if body.strip() else None
    return status, resp_headers, parsed


def _wait_ready(base_url: str, timeout_s: float = 45.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last_err = "no response"
    while time.monotonic() < deadline:
        try:
            status, _, data = _http_json("GET", f"{base_url}/health/ready", timeout=3.0)
            if status == 200 and isinstance(data, dict) and data.get("status") == "ok":
                return data
            last_err = f"HTTP {status}: {data}"
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_err = str(exc)
        time.sleep(1.0)
    raise CheckError(f"Stack did not become ready at {base_url}/health/ready: {last_err}")


def _poll_until(
    description: str,
    predicate,
    *,
    timeout_s: float = 35.0,
    interval_s: float = 1.0,
) -> Any:
    deadline = time.monotonic() + timeout_s
    last_value: Any = None
    while time.monotonic() < deadline:
        last_value = predicate()
        if last_value is not None:
            return last_value
        time.sleep(interval_s)
    raise CheckError(f"Timed out waiting for {description} (last={last_value!r})")


def _sample_model_rev1() -> dict[str, Any]:
    return {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            {
                "id": "vm-01",
                "name": "vm-01",
                "type_key": "virtual_machine",
                "type_version": 1,
                "properties": {
                    "cpu_cores": 8,
                    "memory_gb": 32,
                    "storage_gb": 500,
                    "monthly_cost_pln": 400,
                },
                "layout": {"x": 60, "y": 60},
            },
            {
                "id": "api-01",
                "name": "api-01",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {"cpu_cores": 2, "memory_gb": 4},
                "layout": {"x": 340, "y": 60},
            },
            {
                "id": "db-01",
                "name": "db-01",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "cpu_cores": 4,
                    "memory_gb": 16,
                    "storage_gb": 200,
                    "data_size_gb": 60,
                    "backup_enabled": True,
                },
                "layout": {"x": 340, "y": 240},
            },
        ],
        "relationships": [
            {"id": "r1", "source": "api-01", "target": "vm-01", "type_key": "HOSTED_ON", "properties": {}},
            {"id": "r2", "source": "db-01", "target": "vm-01", "type_key": "HOSTED_ON", "properties": {}},
            {
                "id": "r3",
                "source": "api-01",
                "target": "db-01",
                "type_key": "REQUIRES",
                "properties": {"protocol": "TCP", "port": 5432, "failure_impact": "unavailable"},
            },
        ],
    }


def _write_junit(junit_path: Path, results: list[CaseResult]) -> None:
    junit_path.parent.mkdir(parents=True, exist_ok=True)
    failures = sum(1 for r in results if r.error is not None)
    total_time = sum(r.duration_s for r in results)
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        (
            f'<testsuite name="fullstack-container-integration" tests="{len(results)}" '
            f'failures="{failures}" errors="0" skipped="0" time="{total_time:.3f}">'
        ),
    ]
    for r in results:
        cname = xml_escape(r.name)
        if r.error is None:
            lines.append(
                f'  <testcase classname="fullstack.containers" name="{cname}" time="{r.duration_s:.3f}" />'
            )
        else:
            msg = xml_escape(r.error)
            lines.append(
                f'  <testcase classname="fullstack.containers" name="{cname}" time="{r.duration_s:.3f}">'
            )
            lines.append(f'    <failure message="{msg}">{msg}</failure>')
            lines.append("  </testcase>")
    lines.append("</testsuite>")
    junit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _run_case(results: list[CaseResult], name: str, fn) -> None:
    started = time.monotonic()
    try:
        fn()
    except Exception as exc:
        elapsed = time.monotonic() - started
        results.append(CaseResult(name=name, duration_s=elapsed, error=str(exc)))
        print(f"  [FAIL] {name} ({elapsed:.2f}s): {exc}", file=sys.stderr, flush=True)
        raise
    else:
        elapsed = time.monotonic() - started
        results.append(CaseResult(name=name, duration_s=elapsed))
        print(f"  [PASS] {name} ({elapsed:.2f}s)", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run full-system 6-container integration tests.")
    parser.add_argument("--studio-path", type=Path, default=REPO_ROOT)
    parser.add_argument("--backend-image", default="")
    parser.add_argument("--frontend-image", default="")
    parser.add_argument("--test-port", type=int, default=0)
    parser.add_argument("--junit-path", type=Path, default=None)
    parser.add_argument("--keep-stack-on-failure", action="store_true")
    args = parser.parse_args(argv)

    if not 0 <= args.test_port <= 65535:
        raise ValueError(f"Invalid --test-port: {args.test_port}")
    if bool(args.backend_image) != bool(args.frontend_image):
        raise ValueError("Pass both --backend-image and --frontend-image together, or neither.")

    studio_path = args.studio_path.resolve()
    compose_file = studio_path / "compose.test.yml"
    hygiene_script = studio_path / "scripts" / "ci" / "check_db_hygiene.py"
    docker = _docker_bin()
    project = f"infratwin-fullstack-{secrets.token_hex(6)}"
    compose_base = [docker, "compose", "-p", project, "-f", str(compose_file)]

    env = os.environ.copy()
    env["INFRATWIN_TEST_PORT"] = str(args.test_port)
    env["INFRATWIN_TEST_ENV"] = "qa"
    env["INFRATWIN_TEST_AUTH_MODE"] = "single_user"
    env["INFRATWIN_TEST_SECRETS_KEY"] = secrets.token_hex(32)
    env["INFRATWIN_TEST_POSTGRES_PASSWORD"] = f"fspg{secrets.token_hex(12)}"
    env["INFRATWIN_TEST_NEO4J_PASSWORD"] = f"fsneo{secrets.token_hex(12)}"
    use_prebuilt = bool(args.backend_image and args.frontend_image)
    if use_prebuilt:
        env["INFRATWIN_BACKEND_IMAGE"] = args.backend_image
        env["INFRATWIN_FRONTEND_IMAGE"] = args.frontend_image
    else:
        env.pop("INFRATWIN_BACKEND_IMAGE", None)
        env.pop("INFRATWIN_FRONTEND_IMAGE", None)

    results: list[CaseResult] = []
    passed = False
    stack_started = False
    created_project_id: str | None = None
    created_secret_id: str | None = None

    try:
        print(f"Starting disposable 6-container TEST stack ({project})...", flush=True)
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
            raise RuntimeError("Failed to start full-system container stack")

        port_res = _run([*compose_base, "port", "frontend-test", "80"], env=env, capture=True)
        binding = port_res.stdout.strip().splitlines()[-1].strip() if port_res.stdout.strip() else ""
        if port_res.returncode != 0 or not re.fullmatch(r"127\.0\.0\.1:\d+", binding):
            raise RuntimeError(f"Could not resolve loopback port for frontend-test (got: {binding!r})")
        base_url = f"http://{binding}"

        with tempfile.TemporaryDirectory(prefix="infratwin-fullstack-") as tmpdir:
            baseline_file = Path(tmpdir) / "db-hygiene-baseline.json"
            snap_res = _run(
                [
                    sys.executable,
                    str(hygiene_script),
                    "snapshot",
                    "--compose-project",
                    project,
                    "--compose-file",
                    str(compose_file),
                    "--out",
                    str(baseline_file),
                ],
                env=env,
                capture=True,
            )
            if snap_res.returncode != 0:
                raise RuntimeError(f"DB hygiene baseline snapshot failed: {snap_res.stderr}")

            # 1. Container runtime posture, non-root execution, and Alembic schema check
            def case_container_posture() -> None:
                ps_res = _run([*compose_base, "ps", "--format", "json"], env=env, capture=True)
                _require(ps_res.returncode == 0, f"docker compose ps failed: {ps_res.stderr}")
                services: dict[str, dict[str, Any]] = {}
                for line in ps_res.stdout.splitlines():
                    if line.strip():
                        item = json.loads(line)
                        services[str(item.get("Service", ""))] = item
                for svc in ("postgres-test", "neo4j-test", "api", "graph-worker-test", "frontend-test"):
                    _require(svc in services, f"Missing running service: {svc}")
                    state = str(services[svc].get("State", "")).lower()
                    _require(state == "running", f"Service {svc} is not running (state={state})")

                for svc in ("api", "graph-worker-test"):
                    uid_res = _run([*compose_base, "exec", "-T", svc, "id", "-u"], env=env, capture=True)
                    _require(uid_res.returncode == 0, f"id -u failed in {svc}: {uid_res.stderr}")
                    uid = uid_res.stdout.strip()
                    _require(uid.isdigit() and int(uid) != 0, f"Service {svc} must not run as root (uid={uid})")

                alembic_res = _run([*compose_base, "exec", "-T", "api", "alembic", "check"], env=env, capture=True)
                _require(
                    alembic_res.returncode == 0,
                    f"alembic check failed inside api container: {alembic_res.stdout}\n{alembic_res.stderr}",
                )

            _run_case(results, "container_posture_non_root_and_alembic_check", case_container_posture)

            # 2. Caddy SPA, reverse proxy, security headers, and runtime safety guards
            def case_caddy_proxy_and_security_headers() -> None:
                status, headers, html = _http_request("GET", f"{base_url}/")
                _require(status == 200, f"GET / returned {status}")
                _require("<!doctype html>" in html.lower() or "<html" in html.lower(), "GET / did not return SPA HTML")
                _require(headers.get("x-content-type-options") == "nosniff", "Missing X-Content-Type-Options: nosniff")
                _require(headers.get("x-frame-options") == "DENY", "Missing X-Frame-Options: DENY")
                _require(headers.get("referrer-policy") == "no-referrer", "Missing Referrer-Policy: no-referrer")
                _require("camera=()" in headers.get("permissions-policy", ""), "Missing Permissions-Policy header")
                csp = headers.get("content-security-policy", "")
                _require("default-src 'self'" in csp and "frame-ancestors 'none'" in csp, f"Weak/missing CSP: {csp!r}")
                _require("no-store" in headers.get("cache-control", ""), f"SPA HTML missing no-store: {headers}")

                live_st, _, live_body = _http_json("GET", f"{base_url}/health/live")
                _require(live_st == 200 and live_body.get("status") == "ok", f"/health/live failed: {live_st}")

                ready = _wait_ready(base_url)
                _require(ready.get("postgresql") == "ready", f"Unexpected /health/ready: {ready}")
                _require(ready.get("environment") == "qa", f"Expected qa environment, got: {ready}")
                _require(ready.get("fuzz_allowed") is False, f"fuzz_allowed must be False on qa: {ready}")

                oa_st, _, oa = _http_json("GET", f"{base_url}/openapi.json")
                _require(oa_st == 200 and "/api/v1/projects" in oa.get("paths", {}), "/openapi.json check failed")

                reg_st, _, reg = _http_json("GET", f"{base_url}/api/v1/registry/components")
                _require(reg_st == 200 and isinstance(reg, list) and len(reg) > 30, "Registry seed check failed")

                # Sensitive endpoint cache-control + non-fuzz guard through Caddy -> API
                acc_st, acc_hdrs, _ = _http_json("GET", f"{base_url}/api/v1/access/status")
                _require(acc_st == 200, f"/api/v1/access/status returned {acc_st}")
                _require(acc_hdrs.get("cache-control") == "no-store", f"Sensitive endpoint missing no-store: {acc_hdrs}")

                fuzz_st, _, _ = _http_request(
                    "GET", f"{base_url}/api/v1/projects", headers={"X-InfraTwin-Fuzz": "1"}
                )
                _require(fuzz_st == 403, f"Non-fuzz stack MUST reject X-InfraTwin-Fuzz with 403, got {fuzz_st}")

            _run_case(results, "caddy_proxy_security_headers_and_fuzz_guard", case_caddy_proxy_and_security_headers)

            # 3. Full-stack Outbox -> live graph-worker-test -> Neo4j 5.26 sync & correlation timeline
            state: dict[str, Any] = {}

            def case_live_worker_neo4j_projection_and_correlation() -> None:
                nonlocal created_project_id
                corr_id = f"ci-fs-{secrets.token_hex(6)}"
                trace_id = secrets.token_hex(16)
                span_id = secrets.token_hex(8)
                corr_headers = {
                    "X-Correlation-Id": corr_id,
                    "traceparent": f"00-{trace_id}-{span_id}-01",
                }

                p_st, _, proj = _http_json(
                    "POST",
                    f"{base_url}/api/v1/projects",
                    payload={"name": f"FS-Container-{secrets.token_hex(4)}", "description": "Full-stack CI test"},
                )
                _require(p_st == 201 and proj and proj.get("id"), f"Create project failed: {p_st} {proj}")
                created_project_id = str(proj["id"])
                state["project_id"] = created_project_id

                e_st, _, env_obj = _http_json(
                    "POST", f"{base_url}/api/v1/projects/{created_project_id}/environments", payload={"name": "TEST"}
                )
                _require(e_st == 201 and env_obj and env_obj.get("id"), f"Create environment failed: {e_st}")

                t_st, _, twin = _http_json(
                    "POST", f"{base_url}/api/v1/environments/{env_obj['id']}/twins", payload={"name": "Baseline"}
                )
                _require(t_st == 201 and twin.get("revision") == 0, f"Create twin failed: {t_st} {twin}")
                twin_id = str(twin["id"])
                state["twin_id"] = twin_id

                # Save rev 1 with explicit correlation headers
                s1_st, s1_hdrs, s1 = _http_json(
                    "PUT",
                    f"{base_url}/api/v1/twins/{twin_id}/model",
                    payload=_sample_model_rev1(),
                    headers=corr_headers,
                )
                _require(s1_st == 200 and s1.get("revision") == 1, f"Save rev 1 failed: {s1_st} {s1}")
                _require(s1_hdrs.get("x-correlation-id") == corr_id, "X-Correlation-Id was not echoed")

                # Optimistic lock conflict check (Bruno 07 parity)
                c_st, _, _ = _http_json(
                    "PUT",
                    f"{base_url}/api/v1/twins/{twin_id}/model",
                    payload={"schema_version": "0.1", "expected_revision": 0, "components": [], "relationships": []},
                )
                _require(c_st == 409, f"Expected 409 Conflict on stale expected_revision, got {c_st}")

                # Wait for REAL graph-worker-test container to project rev 1 into neo4j-test
                def _check_graph_rev1():
                    st, _, body = _http_json("GET", f"{base_url}/api/v1/twins/{twin_id}/graph")
                    if st == 200 and isinstance(body, dict) and body.get("revision") == 1:
                        return body
                    return None

                graph1 = _poll_until("live graph-worker Neo4j projection rev 1", _check_graph_rev1, timeout_s=35.0)
                _require(len(graph1.get("nodes", [])) == 3, f"Expected 3 Neo4j nodes, got {len(graph1.get('nodes', []))}")
                _require(len(graph1.get("edges", [])) == 3, f"Expected 3 Neo4j edges, got {len(graph1.get('edges', []))}")

                # Verify /impact serves directly from Neo4j (NOT PostgreSQL fallback)
                imp_st, _, imp = _http_json("GET", f"{base_url}/api/v1/twins/{twin_id}/components/db-01/impact")
                _require(imp_st == 200, f"Impact query failed: {imp_st}")
                _require(imp.get("source") == "neo4j", f"Expected Neo4j impact source, got {imp.get('source')!r}")
                _require(imp.get("projection_stale") is False, f"Expected fresh projection, got {imp}")
                affected_ids = {c["id"] for c in imp.get("affected_components", [])}
                _require("api-01" in affected_ids, f"Expected api-01 impacted by db-01, got {affected_ids}")

                # Verify end-to-end correlation timeline spans API + AuditLog + live graph-worker container
                def _check_timeline():
                    st, _, tl = _http_json("GET", f"{base_url}/api/v1/events/correlations/{corr_id}")
                    if st != 200 or not isinstance(tl, dict):
                        return None
                    items = tl.get("items", [])
                    actions = {it.get("action") for it in items}
                    stores = {it.get("source_store") for it in items}
                    if {"http.access", "graph.projection.completed", "model.save"}.issubset(actions) and {
                        "structured_event",
                        "audit_log",
                    }.issubset(stores):
                        return tl
                    return None

                _poll_until("cross-container correlation timeline", _check_timeline, timeout_s=15.0)

                # Save rev 2 (adds Redis cache) and confirm live graph-worker converges Neo4j to rev 2
                rev2_payload = _sample_model_rev1()
                rev2_payload["expected_revision"] = 1
                rev2_payload["components"].append(
                    {
                        "id": "cache-01",
                        "name": "cache-01",
                        "type_key": "redis",
                        "type_version": 1,
                        "properties": {"cpu_cores": 1, "memory_gb": 2},
                        "layout": {"x": 620, "y": 140},
                    }
                )
                rev2_payload["relationships"].append(
                    {
                        "id": "r4",
                        "source": "api-01",
                        "target": "cache-01",
                        "type_key": "REQUIRES",
                        "properties": {"protocol": "TCP", "port": 6379},
                    }
                )
                s2_st, _, s2 = _http_json("PUT", f"{base_url}/api/v1/twins/{twin_id}/model", payload=rev2_payload)
                _require(s2_st == 200 and s2.get("revision") == 2, f"Save rev 2 failed: {s2_st} {s2}")

                def _check_graph_rev2():
                    st, _, body = _http_json("GET", f"{base_url}/api/v1/twins/{twin_id}/graph")
                    if st == 200 and isinstance(body, dict) and body.get("revision") == 2:
                        return body
                    return None

                graph2 = _poll_until("live graph-worker Neo4j projection rev 2", _check_graph_rev2, timeout_s=35.0)
                _require(len(graph2.get("nodes", [])) == 4, f"Expected 4 Neo4j nodes on rev 2, got {len(graph2.get('nodes', []))}")
                _require(len(graph2.get("edges", [])) == 4, f"Expected 4 Neo4j edges on rev 2, got {len(graph2.get('edges', []))}")

            _run_case(results, "live_graph_worker_neo4j_projection_and_correlation", case_live_worker_neo4j_projection_and_correlation)

            # 4. Live Simulation, Vault secret lifecycle (no plaintext exposure), and Audit chain verify
            def case_simulation_vault_and_audit_chain() -> None:
                nonlocal created_secret_id
                model_rev2 = _http_json("GET", f"{base_url}/api/v1/twins/{state['twin_id']}/model")[2]["model"]
                sim_st, _, sim = _http_json(
                    "POST",
                    f"{base_url}/api/v1/simulations/failure",
                    payload={
                        "model": model_rev2,
                        "failed_component_ids": ["db-01"],
                        "failure_mode": "crash_outage",
                        "duration_hours": 2.0,
                        "failover_works": False,
                        "cost_model": "ponemon_ibm",
                    },
                )
                _require(sim_st == 200 and "graph_overlay" in sim, f"Failure simulation failed: {sim_st}")
                _require(
                    "api-01" in set(sim["graph_overlay"].get("failed_cascade_ids", []))
                    | set(sim["graph_overlay"].get("degraded_ids", [])),
                    f"Expected api-01 in failure cascade: {sim['graph_overlay']}",
                )

                secret_val = f"ci-container-val-{secrets.token_hex(12)}"
                sec_st, sec_hdrs, sec_body_text = _http_request(
                    "POST",
                    f"{base_url}/api/v1/secrets",
                    payload={
                        "name": f"test-secret-{secrets.token_hex(4)}",
                        "kind": "generic",
                        "description": "Container integration smoke secret",
                        "value": secret_val,
                    },
                )
                _require(sec_st == 201, f"Create secret failed: {sec_st} {sec_body_text}")
                _require(secret_val not in sec_body_text, "Secret plaintext leaked in POST /api/v1/secrets response")
                _require(sec_hdrs.get("cache-control") == "no-store", "Secret response missing Cache-Control: no-store")
                sec_obj = json.loads(sec_body_text)
                created_secret_id = str(sec_obj["id"])
                _require(str(sec_obj.get("fingerprint", "")).startswith("sha256:"), f"Missing sha256 fingerprint: {sec_obj}")

                del_sec_st, _, _ = _http_request("DELETE", f"{base_url}/api/v1/secrets/{created_secret_id}")
                _require(del_sec_st == 204, f"Delete secret failed: {del_sec_st}")
                created_secret_id = None

                ver_st, _, ver = _http_json("GET", f"{base_url}/api/v1/audit-logs/verify")
                _require(ver_st == 200 and ver.get("valid") is True, f"Audit hash-chain verification failed: {ver}")

            _run_case(results, "simulation_vault_no_leak_and_audit_chain", case_simulation_vault_and_audit_chain)

            # 5. Container restart persistence + clean deletion + Neo4j cleanup + DB hygiene gate
            def case_container_restart_persistence_and_cleanup() -> None:
                nonlocal created_project_id
                restart_res = _run([*compose_base, "restart", "api", "graph-worker-test"], env=env, capture=True)
                _require(restart_res.returncode == 0, f"Container restart failed: {restart_res.stderr}")

                _wait_ready(base_url, timeout_s=45.0)
                twin_id = state["twin_id"]

                m_st, _, m_body = _http_json("GET", f"{base_url}/api/v1/twins/{twin_id}/model")
                _require(m_st == 200 and m_body.get("revision") == 2, f"Model lost after restart: {m_st} {m_body}")

                g_st, _, g_body = _http_json("GET", f"{base_url}/api/v1/twins/{twin_id}/graph")
                _require(g_st == 200 and len(g_body.get("nodes", [])) == 4, f"Neo4j graph lost after restart: {g_st}")

                # Delete project and confirm live graph-worker deletes projected Neo4j nodes
                del_st, _, _ = _http_request("DELETE", f"{base_url}/api/v1/projects/{created_project_id}")
                _require(del_st == 204, f"Delete project failed: {del_st}")
                created_project_id = None

                _require(
                    re.fullmatch(r"[0-9a-fA-F-]{36}", twin_id) is not None,
                    f"Unexpected non-UUID twin_id: {twin_id!r}",
                )

                def _check_neo4j_deleted():
                    cypher_res = _run(
                        [
                            *compose_base,
                            "exec",
                            "-T",
                            "neo4j-test",
                            "cypher-shell",
                            "-u",
                            "neo4j",
                            "-p",
                            env["INFRATWIN_TEST_NEO4J_PASSWORD"],
                            "--format",
                            "plain",
                            "-P",
                            f"tid => '{twin_id}'",
                            "MATCH (n {twin_id: $tid}) RETURN count(n) AS cnt;",
                        ],
                        env=env,
                        capture=True,
                    )
                    if cypher_res.returncode != 0:
                        return None
                    nums = [ln.strip() for ln in cypher_res.stdout.splitlines() if ln.strip().isdigit()]
                    if nums and int(nums[-1]) == 0:
                        return 0
                    return None

                _poll_until("graph-worker Neo4j cleanup after project delete", _check_neo4j_deleted, timeout_s=35.0)

                hyg_res = _run(
                    [
                        sys.executable,
                        str(hygiene_script),
                        "verify",
                        "--compose-project",
                        project,
                        "--compose-file",
                        str(compose_file),
                        "--baseline",
                        str(baseline_file),
                    ],
                    env=env,
                    capture=True,
                )
                _require(hyg_res.returncode == 0, f"DB hygiene verification failed:\n{hyg_res.stdout}\n{hyg_res.stderr}")

            _run_case(results, "container_restart_persistence_and_db_hygiene", case_container_restart_persistence_and_cleanup)

        passed = True
        print("Full-system container integration suite PASSED.", flush=True)
        return 0
    except Exception as exc:
        print(f"Full-system container integration suite FAILED: {exc}", file=sys.stderr, flush=True)
        return 1
    finally:
        if args.junit_path is not None:
            _write_junit(args.junit_path.resolve(), results)
        if stack_started and not (args.keep_stack_on_failure and not passed):
            if not passed:
                print("--- Tail logs from failed stack ---", file=sys.stderr, flush=True)
                _run([*compose_base, "logs", "--tail=60", "api", "graph-worker-test", "frontend-test"], env=env)
            down_cmd = [*compose_base, "down", "--volumes", "--remove-orphans"]
            if not use_prebuilt:
                down_cmd.extend(["--rmi", "local"])
            cleanup = _run(down_cmd, env=env)
            if cleanup.returncode != 0:
                msg = f"Could not clean up disposable full-stack project {project}"
                if passed:
                    raise RuntimeError(msg)
                print(f"WARNING: {msg}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
