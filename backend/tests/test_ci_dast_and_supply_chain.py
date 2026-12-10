"""Unit tests for CI/CD supply-chain policy, OWASP ZAP DAST converter/spec sanitizer, and container runners."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_CI = REPO_ROOT / "scripts" / "ci"


def _load_script_module(name: str):
    path = SCRIPTS_CI / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"ci_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_supply_chain_policy_passes_on_repository():
    mod = _load_script_module("check_supply_chain_policy")
    assert mod.main() == 0


def test_dependabot_policy_rejects_short_cooldown_and_invalid_docker_semver(tmp_path: Path):
    mod = _load_script_module("check_supply_chain_policy")
    bad = tmp_path / "dependabot.yml"
    bad.write_text(
        """version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/frontend"
    cooldown:
      default-days: 3
      semver-major-days: 7
      semver-minor-days: 2
      semver-patch-days: 1
  - package-ecosystem: "docker"
    directory: "/backend"
    cooldown:
      default-days: 7
      semver-major-days: 30
""",
        encoding="utf-8",
    )
    errors: list[str] = []
    mod.check_dependabot_policy(errors, dependabot_path=bad)
    joined = "\n".join(errors)
    assert "default-days=3" in joined
    assert "semver-major-days=7" in joined
    assert "must not use semver-*-days" in joined


def test_zap_rules_validation_rejects_malformed_row(tmp_path: Path):
    mod = _load_script_module("check_supply_chain_policy")
    bad = tmp_path / "zap-rules.tsv"
    bad.write_text("# comment\nnotanumber\tFAIL\tbad\n10020\tBLOCK\twrong\n", encoding="utf-8")
    errors: list[str] = []
    mod.check_zap_rules(errors, rules_path=bad)
    assert len(errors) >= 2


def test_zap_json_to_sarif_converts_and_gates_high_risk(tmp_path: Path):
    mod = _load_script_module("zap_json_to_sarif")
    zap_report = tmp_path / "zap-api.json"
    zap_report.write_text(
        json.dumps(
            {
                "@version": "2.16.0",
                "site": [
                    {
                        "@name": "http://frontend-test",
                        "alerts": [
                            {
                                "pluginid": "10055",
                                "name": "CSP: style-src unsafe-inline",
                                "riskcode": "2",
                                "confidence": "3",
                                "cweid": "693",
                                "wascid": "15",
                                "desc": "<p>CSP allows inline styles.</p>",
                                "solution": "<p>Tighten CSP.</p>",
                                "instances": [{"uri": "http://frontend-test/", "method": "GET"}],
                            },
                            {
                                "pluginid": "40018",
                                "name": "SQL Injection",
                                "riskcode": "3",
                                "confidence": "2",
                                "cweid": "89",
                                "wascid": "19",
                                "desc": "<p>SQL injection detected.</p>",
                                "solution": "<p>Use parameterized queries.</p>",
                                "instances": [
                                    {
                                        "uri": "http://frontend-test/api/v1/projects",
                                        "method": "GET",
                                        "param": "q",
                                        "evidence": "SQL syntax error",
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    sarif_out = tmp_path / "out.sarif"
    summary_md = tmp_path / "summary.md"

    # High finding must cause exit 1 when fail-on-risk=high
    rc_fail = mod.main(
        [
            "--input",
            str(zap_report),
            "--output",
            str(sarif_out),
            "--summary-md",
            str(summary_md),
            "--fail-on-risk",
            "high",
        ]
    )
    assert rc_fail == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    uris = {r["ruleId"]: r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert uris["ZAP-10055"] == "frontend/Caddyfile"
    assert uris["ZAP-40018"] == "backend/app/main.py"
    assert "FAILED" in summary_md.read_text(encoding="utf-8")

    # Medium-only report must pass with fail-on-risk=high
    med_report = tmp_path / "zap-med.json"
    med_report.write_text(
        json.dumps(
            {
                "@version": "2.16.0",
                "site": [
                    {
                        "@name": "http://frontend-test",
                        "alerts": [
                            {
                                "pluginid": "10055",
                                "name": "CSP Warning",
                                "riskcode": "2",
                                "confidence": "3",
                                "instances": [{"uri": "http://frontend-test/", "method": "GET"}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    rc_pass = mod.main(
        [
            "--input",
            str(med_report),
            "--output",
            str(tmp_path / "med.sarif"),
            "--fail-on-risk",
            "high",
        ]
    )
    assert rc_pass == 0


def test_prepare_zap_openapi_spec_downgrades_31_and_breaks_cycles():
    mod = _load_script_module("run_dast_zap")
    raw = {
        "openapi": "3.1.0",
        "info": {"title": "InfraTwin", "version": "0.2.0"},
        "paths": {
            "/api/v1/projects": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ExprNode"}
                                }
                            },
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "ExprNode": {
                    "type": "object",
                    "properties": {
                        "name": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                        "kind": {"const": "all"},
                        "child": {"$ref": "#/components/schemas/ExprNode"},
                    },
                }
            }
        },
    }
    converted = mod.prepare_zap_openapi_spec(raw, server_url="http://frontend-test/")
    assert converted["openapi"] == "3.0.3"
    assert converted["servers"] == [{"url": "http://frontend-test"}]
    assert "/api/v1/projects" in converted["paths"]
    expr = converted["components"]["schemas"]["ExprNode"]["properties"]
    assert expr["name"] == {"type": "string", "nullable": True}
    assert expr["kind"] == {"enum": ["all"]}
    assert expr["child"] == {"type": "object"}


def test_prepare_zap_openapi_spec_handles_live_infratwin_app_schema():
    from app.main import app

    mod = _load_script_module("run_dast_zap")
    raw = app.openapi()
    converted = mod.prepare_zap_openapi_spec(raw, server_url="http://frontend-test")
    assert converted["openapi"] == "3.0.3"
    assert converted["servers"] == [{"url": "http://frontend-test"}]
    assert len(converted["paths"]) == len(raw["paths"])
    assert mod._find_cyclic_schemas(converted["components"]["schemas"]) == set()
    serialized = json.dumps(converted)
    assert '"type": "null"' not in serialized


def test_fullstack_runner_rejects_non_loopback_urls_and_writes_junit(tmp_path: Path):
    mod = _load_script_module("run_fullstack_container_integration")
    with pytest.raises(ValueError, match="non-loopback"):
        mod._http_request("GET", "http://example.com/health/ready")

    junit = tmp_path / "fullstack.xml"
    mod._write_junit(
        junit,
        [
            mod.CaseResult(name="case_ok", duration_s=1.25),
            mod.CaseResult(name="case_fail", duration_s=0.5, error="boom <xml> & bad"),
        ],
    )
    xml = junit.read_text(encoding="utf-8")
    assert 'tests="2" failures="1"' in xml
    assert "boom &lt;xml&gt; &amp; bad" in xml
