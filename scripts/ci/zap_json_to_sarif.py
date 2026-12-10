#!/usr/bin/env python3
"""Convert OWASP ZAP JSON report(s) into SARIF 2.1.0 and enforce risk severity gates.

Zero external dependencies (Python 3.12 stdlib only).
Produces GitHub Code Scanning-compatible SARIF (relative repo artifact paths so
`github/codeql-action/upload-sarif` accepts every result cleanly) plus an optional
Markdown Job Summary table.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

RISK_LEVEL_MAP: dict[str, int] = {
    "none": 99,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

RISK_LABELS: dict[int, str] = {
    3: "High",
    2: "Medium",
    1: "Low",
    0: "Informational",
}

SARIF_LEVELS: dict[int, str] = {
    3: "error",
    2: "warning",
    1: "note",
    0: "note",
}

SECURITY_SEVERITY: dict[int, str] = {
    3: "8.0",
    2: "5.5",
    1: "3.0",
    0: "1.0",
}

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def _strip_html(raw: str) -> str:
    if not raw:
        return ""
    cleaned = _TAG_RE.sub(" ", html.unescape(raw))
    return _WS_RE.sub(" ", cleaned).strip()


def _parse_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _artifact_uri_for_target(uri: str) -> str:
    parsed = urlparse(uri)
    path = parsed.path or "/"
    if path.startswith(("/api/", "/health/", "/openapi.json", "/docs")):
        return "backend/app/main.py"
    return "frontend/Caddyfile"


def zap_reports_to_sarif(
    report_paths: list[Path],
    *,
    tool_name: str = "OWASP ZAP DAST",
) -> tuple[dict[str, Any], dict[int, int], list[dict[str, Any]]]:
    """Convert one or more ZAP JSON files to a SARIF 2.1.0 dict plus risk counts."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    counts: dict[int, int] = {3: 0, 2: 0, 1: 0, 0: 0}
    findings: list[dict[str, Any]] = []
    zap_version = "stable"

    for path in report_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("@version"):
            zap_version = str(data["@version"])
        sites = data.get("site", []) if isinstance(data, dict) else []
        if isinstance(sites, dict):
            sites = [sites]

        for site in sites:
            site_name = str(site.get("@name", ""))
            alerts = site.get("alerts", []) or []
            for alert in alerts:
                plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "unknown")
                rule_id = f"ZAP-{plugin_id}"
                name = str(alert.get("name") or alert.get("alert") or rule_id)
                riskcode = max(0, min(3, _parse_int(alert.get("riskcode"), 0)))
                confidence = _parse_int(alert.get("confidence"), 0)
                cweid = _parse_int(alert.get("cweid"), -1)
                wascid = _parse_int(alert.get("wascid"), -1)
                desc = _strip_html(str(alert.get("desc", "")))
                solution = _strip_html(str(alert.get("solution", "")))
                reference = _strip_html(str(alert.get("reference", "")))

                if rule_id not in rules:
                    tags = ["security", "dast", "owasp-zap"]
                    if cweid > 0:
                        tags.append(f"external/cwe/cwe-{cweid}")
                    help_parts = [p for p in (desc, f"Solution: {solution}" if solution else "", reference) if p]
                    rules[rule_id] = {
                        "id": rule_id,
                        "name": name,
                        "shortDescription": {"text": name},
                        "fullDescription": {"text": desc or name},
                        "help": {"text": "\n\n".join(help_parts) or name},
                        "defaultConfiguration": {"level": SARIF_LEVELS[riskcode]},
                        "properties": {
                            "tags": tags,
                            "precision": "medium",
                            "security-severity": SECURITY_SEVERITY[riskcode],
                            "zap-plugin-id": plugin_id,
                            "zap-risk": RISK_LABELS[riskcode],
                            "zap-wasc-id": wascid,
                        },
                    }

                instances = alert.get("instances") or []
                if not instances:
                    instances = [{"uri": site_name or "/", "method": "GET", "param": "", "evidence": ""}]

                counts[riskcode] = counts.get(riskcode, 0) + 1
                findings.append(
                    {
                        "rule_id": rule_id,
                        "name": name,
                        "riskcode": riskcode,
                        "risk": RISK_LABELS[riskcode],
                        "confidence": confidence,
                        "instances": len(instances),
                        "source_report": path.name,
                    }
                )

                # Emit up to 5 representative instances per alert to keep SARIF concise
                for inst in instances[:5]:
                    target_uri = str(inst.get("uri") or site_name or "/")
                    method = str(inst.get("method") or "GET")
                    param = str(inst.get("param") or "")
                    evidence = str(inst.get("evidence") or "")[:200]
                    msg_parts = [f"[{RISK_LABELS[riskcode]}] {name} ({method} {target_uri})"]
                    if param:
                        msg_parts.append(f"param={param}")
                    if evidence:
                        msg_parts.append(f"evidence={evidence}")
                    results.append(
                        {
                            "ruleId": rule_id,
                            "level": SARIF_LEVELS[riskcode],
                            "message": {"text": " | ".join(msg_parts)},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {
                                            "uri": _artifact_uri_for_target(target_uri),
                                        },
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                            "properties": {
                                "target_uri": target_uri,
                                "http_method": method,
                                "param": param,
                                "riskcode": riskcode,
                                "confidence": confidence,
                                "source_report": path.name,
                            },
                        }
                    )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": zap_version,
                        "informationUri": "https://www.zaproxy.org/",
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": results,
            }
        ],
    }
    return sarif, counts, findings


def render_markdown_summary(
    title: str,
    counts: dict[int, int],
    findings: list[dict[str, Any]],
    *,
    fail_threshold: int,
) -> str:
    lines = [
        f"## {title}",
        "",
        "| Risk | Alert Count |",
        "|---|---|",
        f"| High | {counts.get(3, 0)} |",
        f"| Medium | {counts.get(2, 0)} |",
        f"| Low | {counts.get(1, 0)} |",
        f"| Informational | {counts.get(0, 0)} |",
    ]
    if findings:
        lines.extend(
            [
                "",
                "| Rule | Risk | Alert | Instances | Report |",
                "|---|---|---|---|---|",
            ]
        )
        for item in sorted(findings, key=lambda x: (-x["riskcode"], x["rule_id"])):
            lines.append(
                f"| `{item['rule_id']}` | `{item['risk']}` | {item['name']} | {item['instances']} | `{item['source_report']}` |"
            )
    blocking = [f for f in findings if f["riskcode"] >= fail_threshold]
    lines.append("")
    if blocking:
        lines.append(f"**Gate status:** FAILED ({len(blocking)} finding(s) at or above threshold).")
    else:
        lines.append("**Gate status:** PASSED (0 blocking findings).")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert OWASP ZAP JSON reports to SARIF 2.1.0 and evaluate risk gate.")
    parser.add_argument("--input", dest="inputs", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tool-name", default="OWASP ZAP DAST")
    parser.add_argument("--summary-md", type=Path, default=None)
    parser.add_argument("--summary-title", default="OWASP ZAP DAST Summary")
    parser.add_argument("--fail-on-risk", choices=tuple(RISK_LEVEL_MAP), default="high")
    args = parser.parse_args(argv)

    missing = [str(p) for p in args.inputs if not p.is_file()]
    if missing:
        print(f"Missing ZAP JSON input file(s): {', '.join(missing)}", file=sys.stderr)
        return 2

    sarif, counts, findings = zap_reports_to_sarif(args.inputs, tool_name=args.tool_name)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    threshold = RISK_LEVEL_MAP[args.fail_on_risk]
    summary_md = render_markdown_summary(
        args.summary_title, counts, findings, fail_threshold=threshold
    )
    if args.summary_md is not None:
        args.summary_md.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_md.open("a", encoding="utf-8") as fh:
            fh.write(summary_md)

    blocking = [f for f in findings if f["riskcode"] >= threshold]
    print(
        f"ZAP SARIF written to {args.output}: "
        f"High={counts.get(3, 0)} Medium={counts.get(2, 0)} Low={counts.get(1, 0)} Info={counts.get(0, 0)}"
    )
    if blocking:
        print(
            f"DAST gate FAILED ({len(blocking)} finding(s) >= {args.fail_on_risk}): "
            + ", ".join(f"{f['rule_id']} ({f['name']})" for f in blocking),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
