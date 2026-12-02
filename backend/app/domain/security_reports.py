"""Security Report Generator (Markdown / HTML / JSON / CSV) & Optional Assistive AI Interpretation.

Guarantees:
- Works 100% deterministically without any LLM.
- Optional AI interpretation is explicitly labeled as assistive commentary and NEVER alters findings, scores, evidences, or test results.
- Escapes all HTML entities cleanly to prevent XSS in exported HTML reports.
"""
from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.secrets import redact_text_secrets
from app.core.security import reject_control_chars, validate_llm_model_name, validate_outbound_url
from app.domain.security_schemas import AiExplainFindingRequest, GenerateReportRequest
from app.domain.threat_engine import (
    _summarize_findings,
    build_threat_diagram_payload,
    get_assessment_detail,
)
from app.persistence.models import Environment, Project, SecurityReport, ThreatAssessment, ThreatFinding, Twin


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _csv_safe(val: Any) -> Any:
    """Neutralize spreadsheet formula injection (CSV/Excel DDE) by prefixing dangerous string values."""
    if val is None or isinstance(val, (int, float)):
        return val
    text = str(val)
    if text and (
        text[0] in ("=", "+", "-", "@", "\t", "\r")
        or text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@"))
    ):
        return "'" + text
    return text


def _md_cell(val: Any) -> str:
    """Escape pipes and newlines inside Markdown table cells."""
    text = "" if val is None else str(val)
    return text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|").strip()


def _call_optional_llm_text(
    provider: str,
    api_key: str | None,
    base_url: str | None,
    llm_model: str | None,
    system_prompt: str,
    user_prompt: str,
) -> str | None:
    """Call optional external LLM for advisory interpretation; returns None cleanly if unavailable/local."""
    if provider == "local":
        return None
    try:
        with httpx.Client(timeout=20.0, follow_redirects=False) as client:
            if provider == "gemini":
                if not api_key:
                    return None
                clean_key = reject_control_chars(api_key.strip(), "api_key")
                model_name = validate_llm_model_name(llm_model or "gemini-2.5-flash")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
                resp = client.post(
                    url,
                    headers={"Content-Type": "application/json", "x-goog-api-key": clean_key},
                    json={
                        "system_instruction": {"parts": [{"text": system_prompt}]},
                        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                        "generationConfig": {"temperature": 0.2},
                    },
                )
                resp.raise_for_status()
                return str(resp.json()["candidates"][0]["content"]["parts"][0]["text"]).strip()
            else:
                base = validate_outbound_url(
                    (base_url or "https://api.openai.com/v1").rstrip("/"),
                    field_name="base_url",
                    allow_private=True,
                    block_internal_stack=True,
                ).rstrip("/")
                headers = {"Content-Type": "application/json"}
                if api_key:
                    headers["Authorization"] = f"Bearer {reject_control_chars(api_key.strip(), 'api_key')}"
                resp = client.post(
                    f"{base}/chat/completions",
                    headers=headers,
                    json={
                        "model": llm_model or "gpt-4o-mini",
                        "temperature": 0.2,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                return str(resp.json()["choices"][0]["message"]["content"]).strip()
    except Exception:
        return None


def explain_finding_with_optional_ai(
    db: Session,
    twin: Twin,
    finding: ThreatFinding,
    req: AiExplainFindingRequest,
) -> dict[str, Any]:
    """Generate an assistive interpretation for a finding. Works locally without LLM, or optionally calls LLM."""
    detail = get_assessment_detail(db, twin, finding.assessment_id)
    fview = next((f for f in detail["findings"] if f["id"] == finding.id), None)
    if not fview:
        raise ValueError("Finding not found in assessment")

    # Deterministic structured Polish interpretation (always available offline)
    mappings = fview.get("mappings") or {}
    cwe_str = ", ".join(mappings.get("cwe") or []) or "brak mapowania CWE"
    attck_str = ", ".join(mappings.get("mitre_attack") or []) or "brak mapowania ATT&CK"
    d3f_str = ", ".join(mappings.get("mitre_d3fend") or []) or "brak mapowania D3FEND"

    missing_txt = ""
    if fview["missing_inputs"]:
        fields = ", ".join(m.get("field", "") for m in fview["missing_inputs"])
        missing_txt = (
            f"\n\n**Wymagana weryfikacja danych wejściowych**: brak jednoznacznych informacji dla pól `{fields}`. "
            "Zgodnie z zasadą audytową brak danych nie oznacza automatycznie braku zabezpieczenia - należy zweryfikować konfigurację i dodać dowód."
        )

    local_text = (
        f"### Interpretacja ustalenia {fview['code']} ({fview['stride_label']})\n"
        f"- **Status**: {fview['status_label']} | **Krytyczność**: {fview['severity']} "
        f"(ryzyko wrodzone: {fview['inherent_risk_score']}, rezydualne: {fview['residual_risk_score']})\n"
        f"- **Cel**: {fview.get('target_component_code') or fview.get('target_boundary_code') or 'Architektura'} "
        f"{fview.get('target_component_name') or fview.get('target_boundary_name') or ''}\n"
        f"- **Uzasadnienie deterministyczne**: {fview['rationale']}\n"
        f"- **Kontekst standardów**: {cwe_str} | MITRE ATT&CK: {attck_str} | MITRE D3FEND: {d3f_str}.\n"
        f"- **Zastosowane zabezpieczenia**: "
        + (
            ", ".join(f"{c['code']} ({c['status']})" for c in fview["matched_controls"])
            if fview["matched_controls"]
            else "brak zidentyfikowanych zabezpieczeń w zakresie tej reguły."
        )
        + missing_txt
    )

    used_provider = "local"
    final_text = local_text
    if req.provider != "local":
        sys_prompt = (
            "Jesteś starszym architektem bezpieczeństwa aplikacji i infrastruktury. "
            "Wyjaśnij zwięźle po polsku znaczenie podanego ustalenia Threat Modeling, ryzyko biznesowe oraz kolejne kroki weryfikacji. "
            "NIE wymyślaj żadnych nowych podatności, CVE ani fałszywych dowodów - bazuj wyłącznie na przekazanych faktach."
        )
        user_prompt = json.dumps(
            {
                "code": fview["code"],
                "title": fview["title"],
                "stride": fview["stride_label"],
                "status": fview["status"],
                "severity": fview["severity"],
                "rationale": fview["rationale"],
                "evaluated_inputs": fview["evaluated_inputs"],
                "missing_inputs": fview["missing_inputs"],
                "matched_controls": fview["matched_controls"],
                "mappings": mappings,
            },
            ensure_ascii=False,
        )
        llm_out = _call_optional_llm_text(
            req.provider, req.api_key, req.base_url, req.llm_model, sys_prompt, user_prompt
        )
        if llm_out:
            final_text = llm_out
            used_provider = req.provider

    finding.ai_interpretation = final_text
    db.commit()
    return {
        "finding_id": finding.id,
        "code": finding.code,
        "provider": used_provider,
        "interpretation": final_text,
        "advisory_only": True,
    }


def _filter_findings_for_report(
    findings: list[dict[str, Any]],
    req: GenerateReportRequest,
    boundary_members: set[str] | None,
) -> list[dict[str, Any]]:
    out = []
    comp_set = set(req.component_ids) if req.component_ids else None
    stride_set = set(req.stride_filter) if req.stride_filter else None
    status_set = set(req.status_filter) if req.status_filter else None

    for f in findings:
        if not req.include_internal_resources and f.get("is_internal_resource"):
            continue
        if stride_set and f["stride_category"] not in stride_set:
            continue
        if status_set and f["status"] not in status_set:
            continue
        if comp_set is not None:
            aff = set(f.get("affected_component_ids") or [])
            if f.get("target_component_id"):
                aff.add(f["target_component_id"])
            if not (aff & comp_set):
                continue
        if boundary_members is not None:
            aff = set(f.get("affected_component_ids") or [])
            if f.get("target_component_id"):
                aff.add(f["target_component_id"])
            if f.get("target_boundary_id") != req.boundary_id and not (aff & boundary_members):
                continue
        out.append(f)
    return out


def generate_security_report(
    db: Session,
    twin: Twin,
    req: GenerateReportRequest,
) -> dict[str, Any]:
    """Generate and persist a structured Security & Threat Modeling report (MD / HTML / JSON / CSV)."""
    if req.assessment_id:
        assessment = db.get(ThreatAssessment, req.assessment_id)
        if not assessment or assessment.twin_id != twin.id:
            raise ValueError("Assessment not found")
    else:
        assessment = db.query(ThreatAssessment).filter(ThreatAssessment.twin_id == twin.id).order_by(
            ThreatAssessment.created_at.desc()
        ).first()
        if not assessment:
            raise ValueError("No threat assessment available for this twin. Run an assessment first.")

    env = db.get(Environment, twin.environment_id) if twin.environment_id else None
    proj = db.get(Project, twin.project_id) if twin.project_id else (db.get(Project, env.project_id) if env else None)
    env_name = env.name if env else (twin.legacy_environment_name or "Workspace")
    proj_name = proj.name if proj else "InfraTwin"

    detail = get_assessment_detail(db, twin, assessment.id)
    diagram = build_threat_diagram_payload(
        db, twin, assessment.id, include_internal_resources=req.include_internal_resources
    )

    boundary_members: set[str] | None = None
    if req.boundary_id:
        bmatch = next((b for b in detail["boundaries"] if b["id"] == req.boundary_id), None)
        if bmatch:
            boundary_members = set(bmatch["member_component_ids"])

    findings = _filter_findings_for_report(detail["findings"], req, boundary_members)
    finding_ids = {f["id"] for f in findings}
    is_filtered = bool(
        req.component_ids
        or req.boundary_id
        or req.stride_filter
        or req.status_filter
        or not req.include_internal_resources
    )
    recs = [
        r
        for r in detail["recommendations"]
        if (not is_filtered) or any(fid in finding_ids for fid in (r.get("related_finding_ids") or []))
    ]
    controls = detail["controls"]
    if req.component_ids or boundary_members is not None:
        scoped_targets: set[str] = set()
        if req.component_ids:
            scoped_targets.update(req.component_ids)
        if boundary_members is not None:
            scoped_targets.update(boundary_members)
        if req.boundary_id:
            scoped_targets.add(req.boundary_id)
        scoped_controls = [
            c for c in controls if c.get("scope_kind") == "twin" or (c.get("target_id") in scoped_targets)
        ]
    else:
        scoped_controls = controls

    scoped_boundaries = (
        [b for b in detail["boundaries"] if b["id"] == req.boundary_id]
        if req.boundary_id
        else detail["boundaries"]
    )
    evidences = detail["evidences"]
    tests = detail["verification_tests"]
    base_summary = detail["assessment"]["summary"]
    if is_filtered:
        summary = _summarize_findings(findings, scoped_controls, scoped_boundaries)
    else:
        summary = dict(base_summary)
    summary["filtered"] = is_filtered
    summary["assessment_total_findings"] = int(base_summary.get("total_findings", len(detail["findings"])))
    sections = list(dict.fromkeys(req.sections or []))
    report_title = req.title or f"Raport Threat Modeling - {proj_name} / {env_name} / {twin.name} (rew. {assessment.model_revision})"

    # Optional AI executive summary (strictly additive & advisory)
    ai_exec_note = ""
    if req.include_ai_summary:
        ai_exec_note = (
            f"Przeanalizowano {len(diagram['nodes'])} komponentów (w tym zasoby blueprintów: {'TAK' if req.include_internal_resources else 'NIE'}) "
            f"oraz {len(findings)} ustaleń STRIDE. Potwierdzonych ustaleń: {sum(1 for f in findings if f['status'] == 'confirmed')}, "
            f"wymagających weryfikacji: {sum(1 for f in findings if f['status'] == 'needs_verification')}, "
            f"ograniczonych zabezpieczeniami: {sum(1 for f in findings if f['status'] == 'mitigated')}."
        )
        if req.ai_provider != "local":
            llm_txt = _call_optional_llm_text(
                req.ai_provider,
                req.ai_api_key,
                req.ai_base_url,
                req.ai_llm_model,
                "Napisz krótkie (4-6 zdań) podsumowanie zarządcze po polsku dla raportu Threat Modeling wyłącznie na podstawie podanych metryk.",
                json.dumps({"summary": summary, "top_findings": [f["title"] for f in findings[:8]]}, ensure_ascii=False),
            )
            if llm_txt:
                ai_exec_note = llm_txt

    if req.export_format == "json":
        payload: dict[str, Any] = {
            "title": report_title,
            "project": proj_name,
            "environment": env_name,
            "twin": {"id": twin.id, "name": twin.name, "revision": assessment.model_revision},
            "sections": sections,
            "scope": {
                "include_internal_resources": req.include_internal_resources,
                "component_ids": req.component_ids,
                "boundary_id": req.boundary_id,
                "stride_filter": req.stride_filter,
                "status_filter": req.status_filter,
            },
        }
        if "executive_summary" in sections:
            payload["executive_summary"] = summary
            if ai_exec_note:
                payload["advisory_summary"] = ai_exec_note
        if "scope_and_architecture" in sections:
            payload["architecture"] = {
                "nodes": diagram["nodes"],
                "boundaries": diagram["boundaries"],
                "attack_paths": diagram["attack_paths"],
            }
        if "threat_diagram" in sections:
            payload["threat_diagram_mermaid"] = diagram["mermaid"]
        if "findings_register" in sections:
            payload["findings"] = findings
        if "needs_verification" in sections:
            payload["needs_verification"] = [f for f in findings if f["status"] == "needs_verification"]
        if "recommendations" in sections:
            payload["recommendations"] = recs
        if "controls_coverage" in sections:
            payload["controls"] = controls
        if "evidences_and_tests" in sections:
            payload["evidences"] = evidences
            payload["verification_tests"] = tests
        if "audit_metadata" in sections:
            payload["audit_metadata"] = {
                "assessment_id": assessment.id,
                "catalog_version": assessment.catalog_version,
                "catalog_checksum": assessment.catalog_checksum,
                "engine_version": assessment.engine_version,
                "input_hash_sha256": assessment.input_hash_sha256,
                "created_at": assessment.created_at.isoformat() if assessment.created_at else None,
            }
        content = json.dumps(payload, indent=2, ensure_ascii=False)

    elif req.export_format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Code",
                "STRIDE",
                "Status",
                "Severity",
                "Scope",
                "TargetCode",
                "TargetName",
                "InternalBlueprintResource",
                "Title",
                "InherentRisk",
                "ResidualRisk",
                "RuleID",
                "CatalogVersion",
                "MissingInputs",
                "CWE",
                "MITRE_ATTACK",
            ]
        )
        for f in findings:
            m = f.get("mappings") or {}
            writer.writerow(
                [
                    _csv_safe(f["code"]),
                    _csv_safe(f["stride_category"]),
                    _csv_safe(f["status"]),
                    _csv_safe(f["severity"]),
                    _csv_safe(f["scope_kind"]),
                    _csv_safe(f.get("target_component_code") or f.get("target_boundary_code") or ""),
                    _csv_safe(f.get("target_component_name") or f.get("target_boundary_name") or ""),
                    "YES" if f.get("is_internal_resource") else "NO",
                    _csv_safe(f["title"]),
                    f["inherent_risk_score"],
                    f["residual_risk_score"],
                    _csv_safe(f.get("rule_id") or "MANUAL"),
                    _csv_safe(f["catalog_version"]),
                    _csv_safe("; ".join(x.get("field", "") for x in (f.get("missing_inputs") or []))),
                    _csv_safe("; ".join(m.get("cwe") or [])),
                    _csv_safe("; ".join(m.get("mitre_attack") or [])),
                ]
            )
        content = buf.getvalue()

    elif req.export_format == "html":
        content = _render_html_report(
            report_title, proj_name, env_name, twin, assessment, sections, summary, ai_exec_note, diagram, findings, recs, controls, evidences, tests
        )
    else:
        content = _render_markdown_report(
            report_title, proj_name, env_name, twin, assessment, sections, summary, ai_exec_note, diagram, findings, recs, controls, evidences, tests
        )

    content = redact_text_secrets(content)

    row = SecurityReport(
        twin_id=twin.id,
        assessment_id=assessment.id,
        title=report_title[:240],
        environment_name=env_name,
        model_revision=assessment.model_revision,
        export_format=req.export_format,
        sections=sections,
        scope={
            "include_internal_resources": req.include_internal_resources,
            "component_ids": req.component_ids,
            "boundary_id": req.boundary_id,
            "stride_filter": req.stride_filter,
            "status_filter": req.status_filter,
        },
        content=content,
    )
    db.add(row)
    db.commit()
    return report_view(row, include_content=True)


def report_view(row: SecurityReport, include_content: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": row.id,
        "twin_id": row.twin_id,
        "assessment_id": row.assessment_id,
        "title": row.title,
        "environment_name": row.environment_name,
        "model_revision": row.model_revision,
        "export_format": row.export_format,
        "sections": list(row.sections or []),
        "scope": dict(row.scope or {}),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "content_length": len(row.content or ""),
    }
    if include_content:
        out["content"] = row.content or ""
    return out


def _render_markdown_report(
    title: str,
    proj_name: str,
    env_name: str,
    twin: Twin,
    assessment: ThreatAssessment,
    sections: list[str],
    summary: dict[str, Any],
    ai_exec_note: str,
    diagram: dict[str, Any],
    findings: list[dict[str, Any]],
    recs: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    evidences: list[dict[str, Any]],
    tests: list[dict[str, Any]],
) -> str:
    lines: list[str] = [
        f"# {title}",
        "",
        f"- **Projekt / Środowisko / Model**: `{proj_name}` / `{env_name}` / `{twin.name}`",
        f"- **Rewizja modelu**: `{assessment.model_revision}` | **Wersja katalogu zagrożeń**: `{assessment.catalog_version}`",
        f"- **ID analizy**: `{assessment.id}` | **Data**: `{assessment.created_at.isoformat() if assessment.created_at else ''}`",
        "",
    ]

    if "executive_summary" in sections:
        by_st = summary.get("by_status") or {}
        by_stride = summary.get("by_stride") or {}
        total_in_assessment = summary.get("assessment_total_findings", summary.get("total_findings", 0))
        scope_note = " (zakres filtrowany)" if summary.get("filtered") else ""
        lines.extend(
            [
                f"## 1. Podsumowanie wykonawcze{scope_note}",
                "",
                "| Metryka | Wartość |",
                "|---|---|",
                f"| Ustalenia w raporcie | **{len(findings)}** (łącznie w analizie: {total_in_assessment}) |",
                f"| Potwierdzone (`confirmed`) | **{by_st.get('confirmed', 0)}** |",
                f"| Wymagające weryfikacji (`needs_verification`) | **{by_st.get('needs_verification', 0)}** |",
                f"| Potencjalne (`potential`) | **{by_st.get('potential', 0)}** |",
                f"| Ograniczone zabezpieczeniami (`mitigated`) | **{by_st.get('mitigated', 0)}** |",
                f"| Zaakceptowane ryzyko (`accepted_risk`) | **{by_st.get('accepted_risk', 0)}** |",
                f"| Suma ryzyka wrodzonego / rezydualnego | **{summary.get('total_inherent_risk', 0)}** -> **{summary.get('total_residual_risk', 0)}** (redukcja {summary.get('risk_reduction_pct', 0)}%) |",
                f"| Pokrycie zabezpieczeniami | **{summary.get('control_coverage_pct', 0)}%** |",
                "",
                "**Rozkład STRIDE**: "
                + ", ".join(f"{k}={by_stride.get(k, 0)}" for k in ("S", "T", "R", "I", "D", "E")),
                "",
            ]
        )
        if ai_exec_note:
            lines.extend([f"> **Komentarz pomocniczy**: {ai_exec_note}", ""])

    if "scope_and_architecture" in sections:
        lines.extend(
            [
                "## 2. Zakres architektury i numeracja komponentów (C001)",
                "",
                "| Kod | Nazwa | Typ | Kategoria | Poziom | Granica zaufania | Ekspozycja |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for n in diagram["nodes"]:
            lvl = f"Zasób blueprintu ({n.get('parent_code') or '-'})" if n["is_internal"] else "Komponent główny"
            lines.append(
                f"| `{_md_cell(n['code'])}` | {_md_cell(n['name'])} | `{_md_cell(n['type_key'])}` | {_md_cell(n['category'])} | {_md_cell(lvl)} | `{_md_cell(n.get('boundary_code') or '-')}` | {'PUBLIC' if n['exposed_public'] else 'internal'} |"
            )
        lines.append("")

    if "threat_diagram" in sections:
        lines.extend(
            [
                "## 3. Numerowany diagram Threat Modeling (C001 / T001 / TB01)",
                "",
                "```mermaid",
                diagram["mermaid"],
                "```",
                "",
            ]
        )

    if "findings_register" in sections:
        lines.extend(
            [
                "## 4. Rejestr zagrożeń i ustaleń (T001)",
                "",
                "| Kod | STRIDE | Status | Krytyczność | Zakres | Cel | Tytuł | Ryzyko (W->R) | Reguła / Źródło |",
                "|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for f in findings:
            tgt = f"{f.get('target_component_code') or f.get('target_boundary_code') or '-'} {f.get('target_component_name') or f.get('target_boundary_name') or ''}".strip()
            lines.append(
                f"| `{_md_cell(f['code'])}` | `{_md_cell(f['stride_category'])}` | {_md_cell(f['status_label'])} | **{_md_cell(f['severity'])}** | `{_md_cell(f['scope_kind'])}` | {_md_cell(tgt)} | {_md_cell(f['title'])} | {f['inherent_risk_score']}->{f['residual_risk_score']} | `{_md_cell(f.get('rule_id') or 'MANUAL')}` |"
            )
        lines.append("")

    if "needs_verification" in sections:
        nv = [f for f in findings if f["status"] == "needs_verification"]
        lines.extend(["## 5. Elementy wymagające weryfikacji (brakujące dane wejściowe)", ""])
        if not nv:
            lines.append("_Brak pozycji wymagających uzupełnienia brakujących danych w wybranym zakresie._\n")
        else:
            for f in nv:
                miss = ", ".join(m.get("label") or m.get("field", "") for m in (f.get("missing_inputs") or []))
                lines.append(f"- **`{f['code']}` - {f['title']}**: brakujące dane: _{miss or 'wymaga potwierdzenia konfiguracji'}_")
            lines.append("")

    if "recommendations" in sections:
        lines.extend(["## 6. Zalecenia naprawcze (R001)", ""])
        if not recs:
            lines.append("_Brak aktywnych zaleceń naprawczych._\n")
        for r in recs:
            lines.extend(
                [
                    f"### {r['code']}: {r['title']} [{r['priority']}]",
                    f"- **Powiązane zagrożenia**: {', '.join(r['related_finding_codes'])}",
                    f"- **Uzasadnienie**: {r['rationale']}",
                    f"- **Oczekiwany efekt**: {r['expected_effect']} (szac. redukcja: {r['risk_reduction_pct']}%, wysiłek: `{r['effort_level']}`, koszt orientacyjny: {r['estimated_cost_pln']:.0f} PLN)",
                    "- **Proponowane działania**:",
                    *[f"  1. {step}" for step in (r.get("remediation_steps") or [])],
                    "- **Kryteria weryfikacji**:",
                    *[f"  - [ ] {crit}" for crit in (r.get("verification_criteria") or [])],
                    "",
                ]
            )

    if "controls_coverage" in sections:
        lines.extend(
            [
                "## 7. Rejestr zabezpieczeń (K001)",
                "",
                "| Kod | ID zabezpieczenia | Nazwa | Zakres | Cel | Status | Źródło | Skuteczność |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for c in controls:
            lines.append(
                f"| `{_md_cell(c['code'])}` | `{_md_cell(c['control_id'])}` | {_md_cell(c['control_title'])} | `{_md_cell(c['scope_kind'])}` | {_md_cell(c.get('target_code') or 'cały model')} | `{_md_cell(c['status'])}` | `{_md_cell(c['source'])}` | {int(c['effectiveness']*100)}% |"
            )
        lines.append("")

    if "evidences_and_tests" in sections:
        lines.extend(["## 8. Dowody audytowe i testy weryfikacyjne", ""])
        lines.append(f"- Zarejestrowane dowody: **{len(evidences)}**")
        for ev in evidences[:25]:
            lines.append(f"  - [{ev['evidence_type']}] **{ev['title']}** (źródło: `{ev['source']}`, zebrał: `{ev['collected_by']}`)")
        lines.append(f"- Zarejestrowane testy weryfikacyjne: **{len(tests)}**")
        for t in tests[:25]:
            lines.append(f"  - [{t['status']}] **{t['title']}** (metoda: `{t['test_method']}`, oczekiwany wynik: {t['expected_result']})")
        lines.append("")

    if "audit_metadata" in sections:
        lines.extend(
            [
                "## 9. Załącznik audytowy i powtarzalność analizy",
                "",
                f"- **Wersja silnika reguł**: `{assessment.engine_version}`",
                f"- **Wersja katalogu YAML**: `{assessment.catalog_version}`",
                f"- **SHA-256 katalogu**: `{assessment.catalog_checksum}`",
                f"- **SHA-256 danych wejściowych (`input_hash`)**: `{assessment.input_hash_sha256}`",
                "- **Analiza deterministyczna bez LLM**: `TAK`",
                "",
            ]
        )
    return "\n".join(lines)


def _render_html_report(
    title: str,
    proj_name: str,
    env_name: str,
    twin: Twin,
    assessment: ThreatAssessment,
    sections: list[str],
    summary: dict[str, Any],
    ai_exec_note: str,
    diagram: dict[str, Any],
    findings: list[dict[str, Any]],
    recs: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    evidences: list[dict[str, Any]],
    tests: list[dict[str, Any]],
) -> str:
    by_st = summary.get("by_status") or {}
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="pl"><head><meta charset="utf-8" />',
        f"<title>{_esc(title)}</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#111827;background:#fff;margin:28px;line-height:1.5;}",
        "h1{font-size:22px;border-bottom:2px solid #0f172a;padding-bottom:8px;margin-bottom:10px;}",
        "h2{font-size:16px;margin-top:24px;color:#0f172a;border-left:4px solid #2563eb;padding-left:8px;}",
        ".meta{color:#475569;font-size:13px;margin-bottom:18px;}",
        ".kpi-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:12px 0;}",
        ".kpi{border:1px solid #cbd5e1;border-radius:8px;padding:10px;background:#f8fafc;}",
        ".kpi b{display:block;font-size:18px;color:#0f172a;}",
        "table{width:100%;border-collapse:collapse;font-size:12px;margin:10px 0;}",
        "th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;}",
        "th{background:#f1f5f9;font-weight:600;}",
        ".badge{display:inline-block;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px;}",
        ".sev-CRITICAL{background:#fee2e2;color:#991b1b;} .sev-HIGH{background:#ffedd5;color:#9a3412;}",
        ".sev-MEDIUM{background:#fef3c7;color:#92400e;} .sev-LOW{background:#dcfce7;color:#166534;}",
        "pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;overflow:auto;font-size:11px;}",
        "@media print{body{margin:12mm;} .no-print{display:none;}}",
        "</style></head><body>",
        f"<h1>{_esc(title)}</h1>",
        f'<div class="meta">Projekt: <b>{_esc(proj_name)}</b> | Środowisko: <b>{_esc(env_name)}</b> | Model: <b>{_esc(twin.name)}</b> (rew. {_esc(assessment.model_revision)}) | Katalog: <code>{_esc(assessment.catalog_version)}</code></div>',
    ]

    if "executive_summary" in sections:
        parts.append("<h2>1. Podsumowanie wykonawcze</h2>")
        parts.append('<div class="kpi-grid">')
        parts.append(f'<div class="kpi">Potwierdzone ustalenia<b>{int(by_st.get("confirmed", 0))}</b></div>')
        parts.append(f'<div class="kpi">Wymaga weryfikacji<b>{int(by_st.get("needs_verification", 0))}</b></div>')
        parts.append(f'<div class="kpi">Ograniczone zabezp.<b>{int(by_st.get("mitigated", 0))}</b></div>')
        parts.append(f'<div class="kpi">Ryzyko rezydualne<b>{_esc(summary.get("total_residual_risk", 0))}</b></div>')
        parts.append("</div>")
        if ai_exec_note:
            parts.append(f"<p><i>Komentarz pomocniczy: {_esc(ai_exec_note)}</i></p>")

    if "scope_and_architecture" in sections:
        parts.append("<h2>2. Zakres architektury i numeracja (C001)</h2><table><thead><tr><th>Kod</th><th>Komponent</th><th>Typ</th><th>Poziom</th><th>Granica</th></tr></thead><tbody>")
        for n in diagram["nodes"]:
            lvl = f"Blueprint ({n.get('parent_code') or '-'})" if n["is_internal"] else "Główny"
            parts.append(f"<tr><td><code>{_esc(n['code'])}</code></td><td>{_esc(n['name'])}</td><td><code>{_esc(n['type_key'])}</code></td><td>{_esc(lvl)}</td><td><code>{_esc(n.get('boundary_code') or '-')}</code></td></tr>")
        parts.append("</tbody></table>")

    if "threat_diagram" in sections:
        parts.append("<h2>3. Numerowany diagram Threat Modeling (Mermaid)</h2>")
        parts.append(f"<pre>{_esc(diagram['mermaid'])}</pre>")

    if "findings_register" in sections:
        parts.append("<h2>4. Rejestr zagrożeń (T001)</h2><table><thead><tr><th>Kod</th><th>STRIDE</th><th>Status</th><th>Krytyczność</th><th>Cel</th><th>Tytuł</th><th>Ryzyko</th><th>Reguła</th></tr></thead><tbody>")
        for f in findings:
            tgt = f"{f.get('target_component_code') or f.get('target_boundary_code') or '-'} {f.get('target_component_name') or f.get('target_boundary_name') or ''}".strip()
            parts.append(
                f"<tr><td><code>{_esc(f['code'])}</code></td><td>{_esc(f['stride_category'])}</td><td>{_esc(f['status_label'])}</td>"
                f'<td><span class="badge sev-{_esc(f["severity"])}">{_esc(f["severity"])}</span></td>'
                f"<td>{_esc(tgt)}</td><td>{_esc(f['title'])}</td><td>{_esc(f['inherent_risk_score'])}→{_esc(f['residual_risk_score'])}</td><td><code>{_esc(f.get('rule_id') or 'MANUAL')}</code></td></tr>"
            )
        parts.append("</tbody></table>")

    if "needs_verification" in sections:
        nv = [f for f in findings if f["status"] == "needs_verification"]
        parts.append("<h2>5. Elementy wymagające weryfikacji (brakujące dane wejściowe)</h2>")
        if not nv:
            parts.append("<p><i>Brak pozycji wymagających uzupełnienia brakujących danych w wybranym zakresie.</i></p>")
        else:
            parts.append(
                "<table><thead><tr><th>Kod</th><th>Cel</th><th>Tytuł</th><th>Brakujące dane</th></tr></thead><tbody>"
            )
            for f in nv:
                tgt = f"{f.get('target_component_code') or f.get('target_boundary_code') or '-'} {f.get('target_component_name') or f.get('target_boundary_name') or ''}".strip()
                miss = "; ".join(
                    m.get("label") or m.get("field", "") for m in (f.get("missing_inputs") or [])
                ) or "wymaga potwierdzenia konfiguracji"
                parts.append(
                    f"<tr><td><code>{_esc(f['code'])}</code></td><td>{_esc(tgt)}</td>"
                    f"<td>{_esc(f['title'])}</td><td>{_esc(miss)}</td></tr>"
                )
            parts.append("</tbody></table>")

    if "recommendations" in sections:
        parts.append("<h2>6. Zalecenia naprawcze (R001)</h2><table><thead><tr><th>Kod</th><th>Priorytet</th><th>Zalecenie</th><th>Zagrożenia</th><th>Oczekiwany efekt</th><th>Kryteria weryfikacji</th></tr></thead><tbody>")
        for r in recs:
            crits = "; ".join(r.get("verification_criteria") or [])
            parts.append(
                f"<tr><td><code>{_esc(r['code'])}</code></td><td><b>{_esc(r['priority'])}</b></td><td><b>{_esc(r['title'])}</b><br/>{_esc(r['rationale'])}</td>"
                f"<td>{_esc(', '.join(r['related_finding_codes']))}</td><td>{_esc(r['expected_effect'])}</td><td>{_esc(crits)}</td></tr>"
            )
        parts.append("</tbody></table>")

    if "controls_coverage" in sections:
        parts.append("<h2>7. Rejestr zabezpieczeń (K001)</h2><table><thead><tr><th>Kod</th><th>ID</th><th>Zabezpieczenie</th><th>Status</th><th>Źródło</th></tr></thead><tbody>")
        for c in controls:
            parts.append(f"<tr><td><code>{_esc(c['code'])}</code></td><td><code>{_esc(c['control_id'])}</code></td><td>{_esc(c['control_title'])}</td><td>{_esc(c['status'])}</td><td>{_esc(c['source'])}</td></tr>")
        parts.append("</tbody></table>")

    if "evidences_and_tests" in sections:
        parts.append(f"<h2>8. Dowody ({len(evidences)}) i testy weryfikacyjne ({len(tests)})</h2>")
        if tests:
            parts.append("<table><thead><tr><th>Test</th><th>Metoda</th><th>Status</th><th>Oczekiwany wynik</th></tr></thead><tbody>")
            for t in tests:
                parts.append(f"<tr><td>{_esc(t['title'])}</td><td>{_esc(t['test_method'])}</td><td><b>{_esc(t['status'])}</b></td><td>{_esc(t['expected_result'])}</td></tr>")
            parts.append("</tbody></table>")

    if "audit_metadata" in sections:
        parts.append(
            f"<h2>9. Ślad audytowy</h2><p>Silnik: <code>{_esc(assessment.engine_version)}</code> | "
            f"Katalog: <code>{_esc(assessment.catalog_version)}</code> (SHA-256: <code>{_esc(assessment.catalog_checksum)}</code>) | "
            f"Input SHA-256: <code>{_esc(assessment.input_hash_sha256)}</code></p>"
        )

    parts.append("</body></html>")
    return "\n".join(parts)
