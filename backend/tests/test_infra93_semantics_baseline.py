"""Regression and semantic-consistency tests for INFRA-93 (SIM-SEM-01..04).

Covers:
1. Dict-format relationship `functions` in threat_engine.py (assessment + diagram + enabled flag).
2. Automated schema compatibility between security YAML catalogs (rules.yaml, controls.yaml)
   and registry/loader.py (ComponentType & RelationshipType schemas).
3. Historical snapshot assessment isolation (zero mutation of live TrustBoundary / SecurityControlInstance)
   and strictly read-only GET handlers (zero DB writes on GET /assessments/{id} and /diagram).
4. Security report integrity: HTML needs_verification section, filtered KPI accuracy,
   CSV formula injection neutralization, and Markdown table escaping.
"""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest
import yaml
from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.db import SessionLocal
from app.domain.threat_engine import _extract_enabled_function_keys
from app.persistence.models import (
    ComponentType,
    RelationshipType,
    SecurityControlInstance,
    SecurityDiagramCode,
    TrustBoundary,
)
from tests.conftest import create_twin


SECURITY_DIR = Path(__file__).resolve().parents[1] / "registry" / "security"


def _save_model(client, twin_id: str, model: dict, expected_revision: int):
    res = client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={"expected_revision": expected_revision, **model},
    )
    assert res.status_code == 200, res.text
    return res.json()


@pytest.mark.security
def test_extract_enabled_function_keys_supports_dicts_and_strings():
    props = {
        "functions": [
            {"key": "mtls_enforcer", "name": "mTLS", "enabled": True, "params": {}},
            {"key": "owasp_waf_filter", "name": "WAF", "params": {"mode": "block"}},
            {"key": "rate_limiter", "name": "Disabled RL", "enabled": False, "params": {}},
            "tls_termination",
            {"key": "", "name": "Empty"},
        ]
    }
    keys = _extract_enabled_function_keys(props)
    assert keys == {"mtls_enforcer", "owasp_waf_filter", "tls_termination"}


@pytest.mark.security
@pytest.mark.integration
def test_dict_relationship_functions_do_not_crash_threat_engine_or_diagram(client):
    _p, _e, twin = create_twin(client, "DictFunctionsTwin")
    model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-1",
                "name": "Edge-Proxy",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": True,
                },
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "api-1",
                "name": "Payments-API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {
                    "network_zone": "app_internal",
                    "tls_enabled": True,
                    "auth_required": True,
                },
                "layout": {"x": 380, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": "rel-gw-api",
                "source": "gw-1",
                "target": "api-1",
                "type_key": "ROUTES_TO",
                "properties": {
                    "encryption_in_transit": "mtls",
                    "auth_mechanism": "mtls_cert",
                    "functions": [
                        {"key": "mtls_enforcer", "name": "mTLS Enforcer", "enabled": True, "params": {}},
                        {"key": "owasp_waf_filter", "name": "OWASP WAF", "enabled": True, "params": {"mode": "block"}},
                        {"key": "network_policy_egress", "name": "Disabled NetPol", "enabled": False, "params": {}},
                    ],
                },
            }
        ],
    }
    _save_model(client, twin["id"], model, expected_revision=0)

    res = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={})
    assert res.status_code == 201, res.text
    detail = res.json()
    aid = detail["assessment"]["id"]

    # Relationship controls CTL-MTLS-INTERNAL & CTL-WAF-EDGE should be inferred from dict functions/props,
    # while disabled network_policy_egress must NOT trigger CTL-NET-SEGMENTATION.
    ctrl_ids = {(c["control_id"], c["scope_kind"], c["target_id"], c["status"]) for c in detail["controls"]}
    assert ("CTL-MTLS-INTERNAL", "relationship", "rel-gw-api", "implemented") in ctrl_ids
    assert ("CTL-WAF-EDGE", "relationship", "rel-gw-api", "implemented") in ctrl_ids
    assert ("CTL-NET-SEGMENTATION", "relationship", "rel-gw-api", "implemented") not in ctrl_ids

    # Diagram payload must render enabled function keys as strings and detect encrypted/authenticated states
    diag_res = client.get(f"/api/v1/twins/{twin['id']}/security/assessments/{aid}/diagram")
    assert diag_res.status_code == 200, diag_res.text
    diag = diag_res.json()
    edge = next(e for e in diag["edges"] if e["id"] == "rel-gw-api")
    assert edge["functions"] == ["mtls_enforcer", "owasp_waf_filter"]
    assert edge["tls_state"] == "encrypted"
    assert edge["auth_state"] == "authenticated"


@pytest.mark.security
@pytest.mark.integration
def test_security_yaml_catalog_keys_match_registry_loader_schemas(client):
    """Verify every relationship type, component property, and relationship property referenced in
    rules.yaml and controls.yaml actually exists in registry/loader.py schemas."""
    with SessionLocal() as db:
        comp_types = list(db.scalars(select(ComponentType)))
        rel_types = list(db.scalars(select(RelationshipType)))

    valid_rel_keys = {rt.key for rt in rel_types}
    all_comp_props: set[str] = set()
    for ct in comp_types:
        all_comp_props.update((ct.schema or {}).get("properties", {}).keys())

    all_rel_props: dict[str, dict] = {}
    for rt in rel_types:
        for pname, pspec in ((rt.schema or {}).get("properties") or {}).items():
            all_rel_props[pname] = pspec
    # Runtime-validated edge property handled by validation.py
    valid_rel_prop_names = set(all_rel_props.keys()) | {"functions"}

    rules_doc = yaml.safe_load((SECURITY_DIR / "rules.yaml").read_text(encoding="utf-8"))
    controls_doc = yaml.safe_load((SECURITY_DIR / "controls.yaml").read_text(encoding="utf-8"))
    threats_doc = yaml.safe_load((SECURITY_DIR / "threats.yaml").read_text(encoding="utf-8"))

    assert rules_doc["catalog_version"] == "1.1.0"
    assert controls_doc["catalog_version"] == "1.1.0"
    assert threats_doc["catalog_version"] == "1.1.0"

    # 1. Check rules.yaml
    for rule in rules_doc["rules"]:
        rid = rule["id"]
        sel = rule.get("target_selector") or {}
        cond = rule.get("trigger_conditions") or {}
        scope = rule["scope_kind"]

        for rtype in sel.get("rel_types") or []:
            assert rtype in valid_rel_keys, f"Rule {rid} references unknown relationship type {rtype!r}"
        for rtype in cond.get("rel_types") or []:
            assert rtype in valid_rel_keys, f"Rule {rid} condition references unknown relationship type {rtype!r}"

        if scope == "component":
            if "field" in cond:
                assert cond["field"] in all_comp_props, (
                    f"Component rule {rid} condition field {cond['field']!r} missing from ComponentType schemas"
                )
            for ri in rule.get("required_inputs") or []:
                field = ri["field"]
                assert field in all_comp_props, (
                    f"Component rule {rid} required_input {field!r} missing from ComponentType schemas"
                )
        elif scope in ("relationship", "data_flow"):
            for ri in rule.get("required_inputs") or []:
                field = ri["field"]
                assert field in valid_rel_prop_names, (
                    f"{scope} rule {rid} required_input {field!r} missing from RelationshipType schemas"
                )

    # 2. Check controls.yaml
    for ctrl in controls_doc["controls"]:
        cid = ctrl["id"]
        sig = ctrl.get("property_signals") or {}

        for rtype in sig.get("neighbor_rel_types") or []:
            assert rtype in valid_rel_keys, f"Control {cid} references unknown neighbor_rel_type {rtype!r}"

        for key_name in ("component_bool_prop", "component_bool_false_prop"):
            if key_name in sig:
                assert sig[key_name] in all_comp_props, (
                    f"Control {cid} {key_name}={sig[key_name]!r} missing from ComponentType schemas"
                )
        for dict_key in ("component_min_prop", "component_eq_prop"):
            if isinstance(sig.get(dict_key), dict):
                field = sig[dict_key]["field"]
                assert field in all_comp_props, (
                    f"Control {cid} {dict_key}.field={field!r} missing from ComponentType schemas"
                )

        assert "relation_bool_prop" not in sig, (
            f"Control {cid} uses deprecated relation_bool_prop; use relation_prop_in matching loader.py"
        )
        prop_specs = []
        if isinstance(sig.get("relation_prop_in"), dict):
            prop_specs.append(sig["relation_prop_in"])
        if isinstance(sig.get("relation_props_in"), list):
            prop_specs.extend(sig["relation_props_in"])
        for spec in prop_specs:
            field = spec["field"]
            assert field in all_rel_props, (
                f"Control {cid} relation_prop_in field {field!r} missing from RelationshipType schemas"
            )
            enum_vals = set(all_rel_props[field].get("enum") or [])
            if enum_vals:
                for val in [*(spec.get("implemented_values") or []), *(spec.get("missing_values") or [])]:
                    assert val in enum_vals, (
                        f"Control {cid} relation_prop_in value {val!r} not in schema enum {sorted(enum_vals)}"
                    )


@pytest.mark.security
@pytest.mark.integration
def test_snapshot_assessment_does_not_mutate_live_twin_and_get_is_read_only(client):
    _p, _e, twin = create_twin(client, "SnapshotIsolationTwin")
    tid = twin["id"]

    # Revision 1: 1 public component (edge-1) with tls_enabled=False -> Snapshot S1
    m1 = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "edge-1",
                "name": "Public-Edge",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                },
                "layout": {"x": 80, "y": 100},
            }
        ],
        "relationships": [],
    }
    _save_model(client, tid, m1, expected_revision=0)
    snap_res = client.post(f"/api/v1/twins/{tid}/snapshots", json={"name": "rev1-baseline"})
    assert snap_res.status_code == 201, snap_res.text
    snap_id = snap_res.json()["id"]

    # Revision 2: harden edge-1 + add DB in data_restricted + authenticated encrypted edge
    m2 = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "edge-1",
                "name": "Public-Edge",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": True,
                    "waf_protected": True,
                },
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-2",
                "name": "Primary-PG",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "network_zone": "data_restricted",
                    "tls_enabled": True,
                    "encryption_at_rest": True,
                    "audit_logging": True,
                    "backup_enabled": True,
                },
                "layout": {"x": 420, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": "rel-auth-1",
                "source": "edge-1",
                "target": "db-2",
                "type_key": "AUTHENTICATES_VIA",
                "properties": {
                    "encryption_in_transit": "tls_1_3",
                    "auth_mechanism": "mtls_cert",
                },
            }
        ],
    }
    _save_model(client, tid, m2, expected_revision=1)

    # Run live assessment on rev 2 -> establishes live TrustBoundary & SecurityControlInstance state
    live_res = client.post(f"/api/v1/twins/{tid}/security/assessments", json={})
    assert live_res.status_code == 201, live_res.text
    live_detail = live_res.json()
    # Verify AUTHENTICATES_VIA is evaluated by RUL-REL-NO-TLS and CTL-DB-AUDIT detects audit_logging=True
    assert any(
        f["rule_id"] == "RUL-REL-NO-TLS" and f["target_relationship_id"] == "rel-auth-1"
        for f in live_detail["findings"]
    )
    assert any(
        c["control_id"] == "CTL-DB-AUDIT" and c["target_id"] == "db-2" and c["status"] == "implemented"
        for c in live_detail["controls"]
    )

    with SessionLocal() as db:
        live_boundaries_before = sorted(
            (b.id, b.code, b.boundary_type, tuple(sorted(b.member_component_ids or [])))
            for b in db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == tid))
        )
        live_controls_before = sorted(
            (c.id, c.control_id, c.scope_kind, c.target_id or "", c.status)
            for c in db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == tid))
        )
        live_comp_codes_before = sorted(
            (r.entity_kind, r.stable_key, r.code)
            for r in db.scalars(
                select(SecurityDiagramCode).where(
                    SecurityDiagramCode.twin_id == tid,
                    SecurityDiagramCode.entity_kind.in_(["component", "internal_resource"]),
                )
            )
        )

    # Run historical snapshot assessment against S1 (rev 1: only edge-1, tls_enabled=False)
    snap_a_res = client.post(
        f"/api/v1/twins/{tid}/security/assessments",
        json={"snapshot_id": snap_id},
    )
    assert snap_a_res.status_code == 201, snap_a_res.text
    snap_detail = snap_a_res.json()
    snap_aid = snap_detail["assessment"]["id"]
    assert snap_detail["assessment"]["snapshot_id"] == snap_id
    assert snap_detail["assessment"]["model_revision"] == 1
    assert set(snap_detail["component_codes"].keys()) == {"edge-1"}
    # Snapshot assessment must see edge-1 tls_enabled=False as confirmed
    edge_tls_snap = next(
        f for f in snap_detail["findings"] if f["rule_id"] == "RUL-CMP-TLS" and f["target_component_id"] == "edge-1"
    )
    assert edge_tls_snap["status"] == "confirmed"

    # Live twin boundaries, controls, and component codes MUST remain completely untouched!
    with SessionLocal() as db:
        live_boundaries_after = sorted(
            (b.id, b.code, b.boundary_type, tuple(sorted(b.member_component_ids or [])))
            for b in db.scalars(select(TrustBoundary).where(TrustBoundary.twin_id == tid))
        )
        live_controls_after = sorted(
            (c.id, c.control_id, c.scope_kind, c.target_id or "", c.status)
            for c in db.scalars(select(SecurityControlInstance).where(SecurityControlInstance.twin_id == tid))
        )
        live_comp_codes_after = sorted(
            (r.entity_kind, r.stable_key, r.code)
            for r in db.scalars(
                select(SecurityDiagramCode).where(
                    SecurityDiagramCode.twin_id == tid,
                    SecurityDiagramCode.entity_kind.in_(["component", "internal_resource"]),
                )
            )
        )
    assert live_boundaries_after == live_boundaries_before
    assert live_controls_after == live_controls_before
    assert live_comp_codes_after == live_comp_codes_before

    # Diagram for snapshot assessment must show pinned snapshot (only edge-1, not db-2)
    # AND GET endpoints must perform ZERO domain/security table writes (ignoring HTTP access telemetry)!
    mutations: list[tuple[str, str]] = []

    def _track_flush(session, _flush_context, _instances):
        for op_name, bucket in (("insert", session.new), ("update", session.dirty), ("delete", session.deleted)):
            for obj in bucket:
                cls_name = type(obj).__name__
                if cls_name == "StructuredEvent":
                    continue
                mutations.append((op_name, cls_name))

    event.listen(Session, "before_flush", _track_flush)
    try:
        get_det = client.get(f"/api/v1/twins/{tid}/security/assessments/{snap_aid}")
        assert get_det.status_code == 200, get_det.text
        assert set(get_det.json()["component_codes"].keys()) == {"edge-1"}

        get_diag = client.get(f"/api/v1/twins/{tid}/security/assessments/{snap_aid}/diagram")
        assert get_diag.status_code == 200, get_diag.text
        assert [n["id"] for n in get_diag.json()["nodes"]] == ["edge-1"]
    finally:
        event.remove(Session, "before_flush", _track_flush)

    assert mutations == [], f"GET assessment/diagram unexpectedly mutated domain/security tables: {mutations}"


@pytest.mark.security
@pytest.mark.integration
def test_security_reports_html_needs_verification_filtered_kpis_and_csv_safety(client):
    _p, _e, twin = create_twin(client, "ReportSafetyTwin")
    tid = twin["id"]

    # Include spreadsheet formula prefix and Markdown pipe in component name to verify sanitization
    model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "gw-formula",
                "name": "=CMD|' /C calc'!A0",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                    # waf_protected omitted -> needs_verification
                },
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-clean",
                "name": "Safe-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "network_zone": "data_restricted",
                    "tls_enabled": True,
                    "encryption_at_rest": True,
                    "backup_enabled": True,
                    "auth_required": True,
                },
                "layout": {"x": 420, "y": 100},
            },
        ],
        "relationships": [],
    }
    _save_model(client, tid, model, expected_revision=0)
    a_res = client.post(f"/api/v1/twins/{tid}/security/assessments", json={})
    assert a_res.status_code == 201, a_res.text
    detail = a_res.json()
    aid = detail["assessment"]["id"]
    total_all = len(detail["findings"])
    assert total_all >= 4

    # 1. HTML report MUST render `needs_verification` section with escaped HTML
    html_res = client.post(
        f"/api/v1/twins/{tid}/security/reports",
        json={
            "assessment_id": aid,
            "export_format": "html",
            "sections": ["executive_summary", "findings_register", "needs_verification"],
        },
    )
    assert html_res.status_code == 201, html_res.text
    html_content = html_res.json()["content"]
    assert "Elementy wymagające weryfikacji" in html_content
    assert "waf_protected" in html_content

    # 2. Filtered JSON report (status_filter=['confirmed']) MUST compute KPIs for filtered subset only
    json_res = client.post(
        f"/api/v1/twins/{tid}/security/reports",
        json={
            "assessment_id": aid,
            "export_format": "json",
            "status_filter": ["confirmed"],
            "sections": ["executive_summary", "findings_register"],
        },
    )
    assert json_res.status_code == 201, json_res.text
    parsed = json.loads(json_res.json()["content"])
    confirmed_count = len(parsed["findings"])
    assert confirmed_count >= 1
    assert confirmed_count < total_all
    exec_sum = parsed["executive_summary"]
    assert exec_sum["filtered"] is True
    assert exec_sum["total_findings"] == confirmed_count
    assert exec_sum["assessment_total_findings"] == total_all
    assert exec_sum["by_status"]["confirmed"] == confirmed_count
    assert exec_sum["by_status"]["needs_verification"] == 0
    assert exec_sum["by_status"]["mitigated"] == 0

    # 3. Filtered HTML report also reflects filtered KPIs (0 needs_verification when status_filter=['confirmed'])
    html_filt = client.post(
        f"/api/v1/twins/{tid}/security/reports",
        json={
            "assessment_id": aid,
            "export_format": "html",
            "status_filter": ["confirmed"],
            "sections": ["executive_summary"],
        },
    )
    assert html_filt.status_code == 201
    assert "Wymaga weryfikacji<b>0</b>" in html_filt.json()["content"]

    # 4. CSV export MUST neutralize formula injection in TargetName and Title
    csv_res = client.post(
        f"/api/v1/twins/{tid}/security/reports",
        json={
            "assessment_id": aid,
            "export_format": "csv",
            "component_ids": ["gw-formula"],
        },
    )
    assert csv_res.status_code == 201, csv_res.text
    rows = list(csv.DictReader(io.StringIO(csv_res.json()["content"])))
    assert rows
    formula_rows = [r for r in rows if "CMD" in r["TargetName"]]
    assert formula_rows
    for row in formula_rows:
        assert row["TargetName"].startswith("'="), f"CSV formula not neutralized: {row['TargetName']!r}"

    # 5. Markdown export escapes pipes in table cells
    md_res = client.post(
        f"/api/v1/twins/{tid}/security/reports",
        json={
            "assessment_id": aid,
            "export_format": "markdown",
            "sections": ["scope_and_architecture", "findings_register"],
        },
    )
    assert md_res.status_code == 201, md_res.text
    assert "\\|" in md_res.json()["content"]
