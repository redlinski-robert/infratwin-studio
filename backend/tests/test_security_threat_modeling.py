"""Unit and integration tests for Security & Threat Modeling module (STRIDE, YAML catalog,
stable C001/T001 codes, missing-info semantics, hierarchical blueprints, Security Diff,
What-If simulation, evidences, verification tests, and multi-format report generator)."""
import json
import pytest
from tests.conftest import create_twin


def _save_model(client, twin_id: str, model: dict, expected_revision: int):
    res = client.put(
        f"/api/v1/twins/{twin_id}/model",
        json={"expected_revision": expected_revision, **model},
    )
    assert res.status_code == 200, res.text
    return res.json()


@pytest.mark.security
@pytest.mark.integration
def test_security_catalog_yaml_seeded_and_extensible(client):
    res = client.get("/api/v1/security/catalog")
    assert res.status_code == 200
    data = res.json()
    assert data["catalog"]["version"] == "1.1.0"
    assert len(data["catalog"]["checksum_sha256"]) == 64
    assert len(data["threats"]) >= 20
    assert len(data["controls"]) >= 20
    assert len(data["rules"]) >= 20

    # Verify STRIDE + CWE/CAPEC/MITRE ATT&CK/D3FEND/OWASP ASVS/CIS mappings exist
    stride_cats = {t["stride_category"] for t in data["threats"]}
    assert stride_cats == {"S", "T", "R", "I", "D", "E"}
    sample = next(t for t in data["threats"] if t["id"] == "THR-T-001")
    for framework in ("cwe", "capec", "mitre_attack", "mitre_d3fend", "owasp_asvs", "cis"):
        assert sample["mappings"].get(framework), f"Missing {framework} mapping"

    # Verify all 5 rule scopes exist
    scopes = {r["scope_kind"] for r in data["rules"]}
    assert scopes == {"component", "relationship", "data_flow", "trust_boundary", "architecture_fragment"}

    # Extensibility: add custom threat, control, rule & verify reload preserves them
    ct = client.post(
        "/api/v1/security/catalog/threats",
        json={
            "id": "THR-CUST-901",
            "stride_category": "I",
            "title": "Niestandardowy wyciek kluczy API",
            "description": "Wyciek tokenu integracyjnego",
            "scope_kinds": ["component"],
            "mappings": {"cwe": ["CWE-798"]},
        },
    )
    assert ct.status_code == 201
    cc = client.post(
        "/api/v1/security/catalog/controls",
        json={
            "id": "CTL-CUST-901",
            "title": "Rotacja kluczy API co 30 dni",
            "effort_level": "low",
            "estimated_cost_pln": 900.0,
            "risk_reduction_weight": 0.4,
        },
    )
    assert cc.status_code == 201
    cr = client.post(
        "/api/v1/security/catalog/rules",
        json={
            "id": "RUL-CUST-901",
            "threat_id": "THR-CUST-901",
            "scope_kind": "component",
            "title": "Własna reguła kluczy API",
            "target_selector": {"type_keys": ["fastapi"]},
            "trigger_conditions": {"kind": "potential_unless_mitigated", "default_status": "potential"},
            "mitigating_control_ids": ["CTL-CUST-901"],
        },
    )
    assert cr.status_code == 201

    reloaded = client.post("/api/v1/security/catalog/reload")
    assert reloaded.status_code == 200
    after = client.get("/api/v1/security/catalog").json()
    assert any(t["id"] == "THR-CUST-901" and t["is_custom"] for t in after["threats"])
    assert any(c["id"] == "CTL-CUST-901" and c["is_custom"] for c in after["controls"])
    assert any(r["id"] == "RUL-CUST-901" and r["is_custom"] for r in after["rules"])


@pytest.mark.security
@pytest.mark.integration
def test_deterministic_stride_missing_info_and_zero_fabrication(client):
    _p, _e, twin = create_twin(client, "SecDeterminism")
    model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "edge-gw",
                "name": "Public-NGINX",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,  # Explicit confirmed problem
                    # waf_protected intentionally OMITTED -> must produce needs_verification, NEVER confirmed!
                },
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "core-db",
                "name": "Orders-PG",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "network_zone": "data_restricted",
                    "data_classification": "pii_rodo",
                    "backup_enabled": False,  # Explicit confirmed problem
                    # encryption_at_rest intentionally OMITTED -> must produce needs_verification!
                },
                "layout": {"x": 420, "y": 100},
            },
        ],
        "relationships": [
            {
                "id": "rel-dmz-db",
                "source": "edge-gw",
                "target": "core-db",
                "type_key": "READS_WRITES",
                "properties": {},
            }
        ],
    }
    _save_model(client, twin["id"], model, expected_revision=0)

    r1 = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={})
    assert r1.status_code == 201, r1.text
    a1 = r1.json()

    r2 = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={})
    assert r2.status_code == 201
    a2 = r2.json()

    # Determinism without LLM
    assert a1["assessment"]["input_hash_sha256"] == a2["assessment"]["input_hash_sha256"]
    assert [(f["code"], f["rule_id"], f["status"], f["residual_risk_score"]) for f in a1["findings"]] == [
        (f["code"], f["rule_id"], f["status"], f["residual_risk_score"]) for f in a2["findings"]
    ]

    # Zero fabrication: no fake evidences or fake verification tests generated automatically
    assert a1["evidences"] == []
    assert a1["verification_tests"] == []

    # Check missing-info rule: omitted waf_protected -> needs_verification with missing_inputs
    waf_finding = next(
        f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-PUB-WAF" and f["target_component_id"] == "edge-gw"
    )
    assert waf_finding["status"] == "needs_verification"
    assert any(m["field"] == "waf_protected" for m in waf_finding["missing_inputs"])

    # Check missing-info rule: omitted encryption_at_rest -> needs_verification
    enc_finding = next(
        f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-ENC-REST" and f["target_component_id"] == "core-db"
    )
    assert enc_finding["status"] == "needs_verification"
    assert any(m["field"] == "encryption_at_rest" for m in enc_finding["missing_inputs"])

    # Check explicit confirmed issues (tls_enabled=False, backup_enabled=False, DMZ->Data direct)
    tls_finding = next(
        f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-TLS" and f["target_component_id"] == "edge-gw"
    )
    assert tls_finding["status"] == "confirmed"

    dmz_data = next(f for f in a1["findings"] if f["rule_id"] == "RUL-TB-DMZ-TO-DATA")
    assert dmz_data["status"] == "confirmed"
    assert dmz_data["scope_kind"] == "trust_boundary"

    # Check every finding has audit metadata
    for f in a1["findings"]:
        assert f["code"].startswith("T")
        assert f["catalog_version"] == "1.1.0"
        assert f["rule_id"]
        assert f["data_sources"]

    # Check recommendations R001 generated with verification criteria
    assert len(a1["recommendations"]) >= 3
    for rec in a1["recommendations"]:
        assert rec["code"].startswith("R")
        assert rec["rationale"]
        assert rec["remediation_steps"]
        assert rec["verification_criteria"]
        assert rec["related_finding_codes"]


@pytest.mark.security
@pytest.mark.integration
def test_hierarchical_blueprint_resources_and_cross_blueprint_flows(client):
    _p, _e, twin = create_twin(client, "HierarchyThreatModel")
    model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "k8s-main",
                "name": "K8s-Prod",
                "type_key": "kubernetes",
                "type_version": 1,
                "properties": {"network_zone": "app_internal"},
                "layout": {"x": 100, "y": 100},
            },
            {
                "id": "pod-worker",
                "name": "orders-pod",
                "type_key": "k8s_pod",
                "type_version": 1,
                "parent_id": "k8s-main",
                "properties": {"privileged": True},
                "layout": {"x": 120, "y": 180},
            },
            {
                "id": "pg-main",
                "name": "PG-Prod",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"network_zone": "data_restricted", "tls_enabled": False},
                "layout": {"x": 450, "y": 100},
            },
            {
                "id": "pg-role-admin",
                "name": "app_admin_role",
                "type_key": "pg_role",
                "type_version": 1,
                "parent_id": "pg-main",
                "properties": {"superuser": True},
                "layout": {"x": 460, "y": 180},
            },
            {
                "id": "pg-tbl-customers",
                "name": "customers_pii",
                "type_key": "pg_table",
                "type_version": 1,
                "parent_id": "pg-main",
                "properties": {"row_level_security": False, "encrypted_columns": False},
                "layout": {"x": 460, "y": 240},
            },
        ],
        "relationships": [
            {
                "id": "rel-cross-bp",
                "source": "pod-worker",
                "target": "pg-tbl-customers",
                "type_key": "READS_WRITES",
                "properties": {"encryption_in_transit": "none", "auth_mechanism": "none"},
            }
        ],
    }
    _save_model(client, twin["id"], model, expected_revision=0)

    res = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={"include_internal_resources": True})
    assert res.status_code == 201, res.text
    det = res.json()

    # Main components have C001/C002, internal blueprint resources have C001.1 / C002.1 / C002.2
    codes = det["component_codes"]
    assert codes["k8s-main"].startswith("C") and "." not in codes["k8s-main"]
    assert codes["pg-main"].startswith("C") and "." not in codes["pg-main"]
    assert codes["pod-worker"].startswith(f"{codes['k8s-main']}.")
    assert codes["pg-role-admin"].startswith(f"{codes['pg-main']}.")
    assert codes["pg-tbl-customers"].startswith(f"{codes['pg-main']}.")

    # Internal resource findings + cross-blueprint data flow finding detected
    by_rule = {f["rule_id"]: f for f in det["findings"]}
    assert "RUL-BP-K8S-PRIV" in by_rule
    assert by_rule["RUL-BP-K8S-PRIV"]["status"] == "confirmed"
    assert by_rule["RUL-BP-K8S-PRIV"]["is_internal_resource"] is True
    assert by_rule["RUL-BP-K8S-PRIV"]["parent_component_id"] == "k8s-main"

    assert "RUL-BP-PG-SUPERUSER" in by_rule
    assert by_rule["RUL-BP-PG-SUPERUSER"]["status"] == "confirmed"
    assert by_rule["RUL-BP-PG-SUPERUSER"]["parent_component_id"] == "pg-main"

    assert "RUL-DF-CROSS-BLUEPRINT-DATA" in by_rule
    assert by_rule["RUL-DF-CROSS-BLUEPRINT-DATA"]["scope_kind"] == "data_flow"
    assert by_rule["RUL-DF-CROSS-BLUEPRINT-DATA"]["status"] == "confirmed"

    # Diagram toggling internal resources works cleanly without modifying model
    aid = det["assessment"]["id"]
    diag_all = client.get(f"/api/v1/twins/{twin['id']}/security/assessments/{aid}/diagram?include_internal_resources=true").json()
    diag_main = client.get(f"/api/v1/twins/{twin['id']}/security/assessments/{aid}/diagram?include_internal_resources=false").json()
    assert len(diag_all["nodes"]) == 5
    assert len(diag_main["nodes"]) == 2
    assert codes["k8s-main"] in diag_all["mermaid"]
    assert codes["pg-main"] in diag_all["mermaid"]


@pytest.mark.security
@pytest.mark.integration
def test_stable_codes_triage_carryover_and_security_diff(client):
    _p, _e, twin = create_twin(client, "RevisionDiffTwin")
    m1 = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "api-1",
                "name": "Orders-API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                    "waf_protected": False,
                    "auth_required": False,
                },
                "layout": {"x": 100, "y": 100},
            }
        ],
        "relationships": [],
    }
    _save_model(client, twin["id"], m1, expected_revision=0)
    a1 = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={}).json()
    code_api_rev1 = a1["component_codes"]["api-1"]
    tls_f1 = next(f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-TLS")
    dos_f1 = next(f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-PUB-DOS")

    # Triage DoS finding as accepted_risk
    tr = client.put(
        f"/api/v1/twins/{twin['id']}/security/findings/{dos_f1['id']}",
        json={"status": "accepted_risk", "triage_note": "Zaakceptowane dla środowiska DEV", "updated_by": "ciso"},
    )
    assert tr.status_code == 200
    assert tr.json()["status"] == "accepted_risk"

    # Revision 2: harden TLS & WAF and add a new SIEM component
    m2 = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "api-1",
                "name": "Orders-API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": True,
                    "waf_protected": True,
                    "auth_required": True,
                },
                "layout": {"x": 100, "y": 100},
            },
            {
                "id": "siem-1",
                "name": "Wazuh-SIEM",
                "type_key": "wazuh",
                "type_version": 1,
                "properties": {"network_zone": "management", "tls_enabled": True},
                "layout": {"x": 400, "y": 100},
            },
        ],
        "relationships": [
            {"id": "rel-mon", "source": "api-1", "target": "siem-1", "type_key": "MONITORED_BY", "properties": {}}
        ],
    }
    _save_model(client, twin["id"], m2, expected_revision=1)
    a2 = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={}).json()

    # Codes stayed completely stable across revisions!
    assert a2["component_codes"]["api-1"] == code_api_rev1
    tls_f2 = next(f for f in a2["findings"] if f["rule_id"] == "RUL-CMP-TLS" and f["target_component_id"] == "api-1")
    dos_f2 = next(f for f in a2["findings"] if f["rule_id"] == "RUL-CMP-PUB-DOS" and f["target_component_id"] == "api-1")
    assert tls_f2["code"] == tls_f1["code"]
    assert tls_f2["status"] == "mitigated"
    assert dos_f2["code"] == dos_f1["code"]
    assert dos_f2["status"] == "accepted_risk"
    assert "DEV" in dos_f2["triage_note"]

    # Cross-revision Security Diff
    diff = client.get(
        f"/api/v1/twins/{twin['id']}/security/assessments/{a1['assessment']['id']}/diff/{a2['assessment']['id']}"
    ).json()
    assert diff["base"]["model_revision"] == 1
    assert diff["target"]["model_revision"] == 2
    assert any(c["code"] == tls_f1["code"] and c["before_status"] == "confirmed" and c["after_status"] == "mitigated" for c in diff["changed_findings"])


@pytest.mark.security
@pytest.mark.integration
def test_controls_evidences_tests_whatif_and_multiformat_reports(client):
    _p, _e, twin = create_twin(client, "FullLifecycleTwin")
    model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "web-1",
                "name": "Shop-Web",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {"exposed_public": True, "network_zone": "public_dmz", "tls_enabled": False, "waf_protected": False},
                "layout": {"x": 80, "y": 100},
            },
            {
                "id": "db-1",
                "name": "Shop-DB",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {"network_zone": "data_restricted", "encryption_at_rest": False, "backup_enabled": False},
                "layout": {"x": 420, "y": 100},
            },
        ],
        "relationships": [
            {"id": "r-1", "source": "web-1", "target": "db-1", "type_key": "READS_WRITES", "properties": {}}
        ],
    }
    _save_model(client, twin["id"], model, expected_revision=0)
    a = client.post(f"/api/v1/twins/{twin['id']}/security/assessments", json={}).json()
    aid = a["assessment"]["id"]
    first_finding = a["findings"][0]

    # Manual trust boundary
    tb = client.post(
        f"/api/v1/twins/{twin['id']}/security/boundaries",
        json={"name": "Strefa PCI", "boundary_type": "custom", "member_component_ids": ["db-1"]},
    )
    assert tb.status_code == 201
    assert tb.json()["code"].startswith("TB")

    # Manual finding with XSS payload to verify HTML report escaping later
    mf = client.post(
        f"/api/v1/twins/{twin['id']}/security/findings",
        json={
            "assessment_id": aid,
            "threat_id": "THR-T-002",
            "scope_kind": "component",
            "target_component_id": "web-1",
            "status": "confirmed",
            "title": "Test <script>alert(1)</script> XSS",
            "rationale": "Ręcznie dodany scenariusz",
        },
    )
    assert mf.status_code == 201

    # Evidence CRUD
    ev = client.post(
        f"/api/v1/twins/{twin['id']}/security/evidences",
        json={
            "finding_id": first_finding["id"],
            "component_id": "web-1",
            "evidence_type": "config_extract",
            "title": "nginx.conf TLS extract",
            "source": "ansible",
            "content_excerpt": "ssl_protocols TLSv1.3;",
        },
    )
    assert ev.status_code == 201

    # Verification test MUST start in `not_run` (zero fabricated results)
    vt = client.post(
        f"/api/v1/twins/{twin['id']}/security/verification-tests",
        json={
            "finding_id": first_finding["id"],
            "title": "Sprawdzenie TLS 1.3 testssl",
            "test_method": "automated_scan",
            "expected_result": "TLS 1.3 only, no weak ciphers",
        },
    )
    assert vt.status_code == 201
    assert vt.json()["status"] == "not_run"

    vt_up = client.put(
        f"/api/v1/twins/{twin['id']}/security/verification-tests/{vt.json()['id']}",
        json={"status": "passed", "result_notes": "Wynik pozytywny po wdrożeniu"},
    )
    assert vt_up.status_code == 200
    assert vt_up.json()["status"] == "passed"

    # Local AI explanation works offline without LLM
    ex = client.post(
        f"/api/v1/twins/{twin['id']}/security/findings/{first_finding['id']}/ai-explain",
        json={"provider": "local"},
    )
    assert ex.status_code == 200
    assert ex.json()["provider"] == "local"
    assert ex.json()["advisory_only"] is True

    # What-If control simulation (non-destructive)
    sim = client.post(
        f"/api/v1/twins/{twin['id']}/security/assessments/{aid}/simulate-controls",
        json={
            "overrides": [
                {"control_id": "CTL-WAF-EDGE", "scope_kind": "twin", "status": "implemented", "effectiveness": 0.9},
                {"control_id": "CTL-TLS-TRANSIT", "scope_kind": "twin", "status": "implemented", "effectiveness": 0.9},
                {"control_id": "CTL-ENC-AT-REST", "scope_kind": "twin", "status": "implemented", "effectiveness": 0.9},
            ]
        },
    )
    assert sim.status_code == 200, sim.text
    sdata = sim.json()
    assert sdata["risk_saved_total"] > 0
    assert sdata["estimated_cost_pln"] > 0
    assert len(sdata["impacted_findings"]) >= 1

    # Multi-format Report Generator (MD, HTML, JSON, CSV)
    for fmt in ("markdown", "html", "json", "csv"):
        rep = client.post(
            f"/api/v1/twins/{twin['id']}/security/reports",
            json={"assessment_id": aid, "export_format": fmt},
        )
        assert rep.status_code == 201, rep.text
        body = rep.json()
        assert body["export_format"] == fmt
        assert body["content"]
        if fmt == "markdown":
            assert "```mermaid" in body["content"]
            assert "C001" in body["content"]
        elif fmt == "html":
            assert "<script>alert(1)</script>" not in body["content"]
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body["content"]
        elif fmt == "json":
            parsed = json.loads(body["content"])
            assert "findings" in parsed
            assert "audit_metadata" in parsed
        elif fmt == "csv":
            assert "Code,STRIDE,Status" in body["content"]


@pytest.mark.contract
@pytest.mark.regression
def test_manual_source_order_in_single_and_bulk_resolution(client, monkeypatch):
    payload = {"type_key": "rabbitmq", "label": "RabbitMQ"}
    url = "/api/v1/ai/resolve-manual"
    direct = client.post(url, json={**payload, "source_order": ["product_docs", "google", "duckduckgo"]})
    assert direct.status_code == 200, direct.text
    assert direct.json()["url"] == "https://www.rabbitmq.com/docs"
    assert [item["label"] for item in direct.json()["supplementary_sources"]] == ["Google", "DuckDuckGo"]

    google = client.post(url, json={**payload, "source_order": ["google", "product_docs"]})
    assert google.status_code == 200, google.text
    assert google.json()["url"].startswith("https://www.google.com/search?q=")

    invalid = client.post(url, json={**payload, "source_order": ["site:https://example.org"]})
    assert invalid.status_code == 422

    monkeypatch.setattr("app.domain.ai_assistant._probe_doc_url_status", lambda _: False)
    fallback = client.post(url, json={**payload, "source_order": ["product_docs", "duckduckgo", "owasp", "google"]})
    assert fallback.status_code == 200, fallback.text
    resolved = fallback.json()
    assert resolved["url"].startswith("https://duckduckgo.com/?q=")
    assert [item["label"] for item in resolved["supplementary_sources"]] == ["DuckDuckGo", "OWASP", "Google"]
    assert "site%3Aowasp.org" in resolved["supplementary_sources"][1]["url"]

    bulk = client.post("/api/v1/manuals/bulk-ai-resolve", json={
        "source_order": ["site:docs.example.org", "duckduckgo"],
        "dry_run": True,
        "limit": 1,
    })
    assert bulk.status_code == 200, bulk.text
    assert "site%3Adocs.example.org" in bulk.json()["results"][0]["after_url"]
    assert [item["label"] for item in bulk.json()["results"][0]["supplementary_sources"]] == ["docs.example.org", "DuckDuckGo"]


@pytest.mark.integration
@pytest.mark.regression
def test_manual_preview_applies_exact_selection_and_rejects_stale_batch(client, monkeypatch):
    base = "/api/v1/manuals"
    ids = ["component::rabbitmq", "component::postgresql"]

    def stored_links():
        return {item["id"]: item["doc_url"] for item in client.get(base).json()["items"] if item["id"] in ids}

    def preview(source):
        response = client.post(f"{base}/bulk-ai-resolve", json={
            "manual_ids": ids, "dry_run": True, "source_order": [source],
        })
        assert response.status_code == 200, response.text
        assert response.json()["updated"] == 2
        return [{key: item[key] for key in ("id", "expected_updated_at", "before_url", "after_url", "note")}
                for item in response.json()["results"]]

    before = stored_links()
    rabbit, = [item for item in preview("google") if item["id"] == "component::rabbitmq"]
    assert stored_links() == before

    def unexpected_resolve(*args, **kwargs):
        pytest.fail("Approval must store the URL from the preview without resolving it again")

    with monkeypatch.context() as patched:
        patched.setattr("app.domain.manuals_db.resolve_manual_with_ai", unexpected_resolve)
        approved = client.post(f"{base}/apply-ai-updates", json={"provider": "local", "changes": [rabbit]})
    assert approved.status_code == 200, approved.text
    assert approved.json()["updated"] == 1
    assert stored_links() == {**before, rabbit["id"]: rabbit["after_url"]}

    proposals = preview("duckduckgo")
    other, = [item for item in proposals if item["id"] == "component::postgresql"]
    edited = client.put(f"{base}/{other['id']}", json={"doc_url": other["before_url"], "notes": "Edited after preview"})
    assert edited.status_code == 200, edited.text
    current = stored_links()
    stale = client.post(f"{base}/apply-ai-updates", json={"provider": "local", "changes": proposals})
    assert stale.status_code == 409 and stored_links() == current


@pytest.mark.integration
@pytest.mark.regression
def test_bulk_manual_ai_only_proposes_higher_priority_sources(client, monkeypatch):
    from app.persistence.db import SessionLocal
    from app.persistence.models import DocumentationManual

    base = "/api/v1/manuals"
    urls = {
        "nginx": "https://nginx.org/en/docs/",
        "fastapi": "https://wiki.example.org/manual/fastapi",
        "kubernetes": "https://cloud.google.com/kubernetes-engine/docs",
        "caddy": "https://caddyserver.com/docs/",
        "redis": "https://www.google.pl/search?q=Redis",
        "rabbitmq": "https://duckduckgo.com/?q=RabbitMQ",
        "postgresql": "https://www.google.com/search?q=PostgreSQL+site%3Aowasp.org",
    }
    ids = [f"component::{product}" for product in urls]
    for product, url in urls.items():
        result = client.put(f"{base}/component::{product}", json={"doc_url": url})
        assert result.status_code == 200, result.text
    with SessionLocal.begin() as db:
        db.get(DocumentationManual, "component::caddy").doc_url = ""
    monkeypatch.setattr("app.domain.manuals_db._probe_single_url", lambda _: ("broken", 404))
    assert client.post(f"{base}/check-health", json={"manual_ids": ids}).status_code == 200

    attempted = {}

    def resolve_direct(req):
        attempted[req.type_key] = req.source_order
        if req.type_key == "redis":
            return {"url": "https://redis.io/docs/latest/", "note": "Dokumentacja produktu"}
        return None

    monkeypatch.setattr("app.domain.ai_assistant._resolve_direct_manual", resolve_direct)
    order = ["product_docs", "owasp", "duckduckgo", "google"]
    body = {"manual_ids": ids, "higher_priority_only": True, "source_order": order, "dry_run": False}
    proposal = client.post(f"{base}/bulk-ai-resolve", json=body)
    assert proposal.status_code == 200, proposal.text
    payload = proposal.json()
    assert payload["higher_priority_only"] is True
    assert payload["dry_run"] is True
    assert payload["source_order"] == order
    assert attempted == {"redis": order[:3], "rabbitmq": order[:2], "postgresql": order[:1]}
    assert payload["updated"] == 2 and payload["unchanged"] == 1 and payload["failed"] == 0
    rows = {row["id"]: row for row in payload["results"]}
    assert rows["component::redis"]["after_url"] == "https://redis.io/docs/latest/"
    assert "site%3Aowasp.org" in rows["component::rabbitmq"]["after_url"]
    postgres = rows["component::postgresql"]
    assert postgres["after_url"] == urls["postgresql"] and postgres["changed"] is False

    def stored():
        return {row["target_key"]: row["doc_url"] for row in client.get(base).json()["items"] if row["id"] in ids}

    assert stored() == urls
    changes = [{key: rows[manual_id][key] for key in ("id", "expected_updated_at", "before_url", "after_url", "note")}
               for manual_id in ("component::redis", "component::rabbitmq")]
    approval = {"provider": "local", "higher_priority_only": True, "source_order": order}
    downgrade = {**changes[1], "after_url": "https://www.google.com/search?q=RabbitMQ"}
    refused = client.post(f"{base}/apply-ai-updates", json={**approval, "changes": [changes[0], downgrade]})
    assert refused.status_code == 409 and stored() == urls
    applied = client.post(f"{base}/apply-ai-updates", json={**approval, "changes": [changes[0]]})
    assert applied.status_code == 200, applied.text
    assert stored() == {**urls, "redis": changes[0]["after_url"]}


@pytest.mark.contract
@pytest.mark.regression
def test_manual_health_does_not_treat_head_only_404_as_broken(monkeypatch):
    import httpx

    from app.domain import manuals_db

    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(manuals_db, "validate_outbound_url", lambda url, **kwargs: url)
    client_factory = httpx.Client
    requests = []

    def handle(request):
        requests.append(request.method)
        return httpx.Response(404 if request.method == "HEAD" else 200)

    monkeypatch.setattr(
        manuals_db.httpx, "Client",
        lambda **kwargs: client_factory(transport=httpx.MockTransport(handle), **kwargs),
    )
    assert manuals_db._probe_single_url("https://example.org/manual") == ("ok", 200)
    assert requests == ["HEAD", "GET"]


@pytest.mark.contract
@pytest.mark.regression
def test_manual_docs_prioritize_official_docs_over_duckduckgo(client):
    # 1. Every registered component type resolves to a direct official doc URL (never DuckDuckGo)
    comp_types = client.get("/api/v1/registry/components").json()
    by_key = {ct["key"]: ct["doc_url"] for ct in comp_types}
    for key, url in by_key.items():
        assert url.startswith("https://"), f"Invalid doc_url for {key}: {url}"
        assert "duckduckgo.com" not in url.lower(), f"Default doc_url must not use DuckDuckGo for {key}"

    # Verify previously fallback-only components now point to official vendor docs
    assert "odoo.com" in by_key["odoo_erp"]
    assert "djangoproject.com" in by_key["django_app"]
    assert "learn.microsoft.com" in by_key["dotnet_api"]
    assert "docs.konghq.com" in by_key["kong_gateway"]
    assert "docs.aws.amazon.com" in by_key["aws_rds"]
    assert "docs.sonarsource.com" in by_key["sonarqube"]

    # 2. Resolving a broken root URL picks secondary official security/hardening docs BEFORE DuckDuckGo
    r1 = client.post(
        "/api/v1/ai/resolve-manual",
        json={
            "target_kind": "component",
            "type_key": "postgresql",
            "label": "PostgreSQL",
            "category": "Database",
            "broken_url": "https://www.postgresql.org/docs/current/",
            "provider": "local",
        },
    )
    assert r1.status_code == 200, r1.text
    assert "postgresql.org/docs" in r1.json()["url"]
    assert "duckduckgo.com" not in r1.json()["url"]
    assert r1.json()["url"] != "https://www.postgresql.org/docs/current/"

    # 3. If current link is already a DuckDuckGo URL, AI resolver upgrades it back to direct official docs
    r2 = client.post(
        "/api/v1/ai/resolve-manual",
        json={
            "target_kind": "component",
            "type_key": "rabbitmq",
            "label": "RabbitMQ",
            "category": "Messaging",
            "broken_url": "https://duckduckgo.com/?q=RabbitMQ+official+documentation",
            "provider": "local",
        },
    )
    assert r2.status_code == 200, r2.text
    assert r2.json()["url"] == "https://www.rabbitmq.com/docs"

    # 4. DuckDuckGo is used ONLY as last resort when an unknown custom component exhausts direct docs
    r3 = client.post(
        "/api/v1/ai/resolve-manual",
        json={
            "target_kind": "component",
            "type_key": "custom_unknown_appliance_xyz",
            "label": "CustomApplianceXYZ",
            "category": "CustomUnknownCat",
            "broken_url": "https://www.cisecurity.org/controls",
            "provider": "local",
        },
    )
    assert r3.status_code == 200, r3.text
    assert "duckduckgo.com" in r3.json()["url"]


@pytest.mark.integration
@pytest.mark.contract
def test_manuals_database_crud_health_check_and_bulk_ai(client):
    # 1. Manuals DB is seeded with both components and misconfigurations
    listing = client.get("/api/v1/manuals")
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["stats"]["components"] >= 110
    assert body["stats"]["misconfigs"] >= 20
    assert body["stats"]["search_fallback"] == 0

    # 2. Global manual edit persists and propagates directly into /registry/components
    mid = "component::postgresql"
    upd = client.put(
        f"/api/v1/manuals/{mid}",
        json={"doc_url": "https://wiki.company.local/docs/postgres-17", "notes": "Firmowe wiki"},
    )
    assert upd.status_code == 200, upd.text
    assert upd.json()["is_custom"] is True
    assert upd.json()["doc_url"] == "https://wiki.company.local/docs/postgres-17"

    reg = client.get("/api/v1/registry/components").json()
    pg_type = next(ct for ct in reg if ct["key"] == "postgresql")
    assert pg_type["doc_url"] == "https://wiki.company.local/docs/postgres-17"

    # 3. Reset restores official default URL
    rst = client.post(f"/api/v1/manuals/{mid}/reset")
    assert rst.status_code == 200
    assert rst.json()["is_custom"] is False
    assert "postgresql.org/docs" in rst.json()["doc_url"]

    # 4. Health check works cleanly
    hc = client.post("/api/v1/manuals/check-health", json={"manual_ids": [mid, "component::rabbitmq"]})
    assert hc.status_code == 200, hc.text
    assert hc.json()["summary"]["checked"] == 2

    # 5. Bulk AI resolve upgrades a DuckDuckGo link back to direct official docs (both dry_run and apply)
    client.put(
        "/api/v1/manuals/component::rabbitmq",
        json={"doc_url": "https://duckduckgo.com/?q=rabbitmq+docs"},
    )
    dry = client.post(
        "/api/v1/manuals/bulk-ai-resolve",
        json={"manual_ids": ["component::rabbitmq"], "provider": "local", "dry_run": True},
    )
    assert dry.status_code == 200, dry.text
    assert dry.json()["updated"] == 1
    assert dry.json()["results"][0]["after_url"] == "https://www.rabbitmq.com/docs"

    apply_res = client.post(
        "/api/v1/manuals/bulk-ai-resolve",
        json={"manual_ids": ["component::rabbitmq"], "provider": "local", "dry_run": False},
    )
    assert apply_res.status_code == 200, apply_res.text
    assert apply_res.json()["updated"] == 1
    after = client.get("/api/v1/manuals?q=rabbitmq").json()
    rmq_item = next(i for i in after["items"] if i["id"] == "component::rabbitmq")
    assert rmq_item["doc_url"] == "https://www.rabbitmq.com/docs"
    assert rmq_item["is_search_fallback"] is False

    # 6. Bulk AI resolve preserves healthy official vendor manuals (does NOT downgrade to generic fallback)
    healthy = client.post(
        "/api/v1/manuals/bulk-ai-resolve",
        json={"manual_ids": ["component::postgresql", "component::rabbitmq"], "provider": "local", "dry_run": True},
    )
    assert healthy.status_code == 200, healthy.text
    assert healthy.json()["updated"] == 0
    assert healthy.json()["unchanged"] == 2
    for row_res in healthy.json()["results"]:
        assert row_res["changed"] is False
        assert row_res["after_url"] == row_res["before_url"]


