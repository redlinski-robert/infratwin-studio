"""Security & Regression Tests — spojnosc symulacji, higieny szablonow i ochrony przed regresjami."""
import pytest

P = "/api/v1"


@pytest.mark.regression
def test_regression_no_private_project_leaks_in_templates_or_registry(client):
    tpls = client.get(f"{P}/templates").json()
    assert len(tpls) >= 7
    for t in tpls:
        blob = f"{t['key']} {t['name']} {t['description']}".lower()
        assert "osint" not in blob, f"Unexpected private reference in template {t['key']}"


@pytest.mark.security
def test_security_ai_api_key_never_persisted_in_model_output(client):
    secret_key = "sk-test-super-secret-do-not-leak-12345"
    res = client.post(
        f"{P}/ai/assist",
        json={
            "model": {"schema_version": "0.1", "components": [], "relationships": []},
            "prompt": "Dodaj Nginx i FastAPI",
            "provider": "local",
            "api_key": secret_key,
        },
    )
    assert res.status_code == 200
    assert secret_key not in res.text


@pytest.mark.security
@pytest.mark.regression
def test_security_all_four_cost_models_ledger_invariant(client):
    tpl = client.get(f"{P}/templates/modular-web-app").json()
    m = tpl["model"]
    totals = {}
    for cm in ("conservative_direct", "fair_ale", "ponemon_ibm", "worst_case_stress"):
        res = client.post(
            f"{P}/simulations/attack",
            json={
                "model": m,
                "entry_component_ids": [],
                "selected_cve_ids": [],
                "include_misconfigurations": True,
                "attack_profile": "apt_data_exfiltration",
                "attacker_skill": "high",
                "cost_model": cm,
            },
        )
        assert res.status_code == 200, f"Cost model {cm} failed: {res.text}"
        data = res.json()
        expected = data["financial_impact"]["total_expected_loss_pln"]
        assert len(data["cost_ledger"]) >= 1
        assert abs(data["cost_ledger"][-1]["running_total_pln"] - expected) < 0.05
        totals[cm] = expected

    # Ordering invariant: conservative_direct <= ponemon_ibm <= worst_case_stress
    assert totals["conservative_direct"] <= totals["ponemon_ibm"] <= totals["worst_case_stress"]


@pytest.mark.regression
def test_regression_all_misconfigs_in_db_have_valid_doc_urls(client):
    data = client.get(f"{P}/misconfigurations", params={"limit": 1000}).json()
    assert data["stats"]["total"] >= 80
    for item in data["items"]:
        assert item["doc_url"].startswith("https://"), f"Missing doc_url on misconfig {item['code']}"
        assert item["default_doc_url"].startswith("https://")
        assert 0.0 < item["exploit_bonus"] <= 0.65


@pytest.mark.security
def test_security_xss_javascript_urls_rejected_across_all_forms(client):
    from conftest import create_twin

    _, _, t = create_twin(client)
    bad_urls = [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(document.cookie)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "https://example.com/a\r\nInjected: 1",
    ]
    for bad in bad_urls:
        # 1. Model component manual_url
        m1 = {
            "schema_version": "0.1",
            "components": [{"id": "n1", "name": "api", "type_key": "fastapi", "properties": {"manual_url": bad}}],
            "relationships": [],
        }
        assert client.put(f"{P}/twins/{t['id']}/model", json={**m1, "expected_revision": 0}).status_code == 422

        # 2. Model component misconfig_doc_urls
        m2 = {
            "schema_version": "0.1",
            "components": [{"id": "n1", "name": "rmq", "type_key": "rabbitmq", "properties": {"misconfig_doc_urls": {"RMQ_GUEST_DEFAULT": bad}}}],
            "relationships": [],
        }
        assert client.put(f"{P}/twins/{t['id']}/model", json={**m2, "expected_revision": 0}).status_code == 422

        # 3. Misconfigurations DB POST & PUT
        assert (
            client.post(
                f"{P}/misconfigurations",
                json={"code": "XSS_TEST_01", "product_key": "rabbitmq", "title": "Test XSS URL", "doc_url": bad},
            ).status_code
            == 422
        )
        assert client.put(f"{P}/misconfigurations/RMQ_GUEST_DEFAULT", json={"doc_url": bad}).status_code == 422

        # 4. Vulnerabilities DB manual CVE references
        assert (
            client.post(
                f"{P}/vulnerabilities",
                json={
                    "cve_id": "CVE-2025-88888",
                    "title": "XSS Ref Test",
                    "product_key": "postgresql",
                    "references": [bad],
                },
            ).status_code
            == 422
        )


@pytest.mark.security
def test_security_ssrf_blocked_in_discovery_and_ai_llm(client):
    ssrf_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://postgres:5432/",
        "http://neo4j:7474/",
        "http://0.0.0.0:8000/",
        "http://user:pass@example.com/api",
        "file:///etc/passwd",
    ]
    for bad in ssrf_urls:
        r_disc = client.post(
            f"{P}/discovery/probe",
            json={
                "component_type_key": "rabbitmq",
                "component_type_version": 1,
                "connector": "rabbitmq_api",
                "mode": "live_api",
                "endpoint_url": bad,
            },
        )
        assert r_disc.status_code == 422, f"Discovery should block SSRF URL {bad}, got {r_disc.status_code}"

        r_ai = client.post(
            f"{P}/ai/assist",
            json={
                "model": {"schema_version": "0.1", "components": [], "relationships": []},
                "prompt": "Dodaj Nginx",
                "provider": "openai_compatible",
                "base_url": bad,
            },
        )
        assert r_ai.status_code == 422, f"AI should block SSRF base_url {bad}, got {r_ai.status_code}"


@pytest.mark.security
def test_security_crlf_and_gemini_path_injection_blocked(client):
    # CRLF in discovery bearer_token
    r_crlf = client.post(
        f"{P}/discovery/probe",
        json={
            "component_type_key": "rabbitmq",
            "component_type_version": 1,
            "connector": "rest_json",
            "mode": "live_api",
            "endpoint_url": "https://example.invalid/health",
            "auth_type": "bearer",
            "bearer_token": "tok\r\nX-Evil: 1",
        },
    )
    assert r_crlf.status_code == 422

    # Path/query injection in Gemini llm_model
    r_gem = client.post(
        f"{P}/ai/assist",
        json={
            "model": {"schema_version": "0.1", "components": [], "relationships": []},
            "prompt": "Dodaj Nginx",
            "provider": "gemini",
            "api_key": "fake-key",
            "llm_model": "../../other?evil=1",
        },
    )
    assert r_gem.status_code == 422


@pytest.mark.security
def test_security_custom_schema_rejects_redos_ref_and_null_bytes(client):
    from conftest import create_twin

    # $ref (potential remote ref) and pattern (potential ReDoS) rejected in custom type schemas
    for bad_field in ({"type": "string", "$ref": "http://169.254.169.254/schema"}, {"type": "string", "pattern": "(a+)+$"}):
        res = client.post(
            f"{P}/registry/components",
            json={
                "key": "evil_custom_type",
                "version": 1,
                "label": "Evil",
                "category": "Custom",
                "resource_role": "consumer",
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"x": bad_field},
                },
            },
        )
        assert res.status_code == 422

    # NUL byte rejected in component properties & control chars in names
    _, _, t = create_twin(client)
    m_nul = {
        "schema_version": "0.1",
        "components": [{"id": "n1", "name": "api", "type_key": "fastapi", "properties": {"description": "ok\x00evil"}}],
        "relationships": [],
    }
    rejected = client.put(f"{P}/twins/{t['id']}/model", json={**m_nul, "expected_revision": 0})
    assert rejected.status_code == 422
    assert rejected.headers["X-Content-Type-Options"] == "nosniff"
    assert client.get(f"{P}/projects", params={"q": "\x00"}).status_code == 422
    assert client.get(f"{P}/projects", params={"q": "%00"}).status_code == 200
    literal = r"Document the literal \u0000 escape"
    project = client.post(f"{P}/projects", json={"name": "Literal escape", "description": literal})
    assert project.status_code == 201
    assert project.json()["description"] == literal
    assert client.post(f"{P}/projects", json={"name": "Bad\nProject"}).status_code == 422


@pytest.mark.security
def test_security_terraform_hcl_export_escapes_injection(client):
    malicious_model = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "n1",
                "name": 'web" } resource "local_file" "pwn" { name = "${env.SECRET}"',
                "type_key": "nginx",
                "properties": {"version": '1.27" } provisioner "local-exec" {'},
            }
        ],
        "relationships": [],
    }
    res = client.post(f"{P}/iac/export", json={"model": malicious_model, "format": "terraform"})
    assert res.status_code == 200, res.text
    code = res.json()["code"]
    # Must remain safely quoted inside name/image strings and escape Terraform interpolation `${` -> `$${`
    assert 'provisioner "local-exec"' not in code or '\\"local-exec\\"' in code
    assert "$${env.SECRET}" in code


@pytest.mark.security
def test_security_http_response_headers_present(client):
    r = client.get("/health/live")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert r.headers.get("referrer-policy") == "no-referrer"
    assert "camera=()" in (r.headers.get("permissions-policy") or "")

    r_ai = client.post(
        f"{P}/ai/assist",
        json={"model": {"schema_version": "0.1", "components": [], "relationships": []}, "prompt": "Dodaj Redis", "provider": "local"},
    )
    assert r_ai.headers.get("cache-control") == "no-store"
