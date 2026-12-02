"""Security & Regression Tests - spojnosc symulacji, higieny szablonow i ochrony przed regresjami."""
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


@pytest.mark.security
@pytest.mark.regression
def test_security_rejects_control_bidi_pua_unicode_and_invalid_ids_across_endpoints(client):
    from conftest import create_twin

    bad_texts = [
        "\U000ee283,CåLãÒ5\x01@\u0083õÉ¥",
        "Nazwa\u0083C1Control",
        "Trojan\u202eOverride",
        "PrivateUse\ue001Box",
        "Soft\u00adHyphen",
        "Bell\x07Char",
    ]
    bad_ids = [
        "oAú»Ëð",
        "+0.0",
        "Êô\x01ó",
        "É\x07ø\x06O?Õé",
        "0\x01Ÿ",
        "O9ÐÃ\U000fbef3",
    ]

    for bad in bad_texts:
        assert (
            client.post(
                f"{P}/secrets",
                json={"name": bad, "kind": "generic", "value": "super-secret-value"},
            ).status_code
            == 422
        )
        assert client.post(f"{P}/projects", json={"name": bad}).status_code == 422
        assert (
            client.post(
                f"{P}/auth/users",
                json={"username": "valid_user_01", "display_name": bad, "password": "Password123!"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/security/catalog/threats",
                json={"id": "THR-BAD-001", "stride_category": "S", "title": bad},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/security/catalog/controls",
                json={"id": "CTL-BAD-001", "title": bad},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/security/catalog/rules",
                json={"id": "RUL-BAD-001", "threat_id": "THR-S-001", "title": bad},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/vulnerabilities",
                json={"cve_id": "CVE-2026-99901", "title": bad, "product_key": "postgresql"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/misconfigurations",
                json={"code": "MIS_BAD_01", "product_key": "postgresql", "title": bad},
            ).status_code
            == 422
        )

    for bad_id in bad_ids:
        assert (
            client.post(
                f"{P}/security/catalog/threats",
                json={"id": bad_id, "stride_category": "S", "title": "Poprawny tytuł zagrożenia"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/security/catalog/controls",
                json={"id": bad_id, "title": "Poprawny tytuł zabezpieczenia"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/security/catalog/rules",
                json={"id": bad_id, "threat_id": "THR-S-001", "title": "Poprawna reguła"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/vulnerabilities",
                json={"cve_id": bad_id, "title": "Poprawny opis podatności", "product_key": "postgresql"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{P}/misconfigurations",
                json={"code": bad_id, "product_key": "postgresql", "title": "Poprawny błąd konfiguracji"},
            ).status_code
            == 422
        )

    # Valid Polish names & catalog identifiers continue to work cleanly
    _, _, twin = create_twin(client, "Projekt Łódź - Produkcja")
    assert (
        client.post(
            f"{P}/twins/{twin['id']}/security/boundaries",
            json={"name": "Strefa\u0085Zła"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{P}/secrets",
            json={"name": "Klucz API Proxmox (Łódź / Żółć)", "kind": "proxmox_token", "value": "tok-123456"},
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{P}/security/catalog/threats",
            json={
                "id": "THR-VAL-901",
                "stride_category": "I",
                "title": "Wyciek poświadczeń (żółć / źródło)",
                "description": "Linia 1\nLinia 2 z poprawnym opisem.",
            },
        ).status_code
        == 201
    )


@pytest.mark.security
@pytest.mark.regression
def test_security_fuzz_guard_blocks_non_fuzz_environments_and_allows_fuzz(client, monkeypatch):
    from app.core.structured_logging import query_structured_events
    from app.db import SessionLocal

    # In dev, qa, staging, prod: /health/ready reports fuzz_allowed=False and fuzz markers are blocked with 403
    for env_name in ("dev", "qa", "staging", "prod"):
        monkeypatch.setenv("INFRATWIN_ENV", env_name)
        ready = client.get("/health/ready")
        assert ready.status_code == 200
        assert ready.json()["environment"] == env_name
        assert ready.json()["fuzz_allowed"] is False

        r_hdr = client.post(
            f"{P}/projects",
            headers={"X-InfraTwin-Fuzz": "1"},
            json={"name": f"Blocked-{env_name}"},
        )
        assert r_hdr.status_code == 403
        assert env_name in r_hdr.json()["detail"]

        r_ua = client.get(
            "/openapi.json",
            headers={"User-Agent": "schemathesis/3.39.0"},
        )
        assert r_ua.status_code == 403

    # Verify zero blocked projects were persisted and security.fuzz_blocked events were recorded
    projects = client.get(f"{P}/projects").json()
    assert not any(p["name"].startswith("Blocked-") for p in projects)
    with SessionLocal() as db:
        blocked_events = query_structured_events(db, action="security.fuzz_blocked", category="SECURITY")
        assert len(blocked_events) >= 4

    # In fuzz environment: /health/ready reports fuzz_allowed=True and fuzz requests succeed normally
    monkeypatch.setenv("INFRATWIN_ENV", "fuzz")
    ready_fuzz = client.get("/health/ready")
    assert ready_fuzz.status_code == 200
    assert ready_fuzz.json()["environment"] == "fuzz"
    assert ready_fuzz.json()["fuzz_allowed"] is True

    allowed = client.post(
        f"{P}/projects",
        headers={"X-InfraTwin-Fuzz": "1", "User-Agent": "schemathesis/3.39.0"},
        json={"name": "Allowed-Fuzz-Project"},
    )
    assert allowed.status_code == 201
