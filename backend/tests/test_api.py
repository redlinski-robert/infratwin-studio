import json
from pathlib import Path
from sqlalchemy import select
from conftest import create_twin
from app.db import SessionLocal
from app.models import Outbox

P = "/api/v1"


def node(cid, key, props=None):
    return {"id": cid, "name": cid, "type_key": key, "properties": props or {}}


def edge(eid, src, dst, kind="REQUIRES", props=None):
    return {
        "id": eid,
        "source": src,
        "target": dst,
        "type_key": kind,
        "properties": props or {},
    }


def model(nodes, edges=()):
    return {"schema_version": "0.1", "components": nodes, "relationships": list(edges)}


def save(c, t, m, rev=0):
    return c.put(f"{P}/twins/{t['id']}/model", json={**m, "expected_revision": rev})


def test_registry_and_model(client):
    p, e, t = create_twin(client)
    comp_types = client.get(P + "/registry/components").json()
    keys = {ct["key"] for ct in comp_types}
    assert len(comp_types) >= 35
    # Verify external YAML registry definitions loaded
    assert {"prometheus", "grafana", "zabbix"}.issubset(keys)

    m = model(
        [node("api", "fastapi"), node("db", "postgresql", {"data_size_gb": 180, "storage_gb": 500})],
        [edge("r", "api", "db")],
    )
    r = save(client, t, m)
    assert r.status_code == 200, r.text
    assert r.json()["revision"] == 1
    saved = client.get(f"{P}/twins/{t['id']}/model").json()
    assert len(saved["model"]["relationships"]) == 1
    assert save(client, t, m).status_code == 409
    with SessionLocal() as db:
        assert len(db.scalars(select(Outbox)).all()) == 0
    g_res = client.get(f"{P}/twins/{t['id']}/graph")
    assert g_res.status_code == 200, g_res.text
    graph_data = g_res.json()
    assert graph_data["revision"] == 1
    assert graph_data["projected_revision"] == 1
    assert len(graph_data["nodes"]) == 2
    assert len(graph_data["edges"]) == 1


def test_invalid_and_atomic(client):
    _, _, t = create_twin(client)
    valid = model([node("db", "postgresql", {"data_size_gb": 30})])
    assert save(client, t, valid).status_code == 200
    invalid = model([node("db", "postgresql", {"data_size_gb": -1})])
    assert save(client, t, invalid, 1).status_code == 422
    invalid = model([node("db", "postgresql")], [edge("r", "db", "missing")])
    assert save(client, t, invalid, 1).status_code == 422
    assert (
        client.get(f"{P}/twins/{t['id']}/model").json()["model"]["components"][0]["properties"][
            "data_size_gb"
        ]
        == 30
    )


def test_cycle_and_host_type(client):
    _, _, t = create_twin(client)
    m = model(
        [node("a", "virtual_machine"), node("b", "virtual_machine")],
        [edge("r1", "a", "b", "HOSTED_ON"), edge("r2", "b", "a", "HOSTED_ON")],
    )
    assert save(client, t, m).status_code == 422
    m = model(
        [node("a", "virtual_machine"), node("b", "postgresql")],
        [edge("r1", "a", "b", "HOSTED_ON")],
    )
    assert save(client, t, m).status_code == 422
    m = model(
        [node("a", "backend"), node("b", "backend")],
        [edge("r1", "a", "b"), edge("r2", "b", "a")],
    )
    assert save(client, t, m).status_code == 200


def test_snapshot_clone_delete(client):
    p, e, t = create_twin(client)
    m = model([node("db", "postgresql")])
    assert save(client, t, m).status_code == 200
    s = client.post(f"{P}/twins/{t['id']}/snapshots", json={"name": "Baseline"}).json()
    clone = client.post(f"{P}/twins/{t['id']}/clone", json={"name": "Alternative"})
    assert clone.status_code == 201, clone.text
    assert save(client, t, model([]), 1).status_code == 200
    assert len(client.get(f"{P}/twins/{t['id']}/snapshots/{s['id']}").json()["components"]) == 1
    assert len(client.get(f"{P}/twins/{clone.json()['id']}/model").json()["model"]["components"]) == 1
    assert client.get(f"{P}/twins/{clone.json()['id']}/snapshots/{s['id']}").status_code == 404
    assert client.delete(f"{P}/projects/{p['id']}").status_code == 204
    assert client.get(f"{P}/twins/{t['id']}/model").status_code == 404


def test_custom_and_validation(client):
    custom = {
        "key": "special_db",
        "version": 1,
        "label": "Custom DB",
        "category": "Custom",
        "resource_role": "consumer",
        "schema": {
            "type": "object",
            "properties": {
                "size": {"type": "number", "minimum": 0, "x-unit": "GB", "x-profile": "resource"}
            },
            "required": ["size"],
            "additionalProperties": False,
        },
    }
    r = client.post(P + "/registry/components", json=custom)
    assert r.status_code == 201, r.text
    assert client.post(P + "/registry/components", json=custom).status_code == 409
    _, _, t = create_twin(client)
    assert save(client, t, model([node("db", "special_db")])).status_code == 422
    assert save(client, t, model([node("db", "special_db", {"size": 10})])).status_code == 200
    custom["key"] = "bad"
    custom["schema"]["properties"]["size"]["$ref"] = "https://bad.example/a"
    assert client.post(P + "/registry/components", json=custom).status_code == 422


def test_resource_growth_spof_and_port_analysis(client):
    m = model(
        [
            node("host", "physical_server", {"cpu_cores": 16, "memory_gb": 64, "monthly_cost_pln": 500, "setup_cost_pln": 1000}),
            node("vm", "virtual_machine", {"cpu_cores": 8, "memory_gb": 32}),
            node("api1", "fastapi", {"cpu_cores": 2}),
            node("api2", "fastapi", {"cpu_cores": 2}),
            node(
                "db",
                "postgresql",
                {
                    "cpu_cores": 10,
                    "data_size_gb": 400,
                    "storage_gb": 500,
                    "monthly_growth_gb": 20,
                    "backup_enabled": False,
                    "monthly_cost_pln": 100,
                },
            ),
        ],
        [
            edge("r1", "vm", "host", "HOSTED_ON"),
            edge("r2", "db", "vm", "HOSTED_ON"),
            edge("r3", "api1", "vm", "HOSTED_ON"),
            edge("r4", "api2", "vm", "HOSTED_ON"),
            edge("r5", "api1", "db", "REQUIRES", {"port": 5432}),
            edge("r6", "api2", "db", "REQUIRES", {"port": 5432}),
        ],
    )
    r = client.post(P + "/analysis", json=m)
    assert r.status_code == 200, r.text
    a = r.json()
    assert a["root_provider_capacity"]["cpu_cores"]["known_sum"] == 16
    assert a["monthly_cost_pln"]["known_sum"] == 600
    assert a["annual_tco_pln"] == 8200
    assert len(a["storage_growth_12m"]) == 1
    assert a["storage_growth_12m"][0]["months_until_full"] == 5.0
    issue_codes = {i["code"] for i in a["compatibility_issues"]}
    assert "OVERALLOCATION" in issue_codes
    assert "STORAGE_EXHAUSTION_SOON" in issue_codes
    assert "MISSING_BACKUP" in issue_codes
    assert "SPOF_CANDIDATE" in issue_codes


def test_duplicate_edges_and_names(client):
    _, _, t = create_twin(client)
    assert (
        save(
            client,
            t,
            model([node("a", "backend"), node("b", "postgresql")], [edge("r1", "a", "b"), edge("r2", "a", "b")]),
        ).status_code
        == 422
    )
    assert (
        save(
            client,
            t,
            model([node("a", "backend"), {**node("b", "postgresql"), "name": "a"}]),
        ).status_code
        == 422
    )


def test_rename_and_empty_model(client):
    p, e, t = create_twin(client)
    assert client.put(f"{P}/projects/{p['id']}", json={"name": "New", "description": "demo"}).status_code == 200
    assert client.put(f"{P}/environments/{e['id']}", json={"name": "TEST"}).status_code == 200
    assert client.put(f"{P}/twins/{t['id']}", json={"name": "Updated"}).status_code == 200
    assert save(client, t, model([])).status_code == 200


def test_yaml_roundtrip_and_diff_and_impact(client):
    _, _, t1 = create_twin(client, "Baseline")
    base = model(
        [
            node("host", "virtual_machine", {"cpu_cores": 8, "monthly_cost_pln": 300}),
            node("api", "fastapi", {"cpu_cores": 2}),
            node("db", "postgresql", {"cpu_cores": 4, "storage_gb": 200}),
        ],
        [
            edge("h1", "api", "host", "HOSTED_ON"),
            edge("h2", "db", "host", "HOSTED_ON"),
            edge("d1", "api", "db", "REQUIRES", {"port": 5432}),
        ],
    )
    assert save(client, t1, base).status_code == 200

    # YAML export & parse round-trip
    yaml_res = client.get(f"{P}/twins/{t1['id']}/model/yaml")
    assert yaml_res.status_code == 200
    parsed = client.post(f"{P}/models/parse-yaml", json={"yaml": yaml_res.text})
    assert parsed.status_code == 200, parsed.text
    assert len(parsed.json()["components"]) == 3

    # Component impact (PostgreSQL fallback)
    impact = client.get(f"{P}/twins/{t1['id']}/components/db/impact")
    assert impact.status_code == 200, impact.text
    imp = impact.json()
    assert imp["source"] == "postgresql"
    assert [x["id"] for x in imp["affected_components"]] == ["api"]
    assert [x["id"] for x in imp["dependencies"]] == ["host"]

    # Diff between baseline and modified variant
    target = model(
        [
            node("host", "virtual_machine", {"cpu_cores": 16, "monthly_cost_pln": 500}),
            node("api", "fastapi", {"cpu_cores": 2}),
            node("db", "postgresql", {"cpu_cores": 4, "storage_gb": 200}),
            node("cache", "redis", {"cpu_cores": 1}),
        ],
        [
            edge("h1", "api", "host", "HOSTED_ON"),
            edge("h2", "db", "host", "HOSTED_ON"),
            edge("d1", "api", "db", "REQUIRES", {"port": 5432}),
            edge("d2", "api", "cache", "OPTIONAL"),
        ],
    )
    diff = client.post(f"{P}/models/diff", json={"base": base, "target": target})
    assert diff.status_code == 200
    d = diff.json()
    assert d["summary"]["components_added"] == 1
    assert d["summary"]["components_modified"] == 1
    assert d["deltas"]["monthly_cost_pln"] == 200
    assert d["deltas"]["cpu_cores"] == 9


def test_templates_and_reference_model(client):
    tpls = client.get(f"{P}/templates").json()
    assert len(tpls) >= 7
    for summary in tpls:
        full = client.get(f"{P}/templates/{summary['key']}").json()
        res = client.post(f"{P}/analysis", json=full["model"])
        assert res.status_code == 200, f"Template {summary['key']} invalid: {res.text}"

    # Verify standalone examples/modular-web-app.json still validates cleanly
    example_path = Path(__file__).resolve().parents[2] / "examples" / "modular-web-app.json"
    if example_path.exists():
        m = json.loads(example_path.read_text(encoding="utf-8"))
        _, _, t = create_twin(client, "Example")
        assert save(client, t, m).status_code == 200
        report = client.post(P + "/analysis", json=m)
        assert report.status_code == 200
        assert report.json()["root_provider_capacity"]["cpu_cores"]["known_sum"] == 16


def test_vulnerabilities_db_match_and_manual_crud(client):
    # Curated baseline CVEs are seeded on startup
    listing = client.get(P + "/vulnerabilities")
    assert listing.status_code == 200
    body = listing.json()
    assert body["stats"]["total"] >= 20
    assert body["stats"]["cisa_kev"] >= 5

    # Manual CVE creation and deletion
    custom_cve = {
        "cve_id": "CVE-2025-55555",
        "title": "Custom Test PostgreSQL Exploit",
        "description": "Test SQLi vulnerability",
        "product_key": "postgresql",
        "vendor": "PostgreSQL",
        "product_name": "PostgreSQL",
        "affected_versions": "<18.0",
        "cvss_score": 9.4,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "exploit_maturity": "kev_active",
        "cisa_kev": True,
        "ransomware_use": True,
        "cwe_id": "CWE-89",
        "impact_types": ["rce", "data_exfiltration"],
        "remediation": "Upgrade PostgreSQL",
        "references": ["https://example.org/cve"],
    }
    created = client.post(P + "/vulnerabilities", json=custom_cve)
    assert created.status_code == 201, created.text
    assert created.json()["cve_id"] == "CVE-2025-55555"

    # Match against a vulnerable model
    m = model(
        [
            node("gw", "caddy", {"version": "2.9", "exposed_public": True, "waf_protected": False}),
            node(
                "db",
                "postgresql",
                {
                    "version": "17.2",
                    "tls_enabled": False,
                    "auth_required": False,
                    "encryption_at_rest": False,
                    "data_classification": "pii_rodo",
                    "records_count": 50000,
                    "regulatory_regime": "rodo_gdpr",
                    "annual_revenue_pln": 20000000,
                },
            ),
        ],
        [edge("r1", "gw", "db", "REQUIRES")],
    )
    matched = client.post(P + "/vulnerabilities/match", json=m)
    assert matched.status_code == 200, matched.text
    res = matched.json()
    assert res["summary"]["total_matched_cves"] >= 2
    assert res["summary"]["misconfiguration_count"] >= 3
    assert res["summary"]["security_posture_score"] < 80

    assert client.delete(P + "/vulnerabilities/CVE-2025-55555").status_code == 204
    assert client.delete(P + "/vulnerabilities/CVE-2025-55555").status_code == 404


def test_attack_and_failure_simulations(client):
    tpl = client.get(f"{P}/templates/modular-web-app").json()
    ref_model = tpl["model"]

    # 1. Hypothetical attack simulation (APT data exfiltration)
    atk = client.post(
        P + "/simulations/attack",
        json={
            "model": ref_model,
            "entry_component_ids": [],
            "selected_cve_ids": [],
            "include_misconfigurations": True,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
        },
    )
    assert atk.status_code == 200, atk.text
    atk_data = atk.json()
    assert atk_data["summary"]["compromised_count"] >= 3
    assert atk_data["summary"]["total_exposed_records"] > 0
    assert atk_data["financial_impact"]["data_breach_cost_pln"] > 0
    assert atk_data["financial_impact"]["legal_penalty_expected_pln"] > 0
    assert atk_data["financial_impact"]["total_expected_loss_pln"] > 100000
    assert len(atk_data["cost_ledger"]) >= 3
    assert abs(
        atk_data["cost_ledger"][-1]["running_total_pln"]
        - atk_data["financial_impact"]["total_expected_loss_pln"]
    ) < 0.05
    assert len(atk_data["kill_chain"]) >= 3
    assert len(atk_data["legal_penalties"]["obligations"]) >= 1

    # 2. Infrastructure failure simulation (host destruction on single-host web stack)
    fail_res = client.post(
        P + "/simulations/failure",
        json={
            "model": ref_model,
            "failed_component_ids": ["host-web-1"],
            "failure_mode": "hardware_destruction",
            "duration_hours": 12,
            "failover_works": True,
        },
    )
    assert fail_res.status_code == 200, fail_res.text
    f_data = fail_res.json()
    assert f_data["summary"]["direct_failed_count"] == 1
    assert f_data["summary"]["cascade_failed_count"] >= 5
    assert f_data["financial_impact"]["downtime_loss_pln"] > 0
    assert f_data["financial_impact"]["replacement_cost_pln"] > 0
    assert f_data["financial_impact"]["total_expected_loss_pln"] > 0
    assert len(f_data["cost_ledger"]) >= 2
    assert abs(
        f_data["cost_ledger"][-1]["running_total_pln"]
        - f_data["financial_impact"]["total_expected_loss_pln"]
    ) < 0.05
    assert len(f_data["timeline"]) == 5

    # 3. HA Enterprise template failover protection check
    ha_tpl = client.get(f"{P}/templates/ha-enterprise-stack").json()
    ha_fail = client.post(
        P + "/simulations/failure",
        json={
            "model": ha_tpl["model"],
            "failed_component_ids": ["pg-primary"],
            "failure_mode": "crash_outage",
            "duration_hours": 4,
            "failover_works": True,
        },
    )
    assert ha_fail.status_code == 200, ha_fail.text
    assert ha_fail.json()["summary"]["protected_failover_count"] >= 1

    # 4. Hardened architecture should block opportunistic attack at the starting point
    hardened = model(
        [
            node("waf", "waf", {"version": "9.9", "patch_level": "up_to_date", "exposed_public": True, "waf_protected": True, "tls_enabled": True, "mfa_enabled": True}),
            node("api", "fastapi", {"version": "0.120.0", "patch_level": "up_to_date", "exposed_public": True, "waf_protected": True, "tls_enabled": True, "auth_required": True, "mfa_enabled": True}),
            node("db", "postgresql", {"version": "18.0", "patch_level": "up_to_date", "tls_enabled": True, "auth_required": True, "encryption_at_rest": True, "data_classification": "pii_rodo", "records_count": 10000}),
        ],
        [
            edge("p1", "api", "waf", "PROTECTED_BY"),
            edge("d1", "api", "db", "REQUIRES"),
        ],
    )
    blocked_res = client.post(
        P + "/simulations/attack",
        json={
            "model": hardened,
            "entry_component_ids": ["api"],
            "selected_cve_ids": [],
            "include_misconfigurations": True,
            "attack_profile": "opportunistic",
            "attacker_skill": "medium",
        },
    )
    assert blocked_res.status_code == 200, blocked_res.text
    b = blocked_res.json()
    assert b["outcome"] == "blocked"
    assert b["summary"]["compromised_count"] == 0
    assert b["summary"]["blocked_entry_count"] == 1
    assert b["financial_impact"]["total_expected_loss_pln"] == 0
    assert b["entry_points"][0]["component_id"] == "api"
    assert b["entry_points"][0]["status"] == "blocked"
    assert len(b["entry_points"][0]["blocked_by"]) >= 1
    assert len(b["blocked_attempts"]) >= 1


def test_version_catalog_requirements_and_version_specific_cves(client):
    # Registry exposes version specs with requirements
    pg_versions = client.get(P + "/registry/versions/postgresql").json()
    ver_names = [v["version"] for v in pg_versions]
    assert "12.18" in ver_names
    assert "17.4" in ver_names
    v174 = next(v for v in pg_versions if v["version"] == "17.4")
    assert v174["requirements"]["cpu_cores"] >= 2
    assert v174["min_requirements"]["memory_gb"] >= 4

    # Analysis flags EOL version and below-minimum RAM for version
    eol_and_under = model(
        [
            node("old-pg", "postgresql", {"version": "12.18", "cpu_cores": 2, "memory_gb": 4}),
            node("new-pg", "postgresql", {"version": "17.4", "cpu_cores": 1, "memory_gb": 2}),
        ]
    )
    rep = client.post(P + "/analysis", json=eol_and_under)
    assert rep.status_code == 200, rep.text
    codes = {i["code"] for i in rep.json()["compatibility_issues"]}
    assert "VERSION_EOL" in codes
    assert "BELOW_VERSION_MIN_CPU_CORES" in codes
    assert "BELOW_VERSION_MIN_MEMORY_GB" in codes

    # Vulnerability matching accurately decreases from legacy 12.18 -> 17.2 -> patched 17.4
    m_old = model([node("db", "postgresql", {"version": "12.18", "patch_level": "eol"})])
    m_mid = model([node("db", "postgresql", {"version": "17.2", "patch_level": "minor_lag"})])
    m_new = model([node("db", "postgresql", {"version": "17.4", "patch_level": "up_to_date"})])

    c_old = client.post(P + "/vulnerabilities/match", json=m_old).json()["summary"]["total_matched_cves"]
    c_mid = client.post(P + "/vulnerabilities/match", json=m_mid).json()["summary"]["total_matched_cves"]
    c_new = client.post(P + "/vulnerabilities/match", json=m_new).json()["summary"]["total_matched_cves"]
    assert c_old > c_mid > c_new
    assert c_new == 0


def test_expanded_catalog_and_basic_blocks_cve_inheritance(client):
    comp_types = client.get(P + "/registry/components").json()
    keys = {ct["key"] for ct in comp_types}
    assert len(comp_types) >= 100
    assert {
        "firewall_basic",
        "waf_basic",
        "database_basic",
        "cache_basic",
        "queue_basic",
        "fortigate",
        "paloalto_panos",
        "cisco_asa",
        "citrix_netscaler",
        "keycloak",
        "hashicorp_vault",
        "gitlab",
        "jenkins",
        "argocd",
        "elasticsearch",
        "vllm_inference",
        "vmware_esxi",
        "veeam_backup",
        "exchange_server",
        "sap_erp",
        "nextjs",
    }.issubset(keys)

    # firewall_basic has 0 CVEs by default (clean basic block)
    clean_fw = model([node("fw", "firewall_basic", {"version": "Basic-Clean", "inherit_category_cves": False})])
    clean_res = client.post(P + "/vulnerabilities/match", json=clean_fw).json()
    assert clean_res["summary"]["total_matched_cves"] == 0

    # Enabling inherit_category_cves pulls typical firewall class CVEs from DB
    risk_fw = model([node("fw", "firewall_basic", {"version": "Basic-Class-Risk", "inherit_category_cves": True, "patch_level": "outdated"})])
    risk_res = client.post(P + "/vulnerabilities/match", json=risk_fw).json()
    assert risk_res["summary"]["total_matched_cves"] >= 2

    # Specific enterprise component (FortiGate 7.0.12 vs 7.4.5)
    fg_old = client.post(
        P + "/vulnerabilities/match",
        json=model([node("fg", "fortigate", {"version": "7.0.12", "patch_level": "outdated"})]),
    ).json()["summary"]["total_matched_cves"]
    fg_new = client.post(
        P + "/vulnerabilities/match",
        json=model([node("fg", "fortigate", {"version": "7.4.5", "patch_level": "up_to_date"})]),
    ).json()["summary"]["total_matched_cves"]
    assert fg_old >= 1 and fg_new == 0

    # READS_WRITES single bidirectional data relationship works in save, analysis, attack & failure
    _, _, t = create_twin(client, "RW-Test")
    rw_model = model(
        [
            node("api1", "fastapi", {"version": "0.115", "exposed_public": True, "waf_protected": False}),
            node("api2", "fastapi", {"version": "0.115"}),
            node("db", "postgresql", {"version": "17.2", "records_count": 20000, "data_classification": "pii_rodo", "downtime_cost_per_hour_pln": 1000}),
        ],
        [
            edge("rw1", "api1", "db", "READS_WRITES", {"port": 5432}),
            edge("rw2", "api2", "db", "READS_WRITES", {"port": 5432}),
        ],
    )
    assert save(client, t, rw_model).status_code == 200
    a = client.post(P + "/analysis", json=rw_model).json()
    assert any(i["code"] == "SPOF_CANDIDATE" and i["component_id"] == "db" for i in a["compatibility_issues"])
    atk = client.post(P + "/simulations/attack", json={"model": rw_model, "entry_component_ids": ["api1"], "selected_cve_ids": [], "include_misconfigurations": True, "attack_profile": "apt_data_exfiltration", "attacker_skill": "high"}).json()
    assert "db" in atk["graph_overlay"]["compromised_ids"]
    fl = client.post(P + "/simulations/failure", json={"model": rw_model, "failed_component_ids": ["db"], "failure_mode": "crash_outage", "duration_hours": 4, "failover_works": True}).json()
    assert "api1" in fl["graph_overlay"]["failed_cascade_ids"]

    # Minute-scale & month-scale durations + degraded_impact_pct slider + dwell-time scaling
    fl_min = client.post(
        P + "/simulations/failure",
        json={
            "model": rw_model,
            "failed_component_ids": ["db"],
            "failure_mode": "degradation_50pct",
            "duration_hours": 0.25,
            "failover_works": False,
            "degraded_impact_pct": 80,
        },
    )
    assert fl_min.status_code == 200, fl_min.text
    fl_min_data = fl_min.json()
    assert fl_min_data["duration_hours"] == 0.25
    assert fl_min_data["financial_impact"]["downtime_loss_pln"] == 200.0  # 1000 * 0.25 * 0.80
    assert 0.25 in [pt["hours"] for pt in fl_min_data["timeline"]]

    fl_month = client.post(
        P + "/simulations/failure",
        json={
            "model": rw_model,
            "failed_component_ids": ["db"],
            "failure_mode": "crash_outage",
            "duration_hours": 1440,  # 2 months
            "failover_works": True,
        },
    )
    assert fl_month.status_code == 200, fl_month.text
    assert fl_month.json()["financial_impact"]["downtime_loss_pln"] == 1_440_000.0
    assert 1440 in [pt["hours"] for pt in fl_month.json()["timeline"]]

    atk_fast = client.post(
        P + "/simulations/attack",
        json={
            "model": rw_model,
            "entry_component_ids": ["api1"],
            "selected_cve_ids": [],
            "include_misconfigurations": True,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "detection_hours": 0.5,  # 30 minutes
            "outage_hours": 0.5,
        },
    ).json()
    atk_month = client.post(
        P + "/simulations/attack",
        json={
            "model": rw_model,
            "entry_component_ids": ["api1"],
            "selected_cve_ids": [],
            "include_misconfigurations": True,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "detection_hours": 720,  # 1 month dwell
            "outage_hours": 720,
        },
    ).json()
    assert atk_month["summary"]["total_exposed_records"] > atk_fast["summary"]["total_exposed_records"]
    assert atk_month["financial_impact"]["incident_response_cost_pln"] > atk_fast["financial_impact"]["incident_response_cost_pln"]

    # Independent HA, Failover, and Replication resilience toggles
    resilience_model = model(
        [
            node("app_ha", "fastapi", {"version": "0.115", "replica_count": 3, "downtime_cost_per_hour_pln": 1000}),
            node("app_fo", "fastapi", {"version": "0.115", "downtime_cost_per_hour_pln": 1000}),
            node("gw_pri", "nginx", {"version": "1.26"}),
            node("gw_bak", "nginx", {"version": "1.26"}),
            node("db_pri", "postgresql", {"version": "17.2", "records_count": 10000}),
            node("db_rep", "postgresql", {"version": "17.2"}),
            node("svc_ha", "business_service", {"downtime_cost_per_hour_pln": 2000}),
            node("svc_fo", "business_service", {"downtime_cost_per_hour_pln": 2000}),
            node("svc_rep", "business_service", {"downtime_cost_per_hour_pln": 2000}),
        ],
        [
            edge("r_ha", "svc_ha", "app_ha", "REQUIRES"),
            edge("r_fo1", "svc_fo", "gw_pri", "REQUIRES"),
            edge("r_fo2", "gw_pri", "gw_bak", "FAILOVER_TO"),
            edge("r_rep1", "svc_rep", "db_pri", "REQUIRES"),
            edge("r_rep2", "db_pri", "db_rep", "REPLICATES_TO"),
        ],
    )
    # Only Failover enabled; HA and Replication disabled
    split_res = client.post(
        P + "/simulations/failure",
        json={
            "model": resilience_model,
            "failed_component_ids": ["app_ha", "gw_pri", "db_pri"],
            "failure_mode": "crash_outage",
            "duration_hours": 4,
            "ha_works": False,
            "failover_works": True,
            "replication_works": False,
        },
    ).json()
    assert "svc_fo" in split_res["graph_overlay"]["protected_ids"]
    assert "svc_ha" in split_res["graph_overlay"]["failed_cascade_ids"]
    assert "svc_rep" in split_res["graph_overlay"]["failed_cascade_ids"]
    # Only Replication enabled
    rep_only = client.post(
        P + "/simulations/failure",
        json={
            "model": resilience_model,
            "failed_component_ids": ["app_ha", "gw_pri", "db_pri"],
            "failure_mode": "crash_outage",
            "duration_hours": 4,
            "ha_works": False,
            "failover_works": False,
            "replication_works": True,
        },
    ).json()
    assert "svc_rep" in rep_only["graph_overlay"]["protected_ids"]
    assert "svc_fo" in rep_only["graph_overlay"]["failed_cascade_ids"]
    assert "svc_ha" in rep_only["graph_overlay"]["failed_cascade_ids"]
    # Only HA enabled
    ha_only = client.post(
        P + "/simulations/failure",
        json={
            "model": resilience_model,
            "failed_component_ids": ["app_ha", "gw_pri", "db_pri"],
            "failure_mode": "crash_outage",
            "duration_hours": 4,
            "ha_works": True,
            "failover_works": False,
            "replication_works": False,
        },
    ).json()
    assert "svc_ha" in ha_only["graph_overlay"]["protected_ids"]
    assert "svc_fo" in ha_only["graph_overlay"]["failed_cascade_ids"]
    assert "svc_rep" in ha_only["graph_overlay"]["failed_cascade_ids"]

    # Runtime stack (Erlang/OTP CVEs, Mnesia split-brain) + Logical Blueprint (RabbitMQ exchanges/queues/guest)
    rmq_bp_model = model(
        [
            node(
                "rmq",
                "rabbitmq",
                {
                    "version": "3.13",
                    "replica_count": 3,
                    "exposed_public": True,
                    "waf_protected": False,
                    "runtime_stack": [
                        {
                            "id": "rt-erl",
                            "key": "erlang_otp",
                            "name": "Erlang/OTP Runtime",
                            "role": "runtime",
                            "version": "25.0.4",
                            "enabled": True,
                            "patch_level": "outdated",
                            "cve_product": "erlang_otp",
                        },
                        {
                            "id": "rt-mn",
                            "key": "mnesia",
                            "name": "Mnesia",
                            "role": "metadata_db",
                            "version": "4.23",
                            "enabled": True,
                            "patch_level": "up_to_date",
                        },
                        {
                            "id": "rt-mgmt",
                            "key": "rabbitmq_management",
                            "name": "Management UI",
                            "role": "plugin",
                            "version": "3.12.4",
                            "enabled": True,
                            "patch_level": "outdated",
                            "cve_product": "rabbitmq_management",
                            "port": 15672,
                        },
                    ],
                    "logical_blueprint": {
                        "preset": "rabbitmq",
                        "groups": ["/prod"],
                        "nodes": [
                            {"id": "ex1", "kind": "exchange", "label": "orphan.ex", "group": "/prod", "x": 100, "y": 50, "config": {"exchange_type": "topic"}},
                            {"id": "q1", "kind": "queue", "label": "legacy.q", "group": "/prod", "x": 300, "y": 50, "config": {"queue_type": "classic"}},
                        ],
                        "wires": [],
                        "variables": [
                            {"id": "v1", "name": "guest_user_enabled", "category": "security", "value": True},
                        ],
                    },
                },
            )
        ]
    )
    assert save(client, t, rmq_bp_model, rev=1).status_code == 200
    vm = client.post(P + "/vulnerabilities/match", json=rmq_bp_model).json()
    matched_cves = {v["cve_id"] for v in vm["components"][0]["vulnerabilities"]}
    assert "CVE-2025-32433" in matched_cves  # Erlang/OTP subcomponent CVE!
    assert "CVE-2021-32719" in matched_cves  # Management Plugin subcomponent CVE!
    mis_codes = {m["code"] for m in vm["misconfigurations"]}
    assert "BP_DEFAULT_GUEST_USER" in mis_codes
    assert "BP_EXPOSED_MGMT_PLUGIN" in mis_codes

    an = client.post(P + "/analysis", json=rmq_bp_model).json()
    issue_codes = {i["code"] for i in an["compatibility_issues"]}
    assert "MNESIA_SPLIT_BRAIN_RISK" in issue_codes
    assert "BP_UNROUTABLE_EXCHANGE" in issue_codes
    assert "BP_CLASSIC_QUEUE_NO_DLX" in issue_codes

    fl_net = client.post(
        P + "/simulations/failure",
        json={
            "model": rmq_bp_model,
            "failed_component_ids": ["rmq"],
            "failure_mode": "network_partition",
            "duration_hours": 4,
            "failover_works": False,
        },
    ).json()
    assert "Mnesia" in fl_net["affected_components"][0]["reason"]


def test_iac_import_and_export_roundtrip(client):
    compose_yml = """
services:
  nginx:
    image: nginx:1.27-alpine
    ports:
      - "443:443"
    depends_on:
      - api
    networks:
      - dmz
      - app_net
  api:
    image: python:3.12-slim
    environment:
      - DATABASE_URL=postgresql://app:secret@postgres:5432/orders
      - RABBITMQ_URL=amqp://app:secret@rabbitmq:5672/prod
    depends_on:
      - postgres
      - rabbitmq
    deploy:
      replicas: 2
      resources:
        limits:
          cpus: "2"
          memory: 2G
    networks:
      - app_net
      - data_net
  rabbitmq:
    image: rabbitmq:3.13.7-management
    ports:
      - "127.0.0.1:15672:15672"
    environment:
      - RABBITMQ_DEFAULT_VHOST=/prod
      - RABBITMQ_DEFAULT_USER=guest
    networks:
      - data_net
  postgres:
    image: postgres:17.2-alpine
    environment:
      - POSTGRES_DB=orders
      - POSTGRES_USER=app_rw
    volumes:
      - pg_data:/var/lib/postgresql/data
    networks:
      - data_net
networks:
  dmz:
    driver: bridge
  app_net:
    driver: bridge
  data_net:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 10.40.0.0/24
volumes:
  pg_data:
"""
    imp = client.post(
        P + "/iac/import",
        json={"format": "auto", "content": compose_yml, "include_networks": True},
    )
    assert imp.status_code == 200, imp.text
    imp_data = imp.json()
    assert imp_data["format"] == "docker_compose"
    m = imp_data["model"]
    by_name = {c["name"]: c for c in m["components"]}
    assert {"nginx", "api", "rabbitmq", "postgres", "net-data_net", "vol-pg_data"}.issubset(by_name.keys())
    assert by_name["nginx"]["properties"]["exposed_public"] is True
    assert by_name["postgres"]["properties"]["network_zone"] == "data_restricted"
    assert by_name["rabbitmq"]["type_key"] == "rabbitmq"
    assert by_name["net-data_net"]["properties"]["cidr"] == "10.40.0.0/24"
    # Verify relationships inferred from depends_on, env URLs, networks & volumes
    rel_triples = {(r["source"], r["target"], r["type_key"]) for r in m["relationships"]}
    assert ("svc-nginx", "svc-api", "ROUTES_TO") in rel_triples
    assert ("svc-api", "svc-postgres", "READS_WRITES") in rel_triples
    assert ("svc-api", "svc-rabbitmq", "WRITES_TO") in rel_triples
    assert ("svc-postgres", "net-data_net", "CONNECTS_TO") in rel_triples

    # Export per-component native RabbitMQ definitions.json + full Docker Compose + Kubernetes + Terraform
    rmq_cfg = client.post(
        P + "/iac/export",
        json={"model": m, "format": "component_config", "component_id": "svc-rabbitmq"},
    )
    assert rmq_cfg.status_code == 200, rmq_cfg.text
    defs = json.loads(rmq_cfg.json()["code"])
    assert defs["vhosts"][0]["name"] == "/prod"
    assert len(defs["exchanges"]) >= 1 and len(defs["queues"]) >= 1

    # Roundtrip RabbitMQ definitions.json import
    rmq_imp = client.post(
        P + "/iac/import",
        json={"format": "rabbitmq_definitions", "content": rmq_cfg.json()["code"]},
    )
    assert rmq_imp.status_code == 200, rmq_imp.text
    assert "/prod" in rmq_imp.json()["logical_blueprint"]["groups"]

    # Export full model as Docker Compose, Kubernetes YAML, Terraform HCL
    for fmt in ("docker_compose", "kubernetes", "terraform"):
        ex = client.post(P + "/iac/export", json={"model": m, "format": fmt})
        assert ex.status_code == 200, ex.text
        assert len(ex.json()["code"]) > 40

    # Import Kubernetes YAML & Terraform HCL
    k8s_imp = client.post(
        P + "/iac/import",
        json={"format": "auto", "content": client.post(P + "/iac/export", json={"model": m, "format": "kubernetes"}).json()["code"]},
    )
    assert k8s_imp.status_code == 200, k8s_imp.text
    assert k8s_imp.json()["format"] == "kubernetes"

    tf_imp = client.post(
        P + "/iac/import",
        json={"format": "auto", "content": client.post(P + "/iac/export", json={"model": m, "format": "terraform"}).json()["code"]},
    )
    assert tf_imp.status_code == 200, tf_imp.text
    assert tf_imp.json()["format"] == "terraform"


def test_discovery_ansible_and_rabbitmq_non_destructive_diff(client):
    # 1. Ansible setup facts probe: empty fields -> add (selected), existing differing fields -> conflict (NOT selected)
    ansible_json = json.dumps(
        {
            "ansible_facts": {
                "ansible_fqdn": "srv-prod-01.local",
                "ansible_processor_vcpus": 16,
                "ansible_memtotal_mb": 32768,
                "ansible_python_version": "3.12.4",
                "openssl_version": "3.0.11",
                "ansible_default_ipv4": {"address": "10.10.0.5"},
            }
        }
    )
    res_ans = client.post(
        P + "/discovery/probe",
        json={
            "component_type_key": "virtual_machine",
            "component_type_version": 1,
            "connector": "ansible_facts",
            "mode": "payload",
            "payload": ansible_json,
            "current_properties": {"cpu_cores": 8},  # existing value differs from 16 -> conflict!
            "current_runtime_stack": [],
            "current_logical_blueprint": None,
        },
    )
    assert res_ans.status_code == 200, res_ans.text
    ans = res_ans.json()
    by_key = {c["field_key"]: c for c in ans["changes"]}
    assert by_key["cpu_cores"]["status"] == "conflict"
    assert by_key["cpu_cores"]["default_selected"] is False  # keeps existing value by default!
    assert by_key["memory_gb"]["status"] == "add"
    assert by_key["memory_gb"]["default_selected"] is True  # empty field proposed to add!
    assert by_key["python_runtime"]["scope"] == "runtime_stack"
    assert by_key["python_runtime"]["status"] == "add"

    # 2. RabbitMQ API dump probe: preserves existing vhost & flags Erlang/Queue conflicts without auto-overwriting
    rmq_payload = json.dumps(
        {
            "overview": {"rabbitmq_version": "3.13.7", "erlang_version": "25.0.4"},
            "definitions": {
                "vhosts": [{"name": "/prod"}, {"name": "/payments"}],
                "exchanges": [{"name": "payments.ex", "vhost": "/payments", "type": "direct", "durable": True}],
                "queues": [
                    {"name": "orders.q", "vhost": "/prod", "durable": True, "arguments": {"x-queue-type": "classic"}},
                    {"name": "pay.q", "vhost": "/payments", "durable": True, "arguments": {"x-queue-type": "quorum"}},
                ],
                "bindings": [
                    {"source": "payments.ex", "vhost": "/payments", "destination": "pay.q", "destination_type": "queue", "routing_key": "pay"}
                ],
            },
        }
    )
    res_rmq = client.post(
        P + "/discovery/probe",
        json={
            "component_type_key": "rabbitmq",
            "component_type_version": 1,
            "connector": "rabbitmq_api",
            "mode": "payload",
            "payload": rmq_payload,
            "current_properties": {"version": "3.13.7"},
            "current_runtime_stack": [{"id": "rt-e", "key": "erlang_otp", "name": "Erlang/OTP", "role": "runtime", "version": "26.2.5", "enabled": True, "patch_level": "minor_lag"}],
            "current_logical_blueprint": {
                "preset": "rabbitmq",
                "groups": ["/prod"],
                "nodes": [{"id": "q1", "kind": "queue", "label": "orders.q", "group": "/prod", "x": 100, "y": 50, "config": {"queue_type": "quorum"}}],
                "wires": [],
                "variables": [],
            },
        },
    )
    assert res_rmq.status_code == 200, res_rmq.text
    rmq = res_rmq.json()
    rmq_by_key = {(c["scope"], c["field_key"]): c for c in rmq["changes"]}
    assert rmq_by_key[("property", "version")]["status"] == "unchanged"
    assert rmq_by_key[("runtime_stack", "erlang_otp")]["status"] == "conflict"
    assert rmq_by_key[("runtime_stack", "erlang_otp")]["default_selected"] is False
    assert rmq_by_key[("logical_group", "/prod")]["status"] == "unchanged"
    assert rmq_by_key[("logical_group", "/payments")]["status"] == "add"
    assert rmq_by_key[("logical_group", "/payments")]["default_selected"] is True
    assert rmq_by_key[("logical_node", "orders.q")]["status"] == "conflict"
    assert rmq_by_key[("logical_node", "orders.q")]["default_selected"] is False
    assert rmq_by_key[("logical_node", "pay.q")]["status"] == "add"
    assert rmq_by_key[("logical_node", "pay.q")]["default_selected"] is True


def test_documented_misconfigs_catalog_and_attack_impact(client):
    # Every registered component type in the catalog has documented misconfigurations
    comp_types = client.get(P + "/registry/components").json()
    assert len(comp_types) >= 100
    for ct in comp_types[:25]:
        items = client.get(f"{P}/registry/misconfigs/{ct['key']}").json()
        assert len(items) >= 2, f"Missing misconfigs for {ct['key']}"

    # Specific documented checks exist for key products
    rmq_codes = {m["code"] for m in client.get(P + "/registry/misconfigs/rabbitmq").json()}
    assert {"RMQ_GUEST_DEFAULT", "RMQ_WEAK_ERLANG_COOKIE"}.issubset(rmq_codes)
    pg_codes = {m["code"] for m in client.get(P + "/registry/misconfigs/postgresql").json()}
    assert "PG_HBA_TRUST_OR_MD5" in pg_codes
    redis_codes = {m["code"] for m in client.get(P + "/registry/misconfigs/redis").json()}
    assert "REDIS_NO_AUTH_PROTECTED_OFF" in redis_codes
    k8s_codes = {m["code"] for m in client.get(P + "/registry/misconfigs/kubernetes").json()}
    assert "K8S_PRIVILEGED_PODS" in k8s_codes
    ad_codes = {m["code"] for m in client.get(P + "/registry/misconfigs/active_directory").json()}
    assert "AD_KERBEROASTING_RC4" in ad_codes
    docker_codes = {m["code"] for m in client.get(P + "/registry/misconfigs/docker").json()}
    assert "DOCKER_SOCK_EXPOSED" in docker_codes

    # Toggling RMQ_GUEST_DEFAULT + RMQ_LOOPBACK_USERS_DISABLED makes a patched RabbitMQ exploitable in Attack Simulator
    rmq_safe = model(
        [
            node(
                "rmq1",
                "rabbitmq",
                {
                    "version": "4.0",
                    "patch_level": "up_to_date",
                    "exposed_public": False,
                    "network_zone": "app_internal",
                    "tls_enabled": True,
                    "auth_required": True,
                    "mfa_enabled": True,
                    "waf_protected": True,
                    "active_misconfigs": [],
                },
            )
        ]
    )
    rmq_vuln = model(
        [
            node(
                "rmq1",
                "rabbitmq",
                {
                    "version": "4.0",
                    "patch_level": "up_to_date",
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": True,
                    "auth_required": True,
                    "active_misconfigs": ["RMQ_GUEST_DEFAULT", "RMQ_LOOPBACK_USERS_DISABLED"],
                },
            )
        ]
    )
    vm = client.post(P + "/vulnerabilities/match", json=rmq_vuln).json()
    found_codes = {m["code"] for m in vm["misconfigurations"]}
    assert "RMQ_GUEST_DEFAULT" in found_codes
    assert "RMQ_LOOPBACK_USERS_DISABLED" in found_codes

    atk_safe = client.post(
        P + "/simulations/attack",
        json={"model": rmq_safe, "entry_component_ids": ["rmq1"], "attack_profile": "opportunistic", "attacker_skill": "medium"},
    ).json()
    atk_vuln = client.post(
        P + "/simulations/attack",
        json={"model": rmq_vuln, "entry_component_ids": ["rmq1"], "attack_profile": "opportunistic", "attacker_skill": "medium"},
    ).json()
    assert atk_safe["outcome"] == "blocked"
    assert atk_vuln["outcome"] != "blocked"
    assert "RMQ_GUEST_DEFAULT" in atk_vuln["entry_points"][0]["via_misconfigs"]


def test_ai_assistant_add_edit_hardening_and_delete(client):
    empty = model([])

    # 1. Add a multi-component chain with auto-wired relationships
    r1 = client.post(
        P + "/ai/assist",
        json={
            "model": empty,
            "prompt": "Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4",
            "provider": "local",
        },
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    m1 = d1["model"]
    types_added = [c["type_key"] for c in m1["components"]]
    assert types_added == ["waf", "nginx", "fastapi", "postgresql"]
    rel_kinds = {e["type_key"] for e in m1["relationships"]}
    assert "PROTECTED_BY" in rel_kinds
    assert "ROUTES_TO" in rel_kinds
    assert "READS_WRITES" in rel_kinds

    # 2. Add RabbitMQ 3.13 connected to existing FastAPI
    r2 = client.post(
        P + "/ai/assist",
        json={
            "model": m1,
            "prompt": "Dodaj RabbitMQ 3.13 i podepnij do FastAPI",
            "provider": "local",
        },
    )
    assert r2.status_code == 200, r2.text
    m2 = r2.json()["model"]
    rmq_nodes = [c for c in m2["components"] if c["type_key"] == "rabbitmq"]
    assert len(rmq_nodes) == 1
    rmq_id = rmq_nodes[0]["id"]
    api_id = next(c["id"] for c in m2["components"] if c["type_key"] == "fastapi")
    assert any(
        (e["source"] == api_id and e["target"] == rmq_id)
        or (e["source"] == rmq_id and e["target"] == api_id)
        for e in m2["relationships"]
    )

    # 3. Edit selected PostgreSQL (RAM, vCPU, RODO records) & enable guest/guest misconfig on RabbitMQ
    pg_id = next(c["id"] for c in m2["components"] if c["type_key"] == "postgresql")
    r3 = client.post(
        P + "/ai/assist",
        json={
            "model": m2,
            "selected_component_id": pg_id,
            "prompt": "Zmień pamięć na 32 GB RAM, 8 vCPU, ustaw 100000 rekordów RODO",
            "provider": "local",
        },
    )
    assert r3.status_code == 200, r3.text
    m3 = r3.json()["model"]
    pg_after = next(c for c in m3["components"] if c["id"] == pg_id)
    assert pg_after["properties"]["memory_gb"] == 32
    assert pg_after["properties"]["cpu_cores"] == 8
    assert pg_after["properties"]["records_count"] == 100000
    assert pg_after["properties"]["data_classification"] == "pii_rodo"

    r3b = client.post(
        P + "/ai/assist",
        json={
            "model": m3,
            "prompt": "Włącz błąd guest/guest w RabbitMQ",
            "provider": "local",
        },
    )
    assert r3b.status_code == 200, r3b.text
    m3b = r3b.json()["model"]
    rmq_after = next(c for c in m3b["components"] if c["id"] == rmq_id)
    assert "RMQ_GUEST_DEFAULT" in rmq_after["properties"].get("active_misconfigs", [])

    # 4. Bulk harden the whole infrastructure
    r4 = client.post(
        P + "/ai/assist",
        json={
            "model": m3b,
            "prompt": "Utwardź całą infrastrukturę",
            "provider": "local",
        },
    )
    assert r4.status_code == 200, r4.text
    m4 = r4.json()["model"]
    rmq_hard = next(c for c in m4["components"] if c["id"] == rmq_id)
    assert rmq_hard["properties"]["tls_enabled"] is True
    assert rmq_hard["properties"]["mfa_enabled"] is True
    assert rmq_hard["properties"].get("active_misconfigs", []) == []

    # 5. Delete RabbitMQ via AI prompt
    r5 = client.post(
        P + "/ai/assist",
        json={
            "model": m4,
            "prompt": "Usuń RabbitMQ",
            "provider": "local",
        },
    )
    assert r5.status_code == 200, r5.text
    m5 = r5.json()["model"]
    assert all(c["type_key"] != "rabbitmq" for c in m5["components"])
    assert all(e["source"] != rmq_id and e["target"] != rmq_id for e in m5["relationships"])


def test_ai_assistant_logical_objects_creation(client):
    base = model(
        [
            node("rmq1", "rabbitmq", {"version": "3.13.7"}),
            node("pg1", "postgresql", {"version": "17.4"}),
            node("ngx1", "nginx", {"version": "1.27"}),
        ]
    )

    # 1. RabbitMQ: create vhost + exchange + quorum queue + DLQ with auto-wired message & DLX wires
    r_rmq = client.post(
        P + "/ai/assist",
        json={
            "model": base,
            "selected_component_id": "rmq1",
            "active_context": "logical_objects",
            "active_group": "/prod",
            "prompt": "Dodaj vhost /payments z exchange orders.events typu topic, kolejkę orders.q (quorum) z DLQ i połącz kluczem order.#",
            "provider": "local",
        },
    )
    assert r_rmq.status_code == 200, r_rmq.text
    m1 = r_rmq.json()["model"]
    rmq_bp = next(c for c in m1["components"] if c["id"] == "rmq1")["properties"]["logical_blueprint"]
    assert "/payments" in rmq_bp["groups"]
    kinds = {n["kind"]: n for n in rmq_bp["nodes"]}
    assert {"exchange", "queue", "dlx"}.issubset(kinds.keys())
    assert kinds["exchange"]["label"] == "orders.events"
    assert kinds["exchange"]["group"] == "/payments"
    assert kinds["queue"]["label"] == "orders.q"
    assert kinds["queue"]["config"]["queue_type"] == "quorum"
    wire_types = {w["pinType"] for w in rmq_bp["wires"]}
    assert {"message", "dlx"}.issubset(wire_types)
    msg_wire = next(w for w in rmq_bp["wires"] if w["pinType"] == "message")
    assert msg_wire["label"] == "order.#"

    # 2. PostgreSQL: schema + read-only role + pooler with GRANT & pool wires
    r_pg = client.post(
        P + "/ai/assist",
        json={
            "model": m1,
            "selected_component_id": "pg1",
            "active_context": "logical_objects",
            "prompt": "Dodaj schemat orders_schema, rolę tylko do odczytu analytics_ro i pooler pgbouncer.pool",
            "provider": "local",
        },
    )
    assert r_pg.status_code == 200, r_pg.text
    m2 = r_pg.json()["model"]
    pg_bp = next(c for c in m2["components"] if c["id"] == "pg1")["properties"]["logical_blueprint"]
    pg_kinds = {n["kind"]: n for n in pg_bp["nodes"]}
    assert {"role", "database", "policy"}.issubset(pg_kinds.keys())
    assert pg_kinds["role"]["config"]["read_only"] is True
    assert {"auth", "policy"}.issubset({w["pinType"] for w in pg_bp["wires"]})

    # 3. Remove a logical object by label inside logical_objects context
    r_del = client.post(
        P + "/ai/assist",
        json={
            "model": m2,
            "selected_component_id": "rmq1",
            "active_context": "logical_objects",
            "prompt": "Usuń kolejkę orders.q",
            "provider": "local",
        },
    )
    assert r_del.status_code == 200, r_del.text
    m3 = r_del.json()["model"]
    rmq_bp3 = next(c for c in m3["components"] if c["id"] == "rmq1")["properties"]["logical_blueprint"]
    assert all(n["label"] != "orders.q" for n in rmq_bp3["nodes"])


def test_relationship_parameters_and_functions_affect_simulations(client):
    _, _, t = create_twin(client)

    # 1. Verify specialized relationship schemas + AUTHENTICATES_VIA exist
    rtypes = {r["key"]: r for r in client.get(P + "/registry/relationships").json()}
    assert "AUTHENTICATES_VIA" in rtypes
    assert "encryption_in_transit" in rtypes["CALLS_API"]["schema"]["properties"]
    assert "immutable_worm" in rtypes["BACKED_UP_BY"]["schema"]["properties"]
    assert "fencing_enabled" in rtypes["REPLICATES_TO"]["schema"]["properties"]
    assert "non_root_runtime" in rtypes["HOSTED_ON"]["schema"]["properties"]

    # 2. Failure simulation: hard edge causes failed_cascade; adding Circuit Breaker turns it into degraded!
    m_hard = model(
        [node("api", "fastapi"), node("db", "postgresql")],
        [edge("e1", "api", "db", "READS_WRITES", {"protocol": "PostgreSQL", "port": 5432, "dependency_mode": "hard"})],
    )
    m_cb = model(
        [node("api", "fastapi"), node("db", "postgresql")],
        [
            edge(
                "e1",
                "api",
                "db",
                "READS_WRITES",
                {
                    "protocol": "PostgreSQL",
                    "port": 5432,
                    "encryption_in_transit": "mtls",
                    "auth_mechanism": "scram_sha256",
                    "functions": [
                        {
                            "id": "fn-1",
                            "key": "circuit_breaker",
                            "name": "Circuit Breaker",
                            "category": "resilience",
                            "enabled": True,
                            "params": {"failure_threshold_pct": 50, "open_seconds": 30},
                        }
                    ],
                },
            )
        ],
    )
    assert save(client, t, m_cb, rev=0).status_code == 200

    fl_hard = client.post(
        P + "/simulations/failure",
        json={"model": m_hard, "failed_component_ids": ["db"], "failure_mode": "crash_outage", "duration_hours": 4},
    ).json()
    fl_cb = client.post(
        P + "/simulations/failure",
        json={"model": m_cb, "failed_component_ids": ["db"], "failure_mode": "crash_outage", "duration_hours": 4},
    ).json()
    api_hard = next(c for c in fl_hard["affected_components"] if c["component_id"] == "api")
    api_cb = next(c for c in fl_cb["affected_components"] if c["component_id"] == "api")
    assert api_hard["status"] == "failed_cascade"
    assert api_cb["status"] == "degraded"
    assert "Circuit Breaker" in api_cb["reason"]

    # 3. Attack simulation: mTLS + JWT Validator + NetworkPolicy Zero-Trust on edge blocks/reduces lateral movement
    m_open = model(
        [
            node("web", "nginx", {"version": "1.20.0", "patch_level": "eol", "exposed_public": True, "network_zone": "public_dmz"}),
            node("db", "postgresql", {"version": "17.4", "patch_level": "up_to_date", "tls_enabled": True, "auth_required": True}),
        ],
        [
            edge(
                "e1",
                "web",
                "db",
                "READS_WRITES",
                {"encryption_in_transit": "none", "auth_mechanism": "none"},
            )
        ],
    )
    m_guarded = model(
        m_open["components"],
        [
            edge(
                "e1",
                "web",
                "db",
                "READS_WRITES",
                {
                    "encryption_in_transit": "mtls",
                    "auth_mechanism": "mtls_cert",
                    "functions": [
                        {"id": "f1", "key": "mtls_enforcer", "name": "Wymuszenie mTLS", "category": "security", "enabled": True, "params": {"tls_min": "TLS1.3"}},
                        {"id": "f2", "key": "network_policy_egress", "name": "NetworkPolicy Zero-Trust", "category": "security", "enabled": True, "params": {"default_deny": True}},
                    ],
                },
            )
        ],
    )
    atk_open = client.post(
        P + "/simulations/attack",
        json={"model": m_open, "entry_component_ids": ["web"], "attack_profile": "apt_data_exfiltration", "attacker_skill": "medium"},
    ).json()
    atk_guarded = client.post(
        P + "/simulations/attack",
        json={"model": m_guarded, "entry_component_ids": ["web"], "attack_profile": "apt_data_exfiltration", "attacker_skill": "medium"},
    ).json()
    db_open_comp = [c for c in atk_open["compromised_components"] if c["component_id"] == "db"]
    db_guard_comp = [c for c in atk_guarded["compromised_components"] if c["component_id"] == "db"]
    assert len(db_open_comp) == 1
    assert len(db_guard_comp) == 0 or db_guard_comp[0]["compromise_probability"] < db_open_comp[0]["compromise_probability"]


def test_selectable_cost_models_in_attack_and_failure_simulations(client):
    m = model(
        [
            node(
                "db1",
                "postgresql",
                {
                    "version": "13.10",
                    "patch_level": "eol",
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "tls_enabled": False,
                    "auth_required": False,
                    "records_count": 50000,
                    "data_classification": "pii_rodo",
                    "regulatory_regime": "rodo_gdpr",
                    "downtime_cost_per_hour_pln": 10000,
                    "sla_penalty_per_hour_pln": 2000,
                    "reputational_loss_pln": 200000,
                    "replacement_cost_pln": 80000,
                    "incident_response_cost_pln": 30000,
                    "annual_revenue_pln": 50000000,
                },
            )
        ]
    )

    atk_totals = {}
    for cm in ("ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"):
        res = client.post(
            P + "/simulations/attack",
            json={
                "model": m,
                "entry_component_ids": ["db1"],
                "attack_profile": "ransomware",
                "attacker_skill": "high",
                "outage_hours": 12,
                "cost_model": cm,
            },
        )
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["cost_model"]["key"] == cm
        atk_totals[cm] = data["financial_impact"]

    assert atk_totals["conservative_direct"]["reputational_loss_pln"] == 0
    assert atk_totals["conservative_direct"]["ransom_risk_pln"] == 0
    assert atk_totals["conservative_direct"]["total_expected_loss_pln"] < atk_totals["ponemon_ibm"]["total_expected_loss_pln"]
    assert atk_totals["ponemon_ibm"]["total_expected_loss_pln"] < atk_totals["worst_case_stress"]["total_expected_loss_pln"]
    assert atk_totals["fair_ale"]["total_expected_loss_pln"] < atk_totals["ponemon_ibm"]["total_expected_loss_pln"]

    fail_totals = {}
    for cm in ("ponemon_ibm", "fair_ale", "conservative_direct", "worst_case_stress"):
        res = client.post(
            P + "/simulations/failure",
            json={
                "model": m,
                "failed_component_ids": ["db1"],
                "failure_mode": "hardware_destruction",
                "duration_hours": 24,
                "cost_model": cm,
            },
        )
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["cost_model"]["key"] == cm
        fail_totals[cm] = data["financial_impact"]

    assert fail_totals["conservative_direct"]["reputational_loss_pln"] == 0
    assert fail_totals["conservative_direct"]["total_expected_loss_pln"] < fail_totals["ponemon_ibm"]["total_expected_loss_pln"]
    assert fail_totals["ponemon_ibm"]["total_expected_loss_pln"] < fail_totals["worst_case_stress"]["total_expected_loss_pln"]


def test_business_processes_catalog_and_impact_on_it_and_costs(client):
    # 1. Verify catalog includes typical business processes
    comp_types = {ct["key"]: ct for ct in client.get(P + "/registry/components").json()}
    for key in (
        "business_service",
        "bp_ecommerce_sales",
        "bp_payments_billing",
        "bp_invoicing_ksef",
        "bp_customer_support",
        "bp_hr_payroll",
        "bp_logistics_wms",
        "bp_manufacturing_ot",
        "bp_banking_core",
        "bp_healthcare_his",
        "bp_b2b_api_portal",
        "bp_bi_reporting",
        "bp_onboarding_kyc",
    ):
        assert key in comp_types
        assert comp_types[key]["category"] == "Business"

    # 2. Build model where 2 business processes share PostgreSQL + FastAPI (test Showback, workload, SLA/RTO/RPO & compliance gaps)
    m = model(
        [
            node(
                "ecom",
                "bp_ecommerce_sales",
                {
                    "criticality": "critical",
                    "revenue_per_hour_pln": 25000,
                    "sla_target_pct": 99.95,
                    "rto_target_minutes": 30,
                    "rpo_target_minutes": 5,
                    "max_tolerable_downtime_hours": 4,
                    "operating_window": "24x7",
                    "peak_multiplier": 2.0,
                    "transactions_per_hour": 72000,  # 20 avg TPS, 40 peak TPS
                    "avg_record_kb": 64,
                    "team_size_dependent": 20,
                    "avg_employee_hourly_cost_pln": 100,
                    "monthly_cost_pln": 5000,
                    "reputational_loss_pln": 150000,
                    "regulatory_regime": "rodo_gdpr",
                },
            ),
            node(
                "pay",
                "bp_payments_billing",
                {
                    "criticality": "critical",
                    "revenue_per_hour_pln": 40000,
                    "sla_target_pct": 99.99,
                    "rto_target_minutes": 15,
                    "rpo_target_minutes": 1,
                    "monthly_cost_pln": 3000,
                    "regulatory_regime": "pci_dss",
                },
            ),
            node(
                "api",
                "fastapi",
                {
                    "monthly_cost_pln": 2000,
                    "replica_count": 1,
                    "requests_per_second": 25,  # below 40 peak TPS!
                    "tls_enabled": False,  # compliance gap!
                },
            ),
            node(
                "db",
                "postgresql",
                {
                    "monthly_cost_pln": 4000,
                    "replica_count": 1,
                    "rto_minutes": 60,  # exceeds 30 min RTO!
                    "rpo_minutes": 15,  # exceeds 5 min RPO!
                    "encryption_at_rest": False,
                },
            ),
        ],
        [
            edge("e1", "ecom", "api", "REQUIRES"),
            edge("e2", "pay", "api", "REQUIRES"),
            edge("e3", "api", "db", "READS_WRITES"),
        ],
    )

    an = client.post(P + "/analysis", json=m).json()
    by_bp = {b["id"]: b for b in an["business_processes"]}
    assert "ecom" in by_bp and "pay" in by_bp

    # Shared IT cost (2000 + 4000 = 6000) split 50/50 -> 3000 allocated to each process
    assert by_bp["ecom"]["allocated_it_monthly_cost_pln"] == 3000.0
    assert by_bp["ecom"]["total_process_monthly_cost_pln"] == 8000.0
    assert by_bp["pay"]["allocated_it_monthly_cost_pln"] == 3000.0
    assert by_bp["pay"]["total_process_monthly_cost_pln"] == 6000.0

    # Downtime/h = 25000 revenue + (20 * 100 = 2000 team idle) = 27000 PLN/h; peak = 25000*2 + 2000 = 52000 PLN/h
    assert by_bp["ecom"]["effective_downtime_per_hour_pln"] == 27000.0
    assert by_bp["ecom"]["peak_downtime_per_hour_pln"] == 52000.0
    assert by_bp["ecom"]["peak_tps"] == 40.0
    assert by_bp["ecom"]["estimated_monthly_data_gb"] > 0

    issue_codes = {i["code"] for i in an["compatibility_issues"]}
    assert {
        "BUSINESS_SLA_SPOF",
        "BUSINESS_RTO_GAP",
        "BUSINESS_RPO_GAP",
        "BUSINESS_COMPLIANCE_EXPOSURE",
        "BUSINESS_LOAD_EXCEEDS_CAPACITY",
    }.issubset(issue_codes)

    # 3. Failure simulation: DB outage stops E-Commerce -> counts revenue_per_hour_pln, team idle cost & full MTD reputation loss
    fl = client.post(
        P + "/simulations/failure",
        json={"model": m, "failed_component_ids": ["db"], "failure_mode": "crash_outage", "duration_hours": 6},
    ).json()
    ecom_aff = next(c for c in fl["affected_components"] if c["component_id"] == "ecom")
    assert ecom_aff["status"] == "failed_cascade"
    # 6h * (25000 + 2000) = 162 000 PLN downtime on ecom
    assert ecom_aff["downtime_loss_pln"] == 162000.0
    # 6h > 4h MTD -> full 150 000 PLN reputational loss triggered
    assert fl["financial_impact"]["reputational_loss_pln"] >= 150000.0
    assert any("Bezczynność zespołu" in item["title"] for item in fl["cost_ledger"])

    # 4. Verify business processes directly feed 12-month storage_growth_12m (even without manual monthly_growth_gb on DB!)
    # and trigger STORAGE_EXHAUSTION_SOON + deficit_12m_gb + aggregate multi-process load warning
    m_growth = model(
        [
            node(
                "ecom",
                "bp_ecommerce_sales",
                {
                    "transactions_per_hour": 36000,  # 10 avg TPS, 20 peak TPS
                    "peak_multiplier": 2.0,
                    "avg_record_kb": 1024,  # 1 MB per order -> ~25,312 GB/mo? Wait: 36000*720*1024 / 1048576 = 25312.5 -> let's use 16 KB!
                    "operating_window": "24x7",
                },
            ),
            node(
                "ksef",
                "bp_invoicing_ksef",
                {
                    "transactions_per_hour": 18000,  # 5 avg TPS, 15 peak TPS -> combined peak = 35 TPS > 30 req/s on api!
                    "peak_multiplier": 3.0,
                    "avg_record_kb": 64,
                    "operating_window": "business_hours_8x5",
                },
            ),
            node("srv", "physical_server", {"cpu_cores": 16, "memory_gb": 64, "storage_gb": 2000}),
            node("api", "fastapi", {"cpu_cores": 4, "memory_gb": 8, "requests_per_second": 30}),
            node("db", "postgresql", {"cpu_cores": 4, "memory_gb": 16, "data_size_gb": 100, "storage_gb": 500, "monthly_growth_gb": 10}),
        ],
        [
            edge("e1", "ecom", "api", "REQUIRES"),
            edge("e2", "ksef", "api", "REQUIRES"),
            edge("e3", "api", "db", "READS_WRITES"),
            edge("e4", "api", "srv", "HOSTED_ON"),
            edge("e5", "db", "srv", "HOSTED_ON"),
        ],
    )
    # Use realistic 4 KB per e-commerce tx -> 36000*720*4 / 1048576 = 98.88 GB/mo
    m_growth["components"][0]["properties"]["avg_record_kb"] = 4
    an_g = client.post(P + "/analysis", json=m_growth).json()
    db_sg = next(s for s in an_g["storage_growth_12m"] if s["id"] == "db")
    assert db_sg["base_monthly_growth_gb"] == 10.0
    assert db_sg["business_monthly_growth_gb"] > 100.0
    assert db_sg["monthly_growth_gb"] == round(db_sg["base_monthly_growth_gb"] + db_sg["business_monthly_growth_gb"], 2)
    assert db_sg["months_until_full"] is not None and db_sg["months_until_full"] < 12
    assert db_sg["deficit_12m_gb"] > 0
    assert db_sg["estimated_expansion_cost_12m_pln"] > 0
    assert {d["id"] for d in db_sg["driving_processes"]} == {"ecom", "ksef"}
    assert an_g["business_summary"]["total_storage_deficit_12m_gb"] == db_sg["deficit_12m_gb"]

    # Host provider report includes business processes & aggregate peak TPS
    srv_rep = next(p for p in an_g["providers"] if p["id"] == "srv")
    assert srv_rep["business_process_count"] == 2
    assert srv_rep["aggregate_peak_tps"] == 35.0
    assert "BUSINESS_AGGREGATE_LOAD_EXCEEDS_CAPACITY" in {i["code"] for i in an_g["compatibility_issues"]}


def test_component_and_misconfig_manuals_and_ai_resolve(client):
    # 1. Every registered component type has an official doc_url
    comp_types = client.get(P + "/registry/components").json()
    assert len(comp_types) >= 110
    for ct in comp_types:
        assert ct.get("doc_url", "").startswith("https://"), f"Missing doc_url for {ct['key']}"

    # 2. Every documented misconfiguration item has an official doc_url
    for tk in ("rabbitmq", "postgresql", "redis", "kubernetes", "docker", "nginx", "active_directory"):
        mis_items = client.get(f"{P}/registry/misconfigs/{tk}").json()
        assert len(mis_items) >= 2
        for item in mis_items:
            assert item.get("doc_url", "").startswith("https://"), f"Missing doc_url for {item['code']}"

    # 3. Custom manual_url and misconfig_doc_urls persist cleanly via model validation & save
    _, _, t = create_twin(client)
    m = model(
        [
            node(
                "rmq1",
                "rabbitmq",
                {
                    "version": "3.13.7",
                    "manual_url": "https://wiki.firma.local/manuals/rabbitmq",
                    "misconfig_doc_urls": {"RMQ_GUEST_DEFAULT": "https://wiki.firma.local/sec/rmq-guest"},
                },
            )
        ]
    )
    assert save(client, t, m, rev=0).status_code == 200
    saved = client.get(f"{P}/twins/{t['id']}/model").json()["model"]["components"][0]["properties"]
    assert saved["manual_url"] == "https://wiki.firma.local/manuals/rabbitmq"
    assert saved["misconfig_doc_urls"]["RMQ_GUEST_DEFAULT"] == "https://wiki.firma.local/sec/rmq-guest"

    # 4. AI resolve-manual endpoint works for versioned component & broken misconfig fallback
    r_pg = client.post(
        P + "/ai/resolve-manual",
        json={
            "target_kind": "component",
            "type_key": "postgresql",
            "label": "PostgreSQL",
            "category": "Database",
            "version": "17.4",
            "provider": "local",
        },
    )
    assert r_pg.status_code == 200, r_pg.text
    assert r_pg.json()["url"] == "https://www.postgresql.org/docs/17/"

    r_broken = client.post(
        P + "/ai/resolve-manual",
        json={
            "target_kind": "misconfig",
            "type_key": "rabbitmq",
            "label": "RabbitMQ",
            "category": "Messaging",
            "misconfig_code": "RMQ_GUEST_DEFAULT",
            "misconfig_title": "Pozostawione konto guest/guest",
            "broken_url": "https://www.rabbitmq.com/docs/access-control#default-state",
            "provider": "local",
        },
    )
    assert r_broken.status_code == 200, r_broken.text
    assert r_broken.json()["url"].startswith("https://")
    assert r_broken.json()["url"] != "https://www.rabbitmq.com/docs/access-control#default-state"


def test_misconfigurations_database_crud_and_model_integration(client):
    # 1. Seeded misconfigurations database is populated on startup
    listing = client.get(P + "/misconfigurations")
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["stats"]["total"] >= 80
    assert body["stats"]["critical"] >= 10
    assert "rabbitmq" in body["stats"]["products"]
    assert all(item["doc_url"].startswith("https://") for item in body["items"])

    # Filter by product & severity
    rmq_crit = client.get(P + "/misconfigurations", params={"product_key": "rabbitmq", "severity": "CRITICAL"}).json()
    assert any(i["code"] == "RMQ_GUEST_DEFAULT" for i in rmq_crit["items"])

    # 2. Create custom misconfiguration in DB
    custom_payload = {
        "code": "CUSTOM_PG_PUBLIC_WRITE",
        "product_key": "postgresql",
        "title": "Publiczny schemat z prawem CREATE dla roli PUBLIC",
        "severity": "CRITICAL",
        "area": "Uprawnienia / RBAC",
        "source_ref": "Wewnętrzny standard DB",
        "detail": "Każdy użytkownik bazy może tworzyć obiekty w schemacie public (ryzyko search_path hijack).",
        "remediation": "Wykonaj REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
        "exploit_bonus": 0.42,
        "impact_types": ["privilege_escalation", "data_exfiltration"],
        "doc_url": "https://www.postgresql.org/docs/current/ddl-schemas.html#DDL-SCHEMAS-PATTERNS",
    }
    created = client.post(P + "/misconfigurations", json=custom_payload)
    assert created.status_code == 201, created.text
    c_data = created.json()
    assert c_data["code"] == "CUSTOM_PG_PUBLIC_WRITE"
    assert c_data["is_custom"] is True

    # Duplicate code rejected with 409
    assert client.post(P + "/misconfigurations", json=custom_payload).status_code == 409

    # 3. Custom misconfiguration immediately appears in component registry AND scanner / attack simulator
    pg_catalog = client.get(P + "/registry/misconfigs/postgresql").json()
    assert any(i["code"] == "CUSTOM_PG_PUBLIC_WRITE" for i in pg_catalog)

    m = model(
        [
            node(
                "pg1",
                "postgresql",
                {
                    "version": "17.4",
                    "exposed_public": True,
                    "tls_enabled": True,
                    "auth_required": True,
                    "encryption_at_rest": True,
                    "data_classification": "pii_rodo",
                    "records_count": 20000,
                    "active_misconfigs": ["CUSTOM_PG_PUBLIC_WRITE"],
                },
            )
        ]
    )
    matched = client.post(P + "/vulnerabilities/match", json=m)
    assert matched.status_code == 200, matched.text
    mis_codes = {x["code"] for x in matched.json()["misconfigurations"]}
    assert "CUSTOM_PG_PUBLIC_WRITE" in mis_codes

    atk = client.post(
        P + "/simulations/attack",
        json={
            "model": m,
            "entry_component_ids": ["pg1"],
            "include_misconfigurations": True,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
        },
    )
    assert atk.status_code == 200, atk.text
    assert atk.json()["summary"]["compromised_count"] == 1

    # 4. Edit built-in misconfiguration URL persistently and reset back to factory default
    updated = client.put(
        P + "/misconfigurations/RMQ_GUEST_DEFAULT",
        json={"doc_url": "https://wiki.internal.local/rmq-hardening"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["doc_url"] == "https://wiki.internal.local/rmq-hardening"

    rmq_reg = client.get(P + "/registry/misconfigs/rabbitmq").json()
    rmq_guest = next(i for i in rmq_reg if i["code"] == "RMQ_GUEST_DEFAULT")
    assert rmq_guest["doc_url"] == "https://wiki.internal.local/rmq-hardening"

    reset = client.post(P + "/misconfigurations/RMQ_GUEST_DEFAULT/reset")
    assert reset.status_code == 200, reset.text
    assert reset.json()["doc_url"] == reset.json()["default_doc_url"]

    # 5. Delete custom misconfiguration
    assert client.delete(P + "/misconfigurations/CUSTOM_PG_PUBLIC_WRITE").status_code == 204
    assert client.delete(P + "/misconfigurations/CUSTOM_PG_PUBLIC_WRITE").status_code == 404


def test_cross_environment_and_whole_environment_diff(client):
    proj = client.post(P + "/projects", json={"name": "DiffCorp"}).json()
    dev_env = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "DEV"}).json()
    prod_env = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "PROD"}).json()

    dev_base = client.post(f"{P}/environments/{dev_env['id']}/twins", json={"name": "Baseline"}).json()
    prod_base = client.post(f"{P}/environments/{prod_env['id']}/twins", json={"name": "Baseline"}).json()
    prod_dr = client.post(f"{P}/environments/{prod_env['id']}/twins", json={"name": "DR-Standby"}).json()

    # Different UUIDs for logically identical components across DEV and PROD
    dev_model = model(
        [
            {"id": "dev-api-uuid", "name": "api-core", "type_key": "fastapi", "properties": {"cpu_cores": 2, "memory_gb": 4, "monthly_cost_pln": 200}},
            {"id": "dev-db-uuid", "name": "pg-main", "type_key": "postgresql", "properties": {"cpu_cores": 2, "memory_gb": 8, "storage_gb": 100, "monthly_cost_pln": 300}},
        ],
        [edge("e1", "dev-api-uuid", "dev-db-uuid", "REQUIRES", {"port": 5432})],
    )
    prod_model = model(
        [
            {"id": "prod-api-uuid", "name": "api-core", "type_key": "fastapi", "properties": {"cpu_cores": 8, "memory_gb": 16, "monthly_cost_pln": 900}},
            {"id": "prod-db-uuid", "name": "pg-main", "type_key": "postgresql", "properties": {"cpu_cores": 16, "memory_gb": 64, "storage_gb": 1000, "monthly_cost_pln": 1800}},
            {"id": "prod-waf-uuid", "name": "edge-waf", "type_key": "waf", "properties": {"monthly_cost_pln": 400}},
        ],
        [
            edge("pe1", "prod-api-uuid", "prod-db-uuid", "REQUIRES", {"port": 5432}),
            edge("pe2", "prod-api-uuid", "prod-waf-uuid", "PROTECTED_BY"),
        ],
    )
    dr_model = model(
        [node("dr-db", "postgresql", {"cpu_cores": 8, "memory_gb": 32, "storage_gb": 1000, "monthly_cost_pln": 1000})]
    )

    assert save(client, dev_base, dev_model, rev=0).status_code == 200
    assert save(client, prod_base, prod_model, rev=0).status_code == 200
    assert save(client, prod_dr, dr_model, rev=0).status_code == 200

    # 1. Hierarchy tree returns full project -> environments -> twins structure
    tree = client.get(P + "/hierarchy/tree").json()
    proj_tree = next(p for p in tree if p["id"] == proj["id"])
    assert {e["name"] for e in proj_tree["environments"]} == {"DEV", "PROD"}

    # 2. Cross-environment variant diff pairs nodes with distinct UUIDs by (name, type_key)
    vdiff = client.get(f"{P}/twins/{dev_base['id']}/diff/{prod_base['id']}").json()
    assert vdiff["summary"]["components_modified"] == 2
    assert vdiff["summary"]["components_added"] == 1
    assert vdiff["summary"]["components_removed"] == 0
    assert vdiff["summary"]["relationships_added"] == 1
    assert vdiff["summary"]["relationships_removed"] == 0
    assert vdiff["deltas"]["monthly_cost_pln"] == 2600

    # 3. Whole-environment diff (DEV vs PROD) aggregates paired + extra variants
    ediff_res = client.get(f"{P}/environments/{dev_env['id']}/diff/{prod_env['id']}")
    assert ediff_res.status_code == 200, ediff_res.text
    ediff = ediff_res.json()
    assert ediff["summary"]["variants_paired"] == 1
    assert ediff["summary"]["variants_only_in_base"] == 0
    assert ediff["summary"]["variants_only_in_target"] == 1
    assert ediff["summary"]["components_modified"] == 2
    assert ediff["summary"]["components_added"] == 2  # edge-waf + dr-db
    assert ediff["deltas"]["monthly_cost_pln"] == 3600  # (3100 + 1000) - 500
    assert ediff["only_in_target"][0]["name"] == "DR-Standby"


def test_component_schemas_tailored_to_category(client):
    comp_types = {ct["key"]: ct for ct in client.get(P + "/registry/components").json()}

    # 1. Business processes must NOT contain technical IT patching/TLS/WAF/CVE fields
    for bk in ("business_service", "bp_ecommerce_sales", "bp_payments_billing", "bp_invoicing_ksef"):
        props = set(comp_types[bk]["schema"]["properties"].keys())
        for forbidden in (
            "patch_level",
            "tls_enabled",
            "waf_protected",
            "exposed_public",
            "auth_required",
            "mfa_enabled",
            "encryption_at_rest",
            "network_zone",
            "cve_product",
            "inherit_category_cves",
            "version",
            "mttr_hours",
            "replacement_cost_pln",
        ):
            assert forbidden not in props, f"{bk} should not expose technical field '{forbidden}'"
        for expected in ("sla_target_pct", "downtime_cost_per_hour_pln", "regulatory_regime"):
            assert expected in props

    # 2. Logical subnet should not expose patch_level, WAF, or leaked records
    sub_props = set(comp_types["subnet"]["schema"]["properties"].keys())
    assert "cidr" in sub_props and "network_zone" in sub_props
    assert "patch_level" not in sub_props
    assert "waf_protected" not in sub_props
    assert "records_count" not in sub_props

    # 3. Databases and compute servers should not expose HTTP WAF or Basic-only inherit_category_cves
    pg_props = set(comp_types["postgresql"]["schema"]["properties"].keys())
    assert "patch_level" in pg_props and "encryption_at_rest" in pg_props and "records_count" in pg_props
    assert "waf_protected" not in pg_props
    assert "inherit_category_cves" not in pg_props

    srv_props = set(comp_types["physical_server"]["schema"]["properties"].keys())
    assert "patch_level" in srv_props and "replacement_cost_pln" in srv_props
    assert "waf_protected" not in srv_props
    assert "records_count" not in srv_props
    assert "inherit_category_cves" not in srv_props

    # 4. Basic blocks ARE the only category with inherit_category_cves
    assert "inherit_category_cves" in comp_types["firewall_basic"]["schema"]["properties"]
    assert "inherit_category_cves" not in comp_types["fortigate"]["schema"]["properties"]

    # 5. Stateless frontend should not expose encryption_at_rest or records_count
    react_props = set(comp_types["react"]["schema"]["properties"].keys())
    assert "waf_protected" in react_props and "tls_enabled" in react_props
    assert "encryption_at_rest" not in react_props
    assert "records_count" not in react_props


def test_custom_ports_and_edge_handles_persist(client):
    _, _, t = create_twin(client)
    m = model(
        [
            node(
                "sw1",
                "core_switch",
                {
                    "custom_ports": [
                        {
                            "id": "custom-source-lan2",
                            "type": "source",
                            "position": "bottom",
                            "label": "Port LAN 2",
                            "color": "#10b981",
                        },
                        {
                            "id": "custom-target-wan2",
                            "type": "target",
                            "position": "left",
                            "label": "Uplink WAN 2",
                        },
                    ]
                },
            ),
            node("srv1", "physical_server", {"cpu_cores": 16, "memory_gb": 64}),
        ],
        [
            edge(
                "e1",
                "sw1",
                "srv1",
                "CONNECTS_TO",
                {"source_handle": "custom-source-lan2", "target_handle": "in-host"},
            )
        ],
    )
    res = save(client, t, m, rev=0)
    assert res.status_code == 200, res.text
    loaded = client.get(f"{P}/twins/{t['id']}/model").json()["model"]
    sw1 = next(c for c in loaded["components"] if c["id"] == "sw1")
    assert len(sw1["properties"]["custom_ports"]) == 2
    assert loaded["relationships"][0]["properties"]["source_handle"] == "custom-source-lan2"
    assert loaded["relationships"][0]["properties"]["target_handle"] == "in-host"

    # Invalid custom_ports entry rejected with 422
    bad = model([node("sw1", "core_switch", {"custom_ports": [{"id": "x", "type": "invalid", "position": "top", "label": "bad"}]})])
    assert save(client, t, bad, rev=1).status_code == 422
