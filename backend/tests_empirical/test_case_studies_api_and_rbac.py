"""Hard CI gate tests: Historical Case Studies API, template integration, non-mutation copy, and RBAC (ADR-015)."""
from __future__ import annotations

import pytest

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_templates_catalog_includes_historical_case_studies_and_returns_independent_copies(empirical_client):
    """Section 11: Historical Case Studies appear under existing /templates catalog without mutating registry on import."""
    c = empirical_client
    list_res = c.get(f"{P}/templates")
    assert list_res.status_code == 200, list_res.text
    items = list_res.json()

    # Standard reference templates remain intact alongside Historical Case Studies
    ref_templates = [it for it in items if it.get("category") != "Historical Case Studies"]
    hist_templates = [it for it in items if it.get("category") == "Historical Case Studies"]
    assert len(ref_templates) >= 1
    assert len(hist_templates) == 12  # 10 single-variant + 2 variants (before/after) for Cloudflare DC power

    cf_before_key = "case-study:cloudflare-2023-2024-dc-power:before"
    cf_after_key = "case-study:cloudflare-2023-2024-dc-power:after"
    hist_keys = {it["key"] for it in hist_templates}
    assert cf_before_key in hist_keys
    assert cf_after_key in hist_keys

    # Inspect metadata & authentic FailureSimulator preset exposed on every historical template card
    for hist_item in hist_templates:
        preset = hist_item["case_study_meta"].get("failure_sim_preset")
        assert preset is not None, f"{hist_item['key']} missing failure_sim_preset"
        assert preset["failed_component_ids"], f"{hist_item['key']} preset has empty failed_component_ids"
        assert preset["failure_mode"]
        assert preset["propagation_model"] in ("deterministic_bfs", "weighted_cascade", "linear_threshold")

    before_item = next(it for it in hist_templates if it["key"] == cf_before_key)
    meta = before_item["case_study_meta"]
    assert meta["case_id"] == "cloudflare-2023-2024-dc-power"
    assert meta["variant_id"] == "before"
    assert meta["organization"] == "Cloudflare"
    assert meta["completeness_status"] != "complete"

    # Fetch full template model (independent deep copy) and verify explicit layout coordinates
    t1 = c.get(f"{P}/templates/{cf_before_key}")
    assert t1.status_code == 200, t1.text
    payload1 = t1.json()
    assert payload1["model"]["components"]
    layouts = [(comp["layout"]["x"], comp["layout"]["y"]) for comp in payload1["model"]["components"]]
    assert any(x != 0 or y != 0 for x, y in layouts)
    assert len(set(layouts)) == len(layouts)

    # Mutate returned JSON locally and confirm subsequent fetch is completely untouched
    orig_first_name = payload1["model"]["components"][0]["name"]
    payload1["model"]["components"][0]["name"] = "MUTATED_BY_CALLER"

    t2 = c.get(f"{P}/templates/{cf_before_key}")
    assert t2.status_code == 200
    assert t2.json()["model"]["components"][0]["name"] == orig_first_name

    # After variant also resolves cleanly
    t_after = c.get(f"{P}/templates/{cf_after_key}")
    assert t_after.status_code == 200
    assert t_after.json()["case_study_meta"]["variant_id"] == "after"


def test_case_studies_list_filter_detail_backlog_and_validate_endpoints(empirical_client):
    """Verify filtering, detail inspection, backlog retrieval, validation execution, and 404 handling."""
    c = empirical_client

    # Full list (5 P0 + 6 promoted P1/P2 = 11 live case studies)
    all_res = c.get(f"{P}/case-studies")
    assert all_res.status_code == 200, all_res.text
    all_cases = all_res.json()
    assert len(all_cases) == 11

    # Filter by infrastructure_category
    db_res = c.get(f"{P}/case-studies", params={"infrastructure_category": "database"})
    assert db_res.status_code == 200
    db_ids = {item["id"] for item in db_res.json()}
    assert db_ids == {"gitlab-2017-db-outage", "github-2018-mysql-partition"}

    storage_res = c.get(f"{P}/case-studies", params={"infrastructure_category": "distributed_storage"})
    assert storage_res.status_code == 200
    assert {item["id"] for item in storage_res.json()} == {
        "aws-2017-s3-outage",
        "cloudflare-2025-workers-kv",
    }

    # Filter by failure_class
    power_res = c.get(f"{P}/case-studies", params={"failure_class": "physical_power_failure"})
    assert power_res.status_code == 200
    assert [item["id"] for item in power_res.json()] == ["cloudflare-2023-2024-dc-power"]

    # Backlog endpoint returns remaining 3 UNSUPPORTED P3 scope-boundary cases
    backlog_res = c.get(f"{P}/case-studies/backlog")
    assert backlog_res.status_code == 200
    assert len(backlog_res.json()["cases"]) == 3

    # Detail endpoint exposes sources, assumptions, variants, and validation contract
    detail_res = c.get(f"{P}/case-studies/cloudflare-2022-bgp-outage")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["metadata"]["id"] == "cloudflare-2022-bgp-outage"
    assert len(detail["sources"]) >= 1
    assert detail["assumptions"]["reconstruction_disclaimer"]
    assert detail["validation_contract"]["checks"]
    assert detail["variants"]
    for v in detail["variants"]:
        assert v["failure_sim_preset"] is not None
        assert v["failure_sim_preset"]["failed_component_ids"]

    # 404 on unknown valid-format case study; 422 on malformed case_id before RBAC/audit logging
    assert c.get(f"{P}/case-studies/nonexistent-case-id").status_code == 404
    assert c.post(f"{P}/case-studies/nonexistent-case-id/validate", json={}).status_code == 404
    assert c.get(f"{P}/case-studies/INVALID_ID!").status_code == 422
    assert c.post(f"{P}/case-studies/INVALID_ID!/validate", json={}).status_code == 422

    # Validate endpoint runs offline and returns reproducible CaseValidationReport
    val_res = c.post(
        f"{P}/case-studies/cloudflare-2022-bgp-outage/validate",
        json={"include_sensitivity": True, "verify_determinism": True},
    )
    assert val_res.status_code == 200, val_res.text
    report = val_res.json()
    assert report["case_id"] == "cloudflare-2022-bgp-outage"
    assert report["source_model_unmutated"] is True
    assert report["deterministic_verified"] is True
    assert report["hard_regression_gates_passed"] is True
    assert report["status_counts"]["MATCH"] >= 1
    assert report["status_counts"]["UNSUPPORTED"] >= 1


@pytest.mark.security
def test_case_studies_endpoints_enforce_strict_rbac_permissions(empirical_client, monkeypatch):
    """RBAC contract: anonymous -> 401; viewer -> allowed GET (security:read), denied POST /validate (security:simulate)."""
    c = empirical_client

    # Bootstrap project + viewer & security_analyst users while in default local mode
    proj = c.post(f"{P}/projects", json={"name": "Empirical-RBAC-Proj"}).json()
    viewer = c.post(
        f"{P}/auth/users",
        json={"username": "emp_viewer", "display_name": "Viewer", "password": "ViewerPassword123!", "global_role": "member"},
    ).json()
    analyst = c.post(
        f"{P}/auth/users",
        json={"username": "emp_analyst", "display_name": "Analyst", "password": "AnalystPassword123!", "global_role": "member"},
    ).json()
    assert c.put(f"{P}/projects/{proj['id']}/members", json={"user_id": viewer["id"], "role": "viewer"}).status_code == 200
    assert (
        c.put(f"{P}/projects/{proj['id']}/members", json={"user_id": analyst["id"], "role": "security_analyst"}).status_code
        == 200
    )

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "EmpiricalRbacTestMasterKey2026!")

    # Anonymous rejected with 401
    assert c.get(f"{P}/case-studies").status_code == 401
    assert c.get(f"{P}/case-studies/backlog").status_code == 401
    assert c.get(f"{P}/case-studies/cloudflare-2022-bgp-outage").status_code == 401
    assert c.post(f"{P}/case-studies/cloudflare-2022-bgp-outage/validate", json={}).status_code == 401

    h_viewer = _login(c, "emp_viewer", "ViewerPassword123!")
    h_analyst = _login(c, "emp_analyst", "AnalystPassword123!")

    # Viewer can read catalog/detail/backlog, but CANNOT run POST /validate (requires security:simulate)
    assert c.get(f"{P}/case-studies", headers=h_viewer).status_code == 200
    assert c.get(f"{P}/case-studies/backlog", headers=h_viewer).status_code == 200
    assert c.get(f"{P}/case-studies/cloudflare-2022-bgp-outage", headers=h_viewer).status_code == 200
    assert (
        c.post(
            f"{P}/case-studies/cloudflare-2022-bgp-outage/validate",
            json={"include_sensitivity": False},
            headers=h_viewer,
        ).status_code
        == 403
    )

    # Security analyst has security:simulate -> 200
    ok_res = c.post(
        f"{P}/case-studies/cloudflare-2022-bgp-outage/validate",
        json={"include_sensitivity": False},
        headers=h_analyst,
    )
    assert ok_res.status_code == 200, ok_res.text
    assert ok_res.json()["source_model_unmutated"] is True
