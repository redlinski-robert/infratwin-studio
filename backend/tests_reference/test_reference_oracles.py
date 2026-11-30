"""Independent reference oracle verification suite (INFRA-13 / IT-SIM-001).

Intentionally imports ZERO modules from `app.domain.*`. Every expected value is
computed independently from first-principles formulas and graph theory, then
compared against the live HTTP API (`/api/v1/analysis`, `/api/v1/simulations/*`)
with explicit numerical tolerances.
"""
from __future__ import annotations

import os
import uuid
from collections import defaultdict, deque

import httpx
import pytest

BASE_URL = os.environ.get("INFRATWIN_REFERENCE_BASE_URL", "http://host.docker.internal:18081").rstrip("/")
COST_ABS_TOL_PLN = 0.01
PCT_ABS_TOL = 0.11


@pytest.fixture(scope="module")
def http() -> httpx.Client:
    with httpx.Client(base_url=BASE_URL, timeout=15.0) as client:
        ready = client.get("/health/ready")
        assert ready.status_code == 200, f"TEST API not reachable at {BASE_URL}: {ready.text}"
        yield client


# -------------------- Independent first-principles oracles --------------------


def _oracle_sum(nodes: list[dict], key: str) -> tuple[float, int]:
    vals = [float(n["properties"][key]) for n in nodes if key in n.get("properties", {})]
    unknown = sum(1 for n in nodes if key not in n.get("properties", {}))
    return round(sum(vals), 4), unknown


def _oracle_spof_ids(components: list[dict], relationships: list[dict]) -> set[str]:
    critical_kinds = {"REQUIRES", "HOSTED_ON", "ROUTES_TO", "WRITES_TO", "READS_FROM", "READS_WRITES"}
    redundancy_kinds = {"FAILOVER_TO", "REPLICATES_TO"}
    fan_in: dict[str, set[str]] = defaultdict(set)
    redundant: set[str] = set()
    for rel in relationships:
        if rel["type_key"] in critical_kinds:
            fan_in[rel["target"]].add(rel["source"])
        if rel["type_key"] in redundancy_kinds:
            redundant.add(rel["source"])
            redundant.add(rel["target"])
    by_id = {c["id"]: c for c in components}
    out: set[str] = set()
    for nid, deps in fan_in.items():
        replicas = by_id[nid].get("properties", {}).get("replica_count", 1)
        if len(deps) >= 2 and nid not in redundant and (not isinstance(replicas, (int, float)) or replicas < 2):
            out.add(nid)
    return out


def _oracle_hard_failure_cascade(
    components: list[dict], relationships: list[dict], direct_failed: list[str]
) -> set[str]:
    """Independent reverse-BFS of hard dependencies when failover is disabled."""
    hard_dep_kinds = {"REQUIRES", "WRITES_TO", "READS_FROM", "READS_WRITES", "ROUTES_TO", "CALLS_API"}
    reverse_adj: dict[str, set[str]] = defaultdict(set)
    for rel in relationships:
        if rel["type_key"] == "HOSTED_ON":
            reverse_adj[rel["target"]].add(rel["source"])
        elif rel["type_key"] in hard_dep_kinds:
            impact = rel.get("properties", {}).get("failure_impact")
            if impact != "none":
                reverse_adj[rel["target"]].add(rel["source"])

    impacted: set[str] = set(direct_failed)
    queue = deque(direct_failed)
    while queue:
        cur = queue.popleft()
        for dependent in reverse_adj.get(cur, ()):
            if dependent not in impacted:
                impacted.add(dependent)
                queue.append(dependent)
    return impacted


def _oracle_attack_reachable(components: list[dict], relationships: list[dict]) -> set[str]:
    """Independent directed reachability from exposed_public entry components."""
    lateral_kinds = {
        "ROUTES_TO",
        "CALLS_API",
        "CONNECTS_TO",
        "REQUIRES",
        "READS_FROM",
        "WRITES_TO",
        "READS_WRITES",
        "OPTIONAL",
        "REPLICATES_TO",
        "FAILOVER_TO",
        "BACKED_UP_BY",
        "HOSTED_ON",
    }
    adj: dict[str, set[str]] = defaultdict(set)
    for rel in relationships:
        if rel["type_key"] in lateral_kinds:
            adj[rel["source"]].add(rel["target"])
            if rel["type_key"] == "HOSTED_ON":
                adj[rel["target"]].add(rel["source"])

    entries = [c["id"] for c in components if c.get("properties", {}).get("exposed_public") is True]
    reachable: set[str] = set(entries)
    queue = deque(entries)
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    return reachable


# -------------------- Reference verification tests --------------------


def test_oracle_resource_balance_and_provider_utilization(http: httpx.Client):
    """Compares CPU/RAM/storage balance and provider utilization against an independent oracle."""
    components = [
        {
            "id": "host-a",
            "name": "Host A",
            "type_key": "virtual_machine",
            "type_version": 1,
            "properties": {"cpu_cores": 16, "memory_gb": 64, "storage_gb": 500},
            "layout": {"x": 50, "y": 50},
        },
        {
            "id": "host-b",
            "name": "Host B",
            "type_key": "virtual_machine",
            "type_version": 1,
            "properties": {"cpu_cores": 4, "memory_gb": 16, "storage_gb": 100},
            "layout": {"x": 50, "y": 250},
        },
        {
            "id": "svc-1",
            "name": "API 1",
            "type_key": "fastapi",
            "type_version": 1,
            "properties": {"cpu_cores": 6, "memory_gb": 16, "storage_gb": 50},
            "layout": {"x": 300, "y": 50},
        },
        {
            "id": "svc-2",
            "name": "DB 1",
            "type_key": "postgresql",
            "type_version": 1,
            # storage_gb omitted intentionally -> must count as unknown, NOT zero
            "properties": {"cpu_cores": 8, "memory_gb": 40},
            "layout": {"x": 300, "y": 150},
        },
        {
            "id": "svc-over",
            "name": "Heavy Worker",
            "type_key": "fastapi",
            "type_version": 1,
            "properties": {"cpu_cores": 6, "memory_gb": 8, "storage_gb": 40},
            "layout": {"x": 300, "y": 250},
        },
        {
            "id": "svc-unhosted",
            "name": "Unhosted Cache",
            "type_key": "redis",
            "type_version": 1,
            "properties": {"cpu_cores": 2, "memory_gb": 4, "storage_gb": 20},
            "layout": {"x": 550, "y": 50},
        },
    ]
    relationships = [
        {"id": "r1", "source": "svc-1", "target": "host-a", "type_key": "HOSTED_ON", "properties": {}},
        {"id": "r2", "source": "svc-2", "target": "host-a", "type_key": "HOSTED_ON", "properties": {}},
        {"id": "r3", "source": "svc-over", "target": "host-b", "type_key": "HOSTED_ON", "properties": {}},
    ]

    res = http.post(
        "/api/v1/analysis",
        json={"schema_version": "0.1", "components": components, "relationships": relationships},
    )
    assert res.status_code == 200, res.text
    data = res.json()

    # Independent root capacity oracle
    roots = [c for c in components if c["id"] in ("host-a", "host-b")]
    for metric in ("cpu_cores", "memory_gb", "storage_gb"):
        exp_sum, exp_unk = _oracle_sum(roots, metric)
        assert data["root_provider_capacity"][metric]["known_sum"] == pytest.approx(exp_sum, abs=1e-3)
        assert data["root_provider_capacity"][metric]["unknown_count"] == exp_unk

    # Independent per-provider utilization oracle
    prov_by_id = {p["id"]: p for p in data["providers"]}
    # host-a: cpu 14/16 = 87.5%, ram 56/64 = 87.5%, storage 50/500 = 10.0% (1 unknown)
    assert prov_by_id["host-a"]["utilization_pct"]["cpu_cores"] == pytest.approx(87.5, abs=PCT_ABS_TOL)
    assert prov_by_id["host-a"]["utilization_pct"]["memory_gb"] == pytest.approx(87.5, abs=PCT_ABS_TOL)
    assert prov_by_id["host-a"]["utilization_pct"]["storage_gb"] == pytest.approx(10.0, abs=PCT_ABS_TOL)
    assert prov_by_id["host-a"]["direct_allocations"]["storage_gb"]["unknown_count"] == 1

    # host-b: cpu 6/4 = 150.0% -> OVERALLOCATION issue must be raised for host-b
    assert prov_by_id["host-b"]["utilization_pct"]["cpu_cores"] == pytest.approx(150.0, abs=PCT_ABS_TOL)
    issue_pairs = {(i["code"], i["component_id"]) for i in data["compatibility_issues"]}
    assert ("OVERALLOCATION", "host-b") in issue_pairs
    assert ("HIGH_UTILIZATION", "host-a") in issue_pairs

    # Unhosted consumer demand
    assert data["unhosted_consumer_demand"]["cpu_cores"]["known_sum"] == pytest.approx(2.0, abs=1e-3)
    assert data["unhosted_consumer_demand"]["memory_gb"]["known_sum"] == pytest.approx(4.0, abs=1e-3)


def test_oracle_monthly_and_annual_tco_with_unknown_costs(http: httpx.Client):
    """Verifies monthly OPEX, setup CAPEX, and 12-month TCO against an independent arithmetic oracle."""
    components = [
        {
            "id": "c1",
            "name": "VM Core",
            "type_key": "virtual_machine",
            "type_version": 1,
            "properties": {"monthly_cost_pln": 1250.50, "setup_cost_pln": 3000.0},
            "layout": {"x": 50, "y": 50},
        },
        {
            "id": "c2",
            "name": "DB Primary",
            "type_key": "postgresql",
            "type_version": 1,
            "properties": {"monthly_cost_pln": 749.50, "setup_cost_pln": 1500.25},
            "layout": {"x": 250, "y": 50},
        },
        {
            "id": "c3",
            "name": "Unknown Cost App",
            "type_key": "fastapi",
            "type_version": 1,
            "properties": {"cpu_cores": 2},
            "layout": {"x": 450, "y": 50},
        },
    ]

    res = http.post(
        "/api/v1/analysis",
        json={"schema_version": "0.1", "components": components, "relationships": []},
    )
    assert res.status_code == 200, res.text
    data = res.json()

    exp_monthly, exp_monthly_unk = _oracle_sum(components, "monthly_cost_pln")
    exp_setup, exp_setup_unk = _oracle_sum(components, "setup_cost_pln")
    exp_tco = round(exp_monthly * 12.0 + exp_setup, 2)

    assert data["monthly_cost_pln"]["known_sum"] == pytest.approx(exp_monthly, abs=COST_ABS_TOL_PLN)
    assert data["monthly_cost_pln"]["unknown_count"] == exp_monthly_unk == 1
    assert data["setup_cost_pln"]["known_sum"] == pytest.approx(exp_setup, abs=COST_ABS_TOL_PLN)
    assert data["setup_cost_pln"]["unknown_count"] == exp_setup_unk == 1
    assert data["annual_tco_pln"] == pytest.approx(exp_tco, abs=COST_ABS_TOL_PLN)


def test_oracle_spof_detection_and_redundancy_suppression(http: httpx.Client):
    """Compares SPOF detection against an independent graph fan-in & redundancy oracle."""
    components = [
        {"id": "app-1", "name": "app-1", "type_key": "fastapi", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}},
        {"id": "app-2", "name": "app-2", "type_key": "fastapi", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 150}},
        {"id": "db-single", "name": "db-single", "type_key": "postgresql", "type_version": 1, "properties": {"replica_count": 1}, "layout": {"x": 300, "y": 0}},
        {"id": "db-rep-a", "name": "db-rep-a", "type_key": "postgresql", "type_version": 1, "properties": {"replica_count": 1}, "layout": {"x": 300, "y": 150}},
        {"id": "db-rep-b", "name": "db-rep-b", "type_key": "postgresql", "type_version": 1, "properties": {"replica_count": 1}, "layout": {"x": 550, "y": 150}},
        {"id": "cache-ha", "name": "cache-ha", "type_key": "redis", "type_version": 1, "properties": {"replica_count": 3}, "layout": {"x": 300, "y": 300}},
    ]
    relationships = [
        {"id": "e1", "source": "app-1", "target": "db-single", "type_key": "REQUIRES", "properties": {}},
        {"id": "e2", "source": "app-2", "target": "db-single", "type_key": "REQUIRES", "properties": {}},
        {"id": "e3", "source": "app-1", "target": "db-rep-a", "type_key": "REQUIRES", "properties": {}},
        {"id": "e4", "source": "app-2", "target": "db-rep-a", "type_key": "REQUIRES", "properties": {}},
        {"id": "e5", "source": "db-rep-a", "target": "db-rep-b", "type_key": "REPLICATES_TO", "properties": {}},
        {"id": "e6", "source": "app-1", "target": "cache-ha", "type_key": "REQUIRES", "properties": {}},
        {"id": "e7", "source": "app-2", "target": "cache-ha", "type_key": "REQUIRES", "properties": {}},
    ]

    res = http.post(
        "/api/v1/analysis",
        json={"schema_version": "0.1", "components": components, "relationships": relationships},
    )
    assert res.status_code == 200, res.text
    actual_spofs = {s["id"] for s in res.json()["spof_candidates"]}
    expected_spofs = _oracle_spof_ids(components, relationships)
    assert expected_spofs == {"db-single"}
    assert actual_spofs == expected_spofs


def test_oracle_it_sim_001_failure_propagation_cost_monotonicity_and_non_mutation(http: httpx.Client):
    """IT-SIM-001: verifies modular-web-app DB failure cascade, cost model ordering, and DB non-mutation."""
    tpl_res = http.get("/api/v1/templates/modular-web-app")
    assert tpl_res.status_code == 200, tpl_res.text
    model = tpl_res.json()["model"]

    pg_nodes = [c for c in model["components"] if c["type_key"] == "postgresql"]
    assert pg_nodes, "modular-web-app template must include a postgresql node"
    target_db_id = pg_nodes[0]["id"]

    # Persist template into a temporary twin to verify simulation does NOT mutate stored PostgreSQL state
    suffix = uuid.uuid4().hex[:8]
    p = http.post("/api/v1/projects", json={"name": f"RefOracle-SIM-{suffix}"}).json()
    try:
        e = http.post(f"/api/v1/projects/{p['id']}/environments", json={"name": "TEST"}).json()
        t = http.post(f"/api/v1/environments/{e['id']}/twins", json={"name": "OracleBase"}).json()
        saved = http.put(
            f"/api/v1/twins/{t['id']}/model",
            json={
                "schema_version": model["schema_version"],
                "components": model["components"],
                "relationships": model["relationships"],
                "expected_revision": 0,
            },
        )
        assert saved.status_code == 200, saved.text
        before_snapshot = http.get(f"/api/v1/twins/{t['id']}/model").json()

        # Run failure simulation across 3 financial cost models
        totals: dict[str, float] = {}
        ponemon_body = None
        for cm in ("conservative_direct", "ponemon_ibm", "worst_case_stress"):
            sim = http.post(
                "/api/v1/simulations/failure",
                json={
                    "model": model,
                    "failed_component_ids": [target_db_id],
                    "failure_mode": "crash_outage",
                    "duration_hours": 4.0,
                    "failover_works": False,
                    "cost_model": cm,
                },
            )
            assert sim.status_code == 200, sim.text
            body = sim.json()
            fin = body["financial_impact"]
            additive_sum = (
                fin["downtime_loss_pln"]
                + fin["sla_penalty_pln"]
                + fin["replacement_cost_pln"]
                + fin["incident_response_cost_pln"]
                + fin["data_loss_cost_pln"]
                + fin["reputational_loss_pln"]
                + fin["legal_penalty_expected_pln"]
            )
            assert fin["total_expected_loss_pln"] == pytest.approx(additive_sum, abs=0.05)
            assert fin["total_expected_loss_pln"] <= fin["total_worst_case_loss_pln"] + COST_ABS_TOL_PLN
            totals[cm] = float(fin["total_expected_loss_pln"])
            if cm == "ponemon_ibm":
                ponemon_body = body

        # Monotonicity across cost models
        assert totals["conservative_direct"] <= totals["ponemon_ibm"] + COST_ABS_TOL_PLN
        assert totals["ponemon_ibm"] <= totals["worst_case_stress"] + COST_ABS_TOL_PLN

        # Compare failure propagation against independent reverse-BFS oracle
        assert ponemon_body is not None
        expected_impacted = _oracle_hard_failure_cascade(
            model["components"], model["relationships"], [target_db_id]
        )
        overlay = ponemon_body["graph_overlay"]
        direct_set = set(overlay["failed_direct_ids"])
        impacted_actual = (
            direct_set | set(overlay["failed_cascade_ids"]) | set(overlay["degraded_ids"])
        )
        assert target_db_id in direct_set
        for cid in expected_impacted - {target_db_id}:
            assert cid in impacted_actual, (
                f"Expected dependent {cid} to be impacted by {target_db_id} outage"
            )
        # Unrelated components (outside reverse-BFS of hard dependencies) must remain healthy
        unrelated_ids = {c["id"] for c in model["components"]} - expected_impacted
        for cid in unrelated_ids:
            has_soft = any(
                r["source"] == cid and r["target"] in expected_impacted and r["type_key"] == "OPTIONAL"
                for r in model["relationships"]
            )
            if not has_soft:
                assert cid not in impacted_actual, (
                    f"Expected unrelated node {cid} to stay healthy, but it was impacted"
                )

        # Confirm simulation left persisted PostgreSQL twin completely untouched
        after_snapshot = http.get(f"/api/v1/twins/{t['id']}/model").json()
        assert after_snapshot["revision"] == before_snapshot["revision"] == 1
        assert len(after_snapshot["model"]["components"]) == len(before_snapshot["model"]["components"])
    finally:
        http.delete(f"/api/v1/projects/{p['id']}")


def test_oracle_attack_path_reachability_and_defense_monotonicity(http: httpx.Client):
    """Compares attack path reachability against an independent graph oracle and checks defense monotonicity."""
    def _build_model(*, hardened: bool) -> dict:
        components = [
            {
                "id": "edge-gw",
                "name": "Public Nginx",
                "type_key": "nginx",
                "type_version": 1,
                "properties": {
                    "version": "1.27.4" if hardened else "1.18.0",
                    "exposed_public": True,
                    "tls_enabled": hardened,
                    "waf_protected": hardened,
                    "auth_required": hardened,
                    "monthly_cost_pln": 200,
                },
                "layout": {"x": 50, "y": 50},
            },
            {
                "id": "core-api",
                "name": "Orders API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {
                    "version": "0.115.8" if hardened else "0.65.0",
                    "tls_enabled": hardened,
                    "auth_required": hardened,
                    "monthly_cost_pln": 400,
                },
                "layout": {"x": 300, "y": 50},
            },
            {
                "id": "pii-db",
                "name": "Customer PostgreSQL",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "version": "17.4" if hardened else "12.0",
                    "tls_enabled": hardened,
                    "auth_required": hardened,
                    "encryption_at_rest": hardened,
                    "backup_enabled": hardened,
                    "records_count": 50000,
                    "data_classification": "pii_rodo",
                    "monthly_cost_pln": 800,
                },
                "layout": {"x": 550, "y": 50},
            },
            {
                "id": "airgapped-node",
                "name": "Isolated Archive",
                "type_key": "postgresql",
                "type_version": 1,
                "properties": {
                    "version": "12.0",
                    "exposed_public": False,
                    "records_count": 10000,
                    "monthly_cost_pln": 300,
                },
                "layout": {"x": 550, "y": 300},
            },
        ]
        relationships = [
            {"id": "e1", "source": "edge-gw", "target": "core-api", "type_key": "ROUTES_TO", "properties": {"protocol": "HTTPS", "port": 443}},
            {"id": "e2", "source": "core-api", "target": "pii-db", "type_key": "REQUIRES", "properties": {"protocol": "TCP", "port": 5432}},
        ]
        if hardened:
            components.append(
                {
                    "id": "waf-01",
                    "name": "Edge WAF",
                    "type_key": "cloudflare_waf",
                    "type_version": 1,
                    "properties": {"version": "Enterprise", "waf_protected": True, "tls_enabled": True},
                    "layout": {"x": 50, "y": 250},
                }
            )
            relationships.append(
                {"id": "e-waf", "source": "edge-gw", "target": "waf-01", "type_key": "PROTECTED_BY", "properties": {}}
            )
        return {"schema_version": "0.1", "components": components, "relationships": relationships}

    weak_model = _build_model(hardened=False)
    hard_model = _build_model(hardened=True)

    weak_res = http.post(
        "/api/v1/simulations/attack",
        json={
            "model": weak_model,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "include_misconfigurations": True,
            "cost_model": "ponemon_ibm",
        },
    )
    assert weak_res.status_code == 200, weak_res.text
    weak_body = weak_res.json()

    hard_res = http.post(
        "/api/v1/simulations/attack",
        json={
            "model": hard_model,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "include_misconfigurations": True,
            "cost_model": "ponemon_ibm",
        },
    )
    assert hard_res.status_code == 200, hard_res.text
    hard_body = hard_res.json()

    # Independent reachability oracle: compromised nodes MUST be a subset of reachable nodes from exposed_public
    reachable_weak = _oracle_attack_reachable(weak_model["components"], weak_model["relationships"])
    assert "airgapped-node" not in reachable_weak
    compromised_weak = set(weak_body["graph_overlay"]["compromised_ids"])
    assert compromised_weak.issubset(reachable_weak), (
        f"Unreachable nodes compromised: {compromised_weak - reachable_weak}"
    )
    assert "airgapped-node" not in compromised_weak
    assert "edge-gw" in set(weak_body["graph_overlay"]["entry_ids"])
    assert len(compromised_weak) >= 1

    # Monotonic defense invariant: hardening + WAF must not increase breach probability or expected loss
    assert hard_body["summary"]["overall_success_probability"] <= (
        weak_body["summary"]["overall_success_probability"] + 1e-6
    )
    assert hard_body["financial_impact"]["total_expected_loss_pln"] <= (
        weak_body["financial_impact"]["total_expected_loss_pln"] + COST_ABS_TOL_PLN
    )
