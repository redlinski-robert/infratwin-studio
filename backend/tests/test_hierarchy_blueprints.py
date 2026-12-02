"""Automated tests for Point 8: Hierarchical Component Model & Specialized Blueprints.

Covers:
- Declarative ComponentType hierarchy metadata & extensibility (custom registered parent/child types)
- Multi-level persistence, topological ordering, cycle rejection, allowed_parent_types & scoped names
- Idempotent backwards-compatibility migration from legacy `logical_blueprint` blobs
- Auto-classification & blueprint population from IaC & API Discovery (RabbitMQ, PostgreSQL, Kubernetes, Artifactory)
- Cross-blueprint & main↔internal dependencies + aggregated virtual edges on the main graph
- Propagation of CVEs, misconfigurations, analysis warnings, Blast Radius, Failure & Attack simulations, and granular Diff
"""
import json
import pytest
from conftest import create_twin

P = "/api/v1"


def _node(nid, name, type_key, parent_id=None, **props):
    return {
        "id": nid,
        "name": name,
        "type_key": type_key,
        "type_version": 1,
        "parent_id": parent_id,
        "properties": props,
        "layout": {"x": 100, "y": 100},
    }


def _edge(eid, source, target, type_key, **props):
    return {
        "id": eid,
        "source": source,
        "target": target,
        "type_key": type_key,
        "properties": props,
    }


def _model(components, relationships=None):
    return {
        "schema_version": "0.1",
        "components": components,
        "relationships": relationships or [],
    }


@pytest.mark.smoke
@pytest.mark.contract
def test_declarative_registry_and_custom_hierarchical_types(client):
    types = {t["key"]: t for t in client.get(f"{P}/registry/components").json()}

    # 1. Verify all 4 flagship domains are declared cleanly at the registry level
    assert types["rabbitmq"]["presentation_scope"] == "main_graph"
    assert types["rabbitmq"]["blueprint_domain"] == "rabbitmq"
    assert "rabbitmq_queue" in types["rabbitmq"]["hierarchy_rules"]["allowed_child_types"]
    assert types["rabbitmq_queue"]["presentation_scope"] == "blueprint_only"
    assert "rabbitmq" in types["rabbitmq_queue"]["hierarchy_rules"]["allowed_parent_types"]

    assert types["postgresql"]["blueprint_domain"] == "postgresql"
    assert types["pg_database"]["presentation_scope"] == "blueprint_only"
    assert types["pg_table"]["presentation_scope"] == "blueprint_only"
    assert types["pg_role"]["presentation_scope"] == "blueprint_only"

    assert types["kubernetes"]["blueprint_domain"] == "kubernetes"
    assert types["k8s_namespace"]["presentation_scope"] == "blueprint_only"
    assert types["k8s_deployment"]["presentation_scope"] == "blueprint_only"
    assert types["k8s_pod"]["presentation_scope"] == "blueprint_only"
    assert types["k8s_service"]["presentation_scope"] == "blueprint_only"

    assert types["artifactory"]["presentation_scope"] == "main_graph"
    assert types["artifactory"]["blueprint_domain"] == "artifactory"
    assert types["artifactory_repo_local"]["presentation_scope"] == "blueprint_only"
    assert types["artifactory_repo_remote"]["presentation_scope"] == "blueprint_only"
    assert types["artifactory_repo_virtual"]["presentation_scope"] == "blueprint_only"

    # 2. Prove extensibility: register brand-new custom parent + child types via API (no hardcoded tech)
    r_parent = client.post(
        f"{P}/registry/components",
        json={
            "key": "custom_pulsar",
            "version": 1,
            "label": "Apache Pulsar",
            "category": "Messaging",
            "resource_role": "consumer",
            "presentation_scope": "main_graph",
            "blueprint_domain": "pulsar",
            "hierarchy_rules": {
                "allowed_child_types": ["custom_pulsar_topic"],
                "group_field": "tenant",
            },
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"version": {"type": "string", "title": "Version"}},
            },
        },
    )
    assert r_parent.status_code == 201, r_parent.text

    r_child = client.post(
        f"{P}/registry/components",
        json={
            "key": "custom_pulsar_topic",
            "version": 1,
            "label": "Pulsar Topic",
            "category": "Blueprint Resource",
            "resource_role": "logical",
            "presentation_scope": "blueprint_only",
            "blueprint_domain": "pulsar",
            "hierarchy_rules": {
                "allowed_parent_types": ["custom_pulsar"],
                "default_parent_type": "custom_pulsar",
                "propagate_failure_to_parent": "degraded",
            },
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"tenant": {"type": "string", "title": "Tenant"}},
            },
        },
    )
    assert r_child.status_code == 201, r_child.text

    _, _, twin = create_twin(client)
    m = _model(
        [
            _node("p1", "pulsar-prod", "custom_pulsar", version="3.3"),
            _node("t1", "events.orders", "custom_pulsar_topic", parent_id="p1", tenant="core"),
        ]
    )
    save = client.put(f"{P}/twins/{twin['id']}/model", json={**m, "expected_revision": 0})
    assert save.status_code == 200, save.text

    # Reject nesting custom_pulsar_topic inside postgresql (enforced declaratively!)
    bad_m = _model(
        [
            _node("pg1", "pg-prod", "postgresql"),
            _node("t1", "events.orders", "custom_pulsar_topic", parent_id="pg1", tenant="core"),
        ]
    )
    bad_save = client.put(f"{P}/twins/{twin['id']}/model", json={**bad_m, "expected_revision": 1})
    assert bad_save.status_code == 422


@pytest.mark.integration
@pytest.mark.edge_case
def test_hierarchy_persistence_validation_cycles_and_scoped_names(client):
    _, _, twin = create_twin(client)

    # Multi-level nesting saved intentionally out-of-order (table before schema before db before server)
    # PLUS two distinct RabbitMQ clusters sharing identical child names ("/" and "orders.q")!
    m = _model(
        [
            _node("tbl-1", "invoices", "pg_table", parent_id="sch-1", data_classification="pii_rodo", records_count=50000),
            _node("sch-1", "billing", "pg_schema", parent_id="db-1", row_level_security=True),
            _node("db-1", "finance_db", "pg_database", parent_id="pg-1", encoding="UTF8"),
            _node("pg-1", "postgres-prod", "postgresql", version="16.4"),
            _node("rmq-a", "rabbitmq-eu", "rabbitmq", version="3.13.7"),
            _node("rmq-b", "rabbitmq-us", "rabbitmq", version="3.13.7"),
            _node("q-a", "orders.q", "rabbitmq_queue", parent_id="rmq-a", vhost="/prod", queue_type="quorum"),
            _node("q-b", "orders.q", "rabbitmq_queue", parent_id="rmq-b", vhost="/prod", queue_type="quorum"),
        ]
    )
    res = client.put(f"{P}/twins/{twin['id']}/model", json={**m, "expected_revision": 0})
    assert res.status_code == 200, res.text

    loaded = client.get(f"{P}/twins/{twin['id']}/model").json()["model"]
    by_id = {c["id"]: c for c in loaded["components"]}
    assert by_id["tbl-1"]["parent_id"] == "sch-1"
    assert by_id["sch-1"]["parent_id"] == "db-1"
    assert by_id["db-1"]["parent_id"] == "pg-1"
    assert by_id["q-a"]["name"] == "orders.q"
    assert by_id["q-b"]["name"] == "orders.q"

    # Reject duplicate sibling names under the same parent
    dup_sibling = _model(
        [
            _node("rmq-a", "rabbitmq-eu", "rabbitmq"),
            _node("q1", "orders.q", "rabbitmq_queue", parent_id="rmq-a"),
            _node("q2", "orders.q", "rabbitmq_queue", parent_id="rmq-a"),
        ]
    )
    r_dup = client.put(f"{P}/twins/{twin['id']}/model", json={**dup_sibling, "expected_revision": 1})
    assert r_dup.status_code == 422

    # Reject parent_id cycle (a -> b -> a) using generic types without parent restriction
    cycle_m = _model(
        [
            _node("a", "vm-a", "virtual_machine", parent_id="b"),
            _node("b", "vm-b", "virtual_machine", parent_id="a"),
        ]
    )
    r_cyc = client.put(f"{P}/twins/{twin['id']}/model", json={**cycle_m, "expected_revision": 1})
    assert r_cyc.status_code == 422


@pytest.mark.regression
@pytest.mark.integration
def test_legacy_logical_blueprint_migration_bridge(client):
    _, _, twin = create_twin(client)
    legacy_bp = {
        "preset": "rabbitmq",
        "groups": ["/prod"],
        "nodes": [
            {"id": "ex1", "kind": "exchange", "label": "orders.ex", "group": "/prod", "x": 180, "y": 80, "config": {"exchange_type": "topic", "durable": True}},
            {"id": "q1", "kind": "queue", "label": "orders.q", "group": "/prod", "x": 420, "y": 80, "config": {"queue_type": "quorum", "durable": True}},
        ],
        "wires": [
            {"id": "w1", "source": "ex1", "target": "q1", "pinType": "message", "label": "order.*"},
        ],
        "variables": [{"id": "v1", "name": "guest_user_enabled", "category": "security", "value": False}],
    }
    m = _model([_node("rmq-1", "rabbitmq-legacy", "rabbitmq", logical_blueprint=legacy_bp)])
    assert client.put(f"{P}/twins/{twin['id']}/model", json={**m, "expected_revision": 0}).status_code == 200

    # Migrate legacy logical_blueprint -> first-class child components & edges
    mig1 = client.post(f"{P}/twins/{twin['id']}/migrate-blueprints")
    assert mig1.status_code == 200, mig1.text
    d1 = mig1.json()
    assert d1["migration"]["parents_migrated"] == 1
    assert d1["migration"]["components_created"] == 2
    assert d1["migration"]["relationships_created"] == 1
    children = [c for c in d1["model"]["components"] if c.get("parent_id") == "rmq-1"]
    assert {c["type_key"] for c in children} == {"rabbitmq_exchange", "rabbitmq_queue"}

    # Idempotency check: running migration a second time creates 0 duplicates
    mig2 = client.post(f"{P}/twins/{twin['id']}/migrate-blueprints").json()
    assert mig2["migration"]["components_created"] == 0
    assert mig2["migration"]["relationships_created"] == 0


@pytest.mark.integration
def test_iac_and_discovery_auto_assignment_all_four_domains(client):
    # 1. Kubernetes YAML import -> ONLY the K8s cluster on main graph, namespaces/deployments/services as children!
    k8s_yaml = """
apiVersion: v1
kind: Namespace
metadata:
  name: payments
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: payments
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: api
          image: python:3.12.7-slim
          securityContext:
            runAsNonRoot: true
---
apiVersion: v1
kind: Service
metadata:
  name: checkout-api
  namespace: payments
spec:
  type: ClusterIP
  selector:
    app: checkout-api
  ports:
    - port: 8080
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: checkout-ing
  namespace: payments
spec:
  rules:
    - http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: checkout-api
                port:
                  number: 8080
"""
    k8s_res = client.post(f"{P}/iac/import", json={"format": "kubernetes", "content": k8s_yaml})
    assert k8s_res.status_code == 200, k8s_res.text
    k8s_model = k8s_res.json()["model"]
    main_nodes = [c for c in k8s_model["components"] if not c.get("parent_id")]
    internal_nodes = [c for c in k8s_model["components"] if c.get("parent_id")]
    assert len(main_nodes) == 1
    assert main_nodes[0]["type_key"] == "kubernetes"
    assert {"k8s_namespace", "k8s_deployment", "k8s_service"}.issubset({c["type_key"] for c in internal_nodes})
    assert len(k8s_model["relationships"]) >= 2

    # 2. RabbitMQ definitions.json import -> rabbitmq on main graph + vhost/exchange/queue children + ROUTES_TO edge
    rmq_defs = json.dumps(
        {
            "vhosts": [{"name": "/orders"}],
            "exchanges": [{"name": "orders.ex", "vhost": "/orders", "type": "topic", "durable": True}],
            "queues": [{"name": "orders.q", "vhost": "/orders", "durable": True, "arguments": {"x-queue-type": "quorum"}}],
            "bindings": [{"source": "orders.ex", "vhost": "/orders", "destination": "orders.q", "destination_type": "queue", "routing_key": "order.#"}],
        }
    )
    rmq_res = client.post(f"{P}/iac/import", json={"format": "rabbitmq_definitions", "content": rmq_defs})
    assert rmq_res.status_code == 200, rmq_res.text
    rmq_m = rmq_res.json()["model"]
    assert len([c for c in rmq_m["components"] if not c.get("parent_id")]) == 1
    vhost = next(c for c in rmq_m["components"] if c["type_key"] == "rabbitmq_vhost")
    assert vhost["parent_id"] == "svc-rabbitmq"
    assert {c["type_key"] for c in rmq_m["components"] if c.get("parent_id") == vhost["id"]} == {
        "rabbitmq_exchange", "rabbitmq_queue",
    }
    assert len(rmq_m["relationships"]) >= 1

    # 3. PostgreSQL metadata Discovery probe -> pg_database, pg_schema, pg_table, pg_role
    pg_payload = json.dumps(
        {
            "version": "16.4",
            "ssl": True,
            "databases": [{"name": "crm_db", "owner": "crm_app", "data_size_gb": 50}],
            "schemas": [{"name": "public", "database": "crm_db"}],
            "tables": [{"name": "customers", "database": "crm_db", "schema": "public", "records_count": 200000, "data_classification": "pii_rodo"}],
            "roles": [{"name": "crm_app", "database": "crm_db", "superuser": False, "ssl_only": True}],
        }
    )
    pg_disc = client.post(
        f"{P}/discovery/probe",
        json={
            "component_id": "pg-prod",
            "component_type_key": "postgresql",
            "component_type_version": 1,
            "connector": "postgresql_metadata",
            "mode": "payload",
            "payload": pg_payload,
            "current_properties": {},
            "current_runtime_stack": [],
            "current_children": [],
            "current_child_relationships": [],
        },
    )
    assert pg_disc.status_code == 200, pg_disc.text
    pg_data = pg_disc.json()
    assert {"pg_database", "pg_schema", "pg_table", "pg_role"} == {
        c["type_key"] for c in pg_data["discovered_children"]
    }
    assert any(ch["scope"] == "child_component" and ch["status"] == "add" for ch in pg_data["changes"])
    assert len(pg_data["discovered_relationships"]) >= 1

    # 4. Artifactory API Discovery probe -> local, remote, virtual repos + virtual ROUTES_TO edges
    art_payload = json.dumps(
        {
            "version": "7.90.8",
            "repositories": [
                {"key": "docker-local", "type": "LOCAL", "packageType": "docker", "xrayIndex": True},
                {"key": "docker-remote", "type": "REMOTE", "packageType": "docker", "url": "https://registry-1.docker.io"},
                {"key": "docker-virtual", "type": "VIRTUAL", "packageType": "docker", "repositories": ["docker-local", "docker-remote"]},
            ],
        }
    )
    art_disc = client.post(
        f"{P}/discovery/probe",
        json={
            "component_id": "art-prod",
            "component_type_key": "artifactory",
            "component_type_version": 1,
            "connector": "artifactory_api",
            "mode": "payload",
            "payload": art_payload,
            "current_properties": {},
            "current_runtime_stack": [],
            "current_children": [],
            "current_child_relationships": [],
        },
    )
    assert art_disc.status_code == 200, art_disc.text
    art_data = art_disc.json()
    assert {"artifactory_repo_local", "artifactory_repo_remote", "artifactory_repo_virtual"} == {
        c["type_key"] for c in art_data["discovered_children"]
    }
    assert len(art_data["discovered_relationships"]) == 2


@pytest.mark.integration
def test_cross_blueprint_dependencies_virtual_edges_and_subtree(client):
    _, _, twin = create_twin(client)
    m = _model(
        [
            # Main graph components
            _node("api-main", "public-gateway", "fastapi", version="0.115", cpu_cores=4, memory_gb=8),
            _node("k8s-prod", "k8s-prod", "kubernetes", node_count=3),
            _node("pg-prod", "postgres-prod", "postgresql", version="16.4"),
            _node("rmq-prod", "rabbitmq-prod", "rabbitmq", version="3.13.7"),
            _node("art-prod", "artifactory-prod", "artifactory", version="7.90.8"),
            # Internal blueprint resources
            _node("ns-core", "core", "k8s_namespace", parent_id="k8s-prod", namespace="core"),
            _node("dep-ord", "orders-svc", "k8s_deployment", parent_id="ns-core", namespace="core", image="fastapi:0.115", replica_count=2),
            _node("db-ord", "orders_db", "pg_database", parent_id="pg-prod", database_name="orders_db"),
            _node("tbl-ord", "orders_tbl", "pg_table", parent_id="db-ord", database_name="orders_db", data_classification="pii_rodo", records_count=120000),
            _node("q-ord", "orders.q", "rabbitmq_queue", parent_id="rmq-prod", vhost="/prod", queue_type="quorum"),
            _node("repo-loc", "docker-prod-local", "artifactory_repo_local", parent_id="art-prod", package_type="docker"),
        ],
        [
            # Main-graph component -> internal blueprint resource
            _edge("e-main-q", "api-main", "q-ord", "WRITES_TO"),
            # Cross-blueprint: K8s Deployment -> PG Table
            _edge("e-k8s-pg", "dep-ord", "tbl-ord", "READS_WRITES"),
            # Cross-blueprint: K8s Deployment -> RabbitMQ Queue
            _edge("e-k8s-rmq", "dep-ord", "q-ord", "READS_FROM"),
            # Cross-blueprint: K8s Deployment -> Artifactory Local Repo
            _edge("e-k8s-art", "dep-ord", "repo-loc", "REQUIRES"),
        ],
    )
    assert client.put(f"{P}/twins/{twin['id']}/model", json={**m, "expected_revision": 0}).status_code == 200

    # 1. Analysis computes virtual aggregated edges on main graph + hierarchy_summary + rollups
    an = client.post(f"{P}/analysis", json=m)
    assert an.status_code == 200, an.text
    rep = an.json()
    assert rep["hierarchy_summary"]["main_component_count"] == 5
    assert rep["hierarchy_summary"]["internal_resource_count"] == 6
    virt_pairs = {(v["source"], v["target"]) for v in rep["virtual_main_edges"]}
    assert ("api-main", "rmq-prod") in virt_pairs
    assert ("k8s-prod", "pg-prod") in virt_pairs
    assert ("k8s-prod", "rmq-prod") in virt_pairs
    assert ("k8s-prod", "art-prod") in virt_pairs
    # Internal resources must NOT be flagged as UNHOSTED_CONSUMER
    unhosted_ids = {i["component_id"] for i in rep["compatibility_issues"] if i["code"] == "UNHOSTED_CONSUMER"}
    assert "dep-ord" not in unhosted_ids

    # 2. Subtree endpoint exposes children, external cross-blueprint relationships, and rollup
    sub = client.get(f"{P}/twins/{twin['id']}/components/k8s-prod/subtree")
    assert sub.status_code == 200, sub.text
    sub_data = sub.json()
    assert sub_data["blueprint_domain"] == "kubernetes"
    assert {c["id"] for c in sub_data["children"]} == {"ns-core", "dep-ord"}
    assert len(sub_data["external_relationships"]) == 3
    assert all(er["is_cross_blueprint"] is True for er in sub_data["external_relationships"])
    assert sub_data["rollup"]["total_descendant_count"] == 2
    assert sub_data["rollup"]["cross_blueprint_edge_count"] == 3


@pytest.mark.security
@pytest.mark.integration
@pytest.mark.regression
def test_propagation_cves_misconfigs_blast_radius_simulations_and_diff(client):
    _, _, twin = create_twin(client)

    base_model = _model(
        [
            _node("k8s-1", "k8s-prod", "kubernetes", node_count=3),
            _node("pg-1", "pg-prod", "postgresql", version="16.4", downtime_cost_per_hour_pln=15000),
            _node("art-1", "artifactory-prod", "artifactory", version="7.90.8"),
            _node("rmq-1", "rabbitmq-prod", "rabbitmq", version="3.13.7"),
            _node("api-1", "orders-gateway", "fastapi", version="0.115", downtime_cost_per_hour_pln=25000),
            # Internal resources with deliberate vulnerabilities/misconfigs
            _node(
                "svc-pub",
                "public-ing",
                "k8s_service",
                parent_id="k8s-1",
                namespace="prod",
                service_type="Ingress",
                exposed_public=True,
                tls_enabled=False,
                auth_required=False,
            ),
            _node(
                "dep-app",
                "billing-worker",
                "k8s_deployment",
                parent_id="k8s-1",
                namespace="prod",
                image="nginx:1.18.0",
                version="1.18.0",
                cve_product="nginx",
                patch_level="eol",
                privileged=True,
                run_as_non_root=False,
            ),
            _node("db-fin", "finance_db", "pg_database", parent_id="pg-1", database_name="finance_db", backup_enabled=False),
            _node("tbl-pii", "customers_pii", "pg_table", parent_id="db-fin", database_name="finance_db", data_classification="pii_rodo", records_count=250000),
            _node("tbl-other", "audit_logs", "pg_table", parent_id="db-fin", database_name="finance_db", data_classification="internal"),
            _node("role-sa", "legacy_admin", "pg_role", parent_id="pg-1", superuser=True, can_login=True, ssl_only=False),
            _node("repo-rem", "docker-remote", "artifactory_repo_remote", parent_id="art-1", package_type="docker", anonymous_access=True, xray_scan_enabled=False, verify_tls=False),
            _node("q-cls", "billing.q", "rabbitmq_queue", parent_id="rmq-1", vhost="/prod", queue_type="classic", dead_letter_exchange=""),
        ],
        [
            _edge("e-ing-dep", "svc-pub", "dep-app", "ROUTES_TO"),
            _edge("e-dep-tbl", "dep-app", "tbl-pii", "READS_WRITES"),
            _edge("e-dep-repo", "dep-app", "repo-rem", "REQUIRES"),
            _edge("e-api-q", "api-1", "q-cls", "WRITES_TO"),
        ],
    )
    assert client.put(f"{P}/twins/{twin['id']}/model", json={**base_model, "expected_revision": 0}).status_code == 200

    # 1. Vulnerability & Misconfiguration scan propagates upward to parent components
    scan = client.post(f"{P}/vulnerabilities/match", json=base_model)
    assert scan.status_code == 200, scan.text
    sdata = scan.json()
    mis_codes = {(m["component_id"], m["code"]) for m in sdata["misconfigurations"]}
    assert ("dep-app", "PRIVILEGED_CONTAINER") in mis_codes
    assert ("role-sa", "DB_SUPERUSER_LOGIN") in mis_codes
    assert ("repo-rem", "ARTIFACT_ANONYMOUS_ACCESS") in mis_codes
    assert ("repo-rem", "UPSTREAM_NO_TLS_VERIFY") in mis_codes
    assert ("q-cls", "BP_CLASSIC_QUEUE_NO_DLX") in mis_codes
    # Parent rollups carry propagated child CVEs & misconfigs!
    assert sdata["parent_rollups"]["k8s-1"]["propagated_cve_count"] >= 1
    assert sdata["parent_rollups"]["k8s-1"]["propagated_misconfig_count"] >= 2
    assert sdata["parent_rollups"]["art-1"]["propagated_misconfig_count"] >= 2
    assert sdata["parent_rollups"]["pg-1"]["propagated_misconfig_count"] >= 2

    # 2. Blast Radius from internal `tbl-pii` reaches parent `db-fin`, `pg-1`, and cross-blueprint `dep-app` + `k8s-1`,
    #    without falsely impacting unrelated sibling table `tbl-other`!
    imp = client.get(f"{P}/twins/{twin['id']}/components/tbl-pii/impact")
    assert imp.status_code == 200, imp.text
    aff_ids = {a["id"] for a in imp.json()["affected_components"]}
    assert {"db-fin", "pg-1", "dep-app", "svc-pub", "k8s-1"}.issubset(aff_ids)
    assert "tbl-other" not in aff_ids

    # 3. Failure Simulation on internal `q-cls` propagates upward to `rmq-1` (degraded) AND cascades to `api-1`!
    fsim_child = client.post(
        f"{P}/simulations/failure",
        json={
            "model": base_model,
            "failed_component_ids": ["q-cls"],
            "failure_mode": "crash_outage",
            "duration_hours": 4,
            "failover_works": False,
        },
    )
    assert fsim_child.status_code == 200, fsim_child.text
    f_ov = fsim_child.json()["graph_overlay"]
    assert "q-cls" in f_ov["failed_direct_ids"]
    assert "rmq-1" in f_ov["degraded_ids"]
    assert "api-1" in f_ov["failed_cascade_ids"]
    assert fsim_child.json()["parent_rollups"]["rmq-1"]["propagated_health"] == "degraded"

    # Failure Simulation on parent `pg-1` cascades downward to `db-fin` and `tbl-pii`!
    fsim_parent = client.post(
        f"{P}/simulations/failure",
        json={
            "model": base_model,
            "failed_component_ids": ["pg-1"],
            "failure_mode": "data_corruption",
            "duration_hours": 4,
            "failover_works": False,
        },
    )
    assert fsim_parent.status_code == 200, fsim_parent.text
    fp_ov = fsim_parent.json()["graph_overlay"]
    assert "db-fin" in fp_ov["failed_cascade_ids"]
    assert "tbl-pii" in fp_ov["failed_cascade_ids"]

    # 4. Attack Simulation traverses across blueprints (Ingress -> Deployment -> PG PII Table + Parent Escalation)
    asim = client.post(
        f"{P}/simulations/attack",
        json={
            "model": base_model,
            "entry_component_ids": ["svc-pub"],
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
            "include_misconfigurations": True,
        },
    )
    assert asim.status_code == 200, asim.text
    adata = asim.json()
    comp_ids = set(adata["graph_overlay"]["compromised_ids"])
    assert {"svc-pub", "dep-app", "tbl-pii", "k8s-1"}.issubset(comp_ids)
    assert adata["summary"]["total_exposed_records"] > 0
    assert "k8s-1" in adata["graph_overlay"]["parent_compromised_children"]

    # Supply-chain Attack Simulation starting from poisoned Artifactory repo propagates to K8s Deployment!
    asim_sc = client.post(
        f"{P}/simulations/attack",
        json={
            "model": base_model,
            "entry_component_ids": ["repo-rem"],
            "attack_profile": "supply_chain_insider",
            "attacker_skill": "high",
            "include_misconfigurations": True,
        },
    )
    assert asim_sc.status_code == 200, asim_sc.text
    assert "dep-app" in set(asim_sc.json()["graph_overlay"]["compromised_ids"])

    # 5. Granular Diff tracks added/modified internal resources and cross-blueprint relationships
    target_model = json.loads(json.dumps(base_model))
    for c in target_model["components"]:
        if c["id"] == "q-cls":
            c["properties"]["queue_type"] = "quorum"
    target_model["components"].append(
        _node("q-new", "dlx.q", "rabbitmq_queue", parent_id="rmq-1", vhost="/prod", queue_type="quorum")
    )
    target_model["relationships"].append(_edge("e-q-new", "q-cls", "q-new", "ROUTES_TO"))

    diff = client.post(f"{P}/models/diff", json={"base": base_model, "target": target_model})
    assert diff.status_code == 200, diff.text
    dd = diff.json()
    assert any(c["id"] == "q-new" and c["parent_name"] == "rabbitmq-prod" and c["is_internal"] for c in dd["components"]["added"])
    assert any(c["id"] == "q-cls" and c["parent_name"] == "rabbitmq-prod" for c in dd["components"]["modified"])
    assert any(r["id"] == "e-q-new" for r in dd["relationships"]["added"])
