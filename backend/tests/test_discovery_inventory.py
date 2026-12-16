import json

import httpx
import pytest

from conftest import create_twin
from sqlalchemy import select

from app.persistence.db import SessionLocal
from app.persistence.models import GraphRevision, ProxmoxObservation

P = "/api/v1"


def resource(resource_id, type_key="server_basic", **fields):
    return {"id": resource_id, "name": resource_id, "type_key": type_key, **fields}


def draft(*components):
    return {"schema_version": "0.1", "components": list(components), "relationships": []}


def probe(client, root, document, children=(), *, connector="ansible_facts", **options):
    response = client.post(f"{P}/discovery/probe", json={
        "component_id": root["id"],
        "component_type_key": root["type_key"],
        "connector": connector,
        "payload": json.dumps(document),
        "current_children": list(children),
        **options,
    })
    assert response.status_code == 200, response.text
    return response.json()


def apply(client, root, model, *changes, proxmox_links=()):
    return client.post(f"{P}/discovery/apply-inventory", json={
        "component_id": root["id"],
        "model": model,
        "changes": [change["payload"] for change in changes if change["scope"] == "inventory_resource"],
        "relationship_changes": [change["payload"] for change in changes if change["scope"] == "inventory_relationship"],
        "proxmox_links": proxmox_links,
    })


@pytest.mark.integration
@pytest.mark.regression
def test_ansible_inventory_imports_every_host_and_reimport_preserves_identity(client):
    root = resource("ansible-inventory")
    document = {
        "_meta": {"hostvars": {
            "web-01": {
                "ansible_host": "10.1.0.14",
                "ansible_facts": {"memtotal_mb": 8192, "python_version": "3.12.1"},
                "ansible_password": "ignored-password",
            },
            "db-01": {"ansible_processor_vcpus": 12, "ansible_memtotal_mb": 16384},
        }},
        "prod": {"children": ["web", "db"]},
        "web": {"hosts": ["web-01", "web-02"]},
        "db": {"hosts": ["db-01"]},
    }
    first = probe(client, root, document, current_properties={"memory_gb": 128})
    children = {child["name"]: child for child in first["discovered_children"]}
    assert set(children) == {"web-01", "web-02", "db-01"}
    assert first["stats"] == {"total": 3, "added": 3, "conflicts": 0, "unchanged": 0}
    assert {change["scope"] for change in first["changes"]} == {"inventory_resource"}
    web = children["web-01"]
    assert web["properties"]["memory_gb"] == 8
    assert web["properties"]["inventory_address"] == "10.1.0.14"
    assert web["properties"]["inventory_groups"] == "prod, web"
    assert web["parent_id"] is None
    assert web["properties"]["runtime_stack"][0]["version"] == "3.12.1"
    assert children["db-01"]["properties"]["cpu_cores"] == 12
    assert "ignored-password" not in json.dumps(first)

    _, _, twin = create_twin(client)
    model_url = f"{P}/twins/{twin['id']}/model"
    applied = apply(client, root, draft(root), *first["changes"])
    assert applied.status_code == 200, applied.text
    assert client.get(model_url).json()["model"]["components"] == []
    assert client.put(model_url, json={**applied.json(), "expected_revision": 0}).status_code == 200
    saved = client.get(model_url).json()["model"]
    report = client.post(f"{P}/analysis", json=saved)
    assert report.status_code == 200, report.text
    assert report.json()["hierarchy_summary"]["main_component_count"] == 4

    children_in_model = [child for child in saved["components"] if child["id"] != root["id"]]
    for child in children_in_model:
        if child["id"] == web["id"]:
            child["name"] = "Serwer WWW"
            child["properties"]["location"] = "DC ręczne"
            child["properties"]["runtime_stack"][0]["enabled"] = False
            child["layout"] = {"x": 420, "y": 600}
    repeated = probe(client, root, document, children_in_model)
    assert repeated["stats"]["unchanged"] == 3

    # A partial read reports the changed field without deleting the missing hosts.
    document = {"_meta": {"hostvars": {"web-01": {
        "ansible_memtotal_mb": 12288, "ansible_python_version": "3.12.2",
    }}}}
    result = probe(client, root, document, children_in_model)
    change, = result["changes"]
    assert change["status"] == "conflict" and not change["default_selected"]
    after = change["payload"]["after"]
    assert after["id"] == web["id"] and after["name"] == "Serwer WWW"
    assert after["properties"]["memory_gb"] == 12
    assert after["properties"]["location"] == "DC ręczne"
    assert after["properties"]["inventory_address"] == "10.1.0.14"
    assert after["properties"]["runtime_stack"][0]["version"] == "3.12.2"
    assert after["properties"]["runtime_stack"][0]["enabled"] is False
    assert after["layout"] == {"x": 420, "y": 600}
    selected = apply(client, root, saved, change)
    assert selected.status_code == 200, selected.text
    assert len(selected.json()["components"]) == 4

    web_in_model = next(child for child in saved["components"] if child["id"] == web["id"])
    web_in_model["layout"]["y"] = 601
    response = apply(client, root, saved, change)
    assert response.status_code == 422
    assert "Model zmienił się" in response.json()["detail"]


@pytest.mark.regression
def test_ansible_same_name_does_not_claim_manually_created_resource(client):
    root = resource("inventory")
    existing = resource("manual", name="db-01", properties={"memory_gb": 5})
    document = {"_meta": {"hostvars": {"db-01": {"memory_gb": 10}}}}
    result = probe(client, root, document, [existing])
    change, = result["changes"]
    assert change["status"] == "conflict" and not change["default_selected"]
    assert change["payload"]["before"] is None
    selected = apply(client, root, draft(root, existing), change)
    assert selected.status_code == 200, selected.text
    manual, imported = selected.json()["components"][1:]
    assert manual["id"] == "manual" and manual["properties"] == {"memory_gb": 5}
    assert imported["name"] == "db-01 (2)"


@pytest.mark.integration
@pytest.mark.regression
def test_proxmox_api_and_export_share_inventory_and_guest_migration(client, monkeypatch):
    root = resource("pve-cluster", "proxmox")
    rows = [
        {"type": "lxc", "id": "lxc/103", "node": "pve2", "vmid": 103, "name": "db", "maxmem": 2147483648},
        {"type": "qemu", "id": "qemu/101", "node": "pve1", "vmid": 101, "name": "web", "maxcpu": 2},
        {"type": "qemu", "id": "qemu/102", "node": "pve2", "vmid": 102, "name": "web", "maxcpu": 4},
        {"type": "lxc", "id": "lxc/104", "node": "pve1", "vmid": 104, "name": "db", "maxmem": 4294967296},
        {"type": "storage", "id": "storage/pve1/local", "node": "pve1", "storage": "local", "maxdisk": 107374182400},
        {"type": "sdn", "id": "sdn/pve2/zone-prod", "node": "pve2", "sdn": "zone-prod"},
        {"type": "node", "id": "node/pve1", "node": "pve1", "maxcpu": 32},
        {"type": "node", "id": "node/pve2", "node": "pve2", "maxcpu": 16},
        {"type": "pool", "id": "/pool/ignore"},
    ]
    exported = probe(client, root, rows, connector="proxmox_api")
    assert exported["stats"]["added"] == 8
    assert "1." in exported["warnings"][0]

    original_client = httpx.Client

    def respond(request):
        assert request.method == "GET"
        assert str(request.url) == "https://pve.example.invalid:8006/api2/json/cluster/resources"
        assert request.headers["authorization"] == "PVEAPIToken=user@pve!inventory=test-only"
        assert "x-api-key" not in request.headers
        return httpx.Response(200, json={"data": list(reversed(rows))})

    def fake_proxmox_client(**kwargs):
        assert kwargs["follow_redirects"] is False
        return original_client(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr("app.domain.discovery.httpx.Client", fake_proxmox_client)
    live = probe(client, root, None, connector="proxmox_api", mode="live_api",
                 endpoint_url="https://pve.example.invalid:8006", auth_type="api_key",
                 bearer_token="user@pve!inventory=test-only")
    assert live["discovered_children"] == exported["discovered_children"]
    assert live["changes"] == exported["changes"]
    assert "test-only" not in json.dumps(live)
    by_identity = {
        child["properties"]["discovery_source"]["external_id"]: child
        for child in live["discovered_children"]
    }
    assert by_identity["qemu/101"]["type_key"] == "virtual_machine"
    assert by_identity["qemu/101"]["parent_id"] == by_identity["node/pve1"]["id"]
    assert by_identity["lxc/103"]["parent_id"] == by_identity["node/pve2"]["id"]
    assert by_identity["storage/pve1/local"]["properties"]["storage_gb"] == 100
    guest_only = next(change for change in live["changes"] if change["field_key"] == "qemu/101")
    assert apply(client, root, draft(root), guest_only).status_code == 422
    response = apply(client, root, draft(root), *live["changes"])
    assert response.status_code == 200, response.text
    model = response.json()
    report = client.post(f"{P}/analysis", json=model)
    assert report.status_code == 200, report.text
    assert report.json()["hierarchy_summary"]["main_component_count"] == 9

    children = [child for child in model["components"] if child["id"] != root["id"]]
    repeat = probe(client, root, rows, children, connector="proxmox_api")
    assert repeat["stats"] == {"total": 8, "added": 0, "conflicts": 0, "unchanged": 8}

    # A migration updates containment only after approval. The guest keeps the original model ID.
    rows[1]["node"] = "pve2"
    moved = probe(client, root, {"data": rows}, children, connector="proxmox_api")
    change, = [change for change in moved["changes"] if change["status"] == "conflict"]
    assert change["field_key"] == "qemu/101" and not change["default_selected"]
    assert change["payload"]["after"]["id"] == by_identity["qemu/101"]["id"]
    assert change["payload"]["after"]["parent_id"] == by_identity["node/pve2"]["id"]
    applied = apply(client, root, model, change)
    assert applied.status_code == 200, applied.text
    assert len(applied.json()["components"]) == 9


@pytest.mark.regression
def test_proxmox_partial_read_and_version_export(client):
    root = resource("pve-cluster", "proxmox")
    version = probe(client, root, {"data": {"version": "8.4.1", "release": "8.4"}}, connector="proxmox_api")
    assert version["discovered_children"] == []
    assert next(c for c in version["changes"] if c["field_key"] == "version")["payload"] == {"version": "8.4.1"}
    partial = probe(client, root, [
        {"type": "qemu", "vmid": 42, "node": "unlisted-node", "name": "web"},
    ], connector="proxmox_api")
    assert partial["warnings"]
    assert partial["discovered_children"][0]["parent_id"] == root["id"]


@pytest.mark.integration
@pytest.mark.regression
def test_proxmox_explicit_link_keeps_existing_guest_and_observed_history(client):
    _, _, twin = create_twin(client)
    scope = resource("cluster", "proxmox")
    other_scope = resource("other-cluster", "proxmox")
    planned_vm = resource("planned-vm", "virtual_machine", name="orders-db", properties={
        "memory_gb": 4, "location": "DC testowe", "description": "Własny opis",
    }, layout={"x": 115, "y": 220})
    planned_lxc = resource("planned-lxc", "proxmox_lxc", name="Logi zaplanowane", properties={"memory_gb": 2})
    foreign_vm = resource("foreign-vm", "virtual_machine", name="orders-db", parent_id=other_scope["id"])
    initial = draft(scope, other_scope, planned_vm, planned_lxc, foreign_vm)
    initial["relationships"] = [{"id": "monitor", "source": planned_lxc["id"], "target": planned_vm["id"], "type_key": "REQUIRES"}]

    rows = [
        {"type": "node", "node": "pve1", "maxcpu": 16},
        {"type": "qemu", "vmid": 101, "node": "pve1", "name": "already-managed", "maxmem": 2 * 1024**3},
    ]
    first = probe(client, scope, rows, connector="proxmox_api", current_components=initial["components"])
    imported = apply(client, scope, initial, *first["changes"])
    assert imported.status_code == 200, imported.text
    model = imported.json()
    model_path = f"{P}/twins/{twin['id']}/model"
    saved = client.put(model_path, json={**model, "expected_revision": 0})
    assert saved.status_code == 200, saved.text
    repeated = probe(client, scope, rows, connector="proxmox_api", current_components=model["components"])
    assert repeated["stats"] == {"total": 2, "added": 0, "conflicts": 0, "unchanged": 2}

    rows.extend([
        {"type": "qemu", "vmid": 102, "node": "pve1", "name": "orders-db", "maxmem": 8 * 1024**3},
        {"type": "lxc", "vmid": 103, "node": "pve1", "name": "logs", "maxmem": 2 * 1024**3},
    ])
    observation_path = f"{P}/discovery/twins/{twin['id']}/proxmox/cluster/observations"
    captured = client.post(observation_path, json={"payload": json.dumps(rows)})
    assert captured.status_code == 201, captured.text
    preview = probe(client, scope, rows, connector="proxmox_api", current_components=model["components"])
    candidates = {item["component"]["id"]: item["component"] for item in preview["proxmox_link_targets"]}
    assert candidates.keys() == {planned_vm["id"], planned_lxc["id"]}
    duplicate, = [entry for entry in preview["changes"] if entry["field_key"] == "qemu/102"]
    assert duplicate["status"] == "conflict" and not duplicate["default_selected"]
    assert duplicate["payload"]["before"] is None
    vm_link = {"before": candidates[planned_vm["id"]], "external_id": "qemu/102"}
    lxc_link = {"before": candidates[planned_lxc["id"]], "external_id": "lxc/103"}

    assert apply(client, scope, model, duplicate, proxmox_links=[vm_link]).status_code == 422
    assert apply(client, scope, model, proxmox_links=[{**vm_link, "external_id": "qemu/101"}]).status_code == 422
    assert apply(client, scope, model, proxmox_links=[{**vm_link, "external_id": "lxc/103"}]).status_code == 422
    assert apply(client, scope, model, proxmox_links=[{**vm_link, "before": foreign_vm}]).status_code == 422
    stale_model = {**model, "components": [
        {**node, "name": "zmiana po podglądzie"} if node["id"] == planned_vm["id"] else node
        for node in model["components"]
    ]}
    assert apply(client, scope, stale_model, proxmox_links=[vm_link]).status_code == 422

    linked = apply(client, scope, model, proxmox_links=[vm_link, lxc_link])
    assert linked.status_code == 200, linked.text
    result = linked.json()
    assert result["relationships"] == model["relationships"] and len(result["components"]) == len(model["components"])
    for link in (vm_link, lxc_link):
        before = link["before"]
        actual = next(node for node in result["components"] if node["id"] == before["id"])
        assert actual == {**before, "properties": {**before["properties"], "discovery_source": {
            "connector": "proxmox_api", "scope_id": scope["id"], "external_id": link["external_id"],
        }}}
    assert client.get(model_path).json()["revision"] == 1
    saved = client.put(model_path, json={**result, "expected_revision": 1})
    assert saved.status_code == 200, saved.text

    comparison = client.get(observation_path).json()
    ram, = [row for row in comparison["rows"] if row["external_id"] == "qemu/102" and row["field"] == "memory_gb"]
    assert comparison["selected_id"] == captured.json()["id"]
    assert (ram["component_id"], ram["desired"], ram["observed"], ram["status"]) == (planned_vm["id"], 4, 8, "changed")
    final = probe(client, scope, rows, connector="proxmox_api", current_components=result["components"])
    guest, = [entry for entry in final["changes"] if entry["field_key"] == "qemu/102"]
    assert guest["id"] == planned_vm["id"] and guest["status"] == "conflict" and not guest["default_selected"]
    assert final["stats"]["added"] == 0 and not final["proxmox_link_targets"]


@pytest.mark.integration
@pytest.mark.regression
def test_proxmox_observations_keep_desired_revision_and_history(client, monkeypatch):
    _, environment, twin = create_twin(client)
    scope = resource("cluster", "proxmox")
    other_scope = resource("other-cluster", "proxmox")
    rows = [
        {"type": "node", "node": "pve1", "maxcpu": 16},
        {"type": "qemu", "vmid": 101, "node": "pve1", "name": "web", "maxmem": 4 * 1024**3},
        {"type": "qemu", "vmid": 102, "node": "pve1", "name": "db", "maxmem": 2 * 1024**3},
    ]
    preview = probe(client, scope, rows, connector="proxmox_api")
    applied = apply(client, scope, draft(scope, other_scope), *preview["changes"])
    assert applied.status_code == 200, applied.text
    twin_path = f"{P}/twins/{twin['id']}"
    model_path = f"{twin_path}/model"
    desired = applied.json()
    saved = client.put(model_path, json={**desired, "expected_revision": 0})
    assert saved.status_code == 200, saved.text
    baseline = client.get(model_path).json()
    graph_revisions = select(GraphRevision.revision).where(GraphRevision.twin_id == twin["id"]).order_by(GraphRevision.revision)
    with SessionLocal() as db:
        baseline_revisions = list(db.scalars(graph_revisions))

    path = f"{P}/discovery/twins/{twin['id']}/proxmox/cluster/observations"
    other_path = path.replace("/cluster/", "/other-cluster/")
    assert client.get(path).json() == {"desired_revision": 1, "selected_id": None, "history": [], "rows": []}

    status = 200
    requests = []
    original_client = httpx.Client

    def respond(request):
        assert request.method == "GET" and request.url.path == "/api2/json/cluster/resources"
        assert request.headers["authorization"] == "PVEAPIToken=user@pve!read=synthetic-token"
        requests.append(request.url.host)
        return httpx.Response(status, json={"data": rows, "unused": "raw-response-marker"})

    monkeypatch.setattr("app.domain.discovery.httpx.Client", lambda **kwargs: original_client(
        transport=httpx.MockTransport(respond), **kwargs,
    ))
    live_input = {
        "mode": "live_api", "endpoint_url": "https://pve.example.invalid:8006/?ignored=private-query",
        "auth_type": "api_key", "bearer_token": "user@pve!read=synthetic-token",
    }
    other_twin = client.post(f"{P}/environments/{environment['id']}/twins", json={"name": "Isolated"}).json()
    assert client.post(path.replace(twin["id"], other_twin["id"]), json=live_input).status_code == 404
    assert not requests

    first = client.post(path, json=live_input)
    assert first.status_code == 201, first.text
    assert first.json()["status"] == "ok" and first.json()["source_host"] == "pve.example.invalid:8006"
    first_id = first.json()["id"]
    rows[1]["maxmem"] = 8 * 1024**3
    drifted = client.post(path, json=live_input)
    assert drifted.status_code == 201, drifted.text
    drifted_id = drifted.json()["id"]

    comparison = client.get(path).json()
    assert comparison["selected_id"] == drifted_id and comparison["desired_revision"] == 1
    ram, = [r for r in comparison["rows"] if r["external_id"] == "qemu/101" and r["field"] == "memory_gb"]
    assert (ram["desired"], ram["observed"], ram["status"]) == (4, 8, "changed")
    original = client.get(path, params={"observation_id": first_id}).json()
    assert original["rows"] and all(row["status"] == "same" for row in original["rows"])
    assert client.get(other_path, params={"observation_id": drifted_id}).status_code == 404

    partial = client.post(path, json={"mode": "payload", "payload": json.dumps(rows[:2])})
    assert partial.status_code == 201, partial.text
    assert partial.json()["status"] == "partial" and partial.json()["warnings"]
    missing, = [r for r in client.get(path).json()["rows"] if r["external_id"] == "qemu/102"]
    assert missing["status"] == "missing" and missing["observed"] is None

    status = 503
    failed = client.post(path, json=live_input)
    assert failed.status_code == 201, failed.text
    assert failed.json()["status"] == "failed" and "HTTP 503" in failed.json()["warnings"][0]
    comparison = client.get(path).json()
    assert comparison["rows"] == [] and comparison["selected_id"] == failed.json()["id"]
    assert [x["status"] for x in comparison["history"]] == ["failed", "partial", "ok", "ok"]
    assert client.get(model_path).json() == baseline
    with SessionLocal() as db:
        assert list(db.scalars(graph_revisions)) == baseline_revisions
        stored = db.scalars(select(ProxmoxObservation).where(ProxmoxObservation.twin_id == twin["id"])).all()
        assert len(stored) == 4
        for item in stored:
            details = json.dumps([item.payload, item.warnings, item.source_host])
            assert all(secret not in details for secret in ("synthetic-token", "private-query", "raw-response-marker"))

    for vm in desired["components"]:
        if vm["id"] == ram["component_id"]:
            vm["properties"]["memory_gb"] = 12
    updated = client.put(model_path, json={**desired, "expected_revision": 1})
    assert updated.status_code == 200, updated.text
    historical = client.get(path, params={"observation_id": drifted_id}).json()
    ram, = [row for row in historical["rows"] if row["external_id"] == "qemu/101" and row["field"] == "memory_gb"]
    assert historical["desired_revision"] == 2 and (ram["desired"], ram["observed"]) == (12, 8)


@pytest.mark.integration
@pytest.mark.regression
def test_rabbitmq_file_and_api_match_across_vhosts_and_reimport(client, monkeypatch):
    root = resource("broker", "rabbitmq")
    app = resource("worker", "fastapi")
    overview = {"rabbitmq_version": "4.1.2", "erlang_version": "27.3"}
    definitions = {
        "vhosts": [{"name": "/prod"}, {"name": "/dev"}],
        "exchanges": [
            {"name": "events", "vhost": "/prod", "type": "topic"},
            {"name": "dead", "vhost": "/prod", "type": "direct"},
        ],
        "queues": [
            {"name": "jobs", "vhost": "/prod", "arguments": {
                "x-queue-type": "quorum", "x-dead-letter-exchange": "dead", "x-message-ttl": 0,
            }},
            {"name": "jobs", "vhost": "/dev", "arguments": {"x-queue-type": "stream"}},
        ],
        "bindings": [
            {"source": "events", "destination": "jobs", "vhost": "/prod", "routing_key": "job.new"},
            {"source": "events", "destination": "jobs", "vhost": "/prod", "routing_key": "job.retry"},
            {"source": "amq.fanout", "destination": "jobs", "vhost": "/dev", "routing_key": ""},
        ],
        "policies": [{"name": "retention", "vhost": "/prod", "pattern": "^jobs$", "apply-to": "quorum_queues",
                      "priority": -1, "definition": {"message-ttl": 1000}}],
        "users": [{"name": "test", "password_hash": "must-not-be-copied"}],
    }
    document = {"overview": overview, "definitions": definitions}
    exported = probe(client, root, document, connector="rabbitmq_api", current_components=[root, app])
    original_client = httpx.Client
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        assert request.url.host == "broker.example.invalid"
        if request.url.path.endswith("/overview"):
            return httpx.Response(200, json=overview)
        return httpx.Response(200, json={name: list(reversed(values)) for name, values in definitions.items()})

    def fake_client(**kwargs):
        assert kwargs["follow_redirects"] is False
        return original_client(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr("app.domain.discovery.httpx.Client", fake_client)
    live = probe(client, root, None, connector="rabbitmq_api", mode="live_api",
                 endpoint_url="https://broker.example.invalid/rmq/api/definitions", current_components=[root, app])
    assert requests == [("GET", "/rmq/api/overview"), ("GET", "/rmq/api/definitions")]
    assert live == exported
    assert "must-not-be-copied" not in json.dumps(live)
    assert len(live["discovered_children"]) == 8
    routes = live["discovered_relationships"]
    assert len(routes) == 3

    children = {node["id"]: node for node in live["discovered_children"]}
    vhosts = {node["properties"]["vhost"]: node["id"] for node in children.values()
              if node["type_key"] == "rabbitmq_vhost"}
    queues = {node["properties"]["vhost"]: node for node in children.values()
              if node["type_key"] == "rabbitmq_queue"}
    assert all(node["name"] == "jobs" and node["parent_id"] == vhosts[vhost] for vhost, node in queues.items())
    assert queues["/prod"]["id"] != queues["/dev"]["id"]
    assert queues["/prod"]["properties"]["ttl_ms"] == 0
    by_target = {route["target"]: route["properties"]["rabbitmq_routes"] for route in routes}
    assert by_target[queues["/prod"]["id"]] == [
        {"kind": "binding", "routing_key": "job.new"}, {"kind": "binding", "routing_key": "job.retry"},
    ]
    assert by_target[queues["/dev"]["id"]] == [{"kind": "binding", "routing_key": ""}]
    assert all(children[route["source"]]["parent_id"] == children[route["target"]]["parent_id"] for route in routes)
    standalone = next(change for change in live["changes"] if change["scope"] == "inventory_relationship")
    failed = apply(client, root, draft(root, app), standalone)
    assert failed.status_code == 422

    accepted = [change for change in live["changes"] if change["scope"].startswith("inventory_") and change["default_selected"]]
    response = apply(client, root, draft(root, app), *accepted)
    assert response.status_code == 200, response.text
    model = response.json()
    model["relationships"].append({
        "id": "worker-reads-queue", "source": app["id"], "target": queues["/prod"]["id"],
        "type_key": "READS_FROM", "properties": {},
    })
    _, _, twin = create_twin(client)
    path = f"{P}/twins/{twin['id']}"
    assert client.put(f"{path}/model", json={**model, "expected_revision": 0}).status_code == 200
    saved = client.get(f"{path}/model").json()["model"]
    impact = client.get(f"{path}/components/{queues['/prod']['id']}/impact").json()
    assert app["id"] in {node["id"] for node in impact["affected_components"]}
    analysis = client.post(f"{P}/analysis", json=saved).json()
    assert analysis["hierarchy_summary"]["main_component_count"] == 2
    assert any(edge["source"] == app["id"] and edge["target"] == root["id"]
               and edge["underlying_count"] == 1 for edge in analysis["virtual_main_edges"])
    repeat = probe(client, root, document, connector="rabbitmq_api", current_components=saved["components"],
                   current_child_relationships=saved["relationships"])
    assert all(change["status"] == "unchanged" for change in repeat["changes"] if change["scope"].startswith("inventory_"))
    exported_config = client.post(f"{P}/iac/export", json={
        "format": "component_config", "component_id": root["id"], "model": saved,
    })
    assert exported_config.status_code == 200, exported_config.text
    native = json.loads(exported_config.json()["code"])
    assert {binding["routing_key"] for binding in native["bindings"]} == {"job.new", "job.retry", ""}
    assert all(exchange["name"] != "amq.fanout" for exchange in native["exchanges"])
    assert native["policies"][0]["definition"] == {"message-ttl": 1000}
    full_import = client.post(f"{P}/iac/import", json={
        "format": "rabbitmq_definitions", "content": exported_config.json()["code"],
    })
    assert full_import.status_code == 200, full_import.text
    assert len(full_import.json()["model"]["components"]) == 9
    assert len(full_import.json()["model"]["relationships"]) == 3


@pytest.mark.regression
def test_rabbitmq_preview_links_existing_vhost_resource_only_on_approval(client):
    root = resource("broker", "rabbitmq")
    vhost = resource("legacy-vh", "rabbitmq_vhost", name="vhost:/prod", parent_id=root["id"], properties={"vhost": "/prod"})
    queue = resource("legacy-q", "rabbitmq_queue", name="/prod/jobs", parent_id=root["id"],
                     properties={"vhost": "/prod", "description": "Ręczny opis"})
    document = {"vhosts": [{"name": "/prod"}], "queues": [{"vhost": "/prod", "name": "jobs"}]}
    result = probe(client, root, document, connector="rabbitmq_api", current_components=[root, vhost, queue])
    assert all(change["status"] == "conflict" and not change["default_selected"] for change in result["changes"])
    assert {change["payload"]["after"]["id"] for change in result["changes"]} == {queue["id"], vhost["id"]}
    selected = apply(client, root, draft(root, vhost, queue), *result["changes"])
    assert selected.status_code == 200, selected.text
    updated = selected.json()["components"][-1]
    assert updated["id"] == queue["id"]
    assert updated["parent_id"] == vhost["id"]
    assert updated["properties"]["description"] == "Ręczny opis"
    assert updated["properties"]["discovery_source"]["connector"] == "rabbitmq_api"


@pytest.mark.regression
def test_rabbitmq_overview_without_definitions_reports_partial_read(client, monkeypatch):
    root = resource("broker", "rabbitmq")
    original_client = httpx.Client

    def respond(request):
        if request.url.path == "/api/overview":
            return httpx.Response(200, json={"rabbitmq_version": "4.1.2"})
        return httpx.Response(403)

    monkeypatch.setattr("app.domain.discovery.httpx.Client", lambda **kwargs: original_client(
        transport=httpx.MockTransport(respond), **kwargs
    ))
    result = probe(client, root, None, connector="rabbitmq_api", mode="live_api",
                   endpoint_url="https://broker.example.invalid")
    assert result["discovered_children"] == [] and result["discovered_relationships"] == []
    assert any("HTTP 403" in warning for warning in result["warnings"])
    assert any(change["field_key"] == "version" for change in result["changes"])
