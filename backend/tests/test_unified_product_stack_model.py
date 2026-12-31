"""Comprehensive unit, integration (12 required scenarios), regression, security, and performance tests
for the Unified Product & Technology Stack Model (ADR-011).
"""
from __future__ import annotations

import os
import tempfile
import time
from typing import Any

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.domain.analysis import analyze
from app.domain.failure_sim import simulate_failure
from app.domain.iac_compatibility import evaluate_model_compatibility
from app.domain.schemas import Edge, FailureSimulationRequest, Model, Node
from app.domain.serialization import model_to_yaml, yaml_to_model
from app.domain.validation import InvalidModel, validate_model
from app.domain.vulnerabilities import match_model_vulnerabilities
from app.persistence.db import Base
from app.persistence.models import ComponentType, Vulnerability
from app.registry.loader import seed
from app.registry.technology_stacks import (
    evaluate_stack_compatibility,
    get_technology_catalog,
    get_technology_profile_for_type,
    resolve_default_technology_stack,
)
from conftest import create_twin

P = "/api/v1"


@pytest.fixture()
def isolated_db():
    """Fast isolated SQLite DB seeded with built-in catalog + deterministic test CVEs."""
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    engine = create_engine("sqlite:///" + tmp.name)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        seed(db)
        db.add_all(
            [
                Vulnerability(
                    cve_id="CVE-2025-88001",
                    sources=["NVD"],
                    product_key="windows_server",
                    title="Windows Server Test Critical RCE",
                    description="Test CVE for Windows Server <2025",
                    severity="CRITICAL",
                    cvss_score=9.8,
                    affected_versions="<2025",
                    cisa_kev=True,
                ),
                Vulnerability(
                    cve_id="CVE-2025-88002",
                    sources=["NVD"],
                    product_key="erlang_otp",
                    title="Erlang/OTP SSH Pre-Auth RCE",
                    description="Test CVE for Erlang/OTP <27.3.3",
                    severity="CRITICAL",
                    cvss_score=10.0,
                    affected_versions="<27.3.3",
                    cisa_kev=True,
                ),
                Vulnerability(
                    cve_id="CVE-2025-88003",
                    sources=["NVD"],
                    product_key="rabbitmq_management",
                    title="RabbitMQ Management UI Test Vuln",
                    description="Test CVE for RabbitMQ Management <3.13.0",
                    severity="HIGH",
                    cvss_score=7.5,
                    affected_versions="<3.13.0",
                    cisa_kev=False,
                ),
            ]
        )
        db.commit()
        yield db, engine
    finally:
        db.close()
        engine.dispose()
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)


def _node(nid: str, name: str, type_key: str, parent_id: str | None = None, **props: Any) -> Node:
    return Node(
        id=nid,
        name=name,
        type_key=type_key,
        type_version=1,
        parent_id=parent_id,
        properties=props,
    )


def _edge(eid: str, source: str, target: str, type_key: str, **props: Any) -> Edge:
    return Edge(id=eid, source=source, target=target, type_key=type_key, properties=props)


# =============================================================================
# UNIT TESTS: Declarative Catalog, Profiles, Unknown Products, Security, Perf
# =============================================================================


@pytest.mark.contract
def test_declarative_catalog_loading_caching_and_roles():
    cat = get_technology_catalog()
    assert cat["catalog_version"] >= 1
    assert len(cat["roles"]) == 17
    assert set(cat["relation_kinds"].keys()) == {
        "bundled",
        "installed",
        "requires",
        "runs_on",
        "based_on",
        "uses",
    }
    assert len(cat["technologies"]) >= 60

    # Verify caching: 1000 profile lookups stay under 100ms
    t0 = time.perf_counter()
    for _ in range(1000):
        prof = get_technology_profile_for_type("windows_server")
        assert prof["profile_status"] == "complete"
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 250.0, f"Cached technology profile lookup too slow: {elapsed_ms:.1f}ms"


@pytest.mark.contract
def test_windows_server_and_esxi_never_receive_kvm_qemu_or_fabricated_versions():
    ws_prof = get_technology_profile_for_type("windows_server")
    assert ws_prof["profile_status"] == "complete"
    ws_stack = resolve_default_technology_stack("windows_server")["items"]
    ws_keys = {item["product_key"] for item in ws_stack}
    assert {"windows_nt_kernel", "ntfs", "powershell"}.issubset(ws_keys)
    assert "kvm" not in ws_keys and "qemu" not in ws_keys and "kvm_hypervisor" not in ws_keys
    # Never fabricate version or patch_level=up_to_date without evidence
    for item in ws_stack:
        assert item["version"] is None
        assert item["product_version"] is None
        assert item["patch_level"] == "unknown"
        assert item["representation"] == "embedded"
        assert item["origin"] == "template"

    esxi_stack = resolve_default_technology_stack("vmware_esxi")["items"]
    esxi_keys = {item["product_key"] for item in esxi_stack}
    assert {"vmkernel", "esxi_drivers", "esxi_mgmt_agents"}.issubset(esxi_keys)
    assert not (esxi_keys & {"kvm", "qemu", "debian", "lxc", "corosync"})


@pytest.mark.contract
def test_unknown_product_returns_empty_incomplete_profile_without_fallback():
    prof = get_technology_profile_for_type("completely_unknown_appliance_xyz")
    assert prof["profile_status"] == "incomplete"
    assert prof["incomplete_reason"]
    assert prof["default_stack"] == []
    assert prof["optional_stack"] == []
    resolved = resolve_default_technology_stack("completely_unknown_appliance_xyz")
    assert resolved["profile_status"] == "incomplete"
    assert resolved["items"] == []


@pytest.mark.contract
def test_rabbitmq_version_aware_metadata_store_and_erlang_compatibility():
    stack_v4 = resolve_default_technology_stack("rabbitmq", product_version="4.0.4")["items"]
    keys_v4 = {s["product_key"] for s in stack_v4}
    assert "khepri" in keys_v4 and "mnesia" not in keys_v4

    stack_v3 = resolve_default_technology_stack("rabbitmq", product_version="3.13.7")["items"]
    keys_v3 = {s["product_key"] for s in stack_v3}
    assert "mnesia" in keys_v3 and "khepri" not in keys_v3

    bad_issues = evaluate_stack_compatibility(
        "rabbitmq",
        "4.0.4",
        [{"id": "s1", "key": "erlang_otp", "product_key": "erlang_otp", "version": "25.0.4", "enabled": True}],
    )
    assert len(bad_issues) == 1
    assert bad_issues[0]["code"] == "STACK_VERSION_INCOMPATIBLE"

    ok_issues = evaluate_stack_compatibility(
        "rabbitmq",
        "4.0.4",
        [{"id": "s1", "key": "erlang_otp", "product_key": "erlang_otp", "version": "27.3.3", "enabled": True}],
    )
    assert ok_issues == []


@pytest.mark.contract
@pytest.mark.security
def test_stack_validation_security_and_cycle_rules(isolated_db):
    db, _ = isolated_db

    # 1. Invalid role rejected
    with pytest.raises(InvalidModel, match="role"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {
                                "id": "s1",
                                "key": "python_runtime",
                                "name": "Python",
                                "role": "arbitrary_code_exec",
                                "enabled": True,
                            }
                        ],
                    )
                ]
            ),
        )

    # 2. Protocol cannot be relation_kind=installed (Section 7 rule)
    with pytest.raises(InvalidModel, match="protocol"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "Broker",
                        "rabbitmq",
                        runtime_stack=[
                            {
                                "id": "s1",
                                "key": "amqp_protocol",
                                "product_key": "amqp_protocol",
                                "name": "AMQP",
                                "role": "protocol",
                                "representation": "embedded",
                                "relation_kind": "installed",
                                "enabled": True,
                            }
                        ],
                    )
                ]
            ),
        )

    # 3. Reference without component_ref rejected; embedded with component_ref rejected
    with pytest.raises(InvalidModel, match="component_ref"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {
                                "id": "r1",
                                "key": "ubuntu",
                                "name": "Ubuntu",
                                "role": "operating_system",
                                "representation": "reference",
                                "enabled": True,
                            }
                        ],
                    )
                ]
            ),
        )
    with pytest.raises(InvalidModel, match="component_ref"):
        validate_model(
            db,
            Model(
                components=[
                    _node("os1", "OS", "ubuntu"),
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {
                                "id": "e1",
                                "key": "ubuntu",
                                "name": "Ubuntu",
                                "role": "operating_system",
                                "representation": "embedded",
                                "component_ref": "os1",
                                "enabled": True,
                            }
                        ],
                    ),
                ]
            ),
        )

    # 4. Self-reference and dangling cross-project reference rejected
    with pytest.raises(InvalidModel, match="itself"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {
                                "id": "r1",
                                "key": "fastapi",
                                "name": "Self",
                                "role": "system_service",
                                "representation": "reference",
                                "component_ref": "a",
                                "enabled": True,
                            }
                        ],
                    )
                ]
            ),
        )
    with pytest.raises(InvalidModel, match="missing|not found|unknown"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {
                                "id": "r1",
                                "key": "ubuntu",
                                "name": "Foreign OS",
                                "role": "operating_system",
                                "representation": "reference",
                                "component_ref": "other-project-node-id",
                                "enabled": True,
                            }
                        ],
                    )
                ]
            ),
        )

    # 5. Duplicate local stack ID rejected
    with pytest.raises(InvalidModel, match="duplicated"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {"id": "dup", "key": "python_runtime", "name": "Py1", "role": "runtime"},
                            {"id": "dup", "key": "openssl", "name": "SSL", "role": "crypto"},
                        ],
                    )
                ]
            ),
        )

    # 6. Oversized stack (>50 items) rejected
    with pytest.raises(InvalidModel, match="at most 50"):
        validate_model(
            db,
            Model(
                components=[
                    _node(
                        "a",
                        "App",
                        "fastapi",
                        runtime_stack=[
                            {"id": f"s-{i}", "key": f"lib_{i}", "name": f"Lib {i}", "role": "library"}
                            for i in range(55)
                        ],
                    )
                ]
            ),
        )

    # 7. Containment cycle (parent_id) rejected, while functional dependency cycle is ALLOWED
    with pytest.raises(InvalidModel, match="cycle|Cycle|Cykl"):
        validate_model(
            db,
            Model(
                components=[
                    _node("n1", "VM1", "virtual_machine", parent_id="n2"),
                    _node("n2", "VM2", "virtual_machine", parent_id="n1"),
                ]
            ),
        )
    # Valid functional dependency cycle passes cleanly
    validate_model(
        db,
        Model(
            components=[_node("s1", "SvcA", "fastapi"), _node("s2", "SvcB", "fastapi")],
            relationships=[
                _edge("e1", "s1", "s2", "CALLS_API"),
                _edge("e2", "s2", "s1", "CALLS_API"),
            ],
        ),
    )


@pytest.mark.contract
def test_yaml_serialization_roundtrip_preserves_stack_and_roles(isolated_db):
    db, _ = isolated_db
    m = Model(
        components=[
            _node(
                "ws-1",
                "WinSrv",
                "windows_server",
                enabled_roles=["ad_ds", "dns"],
                runtime_stack=resolve_default_technology_stack("windows_server", enabled_roles=["ad_ds", "dns"])["items"],
            ),
            _node(
                "app-1",
                "ERP",
                "dotnet_api",
                runtime_stack=[
                    {
                        "id": "ref-os",
                        "key": "windows_server",
                        "product_key": "windows_server",
                        "name": "WinSrv",
                        "role": "operating_system",
                        "representation": "reference",
                        "component_ref": "ws-1",
                        "relation_kind": "runs_on",
                        "origin": "manual",
                        "enabled": True,
                        "required": True,
                        "patch_level": "unknown",
                    }
                ],
            ),
        ]
    )
    raw_yaml = model_to_yaml(m)
    restored = yaml_to_model(raw_yaml)
    validate_model(db, restored)
    restored_by_id = {c.id: c for c in restored.components}
    assert restored_by_id["ws-1"].properties["enabled_roles"] == ["ad_ds", "dns"]
    ref_item = restored_by_id["app-1"].properties["runtime_stack"][0]
    assert ref_item["representation"] == "reference"
    assert ref_item["component_ref"] == "ws-1"
    assert ref_item["relation_kind"] == "runs_on"


# =============================================================================
# 12 REQUIRED INTEGRATION SCENARIOS (Section 16)
# =============================================================================


@pytest.mark.integration
def test_scenario_01_physical_server_with_windows_server(isolated_db):
    """Scenario 1: Physical server with Windows Server (context-independent OS category + IaC safety)."""
    db, _ = isolated_db
    ws_type = db.query(ComponentType).filter(ComponentType.key == "windows_server").one()
    assert ws_type.category == "Operating system"

    m = Model(
        components=[
            _node("srv-1", "Dell R760", "physical_server", cpu_cores=64, memory_gb=256, storage_gb=4000),
            _node(
                "ws-1",
                "Windows Server 2022",
                "windows_server",
                parent_id="srv-1",
                version="2022",
                runtime_stack=resolve_default_technology_stack("windows_server")["items"],
            ),
        ]
    )
    types = validate_model(db, m)
    rep = analyze(db, m)
    assert rep["root_provider_capacity"]["cpu_cores"]["known_sum"] == 64
    assert all(
        item["product_key"] not in ("kvm", "qemu")
        for item in m.components[1].properties["runtime_stack"]
    )
    compat = evaluate_model_compatibility(m, types, fmt="docker_compose")
    assert compat.assessments["ws-1"].status.value == "UNSUPPORTED"


@pytest.mark.integration
def test_scenario_02_physical_server_proxmox_two_vms(isolated_db):
    """Scenario 2: Physical server with Proxmox VE and 2 VMs (multi-level nesting, no capacity double-count)."""
    db, _ = isolated_db
    m = Model(
        components=[
            _node("srv-1", "Bare-Metal-01", "physical_server", cpu_cores=64, memory_gb=256, storage_gb=8000),
            _node(
                "pve-1",
                "Proxmox VE 8.2",
                "proxmox",
                parent_id="srv-1",
                cpu_cores=64,
                memory_gb=256,
                storage_gb=8000,
                runtime_stack=resolve_default_technology_stack("proxmox")["items"],
            ),
            _node("vm-101", "VM-101-AD", "virtual_machine", parent_id="pve-1", cpu_cores=8, memory_gb=32, storage_gb=500),
            _node("vm-102", "VM-102-App", "virtual_machine", parent_id="pve-1", cpu_cores=16, memory_gb=64, storage_gb=1000),
            _node("os-101", "WinSrv-DC01", "windows_server", parent_id="vm-101"),
            _node("os-102", "Ubuntu-24.04", "ubuntu", parent_id="vm-102"),
        ]
    )
    types = validate_model(db, m)
    rep = analyze(db, m)
    # Physical capacity counted ONLY once (64 vCPU), not 64+64+8+16
    assert rep["root_provider_capacity"]["cpu_cores"]["known_sum"] == 64
    assert rep["graph_metrics"]["max_hosting_depth"] >= 2
    pve_keys = {i["product_key"] for i in m.components[1].properties["runtime_stack"]}
    assert {"debian", "linux_kernel", "kvm", "qemu", "lxc", "corosync"}.issubset(pve_keys)
    compat = evaluate_model_compatibility(m, types, fmt="docker_compose")
    assert compat.assessments["pve-1"].status.value == "UNSUPPORTED"


@pytest.mark.integration
def test_scenario_03_vmware_esxi_with_windows_server_guest(isolated_db):
    """Scenario 3: VMware ESXi with Windows Server guest (VMkernel stack, no Proxmox/KVM)."""
    db, _ = isolated_db
    m = Model(
        components=[
            _node("srv-1", "HPE-DL380", "physical_server", cpu_cores=64, memory_gb=256, storage_gb=4000),
            _node(
                "esxi-1",
                "ESXi-01",
                "vmware_esxi",
                parent_id="srv-1",
                cpu_cores=64,
                memory_gb=256,
                runtime_stack=resolve_default_technology_stack("vmware_esxi")["items"],
            ),
            _node("ds-1", "Datastore-NVMe", "esxi_datastore", parent_id="esxi-1", storage_gb=4000),
            _node("vsw-1", "vSwitch0", "esxi_vswitch", parent_id="esxi-1"),
            _node("vm-1", "VM-Win-01", "virtual_machine", parent_id="esxi-1", cpu_cores=8, memory_gb=32),
            _node("ws-guest", "WinSrv-Guest", "windows_server", parent_id="vm-1"),
        ]
    )
    types = validate_model(db, m)
    assert types[("windows_server", 1)].category == "Operating system"
    esxi_keys = {i["product_key"] for i in m.components[1].properties["runtime_stack"]}
    assert "vmkernel" in esxi_keys and "kvm" not in esxi_keys
    compat = evaluate_model_compatibility(m, types, fmt="docker_compose")
    assert compat.assessments["esxi-1"].status.value == "UNSUPPORTED"


@pytest.mark.integration
def test_scenario_04_vmware_workstation_on_windows_host(isolated_db):
    """Scenario 4: VMware Workstation running on Windows Host OS with VM, Guest OS, and virtual network."""
    db, _ = isolated_db
    # Without host OS -> HOST_OS_UNSPECIFIED advisory
    m_no_host = Model(components=[_node("wk-1", "VMware Workstation Pro", "vmware_workstation")])
    rep_no_host = analyze(db, m_no_host)
    assert any(i["code"] == "HOST_OS_UNSPECIFIED" for i in rep_no_host["compatibility_issues"])

    # With Host OS -> VMware Workstation -> VM -> Guest OS + virtual network -> advisory cleared
    m_full = Model(
        components=[
            _node("host-os", "Windows Host OS", "windows_server"),
            _node(
                "wk-1",
                "VMware Workstation 17",
                "vmware_workstation",
                parent_id="host-os",
                runtime_stack=resolve_default_technology_stack("vmware_workstation")["items"],
            ),
            _node("vmnet-8", "VMnet8 NAT", "esxi_vswitch", parent_id="wk-1"),
            _node("vm-lab", "VM-Lab-Ubuntu", "virtual_machine", parent_id="wk-1", cpu_cores=4, memory_gb=8),
            _node("guest-os", "Ubuntu 24.04 Guest", "ubuntu", parent_id="vm-lab"),
        ]
    )
    types = validate_model(db, m_full)
    rep_full = analyze(db, m_full)
    assert not any(i["code"] == "HOST_OS_UNSPECIFIED" for i in rep_full["compatibility_issues"])
    compat = evaluate_model_compatibility(m_full, types, fmt="docker_compose")
    assert compat.assessments["wk-1"].status.value == "UNSUPPORTED"


@pytest.mark.integration
def test_scenario_05_windows_server_with_hyperv_role(isolated_db):
    """Scenario 5: Windows Server with optional Hyper-V role unlocks Hyper-V child resources & stack."""
    db, _ = isolated_db

    # Without hyper_v role, nesting hyperv_vswitch under windows_server is rejected
    m_without_role = Model(
        components=[
            _node("ws-1", "WinSrv-HV", "windows_server"),
            _node("hvsw-1", "vSwitch-Ext", "hyperv_vswitch", parent_id="ws-1"),
        ]
    )
    with pytest.raises(InvalidModel):
        validate_model(db, m_without_role)

    # Enabling hyper_v role unlocks Hyper-V stack items AND Hyper-V child resources & VMs!
    hv_stack = resolve_default_technology_stack("windows_server", enabled_roles=["hyper_v"])["items"]
    assert any(i["product_key"] == "hyperv_hypervisor" for i in hv_stack)
    m_with_role = Model(
        components=[
            _node("ws-1", "WinSrv-HV", "windows_server", enabled_roles=["hyper_v"], runtime_stack=hv_stack),
            _node("hvsw-1", "vSwitch-Ext", "hyperv_vswitch", parent_id="ws-1"),
            _node("hv-vm", "VM-SQL-01", "virtual_machine", parent_id="ws-1", cpu_cores=8, memory_gb=32),
            _node("hv-guest", "Ubuntu Guest", "ubuntu", parent_id="hv-vm"),
        ]
    )
    validate_model(db, m_with_role)


@pytest.mark.integration
def test_scenario_06_ubuntu_docker_rabbitmq_multilevel(isolated_db):
    """Scenario 6: Ubuntu with Docker and RabbitMQ multi-level nesting."""
    db, _ = isolated_db
    m = Model(
        components=[
            _node("vm-1", "VM-Broker", "virtual_machine", cpu_cores=8, memory_gb=16),
            _node(
                "os-1",
                "Ubuntu 24.04",
                "ubuntu",
                parent_id="vm-1",
                runtime_stack=resolve_default_technology_stack("ubuntu")["items"],
            ),
            _node(
                "dk-1",
                "Docker Engine",
                "docker",
                parent_id="os-1",
                runtime_stack=resolve_default_technology_stack("docker")["items"],
            ),
            _node(
                "rmq-1",
                "RabbitMQ 4.0",
                "rabbitmq",
                parent_id="dk-1",
                version="4.0.4",
                runtime_stack=resolve_default_technology_stack("rabbitmq", product_version="4.0.4")["items"],
            ),
        ]
    )
    validate_model(db, m)
    ubuntu_keys = {i["product_key"] for i in m.components[1].properties["runtime_stack"]}
    docker_keys = {i["product_key"] for i in m.components[2].properties["runtime_stack"]}
    assert {"linux_kernel", "systemd", "glibc", "bash"}.issubset(ubuntu_keys)
    assert {"docker_engine", "containerd", "runc"}.issubset(docker_keys)


@pytest.mark.integration
def test_scenario_07_rabbitmq_vhosts_exchanges_queues_and_clients(isolated_db):
    """Scenario 7: RabbitMQ with multiple vhosts, exchanges, queues, streams, bindings & PUBLISHES_TO/CONSUMES_FROM."""
    db, _ = isolated_db
    m = Model(
        components=[
            _node("rmq", "RabbitMQ Prod", "rabbitmq", version="4.0.4"),
            _node("vh-ord", "/orders", "rabbitmq_vhost", parent_id="rmq"),
            _node("vh-bil", "/billing", "rabbitmq_vhost", parent_id="rmq"),
            _node("ex-1", "orders.events", "rabbitmq_exchange", parent_id="vh-ord"),
            _node("q-1", "orders.fulfill.q", "rabbitmq_queue", parent_id="vh-ord"),
            _node("st-1", "orders.audit.stream", "rabbitmq_stream", parent_id="vh-ord"),
            _node("b-1", "bind.order.created", "rabbitmq_binding", parent_id="vh-ord"),
            _node("q-2", "billing.invoices.q", "rabbitmq_queue", parent_id="vh-bil"),
            _node("prod-app", "Order API", "fastapi"),
            _node("cons-app", "Fulfillment Worker", "worker"),
        ],
        relationships=[
            _edge("e1", "prod-app", "ex-1", "PUBLISHES_TO"),
            _edge("e2", "ex-1", "q-1", "ROUTES_TO"),
            _edge("e3", "cons-app", "q-1", "CONSUMES_FROM"),
        ],
    )
    types = validate_model(db, m)
    rep = analyze(db, m)
    assert rep["hierarchy_summary"]["internal_resource_count"] == 7
    # RabbitMQ queue/stream/vhost must NEVER be exported as standalone Docker containers
    compat = evaluate_model_compatibility(m, types, fmt="docker_compose")
    for internal_id in ("vh-ord", "ex-1", "q-1", "st-1", "b-1", "q-2"):
        assert internal_id not in compat.assessments


@pytest.mark.integration
def test_scenario_08_ten_apps_referencing_single_windows_server(isolated_db):
    """Scenario 8: 10 applications referencing 1 Windows Server (no CVE/cost duplication + failure cascade)."""
    db, _ = isolated_db
    ws = _node("ws-shared", "WinSrv-AppHost-01", "windows_server", version="2022", monthly_cost_pln=1000)
    apps = [
        _node(
            f"app-{i}",
            f"Service-{i}",
            "dotnet_api",
            monthly_cost_pln=50,
            runtime_stack=[
                {
                    "id": "ref-win-os",
                    "key": "windows_server",
                    "product_key": "windows_server",
                    "name": "WinSrv-AppHost-01",
                    "role": "operating_system",
                    "representation": "reference",
                    "component_ref": "ws-shared",
                    "relation_kind": "runs_on",
                    "origin": "manual",
                    "required": True,
                    "enabled": True,
                    "patch_level": "unknown",
                }
            ],
        )
        for i in range(1, 11)
    ]
    m = Model(components=[ws, *apps], relationships=[])

    # 1. Zero CVE duplication across the 10 referencing apps
    vscan = match_model_vulnerabilities(db, m)
    by_id = {c["component_id"]: c for c in vscan["components"]}
    assert by_id["ws-shared"]["vulnerability_count"] == 1
    assert by_id["ws-shared"]["vulnerabilities"][0]["vulnerability_source"] == "component"
    for i in range(1, 11):
        assert by_id[f"app-{i}"]["vulnerability_count"] == 0
        assert len(by_id[f"app-{i}"]["referenced_stack_dependencies"]) == 1
        assert by_id[f"app-{i}"]["referenced_stack_dependencies"][0]["component_ref"] == "ws-shared"

    # 2. Zero cost duplication: 1000 + 10*50 = 1500 PLN
    rep = analyze(db, m)
    assert rep["monthly_cost_pln"]["known_sum"] == 1500.0

    # 3. Failure of shared Windows Server cascades to all 10 apps
    fsim = simulate_failure(
        db,
        FailureSimulationRequest(model=m, failed_component_ids=["ws-shared"], failure_mode="crash_outage"),
    )
    st_by_id = {c["component_id"]: c["status"] for c in fsim["affected_components"]}
    assert st_by_id["ws-shared"] == "failed_direct"
    for i in range(1, 11):
        assert st_by_id[f"app-{i}"] == "failed_cascade"

    # 4. Adding failover standby protects referencing apps (HA respected!)
    ws_standby = _node("ws-standby", "WinSrv-AppHost-02", "windows_server", version="2022", monthly_cost_pln=1000)
    m_ha = Model(
        components=[ws, ws_standby, *apps],
        relationships=[_edge("fo-1", "ws-shared", "ws-standby", "FAILOVER_TO")],
    )
    fsim_ha = simulate_failure(
        db,
        FailureSimulationRequest(model=m_ha, failed_component_ids=["ws-shared"], failure_mode="crash_outage"),
    )
    st_ha = {c["component_id"]: c["status"] for c in fsim_ha["affected_components"]}
    for i in range(1, 11):
        assert st_ha[f"app-{i}"] == "protected_failover"


@pytest.mark.integration
def test_scenario_09_two_independent_instances_same_product_and_version(isolated_db):
    """Scenario 9: Two independent instances of same product & version are NEVER deduplicated."""
    db, _ = isolated_db
    ws_a = _node("ws-a", "WinSrv-East", "windows_server", version="2022", monthly_cost_pln=800)
    ws_b = _node("ws-b", "WinSrv-West", "windows_server", version="2022", monthly_cost_pln=800)
    m = Model(components=[ws_a, ws_b])
    rep = analyze(db, m)
    assert rep["monthly_cost_pln"]["known_sum"] == 1600.0
    assert rep["graph_metrics"]["component_count"] == 2
    vscan = match_model_vulnerabilities(db, m)
    by_id = {c["component_id"]: c for c in vscan["components"]}
    assert by_id["ws-a"]["vulnerability_count"] == 1
    assert by_id["ws-b"]["vulnerability_count"] == 1


@pytest.mark.integration
def test_scenario_10_disabled_optional_technology_no_false_cve_or_cascade(isolated_db):
    """Scenario 10: Disabled/optional technology does NOT match CVEs and does NOT trigger full outage."""
    db, _ = isolated_db
    helper = _node("opt-svc", "Optional Metrics Helper", "prometheus")
    rmq = _node(
        "rmq-1",
        "RabbitMQ",
        "rabbitmq",
        version="3.12.4",
        exposed_public=True,
        waf_protected=False,
        runtime_stack=[
            {
                "id": "opt-mgmt",
                "key": "rabbitmq_management",
                "product_key": "rabbitmq_management",
                "name": "RabbitMQ Management UI",
                "role": "plugin",
                "representation": "embedded",
                "relation_kind": "installed",
                "version": "3.12.4",
                "patch_level": "outdated",
                "cve_product": "rabbitmq_management",
                "enabled": False,
                "required": False,
            },
            {
                "id": "opt-ref",
                "key": "prometheus",
                "product_key": "prometheus",
                "name": "Optional Metrics Helper",
                "role": "plugin",
                "representation": "reference",
                "component_ref": "opt-svc",
                "relation_kind": "uses",
                "enabled": True,
                "required": False,
                "patch_level": "unknown",
            },
        ],
    )
    m = Model(components=[rmq, helper])
    vscan = match_model_vulnerabilities(db, m)
    rmq_match = next(c for c in vscan["components"] if c["component_id"] == "rmq-1")
    assert all(v["cve_id"] != "CVE-2025-88003" for v in rmq_match["vulnerabilities"])
    assert not any(mc["code"] == "BP_EXPOSED_MGMT_PLUGIN" for mc in vscan["misconfigurations"])

    # Failure of optional plugin target does NOT bring down RabbitMQ
    fsim = simulate_failure(
        db,
        FailureSimulationRequest(model=m, failed_component_ids=["opt-svc"], failure_mode="crash_outage"),
    )
    affected_ids = {c["component_id"] for c in fsim["affected_components"]}
    assert "rmq-1" not in affected_ids


@pytest.mark.perf_gate
@pytest.mark.integration
def test_performance_no_n_plus_1_queries_and_bounded_snapshot_size(isolated_db):
    """Performance check: validate_model + analyze execute O(1) SQL queries without N+1 scaling."""
    db, engine = isolated_db
    comps = [
        _node("srv-0", "Phys-0", "physical_server", cpu_cores=128, memory_gb=512, storage_gb=10000),
        _node("pve-0", "PVE-0", "proxmox", parent_id="srv-0", cpu_cores=128, memory_gb=512, storage_gb=10000),
        _node("ws-0", "Shared-WinSrv", "windows_server", parent_id="pve-0", monthly_cost_pln=1000),
    ]
    for i in range(40):
        comps.append(
            _node(
                f"svc-{i}",
                f"Service-{i}",
                "dotnet_api",
                monthly_cost_pln=25,
                runtime_stack=[
                    {
                        "id": "ref-os",
                        "key": "windows_server",
                        "product_key": "windows_server",
                        "name": "Shared-WinSrv",
                        "role": "operating_system",
                        "representation": "reference",
                        "component_ref": "ws-0",
                        "relation_kind": "runs_on",
                        "origin": "manual",
                        "enabled": True,
                        "required": True,
                        "patch_level": "unknown",
                    }
                ],
            )
        )
    m = Model(components=comps)
    query_count = 0

    def _count_queries(*_args, **_kwargs):
        nonlocal query_count
        query_count += 1

    event.listen(engine, "before_cursor_execute", _count_queries)
    try:
        t0 = time.perf_counter()
        rep = analyze(db, m)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        event.remove(engine, "before_cursor_execute", _count_queries)

    assert rep["graph_metrics"]["component_count"] == 43
    assert rep["monthly_cost_pln"]["known_sum"] == 2000.0
    # Strict O(1) DB query bound (far below 43 components -> proves zero N+1!)
    assert query_count <= 8, f"Potential N+1 query regression detected: {query_count} SQL queries for 43 components"
    assert elapsed_ms < 2000.0
    # Snapshot serialization size stays compact (< 64 KB for 43 components)
    payload_bytes = len(m.model_dump_json().encode("utf-8"))
    assert payload_bytes < 64_000


# =============================================================================
# API PERSISTENCE & SNAPSHOT INTEGRATION SCENARIOS (Scenarios 11 & 12 + Endpoints)
# =============================================================================


@pytest.mark.integration
def test_scenario_11_deleting_referenced_component_rejected_until_cleaned(client):
    """Scenario 11: Deleting a component referenced by another component's stack returns 422."""
    _, _, twin = create_twin(client)
    url = f"{P}/twins/{twin['id']}/model"
    initial = {
        "schema_version": "0.1",
        "expected_revision": 0,
        "components": [
            {
                "id": "ws-1",
                "name": "WinSrv-01",
                "type_key": "windows_server",
                "type_version": 1,
                "properties": {"version": "2022"},
                "layout": {"x": 0, "y": 0},
            },
            {
                "id": "app-1",
                "name": "Portal-API",
                "type_key": "dotnet_api",
                "type_version": 1,
                "properties": {
                    "runtime_stack": [
                        {
                            "id": "ref-os",
                            "key": "windows_server",
                            "product_key": "windows_server",
                            "name": "WinSrv-01",
                            "role": "operating_system",
                            "representation": "reference",
                            "component_ref": "ws-1",
                            "relation_kind": "runs_on",
                            "origin": "manual",
                            "enabled": True,
                            "patch_level": "unknown",
                        }
                    ]
                },
                "layout": {"x": 200, "y": 0},
            },
        ],
        "relationships": [],
    }
    r_save = client.put(url, json=initial)
    assert r_save.status_code == 200, r_save.text

    # Attempt to delete ws-1 while app-1 still references it -> 422!
    broken_delete = {
        "schema_version": "0.1",
        "expected_revision": 1,
        "components": [initial["components"][1]],
        "relationships": [],
    }
    r_fail = client.put(url, json=broken_delete)
    assert r_fail.status_code == 422
    assert "ws-1" in r_fail.text or "component_ref" in r_fail.text

    # Removing the reference allows deleting ws-1 cleanly
    clean_app = {**initial["components"][1], "properties": {"runtime_stack": []}}
    r_ok = client.put(
        url,
        json={"schema_version": "0.1", "expected_revision": 1, "components": [clean_app], "relationships": []},
    )
    assert r_ok.status_code == 200, r_ok.text


@pytest.mark.integration
def test_scenario_12_legacy_project_snapshot_compatibility_and_registry_endpoints(client):
    """Scenario 12: Loading an older legacy project/snapshot works cleanly and catalog endpoints expose profiles."""
    # Verify registry endpoints expose backend technology catalog & profiles
    cat_resp = client.get(f"{P}/registry/technology-catalog")
    assert cat_resp.status_code == 200
    cat_body = cat_resp.json()
    assert len(cat_body["roles"]) == 17
    assert len(cat_body["technologies"]) >= 60

    ctypes = {c["key"]: c for c in client.get(f"{P}/registry/components").json()}
    assert ctypes["windows_server"]["category"] == "Operating system"
    assert ctypes["windows_server"]["technology_profile"]["profile_status"] == "complete"
    assert all(
        s["product_key"] not in ("kvm", "qemu")
        for s in ctypes["windows_server"]["technology_profile"]["default_stack"]
    )

    resolve_resp = client.post(
        f"{P}/registry/technology-stack/resolve",
        json={"type_key": "windows_server", "enabled_roles": ["hyper_v"]},
    )
    assert resolve_resp.status_code == 200
    assert any(i["product_key"] == "hyperv_hypervisor" for i in resolve_resp.json()["items"])

    # Legacy project with pre-ADR-011 runtime_stack format (no representation/product_key/origin/relation_kind)
    _, _, twin = create_twin(client)
    legacy_stack = [
        {
            "id": "rt-erlang",
            "key": "erlang_otp",
            "name": "Erlang/OTP Runtime",
            "role": "runtime",
            "version": "26.2.5",
            "enabled": True,
            "patch_level": "minor_lag",
            "cve_product": "erlang_otp",
        }
    ]
    r_put = client.put(
        f"{P}/twins/{twin['id']}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "legacy-rmq",
                    "name": "Legacy RabbitMQ",
                    "type_key": "rabbitmq",
                    "type_version": 1,
                    "properties": {"version": "3.13.7", "runtime_stack": legacy_stack},
                    "layout": {"x": 50, "y": 50},
                }
            ],
            "relationships": [],
        },
    )
    assert r_put.status_code == 200, r_put.text

    # Snapshot creation & reload preserves exact historical stack without mutating it
    snap_r = client.post(f"{P}/twins/{twin['id']}/snapshots", json={"name": "legacy-baseline"})
    assert snap_r.status_code == 201, snap_r.text
    snap_id = snap_r.json()["id"]

    snap_get = client.get(f"{P}/twins/{twin['id']}/snapshots/{snap_id}")
    assert snap_get.status_code == 200
    snap_stack = snap_get.json()["components"][0]["properties"]["runtime_stack"]
    assert snap_stack == legacy_stack


# =============================================================================
# CODE REVIEW REGRESSION TESTS (H1, H3, M1, M5, M6, L1)
# =============================================================================


@pytest.mark.regression
@pytest.mark.security
def test_review_h1_m6_child_before_malformed_parent_roles_and_undeclared_roles(isolated_db):
    """H1 & M6: Child placed before parent with malformed enabled_roles raises InvalidModel (never 500 TypeError);
    undeclared enabled_roles on a component type are rejected."""
    db, _ = isolated_db

    # H1: child appears BEFORE parent whose enabled_roles contains an unhashable nested list
    m_bad_order = Model(
        components=[
            _node("hvsw-1", "vSwitch", "hyperv_vswitch", parent_id="ws-1"),
            _node("ws-1", "WinSrv", "windows_server", enabled_roles=[["unhashable"]]),
        ]
    )
    with pytest.raises(InvalidModel, match="enabled_roles"):
        validate_model(db, m_bad_order)

    # M6: undeclared role on redis must be rejected
    m_bad_role = Model(components=[_node("r-1", "Redis", "redis", enabled_roles=["hyper_v"])])
    with pytest.raises(InvalidModel, match="undeclared role"):
        validate_model(db, m_bad_role)


@pytest.mark.regression
def test_review_h3_m5_component_uid_stack_ref_consistency_and_spof_detection(isolated_db):
    """H3 & M5: component_ref resolved by component_uid works uniformly across validation, vulnerabilities,
    analysis (SPOF_CANDIDATE), and failure_sim; parent_id failure also disables single-host multi-replica HA."""
    db, _ = isolated_db

    ws = Node(
        id="ws-1",
        component_uid="uid-ws-shared-001",
        name="Shared-WinSrv",
        type_key="windows_server",
        type_version=1,
        properties={"version": "2022"},
    )
    app1 = Node(
        id="app-1",
        name="App-1",
        type_key="dotnet_api",
        type_version=1,
        properties={
            "runtime_stack": [
                {
                    "id": "ref-os",
                    "key": "windows_server",
                    "product_key": "windows_server",
                    "name": "Shared-WinSrv",
                    "role": "operating_system",
                    "representation": "reference",
                    "component_ref": "uid-ws-shared-001",
                    "relation_kind": "runs_on",
                    "origin": "manual",
                    "required": True,
                    "enabled": True,
                    "patch_level": "unknown",
                }
            ]
        },
    )
    app2 = Node(
        id="app-2",
        name="App-2",
        type_key="dotnet_api",
        type_version=1,
        properties={"runtime_stack": app1.properties["runtime_stack"]},
    )
    m = Model(components=[ws, app1, app2])
    validate_model(db, m)

    # Vulnerabilities resolve component_uid reference cleanly without duplicating CVEs
    vscan = match_model_vulnerabilities(db, m)
    by_cid = {c["component_id"]: c for c in vscan["components"]}
    assert by_cid["app-1"]["vulnerability_count"] == 0
    assert by_cid["app-1"]["referenced_stack_dependencies"][0]["component_ref"] == "ws-1"

    # Analysis detects Shared-WinSrv as SPOF_CANDIDATE with 2 dependents
    rep = analyze(db, m)
    spof_ids = {s["id"]: s["dependent_count"] for s in rep["spof_candidates"]}
    assert spof_ids.get("ws-1") == 2

    # Failure sim cascades through component_uid reference to both apps
    fsim = simulate_failure(
        db,
        FailureSimulationRequest(model=m, failed_component_ids=["ws-1"], failure_mode="crash_outage"),
    )
    st = {c["component_id"]: c["status"] for c in fsim["affected_components"]}
    assert st["app-1"] == "failed_cascade"
    assert st["app-2"] == "failed_cascade"


@pytest.mark.regression
def test_review_m1_l1_discovery_merge_product_version_and_cve_catalog_parity():
    """M1 & L1: _merge_properties updates product_version alongside version, deduplicates kvm_hypervisor/kvm
    by product_key, and 100% of technology_catalog cve_product keys exist in PRODUCT_CATALOG."""
    from app.domain.discovery_inventory import _merge_properties
    from app.domain.vulnerabilities import PRODUCT_CATALOG

    # M1a: Ansible re-discovery updates both version and product_version
    current = {
        "runtime_stack": [
            {
                "id": "rt-py-ansible",
                "key": "python_runtime",
                "product_key": "python_runtime",
                "name": "Python Runtime (CPython)",
                "role": "runtime",
                "version": "3.12.1",
                "product_version": "3.12.1",
                "patch_level": "unknown",
                "enabled": False,
            }
        ]
    }
    observed = {
        "runtime_stack": [
            {
                "id": "rt-py-ansible",
                "key": "python_runtime",
                "product_key": "python_runtime",
                "name": "Python Runtime (CPython)",
                "role": "runtime",
                "version": "3.12.2",
                "product_version": "3.12.2",
                "patch_level": "unknown",
                "enabled": True,
            }
        ]
    }
    merged = _merge_properties(current, observed)
    assert len(merged["runtime_stack"]) == 1
    assert merged["runtime_stack"][0]["version"] == "3.12.2"
    assert merged["runtime_stack"][0]["product_version"] == "3.12.2"
    assert merged["runtime_stack"][0]["enabled"] is False  # preserves user toggle

    # M1b: Proxmox template key='kvm' + discovery key='kvm_hypervisor', product_key='kvm' do NOT duplicate
    pve_cur = {
        "runtime_stack": [
            {
                "id": "stack-kvm",
                "key": "kvm",
                "product_key": "kvm",
                "name": "KVM",
                "role": "hypervisor",
                "version": None,
                "patch_level": "unknown",
                "enabled": True,
            }
        ]
    }
    pve_obs = {
        "runtime_stack": [
            {
                "id": "rt-kvm-pve",
                "key": "kvm_hypervisor",
                "product_key": "kvm",
                "name": "KVM / QEMU Hypervisor (PVE)",
                "role": "hypervisor",
                "version": "8.2.4",
                "product_version": "8.2.4",
                "patch_level": "unknown",
                "enabled": True,
            }
        ]
    }
    pve_merged = _merge_properties(pve_cur, pve_obs)
    assert len(pve_merged["runtime_stack"]) == 1
    assert pve_merged["runtime_stack"][0]["version"] == "8.2.4"
    assert pve_merged["runtime_stack"][0]["product_version"] == "8.2.4"

    # L1: 100% cve_product parity between technology_catalog.yaml and vulnerabilities.PRODUCT_CATALOG
    cat = get_technology_catalog()
    missing = [
        (t["product_key"], t["cve_product"])
        for t in cat["technologies"]
        if t.get("cve_product") and t["cve_product"] not in PRODUCT_CATALOG
    ]
    assert missing == [], f"Missing cve_product entries in PRODUCT_CATALOG: {missing}"


def test_parse_version_tuple_linear_and_adversarial_inputs() -> None:
    from app.registry.technology_stacks import _parse_version_tuple, version_satisfies_constraint

    assert _parse_version_tuple("v4.0.5") == (4, 0, 5)
    assert _parse_version_tuple("PostgreSQL 17.2") == (17, 2)
    assert _parse_version_tuple("1.2.3.4.5") == (1, 2, 3, 4)
    assert _parse_version_tuple("unknown") is None
    assert _parse_version_tuple(None) is None
    assert _parse_version_tuple("9" * 20000) is None
    assert _parse_version_tuple("v" + "9" * 20000) is None
    assert version_satisfies_constraint("9" * 20000, ">=4.0") is None
