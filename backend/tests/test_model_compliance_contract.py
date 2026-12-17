"""CI contract, 3VL (ADR-006), resource rollup, and model regression tests (P0/P1 compliance)."""
from __future__ import annotations

import json
import pathlib
import re
from collections import Counter

import pytest
import yaml
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.domain import analysis, dimensions, discovery, iac_catalog, validation
from app.domain.schemas import ALLOWED_STACK_PATCH_LEVELS, Edge, Model, Node, TypeInput
from app.domain.semantics.component_state import (
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConfidentialityState,
    ConnectivityState,
    ExecutionState,
    IntegrityState,
    SecurityState,
)
from app.domain.semantics.units import is_known_unit
from app.domain.sim_engine import (
    ActorContext,
    ComponentSnapshot,
    SimulationWorldState,
    VersionMatchStatus,
    evaluate_version_match,
    evaluate_vulnerability_detection,
    get_vulnerability_definition,
)
from app.domain.vulnerabilities import match_model_vulnerabilities, seed_vulnerabilities
from app.persistence.models import Base, ComponentType, RelationshipType
from app.registry import loader, technology_stacks

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "backend"
COMPONENTS_DIR = BACKEND_ROOT / "registry" / "components"
TEMPLATES_DIR = BACKEND_ROOT / "templates"
EXAMPLES_DIR = REPO_ROOT / "examples"
DEMO_MODEL_3D_PATH = REPO_ROOT / "frontend" / "src" / "features" / "layer3d" / "demoModel.ts"

# Only unambiguous, neutral declarative configuration defaults are permitted on boolean fields.
# Any security, availability, isolation, or privilege boolean MUST remain UNKNOWN (no default) per ADR-006.
ALLOWED_BOOLEAN_DEFAULTS: frozenset[tuple[str, str]] = frozenset(
    {
        ("pg_table", "partitioned"),
        ("proxmox_snapshot", "include_ram"),
        ("windows_server_role", "enabled"),
    }
)

STANDALONE_PROVIDER_TYPES: tuple[str, ...] = (
    "ubuntu",
    "debian",
    "almalinux",
    "windows_server",
    "docker",
    "podman",
    "kubernetes",
    "managed_k8s",
)


@pytest.fixture(scope="module")
def seeded_db():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, future=True)
    db = session_factory()
    try:
        loader.seed(db)
        seed_vulnerabilities(db)
        yield db
    finally:
        db.close()
        engine.dispose()


def _node(nid: str, type_key: str, props: dict | None = None, *, parent_id: str | None = None) -> Node:
    return Node(
        id=nid,
        name=nid,
        type_key=type_key,
        type_version=1,
        parent_id=parent_id,
        properties=props or {},
        layout={"x": 0, "y": 0},
    )


def _edge(eid: str, source: str, target: str, type_key: str, props: dict | None = None) -> Edge:
    return Edge(id=eid, source=source, target=target, type_key=type_key, properties=props or {})


def _parse_demo_model_3d() -> dict:
    src = DEMO_MODEL_3D_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"export function createEnterpriseDemoModel3D\(\): InfraModel \{\s*return (\{[\s\S]*?\});\s*\}",
        src,
    )
    assert match is not None, "Could not locate createEnterpriseDemoModel3D() in demoModel.ts"
    obj_txt = re.sub(r"//[^\n]*", "", match.group(1)).replace("'", '"')
    obj_txt = re.sub(r"([\{,]\s*)([a-zA-Z_][a-zA-Z0-9_]*)(\s*:)", r'\1"\2"\3', obj_txt)
    obj_txt = re.sub(r",(\s*[\}\]])", r"\1", obj_txt)
    return json.loads(obj_txt)


def _validate_rel01(db: Session, model: Model) -> list[str]:
    cts = {(t.key, t.version): t for t in db.query(ComponentType).all()}
    nodes = {n.id: n for n in model.components}
    out_counts = Counter((e.source, e.type_key) for e in model.relationships)
    in_counts = Counter((e.target, e.type_key) for e in model.relationships)
    errors: list[str] = []
    for edge in model.relationships:
        src = nodes[edge.source]
        tgt = nodes[edge.target]
        try:
            validation.validate_relationship_contract(
                edge.type_key,
                cts[(src.type_key, src.type_version)],
                cts[(tgt.type_key, tgt.type_version)],
                outgoing_count_for_type=out_counts[(edge.source, edge.type_key)],
                incoming_count_for_type=in_counts[(edge.target, edge.type_key)],
            )
        except validation.InvalidModel as exc:
            errors.append(f"{edge.id} ({src.type_key}-[{edge.type_key}]->{tgt.type_key}): {exc}")
    return errors


# =============================================================================
# 1. YAML integrity & ADR-003 schema compliance
# =============================================================================


def test_component_yaml_has_no_null_keys_or_duplicate_keys():
    """Catches unquoted commas inside YAML flow mappings and duplicate component keys."""
    seen_keys: dict[tuple[str, int], str] = {}
    null_keys: list[tuple[str, str, str]] = []

    def _walk(obj, path: str, filename: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if v is None and k not in ("blueprint_domain", "default"):
                    null_keys.append((filename, path, str(k)))
                _walk(v, f"{path}.{k}", filename)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{path}[{idx}]", filename)

    for path in sorted(COMPONENTS_DIR.rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        _walk(doc, "", path.name)
        entries = doc if isinstance(doc, list) else ([doc] if isinstance(doc, dict) else [])
        for entry in entries:
            kv = (str(entry["key"]), int(entry.get("version", 1)))
            assert kv not in seen_keys, f"Duplicate component key {kv} in {path.name} and {seen_keys[kv]}"
            seen_keys[kv] = path.name

    assert null_keys == [], f"Unexpected null-valued YAML keys (likely unquoted comma): {null_keys}"


def test_all_catalog_types_pass_validate_custom_type(seeded_db: Session):
    cts = seeded_db.query(ComponentType).order_by(ComponentType.key, ComponentType.version).all()
    assert len(cts) >= 184
    errors: list[tuple[str, str]] = []
    for ct in cts:
        try:
            body = TypeInput.model_validate(
                {
                    "key": ct.key,
                    "version": ct.version,
                    "label": ct.label,
                    "category": ct.category,
                    "resource_role": ct.resource_role,
                    "presentation_scope": ct.presentation_scope,
                    "blueprint_domain": ct.blueprint_domain,
                    "hierarchy_rules": ct.hierarchy_rules or {},
                    "schema": ct.schema,
                }
            )
            validation.validate_custom_type(body)
        except Exception as exc:
            errors.append((f"{ct.key}@{ct.version}", str(exc)))
        for prop_name, prop_def in ((ct.schema or {}).get("properties") or {}).items():
            assert "x-profile" in prop_def, f"{ct.key}.{prop_name} missing x-profile"
            if "x-unit" in prop_def:
                assert is_known_unit(prop_def["x-unit"]), f"{ct.key}.{prop_name} unknown x-unit {prop_def['x-unit']}"

    assert errors == [], f"Schema contract failures: {errors}"


def test_repaired_yaml_descriptions_and_titles_preserved(seeded_db: Session):
    nic = seeded_db.get(ComponentType, ("os_network_interface", 1))
    assert nic is not None
    assert nic.schema["properties"]["interface_name"]["title"] == "Nazwa interfejsu (np. eth0, Ethernet0)"

    ecom = seeded_db.get(ComponentType, ("bp_ecommerce_sales", 1))
    assert ecom is not None
    assert "automatycznie, jeśli" in ecom.schema["properties"]["revenue_per_hour_pln"]["description"]
    assert "Black Friday, promocje" in ecom.schema["properties"]["peak_multiplier"]["description"]


# =============================================================================
# 2. Hierarchy rules & ADR-011 catalog parity
# =============================================================================


def test_hierarchy_rules_have_no_dangling_refs_or_asymmetries(seeded_db: Session):
    cts = {ct.key: ct for ct in seeded_db.query(ComponentType).all()}
    rts = {rt.key for rt in seeded_db.query(RelationshipType).all()}
    dangling: list[tuple[str, str, str]] = []
    asymmetries: list[tuple[str, str, str]] = []

    for key, ct in sorted(cts.items()):
        hr = ct.hierarchy_rules or {}
        for parent in hr.get("allowed_parent_types") or []:
            if parent not in cts:
                dangling.append((key, "allowed_parent_types", parent))
                continue
            p_hr = cts[parent].hierarchy_rules or {}
            p_children = set(p_hr.get("allowed_child_types") or [])
            for ext in (p_hr.get("role_extensions") or {}).values():
                if isinstance(ext, dict):
                    p_children.update(ext.get("allowed_child_types") or [])
            if p_children and key not in p_children:
                asymmetries.append(("missing_in_parent_children", key, parent))

        for child in hr.get("allowed_child_types") or []:
            if child not in cts:
                dangling.append((key, "allowed_child_types", child))
                continue
            c_parents = set((cts[child].hierarchy_rules or {}).get("allowed_parent_types") or [])
            if c_parents and key not in c_parents:
                asymmetries.append(("missing_in_child_parents", key, child))

        dpt = hr.get("default_parent_type")
        if dpt and dpt not in cts:
            dangling.append((key, "default_parent_type", dpt))
        drt = hr.get("default_rel_type")
        if drt and drt not in rts:
            dangling.append((key, "default_rel_type", drt))

        for role_key, ext in (hr.get("role_extensions") or {}).items():
            if isinstance(ext, dict):
                for child in ext.get("allowed_child_types") or []:
                    if child not in cts:
                        dangling.append((key, f"role_extensions.{role_key}", child))

        for parent, req_role in (hr.get("required_parent_roles") or {}).items():
            if parent not in cts:
                dangling.append((key, "required_parent_roles", parent))
            else:
                p_tp = technology_stacks.get_technology_profile_for_type(cts[parent])
                p_roles = {r["key"] for r in (p_tp.get("optional_roles") or [])} | set(
                    ((cts[parent].hierarchy_rules or {}).get("role_extensions") or {}).keys()
                )
                if req_role not in p_roles:
                    dangling.append((key, f"required_parent_roles[{parent}]", req_role))

    assert dangling == [], f"Dangling hierarchy_rules references: {dangling}"
    assert asymmetries == [], f"Asymmetric hierarchy_rules: {asymmetries}"

    managed_k8s = cts["managed_k8s"]
    assert managed_k8s.blueprint_domain == "kubernetes"
    assert set(managed_k8s.hierarchy_rules.get("allowed_child_types") or []) == {
        "k8s_node",
        "k8s_namespace",
        "k8s_deployment",
        "k8s_pod",
        "k8s_service",
        "k8s_persistent_volume",
    }
    assert "k8s_namespace" not in (cts["k8s_persistent_volume"].hierarchy_rules.get("allowed_parent_types") or [])
    assert "docker_compose_app" in (cts["podman"].hierarchy_rules.get("allowed_child_types") or [])


def test_technology_catalog_optional_roles_match_hierarchy_role_extensions(seeded_db: Session):
    cts = {ct.key: ct for ct in seeded_db.query(ComponentType).all()}
    mismatches: list[tuple[str, list[str], list[str]]] = []
    for key, ct in sorted(cts.items()):
        prof = technology_stacks.get_technology_profile_for_type(ct)
        if prof.get("profile_status") != "complete":
            continue
        hr_exts = (ct.hierarchy_rules or {}).get("role_extensions") or {}
        tp_roles = {r["key"]: r for r in (prof.get("optional_roles") or [])}
        if set(hr_exts.keys()) != set(tp_roles.keys()):
            mismatches.append((key, sorted(set(tp_roles) - set(hr_exts)), sorted(set(hr_exts) - set(tp_roles))))
            continue
        for role_key in sorted(tp_roles):
            tp_children = set(tp_roles[role_key].get("additional_child_types") or [])
            hr_children = set((hr_exts[role_key] or {}).get("allowed_child_types") or [])
            if tp_children != hr_children:
                mismatches.append((f"{key}.{role_key}", sorted(tp_children - hr_children), sorted(hr_children - tp_children)))

    assert mismatches == [], f"Role extension mismatches: {mismatches}"


def test_technology_catalog_never_fabricates_versions_or_patch_levels():
    loaded = technology_stacks._get_loaded_catalog()
    fabricated: list[tuple] = []
    for pkey in sorted(loaded["product_profiles"]):
        resolved = technology_stacks.resolve_default_technology_stack(pkey)
        for item in resolved.get("items") or []:
            if item.get("version") is not None or item.get("product_version") is not None:
                fabricated.append((pkey, item.get("product_key"), "version"))
            if item.get("patch_level") not in (None, "unknown"):
                fabricated.append((pkey, item.get("product_key"), item.get("patch_level")))
    assert fabricated == []


# =============================================================================
# 3. ADR-006 three-valued logic (3VL) & patch_level & discovery
# =============================================================================


def test_three_valued_boolean_defaults_restricted_to_allowlist(seeded_db: Session):
    sec_or_avail_fields = set(dimensions.COMPONENT_BOOL_SECURITY_FIELDS) | {"backup_enabled", "monitoring_enabled"}
    forbidden_comp_defaults: list[tuple[str, str, object]] = []
    for ct in seeded_db.query(ComponentType).order_by(ComponentType.key).all():
        for prop_name, prop_def in ((ct.schema or {}).get("properties") or {}).items():
            if not isinstance(prop_def, dict) or prop_def.get("type") != "boolean":
                continue
            if "default" not in prop_def or prop_def["default"] is None:
                continue
            if prop_name in sec_or_avail_fields or prop_def.get("x-profile") in ("security", "availability"):
                forbidden_comp_defaults.append((ct.key, prop_name, prop_def["default"]))
            elif (ct.key, prop_name) not in ALLOWED_BOOLEAN_DEFAULTS:
                forbidden_comp_defaults.append((ct.key, prop_name, prop_def["default"]))

    assert forbidden_comp_defaults == [], f"Forbidden boolean defaults violating 3VL: {forbidden_comp_defaults}"

    forbidden_rel_defaults: list[tuple[str, str, object]] = []
    for rt in seeded_db.query(RelationshipType).order_by(RelationshipType.key).all():
        for prop_name, prop_def in ((rt.schema or {}).get("properties") or {}).items():
            if isinstance(prop_def, dict) and prop_def.get("type") == "boolean" and prop_def.get("default") is not None:
                forbidden_rel_defaults.append((rt.key, prop_name, prop_def["default"]))
    assert forbidden_rel_defaults == [], f"Forbidden relationship boolean defaults: {forbidden_rel_defaults}"

    worker = seeded_db.get(ComponentType, ("worker", 1))
    assert worker is not None
    assert "exposed_public" not in worker.schema["properties"]


def test_patch_level_includes_unknown_and_3vl_context_preserves_unknown(seeded_db: Session):
    for ct in seeded_db.query(ComponentType).all():
        pl = (ct.schema.get("properties") or {}).get("patch_level")
        if pl is not None:
            assert pl.get("enum") == list(ALLOWED_STACK_PATCH_LEVELS), f"{ct.key}.patch_level enum drift"

    node_missing = _node("db-1", "postgresql", {})
    ctx_missing = dimensions.evaluate_node_security_context(node_missing)
    assert ctx_missing["attributes"]["tls_enabled"] == {"value": None, "state": "unknown", "provenance": "missing"}
    assert ctx_missing["attributes"]["patch_level"] == {"value": None, "state": "unknown", "provenance": "missing"}
    assert "tls_enabled" in ctx_missing["missing_security_fields"]
    assert "patch_level" in ctx_missing["missing_security_fields"]

    node_unknown = _node("db-2", "postgresql", {"patch_level": "unknown", "tls_enabled": False})
    ctx_unknown = dimensions.evaluate_node_security_context(node_unknown)
    assert ctx_unknown["attributes"]["patch_level"] == {"value": "unknown", "state": "unknown", "provenance": "declared"}
    assert ctx_unknown["attributes"]["tls_enabled"] == {"value": False, "state": "false", "provenance": "declared"}
    assert "patch_level" in ctx_unknown["missing_security_fields"]

    # Model with patch_level='unknown' validates cleanly
    validation.validate_model(seeded_db, Model(components=[node_unknown]))


def test_discovery_does_not_fabricate_up_to_date_patch_level(seeded_db: Session):
    _, rmq_stack, _ = discovery._extract_rabbitmq_data(
        {"rabbitmq_version": "4.0.2", "erlang_version": "27.1", "management_version": "4.0.2"},
        None,
    )
    assert len(rmq_stack) == 2
    for item in rmq_stack:
        assert item["patch_level"] == "unknown"
        assert item["representation"] == "embedded"
        assert item["origin"] == "discovered"
        assert item["product_key"] == item["key"]

    _, es_stack, _, _ = discovery._extract_generic_rest_json(
        {"version": {"number": "8.15.0", "lucene_version": "9.11.1"}}
    )
    assert es_stack[0]["patch_level"] == "unknown"
    assert es_stack[0]["origin"] == "discovered"

    _, prom_stack, _, _ = discovery._extract_generic_rest_json(
        {"data": {"version": "2.54.0", "goVersion": "go1.23.0"}}
    )
    assert prom_stack[0]["patch_level"] == "unknown"
    assert prom_stack[0]["origin"] == "discovered"

    rmq_ct = seeded_db.get(ComponentType, ("rabbitmq", 1))
    assert rmq_ct is not None
    diff_items = discovery._build_non_destructive_diff(
        rmq_ct,
        {},
        [{"key": "erlang_otp", "name": "Erlang/OTP", "version": "27.0"}],
        None,
        {},
        [{"key": "erlang_otp", "name": "Erlang/OTP", "version": "27.1"}],
        None,
    )
    stack_diff = [d for d in diff_items if d["scope"] == "runtime_stack"]
    assert len(stack_diff) == 1
    assert "unknown" in stack_diff[0]["current_display"]
    assert "unknown" in stack_diff[0]["discovered_display"]
    assert "up_to_date" not in stack_diff[0]["current_display"]
    assert "up_to_date" not in stack_diff[0]["discovered_display"]


# =============================================================================
# 4. OS fields, standalone provider roles, DEPLOYED_ON, IaC & dimensions
# =============================================================================


def test_os_fields_standalone_provider_roles_and_deployed_on(seeded_db: Session):
    for os_key in ("ubuntu", "debian", "almalinux", "windows_server"):
        ct = seeded_db.get(ComponentType, (os_key, 1))
        assert ct is not None
        props = ct.schema["properties"]
        for required_field in ("deployment_mode", "quorum_size", "min_healthy_targets", "reputational_loss_pln"):
            assert required_field in props, f"{os_key} missing {required_field}"

    for key in STANDALONE_PROVIDER_TYPES:
        ct = seeded_db.get(ComponentType, (key, 1))
        assert ct is not None
        assert ct.resource_role == "provider", f"{key} should be provider when modeled as standalone component"

    # Both HOSTED_ON and DEPLOYED_ON pass validate_model and REL-01 targeting standalone OS & platforms
    comps = [_node(f"p-{k}", k) for k in STANDALONE_PROVIDER_TYPES]
    rels: list[Edge] = []
    for k in STANDALONE_PROVIDER_TYPES:
        comps.append(_node(f"app-h-{k}", "fastapi"))
        rels.append(_edge(f"eh-{k}", f"app-h-{k}", f"p-{k}", "HOSTED_ON"))
        comps.append(_node(f"app-d-{k}", "fastapi"))
        rels.append(_edge(f"ed-{k}", f"app-d-{k}", f"p-{k}", "DEPLOYED_ON"))
    model = Model(components=comps, relationships=rels)
    validation.validate_model(seeded_db, model)
    assert _validate_rel01(seeded_db, model) == []

    # Generic block storage is not container-capable (consistent with object_storage & backup_storage)
    for sk in ("storage", "storage_basic", "object_storage", "backup_storage"):
        assert sk in iac_catalog.NON_CONTAINERIZABLE_TYPES
        ct = seeded_db.get(ComponentType, (sk, 1))
        assert ct is not None
        assert iac_catalog.get_type_iac_profile(ct)["container_capable"] is False

    # Platform classifier does not misclassify blueprint k8s_* or Business
    for k8s_bp in ("k8s_pod", "k8s_service", "k8s_namespace", "k8s_deployment", "k8s_persistent_volume"):
        assert dimensions.classify_infrastructure_platform(k8s_bp, "Blueprint Resource", "logical")["platform_kind"] == "blueprint_resource"
    assert dimensions.classify_infrastructure_platform("bp_ecommerce_sales", "Business", "logical")["platform_kind"] == "business"


# =============================================================================
# 5. Two-stage validation (dependency_groups reference integrity)
# =============================================================================


def test_validate_model_enforces_dependency_group_references(seeded_db: Session):
    valid = Model(
        components=[
            _node("db-1", "postgresql"),
            _node("db-2", "postgresql"),
            _node(
                "app-1",
                "fastapi",
                {
                    "dependency_groups": [
                        {
                            "group_id": "db-ha",
                            "operator": "ACTIVE_STANDBY",
                            "member_ids": ["db-1"],
                            "standby_ids": ["db-2"],
                        }
                    ]
                },
            ),
        ]
    )
    validation.validate_model(seeded_db, valid)

    missing_member = Model(
        components=[
            _node(
                "app-1",
                "fastapi",
                {"dependency_groups": [{"group_id": "g1", "operator": "OR", "member_ids": ["ghost"]}]},
            )
        ]
    )
    with pytest.raises(validation.InvalidModel, match="missing component 'ghost'"):
        validation.validate_model(seeded_db, missing_member)

    missing_standby = Model(
        components=[
            _node("db-1", "postgresql"),
            _node(
                "app-1",
                "fastapi",
                {
                    "dependency_groups": [
                        {"group_id": "g1", "operator": "ACTIVE_STANDBY", "member_ids": ["db-1"], "standby_ids": ["ghost-s"]}
                    ]
                },
            ),
        ]
    )
    with pytest.raises(validation.InvalidModel, match="missing component 'ghost-s'"):
        validation.validate_model(seeded_db, missing_standby)

    self_ref = Model(
        components=[
            _node(
                "app-1",
                "fastapi",
                {"dependency_groups": [{"group_id": "g1", "operator": "AND", "member_ids": ["app-1"]}]},
            )
        ]
    )
    with pytest.raises(validation.InvalidModel, match="cannot reference the component itself"):
        validation.validate_model(seeded_db, self_ref)

    # Two-stage contract: validate_model permits a draft edge whose REL-01 target role is incomplete
    # (e.g., DEPLOYED_ON -> logical business_service), while REL-01 catches it prior to simulation.
    draft = Model(
        components=[_node("app-1", "fastapi"), _node("biz-1", "business_service")],
        relationships=[_edge("e1", "app-1", "biz-1", "DEPLOYED_ON")],
    )
    validation.validate_model(seeded_db, draft)
    assert len(_validate_rel01(seeded_db, draft)) == 1


# =============================================================================
# 6. Transparent resource allocation rollup (capacity / allocation / utilization)
# =============================================================================


def test_transparent_multilevel_rollup_without_double_counting(seeded_db: Session):
    model = Model(
        components=[
            _node("srv", "physical_server", {"cpu_cores": 64, "memory_gb": 256, "storage_gb": 4000}),
            _node("pve", "proxmox", parent_id="srv"),  # transparent (no declared capacity)
            _node("vm1", "virtual_machine", {"cpu_cores": 16, "memory_gb": 64, "storage_gb": 500}, parent_id="pve"),  # opaque
            _node("os1", "ubuntu", parent_id="vm1"),  # transparent
            _node("dk1", "docker", parent_id="os1"),  # transparent
            _node("app1", "fastapi", {"cpu_cores": 4, "memory_gb": 8, "storage_gb": 20}, parent_id="dk1"),
            _node("app2", "backend", {"cpu_cores": 2, "memory_gb": 4, "storage_gb": 10}, parent_id="dk1"),
            _node("vm2", "virtual_machine", parent_id="pve"),  # transparent (unsized VM with workload)
            _node("app3", "worker", {"cpu_cores": 8, "memory_gb": 16, "storage_gb": 100}, parent_id="vm2"),
        ]
    )
    report = analysis.analyze(seeded_db, model)
    assert report["root_provider_capacity"]["cpu_cores"]["known_sum"] == 64

    by_id = {p["id"]: p for p in report["providers"]}

    # Root server: stops at opaque vm1 (16), rolls up app3 (8) through pve -> vm2 = 24 (NOT 16+6+8)
    assert by_id["srv"]["capacity"]["cpu_cores"] == 64
    assert by_id["srv"]["direct_allocations"]["cpu_cores"]["known_sum"] == 0
    assert by_id["srv"]["effective_allocations"]["cpu_cores"] == {"known_sum": 24.0, "unknown_count": 0}
    assert by_id["srv"]["utilization_pct"]["cpu_cores"] == 37.5
    assert by_id["srv"]["rolled_up_through"]["cpu_cores"] == ["pve", "vm2"]

    # Transparent hypervisor: no capacity, utilization is None, effective allocation = 24
    assert by_id["pve"]["has_declared_capacity"]["cpu_cores"] is False
    assert by_id["pve"]["utilization_pct"]["cpu_cores"] is None
    assert by_id["pve"]["effective_allocations"]["cpu_cores"]["known_sum"] == 24.0

    # Opaque VM1: rolls up app1 (4) + app2 (2) = 6 through os1 -> dk1
    assert by_id["vm1"]["capacity"]["cpu_cores"] == 16
    assert by_id["vm1"]["effective_allocations"]["cpu_cores"] == {"known_sum": 6.0, "unknown_count": 0}
    assert by_id["vm1"]["utilization_pct"]["cpu_cores"] == 37.5
    assert by_id["vm1"]["rolled_up_through"]["cpu_cores"] == ["dk1", "os1"]


def test_transparent_rollup_detects_overallocation_and_per_metric_boundaries(seeded_db: Session):
    model = Model(
        components=[
            _node("srv", "physical_server", {"cpu_cores": 64, "memory_gb": 256, "storage_gb": 2000}),
            # vm declares cpu & mem (opaque), omits storage (transparent for storage)
            _node("vm", "virtual_machine", {"cpu_cores": 8, "memory_gb": 32}, parent_id="srv"),
            _node("os", "ubuntu", parent_id="vm"),
            _node("dk", "docker", parent_id="os"),
            _node("db", "postgresql", {"cpu_cores": 6, "memory_gb": 16, "storage_gb": 200}, parent_id="dk"),
            _node("api", "fastapi", {"cpu_cores": 4, "memory_gb": 8}, parent_id="dk"),
            # Empty unsized VM vs empty OS layer
            _node("vm-empty", "virtual_machine", parent_id="srv"),
            _node("os-empty", "ubuntu", parent_id="srv"),
        ]
    )
    report = analysis.analyze(seeded_db, model)
    by_id = {p["id"]: p for p in report["providers"]}

    # Per-metric transparency on srv: cpu=8 (vm opaque) + 1 unknown (vm-empty; os-empty ignored), storage=200 (rolled up)
    assert by_id["srv"]["effective_allocations"]["cpu_cores"] == {"known_sum": 8.0, "unknown_count": 1}
    assert by_id["srv"]["effective_allocations"]["storage_gb"] == {"known_sum": 200.0, "unknown_count": 2}  # api + vm-empty
    assert by_id["srv"]["rolled_up_through"]["storage_gb"] == ["dk", "os", "vm"]

    # Overallocation on vm detected through transparent os -> dk (6 + 4 = 10 > 8)
    assert by_id["vm"]["effective_allocations"]["cpu_cores"]["known_sum"] == 10.0
    assert by_id["vm"]["utilization_pct"]["cpu_cores"] == 125.0
    over_codes = [(i["code"], i["component_id"]) for i in report["compatibility_issues"] if i["code"] == "OVERALLOCATION"]
    assert ("OVERALLOCATION", "vm") in over_codes


def test_opaque_hypervisor_stops_rollup_and_avoids_double_counting(seeded_db: Session):
    model = Model(
        components=[
            _node("srv", "physical_server", {"cpu_cores": 64, "memory_gb": 256}),
            _node("pve", "proxmox", {"cpu_cores": 64, "memory_gb": 256}, parent_id="srv"),
            _node("vm", "virtual_machine", {"cpu_cores": 16, "memory_gb": 64}, parent_id="pve"),
            _node("app", "fastapi", {"cpu_cores": 4, "memory_gb": 8}, parent_id="vm"),
        ]
    )
    report = analysis.analyze(seeded_db, model)
    by_id = {p["id"]: p for p in report["providers"]}
    assert report["root_provider_capacity"]["cpu_cores"]["known_sum"] == 64
    assert by_id["srv"]["effective_allocations"]["cpu_cores"]["known_sum"] == 64.0
    assert by_id["srv"]["rolled_up_through"]["cpu_cores"] == []
    assert by_id["pve"]["effective_allocations"]["cpu_cores"]["known_sum"] == 16.0
    assert by_id["vm"]["effective_allocations"]["cpu_cores"]["known_sum"] == 4.0


# =============================================================================
# 7. Templates, examples & frontend 3D demo model regressions
# =============================================================================


@pytest.mark.parametrize(
    "path",
    sorted(TEMPLATES_DIR.glob("*.json")) + [EXAMPLES_DIR / "modular-web-app.json", EXAMPLES_DIR / "modular-web-app.yaml"],
    ids=lambda p: p.name,
)
def test_all_templates_and_examples_are_valid(seeded_db: Session, path: pathlib.Path):
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) if path.suffix in (".yaml", ".yml") else json.loads(path.read_text(encoding="utf-8"))
    payload = raw["model"] if isinstance(raw.get("model"), dict) and "components" not in raw else raw
    model = Model.model_validate(payload)
    validation.validate_model(seeded_db, model)
    assert _validate_rel01(seeded_db, model) == []
    analysis.analyze(seeded_db, model)


def test_modular_web_app_example_and_template_parity():
    ex_json = json.loads((EXAMPLES_DIR / "modular-web-app.json").read_text(encoding="utf-8"))
    ex_yaml = yaml.safe_load((EXAMPLES_DIR / "modular-web-app.yaml").read_text(encoding="utf-8"))
    tpl = json.loads((TEMPLATES_DIR / "modular-web-app.json").read_text(encoding="utf-8"))["model"]
    assert ex_json == ex_yaml == tpl


def test_frontend_demo_model_3d_matches_backend_contract(seeded_db: Session):
    demo_data = _parse_demo_model_3d()
    model = Model.model_validate(demo_data)
    validation.validate_model(seeded_db, model)
    assert _validate_rel01(seeded_db, model) == []

    cts = {ct.key: ct for ct in seeded_db.query(ComponentType).all()}
    src = DEMO_MODEL_3D_PATH.read_text(encoding="utf-8")
    for match in re.finditer(
        r"key:\s*'([^']+)',\s*version:\s*(\d+),\s*label:\s*'([^']+)',\s*category:\s*'([^']+)',\s*resource_role:\s*'([^']+)'",
        src,
    ):
        key, _, _, cat, role = match.groups()
        assert key in cts, f"demoModel.ts references unknown type {key}"
        assert cts[key].category == cat, f"demoModel.ts {key} category mismatch: {cat} != {cts[key].category}"
        assert cts[key].resource_role == role, f"demoModel.ts {key} role mismatch: {role} != {cts[key].resource_role}"


# =============================================================================
# 8. ADR-006 vulnerability applicability, patch_level, inheritance & conflicts
# =============================================================================


@pytest.mark.parametrize("patch_val", [None, "", "unknown"])
@pytest.mark.parametrize("affected", ["*", "<17.3"])
def test_adr006_missing_and_unknown_patch_level_are_indeterminate(patch_val, affected):
    res = evaluate_version_match(None, affected, patch_val)
    assert res.status == VersionMatchStatus.INDETERMINATE
    assert res.verification_status == "needs_verification"
    assert res.patch_level_conflict is None


@pytest.mark.parametrize("declared_patch", ["up_to_date", "outdated", "eol"])
@pytest.mark.parametrize("affected", ["*", "<17.3"])
def test_adr006_unknown_version_without_spec_stays_indeterminate(declared_patch, affected):
    res = evaluate_version_match(None, affected, declared_patch)
    assert res.status == VersionMatchStatus.INDETERMINATE
    assert res.verification_status == "needs_verification"
    assert "component.properties.version" in res.missing_inputs


@pytest.mark.parametrize("patch_val", [None, "unknown", "outdated", "eol", "up_to_date"])
def test_adr006_basic_category_cve_inheritance_yields_candidates_never_confirmed(seeded_db: Session, patch_val):
    props: dict = {"inherit_category_cves": True}
    if patch_val is not None:
        props["patch_level"] = patch_val
    model = Model(components=[_node("fw-basic", "firewall_basic", props)])
    scan = match_model_vulnerabilities(seeded_db, model)
    assert scan["summary"]["total_matched_cves"] == 0
    assert scan["summary"]["indeterminate_cves"] >= 2
    comp = scan["components"][0]
    assert comp["vulnerability_count"] == 0
    assert comp["indeterminate_vulnerability_count"] >= 2
    assert all(
        entry["match_reason"] == "category_inherited_candidate"
        and entry["is_category_candidate"] is True
        and entry["applicability_status"] == "INDETERMINATE"
        for entry in comp["indeterminate_vulnerabilities"]
    )
    # Without explicit patch_level, no OUTDATED_PATCHES misconfiguration is fabricated
    if patch_val in (None, "unknown", "up_to_date"):
        assert not any(m["code"] == "OUTDATED_PATCHES" for m in scan["misconfigurations"])


def test_adr006_basic_with_explicit_cve_product_evaluates_concrete_version(seeded_db: Session):
    model = Model(
        components=[
            _node(
                "fw-explicit",
                "firewall_basic",
                {"cve_product": "fortigate", "version": "7.0.12", "inherit_category_cves": True, "patch_level": "unknown"},
            )
        ]
    )
    scan = match_model_vulnerabilities(seeded_db, model)
    comp = scan["components"][0]
    assert comp["vulnerability_count"] >= 1
    assert all(
        v["matched_product_key"] == "fortigate" and v["is_category_candidate"] is False
        for v in comp["vulnerabilities"]
    )
    # Other inherited vendor class CVEs remain candidates, not confirmed
    other_ind = [v for v in comp["indeterminate_vulnerabilities"] if v["matched_product_key"] != "fortigate"]
    assert len(other_ind) >= 1
    assert all(v["is_category_candidate"] is True for v in other_ind)


def test_adr006_known_version_and_version_spec_conflicts_and_separation_from_exploitability():
    eol_spec = {"lifecycle": "eol", "patch_level": "eol", "release_year": 2019}
    latest_spec = {"lifecycle": "latest", "patch_level": "up_to_date", "release_year": 2025}
    lag_spec = {"lifecycle": "supported", "patch_level": "minor_lag", "release_year": 2024}

    # Declared up_to_date CANNOT suppress an EOL version_spec; conflict is recorded
    r_eol_conflict = evaluate_version_match("12.18", "*", "up_to_date", version_spec=eol_spec)
    assert r_eol_conflict.status == VersionMatchStatus.CONFIRMED
    assert r_eol_conflict.reason == "version_lifecycle_high_risk"
    assert r_eol_conflict.patch_level_conflict is not None
    assert "up_to_date" in r_eol_conflict.patch_level_conflict
    assert "eol" in r_eol_conflict.patch_level_conflict

    # Declared eol does NOT override latest version_spec on wildcard; conflict is recorded
    r_latest_conflict = evaluate_version_match("17.4", "*", "eol", version_spec=latest_spec)
    assert r_latest_conflict.status == VersionMatchStatus.NOT_AFFECTED
    assert r_latest_conflict.patch_level_conflict is not None

    # Exact range match takes precedence over conflicting declared patch_level
    r_exact = evaluate_version_match("17.2", "<17.3", "up_to_date", version_spec=lag_spec)
    assert r_exact.status == VersionMatchStatus.CONFIRMED
    assert r_exact.reason == "exact_version_match"
    assert r_exact.patch_level_conflict is not None

    # Out-of-range version stays NOT_AFFECTED even when declared outdated
    r_outside = evaluate_version_match("17.4", "<17.3", "outdated", version_spec=latest_spec)
    assert r_outside.status == VersionMatchStatus.NOT_AFFECTED
    assert r_outside.patch_level_conflict is not None

    # Lifecycle-only version_spec conflict detection (without patch_level key)
    r_lc_only = evaluate_version_match("12.18", "*", "up_to_date", version_spec={"lifecycle": "eol"})
    assert r_lc_only.status == VersionMatchStatus.CONFIRMED
    assert r_lc_only.patch_level_conflict is not None

    # Unknown / None declared patch_level never produces a conflict with version_spec
    for unk in (None, "unknown"):
        r_unk = evaluate_version_match("12.18", "*", unk, version_spec=eol_spec)
        assert r_unk.status == VersionMatchStatus.CONFIRMED
        assert r_unk.patch_level_conflict is None

    # Applicability detection never mutates state / does not imply exploitability
    defn = get_vulnerability_definition("CVE-2024-21494")
    assert defn is not None
    state = ComponentState(
        component_uid="uid-gw-1",
        type_key="caddy",
        availability=AvailabilityState.OPERATIONAL,
        confidentiality=ConfidentialityState.INTACT,
        integrity=IntegrityState.INTACT,
        execution=ExecutionState.RUNNING,
        security=SecurityState.TRUSTED,
        connectivity=ConnectivityState.REACHABLE,
        capabilities=CapabilitySet(statuses={"accept_traffic": CapabilityStatus.AVAILABLE}),
    )
    world = SimulationWorldState.from_components(
        [
            ComponentSnapshot(
                state=state,
                category="Network",
                properties={"version": "2.9.0", "patch_level": "up_to_date"},
            )
        ],
        actor=ActorContext(
            role="attacker",
            capabilities=CapabilitySet(statuses={"network_access": CapabilityStatus.AVAILABLE}),
        ),
    )
    det = evaluate_vulnerability_detection(defn, world, "uid-gw-1", version_spec=lag_spec)
    assert det.detection_status == VersionMatchStatus.CONFIRMED
    assert det.mutates_state is False
    assert det.patch_level_conflict is not None
    assert world.get_component("uid-gw-1").state.security.value == "trusted"
