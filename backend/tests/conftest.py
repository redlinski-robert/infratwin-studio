import os
import tempfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

folder = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(folder.name) / "test.db")
os.environ["AUTO_CREATE_SCHEMA"] = "1"

from app.main import app  # noqa: E402
from app.db import Base, engine  # noqa: E402
from app.core.audit import reset_audit_write_failure_count  # noqa: E402
from app.core.auth import reset_auth_deny_throttle  # noqa: E402
from app.domain.event_explorer import reset_audit_read_dedupe_cache  # noqa: E402
from app.domain.graph_engine import reset_graph_engine_cache  # noqa: E402


@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    reset_audit_write_failure_count()
    reset_auth_deny_throttle()
    reset_audit_read_dedupe_cache()
    reset_graph_engine_cache()
    with TestClient(app) as c:
        yield c


def create_twin(c, name="Model"):
    p = c.post("/api/v1/projects", json={"name": "Project"}).json()
    e = c.post(f"/api/v1/projects/{p['id']}/environments", json={"name": "DEV"}).json()
    t = c.post(f"/api/v1/environments/{e['id']}/twins", json={"name": name}).json()
    return p, e, t


# Auto-categorize legacy tests in test_api.py so `pytest -m <category>` runs cleanly across the entire suite
_TEST_API_MARKERS = {
    "test_registry_and_model": ("smoke", "integration"),
    "test_invalid_and_atomic": ("contract", "edge_case", "regression"),
    "test_cycle_and_host_type": ("contract", "edge_case"),
    "test_snapshot_clone_delete": ("integration",),
    "test_custom_and_validation": ("contract", "integration"),
    "test_resource_growth_spof_and_port_analysis": ("integration",),
    "test_duplicate_edges_and_names": ("edge_case", "contract"),
    "test_rename_and_empty_model": ("edge_case", "integration"),
    "test_yaml_roundtrip_and_diff_and_impact": ("integration",),
    "test_templates_and_reference_model": ("smoke", "regression"),
    "test_vulnerabilities_db_match_and_manual_crud": ("security", "integration"),
    "test_attack_and_failure_simulations": ("security", "integration"),
    "test_version_catalog_requirements_and_version_specific_cves": ("security", "regression"),
    "test_expanded_catalog_and_basic_blocks_cve_inheritance": ("security", "contract"),
    "test_iac_import_and_export_roundtrip": ("integration",),
    "test_discovery_ansible_and_rabbitmq_non_destructive_diff": ("integration", "regression"),
    "test_documented_misconfigs_catalog_and_attack_impact": ("security", "integration"),
    "test_ai_assistant_add_edit_hardening_and_delete": ("integration", "security"),
    "test_ai_assistant_logical_objects_creation": ("integration",),
    "test_relationship_parameters_and_functions_affect_simulations": ("security", "integration"),
    "test_selectable_cost_models_in_attack_and_failure_simulations": ("security", "regression"),
    "test_business_processes_catalog_and_impact_on_it_and_costs": ("integration", "regression"),
    "test_component_and_misconfig_manuals_and_ai_resolve": ("contract", "regression"),
    "test_misconfigurations_database_crud_and_model_integration": ("security", "integration"),
    "test_cross_environment_and_whole_environment_diff": ("integration", "regression"),
    "test_component_schemas_tailored_to_category": ("contract", "regression"),
    "test_custom_ports_and_edge_handles_persist": ("contract", "integration"),
}


def pytest_collection_modifyitems(items):
    for item in items:
        marks = _TEST_API_MARKERS.get(item.name)
        if marks:
            for mark_name in marks:
                item.add_marker(getattr(pytest.mark, mark_name))
