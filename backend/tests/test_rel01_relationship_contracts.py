"""Tests for INFRA-61 (REL-01 / SIM-SEM-11): typed relationship taxonomy, legacy 0.1 mapping, cycle rules, and per-dimension propagation."""
from __future__ import annotations

import inspect
import pytest

from app.domain.schemas import Edge, Model, Node
from app.domain.semantics import (
    AVAILABILITY_BLAST_RADIUS_REL_KINDS,
    CONTAINMENT_REL_KINDS,
    LEGACY_RELATIONSHIP_ALIASES,
    RELATIONSHIP_CONTRACTS,
    EventClass,
    PropagationOutcome,
    RelationshipCategory,
    RelationshipContractError,
    evaluate_edge_propagation,
    get_relationship_contract,
    normalize_legacy_relationship,
    propagates_availability_failure_for_edge,
    validate_relationship_endpoints_and_cardinality,
)
from app.domain.validation import compute_impact_from_model
from app.persistence import neo4j_graph
from app.registry.loader import _build_default_catalog
from tests.conftest import create_twin

pytestmark = [pytest.mark.contract, pytest.mark.security]

LEGACY_01_REL_KEYS = {
    "HOSTED_ON",
    "CONTAINS",
    "PART_OF",
    "REQUIRES",
    "OPTIONAL",
    "CALLS_API",
    "CONNECTS_TO",
    "ROUTES_TO",
    "READS_FROM",
    "WRITES_TO",
    "READS_WRITES",
    "REPLICATES_TO",
    "FAILOVER_TO",
    "BACKED_UP_BY",
    "PROTECTED_BY",
    "MONITORED_BY",
    "AUTHENTICATES_VIA",
    "STARTS_AFTER",
}


def test_relationship_matrix_covers_all_9_categories_and_matches_loader():
    categories_present = {c.category for c in RELATIONSHIP_CONTRACTS.values()}
    assert categories_present == set(RelationshipCategory)
    assert len(categories_present) == 9

    # All 18 legacy 0.1 keys remain first-class canonical contracts
    assert LEGACY_01_REL_KEYS.issubset(set(RELATIONSHIP_CONTRACTS.keys()))

    # No duplicate synonyms or stored inverses in canonical matrix
    assert set(RELATIONSHIP_CONTRACTS.keys()).isdisjoint(set(LEGACY_RELATIONSHIP_ALIASES.keys()))

    # Loader registers strict JSON schemas for 100% of canonical relationship contracts
    _, loader_rels = _build_default_catalog()
    assert set(RELATIONSHIP_CONTRACTS.keys()) == set(loader_rels.keys())
    for rel_key, rel_schema in loader_rels.items():
        assert rel_schema.get("additionalProperties") is False, f"{rel_key} schema must forbid arbitrary properties"


def test_legacy_key_and_inverse_normalization_is_lossless():
    n1 = normalize_legacy_relationship("app", "db", "DEPENDS_ON", {"timeout_ms": 500})
    assert n1.type_key == "REQUIRES"
    assert n1.source == "app" and n1.target == "db"
    assert n1.was_legacy_alias is True and n1.direction_reversed is False
    assert n1.properties == {"timeout_ms": 500}

    n2 = normalize_legacy_relationship("app", "idp", "AUTHENTICATES_WITH")
    assert n2.type_key == "AUTHENTICATES_VIA"

    n3 = normalize_legacy_relationship("lb", "api", "LOAD_BALANCES")
    assert n3.type_key == "ROUTES_TO"

    n4 = normalize_legacy_relationship("db", "backup", "BACKUP_TO")
    assert n4.type_key == "BACKED_UP_BY"

    n5 = normalize_legacy_relationship("vm", "host", "RUNS_ON")
    assert n5.type_key == "HOSTED_ON"

    # Inverse aliases flip direction instead of duplicating canonical relationship types
    inv_host = normalize_legacy_relationship("host-1", "vm-1", "HOSTS")
    assert inv_host.type_key == "HOSTED_ON"
    assert inv_host.source == "vm-1" and inv_host.target == "host-1"
    assert inv_host.direction_reversed is True

    inv_mon = normalize_legacy_relationship("prom", "api", "MONITORS")
    assert inv_mon.type_key == "MONITORED_BY"
    assert inv_mon.source == "api" and inv_mon.target == "prom"

    with pytest.raises(RelationshipContractError):
        normalize_legacy_relationship("a", "b", "NONEXISTENT_REL")


def test_endpoints_cardinality_and_multi_platform_vs_direct_hosting():
    # HOSTED_ON enforces provider target and max 1 direct host per component
    assert validate_relationship_endpoints_and_cardinality(
        type_key="HOSTED_ON", source_role="consumer", target_role="provider", outgoing_count_for_type=1
    ) == []
    err_non_provider = validate_relationship_endpoints_and_cardinality(
        type_key="HOSTED_ON", source_role="consumer", target_role="consumer", outgoing_count_for_type=1
    )
    assert err_non_provider
    err_multi_host = validate_relationship_endpoints_and_cardinality(
        type_key="HOSTED_ON", source_role="consumer", target_role="provider", outgoing_count_for_type=2
    )
    assert err_multi_host

    # DEPLOYED_ON supports multi-platform deployment (Scenario D: 1..N platforms)
    assert validate_relationship_endpoints_and_cardinality(
        type_key="DEPLOYED_ON", source_role="consumer", target_role="provider", outgoing_count_for_type=3
    ) == []

    # PROTECTED_BY requires security or network profile target
    assert validate_relationship_endpoints_and_cardinality(
        type_key="PROTECTED_BY", source_role="consumer", target_role="consumer", target_profile="security"
    ) == []
    assert validate_relationship_endpoints_and_cardinality(
        type_key="PROTECTED_BY", source_role="consumer", target_role="consumer", target_profile="business"
    )

    # Containment vs functional cycles
    assert CONTAINMENT_REL_KINDS == {"CONTAINS", "PART_OF", "HOSTED_ON"}
    assert get_relationship_contract("CALLS_API").allow_functional_cycles is True
    assert get_relationship_contract("HOSTED_ON").allow_functional_cycles is False


def test_per_dimension_propagation_and_edge_property_semantics():
    # Monitoring or backup outage never stops the monitored/backed-up service
    assert evaluate_edge_propagation("MONITORED_BY", EventClass.AVAILABILITY_LOSS).outcome == PropagationOutcome.DOES_NOT_PROPAGATE
    assert evaluate_edge_propagation("BACKED_UP_BY", EventClass.AVAILABILITY_LOSS).outcome == PropagationOutcome.DOES_NOT_PROPAGATE

    # Air-gapped or WORM-immutable backup blocks ransomware/lateral movement; unknown is INDETERMINATE
    assert evaluate_edge_propagation(
        "BACKED_UP_BY", EventClass.RANSOMWARE_PROPAGATION, {"air_gapped": True, "immutable_worm": False}
    ).outcome == PropagationOutcome.BLOCKED
    assert evaluate_edge_propagation(
        "BACKED_UP_BY", EventClass.RANSOMWARE_PROPAGATION, {"air_gapped": False, "immutable_worm": True}
    ).outcome == PropagationOutcome.BLOCKED
    assert evaluate_edge_propagation(
        "BACKED_UP_BY", EventClass.RANSOMWARE_PROPAGATION, {"air_gapped": False, "immutable_worm": False}
    ).outcome == PropagationOutcome.PROPAGATES
    indet_bkp = evaluate_edge_propagation("BACKED_UP_BY", EventClass.RANSOMWARE_PROPAGATION, {})
    assert indet_bkp.outcome == PropagationOutcome.INDETERMINATE
    assert "air_gapped" in indet_bkp.missing_inputs

    # PROTECTED_BY honors inspection_mode
    assert evaluate_edge_propagation(
        "PROTECTED_BY", EventClass.LATERAL_MOVEMENT, {"inspection_mode": "block_prevention"}
    ).outcome == PropagationOutcome.BLOCKED
    assert evaluate_edge_propagation(
        "PROTECTED_BY", EventClass.LATERAL_MOVEMENT, {"inspection_mode": "detect_only"}
    ).outcome == PropagationOutcome.PROPAGATES
    assert evaluate_edge_propagation(
        "PROTECTED_BY", EventClass.LATERAL_MOVEMENT, {}
    ).outcome == PropagationOutcome.INDETERMINATE

    # AUTHENTICATES_VIA honors fail_closed
    assert evaluate_edge_propagation(
        "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, {"fail_closed": True}
    ).outcome == PropagationOutcome.PROPAGATES
    assert evaluate_edge_propagation(
        "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, {"fail_closed": False}
    ).outcome == PropagationOutcome.DEGRADES_ONLY
    assert evaluate_edge_propagation(
        "AUTHENTICATES_VIA", EventClass.AVAILABILITY_LOSS, {}
    ).outcome == PropagationOutcome.INDETERMINATE

    # STARTS_AFTER does not crash steady-state runtime, affects startup ordering
    assert evaluate_edge_propagation("STARTS_AFTER", EventClass.AVAILABILITY_LOSS).outcome == PropagationOutcome.DOES_NOT_PROPAGATE
    assert evaluate_edge_propagation(
        "STARTS_AFTER", EventClass.STARTUP_DELAY, {"healthcheck_required": True}
    ).outcome == PropagationOutcome.PROPAGATES

    # Directed FAILOVER_TO and REPLICATES_TO degrade redundancy without stopping primary
    assert propagates_availability_failure_for_edge("FAILOVER_TO") is False
    assert propagates_availability_failure_for_edge("REPLICATES_TO") is False
    assert propagates_availability_failure_for_edge("OPTIONAL") is False

    # Confidentiality breach never auto-propagates on edges without a data-flow contract
    for non_data_rel in ("HOSTED_ON", "POWERED_BY", "COOLED_BY", "MONITORED_BY", "BELONGS_TO_ZONE", "LOCATED_IN", "STARTS_AFTER"):
        dec = evaluate_edge_propagation(non_data_rel, EventClass.CONFIDENTIALITY_BREACH)
        assert dec.outcome == PropagationOutcome.DOES_NOT_PROPAGATE

    # Data-flow edges propagate confidentiality breach
    for data_rel in ("READS_FROM", "WRITES_TO", "READS_WRITES", "CALLS_API", "REPLICATES_TO"):
        dec = evaluate_edge_propagation(data_rel, EventClass.CONFIDENTIALITY_BREACH)
        assert dec.outcome == PropagationOutcome.PROPAGATES

    # Physical utilities POWERED_BY / COOLED_BY propagate availability loss
    assert propagates_availability_failure_for_edge("POWERED_BY") is True
    assert propagates_availability_failure_for_edge("COOLED_BY") is True


def test_blast_radius_excludes_non_propagating_edges_and_handles_functional_cycles():
    model = Model(
        components=[
            Node(id="api", name="API", type_key="fastapi"),
            Node(id="worker", name="Worker", type_key="fastapi"),
            Node(id="db", name="DB", type_key="postgresql"),
            Node(id="db-standby", name="DB Standby", type_key="postgresql"),
            Node(id="prom", name="Prometheus", type_key="prometheus"),
            Node(id="bkp", name="Backup Storage", type_key="minio"),
            Node(id="cache", name="Optional Cache", type_key="redis"),
            Node(id="idp-open", name="IdP FailOpen", type_key="keycloak"),
            Node(id="idp-closed", name="IdP FailClosed", type_key="keycloak"),
        ],
        relationships=[
            # Functional cycle (Scenario Q): api <-> worker
            Edge(id="r-cyc1", source="api", target="worker", type_key="CALLS_API"),
            Edge(id="r-cyc2", source="worker", target="api", type_key="CALLS_API"),
            # Hard data dependency
            Edge(id="r-db", source="api", target="db", type_key="READS_WRITES"),
            # Non-collapsing relationships
            Edge(id="r-mon", source="api", target="prom", type_key="MONITORED_BY"),
            Edge(id="r-bkp", source="db", target="bkp", type_key="BACKED_UP_BY", properties={"air_gapped": True}),
            Edge(id="r-fo", source="db", target="db-standby", type_key="FAILOVER_TO"),
            Edge(id="r-opt", source="api", target="cache", type_key="OPTIONAL"),
            Edge(id="r-auth-open", source="api", target="idp-open", type_key="AUTHENTICATES_VIA", properties={"fail_closed": False}),
            Edge(id="r-auth-closed", source="api", target="idp-closed", type_key="AUTHENTICATES_VIA", properties={"fail_closed": True}),
        ],
    )

    # Monitoring, backup, failover standby, optional cache, and fail-open IdP failures must NOT collapse services
    assert compute_impact_from_model(model, "prom")["affected_components"] == []
    assert compute_impact_from_model(model, "bkp")["affected_components"] == []
    assert compute_impact_from_model(model, "db-standby")["affected_components"] == []
    assert compute_impact_from_model(model, "cache")["affected_components"] == []
    assert compute_impact_from_model(model, "idp-open")["affected_components"] == []

    # Fail-closed IdP failure propagates to API and across functional cycle to Worker cleanly without infinite loop
    idp_closed_aff = {x["id"] for x in compute_impact_from_model(model, "idp-closed")["affected_components"]}
    assert idp_closed_aff == {"api", "worker"}

    # DB failure propagates to API and Worker
    db_aff = {x["id"] for x in compute_impact_from_model(model, "db")["affected_components"]}
    assert db_aff == {"api", "worker"}

    # Neo4j query uses contract-governed impact kinds rather than unconditional traversal
    neo_src = inspect.getsource(neo4j_graph.query_component_impact)
    assert "AVAILABILITY_BLAST_RADIUS_REL_KINDS" in neo_src
    assert "propagates_availability" in neo_src
    assert "OPTIONAL" not in AVAILABILITY_BLAST_RADIUS_REL_KINDS
    assert "MONITORED_BY" not in AVAILABILITY_BLAST_RADIUS_REL_KINDS
    assert "BACKED_UP_BY" not in AVAILABILITY_BLAST_RADIUS_REL_KINDS
    assert "FAILOVER_TO" not in AVAILABILITY_BLAST_RADIUS_REL_KINDS


def test_api_accepts_functional_cycle_blocks_containment_cycle_and_rejects_injected_edge_props(client):
    _, _, twin = create_twin(client, "RelContracts")

    # 1. Functional cycle (Scenario Q) + new canonical relationship types succeed
    ok_model = {
        "expected_revision": 0,
        "schema_version": "0.1",
        "components": [
            {"id": "svc-a", "name": "Service A", "type_key": "fastapi", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 0}},
            {"id": "svc-b", "name": "Service B", "type_key": "fastapi", "type_version": 1, "properties": {}, "layout": {"x": 100, "y": 0}},
            {"id": "host-1", "name": "Host 1", "type_key": "server_basic", "type_version": 1, "properties": {}, "layout": {"x": 0, "y": 100}},
            {"id": "host-2", "name": "Host 2", "type_key": "server_basic", "type_version": 1, "properties": {}, "layout": {"x": 100, "y": 100}},
        ],
        "relationships": [
            {"id": "e1", "source": "svc-a", "target": "svc-b", "type_key": "CALLS_API", "properties": {"encryption_in_transit": "mtls"}},
            {"id": "e2", "source": "svc-b", "target": "svc-a", "type_key": "CALLS_API", "properties": {"encryption_in_transit": "mtls"}},
            {"id": "e3", "source": "svc-a", "target": "host-1", "type_key": "DEPLOYED_ON", "properties": {}},
            {"id": "e4", "source": "svc-a", "target": "host-2", "type_key": "DEPLOYED_ON", "properties": {}},
        ],
    }
    res_ok = client.put(f"/api/v1/twins/{twin['id']}/model", json=ok_model)
    assert res_ok.status_code == 200, res_ok.text

    # 2. Containment cycle (CONTAINS) is hard-blocked with 422
    cyc_model = {
        "expected_revision": 1,
        "schema_version": "0.1",
        "components": ok_model["components"],
        "relationships": [
            {"id": "c1", "source": "host-1", "target": "host-2", "type_key": "CONTAINS", "properties": {}},
            {"id": "c2", "source": "host-2", "target": "host-1", "type_key": "CONTAINS", "properties": {}},
        ],
    }
    res_cyc = client.put(f"/api/v1/twins/{twin['id']}/model", json=cyc_model)
    assert res_cyc.status_code == 422

    # 3. Arbitrary injected edge properties are rejected by backend JSON Schema (422)
    inj_model = {
        "expected_revision": 1,
        "schema_version": "0.1",
        "components": ok_model["components"],
        "relationships": [
            {
                "id": "inj1",
                "source": "svc-a",
                "target": "svc-b",
                "type_key": "CALLS_API",
                "properties": {"injected_arbitrary_prop": "evil"},
            },
        ],
    }
    res_inj = client.put(f"/api/v1/twins/{twin['id']}/model", json=inj_model)
    assert res_inj.status_code == 422
