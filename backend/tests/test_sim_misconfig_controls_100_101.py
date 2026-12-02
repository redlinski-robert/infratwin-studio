"""Verification tests for INFRA-100 (SIM-MIS-01..06) and INFRA-101 (SIM-CTRL-01..08)."""
from __future__ import annotations

from decimal import Decimal
from typing import Any

import pytest

from app.domain.risk_calc import evaluate_deterministic_data_exposure
from app.domain.schemas import Node
from app.domain.security_schemas import ControlDefinitionCreate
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
from app.domain.semantics.unknown_logic import RuleEvaluationStatus, TriState, UnknownDataPolicy
from app.domain.sim_engine import (
    ALL_CONTROL_ACTION_CLASSES,
    ALL_MISCONFIGURATION_IMPACT_CLASSES,
    AstValidationError,
    ComponentSnapshot,
    ControlActionClass,
    ControlEvidenceRecord,
    ControlVerificationTestRecord,
    DataConfidentialityStage,
    MisconfigurationDetectionStatus,
    RelationshipSnapshot,
    SecurityControlInstanceSpec,
    SimulationWorldState,
    apply_mitigation_and_compare,
    evaluate_data_protection_stage,
    evaluate_misconfiguration,
    evaluate_security_control_for_event,
    evaluate_world_misconfigurations,
    get_misconfiguration_definition,
    get_security_control_definition,
    list_misconfiguration_definitions,
    list_security_control_definitions,
)
from tests.conftest import create_twin

P = "/api/v1"


def _node(nid: str, type_key: str, props: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": nid,
        "name": nid,
        "type_key": type_key,
        "type_version": 1,
        "properties": props or {},
        "layout": {"x": 0, "y": 0},
    }


def _edge(eid: str, src: str, tgt: str, rel: str, props: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": eid,
        "source": src,
        "target": tgt,
        "type_key": rel,
        "properties": props or {},
    }


def _model(nodes: list[dict[str, Any]], edges: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"schema_version": "0.1", "components": nodes, "relationships": edges or []}


def _snap(
    uid: str,
    type_key: str,
    *,
    category: str = "Application",
    properties: dict[str, Any] | None = None,
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    execution: ExecutionState = ExecutionState.RUNNING,
) -> ComponentSnapshot:
    return ComponentSnapshot(
        state=ComponentState(
            component_uid=uid,
            type_key=type_key,
            availability=availability,
            confidentiality=ConfidentialityState.INTACT,
            integrity=IntegrityState.INTACT,
            execution=execution,
            security=SecurityState.TRUSTED,
            connectivity=ConnectivityState.REACHABLE,
            capabilities=CapabilitySet(statuses={"serve": CapabilityStatus.AVAILABLE}),
        ),
        category=category,
        properties=properties or {},
    )


# ==================== INFRA-100: Declarative Misconfigurations ====================


def test_misconfig_6_classes_never_cause_direct_compromise_or_failure():
    """INFRA-100 AC1: Detecting any of the 6 misconfig classes NEVER compromises or fails components."""
    assert len(ALL_MISCONFIGURATION_IMPACT_CLASSES) == 6

    world = SimulationWorldState.from_components(
        [
            _snap(
                "db-1",
                "postgresql",
                category="Database",
                properties={
                    "exposed_public": True,
                    "network_policy_enabled": False,
                    "auth_required": False,
                    "mfa_enabled": False,
                    "resource_limits_enabled": False,
                    "replica_count": 1,
                    "quorum_valid": False,
                    "monitoring_enabled": False,
                    "backup_enabled": False,
                    "encryption_at_rest": False,
                },
            )
        ]
    )
    report = evaluate_world_misconfigurations(world)
    assert report.direct_compromise_triggered is False
    assert report.direct_failure_triggered is False

    seen_classes = {cls for item in report.confirmed for cls in item.impact_classes}
    assert seen_classes == set(ALL_MISCONFIGURATION_IMPACT_CLASSES)

    for item in report.confirmed:
        assert item.direct_compromise is False
        assert item.direct_failure is False
        assert item.mutates_state is False

    # World component state remains completely operational & trusted after misconfig detection!
    st = world.get_component("db-1").state
    assert st.availability == AvailabilityState.OPERATIONAL
    assert st.security == SecurityState.TRUSTED
    assert st.confidentiality == ConfidentialityState.INTACT

    # Every built-in misconfig definition validates against CatalogDefinitionEnvelope
    for defn in list_misconfiguration_definitions():
        env = defn.to_catalog_envelope()
        assert env.spec.code == defn.code
        assert env.spec.auto_hint is None
        assert len(env.detection_rules) == 1


def test_misconfig_unknown_parameters_return_indeterminate_never_false_confirmed(client):
    """INFRA-100 AC3: Omitted backup_enabled, monitoring_enabled, waf_protected -> INDETERMINATE / needs_verification."""
    world = SimulationWorldState.from_components(
        [
            _snap("pg-unk", "postgresql", category="Database", properties={"version": "17.4"}),
            _snap("nx-unk", "nginx", category="Network", properties={"version": "1.27.4", "exposed_public": True}),
        ]
    )
    no_backup_def = get_misconfiguration_definition("NO_BACKUP")
    no_mon_def = get_misconfiguration_definition("NO_MONITORING")
    no_waf_def = get_misconfiguration_definition("PUBLIC_NO_WAF")
    assert no_backup_def and no_mon_def and no_waf_def

    r_bkp = evaluate_misconfiguration(no_backup_def, world, "pg-unk")
    assert r_bkp.status == MisconfigurationDetectionStatus.INDETERMINATE
    assert r_bkp.verification_status == "needs_verification"
    assert "component.properties.backup_enabled" in r_bkp.missing_inputs

    r_mon = evaluate_misconfiguration(no_mon_def, world, "pg-unk")
    assert r_mon.status == MisconfigurationDetectionStatus.INDETERMINATE
    assert r_mon.verification_status == "needs_verification"
    assert "component.properties.monitoring_enabled" in r_mon.missing_inputs

    r_waf = evaluate_misconfiguration(no_waf_def, world, "nx-unk")
    assert r_waf.status == MisconfigurationDetectionStatus.INDETERMINATE
    assert r_waf.verification_status == "needs_verification"
    assert "component.properties.waf_protected" in r_waf.missing_inputs

    # End-to-end API /vulnerabilities/match check
    m = _model(
        [
            _node("nx-unk", "nginx", {"version": "1.27.4", "exposed_public": True, "tls_enabled": True}),
            _node(
                "pg-unk",
                "postgresql",
                {"version": "17.4", "tls_enabled": True, "auth_required": True, "data_classification": "pii_rodo"},
            ),
        ]
    )
    res = client.post(f"{P}/vulnerabilities/match", json=m)
    assert res.status_code == 200, res.text
    body = res.json()
    confirmed_codes = {(x["component_id"], x["code"]) for x in body["misconfigurations"]}
    ind_codes = {(x["component_id"], x["code"]): x for x in body["indeterminate_misconfigurations"]}

    assert ("nx-unk", "PUBLIC_NO_WAF") not in confirmed_codes
    assert ("pg-unk", "NO_BACKUP") not in confirmed_codes
    assert ("pg-unk", "NO_MONITORING") not in confirmed_codes

    assert ("nx-unk", "PUBLIC_NO_WAF") in ind_codes
    assert ind_codes[("nx-unk", "PUBLIC_NO_WAF")]["verification_status"] == "needs_verification"
    assert ("pg-unk", "NO_BACKUP") in ind_codes
    assert ind_codes[("pg-unk", "NO_BACKUP")]["verification_status"] == "needs_verification"
    assert ("pg-unk", "NO_MONITORING") in ind_codes
    assert body["summary"]["indeterminate_misconfiguration_count"] >= 3


def test_misconfig_ast_replaces_auto_hint_and_before_after_remediation(client):
    """INFRA-100 AC2 & AC4: Validated AST replaces auto_hint; removing misconfig deterministically changes outcomes."""
    # 1. API misconfig catalog exposes declarative AST & direct_compromise=False for RMQ_GUEST_DEFAULT
    cat = client.get(f"{P}/misconfigurations?q=RMQ_GUEST_DEFAULT").json()
    rmq_item = next(i for i in cat["items"] if i["code"] == "RMQ_GUEST_DEFAULT")
    assert rmq_item["formal_rule_id"] == "MIS-RMQ-GUEST"
    assert rmq_item["direct_compromise"] is False
    assert isinstance(rmq_item["detection_ast"], dict)
    assert rmq_item["detection_ast"]["op"] == "eq"

    # 2. Before/after reachability remediation (network segmentation)
    seg_def = get_misconfiguration_definition("K8S_NO_NETWORK_POLICY")
    assert seg_def is not None
    w_seg = SimulationWorldState.from_components(
        [_snap("app-1", "fastapi", properties={"network_policy_enabled": False})]
    )

    def _reachability_sim(w: SimulationWorldState) -> dict[str, bool]:
        rep = evaluate_world_misconfigurations(w, (seg_def,))
        return {"east_west_open": "app-1" in rep.modifiers.reachability_open_components}

    w_seg_after, cmp_seg = apply_mitigation_and_compare(
        w_seg, "app-1", seg_def, simulator_fn=_reachability_sim
    )
    assert cmp_seg.misconfig_resolved is True
    assert cmp_seg.before_status == MisconfigurationDetectionStatus.CONFIRMED
    assert cmp_seg.after_status == MisconfigurationDetectionStatus.NOT_DETECTED
    assert cmp_seg.before_simulation == {"east_west_open": True}
    assert cmp_seg.after_simulation == {"east_west_open": False}
    assert cmp_seg.simulation_changed is True
    assert w_seg.get_component("app-1").properties["network_policy_enabled"] is False  # baseline untouched
    assert w_seg_after.get_component("app-1").properties["network_policy_enabled"] is True

    # 3. Before/after quorum resilience remediation
    quorum_def = get_misconfiguration_definition("BROKEN_QUORUM")
    assert quorum_def is not None
    w_quorum = SimulationWorldState.from_components(
        [_snap("pg-1", "postgresql", category="Database", properties={"replica_count": 1, "quorum_valid": False})]
    )

    def _quorum_sim(w: SimulationWorldState) -> dict[str, Any]:
        props = w.get_component("pg-1").properties
        return {"can_survive_single_node_loss": int(props.get("replica_count", 1)) >= 3 and bool(props.get("quorum_valid"))}

    _, cmp_quorum = apply_mitigation_and_compare(
        w_quorum, "pg-1", quorum_def, simulator_fn=_quorum_sim
    )
    assert cmp_quorum.misconfig_resolved is True
    assert cmp_quorum.before_simulation == {"can_survive_single_node_loss": False}
    assert cmp_quorum.after_simulation == {"can_survive_single_node_loss": True}

    # 4. Before/after backup recovery remediation
    bkp_def = get_misconfiguration_definition("NO_BACKUP")
    assert bkp_def is not None
    w_bkp = SimulationWorldState.from_components(
        [_snap("pg-1", "postgresql", category="Database", properties={"backup_enabled": False})]
    )

    def _recovery_sim(w: SimulationWorldState) -> dict[str, bool]:
        rep = evaluate_world_misconfigurations(w, (bkp_def,))
        return {"recoverable": "pg-1" not in rep.modifiers.unrecoverable_components}

    _, cmp_bkp = apply_mitigation_and_compare(
        w_bkp, "pg-1", bkp_def, simulator_fn=_recovery_sim
    )
    assert cmp_bkp.misconfig_resolved is True
    assert cmp_bkp.before_simulation == {"recoverable": False}
    assert cmp_bkp.after_simulation == {"recoverable": True}


# ==================== INFRA-101: 7-Class Formal Security Controls ====================


def test_all_7_control_classes_and_hard_class_separation():
    """INFRA-101 AC4: All 7 classes represented; recovery/detection/mitigation/deterrence NEVER block as prevention."""
    assert len(ALL_CONTROL_ACTION_CLASSES) == 7
    defs = list_security_control_definitions()
    represented = {d.action_class for d in defs}
    assert represented == set(ALL_CONTROL_ACTION_CLASSES)

    for d in defs:
        assert isinstance(d.cost.implementation_cost, Decimal)
        assert isinstance(d.cost.annual_maintenance_cost, Decimal)
        env = d.to_catalog_envelope()
        assert env.id == d.id

    ev = ControlEvidenceRecord(evidence_id="ev-1", control_instance_id="ci-1", verified_valid=True)
    world = SimulationWorldState.from_components([_snap("db-1", "postgresql", category="Database")])

    # Recovery (backup) NEVER prevents data corruption
    bkp_def = get_security_control_definition("CTL-BACKUP-IMMUTABLE")
    assert bkp_def is not None
    bkp_res = evaluate_security_control_for_event(
        bkp_def,
        SecurityControlInstanceSpec(
            instance_id="ci-bkp",
            control_id="CTL-BACKUP-IMMUTABLE",
            scope_kind="component",
            target_component_uids=("db-1",),
            configured_mode="immutable",
            operational_active=TriState.TRUE,
            evidences=(ev,),
        ),
        world,
        target_component_uid="db-1",
        event_class="data_corruption",
    )
    assert bkp_res.effective_runtime_class == ControlActionClass.RECOVERY
    assert bkp_res.provides_recovery is True
    assert bkp_res.blocks_transition == TriState.FALSE

    # Detection (SIEM) NEVER prevents lateral movement
    siem_def = get_security_control_definition("CTL-SIEM-LOGGING")
    assert siem_def is not None
    siem_res = evaluate_security_control_for_event(
        siem_def,
        SecurityControlInstanceSpec(
            instance_id="ci-siem",
            control_id="CTL-SIEM-LOGGING",
            scope_kind="component",
            target_component_uids=("db-1",),
            configured_mode="active",
            operational_active=TriState.TRUE,
            evidences=(ev,),
        ),
        world,
        target_component_uid="db-1",
        event_class="lateral_movement",
    )
    assert siem_res.effective_runtime_class == ControlActionClass.DETECTION
    assert siem_res.provides_detection is True
    assert siem_res.blocks_transition == TriState.FALSE

    # Mitigation (HA redundancy & Encryption at rest) NEVER blocks occurrence as prevention
    for cid, ev_cls in (("CTL-ENC-AT-REST", "data_exfiltration"), ("CTL-HA-REDUNDANCY", "data_corruption")):
        cdef = get_security_control_definition(cid)
        assert cdef is not None
        res = evaluate_security_control_for_event(
            cdef,
            SecurityControlInstanceSpec(
                instance_id=f"ci-{cid}",
                control_id=cid,
                scope_kind="component",
                target_component_uids=("db-1",),
                configured_mode="active",
                operational_active=TriState.TRUE,
                evidences=(ev,),
            ),
            world,
            target_component_uid="db-1",
            event_class=ev_cls,
        )
        assert res.blocks_transition == TriState.FALSE


def test_control_6_stages_evidence_verification_and_operational_dependency():
    """INFRA-101 AC3: Missing evidence or unknown active -> INDETERMINATE; failed test or crashed provider -> not blocking."""
    waf_def = get_security_control_definition("CTL-WAF-EDGE")
    vpatch_def = get_security_control_definition("CTL-COMPENSATING-VPATCH")
    assert waf_def and vpatch_def

    world_ok = SimulationWorldState.from_components(
        [
            _snap("waf-1", "waf", category="Security"),
            _snap("app-1", "fastapi", category="Application"),
        ],
        relationships=[
            RelationshipSnapshot(
                relationship_id="r-waf",
                source_uid="app-1",
                target_uid="waf-1",
                type_key="PROTECTED_BY",
            )
        ],
    )

    # 1. Missing required evidence -> INDETERMINATE (NOT BLOCKED) under conservative policy
    inst_no_ev = SecurityControlInstanceSpec(
        instance_id="ci-waf-1",
        control_id="CTL-WAF-EDGE",
        scope_kind="component",
        target_component_uids=("app-1",),
        provider_component_uid="waf-1",
        configured_mode="block",
        operational_active=TriState.TRUE,
        evidences=(),
        verification_tests=(),
    )
    res_ind = evaluate_security_control_for_event(
        waf_def,
        inst_no_ev,
        world_ok,
        target_component_uid="app-1",
        event_class="http_exploit",
        event_protocol="https",
        policy=UnknownDataPolicy.CONSERVATIVE_INDETERMINATE,
    )
    assert res_ind.stages.verified == TriState.UNKNOWN
    assert res_ind.rule_status == RuleEvaluationStatus.INDETERMINATE
    assert res_ind.blocks_transition == TriState.UNKNOWN
    assert "security_evidence.verified" in res_ind.missing_inputs

    # Explicit optimistic policy allows assuming verified
    res_opt = evaluate_security_control_for_event(
        waf_def,
        inst_no_ev,
        world_ok,
        target_component_uid="app-1",
        event_class="http_exploit",
        event_protocol="https",
        policy=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE,
    )
    assert res_opt.rule_status == RuleEvaluationStatus.BLOCKED
    assert res_opt.assumption_applied is True

    # 2. Valid evidence attached -> all 6 stages TRUE -> BLOCKED!
    ev = ControlEvidenceRecord(evidence_id="ev-waf", control_instance_id="ci-waf-1", verified_valid=True)
    inst_verified = inst_no_ev.model_copy(update={"evidences": (ev,)})
    res_blk = evaluate_security_control_for_event(
        waf_def,
        inst_verified,
        world_ok,
        target_component_uid="app-1",
        event_class="http_exploit",
        event_protocol="https",
    )
    assert res_blk.stages.is_fully_verified_preventive() is True
    assert res_blk.rule_status == RuleEvaluationStatus.BLOCKED
    assert res_blk.blocks_transition == TriState.TRUE
    assert res_blk.to_control_record().active == TriState.TRUE

    # 3. Failed verification test invalidates control
    inst_failed_test = inst_verified.model_copy(
        update={
            "verification_tests": (
                ControlVerificationTestRecord(test_id="vt-fail", control_instance_id="ci-waf-1", status="failed"),
            )
        }
    )
    res_fail = evaluate_security_control_for_event(
        waf_def,
        inst_failed_test,
        world_ok,
        target_component_uid="app-1",
        event_class="http_exploit",
        event_protocol="https",
    )
    assert res_fail.stages.verified == TriState.FALSE
    assert res_fail.blocks_transition == TriState.FALSE

    # 4. Provider WAF component crashed/unavailable -> active=FALSE -> does NOT block!
    world_waf_down = SimulationWorldState.from_components(
        [
            _snap(
                "waf-1",
                "waf",
                category="Security",
                availability=AvailabilityState.UNAVAILABLE,
                execution=ExecutionState.CRASHED,
            ),
            _snap("app-1", "fastapi", category="Application"),
        ],
        relationships=world_ok.relationships,
    )
    res_down = evaluate_security_control_for_event(
        waf_def,
        inst_verified,
        world_waf_down,
        target_component_uid="app-1",
        event_class="http_exploit",
        event_protocol="https",
    )
    assert res_down.stages.active == TriState.FALSE
    assert res_down.blocks_transition == TriState.FALSE

    # 5. Compensating control requires passed verification test before blocking
    comp_inst = SecurityControlInstanceSpec(
        instance_id="ci-vp",
        control_id="CTL-COMPENSATING-VPATCH",
        scope_kind="component",
        target_component_uids=("app-1",),
        configured_mode="block",
        operational_active=TriState.TRUE,
        evidences=(ev,),
        verification_tests=(ControlVerificationTestRecord(test_id="vt-1", status="not_run"),),
    )
    res_vp_untested = evaluate_security_control_for_event(
        vpatch_def, comp_inst, world_ok, target_component_uid="app-1", event_class="http_exploit", event_protocol="https"
    )
    assert res_vp_untested.rule_status == RuleEvaluationStatus.INDETERMINATE

    comp_passed = comp_inst.model_copy(
        update={"verification_tests": (ControlVerificationTestRecord(test_id="vt-1", status="passed"),)}
    )
    res_vp_passed = evaluate_security_control_for_event(
        vpatch_def, comp_passed, world_ok, target_component_uid="app-1", event_class="http_exploit", event_protocol="https"
    )
    assert res_vp_passed.rule_status == RuleEvaluationStatus.BLOCKED


def test_waf_detect_only_protocol_scope_and_mfa_rce_scope(client):
    """INFRA-101 AC2: detect_only WAF never blocks; HTTP WAF never blocks non-HTTP DB; MFA never blocks unauth RCE."""
    waf_def = get_security_control_definition("CTL-WAF-EDGE")
    mfa_def = get_security_control_definition("CTL-MFA-ADMIN")
    assert waf_def and mfa_def
    ev = ControlEvidenceRecord(evidence_id="ev-1", verified_valid=True)

    # 1. Formal engine: detect_only WAF acts as DETECTION only
    res_det = evaluate_security_control_for_event(
        waf_def,
        SecurityControlInstanceSpec(
            instance_id="ci-waf-det",
            control_id="CTL-WAF-EDGE",
            scope_kind="component",
            target_component_uids=("nx-1",),
            configured_mode="detect_only",
            operational_active=TriState.TRUE,
            evidences=(ev,),
        ),
        target_component_uid="nx-1",
        event_class="http_exploit",
        event_protocol="https",
    )
    assert res_det.effective_runtime_class == ControlActionClass.DETECTION
    assert res_det.provides_detection is True
    assert res_det.blocks_transition == TriState.FALSE

    # 2. Formal engine: HTTP WAF never blocks non-HTTP DB exploit
    res_non_http = evaluate_security_control_for_event(
        waf_def,
        SecurityControlInstanceSpec(
            instance_id="ci-waf-blk",
            control_id="CTL-WAF-EDGE",
            scope_kind="component",
            target_component_uids=("pg-1",),
            configured_mode="block",
            operational_active=TriState.TRUE,
            evidences=(ev,),
        ),
        target_component_uid="pg-1",
        event_class="db_binary_protocol_exploit",
        event_protocol="postgresql",
    )
    assert res_non_http.stages.effective_for_event_class == TriState.FALSE
    assert res_non_http.blocks_transition == TriState.FALSE

    # 3. Formal engine: MFA never blocks unauthenticated RCE, DOES block credential login
    mfa_inst = SecurityControlInstanceSpec(
        instance_id="ci-mfa",
        control_id="CTL-MFA-ADMIN",
        scope_kind="component",
        target_component_uids=("app-1",),
        configured_mode="enforce",
        operational_active=TriState.TRUE,
        evidences=(ev,),
    )
    res_mfa_rce = evaluate_security_control_for_event(
        mfa_def, mfa_inst, target_component_uid="app-1", event_class="unauthenticated_rce"
    )
    assert res_mfa_rce.blocks_transition == TriState.FALSE
    res_mfa_cred = evaluate_security_control_for_event(
        mfa_def, mfa_inst, target_component_uid="app-1", event_class="credential_login"
    )
    assert res_mfa_cred.rule_status == RuleEvaluationStatus.BLOCKED

    # 4. End-to-end API /simulations/attack: detect_only WAF vs block_prevention WAF on Nginx
    m_det_waf = _model(
        [
            _node("nx", "nginx", {"version": "1.26.0", "exposed_public": True, "tls_enabled": True}),
            _node("waf-det", "waf", {"version": "9.9"}),
        ],
        [_edge("p1", "nx", "waf-det", "PROTECTED_BY", {"inspection_mode": "detect_only"})],
    )
    m_blk_waf = _model(
        [
            _node("nx", "nginx", {"version": "1.26.0", "exposed_public": True, "tls_enabled": True}),
            _node("waf-blk", "waf", {"version": "9.9"}),
        ],
        [_edge("p1", "nx", "waf-blk", "PROTECTED_BY", {"inspection_mode": "block_prevention"})],
    )
    r_det = client.post(
        f"{P}/simulations/attack",
        json={"model": m_det_waf, "entry_component_ids": ["nx"], "include_misconfigurations": False},
    )
    assert r_det.status_code == 200, r_det.text
    atk_det = r_det.json()
    r_blk = client.post(
        f"{P}/simulations/attack",
        json={"model": m_blk_waf, "entry_component_ids": ["nx"], "include_misconfigurations": False},
    )
    assert r_blk.status_code == 200, r_blk.text
    atk_blk = r_blk.json()
    assert atk_blk["entry_points"][0]["probability"] < atk_det["entry_points"][0]["probability"]

    # 5. End-to-end API /simulations/attack: HTTP WAF does NOT reduce non-HTTP PostgreSQL vulnerability!
    m_pg_plain = _model(
        [_node("pg", "postgresql", {"version": "17.2", "exposed_public": True, "tls_enabled": True, "auth_required": True})]
    )
    m_pg_waf = _model(
        [
            _node("pg", "postgresql", {"version": "17.2", "exposed_public": True, "tls_enabled": True, "auth_required": True}),
            _node("waf-http", "waf", {"version": "9.9"}),
        ],
        [_edge("p1", "pg", "waf-http", "PROTECTED_BY", {"inspection_mode": "block_prevention"})],
    )
    r_pg_plain = client.post(
        f"{P}/simulations/attack",
        json={"model": m_pg_plain, "entry_component_ids": ["pg"], "include_misconfigurations": False},
    )
    assert r_pg_plain.status_code == 200, r_pg_plain.text
    atk_pg_plain = r_pg_plain.json()
    r_pg_waf = client.post(
        f"{P}/simulations/attack",
        json={"model": m_pg_waf, "entry_component_ids": ["pg"], "include_misconfigurations": False},
    )
    assert r_pg_waf.status_code == 200, r_pg_waf.text
    atk_pg_waf = r_pg_waf.json()
    assert atk_pg_waf["entry_points"][0]["probability"] == atk_pg_plain["entry_points"][0]["probability"]


def test_unconnected_iam_vault_never_mitigates_and_evidence_tests_and_data_protection(client):
    """INFRA-101 AC1 + SecurityEvidence/SecurityVerificationTest + deterministic data protection."""
    _p, _e, twin = create_twin(client, "ControlScopeAndEvidence")
    model = _model(
        [
            _node(
                "app-1",
                "fastapi",
                {"version": "0.120.0", "auth_required": False, "tls_enabled": True},
            ),
            _node(
                "db-1",
                "postgresql",
                {"version": "17.4", "encryption_at_rest": False, "tls_enabled": True, "auth_required": True},
            ),
            # Unconnected IAM and Vault components in the same twin!
            _node("iam-unconnected", "keycloak", {"version": "26.0", "tls_enabled": True, "mfa_enabled": True}),
            _node("vault-unconnected", "hashicorp_vault", {"version": "1.18", "tls_enabled": True}),
        ],
        [],
    )
    save_res = client.put(
        f"{P}/twins/{twin['id']}/model",
        json={"expected_revision": 0, **model},
    )
    assert save_res.status_code == 200, save_res.text

    assess1 = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={})
    assert assess1.status_code == 201, assess1.text
    a1 = assess1.json()

    # Unconnected Keycloak MUST NOT mitigate app-1 auth_required=False
    auth_finding = next(
        f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-AUTH" and f["target_component_id"] == "app-1"
    )
    assert auth_finding["status"] == "confirmed"

    # Unconnected HashiCorp Vault MUST NOT mitigate db-1 encryption_at_rest=False
    enc_finding = next(
        f for f in a1["findings"] if f["rule_id"] == "RUL-CMP-ENC-REST" and f["target_component_id"] == "db-1"
    )
    assert enc_finding["status"] == "confirmed"

    # Active integration of SecurityVerificationTest: failed test invalidates control instance!
    tls_ctrl = next(
        c for c in a1["controls"] if c["control_id"] == "CTL-TLS-TRANSIT" and c["target_id"] == "app-1"
    )
    assert tls_ctrl["status"] == "implemented"
    assert tls_ctrl["verification_status"] == "unverified"

    vt_res = client.post(
        f"{P}/twins/{twin['id']}/security/verification-tests",
        json={
            "control_instance_id": tls_ctrl["id"],
            "title": "TLS cipher audit",
            "test_method": "automated_scan",
            "expected_result": "TLS 1.3 enforced",
        },
    )
    assert vt_res.status_code == 201, vt_res.text
    vt_fail = client.put(
        f"{P}/twins/{twin['id']}/security/verification-tests/{vt_res.json()['id']}",
        json={"status": "failed", "result_notes": "Plaintext HTTP port 80 still open"},
    )
    assert vt_fail.status_code == 200

    a2 = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={}).json()
    tls_ctrl_after = next(
        c for c in a2["controls"] if c["control_id"] == "CTL-TLS-TRANSIT" and c["target_id"] == "app-1"
    )
    assert tls_ctrl_after["verification_status"] == "failed"
    assert tls_ctrl_after["failed_test_count"] == 1
    assert tls_ctrl_after["status"] == "missing"
    assert tls_ctrl_after["effectiveness"] == 0.0

    # Deterministic data protection replaces legacy 0.25 encryption multiplier
    db_node = Node(
        id="db-1",
        name="db-1",
        type_key="postgresql",
        properties={
            "encryption_at_rest": True,
            "data_classification": "pii_rodo",
            "records_count": 50000,
        },
    )
    det_isolated = evaluate_deterministic_data_exposure(db_node, "Database", kms_key_isolated=True)
    assert det_isolated["confidentiality_stage"] == DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED.value
    assert det_isolated["plaintext_records_exposed"] == 0

    det_shared_kms = evaluate_deterministic_data_exposure(db_node, "Database", kms_key_isolated=False)
    assert det_shared_kms["confidentiality_stage"] == DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED.value
    assert det_shared_kms["plaintext_records_exposed"] > 0


def test_monitoring_enabled_api_protected_by_modes_and_dos_misconfig_regressions(client):
    """Review B3, H1, H3, H4, H5, M7, L4 regressions across loader.py, vulnerabilities.py, attack_sim.py, misconfigs."""
    # B3 & H3: monitoring_enabled=false/true accepted via API (HTTP 200) and unconnected SIEM never hides NO_MONITORING
    m_mon_false = _model(
        [
            _node("nx-m", "nginx", {"version": "1.27.4", "exposed_public": True, "monitoring_enabled": False}),
            _node("siem-lonely", "siem", {"version": "4.9"}),
        ]
    )
    r_m_false = client.post(f"{P}/vulnerabilities/match", json=m_mon_false)
    assert r_m_false.status_code == 200, r_m_false.text
    assert any(m["component_id"] == "nx-m" and m["code"] == "NO_MONITORING" for m in r_m_false.json()["misconfigurations"])

    m_mon_true = _model(
        [_node("nx-m", "nginx", {"version": "1.27.4", "exposed_public": True, "monitoring_enabled": True})]
    )
    r_m_true = client.post(f"{P}/vulnerabilities/match", json=m_mon_true)
    assert r_m_true.status_code == 200, r_m_true.text
    assert not any(m["code"] == "NO_MONITORING" for m in r_m_true.json()["misconfigurations"])
    assert not any(m["code"] == "NO_MONITORING" for m in r_m_true.json()["indeterminate_misconfigurations"])

    # H1: PROTECTED_BY with rate_limit_only or omitted mode does NOT block attack or suppress PUBLIC_NO_WAF
    m_rl_waf = _model(
        [
            _node("nx", "nginx", {"version": "1.26.0", "exposed_public": True, "waf_protected": False, "tls_enabled": True}),
            _node("waf-rl", "waf", {"version": "9.9"}),
        ],
        [_edge("p1", "nx", "waf-rl", "PROTECTED_BY", {"inspection_mode": "rate_limit_only"})],
    )
    m_blk_waf = _model(
        [
            _node("nx", "nginx", {"version": "1.26.0", "exposed_public": True, "waf_protected": False, "tls_enabled": True}),
            _node("waf-b", "waf", {"version": "9.9"}),
        ],
        [_edge("p1", "nx", "waf-b", "PROTECTED_BY", {"inspection_mode": "block_prevention"})],
    )
    scan_rl = client.post(f"{P}/vulnerabilities/match", json=m_rl_waf).json()
    assert any(m["code"] == "PUBLIC_NO_WAF" for m in scan_rl["misconfigurations"])
    scan_blk = client.post(f"{P}/vulnerabilities/match", json=m_blk_waf).json()
    assert not any(m["code"] == "PUBLIC_NO_WAF" for m in scan_blk["misconfigurations"])

    atk_rl = client.post(
        f"{P}/simulations/attack",
        json={"model": m_rl_waf, "entry_component_ids": ["nx"], "include_misconfigurations": False},
    ).json()
    atk_blk = client.post(
        f"{P}/simulations/attack",
        json={"model": m_blk_waf, "entry_component_ids": ["nx"], "include_misconfigurations": False},
    ).json()
    assert atk_blk["entry_points"][0]["probability"] < atk_rl["entry_points"][0]["probability"]

    # H5: Pure DoS misconfig (BP_CLASSIC_QUEUE_NO_DLX) NEVER causes security compromise in /simulations/attack
    m_rmq_dlx = _model(
        [
            _node("rmq-1", "rabbitmq", {"version": "4.0.0", "tls_enabled": True, "auth_required": True}),
            {
                "id": "q-1",
                "name": "q-1",
                "type_key": "rabbitmq_queue",
                "type_version": 1,
                "parent_id": "rmq-1",
                "properties": {"vhost": "/prod", "queue_type": "classic", "dead_letter_exchange": ""},
                "layout": {"x": 0, "y": 0},
            },
        ]
    )
    atk_dlx = client.post(
        f"{P}/simulations/attack",
        json={"model": m_rmq_dlx, "entry_component_ids": ["q-1"], "include_misconfigurations": True},
    ).json()
    assert atk_dlx["summary"]["compromised_count"] == 0

    # H5: Omitted dead_letter_exchange yields INDETERMINATE (not false confirmed)
    m_rmq_unk = _model(
        [
            _node("rmq-1", "rabbitmq", {"version": "4.0.0", "tls_enabled": True, "auth_required": True}),
            {
                "id": "q-u",
                "name": "q-u",
                "type_key": "rabbitmq_queue",
                "type_version": 1,
                "parent_id": "rmq-1",
                "properties": {"vhost": "/prod", "queue_type": "classic"},
                "layout": {"x": 0, "y": 0},
            },
        ]
    )
    scan_unk = client.post(f"{P}/vulnerabilities/match", json=m_rmq_unk).json()
    assert not any(m["code"] == "BP_CLASSIC_QUEUE_NO_DLX" for m in scan_unk["misconfigurations"])
    assert any(m["code"] == "BP_CLASSIC_QUEUE_NO_DLX" for m in scan_unk["indeterminate_misconfigurations"])

    # M7 & L4: MIS-NO-ENCRYPTION-AT-REST does NOT mark backed-up DB as unrecoverable; K8S_NO_NETWORK_POLICIES alias works
    assert get_misconfiguration_definition("K8S_NO_NETWORK_POLICIES") is not None
    enc_def = get_misconfiguration_definition("NO_ENCRYPTION_AT_REST")
    assert enc_def is not None
    w_enc = SimulationWorldState(
        components={
            "pg-b": _snap(
                "pg-b",
                "postgresql",
                category="Database",
                properties={"encryption_at_rest": False, "backup_enabled": True},
            )
        }
    )
    w_rep = evaluate_world_misconfigurations(w_enc, (enc_def,))
    assert "pg-b" not in w_rep.modifiers.unrecoverable_components
    with pytest.raises(AstValidationError):
        apply_mitigation_and_compare(w_enc, "pg-b", enc_def, action_id="")


def test_verification_recovery_controls_api_hash_functions_and_control_engine_regressions(client):
    """Review B2, B4, H2, H6, H14, L5 regressions in threat_engine, security API, and sim_engine/controls."""
    _p, _e, twin = create_twin(client, "VerificationRecoveryAndGuards")
    model = _model(
        [
            _node(
                "nx-1",
                "nginx",
                {"version": "1.27.4", "exposed_public": True, "tls_enabled": True, "network_zone": "public_dmz"},
            ),
            _node(
                "pg-1",
                "postgresql",
                {
                    "version": "17.4",
                    "tls_enabled": False,
                    "auth_required": True,
                    "encryption_at_rest": True,
                    "network_zone": "data_restricted",
                },
            ),
            _node("waf-1", "waf", {"version": "9.9"}),
        ],
        [
            # B4: source nginx has tls_enabled=True, edge has encryption_in_transit='none' -> MUST stay confirmed!
            # H14: list[dict] functions on edge MUST NOT crash with TypeError: unhashable type 'dict'!
            _edge(
                "e-plain",
                "nx-1",
                "pg-1",
                "READS_WRITES",
                {
                    "encryption_in_transit": "none",
                    "functions": [
                        {
                            "key": "owasp_waf_filter",
                            "name": "OWASP WAF Detect Only",
                            "enabled": True,
                            "params": {"mode": "detect_only"},
                        }
                    ],
                },
            ),
            _edge("e-waf", "nx-1", "waf-1", "PROTECTED_BY", {"inspection_mode": "detect_only"}),
        ],
    )
    assert client.put(f"{P}/twins/{twin['id']}/model", json={"expected_revision": 0, **model}).status_code == 200

    # H14: assessment runs cleanly (HTTP 201) with dict functions; detect_only WAF does NOT create CTL-WAF-EDGE=implemented
    a1_res = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={})
    assert a1_res.status_code == 201, a1_res.text
    a1 = a1_res.json()
    assert not any(
        c["control_id"] == "CTL-WAF-EDGE" and c["target_id"] == "nx-1" and c["status"] == "implemented"
        for c in a1["controls"]
    )

    # B4: Plaintext edge from TLS-enabled nginx to plaintext postgresql stays CONFIRMED (source TLS never mitigates!)
    rel_tls_f = next(
        f for f in a1["findings"] if f["rule_id"] == "RUL-REL-NO-TLS" and f["target_relationship_id"] == "e-plain"
    )
    assert rel_tls_f["status"] == "confirmed"

    # B2 & H2: Verification test failed -> GET /security/controls & input_hash_sha256 update -> passed restores cleanly!
    tls_ctrl = next(c for c in a1["controls"] if c["control_id"] == "CTL-TLS-TRANSIT" and c["target_id"] == "nx-1")
    vt = client.post(
        f"{P}/twins/{twin['id']}/security/verification-tests",
        json={"control_instance_id": tls_ctrl["id"], "title": "TLS check", "test_method": "automated_scan"},
    ).json()
    assert client.put(
        f"{P}/twins/{twin['id']}/security/verification-tests/{vt['id']}",
        json={"status": "failed", "result_notes": "Broken TLS"},
    ).status_code == 200

    ctrls_failed = client.get(f"{P}/twins/{twin['id']}/security/controls").json()
    c_fail = next(c for c in ctrls_failed if c["id"] == tls_ctrl["id"])
    assert c_fail["status"] == "missing"
    assert c_fail["effectiveness"] == 0.0
    assert c_fail["verification_status"] == "failed"

    a2 = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={}).json()
    assert a2["assessment"]["input_hash_sha256"] != a1["assessment"]["input_hash_sha256"]

    # Now fix verification test to PASSED: GET /assessments/{id} AND GET /security/controls immediately recover!
    assert client.put(
        f"{P}/twins/{twin['id']}/security/verification-tests/{vt['id']}",
        json={"status": "passed", "result_notes": "TLS 1.3 fixed"},
    ).status_code == 200
    a2_refreshed = client.get(f"{P}/twins/{twin['id']}/security/assessments/{a2['assessment']['id']}").json()
    c_rec_a = next(c for c in a2_refreshed["controls"] if c["id"] == tls_ctrl["id"])
    assert c_rec_a["verification_status"] == "verified"
    assert c_rec_a["status"] == "implemented"
    assert c_rec_a["effectiveness"] > 0.0

    ctrls_passed = client.get(f"{P}/twins/{twin['id']}/security/controls").json()
    c_rec_l = next(c for c in ctrls_passed if c["id"] == tls_ctrl["id"])
    assert c_rec_l["verification_status"] == "verified"
    assert c_rec_l["status"] == "implemented"

    # B4: Manual control with effectiveness=0.0 does NOT reduce residual risk
    base_inherent = rel_tls_f["inherent_risk_score"]
    mc = client.post(
        f"{P}/twins/{twin['id']}/security/controls",
        json={
            "control_id": "CTL-TLS-TRANSIT",
            "scope_kind": "component",
            "target_id": "pg-1",
            "status": "implemented",
            "effectiveness": 0.0,
        },
    )
    assert mc.status_code == 201, mc.text
    a3 = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={}).json()
    rel_tls_a3 = next(
        f for f in a3["findings"] if f["rule_id"] == "RUL-REL-NO-TLS" and f["target_relationship_id"] == "e-plain"
    )
    assert rel_tls_a3["residual_risk_score"] == base_inherent

    # H6 & L5: controls.py 6-stage & data-protection non-escalation + 'blocked' test status + 7-class schema
    bkp_def = get_security_control_definition("CTL-BACKUP-IMMUTABLE")
    waf_def = get_security_control_definition("CTL-WAF-EDGE")
    assert bkp_def and waf_def

    # Failed backup restore test MUST set provides_recovery=False
    res_bkp_fail = evaluate_security_control_for_event(
        bkp_def,
        SecurityControlInstanceSpec(
            instance_id="ci-bkp-fail",
            control_id="CTL-BACKUP-IMMUTABLE",
            scope_kind="component",
            target_component_uids=("pg-1",),
            configured_mode="immutable",
            operational_active=TriState.TRUE,
            verification_tests=(ControlVerificationTestRecord(test_id="t-fail", status="failed"),),
        ),
        target_component_uid="pg-1",
        event_class="data_corruption",
    )
    assert res_bkp_fail.provides_recovery is False

    # detect_only HTTP WAF on non-HTTP PostgreSQL MUST set provides_detection=False
    res_waf_non_http = evaluate_security_control_for_event(
        waf_def,
        SecurityControlInstanceSpec(
            instance_id="ci-waf-det-pg",
            control_id="CTL-WAF-EDGE",
            scope_kind="component",
            target_component_uids=("pg-1",),
            configured_mode="detect_only",
            operational_active=TriState.TRUE,
            evidences=(ControlEvidenceRecord(evidence_id="ev-1", verified_valid=True),),
        ),
        target_component_uid="pg-1",
        event_class="db_binary_protocol_exploit",
        event_protocol="postgresql",
    )
    assert res_waf_non_http.provides_detection is False

    # operational_active=FALSE + provider availability=UNKNOWN MUST stay FALSE (never UNKNOWN -> optimistic BLOCKED!)
    w_unk_prov = SimulationWorldState(
        components={
            "nx-1": _snap("nx-1", "nginx"),
            "waf-1": _snap("waf-1", "waf", availability=AvailabilityState.UNKNOWN),
        },
        relationships=(
            RelationshipSnapshot(
                relationship_id="r1",
                source_uid="nx-1",
                target_uid="waf-1",
                type_key="PROTECTED_BY",
                properties={"inspection_mode": "block_prevention"},
            ),
        ),
    )
    res_off = evaluate_security_control_for_event(
        waf_def,
        SecurityControlInstanceSpec(
            instance_id="ci-off",
            control_id="CTL-WAF-EDGE",
            scope_kind="component",
            target_component_uids=("nx-1",),
            provider_component_uid="waf-1",
            configured_mode="block_prevention",
            operational_active=TriState.FALSE,
            evidences=(ControlEvidenceRecord(evidence_id="ev-1", verified_valid=True),),
        ),
        w_unk_prov,
        target_component_uid="nx-1",
        event_class="http_exploit",
        event_protocol="https",
        policy=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE,
    )
    assert res_off.stages.active == TriState.FALSE
    assert res_off.blocks_transition == TriState.FALSE

    # evaluate_data_protection_stage NEVER escalates METADATA_EXPOSED upward to ENCRYPTED_BLOB_ACCESSED
    stage_meta, _ = evaluate_data_protection_stage(
        base_stage=DataConfidentialityStage.METADATA_EXPOSED,
        encryption_at_rest=True,
        kms_key_isolated=True,
    )
    assert stage_meta == DataConfidentialityStage.METADATA_EXPOSED

    # ControlVerificationTestRecord supports 'blocked'; ControlDefinitionCreate supports 7 classes
    assert ControlVerificationTestRecord(test_id="t-blk", status="blocked").status == "blocked"
    c_rec_def = ControlDefinitionCreate(
        id="CTL-CUSTOM-RECOVERY-TEST",
        title="Custom Immutable Backup Recovery",
        control_type="recovery",
    )
    assert c_rec_def.control_type == "recovery"
