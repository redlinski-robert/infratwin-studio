"""Verification tests for INFRA-98 (SIM-VULN-01,02,03,06,08) and INFRA-99 (SIM-VULN-04,05,07)."""
from __future__ import annotations

from decimal import Decimal
from typing import Any

import pytest
from pydantic import ValidationError

from app.domain.semantics.catalog_contract import SimulationSupportStatus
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
    StateDimension,
)
from app.domain.semantics.unknown_logic import RuleEvaluationStatus, TriState, UnknownDataPolicy
from app.domain.sim_engine import (
    ALL_VULNERABILITY_EFFECT_CLASSES,
    ASSUMED_SUCCESSFUL_EXPLOITATION_EVENT,
    AccountImpactScope,
    ActorContext,
    AstValidationError,
    CompareCondition,
    ComponentSnapshot,
    ControlRecord,
    DataAssetImpactScope,
    DataConfidentialityStage,
    FieldRefExpr,
    LiteralScalarExpr,
    ProbabilityAssessmentRef,
    RelationshipSnapshot,
    SetDimensionEffect,
    SimulationWorldState,
    VersionMatchStatus,
    VulnerabilityDefinition,
    VulnerabilityDetectionRule,
    VulnerabilityEffectClass,
    VulnerabilityEffectSpec,
    VulnerabilityStandardMetadata,
    evaluate_version_match,
    evaluate_vulnerability_detection,
    evaluate_vulnerability_exploitation,
    execute_vulnerability_exploitation,
    get_vulnerability_definition,
    list_vulnerability_definitions,
    validate_vulnerability_component_contract,
)
from app.domain.vulnerabilities import (
    _fetch_cisa_kev,
    _fetch_nvd,
    _fetch_osv,
    _infer_impacts,
    _parse_optional_cvss,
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


def _make_world(
    uid: str,
    type_key: str,
    *,
    category: str = "Application",
    properties: dict[str, Any] | None = None,
    execution: ExecutionState = ExecutionState.RUNNING,
    availability: AvailabilityState = AvailabilityState.OPERATIONAL,
    connectivity: ConnectivityState = ConnectivityState.REACHABLE,
    controls: dict[str, ControlRecord] | None = None,
    actor_caps: dict[str, CapabilityStatus] | None = None,
) -> SimulationWorldState:
    state = ComponentState(
        component_uid=uid,
        type_key=type_key,
        availability=availability,
        confidentiality=ConfidentialityState.INTACT,
        integrity=IntegrityState.INTACT,
        execution=execution,
        security=SecurityState.TRUSTED,
        connectivity=connectivity,
        capabilities=CapabilitySet(statuses={"accept_traffic": CapabilityStatus.AVAILABLE}),
    )
    snap = ComponentSnapshot(
        state=state,
        category=category,
        properties=properties or {},
        controls=controls or {},
    )
    actor = ActorContext(
        role="attacker",
        capabilities=CapabilitySet(
            statuses=actor_caps if actor_caps is not None else {"network_access": CapabilityStatus.AVAILABLE}
        ),
    )
    return SimulationWorldState.from_components([snap], actor=actor)


def test_unknown_version_returns_indeterminate_never_confirmed(client):
    """INFRA-98 AC1: Component without version returns INDETERMINATE / needs_verification, not confirmed CVE."""
    res_unknown = evaluate_version_match(None, "<17.3", None)
    assert res_unknown.status == VersionMatchStatus.INDETERMINATE
    assert res_unknown.verification_status == "needs_verification"
    assert res_unknown.reason == "version_unknown"
    assert "component.properties.version" in res_unknown.missing_inputs

    res_wildcard_unknown = evaluate_version_match(None, "*", None)
    assert res_wildcard_unknown.status == VersionMatchStatus.INDETERMINATE
    assert res_wildcard_unknown.verification_status == "needs_verification"

    res_patched = evaluate_version_match("17.4", "<17.3", "up_to_date")
    assert res_patched.status == VersionMatchStatus.NOT_AFFECTED

    res_confirmed = evaluate_version_match("17.2", "<17.3", "minor_lag")
    assert res_confirmed.status == VersionMatchStatus.CONFIRMED
    assert res_confirmed.verification_status == "confirmed"

    # End-to-end API match check: DB without version must NOT report confirmed CVEs
    m_unknown = _model([_node("pg-unk", "postgresql", {"tls_enabled": True, "auth_required": True})])
    resp = client.post(f"{P}/vulnerabilities/match", json=m_unknown)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    comp = data["components"][0]
    assert comp["vulnerability_count"] == 0
    assert comp["indeterminate_vulnerability_count"] >= 1
    assert data["summary"]["total_matched_cves"] == 0
    assert data["summary"]["indeterminate_cves"] >= 1
    first_ind = comp["indeterminate_vulnerabilities"][0]
    assert first_ind["match_status"] == "INDETERMINATE"
    assert first_ind["verification_status"] == "needs_verification"
    assert "component.properties.version" in first_ind["missing_inputs"]


def test_detection_only_visible_in_scan_never_executed_in_simulation(client):
    """INFRA-98 AC2: DETECTION_ONLY appears in reports, never executes simulation transitions, reports limitation."""
    defn = get_vulnerability_definition("CVE-2024-21494")
    assert defn is not None
    assert defn.simulation_support == SimulationSupportStatus.DETECTION_ONLY

    world = _make_world("gw-1", "caddy", category="Network", properties={"version": "2.9.0"})
    det = evaluate_vulnerability_detection(defn, world, "gw-1")
    assert det.detection_status == VersionMatchStatus.CONFIRMED
    assert det.simulation_support == SimulationSupportStatus.DETECTION_ONLY
    assert det.simulation_limitation is not None
    assert "DETECTION_ONLY" in det.simulation_limitation

    world_after, report, exec_res = execute_vulnerability_exploitation(defn, world, "gw-1")
    assert report.can_execute is False
    assert report.limitation_reason is not None
    assert "DETECTION_ONLY" in report.limitation_reason
    assert exec_res is None
    assert world_after == world

    # End-to-end API check: Caddy 2.9.0 shows CVE-2024-21494 in /match, never compromised in /simulations/attack
    m_caddy = _model(
        [
            _node(
                "gw-1",
                "caddy",
                {
                    "version": "2.9.0",
                    "exposed_public": True,
                    "waf_protected": True,
                    "tls_enabled": True,
                    "auth_required": True,
                },
            )
        ]
    )
    match_res = client.post(f"{P}/vulnerabilities/match", json=m_caddy).json()
    caddy_cves = match_res["components"][0]["vulnerabilities"]
    matched_caddy = [v for v in caddy_cves if v["cve_id"] == "CVE-2024-21494"]
    assert len(matched_caddy) == 1
    assert matched_caddy[0]["simulation_support"] == "DETECTION_ONLY"
    assert matched_caddy[0]["simulation_limitation"] is not None

    atk = client.post(
        f"{P}/simulations/attack",
        json={
            "model": m_caddy,
            "entry_component_ids": ["gw-1"],
            "selected_cve_ids": ["CVE-2024-21494"],
            "include_misconfigurations": False,
            "attack_profile": "opportunistic",
            "attacker_skill": "high",
        },
    ).json()
    assert atk["outcome"] == "blocked"
    assert atk["summary"]["compromised_count"] == 0
    assert any(s["cve_id"] == "CVE-2024-21494" for s in atk["detection_only_skipped"])


def test_preconditions_reference_oracles_absent_present_stopped_unreachable_blocked_unknown():
    """INFRA-98 AC3 & SIM-QA-ORACLES: absent, present, no-event, stopped, unreachable, blocked, actor-cap, unknown."""
    dos_def = get_vulnerability_definition("CVE-2023-44487")
    rce_def = get_vulnerability_definition("CVE-2024-10979")
    assert dos_def is not None and rce_def is not None

    # 1. Absent (patched version)
    w_patched = _make_world("nx-1", "nginx", category="Network", properties={"version": "1.27.4"})
    w_after, rep, exec_res = execute_vulnerability_exploitation(dos_def, w_patched, "nx-1")
    assert rep.final_status == RuleEvaluationStatus.NOT_APPLICABLE
    assert rep.can_execute is False
    assert exec_res is None
    assert w_after == w_patched

    # 2. Present + running + reachable + event_present=False (detection/reachability != execution)
    w_vuln = _make_world("nx-1", "nginx", category="Network", properties={"version": "1.25.0"})
    w_no_ev, rep_no_ev, exec_no_ev = execute_vulnerability_exploitation(
        dos_def, w_vuln, "nx-1", event_present=False
    )
    assert rep_no_ev.final_status == RuleEvaluationStatus.REACHABLE
    assert rep_no_ev.can_execute is False
    assert exec_no_ev is None
    assert w_no_ev == w_vuln

    # 3. Stopped service -> BLOCKED, no state mutation
    w_stopped = _make_world(
        "nx-1",
        "nginx",
        category="Network",
        properties={"version": "1.25.0"},
        execution=ExecutionState.STOPPED,
        availability=AvailabilityState.UNAVAILABLE,
    )
    w_after, rep_stopped, exec_stopped = execute_vulnerability_exploitation(dos_def, w_stopped, "nx-1")
    assert rep_stopped.final_status == RuleEvaluationStatus.BLOCKED
    assert rep_stopped.can_execute is False
    assert exec_stopped is None
    assert w_after == w_stopped

    # 4. Unreachable network component -> BLOCKED, no state mutation
    w_unreach = _make_world(
        "nx-1",
        "nginx",
        category="Network",
        properties={"version": "1.25.0"},
        connectivity=ConnectivityState.UNREACHABLE,
    )
    w_after, rep_unreach, exec_unreach = execute_vulnerability_exploitation(dos_def, w_unreach, "nx-1")
    assert rep_unreach.final_status == RuleEvaluationStatus.BLOCKED
    assert rep_unreach.can_execute is False
    assert exec_unreach is None
    assert w_after == w_unreach

    # 5. Active blocking control blocks; detect_only control does NOT block
    w_blocked = _make_world(
        "nx-1",
        "nginx",
        category="Network",
        properties={"version": "1.25.0"},
        controls={"waf_http2_rate_limit": ControlRecord(control_id="waf_http2_rate_limit", active=TriState.TRUE, mode="block")},
    )
    w_after, rep_blocked, exec_blocked = execute_vulnerability_exploitation(dos_def, w_blocked, "nx-1")
    assert rep_blocked.final_status == RuleEvaluationStatus.BLOCKED
    assert "waf_http2_rate_limit" in rep_blocked.blocking_controls
    assert exec_blocked is None

    w_detect_only = _make_world(
        "nx-1",
        "nginx",
        category="Network",
        properties={"version": "1.25.0"},
        controls={
            "waf_http2_rate_limit": ControlRecord(control_id="waf_http2_rate_limit", active=TriState.TRUE, mode="detect_only")
        },
    )
    w_after, rep_det, exec_det = execute_vulnerability_exploitation(dos_def, w_detect_only, "nx-1")
    assert rep_det.final_status == RuleEvaluationStatus.REACHABLE
    assert rep_det.can_execute is True
    assert exec_det is not None
    assert w_after.get_component("nx-1").state.availability == AvailabilityState.DEGRADED

    # 6. Required actor capability enforcement (AttackerProfile link)
    w_pg_no_creds = _make_world(
        "pg-1",
        "postgresql",
        category="Database",
        properties={"version": "16.4"},
        actor_caps={"network_access": CapabilityStatus.AVAILABLE},
    )
    _, rep_no_creds, exec_no_creds = execute_vulnerability_exploitation(rce_def, w_pg_no_creds, "pg-1")
    assert rep_no_creds.final_status == RuleEvaluationStatus.BLOCKED
    assert "required_actor_capabilities" in rep_no_creds.unsatisfied_preconditions
    assert exec_no_creds is None

    w_pg_with_creds = _make_world(
        "pg-1",
        "postgresql",
        category="Database",
        properties={"version": "16.4"},
        actor_caps={
            "network_access": CapabilityStatus.AVAILABLE,
            "valid_db_credentials": CapabilityStatus.AVAILABLE,
        },
    )
    w_pg_after, rep_creds, exec_creds = execute_vulnerability_exploitation(rce_def, w_pg_with_creds, "pg-1")
    assert rep_creds.final_status == RuleEvaluationStatus.REACHABLE
    assert exec_creds is not None
    assert w_pg_after.get_component("pg-1").state.security == SecurityState.COMPROMISED
    assert w_pg_with_creds.get_component("pg-1").state.security == SecurityState.TRUSTED  # baseline untouched!

    # 7. Unknown version respects UnknownDataPolicy
    w_unk = _make_world("nx-1", "nginx", category="Network", properties={})
    rep_cons = evaluate_vulnerability_exploitation(
        dos_def, w_unk, "nx-1", policy_override=UnknownDataPolicy.CONSERVATIVE_INDETERMINATE
    )
    assert rep_cons.final_status == RuleEvaluationStatus.INDETERMINATE
    assert rep_cons.can_execute is False

    rep_opt = evaluate_vulnerability_exploitation(
        dos_def, w_unk, "nx-1", policy_override=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE
    )
    assert rep_opt.final_status == RuleEvaluationStatus.BLOCKED
    assert rep_opt.assumption_applied is True

    rep_pess = evaluate_vulnerability_exploitation(
        dos_def, w_unk, "nx-1", policy_override=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED
    )
    assert rep_pess.final_status == RuleEvaluationStatus.REACHABLE
    assert rep_pess.assumption_applied is True


def test_dos_vulnerability_never_compromises_security_or_exfiltrates_data(client):
    """INFRA-99 AC1: Pure DoS CVE (HTTP/2 Rapid Reset) modifies availability only, never security/data breach."""
    dos_def = get_vulnerability_definition("CVE-2023-44487")
    assert dos_def is not None
    assert dos_def.is_availability_only() is True

    # Schema-level guard: availability-only effect class cannot declare security=compromised or data leak
    with pytest.raises((ValidationError, AstValidationError)):
        VulnerabilityEffectSpec(
            effect_class=VulnerabilityEffectClass.AVAILABILITY_LOSS,
            state_effects=(SetDimensionEffect(dimension=StateDimension.SECURITY, value="compromised"),),
        )
    with pytest.raises((ValidationError, AstValidationError)):
        VulnerabilityEffectSpec(
            effect_class=VulnerabilityEffectClass.PERFORMANCE_DEGRADATION,
            state_effects=(SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
            data_asset_scope=DataAssetImpactScope(
                confidentiality_stage=DataConfidentialityStage.PLAINTEXT_SUBSET_ACCESSED
            ),
        )

    # Engine execution check
    w_base = _make_world(
        "nx-1",
        "nginx",
        category="Network",
        properties={"version": "1.25.0", "rate_limiting_enabled": False},
    )
    w_after, rep, exec_res = execute_vulnerability_exploitation(dos_def, w_base, "nx-1")
    assert exec_res is not None
    st = w_after.get_component("nx-1").state
    assert st.availability == AvailabilityState.UNAVAILABLE
    assert st.execution == ExecutionState.THROTTLED
    assert st.security == SecurityState.TRUSTED
    assert st.confidentiality == ConfidentialityState.INTACT
    assert rep.account_impacts == ()

    # End-to-end API /simulations/attack check: DoS CVE on Nginx connected to PII PostgreSQL
    m_dos = _model(
        [
            _node(
                "nx",
                "nginx",
                {
                    "version": "1.25.0",
                    "exposed_public": True,
                    "waf_protected": True,
                    "tls_enabled": True,
                    "auth_required": True,
                },
            ),
            _node(
                "db",
                "postgresql",
                {
                    "version": "17.4",
                    "patch_level": "up_to_date",
                    "tls_enabled": True,
                    "auth_required": True,
                    "encryption_at_rest": True,
                    "data_classification": "pii_rodo",
                    "records_count": 50000,
                },
            ),
        ],
        [_edge("e1", "nx", "db", "REQUIRES", {"auth_mechanism": "jwt_oauth2", "encryption_in_transit": "tls_1_3"})],
    )
    atk = client.post(
        f"{P}/simulations/attack",
        json={
            "model": m_dos,
            "entry_component_ids": ["nx"],
            "selected_cve_ids": ["CVE-2023-44487"],
            "include_misconfigurations": False,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "high",
        },
    ).json()
    assert atk["simulation_semantics"]["mode"] == "deterministic"
    assert atk["simulation_semantics"]["dos_separated_from_compromise"] is True
    assert atk["summary"]["compromised_count"] == 0
    assert atk["summary"]["total_exposed_records"] == 0
    assert atk["data_breaches"] == []
    assert any(
        imp["cve_id"] == "CVE-2023-44487"
        and imp["security_compromised"] is False
        and imp["data_exfiltration_triggered"] is False
        for imp in atk["availability_impacts"]
    )
    assert "nx" in atk["graph_overlay"]["disrupted_ids"]


def test_hardened_component_not_compromised_by_edge_eliminates_040_floor(client):
    """INFRA-99 AC2: Hardened target without CVEs/misconfigs/unauth edge is NEVER compromised (no 0.40 floor)."""
    m_hard_target = _model(
        [
            _node(
                "web",
                "nginx",
                {
                    "version": "1.20.0",
                    "patch_level": "eol",
                    "exposed_public": True,
                    "network_zone": "public_dmz",
                    "waf_protected": False,
                    "tls_enabled": False,
                },
            ),
            _node(
                "db-hardened",
                "postgresql",
                {
                    "version": "17.4",
                    "patch_level": "up_to_date",
                    "tls_enabled": True,
                    "auth_required": True,
                    "encryption_at_rest": True,
                    "backup_enabled": True,
                    "data_classification": "pii_rodo",
                    "records_count": 100000,
                },
            ),
        ],
        [
            _edge(
                "e1",
                "web",
                "db-hardened",
                "READS_WRITES",
                {"encryption_in_transit": "tls_1_3", "auth_mechanism": "jwt_oauth2"},
            )
        ],
    )
    atk = client.post(
        f"{P}/simulations/attack",
        json={
            "model": m_hard_target,
            "entry_component_ids": ["web"],
            "include_misconfigurations": True,
            "attack_profile": "apt_data_exfiltration",
            "attacker_skill": "nation_state",
        },
    ).json()
    assert atk["simulation_semantics"]["compromise_floor_eliminated"] is True
    assert "web" in atk["graph_overlay"]["compromised_ids"]
    assert "db-hardened" not in atk["graph_overlay"]["compromised_ids"]
    assert "db-hardened" in atk["graph_overlay"]["defended_ids"]
    assert atk["summary"]["total_exposed_records"] == 0


def test_no_cvss_to_probability_and_no_synthetic_cvss_fabrication(client):
    """INFRA-99 AC3: Deterministic engine ignores CVSS for transitions and never fabricates missing CVSS."""
    # 1. Formal engine: identical rules differing ONLY in CVSS (2.0 vs 9.8) and EPSS produce identical outcomes
    base_def = get_vulnerability_definition("CVE-2025-1094")
    assert base_def is not None
    low_cvss_def = base_def.model_copy(
        update={
            "standards": base_def.standards.model_copy(
                update={"cvss_score": Decimal("2.0"), "epss_score": Decimal("0.01")}
            ),
            "probability_assessment": None,
        }
    )
    high_cvss_def = base_def.model_copy(
        update={
            "standards": base_def.standards.model_copy(
                update={"cvss_score": Decimal("9.8"), "epss_score": Decimal("0.99")}
            ),
            "probability_assessment": ProbabilityAssessmentRef(assessment_id="PROB-ASSESS-01"),
        }
    )
    w = _make_world("pg-1", "postgresql", category="Database", properties={"version": "17.2"})
    w_low, rep_low, _ = execute_vulnerability_exploitation(low_cvss_def, w, "pg-1")
    w_high, rep_high, _ = execute_vulnerability_exploitation(high_cvss_def, w, "pg-1")
    assert rep_low.final_status == rep_high.final_status == RuleEvaluationStatus.REACHABLE
    assert rep_low.can_execute is True and rep_high.can_execute is True
    assert w_low == w_high

    # 2. Upstream feed parsers MUST NOT fabricate synthetic CVSS floats (9.1/8.6/6.5/6.8/9.2/7.8/5.8/3.5)
    class _StubResp:
        def __init__(self, data: dict[str, Any]) -> None:
            self._data = data

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return self._data

    class _StubClient:
        def __init__(self, data: dict[str, Any]) -> None:
            self._data = data

        def get(self, *_args: Any, **_kwargs: Any) -> _StubResp:
            return _StubResp(self._data)

        def post(self, *_args: Any, **_kwargs: Any) -> _StubResp:
            return _StubResp(self._data)

    kev_items, _ = _fetch_cisa_kev(
        _StubClient(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-88801",
                        "vendorProject": "PostgreSQL",
                        "product": "PostgreSQL",
                        "vulnerabilityName": "Test KEV Entry",
                        "shortDescription": "Remote code execution",
                        "knownRansomwareCampaignUse": "Known",
                        "dateAdded": "2026-01-01",
                    }
                ]
            }
        ),
        ["postgresql"],
        5,
    )
    assert len(kev_items) == 1
    assert kev_items[0]["cvss_score"] is None

    nvd_items, _ = _fetch_nvd(
        _StubClient(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-88802",
                            "descriptions": [{"lang": "en", "value": "Missing CVSS metric test"}],
                            "metrics": {},
                            "configurations": [],
                        }
                    }
                ]
            }
        ),
        ["postgresql"],
        5,
    )
    assert len(nvd_items) == 1
    assert nvd_items[0]["cvss_score"] is None
    assert nvd_items[0]["severity"] == "UNKNOWN"

    osv_items, _ = _fetch_osv(
        _StubClient(
            {
                "vulns": [
                    {
                        "id": "GHSA-test-0001",
                        "aliases": ["CVE-2026-88803"],
                        "summary": "OSV qualitative severity only",
                        "database_specific": {"severity": "CRITICAL"},
                        "affected": [],
                    }
                ]
            }
        ),
        ["postgresql"],
        5,
    )
    assert len(osv_items) == 1
    assert osv_items[0]["cvss_score"] is None
    assert osv_items[0]["severity"] == "CRITICAL"

    # 3. API manual CVE with null CVSS + deterministic attack simulation CVSS-invariance
    cve_low = {
        "cve_id": "CVE-2026-77701",
        "title": "Low CVSS RCE Test",
        "product_key": "postgresql",
        "affected_versions": "==17.4",
        "cvss_score": 2.1,
        "severity": "LOW",
        "attack_vector": "NETWORK",
        "impact_types": ["rce"],
    }
    cve_high = {
        "cve_id": "CVE-2026-77702",
        "title": "High CVSS RCE Test",
        "product_key": "postgresql",
        "affected_versions": "==17.4",
        "cvss_score": 9.9,
        "severity": "CRITICAL",
        "attack_vector": "NETWORK",
        "impact_types": ["rce"],
    }
    cve_null = {
        "cve_id": "CVE-2026-77703",
        "title": "Unknown CVSS Test",
        "product_key": "postgresql",
        "affected_versions": "==17.4",
        "cvss_score": None,
        "severity": "UNKNOWN",
        "attack_vector": "NETWORK",
        "impact_types": ["rce"],
    }
    try:
        assert client.post(f"{P}/vulnerabilities", json=cve_low).status_code == 201
        assert client.post(f"{P}/vulnerabilities", json=cve_high).status_code == 201
        r_null = client.post(f"{P}/vulnerabilities", json=cve_null)
        assert r_null.status_code == 201
        assert r_null.json()["cvss_score"] is None
        assert r_null.json()["cvss_status"] == "unknown"

        m_pg = _model(
            [
                _node(
                    "db",
                    "postgresql",
                    {"version": "17.4", "exposed_public": True, "tls_enabled": True, "auth_required": True},
                )
            ]
        )
        atk_low = client.post(
            f"{P}/simulations/attack",
            json={
                "model": m_pg,
                "entry_component_ids": ["db"],
                "selected_cve_ids": ["CVE-2026-77701"],
                "include_misconfigurations": False,
                "simulation_mode": "deterministic",
            },
        ).json()
        atk_high = client.post(
            f"{P}/simulations/attack",
            json={
                "model": m_pg,
                "entry_component_ids": ["db"],
                "selected_cve_ids": ["CVE-2026-77702"],
                "include_misconfigurations": False,
                "simulation_mode": "deterministic",
            },
        ).json()
        assert atk_low["simulation_semantics"]["cvss_used_as_probability"] is False
        assert atk_low["entry_points"][0]["probability"] == atk_high["entry_points"][0]["probability"]

        # Legacy heuristic mode is explicitly separated and labeled HEURISTIC / UNVALIDATED
        atk_legacy = client.post(
            f"{P}/simulations/attack",
            json={
                "model": m_pg,
                "entry_component_ids": ["db"],
                "selected_cve_ids": ["CVE-2026-77702"],
                "include_misconfigurations": False,
                "simulation_mode": "legacy_heuristic",
            },
        ).json()
        assert atk_legacy["simulation_semantics"]["classification"] == "HEURISTIC / UNVALIDATED"
        assert atk_legacy["simulation_semantics"]["heuristic_warning"] is not None
    finally:
        for cid in ("CVE-2026-77701", "CVE-2026-77702", "CVE-2026-77703"):
            client.delete(f"{P}/vulnerabilities/{cid}")


def test_conditional_effects_14_classes_bounded_data_account_scope_and_envelopes():
    """INFRA-99 AC4 & POP-IMPACT-01: 14 effect classes, conditional privilege/KMS effects, catalog envelopes."""
    assert len(ALL_VULNERABILITY_EFFECT_CLASSES) == 14

    sqli_def = get_vulnerability_definition("CVE-2025-1094")
    assert sqli_def is not None

    # 1. Unprivileged role -> limited security impact + single_service_account + plaintext_subset
    w_unpriv = _make_world(
        "pg-1",
        "postgresql",
        category="Database",
        properties={"version": "17.2", "superuser_db_role": False, "encryption_at_rest": False},
    )
    w_unpriv_after, rep_unpriv, exec_unpriv = execute_vulnerability_exploitation(sqli_def, w_unpriv, "pg-1")
    assert exec_unpriv is not None
    st_unpriv = w_unpriv_after.get_component("pg-1").state
    assert st_unpriv.security == SecurityState.POTENTIALLY_COMPROMISED
    assert st_unpriv.integrity == IntegrityState.TAMPERED
    assert st_unpriv.confidentiality == ConfidentialityState.AT_RISK
    assert all(d.all_stored_data_implied is False for d in rep_unpriv.data_asset_impacts)
    assert all(a.all_accounts_implied is False for a in rep_unpriv.account_impacts)
    assert [a.compromise_level for a in rep_unpriv.account_impacts] == ["single_service_account"]

    # 2. Privileged superuser role -> conditional escalation to COMPROMISED + BREACHED + privileged_admin
    w_priv = _make_world(
        "pg-1",
        "postgresql",
        category="Database",
        properties={"version": "17.2", "superuser_db_role": True, "encryption_at_rest": False},
    )
    w_priv_after, rep_priv, exec_priv = execute_vulnerability_exploitation(sqli_def, w_priv, "pg-1")
    assert exec_priv is not None
    st_priv = w_priv_after.get_component("pg-1").state
    assert st_priv.security == SecurityState.COMPROMISED
    assert st_priv.confidentiality == ConfidentialityState.BREACHED
    assert VulnerabilityEffectClass.ISOLATION_LOSS in rep_priv.applicable_effect_classes
    assert any(d.confidentiality_stage == DataConfidentialityStage.PLAINTEXT_BULK_EXPOSED for d in rep_priv.data_asset_impacts)
    assert any(a.compromise_level == "privileged_admin" for a in rep_priv.account_impacts)

    # 3. Encrypted at rest without KMS key access -> conditional ENCRYPTED_BLOB_ACCESSED
    w_enc = _make_world(
        "pg-1",
        "postgresql",
        category="Database",
        properties={
            "version": "17.2",
            "superuser_db_role": False,
            "encryption_at_rest": True,
            "kms_key_accessible": False,
        },
    )
    w_enc_after, rep_enc, _ = execute_vulnerability_exploitation(sqli_def, w_enc, "pg-1")
    assert w_enc_after.get_component("pg-1").state.confidentiality == ConfidentialityState.AT_RISK
    assert any(
        d.confidentiality_stage == DataConfidentialityStage.ENCRYPTED_BLOB_ACCESSED and d.requires_key_access
        for d in rep_enc.data_asset_impacts
    )

    # 4. Every built-in definition compiles to CatalogDefinitionEnvelope and aligns with ComponentContract
    for defn in list_vulnerability_definitions():
        envelope = defn.to_catalog_envelope()
        assert envelope.spec.cve_id == defn.cve_id
        assert envelope.simulation_support == defn.simulation_support
        rule = defn.to_transition_rule()
        assert ASSUMED_SUCCESSFUL_EXPLOITATION_EVENT in rule.trigger_event_types
        ok, issues = validate_vulnerability_component_contract(defn, defn.detection.product_keys[0])
        assert ok, f"Contract mismatch for {defn.id}: {issues}"


def test_version_match_compound_prerelease_dates_and_partial_spec():
    """Review B1 regression: compound range with unparseable clause fails closed; pre-release & dates handled safely."""
    # Compound range with unparseable upper bound NEVER confirms patched version 99.0.0
    res_patched = evaluate_version_match("99.0.0", ">=1.0, <1.25.3-rc1", None)
    assert res_patched.status == VersionMatchStatus.INDETERMINATE
    assert res_patched.reason == "unparseable_affected_versions"

    # Lower bound proven False still returns NOT_AFFECTED even if upper bound is unparseable
    res_below = evaluate_version_match("0.9.0", ">=1.0, <1.25.3-rc1", None)
    assert res_below.status == VersionMatchStatus.NOT_AFFECTED

    # Pre-release 1.25.3-rc1 is strictly less than 1.25.3 -> CONFIRMED for <1.25.3
    res_pre = evaluate_version_match("1.25.3-rc1", "<1.25.3", None)
    assert res_pre.status == VersionMatchStatus.CONFIRMED

    # ISO dates and arbitrary words containing digits do NOT parse as numeric versions
    assert evaluate_version_match("2023-12-31", "<2023.03", None).status == VersionMatchStatus.INDETERMINATE
    assert evaluate_version_match("unknown-v2", "<9.0", None).status == VersionMatchStatus.INDETERMINATE
    assert evaluate_version_match("RELEASE.2023-12-31T00-00-00Z", "<2024.0", None).status == VersionMatchStatus.INDETERMINATE

    # Bare exact version clause supported
    assert evaluate_version_match("1.25.2", "1.25.2", None).status == VersionMatchStatus.CONFIRMED
    assert evaluate_version_match("1.25.3", "1.25.2", None).status == VersionMatchStatus.NOT_AFFECTED

    # Partial version_spec dict without 'lifecycle'/'patch_level' must not raise KeyError
    res_partial = evaluate_version_match("1.25.0", "*", None, version_spec={"release_year": 2024}, published_at="2020-01-01")
    assert res_partial.status == VersionMatchStatus.NOT_AFFECTED


def test_vuln_contract_hardening_pessimistic_relationship_and_availability_invariants():
    """Review H5, H6, M1, M2, L1 regressions in sim_engine/vulnerabilities.py."""
    # H5: dotted required_properties rejected at construction (matching rules.py)
    with pytest.raises((ValidationError, AstValidationError)):
        VulnerabilityDefinition(
            id="VULN-TEST-BAD-PROP",
            cve_id="CVE-2026-99001",
            name="Bad prop test",
            simulation_support=SimulationSupportStatus.DETECTION_ONLY,
            standards=VulnerabilityStandardMetadata(cve_id="CVE-2026-99001"),
            detection=VulnerabilityDetectionRule(product_keys=("nginx",)),
            required_properties=("tls.version",),
        )

    # M1: AVAILABILITY_ONLY forbids confidentiality=at_risk, integrity=tampered, data integrity, credential harvesting
    for bad_kwargs in (
        {
            "effect_class": VulnerabilityEffectClass.AVAILABILITY_LOSS,
            "state_effects": (SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="at_risk"),),
        },
        {
            "effect_class": VulnerabilityEffectClass.AVAILABILITY_LOSS,
            "state_effects": (SetDimensionEffect(dimension=StateDimension.INTEGRITY, value="tampered"),),
        },
        {
            "effect_class": VulnerabilityEffectClass.AVAILABILITY_LOSS,
            "state_effects": (SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
            "data_asset_scope": DataAssetImpactScope(integrity_impact="partial_tampering"),
        },
        {
            "effect_class": VulnerabilityEffectClass.AVAILABILITY_LOSS,
            "state_effects": (SetDimensionEffect(dimension=StateDimension.AVAILABILITY, value="degraded"),),
            "account_scope": AccountImpactScope(credential_harvesting=True),
        },
    ):
        with pytest.raises((ValidationError, AstValidationError)):
            VulnerabilityEffectSpec(**bad_kwargs)

    # M2: to_catalog_envelope preserves severity='UNKNOWN' without fabricating 'MEDIUM'
    unk_def = VulnerabilityDefinition(
        id="VULN-TEST-UNK-SEV",
        cve_id="CVE-2026-99002",
        name="Unknown severity CVE",
        simulation_support=SimulationSupportStatus.DETECTION_ONLY,
        standards=VulnerabilityStandardMetadata(cve_id="CVE-2026-99002", severity="UNKNOWN"),
        detection=VulnerabilityDetectionRule(product_keys=("nginx",)),
    )
    assert unk_def.to_catalog_envelope().spec.severity == "UNKNOWN"

    # H6: PESSIMISTIC_ASSUME_EXPOSED includes unknown-guard conditional effects in report AND execution
    sqli_def = get_vulnerability_definition("CVE-2025-1094")
    assert sqli_def is not None
    w_unk_priv = _make_world("pg-1", "postgresql", category="Database", properties={"version": "17.2"})
    w_pess, rep_pess, exec_pess = execute_vulnerability_exploitation(
        sqli_def,
        w_unk_priv,
        "pg-1",
        policy_override=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED,
    )
    assert exec_pess is not None
    assert w_pess.get_component("pg-1").state.security == SecurityState.COMPROMISED
    assert VulnerabilityEffectClass.ISOLATION_LOSS in rep_pess.applicable_effect_classes
    assert any(a.compromise_level == "privileged_admin" for a in rep_pess.account_impacts)

    # H6: active_relationship is threaded through evaluate_transition_rule & execute_single_rule
    rel_vuln = VulnerabilityDefinition(
        id="VULN-TEST-REL",
        cve_id="CVE-2026-99003",
        name="Relationship condition CVE",
        simulation_support=SimulationSupportStatus.SIMULATION_SUPPORTED,
        standards=VulnerabilityStandardMetadata(cve_id="CVE-2026-99003", severity="HIGH"),
        detection=VulnerabilityDetectionRule(product_keys=("postgresql",), affected_versions="<18.0"),
        preconditions=CompareCondition(
            left=FieldRefExpr(path="relationship.properties.encryption_in_transit"),
            op="eq",
            right=LiteralScalarExpr(value="none"),
        ),
        direct_effects=(
            VulnerabilityEffectSpec(
                effect_class=VulnerabilityEffectClass.CONFIDENTIALITY_BREACH,
                state_effects=(SetDimensionEffect(dimension=StateDimension.CONFIDENTIALITY, value="breached"),),
            ),
        ),
    )
    rel_snap = RelationshipSnapshot(
        relationship_id="e-plain",
        source_uid="app-1",
        target_uid="pg-1",
        type_key="READS_WRITES",
        properties={"encryption_in_transit": "none"},
    )
    w_rel_after, rep_rel, exec_rel = execute_vulnerability_exploitation(
        rel_vuln, w_unk_priv, "pg-1", active_relationship=rel_snap
    )
    assert rep_rel.can_execute is True
    assert exec_rel is not None
    assert w_rel_after.get_component("pg-1").state.confidentiality == ConfidentialityState.BREACHED

    # H6: UNKNOWN actor capability is NOT falsely listed as unsatisfied_preconditions
    w_unk_cap = _make_world(
        "pg-1",
        "postgresql",
        category="Database",
        properties={"version": "17.2"},
        actor_caps={"network_access": CapabilityStatus.UNKNOWN},
    )
    rep_unk_cap = evaluate_vulnerability_exploitation(sqli_def, w_unk_cap, "pg-1")
    assert rep_unk_cap.final_status == RuleEvaluationStatus.INDETERMINATE
    assert "required_actor_capabilities" not in rep_unk_cap.unsatisfied_preconditions


def test_null_cvss_e2e_upsert_severity_cves_truncation_dos_blocked_and_cur_has_rce(client):
    """Review H1, H2, H3, H4, H7, H8 regressions across vulnerabilities.py, attack_sim.py, threat_engine.py."""
    # H8: _parse_optional_cvss rejects NaN, Inf, bool, garbage
    assert _parse_optional_cvss(float("nan")) is None
    assert _parse_optional_cvss(float("inf")) is None
    assert _parse_optional_cvss(True) is None
    assert _parse_optional_cvss("not-a-number") is None
    assert _parse_optional_cvss(9.84) == 9.8

    # H4: _infer_impacts word-boundaries & CWE-400 -> ['dos'], unknown -> [] (never fabricated data_exfiltration)
    assert _infer_impacts("Memory leak causes resource consumption on Windows", "CWE-400") == ["dos"]
    assert _infer_impacts("Unclassified advisory note without impact wording", None) == []

    created_ids: list[str] = []
    try:
        # H4 & H8: impact_types=[] stays [] (DETECTION_ONLY); cvss_score=9.8 with omitted severity derives CRITICAL
        r_empty = client.post(
            f"{P}/vulnerabilities",
            json={
                "cve_id": "CVE-2026-99101",
                "title": "Empty impact detection-only CVE",
                "product_key": "postgresql",
                "affected_versions": "<18.0",
                "cvss_score": 9.8,
                "impact_types": [],
            },
        )
        assert r_empty.status_code == 201, r_empty.text
        created_ids.append("CVE-2026-99101")
        v_empty = r_empty.json()
        assert v_empty["severity"] == "CRITICAL"
        assert v_empty["impact_types"] == []
        assert v_empty["simulation_support"] == "DETECTION_ONLY"

        # Re-upserting with severity='UNKNOWN' must NOT downgrade CRITICAL to UNKNOWN
        r_re = client.post(
            f"{P}/vulnerabilities",
            json={
                "cve_id": "CVE-2026-99101",
                "title": "Empty impact detection-only CVE updated",
                "product_key": "postgresql",
                "affected_versions": "<18.0",
                "cvss_score": 9.8,
                "severity": "UNKNOWN",
                "impact_types": [],
            },
        )
        assert r_re.status_code == 201
        assert r_re.json()["severity"] == "CRITICAL"

        # H3 & H7: 8 LOCAL/DoS CVEs with CVSS 9.5 + 1 remote RCE CVE with cvss_score=None & severity=CRITICAL
        for idx in range(8):
            cid = f"CVE-2026-9920{idx}"
            rr = client.post(
                f"{P}/vulnerabilities",
                json={
                    "cve_id": cid,
                    "title": f"Local DoS filler {idx}",
                    "product_key": "caddy",
                    "affected_versions": "==2.9.9",
                    "cvss_score": 9.5,
                    "severity": "CRITICAL",
                    "attack_vector": "LOCAL",
                    "impact_types": ["dos"],
                },
            )
            assert rr.status_code == 201
            created_ids.append(cid)

        r_null_rce = client.post(
            f"{P}/vulnerabilities",
            json={
                "cve_id": "CVE-2026-99299",
                "title": "Remote RCE with unknown CVSS",
                "product_key": "caddy",
                "affected_versions": "==2.9.9",
                "cvss_score": None,
                "severity": "CRITICAL",
                "attack_vector": "NETWORK",
                "impact_types": ["rce"],
            },
        )
        assert r_null_rce.status_code == 201
        created_ids.append("CVE-2026-99299")

        m_many = _model(
            [
                _node(
                    "gw-many",
                    "caddy",
                    {"version": "2.9.9", "exposed_public": True, "tls_enabled": True, "auth_required": True},
                )
            ]
        )
        # H3: 9th CVE with cvss_score=None MUST NOT be truncated by cves[:8]
        atk_many = client.post(
            f"{P}/simulations/attack",
            json={"model": m_many, "entry_component_ids": ["gw-many"], "include_misconfigurations": False},
        ).json()
        assert atk_many["summary"]["compromised_count"] == 1
        assert "CVE-2026-99299" in atk_many["entry_points"][0]["via_cves"]

        # H7: threat_engine includes null-CVSS CRITICAL CVE with 'CVSS unknown' (never 'max CVSS 0.0')
        _p, _e, twin = create_twin(client, "NullCvssThreatEngine")
        m_only_null = _model(
            [
                _node("gw-null", "caddy", {"version": "2.9.9", "tls_enabled": True, "auth_required": True}),
                _node("pg-unkver", "postgresql", {"tls_enabled": True, "auth_required": True}),
            ]
        )
        # Delete the 8 filler CVEs first so gw-null only has the null-CVSS CRITICAL CVE!
        for idx in range(8):
            cid = f"CVE-2026-9920{idx}"
            client.delete(f"{P}/vulnerabilities/{cid}")
            created_ids.remove(cid)
        assert client.put(f"{P}/twins/{twin['id']}/model", json={"expected_revision": 0, **m_only_null}).status_code == 200
        a_res = client.post(f"{P}/twins/{twin['id']}/security/assessments", json={})
        assert a_res.status_code == 201, a_res.text
        findings = a_res.json()["findings"]
        gw_cve_f = next(
            (f for f in findings if f["rule_id"] == "RUL-CMP-CVE-ACTIVE" and f["target_component_id"] == "gw-null"),
            None,
        )
        assert gw_cve_f is not None
        assert gw_cve_f["status"] == "confirmed"
        assert "CVSS unknown" in gw_cve_f["title"]
        assert "0.0" not in gw_cve_f["title"]
        assert gw_cve_f["evaluated_inputs"]["max_cvss"] is None

        pg_ind_f = next(
            (f for f in findings if f["rule_id"] == "RUL-CMP-CVE-ACTIVE" and f["target_component_id"] == "pg-unkver"),
            None,
        )
        assert pg_ind_f is not None
        assert pg_ind_f["status"] == "needs_verification"

        # H1: Isolated internal DoS target NOT added to disrupted_ids; exposed pure-DoS target yields outage_hours > 0
        m_dos_iso = _model(
            [
                _node(
                    "nx-iso",
                    "nginx",
                    {
                        "version": "1.25.0",
                        "exposed_public": False,
                        "network_zone": "data_restricted",
                        "tls_enabled": True,
                        "auth_required": True,
                    },
                )
            ]
        )
        atk_iso = client.post(
            f"{P}/simulations/attack",
            json={
                "model": m_dos_iso,
                "entry_component_ids": ["nx-iso"],
                "selected_cve_ids": ["CVE-2023-44487"],
                "include_misconfigurations": False,
            },
        ).json()
        assert atk_iso["availability_impacts"] == []
        assert "nx-iso" not in atk_iso["graph_overlay"]["disrupted_ids"]

        m_dos_biz = _model(
            [
                _node("biz-1", "bp_ecommerce_sales", {"downtime_cost_per_hour_pln": 5000}),
                _node("nx-pub", "nginx", {"version": "1.25.0", "exposed_public": True, "mttr_hours": 3}),
            ],
            [_edge("e-biz", "biz-1", "nx-pub", "REQUIRES")],
        )
        r_dos_biz = client.post(
            f"{P}/simulations/attack",
            json={
                "model": m_dos_biz,
                "entry_component_ids": ["nx-pub"],
                "selected_cve_ids": ["CVE-2023-44487"],
                "include_misconfigurations": False,
            },
        )
        assert r_dos_biz.status_code == 200, r_dos_biz.text
        atk_dos_biz = r_dos_biz.json()
        assert atk_dos_biz["summary"]["compromised_count"] == 0
        assert atk_dos_biz["summary"]["effective_outage_hours"] == 3.0
        assert atk_dos_biz["financial_impact"]["downtime_loss_pln"] > 0
        assert "biz-1" in atk_dos_biz["graph_overlay"]["disrupted_ids"]
    finally:
        for cid in created_ids:
            client.delete(f"{P}/vulnerabilities/{cid}")


def test_migration_0015_sqlite_fk_upgrade_downgrade(tmp_path):
    """Review M6 regression: 0015 (formerly 0012b) downgrade -> upgrade works on SQLite even with FK=ON and vulnerability_instances."""
    import importlib.util
    from pathlib import Path

    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    import sqlalchemy as sa
    from sqlalchemy.orm import Session

    from app.persistence.models import Base, Project, ProjectComponentIdentity, Vulnerability, VulnerabilityInstance

    db_file = tmp_path / "mig_0015.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = sa.create_engine(db_url)

    @sa.event.listens_for(engine, "connect")
    def _set_fk_on(dbapi_conn, _conn_record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    with Session(engine) as sess:
        proj = Project(id="p1", name="P1", description="")
        sess.add(proj)
        sess.flush()
        sess.add(
            ProjectComponentIdentity(
                uid="c1",
                project_id="p1",
                canonical_key="k1",
                type_key="postgresql",
                name="DB",
            )
        )
        sess.add(
            Vulnerability(
                cve_id="CVE-2026-00012",
                sources=["MANUAL"],
                title="Null CVSS",
                description="",
                product_key="postgresql",
                vendor="",
                product_name="PG",
                affected_versions="<18",
                cvss_score=None,
                severity="UNKNOWN",
                attack_vector="NETWORK",
                exploit_maturity="poc_public",
                cisa_kev=False,
                ransomware_use=False,
                impact_types=[],
                remediation="",
                references=[],
            )
        )
        sess.flush()
        sess.add(
            VulnerabilityInstance(
                id="vi1",
                project_id="p1",
                component_uid="c1",
                cve_id="CVE-2026-00012",
                status="detected",
            )
        )
        sess.commit()

    backend_dir = Path(__file__).resolve().parents[1]
    mig_path = backend_dir / "migrations" / "versions" / "0015_sim_vuln_nullable_cvss.py"
    spec = importlib.util.spec_from_file_location("mig_0015", mig_path)
    assert spec and spec.loader
    mig_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig_mod)
    assert mig_mod.revision == "0015"
    assert mig_mod.down_revision == "0014"

    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mig_mod.downgrade()

    with engine.connect() as conn:
        val = conn.execute(
            sa.text("SELECT cvss_score FROM vulnerabilities WHERE cve_id = 'CVE-2026-00012'")
        ).scalar_one()
        assert val == 0.0
        fk_child = conn.execute(
            sa.text("SELECT id FROM vulnerability_instances WHERE cve_id = 'CVE-2026-00012'")
        ).scalar_one()
        assert fk_child == "vi1"

    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mig_mod.upgrade()

    with engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE vulnerabilities SET cvss_score = NULL WHERE cve_id = 'CVE-2026-00012'")
        )
        val_after = conn.execute(
            sa.text("SELECT cvss_score FROM vulnerabilities WHERE cve_id = 'CVE-2026-00012'")
        ).scalar_one()
        assert val_after is None

    # Error-path atomicity (INFRA-370): if batch_alter_table fails during downgrade, pre_sql UPDATE
    # is rolled back atomically and PRAGMA foreign_keys=ON is restored.
    orig_batch = mig_mod.op.batch_alter_table

    def _boom(*_args, **_kwargs):
        raise RuntimeError("simulated batch_alter_table failure")

    mig_mod.op.batch_alter_table = _boom
    try:
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with pytest.raises(RuntimeError, match="simulated batch_alter_table failure"):
                with ctx.begin_transaction():
                    with Operations.context(ctx):
                        mig_mod.downgrade()
            fk_state = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
            assert fk_state == 1
    finally:
        mig_mod.op.batch_alter_table = orig_batch

    with engine.connect() as conn:
        val_still_null = conn.execute(
            sa.text("SELECT cvss_score FROM vulnerabilities WHERE cve_id = 'CVE-2026-00012'")
        ).scalar_one()
        assert val_still_null is None
    engine.dispose()
