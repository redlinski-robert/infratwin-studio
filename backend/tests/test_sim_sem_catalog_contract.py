"""Tests for INFRA-97 (SIM-SEM-13,14,15): unified CatalogDefinitionEnvelope, 3VL unknown logic, validation governance, and 422 API validation."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.domain.semantics import (
    CatalogApplicability,
    CatalogOverrideError,
    CatalogRegistryGuard,
    ControlCatalogSpec,
    ControlPropertySignalsSchema,
    DefinitionCategory,
    DefinitionScope,
    DefinitionSource,
    DefinitionValidationStatus,
    ExperimentalLabEvidence,
    FailureModeCatalogSpec,
    LifecycleStatus,
    MisconfigurationCatalogSpec,
    ReferenceOracleEvidence,
    RuleEvaluationStatus,
    SchemaComplianceStatus,
    SimulationSupportStatus,
    ThreatCatalogSpec,
    TransitionRuleDescriptor,
    TriState,
    UnknownDataPolicy,
    ValidationStatusPromotionError,
    VulnerabilityCatalogSpec,
    decide_event_execution,
    evaluate_rule_transition,
    promote_validation_status,
    tri_and,
    tri_equals,
    tri_from_optional,
    tri_in,
    tri_not,
    tri_or,
    validate_catalog_definition,
)
from app.registry.security_loader import validate_security_catalog_yaml

pytestmark = [pytest.mark.contract, pytest.mark.security]


def _sample_envelopes_for_all_five_categories() -> list[dict]:
    return [
        {
            "id": "CVE-2026-1001",
            "name": "Example RCE in web server",
            "description": "Remote code execution via malformed request.",
            "category": DefinitionCategory.VULNERABILITY,
            "subcategory": "rce",
            "schema_version": "1.0.0",
            "definition_version": "1.0.0",
            "simulation_support": SimulationSupportStatus.DETECTION_ONLY,
            "source": DefinitionSource.BUILT_IN,
            "applicability": CatalogApplicability(product_keys=["nginx"]),
            "required_properties": ["version", "exposed_public"],
            "related_standards": {"cwe": ["CWE-78"]},
            "limitations": ["No formal exploit transition rule yet"],
            "spec": VulnerabilityCatalogSpec(
                cve_id="CVE-2026-1001",
                product_key="nginx",
                cvss_score=9.8,
                severity="CRITICAL",
                impact_types=["rce"],
            ),
        },
        {
            "id": "MIS-PG-TRUST-001",
            "name": "PostgreSQL trust authentication enabled",
            "description": "Allows passwordless authentication from adjacent network.",
            "category": DefinitionCategory.MISCONFIGURATION,
            "subcategory": "authentication",
            "simulation_support": SimulationSupportStatus.SIMULATION_SUPPORTED,
            "source": DefinitionSource.BUILT_IN,
            "transition_rules": [
                TransitionRuleDescriptor(
                    rule_id="TR-MIS-PG-TRUST",
                    trigger_event_type="auth.login_attempt",
                    preconditions=["network_reachable(src, target)"],
                    effects=["grant_access(target, 'read_write')"],
                )
            ],
            "reference_cases": ["REF-MIS-PG-01"],
            "spec": MisconfigurationCatalogSpec(
                code="MIS-PG-TRUST-001",
                product_key="postgresql",
                severity="CRITICAL",
                impact_types=["auth_bypass"],
            ),
        },
        {
            "id": "THR-SEM-001",
            "name": "Credential stuffing on exposed identity provider",
            "category": DefinitionCategory.THREAT,
            "subcategory": "spoofing",
            "simulation_support": SimulationSupportStatus.DETECTION_ONLY,
            "source": DefinitionSource.BUILT_IN,
            "spec": ThreatCatalogSpec(stride_category="S", default_likelihood=4, default_impact=5),
        },
        {
            "id": "CTL-SEM-WAF-001",
            "name": "Blocking edge WAF with OWASP CRS",
            "category": DefinitionCategory.CONTROL,
            "subcategory": "network_filtering",
            "simulation_support": SimulationSupportStatus.SIMULATION_SUPPORTED,
            "source": DefinitionSource.BUILT_IN,
            "effects": ["block_event_class('web_injection')"],
            "reference_cases": ["REF-CTL-WAF-01"],
            "spec": ControlCatalogSpec(
                control_class="preventive",
                layer="network",
                mitigates_threats=["THR-T-002"],
                property_signals=ControlPropertySignalsSchema(
                    component_bool_prop="waf_protected",
                    relation_functions=["owasp_waf_filter"],
                ),
            ),
        },
        {
            "id": "FAIL-DISK-FULL-001",
            "name": "Database storage exhaustion",
            "category": DefinitionCategory.FAILURE_MODE,
            "subcategory": "storage",
            "simulation_support": SimulationSupportStatus.SIMULATION_SUPPORTED,
            "source": DefinitionSource.BUILT_IN,
            "effects": ["set_capability('write', 'unavailable')", "set_dimension('data', 'read_only')"],
            "reference_cases": ["REF-FAIL-DISK-01"],
            "supported_model_types": ["deterministic_failure_propagation"],
            "spec": FailureModeCatalogSpec(
                failure_domain="data_storage",
                activation_conditions=["data_size_gb >= storage_gb"],
                affected_dimensions=["availability", "data"],
                affected_capabilities=["write", "transaction"],
            ),
        },
    ]


def test_all_five_catalog_definition_categories_validate_with_envelope():
    samples = _sample_envelopes_for_all_five_categories()
    assert len(samples) == 5

    categories_seen = set()
    for payload in samples:
        env = validate_catalog_definition(payload)
        categories_seen.add(env.category)
        assert env.schema_status == SchemaComplianceStatus.VALID
        assert env.validation_status == DefinitionValidationStatus.SCHEMA_VALIDATED
        assert env.lifecycle_status == LifecycleStatus.ACTIVE

    assert categories_seen == set(DefinitionCategory)

    # Category / spec kind mismatch is rejected
    bad = dict(samples[0])
    bad["category"] = DefinitionCategory.THREAT
    with pytest.raises(ValidationError):
        validate_catalog_definition(bad)

    # SIMULATION_SUPPORTED without transition_rules or effects is rejected
    no_effects = dict(samples[0])
    no_effects["simulation_support"] = SimulationSupportStatus.SIMULATION_SUPPORTED
    with pytest.raises(ValidationError):
        validate_catalog_definition(no_effects)


def test_pydantic_validation_caps_status_at_schema_validated_and_enforces_promotion_gates():
    payload = _sample_envelopes_for_all_five_categories()[1]

    # Attempting to claim REFERENCE_TESTED or EXPERIMENTALLY_VALIDATED via Pydantic fails
    for forbidden in (
        DefinitionValidationStatus.REFERENCE_TESTED,
        DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED,
    ):
        forged = dict(payload, validation_status=forbidden)
        with pytest.raises(ValidationStatusPromotionError):
            validate_catalog_definition(forged)

    env = validate_catalog_definition(payload)
    assert env.validation_status == DefinitionValidationStatus.SCHEMA_VALIDATED

    # Skipping directly from SCHEMA_VALIDATED to EXPERIMENTALLY_VALIDATED fails
    with pytest.raises(ValidationStatusPromotionError):
        promote_validation_status(
            env,
            DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED,
            experimental_evidence=ExperimentalLabEvidence(
                lab_protocol_id="LAB-PROTO-1",
                passed=True,
                topologies_verified=5,
                limitations_documented=True,
            ),
        )

    # Failed oracle evidence cannot promote to REFERENCE_TESTED
    with pytest.raises(ValidationStatusPromotionError):
        promote_validation_status(
            env,
            DefinitionValidationStatus.REFERENCE_TESTED,
            reference_evidence=ReferenceOracleEvidence(
                oracle_suite_id="ORACLE-MIS-1",
                passed=False,
                passed_case_count=0,
            ),
        )

    # DETECTION_ONLY definition cannot be promoted to REFERENCE_TESTED
    det_only = validate_catalog_definition(_sample_envelopes_for_all_five_categories()[0])
    with pytest.raises(ValidationStatusPromotionError):
        promote_validation_status(
            det_only,
            DefinitionValidationStatus.REFERENCE_TESTED,
            reference_evidence=ReferenceOracleEvidence(
                oracle_suite_id="ORACLE-VULN-1",
                passed=True,
                passed_case_count=1,
            ),
        )

    # Controlled valid progression: SCHEMA_VALIDATED -> REFERENCE_TESTED -> EXPERIMENTALLY_VALIDATED
    ref_tested = promote_validation_status(
        env,
        DefinitionValidationStatus.REFERENCE_TESTED,
        reference_evidence=ReferenceOracleEvidence(
            oracle_suite_id="ORACLE-MIS-1",
            passed=True,
            passed_case_count=3,
            reference_case_ids=["REF-MIS-PG-01"],
        ),
    )
    assert ref_tested.validation_status == DefinitionValidationStatus.REFERENCE_TESTED

    exp_validated = promote_validation_status(
        ref_tested,
        DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED,
        experimental_evidence=ExperimentalLabEvidence(
            lab_protocol_id="LAB-PG-01",
            passed=True,
            topologies_verified=5,
            limitations_documented=True,
        ),
    )
    assert exp_validated.validation_status == DefinitionValidationStatus.EXPERIMENTALLY_VALIDATED


def test_user_defined_scope_and_builtin_override_protection():
    guard = CatalogRegistryGuard()
    builtin_ctrl = validate_catalog_definition(_sample_envelopes_for_all_five_categories()[3])
    guard.register_builtin(builtin_ctrl)

    # User definition trying to overwrite built-in global ID is rejected
    override_attempt = dict(
        _sample_envelopes_for_all_five_categories()[3],
        source=DefinitionSource.USER_DEFINED,
        scope=DefinitionScope.PROJECT,
        project_id="proj-1",
    )
    with pytest.raises(CatalogOverrideError):
        guard.register_user_definition(override_attempt)

    # User definition claiming source=BUILT_IN is rejected
    forged_source = dict(
        _sample_envelopes_for_all_five_categories()[3],
        id="CTL-USER-001",
        source=DefinitionSource.BUILT_IN,
        scope=DefinitionScope.PROJECT,
        project_id="proj-1",
    )
    with pytest.raises(ValidationStatusPromotionError):
        guard.register_user_definition(forged_source)

    # Scope validation: project scope without project_id fails
    bad_scope = dict(
        _sample_envelopes_for_all_five_categories()[3],
        id="CTL-USER-002",
        source=DefinitionSource.USER_DEFINED,
        scope=DefinitionScope.PROJECT,
    )
    with pytest.raises(ValidationError):
        guard.register_user_definition(bad_scope)

    # Valid project-scoped user definition succeeds with USER_DEFINED + SCHEMA_VALIDATED
    valid_user = dict(
        _sample_envelopes_for_all_five_categories()[3],
        id="CTL-USER-003",
        source=DefinitionSource.USER_DEFINED,
        scope=DefinitionScope.PROJECT,
        project_id="proj-1",
    )
    registered = guard.register_user_definition(valid_user)
    assert registered.source == DefinitionSource.USER_DEFINED
    assert registered.validation_status == DefinitionValidationStatus.SCHEMA_VALIDATED
    assert guard.resolve(DefinitionCategory.CONTROL, "CTL-USER-003", project_id="proj-1") is not None
    assert guard.resolve(DefinitionCategory.CONTROL, "CTL-USER-003", project_id="proj-2") is None


def test_three_valued_logic_and_all_four_rule_evaluation_statuses():
    # Kleene 3VL truth table spot checks
    assert tri_from_optional(None) == TriState.UNKNOWN
    assert tri_not(TriState.UNKNOWN) == TriState.UNKNOWN
    assert tri_and(TriState.TRUE, TriState.UNKNOWN) == TriState.UNKNOWN
    assert tri_and(TriState.FALSE, TriState.UNKNOWN) == TriState.FALSE
    assert tri_or(TriState.TRUE, TriState.UNKNOWN) == TriState.TRUE
    assert tri_or(TriState.FALSE, TriState.UNKNOWN) == TriState.UNKNOWN
    assert tri_equals(None, True) == TriState.UNKNOWN
    assert tri_in(None, ["a", "b"]) == TriState.UNKNOWN

    # 1. NOT_APPLICABLE
    na = evaluate_rule_transition(applicable=False, precondition=TriState.TRUE)
    assert na.status == RuleEvaluationStatus.NOT_APPLICABLE
    assert na.can_execute_event is False

    # 2. REACHABLE
    reachable = evaluate_rule_transition(
        applicable=True,
        precondition=TriState.TRUE,
        blocked_by_control=TriState.FALSE,
    )
    assert reachable.status == RuleEvaluationStatus.REACHABLE
    assert reachable.can_execute_event is True

    # 3. BLOCKED (by control or false precondition)
    blocked_ctrl = evaluate_rule_transition(
        applicable=True,
        precondition=TriState.TRUE,
        blocked_by_control=TriState.TRUE,
    )
    assert blocked_ctrl.status == RuleEvaluationStatus.BLOCKED
    assert blocked_ctrl.can_execute_event is False

    blocked_pre = evaluate_rule_transition(
        applicable=True,
        precondition=TriState.FALSE,
        blocked_by_control=TriState.FALSE,
    )
    assert blocked_pre.status == RuleEvaluationStatus.BLOCKED
    assert blocked_pre.can_execute_event is False

    # 4. INDETERMINATE under default conservative policy
    indet = evaluate_rule_transition(
        applicable=True,
        precondition=TriState.UNKNOWN,
        blocked_by_control=TriState.FALSE,
        missing_inputs=("exposed_public",),
    )
    assert indet.status == RuleEvaluationStatus.INDETERMINATE
    assert indet.can_execute_event is False
    assert indet.missing_inputs == ("exposed_public",)

    # Policy variants preserve transparency via assumption_applied and missing_inputs
    pessimistic = evaluate_rule_transition(
        applicable=True,
        precondition=TriState.UNKNOWN,
        policy=UnknownDataPolicy.PESSIMISTIC_ASSUME_EXPOSED,
        missing_inputs=("waf_protected",),
    )
    assert pessimistic.status == RuleEvaluationStatus.REACHABLE
    assert pessimistic.assumption_applied is True
    assert pessimistic.missing_inputs == ("waf_protected",)

    optimistic = evaluate_rule_transition(
        applicable=True,
        precondition=TriState.UNKNOWN,
        policy=UnknownDataPolicy.OPTIMISTIC_ASSUME_SAFE,
        missing_inputs=("waf_protected",),
    )
    assert optimistic.status == RuleEvaluationStatus.BLOCKED
    assert optimistic.assumption_applied is True

    # Explicit separation of reachability evaluation from event execution
    no_event = decide_event_execution(reachable, event_present=False, simulation_supported=True)
    assert no_event.should_execute is False
    assert no_event.evaluation_status == RuleEvaluationStatus.REACHABLE

    det_only_exec = decide_event_execution(reachable, event_present=True, simulation_supported=False)
    assert det_only_exec.should_execute is False

    valid_exec = decide_event_execution(reachable, event_present=True, simulation_supported=True)
    assert valid_exec.should_execute is True


def test_builtin_security_catalog_yaml_conforms_to_strict_schemas():
    errors = validate_security_catalog_yaml()
    assert errors == [], f"Built-in YAML security catalog schema violations: {errors}"


def test_api_catalog_rejects_invalid_property_signals_and_trigger_conditions_with_422(client):
    # Invalid property_signals unknown key -> 422
    res_bad_sig_key = client.post(
        "/api/v1/security/catalog/controls",
        json={
            "id": "CTL-BAD-SIG-1",
            "title": "Control with unknown signal key",
            "property_signals": {"bogus_key": True},
        },
    )
    assert res_bad_sig_key.status_code == 422

    # Invalid property_signals nested structure -> 422
    res_bad_sig_type = client.post(
        "/api/v1/security/catalog/controls",
        json={
            "id": "CTL-BAD-SIG-2",
            "title": "Control with malformed min prop",
            "property_signals": {"component_min_prop": "not_an_object"},
        },
    )
    assert res_bad_sig_type.status_code == 422

    # Invalid trigger_conditions unknown kind -> 422
    res_bad_kind = client.post(
        "/api/v1/security/catalog/rules",
        json={
            "id": "RUL-BAD-COND-1",
            "threat_id": "THR-T-001",
            "title": "Rule with unknown condition kind",
            "trigger_conditions": {"kind": "nonexistent_evaluator"},
        },
    )
    assert res_bad_kind.status_code == 422

    # Invalid trigger_conditions property_check missing field -> 422
    res_missing_field = client.post(
        "/api/v1/security/catalog/rules",
        json={
            "id": "RUL-BAD-COND-2",
            "threat_id": "THR-T-001",
            "title": "Rule missing required field",
            "trigger_conditions": {"kind": "property_check", "unsafe_equals": False},
        },
    )
    assert res_missing_field.status_code == 422

    # Invalid trigger_conditions numeric_lt missing threshold -> 422
    res_missing_thresh = client.post(
        "/api/v1/security/catalog/rules",
        json={
            "id": "RUL-BAD-COND-3",
            "threat_id": "THR-T-001",
            "title": "Rule missing threshold",
            "trigger_conditions": {"kind": "numeric_lt", "field": "replica_count"},
        },
    )
    assert res_missing_thresh.status_code == 422

    # Forged validation_status=REFERENCE_TESTED -> 422
    res_forged_status = client.post(
        "/api/v1/security/catalog/controls",
        json={
            "id": "CTL-FORGED-1",
            "title": "Control forging reference tested status",
            "validation_status": "REFERENCE_TESTED",
        },
    )
    assert res_forged_status.status_code == 422

    # Invalid scope=project without project_id -> 422
    res_bad_scope = client.post(
        "/api/v1/security/catalog/threats",
        json={
            "id": "THR-BAD-SCOPE-1",
            "stride_category": "S",
            "title": "Threat missing project_id",
            "scope": "project",
        },
    )
    assert res_bad_scope.status_code == 422

    # Built-in global override attempt -> 409
    res_override = client.post(
        "/api/v1/security/catalog/controls",
        json={
            "id": "CTL-WAF-EDGE",
            "title": "Attempt to overwrite built-in WAF",
        },
    )
    assert res_override.status_code == 409
    assert "built-in" in res_override.json()["detail"].lower()

    # Valid custom control + rule succeed with governance metadata
    res_ok_ctrl = client.post(
        "/api/v1/security/catalog/controls",
        json={
            "id": "CTL-SEM-CUSTOM-1",
            "title": "Custom mTLS control",
            "property_signals": {
                "relation_functions": ["mtls_enforcer"],
                "component_bool_prop": "tls_enabled",
            },
        },
    )
    assert res_ok_ctrl.status_code == 201
    ctrl_body = res_ok_ctrl.json()
    assert ctrl_body["source"] == "USER_DEFINED"
    assert ctrl_body["validation_status"] == "SCHEMA_VALIDATED"
    assert ctrl_body["schema_status"] == "VALID"

    res_ok_rule = client.post(
        "/api/v1/security/catalog/rules",
        json={
            "id": "RUL-SEM-CUSTOM-1",
            "threat_id": "THR-T-001",
            "title": "Custom TLS property check rule",
            "target_selector": {"categories": ["Application"]},
            "required_inputs": [{"field": "tls_enabled", "label": "TLS enabled"}],
            "trigger_conditions": {
                "kind": "property_check",
                "field": "tls_enabled",
                "unsafe_equals": False,
                "missing_status": "needs_verification",
                "safe_status": "mitigated",
            },
        },
    )
    assert res_ok_rule.status_code == 201
    rule_body = res_ok_rule.json()
    assert rule_body["source"] == "USER_DEFINED"
    assert rule_body["validation_status"] == "SCHEMA_VALIDATED"

    # OpenAPI contract check
    openapi = client.get("/openapi.json").json()
    schemas = openapi["components"]["schemas"]
    assert "ControlDefinitionCreate" in schemas
    assert "ThreatRuleCreate" in schemas
    assert "ThreatDefinitionCreate" in schemas
    ctrl_props = schemas["ControlDefinitionCreate"]["properties"]
    assert "validation_status" in ctrl_props
    assert "source" in ctrl_props
    assert "scope" in ctrl_props
    assert "422" in openapi["paths"]["/api/v1/security/catalog/controls"]["post"]["responses"]
    assert "422" in openapi["paths"]["/api/v1/security/catalog/rules"]["post"]["responses"]
