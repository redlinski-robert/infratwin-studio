"""Tests for INFRA-94 (SIM-SEM-05,06,16): canonical semantic domain model, ADR-006, 7-attribute observations, and project isolation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.domain.semantics import (
    CANONICAL_DOMAIN_GLOSSARY,
    BaselineComponentState,
    CatalogDefinitionRef,
    DefinitionCategory,
    FreshnessStatus,
    MisconfigurationInstanceRecord,
    MisconfigurationInstanceStatus,
    ObservationEvidence,
    ObservationFreshness,
    ObservationKind,
    ObservationRecord,
    ObservationScope,
    ObservationScopeKind,
    ObservationUncertainty,
    OperationalAvailabilityState,
    ProjectIsolationError,
    ProjectSemanticWorkspace,
    SecurityPostureState,
    SimulationEventRecord,
    TransitionRuleDescriptor,
    UncertaintyLevel,
    VerificationStatus,
    VulnerabilityInstanceRecord,
    VulnerabilityInstanceStatus,
    list_project_misconfiguration_instances,
    list_project_observations,
    list_project_vulnerability_instances,
    persist_observation,
    upsert_misconfiguration_instance,
    upsert_vulnerability_instance,
)
from app.persistence.db import SessionLocal
from app.persistence.models import (
    Component,
    Misconfiguration,
    Project,
    ProjectComponentIdentity,
    Snapshot,
    Twin,
    Vulnerability,
)

pytestmark = [pytest.mark.contract, pytest.mark.security]


def test_adr_006_published_and_covers_canonical_glossary():
    repo_root = Path(__file__).resolve().parents[2]
    adr_path = repo_root / "docs" / "ADR-006-simulation-semantics-domain-model.md"
    arch_path = repo_root / "docs" / "ARCHITECTURE.md"
    data_model_path = repo_root / "docs" / "DATA_MODEL.md"

    assert adr_path.exists(), "ADR-006 document must exist in docs/"
    adr_text = adr_path.read_text(encoding="utf-8")
    arch_text = arch_path.read_text(encoding="utf-8")
    dm_text = data_model_path.read_text(encoding="utf-8")

    assert "ADR-006" in arch_text
    assert "infrastructure_observations" in dm_text
    assert "vulnerability_instances" in dm_text
    assert "misconfiguration_instances" in dm_text

    for term in CANONICAL_DOMAIN_GLOSSARY:
        assert f"`{term}`" in adr_text, f"Canonical glossary term missing from ADR-006: {term}"


def test_observation_requires_all_seven_attributes_and_validates_constraints():
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    obs = ObservationRecord(
        project_id="proj-1",
        observation_kind=ObservationKind.VULNERABILITY_DETECTION,
        subject_definition=CatalogDefinitionRef(
            category=DefinitionCategory.VULNERABILITY,
            definition_id="CVE-2025-1234",
            definition_version="1.0.0",
            schema_version="1.0.0",
        ),
        source="trivy_scan",
        observed_at=now,
        scope=ObservationScope(
            scope_kind=ObservationScopeKind.COMPONENT,
            component_uid="uid-web-1",
            local_component_id="web-1",
            model_revision=3,
        ),
        evidence=ObservationEvidence(
            evidence_type="scanner_report",
            summary="Detected OpenSSL 3.0.1 in container layer",
            reference="scan://build-42",
            checksum_sha256="a" * 64,
        ),
        freshness=ObservationFreshness(ttl_seconds=3600, status=FreshnessStatus.FRESH),
        verification_status=VerificationStatus.CORROBORATED,
        uncertainty=ObservationUncertainty(
            level=UncertaintyLevel.HIGH,
            confidence=0.9,
            notes="Verified package metadata without runtime exploit probe",
        ),
    )

    assert obs.source == "trivy_scan"
    assert obs.observed_at == now
    assert obs.scope.component_uid == "uid-web-1"
    assert obs.evidence.evidence_type == "scanner_report"
    assert obs.freshness.evaluate_at(now, now + timedelta(minutes=10)) == FreshnessStatus.FRESH
    assert obs.freshness.evaluate_at(now, now + timedelta(minutes=50)) == FreshnessStatus.STALE
    assert obs.freshness.evaluate_at(now, now + timedelta(minutes=65)) == FreshnessStatus.EXPIRED
    assert obs.verification_status == VerificationStatus.CORROBORATED
    assert obs.uncertainty.confidence == 0.9

    # Naive timestamp rejected
    with pytest.raises(ValidationError):
        ObservationRecord(
            project_id="proj-1",
            observation_kind=ObservationKind.PROPERTY_MEASUREMENT,
            source="manual",
            observed_at=datetime(2026, 12, 1, 10, 0),
            scope=ObservationScope(scope_kind=ObservationScopeKind.PROJECT),
            evidence=ObservationEvidence(summary="naive"),
        )

    # Component scope without target rejected
    with pytest.raises(ValidationError):
        ObservationScope(scope_kind=ObservationScopeKind.COMPONENT)

    # NaN confidence rejected
    with pytest.raises(ValidationError):
        ObservationUncertainty(level=UncertaintyLevel.LOW, confidence=float("nan"))


def test_detection_never_mutates_component_state_in_workspace():
    comp_uid = "uid-db-primary"
    workspace = ProjectSemanticWorkspace(
        project_id="proj-alpha",
        component_states={
            comp_uid: BaselineComponentState(
                component_uid=comp_uid,
                availability=OperationalAvailabilityState.OPERATIONAL,
                security=SecurityPostureState.TRUSTED,
            )
        },
    )

    vuln_obs = ObservationRecord(
        project_id="proj-alpha",
        observation_kind=ObservationKind.VULNERABILITY_DETECTION,
        source="nvd_matcher",
        scope=ObservationScope(scope_kind=ObservationScopeKind.COMPONENT, component_uid=comp_uid),
        evidence=ObservationEvidence(evidence_type="scanner_report", summary="CVE matched on version 16.1"),
        verification_status=VerificationStatus.DECLARED,
        uncertainty=ObservationUncertainty(level=UncertaintyLevel.MEDIUM, confidence=0.7),
    )
    vuln_inst = VulnerabilityInstanceRecord(
        project_id="proj-alpha",
        component_uid=comp_uid,
        cve_id="CVE-2024-9999",
        status=VulnerabilityInstanceStatus.CONFIRMED,
    )
    workspace.register_vulnerability_detection(vuln_inst, observation=vuln_obs)

    misconfig_inst = MisconfigurationInstanceRecord(
        project_id="proj-alpha",
        component_uid=comp_uid,
        misconfiguration_code="PG_TRUST_AUTH",
        status=MisconfigurationInstanceStatus.CONFIRMED,
    )
    workspace.register_misconfiguration_detection(misconfig_inst)

    # Hard semantic invariant (SIM-SEM-06): detection creates instances/observations, never flips state
    state_after = workspace.component_states[comp_uid]
    assert state_after.availability == OperationalAvailabilityState.OPERATIONAL
    assert state_after.security == SecurityPostureState.TRUSTED
    assert len(workspace.vulnerability_instances) == 1
    assert len(workspace.misconfiguration_instances) == 1
    assert len(workspace.observations) == 1

    # VEX not_affected requires explicit justification
    with pytest.raises(ValidationError):
        VulnerabilityInstanceRecord(
            project_id="proj-alpha",
            component_uid=comp_uid,
            cve_id="CVE-2024-8888",
            status=VulnerabilityInstanceStatus.NOT_AFFECTED,
        )

    # SimulationEvent & TransitionRule contracts are separate from detections
    evt = SimulationEventRecord(
        event_type="vulnerability.exploit_attempt",
        timestamp_sim_ms=150,
        target_component_uid=comp_uid,
        trigger_instance_id=vuln_inst.id,
    )
    rule = TransitionRuleDescriptor(
        rule_id="TR-VULN-RCE-001",
        trigger_event_type="vulnerability.exploit_attempt",
        preconditions=["reachable(attacker, target)", "not blocked_by_control(target)"],
        effects=["set(target.security, 'compromised')"],
    )
    assert evt.trigger_instance_id == vuln_inst.id
    assert rule.deterministic is True


def test_persistence_enforces_project_isolation_and_preserves_component_state(client):
    with SessionLocal() as db:
        proj_a = Project(name="SemProjectA")
        proj_b = Project(name="SemProjectB")
        db.add_all([proj_a, proj_b])
        db.flush()

        twin_a1 = Twin(project_id=proj_a.id, name="MainA")
        twin_a2 = Twin(project_id=proj_a.id, name="DRA")
        twin_b = Twin(project_id=proj_b.id, name="MainB")
        db.add_all([twin_a1, twin_a2, twin_b])
        db.flush()

        ident_a = ProjectComponentIdentity(
            project_id=proj_a.id,
            canonical_key="pg-core",
            type_key="postgresql",
            name="PG Core",
            is_shared=True,
        )
        ident_b = ProjectComponentIdentity(
            project_id=proj_b.id,
            canonical_key="pg-b",
            type_key="postgresql",
            name="PG B",
            is_shared=False,
        )
        db.add_all([ident_a, ident_b])
        db.flush()

        comp_a = Component(
            twin_id=twin_a1.id,
            id="pg-core",
            component_uid=ident_a.uid,
            name="PG Core",
            type_key="postgresql",
            type_version=1,
            properties={"tls_enabled": True, "auth_required": True},
            layout={"x": 0, "y": 0},
        )
        db.add(comp_a)
        snap_b = Snapshot(twin_id=twin_b.id, name="SnapB", revision=1, model={"schema_version": "0.1"})
        db.add(snap_b)

        vuln = Vulnerability(
            cve_id="CVE-2026-0001",
            title="Test PostgreSQL CVE",
            product_key="postgresql",
            cvss_score=8.8,
            severity="HIGH",
        )
        misconfig = Misconfiguration(
            code="TEST_PG_UNSAFE_AUTH",
            product_key="postgresql",
            title="Unsafe pg_hba auth",
            severity="HIGH",
        )
        db.merge(vuln)
        db.merge(misconfig)
        db.flush()

        # Persist valid observation in project A with all 7 attributes
        obs_a = persist_observation(
            db,
            ObservationRecord(
                project_id=proj_a.id,
                observation_kind=ObservationKind.VULNERABILITY_DETECTION,
                subject_definition=CatalogDefinitionRef(
                    category=DefinitionCategory.VULNERABILITY,
                    definition_id="CVE-2026-0001",
                ),
                source="config_audit",
                scope=ObservationScope(
                    scope_kind=ObservationScopeKind.COMPONENT,
                    twin_id=twin_a1.id,
                    component_uid=ident_a.uid,
                    local_component_id="pg-core",
                    model_revision=1,
                ),
                evidence=ObservationEvidence(
                    evidence_type="config_extract",
                    summary="PostgreSQL 16.1 detected",
                ),
                freshness=ObservationFreshness(ttl_seconds=86400, status=FreshnessStatus.FRESH),
                verification_status=VerificationStatus.VERIFIED,
                uncertainty=ObservationUncertainty(level=UncertaintyLevel.CERTAIN, confidence=1.0),
            ),
        )
        assert obs_a.project_id == proj_a.id
        assert obs_a.source == "config_audit"
        assert obs_a.verification_status == "verified"
        assert obs_a.uncertainty_level == "certain"

        # Persist vulnerability and misconfiguration instances referencing shared component_uid
        v_row = upsert_vulnerability_instance(
            db,
            VulnerabilityInstanceRecord(
                project_id=proj_a.id,
                component_uid=ident_a.uid,
                twin_id=twin_a1.id,
                local_component_id="pg-core",
                cve_id="CVE-2026-0001",
                status=VulnerabilityInstanceStatus.DETECTED,
                source_observation_id=obs_a.id,
            ),
        )
        # Idempotent upsert updates the same project-level shared instance
        v_row_2 = upsert_vulnerability_instance(
            db,
            VulnerabilityInstanceRecord(
                project_id=proj_a.id,
                component_uid=ident_a.uid,
                twin_id=twin_a2.id,
                local_component_id="pg-core",
                cve_id="CVE-2026-0001",
                status=VulnerabilityInstanceStatus.NOT_AFFECTED,
                vex_justification="inline_mitigations_already_exist",
                source_observation_id=obs_a.id,
            ),
        )
        assert v_row_2.id == v_row.id
        assert v_row_2.status == "not_affected"

        m_row = upsert_misconfiguration_instance(
            db,
            MisconfigurationInstanceRecord(
                project_id=proj_a.id,
                component_uid=ident_a.uid,
                twin_id=twin_a1.id,
                misconfiguration_code="TEST_PG_UNSAFE_AUTH",
                status=MisconfigurationInstanceStatus.DETECTED,
                source_observation_id=obs_a.id,
            ),
        )
        assert m_row.status == "detected"

        # Component properties/state remain untouched after detections
        comp_after = db.get(Component, (twin_a1.id, "pg-core"))
        assert comp_after is not None
        assert comp_after.properties == {"tls_enabled": True, "auth_required": True}

        # Hard project_id isolation: cross-project references must be rejected
        with pytest.raises(ProjectIsolationError):
            persist_observation(
                db,
                ObservationRecord(
                    project_id=proj_a.id,
                    observation_kind=ObservationKind.TOPOLOGY_FACT,
                    source="audit",
                    scope=ObservationScope(
                        scope_kind=ObservationScopeKind.COMPONENT,
                        component_uid=ident_b.uid,
                    ),
                    evidence=ObservationEvidence(summary="cross-project component_uid"),
                ),
            )

        with pytest.raises(ProjectIsolationError):
            persist_observation(
                db,
                ObservationRecord(
                    project_id=proj_a.id,
                    observation_kind=ObservationKind.TOPOLOGY_FACT,
                    source="audit",
                    scope=ObservationScope(
                        scope_kind=ObservationScopeKind.PROJECT,
                        snapshot_id=snap_b.id,
                    ),
                    evidence=ObservationEvidence(summary="cross-project snapshot"),
                ),
            )

        with pytest.raises(ProjectIsolationError):
            upsert_vulnerability_instance(
                db,
                VulnerabilityInstanceRecord(
                    project_id=proj_b.id,
                    component_uid=ident_b.uid,
                    cve_id="CVE-2026-0001",
                    source_observation_id=obs_a.id,
                ),
            )

        with pytest.raises(ProjectIsolationError):
            upsert_misconfiguration_instance(
                db,
                MisconfigurationInstanceRecord(
                    project_id=proj_b.id,
                    component_uid=ident_a.uid,
                    misconfiguration_code="TEST_PG_UNSAFE_AUTH",
                ),
            )

        db.commit()

        assert len(list_project_observations(db, proj_a.id)) == 1
        assert len(list_project_observations(db, proj_b.id)) == 0
        assert len(list_project_vulnerability_instances(db, proj_a.id)) == 1
        assert len(list_project_vulnerability_instances(db, proj_b.id)) == 0
        assert len(list_project_misconfiguration_instances(db, proj_a.id)) == 1
        assert len(list_project_misconfiguration_instances(db, proj_b.id)) == 0
