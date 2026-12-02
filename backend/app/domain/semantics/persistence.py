"""Project-isolated PostgreSQL persistence helpers for semantic Observations and problem Instances (INFRA-94)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.semantics.domain_model import (
    MisconfigurationInstanceRecord,
    ObservationRecord,
    ProjectIsolationError,
    VulnerabilityInstanceRecord,
)
from app.persistence.models import (
    Misconfiguration,
    Project,
    ProjectComponentIdentity,
    Snapshot,
    Twin,
    Vulnerability,
    utcnow,
)
from app.persistence.semantic_models import (
    InfrastructureObservation,
    MisconfigurationInstance,
    VulnerabilityInstance,
)


def _assert_project_exists(db: Session, project_id: str) -> None:
    if db.get(Project, project_id) is None:
        raise ProjectIsolationError("Referenced project_id does not exist.")


def _assert_component_in_project(db: Session, project_id: str, component_uid: str) -> ProjectComponentIdentity:
    ident = db.get(ProjectComponentIdentity, component_uid)
    if ident is None or ident.project_id != project_id:
        raise ProjectIsolationError(
            "Component identity does not belong to the authorized project."
        )
    return ident


def _assert_twin_in_project(db: Session, project_id: str, twin_id: str | None) -> None:
    if twin_id is None:
        return
    twin = db.get(Twin, twin_id)
    if twin is None or twin.project_id != project_id:
        raise ProjectIsolationError("Twin does not belong to the authorized project.")


def _assert_snapshot_in_project(db: Session, project_id: str, snapshot_id: str | None) -> None:
    if snapshot_id is None:
        return
    snap = db.get(Snapshot, snapshot_id)
    if snap is None:
        raise ProjectIsolationError("Snapshot does not belong to the authorized project.")
    twin = db.get(Twin, snap.twin_id)
    if twin is None or twin.project_id != project_id:
        raise ProjectIsolationError("Snapshot does not belong to the authorized project.")


def _assert_observation_in_project(db: Session, project_id: str, observation_id: str | None) -> None:
    if observation_id is None:
        return
    obs = db.get(InfrastructureObservation, observation_id)
    if obs is None or obs.project_id != project_id:
        raise ProjectIsolationError("Observation does not belong to the authorized project.")


def persist_observation(db: Session, record: ObservationRecord) -> InfrastructureObservation:
    """Persist a validated ObservationRecord enforcing hard project_id isolation."""
    _assert_project_exists(db, record.project_id)
    _assert_twin_in_project(db, record.project_id, record.scope.twin_id)
    if record.scope.component_uid is not None:
        _assert_component_in_project(db, record.project_id, record.scope.component_uid)
    _assert_snapshot_in_project(db, record.project_id, record.scope.snapshot_id)

    row = InfrastructureObservation(
        id=record.id,
        project_id=record.project_id,
        twin_id=record.scope.twin_id,
        component_uid=record.scope.component_uid,
        local_component_id=record.scope.local_component_id,
        model_revision=record.scope.model_revision,
        snapshot_id=record.scope.snapshot_id,
        observation_kind=record.observation_kind.value,
        subject_definition_id=(
            record.subject_definition.definition_id if record.subject_definition else None
        ),
        source=record.source,
        observed_at=record.observed_at,
        scope_json=record.scope.model_dump(mode="json"),
        evidence_json=record.evidence.model_dump(mode="json"),
        freshness_ttl_seconds=record.freshness.ttl_seconds,
        freshness_expires_at=record.freshness.expires_at,
        freshness_status=record.freshness.status.value,
        verification_status=record.verification_status.value,
        uncertainty_level=record.uncertainty.level.value,
        uncertainty_confidence=record.uncertainty.confidence,
        uncertainty_notes=record.uncertainty.notes,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def upsert_vulnerability_instance(
    db: Session,
    record: VulnerabilityInstanceRecord,
) -> VulnerabilityInstance:
    """Persist or update a VulnerabilityInstance without modifying any component operational or security state."""
    _assert_project_exists(db, record.project_id)
    _assert_component_in_project(db, record.project_id, record.component_uid)
    _assert_twin_in_project(db, record.project_id, record.twin_id)
    _assert_observation_in_project(db, record.project_id, record.source_observation_id)

    if db.get(Vulnerability, record.cve_id) is None:
        raise ValueError(f"Unknown vulnerability definition: {record.cve_id}")

    existing = db.scalar(
        select(VulnerabilityInstance).where(
            VulnerabilityInstance.project_id == record.project_id,
            VulnerabilityInstance.component_uid == record.component_uid,
            VulnerabilityInstance.cve_id == record.cve_id,
        )
    )
    now = utcnow()
    if existing is None:
        row = VulnerabilityInstance(
            id=record.id,
            project_id=record.project_id,
            component_uid=record.component_uid,
            twin_id=record.twin_id,
            local_component_id=record.local_component_id,
            cve_id=record.cve_id,
            status=record.status.value,
            vex_justification=record.vex_justification,
            source_observation_id=record.source_observation_id,
            evidence_ref=record.evidence_ref,
            notes=record.notes,
            detected_at=record.detected_at,
            resolved_at=record.resolved_at,
            updated_at=now,
        )
        db.add(row)
    else:
        existing.twin_id = record.twin_id
        existing.local_component_id = record.local_component_id
        existing.status = record.status.value
        existing.vex_justification = record.vex_justification
        existing.source_observation_id = record.source_observation_id
        existing.evidence_ref = record.evidence_ref
        existing.notes = record.notes
        existing.resolved_at = record.resolved_at
        existing.updated_at = now
        row = existing
    db.flush()
    return row


def upsert_misconfiguration_instance(
    db: Session,
    record: MisconfigurationInstanceRecord,
) -> MisconfigurationInstance:
    """Persist or update a MisconfigurationInstance without modifying component operational or security state."""
    _assert_project_exists(db, record.project_id)
    _assert_component_in_project(db, record.project_id, record.component_uid)
    _assert_twin_in_project(db, record.project_id, record.twin_id)
    _assert_observation_in_project(db, record.project_id, record.source_observation_id)

    if db.get(Misconfiguration, record.misconfiguration_code) is None:
        raise ValueError(f"Unknown misconfiguration definition: {record.misconfiguration_code}")

    existing = db.scalar(
        select(MisconfigurationInstance).where(
            MisconfigurationInstance.project_id == record.project_id,
            MisconfigurationInstance.component_uid == record.component_uid,
            MisconfigurationInstance.misconfiguration_code == record.misconfiguration_code,
        )
    )
    now = utcnow()
    if existing is None:
        row = MisconfigurationInstance(
            id=record.id,
            project_id=record.project_id,
            component_uid=record.component_uid,
            twin_id=record.twin_id,
            local_component_id=record.local_component_id,
            misconfiguration_code=record.misconfiguration_code,
            status=record.status.value,
            source_observation_id=record.source_observation_id,
            evidence_ref=record.evidence_ref,
            notes=record.notes,
            detected_at=record.detected_at,
            resolved_at=record.resolved_at,
            updated_at=now,
        )
        db.add(row)
    else:
        existing.twin_id = record.twin_id
        existing.local_component_id = record.local_component_id
        existing.status = record.status.value
        existing.source_observation_id = record.source_observation_id
        existing.evidence_ref = record.evidence_ref
        existing.notes = record.notes
        existing.resolved_at = record.resolved_at
        existing.updated_at = now
        row = existing
    db.flush()
    return row


def list_project_observations(
    db: Session,
    project_id: str,
    *,
    component_uid: str | None = None,
    observation_kind: str | None = None,
) -> list[InfrastructureObservation]:
    stmt = select(InfrastructureObservation).where(InfrastructureObservation.project_id == project_id)
    if component_uid is not None:
        stmt = stmt.where(InfrastructureObservation.component_uid == component_uid)
    if observation_kind is not None:
        stmt = stmt.where(InfrastructureObservation.observation_kind == observation_kind)
    stmt = stmt.order_by(InfrastructureObservation.observed_at.desc(), InfrastructureObservation.id)
    return list(db.scalars(stmt))


def list_project_vulnerability_instances(
    db: Session,
    project_id: str,
    *,
    component_uid: str | None = None,
) -> list[VulnerabilityInstance]:
    stmt = select(VulnerabilityInstance).where(VulnerabilityInstance.project_id == project_id)
    if component_uid is not None:
        stmt = stmt.where(VulnerabilityInstance.component_uid == component_uid)
    stmt = stmt.order_by(VulnerabilityInstance.detected_at.desc(), VulnerabilityInstance.cve_id)
    return list(db.scalars(stmt))


def list_project_misconfiguration_instances(
    db: Session,
    project_id: str,
    *,
    component_uid: str | None = None,
) -> list[MisconfigurationInstance]:
    stmt = select(MisconfigurationInstance).where(MisconfigurationInstance.project_id == project_id)
    if component_uid is not None:
        stmt = stmt.where(MisconfigurationInstance.component_uid == component_uid)
    stmt = stmt.order_by(
        MisconfigurationInstance.detected_at.desc(),
        MisconfigurationInstance.misconfiguration_code,
    )
    return list(db.scalars(stmt))
