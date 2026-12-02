"""SQLAlchemy ORM models for semantic instances and project-scoped observations (INFRA-94 / SIM-SEM-05,06)."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.persistence.db import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def uid() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class InfrastructureObservation(Base):
    """Project-scoped observation storing all 7 mandatory semantic attributes.

    Separated from component operational/security state and from catalog definitions.
    """

    __tablename__ = "infrastructure_observations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str | None] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="SET NULL"), nullable=True, index=True
    )
    component_uid: Mapped[str | None] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), nullable=True, index=True
    )
    local_component_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    model_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snapshot_id: Mapped[str | None] = mapped_column(
        ForeignKey("snapshots.id", ondelete="SET NULL"), nullable=True, index=True
    )
    observation_kind: Mapped[str] = mapped_column(String(40), index=True)
    subject_definition_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)

    # 7 required semantic observation attributes
    source: Mapped[str] = mapped_column(String(120), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    scope_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    evidence_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    freshness_ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    freshness_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    freshness_status: Mapped[str] = mapped_column(String(20), default="fresh", index=True)
    verification_status: Mapped[str] = mapped_column(String(24), default="unverified", index=True)
    uncertainty_level: Mapped[str] = mapped_column(String(20), default="unknown")
    uncertainty_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    uncertainty_notes: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        Index("ix_infra_obs_project_comp_time", "project_id", "component_uid", "observed_at"),
        Index("ix_infra_obs_project_kind_verif", "project_id", "observation_kind", "verification_status"),
    )


class VulnerabilityInstance(Base):
    """Persistent vulnerability occurrence bound to (project_id, component_uid, cve_id)."""

    __tablename__ = "vulnerability_instances"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    component_uid: Mapped[str] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str | None] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="SET NULL"), nullable=True, index=True
    )
    local_component_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    cve_id: Mapped[str] = mapped_column(
        ForeignKey("vulnerabilities.cve_id", ondelete="RESTRICT"), index=True
    )
    status: Mapped[str] = mapped_column(String(30), default="detected", index=True)
    vex_justification: Mapped[str | None] = mapped_column(String(60), nullable=True)
    source_observation_id: Mapped[str | None] = mapped_column(
        ForeignKey("infrastructure_observations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    evidence_ref: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    __table_args__ = (
        UniqueConstraint("project_id", "component_uid", "cve_id", name="uq_vuln_instances_proj_comp_cve"),
        Index("ix_vuln_instances_project_status", "project_id", "status"),
    )


class MisconfigurationInstance(Base):
    """Persistent misconfiguration occurrence bound to (project_id, component_uid, misconfiguration_code)."""

    __tablename__ = "misconfiguration_instances"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    component_uid: Mapped[str] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str | None] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="SET NULL"), nullable=True, index=True
    )
    local_component_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    misconfiguration_code: Mapped[str] = mapped_column(
        ForeignKey("misconfigurations.code", ondelete="RESTRICT"), index=True
    )
    status: Mapped[str] = mapped_column(String(30), default="detected", index=True)
    source_observation_id: Mapped[str | None] = mapped_column(
        ForeignKey("infrastructure_observations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    evidence_ref: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "component_uid",
            "misconfiguration_code",
            name="uq_misconfig_instances_proj_comp_code",
        ),
        Index("ix_misconfig_instances_project_status", "project_id", "status"),
    )
