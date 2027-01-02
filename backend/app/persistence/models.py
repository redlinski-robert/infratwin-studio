"""SQLAlchemy ORM models for InfraTwin (PostgreSQL source of truth)."""
from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from app.persistence.db import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def uid() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")


class Twin(Base):
    __tablename__ = "digital_twins"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    revision: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_digital_twins_project_name"),
    )


class ProjectComponentIdentity(Base):
    """DOM-04: Durable project-scoped component identity shared across variants, scopes, and views."""

    __tablename__ = "project_components"

    uid: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    canonical_key: Mapped[str] = mapped_column(String(80))
    type_key: Mapped[str] = mapped_column(String(100))
    name: Mapped[str] = mapped_column(String(120))
    is_shared: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "canonical_key", name="uq_project_components_project_key"),
        UniqueConstraint("project_id", "uid", name="uq_project_components_proj_uid"),
        Index("ix_project_components_project_type", "project_id", "type_key"),
    )


class ProjectRelationshipIdentity(Base):
    """VIEW-ARCH-10 (INFRA-153): Durable project-scoped relationship identity extending DOM-04."""

    __tablename__ = "project_relationships"

    uid: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    canonical_key: Mapped[str] = mapped_column(String(80))
    source_uid: Mapped[str] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), index=True
    )
    target_uid: Mapped[str] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), index=True
    )
    type_key: Mapped[str] = mapped_column(String(60))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "canonical_key", name="uq_project_relationships_project_key"),
        Index(
            "ix_project_relationships_endpoints",
            "project_id",
            "source_uid",
            "target_uid",
            "type_key",
        ),
    )


class DeploymentStage(Base):
    """DOM-02: Configurable project-scoped deployment stage dictionary (immutable key, editable name)."""

    __tablename__ = "deployment_stages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    key: Mapped[str] = mapped_column(String(60))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    sort_order: Mapped[int] = mapped_column(Integer, default=100)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "key", name="uq_deployment_stages_project_key"),
    )


class Location(Base):
    """DOM-03: Physical or regional execution location (Region, AZ, Data Center, Cloud Region, Custom)."""

    __tablename__ = "locations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    parent_id: Mapped[str | None] = mapped_column(
        ForeignKey("locations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    location_kind: Mapped[str] = mapped_column(String(40), default="region")
    provider: Mapped[str] = mapped_column(String(80), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    metadata_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "key", name="uq_locations_project_key"),
    )


class ResourceGroup(Base):
    """DOM-03: Organizational resource grouping with multi-membership (independent of failure domains)."""

    __tablename__ = "resource_groups"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    group_kind: Mapped[str] = mapped_column(String(40), default="organizational")
    owner: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    metadata_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_resource_groups_project_name"),
    )


class SecurityZone(Base):
    """DOM-03: Security zone declaration mapped cleanly to TrustBoundary and network_zone."""

    __tablename__ = "security_zones"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    zone_kind: Mapped[str] = mapped_column(String(40), default="internal")
    trust_boundary_type: Mapped[str] = mapped_column(String(40), default="app_internal")
    isolation_status: Mapped[str] = mapped_column(String(30), default="declared")
    isolation_evidence_ref: Mapped[str] = mapped_column(String(255), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    metadata_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "key", name="uq_security_zones_project_key"),
    )


class ComponentDimensionMembership(Base):
    """DOM-03: Multi-membership linking durable project_components.uid to Location, ResourceGroup, or SecurityZone."""

    __tablename__ = "component_dimension_memberships"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    component_uid: Mapped[str] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), index=True
    )
    dimension_kind: Mapped[str] = mapped_column(String(24), index=True)  # location | resource_group | security_zone
    dimension_id: Mapped[str] = mapped_column(String(36), index=True)
    assertion_status: Mapped[str] = mapped_column(String(24), default="declared")  # declared | observed | verified
    source: Mapped[str] = mapped_column(String(80), default="manual")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "component_uid",
            "dimension_kind",
            "dimension_id",
            name="uq_comp_dim_membership",
        ),
    )


class System(Base):
    """DOM-02: Logical business/technical system grouping applications independently of physical topology."""

    __tablename__ = "systems"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(120), default="")
    criticality: Mapped[str] = mapped_column(String(20), default="")
    metadata_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_systems_project_name"),
    )


class Application(Base):
    """DOM-02: Logical application/service belonging optionally to a System, owning 0..N Deployments."""

    __tablename__ = "applications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    system_id: Mapped[str | None] = mapped_column(
        ForeignKey("systems.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(120), default="")
    criticality: Mapped[str] = mapped_column(String(20), default="")
    metadata_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_applications_project_name"),
    )


class Deployment(Base):
    """DOM-02: Concrete logical deployment of an Application in a DeploymentStage (supports multiple PROD deployments)."""

    __tablename__ = "deployments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), index=True
    )
    stage_id: Mapped[str | None] = mapped_column(
        ForeignKey("deployment_stages.id", ondelete="SET NULL"), nullable=True, index=True
    )
    location_id: Mapped[str | None] = mapped_column(
        ForeignKey("locations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    security_zone_id: Mapped[str | None] = mapped_column(
        ForeignKey("security_zones.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    parameters: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "application_id", "name", name="uq_deployments_app_name"),
    )


class DeploymentComponentAssignment(Base):
    """DOM-02: Many-to-many link between logical Deployment and durable project_components.uid (including k8s_deployment)."""

    __tablename__ = "deployment_component_assignments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    deployment_id: Mapped[str] = mapped_column(
        ForeignKey("deployments.id", ondelete="CASCADE"), index=True
    )
    component_uid: Mapped[str] = mapped_column(
        ForeignKey("project_components.uid", ondelete="CASCADE"), index=True
    )
    role: Mapped[str] = mapped_column(String(40), default="runtime_platform")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("deployment_id", "component_uid", "role", name="uq_deployment_comp_role"),
    )


class ProxmoxObservation(Base):
    __tablename__ = "proxmox_observations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(ForeignKey("digital_twins.id", ondelete="CASCADE"))
    # Saving a model replaces its component rows. Keep the observation attached to the stable scope ID.
    scope_id: Mapped[str] = mapped_column(String(80))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    model_revision: Mapped[int] = mapped_column(Integer)
    mode: Mapped[str] = mapped_column(String(16))
    source_host: Mapped[str | None] = mapped_column(String(1000))
    status: Mapped[str] = mapped_column(String(16))
    resource_count: Mapped[int] = mapped_column(Integer)
    warnings: Mapped[list] = mapped_column(JSONType)
    payload: Mapped[dict] = mapped_column(JSONType)

    __table_args__ = (Index("ix_proxmox_observations_scope", "twin_id", "scope_id", "captured_at"),)


class ComponentType(Base):
    __tablename__ = "component_types"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    label: Mapped[str] = mapped_column(String(120))
    category: Mapped[str] = mapped_column(String(60))
    schema: Mapped[dict] = mapped_column(JSONType)
    resource_role: Mapped[str] = mapped_column(String(20), default="consumer")
    presentation_scope: Mapped[str] = mapped_column(String(20), default="main_graph")
    blueprint_domain: Mapped[str | None] = mapped_column(String(60), nullable=True, index=True)
    hierarchy_rules: Mapped[dict] = mapped_column(JSONType, default=dict)


class RelationshipType(Base):
    __tablename__ = "relationship_types"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    label: Mapped[str] = mapped_column(String(120))
    schema: Mapped[dict] = mapped_column(JSONType)


class Component(Base):
    __tablename__ = "components"

    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), primary_key=True
    )
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    component_uid: Mapped[str | None] = mapped_column(
        ForeignKey("project_components.uid", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    type_key: Mapped[str] = mapped_column(String(100))
    type_version: Mapped[int] = mapped_column(Integer)
    parent_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    properties: Mapped[dict] = mapped_column(JSONType)
    layout: Mapped[dict] = mapped_column(JSONType)

    __table_args__ = (
        ForeignKeyConstraint(
            ["type_key", "type_version"],
            ["component_types.key", "component_types.version"],
        ),
        ForeignKeyConstraint(
            ["twin_id", "parent_id"],
            ["components.twin_id", "components.id"],
            ondelete="CASCADE",
            name="fk_components_parent",
        ),
        Index(
            "uq_components_root_name",
            "twin_id",
            "name",
            unique=True,
            postgresql_where=text("parent_id IS NULL"),
            sqlite_where=text("parent_id IS NULL"),
        ),
        Index(
            "uq_components_child_name",
            "twin_id",
            "parent_id",
            "name",
            unique=True,
            postgresql_where=text("parent_id IS NOT NULL"),
            sqlite_where=text("parent_id IS NOT NULL"),
        ),
        Index("ix_components_twin_parent", "twin_id", "parent_id"),
    )


class Relationship(Base):
    __tablename__ = "relationships"

    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), primary_key=True
    )
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    relationship_uid: Mapped[str | None] = mapped_column(
        ForeignKey("project_relationships.uid", ondelete="SET NULL"), nullable=True, index=True
    )
    source: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(80))
    type_key: Mapped[str] = mapped_column(ForeignKey("relationship_types.key"))
    properties: Mapped[dict] = mapped_column(JSONType)

    __table_args__ = (
        ForeignKeyConstraint(
            ["twin_id", "source"],
            ["components.twin_id", "components.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["twin_id", "target"],
            ["components.twin_id", "components.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("twin_id", "source", "target", "type_key"),
        Index("ix_relationships_twin_target", "twin_id", "target"),
        Index("ix_relationships_twin_type", "twin_id", "type_key"),
    )


class Snapshot(Base):
    __tablename__ = "snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    revision: Mapped[int] = mapped_column(Integer)
    model: Mapped[dict] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )


class GraphRevision(Base):
    """ADR-012 Stage 2 (P07): Compressed periodic checkpoint + incremental delta revision history."""

    __tablename__ = "graph_revisions"

    twin_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("digital_twins.id", ondelete="CASCADE"),
        primary_key=True,
    )
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    checkpoint_revision: Mapped[int] = mapped_column(Integer)
    codec: Mapped[str] = mapped_column(
        String(24), default="json+zlib", server_default=text("'json+zlib'")
    )
    state_hash: Mapped[str] = mapped_column(String(64))
    raw_bytes: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    stored_bytes: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    component_count: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    relationship_count: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        CheckConstraint("kind IN ('checkpoint', 'delta', 'noop')", name="ck_graph_revisions_kind"),
        CheckConstraint("codec IN ('json+zlib', 'none')", name="ck_graph_revisions_codec"),
        CheckConstraint(
            "revision >= 0 AND checkpoint_revision >= 0 AND checkpoint_revision <= revision",
            name="ck_graph_revisions_rev_bounds",
        ),
        CheckConstraint(
            "raw_bytes >= 0 AND stored_bytes >= 0 AND component_count >= 0 AND relationship_count >= 0",
            name="ck_graph_revisions_nonneg_stats",
        ),
        Index("ix_graph_revisions_twin_ckpt", "twin_id", "checkpoint_revision", "revision"),
        Index("ix_graph_revisions_twin_created", "twin_id", "created_at"),
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sources: Mapped[list] = mapped_column(JSONType, default=list)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    product_key: Mapped[str] = mapped_column(String(100), index=True)
    vendor: Mapped[str] = mapped_column(String(120), default="")
    product_name: Mapped[str] = mapped_column(String(120), default="")
    affected_versions: Mapped[str] = mapped_column(String(255), default="*")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)
    severity: Mapped[str] = mapped_column(String(20), index=True, default="UNKNOWN")
    attack_vector: Mapped[str] = mapped_column(String(30), default="NETWORK")
    exploit_maturity: Mapped[str] = mapped_column(String(30), default="poc_public")
    cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    ransomware_use: Mapped[bool] = mapped_column(Boolean, default=False)
    cwe_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    impact_types: Mapped[list] = mapped_column(JSONType, default=list)
    remediation: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[list] = mapped_column(JSONType, default=list)
    published_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class VulnerabilitySyncRun(Base):
    __tablename__ = "vulnerability_sync_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="completed")
    sources_requested: Mapped[list] = mapped_column(JSONType, default=list)
    source_stats: Mapped[dict] = mapped_column(JSONType, default=dict)
    total_upserted: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[list] = mapped_column(JSONType, default=list)


class Misconfiguration(Base):
    __tablename__ = "misconfigurations"

    code: Mapped[str] = mapped_column(String(80), primary_key=True)
    product_key: Mapped[str] = mapped_column(String(100), index=True)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(20), index=True, default="HIGH")
    area: Mapped[str] = mapped_column(String(80), index=True, default="Konfiguracja")
    source_ref: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    exploit_bonus: Mapped[float] = mapped_column(Float, default=0.25)
    impact_types: Mapped[list] = mapped_column(JSONType, default=list)
    auto_hint: Mapped[str | None] = mapped_column(String(80), nullable=True)
    doc_url: Mapped[str] = mapped_column(String(1000), default="")
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


# ================= Security & Threat Modeling Entities =================


class SecurityCatalogVersion(Base):
    __tablename__ = "security_catalog_versions"

    version: Mapped[str] = mapped_column(String(40), primary_key=True)
    checksum_sha256: Mapped[str] = mapped_column(String(64), default="")
    loaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    threat_count: Mapped[int] = mapped_column(Integer, default=0)
    control_count: Mapped[int] = mapped_column(Integer, default=0)
    rule_count: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str] = mapped_column(Text, default="")


class ThreatDefinition(Base):
    __tablename__ = "threat_definitions"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    catalog_version: Mapped[str | None] = mapped_column(
        ForeignKey("security_catalog_versions.version", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    stride_category: Mapped[str] = mapped_column(String(20), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    scope_kinds: Mapped[list] = mapped_column(JSONType, default=list)
    default_likelihood: Mapped[int] = mapped_column(Integer, default=3)
    default_impact: Mapped[int] = mapped_column(Integer, default=3)
    mappings: Mapped[dict] = mapped_column(JSONType, default=dict)
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class ControlDefinition(Base):
    __tablename__ = "control_definitions"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    catalog_version: Mapped[str | None] = mapped_column(
        ForeignKey("security_catalog_versions.version", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    control_type: Mapped[str] = mapped_column(String(30), default="preventive")
    layer: Mapped[str] = mapped_column(String(30), default="application")
    mitigates_threats: Mapped[list] = mapped_column(JSONType, default=list)
    mappings: Mapped[dict] = mapped_column(JSONType, default=dict)
    property_signals: Mapped[dict] = mapped_column(JSONType, default=dict)
    verification_criteria: Mapped[list] = mapped_column(JSONType, default=list)
    effort_level: Mapped[str] = mapped_column(String(20), default="medium")
    estimated_cost_pln: Mapped[float] = mapped_column(Float, default=0.0)
    risk_reduction_weight: Mapped[float] = mapped_column(Float, default=0.35)
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class ThreatRule(Base):
    __tablename__ = "threat_rules"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    catalog_version: Mapped[str | None] = mapped_column(
        ForeignKey("security_catalog_versions.version", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    threat_id: Mapped[str] = mapped_column(
        ForeignKey("threat_definitions.id", ondelete="CASCADE"), index=True
    )
    scope_kind: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    target_selector: Mapped[dict] = mapped_column(JSONType, default=dict)
    required_inputs: Mapped[list] = mapped_column(JSONType, default=list)
    trigger_conditions: Mapped[dict] = mapped_column(JSONType, default=dict)
    mitigating_control_ids: Mapped[list] = mapped_column(JSONType, default=list)
    recommendation_template: Mapped[dict] = mapped_column(JSONType, default=dict)
    likelihood_base: Mapped[int] = mapped_column(Integer, default=3)
    impact_base: Mapped[int] = mapped_column(Integer, default=3)
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class SecurityDiagramCode(Base):
    __tablename__ = "security_diagram_codes"

    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), primary_key=True
    )
    entity_kind: Mapped[str] = mapped_column(String(40), primary_key=True)
    stable_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    code: Mapped[str] = mapped_column(String(32), index=True)
    seq_num: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("twin_id", "entity_kind", "code", name="uq_sec_diagram_code"),
    )


class TrustBoundary(Base):
    __tablename__ = "trust_boundaries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(160))
    boundary_type: Mapped[str] = mapped_column(String(40), default="custom")
    zone_key: Mapped[str | None] = mapped_column(String(80), nullable=True)
    member_component_ids: Mapped[list] = mapped_column(JSONType, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    auto_derived: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class SecurityControlInstance(Base):
    __tablename__ = "security_control_instances"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(32), index=True)
    control_id: Mapped[str] = mapped_column(
        ForeignKey("control_definitions.id", ondelete="CASCADE"), index=True
    )
    scope_kind: Mapped[str] = mapped_column(String(40), default="component")
    target_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="unknown", index=True)
    source: Mapped[str] = mapped_column(String(40), default="manual")
    source_detail: Mapped[str] = mapped_column(Text, default="")
    effectiveness: Mapped[float] = mapped_column(Float, default=0.8)
    notes: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class ThreatAssessment(Base):
    __tablename__ = "threat_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    model_revision: Mapped[int] = mapped_column(Integer, default=0, index=True)
    snapshot_id: Mapped[str | None] = mapped_column(
        ForeignKey("snapshots.id", ondelete="SET NULL"), nullable=True
    )
    catalog_version: Mapped[str] = mapped_column(String(40), default="1.0.0")
    catalog_checksum: Mapped[str] = mapped_column(String(64), default="")
    engine_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    input_hash_sha256: Mapped[str] = mapped_column(String(64), default="")
    scope_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    summary_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(80), default="system")


class ThreatFinding(Base):
    __tablename__ = "threat_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("threat_assessments.id", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    model_revision: Mapped[int] = mapped_column(Integer, default=0)
    code: Mapped[str] = mapped_column(String(32), index=True)
    stable_fingerprint: Mapped[str] = mapped_column(String(255), index=True)
    threat_id: Mapped[str] = mapped_column(
        ForeignKey("threat_definitions.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[str | None] = mapped_column(
        ForeignKey("threat_rules.id", ondelete="SET NULL"), nullable=True, index=True
    )
    stride_category: Mapped[str] = mapped_column(String(20), index=True)
    scope_kind: Mapped[str] = mapped_column(String(40), index=True)
    target_component_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    target_relationship_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    target_boundary_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    affected_component_ids: Mapped[list] = mapped_column(JSONType, default=list)
    is_internal_resource: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    parent_component_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="potential", index=True)
    likelihood: Mapped[int] = mapped_column(Integer, default=3)
    impact: Mapped[int] = mapped_column(Integer, default=3)
    inherent_risk_score: Mapped[float] = mapped_column(Float, default=9.0)
    residual_risk_score: Mapped[float] = mapped_column(Float, default=9.0)
    severity: Mapped[str] = mapped_column(String(20), default="MEDIUM", index=True)
    title: Mapped[str] = mapped_column(String(300))
    rationale: Mapped[str] = mapped_column(Text, default="")
    catalog_version: Mapped[str] = mapped_column(String(40), default="1.0.0")
    rule_version: Mapped[int] = mapped_column(Integer, default=1)
    evaluated_inputs: Mapped[dict] = mapped_column(JSONType, default=dict)
    missing_inputs: Mapped[list] = mapped_column(JSONType, default=list)
    matched_controls: Mapped[list] = mapped_column(JSONType, default=list)
    data_sources: Mapped[list] = mapped_column(JSONType, default=list)
    triage_note: Mapped[str] = mapped_column(Text, default="")
    triage_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    triage_updated_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    manual_override: Mapped[bool] = mapped_column(Boolean, default=False)
    ai_interpretation: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SecurityRecommendation(Base):
    __tablename__ = "security_recommendations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("threat_assessments.id", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(32), index=True)
    stable_key: Mapped[str] = mapped_column(String(255), index=True)
    title: Mapped[str] = mapped_column(String(300))
    rationale: Mapped[str] = mapped_column(Text, default="")
    remediation_steps: Mapped[list] = mapped_column(JSONType, default=list)
    related_finding_ids: Mapped[list] = mapped_column(JSONType, default=list)
    related_finding_codes: Mapped[list] = mapped_column(JSONType, default=list)
    related_threat_ids: Mapped[list] = mapped_column(JSONType, default=list)
    recommended_control_id: Mapped[str | None] = mapped_column(
        ForeignKey("control_definitions.id", ondelete="SET NULL"), nullable=True
    )
    target_component_ids: Mapped[list] = mapped_column(JSONType, default=list)
    priority: Mapped[str] = mapped_column(String(20), default="MEDIUM", index=True)
    expected_effect: Mapped[str] = mapped_column(Text, default="")
    risk_reduction_pct: Mapped[float] = mapped_column(Float, default=0.0)
    effort_level: Mapped[str] = mapped_column(String(20), default="medium")
    estimated_cost_pln: Mapped[float] = mapped_column(Float, default=0.0)
    verification_criteria: Mapped[list] = mapped_column(JSONType, default=list)
    status: Mapped[str] = mapped_column(String(30), default="open", index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class SecurityEvidence(Base):
    __tablename__ = "security_evidences"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("threat_findings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    control_instance_id: Mapped[str | None] = mapped_column(
        ForeignKey("security_control_instances.id", ondelete="SET NULL"), nullable=True, index=True
    )
    component_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    evidence_type: Mapped[str] = mapped_column(String(40), default="manual_note")
    title: Mapped[str] = mapped_column(String(240))
    source: Mapped[str] = mapped_column(String(120), default="manual")
    reference_url: Mapped[str] = mapped_column(String(1000), default="")
    content_excerpt: Mapped[str] = mapped_column(Text, default="")
    collected_by: Mapped[str] = mapped_column(String(80), default="user")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SecurityVerificationTest(Base):
    __tablename__ = "security_verification_tests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    recommendation_id: Mapped[str | None] = mapped_column(
        ForeignKey("security_recommendations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("threat_findings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    control_instance_id: Mapped[str | None] = mapped_column(
        ForeignKey("security_control_instances.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(240))
    test_method: Mapped[str] = mapped_column(String(40), default="config_audit")
    expected_result: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="not_run", index=True)
    result_notes: Mapped[str] = mapped_column(Text, default="")
    executed_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SecurityReport(Base):
    __tablename__ = "security_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    twin_id: Mapped[str] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("threat_assessments.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(240))
    environment_name: Mapped[str] = mapped_column(String(120), default="")
    model_revision: Mapped[int] = mapped_column(Integer, default=0)
    export_format: Mapped[str] = mapped_column(String(20), default="markdown")
    sections: Mapped[list] = mapped_column(JSONType, default=list)
    scope: Mapped[dict] = mapped_column(JSONType, default=dict)
    content: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DocumentationManual(Base):
    __tablename__ = "documentation_manuals"

    id: Mapped[str] = mapped_column(String(140), primary_key=True)
    target_kind: Mapped[str] = mapped_column(String(20), index=True)
    target_key: Mapped[str] = mapped_column(String(100), index=True)
    product_key: Mapped[str] = mapped_column(String(100), index=True, default="")
    label: Mapped[str] = mapped_column(String(240))
    category: Mapped[str] = mapped_column(String(80), index=True, default="")
    doc_url: Mapped[str] = mapped_column(String(1000), default="")
    default_doc_url: Mapped[str] = mapped_column(String(1000), default="")
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    source: Mapped[str] = mapped_column(String(40), default="catalog")
    health_status: Mapped[str] = mapped_column(String(30), default="unchecked", index=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


# ================= SEC-01: Identity, RBAC, Secrets Vault & Audit Log =================


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    display_name: Mapped[str] = mapped_column(String(120))
    global_role: Mapped[str] = mapped_column(String(20), default="member")
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProjectMembership(Base):
    __tablename__ = "project_memberships"

    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)
    role: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SecretRecord(Base):
    __tablename__ = "secrets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(40), default="generic")
    description: Mapped[str] = mapped_column(Text, default="")
    ciphertext: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[str] = mapped_column(String(80))
    created_by: Mapped[str] = mapped_column(String(80), default="local-admin")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "uq_secrets_global_name",
            "name",
            unique=True,
            postgresql_where=text("project_id IS NULL"),
            sqlite_where=text("project_id IS NULL"),
        ),
        Index(
            "uq_secrets_project_name",
            "project_id",
            "name",
            unique=True,
            postgresql_where=text("project_id IS NOT NULL"),
            sqlite_where=text("project_id IS NOT NULL"),
        ),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(36), default=uid)
    chain_seq: Mapped[int] = mapped_column(Integer)
    previous_event_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_id: Mapped[str] = mapped_column(String(80))
    actor_name: Mapped[str] = mapped_column(String(120))
    actor_role: Mapped[str] = mapped_column(String(30))
    actor_type: Mapped[str] = mapped_column(String(24), default="user")
    action: Mapped[str] = mapped_column(String(80), index=True)
    resource_type: Mapped[str] = mapped_column(String(40))
    resource_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(String(20), default="allowed")
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parent_event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    before_ref: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    after_ref: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    details: Mapped[dict] = mapped_column(JSONType, default=dict)

    __table_args__ = (
        UniqueConstraint("event_id", name="uq_audit_logs_event_id"),
        UniqueConstraint("chain_seq", name="uq_audit_logs_chain_seq"),
    )


class AuditCheckpoint(Base):
    __tablename__ = "audit_checkpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    checkpoint_id: Mapped[str] = mapped_column(String(36), unique=True, default=uid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    from_chain_seq: Mapped[int] = mapped_column(Integer)
    to_chain_seq: Mapped[int] = mapped_column(Integer, index=True)
    head_event_hash: Mapped[str] = mapped_column(String(64))
    entry_count: Mapped[int] = mapped_column(Integer)
    signature_alg: Mapped[str] = mapped_column(String(32), default="sha256")
    signature: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(40), default="manual")
    created_by: Mapped[str] = mapped_column(String(80), default="system")


class StructuredEvent(Base):
    __tablename__ = "structured_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True)
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    category: Mapped[str] = mapped_column(String(32), index=True)
    level: Mapped[str] = mapped_column(String(16), index=True)
    module: Mapped[str] = mapped_column(String(80))
    source: Mapped[str] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(80), index=True)
    outcome: Mapped[str] = mapped_column(String(20), default="success")
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    parent_event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    trace_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    span_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    session_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    actor_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    actor_type: Mapped[str | None] = mapped_column(String(24), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    component_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    change_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    snapshot_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    repository_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    job_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    resource_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    error_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict] = mapped_column(JSONType, default=dict)

    __table_args__ = (
        Index("ix_structured_events_ts_category", "timestamp", "category"),
        Index("ix_structured_events_project_ts", "project_id", "timestamp"),
    )


# ================= Layered Visualization, Overlays & View Management (VIEW-MS-A) =================


class LayerDefinition(Base):
    """VIEW-ARCH-05: Static, dynamic, hybrid, or group layer definition bound to project_id."""

    __tablename__ = "layer_definitions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    parent_group_id: Mapped[str | None] = mapped_column(
        ForeignKey("layer_definitions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    layer_kind: Mapped[str] = mapped_column(String(24), default="static")  # static|dynamic|hybrid|group
    scope: Mapped[str] = mapped_column(String(20), default="private")  # private|project|org
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    rules_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "scope", "owner_user_id", "key", name="uq_layer_def_scope_key"),
        UniqueConstraint("project_id", "id", name="uq_layer_def_proj_id"),
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_layer_def_scope"),
        CheckConstraint("layer_kind IN ('static', 'dynamic', 'hybrid', 'group')", name="ck_layer_def_kind"),
        Index(
            "uq_layer_def_shared_key",
            "project_id",
            "scope",
            "key",
            unique=True,
            postgresql_where=text("scope <> 'private'"),
            sqlite_where=text("scope <> 'private'"),
        ),
    )


class LayerMembership(Base):
    """VIEW-ARCH-05: Static include/exclude membership bound to durable project_components.uid (survives write_model)."""

    __tablename__ = "layer_memberships"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    layer_id: Mapped[str] = mapped_column(String(36), index=True)
    component_uid: Mapped[str] = mapped_column(String(36), index=True)
    mode: Mapped[str] = mapped_column(String(16), default="include")  # include|exclude
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("layer_id", "component_uid", name="uq_layer_membership_comp"),
        CheckConstraint("mode IN ('include', 'exclude')", name="ck_layer_membership_mode"),
        ForeignKeyConstraint(
            ["project_id", "layer_id"],
            ["layer_definitions.project_id", "layer_definitions.id"],
            ondelete="CASCADE",
            name="fk_layer_mem_proj_layer",
        ),
        ForeignKeyConstraint(
            ["project_id", "component_uid"],
            ["project_components.project_id", "project_components.uid"],
            ondelete="CASCADE",
            name="fk_layer_mem_proj_comp",
        ),
    )


class OverlayDefinition(Base):
    """VIEW-ARCH-06: Declarative visualization overlay contract independent of concrete renderer styling."""

    __tablename__ = "overlay_definitions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    source_kind: Mapped[str] = mapped_column(String(40), default="domain_property")
    scope: Mapped[str] = mapped_column(String(20), default="private")  # private|project|org
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    data_binding_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    visual_mapping_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    channels_json: Mapped[list] = mapped_column(JSONType, default=list)
    legend_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    validation_status: Mapped[str] = mapped_column(String(24), default="valid")
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "scope", "owner_user_id", "key", name="uq_overlay_def_scope_key"),
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_overlay_def_scope"),
        CheckConstraint(
            "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_overlay_def_status"
        ),
        Index(
            "uq_overlay_def_shared_key",
            "project_id",
            "scope",
            "key",
            unique=True,
            postgresql_where=text("scope <> 'private'"),
            sqlite_where=text("scope <> 'private'"),
        ),
    )


class ViewDefinition(Base):
    """VIEW-ARCH-07: Saved view configuration completely decoupled from twin.revision and graph_revisions."""

    __tablename__ = "view_definitions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str | None] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="SET NULL"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    view_mode: Mapped[str] = mapped_column(String(24), default="live")  # live|snapshot|simulation|comparison
    perspective: Mapped[str] = mapped_column(String(32), default="architecture")
    scope: Mapped[str] = mapped_column(String(20), default="private")  # private|project|org
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    snapshot_id: Mapped[str | None] = mapped_column(
        ForeignKey("snapshots.id", ondelete="SET NULL"), nullable=True, index=True
    )
    simulation_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    config_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    view_version: Mapped[int] = mapped_column(Integer, default=1)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "scope", "owner_user_id", "key", name="uq_view_def_scope_key"),
        UniqueConstraint("project_id", "id", name="uq_view_def_proj_id"),
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_view_def_scope"),
        CheckConstraint(
            "view_mode IN ('live', 'snapshot', 'simulation', 'comparison')", name="ck_view_def_mode"
        ),
        Index(
            "uq_view_def_shared_key",
            "project_id",
            "scope",
            "key",
            unique=True,
            postgresql_where=text("scope <> 'private'"),
            sqlite_where=text("scope <> 'private'"),
        ),
        Index(
            "uq_view_def_default_private",
            "project_id",
            "owner_user_id",
            unique=True,
            postgresql_where=text("scope = 'private' AND is_default IS TRUE"),
            sqlite_where=text("scope = 'private' AND is_default = 1"),
        ),
        Index(
            "uq_view_def_default_shared",
            "project_id",
            "scope",
            unique=True,
            postgresql_where=text("scope <> 'private' AND is_default IS TRUE"),
            sqlite_where=text("scope <> 'private' AND is_default = 1"),
        ),
    )


class ViewLayout(Base):
    """VIEW-ARCH-08: Per-view visual positions/sizes/collapsed/locked keyed by durable project_components.uid."""

    __tablename__ = "view_layouts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    view_id: Mapped[str] = mapped_column(String(36), index=True)
    component_uid: Mapped[str] = mapped_column(String(36), index=True)
    x: Mapped[float] = mapped_column(Float, default=0.0)
    y: Mapped[float] = mapped_column(Float, default=0.0)
    width: Mapped[float | None] = mapped_column(Float, nullable=True)
    height: Mapped[float | None] = mapped_column(Float, nullable=True)
    collapsed: Mapped[bool] = mapped_column(Boolean, default=False)
    locked: Mapped[bool] = mapped_column(Boolean, default=False)
    layout_version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("view_id", "component_uid", name="uq_view_layout_comp"),
        ForeignKeyConstraint(
            ["project_id", "view_id"],
            ["view_definitions.project_id", "view_definitions.id"],
            ondelete="CASCADE",
            name="fk_view_layout_proj_view",
        ),
        ForeignKeyConstraint(
            ["project_id", "component_uid"],
            ["project_components.project_id", "project_components.uid"],
            ondelete="CASCADE",
            name="fk_view_layout_proj_comp",
        ),
    )


class UserViewPreference(Base):
    """VIEW-ARCH-09: Per-user visualization and accessibility preferences scoped to project."""

    __tablename__ = "user_view_preferences"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[str] = mapped_column(String(80), index=True)
    default_view_id: Mapped[str | None] = mapped_column(
        ForeignKey("view_definitions.id", ondelete="SET NULL"), nullable=True
    )
    ui_mode: Mapped[str] = mapped_column(String(16), default="basic")  # basic|advanced
    theme: Mapped[str] = mapped_column(String(24), default="dark")  # dark|light|high_contrast
    reduced_motion: Mapped[bool] = mapped_column(Boolean, default=False)
    preferences_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_user_view_pref_proj_user"),
        CheckConstraint("ui_mode IN ('basic', 'advanced')", name="ck_user_view_pref_ui_mode"),
        CheckConstraint("theme IN ('dark', 'light', 'high_contrast')", name="ck_user_view_pref_theme"),
    )


class SimulationExecution(Base):
    """INFRA-110 / INFRA-378: Isolated, versioned simulation execution record decoupled from Twin.revision."""

    __tablename__ = "simulation_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    twin_id: Mapped[str | None] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="SET NULL"), nullable=True, index=True
    )
    snapshot_id: Mapped[str | None] = mapped_column(
        ForeignKey("snapshots.id", ondelete="SET NULL"), nullable=True, index=True
    )
    model_revision: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    mode: Mapped[str] = mapped_column(String(32), default="propagation", server_default=text("'propagation'"))
    status: Mapped[str] = mapped_column(String(32), default="COMPLETED", server_default=text("'COMPLETED'"), index=True)
    completeness_status: Mapped[str] = mapped_column(String(32), default="COMPLETE", server_default=text("'COMPLETE'"))
    termination_status: Mapped[str | None] = mapped_column(String(40), nullable=True)
    limit_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)
    execution_implementation_id: Mapped[str] = mapped_column(
        String(64), default="python_optimized_v1", server_default=text("'python_optimized_v1'")
    )
    contract_version: Mapped[str] = mapped_column(String(32), default="1.0.0", server_default=text("'1.0.0'"))
    engine_version: Mapped[str] = mapped_column(String(32), default="1.0.0", server_default=text("'1.0.0'"))
    cache_key: Mapped[str] = mapped_column(String(64), index=True)
    input_digest: Mapped[str] = mapped_column(String(64))
    result_digest: Mapped[str] = mapped_column(String(64))
    manifest_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    request_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    result_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    wall_time_ms: Mapped[float] = mapped_column(Float, default=0.0, server_default=text("0.0"))
    created_by: Mapped[str] = mapped_column(String(80), default="system", server_default=text("'system'"))
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        CheckConstraint(
            "status IN ('COMPLETED', 'PARTIAL_LIMIT_EXCEEDED', 'CANCELLED', 'ERROR')",
            name="ck_sim_exec_status",
        ),
        CheckConstraint(
            "completeness_status IN ('COMPLETE', 'PARTIAL_LIMIT_EXCEEDED', 'CANCELLED', 'ERROR')",
            name="ck_sim_exec_completeness",
        ),
        Index("ix_sim_exec_project_created", "project_id", "created_at"),
        Index("ix_sim_exec_project_cache", "project_id", "cache_key"),
    )


class UserWorkspacePreference(Base):
    """INFRA-329 (WS-04): Ergonomic Role-Based Workspace preferences strictly decoupled from RBAC."""

    __tablename__ = "user_workspace_preferences"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(String(80), index=True)
    preferred_professional_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    global_workspace_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    restore_last_workspace: Mapped[bool] = mapped_column(Boolean, default=True)
    last_used_workspace_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    project_overrides_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("user_id", name="uq_user_workspace_pref_user"),
    )


class AppSettingEntry(Base):
    """INFRA-390 (SETTINGS-ARCH-01): Unified 7-scope central settings store."""

    __tablename__ = "app_settings_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    scope: Mapped[str] = mapped_column(String(24), index=True)
    scope_id: Mapped[str] = mapped_column(String(120), default="global", index=True)
    setting_key: Mapped[str] = mapped_column(String(120), index=True)
    value_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    updated_by: Mapped[str] = mapped_column(String(80), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        UniqueConstraint("scope", "scope_id", "setting_key", name="uq_app_settings_scope_key"),
        CheckConstraint(
            "scope IN ('system', 'installation', 'user', 'workspace', 'project', 'simulation', 'snapshot')",
            name="ck_app_settings_scope",
        ),
        Index("ix_app_settings_scope_lookup", "scope", "scope_id"),
    )


class SignalDefinition(Base):
    """ADR-016: Reusable stochastic signal / curve / AST expression / distribution library item."""

    __tablename__ = "signal_definitions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    name_pl: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(24), default="noise")
    sharing_mode: Mapped[str] = mapped_column(String(24), default="shared_signal")
    unit: Mapped[str] = mapped_column(String(24), default="ratio")
    scope: Mapped[str] = mapped_column(String(20), default="project")
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    spec_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    validation_status: Mapped[str] = mapped_column(String(24), default="valid")
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_signal_def_scope"),
        CheckConstraint(
            "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
            name="ck_signal_def_scope_project",
        ),
        CheckConstraint("kind IN ('noise', 'curve', 'expression', 'distribution')", name="ck_signal_def_kind"),
        CheckConstraint(
            "sharing_mode IN ('shared_signal', 'independent_stream')", name="ck_signal_def_sharing"
        ),
        CheckConstraint(
            "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_signal_def_status"
        ),
        Index(
            "uq_signal_def_private_key",
            "project_id",
            "owner_user_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'private'"),
            sqlite_where=text("scope = 'private'"),
        ),
        Index(
            "uq_signal_def_project_key",
            "project_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'project'"),
            sqlite_where=text("scope = 'project'"),
        ),
        Index(
            "uq_signal_def_org_key",
            "key",
            unique=True,
            postgresql_where=text("scope = 'org'"),
            sqlite_where=text("scope = 'org'"),
        ),
    )


class BehaviorFlow(Base):
    """ADR-016: Reusable block-based behavior flow (bot workflow, AI policy, business process, modifier, subgraph)."""

    __tablename__ = "behavior_flows"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    name_pl: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    flow_kind: Mapped[str] = mapped_column(String(32), default="bot_workflow")
    scope: Mapped[str] = mapped_column(String(20), default="project")
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    graph_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    compiled_digest: Mapped[str] = mapped_column(String(64), default="")
    validation_status: Mapped[str] = mapped_column(String(24), default="valid")
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_behavior_flow_scope"),
        CheckConstraint(
            "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
            name="ck_behavior_flow_scope_project",
        ),
        CheckConstraint(
            "flow_kind IN ('bot_workflow', 'ai_agent_policy', 'business_process', 'decision_modifier', 'subgraph', 'event_flow')",
            name="ck_behavior_flow_kind",
        ),
        CheckConstraint(
            "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_behavior_flow_status"
        ),
        Index(
            "uq_behavior_flow_private_key",
            "project_id",
            "owner_user_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'private'"),
            sqlite_where=text("scope = 'private'"),
        ),
        Index(
            "uq_behavior_flow_project_key",
            "project_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'project'"),
            sqlite_where=text("scope = 'project'"),
        ),
        Index(
            "uq_behavior_flow_org_key",
            "key",
            unique=True,
            postgresql_where=text("scope = 'org'"),
            sqlite_where=text("scope = 'org'"),
        ),
    )


class ActorDefinition(Base):
    """ADR-016: Reusable actor catalog entry across 3 archetypes (human, bot, ai_agent)."""

    __tablename__ = "actor_definitions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    name_pl: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    archetype: Mapped[str] = mapped_column(String(24), default="human")
    role_tag: Mapped[str] = mapped_column(String(48), default="end_user")
    default_instance_count: Mapped[int] = mapped_column(Integer, default=10)
    scope: Mapped[str] = mapped_column(String(20), default="project")
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    capabilities_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    archetype_spec_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    preferences_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    validation_status: Mapped[str] = mapped_column(String(24), default="valid")
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_actor_def_scope"),
        CheckConstraint(
            "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
            name="ck_actor_def_scope_project",
        ),
        CheckConstraint("archetype IN ('human', 'bot', 'ai_agent')", name="ck_actor_def_archetype"),
        CheckConstraint(
            "default_instance_count >= 1 AND default_instance_count <= 100000",
            name="ck_actor_def_instance_count",
        ),
        CheckConstraint(
            "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_actor_def_status"
        ),
        Index(
            "uq_actor_def_private_key",
            "project_id",
            "owner_user_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'private'"),
            sqlite_where=text("scope = 'private'"),
        ),
        Index(
            "uq_actor_def_project_key",
            "project_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'project'"),
            sqlite_where=text("scope = 'project'"),
        ),
        Index(
            "uq_actor_def_org_key",
            "key",
            unique=True,
            postgresql_where=text("scope = 'org'"),
            sqlite_where=text("scope = 'org'"),
        ),
    )


class BehavioralScenario(Base):
    """ADR-016: Persisted Behavioral Actor Simulation (BAS) scenario referencing catalog actors, flows, signals, and MAS topology."""

    __tablename__ = "behavioral_scenarios"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    twin_id: Mapped[str | None] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="SET NULL"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    scope: Mapped[str] = mapped_column(String(20), default="project")
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    duration_sec: Mapped[int] = mapped_column(Integer, default=120)
    dt_sec: Mapped[float] = mapped_column(Float, default=1.0)
    seed: Mapped[int] = mapped_column(BigInteger, default=42)
    actor_bindings_json: Mapped[list] = mapped_column(JSONType, default=list)
    mas_topology_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    timeline_json: Mapped[list] = mapped_column(JSONType, default=list)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_beh_scenario_scope"),
        CheckConstraint(
            "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
            name="ck_beh_scenario_scope_project",
        ),
        CheckConstraint("duration_sec >= 5 AND duration_sec <= 3600", name="ck_beh_scenario_duration"),
        CheckConstraint("dt_sec >= 0.25 AND dt_sec <= 5.0", name="ck_beh_scenario_dt"),
        CheckConstraint("seed >= 0", name="ck_beh_scenario_seed"),
        Index(
            "uq_beh_scenario_private_key",
            "project_id",
            "owner_user_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'private'"),
            sqlite_where=text("scope = 'private'"),
        ),
        Index(
            "uq_beh_scenario_project_key",
            "project_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'project'"),
            sqlite_where=text("scope = 'project'"),
        ),
        Index(
            "uq_beh_scenario_org_key",
            "key",
            unique=True,
            postgresql_where=text("scope = 'org'"),
            sqlite_where=text("scope = 'org'"),
        ),
    )


class EventDefinition(Base):
    """Modular Simulation Event / Disruption definition (6 domains, SignalRef & event_flow bindings)."""

    __tablename__ = "event_definitions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    key: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(120))
    name_pl: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    domain: Mapped[str] = mapped_column(String(32), default="physical")
    event_kind: Mapped[str] = mapped_column(String(32), default="disruption")
    severity: Mapped[str] = mapped_column(String(16), default="high")
    target_scope: Mapped[str] = mapped_column(String(32), default="component")
    simulation_support: Mapped[str] = mapped_column(String(32), default="SIMULATION_SUPPORTED")
    scope: Mapped[str] = mapped_column(String(20), default="project")
    owner_user_id: Mapped[str] = mapped_column(String(80), index=True)
    spec_json: Mapped[dict] = mapped_column(JSONType, default=dict)
    compiled_digest: Mapped[str] = mapped_column(String(64), default="")
    validation_status: Mapped[str] = mapped_column(String(24), default="valid")
    version: Mapped[int] = mapped_column(Integer, default=1)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_event_def_scope"),
        CheckConstraint(
            "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
            name="ck_event_def_scope_project",
        ),
        CheckConstraint(
            "domain IN ('physical', 'os_process', 'network', 'data_storage', 'application', 'operational')",
            name="ck_event_def_domain",
        ),
        CheckConstraint(
            "event_kind IN ('disruption', 'degradation', 'environmental', 'maintenance', 'operational_change', 'recovery')",
            name="ck_event_def_kind",
        ),
        CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="ck_event_def_severity"),
        CheckConstraint(
            "target_scope IN ('component', 'failure_domain', 'location', 'relationship', 'architecture')",
            name="ck_event_def_target_scope",
        ),
        CheckConstraint(
            "simulation_support IN ('SIMULATION_SUPPORTED', 'PARTIALLY_SUPPORTED', 'DETECTION_ONLY', 'NOT_SUPPORTED')",
            name="ck_event_def_sim_support",
        ),
        CheckConstraint(
            "validation_status IN ('draft', 'valid', 'deprecated')",
            name="ck_event_def_status",
        ),
        Index(
            "uq_event_def_private_key",
            "project_id",
            "owner_user_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'private'"),
            sqlite_where=text("scope = 'private'"),
        ),
        Index(
            "uq_event_def_project_key",
            "project_id",
            "key",
            unique=True,
            postgresql_where=text("scope = 'project'"),
            sqlite_where=text("scope = 'project'"),
        ),
        Index(
            "uq_event_def_org_key",
            "key",
            unique=True,
            postgresql_where=text("scope = 'org'"),
            sqlite_where=text("scope = 'org'"),
        ),
    )


from app.persistence.semantic_models import (  # noqa: E402, F401
    InfrastructureObservation,
    MisconfigurationInstance,
    VulnerabilityInstance,
)
