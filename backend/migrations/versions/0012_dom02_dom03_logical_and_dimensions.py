"""DOM-02 & DOM-03: Logical organization (System/Application/Deployment/DeploymentStage) and dimensions (Location/ResourceGroup/SecurityZone/Memberships)."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "deployment_stages",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("key", sa.String(length=60), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("sort_order", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "key", name="uq_deployment_stages_project_key"),
    )
    op.create_index("ix_deployment_stages_project_id", "deployment_stages", ["project_id"], unique=False)

    op.create_table(
        "locations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("parent_id", sa.String(length=36), nullable=True),
        sa.Column("key", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("location_kind", sa.String(length=40), nullable=False, server_default="region"),
        sa.Column("provider", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("metadata_json", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["parent_id"], ["locations.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "key", name="uq_locations_project_key"),
    )
    op.create_index("ix_locations_project_id", "locations", ["project_id"], unique=False)
    op.create_index("ix_locations_parent_id", "locations", ["parent_id"], unique=False)

    op.create_table(
        "resource_groups",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("group_kind", sa.String(length=40), nullable=False, server_default="organizational"),
        sa.Column("owner", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("metadata_json", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "name", name="uq_resource_groups_project_name"),
    )
    op.create_index("ix_resource_groups_project_id", "resource_groups", ["project_id"], unique=False)

    op.create_table(
        "security_zones",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("key", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("zone_kind", sa.String(length=40), nullable=False, server_default="internal"),
        sa.Column("trust_boundary_type", sa.String(length=40), nullable=False, server_default="app_internal"),
        sa.Column("isolation_status", sa.String(length=30), nullable=False, server_default="declared"),
        sa.Column("isolation_evidence_ref", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("metadata_json", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "key", name="uq_security_zones_project_key"),
    )
    op.create_index("ix_security_zones_project_id", "security_zones", ["project_id"], unique=False)

    op.create_table(
        "component_dimension_memberships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("component_uid", sa.String(length=36), nullable=False),
        sa.Column("dimension_kind", sa.String(length=24), nullable=False),
        sa.Column("dimension_id", sa.String(length=36), nullable=False),
        sa.Column("assertion_status", sa.String(length=24), nullable=False, server_default="declared"),
        sa.Column("source", sa.String(length=80), nullable=False, server_default="manual"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["component_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "project_id",
            "component_uid",
            "dimension_kind",
            "dimension_id",
            name="uq_comp_dim_membership",
        ),
    )
    op.create_index("ix_component_dimension_memberships_project_id", "component_dimension_memberships", ["project_id"], unique=False)
    op.create_index("ix_component_dimension_memberships_component_uid", "component_dimension_memberships", ["component_uid"], unique=False)
    op.create_index("ix_component_dimension_memberships_dimension_kind", "component_dimension_memberships", ["dimension_kind"], unique=False)
    op.create_index("ix_component_dimension_memberships_dimension_id", "component_dimension_memberships", ["dimension_id"], unique=False)

    op.create_table(
        "systems",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("owner", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("criticality", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("metadata_json", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "name", name="uq_systems_project_name"),
    )
    op.create_index("ix_systems_project_id", "systems", ["project_id"], unique=False)

    op.create_table(
        "applications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("system_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("owner", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("criticality", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("metadata_json", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["system_id"], ["systems.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "name", name="uq_applications_project_name"),
    )
    op.create_index("ix_applications_project_id", "applications", ["project_id"], unique=False)
    op.create_index("ix_applications_system_id", "applications", ["system_id"], unique=False)

    op.create_table(
        "deployments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("application_id", sa.String(length=36), nullable=False),
        sa.Column("stage_id", sa.String(length=36), nullable=True),
        sa.Column("location_id", sa.String(length=36), nullable=True),
        sa.Column("security_zone_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("parameters", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["location_id"], ["locations.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["security_zone_id"], ["security_zones.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["stage_id"], ["deployment_stages.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "application_id", "name", name="uq_deployments_app_name"),
    )
    op.create_index("ix_deployments_project_id", "deployments", ["project_id"], unique=False)
    op.create_index("ix_deployments_application_id", "deployments", ["application_id"], unique=False)
    op.create_index("ix_deployments_stage_id", "deployments", ["stage_id"], unique=False)
    op.create_index("ix_deployments_location_id", "deployments", ["location_id"], unique=False)
    op.create_index("ix_deployments_security_zone_id", "deployments", ["security_zone_id"], unique=False)

    op.create_table(
        "deployment_component_assignments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("deployment_id", sa.String(length=36), nullable=False),
        sa.Column("component_uid", sa.String(length=36), nullable=False),
        sa.Column("role", sa.String(length=40), nullable=False, server_default="runtime_platform"),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["component_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployments.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("deployment_id", "component_uid", "role", name="uq_deployment_comp_role"),
    )
    op.create_index("ix_deployment_component_assignments_project_id", "deployment_component_assignments", ["project_id"], unique=False)
    op.create_index("ix_deployment_component_assignments_deployment_id", "deployment_component_assignments", ["deployment_id"], unique=False)
    op.create_index("ix_deployment_component_assignments_component_uid", "deployment_component_assignments", ["component_uid"], unique=False)


def downgrade() -> None:
    op.drop_table("deployment_component_assignments")
    op.drop_table("deployments")
    op.drop_table("applications")
    op.drop_table("systems")
    op.drop_table("component_dimension_memberships")
    op.drop_table("security_zones")
    op.drop_table("resource_groups")
    op.drop_table("locations")
    op.drop_table("deployment_stages")
