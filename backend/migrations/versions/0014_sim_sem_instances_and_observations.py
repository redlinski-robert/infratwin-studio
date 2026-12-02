"""SIM-SEM-05/06: Project-scoped infrastructure observations, vulnerability instances, and misconfiguration instances."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "infrastructure_observations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("twin_id", sa.String(length=36), nullable=True),
        sa.Column("component_uid", sa.String(length=36), nullable=True),
        sa.Column("local_component_id", sa.String(length=80), nullable=True),
        sa.Column("model_revision", sa.Integer(), nullable=True),
        sa.Column("snapshot_id", sa.String(length=36), nullable=True),
        sa.Column("observation_kind", sa.String(length=40), nullable=False),
        sa.Column("subject_definition_id", sa.String(length=100), nullable=True),
        sa.Column("source", sa.String(length=120), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scope_json", JSONType, nullable=False),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("freshness_ttl_seconds", sa.Integer(), nullable=True),
        sa.Column("freshness_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("freshness_status", sa.String(length=20), nullable=False),
        sa.Column("verification_status", sa.String(length=24), nullable=False),
        sa.Column("uncertainty_level", sa.String(length=20), nullable=False),
        sa.Column("uncertainty_confidence", sa.Float(), nullable=True),
        sa.Column("uncertainty_notes", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["component_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_infrastructure_observations_project_id", "infrastructure_observations", ["project_id"], unique=False)
    op.create_index("ix_infrastructure_observations_twin_id", "infrastructure_observations", ["twin_id"], unique=False)
    op.create_index("ix_infrastructure_observations_component_uid", "infrastructure_observations", ["component_uid"], unique=False)
    op.create_index("ix_infrastructure_observations_snapshot_id", "infrastructure_observations", ["snapshot_id"], unique=False)
    op.create_index("ix_infrastructure_observations_observation_kind", "infrastructure_observations", ["observation_kind"], unique=False)
    op.create_index("ix_infrastructure_observations_subject_definition_id", "infrastructure_observations", ["subject_definition_id"], unique=False)
    op.create_index("ix_infrastructure_observations_source", "infrastructure_observations", ["source"], unique=False)
    op.create_index("ix_infrastructure_observations_observed_at", "infrastructure_observations", ["observed_at"], unique=False)
    op.create_index("ix_infrastructure_observations_freshness_status", "infrastructure_observations", ["freshness_status"], unique=False)
    op.create_index("ix_infrastructure_observations_verification_status", "infrastructure_observations", ["verification_status"], unique=False)
    op.create_index("ix_infra_obs_project_comp_time", "infrastructure_observations", ["project_id", "component_uid", "observed_at"], unique=False)
    op.create_index("ix_infra_obs_project_kind_verif", "infrastructure_observations", ["project_id", "observation_kind", "verification_status"], unique=False)

    op.create_table(
        "vulnerability_instances",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("component_uid", sa.String(length=36), nullable=False),
        sa.Column("twin_id", sa.String(length=36), nullable=True),
        sa.Column("local_component_id", sa.String(length=80), nullable=True),
        sa.Column("cve_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("vex_justification", sa.String(length=60), nullable=True),
        sa.Column("source_observation_id", sa.String(length=36), nullable=True),
        sa.Column("evidence_ref", sa.Text(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["component_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["cve_id"], ["vulnerabilities.cve_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["source_observation_id"], ["infrastructure_observations.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "component_uid", "cve_id", name="uq_vuln_instances_proj_comp_cve"),
    )
    op.create_index("ix_vulnerability_instances_project_id", "vulnerability_instances", ["project_id"], unique=False)
    op.create_index("ix_vulnerability_instances_component_uid", "vulnerability_instances", ["component_uid"], unique=False)
    op.create_index("ix_vulnerability_instances_twin_id", "vulnerability_instances", ["twin_id"], unique=False)
    op.create_index("ix_vulnerability_instances_cve_id", "vulnerability_instances", ["cve_id"], unique=False)
    op.create_index("ix_vulnerability_instances_status", "vulnerability_instances", ["status"], unique=False)
    op.create_index("ix_vulnerability_instances_source_observation_id", "vulnerability_instances", ["source_observation_id"], unique=False)
    op.create_index("ix_vuln_instances_project_status", "vulnerability_instances", ["project_id", "status"], unique=False)

    op.create_table(
        "misconfiguration_instances",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("component_uid", sa.String(length=36), nullable=False),
        sa.Column("twin_id", sa.String(length=36), nullable=True),
        sa.Column("local_component_id", sa.String(length=80), nullable=True),
        sa.Column("misconfiguration_code", sa.String(length=80), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("source_observation_id", sa.String(length=36), nullable=True),
        sa.Column("evidence_ref", sa.Text(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["component_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["misconfiguration_code"], ["misconfigurations.code"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["source_observation_id"], ["infrastructure_observations.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "project_id",
            "component_uid",
            "misconfiguration_code",
            name="uq_misconfig_instances_proj_comp_code",
        ),
    )
    op.create_index("ix_misconfiguration_instances_project_id", "misconfiguration_instances", ["project_id"], unique=False)
    op.create_index("ix_misconfiguration_instances_component_uid", "misconfiguration_instances", ["component_uid"], unique=False)
    op.create_index("ix_misconfiguration_instances_twin_id", "misconfiguration_instances", ["twin_id"], unique=False)
    op.create_index("ix_misconfiguration_instances_misconfiguration_code", "misconfiguration_instances", ["misconfiguration_code"], unique=False)
    op.create_index("ix_misconfiguration_instances_status", "misconfiguration_instances", ["status"], unique=False)
    op.create_index("ix_misconfiguration_instances_source_observation_id", "misconfiguration_instances", ["source_observation_id"], unique=False)
    op.create_index("ix_misconfig_instances_project_status", "misconfiguration_instances", ["project_id", "status"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_misconfig_instances_project_status", table_name="misconfiguration_instances")
    op.drop_index("ix_misconfiguration_instances_source_observation_id", table_name="misconfiguration_instances")
    op.drop_index("ix_misconfiguration_instances_status", table_name="misconfiguration_instances")
    op.drop_index("ix_misconfiguration_instances_misconfiguration_code", table_name="misconfiguration_instances")
    op.drop_index("ix_misconfiguration_instances_twin_id", table_name="misconfiguration_instances")
    op.drop_index("ix_misconfiguration_instances_component_uid", table_name="misconfiguration_instances")
    op.drop_index("ix_misconfiguration_instances_project_id", table_name="misconfiguration_instances")
    op.drop_table("misconfiguration_instances")

    op.drop_index("ix_vuln_instances_project_status", table_name="vulnerability_instances")
    op.drop_index("ix_vulnerability_instances_source_observation_id", table_name="vulnerability_instances")
    op.drop_index("ix_vulnerability_instances_status", table_name="vulnerability_instances")
    op.drop_index("ix_vulnerability_instances_cve_id", table_name="vulnerability_instances")
    op.drop_index("ix_vulnerability_instances_twin_id", table_name="vulnerability_instances")
    op.drop_index("ix_vulnerability_instances_component_uid", table_name="vulnerability_instances")
    op.drop_index("ix_vulnerability_instances_project_id", table_name="vulnerability_instances")
    op.drop_table("vulnerability_instances")

    op.drop_index("ix_infra_obs_project_kind_verif", table_name="infrastructure_observations")
    op.drop_index("ix_infra_obs_project_comp_time", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_verification_status", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_freshness_status", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_observed_at", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_source", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_subject_definition_id", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_observation_kind", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_snapshot_id", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_component_uid", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_twin_id", table_name="infrastructure_observations")
    op.drop_index("ix_infrastructure_observations_project_id", table_name="infrastructure_observations")
    op.drop_table("infrastructure_observations")
