"""add security and threat modeling entities"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def _json_type():
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade():
    op.create_table(
        "security_catalog_versions",
        sa.Column("version", sa.String(length=40), primary_key=True),
        sa.Column("checksum_sha256", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("loaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("threat_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("control_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("rule_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
    )

    op.create_table(
        "threat_definitions",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "catalog_version",
            sa.String(length=40),
            sa.ForeignKey("security_catalog_versions.version", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("stride_category", sa.String(length=20), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("scope_kinds", _json_type(), nullable=False, server_default="[]"),
        sa.Column("default_likelihood", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("default_impact", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("mappings", _json_type(), nullable=False, server_default="{}"),
        sa.Column("is_custom", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_threat_definitions_catalog_version", "threat_definitions", ["catalog_version"])
    op.create_index("ix_threat_definitions_stride_category", "threat_definitions", ["stride_category"])
    op.create_index("ix_threat_definitions_is_custom", "threat_definitions", ["is_custom"])

    op.create_table(
        "control_definitions",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "catalog_version",
            sa.String(length=40),
            sa.ForeignKey("security_catalog_versions.version", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("control_type", sa.String(length=30), nullable=False, server_default="preventive"),
        sa.Column("layer", sa.String(length=30), nullable=False, server_default="application"),
        sa.Column("mitigates_threats", _json_type(), nullable=False, server_default="[]"),
        sa.Column("mappings", _json_type(), nullable=False, server_default="{}"),
        sa.Column("property_signals", _json_type(), nullable=False, server_default="{}"),
        sa.Column("verification_criteria", _json_type(), nullable=False, server_default="[]"),
        sa.Column("effort_level", sa.String(length=20), nullable=False, server_default="medium"),
        sa.Column("estimated_cost_pln", sa.Float(), nullable=False, server_default="0"),
        sa.Column("risk_reduction_weight", sa.Float(), nullable=False, server_default="0.35"),
        sa.Column("is_custom", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_control_definitions_catalog_version", "control_definitions", ["catalog_version"])
    op.create_index("ix_control_definitions_is_custom", "control_definitions", ["is_custom"])

    op.create_table(
        "threat_rules",
        sa.Column("id", sa.String(length=80), primary_key=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "catalog_version",
            sa.String(length=40),
            sa.ForeignKey("security_catalog_versions.version", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "threat_id",
            sa.String(length=80),
            sa.ForeignKey("threat_definitions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope_kind", sa.String(length=40), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("target_selector", _json_type(), nullable=False, server_default="{}"),
        sa.Column("required_inputs", _json_type(), nullable=False, server_default="[]"),
        sa.Column("trigger_conditions", _json_type(), nullable=False, server_default="{}"),
        sa.Column("mitigating_control_ids", _json_type(), nullable=False, server_default="[]"),
        sa.Column("recommendation_template", _json_type(), nullable=False, server_default="{}"),
        sa.Column("likelihood_base", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("impact_base", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("is_custom", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_threat_rules_catalog_version", "threat_rules", ["catalog_version"])
    op.create_index("ix_threat_rules_threat_id", "threat_rules", ["threat_id"])
    op.create_index("ix_threat_rules_scope_kind", "threat_rules", ["scope_kind"])
    op.create_index("ix_threat_rules_enabled", "threat_rules", ["enabled"])
    op.create_index("ix_threat_rules_is_custom", "threat_rules", ["is_custom"])

    op.create_table(
        "security_diagram_codes",
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("entity_kind", sa.String(length=40), primary_key=True),
        sa.Column("stable_key", sa.String(length=255), primary_key=True),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("seq_num", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("twin_id", "entity_kind", "code", name="uq_sec_diagram_code"),
    )
    op.create_index("ix_security_diagram_codes_code", "security_diagram_codes", ["code"])

    op.create_table(
        "trust_boundaries",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("boundary_type", sa.String(length=40), nullable=False, server_default="custom"),
        sa.Column("zone_key", sa.String(length=80), nullable=True),
        sa.Column("member_component_ids", _json_type(), nullable=False, server_default="[]"),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("auto_derived", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_trust_boundaries_twin_id", "trust_boundaries", ["twin_id"])
    op.create_index("ix_trust_boundaries_code", "trust_boundaries", ["code"])

    op.create_table(
        "security_control_instances",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column(
            "control_id",
            sa.String(length=80),
            sa.ForeignKey("control_definitions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope_kind", sa.String(length=40), nullable=False, server_default="component"),
        sa.Column("target_id", sa.String(length=120), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="unknown"),
        sa.Column("source", sa.String(length=40), nullable=False, server_default="manual"),
        sa.Column("source_detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("effectiveness", sa.Float(), nullable=False, server_default="0.8"),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_control_instances_twin_id", "security_control_instances", ["twin_id"])
    op.create_index("ix_security_control_instances_code", "security_control_instances", ["code"])
    op.create_index("ix_security_control_instances_control_id", "security_control_instances", ["control_id"])
    op.create_index("ix_security_control_instances_target_id", "security_control_instances", ["target_id"])
    op.create_index("ix_security_control_instances_status", "security_control_instances", ["status"])

    op.create_table(
        "threat_assessments",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("model_revision", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "snapshot_id",
            sa.String(length=36),
            sa.ForeignKey("snapshots.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("catalog_version", sa.String(length=40), nullable=False, server_default="1.0.0"),
        sa.Column("catalog_checksum", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("engine_version", sa.String(length=32), nullable=False, server_default="1.0.0"),
        sa.Column("input_hash_sha256", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("scope_json", _json_type(), nullable=False, server_default="{}"),
        sa.Column("summary_json", _json_type(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=80), nullable=False, server_default="system"),
    )
    op.create_index("ix_threat_assessments_twin_id", "threat_assessments", ["twin_id"])
    op.create_index("ix_threat_assessments_model_revision", "threat_assessments", ["model_revision"])

    op.create_table(
        "threat_findings",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "assessment_id",
            sa.String(length=36),
            sa.ForeignKey("threat_assessments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("model_revision", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("stable_fingerprint", sa.String(length=255), nullable=False),
        sa.Column(
            "threat_id",
            sa.String(length=80),
            sa.ForeignKey("threat_definitions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "rule_id",
            sa.String(length=80),
            sa.ForeignKey("threat_rules.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("stride_category", sa.String(length=20), nullable=False),
        sa.Column("scope_kind", sa.String(length=40), nullable=False),
        sa.Column("target_component_id", sa.String(length=80), nullable=True),
        sa.Column("target_relationship_id", sa.String(length=80), nullable=True),
        sa.Column("target_boundary_id", sa.String(length=36), nullable=True),
        sa.Column("affected_component_ids", _json_type(), nullable=False, server_default="[]"),
        sa.Column("is_internal_resource", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("parent_component_id", sa.String(length=80), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="potential"),
        sa.Column("likelihood", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("impact", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("inherent_risk_score", sa.Float(), nullable=False, server_default="9"),
        sa.Column("residual_risk_score", sa.Float(), nullable=False, server_default="9"),
        sa.Column("severity", sa.String(length=20), nullable=False, server_default="MEDIUM"),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False, server_default=""),
        sa.Column("catalog_version", sa.String(length=40), nullable=False, server_default="1.0.0"),
        sa.Column("rule_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("evaluated_inputs", _json_type(), nullable=False, server_default="{}"),
        sa.Column("missing_inputs", _json_type(), nullable=False, server_default="[]"),
        sa.Column("matched_controls", _json_type(), nullable=False, server_default="[]"),
        sa.Column("data_sources", _json_type(), nullable=False, server_default="[]"),
        sa.Column("triage_note", sa.Text(), nullable=False, server_default=""),
        sa.Column("triage_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("triage_updated_by", sa.String(length=80), nullable=True),
        sa.Column("manual_override", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("ai_interpretation", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_threat_findings_assessment_id", "threat_findings", ["assessment_id"])
    op.create_index("ix_threat_findings_twin_id", "threat_findings", ["twin_id"])
    op.create_index("ix_threat_findings_code", "threat_findings", ["code"])
    op.create_index("ix_threat_findings_stable_fingerprint", "threat_findings", ["stable_fingerprint"])
    op.create_index("ix_threat_findings_threat_id", "threat_findings", ["threat_id"])
    op.create_index("ix_threat_findings_rule_id", "threat_findings", ["rule_id"])
    op.create_index("ix_threat_findings_stride_category", "threat_findings", ["stride_category"])
    op.create_index("ix_threat_findings_scope_kind", "threat_findings", ["scope_kind"])
    op.create_index("ix_threat_findings_target_component_id", "threat_findings", ["target_component_id"])
    op.create_index("ix_threat_findings_is_internal_resource", "threat_findings", ["is_internal_resource"])
    op.create_index("ix_threat_findings_parent_component_id", "threat_findings", ["parent_component_id"])
    op.create_index("ix_threat_findings_status", "threat_findings", ["status"])
    op.create_index("ix_threat_findings_severity", "threat_findings", ["severity"])

    op.create_table(
        "security_recommendations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "assessment_id",
            sa.String(length=36),
            sa.ForeignKey("threat_assessments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("stable_key", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False, server_default=""),
        sa.Column("remediation_steps", _json_type(), nullable=False, server_default="[]"),
        sa.Column("related_finding_ids", _json_type(), nullable=False, server_default="[]"),
        sa.Column("related_finding_codes", _json_type(), nullable=False, server_default="[]"),
        sa.Column("related_threat_ids", _json_type(), nullable=False, server_default="[]"),
        sa.Column(
            "recommended_control_id",
            sa.String(length=80),
            sa.ForeignKey("control_definitions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("target_component_ids", _json_type(), nullable=False, server_default="[]"),
        sa.Column("priority", sa.String(length=20), nullable=False, server_default="MEDIUM"),
        sa.Column("expected_effect", sa.Text(), nullable=False, server_default=""),
        sa.Column("risk_reduction_pct", sa.Float(), nullable=False, server_default="0"),
        sa.Column("effort_level", sa.String(length=20), nullable=False, server_default="medium"),
        sa.Column("estimated_cost_pln", sa.Float(), nullable=False, server_default="0"),
        sa.Column("verification_criteria", _json_type(), nullable=False, server_default="[]"),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="open"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_recommendations_assessment_id", "security_recommendations", ["assessment_id"])
    op.create_index("ix_security_recommendations_twin_id", "security_recommendations", ["twin_id"])
    op.create_index("ix_security_recommendations_code", "security_recommendations", ["code"])
    op.create_index("ix_security_recommendations_stable_key", "security_recommendations", ["stable_key"])
    op.create_index("ix_security_recommendations_priority", "security_recommendations", ["priority"])
    op.create_index("ix_security_recommendations_status", "security_recommendations", ["status"])

    op.create_table(
        "security_evidences",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("threat_findings.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "control_instance_id",
            sa.String(length=36),
            sa.ForeignKey("security_control_instances.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("component_id", sa.String(length=80), nullable=True),
        sa.Column("evidence_type", sa.String(length=40), nullable=False, server_default="manual_note"),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("source", sa.String(length=120), nullable=False, server_default="manual"),
        sa.Column("reference_url", sa.String(length=1000), nullable=False, server_default=""),
        sa.Column("content_excerpt", sa.Text(), nullable=False, server_default=""),
        sa.Column("collected_by", sa.String(length=80), nullable=False, server_default="user"),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_evidences_twin_id", "security_evidences", ["twin_id"])
    op.create_index("ix_security_evidences_finding_id", "security_evidences", ["finding_id"])
    op.create_index("ix_security_evidences_control_instance_id", "security_evidences", ["control_instance_id"])
    op.create_index("ix_security_evidences_component_id", "security_evidences", ["component_id"])

    op.create_table(
        "security_verification_tests",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "recommendation_id",
            sa.String(length=36),
            sa.ForeignKey("security_recommendations.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("threat_findings.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "control_instance_id",
            sa.String(length=36),
            sa.ForeignKey("security_control_instances.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("test_method", sa.String(length=40), nullable=False, server_default="config_audit"),
        sa.Column("expected_result", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="not_run"),
        sa.Column("result_notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("executed_by", sa.String(length=80), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_verification_tests_twin_id", "security_verification_tests", ["twin_id"])
    op.create_index("ix_security_verification_tests_recommendation_id", "security_verification_tests", ["recommendation_id"])
    op.create_index("ix_security_verification_tests_finding_id", "security_verification_tests", ["finding_id"])
    op.create_index("ix_security_verification_tests_control_instance_id", "security_verification_tests", ["control_instance_id"])
    op.create_index("ix_security_verification_tests_status", "security_verification_tests", ["status"])

    op.create_table(
        "security_reports",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "twin_id",
            sa.String(length=36),
            sa.ForeignKey("digital_twins.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "assessment_id",
            sa.String(length=36),
            sa.ForeignKey("threat_assessments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("environment_name", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("model_revision", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("export_format", sa.String(length=20), nullable=False, server_default="markdown"),
        sa.Column("sections", _json_type(), nullable=False, server_default="[]"),
        sa.Column("scope", _json_type(), nullable=False, server_default="{}"),
        sa.Column("content", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_reports_twin_id", "security_reports", ["twin_id"])
    op.create_index("ix_security_reports_assessment_id", "security_reports", ["assessment_id"])


def downgrade():
    op.drop_table("security_reports")
    op.drop_table("security_verification_tests")
    op.drop_table("security_evidences")
    op.drop_table("security_recommendations")
    op.drop_table("threat_findings")
    op.drop_table("threat_assessments")
    op.drop_table("security_control_instances")
    op.drop_table("trust_boundaries")
    op.drop_table("security_diagram_codes")
    op.drop_table("threat_rules")
    op.drop_table("control_definitions")
    op.drop_table("threat_definitions")
    op.drop_table("security_catalog_versions")
