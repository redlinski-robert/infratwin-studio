"""add vulnerabilities and sync history tables"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def _json_type():
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade():
    op.create_table(
        "vulnerabilities",
        sa.Column("cve_id", sa.String(length=64), nullable=False),
        sa.Column("sources", _json_type(), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("product_key", sa.String(length=100), nullable=False),
        sa.Column("vendor", sa.String(length=120), nullable=False),
        sa.Column("product_name", sa.String(length=120), nullable=False),
        sa.Column("affected_versions", sa.String(length=255), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("attack_vector", sa.String(length=30), nullable=False),
        sa.Column("exploit_maturity", sa.String(length=30), nullable=False),
        sa.Column("cisa_kev", sa.Boolean(), nullable=False),
        sa.Column("ransomware_use", sa.Boolean(), nullable=False),
        sa.Column("cwe_id", sa.String(length=40), nullable=True),
        sa.Column("impact_types", _json_type(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("references", _json_type(), nullable=False),
        sa.Column("published_at", sa.String(length=40), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index(op.f("ix_vulnerabilities_product_key"), "vulnerabilities", ["product_key"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_severity"), "vulnerabilities", ["severity"], unique=False)
    op.create_index(op.f("ix_vulnerabilities_cisa_kev"), "vulnerabilities", ["cisa_kev"], unique=False)

    op.create_table(
        "vulnerability_sync_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("sources_requested", _json_type(), nullable=False),
        sa.Column("source_stats", _json_type(), nullable=False),
        sa.Column("total_upserted", sa.Integer(), nullable=False),
        sa.Column("errors", _json_type(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade():
    op.drop_table("vulnerability_sync_runs")
    op.drop_index(op.f("ix_vulnerabilities_cisa_kev"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_severity"), table_name="vulnerabilities")
    op.drop_index(op.f("ix_vulnerabilities_product_key"), table_name="vulnerabilities")
    op.drop_table("vulnerabilities")
