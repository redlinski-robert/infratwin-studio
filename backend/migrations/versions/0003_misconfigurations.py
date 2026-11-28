"""add misconfigurations catalog table"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def _json_type():
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade():
    op.create_table(
        "misconfigurations",
        sa.Column("code", sa.String(length=80), nullable=False),
        sa.Column("product_key", sa.String(length=100), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("area", sa.String(length=80), nullable=False),
        sa.Column("source_ref", sa.String(length=200), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("exploit_bonus", sa.Float(), nullable=False),
        sa.Column("impact_types", _json_type(), nullable=False),
        sa.Column("auto_hint", sa.String(length=80), nullable=True),
        sa.Column("doc_url", sa.String(length=1000), nullable=False),
        sa.Column("is_custom", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("code"),
    )
    op.create_index(op.f("ix_misconfigurations_product_key"), "misconfigurations", ["product_key"], unique=False)
    op.create_index(op.f("ix_misconfigurations_severity"), "misconfigurations", ["severity"], unique=False)
    op.create_index(op.f("ix_misconfigurations_area"), "misconfigurations", ["area"], unique=False)
    op.create_index(op.f("ix_misconfigurations_is_custom"), "misconfigurations", ["is_custom"], unique=False)


def downgrade():
    op.drop_index(op.f("ix_misconfigurations_is_custom"), table_name="misconfigurations")
    op.drop_index(op.f("ix_misconfigurations_area"), table_name="misconfigurations")
    op.drop_index(op.f("ix_misconfigurations_severity"), table_name="misconfigurations")
    op.drop_index(op.f("ix_misconfigurations_product_key"), table_name="misconfigurations")
    op.drop_table("misconfigurations")
